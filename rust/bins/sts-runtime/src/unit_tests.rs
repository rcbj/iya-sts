// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The units of work at the HTTP door and in the first operations that need
//! them (`rust/UNITS_OF_WORK.md`): what a request leaves behind when it
//! fails, a code redeemed once, the registers' directory written back over
//! another writer, and every declared store held to its declaration. What
//! the runtime did before is asserted beside it where the switch
//! (`persistence.atomicUnits`) brings it back.

#![allow(clippy::unwrap_used)] // tests

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};

use axum::body::Body;
use axum::http::Request;
use serde_json::{json, Value as Json};
use sts_core::realm_store::{OnConflict, StoreSpec};
use sts_core::settings::Settings;
use sts_core::unit::{Committer, Ended, Later, Refusal, Units, Work};
use sts_directory::{EntryExt, Field, LiveIndex};
use sts_store::persistence::LiveDirectory;
use sts_store::shadow::EntryLookup;
use sts_store::unit_commit::{Commits, UnitCommits};
use tower::ServiceExt;

use crate::stack::Stack;

/// What a store takes to commit, in which the next request may begin.
async fn a_moment() {
    tokio::time::sleep(std::time::Duration::from_millis(2)).await;
}

/// The runtime's own committer, which can be made to fail.
pub(crate) struct Failing {
    inner: Commits,
    pub(crate) fails: AtomicBool,
}

impl Failing {
    /// Between this stack's units and its store from now on.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn before(stack: &Stack) -> Arc<Failing> {
        let store = Arc::new(Failing {
            inner: Commits(UnitCommits::new(&stack.persistence)),
            fails: AtomicBool::new(false),
        });
        stack.units.commit_through(store.clone());
        store
    }
}

impl Committer for Failing {
    fn commit(&self, work: Work) -> Later<Result<(), Refusal>> {
        if self.fails.load(Ordering::SeqCst) {
            return Box::pin(async {
                Err(Refusal::not_stored("the test took the store away"))
            });
        }
        let stored = self.inner.commit(work);
        Box::pin(async move {
            a_moment().await;
            stored.await
        })
    }
}

#[tracing::instrument(level = "debug")]
pub(crate) async fn stack(atomic: bool) -> (Arc<Stack>, Arc<Failing>) {
    stack_with(atomic, json!({})).await
}

async fn stack_with(atomic: bool, threads: Json) -> (Arc<Stack>, Arc<Failing>) {
    // The sweep of sessions is a test's to run, not the schedule's, which
    // runs every job once as it starts.
    let jobs = json!({ "disabledJobs": sts_authn::job::SESSION_EXPIRY_JOB });
    stack_of(atomic, threads, jobs).await
}

/// A service whose jobs do not run: for a test that writes rows of its own
/// making into every store, which a job's clean-up finds old and takes out.
async fn stack_without_jobs() -> (Arc<Stack>, Arc<Failing>) {
    stack_of(true, json!({}), json!({ "enabled": false })).await
}

async fn stack_of(
    atomic: bool,
    threads: Json,
    scheduler: Json,
) -> (Arc<Stack>, Arc<Failing>) {
    let settings = Settings::new(
        json!({ "persistence": { "mode": "memory", "atomicUnits": atomic },
                "scheduler": scheduler, "threads": threads }),
        crate::test_environment::dials_nobody(),
    );
    let stack = Stack::build(Arc::new(settings)).unwrap();
    stack.start().await.unwrap();
    let store = Failing::before(&stack);
    (Arc::new(stack), store)
}

async fn text_of(response: axum::response::Response) -> String {
    let body = axum::body::to_bytes(response.into_body(), usize::MAX);
    String::from_utf8(body.await.unwrap().to_vec()).unwrap()
}

// ---------------------------------------------------------------------------
// The door.
// ---------------------------------------------------------------------------

/// What is left of a write when its request answered `how`, and the status
/// the client got.
async fn left_by(atomic: bool, how: &'static str) -> (u16, bool, bool) {
    let (stack, store) = stack(atomic).await;
    stack.listener_keys.delete("k");
    store.fails.store(how == "refused", Ordering::SeqCst);
    let writer = stack.clone();
    let routes = axum::Router::new().route(
        "/write",
        axum::routing::get(move || async move {
            writer.listener_keys.set("k", json!({ "written": true }));
            tokio::task::yield_now().await;
            match how {
                "500" => axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                "400" => axum::http::StatusCode::BAD_REQUEST,
                "panic" => panic!("the test's handler"),
                _ => axum::http::StatusCode::OK,
            }
        }),
    );
    let router = stack.guard(routes);
    let ask = Request::get("/write").body(Body::empty()).unwrap();
    let answered = tokio::spawn(router.oneshot(ask)).await;
    let (status, again) = match answered {
        Ok(r) => {
            let r = r.unwrap();
            (r.status().as_u16(), r.headers().contains_key("retry-after"))
        }
        Err(_) => (0, false),
    };
    let kept = stack.listener_keys.get("k").is_some();
    stack.stop().await;
    (status, again, kept)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_that_fails_leaves_nothing() {
    assert_eq!(left_by(true, "200").await, (200, false, true));
    // A refusal keeps what it recorded.
    assert_eq!(left_by(true, "400").await, (400, false, true));
    assert_eq!(left_by(true, "500").await, (500, false, false));
    assert_eq!(left_by(true, "panic").await, (500, false, false));
    assert_eq!(left_by(true, "refused").await, (503, true, false));
    // Before units.
    assert_eq!(left_by(false, "500").await, (500, false, true));
    assert_eq!(left_by(false, "panic").await, (500, false, true));
}

/// A REVOCATION OUTLIVES THE OPERATION THAT MADE IT: the act that fails is
/// often the very one that revokes (a refresh token presented twice is
/// answered with an error), and undone it would bring the token back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_revocation_stands_when_its_request_failed() {
    for how in ["500", "refused"] {
        let (stack, store) = stack(true).await;
        store.fails.store(how == "refused", Ordering::SeqCst);
        stack.listener_keys.delete("k");
        let writer = stack.clone();
        let routes = axum::Router::new().route(
            "/revoke",
            axum::routing::get(move || async move {
                writer.listener_keys.set("k", json!({ "written": true }));
                writer.artifacts.revoke("an-artifact", "a test");
                match how {
                    "500" => axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                    _ => axum::http::StatusCode::OK,
                }
            }),
        );
        let ask = Request::get("/revoke").body(Body::empty()).unwrap();
        let r = stack.guard(routes).oneshot(ask).await.unwrap();
        assert!(r.status().is_server_error(), "{how}");
        assert!(stack.listener_keys.get("k").is_none(), "{how}: undone");
        assert!(stack.artifacts.revoked("an-artifact").is_some(), "{how}");
        stack.stop().await;
    }
}

/// A CERTIFICATE IS ISSUED WITH THE ACT IT IS ISSUED IN: a request that was
/// not stored has issued nothing AND HANDED NOTHING OUT, not even the
/// certificate its handler had signed; one that was has its record. The
/// authority it was issued under is everybody's and stands.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_certificate_is_issued_with_its_request() {
    use sts_pki::authority::signing_key::SigningKeySpec;
    let (stack, store) = stack(true).await;
    let authority = stack.pki.get().unwrap().clone();
    let issued = || {
        let row = authority.raw_row_for("default").unwrap_or_default();
        row["issuedKeyPairs"].as_array().map_or(0, Vec::len)
    };
    for (fails, how, status, more) in [
        (true, "200", 503, 0),
        (false, "500", 500, 0),
        (false, "200", 200, 1),
    ] {
        authority.ensure_scope("default").unwrap();
        let before = issued();
        store.fails.store(fails, Ordering::SeqCst);
        let ca = authority.clone();
        let routes = axum::Router::new().route(
            "/issue",
            axum::routing::get(move || async move {
                let spec = SigningKeySpec {
                    identifier: "an-app".into(),
                    ..SigningKeySpec::default()
                };
                let made = ca.issue_signing_key("default", &spec).unwrap();
                let status = axum::http::StatusCode::from_bytes(how.as_bytes());
                let answers = Some(made.certificate_pem);
                let answers = answers.filter(|_| how == "200");
                (status.unwrap(), answers.unwrap_or_default())
            }),
        );
        let ask = Request::get("/issue").body(Body::empty()).unwrap();
        let answer = stack.guard(routes).oneshot(ask).await.unwrap();
        assert_eq!(answer.status().as_u16(), status);
        store.fails.store(false, Ordering::SeqCst);
        assert_eq!(issued(), before + more, "{how}, refused: {fails}");
        let said = text_of(answer).await;
        let handed_out = said.contains("BEGIN CERTIFICATE");
        assert_eq!(handed_out, status == 200, "{how}, refused: {fails}");
        assert!(authority.has_chain("default"));
    }
    stack.stop().await;
}

// ---------------------------------------------------------------------------
// An authorization code.
// ---------------------------------------------------------------------------

/// This service's resource server, which the seed of a realm registers: a
/// token is addressed to nothing that is not. And the client, which product
/// mode serves only when it is registered.
fn a_resource_server(stack: &Stack) {
    let base = stack.registry.base_dn_of(&stack.registry.default_realm());
    let client = [
        ("oauthconfidential", "FALSE"),
        ("oauthtokenendpointauthmethod", "none"),
        ("oauthredirecturi", "https://rp.example/cb"),
    ];
    for (id, more) in [("sts-resource", &client[..0]), ("rp", &client[..])] {
        let mut entry = sts_store::StoredEntry {
            dn: format!("cn={id},ou=applications,{base}"),
            ..Default::default()
        };
        let named = [("cn", id), ("appidentifier", id)];
        for (name, value) in named.iter().chain(more) {
            let values = vec![value.to_string()];
            entry.attributes.insert(name.to_string(), values);
        }
        stack.directory.put(REALM, entry);
    }
    stack.oauth.reload_directory();
}

fn a_code(stack: &Stack, code: &str) {
    let now = chrono::Utc::now().timestamp_millis();
    let key = sts_crypto::secrets::credential_digest(code).unwrap();
    stack.oauth.tokens.grants.codes.set(
        &key,
        json!({ "expires": now + 60_000, "client_id": "rp",
                "redirect_uri": "https://rp.example/cb", "scope": "email",
                "user": { "sub": "alice", "username": "alice" },
                "auth_time": now / 1000, "granted_at": now }),
    );
}

async fn redeem(stack: &Stack, code: &str) -> (u16, String) {
    let form = format!(
        "grant_type=authorization_code&code={code}&client_id=rp&\
         redirect_uri=https%3A%2F%2Frp.example%2Fcb"
    );
    let ask = Request::post("/oauth2/token")
        .header("host", "as.example")
        .header("content-type", "application/x-www-form-urlencoded")
        .header("content-length", form.len())
        .body(Body::from(form))
        .unwrap();
    let response = stack.router().oneshot(ask).await.unwrap();
    (response.status().as_u16(), text_of(response).await)
}

/// The store cannot take the redemption: the client is told to send it
/// again, and it can.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_code_whose_redemption_was_not_stored_is_not_spent() {
    let (stack, store) = stack(true).await;
    a_resource_server(&stack);
    a_code(&stack, "one");
    store.fails.store(true, Ordering::SeqCst);
    let (status, body) = redeem(&stack, "one").await;
    assert_eq!(status, 503, "{body}");
    store.fails.store(false, Ordering::SeqCst);
    let (status, body) = redeem(&stack, "one").await;
    assert_eq!(status, 200, "{body}");
    let (status, body) = redeem(&stack, "one").await;
    assert_eq!(status, 400, "{body}");
    assert!(body.contains("invalid_grant"), "{body}");
    stack.stop().await;
}

/// A code withdrawn by somebody who signs out while it is redeemed: whoever
/// is first, the person is signed out. It is the redemption that may lose.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sign_out_is_never_undone_by_a_redemption() {
    use tokio::sync::Notify;
    for redeemed_first in [true, false] {
        let (stack, _) = stack(true).await;
        a_resource_server(&stack);
        a_code(&stack, "left");
        let key = sts_crypto::secrets::credential_digest("left").unwrap();
        let (gone, go_on) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
        let (writer, said, wait) = (stack.clone(), gone.clone(), go_on.clone());
        let routes = axum::Router::new().route(
            "/leave",
            axum::routing::get(move || async move {
                if redeemed_first {
                    // What the sign-out saw before the code was redeemed.
                    writer.listener_keys.set("k", json!({ "left": true }));
                    said.notify_one();
                    wait.notified().await;
                }
                writer.oauth.tokens.grants.withdraw(&key);
                writer.listener_keys.set("k", json!({ "left": true }));
                if !redeemed_first {
                    said.notify_one();
                    wait.notified().await;
                }
                axum::http::StatusCode::OK
            }),
        );
        let ask = Request::get("/leave").body(Body::empty()).unwrap();
        let leaving = tokio::spawn(stack.guard(routes).oneshot(ask));
        gone.notified().await;
        let (status, body) = redeem(&stack, "left").await;
        go_on.notify_one();
        let left = leaving.await.unwrap().unwrap();
        assert_eq!(left.status(), 200, "redeemed first: {redeemed_first}");
        assert!(stack.listener_keys.get("k").is_some());
        let bought = if redeemed_first { 200 } else { 400 };
        assert_eq!(status, bought, "{body}");
        stack.stop().await;
    }
}

/// Presented by many at once it buys tokens once, and the others are told
/// `invalid_grant`, not to try again.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn a_code_presented_by_many_at_once_is_redeemed_once() {
    let (stack, _) = stack(true).await;
    a_resource_server(&stack);
    for round in 0..15 {
        let code = format!("many{round}");
        a_code(&stack, &code);
        let asks = (0..4).map(|_| {
            let (stack, code) = (stack.clone(), code.clone());
            tokio::spawn(async move { redeem(&stack, &code).await })
        });
        let mut statuses = Vec::new();
        for ask in asks.collect::<Vec<_>>() {
            let (status, body) = ask.await.unwrap();
            assert!(status == 200 || body.contains("invalid_grant"), "{body}");
            statuses.push(status);
        }
        statuses.sort_unstable();
        assert_eq!(statuses, [200, 400, 400, 400], "round {round}");
    }
    stack.stop().await;
}

/// Claimed first, and only the winner writes. A loser that took the code's
/// row away could be stored before the winner, whose own commit was then
/// undone: the code was spent and nobody had a token for it.
#[tokio::test(flavor = "multi_thread")]
async fn a_code_that_another_node_holds_is_left_to_it() {
    for atomic in [false, true] {
        let (stack, _) = stack(atomic).await;
        let code = "held-elsewhere";
        a_code(&stack, code);
        let tokens = &stack.oauth.tokens;
        let realm = sts_core::realm::current_id();
        tokens
            .claims
            .claim("oauth.code", code, &realm, 60_000.0)
            .await
            .unwrap();
        let (status, _) = redeem(&stack, code).await;
        assert_eq!(status, 400, "atomicUnits {atomic}");
        let key = sts_crypto::secrets::credential_digest(code).unwrap();
        assert!(tokens.grants.codes.has(&key), "atomicUnits {atomic}");
        assert!(!tokens.grants.redeemed.has(&key), "atomicUnits {atomic}");
        stack.stop().await;
    }
}

/// THE CODE'S TOKENS COULD NOT BE SIGNED: the crypto threads refused, after
/// the code was spent. The client is told to send it again, and it can.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_code_whose_request_was_shed_is_not_spent() {
    let small = json!({ "crypto": 1, "cryptoQueueLimit": 1 });
    let (stack, _) = stack_with(true, small).await;
    a_resource_server(&stack);
    // The realm's keys are made with the first of them.
    a_code(&stack, "first");
    let (status, body) = redeem(&stack, "first").await;
    assert_eq!(status, 200, "{body}");
    a_code(&stack, "one");
    let release = full(&stack).await;
    let (status, body) = redeem(&stack, "one").await;
    assert_eq!(status, 503, "{body}");
    drop(release);
    idle(&stack).await;
    let (status, body) = redeem(&stack, "one").await;
    assert_eq!(status, 200, "{body}");
    stack.stop().await;
}

// ---------------------------------------------------------------------------
// The crypto threads.
// ---------------------------------------------------------------------------

/// Every crypto thread and every place to wait for one, taken until the
/// sender is dropped. A job that is on a thread just now takes a place for a
/// moment and is waited out: whoever asked after it would be queued, and
/// wait for a release that comes after them.
async fn full(stack: &Arc<Stack>) -> std::sync::mpsc::Sender<()> {
    let (release, held) = std::sync::mpsc::channel::<()>();
    let held = Arc::new(std::sync::Mutex::new(held));
    let on_a_thread = Arc::new(AtomicUsize::new(0));
    let sizes = &stack.threads.sizes;
    for _ in 0..sizes.crypto + sizes.crypto_queue {
        let (at, held) = (stack.clone(), held.clone());
        let here = on_a_thread.clone();
        tokio::spawn(async move {
            loop {
                let (held, here) = (held.clone(), here.clone());
                let hold = move || {
                    here.fetch_add(1, Ordering::SeqCst);
                    let held = held.lock().unwrap_or_else(|e| e.into_inner());
                    // An error is the sender gone, which is the release.
                    assert!(held.recv().is_err());
                };
                if at.threads.crypto.run(hold).await.is_ok() {
                    return;
                }
                a_moment().await;
            }
        });
    }
    for _ in 0..5000 {
        let waiting = stack.threads.crypto.stats().waiting;
        if on_a_thread.load(Ordering::SeqCst) == sizes.crypto
            && waiting == sizes.crypto_queue
        {
            return release;
        }
        a_moment().await;
    }
    panic!("the crypto threads were never all taken");
}

/// Until the crypto threads have nothing left to do.
async fn idle(stack: &Stack) {
    for _ in 0..5000 {
        let s = stack.threads.crypto.stats();
        if s.busy == 0 && s.waiting == 0 {
            return;
        }
        a_moment().await;
    }
    panic!("the crypto threads never came to rest");
}

/// What a request that writes on a crypto thread leaves, and its status.
async fn written_there(atomic: bool, how: &'static str) -> (u16, bool) {
    let small = json!({ "crypto": 1, "cryptoQueueLimit": 1 });
    let (stack, store) = stack_with(atomic, small).await;
    stack.listener_keys.delete("k");
    store.fails.store(how == "refused", Ordering::SeqCst);
    let one = stack.clone();
    let work = move || async move {
        let writer = one.clone();
        let write = move || writer.listener_keys.set("k", json!({ "n": 1 }));
        one.threads.crypto.run(write).await.unwrap();
        if how == "shed" {
            let _release = full(&one).await;
            // What a handler makes of it is not what the client is told.
            assert!(one.threads.crypto.run(|| ()).await.is_err());
        }
        match how {
            "500" | "shed" => axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            _ => axum::http::StatusCode::OK,
        }
    };
    let routes = axum::Router::new().route("/write", axum::routing::get(work));
    let ask = Request::get("/write").body(Body::empty()).unwrap();
    let response = stack.guard(routes).oneshot(ask).await.unwrap();
    let kept = stack.listener_keys.get("k").is_some();
    stack.stop().await;
    (response.status().as_u16(), kept)
}

/// A write made on a crypto thread is the request's: kept with it, and gone
/// with it when it failed, could not be stored, or was shed after it wrote.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_write_on_a_crypto_thread_is_the_requests() {
    assert_eq!(written_there(true, "200").await, (200, true));
    assert_eq!(written_there(true, "500").await, (500, false));
    assert_eq!(written_there(true, "refused").await, (503, false));
    assert_eq!(written_there(true, "shed").await, (503, false));
    // Before units.
    assert_eq!(written_there(false, "shed").await, (503, true));
}

/// THE CLIENT WENT AWAY while its work was on a crypto thread: that work
/// runs to its end, and what it writes then is nobody's to keep.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_dropped_during_its_work_leaves_nothing() {
    let (stack, _) = stack(true).await;
    let (begun, begins) = std::sync::mpsc::channel::<()>();
    let (release, held) = std::sync::mpsc::channel::<()>();
    let ends = Arc::new(std::sync::Mutex::new(Some((begun, held))));
    let one = stack.clone();
    let work = move || async move {
        one.listener_keys.set("before", json!({ "n": 1 }));
        let writer = one.clone();
        let (begun, held) = ends.lock().unwrap().take().unwrap();
        let write = move || {
            begun.send(()).unwrap();
            assert!(held.recv().is_err());
            writer.listener_keys.set("after", json!({ "n": 1 }));
        };
        one.threads.crypto.run(write).await.unwrap();
        axum::http::StatusCode::OK
    };
    let routes = axum::Router::new().route("/write", axum::routing::get(work));
    let ask = Request::get("/write").body(Body::empty()).unwrap();
    let asked = tokio::spawn(stack.guard(routes).oneshot(ask));
    tokio::task::spawn_blocking(move || begins.recv().unwrap())
        .await
        .unwrap();
    asked.abort();
    assert!(asked.await.unwrap_err().is_cancelled());
    drop(release);
    idle(&stack).await;
    for key in ["before", "after"] {
        assert!(stack.listener_keys.get(key).is_none(), "{key} was kept");
    }
    stack.stop().await;
}

// ---------------------------------------------------------------------------
// The directory's two writers over a copy.
// ---------------------------------------------------------------------------

const REALM: &str = "default";

fn person(stack: &Stack, name: &str) -> (String, sts_store::StoredEntry) {
    let base = stack.registry.base_dn_of(&stack.registry.default_realm());
    let dn = format!("uid={name},ou=users,{base}");
    let mut entry = sts_store::StoredEntry {
        dn: dn.clone(),
        ..Default::default()
    };
    for (k, v) in [("uid", name), ("entryuuid", name), ("cn", "before")] {
        entry.attributes.insert(k.into(), vec![v.into()]);
    }
    (dn.to_lowercase(), entry)
}

fn set(stack: &Stack, key: &str, name: &str, value: &str) {
    stack.directory.update_entry(REALM, key, &mut |held| {
        let mut e = held.unwrap().clone();
        e.attributes.insert(name.into(), vec![value.into()]);
        Some(Some(e))
    });
}

/// `write_back()` of an administrator's change, while another request
/// changed the same person.
#[tokio::test]
async fn a_change_made_while_an_admin_request_ran_is_kept() {
    let (stack, _) = stack(false).await;
    let (key, entry) = person(&stack, "dora");
    stack.directory.put(REALM, entry.clone());
    let dir = &stack.admin.dir;
    let turn = stack.admin.a_turn();
    let edit = |cn: &str| {
        let mut tree = dir.tree();
        let r = tree.realms().iter().position(|t| t.id == REALM).unwrap();
        let mut mine = tree.get(r, &key).unwrap().clone();
        mine.attributes.insert("cn".into(), vec![cn.into()]);
        let pairs: Vec<_> = mine.attributes.into_iter().collect();
        tree.put_entry(r, &entry.dn, &pairs, None, None).unwrap();
    };
    let held = |name: &str| {
        let e = stack.directory.entry_at(REALM, &key).unwrap();
        e.first(name).map(|v| v.to_string())
    };
    dir.reload();
    edit("mine");
    set(&stack, &key, "userpassword", "changed");
    dir.write_back();
    assert_eq!(held("cn").as_deref(), Some("mine"));
    assert_eq!(held("userpassword").as_deref(), Some("changed"));
    // The copy took the other's change in, so the next write keeps it too,
    // and one that takes it out does.
    edit("again");
    dir.write_back();
    assert_eq!(held("cn").as_deref(), Some("again"));
    assert_eq!(held("userpassword").as_deref(), Some("changed"));
    // Deleted meanwhile, the person is not brought back.
    edit("late");
    stack.directory.apply_entry(REALM, &key, None);
    dir.write_back();
    assert!(stack.directory.entry_at(REALM, &key).is_none());
    dir.reload();
    assert!(dir
        .tree()
        .realms()
        .iter()
        .all(|t| !t.entries.contains_key(&key)));
    drop(turn);
    stack.stop().await;
}

/// The registers' directory shows what a request wrote before the request is
/// committed, so the next request waits for the end of the one before it,
/// and finds nothing of one that failed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_next_admin_request_sees_nothing_of_one_that_failed() {
    let (stack, store) = stack(true).await;
    let (key, entry) = person(&stack, "dora");
    stack.directory.put(REALM, entry.clone());
    let one = stack.clone();
    let (at, dn) = (key.clone(), entry.dn.clone());
    let edit = move |axum::extract::Path((cn, status)): axum::extract::Path<
        (String, u16),
    >| async move {
        let mut tree = one.admin.dir.tree();
        let r = tree.realms().iter().position(|t| t.id == REALM).unwrap();
        let mut mine = tree.get(r, &at).unwrap().clone();
        let was = mine.first("cn").unwrap().to_string();
        mine.attributes.insert("cn".into(), vec![cn]);
        let pairs: Vec<_> = mine.attributes.into_iter().collect();
        tree.put_entry(r, &dn, &pairs, None, None).unwrap();
        (axum::http::StatusCode::from_u16(status).unwrap(), was)
    };
    let routes = axum::Router::new()
        .route("/edit/{cn}/{status}", axum::routing::get(edit));
    let router = stack.guard(stack.admin.one_at_a_time(routes));
    let ask = |path: &str| {
        let ask = Request::get(path).body(Body::empty()).unwrap();
        let router = router.clone();
        async move {
            let r = router.oneshot(ask).await.unwrap();
            (r.status().as_u16(), text_of(r).await)
        }
    };
    let ok = |was: &str| (200, was.to_string());
    assert_eq!(ask("/edit/one/200").await, ok("before"));
    assert_eq!(ask("/edit/two/500").await.0, 500);
    assert_eq!(ask("/edit/three/200").await, ok("one"));
    store.fails.store(true, Ordering::SeqCst);
    assert_eq!(ask("/edit/four/200").await.0, 503);
    store.fails.store(false, Ordering::SeqCst);
    assert_eq!(ask("/edit/five/200").await, ok("three"));
    let held = stack.directory.entry_at(REALM, &key).unwrap();
    assert_eq!(held.first("cn").unwrap(), "five");
    // Many at once: each reads what the one before it committed.
    let asked = (0..20).map(|i| {
        let status = if i % 3 == 0 { 500 } else { 200 };
        let one = ask(&format!("/edit/n{i}/{status}"));
        tokio::spawn(async move { (i, one.await) })
    });
    let mut read = Vec::new();
    for one in asked.collect::<Vec<_>>() {
        let (i, (status, was)) = one.await.unwrap();
        assert_eq!(status, if i % 3 == 0 { 500 } else { 200 });
        if status == 200 {
            read.push(was);
        }
    }
    read.sort();
    read.dedup();
    assert_eq!(read.len(), 13, "one was written over unread: {read:?}");
    stack.stop().await;
}

/// THE INDEX OF PEOPLE IS EVERY REQUEST'S, and so holds nothing of a unit
/// that is not committed; the unit itself finds what it wrote and not what
/// it removed.
#[tokio::test]
async fn the_index_of_people_holds_only_what_is_committed() {
    let (stack, _) = stack(true).await;
    let (old, entry) = person(&stack, "olga");
    stack.directory.put(REALM, entry);
    let people = LiveIndex::new(stack.directory.clone()).count(REALM);
    for kept in [false, true] {
        // First asked inside the operation, which is when it reads the
        // directory.
        let index = LiveIndex::new(stack.directory.clone());
        let found =
            |name: &str| !index.holding(REALM, Field::Name, name).is_empty();
        let (_, entry) = person(&stack, "nina");
        let act = async {
            stack.directory.put(REALM, entry);
            stack.directory.apply_entry(REALM, &old, None);
            assert!(found("nina") && !found("olga"), "the unit's own writes");
            assert_eq!(index.count(REALM), people);
            // Another request, meanwhile.
            let theirs = std::thread::scope(|s| {
                let ask = || (found("nina"), found("olga"), index.count(REALM));
                s.spawn(ask).join().unwrap()
            });
            assert_eq!(theirs, (false, true, people), "shown to others");
        };
        stack.units.run("act", act, |_| kept).await;
        assert_eq!((found("nina"), found("olga")), (kept, !kept));
        assert_eq!(index.count(REALM), people);
    }
    stack.stop().await;
}

/// A refill in the middle of an operation shows what the operation has
/// written into the live directory (a realm made in it is seeded through the
/// copy), and the next refill takes it out where it was rolled back.
#[tokio::test]
async fn a_refilled_copy_shows_the_operations_own_writes_and_no_others() {
    let (stack, _) = stack(true).await;
    let dir = &stack.admin.dir;
    let (key, entry) = person(&stack, "nina");
    let shown = || {
        let tree = dir.tree();
        let r = tree.realms().iter().position(|t| t.id == REALM).unwrap();
        tree.get(r, &key).is_some()
    };
    dir.reload();
    for kept in [false, true] {
        let act = async {
            stack.directory.put(REALM, entry.clone());
            dir.reload();
            assert!(shown(), "the operation's own write");
        };
        stack.units.run("act", act, |_| kept).await;
        dir.reload();
        assert_eq!(shown(), kept);
    }
    stack.stop().await;
}

/// First sign-ins of one person at once: one entry, and every one of them is
/// told of that entry, whose identifier is the subject of its tokens.
#[tokio::test]
async fn first_sign_ins_at_once_make_one_person() {
    let (stack, _) = stack(false).await;
    let funnel = Arc::new(crate::identity_funnel::IdentityFunnel {
        live: stack.directory.clone(),
        index: sts_directory::LiveIndex::new(stack.directory.clone()),
        persistence: stack.persistence.clone(),
        registry: stack.registry.clone(),
        settings: stack.settings.clone(),
        mode: stack.mode.clone(),
        selected: crate::family_oid4vc::SelectedClaims::new(
            &stack.lifecycle,
            &sts_core::realm_store::StoreHandles::new(),
        ),
        review: stack.review.clone(),
        inner: None,
    });
    for round in 0..40 {
        let name = format!("newcomer{round}");
        let gate = Arc::new(Barrier::new(4));
        let told: Vec<String> = std::thread::scope(|s| {
            let asked: Vec<_> = (0..4)
                .map(|i| {
                    let (funnel, gate) = (funnel.clone(), gate.clone());
                    // A write starts a flush, as on any thread of the
                    // runtime's.
                    let runtime = tokio::runtime::Handle::current();
                    let record = json!({ "presented": name,
                        "event": "authentication",
                        "protocol": format!("protocol {i}") });
                    s.spawn(move || {
                        let _entered = runtime.enter();
                        gate.wait();
                        let e = funnel.observe(&record).unwrap();
                        e.first("entryuuid").unwrap().to_string()
                    })
                })
                .collect();
            asked.into_iter().map(|t| t.join().unwrap()).collect()
        });
        let (key, _) = person(&stack, &name);
        let held = stack.directory.entry_at(REALM, &key).unwrap();
        let uuid = held.first("entryuuid").unwrap().to_string();
        assert!(told.iter().all(|t| *t == uuid), "{round}: {told:?} {uuid}");
        // What each of them noted is there.
        let notes = held.values("description").join("|");
        for i in 0..4 {
            assert!(notes.contains(&format!("protocol {i}")), "{notes}");
        }
    }
    stack.stop().await;
}

// ---------------------------------------------------------------------------
// A job.
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_session_sweep_ends_what_is_over_in_every_realm() {
    let (stack, store) = stack(true).await;
    stack
        .lifecycle
        .create("acme", "", "", "", &serde_json::Map::new(), false)
        .unwrap();
    let handles = stack.handles.handles();
    let rows = handles.iter().find(|h| h.handle == "authn.sessions");
    let rows = &rows.unwrap().access;
    let now = sts_core::time::now_ms_f64();
    for realm in [REALM, "acme"] {
        for (id, expires) in [("over", 1.0), ("live", now + 3_600_000.0)] {
            let row = json!({ "id": id, "startedAt": now, "expires": expires,
                              "updatedAt": now });
            rows.write(realm, id, Some(row)).unwrap();
        }
    }
    let held = |id: &str| [REALM, "acme"].map(|r| rows.read(r, id).is_some());
    let sessions = &stack.signin.sessions;

    // The store is out: the sweep says so, and no session is ended.
    store.fails.store(true, Ordering::SeqCst);
    sessions
        .sweep_expired_sessions(&stack.units)
        .await
        .unwrap_err();
    assert_eq!(held("over"), [true, true]);

    store.fails.store(false, Ordering::SeqCst);
    let ended = sessions.sweep_expired_sessions(&stack.units).await;
    assert_eq!(ended, Ok(2));
    assert_eq!(held("over"), [false, false]);
    assert_eq!(held("live"), [true, true]);
    stack.stop().await;
}

// ---------------------------------------------------------------------------
// Every store and its declaration.
// ---------------------------------------------------------------------------

/// Two units over one key, the first ending first. Answers whether the
/// second was committed, and what is held then.
async fn two_units(
    units: &Arc<Units>,
    write: &(dyn Fn(Option<Json>) + Sync),
    first: Option<Json>,
    second: Option<Json>,
) -> bool {
    let (one, two) = (units.clone(), units.clone());
    let (staged, wait) = tokio::sync::oneshot::channel();
    let (tell, told) = tokio::sync::oneshot::channel();
    let later = async move {
        let work = async {
            write(second);
            staged.send(()).unwrap();
            told.await.unwrap();
        };
        two.run("second", work, |_| true).await
    };
    let earlier = async move {
        wait.await.unwrap();
        let ended = one.run("first", async { write(first) }, |_| true).await;
        assert!(matches!(ended, Ended::Committed(())), "{ended:?}");
        tell.send(()).unwrap();
    };
    let (ended, ()) = tokio::join!(later, earlier);
    matches!(ended, Ended::Committed(()))
}

/// What the declaration says becomes of the second one, and the row held:
/// `None` where it is refused.
fn settled(
    spec: &StoreSpec,
    first: Option<Json>,
    second: Option<Json>,
) -> Option<Option<Json>> {
    if spec.independent.is_some() {
        // Written at once: the second wrote first.
        return Some(first);
    }
    match (&first, &second, &spec.merge_row) {
        (Some(f), Some(s), Some(merge)) => return Some(Some(merge(s, f))),
        (None, Some(_), _) | (Some(_), None, _) if spec.tombstone => {
            return Some(None)
        }
        _ => {}
    }
    match spec.on_conflict {
        OnConflict::Checked => None,
        OnConflict::LaterStands(_) => Some(second),
    }
}

/// NO STORE IS SILENTLY LAST-WRITE-WINS (5.3, guard 4): every store the
/// runtime declares is written by two units at once, and what comes of it is
/// what its declaration says. A store this cannot write is a failure unless
/// it is an array or an object, which are one process's own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_declared_store_does_what_it_declares() {
    let (stack, _) = stack_without_jobs().await;
    let mut asked = 0;
    for h in stack.handles.handles() {
        if !matches!(h.shape, "map" | "shared-map") {
            assert!(
                h.spec.independent.is_some(),
                "{}: written whole, so it cannot be checked",
                h.handle
            );
            continue;
        }
        // Rows of this shape: a count, a record, or a list of names or pairs.
        let row = |n: i64| {
            let record = json!({ "n": n, "when": n, "updatedAt": n });
            let presented = json!({ "chain": [], "until": n });
            let text = json!(n.to_string());
            let pairs = json!([[text, "held"]]);
            let names = json!([text]);
            let kinds = [record, presented, json!(n), text, pairs, names];
            let typed = crate::family_oid4vc::example_row(&h.handle, n);
            typed.into_iter().chain(kinds).find(|v| {
                h.access.write(REALM, "probe", Some(v.clone())).is_ok()
            })
        };
        let (Some(zero), Some(one), Some(two)) = (row(0), row(1), row(2))
        else {
            panic!("{}: no row for it is known here", h.handle);
        };
        let cases = [
            (Some(one.clone()), Some(two.clone())),
            (None, Some(two)),
            (Some(one), None),
        ];
        for (i, (first, second)) in cases.into_iter().enumerate() {
            let key = format!("unit-{i}");
            h.access.write(REALM, &key, Some(zero.clone())).unwrap();
            let write = |v| {
                // Both hold the claim here: what is asked is the rows' rule.
                h.spec.spent_by.into_iter().for_each(sts_core::unit::won);
                h.access.write(REALM, &key, v).unwrap()
            };
            let kept =
                two_units(&stack.units, &write, first.clone(), second.clone())
                    .await;
            let held = h.access.read(REALM, &key);
            let want = settled(&h.spec, first.clone(), second);
            assert_eq!(kept, want.is_some(), "{} case {i}", h.handle);
            assert_eq!(held, want.unwrap_or(first), "{} case {i}", h.handle);
            asked += 1;
        }
    }
    assert!(asked > 60, "{asked}: the register of stores was read");
    stack.stop().await;
}

/// The service's own clean-up takes a row out while a request's operation
/// does too, or writes the mark another request writes: the request is not
/// refused for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_does_not_lose_to_who_means_the_same() {
    let (stack, _) = stack_without_jobs().await;
    let gone = |handle: &'static str| (handle, "one", None, None);
    let mark = |at: i64| Some(json!({ "mark": "m", "at": at }));
    for (name, key, first, second) in [
        gone("uma.rpts"),
        gone("report.waiting"),
        ("devices.androidRecheck", "registered", mark(1), mark(2)),
        ("devices.androidRecheck", "registered", mark(2), mark(1)),
    ] {
        let store = stack.handles.handle_for(name).unwrap();
        let row = json!({ "at": 0 });
        store.access.write(REALM, key, Some(row)).unwrap();
        let write = |v| store.access.write(REALM, key, v).unwrap();
        let later = if second.is_some() { mark(2) } else { None };
        let kept = two_units(&stack.units, &write, first, second).await;
        assert!(kept, "{name}");
        assert_eq!(store.access.read(REALM, key), later, "{name}");
    }
    stack.stop().await;
}

/// The same at a second node of the cluster, on PostgreSQL.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revocation_whose_request_failed_stands_at_another_node() {
    let Some(url) = sts_guards::databases::Database::Services.address() else {
        return;
    };
    let drawn = sts_crypto::random::random_bytes(8).unwrap();
    let drawn = sts_crypto::b64::encode(&drawn);
    let kek = std::env::temp_dir().join(format!("sts-nodes-kek-{drawn}"));
    // The same at every run: the store keeps what it sealed.
    std::fs::write(&kek, "00".repeat(32)).unwrap();
    let node = |name: &str| {
        let settings = json!({
            "persistence": { "mode": "postgres", "atomicUnits": true,
                             "databaseUrl": url,
                             "databaseTlsRejectUnauthorized": false },
            "authn": { "sessionSweepS": 3600 },
            "cluster": { "mode": "active-active", "nodeName": name },
            "keys": { "source": "persisted", "kekProvider": "file",
                      "kekFile": kek.to_str().unwrap() },
            "global": { "publicBaseUrl": "http://sts.example" },
        });
        async move {
            let settings = Settings::new(
                settings,
                crate::test_environment::dials_nobody(),
            );
            let stack = Stack::build(Arc::new(settings)).unwrap();
            stack.start().await.unwrap();
            Arc::new(stack)
        }
    };
    let (one, two) = (node("one").await, node("two").await);
    let key = format!("artifact-{drawn}");
    let (writer, revoked) = (one.clone(), key.clone());
    let routes = axum::Router::new().route(
        "/revoke",
        axum::routing::get(move || async move {
            writer.artifacts.revoke(&revoked, "a test");
            axum::http::StatusCode::INTERNAL_SERVER_ERROR
        }),
    );
    let ask = Request::get("/revoke").body(Body::empty()).unwrap();
    let r = one.guard(routes).oneshot(ask).await.unwrap();
    assert_eq!(r.status().as_u16(), 500);
    assert!(one.artifacts.revoked(&key).is_some(), "where it was made");
    // A request at the other node waits for what was committed before it.
    let (reader, asked) = (two.clone(), key.clone());
    let routes = axum::Router::new().route(
        "/ask",
        axum::routing::get(move || async move {
            match reader.artifacts.revoked(&asked) {
                Some(_) => axum::http::StatusCode::GONE,
                None => axum::http::StatusCode::OK,
            }
        }),
    );
    let ask = Request::get("/ask").body(Body::empty()).unwrap();
    let r = two.guard(routes).oneshot(ask).await.unwrap();
    assert_eq!(r.status().as_u16(), 410, "at the other node");
    one.stop().await;
    two.stop().await;
    std::fs::remove_file(kek).unwrap();
}
