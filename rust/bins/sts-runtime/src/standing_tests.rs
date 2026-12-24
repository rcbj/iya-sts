// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHO MAY ACT, while somebody takes it from them: a lock, a role or a
//! sign-out that is committed while an operation runs, at every kind of
//! door. The operation is held open at one of two moments:
//!
//! * **before it asks**, having written to the caller's own entry: the
//!   question is answered with what is committed, not with the operation's
//!   own version of the entry;
//! * **after it asked** and was let in: nothing of it is kept.
//!
//! Without units of work an operation has no end to be refused at, so the
//! second is as it is in Node: whoever was let in first has acted.

#![allow(clippy::unwrap_used)] // tests

use std::collections::HashMap;
use std::future::Future;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::Request;
use serde_json::{json, Map, Value as Json};
use sts_core::realm;
use sts_core::settings::Settings;
use sts_core::unit::Ended;
use sts_crypto::jws::{sign_jws, SignOptions};
use sts_directory::EntryExt;
use sts_guards::databases::Database;
use sts_store::persistence::LiveDirectory;
use sts_store::shadow::EntryLookup;
use sts_store::StoredEntry;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;
use tower::ServiceExt;

use crate::stack::Stack;

pub(crate) const REALM: &str = "default";
/// Reached over plain HTTP, as the other tests of whole services are: a store
/// they share keeps the addresses of the first one that is started on it.
pub(crate) const HOST: &str = "sts.example";
const DOORS: [&str; 4] = ["sign-in", "token", "act", "scim"];
const LOCK: &str = "pwdaccountlockedtime";
const AUTHORIZE: &str = "/oauth2/authorize?client_id=standing\
    &response_type=code&scope=openid\
    &redirect_uri=https%3A%2F%2Frp.example%2Fcb";

pub(crate) struct World {
    pub(crate) stack: Arc<Stack>,
    router: axum::Router,
    base: String,
}

#[derive(Debug)]
pub(crate) struct Answer {
    pub(crate) status: u16,
    pub(crate) body: Json,
    cookies: Vec<String>,
    location: String,
}

async fn world(atomic: bool) -> World {
    world_of(started(json!({ "mode": "memory", "atomicUnits": atomic })).await)
}

/// A service over a store of these `persistence` settings.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) async fn started(store: Json) -> Arc<Stack> {
    let mut set = json!({
        "persistence": store,
        "spiffe": { "enabled": false },
        "admin": { "openWhenEmpty": false },
        "oauth2": { "consentRequired": false },
        "global": { "publicBaseUrl": format!("http://{HOST}") } });
    if store["mode"] != "memory" {
        set["cluster"] = json!({
            "mode": "active-active",
            "nodeName": format!("standing-{}", std::process::id()) });
        set["keys"] = json!({ "source": "persisted", "kekProvider": "file",
                              "kekFile": store["kekFile"] });
        set["persistence"]
            .as_object_mut()
            .unwrap()
            .remove("kekFile");
    }
    let settings = Settings::new(set, HashMap::new());
    let stack = Arc::new(Stack::build(Arc::new(settings)).unwrap());
    stack.start().await.unwrap();
    stack
}

#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn world_of(stack: Arc<Stack>) -> World {
    let base = stack.registry.base_dn_of(&stack.registry.default_realm());
    let world = World {
        router: stack.router(),
        stack,
        base,
    };
    world.everybody();
    world
}

impl World {
    /// The people and the group, as they are at the start.
    fn everybody(&self) {
        let world = self;
        for name in ["ann", "bob"] {
            world.put(
                &format!("uid={name},ou=users"),
                &[
                    ("objectclass", "inetOrgPerson"),
                    ("uid", name),
                    ("cn", name),
                    ("sn", name),
                    ("entryuuid", &uuid_of(name)),
                ],
            );
        }
        let group = world.stack.settings.value_of("admin.writeGroup");
        world.put(
            &format!("cn={},ou=groups", group.as_str()),
            &[
                ("objectclass", "groupOfNames"),
                ("cn", group.as_str()),
                ("entryuuid", "of-the-group"),
                ("member", &format!("uid=ann,ou=users,{}", world.base)),
            ],
        );
    }
}

fn uuid_of(name: &str) -> String {
    let digit = if name == "ann" { "1" } else { "2" };
    format!("00000000-0000-4000-8000-00000000000{digit}")
}

impl World {
    /// An entry as somebody else commits it, outside every operation.
    fn put(&self, rdn: &str, attributes: &[(&str, &str)]) {
        let mut entry = StoredEntry {
            dn: format!("{rdn},{}", self.base),
            ..Default::default()
        };
        for (name, value) in attributes {
            let all = entry.attributes.entry(name.to_string()).or_default();
            all.push(value.to_string());
        }
        self.stack.directory.put(REALM, entry);
    }

    fn entry(&self, rdn: &str) -> StoredEntry {
        let key = format!("{rdn},{}", self.base).to_lowercase();
        self.stack.directory.entry_at(REALM, &key).unwrap()
    }

    /// Changes an entry as another request does: in a task that is no part
    /// of the operation that waits for it here.
    async fn change(&self, rdn: &str, f: fn(&mut StoredEntry)) {
        let (stack, key) = (self.stack.clone(), self.entry(rdn));
        let done = tokio::spawn(async move {
            let mut entry = stack
                .directory
                .entry_at(REALM, &key.dn.to_lowercase())
                .unwrap();
            f(&mut entry);
            stack.directory.put(REALM, entry);
        });
        done.await.unwrap();
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn send(&self, request: Request<Body>) -> Answer {
        let answer = self.router.clone().oneshot(request).await.unwrap();
        let status = answer.status().as_u16();
        let cookies = answer
            .headers()
            .get_all("set-cookie")
            .iter()
            .map(|v| v.to_str().unwrap().split(';').next().unwrap().into())
            .collect();
        let to = answer.headers().get("location");
        let to = to.map_or("", |v| v.to_str().unwrap()).to_string();
        let body = axum::body::to_bytes(answer.into_body(), 1 << 22).await;
        let body = body.unwrap();
        Answer {
            location: to,
            status,
            body: serde_json::from_slice(&body).unwrap_or_else(|_| {
                json!(String::from_utf8_lossy(&body).to_string())
            }),
            cookies,
        }
    }

    async fn look(&self, path: &str, jar: &mut Vec<String>) -> Answer {
        let ask = Request::get(path)
            .header("host", HOST)
            .header("cookie", jar.join("; "));
        let said = self.send(ask.body(Body::empty()).unwrap()).await;
        jar.extend(said.cookies.clone());
        said
    }

    /// A form of a screen, under the token the screen was given.
    async fn post(
        &self,
        path: &str,
        view: &Answer,
        form: &Json,
        jar: &[String],
    ) -> Answer {
        let ask = Request::post(path)
            .header("host", HOST)
            .header("origin", format!("http://{HOST}"))
            .header("content-type", "application/json")
            .header("content-length", form.to_string().len())
            .header("x-csrf-token", view.body["csrf"].as_str().unwrap())
            .header("cookie", jar.join("; "));
        self.send(ask.body(Body::from(form.to_string())).unwrap())
            .await
    }

    /// A sign-in at the screen: the screen's own record, then the password.
    /// An administrator is offered a second factor there, and declines it.
    async fn sign_in(&self, name: &str) -> Answer {
        let mut jar = Vec::new();
        let to = self.look(AUTHORIZE, &mut jar).await;
        let id = to.location.split("authn=").nth(1).unwrap();
        let id = id.split('&').next().unwrap();
        self.look(&format!("/authn/login?authn={id}"), &mut jar)
            .await;
        let at = format!("/authn-api/pending/{id}");
        let view = self.look(&at, &mut jar).await;
        let form = json!({ "username": name, "password": "any" });
        let said = self
            .post(&format!("{at}/password"), &view, &form, &jar)
            .await;
        if said.body["step"] != "enrol" {
            return said;
        }
        let at =
            format!("/authn-api/mfa/{}", said.body["id"].as_str().unwrap());
        let view = self.look(&at, &mut jar).await;
        self.post(&format!("{at}/skip"), &view, &json!({}), &jar)
            .await
    }

    /// A session and a code issued on it.
    async fn code(&self, name: &str) -> (String, String) {
        let said = self.sign_in(name).await;
        let named = |c: &String| c.starts_with("sts_session=");
        let session = said.cookies.iter().find(|c| named(c)).unwrap();
        let sid = session["sts_session=".len()..].split('.').next();
        let sid = sid.unwrap().to_string();
        let mut jar = vec![session.clone()];
        let to = self.look(AUTHORIZE, &mut jar).await;
        let code = to.location.split("code=").nth(1);
        let code = code.unwrap_or_else(|| panic!("no code: {to:?}"));
        (sid, code.split('&').next().unwrap().to_string())
    }

    async fn redeem(&self, code: &str) -> Answer {
        self.ask_token(&format!(
            "grant_type=authorization_code&client_id=standing&code={code}\
             &redirect_uri=https%3A%2F%2Frp.example%2Fcb"
        ))
        .await
    }

    /// The end of a session, whatever door it came through, in the mode that
    /// revokes what was issued on it.
    async fn sign_out(&self, sid: &str) {
        let (stack, sid) = (self.stack.clone(), sid.to_string());
        let work = async move {
            let one = stack.registry.default_realm();
            realm::run_sync(one, || {
                stack
                    .signin
                    .sessions
                    .drop_session(&sid, "a test", false, None, "user")
            })
        };
        self.stack
            .settings
            .restore_override("global.mode", json!("product"))
            .unwrap();
        work.await;
        self.stack
            .settings
            .restore_override("global.mode", json!("development"))
            .unwrap();
    }

    async fn token(&self, name: &str) -> Answer {
        let form = format!(
            "grant_type=password&client_id=standing&scope=openid&username=\
             {name}&password=any"
        );
        self.ask_token(&form).await
    }

    async fn ask_token(&self, form: &str) -> Answer {
        let kind = "application/x-www-form-urlencoded";
        let ask = Request::post("/oauth2/token")
            .header("host", HOST)
            .header("content-type", kind)
            .header("content-length", form.len());
        self.send(ask.body(Body::from(form.to_string())).unwrap())
            .await
    }

    /// The role the tests of a changed authorization give and take.
    fn give_role(&self, members: &[&str]) {
        let mut held = vec![
            ("objectclass", "top"),
            ("cn", "standing-clerk"),
            ("entryuuid", "of-the-role"),
        ];
        held.extend(members.iter().map(|one| ("rolememberuser", *one)));
        self.put("cn=standing-clerk,ou=roles", &held);
    }

    /// Takes the role from ann, and waits for the token of this id to end.
    async fn take_role(&self, jti: &str) {
        let set = |to: &str| {
            let key = "oauth2.revokeOnAuthorizationChange";
            self.stack.settings.restore_override(key, json!(to))
        };
        let rdn = "cn=standing-clerk,ou=roles";
        let base = self.stack.registry.default_realm();
        let base = self.stack.registry.base_dn_of(&base);
        let dn = format!("{rdn},{base}");
        let key = dn.to_lowercase();
        set("on").unwrap();
        // As a request writes it: `put()` is for what is only taken in, and
        // tells nobody.
        self.stack.directory.update_entry(REALM, &key, &mut |held| {
            let mut entry = held.unwrap().clone();
            let bob = vec!["bob".into()];
            entry.attributes.insert("rolememberuser".into(), bob);
            Some(Some(entry))
        });
        self.stack.persistence.directory_changed(Some(&dn));
        let told = async {
            while !self.is_revoked(jti) {
                tokio::task::yield_now().await;
            }
        };
        let told = tokio::time::timeout(Duration::from_secs(10), told).await;
        set("off").unwrap();
        assert!(told.is_ok(), "the token outlives the role");
    }

    fn is_revoked(&self, jti: &str) -> bool {
        let one = self.stack.registry.default_realm();
        realm::run_sync(one, || {
            self.stack.oauth.tokens.register.is_revoked(jti)
        })
    }

    /// Whether the access token of an answer is there and not revoked.
    fn token_lives(&self, said: &Answer) -> bool {
        let jti = jti_of(said);
        let one = self.stack.registry.default_realm();
        self.has_token(said)
            && !realm::run_sync(one, || {
                self.stack.oauth.tokens.register.is_revoked(&jti)
            })
    }

    /// An access token for the management API, as the realm signs one.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn admin_token(&self, name: &str) -> String {
        let keys = self.stack.persistence.key_sets().unwrap();
        let set = keys.open_or_make(REALM).await.unwrap();
        let (key, kid) = set.signer_for("ES256", "Ed25519").unwrap();
        let mut header = Map::new();
        header.insert("typ".into(), json!("at+jwt"));
        let options = SignOptions {
            algorithm: Some("ES256".into()),
            header,
            keyid: Some(kid),
            ..Default::default()
        };
        let now = chrono::Utc::now().timestamp();
        let claims = json!({
            "iss": format!("http://{HOST}"),
            "aud": format!("http://{HOST}/admin-api"),
            "sub": format!("urn:uuid:{}", uuid_of(name)),
            "username": name, "client_id": "sts-api-client",
            "jti": format!("of-{name}"), "iat": now, "exp": now + 600,
            "scope": "admin:read admin:write admin:security",
        });
        sign_jws(claims.as_object().unwrap(), &key, &options).unwrap()
    }

    /// An act of the management API: somebody's account is locked.
    async fn act(&self, token: &str, whose: &str) -> Answer {
        let body = json!({ "user": whose }).to_string();
        let ask = Request::post("/admin-api/users/disable")
            .header("host", HOST)
            .header("content-type", "application/json")
            .header("content-length", body.len())
            .header("authorization", format!("Bearer {token}"));
        self.send(ask.body(Body::from(body)).unwrap()).await
    }

    /// The same act over SCIM, by HTTP Basic, which signs the caller in and
    /// so writes to the caller's entry itself.
    async fn scim(&self, name: &str) -> Answer {
        let body = json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [
                { "op": "replace", "path": "active", "value": false }
            ],
        });
        let body = body.to_string();
        let who = sts_crypto::b64::encode(format!("{name}:any").as_bytes());
        let ask = Request::patch(format!("/scim/v2/Users/{}", uuid_of("bob")))
            .header("host", HOST)
            .header("content-type", "application/scim+json")
            .header("content-length", body.len())
            .header("authorization", format!("Basic {who}"));
        self.send(ask.body(Body::from(body)).unwrap()).await
    }

    async fn through(&self, door: &str, bearer: &str) -> Answer {
        match door {
            "sign-in" => self.sign_in("ann").await,
            "token" => self.token("ann").await,
            "act" => self.act(bearer, "bob").await,
            _ => self.scim("ann").await,
        }
    }

    /// Whether what the caller did at a door is there.
    fn is_kept(&self, door: &str, said: &Answer) -> bool {
        match door {
            "sign-in" => self.has_session(said),
            "token" => self.has_token(said),
            _ => locked(self, "bob"),
        }
    }

    /// Whether the access token of an answer is on the register.
    fn has_token(&self, said: &Answer) -> bool {
        let jti = jti_of(said);
        self.stack.oauth.tokens.register.get(REALM, &jti).is_some()
    }

    /// Whether the session a sign-in answered with is there.
    fn has_session(&self, said: &Answer) -> bool {
        let named =
            |c: &String| c.strip_prefix("sts_session=").map(str::to_string);
        let cookie = said.cookies.iter().find_map(named);
        let cookie = cookie.unwrap_or_else(|| panic!("no session: {said:?}"));
        let sid = cookie.split('.').next().unwrap();
        let one = self.stack.registry.default_realm();
        realm::run_sync(one, || {
            self.stack.signin.sessions.session_by_id(sid).is_some()
        })
    }

    /// `first`, then somebody else's change, then `second`, in one unit of
    /// work: whether it was kept, and what each answered.
    async fn one<A, B>(
        &self,
        first: impl Future<Output = A>,
        rdn: &str,
        change: fn(&mut StoredEntry),
        second: impl Future<Output = B>,
    ) -> (bool, A, B) {
        self.around(first, self.change(rdn, change), second).await
    }

    /// The same, of whatever somebody else does in between.
    async fn around<A, B>(
        &self,
        first: impl Future<Output = A>,
        between: impl Future<Output = ()>,
        second: impl Future<Output = B>,
    ) -> (bool, A, B) {
        let work = async {
            let a = first.await;
            between.await;
            (a, second.await)
        };
        match self.stack.units.run("one", work, |_| true).await {
            Ended::Committed((a, b)) | Ended::RolledBack((a, b)) => {
                (true, a, b)
            }
            Ended::Refused((a, b), refusal) => {
                assert!(refusal.conflict.is_some(), "{refusal}");
                (false, a, b)
            }
        }
    }
}

fn jti_of(said: &Answer) -> String {
    let token = said.body["access_token"].as_str().unwrap();
    let part = token.split('.').nth(1).unwrap();
    let part = sts_crypto::b64::decode_as_node(part);
    let claims: Json = serde_json::from_slice(&part).unwrap();
    claims["jti"].as_str().unwrap().to_string()
}

fn lock(entry: &mut StoredEntry) {
    let since = vec!["000001010000Z".to_string()];
    entry.attributes.insert(LOCK.into(), since);
}

/// A change that stops nobody.
fn no_lock(entry: &mut StoredEntry) {
    entry.attributes.insert("title".into(), vec!["Dr".into()]);
}

fn no_role(entry: &mut StoredEntry) {
    entry.attributes.shift_remove("member");
}

fn locked(world: &World, name: &str) -> bool {
    let entry = world.entry(&format!("uid={name},ou=users"));
    entry.first(LOCK).is_some()
}

/// THE OPERATION HAS WRITTEN TO THE CALLER'S OWN ENTRY and asks again after
/// somebody else has locked them, at each door. Its own version of the entry
/// had no lock in it, and every door let the caller in.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lock_is_seen_over_what_the_operation_wrote_itself() {
    for atomic in [false, true] {
        for (door, stops) in
            DOORS.iter().flat_map(|d| [(*d, true), (*d, false)])
        {
            let w = world(atomic).await;
            let bearer = w.admin_token("ann").await;
            let own = async {
                let mut mine = w.entry("uid=ann,ou=users");
                let when = vec!["20260101000000Z".to_string()];
                mine.attributes.insert("authntimestamp".into(), when);
                w.stack.directory.put(REALM, mine);
            };
            let asked = w.through(door, &bearer);
            let change = if stops { lock } else { no_lock };
            let (_, (), said) =
                w.one(own, "uid=ann,ou=users", change, asked).await;
            if !stops {
                assert_eq!(
                    said.status, 200,
                    "units {atomic}, {door}: {said:?}"
                );
                w.stack.stop().await;
                continue;
            }
            assert!(
                (400..500).contains(&said.status),
                "units {atomic}, {door}: {said:?}"
            );
            assert!(locked(&w, "ann"), "{door}: the lock was written over");
            assert!(!locked(&w, "bob"), "{door}: a locked account acted");
            w.stack.stop().await;
        }
    }
}

/// THE OPERATION WAS LET IN, and the caller is locked before it commits:
/// with units on nothing of it is kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nothing_is_kept_of_who_was_locked_before_the_end() {
    for atomic in [false, true] {
        for door in DOORS {
            let w = world(atomic).await;
            let bearer = w.admin_token("ann").await;
            let asked = w.through(door, &bearer);
            let nothing = async {};
            let (kept, said, ()) =
                w.one(asked, "uid=ann,ou=users", lock, nothing).await;
            assert_eq!(said.status, 200, "units {atomic}, {door}: {said:?}");
            assert_eq!(kept, !atomic, "units {atomic}, {door}");
            assert!(locked(&w, "ann"));
            assert_eq!(w.is_kept(door, &said), !atomic, "{door}");
            w.stack.stop().await;
        }
    }
}

/// The same of a role taken from an administrator between the question and
/// the end.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nothing_is_kept_of_who_lost_the_role_before_the_end() {
    for atomic in [false, true] {
        let w = world(atomic).await;
        let bearer = w.admin_token("ann").await;
        let group = w.stack.settings.value_of("admin.writeGroup");
        let group = format!("cn={},ou=groups", group.as_str());
        let (kept, said, ()) = w
            .one(w.act(&bearer, "bob"), &group, no_role, async {})
            .await;
        assert_eq!(said.status, 200, "units {atomic}: {said:?}");
        assert_eq!(kept, !atomic);
        // It was the role that let the caller in.
        let said = w.act(&bearer, "bob").await;
        assert_eq!(said.status, 403, "units {atomic}: {said:?}");
        assert_eq!(locked(&w, "bob"), !atomic);
        w.stack.stop().await;
    }
}

/// An administrator may lock their own account, and an operation that
/// changes what does not stop the caller is kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_operation_is_not_refused_over_anything_else() {
    let w = world(true).await;
    let bearer = w.admin_token("ann").await;
    let (kept, said, ()) = w
        .one(w.act(&bearer, "bob"), "uid=ann,ou=users", no_lock, async {})
        .await;
    assert_eq!((kept, said.status), (true, 200));
    assert!(locked(&w, "bob"));
    let ann = w.entry("uid=ann,ou=users");
    assert_eq!(ann.first("title"), Some("Dr"));
    let own = w.act(&bearer, "ann");
    let (kept, said, ()) =
        w.one(own, "uid=bob,ou=users", no_lock, async {}).await;
    assert_eq!((kept, said.status), (true, 200), "{said:?}");
    assert!(locked(&w, "ann"));
    w.stack.stop().await;
}

// ---------------------------------------------------------------------------
// Two processes.
// ---------------------------------------------------------------------------

const CHILD: &str = "STANDING_STORE";

#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn store(database: Database, kek: &str) -> Option<Json> {
    let mode = if database == Database::ServicesMariadb {
        "mariadb"
    } else {
        "postgres"
    };
    Some(json!({ "mode": mode, "databaseUrl": database.address()?,
                 "databaseTlsRejectUnauthorized": false,
                 // Nothing of the other node's arrives by itself in time.
                 "pollInterval": 3_600_000,
                 "atomicUnits": true, "kekFile": kek }))
}

/// THE OTHER NODE, run as its own process by the tests below: it locks ann
/// each time it is told to, and says when that is committed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_other_node() {
    let Ok(store) = std::env::var(CHILD) else {
        return;
    };
    let stack = started(serde_json::from_str(&store).unwrap()).await;
    println!("\nREADY");
    let (tell, mut told) = tokio::sync::mpsc::unbounded_channel();
    std::thread::spawn(move || {
        for line in std::io::stdin().lines() {
            tell.send(line.unwrap()).unwrap();
        }
    });
    while let Some(line) = told.recv().await {
        let there = &stack.persistence;
        there.pull_changes().await.unwrap();
        let (what, key) = line.split_once(' ').unwrap();
        if what != "lock" {
            let w = World {
                router: stack.router(),
                stack: stack.clone(),
                base: String::new(),
            };
            if what == "sign-out" {
                w.sign_out(key).await;
            } else if what == "take-role" {
                w.take_role(key).await;
            } else {
                let said = w.redeem(key).await;
                assert_eq!(said.status, 200, "{said:?}");
            }
            there.flush().await.unwrap();
            println!("\nDONE");
            continue;
        }
        let mut entry = stack.directory.entry_at(REALM, key).unwrap();
        lock(&mut entry);
        let dn = entry.dn.clone();
        stack.directory.put(REALM, entry);
        there.directory_changed(Some(&dn));
        there.flush().await.unwrap();
        println!("\nLOCKED");
    }
}

struct Other {
    child: tokio::process::Child,
    lines: tokio::io::Lines<BufReader<tokio::process::ChildStdout>>,
}

impl Other {
    async fn start(store: &Json) -> Other {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "standing_tests::the_other_node", "--nocapture"])
            .env(CHILD, store.to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let mut other = Other { child, lines };
        other.says("READY").await;
        other
    }

    async fn says(&mut self, what: &str) {
        let wait = async {
            while self.lines.next_line().await.unwrap().unwrap() != what {}
        };
        let done = tokio::time::timeout(Duration::from_secs(60), wait).await;
        done.unwrap_or_else(|_| panic!("the other node never said {what}"));
    }

    async fn locks(&mut self, key: &str) {
        let to = self.child.stdin.as_mut().unwrap();
        to.write_all(format!("lock {key}\n").as_bytes())
            .await
            .unwrap();
        self.says("LOCKED").await;
    }

    /// `sign-out <session>`, `redeem <code>` or `take-role <jti>`.
    async fn does(&mut self, what: &str, key: &str) {
        let to = self.child.stdin.as_mut().unwrap();
        to.write_all(format!("{what} {key}\n").as_bytes())
            .await
            .unwrap();
        self.says("DONE").await;
    }
}

/// Who administers the default realm of a store the tests share is one
/// group's members, so the tests that write them go one at a time.
pub(crate) static ADMINISTRATORS: tokio::sync::Mutex<()> =
    tokio::sync::Mutex::const_new(());

/// ANOTHER NODE COMMITS THE LOCK, before the caller asks at the door and
/// after, over one database: nothing of the caller's is kept. The change log
/// brings nothing here by itself, so it is the end that reads it.
async fn another_node_locks_the_caller(database: Database) {
    let kek = std::env::temp_dir().join(format!(
        "sts-standing-kek-{database:?}-{}",
        std::process::id()
    ));
    // The same at every run: the store keeps what it sealed.
    std::fs::write(&kek, "00".repeat(32)).unwrap();
    let Some(store) = store(database, kek.to_str().unwrap()) else {
        return;
    };
    let _alone = ADMINISTRATORS.lock().await;
    let w = world_of(started(store.clone()).await);
    let mut other = Other::start(&store).await;
    let key = format!("uid=ann,ou=users,{}", w.base).to_lowercase();
    let there = &w.stack.persistence;
    for before in [false, true] {
        for door in DOORS {
            there.pull_changes().await.unwrap();
            w.everybody();
            there.directory_changed(None);
            there.flush().await.unwrap();
            let bearer = w.admin_token("ann").await;
            assert!(!locked(&w, "ann") && !locked(&w, "bob"));
            let asked = w.through(door, &bearer);
            let locks = other.locks(&key);
            let (kept, said) = if before {
                let (kept, (), said) = w.around(async {}, locks, asked).await;
                (kept, said)
            } else {
                let (kept, said, ()) = w.around(asked, locks, async {}).await;
                (kept, said)
            };
            let what = format!("{database:?}, {door}, first {before}");
            if before {
                // The request's own read of the log brought the lock.
                let refused = (400..500).contains(&said.status);
                assert!(refused, "{what}: {said:?}");
            } else {
                assert_eq!(said.status, 200, "{what}: let in: {said:?}");
                assert!(!w.is_kept(door, &said), "{what}");
                assert!(!kept, "{what}");
            }
            assert!(locked(&w, "ann"), "{what}: the lock is here now");
            let again = w.through(door, &bearer).await;
            assert!((400..500).contains(&again.status), "{what}: {again:?}");
        }
    }
    w.stack.stop().await;
    std::fs::remove_file(kek).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn another_node_locks_the_caller_postgres() {
    another_node_locks_the_caller(Database::Services).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn another_node_locks_the_caller_mariadb() {
    another_node_locks_the_caller(Database::ServicesMariadb).await;
}

// ---------------------------------------------------------------------------
// A sign-out and the redemption of a code of the same session.
// ---------------------------------------------------------------------------

/// Signed out already: the code buys nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_code_ends_with_its_session() {
    for atomic in [true, false] {
        let w = world(atomic).await;
        let (sid, code) = w.code("ann").await;
        w.sign_out(&sid).await;
        let said = w.redeem(&code).await;
        assert_eq!(said.status, 400, "units {atomic}: {said:?}");
        assert_eq!(said.body["error"], "invalid_grant");
        // Of a session that stands, it buys a token that ends with it.
        let (sid, code) = w.code("ann").await;
        let said = w.redeem(&code).await;
        assert_eq!(said.status, 200, "units {atomic}: {said:?}");
        assert!(w.token_lives(&said));
        w.sign_out(&sid).await;
        assert!(!w.token_lives(&said), "units {atomic}");
        w.stack.stop().await;
    }
}

/// NO TOKEN OUTLIVES THE SIGN-OUT, whichever of two nodes is first: a
/// redemption that began before the other node's sign-out keeps nothing, and
/// a sign-out that began before the other node's redemption succeeds and
/// revokes what that bought.
async fn a_sign_out_and_a_redemption_on_two_nodes(database: Database) {
    let kek =
        std::env::temp_dir().join(format!("sts-sign-out-kek-{database:?}"));
    std::fs::write(&kek, "00".repeat(32)).unwrap();
    let Some(store) = store(database, kek.to_str().unwrap()) else {
        return;
    };
    let _alone = ADMINISTRATORS.lock().await;
    let w = world_of(started(store.clone()).await);
    let mut other = Other::start(&store).await;
    let there = &w.stack.persistence;
    there.pull_changes().await.unwrap();
    w.everybody();
    there.directory_changed(None);
    there.flush().await.unwrap();

    let (sid, code) = w.code("ann").await;
    there.flush().await.unwrap();
    let ends = other.does("sign-out", &sid);
    let (kept, said, ()) = w.around(w.redeem(&code), ends, async {}).await;
    assert_eq!(said.status, 200, "{database:?}: {said:?}");
    assert!(!kept, "{database:?}: the session ended meanwhile");
    assert!(!w.has_token(&said), "{database:?}");
    let again = w.redeem(&code).await;
    assert_eq!(again.status, 400, "{database:?}: {again:?}");

    let (sid, code) = w.code("ann").await;
    there.flush().await.unwrap();
    let buys = other.does("redeem", &code);
    let (kept, (), ()) = w.around(w.sign_out(&sid), buys, async {}).await;
    assert!(kept, "{database:?}: a sign-out is not refused");
    there.flush().await.unwrap();
    there.pull_changes().await.unwrap();
    let all = w.stack.oauth.tokens.register.records_in(REALM);
    let bought: Vec<&Json> = all
        .iter()
        .filter(|r| r["sessionId"] == json!(sid) && r["typ"] == "Bearer")
        .collect();
    assert_eq!(bought.len(), 1, "{database:?}: the other node's is here");
    let jti = bought[0]["jti"].as_str().unwrap();
    let one = w.stack.registry.default_realm();
    let revoked =
        realm::run_sync(one, || w.stack.oauth.tokens.register.is_revoked(jti));
    assert!(revoked, "{database:?}: and ended with the session");
    let again = w.redeem(&code).await;
    assert_eq!(again.status, 400, "{database:?}: {again:?}");
    w.stack.stop().await;
    std::fs::remove_file(kek).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sign_out_and_a_redemption_postgres() {
    a_sign_out_and_a_redemption_on_two_nodes(Database::Services).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sign_out_and_a_redemption_mariadb() {
    a_sign_out_and_a_redemption_on_two_nodes(Database::ServicesMariadb).await;
}

// ---------------------------------------------------------------------------
// An authorization taken away at one node, and a token of the other.
// ---------------------------------------------------------------------------

/// A ROLE TAKEN FROM SOMEBODY ENDS THE TOKENS THAT CARRY IT, at the node that
/// takes it and at the one that issued them, and leaves the tokens of whoever
/// still holds it.
async fn a_role_taken_at_another_node(database: Database) {
    let kek =
        std::env::temp_dir().join(format!("sts-take-role-kek-{database:?}"));
    std::fs::write(&kek, "00".repeat(32)).unwrap();
    let Some(store) = store(database, kek.to_str().unwrap()) else {
        return;
    };
    let _alone = ADMINISTRATORS.lock().await;
    let w = world_of(started(store.clone()).await);
    let mut other = Other::start(&store).await;
    let there = &w.stack.persistence;
    there.pull_changes().await.unwrap();
    w.everybody();
    w.give_role(&["ann", "bob"]);
    there.directory_changed(None);
    there.flush().await.unwrap();
    let (anns, bobs) = (w.token("ann").await, w.token("bob").await);
    assert!(w.token_lives(&anns) && w.token_lives(&bobs), "{anns:?}");
    let record = w.stack.oauth.tokens.register.get(REALM, &jti_of(&anns));
    let record = record.unwrap();
    let roles = record["roles"].as_array().unwrap();
    assert!(roles.contains(&json!("standing-clerk")), "{record}");
    there.flush().await.unwrap();
    other.does("take-role", &jti_of(&anns)).await;
    there.pull_changes().await.unwrap();
    assert!(
        !w.token_lives(&anns),
        "{database:?}: the other node ended it"
    );
    assert!(
        w.token_lives(&bobs),
        "{database:?}: bob still holds the role"
    );
    w.stack.stop().await;
    std::fs::remove_file(kek).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_role_taken_at_another_node_postgres() {
    a_role_taken_at_another_node(Database::Services).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_role_taken_at_another_node_mariadb() {
    a_role_taken_at_another_node(Database::ServicesMariadb).await;
}

/// A value the store can never hold, in an answer whose write the scheduled
/// flush took first: the gate does not say "written". Node refuses the
/// request that wrote it (`writeScope.lostFor()`).
async fn a_loss_is_told(database: Database) {
    let kek = std::env::temp_dir().join(format!(
        "sts-standing-kek-{}",
        sts_crypto::random::random_uuid().unwrap()
    ));
    let Some(mut store) = store(database, kek.to_str().unwrap()) else {
        return;
    };
    // The same at every run: the store keeps what it sealed.
    std::fs::write(&kek, "00".repeat(32)).unwrap();
    store["atomicUnits"] = json!(false);
    let stack = started(store).await;
    // PostgreSQL's text holds no NUL, and MariaDB's key not so much.
    let dn = format!("uid=a\0{}", "x".repeat(400));
    let gate = stack.gate.clone();
    let before = gate.mark();
    let entry = StoredEntry {
        dn: dn.clone(),
        ..StoredEntry::default()
    };
    stack.directory.put("default", entry);
    stack.persistence.directory_changed(Some(&dn));
    // Refused here, or where the scheduled flush was first already.
    let flushed = stack.persistence.flush().await;
    let told = gate.hold(before).await;
    assert!(told.is_err(), "{database:?}: {told:?}, {flushed:?}");
    // A request that began since lost nothing.
    let before = gate.mark();
    stack.listener_keys.set("standing", json!({ "n": 1 }));
    gate.hold(before).await.unwrap();
    stack.persistence.stop().await.unwrap();
    std::fs::remove_file(kek).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_value_the_store_cannot_hold_is_not_told_as_written() {
    a_loss_is_told(Database::Services).await;
    a_loss_is_told(Database::ServicesMariadb).await;
}
