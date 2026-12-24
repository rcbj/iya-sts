// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! SPIFFE over a built stack: its routes, and the service `grpc_tests` drives
//! too.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::Request;
use serde_json::{json, Map, Value as Json};
use sts_core::settings::Settings;
use sts_core::unit::{Committer, Ended, InMemory, Later, Refusal, Work};
use tower::ServiceExt;

use crate::stack::Stack;

/// A started service in memory, with these settings beside.
async fn started(own: Json) -> Stack {
    started_with(false, own).await
}

/// The same, with units of work on or as they are shipped.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) async fn started_with(units: bool, own: Json) -> Stack {
    let mut operator = json!({ "persistence": { "mode": "memory" } });
    if units {
        operator["persistence"]["atomicUnits"] = json!(true);
    }
    operator["spiffe"] = own;
    let settings = Arc::new(Settings::new(
        operator,
        crate::test_environment::dials_nobody(),
    ));
    let stack = Stack::build(settings).unwrap();
    stack.start().await.unwrap();
    stack
}

/// What a store takes to commit, in which the next call may begin.
async fn a_moment() {
    tokio::time::sleep(Duration::from_millis(5)).await;
}

/// A store in memory that can be made to fail, or to take its time.
#[derive(Default)]
pub(super) struct Store {
    inner: InMemory,
    pub(super) fails: AtomicBool,
    pub(super) slow: AtomicBool,
}

impl Store {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn under(stack: &Stack) -> Arc<Store> {
        let store = Arc::new(Store::default());
        stack.units.commit_through(store.clone());
        store
    }
}

impl Committer for Store {
    fn commit(&self, work: Work) -> Later<Result<(), Refusal>> {
        if self.fails.load(Ordering::SeqCst) {
            let why = "the test took the store away";
            return Box::pin(async move { Err(Refusal::not_stored(why)) });
        }
        let slow = self.slow.load(Ordering::SeqCst);
        let stored = self.inner.commit(work);
        Box::pin(async move {
            if slow {
                a_moment().await;
            }
            stored.await
        })
    }
}

/// A realm with SPIFFE turned on in it and a trust domain of its own.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn realm(stack: &Stack, id: &str, own: &[(&str, Json)]) {
    let mut overrides = Map::new();
    overrides.insert("spiffe.enabled".into(), json!(true));
    for (key, value) in own {
        overrides.insert((*key).into(), value.clone());
    }
    let domain = format!("{id}.example");
    stack
        .lifecycle
        .create(id, "", "", &domain, &overrides, false)
        .unwrap();
}

async fn asked(stack: &Stack, path: &str) -> (u16, Json) {
    asked_with(stack, path, Json::Null).await
}

/// A GET, or a POST of what is sent.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) async fn asked_with(
    stack: &Stack,
    path: &str,
    sent: Json,
) -> (u16, Json) {
    let request = Request::builder()
        .uri(path)
        .header("accept", "application/json")
        .header("content-type", "application/json");
    let request = if sent.is_null() {
        request.body(Body::empty())
    } else {
        request.method("POST").body(Body::from(sent.to_string()))
    };
    let request = request.unwrap();
    let answer = stack.router().oneshot(request).await.unwrap();
    let status = answer.status().as_u16();
    // A commit that failed is the unit's to answer, and not a document.
    if status < 500 {
        assert_eq!(answer.headers()["cache-control"], "no-store");
    }
    let body = axum::body::to_bytes(answer.into_body(), usize::MAX)
        .await
        .unwrap();
    let text = String::from_utf8_lossy(&body);
    let read = serde_json::from_str(&text);
    (status, read.unwrap_or_else(|_| Json::from(&*text)))
}

#[tokio::test]
async fn the_bundle_is_the_realms_own() {
    let stack = started(json!({ "trustDomain": "one.example" })).await;
    let two = [("spiffe.trustDomain", json!("two.example"))];
    realm(&stack, "acme", &two);
    let (status, one) = asked(&stack, "/spiffe/bundle").await;
    assert_eq!(status, 200, "{one}");
    let keys = one["keys"].as_array().unwrap();
    assert_eq!(keys.len(), 2);
    assert_eq!(keys[0]["use"], "x509-svid");
    assert_eq!(keys[1]["use"], "jwt-svid");
    assert_eq!(one["spiffe_sequence"], 1);
    let (status, two) = asked(&stack, "/realm/acme/spiffe/bundle").await;
    assert_eq!(status, 200, "{two}");
    // One Root for the service, a JWT authority for each realm.
    assert_eq!(two["keys"][0], one["keys"][0]);
    assert_ne!(two["keys"][1], one["keys"][1]);
    assert_eq!(asked(&stack, "/spiffe/bundle").await.1, one);
    let rows = stack.audit.list();
    assert!(rows.iter().any(|r| r.action == "spiffe.bundle.read"
        && r.target == "spiffe://one.example"));
    stack.stop().await;
}

#[tokio::test]
async fn a_realm_serves_nothing_until_it_turns_spiffe_on() {
    let stack = started(json!({})).await;
    stack
        .lifecycle
        .create("quiet", "", "", "", &Map::new(), false)
        .unwrap();
    let (status, body) = asked(&stack, "/realm/quiet/spiffe/bundle").await;
    assert_eq!(status, 404);
    assert_eq!(
        body["error"],
        "SPIFFE is turned off on this service (spiffe.enabled)."
    );
    stack.stop().await;
}

#[tokio::test]
async fn a_bundle_nobody_gave_is_not_held() {
    let stack = started(json!({})).await;
    let (status, body) = asked(&stack, "/spiffe/federated/Else.example").await;
    assert_eq!(status, 404);
    assert_eq!(
        body,
        json!({ "error": "This service holds no bundle for the trust domain \
                          else.example.",
                "held": [] })
    );
    stack.stop().await;
}

#[tokio::test]
async fn many_first_callers_make_one_authority() {
    let stack = Arc::new(started(json!({})).await);
    let asking = (0..12).map(|_| {
        let stack = stack.clone();
        tokio::spawn(async move { asked(&stack, "/spiffe/bundle").await })
    });
    let answers = futures_util::future::join_all(asking).await;
    let first = answers[0].as_ref().unwrap().1.clone();
    for one in answers {
        assert_eq!(one.unwrap(), (200, first.clone()));
    }
    stack.stop().await;
}

/// The first call makes the realm's authorities, which are stored before
/// they are held, and they are not its own to lose: another has been given them meanwhile.
#[tokio::test]
async fn authorities_made_for_a_call_outlive_its_unit() {
    let stack = started_with(true, json!({})).await;
    let store = Store::under(&stack);
    store.fails.store(true, Ordering::SeqCst);
    realm(&stack, "acme", &[]);
    // What the store did not take, nobody is given.
    for _ in 0..2 {
        let (status, no) = asked(&stack, "/realm/acme/spiffe/bundle").await;
        assert!(status >= 500, "{status}: {no}");
    }
    store.fails.store(false, Ordering::SeqCst);
    let call = asked(&stack, "/realm/acme/spiffe/bundle");
    let undone = stack.units.run("a call undone", call, |_| false).await;
    let Ended::RolledBack((200, first)) = undone else {
        panic!("{undone:?}");
    };
    let again = asked(&stack, "/realm/acme/spiffe/bundle").await;
    assert_eq!(again, (200, first));
    stack.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_action_nobody_defined_is_told_its_own_resources() {
    let stack = started(json!({})).await;
    let open = stack
        .settings
        .set_override("adminApi.authRequired", json!(false));
    assert!(open.is_ok());
    for (resource, known) in [
        ("", "rotate, federation-set, federation-remove"),
        ("entries/", "create, update, delete"),
        ("brokers/", "set, remove"),
        ("agents/", "ban, unban, delete, join-token"),
    ] {
        let path = format!("/admin-api/spiffe/{resource}nope");
        let (status, said) = asked_with(&stack, &path, json!({})).await;
        assert_eq!(status, 400);
        let want =
            format!("Unknown action \"nope\". The actions here are: {known}.");
        assert_eq!(said["errors"], json!([want]));
    }
    stack.stop().await;
}

/// The act is on a crypto thread, which the unit's commit waits for: it may
/// itself wait for no commit, nor for another such thread.
#[tokio::test(flavor = "multi_thread")]
async fn an_authority_is_rotated_from_the_console_in_a_unit() {
    for units in [false, true] {
        let stack = started_with(units, json!({})).await;
        let store = Store::under(&stack);
        let open = stack
            .settings
            .set_override("adminApi.authRequired", json!(false));
        assert!(open.is_ok());
        let rotate = || async {
            let path = "/admin-api/spiffe/rotate";
            let sent = asked_with(&stack, path, json!({ "which": "jwt" }));
            let answer = tokio::time::timeout(Duration::from_secs(20), sent);
            answer.await.expect("an answer")
        };
        let sequence = || async {
            let (_, bundle) = asked(&stack, "/spiffe/bundle").await;
            bundle["spiffe_sequence"].as_i64().unwrap()
        };
        // The realm's first authorities are made on the way, and stand.
        let (status, said) = rotate().await;
        assert_eq!(status, 200, "{said}");
        let before = sequence().await;
        let (status, said) = rotate().await;
        assert_eq!(status, 200, "{said}");
        assert_eq!(sequence().await, before + 1);
        if units {
            store.fails.store(true, Ordering::SeqCst);
            let (status, said) = rotate().await;
            assert_eq!(status, 503, "{said}");
            assert_eq!(sequence().await, before + 1);
        }
        stack.stop().await;
    }
}

#[tokio::test]
async fn a_person_is_sent_a_page_and_a_program_the_document() {
    let stack = started(json!({})).await;
    let (status, said) = asked(&stack, "/spiffe").await;
    assert_eq!((status, &said["enabled"]), (200, &json!(true)));
    let request = Request::get("/spiffe").body(Body::empty()).unwrap();
    let answer = stack.router().oneshot(request).await.unwrap();
    let kind = answer.headers()["content-type"].to_str().unwrap();
    assert!(kind.starts_with("text/html"), "{kind}");
    stack.stop().await;
}
