// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A decision is counted whatever became of the request it was made in: a
//! refusal whose unit of work never commits is in the monitor afterwards,
//! here and at the other node, with units off and on. Two nodes at one
//! store cannot be shown by a protocol job, nor a store taken away.

#![allow(clippy::unwrap_used)] // tests

use std::sync::atomic::Ordering;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{json, Value as Json};
use sts_core::settings::Settings;
use sts_pap::monitor::Facts;
use tower::ServiceExt;

use crate::admin_api::{Database, Engine};
use crate::stack::Stack;

// One refused decision in a request of its own that ends as `how` says, and
// also writes `key`.
async fn refuse(stack: &Arc<Stack>, how: &'static str, key: &str) -> u16 {
    let (at, key) = (stack.clone(), key.to_string());
    let routes = axum::Router::new().route(
        "/refuse",
        axum::routing::get(move || async move {
            at.listener_keys.set(&key, json!({ "written": true }));
            at.watch.monitor.record("default", "access", "Deny", false);
            tokio::task::yield_now().await;
            match how {
                "500" => StatusCode::INTERNAL_SERVER_ERROR,
                "panic" => panic!("the test's handler"),
                _ => StatusCode::FORBIDDEN,
            }
        }),
    );
    let ask = Request::get("/refuse").body(Body::empty()).unwrap();
    let answer = stack.guard(routes).oneshot(ask).await.unwrap();
    answer.status().as_u16()
}

// How many decisions the monitor says the access point refused.
fn refused(stack: &Stack) -> u64 {
    let facts = Facts {
        policies: Json::Null,
        remote: &[],
        enabled: true,
        remote_peps_enabled: true,
        realm: json!("default"),
    };
    let told = stack.watch.monitor.snapshot("default", &facts);
    let rows = told["rows"].as_array().unwrap();
    let access = rows.iter().find(|row| row["id"] == "access").unwrap();
    assert_eq!(access["refused"], access["deny"]);
    access["refused"].as_u64().unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refusal_whose_unit_never_commits_is_counted() {
    for atomic in [false, true] {
        let (stack, store) = crate::unit_tests::stack(atomic).await;
        let was = refused(&stack);
        for (n, (how, status)) in [("403", 403), ("500", 500), ("panic", 500)]
            .iter()
            .enumerate()
        {
            assert_eq!(refuse(&stack, how, how).await, *status);
            // The write beside it went the way of its unit.
            let kept = stack.listener_keys.get(how).is_some();
            assert_eq!(kept, *how == "403" || !atomic, "{how} {atomic}");
            assert_eq!(refused(&stack), was + n as u64 + 1, "{how} {atomic}");
        }
        store.fails.store(atomic, Ordering::SeqCst);
        let status = refuse(&stack, "403", "taken").await;
        assert_eq!(status, if atomic { 503 } else { 403 });
        assert_eq!(refused(&stack), was + 4, "a commit refused, {atomic}");
        stack.stop().await;
    }
}

// What a request arriving at a node now is told: it is served after what the
// other node committed before it.
async fn told(stack: &Arc<Stack>) -> u64 {
    let at = stack.clone();
    let routes = axum::Router::new().route(
        "/told",
        axum::routing::get(move || async move { refused(&at).to_string() }),
    );
    let ask = Request::get("/told").body(Body::empty()).unwrap();
    let answer = stack.guard(routes).oneshot(ask).await.unwrap();
    assert_eq!(answer.status(), StatusCode::OK);
    let body = axum::body::to_bytes(answer.into_body(), 64).await.unwrap();
    std::str::from_utf8(&body).unwrap().parse().unwrap()
}

/// On each engine, in a database of this test's own (`admin_restart_tests.rs`
/// says from what). One with no address is not checked, which it says.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refusal_that_never_committed_is_counted_at_both_nodes() {
    for (engine, mode) in
        [(Engine::Postgres, "postgres"), (Engine::Mariadb, "mariadb")]
    {
        if let Some(own) = Database::new(engine).await {
            counted_at_both(mode, &own.url).await;
            own.gone().await;
        }
    }
}

async fn counted_at_both(mode: &str, url: &str) {
    let dir = std::env::temp_dir();
    let run = sts_crypto::random::random_uuid().unwrap();
    let kek = dir.join(format!("sts-decisions-kek-{run}"));
    std::fs::write(&kek, "00".repeat(32)).unwrap();
    for atomic in [false, true] {
        let node = |name: &str| {
            let settings = json!({
                "persistence": { "mode": mode, "databaseUrl": url,
                    "atomicUnits": atomic,
                    "databaseTlsRejectUnauthorized": false },
                "global": { "publicBaseUrl": "http://sts.example" },
                "cluster": { "mode": "active-active",
                             "nodeName": format!("{name}-{atomic}") },
                "keys": { "source": "persisted", "kekProvider": "file",
                          "kekFile": kek.to_str().unwrap() },
            });
            Stack::build(Arc::new(Settings::new(
                settings,
                crate::test_environment::dials_nobody(),
            )))
            .unwrap()
        };
        let (one, two) = (Arc::new(node("one")), Arc::new(node("two")));
        one.start().await.unwrap();
        two.start().await.unwrap();
        // What the round before left in the store.
        let was = told(&one).await;
        assert_eq!(told(&two).await, was);
        for (at, how) in [
            (&one, "500"),
            (&two, "panic"),
            (&one, "panic"),
            (&two, "500"),
        ] {
            assert_eq!(refuse(at, how, "both").await, 500);
        }
        for at in [&one, &two] {
            assert_eq!(told(at).await, was + 4, "{atomic}");
            // The writes beside them are nowhere, where units are on.
            let kept = at.listener_keys.get("both").is_some();
            assert!(!(atomic && kept), "a write of no commit is kept");
        }
        for at in [&one, &two] {
            at.listener_keys.delete("both");
        }
        one.stop().await;
        two.stop().await;
    }
    std::fs::remove_file(kek).unwrap();
}
