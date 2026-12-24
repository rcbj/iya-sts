// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The registry behind a door, over HTTP requests inside its layer: what
//! `tests/transaction_registry.js` holds Node's to, and what is this one's
//! own (a request dropped, a door outside the layer, a map that sweeps
//! itself).

#![allow(clippy::unwrap_used)] // a test file

use std::collections::HashMap;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::Request;
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::Router;
use serde_json::{json, Map, Value as Json};
use sts_audit::AuditLog;
use sts_core::errors::codes;
use sts_core::realm::{self, Realm};
use sts_core::settings::Settings;
use sts_store::dialect::Dialect;
use sts_store::driver::Directory;
use sts_store::{DirectoryChange, Driver, StoreError, StoreFuture};
use sts_transactions::{
    exchange, Ask, Caller, Parts, Refusal, TokenSessions, Transactions,
};
use tokio::runtime::Handle;
use tokio::sync::Barrier;
use tower::ServiceExt;

const PROBE: &str = "postTransactionsProbe";

/// `sid-<jti>` in the realm that issued the token, and nothing for a jti
/// that is `bare`.
struct Sessions;

impl TokenSessions for Sessions {
    fn session_of(&self, realm: &str, jti: &str) -> String {
        if jti == "bare" || realm != "default" {
            return String::new();
        }
        format!("sid-{jti}")
    }
}

struct World {
    registry: Arc<Transactions>,
    settings: Arc<Settings>,
    audit: Arc<AuditLog>,
    clock: Arc<AtomicI64>,
    /// How often an operation ran.
    ran: Arc<AtomicUsize>,
}

fn world_over(driver: Option<Arc<dyn Driver>>) -> World {
    let settings = Arc::new(Settings::new(Json::Null, HashMap::new()));
    settings
        .set_override("transactions.enforce", json!("on"))
        .unwrap();
    let clock = Arc::new(AtomicI64::new(1_800_000_000_000));
    let parts = Parts::alone(settings.clone());
    let now = clock.clone();
    let audit = parts.audit.clone();
    let registry = Transactions::new(Parts {
        driver,
        sessions: Arc::new(Sessions),
        now: Arc::new(move || now.load(Ordering::SeqCst)),
        ..parts
    });
    World {
        registry,
        settings,
        audit,
        clock,
        ran: Arc::default(),
    }
}

fn world() -> World {
    world_over(None)
}

fn caller(name: &str) -> Caller {
    Caller {
        sub: format!("urn:uuid:{name}"),
        realm: "default".into(),
        client_id: "sts-user-portal".into(),
        scopes: vec!["account:manage".into()],
        jti: format!("jti-{name}"),
        ..Caller::default()
    }
}

fn answer(refusal: &Refusal) -> Response {
    let status = axum::http::StatusCode::from_u16(refusal.status).unwrap();
    let body = axum::Json(refusal.body());
    sts_http::mark((status, body).into_response(), refusal.code)
}

/// What the door is told of a request, beside its identifier.
#[derive(Clone)]
struct Asking {
    caller: Caller,
    operation: &'static str,
    method: &'static str,
    /// What the operation answers.
    status: u16,
}

fn asking(who: &str) -> Asking {
    Asking {
        caller: caller(who),
        operation: PROBE,
        method: "POST",
        status: 200,
    }
}

impl World {
    fn set(&self, key: &str, value: Json) {
        self.settings.set_override(key, value).unwrap();
    }

    fn pass(&self, seconds: i64) {
        self.clock.fetch_add(seconds * 1000, Ordering::SeqCst);
    }

    async fn made(&self, caller: &Caller, body: Json) -> Result<Json, Refusal> {
        self.registry
            .create("account", Some(caller), &body, &["account:manage"])
            .await
    }

    /// An identifier for the probe, and its status handle.
    async fn issued(&self, caller: &Caller) -> (String, String) {
        let made = self
            .made(caller, json!({ "operation": PROBE, "type": "api" }))
            .await
            .unwrap();
        let of = |name: &str| made[name].as_str().unwrap().to_string();
        (of("transactionId"), of("statusHandle"))
    }

    fn door(&self) -> Router {
        let (registry, ran) = (self.registry.clone(), self.ran.clone());
        let layer = self.registry.clone();
        let act = move |headers: HeaderMap, request: Request| {
            let (registry, ran) = (registry.clone(), ran.clone());
            async move {
                let asking = request.extensions().get::<Asking>().unwrap();
                let ask = Ask {
                    document: "account",
                    operation: asking.operation,
                    method: asking.method,
                    headers: &headers,
                    caller: Some(&asking.caller),
                };
                if let Err(refusal) = registry.enforce(&ask).await {
                    return answer(&refusal);
                }
                ran.fetch_add(1, Ordering::SeqCst);
                if asking.status == 0 {
                    std::future::pending::<()>().await;
                }
                (
                    axum::http::StatusCode::from_u16(asking.status).unwrap(),
                    "done",
                )
                    .into_response()
            }
        };
        Router::new()
            .route("/act", post(act))
            .layer(axum::middleware::from_fn(move |request, next| {
                exchange::settled(layer.clone(), request, next)
            }))
    }

    async fn sent(&self, id: &str, asking: Asking) -> Response {
        let mut request = Request::post("/act").extension(asking);
        if !id.is_empty() {
            request = request.header("Iya-Transaction-ID", id);
        }
        let request = request.body(Body::empty()).unwrap();
        self.door().oneshot(request).await.unwrap()
    }

    /// The status and the word of the answer, its body read to the end.
    async fn asked(&self, id: &str, asking: Asking) -> (u16, String) {
        let response = self.sent(id, asking).await;
        let status = response.status().as_u16();
        let body = axum::body::to_bytes(response.into_body(), 10_000).await;
        let body: Json =
            serde_json::from_slice(&body.unwrap()).unwrap_or_default();
        (status, body["error"].as_str().unwrap_or("").to_string())
    }

    async fn status_of(&self, who: &Caller, handle: &str) -> Json {
        self.registry
            .status(Some(who), &json!({ "statusHandle": handle }))
            .await
            .unwrap()
    }

    /// The outcome of a redemption, once it has one.
    async fn outcome(&self, who: &Caller, handle: &str) -> String {
        for _ in 0..200 {
            let seen = self.status_of(who, handle).await;
            if seen["outcome"] != json!("PENDING") {
                return seen["outcome"].as_str().unwrap_or("").to_string();
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        "PENDING".into()
    }

    fn rows(&self, action: &str) -> Vec<sts_audit::AuditRow> {
        self.audit
            .local_events()
            .into_iter()
            .filter(|row| row.action == action)
            .collect()
    }
}

fn is(refused: (u16, String), status: u16, word: &str) {
    assert_eq!(refused, (status, word.to_string()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_of_sixteen_at_once_runs() {
    let w = Arc::new(world());
    for round in 0..20 {
        let who = format!("race-{round}");
        let (id, handle) = w.issued(&caller(&who)).await;
        let gate = Arc::new(Barrier::new(16));
        let runs: Vec<_> = (0..16)
            .map(|_| {
                let (w, gate) = (w.clone(), gate.clone());
                let (id, asking) = (id.clone(), asking(&who));
                tokio::spawn(async move {
                    gate.wait().await;
                    w.asked(&id, asking).await
                })
            })
            .collect();
        let mut won = 0;
        for run in runs {
            match run.await.unwrap() {
                (200, _) => won += 1,
                lost => is(lost, 409, "transaction_replay"),
            }
        }
        assert_eq!(won, 1);
        assert_eq!(w.ran.load(Ordering::SeqCst), round + 1);
        assert_eq!(w.outcome(&caller(&who), &handle).await, "COMPLETED");
    }
    let said = w.rows("transaction.replay");
    assert!(said.iter().all(|r| r.detail["concurrent"] == json!(true)));
}

#[tokio::test]
async fn an_identifier_is_one_callers_for_one_operation() {
    let w = world();
    let alice = caller("alice");
    let (id, handle) = w.issued(&alice).await;
    let as_caller = |caller: Caller| Asking {
        caller,
        ..asking("alice")
    };
    let context = "transaction_context";
    // Another person, their session with them.
    is(w.asked(&id, asking("mallory")).await, 403, context);
    // The same person: another session, another client, another realm.
    let mut other = alice.clone();
    other.jti = "jti-later".into();
    is(w.asked(&id, as_caller(other)).await, 403, context);
    let mut other = alice.clone();
    other.client_id = "another".into();
    is(w.asked(&id, as_caller(other)).await, 403, context);
    let mut other = alice.clone();
    other.realm = "acme".into();
    is(w.asked(&id, as_caller(other)).await, 403, context);
    // Another operation, and one of the other kind.
    let elsewhere = Asking {
        operation: "changePassword",
        ..asking("alice")
    };
    is(w.asked(&id, elsewhere).await, 403, context);
    let elsewhere = Asking {
        operation: "postTransactionsProbeNavigation",
        ..asking("alice")
    };
    is(w.asked(&id, elsewhere).await, 403, "transaction_type");
    let fields: Vec<Json> = w
        .rows("transaction.context")
        .iter()
        .map(|r| r.detail["field"].clone())
        .collect();
    let fields: Vec<_> = fields.iter().filter_map(Json::as_str).collect();
    let expected =
        ["subject", "session", "client", "realm", "operation", "type"];
    assert_eq!(fields, expected);
    assert_eq!(w.ran.load(Ordering::SeqCst), 0);
    // None of them spent it.
    assert_eq!(w.status_of(&alice, &handle).await["redemption"], "ISSUED");
    let response = w.sent(&id, asking("alice")).await;
    assert_eq!(response.status(), 200);
    let named = response.headers()["iya-redemption-id"].clone();
    drop(
        axum::body::to_bytes(response.into_body(), 100)
            .await
            .unwrap(),
    );
    assert_eq!(w.outcome(&alice, &handle).await, "COMPLETED");
    let seen = w.status_of(&alice, &handle).await;
    assert_eq!(seen["redemptionId"], json!(named.to_str().unwrap()));
    // Long after, it was not beside the first.
    w.pass(3);
    is(
        w.asked(&id, asking("alice")).await,
        409,
        "transaction_replay",
    );
    let said = w.rows("transaction.replay");
    assert_eq!(said[0].detail["concurrent"], json!(false));
    // Somebody else's handle is one nobody was given.
    let body = json!({ "statusHandle": handle });
    let mallory = caller("mallory");
    let refused = w.registry.status(Some(&mallory), &body).await.unwrap_err();
    assert_eq!(refused.code, codes::STS_TXN_0017);
    let refused = w.registry.revoke(Some(&mallory), &body).await.unwrap_err();
    assert_eq!((refused.status, refused.code), (404, codes::STS_TXN_0016));
}

#[tokio::test]
async fn an_identifier_ends() {
    let w = world();
    let alice = caller("alice");
    // Its lifetime passed, swept and not swept.
    let (id, handle) = w.issued(&alice).await;
    w.pass(601);
    is(
        w.asked(&id, asking("alice")).await,
        400,
        "transaction_expired",
    );
    assert_eq!(w.registry.expire().await, Ok(1));
    is(
        w.asked(&id, asking("alice")).await,
        400,
        "transaction_expired",
    );
    let body = json!({ "statusHandle": handle });
    let refused = w.registry.revoke(Some(&alice), &body).await.unwrap_err();
    assert_eq!(
        (refused.status, refused.error),
        (400, "transaction_expired")
    );
    // Taken back.
    let (id, handle) = w.issued(&alice).await;
    let body = json!({ "statusHandle": handle });
    let taken = w.registry.revoke(Some(&alice), &body).await;
    assert_eq!(taken.unwrap(), json!({ "ok": true }));
    is(
        w.asked(&id, asking("alice")).await,
        400,
        "transaction_revoked",
    );
    // Used, which nothing takes back.
    let (id, handle) = w.issued(&alice).await;
    is(w.asked(&id, asking("alice")).await, 200, "");
    let body = json!({ "statusHandle": handle });
    let refused = w.registry.revoke(Some(&alice), &body).await.unwrap_err();
    assert_eq!((refused.status, refused.code), (409, codes::STS_TXN_0016));
    // Its row replaced by its hash, and it is still used; then gone.
    assert_eq!(w.outcome(&alice, &handle).await, "COMPLETED");
    w.pass(86_401);
    assert_eq!(w.registry.purge_bodies().await, Ok(3));
    is(
        w.asked(&id, asking("alice")).await,
        409,
        "transaction_replay",
    );
    w.pass(31_622_401);
    assert_eq!(w.registry.purge_tombstones().await, Ok(3));
    is(
        w.asked(&id, asking("alice")).await,
        400,
        "transaction_unknown",
    );
}

#[tokio::test]
async fn what_is_presented_is_checked_first() {
    let w = world();
    is(w.asked("", asking("a")).await, 400, "transaction_required");
    for bad in ["short", &"=".repeat(43), &"a".repeat(44)] {
        is(
            w.asked(bad, asking("a")).await,
            400,
            "transaction_malformed",
        );
    }
    let nobodys = "a".repeat(43);
    is(
        w.asked(&nobodys, asking("a")).await,
        400,
        "transaction_unknown",
    );
    let nobody = Asking {
        caller: Caller::default(),
        ..asking("a")
    };
    is(
        w.asked(&nobodys, nobody).await,
        401,
        "transaction_unauthenticated",
    );
    let read = Asking {
        method: "GET",
        ..asking("a")
    };
    is(w.asked(&nobodys, read).await, 405, "transaction_method");
    assert_eq!(w.ran.load(Ordering::SeqCst), 0);
    // An operation nobody marked is not asked for one.
    let unmarked = Asking {
        operation: "getIndex",
        ..asking("a")
    };
    is(w.asked("", unmarked).await, 200, "");
    // `warn`: one that is missing is noted, one that is wrong refused.
    w.set("transactions.enforce", json!("warn"));
    is(w.asked("", asking("a")).await, 200, "");
    let missing = w.rows("transaction.missing");
    assert_eq!(missing[0].error_code, "STS-TXN-0027");
    is(
        w.asked(&nobodys, asking("a")).await,
        400,
        "transaction_unknown",
    );
    w.set("transactions.enforce", json!("off"));
    is(w.asked(&nobodys, asking("a")).await, 200, "");
}

#[tokio::test]
async fn who_is_given_an_identifier() {
    let w = world();
    let probe = json!({ "operation": PROBE, "type": "api" });
    let code = |r: Result<Json, Refusal>| r.unwrap_err().code;
    let alice = caller("alice");
    let made = w.registry.create("account", None, &probe, &[]).await;
    assert_eq!(code(made), codes::STS_TXN_0022);
    for body in [
        json!({ "operation": "getIndex", "type": "api" }),
        json!({ "operation": PROBE, "type": "navigation" }),
        json!({}),
        json!({ "operation": PROBE, "type": "api",
                "resource": "r".repeat(257) }),
    ] {
        assert_eq!(code(w.made(&alice, body).await), codes::STS_TXN_0004);
    }
    let mut less = alice.clone();
    less.scopes.clear();
    let refused = w.made(&less, probe.clone()).await.unwrap_err();
    assert_eq!(
        refused.www_authenticate.unwrap(),
        "DPoP error=\"insufficient_scope\", scope=\"account:manage\""
    );
    // A token of no session: a program's is bound by its own id, and a
    // person's to nothing, so there is none.
    let mut program = alice.clone();
    program.jti = "bare".into();
    assert_eq!(
        code(w.made(&program, probe.clone()).await),
        codes::STS_TXN_0004
    );
    program.program = true;
    let (id, _) = w.issued(&program).await;
    let mut later = program.clone();
    later.jti = "x".into();
    let with = |caller| Asking {
        caller,
        ..asking("alice")
    };
    is(w.asked(&id, with(later)).await, 403, "transaction_context");
    is(w.asked(&id, with(program)).await, 200, "");
    // The lifetime asked for, within what is allowed.
    for (asked, given) in [(1, 60), (90, 90), (999_999, 3600)] {
        let mut body = probe.clone();
        body["ttlSeconds"] = json!(asked);
        let made = w.made(&alice, body).await.unwrap();
        let ends = made["expiresAt"].as_str().unwrap();
        let ends = chrono::DateTime::parse_from_rfc3339(ends).unwrap();
        let now = w.clock.load(Ordering::SeqCst);
        assert_eq!(ends.timestamp_millis() - now, given * 1000);
    }
}

#[tokio::test]
async fn how_many_are_given() {
    let w = world();
    let probe = json!({ "operation": PROBE, "type": "api" });
    w.set("transactions.createsPerSubject", json!(2));
    let a = Caller {
        sid: "browser-a".into(),
        ..caller("arrival")
    };
    let b = Caller {
        sid: "browser-b".into(),
        ..caller("arrival")
    };
    w.issued(&a).await;
    w.issued(&a).await;
    let refused = w.made(&a, probe.clone()).await.unwrap_err();
    assert_eq!((refused.status, refused.code), (429, codes::STS_TXN_0005));
    assert_eq!(refused.retry_after_s, Some(60));
    // Two browsers nobody signed in to are two callers.
    w.issued(&b).await;
    w.pass(61);
    w.issued(&a).await;
    // A realm's cap counts what can still be used, or is being.
    w.set("transactions.createsPerSubject", json!(0));
    w.set("transactions.maxLive", json!(1000));
    w.pass(601);
    let who = caller("full");
    let mut last = (String::new(), String::new());
    for _ in 0..1000 {
        last = w.issued(&who).await;
    }
    let refused = w.made(&who, probe.clone()).await.unwrap_err();
    assert_eq!((refused.status, refused.code), (503, codes::STS_TXN_0002));
    is(w.asked(&last.0, asking("full")).await, 200, "");
    assert_eq!(w.outcome(&who, &last.1).await, "COMPLETED");
    w.issued(&who).await;
}

#[tokio::test]
async fn what_became_of_the_operation_is_recorded() {
    let w = world();
    let alice = caller("alice");
    let how = |status| Asking {
        status,
        ..asking("alice")
    };
    let (id, handle) = w.issued(&alice).await;
    is(w.asked(&id, how(500)).await, 500, "");
    assert_eq!(w.outcome(&alice, &handle).await, "FAILED");
    // The answer never sent.
    let (id, handle) = w.issued(&alice).await;
    drop(w.sent(&id, how(200)).await);
    assert_eq!(w.outcome(&alice, &handle).await, "UNKNOWN");
    // The request given up while the operation ran.
    let (id, handle) = w.issued(&alice).await;
    let given_up =
        tokio::time::timeout(Duration::from_millis(50), w.sent(&id, how(0)));
    assert!(given_up.await.is_err());
    assert_eq!(w.outcome(&alice, &handle).await, "UNKNOWN");
    is(w.asked(&id, how(200)).await, 409, "transaction_replay");
    let retired = w.rows("transaction.retired");
    assert_eq!(retired.len(), 2);
    assert!(retired.iter().all(|r| r.error_code == "STS-TXN-0026"));
}

#[tokio::test]
async fn a_door_nobody_settles_redeems_nothing() {
    let w = world();
    let alice = caller("alice");
    let (id, handle) = w.issued(&alice).await;
    let mut headers = HeaderMap::new();
    headers.insert("iya-transaction-id", id.parse().unwrap());
    let ask = Ask {
        document: "account",
        operation: PROBE,
        method: "POST",
        headers: &headers,
        caller: Some(&alice),
    };
    let refused = w.registry.enforce(&ask).await.unwrap_err();
    assert_eq!((refused.status, refused.code), (503, codes::STS_TXN_0014));
    assert_eq!(w.status_of(&alice, &handle).await["redemption"], "ISSUED");
}

/// An act on a thread of its own, which redeems in the middle of it as
/// GNAP's do: only with the exchange carried there, and not once the request
/// it is part of has gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_act_on_another_thread_is_settled_too() {
    let w = world();
    let alice = caller("alice");
    // Whether the exchange goes with the act, and what the act waits for.
    let door = |carry: bool, gate: Option<std::sync::mpsc::Receiver<()>>| {
        let (registry, layer) = (w.registry.clone(), w.registry.clone());
        let gate = Arc::new(std::sync::Mutex::new(gate));
        let (tell, told) = tokio::sync::mpsc::unbounded_channel();
        let act = move |headers: HeaderMap| {
            let (registry, gate) = (registry.clone(), gate.clone());
            let (tell, here) = (tell.clone(), Handle::current());
            let around = exchange::carried().filter(|_| carry);
            let work = move || {
                if let Some(gate) = gate.lock().unwrap().take() {
                    gate.recv().unwrap();
                }
                let who = caller("alice");
                let ask = Ask {
                    document: "account",
                    operation: PROBE,
                    method: "POST",
                    headers: &headers,
                    caller: Some(&who),
                };
                let done = here.block_on(registry.enforce(&ask));
                let status = done.as_ref().map_or_else(|e| e.status, |_| 200);
                tell.send(status).unwrap();
                done.map_or_else(|e| answer(&e), |()| "done".into_response())
            };
            async move {
                let done = tokio::task::spawn_blocking(move || {
                    let mut out = None;
                    let mut work = Some(work);
                    let mut run = || out = work.take().map(|work| work());
                    match around {
                        Some(around) => around(&mut run),
                        None => run(),
                    }
                    out.unwrap()
                });
                done.await.unwrap()
            }
        };
        let door = Router::new().route("/act", post(act)).layer(
            axum::middleware::from_fn(move |request, next| {
                exchange::settled(layer.clone(), request, next)
            }),
        );
        (door, told)
    };
    let request = |id: &str| {
        let request = Request::post("/act").header("Iya-Transaction-ID", id);
        request.body(Body::empty()).unwrap()
    };

    let (id, handle) = w.issued(&alice).await;
    let (without, _told) = door(false, None);
    let refused = without.oneshot(request(&id)).await.unwrap();
    assert_eq!(refused.status(), 503);
    assert_eq!(w.status_of(&alice, &handle).await["redemption"], "ISSUED");

    let (with, _told) = door(true, None);
    let ran = with.oneshot(request(&id)).await.unwrap();
    assert_eq!(ran.status(), 200);
    assert!(ran.headers().contains_key("iya-redemption-id"));
    axum::body::to_bytes(ran.into_body(), 100).await.unwrap();
    assert_eq!(w.outcome(&alice, &handle).await, "COMPLETED");

    let (id, handle) = w.issued(&alice).await;
    let (open, gate) = std::sync::mpsc::channel();
    let (gone, mut told) = door(true, Some(gate));
    let given_up = tokio::time::timeout(
        Duration::from_millis(100),
        gone.oneshot(request(&id)),
    );
    assert!(given_up.await.is_err());
    open.send(()).unwrap();
    assert_eq!(told.recv().await, Some(503));
    assert_eq!(w.status_of(&alice, &handle).await["redemption"], "ISSUED");
}

/// A redemption nobody settled is retired, and never given back.
#[tokio::test]
async fn a_redemption_left_pending_is_retired() {
    let w = Arc::new(world());
    let alice = caller("alice");
    let (id, handle) = w.issued(&alice).await;
    let running = {
        let (w, id) = (w.clone(), id.clone());
        let how = Asking {
            status: 0,
            ..asking("alice")
        };
        tokio::spawn(async move { w.sent(&id, how).await })
    };
    while w.ran.load(Ordering::SeqCst) == 0 {
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    w.pass(60);
    assert_eq!(w.registry.retire_pending().await, Ok(0));
    w.pass(900);
    assert_eq!(w.registry.retire_pending().await, Ok(1));
    assert_eq!(w.outcome(&alice, &handle).await, "UNKNOWN");
    running.abort();
    is(
        w.asked(&id, asking("alice")).await,
        409,
        "transaction_replay",
    );
}

/// The map is bounded by what is live and what is kept, without a job.
#[tokio::test]
async fn the_map_sweeps_itself() {
    let w = world();
    w.set("transactions.createsPerSubject", json!(0));
    let who = caller("many");
    let (first, _) = w.issued(&who).await;
    is(w.asked(&first, asking("many")).await, 200, "");
    tokio::time::sleep(Duration::from_millis(20)).await;
    for _ in 0..4095 {
        w.issued(&who).await;
    }
    // Past every retention: the next insert finds nothing worth keeping
    // but what the sweep itself has just made a tombstone of.
    w.pass(87_100);
    w.issued(&who).await;
    is(
        w.asked(&first, asking("many")).await,
        409,
        "transaction_replay",
    );
    w.pass(31_622_401);
    assert_eq!(w.registry.purge_tombstones().await, Ok(4096));
}

// ---------------------------------------------------------------------------
// A registry that cannot be asked.
// ---------------------------------------------------------------------------

/// A database with no registry to ask.
struct Down;

fn down<T: Send + 'static>() -> StoreFuture<'static, T> {
    Box::pin(async { Err(StoreError::new("the test took it away")) })
}

impl Driver for Down {
    fn dialect(&self) -> Option<&'static dyn Dialect> {
        Some(&sts_store::dialect::Postgres)
    }
    fn name(&self) -> &'static str {
        "postgres"
    }

    fn follow_realms(&self, _: sts_store::realm_rows::RealmsOf) {}
    fn open(&self) -> StoreFuture<'_, ()> {
        down()
    }
    fn close(&self) -> StoreFuture<'_, ()> {
        down()
    }
    fn load_directory(&self) -> StoreFuture<'_, Option<Directory>> {
        down()
    }
    fn load_realms(&self) -> StoreFuture<'_, Option<Vec<Json>>> {
        down()
    }
    fn load_overrides(&self) -> StoreFuture<'_, Option<Map<String, Json>>> {
        down()
    }
    fn save_directory<'a>(
        &'a self,
        _change: &'a DirectoryChange,
    ) -> StoreFuture<'a, Vec<sts_store::DirectoryOutcome>> {
        down()
    }
    fn save_realms<'a>(&'a self, _rows: &'a [Json]) -> StoreFuture<'a, ()> {
        down()
    }
    fn save_overrides<'a>(
        &'a self,
        _overrides: &'a Map<String, Json>,
    ) -> StoreFuture<'a, ()> {
        down()
    }
}

#[tokio::test]
async fn a_registry_that_cannot_be_asked_refuses() {
    let w = world_over(Some(Arc::new(Down)));
    let alice = caller("alice");
    let made = w
        .made(&alice, json!({ "operation": PROBE, "type": "api" }))
        .await;
    assert_eq!(made.unwrap_err().code, codes::STS_TXN_0001);
    let id = "a".repeat(43);
    is(
        w.asked(&id, asking("alice")).await,
        503,
        "transaction_unavailable",
    );
    let body = json!({ "statusHandle": id });
    let refused = w.registry.status(Some(&alice), &body).await.unwrap_err();
    assert_eq!(refused.code, codes::STS_TXN_0014);
    assert_eq!(w.ran.load(Ordering::SeqCst), 0);
    // Said once in a minute, and the refused redeem beside it.
    let said = w.rows("transaction.unavailable");
    let service = said.iter().filter(|r| r.target == "sts_transactions");
    assert_eq!(service.count(), 1);
    // The sweeps are on, and say they failed.
    assert!(w.registry.expire().await.is_err());
}

#[tokio::test]
async fn an_outcome_is_the_operations_realms() {
    let w = world();
    let mut acme = Realm::default_realm();
    acme.id = "acme".into();
    let acme = Arc::new(acme);
    w.settings
        .set_override("transactions.enforce", json!("on"))
        .unwrap();
    let alice = caller("alice");
    let (id, handle) = w.issued(&alice).await;
    let asked = w.asked(&id, asking("alice"));
    is(realm::run(acme.clone(), asked).await, 200, "");
    assert_eq!(w.outcome(&alice, &handle).await, "COMPLETED");
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(w.rows("transaction.completed").is_empty());
    let there = realm::run_sync(acme, || w.rows("transaction.completed"));
    assert_eq!(there.len(), 1);
}
