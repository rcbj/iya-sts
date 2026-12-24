// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Transaction identifiers at a started runtime (#444, #2447): over loopback
//! HTTP as a browser sends them, and beside a unit of work that is undone.
//! What a registry answers by itself, and two nodes on one database, are
//! `sts-transactions`' own tests.

#![allow(clippy::unwrap_used)] // tests

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::Request;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::{json, Value as Json};
use sts_transactions::{Ask, Caller};
use tokio::net::TcpListener;
use tower::ServiceExt;

use super::unit_tests::stack;
use crate::stack::Stack;

const PROBE: &str = "postAuthnTransactionsProbe";
/// For an outcome to be written.
const PATIENCE: Duration = Duration::from_secs(20);

/// A runtime's main port, on loopback, until the test ends.
async fn listening(stack: &Stack) -> String {
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", tcp.local_addr().unwrap());
    tokio::spawn(super::serve_plain(tcp, stack.router()));
    base
}

/// A browser: its cookie, and the token its pages were given.
#[derive(Clone)]
struct Browser {
    http: reqwest::Client,
    base: String,
    cookie: String,
    csrf: String,
}

impl Browser {
    async fn arrives(base: &str) -> Browser {
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let page = http.get(format!("{base}/authn/login")).send().await;
        let cookie = page
            .unwrap()
            .headers()
            .get_all("set-cookie")
            .iter()
            .map(|v| v.to_str().unwrap().split(';').next().unwrap())
            .collect::<Vec<_>>()
            .join("; ");
        let view = http
            .get(format!("{base}/authn-api/accounts"))
            .header("cookie", &cookie)
            .send()
            .await
            .unwrap();
        let view: Json = view.json().await.unwrap();
        let csrf = view["csrf"].as_str().unwrap_or("").to_string();
        assert!(!csrf.is_empty(), "{cookie}: {view}");
        let base = base.to_string();
        Browser {
            http,
            base,
            cookie,
            csrf,
        }
    }

    async fn post(&self, path: &str, body: Json, id: &str) -> (u16, Json) {
        let mut ask = self
            .http
            .post(format!("{}/authn-api/{path}", self.base))
            .header("cookie", &self.cookie)
            .header("origin", &self.base)
            .header("x-csrf-token", &self.csrf)
            .json(&body);
        if !id.is_empty() {
            ask = ask.header("Iya-Transaction-ID", id);
        }
        let answer = ask.send().await.unwrap();
        let status = answer.status().as_u16();
        let text = answer.text().await.unwrap();
        assert!(!text.contains("STS-"), "a code was sent: {text}");
        (status, serde_json::from_str(&text).unwrap())
    }

    async fn given(&self, operation: &str) -> (String, String) {
        let ask = json!({ "operation": operation, "type": "api" });
        let (status, made) = self.post("transactions", ask, "").await;
        assert_eq!(status, 200, "{made}");
        let of = |member: &str| made[member].as_str().unwrap().to_string();
        (of("transactionId"), of("statusHandle"))
    }

    /// The status, once the outcome is written.
    async fn came_to(&self, handle: &str) -> Json {
        let asking = async {
            loop {
                let ask = json!({ "statusHandle": handle });
                let (_, now) = self.post("transactions/status", ask, "").await;
                if now["outcome"] != "PENDING" {
                    return now;
                }
            }
        };
        tokio::time::timeout(PATIENCE, asking).await.unwrap()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn a_browsers_identifier_runs_its_operation_once() {
    for atomic in [false, true] {
        let (stack, _) = stack(atomic).await;
        stack
            .settings
            .set_override("transactions.enforce", json!("on"))
            .unwrap();
        let base = listening(&stack).await;
        let mine = Browser::arrives(&base).await;
        let other = Browser::arrives(&base).await;
        let probe = "transactions/probe";

        let (status, told) = mine.post(probe, json!({}), "").await;
        assert_eq!(
            (status, &told["error"]),
            (400, &"transaction_required".into())
        );

        let (id, handle) = mine.given(PROBE).await;
        let (status, told) = other.post(probe, json!({}), &id).await;
        assert_eq!(
            (status, &told["error"]),
            (403, &"transaction_context".into())
        );
        let elsewhere = "transactions/probe-navigation";
        let (status, told) = mine.post(elsewhere, json!({}), &id).await;
        assert_eq!((status, &told["error"]), (403, &"transaction_type".into()));

        // Neither spent it. Sixteen at once do, one of them.
        let asks: Vec<_> = (0..16)
            .map(|_| {
                let (mine, id) = (mine.clone(), id.clone());
                tokio::spawn(async move {
                    mine.post("transactions/probe", json!({}), &id).await
                })
            })
            .collect();
        let mut ran = 0;
        for ask in asks {
            let (status, told) = ask.await.unwrap();
            if status == 200 {
                ran += 1;
                continue;
            }
            assert_eq!(
                (status, &told["error"]),
                (409, &"transaction_replay".into())
            );
        }
        assert_eq!(ran, 1, "atomicUnits {atomic}");
        let now = mine.came_to(&handle).await;
        assert_eq!(now["outcome"], "COMPLETED", "{now}");

        // A marked operation of the sign-in itself: refused without one, and
        // its own refusal with one, which is spent.
        let signs_in = "pending/nosuchsignin/password";
        let form = json!({ "username": "alice", "password": "x" });
        let (status, told) = mine.post(signs_in, form.clone(), "").await;
        assert_eq!(
            (status, &told["error"]),
            (400, &"transaction_required".into())
        );
        let (id, handle) = mine.given("signInWithPassword").await;
        let (_, told) = mine.post(signs_in, form.clone(), &id).await;
        assert!(
            !told["error"].as_str().unwrap_or("").contains("transaction"),
            "{told}"
        );
        assert_eq!(mine.came_to(&handle).await["outcome"], "FAILED");
        let (status, _) = mine.post(signs_in, form, &id).await;
        assert_eq!(status, 409);
        stack.stop().await;
    }
}

/// An administrator's program at `/admin-api`.
struct Program {
    http: reqwest::Client,
    base: String,
    token: String,
}

impl Program {
    async fn of(base: &str, secret: &str) -> Program {
        let http = reqwest::Client::new();
        let resource = format!("{base}/admin-api");
        let scope = "admin:read admin:write admin:security";
        let form = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", "client_credentials")
            .append_pair("scope", scope)
            .append_pair("resource", &resource)
            .finish();
        let given = http
            .post(format!("{base}/oauth2/token"))
            .basic_auth("sts-api-client", Some(secret))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(form)
            .send()
            .await
            .unwrap();
        let given: Json = given.json().await.unwrap();
        Program {
            http,
            base: base.to_string(),
            token: given["access_token"].as_str().unwrap().to_string(),
        }
    }

    /// The status, and the error the answer names.
    async fn post(&self, path: &str, body: &Json, id: &str) -> (u16, Json) {
        let mut ask = self
            .http
            .post(format!("{}{path}", self.base))
            .bearer_auth(&self.token)
            .json(body);
        if !id.is_empty() {
            ask = ask.header("Iya-Transaction-ID", id);
        }
        let answer = ask.send().await.unwrap();
        let status = answer.status().as_u16();
        let text = answer.text().await.unwrap();
        (status, serde_json::from_str(&text).unwrap_or(json!(text)))
    }

    async fn given(&self, operation: &str, kind: &str) -> String {
        let ask = json!({ "operation": operation, "type": kind });
        let path = "/admin-api/transactions";
        let (status, made) = self.post(path, &ask, "").await;
        assert_eq!(status, 200, "{operation}: {made}");
        made["transactionId"].as_str().unwrap().to_string()
    }
}

/// Every operation of `/admin-api` the model marks and this runtime has:
/// none acts without an identifier or with another's, and with its own it
/// answers for itself, once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_marked_operation_of_the_table_is_held_to_the_registry() {
    use sts_mgmt_api::operations::{Kind, OPERATIONS};
    let marked: Vec<_> = OPERATIONS
        .iter()
        .filter(|row| row.kind == Kind::Management)
        .filter_map(|row| {
            let kind = sts_core::transactions::declared("management", row.id)?;
            Some((row, kind))
        })
        .collect();
    assert_eq!(
        marked.len(),
        sts_core::transactions::marked("management").count()
    );
    for atomic in [false, true] {
        let settings = sts_core::settings::Settings::new(
            json!({
                "persistence": { "mode": "memory", "atomicUnits": atomic },
                "adminApi": { "clientSecret": "a secret of this test's" },
                "transactions": { "enforce": "on", "createsPerSubject": 1000 },
            }),
            crate::test_environment::dials_nobody(),
        );
        let stack = Stack::build(Arc::new(settings)).unwrap();
        stack.start().await.unwrap();
        let base = listening(&stack).await;
        let program = Program::of(&base, "a secret of this test's").await;
        let (mut held, mut absent) = (Vec::new(), Vec::new());
        for (row, kind) in &marked {
            let id = row.id;
            let ask = |with: String| {
                let program = &program;
                async move {
                    let (status, told) =
                        program.post(row.path, &json!({}), &with).await;
                    let error = told["error"].as_str().unwrap_or("");
                    (status, error.to_string(), told)
                }
            };
            let (status, error, _) = ask(String::new()).await;
            if sts_mgmt_api::routing::handler_of(row.operation).is_none() {
                assert_eq!(status, 404, "{id}");
                absent.push(id);
                continue;
            }
            let refused = (status, error.as_str());
            assert_eq!(refused, (400, "transaction_required"), "{id}");
            let (other, of) = marked.iter().find(|m| m.0.id != id).unwrap();
            let theirs = program.given(other.id, of).await;
            let (status, error, _) = ask(theirs).await;
            assert_eq!(status, 403, "{id}: {error}");
            let own = program.given(id, kind).await;
            let (status, error, told) = ask(own.clone()).await;
            assert!(!error.starts_with("transaction"), "{id}: {told}");
            let (again, error, _) = ask(own).await;
            let refused = (again, error.as_str());
            assert_eq!(refused, (409, "transaction_replay"), "{id}");
            held.push((id, status));
        }
        println!("atomicUnits {atomic}: held {held:?}; not here {absent:?}");
        assert!(held.len() > absent.len());
        stack.stop().await;
    }
}

fn a_browser() -> Caller {
    Caller {
        sub: "urn:uuid:alice".into(),
        realm: sts_core::realm::DEFAULT_ID.into(),
        sid: "a-session".into(),
        ..Caller::default()
    }
}

/// An operation that redeems, writes, and ends as `how` says.
async fn act(stack: Arc<Stack>, how: &str, request: Request) -> Response {
    let caller = a_browser();
    let ask = Ask {
        document: "authn",
        operation: PROBE,
        method: "POST",
        headers: request.headers(),
        caller: Some(&caller),
    };
    if let Err(refusal) = stack.transactions.enforce(&ask).await {
        let status = StatusCode::from_u16(refusal.status).unwrap();
        return (status, refusal.error).into_response();
    }
    stack.listener_keys.set("k", json!({ "written": true }));
    tokio::task::yield_now().await;
    match how {
        "500" => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        "panic" => panic!("the test's handler"),
        _ => StatusCode::OK.into_response(),
    }
}

/// THE REDEMPTION STANDS WHEN THE ACT DOES NOT, as Node's does: an act that
/// failed may have done something nobody can take back, so its identifier is
/// not good for another try, and its status says how it ended.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_redemption_outlives_an_act_that_was_undone() {
    for (atomic, how, answered, kept) in [
        (true, "200", 200, true),
        (true, "500", 500, false),
        (true, "panic", 500, false),
        (true, "refused", 503, false),
        (false, "500", 500, true),
        (false, "panic", 500, true),
    ] {
        let told = format!("atomicUnits {atomic}, {how}");
        let (stack, store) = stack(atomic).await;
        stack
            .settings
            .set_override("transactions.enforce", json!("on"))
            .unwrap();
        stack.listener_keys.delete("k");
        let caller = a_browser();
        let body = json!({ "operation": PROBE, "type": "api" });
        let made = stack
            .transactions
            .create("authn", Some(&caller), &body, &[])
            .await
            .unwrap();
        let id = made["transactionId"].as_str().unwrap().to_string();
        let send = || {
            let door = stack.clone();
            let routes = axum::Router::new().route(
                "/act",
                axum::routing::post(move |r: Request| act(door, how, r)),
            );
            let ask = Request::post("/act")
                .header("Iya-Transaction-ID", &id)
                .body(Body::empty())
                .unwrap();
            stack.guard(routes).oneshot(ask)
        };
        store.fails.store(how == "refused", Ordering::SeqCst);
        let answer = send().await.unwrap();
        assert_eq!(answer.status().as_u16(), answered, "{told}");
        drop(
            axum::body::to_bytes(answer.into_body(), 10_000)
                .await
                .unwrap(),
        );
        store.fails.store(false, Ordering::SeqCst);
        assert_eq!(stack.listener_keys.get("k").is_some(), kept, "{told}");

        let again = send().await.unwrap();
        assert_eq!(again.status().as_u16(), 409, "{told}");
        let asked = json!({ "statusHandle": made["statusHandle"] });
        let asking = async {
            loop {
                let registry = &stack.transactions;
                let now = registry.status(Some(&caller), &asked).await;
                let now = now.unwrap();
                if now["outcome"] != "PENDING" {
                    return now;
                }
                tokio::task::yield_now().await;
            }
        };
        let now = tokio::time::timeout(PATIENCE, asking).await.unwrap();
        let want = if answered == 200 {
            "COMPLETED"
        } else {
            "FAILED"
        };
        assert_eq!(now["outcome"], want, "{told}: {now}");
        stack.stop().await;
    }
}

#[tokio::test]
async fn the_scheduler_has_the_registrys_four_jobs() {
    let (stack, _) = stack(false).await;
    let known = stack.scheduler.job_ids();
    for job in sts_transactions::jobs::jobs(&stack.transactions) {
        assert!(known.contains(&job.id), "{}", job.id);
    }
    let ours = known.iter().filter(|id| id.starts_with("transactions."));
    assert_eq!(ours.count(), 4);
    stack.stop().await;
}
