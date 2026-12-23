// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The registry against Node: `transactions-node.json`, which
//! `tests/tools/transactions-vectors.js` writes from the real
//! `common/transactions.ts`, each scenario played again here step by step.
//!
//! With `STS_CRYPTO_VECTORS` set and the file missing the test fails; with
//! it unset it says that nothing was compared.

#![allow(clippy::unwrap_used)] // a test file

use std::collections::HashMap;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::Request;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Router;
use serde_json::{json, Map, Value as Json};
use sts_audit::AuditLog;
use sts_cluster::schedule::Schedule;
use sts_core::settings::Settings;
use sts_transactions::{
    exchange, jobs, Ask, Caller, Parts, Refusal, TokenSessions, Transactions,
};
use tower::ServiceExt;

fn vectors() -> Option<Json> {
    let Ok(dir) = std::env::var("STS_CRYPTO_VECTORS") else {
        eprintln!("STS_CRYPTO_VECTORS is unset; nothing compared");
        return None;
    };
    let path = std::path::Path::new(&dir).join("transactions-node.json");
    Some(serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap())
}

struct Sessions;

impl TokenSessions for Sessions {
    fn session_of(&self, _realm: &str, jti: &str) -> String {
        if jti.starts_with("bare") {
            return String::new();
        }
        format!("sid-{jti}")
    }
}

fn text(v: &Json) -> String {
    v.as_str().unwrap_or("").to_string()
}

fn caller_of(v: &Json) -> Option<Caller> {
    v.as_object()?;
    Some(Caller {
        sub: text(&v["sub"]),
        realm: text(&v["realm"]),
        client_id: text(&v["clientId"]),
        scopes: v["scopes"].as_array().unwrap().iter().map(text).collect(),
        jti: text(&v["jti"]),
        sid: text(&v["sid"]),
        program: v["program"] == json!(true),
    })
}

/// A refusal of create, status or revoke as Node's decision is.
fn decision(answered: Result<Json, Refusal>) -> Json {
    match answered {
        Ok(body) => json!({ "ok": true, "body": body }),
        Err(r) => {
            let mut out = json!({ "ok": false, "status": r.status,
                "code": r.code.as_str(), "errors": [r.sentence],
                "error": r.error });
            if let Some(challenge) = r.www_authenticate {
                out["wwwAuthenticate"] = json!(challenge);
            }
            if let Some(wait) = r.retry_after_s {
                out["retryAfterS"] = json!(wait);
            }
            out
        }
    }
}

/// The names the recording has for what is random.
#[derive(Default)]
struct Names(Vec<(String, String)>);

impl Names {
    fn know(&mut self, secret: &str, kind: &str, name: &str) {
        let digest =
            sts_crypto::jws_alg::Hash::Sha256.digest(secret.as_bytes());
        self.0
            .push((secret.to_string(), format!("{{{kind}:{name}}}")));
        self.0.push((
            sts_crypto::b64::encode(&digest),
            format!("{{{kind}Hash:{name}}}"),
        ));
    }

    fn named(&self, v: &Json) -> Json {
        let mut text = v.to_string();
        for (secret, name) in &self.0 {
            text = text.replace(secret, name);
        }
        serde_json::from_str(&text).unwrap()
    }

    fn real(&self, text: &str) -> String {
        let mut out = text.to_string();
        for (secret, name) in &self.0 {
            out = out.replace(name, secret);
        }
        out
    }
}

struct Played {
    registry: Arc<Transactions>,
    settings: Arc<Settings>,
    audit: Arc<AuditLog>,
    clock: Arc<AtomicI64>,
    names: Names,
    /// An answer not sent yet.
    held: Option<Response>,
}

/// The door: the operation of a step, asked and answered.
async fn act(registry: Arc<Transactions>, request: Request) -> Response {
    let step = request.extensions().get::<Json>().unwrap().clone();
    let caller = caller_of(&step["caller"]);
    let ask = Ask {
        document: step["document"].as_str().unwrap(),
        operation: step["operation"].as_str().unwrap(),
        method: step["method"].as_str().unwrap(),
        headers: request.headers(),
        caller: caller.as_ref(),
    };
    if let Err(r) = registry.enforce(&ask).await {
        let told = json!({ "allowed": false, "status": r.status,
            "code": r.code.as_str(), "errors": [r.sentence],
            "error": r.error, "redemptionId": null });
        return (StatusCode::BAD_REQUEST, axum::Json(told)).into_response();
    }
    let status = step["ends"].as_u64().unwrap_or(200) as u16;
    let answer = (
        StatusCode::from_u16(status).unwrap(),
        [("x-allowed", "1")],
        "sent",
    )
        .into_response();
    match step["mark"].as_str() {
        Some(code) => {
            sts_http::mark(answer, sts_core::errors::known(code).unwrap())
        }
        None => answer,
    }
}

impl Played {
    fn rows(&self) -> Vec<Json> {
        self.audit
            .local_events()
            .iter()
            .filter(|r| r.action.starts_with("transaction."))
            .map(|r| {
                json!({ "action": r.action, "outcome": r.outcome,
                    "errorCode": r.error_code, "actor": r.actor,
                    "target": r.target, "channel": r.channel,
                    "detail": r.detail, "summary": r.summary })
            })
            .collect()
    }

    /// Until the outcome's own row is there, which is written beside the
    /// answer.
    async fn settled(&self, before: usize) {
        for _ in 0..400 {
            let done = self.rows()[before..].iter().any(|r| {
                ["completed", "failed", "retired"]
                    .iter()
                    .any(|w| text(&r["action"]).ends_with(w))
            });
            if done {
                return;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }

    async fn enforce(&mut self, step: &Json) -> Json {
        let before = self.rows().len();
        let (door, layer) = (self.registry.clone(), self.registry.clone());
        let routes = Router::new()
            .fallback(move |request| act(door.clone(), request))
            .layer(axum::middleware::from_fn(move |request, next| {
                exchange::settled(layer.clone(), request, next)
            }));
        let id = self.names.real(step["id"].as_str().unwrap());
        let mut request = Request::post("/").extension(step.clone());
        if !id.is_empty() {
            request = request.header("Iya-Transaction-ID", id);
        }
        let request = request.body(Body::empty()).unwrap();
        let answer = routes.oneshot(request).await.unwrap();
        if !answer.headers().contains_key("x-allowed") {
            let body = axum::body::to_bytes(answer.into_body(), 10_000).await;
            return serde_json::from_slice(&body.unwrap()).unwrap();
        }
        let redemption = answer
            .headers()
            .get("iya-redemption-id")
            .map(|v| v.to_str().unwrap().to_string());
        if let Some(secret) = &redemption {
            let name = text(&step["id"]);
            let name = name.trim_start_matches("{id:").trim_end_matches('}');
            self.names
                .0
                .push((secret.clone(), format!("{{redemption:{name}}}")));
        }
        let told = json!({ "allowed": true, "redemptionId": redemption });
        match step["ends"].as_str() {
            Some("closed") => drop(answer),
            Some(_) => {
                self.held = Some(answer);
                return told;
            }
            None => {
                axum::body::to_bytes(answer.into_body(), 100).await.unwrap();
            }
        }
        if redemption.is_some() {
            self.settled(before).await;
        }
        told
    }

    async fn step(&mut self, step: &Json) -> Json {
        let caller = caller_of(&step["caller"]);
        let body = self.names.real(&step["body"].to_string());
        let body: Json = serde_json::from_str(&body).unwrap();
        let registry = self.registry.clone();
        match step["act"].as_str().unwrap() {
            "pass" => {
                let by = step["seconds"].as_i64().unwrap() * 1000;
                self.clock.fetch_add(by, Ordering::SeqCst);
                Json::Null
            }
            "set" => {
                self.settings
                    .set_override(
                        step["key"].as_str().unwrap(),
                        step["value"].clone(),
                    )
                    .unwrap();
                Json::Null
            }
            "sweep" => json!(match step["which"].as_str().unwrap() {
                "expire" => registry.expire().await,
                "purgeBodies" => registry.purge_bodies().await,
                "purgeTombstones" => registry.purge_tombstones().await,
                _ => registry.retire_pending().await,
            }
            .unwrap()),
            "settle" => {
                let answer = self.held.take().unwrap();
                axum::body::to_bytes(answer.into_body(), 100).await.unwrap();
                tokio::time::sleep(Duration::from_millis(50)).await;
                Json::Null
            }
            "enforce" => self.enforce(step).await,
            "status" => decision(registry.status(caller.as_ref(), &body).await),
            "revoke" => decision(registry.revoke(caller.as_ref(), &body).await),
            _ => {
                let scopes = step["scopes"].as_array().unwrap();
                let scopes: Vec<&str> =
                    scopes.iter().filter_map(Json::as_str).collect();
                let made = registry
                    .create(
                        step["document"].as_str().unwrap(),
                        caller.as_ref(),
                        &body,
                        &scopes,
                    )
                    .await;
                if let Ok(body) = &made {
                    let name = step["name"].as_str().unwrap();
                    let of = |member: &str| text(&body[member]);
                    self.names.know(&of("transactionId"), "id", name);
                    self.names.know(&of("statusHandle"), "handle", name);
                }
                decision(made)
            }
        }
    }
}

fn play(start: i64) -> Played {
    let settings = Arc::new(Settings::new(Json::Null, HashMap::new()));
    settings
        .set_override("transactions.enforce", json!("on"))
        .unwrap();
    let clock = Arc::new(AtomicI64::new(start));
    let now = clock.clone();
    let parts = Parts::alone(settings.clone());
    let audit = parts.audit.clone();
    Played {
        registry: Transactions::new(Parts {
            sessions: Arc::new(Sessions),
            now: Arc::new(move || now.load(Ordering::SeqCst)),
            ..parts
        }),
        settings,
        audit,
        clock,
        names: Names::default(),
        held: None,
    }
}

#[tokio::test]
async fn rust_answers_every_step_as_node_did() {
    let Some(v) = vectors() else {
        return;
    };
    let mut differ = Vec::new();
    let mut steps = 0;
    for scenario in v["scenarios"].as_array().unwrap() {
        let mut p = play(scenario["start"].as_i64().unwrap());
        for (n, one) in scenario["steps"].as_array().unwrap().iter().enumerate()
        {
            steps += 1;
            let before = p.rows().len();
            let answer = p.step(&one["step"]).await;
            let answer = p.names.named(&answer);
            let rows = p.names.named(&json!(p.rows()[before..]));
            for (what, got, want) in [
                ("answer", &answer, &one["answer"]),
                ("audit", &rows, &one["audit"]),
            ] {
                if got != want {
                    differ.push(format!(
                        "{} #{n} {}: {what}\n  rust {got}\n  node {want}",
                        scenario["name"], one["step"]
                    ));
                }
            }
        }
    }
    assert!(steps > 150, "only {steps} steps were recorded");
    assert!(differ.is_empty(), "{}", differ.join("\n"));
}

#[test]
fn the_jobs_are_nodes() {
    let Some(v) = vectors() else {
        return;
    };
    let registry = play(0).registry;
    let ours: Vec<Json> = jobs::jobs(&registry)
        .iter()
        .map(|job| {
            let Schedule::Every(every) = &job.schedule else {
                panic!("{} is not periodic", job.id);
            };
            let mut one = Map::new();
            one.insert("id".into(), json!(job.id));
            one.insert("title".into(), json!(job.title));
            one.insert("describe".into(), json!(job.describe));
            one.insert("owner".into(), json!(job.owner));
            one.insert("everyMs".into(), json!(every() as i64));
            let off = job.off.as_ref().unwrap();
            one.insert("off".into(), json!(off("default").unwrap()));
            Json::Object(one)
        })
        .collect();
    assert_eq!(json!(ours), v["jobs"]);
}
