// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What happens beside an act on a partner's stream, which nobody outside
//! can bring about: a change under it, another node's, and a process that
//! stopped. The acts themselves are `tests/protocol/
//! sts_ssf_partner_stream.js`'s.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use axum::extract::{Query, State};
use axum::http::{Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json as Body;
use sts_core::errors::codes;
use sts_guards::databases::Database;
use tokio::sync::Semaphore;

use super::door_tests::plain;
use super::*;

const INTENTS: &str = "persistence.remoteIntents";
const JOB: &str = "persistence.remote-compensate";
const PATIENCE: Duration = Duration::from_secs(60);

/// A transmitter with its streams.
struct Partner {
    url: String,
    streams: Mutex<HashMap<String, Json>>,
    made: AtomicUsize,
    asked: Mutex<Vec<(Method, String, Json)>>,
    /// How many requests about a stream may be answered.
    lets: Semaphore,
    /// What a deletion answers instead.
    refuses: Mutex<Option<StatusCode>>,
}

type At = State<Arc<Partner>>;

async fn configuration(State(tx): At) -> Body<Json> {
    let at = |path: &str| format!("{}{path}", tx.url);
    Body(json!({
        "issuer": tx.url, "jwks_uri": at("/jwks"),
        "configuration_endpoint": at("/stream"),
        "status_endpoint": at("/status"),
        "delivery_methods_supported": [POLL],
    }))
}

async fn stream(
    State(tx): At,
    method: Method,
    Query(query): Query<HashMap<String, String>>,
    body: Option<Body<Json>>,
) -> Response {
    let body = body.map_or(Json::Null, |body| body.0);
    let id = query.get("stream_id").cloned().unwrap_or_default();
    let row = (method.clone(), id.clone(), body.clone());
    tx.asked.lock().unwrap().push(row);
    tx.lets.acquire().await.unwrap().forget();
    let mut streams = tx.streams.lock().unwrap();
    if method == Method::POST {
        let id = format!("s-{}", tx.made.fetch_add(1, Ordering::SeqCst) + 1);
        let one = json!({
            "stream_id": id, "aud": "us", "description": body["description"],
            "delivery": { "method": POLL,
                          "endpoint_url": format!("{}/poll", tx.url) } });
        streams.insert(id, one.clone());
        return (StatusCode::CREATED, Body(one)).into_response();
    }
    if method == Method::DELETE {
        if let Some(status) = *tx.refuses.lock().unwrap() {
            return status.into_response();
        }
        return match streams.remove(&id) {
            Some(_) => StatusCode::NO_CONTENT.into_response(),
            None => StatusCode::NOT_FOUND.into_response(),
        };
    }
    Body(json!(streams.values().collect::<Vec<_>>())).into_response()
}

impl Partner {
    async fn start() -> Arc<Partner> {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tx = Arc::new(Partner {
            url: format!("http://{}", listener.local_addr().unwrap()),
            streams: Mutex::default(),
            made: AtomicUsize::new(0),
            asked: Mutex::default(),
            lets: Semaphore::new(0),
            refuses: Mutex::default(),
        });
        let routes = axum::Router::new()
            .route(
                "/.well-known/ssf-configuration",
                axum::routing::get(configuration),
            )
            .route(
                "/jwks",
                axum::routing::get(|| async { Body(json!({ "keys": [] })) }),
            )
            .route("/stream", axum::routing::any(stream))
            .with_state(tx.clone());
        tokio::spawn(async move {
            axum::serve(listener, routes).await.unwrap();
        });
        tx
    }

    fn lets_everything(&self) {
        self.lets.add_permits(1000);
    }

    /// Once it was asked this many things about its streams.
    async fn was_asked(&self, times: usize) {
        let wait = async {
            while self.asked.lock().unwrap().len() < times {
                tokio::task::yield_now().await;
            }
        };
        let came = tokio::time::timeout(PATIENCE, wait).await;
        assert!(came.is_ok(), "the partner was not asked");
    }

    fn holds(&self) -> Vec<String> {
        self.streams.lock().unwrap().keys().cloned().collect()
    }
}

impl Service {
    /// A relationship whose partner this is.
    fn partnered(&self, id: &str, tx: &Partner, scope: &str) {
        self.put(
            "federations",
            &format!("cn={id}"),
            &[
                ("cn", id),
                ("fedprotocol", "oidc"),
                ("fedsignalsenabled", "TRUE"),
                ("fedrole", "service-provider"),
                ("fedenabled", "TRUE"),
                ("fedpeer", &tx.url),
                ("fedsignalsbearer", "a-bearer"),
                ("fedsignalsscope", scope),
            ],
        );
    }

    async fn acts(&self, id: &str, action: &str) -> (u16, Json) {
        let path = format!("/admin-api/federation/signals-{action}");
        self.admin_act(path, json!({ "id": id })).await
    }

    fn stream_of(&self, id: &str) -> String {
        let rows = self.rows("ssf.relationshipStreams");
        let row = rows.into_iter().find(|(key, _)| key == id);
        let id = row.map(|(_, row)| row["streamId"].clone());
        id.and_then(|id| id.as_str().map(str::to_string))
            .unwrap_or_default()
    }

    fn intended(&self, row: Json) {
        let rows = self.stack.handles.handle_for(INTENTS).unwrap();
        let id = row["id"].as_str().unwrap().to_string();
        rows.access.restore("default", &id, row);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relationship_changed_meanwhile_keeps_nothing_and_leaves_nothing() {
    for units in [false, true] {
        let on = Arc::new(Service::start(plain(units)).await);
        let tx = Partner::start().await;
        on.partnered("p", &tx, "one");
        let act = tokio::spawn({
            let on = on.clone();
            async move { on.acts("p", "create-stream").await }
        });
        tx.was_asked(1).await;
        on.partnered("p", &tx, "another");
        tx.lets_everything();
        let (code, said) = act.await.unwrap();
        assert_eq!(code, 400, "{said}");
        assert!(said.to_string().contains("changed while"), "{said}");
        // It was made there, and is there no longer.
        assert_eq!(tx.made.load(Ordering::SeqCst), 1);
        assert!(tx.holds().is_empty());
        assert_eq!(on.stream_of("p"), "");
        assert!(on.rows(INTENTS).is_empty());
        assert_eq!(on.acts("p", "create-stream").await.0, 200);
        assert_eq!(tx.holds(), [on.stream_of("p")]);
        Arc::into_inner(on).unwrap().stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_change_at_once_is_not_sent() {
    for units in [false, true] {
        let on = Arc::new(Service::start(plain(units)).await);
        let tx = Partner::start().await;
        on.partnered("p", &tx, "one");
        let first = tokio::spawn({
            let on = on.clone();
            async move { on.acts("p", "create-stream").await }
        });
        tx.was_asked(1).await;
        let (code, said) = on.acts("p", "create-stream").await;
        assert_eq!(code, 400, "{said}");
        assert!(said.to_string().contains("being made or undone"), "{said}");
        assert_eq!(tx.asked.lock().unwrap().len(), 1);
        tx.lets_everything();
        let (code, said) = first.await.unwrap();
        assert_eq!(code, 200, "{said}");
        assert_eq!(tx.holds(), [on.stream_of("p")]);
        Arc::into_inner(on).unwrap().stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_a_stopped_process_left_is_undone_at_the_partner() {
    let on = Service::start(plain(false)).await;
    // The job's own first run would undo what the test counts.
    on.stack.scheduler.stop();
    let a_minute = std::time::Duration::from_secs(60);
    assert_eq!(on.stack.scheduler.ended(a_minute).await, 0);
    let tx = Partner::start().await;
    tx.lets_everything();
    on.partnered("p", &tx, "one");
    assert_eq!(on.acts("p", "discover").await.0, 200);
    let now = chrono::Utc::now().timestamp_millis();
    let left = |id: &str, at: i64| {
        let stream = format!("of-{id}");
        let theirs = json!({ "stream_id": stream,
                             "description": format!("ours ({id})") });
        tx.streams.lock().unwrap().insert(stream, theirs);
        on.intended(json!({
            "id": id, "kind": "ssf.create-stream", "target": "p", "at": at,
            "state": "intended", "attempts": 0, "nextAt": 0, "secret": "",
            "data": { "endpoint": format!("{}/stream", tx.url) } }));
    };
    // One that is still being made is left alone.
    left("fresh", now);
    left("stale", now - 600_000);
    *tx.refuses.lock().unwrap() = Some(StatusCode::SERVICE_UNAVAILABLE);
    let ran = on.run_job(JOB).await;
    assert_eq!(ran["retry"], 1, "{ran}");
    let row = |id: &str| {
        let rows = on.rows(INTENTS);
        rows.into_iter()
            .find(|(key, _)| key == id)
            .map(|(_, row)| row)
    };
    let stale = row("stale").unwrap();
    assert_eq!(stale["attempts"], 1);
    assert!(stale["nextAt"].as_f64().unwrap() > now as f64);
    // Not before its time.
    assert_eq!(on.run_job(JOB).await["retry"], 0);
    let due = |attempts: u64| {
        let mut row = row("stale").unwrap();
        row["nextAt"] = json!(0);
        row["attempts"] = json!(attempts);
        on.intended(row);
    };
    due(1);
    *tx.refuses.lock().unwrap() = None;
    let ran = on.run_job(JOB).await;
    assert_eq!(ran["settled"], 1, "{ran}");
    assert_eq!(tx.holds(), ["of-fresh"]);
    assert!(row("stale").is_none() && row("fresh").is_some());

    // One that cannot be undone is given up, and said.
    left("stale", now - 600_000);
    *tx.refuses.lock().unwrap() = Some(StatusCode::SERVICE_UNAVAILABLE);
    due(7);
    assert_eq!(on.run_job(JOB).await["settled"], 1);
    assert!(row("stale").is_none());
    let rows = on.stack.audit.list();
    let given_up = rows.iter().any(|row| {
        serde_json::to_value(row).unwrap()["errorCode"]
            == codes::STS_STORE_0213.as_str()
    });
    assert!(given_up);
    on.stop().await;
}

/// Two nodes of one cluster on the services' database, each asked for the
/// stream at once: one stream is left at the partner, and it is the one that
/// is held.
async fn at_two_nodes(units: bool) {
    let Some(url) = Database::Services.address() else {
        return;
    };
    let run = sts_crypto::random::random_uuid().unwrap();
    let kek = std::env::temp_dir().join(format!("sts-act-kek-{run}"));
    std::fs::write(&kek, "00".repeat(32)).unwrap();
    let more = |name: &str| {
        let mut out = plain(units);
        out["persistence"]["mode"] = json!("postgres");
        out["persistence"]["databaseUrl"] = json!(url);
        out["persistence"]["databaseTlsRejectUnauthorized"] = json!(false);
        out["cluster"] = json!({ "mode": "active-active",
                                 "nodeName": format!("{name}-{run}") });
        out["keys"] = json!({ "source": "persisted", "kekProvider": "file",
                              "kekFile": kek.to_str().unwrap() });
        out["global"] = json!({ "publicBaseUrl": "http://sts.example" });
        out
    };
    let nodes = [
        Arc::new(Service::start(more("one")).await),
        Arc::new(Service::start(more("two")).await),
    ];
    let tx = Partner::start().await;
    tx.lets_everything();
    for n in 0..5 {
        let id = format!("p-{n}-{run}");
        for on in &nodes {
            on.partnered(&id, &tx, "one");
        }
        let asked: Vec<_> = nodes
            .iter()
            .map(|on| {
                let (on, id) = (on.clone(), id.clone());
                tokio::spawn(async move { on.acts(&id, "create-stream").await })
            })
            .collect();
        let mut made = 0;
        for one in asked {
            let (code, said) = one.await.unwrap();
            assert!(code == 200 || code == 400, "{code} {said}");
            made += usize::from(code == 200);
        }
        assert!(made <= 1, "both were told that they made it");
        // Where each was in the other's way, the next has it for itself.
        if made == 0 {
            let (code, said) = nodes[0].acts(&id, "create-stream").await;
            assert_eq!(code, 200, "{said}");
        }
        let left = tx.holds();
        assert_eq!(left.len(), 1, "{left:?}");
        let same = async {
            while nodes.iter().any(|on| on.stream_of(&id) != left[0]) {
                tokio::task::yield_now().await;
            }
        };
        let came = tokio::time::timeout(PATIENCE, same).await;
        assert!(came.is_ok(), "the nodes hold another stream");
        tx.streams.lock().unwrap().clear();
    }
    for on in nodes {
        Arc::into_inner(on).unwrap().stop().await;
    }
    std::fs::remove_file(kek).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stream_asked_for_at_two_nodes_at_once_is_one() {
    for units in [false, true] {
        at_two_nodes(units).await;
    }
}
