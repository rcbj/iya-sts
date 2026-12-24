// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! One registry in a database, asked by several nodes over loopback HTTP
//! (what `tests/transaction_registry_sql.js` holds Node's to): one of many
//! redeems wins wherever they are sent, and what is left when the node that
//! redeemed is gone.
//!
//! `STS_TEST_DATABASE_URL` and `STS_TEST_MARIADB_URL` name databases built
//! from the two `schema.sql` files. An engine with no URL is said to be
//! unchecked, and passes. Every row is a realm's named for the run, but for
//! the sweeps', which are the whole table's.
//!
//! With `STS_TEST_NODE_TRANSACTIONS` set too (a command: `node` and the path
//! of `tests/tools/transactions-interop.js`, which is handed the engine's
//! URL as its `STS_TEST_DATABASE_URL`), Node's own registry is a third node
//! on the same rows.

#![allow(clippy::unwrap_used)] // a test file

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::Router;
use serde_json::{json, Value as Json};
use sts_core::settings::Settings;
use sts_guards::databases::{self, Database};
use sts_store::mariadb::MariadbDriver;
use sts_store::postgres::PostgresDriver;
use sts_store::transactions::{Bound, TransactionRows};
use sts_store::Driver;
use sts_transactions::{
    exchange, Ask, Caller, Parts, TokenSessions, Transactions,
};
use tokio::sync::Barrier;

const PROBE: &str = "postTransactionsProbe";
const RACERS: usize = 16;

/// The two engines' tests sweep whole tables.
static TURN: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[derive(Clone, Copy, Debug)]
enum Engine {
    Postgres,
    Mariadb,
}

impl Engine {
    fn url(self) -> Option<String> {
        match self {
            Engine::Postgres => Database::Postgres.address(),
            Engine::Mariadb => Database::Mariadb.address(),
        }
    }

    async fn driver(self, url: &str) -> Arc<dyn Driver> {
        let driver: Arc<dyn Driver> = match self {
            Engine::Postgres => {
                Arc::new(PostgresDriver::new(url, false, 8).unwrap())
            }
            Engine::Mariadb => {
                Arc::new(MariadbDriver::new(url, false, "", 8).unwrap())
            }
        };
        driver.open().await.unwrap();
        driver
    }
}

struct Sessions;

impl TokenSessions for Sessions {
    fn session_of(&self, _realm: &str, jti: &str) -> String {
        format!("sid-{jti}")
    }
}

/// One node: its own connections, its own registry, its own port.
struct Node {
    registry: Arc<Transactions>,
    driver: Arc<dyn Driver>,
    url: String,
    ran: Arc<AtomicUsize>,
    http: reqwest::Client,
    serving: tokio::task::JoinHandle<()>,
}

fn caller(realm: &str, who: &str) -> Caller {
    Caller {
        sub: who.to_string(),
        realm: realm.to_string(),
        client_id: "sts-user-portal".into(),
        scopes: vec!["account:manage".into()],
        jti: format!("jti-{who}"),
        ..Caller::default()
    }
}

async fn act(
    registry: Arc<Transactions>,
    ran: Arc<AtomicUsize>,
    headers: HeaderMap,
) -> Response {
    let of = |name: &str| headers[name].to_str().unwrap().to_string();
    let who = caller(&of("x-realm"), &of("x-who"));
    let ask = Ask {
        document: "account",
        operation: PROBE,
        method: "POST",
        headers: &headers,
        caller: Some(&who),
    };
    if let Err(refusal) = registry.enforce(&ask).await {
        let status = StatusCode::from_u16(refusal.status).unwrap();
        return (status, axum::Json(refusal.body())).into_response();
    }
    ran.fetch_add(1, Ordering::SeqCst);
    if headers.contains_key("x-stay") {
        std::future::pending::<()>().await;
    }
    axum::Json(json!({ "ok": true })).into_response()
}

impl Node {
    async fn start(engine: Engine, database: &str) -> Node {
        let settings = Arc::new(Settings::new(Json::Null, HashMap::new()));
        settings
            .set_override("transactions.enforce", json!("on"))
            .unwrap();
        let driver = engine.driver(database).await;
        let registry = Transactions::new(Parts {
            driver: Some(driver.clone()),
            sessions: Arc::new(Sessions),
            ..Parts::alone(settings)
        });
        let ran: Arc<AtomicUsize> = Arc::default();
        let (door, layer, count) =
            (registry.clone(), registry.clone(), ran.clone());
        let routes = Router::new()
            .route(
                "/act",
                post(move |headers| act(door.clone(), count.clone(), headers)),
            )
            .layer(axum::middleware::from_fn(move |request, next| {
                exchange::settled(layer.clone(), request, next)
            }));
        let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await;
        let socket = socket.unwrap();
        let url = format!("http://{}/act", socket.local_addr().unwrap());
        let serving = tokio::spawn(async move {
            axum::serve(socket, routes).await.unwrap();
        });
        Node {
            registry,
            driver,
            url,
            ran,
            http: reqwest::Client::new(),
            serving,
        }
    }

    fn rows(&self) -> &dyn TransactionRows {
        self.driver.transactions().unwrap()
    }

    async fn issued(&self, who: &Caller) -> (String, String) {
        let body = json!({ "operation": PROBE, "type": "api" });
        let made = self.registry.create("account", Some(who), &body, &[]).await;
        let made = made.unwrap();
        let of = |name: &str| made[name].as_str().unwrap().to_string();
        (of("transactionId"), of("statusHandle"))
    }

    fn request(&self, id: &str, who: &Caller) -> reqwest::RequestBuilder {
        self.http
            .post(&self.url)
            .header("x-realm", &who.realm)
            .header("x-who", &who.sub)
            .header("iya-transaction-id", id)
    }

    async fn asked(&self, id: &str, who: &Caller) -> (u16, String) {
        let answer = self.request(id, who).send().await.unwrap();
        let status = answer.status().as_u16();
        let body: Json = answer.json().await.unwrap();
        (status, body["error"].as_str().unwrap_or("").to_string())
    }

    async fn seen(&self, who: &Caller, handle: &str) -> Json {
        let body = json!({ "statusHandle": handle });
        self.registry.status(Some(who), &body).await.unwrap()
    }

    async fn outcome(&self, who: &Caller, handle: &str) -> String {
        for _ in 0..400 {
            let seen = self.seen(who, handle).await;
            if seen["outcome"] != json!("PENDING") {
                return seen["outcome"].as_str().unwrap_or("").to_string();
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        "PENDING".into()
    }
}

fn hash(secret: &str) -> String {
    let digest = sts_crypto::jws_alg::Hash::Sha256.digest(secret.as_bytes());
    sts_crypto::b64::encode(&digest)
}

fn secret() -> String {
    sts_crypto::b64::encode(&sts_crypto::random::random_bytes(32).unwrap())
}

fn lost(word: &str) -> impl Fn(&(u16, String)) -> bool + '_ {
    move |(status, said)| (*status, said.as_str()) == (409, word)
}

/// Sixteen presentations at once, sent to these nodes in turn.
async fn race(nodes: &[Arc<Node>], id: &str, who: &Caller) {
    let gate = Arc::new(Barrier::new(RACERS));
    let runs: Vec<_> = (0..RACERS)
        .map(|n| {
            let (node, gate) = (nodes[n % nodes.len()].clone(), gate.clone());
            let (id, who) = (id.to_string(), who.clone());
            tokio::spawn(async move {
                gate.wait().await;
                node.asked(&id, &who).await
            })
        })
        .collect();
    let mut answers = Vec::new();
    for run in runs {
        answers.push(run.await.unwrap());
    }
    answers.retain(|a| *a != (200, String::new()));
    assert_eq!(answers.len(), RACERS - 1, "{answers:?}");
    assert!(
        answers.iter().all(lost("transaction_replay")),
        "{answers:?}"
    );
}

async fn against(engine: Engine) {
    let Some(url) = engine.url() else {
        return;
    };
    let _turn = TURN.lock().await;
    let one = Arc::new(Node::start(engine, &url).await);
    let two = Arc::new(Node::start(engine, &url).await);
    let realm = format!("txn-{}", hash(&secret())[..8].to_lowercase());

    // ONE OF SIXTEEN, at one node and at two.
    for round in 0..25 {
        let who = caller(&realm, &format!("race-{round}"));
        let (id, handle) = one.issued(&who).await;
        let nodes = [one.clone(), two.clone()];
        race(&nodes[..1 + round % 2], &id, &who).await;
        assert_eq!(two.outcome(&who, &handle).await, "COMPLETED");
    }
    let ran = one.ran.load(Ordering::SeqCst) + two.ran.load(Ordering::SeqCst);
    assert_eq!(ran, 25);

    // SOMEBODY ELSE, asked at the other node, spends nothing.
    let alice = caller(&realm, "alice");
    let (id, handle) = one.issued(&alice).await;
    let refused = two.asked(&id, &caller(&realm, "mallory")).await;
    assert_eq!(refused, (403, "transaction_context".into()));
    assert_eq!(two.seen(&alice, &handle).await["redemption"], "ISSUED");
    let refused = two.asked(&secret(), &alice).await;
    assert_eq!(refused, (400, "transaction_unknown".into()));

    // THE DATABASE'S CLOCK SAYS WHAT HAS EXPIRED, swept or not.
    let late = secret();
    let bound = Bound {
        kind: "api".into(),
        realm: realm.clone(),
        client_id: alice.client_id.clone(),
        subject: alice.sub.clone(),
        session_id: format!("sid-{}", alice.jti),
        operation: PROBE.into(),
        resource: String::new(),
    };
    let rows = one.rows();
    let put = rows.insert(&hash(&late), &hash(&secret()), &bound, 1).await;
    assert!(put.unwrap());
    // The same hash again is not a second row.
    let put = rows.insert(&hash(&late), &hash(&secret()), &bound, 1).await;
    assert!(!put.unwrap());
    tokio::time::sleep(Duration::from_millis(20)).await;
    let refused = two.asked(&late, &alice).await;
    assert_eq!(refused, (400, "transaction_expired".into()));
    assert!(two.registry.expire().await.unwrap() >= 1);
    let refused = one.asked(&late, &alice).await;
    assert_eq!(refused, (400, "transaction_expired".into()));

    // A NODE THAT ENDS IN THE MIDDLE leaves the identifier used, and nobody
    // to say what became of it until the retire job does.
    let three = Node::start(engine, &url).await;
    let (id, handle) = three.issued(&alice).await;
    let stays = three.request(&id, &alice).header("x-stay", "1").send();
    let stays = tokio::spawn(stays);
    while three.ran.load(Ordering::SeqCst) == 0 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    // Its connections go before it can write.
    three.driver.close().await.unwrap();
    three.serving.abort();
    stays.abort();
    let refused = one.asked(&id, &alice).await;
    assert_eq!(refused, (409, "transaction_replay".into()));
    let four = Node::start(engine, &url).await;
    let refused = four.asked(&id, &alice).await;
    assert_eq!(refused, (409, "transaction_replay".into()));
    let seen = four.seen(&alice, &handle).await;
    assert_eq!(seen["redemption"], "REDEEMED");
    assert_eq!(seen["outcome"], "PENDING");
    assert_eq!(rows.retire_pending(60_000).await.unwrap(), 0);
    assert!(rows.retire_pending(1).await.unwrap() >= 1);
    assert_eq!(one.outcome(&alice, &handle).await, "UNKNOWN");

    // HOW MANY ARE LIVE, a realm's own and no further than asked.
    let counted = format!("{realm}-n");
    let who = caller(&counted, "many");
    for _ in 0..5 {
        one.issued(&who).await;
    }
    assert_eq!(rows.count_live(&counted, 100).await.unwrap(), 5);
    assert_eq!(rows.count_live(&counted, 3).await.unwrap(), 3);
    assert_eq!(rows.count_live("nobody", 3).await.unwrap(), 0);

    node_beside(&one, &realm, &url).await;

    // A FINISHED ROW COMES DOWN TO ITS HASH, which is still used.
    let (id, _) = one.issued(&alice).await;
    assert_eq!(two.asked(&id, &alice).await.0, 200);
    // However long the last of them takes to be old enough.
    let until = Instant::now() + Duration::from_secs(20);
    let mut purged = rows.purge_bodies(1).await.unwrap();
    let mut stone = rows.by_id(&hash(&id)).await.unwrap().unwrap();
    while stone.redemption != "TOMBSTONE" && Instant::now() < until {
        tokio::time::sleep(Duration::from_millis(20)).await;
        purged += rows.purge_bodies(1).await.unwrap();
        stone = rows.by_id(&hash(&id)).await.unwrap().unwrap();
    }
    assert_eq!(stone.redemption, "TOMBSTONE");
    assert!(purged >= 27, "{purged}");
    assert_eq!(stone.bound, Bound::default());
    let refused = two.asked(&id, &alice).await;
    assert_eq!(refused, (409, "transaction_replay".into()));
    assert!(rows.trim_tombstones(1).await.unwrap_or_default() < 100);
    tokio::time::sleep(Duration::from_millis(5)).await;
    rows.purge_tombstones(1).await.unwrap();
    let refused = two.asked(&id, &alice).await;
    assert_eq!(refused, (400, "transaction_unknown".into()));

    // A STORE THAT CANNOT BE ASKED refuses.
    four.driver.close().await.unwrap();
    let (id, handle) = one.issued(&alice).await;
    let refused = four.asked(&id, &alice).await;
    assert_eq!(refused, (503, "transaction_unavailable".into()));
    assert_eq!(one.seen(&alice, &handle).await["redemption"], "ISSUED");
}

/// Node's own registry over the same rows: what one issues the other
/// redeems, and neither redeems what the other has.
async fn node_beside(node: &Node, realm: &str, url: &str) {
    let Some(command) = databases::node_transactions() else {
        return;
    };
    let asked = |verb: &str, id: &str| {
        let who = "both";
        let asked = format!("{command} {verb} {realm} {who} {id}");
        let out = databases::shell_over(&asked, url).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        let last = text.lines().last().unwrap_or("");
        serde_json::from_str::<Json>(last).unwrap_or_else(|e| {
            panic!("{e}: {text}{}", String::from_utf8_lossy(&out.stderr))
        })
    };
    let who = caller(realm, "both");
    // Node issues, this redeems, Node refuses it.
    let made = asked("create", "");
    let id = made["transactionId"].as_str().unwrap();
    let handle = made["statusHandle"].as_str().unwrap();
    assert_eq!(node.seen(&who, handle).await["redemption"], "ISSUED");
    assert_eq!(node.asked(id, &who).await.0, 200);
    assert_eq!(node.outcome(&who, handle).await, "COMPLETED");
    assert_eq!(asked("enforce", id)["code"], "STS-TXN-0010");
    let seen = asked("status", handle);
    assert_eq!(seen, node.seen(&who, handle).await);
    // And the other way round.
    let (id, handle) = node.issued(&who).await;
    assert_eq!(asked("enforce", &id)["allowed"], json!(true));
    let refused = node.asked(&id, &who).await;
    assert_eq!(refused, (409, "transaction_replay".into()));
    assert_eq!(node.outcome(&who, &handle).await, "COMPLETED");
    let (id, handle) = node.issued(&who).await;
    assert_eq!(asked("revoke", &handle), json!({ "ok": true }));
    let refused = node.asked(&id, &who).await;
    assert_eq!(refused, (400, "transaction_revoked".into()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn on_postgresql() {
    against(Engine::Postgres).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn on_mariadb() {
    against(Engine::Mariadb).await;
}
