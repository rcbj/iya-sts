// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! AN ACCESS REQUEST AT TWO NODES of one cluster, each a whole service over
//! one database that hears of the other's rows only when the test says so:
//! one decision of any number is made, and one callback of it is sent.

#![allow(clippy::unwrap_used)] // tests

use std::sync::Arc;

use axum::body::Body;
use axum::http::Request;
use serde_json::{json, Value as Json};
use sts_cluster::schedule::RunContext;
use sts_core::realm;
use sts_guards::databases::Database;

use crate::standing_tests::{
    started, store, world_of, Answer, World, ADMINISTRATORS, HOST, REALM,
};

const TASKS: &str = "authzen.accessRequests";
const ROUNDS: usize = 8;

/// A request that waits for an administrator; nobody listens at its
/// callback.
fn waiting(id: &str, callback: &Json) -> Json {
    let now = chrono::Utc::now().timestamp();
    json!({
        "id": id, "status": "pending", "realm": "",
        "base": format!("http://{HOST}"), "requester": "pep",
        "requesterKind": "client", "client": null, "application": "app",
        "evaluationId": format!("evl_{id}"),
        "subject": { "type": "user", "id": "carol" },
        "resource": { "type": "doc", "id": "1" },
        "action": { "name": "read" }, "context": {}, "contextMembers": [],
        "terms": { "roles": ["ADMIN_WRITE"], "groups": [], "owners": false,
                   "maxSeconds": 0, "emergency": false,
                   "contextMembers": [], "template": "", "reason": "" },
        "requestedUntil": 0, "emergency": false, "justification": "",
        "entitlement": "", "entitlementScope": "", "callback": callback,
        "createdAt": now, "expiresAt": now + 600, "keepUntil": now + 7_200,
        "approval": null, "decidedBy": "", "idempotency": null,
    })
}

impl World {
    /// One act of the management API upon a request.
    async fn does(&self, token: &str, act: &str, id: &str) -> Answer {
        let body = json!({ "request": id }).to_string();
        let path = format!("/admin-api/xacml/authzen/{act}-access-request");
        let ask = Request::post(path)
            .header("host", HOST)
            .header("content-type", "application/json")
            .header("content-length", body.len())
            .header("authorization", format!("Bearer {token}"));
        self.send(ask.body(Body::from(body)).unwrap()).await
    }

    async fn hears(&self) {
        self.stack.persistence.flush().await.unwrap();
        self.stack.persistence.pull_changes().await.unwrap();
    }

    fn row(&self, id: &str) -> Json {
        let tasks = self.stack.handles.handle_for(TASKS).unwrap();
        tasks.access.read(REALM, id).unwrap()
    }

    /// Written as a caller of the store writes it.
    async fn asks(&self, id: &str, callback: &Json) {
        let tasks = self.stack.handles.handle_for(TASKS).unwrap();
        let row = waiting(id, callback);
        tasks.access.write(REALM, id, Some(row)).unwrap();
        self.stack.persistence.flush().await.unwrap();
    }

    /// One run of the job of the access requests.
    async fn sweeps(&self) {
        let jobs = self.stack.families.jobs().into_iter();
        let mut jobs = jobs.filter(|job| job.id == "authzen.access-requests");
        let run = jobs.next().unwrap().run.unwrap();
        let context = RunContext {
            realm: REALM.into(),
            run_id: "one".into(),
            trigger: "manual".into(),
            params: json!({}),
            still_owner: Arc::new(|| true),
            now_ms: Arc::new(|| chrono::Utc::now().timestamp_millis() as f64),
        };
        let here = self.stack.registry.default_realm();
        realm::run(here, run(context)).await.unwrap();
    }
}

async fn at_two_nodes(database: Database, units: bool) {
    let what = format!("{database:?}, units {units}");
    let kek =
        std::env::temp_dir().join(format!("sts-standing-kek-{database:?}"));
    // The same at every run: the store keeps what it sealed.
    std::fs::write(&kek, "00".repeat(32)).unwrap();
    let Some(mut store) = store(database, kek.to_str().unwrap()) else {
        return;
    };
    store["atomicUnits"] = json!(units);
    let one = world_of(started(store.clone()).await);
    one.hears().await;
    let two = world_of(started(store).await);
    let token = one.admin_token("ann").await;
    let run = sts_crypto::random::random_uuid().unwrap();

    // Approved at one node and cancelled at the other at once.
    for n in 0..ROUNDS {
        let id = format!("arq_{run}_{n}");
        one.asks(&id, &Json::Null).await;
        two.hears().await;
        assert_eq!(two.row(&id)["status"], "pending", "{what}");
        let (approved, cancelled) = tokio::join!(
            one.does(&token, "approve", &id),
            two.does(&token, "cancel", &id)
        );
        let made = [&approved, &cancelled].map(|said| said.status == 200);
        assert_ne!(made[0], made[1], "{what}: {approved:?} {cancelled:?}");
        let status = if made[0] { "approved" } else { "cancelled" };
        for on in [&one, &two, &one] {
            on.hears().await;
        }
        assert_eq!(one.row(&id)["status"], status, "{what}");
        assert_eq!(one.row(&id), two.row(&id), "{what}");
    }

    // Decided at one node, which the other has not heard of.
    let id = format!("arq_{run}_unheard");
    one.asks(&id, &Json::Null).await;
    two.hears().await;
    let said = one.does(&token, "approve", &id).await;
    assert_eq!(said.status, 200, "{what}: {said:?}");
    let said = two.does(&token, "cancel", &id).await;
    assert_ne!(said.status, 200, "{what}: {said:?}");
    for on in [&one, &two] {
        on.hears().await;
        assert_eq!(on.row(&id)["status"], "approved", "{what}");
    }
    // Revoked at the other node, it is revoked at both.
    let said = two.does(&token, "revoke", &id).await;
    assert_eq!(said.status, 200, "{what}: {said:?}");
    two.hears().await;
    one.hears().await;
    let revoked = one.row(&id)["approval"]["revokedAt"].as_i64();
    assert!(revoked.unwrap() > 0, "{what}: {}", one.row(&id));

    // One callback, whichever of the node that decided it and the job at
    // the other is first; a second run is before its time.
    let id = format!("arq_{run}_told");
    let callback = json!({ "endpoint": "https://127.0.0.1:9/cb",
                           "state": "s", "events": ["approved"] });
    one.asks(&id, &callback).await;
    two.hears().await;
    let said = one.does(&token, "approve", &id).await;
    assert_eq!(said.status, 200, "{what}: {said:?}");
    one.stack.persistence.flush().await.unwrap();
    for _ in 0..2 {
        two.hears().await;
        two.sweeps().await;
    }
    let tried = async {
        loop {
            one.hears().await;
            two.hears().await;
            let row = one.row(&id);
            let tried = row["callbackDelivery"]["attempts"].as_array();
            let tried = tried.map_or(0, Vec::len);
            if tried > 0 && row == two.row(&id) {
                return tried;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    };
    let patience = std::time::Duration::from_secs(60);
    let tried = tokio::time::timeout(patience, tried).await;
    assert_eq!(tried, Ok(1), "{what}: {}", one.row(&id));
    one.stack.stop().await;
    two.stack.stop().await;
}

async fn decided_once(database: Database) {
    let _alone = ADMINISTRATORS.lock().await;
    for units in [true, false] {
        at_two_nodes(database, units).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_is_decided_once_at_two_nodes_postgres() {
    decided_once(Database::Services).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_is_decided_once_at_two_nodes_mariadb() {
    decided_once(Database::ServicesMariadb).await;
}
