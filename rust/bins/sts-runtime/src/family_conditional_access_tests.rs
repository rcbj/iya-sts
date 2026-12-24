// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Conditional access over a started runtime: the eight operations through
//! the HTTP router, what a document does at the doors, and two nodes that
//! change one realm's documents at once.

#![allow(clippy::unwrap_used)] // tests

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::Request;
use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_core::realm;
use sts_core::settings::Settings;
use sts_pdp::ca::names::HISTORY_CAP;
use sts_store::StoredEntry;
use tower::ServiceExt as _;

use crate::admin_api::{Database, Engine};
use crate::stack::Stack;

#[path = "family_conditional_access_tests/node_tests.rs"]
mod node_tests;

const HOST: &str = "sts.example";
const ANN: &str = "6a0c1c3e-5b1f-4c55-9a86-0d4b1f3a7c01";

async fn started(mut operator: Json) -> Arc<Stack> {
    operator["adminApi"] = json!({ "authRequired": false });
    operator["spiffe"] = json!({ "enabled": false });
    operator["global"] = json!({ "publicBaseUrl": format!("https://{HOST}") });
    if operator.get("conditionalAccess").is_none() {
        operator["conditionalAccess"] = json!({ "enabled": true });
    }
    let settings =
        Settings::new(operator, crate::test_environment::dials_nobody());
    let stack = Arc::new(Stack::build(Arc::new(settings)).unwrap());
    stack.start().await.unwrap();
    let base = stack.registry.base_dn_of(&stack.registry.default_realm());
    put_person(&stack, &base, "ann", ANN);
    stack
}

fn put_person(stack: &Stack, base: &str, who: &str, uuid: &str) {
    let mut entry = StoredEntry {
        dn: format!("uid={who},ou=users,{base}"),
        ..Default::default()
    };
    for (name, value) in [
        ("objectclass", "inetOrgPerson"),
        ("uid", who),
        ("cn", who),
        ("sn", who),
        ("entryuuid", uuid),
    ] {
        entry.attributes.insert(name.into(), vec![value.into()]);
    }
    stack.directory.put("default", entry);
}

async fn in_memory(atomic: bool) -> Arc<Stack> {
    let store = json!({ "mode": "memory", "atomicUnits": atomic });
    started(json!({ "persistence": store })).await
}

/// The status, the code recorded for it and the answer.
async fn sent(
    stack: &Stack,
    method: &str,
    path: &str,
    kind: &str,
    body: String,
) -> (u16, String, Json) {
    let ask = Request::builder()
        .method(method)
        .uri(path)
        .header("host", HOST)
        .header("content-type", kind)
        .header("content-length", body.len())
        .body(Body::from(body))
        .unwrap();
    let answer = stack.router().oneshot(ask).await.unwrap();
    let status = answer.status().as_u16();
    let code = sts_http::code_of(&answer)
        .map(|c| c.as_str().to_string())
        .unwrap_or_default();
    let bytes = axum::body::to_bytes(answer.into_body(), 1 << 24).await;
    let said = serde_json::from_slice(&bytes.unwrap()).unwrap_or(Json::Null);
    (status, code, said)
}

async fn act(stack: &Stack, action: &str, body: Json) -> (u16, String, Json) {
    let path = format!("/admin-api/conditional-access/{action}");
    sent(stack, "POST", &path, "application/json", body.to_string()).await
}

async fn held(stack: &Stack) -> Vec<String> {
    let path = "/admin-api/conditional-access";
    let kind = "application/json";
    let (status, _, said) = sent(stack, "GET", path, kind, String::new()).await;
    assert_eq!(status, 200, "{said}");
    let rows = said["policies"].as_array().unwrap();
    let ids = rows.iter().map(|row| row["id"].as_str().unwrap().into());
    ids.collect()
}

fn policy(id: &str, more: Json) -> Json {
    let mut out = json!({
        "id": id, "name": id, "effect": "deny",
        "assignments": { "applications": ["ledger"] },
        "actions": [{ "type": "deny" }],
    });
    let more = more.as_object().unwrap().clone();
    out.as_object_mut().unwrap().extend(more);
    out
}

/// A token of the password grant, which nobody's browser is part of.
async fn token(stack: &Stack, client: &str) -> (u16, String, Json) {
    let form = format!(
        "grant_type=password&client_id={client}&username=ann&password=any&\
         scope=openid%20email%20offline_access"
    );
    let kind = "application/x-www-form-urlencoded";
    sent(stack, "POST", "/oauth2/token", kind, form).await
}

fn claims(jwt: &Json) -> Json {
    let part = jwt.as_str().unwrap().split('.').nth(1).unwrap();
    serde_json::from_slice(&sts_crypto::b64::decode_as_node(part)).unwrap()
}

fn life(claims: &Json) -> i64 {
    claims["exp"].as_i64().unwrap() - claims["iat"].as_i64().unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_operation_acts_and_refuses_in_its_own_words() {
    for atomic in [false, true] {
        let stack = in_memory(atomic).await;
        assert_eq!(held(&stack).await, Vec::<String>::new());
        let one = json!({ "policy": policy("one", json!({})) });
        let (status, _, said) = act(&stack, "save", one).await;
        assert_eq!(status, 200, "{said}");
        assert_eq!(held(&stack).await, ["one"]);

        let bad = json!({ "policy": { "id": "Not One" } });
        let (status, code, said) = act(&stack, "save", bad).await;
        assert_eq!(
            (status, code.as_str()),
            (400, codes::STS_CA_0001.as_str()),
            "{said}"
        );
        let names: Vec<&String> = said.as_object().unwrap().keys().collect();
        assert_eq!(names, ["ok", "errors"]);

        let (status, _, set) = act(&stack, "export", json!({})).await;
        assert_eq!(status, 200, "{set}");
        let mut two = json!({ "version": 1, "replace": true, "policies": [
            policy("two", json!({})), policy("three", json!({})) ] });
        assert_eq!(act(&stack, "import", two.clone()).await.0, 200);
        assert_eq!(held(&stack).await.len(), 2, "one is gone");
        // A set with a wrong one in it changes nothing.
        two["policies"][1]["mode"] = json!("sometimes");
        two["policies"][0]["id"] = json!("four");
        assert_eq!(act(&stack, "import", two).await.0, 400);
        let mut left = held(&stack).await;
        left.sort();
        assert_eq!(left, ["three", "two"]);

        let gone = act(&stack, "remove", json!({ "id": "two" })).await;
        assert_eq!(gone.0, 200, "{}", gone.2);
        assert_eq!(held(&stack).await, ["three"]);
        assert_eq!(act(&stack, "history", json!({})).await.0, 200);
        let cleared = act(&stack, "clear", json!({ "username": "ann" })).await;
        assert_eq!(cleared.0, 200, "{}", cleared.2);
        let (status, code, _) = act(&stack, "invent", json!({})).await;
        assert_eq!((status, code.as_str()), (400, codes::STS_CA_0013.as_str()));
        stack.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_document_refuses_at_the_door_it_names_and_no_other() {
    for atomic in [false, true] {
        let stack = in_memory(atomic).await;
        assert_eq!(token(&stack, "ledger").await.0, 200);
        let one = json!({ "policy": policy("one", json!({})) });
        assert_eq!(act(&stack, "save", one).await.0, 200);
        let (status, _, said) = token(&stack, "ledger").await;
        assert_eq!(status, 400, "{said}");
        assert_eq!(said["error"], "access_denied");
        assert!(!said.to_string().contains("STS-CA"), "{said}");
        assert_eq!(token(&stack, "other").await.0, 200);
        let (_, _, history) = act(&stack, "history", json!({})).await;
        let row = &history["history"][0];
        assert_eq!(
            (&row["subject"], &row["decision"]),
            (&json!("ann"), &json!("deny")),
            "{history}"
        );
        assert_eq!(row["policies"], json!(["one"]));
        stack.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_is_issued_is_held_to_the_restrictions() {
    let stack = in_memory(true).await;
    let capped = json!({
        "effect": "permit",
        "actions": [{ "type": "restrict-token", "maxLifetimeSeconds": 45,
                      "scopes": ["openid"] }],
    });
    let one = json!({ "policy": policy("one", capped) });
    let (status, _, said) = act(&stack, "save", one).await;
    assert_eq!(status, 200, "{said}");
    let (status, _, said) = token(&stack, "ledger").await;
    assert_eq!(status, 200, "{said}");
    assert_eq!(said["expires_in"], 45);
    let access = claims(&said["access_token"]);
    assert_eq!(life(&access), 45);
    assert_eq!(access["scope"], "openid", "{access}");
    assert_eq!(life(&claims(&said["id_token"])), 45);
    let (_, _, other) = token(&stack, "other").await;
    assert!(other["expires_in"].as_i64().unwrap() > 45);
    let other = claims(&other["access_token"]);
    assert!(other["scope"].as_str().unwrap().contains("email"));
    stack.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_signal_about_a_person_is_a_fact_until_it_is_cleared() {
    let stack = in_memory(true).await;
    let service = &stack.conditional.service;
    let signalled = json!({ "conditions": [
        { "type": "signal.type", "op": "in", "values": ["session-revoked"] } ] });
    let one = json!({ "policy": policy("one", signalled) });
    let (status, _, said) = act(&stack, "save", one).await;
    assert_eq!(status, 200, "{said}");
    assert_eq!(token(&stack, "ledger").await.0, 200);
    let here = stack.registry.default_realm();
    let noted = |name: &str| {
        realm::run_sync(here.clone(), || {
            service.note_signal("default", name, "session-revoked")
        })
    };
    assert!(!noted("nobody").unwrap(), "nobody of that name is held");
    assert!(noted("ann").unwrap());
    assert_eq!(token(&stack, "ledger").await.0, 400);
    let cleared = act(&stack, "clear", json!({ "username": "ann" })).await;
    assert_eq!(cleared.0, 200, "{}", cleared.2);
    assert_eq!(token(&stack, "ledger").await.0, 200);
    stack.stop().await;
}

/// The sweep drops what is long over about a person while an operation notes
/// something new: the operation is kept, and so is what it noted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_sweep_gives_way_to_who_writes_the_row() {
    let stack = in_memory(true).await;
    stack.scheduler.stop();
    let service = &stack.conditional.service;
    let rows = stack
        .handles
        .handle_for(sts_pdp::ca::store::SIGNALS)
        .unwrap();
    let over = json!({ "types": { "session-revoked":
            { "at": 1, "epoch": 0 } },
        "epoch": 0, "gen": 1, "changedAt": 1 });
    let old = || rows.access.write("default", ANN, Some(over.clone()));
    let here = || stack.registry.default_realm();
    let note = || {
        realm::run_sync(here(), || {
            service.note_signal("default", "ann", "credential-change")
        })
    };
    let sweep = || async {
        let mut jobs = stack.families.jobs().into_iter();
        let job = jobs.find(|j| j.id == "conditional-access.sweep").unwrap();
        let context = sts_cluster::schedule::RunContext {
            realm: "default".into(),
            run_id: "one".into(),
            trigger: "test".into(),
            params: Json::Null,
            still_owner: Arc::new(|| true),
            now_ms: Arc::new(sts_core::time::now_ms_f64),
        };
        realm::run(here(), job.run.unwrap()(context)).await.unwrap()
    };
    old().unwrap();
    let (noted, wait) = tokio::sync::oneshot::channel();
    let (swept, over) = tokio::sync::oneshot::channel();
    let work = async {
        assert!(note().unwrap());
        noted.send(()).unwrap();
        over.await.unwrap();
    };
    let (ended, ()) =
        tokio::join!(stack.units.run("a signal", work, |()| true), async {
            wait.await.unwrap();
            sweep().await;
            swept.send(()).unwrap();
        });
    assert!(
        matches!(ended, sts_core::unit::Ended::Committed(_)),
        "the operation was refused"
    );
    let held = rows.access.read("default", ANN).unwrap();
    assert!(held["types"]["credential-change"].is_object(), "{held}");

    old().unwrap();
    sweep().await;
    assert_eq!(rows.access.read("default", ANN), None);
    stack.stop().await;
}

/// The history is full, and every decision still is kept: many at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_full_history_makes_room_for_decisions_made_at_once() {
    let stack = in_memory(true).await;
    let watching = json!({ "mode": "report-only" });
    let one = json!({ "policy": policy("one", watching) });
    assert_eq!(act(&stack, "save", one).await.0, 200);
    for _ in 0..(HISTORY_CAP / 40 + 2) {
        let asks = (0..16).map(|_| token(&stack, "ledger"));
        for (status, _, said) in futures_util::future::join_all(asks).await {
            assert_eq!(status, 200, "{said}");
        }
    }
    let (status, _, said) =
        act(&stack, "history", json!({ "limit": 9999 })).await;
    assert_eq!(status, 200);
    let rows = said["history"].as_array().unwrap().len();
    // Requests under way at once may each find room for one more.
    assert!((100..=HISTORY_CAP + 48).contains(&rows), "{rows}");
    stack.stop().await;
}

/// Two nodes add to a realm that has room for one more, at once: one of
/// them does. On each engine, in a database of this test's own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_nodes_never_hold_more_documents_than_the_realm_may() {
    for (engine, mode) in
        [(Engine::Postgres, "postgres"), (Engine::Mariadb, "mariadb")]
    {
        if let Some(own) = Database::new(engine).await {
            most_at_two_nodes(mode, &own.url).await;
            own.gone().await;
        }
    }
}

/// Two services in one cluster, on one database.
async fn two_nodes(
    mode: &str,
    url: &str,
    kek: &std::path::Path,
    atomic: bool,
) -> (Arc<Stack>, Arc<Stack>) {
    let node = |name: &str| {
        started(json!({
            "persistence": { "mode": mode, "databaseUrl": url,
                "atomicUnits": atomic,
                "databaseTlsRejectUnauthorized": false },
            "cluster": { "mode": "active-active",
                         "nodeName": format!("{name}-{atomic}") },
            "conditionalAccess": { "enabled": true, "maxPolicies": 3 },
            "keys": { "source": "persisted", "kekProvider": "file",
                      "kekFile": kek.to_str().unwrap() },
        }))
    };
    let first = node("one").await;
    let second = node("two").await;
    (first, second)
}

async fn most_at_two_nodes(mode: &str, url: &str) {
    let run = sts_crypto::random::random_uuid().unwrap();
    let kek = std::env::temp_dir().join(format!("sts-ca-kek-{run}"));
    std::fs::write(&kek, "00".repeat(32)).unwrap();
    for atomic in [false, true] {
        let (one, two) = two_nodes(mode, url, &kek, atomic).await;
        for n in 0..4 {
            let empty = json!({ "version": 1, "replace": true,
                                "policies": [policy("kept", json!({})),
                                             policy("also", json!({}))] });
            let (status, _, said) = act(&one, "import", empty).await;
            assert_eq!(status, 200, "{said}");
            let save = |id: &str| json!({ "policy": policy(id, json!({})) });
            let (a, b) = tokio::join!(
                act(&one, "save", save("a")),
                act(&two, "save", save("b"))
            );
            let what = format!("{mode} {atomic} {n}: {} {}", a.2, b.2);
            assert_eq!(a.0.min(b.0), 200, "{what}");
            assert_eq!(a.0.max(b.0), 400, "{what}");
            let refused = if a.0 == 400 { &a } else { &b };
            assert_eq!(refused.1, codes::STS_CA_0018.as_str(), "{what}");
            for at in [&one, &two] {
                at.persistence.sync_now().await;
                assert_eq!(held(at).await.len(), 3, "{what}");
            }
        }
        one.stop().await;
        two.stop().await;
    }
    std::fs::remove_file(kek).unwrap();
}

/// An act that was not stored is said to have failed, and nobody else
/// decides over the documents as they were before it: the turn at them is
/// not given back. On each engine, in a database of this test's own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_turn_whose_writes_are_not_stored_is_not_given_back() {
    let run = sts_crypto::random::random_uuid().unwrap();
    let kek = std::env::temp_dir().join(format!("sts-ca-out-{run}"));
    std::fs::write(&kek, "00".repeat(32)).unwrap();
    for (engine, mode) in
        [(Engine::Postgres, "postgres"), (Engine::Mariadb, "mariadb")]
    {
        let Some(own) = Database::new(engine).await else {
            continue;
        };
        kept_turn(mode, &own, &kek).await;
        own.gone().await;
    }
    std::fs::remove_file(kek).unwrap();
}

async fn kept_turn(mode: &str, own: &Database, kek: &std::path::Path) {
    let (one, two) = two_nodes(mode, &own.url, kek, false).await;
    for on in [&one, &two] {
        on.persistence.flush().await.unwrap();
    }
    own.set_away("sts_minted", true).await;
    let save = json!({ "policy": policy("a", json!({})) });
    let (status, _, said) = act(&one, "save", save).await;
    assert!(status >= 500, "{mode}: {status} {said}");
    let taken =
        two.claims
            .is_claimed("conditional-access.policies", "all", "default");
    // One given back is given back a moment later.
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    assert!(taken.await.unwrap(), "{mode}");
    own.set_away("sts_minted", false).await;
    one.stop().await;
    two.stop().await;
}

/// A session of ann's, from before anything is asked: its id.
async fn signed_in(stack: &Arc<Stack>) -> String {
    let sessions = stack.signin.sessions.clone();
    let made = tokio::task::spawn_blocking(move || {
        sessions.start_session(
            &mut sts_authn::ports::Response::default(),
            "ann",
            &["pwd".to_string()],
            "1",
            "test",
            &mut serde_json::Map::new(),
            None,
        )
    });
    let made = made.await.unwrap().unwrap();
    let id = made["id"].as_str().unwrap().to_string();
    assert!(is_live(stack, &id));
    id
}

fn is_live(stack: &Stack, id: &str) -> bool {
    stack.signin.sessions.session_is_live(id, Some("ann"))
}

/// Ann's standing is HIGH from here on.
async fn endangered(stack: &Stack) {
    let found = sts_risk::engine::ClonedKey {
        subject: format!("urn:uuid:{ANN}"),
        username: "ann".to_string(),
        evidence: String::new(),
        announced: true,
    };
    assert!(stack.risk.engine.authenticator_compromised(found).await);
}

/// What is done where the risk is high, whatever the application.
fn risky(more: Json) -> Json {
    let mut out = json!({
        "id": "risky", "name": "risky", "effect": "deny",
        "conditions": [{ "type": "risk.level", "op": "in",
                         "values": ["high"] }],
        "actions": [{ "type": "deny" }],
    });
    let more = more.as_object().unwrap().clone();
    out.as_object_mut().unwrap().extend(more);
    json!({ "policy": out })
}

/// A person's risk moves, and what a document says of it is done to the
/// sessions they already have: only a refusal ends them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_moved_standing_ends_what_a_document_denies() {
    let step_up = json!([{ "type": "step-up", "factor": "mfa" }]);
    for atomic in [false, true] {
        for (more, ends) in [
            (json!({}), true),
            (json!({ "mode": "report-only" }), false),
            (json!({ "actions": step_up }), false),
        ] {
            moved(atomic, more, ends).await;
        }
    }
}

/// Once it is so.
async fn until(what: &str, so: impl Fn() -> bool) {
    let wait = async {
        while !so() {
            tokio::task::yield_now().await;
        }
    };
    let done = tokio::time::timeout(Duration::from_secs(20), wait).await;
    assert!(done.is_ok(), "{what}");
}

async fn moved(atomic: bool, more: Json, ends: bool) {
    let what = format!("{atomic} {more}");
    let stack = started(json!({
        "persistence": { "mode": "memory", "atomicUnits": atomic },
        "risk": { "assessSignIns": true },
    }))
    .await;
    let id = signed_in(&stack).await;
    // A sign-in is assessed by nobody who waits: were it still under way,
    // the standing it leaves would be the later one.
    let here = stack.registry.default_realm();
    until("the sign-in is assessed", || {
        realm::run_sync(here.clone(), || {
            stack.risk.engine.standing_of("ann").is_some()
        })
    })
    .await;
    let (status, _, said) = act(&stack, "save", risky(more)).await;
    assert_eq!(status, 200, "{said}");
    assert!(is_live(&stack, &id), "{what}");
    endangered(&stack).await;
    // Nor is what follows a change waited for.
    if ends {
        until(&what, || !is_live(&stack, &id)).await;
    } else {
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(is_live(&stack, &id), "{what}");
    }
    stack.stop().await;
}

/// Where a person stands is in the store, and the store does not answer:
/// that is an error where it is asked and "not known" to a document. No
/// session is ended on it, and nothing is issued as if there were no risk.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_standing_that_cannot_be_read_is_not_no_risk() {
    for (engine, mode) in
        [(Engine::Postgres, "postgres"), (Engine::Mariadb, "mariadb")]
    {
        for atomic in [false, true] {
            if let Some(own) = Database::new(engine).await {
                unread_standing(mode, atomic, &own).await;
            }
        }
    }
}

async fn unread_standing(mode: &str, atomic: bool, own: &Database) {
    let what = format!("{mode} {atomic}");
    let run = sts_crypto::random::random_uuid().unwrap();
    let kek = std::env::temp_dir().join(format!("sts-ca-kek-{run}"));
    std::fs::write(&kek, "00".repeat(32)).unwrap();
    let stack = started(json!({
        "persistence": { "mode": mode, "databaseUrl": own.url,
            "atomicUnits": atomic,
            "databaseTlsRejectUnauthorized": false },
        "risk": { "assessSignIns": true },
        "keys": { "source": "persisted", "kekProvider": "file",
                  "kekFile": kek.to_str().unwrap() },
    }))
    .await;
    let here = stack.registry.default_realm();
    let standing =
        || realm::run_sync(here.clone(), || stack.risk.standing_now("ann"));
    assert_eq!(standing(), Ok(None), "{what}: nobody assessed ann");
    own.lose("sts_risk_subjects").await;
    // Its assessment, which nobody waits for, has nothing to hold either.
    let id = signed_in(&stack).await;
    assert!(standing().is_err(), "{what}: {:?}", standing());
    assert_eq!(token(&stack, "ledger").await.0, 200, "{what}: no document");
    let (status, _, said) = act(&stack, "save", risky(json!({}))).await;
    assert_eq!(status, 200, "{said}");
    let service = &stack.conditional.service;
    let ended = tokio::task::block_in_place(|| {
        realm::run_sync(here.clone(), || {
            service.reevaluate("default", "ann", "a test")
        })
    });
    assert!(ended.is_err(), "{what}: whoever asked is to ask again");
    assert!(is_live(&stack, &id), "{what}");
    let (status, _, said) = token(&stack, "ledger").await;
    assert_eq!(status, 400, "{what}: {said}");
    assert_eq!(said["error"], "access_denied", "{what}: {said}");
    stack.stop().await;
    std::fs::remove_file(&kek).unwrap();
}

/// The realm's own risk-response policy, with this document, in the store.
async fn respond_by(stack: &Stack, document: &str) {
    let base = stack.registry.base_dn_of(&stack.registry.default_realm());
    let mut own = StoredEntry {
        dn: format!("cn=risk-response,ou=policies,{base}"),
        ..Default::default()
    };
    for (name, value) in [
        ("objectclass", "xacmlPolicy"),
        ("cn", "risk-response"),
        ("entryuuid", "6a0c1c3e-5b1f-4c55-9a86-0d4b1f3a7c02"),
        ("xacmlpolicydocument", document),
        ("xacmlenabled", "TRUE"),
    ] {
        own.attributes.insert(name.into(), vec![value.into()]);
    }
    let dn = own.dn.clone();
    stack.directory.put("default", own);
    stack.persistence.directory_changed(Some(&dn));
    stack.persistence.flush().await.unwrap();
}

/// The policy a rising risk is answered with does not load as ann's rises:
/// her sessions are not ended, and that is owed. The service is started
/// again, the policy loads, and of two nodes that find it one ends them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sessions_a_risk_should_have_ended_are_ended_after_a_restart() {
    for (engine, mode) in
        [(Engine::Postgres, "postgres"), (Engine::Mariadb, "mariadb")]
    {
        if let Some(own) = Database::new(engine).await {
            owed_over_a_restart(mode, &own.url).await;
        }
    }
}

async fn owed_over_a_restart(mode: &str, url: &str) {
    let run = sts_crypto::random::random_uuid().unwrap();
    let kek = std::env::temp_dir().join(format!("sts-ca-kek-{run}"));
    std::fs::write(&kek, "00".repeat(32)).unwrap();
    let node = |name: &str| {
        started(json!({
            "persistence": { "mode": mode, "databaseUrl": url,
                "databaseTlsRejectUnauthorized": false },
            "cluster": { "mode": "active-active", "nodeName": name },
            "risk": { "assessSignIns": true, "enforceInDevelopment": true },
            "keys": { "source": "persisted", "kekProvider": "file",
                      "kekFile": kek.to_str().unwrap() },
        }))
    };
    let first = node("first").await;
    let id = signed_in(&first).await;
    let here = first.registry.default_realm();
    until("the sign-in is assessed", || {
        realm::run_sync(here.clone(), || {
            first.risk.engine.standing_of("ann").is_some()
        })
    })
    .await;
    respond_by(&first, "<this is no policy").await;
    endangered(&first).await;
    let run = first.risk.engine.answer_all_owed().await.unwrap();
    assert_eq!((run.answered, run.owed), (0, 1), "{mode}");
    assert!(is_live(&first, &id), "{mode}: nothing was decided");
    first.persistence.sync_now().await;
    first.stop().await;

    let (one, two) = (node("one").await, node("two").await);
    for at in [&one, &two] {
        at.persistence.sync_now().await;
        assert!(is_live(at, &id), "{mode}: the session is still there");
    }
    let policy = sts_pdp::builtin::BuiltIn::RiskResponse;
    respond_by(&one, &policy.document("risk-response")).await;
    one.persistence.sync_now().await;
    two.persistence.sync_now().await;
    // It is the first attempt's own for its first ten seconds.
    let both = async || {
        let (a, b) = tokio::join!(
            one.risk.engine.answer_all_owed(),
            two.risk.engine.answer_all_owed()
        );
        (a.unwrap().owed, b.unwrap().owed) == (0, 0)
    };
    let its_own = sts_risk::properties::OWED_FIRST_ATTEMPT_MS;
    tokio::time::sleep(Duration::from_millis(its_own as u64)).await;
    let answered = async {
        while !both().await {
            tokio::task::yield_now().await;
        }
    };
    let done = tokio::time::timeout(Duration::from_secs(20), answered).await;
    assert!(done.is_ok(), "{mode}: it is answered");
    let mut ended = std::collections::BTreeSet::new();
    for at in [&one, &two] {
        at.persistence.sync_now().await;
        // The scheduler's job may have taken the reaction first, and be
        // ending the session still.
        until("the session is ended", || !is_live(at, &id)).await;
        let rows = realm::run_sync(here.clone(), || at.audit.list());
        let done = rows.into_iter().filter(|row| {
            row.action == "risk.response"
                && row.summary.contains("risk-end-sessions")
        });
        ended.extend(done.map(|row| format!("{} {}", row.origin, row.seq)));
    }
    assert_eq!(ended.len(), 1, "{mode}: {ended:?}");
    one.stop().await;
    two.stop().await;
    std::fs::remove_file(&kek).unwrap();
}
