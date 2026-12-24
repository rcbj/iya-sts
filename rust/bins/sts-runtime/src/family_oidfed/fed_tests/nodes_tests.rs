// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Two nodes of one federation entity, on the PostgreSQL store that
//! `STS_TEST_OIDFED_DATABASE_URL` names: a database of these tests' own,
//! built from `postgres/schema.sql`, because a store opens only for the
//! key-encryption key it was sealed under. Unset, the test says so and
//! checks nothing.

use std::time::Duration;

use sts_guards::databases::Database;

use super::*;
use crate::admin_api::{Database as Own, Engine};
use crate::table_lock_tests::{Keeps, Lock};

/// The tests here share a database, and what one writes or locks in it is in
/// the way of the other.
static TURN: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn node(name: &str, url: &str, kek: &str, units: bool) -> Json {
    let mut out = plain(units);
    out["persistence"]["mode"] = json!("postgres");
    out["persistence"]["databaseUrl"] = json!(url);
    out["persistence"]["databaseTlsRejectUnauthorized"] = json!(false);
    out["cluster"] = json!({ "mode": "active-active", "nodeName": name });
    out["keys"] = json!({ "source": "persisted", "kekProvider": "file",
                          "kekFile": kek });
    out
}

/// Asks until it is so, for as long as a node may be behind another.
async fn soon<F: std::future::Future<Output = bool>>(
    what: &str,
    so: impl Fn() -> F,
) {
    let until = async {
        while !so().await {
            pause(50).await;
        }
    };
    let done = tokio::time::timeout(Duration::from_secs(20), until).await;
    assert!(done.is_ok(), "{what}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn two_nodes_are_one_entity() {
    let _turn = TURN.lock().await;
    for units in [false, true] {
        one_entity_on_two_nodes(units).await;
    }
}

async fn one_entity_on_two_nodes(units: bool) {
    let Some(url) = Database::Oidfed.address() else {
        return;
    };
    let run = sts_crypto::random::random_uuid().unwrap();
    // A realm of this run's own: the store keeps the last one's.
    let id = format!("r{}", &run.replace('-', "")[..12]);
    let kek = std::env::temp_dir().join(format!("sts-oidfed-kek-{run}"));
    std::fs::write(&kek, "00".repeat(32)).unwrap();
    let path = kek.to_str().unwrap();
    let one = Service::start(node("one", &url, path, units)).await;
    one.realm(&id, json!({}));
    let kept = &one.stack.persistence;
    kept.directory_through(kept.generation()).await;
    let two = Service::start(node("two", &url, path, units)).await;
    let at = format!("/realm/{id}");
    let me = format!("{ROOT}{at}");
    soon("the other node has the realm", || async {
        let path = format!("{at}/.well-known/openid-federation");
        two.stack.registry.get(&id).is_some()
            && two.get(&path, &[]).await.status == 200
    })
    .await;

    // The realm's first key was asked for at both at once.
    let id2 = format!("s{}", &id[1..]);
    one.realm(&id2, json!({}));
    kept.directory_through(kept.generation()).await;
    soon("the other node has the second realm", || async {
        two.stack.registry.get(&id2).is_some()
    })
    .await;
    let own = format!("/realm/{id2}/.well-known/openid-federation");
    let all = tokio::join!(
        one.get(&own, &[]),
        two.get(&own, &[]),
        one.get(&own, &[]),
        two.get(&own, &[]),
    );
    let keys: Vec<Json> = [all.0, all.1, all.2, all.3]
        .iter()
        .map(|said| said.signed(STATEMENT)["jwks"].clone())
        .collect();
    assert!(keys.iter().all(|one| one == &keys[0]), "{keys:?}");

    // What one node resolved is no answer once the other one's act has
    // changed what it rests on.
    let sub = [("sub", me.as_str()), ("trust_anchor", ROOT)];
    let said = two.get("/oidfed/resolve", &sub).await;
    said.signed("resolve-response+jwt");
    let asked = json!({ "entityId": me, "reason": "a test" });
    one.done("", "suspend-subordinate", asked.clone()).await;
    soon("the other node trusts it no more", || async {
        two.get("/oidfed/resolve", &sub).await.status >= 400
    })
    .await;
    two.done("", "reinstate-subordinate", asked).await;
    soon("and trusts it again", || async {
        one.get("/oidfed/resolve", &sub).await.status == 200
    })
    .await;

    // Acts at both at once: all of them are kept.
    let name = |n: usize| format!("https://{id}-{n}.example");
    let party = Party::new(RP);
    let add = |n: usize| {
        let node = if n % 2 == 0 { &one } else { &two };
        let asked = json!({ "entityId": name(n), "jwks": party.jwks(),
                            "entityTypes": "openid_relying_party" });
        async move { node.done("", "add-subordinate", asked).await }
    };
    tokio::join!(add(0), add(1), add(2), add(3), add(4), add(5),);
    for node in [&one, &two] {
        soon("every act is kept", || async {
            let listed = node.get("/oidfed/list", &[]).await.text;
            (0..6).all(|n| listed.contains(&name(n)))
        })
        .await;
    }

    // One registration, asked for at both at once.
    let rp = Party::new(&name(9));
    let chain = one.vouched(&rp).await;
    soon("the other node has the client's authority", || async {
        let asked = [("sub", rp.id.as_str())];
        two.get("/oidfed/fetch", &asked).await.status == 200
    })
    .await;
    let ask = |node| {
        let object = rp.request_object(ROOT, chain.clone(), json!({}));
        let rp = &rp;
        async move {
            let node: &Service = node;
            let asked = [("client_id", rp.id.as_str()), ("request", &object)];
            node.get("/oauth2/authorize", &asked).await
        }
    };
    let (a, b) = tokio::join!(ask(&one), ask(&two));
    for said in [a, b] {
        assert!((302..=303).contains(&said.status), "{}", said.text);
    }

    // The store is the next run's too, and a directory holds only so much.
    for n in [0, 1, 2, 3, 4, 5, 9] {
        let asked = json!({ "entityId": name(n) });
        one.done("", "remove-subordinate", asked).await;
    }
    for realm in [&id, &id2] {
        assert!(one.stack.lifecycle.remove(realm).is_ok());
    }
    kept.directory_through(kept.generation()).await;
    one.stop().await;
    two.stop().await;
    std::fs::remove_file(kek).unwrap();
}

/// The keys a node holds for a realm, as the entry has them.
#[tracing::instrument(level = "debug", skip(on))]
pub(super) fn keys_of(on: &Service, id: &str) -> Vec<String> {
    let all = on.stack.directory.realm_entries(id).into_values();
    all.filter_map(|e| e.attributes.get("stsoidfedkeys").cloned())
        .flatten()
        .collect()
}

/// A realm's first key that the store refused signs nothing and is held
/// nowhere, so the key the next request makes, at any node, is the only one.
async fn no_key_until_it_is_stored(units: bool) {
    let Some(url) = Database::Oidfed.address() else {
        return;
    };
    let run = sts_crypto::random::random_uuid().unwrap();
    let id = format!("k{}", &run.replace('-', "")[..12]);
    let kek = std::env::temp_dir().join(format!("sts-oidfed-kek-{run}"));
    std::fs::write(&kek, "00".repeat(32)).unwrap();
    let path = kek.to_str().unwrap();
    let mut first = node("one", &url, path, units);
    first["persistence"]["statementTimeoutMs"] = json!(1500);
    first["scheduler"] = no_key_by_a_job();
    let one = Service::start(first).await;
    let mut second = node("two", &url, path, units);
    second["scheduler"] = no_key_by_a_job();
    let two = Service::start(second).await;
    one.realm(&id, json!({ "oidfed.realmsAreSubordinates": false }));
    one.stack.persistence.flush().await.unwrap();
    soon("the other node has the realm", || async {
        two.stack.registry.get(&id).is_some()
    })
    .await;

    let own = format!("/realm/{id}/.well-known/openid-federation");
    assert!(
        keys_of(&one, &id).is_empty(),
        "units {units}: made too early"
    );
    let store = ("postgres", url.as_str());
    let held = Lock::taken(store, "sts_changes", Keeps::Writers).await;
    let said = one.get(&own, &[]).await;
    assert_eq!(said.status, 503, "units {units}: {}", said.text);
    assert!(
        keys_of(&one, &id).is_empty(),
        "units {units}: held, not stored"
    );
    held.let_go().await;

    one.stack.persistence.flush().await.unwrap();
    // The first question at either node is held to the anchor's own keys.
    let me = format!("{ROOT}/realm/{id}");
    let asked = [("sub", me.as_str()), ("trust_anchor", me.as_str())];
    for at in [&two, &one] {
        let resolve = format!("/realm/{id}/oidfed/resolve");
        let said = at.get(&resolve, &asked).await;
        let said = said.signed("resolve-response+jwt");
        assert_eq!(said["sub"], json!(me), "units {units}");
    }
    let made = two.get(&own, &[]).await.signed(STATEMENT)["jwks"].clone();
    assert_eq!(made["keys"].as_array().unwrap().len(), 1, "units {units}");
    soon("the first node has the key", || async {
        !keys_of(&one, &id).is_empty()
    })
    .await;
    let there = one.get(&own, &[]).await.signed(STATEMENT)["jwks"].clone();
    assert_eq!(there, made, "units {units}: one key");
    assert!(one.stack.lifecycle.remove(&id).is_ok());
    one.stack.persistence.flush().await.unwrap();
    one.stop().await;
    two.stop().await;
    std::fs::remove_file(kek).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_first_key_that_is_not_stored_is_nobodys() {
    let _turn = TURN.lock().await;
    for units in [false, true] {
        no_key_until_it_is_stored(units).await;
    }
}

const ENTRIES: &str = "sts_ldap_entries";

/// The kids of a realm's key table as this node holds it.
fn kids(on: &Service, id: &str) -> Vec<String> {
    let registry = &on.stack.registry;
    let base = registry.base_dn_of(&registry.get(id).unwrap());
    let dn = format!("cn=keys,ou=oidfed,{base}").to_lowercase();
    let Some(entry) = on.stack.directory.row(id, &dn) else {
        return Vec::new();
    };
    let rows = entry.attributes.get("stsoidfedkeys").into_iter().flatten();
    rows.map(|row| {
        let row: Json = serde_json::from_str(row).unwrap();
        format!("{} {}", row["kid"], row["state"])
    })
    .collect()
}

/// A key that the store did not take is no key of this node either: nobody
/// else could verify what it signs. On each engine, units off and on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_the_store_did_not_take_is_not_held() {
    let run = sts_crypto::random::random_uuid().unwrap();
    let kek = std::env::temp_dir().join(format!("sts-oidfed-out-{run}"));
    std::fs::write(&kek, "00".repeat(32)).unwrap();
    for (engine, mode) in
        [(Engine::Postgres, "postgres"), (Engine::Mariadb, "mariadb")]
    {
        for units in [false, true] {
            let Some(own) = Own::new(engine).await else {
                continue;
            };
            let path = kek.to_str().unwrap();
            let mut with = node("one", &own.url, path, units);
            with["persistence"]["mode"] = json!(mode);
            let on = Service::start(with).await;
            on.stack.scheduler.stop();
            not_held(&on, &own, &format!("{mode} {units}")).await;
            on.stop().await;
            own.gone().await;
        }
    }
    std::fs::remove_file(kek).unwrap();
}

async fn not_held(on: &Service, own: &Own, what: &str) {
    on.realm("keyed", json!({}));
    let kept = &on.stack.persistence;
    kept.flush().await.unwrap();
    let at = "/realm/keyed/.well-known/openid-federation";

    // The first key.
    own.set_away(ENTRIES, true).await;
    let said = on.get(at, &[]).await;
    assert!(said.status >= 500, "{what}: {} {}", said.status, said.text);
    assert_eq!(kids(on, "keyed"), Vec::<String>::new(), "{what}");
    own.set_away(ENTRIES, false).await;
    assert_eq!(on.get(at, &[]).await.status, 200, "{what}");
    let first = kids(on, "keyed");
    assert!(!first.is_empty(), "{what}");

    // A rotation, by hand.
    let jobs = on.stack.families.jobs();
    let job = jobs.into_iter().find(|job| job.id == ROTATE_NOW_JOB);
    let run = job.unwrap().run.unwrap();
    let rotate = || {
        let one = on.stack.registry.get("keyed").unwrap();
        let context = sts_cluster::schedule::RunContext {
            realm: "keyed".into(),
            run_id: "one".into(),
            trigger: "test".into(),
            params: json!({ "reason": "a test" }),
            still_owner: Arc::new(|| true),
            now_ms: Arc::new(|| chrono::Utc::now().timestamp_millis() as f64),
        };
        sts_core::realm::run(one, run(context))
    };
    own.set_away(ENTRIES, true).await;
    assert!(rotate().await.is_err(), "{what}");
    assert_eq!(kids(on, "keyed"), first, "{what}");
    own.set_away(ENTRIES, false).await;
    assert!(rotate().await.is_ok(), "{what}");
    assert_ne!(kids(on, "keyed"), first, "{what}");
    kept.flush().await.unwrap();
}
