// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Two who change one person's passkeys at once, over the directory the
//! service runs on: a job over HTTP cannot make them meet. And a pending
//! token as each database is asked to store it by a unit of work.

use std::sync::Barrier;

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_core::realm;
use sts_core::unit::Ended;
use sts_credentials::credentials::Credentials;
use sts_credentials::Verdict;
use sts_store::persistence::LiveDirectory as _;
use sts_store::StoredEntry;

use crate::admin_api::{Database, Engine};
use crate::stack::Stack;

fn key(id: &str) -> String {
    json!({ "credentialId": id, "publicKeyJwk": { "kty": "EC" } }).to_string()
}

/// A person with these keys, and a password or none.
fn person(stack: &Stack, keys: &[&str], password: bool) {
    let base = stack.registry.base_dn_of(&stack.registry.default_realm());
    let mut entry = StoredEntry {
        dn: format!("uid=keyed,ou=users,{base}"),
        ..Default::default()
    };
    let mut put = |name: &str, values: Vec<String>| {
        entry.attributes.insert(name.to_string(), values);
    };
    put("objectclass", vec!["inetOrgPerson".into()]);
    put("uid", vec!["keyed".into()]);
    put("entryuuid", vec!["0000-keyed".into()]);
    put(
        "stswebauthncredential",
        keys.iter().map(|id| key(id)).collect(),
    );
    if password {
        put("userpassword", vec!["{SCRYPT}x".into()]);
    }
    let dn = entry.dn.to_lowercase();
    stack.directory.apply_entry("default", &dn, Some(entry));
}

/// An operation of the management API, and what it answers.
async fn asked(stack: &Stack, act: &str, body: Option<Json>) -> Json {
    let ask = axum::http::Request::builder()
        .method(if body.is_some() { "POST" } else { "GET" })
        .uri(format!("/admin-api/{act}"))
        .header("host", "sts.example")
        .header("content-type", "application/json")
        .body(body.map_or_else(axum::body::Body::empty, |body| {
            axum::body::Body::from(body.to_string())
        }));
    let router = stack.router();
    let answer = tower::ServiceExt::oneshot(router, ask.unwrap()).await;
    let answer = answer.unwrap();
    let status = answer.status();
    let said = axum::body::to_bytes(answer.into_body(), 1 << 24).await;
    let said = said.unwrap();
    let text = String::from_utf8_lossy(&said);
    assert_eq!(status, 200, "{act}: {text}");
    serde_json::from_slice(&said).unwrap()
}

/// Both at the same moment.
fn at_once(
    stack: &Stack,
    acts: [fn(&Credentials) -> Verdict; 2],
) -> Vec<Verdict> {
    let start = Barrier::new(2);
    let held = &stack.signin.signin.credentials;
    std::thread::scope(|scope| {
        let begun = acts.map(|act| {
            let (start, here) = (&start, stack.registry.default_realm());
            scope.spawn(move || {
                realm::run_sync(here, || {
                    start.wait();
                    act(held)
                })
            })
        });
        begun.into_iter().map(|one| one.join().unwrap()).collect()
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn of_two_who_change_the_keys_at_once_neither_is_lost() {
    let settings = json!({ "persistence": { "mode": "memory" } });
    let stack = crate::admin_api::first_start::tests::started(settings).await;
    let held = || {
        let credentials = &stack.signin.signin.credentials;
        let here = stack.registry.default_realm();
        let mut ids: Vec<Json> =
            realm::run_sync(here, || credentials.keys_of("keyed"))
                .iter()
                .map(|one| one["credentialId"].clone())
                .collect();
        ids.sort_by_key(Json::to_string);
        ids
    };
    for round in 0..300 {
        person(&stack, &["a", "b", "c"], true);
        let done = at_once(
            &stack,
            [
                |c| c.remove_key("keyed", "a", false),
                |c| c.remove_key("keyed", "b", false),
            ],
        );
        assert!(done.iter().all(Verdict::ok), "round {round}");
        assert_eq!(held(), ["c"], "round {round}");

        // One of two keys that are the only way in stays.
        person(&stack, &["a", "b"], false);
        let done = at_once(
            &stack,
            [
                |c| c.remove_key("keyed", "a", false),
                |c| c.remove_key("keyed", "b", false),
            ],
        );
        assert_eq!(held().len(), 1, "round {round}");
        let refused: Vec<_> = done.iter().filter(|v| !v.ok()).collect();
        assert_eq!(refused.len(), 1, "round {round}");
        assert_eq!(refused[0].code, Some(codes::STS_AUTHN_0070));

        // One renamed is not brought back by its new name.
        person(&stack, &["a", "b"], true);
        at_once(
            &stack,
            [
                |c| c.remove_key("keyed", "a", false),
                |c| c.rename_key("keyed", "b", "mine"),
            ],
        );
        assert_eq!(held(), ["b"], "round {round}");
    }
    stack.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_pending_token_is_stored_and_forgotten_by_each_database() {
    for (engine, mode) in
        [(Engine::Postgres, "postgres"), (Engine::Mariadb, "mariadb")]
    {
        let Some(own) = Database::new(engine).await else {
            continue;
        };
        let stack = crate::admin_api::first_start::tests::started(json!({
            "persistence": { "mode": mode, "databaseUrl": own.url,
                "atomicUnits": true,
                "databaseTlsRejectUnauthorized": false },
            "yubiotp": { "offered": true },
            "adminApi": { "authRequired": false },
        }))
        .await;
        person(&stack, &[], true);
        let held = asked(&stack, "policies", None).await;
        let mut policy = held["authn"]["defaults"].clone();
        policy["profile"] = json!("default");
        policy["yubicoOtpSecondFactor"] = json!(true);
        asked(&stack, "policies/save-authn-policy", Some(policy)).await;
        let credentials = &stack.signin.signin.credentials;
        let act = |act: fn(&Credentials)| {
            let one = stack.registry.default_realm();
            let work = async move {
                act(credentials);
            };
            stack.units.run("a token", realm::run(one, work), |()| true)
        };
        let begun = act(|c| {
            let begun = c.begin_yubi_enrolment("keyed");
            assert!(begun.ok(), "{:?}", begun.value);
        });
        assert!(matches!(begun.await, Ended::Committed(())), "{mode}");
        let held = || {
            let here = stack.registry.default_realm();
            realm::run_sync(here, || credentials.pending_yubi_for("keyed"))
        };
        assert!(held().is_some(), "{mode}");
        let ended = act(|c| c.abandon_yubi_enrolment("keyed")).await;
        assert!(matches!(ended, Ended::Committed(())), "{mode}");
        assert!(held().is_none(), "{mode}");
        stack.stop().await;
    }
}
