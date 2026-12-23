// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

#![allow(clippy::unwrap_used)] // tests

//! `/admin-api/vc-status` and `/admin-api/credential-claims` against the
//! running service.

use std::sync::Arc;

use serde_json::{json, Value as Json};

use super::verifier_tests::open;
use super::wire_tests::{claims_of, request, Reply, Running, Wallet};

async fn issued(run: &Running, realm: &str) -> Json {
    let wallet = Wallet::new();
    let base = run.base(realm);
    let token = run.token(realm, json!({})).await;
    let proof = wallet.proof(&base, &run.nonce(&base).await);
    let url = format!("{base}/oid4vci/credential");
    let body = request("IdentityCredential", &proof);
    let said = run.post(&url, &token, &body).await;
    assert_eq!(said.status, 200, "{}", said.text());
    let held = said.json()["credentials"][0]["credential"].clone();
    let jws = held.as_str().unwrap().split('~').next().unwrap();
    claims_of(jws).1
}

fn index_of(claims: &Json) -> u64 {
    claims["status"]["status_list"]["idx"].as_u64().unwrap()
}

async fn act(run: &Running, base: &str, action: &str, body: Json) -> Reply {
    let url = format!("{base}/admin-api/{action}");
    run.post(&url, "", &body).await
}

async fn row(run: &Running, base: &str, idx: u64) -> (Json, Json) {
    let said = run.get(&format!("{base}/admin-api/vc-status")).await;
    assert_eq!(said.status, 200, "{}", said.text());
    let said = said.json();
    let rows = said["rows"].as_array().unwrap();
    let mine = rows.iter().find(|one| one["idx"] == idx).cloned();
    (said.clone(), mine.unwrap_or(Json::Null))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_credential_is_suspended_reinstated_and_revoked_in_its_realm() {
    let run = open(json!({})).await;
    for realm in ["", "acme"] {
        let base = run.base(realm);
        let idx = index_of(&issued(&run, realm).await);
        let of = json!({ "idx": idx });
        let (view, mine) = row(&run, &base, idx).await;
        assert_eq!(
            (&view["allocated"], &view["valid"]),
            (&json!(1), &json!(1))
        );
        assert_eq!(view["rowsPaging"]["noun"], "credentials");
        assert_eq!(mine["status"], "VALID");
        for (action, status, now) in [
            ("reinstate", 400, "VALID"),
            ("suspend", 200, "SUSPENDED"),
            ("suspend", 400, "SUSPENDED"),
            ("reinstate", 200, "VALID"),
            ("revoke", 200, "INVALID"),
            ("revoke", 200, "INVALID"),
            ("suspend", 400, "INVALID"),
            ("reinstate", 400, "INVALID"),
        ] {
            let action = format!("vc-status/{action}");
            let said = act(&run, &base, &action, of.clone()).await;
            assert_eq!(said.status, status, "{action}: {}", said.text());
            assert_eq!(row(&run, &base, idx).await.1["status"], now);
        }
        assert_eq!(row(&run, &base, idx).await.0["invalid"], 1);
        for (action, body) in [
            ("suspend", json!({ "idx": 131_071 })),
            ("suspend", json!({})),
            ("publish", json!({ "purpose": "other" })),
            ("other", json!({})),
        ] {
            let action = format!("vc-status/{action}");
            let said = act(&run, &base, &action, body).await;
            assert_eq!(said.status, 400, "{action}: {}", said.text());
        }
        let purpose = json!({ "purpose": "suspension" });
        let said = act(&run, &base, "vc-status/publish", purpose).await;
        assert_eq!(said.status, 200, "{}", said.text());
    }
    run.stop().await;
}

/// However many ask, with units of work and without.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revocation_stands_among_many_changes() {
    for units in [false, true] {
        let more = json!({ "persistence": { "mode": "memory",
                                            "atomicUnits": units } });
        let run = Arc::new(open(more).await);
        let base = run.base("acme");
        let idx = index_of(&issued(&run, "acme").await);
        let mut all = Vec::new();
        for n in 0..24 {
            let (run, base) = (run.clone(), base.clone());
            all.push(tokio::spawn(async move {
                let action = match n % 3 {
                    0 => "vc-status/suspend",
                    1 => "vc-status/reinstate",
                    _ => "vc-status/revoke",
                };
                let said = act(&run, &base, action, json!({ "idx": idx }));
                (n % 3 == 2, said.await)
            }));
        }
        for one in all {
            let (revoked, said) = one.await.unwrap();
            let known = [200, 400, 409].contains(&said.status);
            assert!(known, "{}: {}", said.status, said.text());
            assert!(!revoked || said.status == 200, "{}", said.text());
        }
        assert_eq!(row(&run, &base, idx).await.1["status"], "INVALID");
        Arc::try_unwrap(run).ok().unwrap().stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_claims_of_a_realm_are_chosen_and_its_people_given_them() {
    let run = open(json!({})).await;
    let base = run.base("acme");
    let at = format!("{base}/admin-api/credential-claims?user=nobody");
    let first = run.get(&at).await;
    assert_eq!(first.status, 200, "{}", first.text());
    let first = first.json();
    assert_eq!(first["selected"], first["defaults"]);
    assert_eq!(first["preview"]["claims"]["entryFound"], false);
    let made = json!({ "username": "pat" });
    let said = act(&run, &base, "users/create", made).await;
    assert_eq!(said.status, 200, "{}", said.text());
    for (action, body, status) in [
        ("add", json!({ "attribute": "TITLE" }), 200),
        ("add", json!({ "attribute": "title" }), 400),
        ("add", json!({ "name": "none" }), 400),
        ("remove", json!({ "attribute": "mobile" }), 400),
        ("select", json!({ "attributes": ["sn", "none"] }), 400),
        ("other", json!({}), 400),
    ] {
        let action = format!("credential-claims/{action}");
        let said = act(&run, &base, &action, body).await;
        assert_eq!(said.status, status, "{action}: {}", said.text());
    }
    let at = format!("{base}/admin-api/credential-claims?user=pat");
    let now = run.get(&at).await.json();
    let title = |view: &Json| {
        let rows = view["attributes"].as_array().unwrap();
        rows.iter()
            .find(|row| row["ldap"] == "title")
            .cloned()
            .unwrap()
    };
    assert_eq!(title(&now)["selected"], true);
    // The sweep gave it to them.
    assert_eq!(title(&now)["example"]["source"], "directory");
    assert_eq!(now["preview"]["claims"]["entryFound"], true);
    let again = act(&run, &base, "credential-claims/populate", json!({})).await;
    assert_eq!(again.json()["sweep"]["changed"], 0, "{}", again.text());
    let other = format!("{}/admin-api/credential-claims", run.base(""));
    assert_eq!(run.get(&other).await.json()["selected"], first["selected"]);
    let back = act(&run, &base, "credential-claims/defaults", json!({})).await;
    assert_eq!(back.json()["selected"], first["selected"]);
    run.stop().await;
}
