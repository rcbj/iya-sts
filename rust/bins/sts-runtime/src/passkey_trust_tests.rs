// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! When a list says something and when it says nothing, and a passkey's
//! attestation chain with a revoked certificate in it. No job can make a
//! metadata service lie, so the ages are held here.

#![allow(clippy::unwrap_used)] // tests

use serde_json::json;
use sts_pki::authority::hierarchy::CertifySpec;

use super::*;
use crate::admin_api::first_start::tests::started;

fn list() -> RiskModels {
    RiskModels {
        version: "7".into(),
        next_update_at: 1_000,
        published_at: 1_000,
        rows: vec![json!({ "key": "1f", "latestStatus": "REVOKED",
            "compromised": true,
            "statusReports": [{ "reason": "KEY_COMPROMISE" }] })],
    }
}

#[test]
fn a_list_out_of_date_says_nothing_and_one_in_date_what_it_holds() {
    let found = listed(list(), 1_500.0, 500.0).unwrap();
    assert_eq!(
        (&found["version"], &found["model"]["key"]),
        (&json!("7"), &json!("1f"))
    );
    assert_eq!(listed(list(), 1_501.0, 500.0), None);
    let undated = RiskModels {
        next_update_at: 0,
        ..list()
    };
    assert_eq!(listed(undated, 1.0, 500.0), None);
    let empty = RiskModels {
        rows: Vec::new(),
        ..list()
    };
    assert_eq!(listed(empty, 1_000.0, 500.0), None);

    let said = android(Some(list()), 1_500.0, 500.0);
    assert_eq!(said["checked"], true);
    assert_eq!(
        said["hits"][0],
        json!({ "serial": "1f",
        "status": "REVOKED", "reason": "KEY_COMPROMISE",
        "compromised": true })
    );
    let old = android(Some(list()), 1_501.0, 500.0);
    assert_eq!(
        (&old["checked"], &old["version"]),
        (&json!(false), &json!("7"))
    );
    assert!(old["why"].as_str().unwrap().contains("stale"));
    assert_eq!(android(Some(list()), 9e9, 0.0)["checked"], true);
    assert_eq!(android(None, 0.0, 500.0)["checked"], false);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_attestation_chain_is_refused_once_a_certificate_is_revoked() {
    let stack = started(json!({ "persistence": { "mode": "memory" } })).await;
    let held = PasskeyTrust {
        settings: stack.settings.clone(),
        persistence: stack.persistence.clone(),
        trust: stack.trust.clone(),
    };
    let pki = stack.pki.get().unwrap();
    let (_, public) = sts_crypto::pkcs7::generate_rsa(2048).unwrap();
    let made = pki
        .certify(
            "default",
            "jose",
            &CertifySpec {
                slot: "an-authenticator".to_string(),
                public_key_pem: public,
                alg: "RS256".to_string(),
                key_alg: "rsa-2048".to_string(),
                ..CertifySpec::default()
            },
        )
        .unwrap();
    let pem = |v: &Json| v.as_str().unwrap().to_string();
    let leaf = pem(&made["certificatePem"]);
    let above = [pem(&made["chainPem"][0]), pem(&made["chainPem"][1])];
    assert_eq!(held.verdict_for(&leaf, &above).unwrap()["refused"], false);
    pki.revoke(
        "default",
        "jose",
        &pem(&made["serialHex"]),
        Some("keyCompromise"),
        "",
        "a test",
    )
    .unwrap();
    let verdict = held.verdict_for(&leaf, &above).unwrap();
    assert_eq!(verdict["refused"], true, "{verdict}");
    assert_eq!(verdict["status"], "revoked");
    // One that cannot be read is no answer, which the attestation refuses.
    assert!(held.verdict_for("not a certificate", &above).is_err());
    stack.stop().await;
}
