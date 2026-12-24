// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A passkey's attestation chain with a revoked certificate in it, held to
//! the revocation door. How old a list may be is held in `sts-risk`.

#![allow(clippy::unwrap_used)] // tests

use serde_json::{json, Value as Json};
use sts_credentials::webauthn::trust::Revocation;
use sts_pki::authority::hierarchy::CertifySpec;

use crate::admin_api::first_start::tests::started;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_attestation_chain_is_refused_once_a_certificate_is_revoked() {
    let stack = started(json!({ "persistence": { "mode": "memory" } })).await;
    let held = stack.risk.clone();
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
