// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A client's registered key is asked about each time that it verifies an
//! assertion: its certificate has to chain and may not be revoked.

#![allow(clippy::unwrap_used)] // tests

use std::collections::HashMap;
use std::sync::Arc;

use base64::Engine;
use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_core::settings::Settings;
use sts_crypto::keys::JwsKey;
use sts_oauth::client_auth::{keys_from, RegisteredKey};
use sts_pki::authority::hierarchy::CertifySpec;
use sts_pki::authority::{Authority, MemoryRows, PkiConfig};
use sts_pki::x509::keys::pem_to_der;

use crate::stack::Stack;

fn registered(public: &str, x5c: &[&str]) -> RegisteredKey {
    let base64 = &base64::engine::general_purpose::STANDARD;
    let key = JwsKey::from_pem(public).unwrap();
    let mut jwk = json!(key.public_jwk().unwrap().unwrap());
    jwk["kid"] = "k".into();
    if !x5c.is_empty() {
        jwk["x5c"] = x5c
            .iter()
            .map(|pem| Json::from(base64.encode(pem_to_der(pem).unwrap())))
            .collect();
    }
    let set = json!({ "keys": [jwk] }).to_string();
    keys_from(&set).unwrap().remove(0)
}

#[tokio::test]
async fn a_registered_key_is_refused_once_its_certificate_is_revoked() {
    let settings = Settings::new(
        json!({ "persistence": { "mode": "memory" } }),
        HashMap::new(),
    );
    let stack = Stack::build(Arc::new(settings)).unwrap();
    stack.start().await.unwrap();
    let keys = &stack.oauth.tokens.auth.keys;
    let pki = stack.pki.get().unwrap();
    let (_, public) = sts_crypto::pkcs7::generate_rsa(2048).unwrap();
    let spec = CertifySpec {
        slot: "a-client".to_string(),
        public_key_pem: public.clone(),
        alg: "RS256".to_string(),
        key_alg: "rsa-2048".to_string(),
        ..CertifySpec::default()
    };
    let made = pki.certify("default", "jose", &spec).unwrap();
    let pem = |v: &Json| v.as_str().unwrap().to_string();
    let path = [
        pem(&made["certificatePem"]),
        pem(&made["chainPem"][0]),
        pem(&made["chainPem"][1]),
    ];
    let path: Vec<&str> = path.iter().map(String::as_str).collect();
    let ours = registered(&public, &path);
    keys.registered_key(&ours, "orders").await.unwrap();

    // A key with no certificate has nothing to revoke.
    let bare = registered(&public, &[]);
    keys.registered_key(&bare, "orders").await.unwrap();

    // Another authority's certificate over it, whose tiers have the names of
    // this service's: a name is not a signature.
    let elsewhere =
        Authority::new(Arc::new(MemoryRows::new()), PkiConfig::development());
    elsewhere.start(&[]);
    let theirs = elsewhere.certify("default", "jose", &spec).unwrap();
    let path = [
        pem(&theirs["certificatePem"]),
        pem(&theirs["chainPem"][0]),
        pem(&theirs["chainPem"][1]),
    ];
    let path: Vec<&str> = path.iter().map(String::as_str).collect();
    let broken = registered(&public, &path);
    let refused = keys.registered_key(&broken, "orders").await.unwrap_err();
    assert_eq!(refused.code, codes::STS_PKI_0016, "{}", refused.description);

    let serial = pem(&made["serialHex"]);
    let reason = Some("keyCompromise");
    pki.revoke("default", "jose", &serial, reason, "", "a test")
        .unwrap();
    let refused = keys.registered_key(&ours, "orders").await.unwrap_err();
    assert_eq!(refused.code, codes::STS_PKI_0129, "{}", refused.description);
    stack.stop().await;
}
