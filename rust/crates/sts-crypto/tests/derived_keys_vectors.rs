// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A post-quantum key derived from a P-384 one, as Node derives it
//! (`vcApiCompositeKeyFor()`): `vc-api-node.json`, written by
//! `tests/tools/vc-api-vectors.js`. The directory is `STS_CRYPTO_VECTORS`,
//! never committed; with it unset this says so and passes.

#![allow(clippy::unwrap_used)] // a test file

use serde_json::Value as Json;
use sts_crypto::jws::{derived_key, sign_input, verify_input};
use sts_crypto::keys::{JwsKey, KeyPolicy, Material};

#[test]
fn both_services_derive_one_key() {
    let Ok(dir) = std::env::var("STS_CRYPTO_VECTORS") else {
        eprintln!("STS_CRYPTO_VECTORS is not set: nothing is checked");
        return;
    };
    let path = std::path::Path::new(&dir).join("vc-api-node.json");
    let Ok(text) = std::fs::read_to_string(&path) else {
        eprintln!("no {}: run tests/tools/crypto-vectors.js", path.display());
        return;
    };
    let read: Json = serde_json::from_str(&text).unwrap();
    let keys = read["keys"].as_array().unwrap();
    assert_eq!(keys.len(), 10);
    for one in keys {
        let said = |name: &str| one[name].as_str().unwrap();
        let alg = said("alg");
        let base = JwsKey::from_jwk(&one["base"]).unwrap();
        let made = derived_key(&base, said("info"), alg).unwrap();
        let Material::Akp {
            public,
            private: Some(private),
            ..
        } = &made.material
        else {
            panic!("{alg} is not an AKP key");
        };
        assert_eq!(sts_crypto::b64::encode(public), said("pub"), "{alg}");
        assert_eq!(sts_crypto::b64::encode(private), said("priv"), "{alg}");
        let signature = sign_input(alg, &made, b"signed").unwrap();
        let public = made.public_jwk().unwrap().unwrap();
        let public = JwsKey::from_jwk(&public).unwrap();
        let strict = KeyPolicy::STRICT;
        let held = verify_input(alg, &public, b"signed", &signature, strict);
        assert!(held.unwrap(), "{alg}");
    }
}
