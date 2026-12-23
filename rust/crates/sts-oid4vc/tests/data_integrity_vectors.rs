// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The Data Integrity suites over RDF canonicalization against Node: the
//! `whole` section of `data-integrity-node.json`, which
//! `tests/tools/data-integrity-vectors.js` writes. An ECDSA signature is
//! random, so a document signed here is verified here and, when
//! `STS_DATA_INTEGRITY_OUT` names a file, written beside it for that tool's
//! `--check`.
//!
//! The directory is `STS_CRYPTO_VECTORS`, never committed; with it unset
//! these tests say so and pass.

#![allow(clippy::unwrap_used)] // a test file

use async_trait::async_trait;
use serde_json::{json, Value as Json};
use sts_crypto::algorithms::AcceptAll;
use sts_crypto::jws::sign_input;
use sts_crypto::keys::JwsKey;
use sts_oid4vc::data_integrity::{
    sign_document, verify_all_proofs, verify_proof, Expectations, Expected,
    NewProof, SUITES,
};
use sts_oid4vc::multikey::{bbs_key_of_multikey, bbs_multikey_of};
use sts_oid4vc::ports::HeldKey;
use sts_oid4vc::VcResult;

fn vectors() -> Option<Json> {
    let read = || {
        let dir = std::env::var("STS_CRYPTO_VECTORS").ok()?;
        let file = std::path::Path::new(&dir).join("data-integrity-node.json");
        std::fs::read_to_string(file).ok()
    };
    let Some(text) = read() else {
        eprintln!("data-integrity-node.json is not there: skipped");
        return None;
    };
    Some(serde_json::from_str(&text).unwrap())
}

fn read(text: &Json) -> Json {
    serde_json::from_str(text.as_str().unwrap()).unwrap()
}

struct Signer {
    jwk: Json,
    alg: &'static str,
}

#[async_trait]
impl HeldKey for Signer {
    fn alg(&self) -> &str {
        self.alg
    }
    fn kid(&self) -> &str {
        ""
    }
    async fn sign(&self, input: &[u8]) -> VcResult<Vec<u8>> {
        let key = JwsKey::from_jwk(&self.jwk)?;
        Ok(sign_input(self.alg, &key, input)?)
    }
}

fn expectations<'a>(suites: &'a [&'a str], now_ms: i64) -> Expectations<'a> {
    Expectations {
        purpose: "assertionMethod",
        challenge: Expected::NotAskedFor,
        domain: Expected::NotAskedFor,
        cryptosuites: Some(suites),
        created_required: true,
        max_age_s: None,
        clock_skew_s: 60,
        now_ms,
        resolve: None,
        policy: &AcceptAll,
    }
}

#[test]
fn proofs_verify_as_nodes() {
    let Some(all) = vectors() else {
        return;
    };
    let whole = &all["whole"];
    let suites: Vec<&str> = SUITES.iter().map(|one| one.id).collect();
    let how = expectations(&suites, whole["now"].as_i64().unwrap());
    let mut wrong = Vec::new();
    for row in whole["verified"].as_array().unwrap() {
        let document = read(&row["document"]);
        let (ok, checks) = if row["all"] == true {
            let read = verify_all_proofs(&document, &how);
            let checks: Vec<Json> =
                read.results.iter().map(|r| r.checks.to_json()).collect();
            (read.ok(), Json::from(checks))
        } else {
            let read = verify_proof(&document, &how);
            (read.ok(), read.checks.to_json())
        };
        if row["ok"] != ok || row["checks"] != checks {
            wrong.push(format!(
                "{}\n want {}\n got {}",
                row["what"], row["checks"], checks
            ));
        }
        // A verifier that names no suite accepts none of these.
        let unnamed = Expectations {
            cryptosuites: None,
            ..how
        };
        assert!(!verify_all_proofs(&document, &unnamed).ok());
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[tokio::test]
async fn documents_are_signed_as_nodes() {
    let Some(all) = vectors() else {
        return;
    };
    let whole = &all["whole"];
    let now = whole["now"].as_i64().unwrap();
    let suites: Vec<&str> = SUITES.iter().map(|one| one.id).collect();
    let mut made = Vec::new();
    for row in whole["signed"].as_array().unwrap() {
        let held = Signer {
            jwk: row["jwk"].clone(),
            alg: match row["jwk"]["crv"].as_str().unwrap() {
                "P-256" => "ES256",
                "P-384" => "ES384",
                _ => "EdDSA",
            },
        };
        let option = |name: &str| row["options"][name].as_str();
        let new = NewProof {
            cryptosuite: row["suite"].as_str(),
            created: Some("2026-01-01T00:00:00Z"),
            purpose: Some("assertionMethod"),
            id: option("id"),
            previous: option("previousProof").into_iter().collect(),
            ..NewProof::default()
        };
        let document = read(&row["document"]);
        let ours =
            sign_document(&document, &row["jwk"], &held, &new, &AcceptAll, now)
                .await;
        let ours = match (ours, row["answer"]["error"].as_str()) {
            (Err(ours), Some(node)) => {
                assert_eq!(ours.message, node, "{}", row["document"]);
                continue;
            }
            (ours, None) => ours.unwrap(),
            (Ok(_), Some(node)) => panic!("signed; Node: {}", node),
        };
        let node = read(&row["answer"]["ok"]);
        if held.alg == "EdDSA" {
            assert_eq!(ours.to_string(), node.to_string());
        } else {
            // All but the values, which are random.
            let bare = |document: &Json| {
                let mut document = document.clone();
                match &mut document["proof"] {
                    Json::Array(list) => list
                        .iter_mut()
                        .for_each(|one| one["proofValue"] = json!("")),
                    one => one["proofValue"] = json!(""),
                }
                document.to_string()
            };
            assert_eq!(bare(&ours), bare(&node));
        }
        if row["suite"] == "ecdsa-sd-2023" {
            continue;
        }
        let how = expectations(&suites, now);
        assert!(verify_all_proofs(&ours, &how).ok());
        let mut changed = ours.clone();
        changed["issuer"] = json!("did:example:other");
        assert!(!verify_all_proofs(&changed, &how).ok());
        for (ok, document) in [(true, ours), (false, changed)] {
            made.push(json!({
                "what": row["suite"], "ok": ok, "document": document,
            }));
        }
    }
    assert!(!made.is_empty());
    if let Ok(file) = std::env::var("STS_DATA_INTEGRITY_OUT") {
        let file = file.replace(".json", "-whole.json");
        std::fs::write(file, Json::from(made).to_string()).unwrap();
    }
}

#[test]
fn bbs_multikeys_are_nodes() {
    let Some(all) = vectors() else {
        return;
    };
    let public =
        sts_crypto::b64::decode_loose(all["bbs"]["public"].as_str().unwrap())
            .unwrap();
    let multikey = bbs_multikey_of(&public).unwrap();
    assert_eq!(all["bbs"]["multikey"], multikey);
    assert_eq!(bbs_key_of_multikey(&multikey).unwrap(), public);
    for wrong in ["", "z", "uAAAA", "z0", "zAAAA", &multikey[1..]] {
        assert!(bbs_key_of_multikey(wrong).is_err(), "{}", wrong);
    }
    assert!(bbs_multikey_of(&public[1..]).is_err());
}
