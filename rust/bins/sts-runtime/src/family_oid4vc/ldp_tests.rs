// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

#![allow(clippy::unwrap_used)] // tests

//! `ldp_vc` against the running service: issued, resolved to the key the
//! realm publishes, derived by a wallet written here and presented.

use std::collections::HashSet;
use std::sync::Arc;

use async_trait::async_trait;
use serde_json::{json, Value as Json};
use sts_crypto::algorithms::AcceptAll;
use sts_crypto::data_integrity::bbs2023::{self, legacy};
use sts_oid4vc::data_integrity::{
    sign_document, verify_proof, Expectations, Expected, NewProof,
};
use sts_oid4vc::multikey::bbs_key_of_multikey;
use sts_oid4vc::ports::HeldKey;
use sts_oid4vc::VcResult;

use super::verifier_tests::{
    answered, failed, open, outcome, read_request, started,
};
use super::wire_tests::{request, Reply, Running, Wallet};

const PLAIN: &str = "IdentityCredentialLdpVc";
const BY_DID: &str = "IdentityCredentialLdpVcDid";

#[async_trait]
impl HeldKey for Wallet {
    fn alg(&self) -> &str {
        "ES256"
    }
    fn kid(&self) -> &str {
        ""
    }
    async fn sign(&self, input: &[u8]) -> VcResult<Vec<u8>> {
        Ok(sts_crypto::jws::sign_input("ES256", &self.key, input)?)
    }
}

async fn asked_for(
    wallet: &Wallet,
    run: &Running,
    realm: &str,
    config: &str,
) -> Reply {
    let base = run.base(realm);
    let token = run.token(realm, json!({})).await;
    let proof = wallet.proof(&base, &run.nonce(&base).await);
    let url = format!("{base}/oid4vci/credential");
    run.post(&url, &token, &request(config, &proof)).await
}

async fn issued(
    wallet: &Wallet,
    run: &Running,
    realm: &str,
    config: &str,
) -> Json {
    let said = asked_for(wallet, run, realm, config).await;
    assert_eq!(said.status, 200, "{}", said.text());
    said.json()["credentials"][0]["credential"].clone()
}

/// What the request asks for, of what the credential holds.
fn wanted(asked: &Json, held: &Json) -> Vec<String> {
    let claims = &asked["dcql_query"]["credentials"][0]["claims"];
    let mut out: Vec<String> = Vec::new();
    for claim in claims.as_array().unwrap() {
        let path = claim["path"].as_array().unwrap().iter();
        let path: String = path
            .map(|one| format!("/{}", one.as_str().unwrap()))
            .collect();
        if held.pointer(&path).is_some() && !out.contains(&path) {
            out.push(path);
        }
    }
    out
}

async fn presentation(wallet: &Wallet, derived: &Json, asked: &Json) -> Json {
    let unsecured = json!({
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "type": ["VerifiablePresentation"],
        "verifiableCredential": [derived],
    });
    let new = NewProof {
        purpose: Some("authentication"),
        challenge: asked["nonce"].as_str(),
        domain: asked["client_id"].as_str(),
        ..NewProof::default()
    };
    let now = super::now_ms();
    sign_document(&unsecured, &wallet.jwk, wallet, &new, &AcceptAll, now)
        .await
        .unwrap()
}

async fn asks(run: &Running, base: &str) -> (Json, Json) {
    let body = json!({ "format": "ldp_vc", "by": "value",
                       "response_mode": "direct_post" });
    let begun = started(run, base, body).await;
    assert_eq!(begun.status, 200, "{}", begun.text());
    let begun = begun.json();
    let asked = read_request(run, &begun).await;
    (asked, begun["state"].clone())
}

async fn sent(run: &Running, base: &str, asked: &Json, vp: &Json) -> Json {
    let id = &asked["dcql_query"]["credentials"][0]["id"];
    let token = json!({ id.as_str().unwrap(): [vp] }).to_string();
    let state = asked["state"].as_str().unwrap();
    answered(run, base, &[("vp_token", &*token), ("state", state)]).await;
    outcome(run, base, &asked["state"]).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn it_is_issued_published_derived_and_presented_in_each_realm() {
    let run = open(json!({})).await;
    let mut kids = HashSet::new();
    for realm in ["", "acme"] {
        let base = run.base(realm);
        let wallet = Wallet::new();
        let did = format!("{base}/.well-known/did.json");
        for config in [PLAIN, BY_DID] {
            let held = issued(&wallet, &run, realm, config).await;
            let method = held["proof"]["verificationMethod"].as_str().unwrap();
            let kid = method.rsplit(['/', '#']).next().unwrap().to_string();
            kids.insert(kid.clone());
            // The key is in the DID document, and at its own address.
            let document = run.get(&did).await.json();
            let methods = document["verificationMethod"].as_array().unwrap();
            let named = methods
                .iter()
                .find(|one| one["id"].as_str().unwrap().ends_with(&kid))
                .unwrap();
            let by_did = config == BY_DID;
            let issuer = if by_did {
                &document["id"]
            } else {
                &json!(base)
            };
            assert_eq!(&held["issuer"], issuer);
            for at in ["1", kid.as_str()] {
                let key = run.get(&format!("{base}/bbs/keys/{at}")).await;
                assert!(key.head.contains("cache-control: no-store"));
                let key = key.json();
                let multikey = &key["publicKeyMultibase"];
                assert_eq!(multikey, &named["publicKeyMultibase"]);
                assert_eq!(key["state"], "current");
                let public = bbs_key_of_multikey(multikey.as_str().unwrap());
                let whole = bbs2023::verify_base_proof(&held, &public.unwrap());
                assert!(whole.ok, "{}", whole.detail);
            }
            let subject = held["credentialSubject"]["id"].as_str().unwrap();
            assert!(subject.starts_with("did:jwk:"));

            let (asked, _) = asks(&run, &base).await;
            let shown = wanted(&asked, &held);
            let nonce = asked["nonce"].as_str().unwrap().as_bytes();
            let derived = bbs2023::derive_proof(&held, &shown, nonce).unwrap();
            let vp = presentation(&wallet, &derived, &asked).await;
            let said = sent(&run, &base, &asked, &vp).await;
            assert_eq!(said["verdict"]["ok"], true, "{:?}", failed(&said));
            assert_eq!(said["verdict"]["sub"], subject);
        }
        let none = run.get(&format!("{base}/bbs/keys/bbs-none")).await;
        assert_eq!(none.error(), (404, "not_found".to_string()));
    }
    // Each realm signs with a key of its own.
    assert_eq!(kids.len(), 2);
    run.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_is_not_the_holders_or_not_this_requests_is_refused() {
    let run = open(json!({})).await;
    let base = run.base("");
    let (wallet, thief) = (Wallet::new(), Wallet::new());
    let held = issued(&wallet, &run, "", PLAIN).await;
    let foreign = issued(&wallet, &run, "acme", PLAIN).await;
    let cases = [
        ("thief", "Holder binding"),
        ("tampered", "Derived proof"),
        ("other nonce", "Presentation header"),
        ("other realm", "Issuer key"),
        ("base proof", "Derived proof"),
        ("other challenge", "Holder binding"),
        ("no status", "Credential status"),
    ];
    for (case, check) in cases {
        let (asked, _) = asks(&run, &base).await;
        let mut shown = wanted(&asked, &held);
        if case == "no status" {
            shown.retain(|one| !one.starts_with("/credentialStatus"));
        }
        let nonce = asked["nonce"].as_str().unwrap().as_bytes();
        let nonce = match case {
            "other nonce" => b"another".as_slice(),
            _ => nonce,
        };
        let from = if case == "other realm" {
            &foreign
        } else {
            &held
        };
        let mut derived = bbs2023::derive_proof(from, &shown, nonce).unwrap();
        if case == "tampered" {
            derived["validUntil"] = json!("2099-01-01T00:00:00.000Z");
        }
        if case == "base proof" {
            derived = held.clone();
        }
        let by = if case == "thief" { &thief } else { &wallet };
        let mut to = asked.clone();
        if case == "other challenge" {
            to["nonce"] = json!("another");
        }
        let vp = presentation(by, &derived, &to).await;
        let said = sent(&run, &base, &asked, &vp).await;
        assert_eq!(said["verdict"]["ok"], false, "{case}: {said}");
        let why = failed(&said);
        let named = why.iter().any(|one| one.contains(check));
        assert!(named, "{case}: {why:?}");
    }
    // Whatever is sent in its place is refused and answered.
    for junk in [
        json!(null),
        json!([]),
        json!("{"),
        json!({ "type": "VerifiablePresentation" }),
        json!({ "type": ["VerifiablePresentation"],
                "verifiableCredential": [null] }),
        json!({ "proof": { "type": "DataIntegrityProof",
                           "cryptosuite": "bbs-2023" } }),
        json!({ "proof": "AAAA", "disclosedStatements": ["x"],
                "disclosedIndexes": [0] }),
    ] {
        let (asked, _) = asks(&run, &base).await;
        let said = sent(&run, &base, &asked, &junk).await;
        assert_ne!(said["verdict"]["ok"], true, "{junk}");
    }
    run.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_format_before_1_1_is_read_only_where_the_realm_asks_for_it() {
    for on in [true, false] {
        let run = open(json!({ "oid4vc": { "bbs2023LegacyFormat": on },
                               "oid4vp": { "requireStatusReference": "off" }
        }))
        .await;
        let base = run.base("");
        let wallet = Wallet::new();
        let held = issued(&wallet, &run, "", PLAIN).await;
        let suite = held["proof"]["cryptosuite"].as_str().unwrap();
        assert_eq!(suite == legacy::CRYPTOSUITE, on);
        let (asked, _) = asks(&run, &base).await;
        let nonce = asked["nonce"].as_str().unwrap().as_bytes();
        let envelope = if on {
            old_envelope(&run, &base, &held, nonce).await
        } else {
            json!({ "cryptosuite": "bbs-2023", "proof": "AAAA",
                    "disclosedStatements": ["x"], "disclosedIndexes": [0] })
        };
        let vp = presentation(&wallet, &envelope, &asked).await;
        let said = sent(&run, &base, &asked, &vp).await;
        let why = failed(&said);
        if on {
            assert_eq!(said["verdict"]["ok"], true, "{why:?}");
        } else {
            assert!(why[0].contains("pre-W3C"), "{why:?}");
        }
        run.stop().await;
    }
}

/// What a 1.0 wallet derived: every statement shown.
async fn old_envelope(
    run: &Running,
    base: &str,
    held: &Json,
    nonce: &[u8],
) -> Json {
    let key = run.get(&format!("{base}/bbs/keys/1")).await.json();
    let public = key["publicKeyMultibase"].as_str().unwrap();
    let public = bbs_key_of_multikey(public).unwrap();
    let mut document = held.clone();
    let mut options = document["proof"].take();
    document.as_object_mut().unwrap().remove("proof");
    let options = options.as_object_mut().unwrap();
    let signature = options.remove("proofValue").unwrap();
    let signature = &signature.as_str().unwrap()[1..];
    let signature = sts_crypto::b64::decode_loose(signature).unwrap();
    options.insert("@context".to_string(), document["@context"].clone());
    let options = json!(options);
    let statements = legacy::statements(&document).unwrap();
    let header = legacy::header(&options).unwrap();
    let messages: Vec<Vec<u8>> = statements
        .iter()
        .map(|one| one.as_bytes().to_vec())
        .collect();
    let all: Vec<usize> = (0..messages.len()).collect();
    let proof = sts_crypto::bbs::derive_proof(
        &public, &signature, &header, nonce, &messages, &all,
    );
    json!({ "cryptosuite": "bbs-2023",
            "proof": sts_crypto::b64::encode(&proof.unwrap()),
            "disclosedStatements": statements, "disclosedIndexes": all,
            "proofOptions": options })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_status_list_is_also_json_ld_with_a_proof_of_its_own() {
    let run = open(json!({})).await;
    for realm in ["", "acme"] {
        let base = run.base(realm);
        for purpose in ["revocation", "suspension"] {
            let url =
                format!("{base}/oid4vci/status-lists/bitstring/{purpose}");
            let accept = [("accept", "application/vc")];
            let said = run.send("GET", &url, &accept, "").await;
            assert_eq!(said.status, 200, "{}", said.text());
            let list = said.json();
            assert_eq!(list["credentialSubject"]["statusPurpose"], purpose);
            let report = verify_proof(
                &list,
                &Expectations {
                    purpose: "assertionMethod",
                    challenge: Expected::NotAskedFor,
                    domain: Expected::NotAskedFor,
                    cryptosuites: Some(&["eddsa-rdfc-2022"]),
                    created_required: true,
                    max_age_s: None,
                    clock_skew_s: 60,
                    now_ms: super::now_ms(),
                    resolve: None,
                    policy: &AcceptAll,
                },
            );
            assert!(report.ok(), "{:?}", report.checks);
            assert_eq!(list["issuer"], json!(report.controller));
            // The one signed is served again.
            let again = run.send("GET", &url, &accept, "").await;
            assert_eq!(again.text(), said.text());
        }
    }
    run.stop().await;
}

/// The realm's key is made on first use, by whichever request is first.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn of_many_first_uses_one_key_is_kept() {
    let run = Arc::new(open(json!({})).await);
    let mut all = Vec::new();
    for _ in 0..24 {
        let run = run.clone();
        all.push(tokio::spawn(async move {
            let held = issued(&Wallet::new(), &run, "acme", PLAIN).await;
            held["proof"]["verificationMethod"].to_string()
        }));
    }
    let mut methods = HashSet::new();
    for one in all {
        methods.insert(one.await.unwrap());
    }
    assert_eq!(methods.len(), 1, "{methods:?}");
    Arc::try_unwrap(run).ok().unwrap().stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pointer_that_does_not_fit_issues_nothing() {
    for pointers in ["issuer", "/nothing/here"] {
        let settings = json!({ "oid4vci": {
            "ldpVcMandatoryPointers": pointers } });
        let run = open(settings).await;
        let said = asked_for(&Wallet::new(), &run, "", PLAIN).await;
        assert_eq!(said.error(), (500, "server_error".to_string()));
        run.stop().await;
    }
}
