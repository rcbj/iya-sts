// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The specifications' own vectors for bbs-2023, ecdsa-sd-2023 and
//! ecdsa-rdfc-2019, and documents made to cost a verifier its time.
//!
//! The vectors carry private keys and are never committed: they are read
//! from `STS_VC_SUITES_DIR`, laid out as `tests/vc-suites/fetch-suites.sh`
//! lays them out (what `tests/vc_bbs2023.js` reads), and the tests that
//! want them say so and pass where it is not set. The rest is in
//! `tests/data_integrity_vectors.rs`.

#![allow(clippy::unwrap_used)] // a test file

use std::path::PathBuf;
use std::time::{Duration, Instant};

use serde_json::{json, Value as Json};

use super::bbs2023::{self, base_proof_with, BaseProof};
use super::selective::{canonicalize_and_group, Relabel};
use super::{ecdsa_sd, proof_hash, sha256, Map};
use crate::cbor::Cbor;
use crate::jsonld::JsonLd;
use crate::jws_alg::Hash;
use crate::{bbs, CryptoResult};

fn vectors(suite: &str) -> Option<PathBuf> {
    let Some(root) = std::env::var_os("STS_VC_SUITES_DIR") else {
        eprintln!("STS_VC_SUITES_DIR is not set: skipped");
        return None;
    };
    let specification = suite.trim_end_matches("-test-suite");
    Some(
        PathBuf::from(root)
            .join(suite)
            .join("tests/input")
            .join(specification)
            .join("TestVectors"),
    )
}

fn text(path: PathBuf) -> String {
    std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("{}: {}", path.display(), e))
}

fn read(path: PathBuf) -> Json {
    serde_json::from_str(&text(path)).unwrap()
}

fn hex(value: &Json) -> Vec<u8> {
    let text = value.as_str().unwrap();
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}

fn pointers(value: &Json) -> Vec<String> {
    serde_json::from_value(value.clone()).unwrap()
}

fn without_proof(document: &Json) -> Json {
    let mut document = document.clone();
    document.as_object_mut().unwrap().shift_remove("proof");
    document
}

/// The labelled statements and the mandatory ones of `dir`.
fn groups_are_the_vectors(
    dir: &std::path::Path,
    how: Relabel<'_>,
    mandatory: &[String],
) {
    let signed = read(dir.join("addSignedSDBase.json"));
    let (all, [group]) = canonicalize_and_group(
        &JsonLd::new(),
        &without_proof(&signed),
        how,
        [mandatory],
    )
    .unwrap();
    assert_eq!(json!(all.lines), read(dir.join("addBaseDocHMACCanon.json")));
    let shown: Vec<Json> = group
        .matching
        .iter()
        .map(|at| json!([at, all.lines[*at]]))
        .collect();
    let wanted = read(dir.join("addBaseTransform.json"));
    assert_eq!(json!(shown), wanted["mandatory"]["value"]);
}

/// The first text claim of the subject, changed.
fn changed(document: &Json) -> Json {
    let mut document = document.clone();
    let subject = document["credentialSubject"].as_object_mut().unwrap();
    let claim = subject
        .iter_mut()
        .find(|(name, value)| *name != "id" && value.is_string())
        .unwrap();
    *claim.1 = json!(format!("{}X", claim.1.as_str().unwrap()));
    document
}

#[test]
fn bbs_2023_is_the_specifications() {
    let Some(root) = vectors("vc-di-bbs-test-suite") else {
        return;
    };
    let keys = read(root.join("BBSKeyMaterial.json"));
    let public = hex(&keys["publicKeyHex"]);
    let secret = hex(&keys["privateKeyHex"]);
    let hmac_key = hex(&keys["hmacKeyString"]);
    assert_eq!(bbs::public_key_of(&secret).unwrap(), public);
    let bound = hex(
        &read(root.join("BBSDeriveMaterial.json"))["presentationHeaderHex"]
    );
    for (dir, set) in [("", "wind"), ("prc", "prCred")] {
        let dir = root.join(dir);
        let mandatory =
            pointers(&read(root.join(format!("{}Mandatory.json", set))));
        let selective =
            pointers(&read(root.join(format!("{}Selective.json", set))));
        groups_are_the_vectors(&dir, Relabel::Shuffled(&hmac_key), &mandatory);
        let signed = read(dir.join("addSignedSDBase.json"));
        let config = read(dir.join("addProofConfig.json"));
        let made = base_proof_with(
            &without_proof(&signed),
            &BaseProof {
                secret: &secret,
                public: &public,
                verification_method: config["verificationMethod"]
                    .as_str()
                    .unwrap(),
                purpose: config["proofPurpose"].as_str(),
                created: config["created"].as_str(),
                mandatory: &mandatory,
            },
            &hmac_key,
        )
        .unwrap();
        assert_eq!(made["proof"]["proofValue"], signed["proof"]["proofValue"]);
        assert!(bbs2023::verify_base_proof(&signed, &public).ok);

        let wanted = read(dir.join("derivedRevealDocument.json"));
        let derived =
            bbs2023::derive_proof(&signed, &selective, &bound).unwrap();
        assert_eq!(without_proof(&derived), without_proof(&wanted));
        // The BBS proof is random; everything round it is not.
        let parts = |document: &Json| {
            let value = document["proof"]["proofValue"].as_str();
            let bytes = super::proof_bytes("bbs-2023", value).unwrap();
            let mut parts = super::five_parts(&bytes[3..]).unwrap().unwrap();
            parts[0] = Cbor::Int(0);
            (bytes[..3].to_vec(), parts)
        };
        assert_eq!(parts(&derived), parts(&wanted));
        for document in [&derived, &wanted] {
            let got = bbs2023::verify_derived_proof(document, &public);
            assert!(got.ok, "{}", got.detail);
            assert_eq!(got.presentation_header.as_ref(), Some(&bound));
        }
        let other = bbs::generate_key_pair().unwrap().public;
        let refused = |document: &Json, key: &[u8]| {
            !bbs2023::verify_derived_proof(document, key).ok
        };
        assert!(refused(&changed(&wanted), &public));
        assert!(refused(&wanted, &other));
        let as_base = bbs2023::verify_derived_proof(&signed, &public);
        assert!(as_base.detail.contains("BASE proof"));
    }
}

#[test]
fn ecdsa_sd_2023_is_the_specifications() {
    let Some(root) = vectors("vc-di-ecdsa-test-suite") else {
        return;
    };
    let keys = read(root.join("ecdsa-sd-2023/SDKeyMaterial.json"));
    let hmac_key = hex(&keys["hmacKeyString"]);
    for (dir, set) in [("employ", "employ"), ("prc", "prCred")] {
        let dir = root.join("ecdsa-sd-2023").join(dir);
        let mandatory =
            pointers(&read(root.join(format!("{}Mandatory.json", set))));
        let selective =
            pointers(&read(root.join(format!("{}Selective.json", set))));
        groups_are_the_vectors(&dir, Relabel::Hmac(&hmac_key), &mandatory);
        let base = read(dir.join("addSignedSDBase.json"));
        let wanted = read(dir.join("derivedRevealDocument.json"));
        let derived = ecdsa_sd::derive_proof(&base, &selective).unwrap();
        assert_eq!(derived["proof"], wanted["proof"]);
        let method = base["proof"]["verificationMethod"].as_str().unwrap();
        let issuer = did_key_spki(method);
        let got = ecdsa_sd::verify_derived_proof(&wanted, &issuer);
        assert!(got.ok, "{}", got.detail);
        assert!(!ecdsa_sd::verify_derived_proof(&changed(&wanted), &issuer).ok);
        let as_base = ecdsa_sd::verify_derived_proof(&base, &issuer);
        assert!(as_base.detail.contains("BASE proof"));
    }
}

/// A did:key's P-256 key.
fn did_key_spki(method: &str) -> Vec<u8> {
    let (_, multikey) = method.rsplit_once("#z").unwrap();
    const ALPHABET: &str =
        "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let mut number = openssl::bn::BigNum::new().unwrap();
    for c in multikey.chars() {
        number.mul_word(58).unwrap();
        let digit = ALPHABET.find(c).unwrap() as u32;
        number.add_word(digit).unwrap();
    }
    ecdsa_sd::key_of(&number.to_vec())
        .unwrap()
        .public_key_to_der()
        .unwrap()
}

#[test]
fn ecdsa_rdfc_2019_hashes_are_the_specifications() {
    let Some(root) = vectors("vc-di-ecdsa-test-suite") else {
        return;
    };
    for (curve, hash) in [("P256", Hash::Sha256), ("P384", Hash::Sha384)] {
        let name = format!("ecdsa-rdfc-2019-{}", curve.to_lowercase());
        let dir = root.join(name);
        let signed = read(dir.join(format!("signedECDSA{}.json", curve)));
        let document = without_proof(&signed);
        let ld = JsonLd::new();
        let (canonical, _) = ld.canonize(&document).unwrap();
        let file =
            |what: &str| text(dir.join(format!("{}ECDSA{}.txt", what, curve)));
        assert_eq!(canonical, file("canonDoc"));
        let hashed: String = hash
            .digest(canonical.as_bytes())
            .iter()
            .map(|b| format!("{:02x}", b))
            .collect();
        assert_eq!(hashed, file("docHash").trim());
        if curve == "P256" {
            let proof = signed["proof"].as_object().unwrap();
            let hashed: String = proof_hash(&ld, &document, proof)
                .unwrap()
                .iter()
                .map(|b| format!("{:02x}", b))
                .collect();
            assert_eq!(hashed, file("proofHash").trim());
        }
    }
}

/// The 2 MiB a crypto thread has; a build without optimisation, whose
/// frames are several times as large, is given twice that.
const SMALL_STACK: usize = if cfg!(debug_assertions) {
    4 * 1024 * 1024
} else {
    2 * 1024 * 1024
};

/// Runs on a thread with the stack the crypto pool's have, and says how
/// long it took.
fn on_a_small_stack<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> (T, Duration) {
    let started = Instant::now();
    let out = std::thread::Builder::new()
        .stack_size(SMALL_STACK)
        .spawn(work)
        .unwrap()
        .join()
        .unwrap();
    (out, started.elapsed())
}

const P: &str = "https://e.example/p";

fn graph_of(count: usize, to: impl Fn(usize) -> Vec<usize>) -> Json {
    let nodes: Vec<Json> = (0..count)
        .map(|at| {
            let others: Vec<Json> = to(at)
                .into_iter()
                .map(|other| json!({"@id": format!("_:n{}", other)}))
                .collect();
            json!({"@id": format!("_:n{}", at), P: others})
        })
        .collect();
    json!({"@graph": nodes})
}

#[test]
fn a_hostile_document_is_refused_and_not_worked_on() {
    let clique = |n: usize| {
        graph_of(n, move |at| (0..n).filter(|other| *other != at).collect())
    };
    let terms: Map<String, Json> = (0..3000)
        .map(|at| (format!("t{}", at), json!("https://e.example/t")))
        .collect();
    let mut chain = Map::new();
    chain.insert("p0".to_string(), json!(format!("https://{}/", P)));
    for at in 1..1500 {
        chain.insert(format!("p{}", at), json!(format!("p{}:x", at - 1)));
    }
    let value = |at: usize| json!({"@id": format!("https://e.example/{}", at)});
    let many: Vec<Json> = (0..60_000).map(value).collect();
    let cases = [
        ("clique", clique(12)),
        ("large clique", clique(200)),
        ("ring", graph_of(3000, |at| vec![(at + 1) % 3000])),
        (
            "contexts",
            json!({
                "@context": terms,
                "https://e.example/x":
                    vec![json!({"@context": {"a": "https://a/"}}); 40_000],
            }),
        ),
        ("prefixes", json!({"@context": chain, "p1499:y": "z"})),
        ("values", json!({"@id": "https://e.example/", P: many})),
    ];
    for (what, document) in cases {
        let (got, took) =
            on_a_small_stack(move || JsonLd::new().canonize(&document));
        eprintln!(
            "{}: {:?} in {:?}",
            what,
            got.as_ref().map(|(text, _)| text.len()),
            took
        );
        assert!(took < Duration::from_secs(60), "{} {:?}", what, took);
    }
    let (got, _) =
        on_a_small_stack(move || JsonLd::new().canonize(&clique(200)));
    assert!(got.is_err());
}

#[test]
fn deep_documents_fit_a_crypto_threads_stack() {
    // As deep as `serde_json` reads.
    let wrap = |inner: Json, with: &dyn Fn(Json) -> Json| {
        (0..124).fold(inner, |inner, _| with(inner))
    };
    let member = |inner: Json| json!({P: inner});
    let list = |inner: Json| json!({"@list": [inner]});
    let array = |inner: Json| json!([inner]);
    let graph = |inner: Json| json!({"@graph": inner});
    let context = |inner: Json| json!({"t": {"@id": "https://e.example/t", "@context": inner}});
    let cases = [
        json!({P: wrap(json!("x"), &member)}),
        json!({P: wrap(json!("x"), &list)}),
        json!({P: wrap(json!("x"), &array)}),
        json!({P: wrap(json!([]), &graph)}),
        json!({"@context": wrap(json!({}), &context), "t": "x"}),
        json!({"@context": wrap(json!({}), &array), P: "x"}),
        json!({P: {"@type": "@json", "@value": wrap(json!(1), &array)}}),
    ];
    for document in cases {
        let (_, took) = on_a_small_stack(move || {
            let ld = JsonLd::new();
            let expanded = ld.expand(&document);
            if let Ok(expanded) = expanded {
                assert!(ld.compact(&Json::Array(expanded), &json!({})).is_ok());
            }
            ld.canonize(&document).map(|(text, _)| text)
        });
        assert!(took < Duration::from_secs(60), "{:?}", took);
    }
}

fn credential(claims: usize) -> Json {
    let subject: Map<String, Json> = (0..claims)
        .map(|at| (format!("https://e.example/{}", at), json!(at)))
        .collect();
    json!({
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "type": ["VerifiableCredential"],
        "issuer": "did:example:issuer",
        "credentialSubject": subject,
    })
}

fn base_of(document: &Json, keys: &bbs::BbsKeyPair) -> CryptoResult<Json> {
    bbs2023::create_base_proof(
        document,
        &BaseProof {
            secret: &keys.secret,
            public: &keys.public,
            verification_method: "did:example:issuer#bbs",
            purpose: None,
            created: None,
            mandatory: &["/issuer".to_string()],
        },
    )
}

#[test]
fn a_statement_with_a_label_of_no_node_is_refused() {
    let keys = bbs::generate_key_pair().unwrap();
    let mut document = credential(1);
    document["credentialSubject"]["https://e.example/0"] = json!("see _:x");
    assert!(base_of(&document, &keys).is_err());
    document["credentialSubject"]["https://e.example/0"] = json!("see _: x");
    let base = base_of(&document, &keys).unwrap();
    assert!(bbs2023::verify_base_proof(&base, &keys.public).ok);
}

#[test]
fn too_many_messages_are_refused() {
    let keys = bbs::generate_key_pair().unwrap();
    let refused = base_of(&credential(bbs::MAX_MESSAGES + 1), &keys);
    assert!(refused.is_err());
    // A proof's length says how many messages were signed, and a verifier
    // makes a generator for each: refused by its length alone.
    let base = base_of(&credential(3), &keys).unwrap();
    let mut derived = bbs2023::derive_proof(&base, &[], b"").unwrap();
    let value = derived["proof"]["proofValue"].as_str().unwrap();
    let bytes = super::proof_bytes("bbs-2023", Some(value)).unwrap();
    let mut parts = super::five_parts(&bytes[3..]).unwrap().unwrap();
    if let Cbor::Bytes(proof) = &mut parts[0] {
        let scalar = sha256(b"a scalar");
        for _ in 0..200_000 {
            proof.extend(std::iter::once(0).chain(scalar[1..].to_vec()));
        }
    }
    let value = super::proof_value([0xd9, 0x5d, 0x03], parts.to_vec()).unwrap();
    derived["proof"]["proofValue"] = json!(value);
    let started = Instant::now();
    assert!(!bbs2023::verify_derived_proof(&derived, &keys.public).ok);
    assert!(started.elapsed() < Duration::from_secs(20));
}

#[test]
fn many_threads_at_once() {
    let keys = bbs::generate_key_pair().unwrap();
    std::thread::scope(|scope| {
        for at in 0..8 {
            let keys = &keys;
            scope.spawn(move || {
                let base = base_of(&credential(at + 1), keys).unwrap();
                let bound = at.to_string();
                let derived =
                    bbs2023::derive_proof(&base, &[], bound.as_bytes())
                        .unwrap();
                let got = bbs2023::verify_derived_proof(&derived, &keys.public);
                assert!(got.ok, "{}", got.detail);
                assert_eq!(got.presentation_header, Some(bound.into_bytes()));
            });
        }
    });
}
