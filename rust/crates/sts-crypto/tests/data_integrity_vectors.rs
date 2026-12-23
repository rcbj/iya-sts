// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! JSON-LD, RDFC-1.0, bbs-2023 and ecdsa-sd-2023 against Node:
//! `data-integrity-node.json`, which `tests/tools/data-integrity-vectors.js`
//! writes. Every answer is compared, and every refusal in Node's words
//! where they are its own and not a JavaScript engine's.
//!
//! The directory is `STS_CRYPTO_VECTORS`, never committed; with it unset
//! these tests say so and pass. With `STS_DATA_INTEGRITY_OUT` set to a file,
//! what is made here is written there for that tool's `--check`.

#![allow(clippy::unwrap_used)] // a test file

use std::sync::OnceLock;

use serde_json::{json, Value as Json};
use sts_crypto::b64::{decode_loose, encode};
use sts_crypto::data_integrity::bbs2023::{self, legacy};
use sts_crypto::data_integrity::ecdsa_sd;
use sts_crypto::data_integrity::selective::select_json_ld;
use sts_crypto::jsonld::JsonLd;
use sts_crypto::raw_sig::{
    ephemeral_key_pair, sign_raw_signature, EcdsaEncoding, RawFamily, RawHash,
    RawScheme,
};
use sts_crypto::{bbs, CryptoResult};

static VECTORS: OnceLock<Option<Json>> = OnceLock::new();

fn section(name: &str) -> Option<&'static Json> {
    let all = VECTORS.get_or_init(|| {
        let dir = std::env::var("STS_CRYPTO_VECTORS").ok()?;
        let file = std::path::Path::new(&dir).join("data-integrity-node.json");
        let text = std::fs::read_to_string(file).ok()?;
        Some(serde_json::from_str(&text).unwrap())
    });
    if all.is_none() {
        eprintln!("data-integrity-node.json is not there: skipped");
    }
    all.as_ref().map(|v| &v[name])
}

fn read(text: &Json) -> Json {
    serde_json::from_str(text.as_str().unwrap()).unwrap()
}

fn bytes(text: &Json) -> Vec<u8> {
    decode_loose(text.as_str().unwrap()).unwrap()
}

fn rows(value: &Json) -> &[Json] {
    value.as_array().unwrap()
}

fn texts(value: &Json) -> Vec<String> {
    rows(value)
        .iter()
        .map(|one| one.as_str().unwrap().to_string())
        .collect()
}

/// Whether Node's refusal is the engine's, or one its cache of contexts
/// makes depend on what ran before.
fn accidental(error: &str) -> bool {
    error.starts_with("Cannot read properties")
        || error.contains("is not a function")
        || error.contains("must not contain mappings")
}

/// What is wrong with an answer, if anything is.
fn differs(want: &Json, got: &CryptoResult<String>) -> Option<String> {
    match (want["error"].as_str(), got) {
        (Some(error), Err(_)) if accidental(error) => None,
        (Some(error), Err(got)) if got.0 == error => None,
        (Some(error), Ok(_)) if accidental(error) => None,
        (None, Ok(got)) if want["ok"] == got.as_str() => None,
        (_, got) => Some(format!("want {}\n got {:?}", want, got)),
    }
}

/// Numbers as JavaScript has them, so that texts compare.
fn canonical(value: &Json) -> String {
    sts_crypto::sigstore::jcs_canonical_json(value)
}

#[test]
fn documents_are_nodes() {
    let Some(documents) = section("documents") else {
        return;
    };
    let mut wrong = Vec::new();
    let mut good = 0;
    for row in rows(documents) {
        let document = read(&row["document"]);
        let expanded = JsonLd::new().expand(&document);
        // A node or a typed value whose identifier comes to nothing has no
        // statement: it is refused here rather than left out.
        let nameless = row["expand"]["ok"].as_str().is_some_and(|text| {
            text.contains(r#""@id":"""#) || text.contains(r#""@id":null"#)
        });
        let mut check = |what: &str, want: &Json, got: CryptoResult<String>| {
            let refused = got
                .as_ref()
                .is_err_and(|e| e.0 == "Safe mode validation error.");
            if refused && nameless {
                return;
            }
            if let Some(why) = differs(want, &got) {
                wrong.push(format!("{} {}\n {}", what, row["document"], why));
            }
        };
        let normal = |want: &Json| match want["ok"].as_str() {
            Some(text) => {
                let value = serde_json::from_str(text).unwrap();
                json!({"ok": canonical(&value)})
            }
            None => want.clone(),
        };
        let list = expanded.clone().map(Json::Array);
        check(
            "expand",
            &normal(&row["expand"]),
            list.clone().map(|one| canonical(&one)),
        );
        if let (Ok(list), true) = (list, row["expand"]["ok"].is_string()) {
            let context =
                document.get("@context").cloned().unwrap_or(json!({}));
            check(
                "compact",
                &normal(&row["compact"]),
                JsonLd::new()
                    .compact(&list, &context)
                    .map(|one| canonical(&one)),
            );
            check("nquads", &row["nquads"], JsonLd::new().to_nquads(&document));
        }
        let got = JsonLd::new().canonize(&document).map(|(text, _)| text);
        good += usize::from(got.is_ok());
        check("canonical", &row["canonical"], got);
    }
    for one in wrong.iter().take(12) {
        eprintln!("{}\n", one);
    }
    assert!(good > 1000, "{} canonical", good);
    assert_eq!(wrong.len(), 0, "of {}", rows(documents).len());
}

#[test]
fn selections_are_nodes() {
    let Some(selections) = section("selections") else {
        return;
    };
    let document = read(&selections["document"]);
    for row in rows(&selections["rows"]) {
        let got = select_json_ld(&document, &texts(&row["pointers"]));
        let got = got.map(|one| one.unwrap_or(Json::Null).to_string());
        assert_eq!(differs(&row["answer"], &got), None, "{}", row["pointers"]);
    }
}

fn same_verdict(row: &Json, ok: bool, detail: &str) -> Option<String> {
    if row["ok"] != ok {
        return Some(format!("{}: {} {}", row["what"], ok, detail));
    }
    let want = row["detail"].as_str().unwrap();
    // A map that names too few nodes is said here before the signatures are
    // counted.
    if detail.contains("label map does not name every blank node") {
        return None;
    }
    // A CBOR reader and a JavaScript engine word their own refusals.
    (want.starts_with("PROOF_") && want != detail)
        .then(|| format!("{}: {} not {}", row["what"], detail, want))
}

#[test]
fn bbs_proofs_from_node() {
    let Some(rows_of) = section("bbs") else {
        return;
    };
    let public = bytes(&rows_of["public"]);
    let secret = bytes(&rows_of["secret"]);
    assert_eq!(bbs::public_key_of(&secret).unwrap(), public);
    let mut wrong = Vec::new();
    for row in rows(&rows_of["base"]) {
        let got = bbs2023::verify_base_proof(&read(&row["document"]), &public);
        wrong.extend(same_verdict(row, got.ok, &got.detail));
    }
    for row in rows(&rows_of["derived"]) {
        let got =
            bbs2023::verify_derived_proof(&read(&row["document"]), &public);
        wrong.extend(same_verdict(row, got.ok, &got.detail));
        assert_eq!(json!(got.statements), row["statements"]);
    }
    assert!(wrong.is_empty(), "{:#?}", wrong);
}

#[test]
fn ecdsa_sd_proofs_from_node() {
    let Some(rows_of) = section("sd") else {
        return;
    };
    let issuer = bytes(&rows_of["spki"]);
    let mut wrong = Vec::new();
    for row in rows(&rows_of["derived"]) {
        let got =
            ecdsa_sd::verify_derived_proof(&read(&row["document"]), &issuer);
        wrong.extend(same_verdict(row, got.ok, &got.detail));
    }
    assert!(wrong.is_empty(), "{:#?}", wrong);
    for base in rows(&rows_of["base"]) {
        let derived = ecdsa_sd::derive_proof(
            &read(base),
            &["/credentialSubject/email".to_string()],
        )
        .unwrap();
        let got = ecdsa_sd::verify_derived_proof(&derived, &issuer);
        assert!(got.ok, "{}", got.detail);
    }
}

#[test]
fn legacy_credentials_from_node() {
    let Some(row) = section("legacy") else {
        return;
    };
    let public = bytes(&row["public"]);
    let credential = read(&row["credential"]);
    assert!(legacy::verify_base(&credential, &public));
    let mut document = credential.as_object().unwrap().clone();
    let proof = document.shift_remove("proof").unwrap();
    let context = document["@context"].clone();
    let statements = legacy::statements(&Json::Object(document)).unwrap();
    assert_eq!(json!(statements), row["statements"]);
    let mut config = proof.as_object().unwrap().clone();
    config.insert("@context".to_string(), context);
    let header = legacy::header(&Json::Object(config)).unwrap();
    assert_eq!(header, bytes(&row["header"]));
    let shown: Vec<usize> = rows(&row["shown"])
        .iter()
        .map(|n| n.as_u64().unwrap() as usize)
        .collect();
    let disclosed: Vec<String> =
        shown.iter().map(|at| statements[*at].clone()).collect();
    let verify = |disclosed: &[String], shown: &[usize]| {
        legacy::verify_derived(
            &public,
            &bytes(&row["proof"]),
            &header,
            &bytes(&row["presentation"]),
            disclosed,
            shown,
        )
    };
    assert!(verify(&disclosed, &shown));
    assert!(!verify(&statements[..2], &shown));
    assert!(!verify(&disclosed, &[0, 4]));
    assert!(!verify(&disclosed, &[1, usize::MAX]));
    let mut outside = read(&row["credential"]);
    outside["@context"][1] =
        json!("https://www.w3.org/ns/credentials/examples/v2");
    let refused = legacy::statements(&outside).unwrap_err();
    assert_eq!(row["refusal"]["error"], refused.0);
}

fn credential() -> Json {
    json!({
        "@context": [
            "https://www.w3.org/ns/credentials/v2",
            "https://iyasec.io/contexts/identity/v1",
        ],
        "id": "urn:uuid:5a1f6a2e-0000-4000-8000-000000000001",
        "type": ["VerifiableCredential", "IdentityCredential"],
        "issuer": "did:web:issuer.example",
        "validFrom": "2026-01-01T00:00:00.000Z",
        "credentialSubject": {
            "given_name": "Pat", "family_name": "Smith", "email": "p@e.com",
        },
        "credentialStatus": [{
            "type": "BitstringStatusListEntry", "statusPurpose": "revocation",
            "statusListIndex": "1",
            "statusListCredential": "https://issuer.example/s",
        }],
    })
}

fn pointers(list: &[&str]) -> Vec<String> {
    list.iter().map(|one| one.to_string()).collect()
}

/// One proof and what must be refused of it.
fn altered(secured: &Json) -> Vec<(&'static str, bool, Json)> {
    let mut claim = secured.clone();
    claim["credentialSubject"]["given_name"] = json!("Alex");
    let mut purpose = secured.clone();
    purpose["proof"]["proofPurpose"] = json!("authentication");
    let mut cut = secured.clone();
    let value = secured["proof"]["proofValue"].as_str().unwrap();
    cut["proof"]["proofValue"] = json!(value[..value.len() - 4]);
    vec![
        ("unchanged", true, secured.clone()),
        ("claim", false, claim),
        ("purpose", false, purpose),
        ("cut", false, cut),
    ]
}

#[test]
fn proofs_made_here() {
    let method = "did:web:issuer.example#key";
    let made = |rows: Vec<(&str, bool, Json)>| -> Vec<Json> {
        rows.into_iter()
            .map(|(what, ok, document)| {
                json!({"what": what, "ok": ok, "document": document})
            })
            .collect()
    };
    let keys = bbs::generate_key_pair().unwrap();
    let mandatory = pointers(&["/issuer", "/validFrom"]);
    let base = bbs2023::create_base_proof(
        &credential(),
        &bbs2023::BaseProof {
            secret: &keys.secret,
            public: &keys.public,
            verification_method: method,
            purpose: None,
            created: None,
            mandatory: &mandatory,
        },
    )
    .unwrap();
    let base_rows = altered(&base);
    for (what, ok, document) in &base_rows {
        let got = bbs2023::verify_base_proof(document, &keys.public);
        assert_eq!(got.ok, *ok, "{} {}", what, got.detail);
        let got = bbs2023::verify_derived_proof(document, &keys.public);
        assert!(!got.ok, "a base proof is not a verifier's");
    }
    let mut derived_rows = Vec::new();
    for chosen in [
        pointers(&["/credentialSubject/given_name"]),
        pointers(&["/credentialSubject", "/credentialStatus"]),
        pointers(&[]),
    ] {
        let derived =
            bbs2023::derive_proof(&base, &chosen, b"for a verifier").unwrap();
        for row in altered(&derived) {
            let got = bbs2023::verify_derived_proof(&row.2, &keys.public);
            assert_eq!(got.ok, row.1, "{} {}", row.0, got.detail);
            derived_rows.push(row);
        }
    }
    let other = bbs::generate_key_pair().unwrap();
    assert!(!bbs2023::verify_base_proof(&base, &other.public).ok);

    let issuer = ephemeral_key_pair(Some("prime256v1")).unwrap();
    let spki = issuer.public_key_to_der().unwrap();
    let unsigned = ecdsa_sd::prepare_base_proof(
        &credential(),
        &ecdsa_sd::BaseProof {
            created: "2026-01-01T00:00:00Z",
            verification_method: method,
            purpose: None,
            mandatory: &mandatory,
        },
    )
    .unwrap();
    let scheme = RawScheme::new(RawFamily::Ecdsa, Some(RawHash::Sha256))
        .with_encoding(EcdsaEncoding::P1363);
    let signature =
        sign_raw_signature(&scheme, &issuer, unsigned.to_sign()).unwrap();
    let sd_base = unsigned.signed(signature).unwrap();
    let sd_derived = ecdsa_sd::derive_proof(
        &sd_base,
        &pointers(&["/credentialSubject/given_name"]),
    )
    .unwrap();
    let sd_rows = altered(&sd_derived);
    for (what, ok, document) in &sd_rows {
        let got = ecdsa_sd::verify_derived_proof(document, &spki);
        assert_eq!(got.ok, *ok, "{} {}", what, got.detail);
    }
    assert!(!ecdsa_sd::verify_derived_proof(&sd_base, &spki).ok);

    let mut options = serde_json::Map::new();
    options.insert("verificationMethod".to_string(), json!(method));
    let (old, _) =
        legacy::issue(&credential(), &options, &keys.secret, &keys.public)
            .unwrap();
    assert!(legacy::verify_base(&old, &keys.public));

    if let Ok(file) = std::env::var("STS_DATA_INTEGRITY_OUT") {
        let out = json!({
            "bbs": {
                "public": encode(&keys.public),
                "base": made(base_rows),
                "derived": made(derived_rows),
            },
            "sd": {"spki": encode(&spki), "derived": made(sd_rows)},
            "legacy": {"public": encode(&keys.public), "credential": old},
        });
        std::fs::write(file, out.to_string()).unwrap();
    }
}
