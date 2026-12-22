// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The WS-Security key references against Node: `wss-keys-node.json`, which
//! `tests/tools/crypto-vectors.js` writes.
//!
//! Every handle Node gives a certificate and a DEREncodedKeyValue, each name
//! it normalises, each algorithm its two lookups know, the kind of key each
//! certificate holds, and its answer about each certificate and private key
//! offered as a decryption pair. Every answer is deterministic, so there is
//! nothing of Rust's for Node to read back.
//!
//! The directory is `STS_CRYPTO_VECTORS`, never committed (the vectors hold
//! private keys); with it unset this test says so and passes.

#![allow(clippy::unwrap_used)] // a test file

use serde_json::{json, Value as Json};
use sts_crypto::xmldsig::{
    sign_ws_security_message, WsSecurityMessageOptions, XmlPolicy,
};
use sts_crypto::{wss_keys, xmlenc};

struct Check {
    failures: Vec<String>,
    checked: usize,
}

impl Check {
    fn same(&mut self, what: &str, rust: Json, node: &Json) {
        self.checked += 1;
        if rust != *node {
            self.failures
                .push(format!("{}:\n node {}\n rust {}", what, node, rust));
        }
    }
}

fn pair_answer(case: &Json, now: i64) -> Json {
    match wss_keys::decryption_key_pair_problem(
        case["certificate"].as_str().unwrap(),
        case["key"].as_str().unwrap(),
        now,
    ) {
        Ok(p) => json!({ "ok": true, "keyType": p.key_type,
            "keyDetail": p.key_detail, "certificatePem": p.certificate_pem }),
        Err(r) => json!({ "ok": false, "problem": r.problem.as_str(),
            "why": r.why }),
    }
}

fn strings(v: &Json) -> Vec<String> {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

/// The XML signature policy Node signed under, in the members the sign
/// chokepoint reads.
fn policy_of(v: &Json) -> XmlPolicy {
    XmlPolicy {
        sha1_allowed: v["sha1Allowed"].as_bool().unwrap_or(false),
        broken_algorithms: v["brokenAlgorithms"].as_bool().unwrap_or(false),
        signature_algorithms: strings(&v["signatureAlgorithms"]),
        pqc_only: v["pqcOnly"].as_bool().unwrap_or(false),
        jose_signing_algorithms: strings(&v["joseSigningAlgorithms"]),
        ..XmlPolicy::default()
    }
}

/// The document with its SignatureValue emptied.
fn unsigned(xml: &str) -> String {
    let open = "<ds:SignatureValue>";
    let start = xml.find(open).unwrap() + open.len();
    let end = xml.find("</ds:SignatureValue>").unwrap();
    format!("{}{}", &xml[..start], &xml[end..])
}

/// One message signed as Node signed it, or refused as Node refused it.
fn message(
    c: &Json,
    policy: &XmlPolicy,
    check: &mut Check,
    signed: &mut Vec<Json>,
) {
    let name = c["name"].as_str().unwrap();
    let key = openssl::pkey::PKey::private_key_from_pem(
        c["privateKeyPem"].as_str().unwrap().as_bytes(),
    )
    .unwrap();
    let options = WsSecurityMessageOptions {
        sig_alg: c["sigAlg"].as_str(),
        ids: strings(&c["options"]["ids"]),
        token_id: c["options"]["tokenId"].as_str().unwrap(),
        after: c["options"]["after"].as_str(),
        signature_id: c["options"]["signatureId"].as_str(),
        policy: policy.clone(),
    };
    let input = c["input"].as_str().unwrap();
    match sign_ws_security_message(input, &key, &options) {
        Err(e) => {
            check.same(name, json!(e.to_string()), &c["why"]);
            check.same(name, json!(e.code().map(|c| c.as_str())), &c["code"]);
        }
        Ok(xml) => {
            let node = c["signed"].as_str().unwrap_or("");
            if node.is_empty() {
                check.failures.push(format!(
                    "{name}: Node refused it ({}), this signed it",
                    c["why"]
                ));
                return;
            }
            if c["same"] == json!(true) {
                check.same(name, json!(xml), &c["signed"]);
            } else {
                check.same(name, json!(unsigned(&xml)), &json!(unsigned(node)));
            }
            signed.push(json!({ "name": name, "signed": xml,
                "certPem": c["certPem"], "expectOk": c["verifies"] }));
        }
    }
}

#[test]
fn ws_security_key_references_match_node() {
    let Ok(dir) = std::env::var("STS_CRYPTO_VECTORS") else {
        eprintln!(
            "STS_CRYPTO_VECTORS is not set: wss-keys-node.json is not checked"
        );
        return;
    };
    let path = std::path::PathBuf::from(dir).join("wss-keys-node.json");
    let v: Json =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let mut check = Check {
        failures: Vec::new(),
        checked: 0,
    };
    let rows = |name: &str| v[name].as_array().unwrap().clone();
    for c in rows("certificates") {
        let name = c["name"].as_str().unwrap();
        let text = c["certificate"].as_str().unwrap();
        check.same(
            &format!("{}: the handles", name),
            json!(wss_keys::wss_certificate_handles(text)),
            &c["handles"],
        );
        check.same(
            &format!("{}: the thumbprint", name),
            json!(wss_keys::wss_thumbprint_sha1(text)),
            &c["thumbprint"],
        );
        check.same(
            &format!("{}: the kind of key", name),
            json!(xmlenc::recipient_public_key(text)
                .ok()
                .map(|k| k.key_type())),
            &c["keyType"],
        );
    }
    for (at, c) in rows("keyValues").iter().enumerate() {
        check.same(
            &format!("key value {}", at),
            json!(wss_keys::wss_key_value_handle(c["value"].as_str().unwrap())),
            &c["handle"],
        );
    }
    for c in rows("names") {
        let name = c["name"].as_str().unwrap();
        check.same(name, json!(wss_keys::wss_issuer_name(name)), &c["out"]);
    }
    for c in rows("serials") {
        let serial = c["serial"].as_str().unwrap();
        check.same(
            serial,
            json!(wss_keys::wss_issuer_serial_handle("CN=a", serial)),
            &c["out"],
        );
    }
    for c in rows("uris") {
        let uri = c["uri"].as_str().unwrap();
        check.same(
            uri,
            json!(xmlenc::cipher_by_uri(uri).map(|x| json!({
                "name": x.name, "keyBytes": x.key_bytes,
                "ivBytes": x.iv_bytes(), "tagBytes": x.tag_bytes() }))),
            &c["cipher"],
        );
        check.same(
            uri,
            json!(xmlenc::transport_by_uri(uri).map(|x| json!({
                "name": x.name, "scheme": x.scheme, "hash": x.hash }))),
            &c["transport"],
        );
    }
    let now = v["now"].as_i64().unwrap();
    for c in rows("pairs") {
        check.same(
            &format!("the pair: {}", c["name"].as_str().unwrap()),
            pair_answer(&c, now),
            &c["answer"],
        );
    }
    let mut signed = Vec::new();
    for c in rows("messages") {
        message(&c, &policy_of(&v["policy"]), &mut check, &mut signed);
    }
    if std::env::var_os("STS_WRITE_VECTORS").is_some() {
        let out = json!({ "signed": signed });
        std::fs::write(
            std::path::PathBuf::from(
                std::env::var("STS_CRYPTO_VECTORS").unwrap(),
            )
            .join("wss-messages-rust.json"),
            serde_json::to_string_pretty(&out).unwrap(),
        )
        .unwrap();
    }
    assert!(
        check.failures.is_empty(),
        "{} differences:\n{}",
        check.failures.len(),
        check.failures.join("\n")
    );
    eprintln!("{} answers as Node gives them", check.checked);
}
