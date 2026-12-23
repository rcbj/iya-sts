// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Key proofs, Android Key Attestations, App Attest statements and the TPM
//! attestations of certificate requests that Node
//! answered (`tests/tools/device-vectors.js`, `attestations`), answered here
//! under the same anchors at the same instant.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashMap;

use serde_json::{json, Value};
use sts_core::settings::DefaultValue;
use sts_crypto::secrets::node_base64;
use sts_devices::admin;
use sts_devices::attestation::{
    app_attest, csr_attestation, jwk_proof, Anchored, Authorities, Listed,
    Vendor,
};
use sts_devices::register::World;
use sts_pki::path::build::{verify_path_to_anchors, PathOptions};
use sts_pki::path::entry::{name_lines, Entry};

fn vectors() -> Option<Value> {
    let read = || {
        let dir = std::env::var("STS_CRYPTO_VECTORS").ok()?;
        let path = std::path::Path::new(&dir).join("devices-node.json");
        serde_json::from_str(&std::fs::read_to_string(path).ok()?).ok()
    };
    // A run that requires them fails in `sts-guards`, once for every file.
    let found = read();
    if found.is_none() {
        eprintln!("devices-node.json is not there: not checked");
    }
    found
}

struct Around {
    set: HashMap<String, Value>,
    now: i64,
}

impl World for Around {
    fn setting(&self, key: &str) -> Value {
        if let Some(value) = self.set.get(key) {
            return value.clone();
        }
        match sts_core::settings::row(key).expect(key).default {
            DefaultValue::Text(text) => json!(text),
            DefaultValue::Int(n) => json!(n),
            DefaultValue::Bool(b) => json!(b),
            DefaultValue::List(list) => json!(list),
            DefaultValue::Derived => Value::Null,
        }
    }
    fn now_ms(&self) -> i64 {
        self.now
    }
    fn security_keys(&self, _username: &str) -> Vec<Value> {
        Vec::new()
    }
}

/// The roots of the recording. The reasons a path is refused for are the
/// trust module's, so this gives none.
struct Roots {
    google: Vec<Vec<u8>>,
    apple: Vec<Vec<u8>>,
    tpm: Vec<Vec<u8>>,
    strict: bool,
    now: i64,
}

impl Authorities for Roots {
    fn uses_broken_algorithms(&self) -> bool {
        !self.strict
    }
    fn path(
        &self,
        vendor: Vendor,
        leaf: &[u8],
        rest: &[Vec<u8>],
    ) -> Result<Anchored, String> {
        let held = match vendor {
            Vendor::Android => &self.google,
            Vendor::Apple => &self.apple,
            Vendor::Tpm => &self.tpm,
        };
        let anchors: Vec<Entry> = held
            .iter()
            .map(|der| Entry::from_der(der).expect("a root"))
            .collect();
        let options = PathOptions {
            now_ms: self.now,
            ..PathOptions::default()
        };
        let found = verify_path_to_anchors(leaf, rest, &anchors, &options);
        if !found.ok {
            return Err("<why>".into());
        }
        let top = found.chain.last().expect("a root");
        let top = sts_pki::x509::Certificate::from_der(top).expect("a root");
        Ok(Anchored {
            anchor: format!(
                "{} (configured)",
                name_lines(&top.subject_der).join(", ")
            ),
            chain: found.chain,
        })
    }
    fn listed(&self, _chain: &[Vec<u8>]) -> Listed {
        Listed::default()
    }
}

// What the anchors' and the status list's own words are is not compared.
fn settled(value: &Value) -> Value {
    let mut out = value.clone();
    // Said again in the summary.
    for name in ["appId", "environment"] {
        if let Some(out) = out.as_object_mut() {
            out.remove(name);
        }
    }
    let att = &mut out["attestation"];
    if let Some(said) = att["summary"].as_str() {
        let said = said
            .split("trusted root: ")
            .next()
            .and_then(|said| said.split("(configured);").next())
            .unwrap_or("");
        att["summary"] = json!(said);
        for name in ["revocation", "chainSerials"] {
            if let Some(att) = att.as_object_mut() {
                att.remove(name);
            }
        }
    }
    out
}

fn without_reason(why: &str) -> String {
    let at = why
        .find("Attestation root (")
        .filter(|_| why.ends_with(")."));
    at.map_or(why, |at| &why[..at]).to_string()
}

#[test]
fn a_statement_is_answered_as_node_answers_it() {
    let Some(v) = vectors() else {
        eprintln!("devices-node.json was not found: skipped");
        return;
    };
    let told = &v["attestations"];
    let text = |value: &Value| value.as_str().unwrap_or("").to_string();
    let now = told["now"].as_i64().expect("an instant");
    let cases = told["cases"].as_array().expect("cases");
    assert!(cases.len() > 30, "{} cases", cases.len());
    let mut bad = Vec::new();
    for case in cases {
        let sent = &case["sent"];
        let mut set: HashMap<String, Value> = HashMap::from([(
            "devices.appleAppAttestAppIds".to_string(),
            told["app"].clone(),
        )]);
        for (key, value) in case["set"].as_object().expect("settings") {
            set.insert(key.clone(), value.clone());
        }
        let around = Around { set, now };
        let der = |name: &str| node_base64(&text(&told[name]));
        let roots = Roots {
            google: if sent["unanchored"] == true {
                Vec::new()
            } else {
                vec![der("google")]
            },
            apple: vec![der("apple")],
            tpm: Vec::new(),
            strict: false,
            now,
        };
        let nonce = text(&told["nonce"]);
        let rust = if sent["token"].is_string() {
            let audience = text(&told["audience"]);
            jwk_proof(&around, &roots, &text(&sent["token"]), &nonce, &audience)
        } else {
            let (key, statement) =
                (text(&sent["keyId"]), text(&sent["attestation"]));
            app_attest(&around, &roots, &key, &statement, &nonce)
        };
        let (code, rust) = match rust {
            Ok(proven) => (
                String::new(),
                json!({ "ok": true, "jwk": proven.jwk, "alg": proven.alg,
                        "attestation": proven.attestation }),
            ),
            Err(no) => (
                no.code.as_str().to_string(),
                json!({ "ok": false, "error": without_reason(&no.why) }),
            ),
        };
        let node = &case["answer"];
        let node = if node["ok"] == true {
            settled(node)
        } else {
            let why = match &node["error"] {
                Value::String(why) => why.clone(),
                _ => text(&node["errors"][0]),
            };
            json!({ "ok": false, "error": without_reason(&why) })
        };
        let rust = if rust["ok"] == true {
            settled(&rust)
        } else {
            rust
        };
        // What the signature verifier says is that module's.
        let own = |value: &Value| {
            text(&value["error"]).starts_with("The key proof does not verify")
        };
        let is_same = node == rust || (own(&node) && own(&rust));
        if !is_same || code != text(&case["code"]) {
            bad.push(format!(
                "{}: Node {} {node}\n    here {code} {rust}",
                case["name"], case["code"]
            ));
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

#[test]
fn a_requests_attestation_is_answered_as_node_answers_it() {
    let Some(v) = vectors() else {
        eprintln!("devices-node.json was not found: skipped");
        return;
    };
    let text = |value: &Value| value.as_str().unwrap_or("").to_string();
    let now = v["attestations"]["now"].as_i64().expect("an instant");
    let told = &v["attestations"]["requests"];
    let cases = told["cases"].as_array().expect("cases");
    assert!(cases.len() > 15, "{} cases", cases.len());
    let around = Around {
        set: HashMap::new(),
        now,
    };
    let mut bad = Vec::new();
    for case in cases {
        let is_anchored = case["unanchored"] == false;
        let tpm = is_anchored.then(|| node_base64(&text(&told["tpm"])));
        let roots = Roots {
            google: Vec::new(),
            apple: Vec::new(),
            tpm: tpm.into_iter().collect(),
            strict: case["strict"] == true,
            now,
        };
        let bundle = case["bundle"].as_str().map(node_base64);
        let key = text(&told["key"]);
        let found = csr_attestation(&around, &roots, bundle.as_deref(), &key);
        // The reason a path is refused for is the trust module's.
        let said = |of: &Value| {
            let mut of = of.clone();
            let why = text(&of["summary"]);
            let at = why.find("trusted root: ").unwrap_or(why.len());
            of["summary"] = json!(why[..at]);
            of
        };
        let node = &case["answer"];
        let (code, here, extra) = match found {
            Ok(found) => (
                String::new(),
                said(&found.attestation),
                found.extra_data.map(|one| sts_pki::der::hex(&one)),
            ),
            Err(no) => (no.code.as_str().to_string(), json!(no.why), None),
        };
        let there = if node["ok"] == true {
            said(&node["attestation"])
        } else {
            node["errors"][0].clone()
        };
        let is_same = here == there
            && code == text(&case["code"])
            && json!(extra) == case["extra"];
        if !is_same {
            bad.push(format!(
                "{}: Node {} {there}\n    here {code} {here}",
                case["name"], case["code"]
            ));
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

#[test]
fn the_schema_is_the_one_node_publishes() {
    if let Some(v) = vectors() {
        assert_eq!(v["schema"], admin::directory_table()["schema"]);
    }
}
