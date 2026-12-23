// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What a WebAuthn ceremony asks the passkey policy, against Node as it is
//! now: `passkey-policy-node.json`, which
//! `tests/tools/passkey-policy-vectors.js` writes over Node's own modules.
//! Held to it, over sixteen profiles and settings: the credProtect rule
//! (#1955 P7), the options of a registration and a sign-in, the question
//! put to the issuance policy, its strict reading, and the refusal with its
//! code and its sentence. The directory is `STS_CRYPTO_VECTORS`, never
//! committed; with it unset this test says so and passes.

#![allow(clippy::unwrap_used, clippy::expect_used)] // a test file

use std::path::Path;
use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_credentials::webauthn::policy::{
    strict_reading, PolicySource, WebauthnPolicy,
};

/// One case's settings, mode, realm and profile.
struct Case(Json);

impl PolicySource for Case {
    fn setting(&self, key: &str) -> Json {
        let held = self.0["settings"].get(key);
        held.unwrap_or_else(|| panic!("no setting {key}")).clone()
    }
    fn value_in_force(&self, key: &str) -> Json {
        self.0["inForce"][key].clone()
    }
    fn predicate(&self, name: &str) -> bool {
        let held = self.0["predicates"][name].as_bool();
        held.unwrap_or_else(|| panic!("no predicate {name}"))
    }
    fn realm_id(&self) -> String {
        self.0["realm"]["id"].as_str().unwrap().into()
    }
    fn realm_name(&self) -> String {
        self.0["realm"]["name"].as_str().unwrap().into()
    }
    fn profile(&self, _name: &str) -> Json {
        self.0["profile"].clone()
    }
    fn selection_for(&self, _username: &str, _application: &str) -> String {
        "default".into()
    }
    fn authn_allows(&self, _mechanism: &str, _role: &str) -> bool {
        true
    }
    fn passkey_verdict(&self, question: &Json) -> Json {
        strict_reading(question)
    }
    fn person_attribute_values(
        &self,
        username: &str,
        attribute: &str,
    ) -> Vec<String> {
        if username == "dora" && attribute == "serialNumber" {
            vec!["SN-1".into()]
        } else {
            Vec::new()
        }
    }
}

struct Report(Vec<String>);

impl Report {
    fn same(&mut self, at: &str, rust: &Json, node: &Json) {
        if rust != node {
            self.0.push(format!("{at}\n   node {node}\n   rust {rust}"));
        }
    }
}

#[test]
fn a_ceremony_asks_and_is_answered_as_in_node() {
    let Ok(dir) = std::env::var("STS_CRYPTO_VECTORS") else {
        eprintln!("STS_CRYPTO_VECTORS is not set: not checked");
        return;
    };
    let file = Path::new(&dir).join("passkey-policy-node.json");
    let Ok(held) = std::fs::read(&file) else {
        eprintln!("{} is not there: not checked", file.display());
        return;
    };
    let node: Json = serde_json::from_slice(&held).unwrap();
    let mut out = Report(Vec::new());
    let mut enforced = 0;
    for case in node["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let policy = WebauthnPolicy::new(Arc::new(Case(case.clone())));
        let (named, level, enforce) = policy.cred_protect_rule(None);
        out.same(
            &format!("{name}: the credProtect rule"),
            &json!({ "policy": named, "level": level, "enforce": enforce }),
            &case["protect"],
        );
        for one in case["creation"].as_array().unwrap() {
            let (kind, lane) =
                (one["kind"].as_str().unwrap(), one["lane"].as_str().unwrap());
            let classical = one["classicalOnly"] == json!(true);
            let options =
                policy.creation_options("localhost", kind, lane, classical);
            out.same(
                &format!("{name}: creation {kind:?} {lane:?} {classical}"),
                &options,
                &one["options"],
            );
        }
        let usernameless = policy.usernameless_offered();
        let answers = [
            ("request", policy.request_options("localhost")),
            (
                "discoverable",
                policy.discoverable_request_options("localhost"),
            ),
            ("conveyance", policy.attestation_conveyance("localhost")),
            (
                "usernameless",
                json!({ "value": usernameless.value,
                        "code": usernameless.code
                            .map_or("", |c| c.as_str()) }),
            ),
        ];
        for (member, rust) in answers {
            out.same(&format!("{name}: {member}"), &rust, &case[member]);
        }
        for q in case["questions"].as_array().unwrap() {
            let at = q["at"].as_str().unwrap();
            let label = format!("{name}: {at} {}", q["facts"]);
            let asked = policy.question(at, &q["facts"], None);
            out.same(&format!("{label}: question"), &asked, &q["question"]);
            // Read from NODE's question, so one difference is one line.
            let strict = strict_reading(&q["question"]);
            out.same(&format!("{label}: strict"), &strict, &q["strict"]);
            let refusal = policy.refusal_for(at, &q["facts"], None);
            if q["refusal"]["reason"] == json!("cred-protect") {
                enforced += 1;
            }
            out.same(
                &format!("{label}: refusal"),
                &refusal.unwrap_or(Json::Null),
                &q["refusal"],
            );
        }
    }
    assert!(enforced > 0, "no case enforced a credProtect level");
    assert!(
        out.0.is_empty(),
        "{} differ from Node:\n{}",
        out.0.len(),
        out.0.join("\n")
    );
}
