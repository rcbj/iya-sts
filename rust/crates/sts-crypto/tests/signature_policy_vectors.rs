// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The realm's signature policy against Node (#1368), and the JOSE
//! chokepoint asking the installed one: `signature-policy-node.json`, which
//! `tests/tools/crypto-vectors.js` wrote. In a test process of its own,
//! because what it installs is the process's.

#![allow(clippy::unwrap_used)] // a test file

use std::collections::HashMap;
use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_core::mode::Mode;
use sts_core::settings::Settings;
use sts_crypto::algorithms::{Cause, SignaturePolicy, Surface};
use sts_crypto::error::CryptoError;
use sts_crypto::jws::{self, ClaimChecks, JwtError, VerifyOptions};
use sts_crypto::keys::{JwsKey, KeyPolicy};
use sts_crypto::signature_policy::{install, RealmSignaturePolicy};

fn cause_of(cause: Option<Cause>) -> Json {
    cause.map_or(
        Json::Null,
        |c| json!({ "code": c.code.as_str(), "message": c.message }),
    )
}

fn verdict_of(result: Result<(), CryptoError>) -> Json {
    match result {
        Ok(()) => json!({ "ok": true }),
        Err(e) => json!({
            "ok": false,
            "code": e.code().map_or("", |c| c.as_str()),
            "message": e.to_string(),
        }),
    }
}

/// The policy of a realm under a vector's settings.
fn policy_under(rows: &Json) -> Arc<RealmSignaturePolicy> {
    let settings = Arc::new(Settings::new(Json::Null, HashMap::new()));
    for row in rows.as_array().unwrap() {
        settings
            .set_override(row[0].as_str().unwrap(), row[1].clone())
            .unwrap();
    }
    let mode = Mode::shared(settings.clone());
    Arc::new(RealmSignaturePolicy::new(settings, mode))
}

fn vectors(name: &str) -> Option<Json> {
    let Ok(dir) = std::env::var("STS_CRYPTO_VECTORS") else {
        eprintln!("STS_CRYPTO_VECTORS is not set: {name} is not checked");
        return None;
    };
    let file = std::path::Path::new(&dir).join(name);
    Some(serde_json::from_str(&std::fs::read_to_string(file).unwrap()).unwrap())
}

/// What both verifiers refuse before a signature is checked, in Node's words
/// and under its code: `crit`, a key of another kind, an AKP key of the
/// wrong shape, a time claim that is no number, no list, the RSA floor. The
/// words of `jsonwebtoken` are its own, so where Node marked nothing on that
/// path only the verdict is compared.
#[test]
fn every_jws_refusal_is_nodes() {
    let Some(rows) = vectors("jws-refusals-node.json") else {
        return;
    };
    let rows = rows.as_array().unwrap();
    assert!(rows.len() > 60);
    let mut failures = Vec::new();
    for row in rows {
        let name = row["name"].as_str().unwrap();
        let policy = policy_under(&row["settings"]);
        let algorithms: Vec<&str> = row["algorithms"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a.as_str().unwrap())
            .collect();
        let given = &row["key"];
        let key = if let Some(pem) = given["pem"].as_str() {
            JwsKey::from_pem(pem).unwrap()
        } else if let Some(secret) = given["secret"].as_str() {
            JwsKey::secret(sts_crypto::b64::decode_loose(secret).unwrap())
        } else {
            JwsKey::from_jwk(&given["jwk"]).unwrap()
        };
        let key = if row["rfcRsaFloor"] == true {
            key.held_to_rfc_floor()
        } else {
            key
        };
        let token = row["token"].as_str().unwrap();
        // The caller's policy is the opposite of the realm's mode, which
        // must win.
        let compact = jws::verify_compact_under(
            token,
            &key,
            &VerifyOptions {
                algorithms: &algorithms,
                empty_payload: false,
                policy: KeyPolicy::LENIENT,
            },
            &*policy,
        )
        .map(|_| ());
        let ours = verdict_of(compact);
        let node = &row["compact"];
        if ours["ok"] != node["ok"]
            || ours["code"] != node["code"]
            || ours["message"] != node["message"]
        {
            failures.push(format!("compact {name}: {ours}, Node {node}"));
        }
        let (ok, code, message) = match jws::verify_jws_under(
            token,
            &key,
            Some(&algorithms),
            &ClaimChecks::default(),
            KeyPolicy::LENIENT,
            &*policy,
        ) {
            Ok(_) => (true, "", String::new()),
            Err(e) => {
                (false, e.code().map_or("", |c| c.as_str()), e.to_string())
            }
        };
        let node = &row["jws"];
        let node_code = node["code"].as_str().unwrap_or("");
        if node["ok"] != ok
            || (!node_code.is_empty()
                && (code != node_code || node["message"] != message))
        {
            failures.push(format!("jws {name}: {code} {message}, Node {node}"));
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {} differ from Node:\n{}",
        failures.len(),
        rows.len() * 2,
        failures.join("\n")
    );
}

/// An algorithm an administrator chose in another setting (#2686).
#[test]
fn an_algorithm_another_setting_chose_is_signed_with_as_node_does() {
    let Some(doc) = vectors("signature-policy-chosen-node.json") else {
        return;
    };
    let by = doc["chosenBy"].as_str();
    let mut failures = Vec::new();
    let mut only_when_chosen = 0;
    for scenario in doc["scenarios"].as_array().unwrap() {
        let policy = policy_under(&scenario["settings"]);
        for case in scenario["causes"].as_array().unwrap() {
            let surface = case["surface"].as_str().unwrap();
            let surface = Surface::from_name(surface).unwrap();
            let alg = case["alg"].as_str().unwrap();
            let chosen = policy.sign_cause_chosen(surface, alg, by);
            let plain = policy.sign_cause(surface, alg);
            only_when_chosen +=
                usize::from(chosen.is_none() && plain.is_some());
            let ours = cause_of(chosen);
            if ours != case["sign"] {
                failures.push(format!(
                    "{}: {surface:?} {alg}: {ours}, Node {}",
                    scenario["name"], case["sign"]
                ));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    assert!(only_when_chosen > 0);
}

#[test]
fn the_realms_lists_answer_as_node_and_every_jws_is_asked() {
    let Some(doc) = vectors("signature-policy-node.json") else {
        return;
    };
    let mut failures = Vec::new();
    let mut checked = 0;
    for scenario in doc["scenarios"].as_array().unwrap() {
        let name = scenario["name"].as_str().unwrap();
        let policy = policy_under(&scenario["settings"]);
        for case in scenario["causes"].as_array().unwrap() {
            checked += 2;
            let surface =
                Surface::from_name(case["surface"].as_str().unwrap()).unwrap();
            let alg = case["alg"].as_str().unwrap();
            for (what, ours) in [
                ("accept", cause_of(policy.accept_cause(surface, alg))),
                ("sign", cause_of(policy.sign_cause(surface, alg))),
            ] {
                if ours != case[what] {
                    failures.push(format!(
                        "{name}: {what} {surface:?} {alg}: {ours}, Node {}",
                        case[what]
                    ));
                }
            }
        }
        // The two verifiers every caller in the workspace uses.
        install(policy);
        for (case, token) in scenario["verified"]
            .as_array()
            .unwrap()
            .iter()
            .zip(doc["tokens"].as_array().unwrap())
        {
            checked += 2;
            let alg = token["alg"].as_str().unwrap();
            let key = match token["secret"].as_str() {
                Some(k) => {
                    JwsKey::from_jwk(&json!({ "kty": "oct", "k": k })).unwrap()
                }
                None => {
                    JwsKey::from_pem(token["publicKeyPem"].as_str().unwrap())
                        .unwrap()
                }
            };
            let text = token["token"].as_str().unwrap();
            let compact = jws::verify_compact(
                text,
                &key,
                &VerifyOptions {
                    algorithms: &[alg],
                    empty_payload: false,
                    policy: KeyPolicy::LENIENT,
                },
            )
            .map(|_| ());
            let jwt = jws::verify_jws(
                text,
                &key,
                Some(&[alg]),
                &ClaimChecks::default(),
                KeyPolicy::LENIENT,
            )
            .map(|_| ())
            .map_err(|e| match e {
                JwtError::Signature(c) => c,
                JwtError::Claims(c) => CryptoError::new(format!("{c:?}")),
            });
            for (what, ours) in
                [("compact", verdict_of(compact)), ("jws", verdict_of(jwt))]
            {
                if ours != case[what] {
                    failures.push(format!(
                        "{name}: {what} {alg}: {ours}, Node {}",
                        case[what]
                    ));
                }
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {checked} differ from Node:\n{}",
        failures.len(),
        failures.join("\n")
    );
}
