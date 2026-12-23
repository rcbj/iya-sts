// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What an administrator records of a person's identity, against Node as it
//! is now: `identity-verifications-node.json`, which
//! `tests/tools/identity-verification-vectors.js` writes. The directory is
//! `STS_CRYPTO_VECTORS`, never committed; without the recording this test
//! says so and passes, unless `STS_TEST_REQUIRE_VECTORS` is set.

#![allow(clippy::unwrap_used, clippy::expect_used)] // a test file

use std::path::Path;

use serde_json::{json, Map, Value as Json};
use sts_mgmt_api::identity_verifications as ida;
use sts_oauth::requested_claims::Produced;

fn recording() -> Option<Json> {
    let is_required = std::env::var_os("STS_TEST_REQUIRE_VECTORS").is_some();
    let dir = std::env::var("STS_CRYPTO_VECTORS").unwrap_or_default();
    let file = Path::new(&dir).join("identity-verifications-node.json");
    match std::fs::read(&file) {
        Ok(held) => Some(serde_json::from_slice(&held).unwrap()),
        Err(e) => {
            assert!(!is_required, "{}: {e}", file.display());
            eprintln!("{} is not there: not checked", file.display());
            None
        }
    }
}

fn text(of: &Json) -> &str {
    of.as_str().unwrap()
}

// The catalogue's answer, as the recording's own was.
fn current(node: &Json, who: &str, names: &[String]) -> ida::Current {
    let mut made = Produced {
        entry_found: who == "dora",
        ..Produced::default()
    };
    for name in names.iter().filter(|_| who == "dora") {
        let own = node["entry"].get(name);
        let value = own.or(node["persona"].get(name));
        if let Some(value) = value {
            made.claims.insert(name.clone(), value.clone());
            let source = if own.is_some() {
                "directory"
            } else {
                "persona"
            };
            made.report
                .push(json!({ "requested": name, "source": source }));
        }
    }
    ida::Current::of(made, names)
}

// What a write tells, in the recording's words.
fn told(node: &Json, before: &[Json], after: &[Json]) -> Json {
    let told = ida::told(before, after);
    let mut out = Vec::new();
    if told.claims {
        let names = ida::claims_named(after);
        let now = current(node, "dora", &names);
        out.push(json!({
            "claims": {
                "verified_claims": ida::releasable(after, &now.values),
            },
            "initiatingEntity": "admin",
        }));
    }
    if let Some(level) = told.level {
        out.push(json!({ "level": {
            "namespace": level.namespace, "current": level.current,
            "previous": level.previous, "direction": level.direction,
        } }));
    }
    json!(out)
}

#[test]
fn a_verification_is_recorded_as_in_node() {
    let Some(node) = recording() else { return };
    let frameworks: Vec<String> =
        serde_json::from_value(node["frameworks"].clone()).unwrap();
    let configured = [
        " de_aml",
        "nist_800_63a",
        "urn:sts:demo",
        "",
        "eidas",
        "de_aml",
    ];
    let configured = configured.map(String::from);
    assert_eq!(json!(frameworks), node["trustFrameworks"]);
    assert_eq!(ida::trust_frameworks(&configured), frameworks);
    let now = node["now"].as_i64().unwrap();
    let mut wrong = Vec::new();
    for (at, case) in node["records"].as_array().unwrap().iter().enumerate() {
        let read = ida::from_form(&case["body"]);
        let mut same = |what: &str, rust: Json, node: &Json| {
            if rust != *node {
                wrong.push(format!(
                    "{at} {what} of {}\n  node {node}\n  rust {rust}",
                    case["body"]
                ));
            }
        };
        same("verification", read.verification.clone(), {
            &case["read"]["verification"]
        });
        same("claims", json!(read.claims), &case["read"]["claims"]);
        let held = ida::records_of(text(&case["raw"]), "dora");
        let who = text(&case["who"]).trim();
        let done = ida::record(
            who,
            &read,
            "an administrator",
            &frameworks,
            &held,
            now,
            |names| current(&node, who, names),
        );
        let (error, after, said) = match done {
            Err(why) => (why, Json::Null, json!([])),
            Ok((one, mut all)) => {
                assert_eq!(one, all[0]);
                assert_eq!(text(&one["id"]).len(), 36);
                let said = told(&node, &held, &all);
                all[0]["id"] = json!("new");
                (String::new(), json!(all), said)
            }
        };
        same("error", json!(error), &case["error"]);
        same("list", after, &case["after"]);
        same("events", said, &case["told"]);
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn a_list_is_read_and_a_record_taken_out_of_it_as_in_node() {
    let Some(node) = recording() else { return };
    for case in node["lists"].as_array().unwrap() {
        let raw = text(&case["raw"]);
        let held = ida::records_of(raw, "dora");
        assert_eq!(json!(held), case["records"], "{raw}");
        let level = ida::assurance_of(&held);
        let level = json!({ "namespace": level.namespace,
            "level": level.level, "rank": level.rank });
        assert_eq!(level, case["level"], "{raw}");
        let names = ida::claims_named(&held);
        let values: Map<String, Json> = current(&node, "dora", &names).values;
        let releasable = ida::releasable(&held, &values);
        assert_eq!(releasable, case["releasable"], "{raw}");
        for gone in case["removed"].as_array().unwrap() {
            let after = ida::without(&held, text(&gone["id"]));
            assert_eq!(json!(after.is_some()), gone["ok"], "{raw} {gone}");
            let Some(after) = after else { continue };
            let written = ida::written(&after).pop().unwrap_or_default();
            assert_eq!(json!(written), gone["after"], "{raw}");
            assert_eq!(told(&node, &held, &after), gone["told"], "{raw}");
        }
    }
}

#[test]
fn a_sign_in_records_what_the_entry_agrees_with_as_in_node() {
    let Some(node) = recording() else { return };
    let now = node["now"].as_i64().unwrap();
    for case in node["automatic"].as_array().unwrap() {
        let facts = &case["facts"];
        let word = |name: &str| facts[name].as_str().unwrap_or("");
        let by = if case["kind"] == "wallet" {
            ida::Verified::Wallet {
                format: word("format"),
            }
        } else {
            ida::Verified::Certificate {
                issuer: word("issuer"),
                serial: word("serial"),
                not_before: &facts["notBefore"],
            }
        };
        let who = text(&case["who"]);
        let held = ida::records_of(text(&case["raw"]), who);
        let done = ida::automatic(
            &by,
            facts["claims"].as_object().unwrap(),
            Some("de_aml"),
            &held,
            now,
            |names| current(&node, who, names),
        );
        let (skipped, after) = match done {
            Err(why) => (why, Json::Null),
            Ok((one, mut all)) => {
                assert_eq!(one, all[0]);
                all[0]["id"] = json!("new");
                (String::new(), json!(all))
            }
        };
        assert_eq!(json!(skipped), case["skipped"], "{case}");
        assert_eq!(after, case["after"], "{case}");
    }
}

#[test]
fn evidence_goes_when_its_time_is_over_as_in_node() {
    let Some(node) = recording() else { return };
    let now = node["now"].as_i64().unwrap();
    for case in node["expired"].as_array().unwrap() {
        let held = ida::records_of(text(&case["raw"]), "dora");
        let cutoff = case["cutoff"].as_i64().unwrap();
        assert_eq!(json!(ida::oldest_evidence(&held)), case["oldest"]);
        let (removed, after) = ida::without_evidence(&held, cutoff, now);
        assert_eq!(json!(removed), case["removed"], "{case}");
        assert_eq!(json!(after), case["records"], "{case}");
    }
}
