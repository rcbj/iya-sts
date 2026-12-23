// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
#![allow(clippy::unwrap_used)] // a test file

//! Fine-grained authorization's mapping against Node's
//! (`tests/tools/fga-vectors.js`): what a declared type leaves uncovered,
//! its digest, and the request each detail becomes, or its refusal.

mod vectors;

use serde_json::{json, Value};
use sts_pdp::fga::{Definition, Question, State, Who};

use vectors::{request_json, rows, Differences};

#[test]
fn every_detail_is_mapped_or_refused_as_node_does() {
    let Ok(dir) = std::env::var("STS_CRYPTO_VECTORS") else {
        eprintln!("skipped: STS_CRYPTO_VECTORS is not set");
        return;
    };
    let file = std::path::Path::new(&dir).join("fga-node.json");
    let held: Value =
        serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap();
    let mut found = Differences::default();
    let state = State {
        is_known: true,
        is_enforced: true,
        policy: String::new(),
    };
    for (i, one) in rows(&held["types"]).iter().enumerate() {
        let stored = one["definition"].as_object().unwrap();
        let definition = Definition::read(stored).unwrap();
        let what = |of: &str| format!("type {i}: {of}");
        found.check(
            &what("uncovered"),
            &json!(definition.uncovered()),
            &one["uncovered"],
        );
        found.check(
            &what("digest"),
            &json!(definition.digest()),
            &one["digest"],
        );
        for case in rows(&one["cases"]) {
            let trusted = &case["trusted"];
            let said = |of: &'static str| trusted[of].as_str().unwrap();
            let who = &trusted["subject"];
            let made = definition.request(&Question {
                realm: said("realm"),
                application: said("application"),
                state: &state,
                detail: &case["detail"],
                definition: stored,
                stage: said("stage"),
                client: said("clientId"),
                subject: Who {
                    id: who["id"].as_str().unwrap(),
                    kind: who["kind"].as_str().unwrap(),
                },
                grant_type: said("grantType"),
                is_dry_run: false,
            });
            let (request, refusal) = match made {
                Ok(request) => (request_json(&request), Value::Null),
                Err((code, message)) => (
                    Value::Null,
                    json!({ "code": code.as_str(), "message": message }),
                ),
            };
            let asked = what(&format!("{} {trusted}", case["detail"]));
            found.check(&asked, &refusal, &case["refusal"]);
            if refusal.is_null() {
                found.check(&asked, &request, &case["request"]);
            }
        }
    }
    found.done(1000);
}
