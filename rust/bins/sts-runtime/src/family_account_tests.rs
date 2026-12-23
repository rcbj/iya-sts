// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The account API's door over a built stack, and a passkey in words.

#![allow(clippy::unwrap_used)]

use std::collections::HashMap;

use axum::body::Body;
use sts_core::settings::Settings;
use tower::ServiceExt;

use super::lacking::{key_upgrades, lane_signal_user, without_username};
use super::*;
use crate::stack::Stack;

async fn started() -> Stack {
    let operator = json!({ "persistence": { "mode": "memory" } });
    let settings = Arc::new(Settings::new(operator, HashMap::new()));
    let stack = Stack::build(settings).unwrap();
    stack.start().await.unwrap();
    stack
}

async fn asked(stack: &Stack, method: &str, path: &str) -> (Response, String) {
    let request = Request::builder()
        .method(method)
        .uri(path)
        .header("host", "sts.example")
        .body(Body::empty())
        .unwrap();
    let answer = stack.router().oneshot(request).await.unwrap();
    let (parts, body) = answer.into_parts();
    let body = axum::body::to_bytes(body, usize::MAX).await.unwrap();
    let text = String::from_utf8_lossy(&body).into_owned();
    (Response::from_parts(parts, Body::empty()), text)
}

#[tokio::test]
async fn the_table_is_public_and_a_person_is_not() {
    let stack = started().await;
    let (answer, text) = asked(&stack, "GET", "/account-api/").await;
    assert_eq!(answer.status(), 200);
    let index: Json = serde_json::from_str(&text).unwrap();
    let rows = index["operations"].as_array().unwrap().clone();
    assert!(rows.len() > 40);
    // What redeems a transaction identifier says so, and of what kind.
    let kind = |id: &str| {
        let row = rows.iter().find(|row| row["operationId"] == id);
        row.unwrap()["transaction"].clone()
    };
    assert_eq!(kind("getMe"), Json::Null);
    assert_eq!(kind("changePassword"), json!({ "type": "api" }));
    let probe = kind("postTransactionsProbeNavigation");
    assert_eq!(probe, json!({ "type": "navigation" }));
    // Every operation of a person's is refused without their token, ported
    // or not, before a word of its body is read.
    for row in rows.iter().filter(|r| r["access"] == "person") {
        let (method, path) = (
            row["method"].as_str().unwrap(),
            row["path"].as_str().unwrap(),
        );
        let (answer, text) = asked(&stack, method, path).await;
        assert_eq!(answer.status(), 401, "{method} {path}: {text}");
        let challenge = answer.headers()["www-authenticate"].to_str().unwrap();
        assert!(challenge.starts_with("DPoP "), "{challenge}");
        assert!(!text.contains("STS-"), "{text}");
    }
    let (answer, _) = asked(&stack, "GET", "/account-api/nothing").await;
    assert_eq!(answer.status(), 404);
}

#[test]
fn a_replaced_key_says_what_it_replaced() {
    assert!(key_upgrades(&json!({ "label": "one" })).is_null());
    let row = json!({ "upgradedAt": 7, "previousCredentialId": "a",
                      "previousAlgorithm": "ES256" });
    assert_eq!(key_upgrades(&row)["mode"], "replace");
    let row = json!({ "upgradedTo": "b" });
    assert_eq!(key_upgrades(&row)["mode"], "");
}

#[test]
fn the_browser_is_told_the_lanes_one_algorithm() {
    let key = |name: &str| {
        json!({ "algorithm": name, "coseAlg": -49,
                                   "lane": "pqc" })
    };
    let one = [key("ML-DSA-65"), key("ML-DSA-65")];
    let user = lane_signal_user("ann", "Ann", "pqc", &one);
    assert_eq!(user["name"], "ann+ml-dsa-65");
    assert_eq!(user["displayName"], "Ann (ML-DSA-65)");
    let long = "é".repeat(80);
    let user = lane_signal_user("ann", &long, "pqc", &one);
    let shown = user["displayName"].as_str().unwrap();
    assert_eq!(shown.chars().count(), 64);
    let two = [key("ML-DSA-65"), key("ML-DSA-87")];
    let user = lane_signal_user("ann", "Ann", "pqc", &two);
    assert_ne!(user["name"], "ann+ml-dsa-65");
    assert_eq!(
        lane_signal_user("ann", "Ann", "primary", &one)["name"],
        "ann"
    );
}

#[test]
fn a_key_with_no_handle_signs_nobody_in_by_itself() {
    let said = without_username(&json!({ "discoverable": true }));
    assert!(said.starts_with("no — it was created before"), "{said}");
}

#[test]
fn a_session_that_types_wrong_codes_waits_and_no_other_does() {
    let codes = super::grants::WrongCodes::default();
    for at in 0..4 {
        codes.note("session:a", at);
        assert!(!codes.locked("session:a", at));
    }
    codes.note("session:a", 5);
    assert!(codes.locked("session:a", 6));
    assert!(!codes.locked("session:b", 6));
    // Ten minutes from the first of them.
    assert!(codes.locked("session:a", 600_000));
    assert!(!codes.locked("session:a", 600_001));
    assert!(!codes.locked("session:a", 0));
}
