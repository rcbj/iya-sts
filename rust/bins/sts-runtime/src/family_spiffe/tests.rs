// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! SPIFFE over a built stack: its routes, and its listeners driven by a
//! real gRPC client.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod grpc;

use std::collections::HashMap;
use std::sync::Arc;

use axum::body::Body;
use axum::http::Request;
use serde_json::{json, Map, Value as Json};
use sts_core::settings::Settings;
use tower::ServiceExt;

use crate::stack::Stack;

/// A started service in memory, with these settings beside.
async fn started(own: Json) -> Stack {
    let mut operator = json!({ "persistence": { "mode": "memory" } });
    operator["spiffe"] = own;
    let settings = Arc::new(Settings::new(operator, HashMap::new()));
    let stack = Stack::build(settings).unwrap();
    stack.start().await.unwrap();
    stack
}

/// A realm with SPIFFE turned on in it and a trust domain of its own.
fn realm(stack: &Stack, id: &str, own: &[(&str, Json)]) {
    let mut overrides = Map::new();
    overrides.insert("spiffe.enabled".into(), json!(true));
    for (key, value) in own {
        overrides.insert((*key).into(), value.clone());
    }
    let domain = format!("{id}.example");
    stack
        .lifecycle
        .create(id, "", "", &domain, &overrides, false)
        .unwrap();
}

async fn asked(stack: &Stack, path: &str) -> (u16, Json) {
    let request = Request::get(path).body(Body::empty()).unwrap();
    let answer = stack.router().oneshot(request).await.unwrap();
    let status = answer.status().as_u16();
    assert_eq!(answer.headers()["cache-control"], "no-store");
    let body = axum::body::to_bytes(answer.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, serde_json::from_slice(&body).unwrap())
}

#[tokio::test]
async fn the_bundle_is_the_realms_own() {
    let stack = started(json!({ "trustDomain": "one.example" })).await;
    let two = [("spiffe.trustDomain", json!("two.example"))];
    realm(&stack, "acme", &two);
    let (status, one) = asked(&stack, "/spiffe/bundle").await;
    assert_eq!(status, 200, "{one}");
    let keys = one["keys"].as_array().unwrap();
    assert_eq!(keys.len(), 2);
    assert_eq!(keys[0]["use"], "x509-svid");
    assert_eq!(keys[1]["use"], "jwt-svid");
    assert_eq!(one["spiffe_sequence"], 1);
    let (status, two) = asked(&stack, "/realm/acme/spiffe/bundle").await;
    assert_eq!(status, 200, "{two}");
    // One Root for the service, a JWT authority for each realm.
    assert_eq!(two["keys"][0], one["keys"][0]);
    assert_ne!(two["keys"][1], one["keys"][1]);
    assert_eq!(asked(&stack, "/spiffe/bundle").await.1, one);
    let rows = stack.audit.list();
    assert!(rows.iter().any(|r| r.action == "spiffe.bundle.read"
        && r.target == "spiffe://one.example"));
    stack.stop().await;
}

#[tokio::test]
async fn a_realm_serves_nothing_until_it_turns_spiffe_on() {
    let stack = started(json!({})).await;
    stack
        .lifecycle
        .create("quiet", "", "", "", &Map::new(), false)
        .unwrap();
    let (status, body) = asked(&stack, "/realm/quiet/spiffe/bundle").await;
    assert_eq!(status, 404);
    assert_eq!(
        body["error"],
        "SPIFFE is turned off on this service (spiffe.enabled)."
    );
    stack.stop().await;
}

#[tokio::test]
async fn a_bundle_nobody_gave_is_not_held() {
    let stack = started(json!({})).await;
    let (status, body) = asked(&stack, "/spiffe/federated/Else.example").await;
    assert_eq!(status, 404);
    assert_eq!(
        body,
        json!({ "error": "This service holds no bundle for the trust domain \
                          else.example.",
                "held": [] })
    );
    stack.stop().await;
}

#[tokio::test]
async fn many_first_callers_make_one_authority() {
    let stack = Arc::new(started(json!({})).await);
    let asking = (0..12).map(|_| {
        let stack = stack.clone();
        tokio::spawn(async move { asked(&stack, "/spiffe/bundle").await })
    });
    let answers = futures_util::future::join_all(asking).await;
    let first = answers[0].as_ref().unwrap().1.clone();
    for one in answers {
        assert_eq!(one.unwrap(), (200, first.clone()));
    }
    stack.stop().await;
}
