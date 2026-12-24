// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The front door over a built stack.

#![allow(clippy::unwrap_used)]

use axum::body::Body;
use serde_json::Map;
use sts_core::settings::Settings;
use tower::ServiceExt;

use super::*;
use crate::stack::Stack;

async fn started(own: Json) -> Stack {
    let mut operator = json!({ "persistence": { "mode": "memory" } });
    for (group, held) in own.as_object().unwrap() {
        operator[group] = held.clone();
    }
    let settings = Arc::new(Settings::new(
        operator,
        crate::test_environment::dials_nobody(),
    ));
    let stack = Stack::build(settings).unwrap();
    stack.start().await.unwrap();
    stack
}

async fn asked(stack: &Stack, path: &str) -> (u16, String) {
    let request = HttpRequest::get(path)
        .header("host", "sts.example")
        .body(Body::empty())
        .unwrap();
    let answer = stack.router().oneshot(request).await.unwrap();
    let status = answer.status().as_u16();
    let body = axum::body::to_bytes(answer.into_body(), usize::MAX);
    let body = String::from_utf8_lossy(&body.await.unwrap()).into_owned();
    (status, body)
}

fn read(answered: (u16, String)) -> Json {
    assert_eq!(answered.0, 200, "{}", answered.1);
    serde_json::from_str(&answered.1).unwrap()
}

#[tokio::test]
async fn the_view_is_facts_and_six_links() {
    let stack = started(json!({})).await;
    let front = read(asked(&stack, "/home-api/front").await);
    let links = front["view"]["links"].as_array().unwrap();
    let hrefs: Vec<_> = links[3..].iter().map(|l| &l["href"]).collect();
    assert_eq!(hrefs, ["/admin", "/portal", "/report"]);
    assert_eq!(front["view"]["mode"]["verifiesCredentials"], false);
    assert_ne!(front["view"]["version"], "");
    let index = read(asked(&stack, "/home-api/").await);
    assert_eq!(index["operations"][1]["mirrors"], "GET /");
}

#[tokio::test]
async fn a_build_is_named_only_where_it_may_be() {
    let stack =
        started(json!({ "security": { "publishBuildInfo": "off" } })).await;
    let front = read(asked(&stack, "/home-api/front").await);
    assert_eq!(front["view"]["version"], "");
    assert_eq!(front["view"]["build"], "");
    let (_, page) = asked(&stack, "/").await;
    assert!(page.contains("sts-footer-copyright"), "{page}");
    assert!(!page.contains("class=\"sts-footer-version\""), "{page}");
}

#[tokio::test]
async fn a_realm_may_leave_the_product_out() {
    let stack = started(json!({ "branding": { "hideProduct": true } })).await;
    let (status, page) = asked(&stack, "/").await;
    assert_eq!(status, 200);
    assert!(page.contains("<body></body>"), "{page}");
    for path in ["/home.js", "/home-api", "/home-api/front", "/logo.png"] {
        let (status, body) = asked(&stack, path).await;
        assert_eq!(status, 404, "{path}");
        assert!(body.contains(&format!("Cannot GET {path}")), "{body}");
    }
    assert_eq!(asked(&stack, "/realms").await.0, 200);
}

#[tokio::test]
async fn the_realms_are_listed_from_the_root() {
    let stack = started(json!({})).await;
    let one = read(asked(&stack, "/realms").await);
    assert_eq!(one["active"], false);
    assert_eq!(one["realms"].as_array().unwrap().len(), 1);
    stack
        .lifecycle
        .create("acme", "Acme", "", "acme.example", &Map::new(), false)
        .unwrap();
    let two = read(asked(&stack, "/realm/acme/realms").await);
    assert_eq!(two["current"], "acme");
    let root = two["realms"][0]["baseUrl"].as_str().unwrap();
    assert!(root.ends_with("sts.example"), "{root}");
    assert_eq!(two["realms"][1]["baseUrl"], format!("{root}/realm/acme"));
    assert_ne!(two["support"], json!([]));
}
