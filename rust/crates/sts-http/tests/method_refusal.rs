// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `tests/method_refusal.js` and the preflight's method list, against the
//! whole layer.

#![allow(clippy::unwrap_used)] // tests

use axum::body::Body;
use axum::http::{Method, Request};
use axum::routing::{get, post};
use std::sync::Arc;
use sts_core::realm::{RealmRegistry, SettingsEnvironment};
use sts_core::settings::Settings;
use sts_http::method_refusal::{ordered, MethodsAsked};
use tower::ServiceExt;

async fn ok() -> &'static str {
    "ok"
}

/// An answer's status, its `Allow`, its type and its body.
#[tracing::instrument(level = "debug", skip_all)]
async fn ask(
    router: &axum::Router,
    method: &str,
    path: &str,
) -> (u16, String, String, String) {
    let request = Request::builder()
        .method(Method::from_bytes(method.as_bytes()).unwrap())
        .uri(path)
        .body(Body::empty())
        .unwrap();
    let answered = router.clone().oneshot(request).await.unwrap();
    let field = |name: &str| {
        let value = answered.headers().get(name);
        value.map_or("", |v| v.to_str().unwrap()).to_string()
    };
    let (allow, policy) = (field("allow"), field("content-security-policy"));
    assert!(policy.contains("frame-ancestors 'none'"), "{policy}");
    let kind = field("content-type");
    let status = answered.status().as_u16();
    let body = axum::body::to_bytes(answered.into_body(), 1 << 20).await;
    let body = String::from_utf8(body.unwrap().to_vec()).unwrap();
    (status, allow, kind, body)
}

fn registry() -> Arc<RealmRegistry> {
    let none = std::collections::HashMap::new();
    let settings = Arc::new(Settings::new(serde_json::Value::Null, none));
    let environment = SettingsEnvironment::new(settings, Vec::new());
    Arc::new(RealmRegistry::new(Arc::new(environment)))
}

fn layered() -> axum::Router {
    let unrouted = |method, uri| sts_http::not_found(method, uri, None);
    let router = axum::Router::new()
        .route("/only", get(ok))
        .route("/both", get(ok).post(ok).fallback(unrouted))
        .route("/{as}/oauth2/token", post(ok));
    sts_http::layered(router, registry())
}

#[tokio::test]
async fn a_method_no_route_has_is_405_with_the_methods_it_has() {
    let router = layered();
    for (method, path, allow) in [
        ("POST", "/only", "GET, HEAD"),
        ("TRACE", "/only", "GET, HEAD"),
        ("PUT", "/both", "GET, HEAD, POST"),
        ("GET", "/x/oauth2/token", "POST"),
    ] {
        let (status, listed, kind, body) = ask(&router, method, path).await;
        assert_eq!((status, listed.as_str()), (405, allow), "{method} {path}");
        assert_eq!(kind, "text/plain; charset=utf-8");
        assert_eq!(body, "The method is not allowed for this resource.\n");
    }
}

#[tokio::test]
async fn a_path_nobody_routed_stays_the_404() {
    let router = layered();
    for method in ["GET", "TRACE", "POST"] {
        let (status, allow, _, body) = ask(&router, method, "/nope").await;
        assert_eq!((status, allow.as_str()), (404, ""));
        assert!(body.contains(&format!("Cannot {method} /nope")), "{body}");
    }
    for method in ["GET", "HEAD"] {
        assert_eq!(ask(&router, method, "/only").await.0, 200);
    }
}

#[test]
fn the_order_is_nodes_and_trace_is_never_listed() {
    let listed = ordered(&["trace", "purge", "POST", "get", "GET", "connect"]);
    assert_eq!(listed, ["GET", "HEAD", "POST", "PURGE"]);
    assert_eq!(ordered(&["PUT"]), ["PUT"]);
    assert!(ordered(&[]).is_empty());
    assert!(format!("{MethodsAsked:?}").contains("Asked"));
}
