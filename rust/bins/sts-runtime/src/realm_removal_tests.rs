// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A realm removed over the running service while it is in use: requests in
//! it end cleanly, one of several removals is made, and a realm made again
//! under the id is a new one. What a client sees of one removal by itself is
//! `tests/protocol/sts_realm_retiring.js`.

#![allow(clippy::unwrap_used)] // tests

use std::sync::Arc;

use axum::body::Body;
use axum::extract::Request;
use serde_json::{json, Value as Json};
use tower::ServiceExt;

use crate::admin_api::first_start::tests::started;
use crate::breach_tests::Browser;

/// A token asked for in the realm, in a person's name.
async fn token(router: &axum::Router) -> u16 {
    let form = "grant_type=password&username=dora&password=any\
                &client_id=an-app&scope=openid";
    let request = Request::builder()
        .method("POST")
        .uri("/realm/acme/oauth2/token")
        .header("host", "sts.example.org")
        .header("content-type", "application/x-www-form-urlencoded")
        .header("content-length", form.len())
        .body(Body::from(form))
        .unwrap();
    let answer = router.clone().oneshot(request).await.unwrap();
    answer.status().as_u16()
}

async fn ask(
    router: axum::Router,
    method: &str,
    path: String,
    body: Json,
) -> (u16, Json) {
    let request = Request::builder()
        .method(method)
        .uri(path)
        .header("host", "sts.example")
        .header("content-type", "application/json")
        .body(Body::from(if method == "GET" {
            String::new()
        } else {
            body.to_string()
        }))
        .unwrap();
    let answer = router.oneshot(request).await.unwrap();
    let status = answer.status().as_u16();
    let bytes = axum::body::to_bytes(answer.into_body(), usize::MAX);
    let text = bytes.await.unwrap();
    (status, serde_json::from_slice(&text).unwrap_or(Json::Null))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_realm_is_removed_while_it_is_in_use_and_made_again_empty() {
    let stack = Arc::new(
        started(json!({ "persistence": { "mode": "memory" },
            "global": { "publicBaseUrl": "https://sts.example.org" },
            "adminApi": { "authRequired": false },
            "realms": { "removalDeliveryTimeoutS": 5 } }))
        .await,
    );
    let router = stack.router();
    let post = |path: &str, body: Json| {
        ask(router.clone(), "POST", path.to_string(), body)
    };
    let realm = json!({ "id": "acme", "name": "Acme" });
    let person = |name: &str| {
        json!({ "username": name, "credential": "none",
                "attributes": { "cn": name, "sn": name,
                                "givenName": name,
                                "mail": format!("{name}@example.org") } })
    };
    for round in 0..3 {
        let (status, made) =
            post("/admin-api/realms/create", realm.clone()).await;
        assert_eq!(status, 200, "round {round}: {made}");
        let here = "/realm/acme/admin-api/users/create";
        let (status, made) = post(here, person("dora")).await;
        assert_eq!(status, 200, "{made}");
        // Both kinds of visit succeed while the realm is there.
        let mut browser = Browser::new(&router, "/realm/acme");
        let (status, entered) = browser.signs_in("dora", "any").await;
        assert_eq!(status, 200, "{entered}");
        assert_eq!(token(&router).await, 200);
        let held = stack.oauth.tokens.register.held_in("acme");
        assert_ne!(held, (0, 0));
        let row = json!({ "id": "acme" });
        // Itself it does not remove.
        let own = "/realm/acme/admin-api/realms/remove";
        assert_eq!(post(own, row.clone()).await.0, 400);

        let mut others = Vec::new();
        for n in 0..12 {
            let router = router.clone();
            let body = person(&format!("new{n}"));
            others.push(tokio::spawn(async move {
                ask(router, "POST", here.to_string(), body).await.0
            }));
        }
        // Somebody signs in there at that moment, and a token is asked for.
        let mut visits = Vec::new();
        for _ in 0..6 {
            let router = router.clone();
            visits.push(tokio::spawn(async move {
                let mut browser = Browser::new(&router, "/realm/acme");
                let entered = browser.signs_in("dora", "any").await.0;
                (entered, token(&router).await)
            }));
        }
        let remove = || post("/admin-api/realms/remove", row.clone());
        let done = tokio::join!(remove(), remove(), remove());
        let done = [done.0, done.1, done.2];
        let gone: Vec<_> = done.iter().filter(|(s, _)| *s == 200).collect();
        assert_eq!(gone.len(), 1, "{done:?}");
        assert_eq!(gone[0].1["realm"], "acme");
        assert!(gone[0].1["retirement"]["boundSeconds"].is_number());
        for one in others {
            let status = one.await.unwrap();
            assert!(status < 500, "a request in the realm answered {status}");
        }
        for one in visits {
            let (entered, token) = one.await.unwrap();
            assert!(entered < 500, "a sign-in there answered {entered}");
            assert!(token < 500, "a token request there answered {token}");
        }
        assert_eq!(stack.oauth.tokens.register.held_in("acme"), (0, 0));
        let users = "/realm/acme/admin-api/users".to_string();
        let (status, _) = ask(router.clone(), "GET", users, Json::Null).await;
        assert_eq!(status, 404);
        assert!(stack.directory.rows_of("acme").is_empty());
    }
    let (status, _) = post("/admin-api/realms/create", realm).await;
    assert_eq!(status, 200);
    let users = "/realm/acme/admin-api/users?q=dora".to_string();
    let (_, list) = ask(router.clone(), "GET", users, Json::Null).await;
    assert!(!list.to_string().contains("dora@example.org"), "{list}");
    let live = "/realm/acme/admin-api/sessions".to_string();
    let (status, live) = ask(router.clone(), "GET", live, Json::Null).await;
    assert_eq!(status, 200, "{live}");
    assert!(!live.to_string().contains("dora"), "{live}");
    for wrong in ["default", "nowhere"] {
        let (status, no) =
            post("/admin-api/realms/remove", json!({ "id": wrong })).await;
        assert_eq!(status, 400, "{no}");
    }
    stack.stop().await;
}
