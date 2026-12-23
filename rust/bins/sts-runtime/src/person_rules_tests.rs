// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A realm's rules on a person's entry, its service accounts and the
//! permissions of an application, over the running service.

#![allow(clippy::unwrap_used)] // tests

use axum::body::Body;
use axum::extract::Request;
use serde_json::{json, Value as Json};
use tower::ServiceExt;

use crate::admin_api::first_start::tests::started;
use crate::stack::Stack;

struct World {
    stack: Stack,
    router: axum::Router,
}

impl World {
    async fn new() -> World {
        let stack = started(json!({ "persistence": { "mode": "memory" },
            "adminApi": { "authRequired": false } }))
        .await;
        let router = stack.router();
        World { stack, router }
    }

    async fn act(&self, path: &str, body: Json) -> (u16, Json) {
        act(&self.router, path, body).await
    }

    async fn ok(&self, path: &str, body: Json) -> Json {
        let (status, answer) = self.act(path, body.clone()).await;
        assert_eq!(status, 200, "{path} {body}: {answer}");
        answer
    }

    async fn refused(&self, path: &str, body: Json, why: &str) {
        let (status, answer) = self.act(path, body.clone()).await;
        assert_eq!(status, 400, "{path} {body}: {answer}");
        assert!(answer.to_string().contains(why), "{answer}");
    }

    async fn create(&self, name: &str, more: Json) -> (u16, Json) {
        self.act("users/create", person(name, more)).await
    }

    fn attribute(&self, name: &str, of: &str) -> Vec<String> {
        self.stack.admin.dir.reload();
        self.stack.admin.dir.with(|t| {
            let found = t.locate(0, name).unwrap();
            found.attributes.get(of).cloned().unwrap_or_default()
        })
    }
}

fn person(name: &str, more: Json) -> Json {
    let mut attributes = json!({ "cn": name, "sn": name, "givenName": name,
        "mail": format!("{name}@example.org") });
    for (key, value) in more.as_object().unwrap() {
        attributes[key] = value.clone();
    }
    json!({ "username": name, "invent": false, "credential": "none",
            "attributes": attributes })
}

async fn act(router: &axum::Router, path: &str, body: Json) -> (u16, Json) {
    let request = Request::builder()
        .method("POST")
        .uri(format!("/admin-api/{path}"))
        .header("host", "sts.example")
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let answer = router.clone().oneshot(request).await.unwrap();
    let status = answer.status().as_u16();
    let body = axum::body::to_bytes(answer.into_body(), usize::MAX);
    let body = body.await.unwrap();
    let said = serde_json::from_slice(&body);
    (status, said.unwrap_or(Json::Null))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_service_account_has_an_owner_and_keeps_one() {
    let w = World::new().await;
    for name in ["dora", "emil", "sol"] {
        let (status, made) = w.create(name, json!({})).await;
        assert_eq!(status, 200, "{made}");
    }
    // A policy nobody made is not named.
    let odd = json!({ "stsServiceAccountPolicy": "no-such-policy" });
    let (status, no) = w.create("svc-one", odd).await;
    assert_eq!(status, 400, "{no}");
    let set = "users/set-service-account";
    w.refused(set, json!({ "user": "sol" }), "owner").await;
    let nobody = json!({ "user": "sol", "owners": ["dora", "nobody"] });
    w.refused(set, nobody, "nobody").await;
    assert!(w.attribute("sol", "stsserviceaccount").is_empty());
    let named = json!({ "user": "sol", "owners": ["dora"] });
    let made = w.ok(set, named).await;
    assert_eq!(made["account"]["owners"][0]["name"], "dora", "{made}");
    assert_eq!(w.attribute("sol", "stsserviceaccount"), ["TRUE"]);
    let off = json!({ "user": "sol", "serviceAccount": false });
    assert_eq!(w.act(set, off).await.0, 400);

    // The last owner stays; one added is there, and one may go.
    let gone = "users/remove-service-account-owner";
    let dora = &made["account"]["owners"][0]["dn"];
    let dora = json!({ "user": "sol", "owner": dora });
    assert_eq!(w.act(gone, dora.clone()).await.0, 400);
    let add = "users/add-service-account-owner";
    w.ok(add, json!({ "user": "sol", "owner": "emil" })).await;
    w.ok(gone, dora).await;
    let owners = w.attribute("sol", "stsserviceaccountowner");
    assert_eq!(owners.len(), 1);
    assert!(owners[0].contains("uid=emil"), "{owners:?}");

    let place = "users/set-service-account-destination";
    let nowhere = json!({ "user": "sol", "secretName": "a",
        "destination": "cn=no-such-place,ou=applications,dc=example,dc=com" });
    assert_eq!(w.act(place, nowhere).await.0, 400);

    // Every one of several that arrive together is kept.
    for i in 0..5 {
        assert_eq!(w.create(&format!("p{i}"), json!({})).await.0, 200);
    }
    let all: Vec<_> = (0..5)
        .map(|i| {
            let router = w.router.clone();
            let owner = json!({ "user": "sol", "owner": format!("p{i}") });
            tokio::spawn(async move { act(&router, add, owner).await })
        })
        .collect();
    for one in all {
        let (status, answer) = one.await.unwrap();
        assert_eq!(status, 200, "{answer}");
    }
    assert_eq!(w.attribute("sol", "stsserviceaccountowner").len(), 6);

    // The browser is closed to it, and the realm's own policy opens it.
    let credentials = &w.stack.signin.signin.credentials;
    assert!(credentials.service_account_refuses_door("sol", "browser"));
    assert!(!credentials.service_account_refuses_door("dora", "browser"));
    let open = json!({ "profile": "default", "allowBrowserSignIn": true,
        "exemptFromSecondFactor": false, "allowLdapBind": true,
        "allowWsTrust": true, "allowScim": true, "allowSsf": true,
        "allowEst": true, "allowKerberos": true, "allowPasswordGrant": true,
        "rotationEnabled": false, "rotationIntervalDays": 30,
        "rotationOverlapMinutes": 60, "generatedLength": 32,
        "requireOwner": true, "rotationAlarmFailures": 3 });
    w.ok("policies/save-serviceAccount-policy", open).await;
    assert!(!credentials.service_account_refuses_door("sol", "browser"));
    w.stack.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_person_is_held_to_the_realms_own_policies() {
    let w = World::new().await;
    let french = json!({ "profile": "default", "defaultLocale": "fr-CA",
                         "populatePreferredLanguage": true });
    w.ok("policies/save-locale-policy", french).await;
    assert_eq!(w.create("dora", json!({})).await.0, 200);
    assert_eq!(w.attribute("dora", "preferredlanguage"), ["fr-CA"]);
    let own = json!({ "preferredLanguage": "de" });
    assert_eq!(w.create("emil", own).await.0, 200);
    assert_eq!(w.attribute("emil", "preferredlanguage"), ["de"]);
    w.stack.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_permission_is_defined_before_it_is_granted() {
    let w = World::new().await;
    for name in ["c-one", "c-two"] {
        let made = json!({ "identifier": name, "protocols": ["oauth2"] });
        w.ok("applications/create", made).await;
    }
    let define = json!({ "resource": "c-one", "name": "read",
                         "description": "Read it" });
    let path = "permissions/define-permission";
    assert_eq!(w.act(path, define.clone()).await.0, 400);
    let base = json!({ "resource": "c-one", "baseUri": "https://a.example/" });
    w.ok("permissions/set-permission-base", base).await;
    w.ok(path, define).await;
    let grant = "permissions/grant-permission";
    let of = |name: &str| {
        json!({ "client": "c-two",
                "permission": format!("https://a.example/{name}") })
    };
    w.refused(grant, of("write"), "DEFINED").await;
    w.ok(grant, of("read")).await;
    w.ok("permissions/revoke-permission", of("read")).await;
    w.stack.stop().await;
}
