// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Operations of `/admin-api` over a started runtime: what an answer alone
//! does not show, which is what the entry holds afterwards (#444).

#![allow(clippy::unwrap_used)] // tests

use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::realm;
use sts_directory::EntryExt;
use sts_mgmt_api::families::Asked;
use sts_mgmt_api::request::Query;
use sts_mgmt_api::setup::Answered;

use super::first_start::tests::{product, started, Scratch};
use super::LiveDir;
use crate::family::Door;
use crate::stack::Stack;
use crate::surface_callbacks::SurfaceCallbacks;

/// A policy that permits everybody.
const PERMITS: &str = r#"<Policy
    xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17"
    PolicyId="reader-eligible" Version="1.0"
    RuleCombiningAlgId="urn:oasis:names:tc:xacml:1.0:rule-combining-algorithm:first-applicable">
  <Target/>
  <Rule RuleId="everybody" Effect="Permit"/>
</Policy>"#;

/// One request's turn: the live entries first, what it wrote put back.
fn request<T>(stack: &Stack, act: impl FnOnce() -> T) -> T {
    stack.admin.dir.reload();
    let answer = act();
    stack.admin.dir.write_back();
    answer
}

/// `POST /admin-api/users/{action}`, as the act answers it.
fn users(stack: &Stack, body: Json) -> (Json, Option<ErrorCode>) {
    let people = stack.admin.services.setup_ports.people().unwrap();
    let done = request(stack, || people.users(&body, "api", "")).unwrap();
    (done.answer, done.code)
}

fn view(stack: &Stack, id: &str, action: &str, body: &Json) -> Answered {
    let services = &stack.admin.services;
    let one = sts_mgmt_api::router::setup(services, realm::DEFAULT_ID);
    let query: Query = body
        .as_object()
        .into_iter()
        .flatten()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let asked = Asked {
        path: "",
        operation_id: id,
        family: "",
        action,
        query: &query,
        body,
        caller: None,
        base: "https://sts.example.org",
        setup: Some(&one),
    };
    request(stack, || services.setup_ports.view(&asked)).unwrap()
}

fn values(stack: &Stack, name: &str, attribute: &str) -> Vec<String> {
    stack.admin.dir.reload();
    stack.admin.dir.with(|t| {
        let r = LiveDir::realm_index(t, realm::DEFAULT_ID).unwrap();
        let dn = format!("uid={name},ou=users,{}", t.realms()[r].base);
        t.get(r, &dn)
            .unwrap()
            .values(&attribute.to_lowercase())
            .to_vec()
    })
}

#[tokio::test]
async fn a_password_is_held_to_the_policy_and_its_history() {
    let scratch = Scratch::new("set-password");
    let stack = started(product(&scratch.0)).await;
    let (made, code) = users(
        &stack,
        json!({ "action": "create", "username": "dora",
                "credential": "generate",
                "attributes": { "givenName": "Dora", "sn": "Osei",
                                "mail": "dora@example.org" } }),
    );
    assert_eq!(made["ok"], true, "{made} {code:?}");
    // What somebody else chose is changed at the first sign-in.
    assert_eq!(values(&stack, "dora", "pwdReset"), ["TRUE"], "{made}");
    let set = |password: &str| {
        users(
            &stack,
            json!({ "action": "set-password", "user": "dora",
                    "password": password }),
        )
    };
    let (_, code) = set("short");
    assert_eq!(code, Some(codes::STS_AUTHN_0056));
    let (done, code) = set("Correct-Horse-Battery-7!");
    assert_eq!(done["ok"], true, "{done} {code:?}");
    assert_eq!(values(&stack, "dora", "pwdChangedTime").len(), 1);
    let (done, code) = set("Correct-Horse-Battery-8!");
    assert_eq!(done["ok"], true, "{done} {code:?}");
    // Neither the one in force nor the one before it.
    for used in ["Correct-Horse-Battery-8!", "Correct-Horse-Battery-7!"] {
        let (done, code) = set(used);
        assert_eq!(done["ok"], false, "{used}");
        assert_eq!(code, Some(codes::STS_AUTHN_0057), "{used}");
    }
    let hash = &values(&stack, "dora", "userPassword")[0];
    assert!(!hash.contains("Battery"), "not a hash");
    stack.stop().await;
}

#[tokio::test]
async fn an_application_forgotten_is_out_of_every_role() {
    let stack = started(json!({ "persistence": { "mode": "memory" } })).await;
    let registers = &stack.admin.registers;
    let (apps, roles) = (&registers.applications, &registers.roles);
    let known = || roles.read("SSF_READ").unwrap().applications;
    let add = json!({ "role": "SSF_READ", "kind": "application",
                      "member": "sts-api-client" });
    assert_eq!(
        view(&stack, "addRoleMember", "add-member", &add).status,
        200
    );
    assert!(known().contains(&"sts-api-client".to_string()));
    let one = stack.registry.default_realm();
    let gone = realm::run_sync(one, || {
        request(&stack, || apps.delete_application_entry("sts-api-client"))
    });
    assert!(gone);
    assert!(!known().contains(&"sts-api-client".to_string()));
    stack.stop().await;
}

#[tokio::test]
async fn an_application_is_given_a_role_and_a_dynamic_role_its_policy() {
    let stack = started(json!({ "persistence": { "mode": "memory" } })).await;
    let done = view(
        &stack,
        "addRoleMember",
        "add-member",
        &json!({ "role": "SSF_MANAGE", "kind": "application",
                 "member": "sts-api-client" }),
    );
    assert_eq!(done.status, 200, "{}", done.body);
    let shown = view(&stack, "getRoles", "", &json!({ "role": "SSF_MANAGE" }));
    let text = shown.body["role"].to_string();
    assert!(text.contains("sts-api-client"), "{text}");
    for (id, action, body) in [
        ("createRole", "create-role", json!({ "role": "reader" })),
        (
            "setRoleMembershipMode",
            "set-membership-mode",
            json!({ "role": "reader", "mode": "dynamic-selectable" }),
        ),
    ] {
        let done = view(&stack, id, action, &body);
        assert_eq!(done.status, 200, "{}", done.body);
    }
    // The policy is stored where the decision point reads it, so the
    // person it permits is eligible and nobody was before it.
    let eligible = |stack: &Stack| {
        let asked = json!({ "role": "reader", "user": "dora" });
        view(stack, "testRoleEligibility", "", &asked).body["eligible"].clone()
    };
    assert_ne!(eligible(&stack), true);
    let done = view(
        &stack,
        "setRoleEligibilityPolicy",
        "set-eligibility-policy",
        &json!({ "role": "reader", "document": PERMITS }),
    );
    assert_eq!(done.status, 200, "{}", done.body);
    assert_eq!(eligible(&stack), true);
    stack.stop().await;
}

/// Where the console's document says a sign-in there would come back to.
fn console_callback(stack: &Stack, host: &str) -> Vec<String> {
    let mut headers = axum::http::HeaderMap::new();
    headers.insert("host", host.parse().unwrap());
    let ask = sts_http::Ask {
        method: &axum::http::Method::GET,
        path: "/admin",
        query: "",
        headers: &headers,
    };
    let one = stack.registry.default_realm();
    let callbacks = SurfaceCallbacks::new(
        stack.registry.clone(),
        stack.admin.services.settings.clone(),
        stack.admin.services.mode.clone(),
    );
    callbacks.over(
        Door::new(stack.admin.dir.clone(), stack.admin.serial.clone()),
        stack.admin.registers.applications.clone(),
    );
    realm::run_sync(one, || callbacks.refused("admin", &ask))
        .into_iter()
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_surface_learns_its_address_in_development_and_never_in_product() {
    let uris = |stack: &Stack| {
        stack.admin.dir.reload();
        stack.admin.dir.with(|t| {
            let base = &t.realms()[0].base;
            let dn = format!("cn=sts-admin-console,ou=applications,{base}");
            let entry = t.get(0, &dn).unwrap();
            entry.values("oauthredirecturi").to_vec()
        })
    };
    let there = "https://console.example.org/admin/callback".to_string();
    let stack = started(json!({ "global": { "https": true },
                                "persistence": { "mode": "memory" } }))
    .await;
    assert!(!uris(&stack).contains(&there));
    for _ in 0..2 {
        assert!(console_callback(&stack, "console.example.org").is_empty());
        let held = uris(&stack);
        let found = held.iter().filter(|u| **u == there).count();
        assert_eq!(found, 1, "{held:?}");
    }
    stack.stop().await;

    let scratch = Scratch::new("callback");
    let mut operator = product(&scratch.0);
    operator["global"]["publicBaseUrl"] = json!("");
    let stack = started(operator).await;
    let why = console_callback(&stack, "console.example.org");
    assert!(why[0].contains("is not taught new addresses"), "{why:?}");
    assert!(!uris(&stack).contains(&there));
    stack.stop().await;
}

#[tokio::test]
async fn an_owner_of_a_group_is_given_once_and_taken_once() {
    let stack = started(json!({ "persistence": { "mode": "memory" } })).await;
    let people = stack.admin.services.setup_ports.people().unwrap();
    let act = |action: &str, group: &str, owner: &str| {
        let mut body = json!({ "action": action, "group": group });
        if !owner.is_empty() {
            body["owner"] = json!(owner);
        }
        let done = request(&stack, || people.groups(&body, ""));
        (done.answer, done.code)
    };
    for name in ["crew", "leads"] {
        assert_eq!(act("create", name, "").0["ok"], true, "{name}");
    }
    let (given, code) = act("add-owner", "crew", "leads");
    assert_eq!(given["changed"], true, "{given} {code:?}");
    assert_eq!(given["owners"][0]["kind"], "group", "{given}");
    let dn = given["owner"].as_str().unwrap().to_string();
    let (again, _) = act("add-owner", "crew", &dn);
    assert_eq!(again["changed"], false, "{again}");
    for (group, owner, code) in [
        ("crew", "crew", codes::STS_LDAP_0136),
        ("crew", "no-such-name", codes::STS_LDAP_0135),
        ("crew", "", codes::STS_LDAP_0134),
        ("no-such-group", "leads", codes::STS_LDAP_0050),
    ] {
        let (refused, why) = act("add-owner", group, owner);
        assert_eq!(refused["ok"], false, "{refused}");
        assert_eq!(why, Some(code), "{refused}");
    }
    let (taken, code) = act("remove-owner", "crew", &dn);
    assert_eq!(taken["owners"], json!([]), "{taken} {code:?}");
    let (_, code) = act("remove-owner", "crew", &dn);
    assert_eq!(code, Some(codes::STS_LDAP_0138));
    stack.stop().await;
}
