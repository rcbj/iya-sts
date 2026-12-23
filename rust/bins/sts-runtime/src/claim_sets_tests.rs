// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A claim set changed through `/admin-api`, and what the tokens issued
//! next say (#444).

#![allow(clippy::unwrap_used)] // tests

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_core::realm;
use sts_mgmt_api::families::Asked;
use sts_mgmt_api::request::Query;
use sts_mgmt_api::setup::Answered;
use sts_oauth::token_endpoint::{FrontChannel, FrontTokens};

use crate::admin_api::first_start::tests::started;
use crate::stack::Stack;

/// `POST /admin-api/{family}/{action}`, or its view.
fn asked(stack: &Stack, family: &str, action: &str, body: Json) -> Answered {
    let services = &stack.admin.services;
    let one = sts_mgmt_api::router::setup(services, realm::DEFAULT_ID);
    let id = match (action, family) {
        ("", "claims") => "getClaims",
        ("", _) => "getUserInfoClaims",
        _ => "",
    };
    let query = Query::default();
    let asked = Asked {
        path: "",
        operation_id: id,
        family,
        action,
        query: &query,
        body: &body,
        caller: None,
        base: "https://sts.example.org",
        setup: Some(&one),
    };
    stack.admin.dir.reload();
    let answer = services.setup_ports.view(&asked).unwrap();
    stack.admin.dir.write_back();
    answer
}

async fn issued(stack: &Stack, scope: &str) -> (Json, Json) {
    issued_by(stack, scope, "implicit").await
}

async fn issued_by(stack: &Stack, scope: &str, grant: &str) -> (Json, Json) {
    let asked = FrontChannel {
        user: stack.oauth.tokens.people.user_for("alice"),
        client_id: "a-client".into(),
        scope: scope.into(),
        grant: grant.into(),
        with_access: true,
        with_id: true,
        ..FrontChannel::default()
    };
    let base = "https://sts.example.org";
    let made: FrontTokens = stack
        .oauth
        .tokens
        .front_channel(base, &asked)
        .await
        .unwrap();
    let read = |jwt: &str| {
        let payload = jwt.split('.').nth(1).unwrap();
        sts_oauth::js::node_segment_json(payload).unwrap()
    };
    (read(&made.access_token), read(&made.id_token))
}

#[tokio::test(flavor = "multi_thread")]
async fn a_claim_added_to_a_set_is_in_the_next_token_and_no_other() {
    let stack = started(json!({ "persistence": { "mode": "memory" } })).await;
    let (before, _) = issued(&stack, "openid").await;
    assert!(before.get("department").is_none());

    let done = asked(
        &stack,
        "claims",
        "add",
        json!({ "set": "access_token", "name": "department",
                "value": "of ${username}" }),
    );
    assert_eq!(done.status, 200, "{}", done.body);
    let (access, id) = issued(&stack, "openid").await;
    assert_eq!(access["department"], "of alice");
    assert!(id.get("department").is_none(), "that set was not changed");

    // An address needs its scope, whoever configured it.
    let done = asked(
        &stack,
        "claims",
        "add",
        json!({ "set": "id_token", "name": "email",
                "value": "a@example.org" }),
    );
    assert_eq!(done.status, 200, "{}", done.body);
    let (_, id) = issued(&stack, "openid").await;
    assert!(id.get("email").is_none(), "{id}");
    let (_, id) = issued(&stack, "openid email").await;
    assert_eq!(id["email"], "a@example.org");

    let done = asked(
        &stack,
        "claims",
        "remove",
        json!({ "set": "access_token", "name": "department" }),
    );
    assert_eq!(done.status, 200, "{}", done.body);
    let (after, _) = issued(&stack, "openid").await;
    assert!(after.get("department").is_none());
    stack.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_name_the_protocol_sets_is_refused_and_a_door_keeps_to_its_sets() {
    let stack = started(json!({ "persistence": { "mode": "memory" } })).await;
    let done = asked(
        &stack,
        "claims",
        "add",
        json!({ "set": "access_token", "name": "sub", "value": "x" }),
    );
    assert_eq!(done.status, 400, "{}", done.body);

    let done = asked(&stack, "claims", "clear", json!({ "set": "userinfo" }));
    assert_eq!(done.status, 400);
    assert_eq!(done.code, Some(codes::STS_ADMIN_0551));

    let done = asked(
        &stack,
        "userinfo-claims",
        "attributes",
        json!({ "set": "userinfo", "attribute": "departmentNumber" }),
    );
    assert_eq!(done.status, 200, "{}", done.body);
    let seen = asked(&stack, "userinfo-claims", "", json!({}));
    let held = &seen.body["sets"][0]["attributes"];
    assert_eq!(*held, json!(["departmentNumber"]));
    stack.stop().await;
}

/// The roles are the lowest layer of a set, read at each issue: a role given
/// or taken decides the next token, whatever a session was signed in with,
/// and a client's own token carries nobody's.
#[tokio::test(flavor = "multi_thread")]
async fn the_roles_of_a_token_are_the_registers_as_it_is_issued() {
    let stack = started(json!({ "persistence": { "mode": "memory" } })).await;
    // In its turn, as a request writes: a job's reload between the write and
    // the write-back would take the role out again.
    let role = async |users: &[&str]| {
        let _turn = stack.admin.serial.lock().await;
        stack.admin.dir.reload();
        let roles = &stack.admin.registers.roles;
        let made = roles.write("readers", &json!({ "users": users }));
        assert!(made.is_ok(), "{:?}", made.answer);
        stack.admin.dir.write_back();
    };
    let held = |token: &Json| -> bool {
        let roles = token["roles"].as_array();
        roles.is_some_and(|list| list.contains(&json!("readers")))
    };
    role(&["alice"]).await;
    let (access, id) = issued(&stack, "openid").await;
    assert!(held(&access) && held(&id), "{access} {id}");
    let (own, _) = issued_by(&stack, "openid", "client_credentials").await;
    assert!(!held(&own), "{own}");

    // A typed claim of the same name is a later layer.
    let typed = json!({ "set": "id_token", "name": "roles", "value": "x" });
    let done = asked(&stack, "claims", "add", typed);
    assert_eq!(done.status, 200, "{}", done.body);
    let (access, id) = issued(&stack, "openid").await;
    assert_eq!(id["roles"], "x");
    assert!(held(&access));

    role(&["somebody-else"]).await;
    let (access, _) = issued(&stack, "openid").await;
    assert!(!held(&access), "{access}");
    stack.stop().await;
}
