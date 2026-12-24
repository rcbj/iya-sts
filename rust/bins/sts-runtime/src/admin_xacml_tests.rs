// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `/admin-api/xacml` over a started runtime, each operation asked through
//! the HTTP router, and what the repository holds afterwards (#444).

#![allow(clippy::unwrap_used)] // tests

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::Request;
use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_core::unit::Ended;
use tower::ServiceExt as _;

use super::first_start::tests::{product, started, Scratch};
use crate::stack::Stack;

async fn service(atomic: bool) -> Arc<Stack> {
    let stack = started(json!({
        "persistence": { "mode": "memory", "atomicUnits": atomic },
        "adminApi": { "authRequired": false },
    }))
    .await;
    Arc::new(stack)
}

/// The status, the code recorded for it and the answer.
async fn ask(
    stack: &Stack,
    method: &str,
    path: &str,
    body: Option<&Json>,
) -> (u16, String, Json) {
    let text = body.map(Json::to_string).unwrap_or_default();
    let ask = Request::builder()
        .method(method)
        .uri(path)
        .header("host", "sts.example")
        .header("content-type", "application/json")
        .header("content-length", text.len())
        .body(Body::from(text))
        .unwrap();
    let answer = stack.router().oneshot(ask).await.unwrap();
    let status = answer.status().as_u16();
    let code = sts_http::code_of(&answer)
        .map(|c| c.as_str().to_string())
        .unwrap_or_default();
    let bytes = axum::body::to_bytes(answer.into_body(), 1 << 24).await;
    let said = serde_json::from_slice(&bytes.unwrap()).unwrap_or(Json::Null);
    (status, code, said)
}

async fn get(stack: &Stack, path: &str) -> Json {
    let path = format!("/admin-api/xacml{path}");
    let (status, _, said) = ask(stack, "GET", &path, None).await;
    assert_eq!(status, 200, "{path}: {said}");
    said
}

async fn act(stack: &Stack, action: &str, body: Json) -> (u16, String, Json) {
    let path = format!("/admin-api/xacml/{action}");
    ask(stack, "POST", &path, Some(&body)).await
}

const STRING: &str = "http://www.w3.org/2001/XMLSchema#string";
const BOOLEAN: &str = "http://www.w3.org/2001/XMLSchema#boolean";
const EQUAL: &str = "urn:oasis:names:tc:xacml:1.0:function:string-equal";
const CONCATENATE: &str =
    "urn:oasis:names:tc:xacml:3.0:function:string-concatenate";
const IS_IN: &str = "urn:oasis:names:tc:xacml:1.0:function:string-is-in";
const ANY_OF: &str = "urn:oasis:names:tc:xacml:3.0:function:any-of";
const SUBJECT: &str =
    "urn:oasis:names:tc:xacml:1.0:subject-category:access-subject";
const RESOURCE: &str =
    "urn:oasis:names:tc:xacml:3.0:attribute-category:resource";
const ALFA: &str = "namespace n { policyset s { apply denyOverrides policy p \
                    { apply permitOverrides rule r { permit } } } }";

/// Every act once, each on what the ones before it left, with what Node says
/// to the same request.
fn every_act() -> Vec<(&'static str, Json, &'static str)> {
    let made = |path: &str, more: Json| {
        let mut body = json!({ "policy": "made", "path": path });
        let more = more.as_object().unwrap().clone();
        body.as_object_mut().unwrap().extend(more);
        body
    };
    let to = |attribute: &str, category: &str| {
        json!({ "matchId": EQUAL, "value": "v", "category": category,
                "attributeId": attribute })
    };
    let set = |more: Json| {
        let mut body = json!({ "policy": "alfa", "path": "" });
        let more = more.as_object().unwrap().clone();
        body.as_object_mut().unwrap().extend(more);
        body
    };
    let referred = json!({ "ref": "urn:ref", "version": "1.0" });
    let condition = ".rules.0.condition";
    let first = ".rules.0.condition.args.0";
    let second = ".rules.0.condition.args.1";
    let subject = json!({ "category": SUBJECT, "attributeId": "urn:s",
                          "dataType": STRING });
    let selected =
        |xpath: &str| json!({ "category": RESOURCE, "path_xpath": xpath });
    vec![
        (
            "create-from-template",
            json!({ "name": "made", "template": "blank" }),
            "Created \"made\".",
        ),
        (
            "create-from-template",
            json!({ "name": "other", "template": "rbac" }),
            "Created \"other\".",
        ),
        (
            "import-alfa",
            json!({ "name": "alfa", "alfa": ALFA }),
            "Imported \"alfa\" as s.",
        ),
        (
            "edit-policy",
            made("", json!({ "id": "urn:made", "version": "1.1" })),
            "Policy updated.",
        ),
        (
            "add-rule",
            made("", json!({ "effect": "Deny" })),
            "Rule added.",
        ),
        (
            "edit-rule",
            made(".rules.0", json!({ "id": "urn:1", "effect": "Permit" })),
            "Rule updated.",
        ),
        (
            "add-target-anyof",
            made(".rules.0", to("urn:s", SUBJECT)),
            "Target clause added.",
        ),
        (
            "add-allof",
            made(".rules.0.target.anyOf.0", to("urn:s", SUBJECT)),
            "Alternative added.",
        ),
        (
            "add-match",
            made(".rules.0.target.anyOf.0.allOf.0", to("urn:r", RESOURCE)),
            "Match added.",
        ),
        (
            "edit-match",
            made(
                ".rules.0.target.anyOf.0.allOf.0.matches.0",
                to("urn:t", SUBJECT),
            ),
            "Match updated.",
        ),
        (
            "add-condition",
            made(".rules.0", json!({})),
            "Condition added.",
        ),
        (
            "edit-apply",
            made(condition, json!({ "functionId": IS_IN })),
            "Function changed.",
        ),
        (
            "set-expression-value",
            made(first, json!({ "type": STRING, "lexical": "a" })),
            "Expression replaced.",
        ),
        (
            "edit-value",
            made(first, json!({ "type": STRING, "lexical": "b" })),
            "Value updated.",
        ),
        (
            "set-expression-apply",
            made(first, json!({ "functionId": CONCATENATE })),
            "Expression replaced.",
        ),
        ("add-argument", made(first, json!({})), "Argument added."),
        (
            "add-variable",
            made("", json!({ "variableId": "v1" })),
            "Variable $v1 added.",
        ),
        (
            "edit-variable",
            made(".variables.v1", json!({ "variableId": "v2" })),
            "Renamed to $v2, and 0 reference(s) with it.",
        ),
        (
            "set-expression-designator",
            made(second, subject.clone()),
            "Expression replaced.",
        ),
        (
            "edit-designator",
            made(second, subject),
            "Attribute updated.",
        ),
        (
            "set-expression-selector",
            made(second, selected("//a")),
            "Expression replaced.",
        ),
        (
            "edit-selector",
            made(second, selected("//b")),
            "Selector updated.",
        ),
        (
            "set-expression-apply",
            made(condition, json!({ "functionId": ANY_OF })),
            "Expression replaced.",
        ),
        (
            "set-expression-function",
            made(first, json!({ "functionId": EQUAL })),
            "Expression replaced.",
        ),
        (
            "edit-function",
            made(first, json!({ "functionId": EQUAL })),
            "Function reference changed.",
        ),
        (
            "set-expression-value",
            made(
                ".variables.v2",
                json!({ "type": BOOLEAN,
                                          "lexical": "true" }),
            ),
            "Expression replaced.",
        ),
        (
            "set-expression-variable",
            made(condition, json!({ "variableId": "v2" })),
            "Expression replaced.",
        ),
        (
            "add-rule-obligation",
            made(".rules.0", json!({ "on": "Permit" })),
            "Obligation added.",
        ),
        (
            "add-rule-advice",
            made(".rules.0", json!({ "on": "Deny" })),
            "Advice added.",
        ),
        (
            "add-policy-obligation",
            made("", json!({ "on": "Permit" })),
            "Obligation added.",
        ),
        (
            "add-policy-advice",
            made("", json!({ "on": "Deny" })),
            "Advice added.",
        ),
        (
            "edit-obligation",
            made(".obligations.0", json!({ "id": "urn:ob", "on": "Deny" })),
            "Updated.",
        ),
        (
            "add-assignment",
            made(".obligations.0", json!({})),
            "Assignment added.",
        ),
        (
            "edit-assignment",
            made(
                ".obligations.0.assignments.0",
                json!({ "attributeId": "urn:as" }),
            ),
            "Assignment updated.",
        ),
        ("add-policy", set(json!({})), "Policy added."),
        ("add-policyset", set(json!({})), "Policy set added."),
        (
            "add-policy-reference",
            set(referred.clone()),
            "Reference added.",
        ),
        ("add-policyset-reference", set(referred), "Reference added."),
        (
            "edit-reference",
            set(json!({ "path": ".children.3", "ref": "urn:other" })),
            "Reference updated.",
        ),
        ("remove", made(condition, json!({})), "Removed."),
        (
            "disable",
            json!({ "name": "other" }),
            "\"other\" is now disabled.",
        ),
        (
            "enable",
            json!({ "name": "other" }),
            "\"other\" is now enabled.",
        ),
        (
            "set-root",
            json!({ "name": "other" }),
            "\"other\" is now the root policy.",
        ),
        ("delete", json!({ "name": "made" }), "Deleted \"made\"."),
    ]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_operation_is_answered_through_the_router() {
    for atomic in [false, true] {
        let stack = service(atomic).await;
        let before = get(&stack, "").await;
        assert_eq!(before["root"], "seeded-rbac", "{before}");
        assert!(before["protocolEndpoints"].is_array());
        for (action, body, what) in every_act() {
            let (status, _, said) = act(&stack, action, body).await;
            let told = json!({ "ok": true, "what": what });
            assert_eq!((status, &said), (200, &told), "{action}: {said}");
        }
        let after = get(&stack, "").await;
        assert_eq!(after["root"], "other");
        assert_eq!(after["policies"], 3);
        let editor = get(&stack, "/editor?policy=alfa").await;
        assert_eq!(editor["policy"]["name"], "alfa", "{editor}");
        let asked = "/decide?subject=alice&action=read&resource=thing";
        assert_eq!(get(&stack, asked).await["asked"], true);
        // The decision tester counts nothing.
        let counts = get(&stack, "/monitor").await["decisions"].clone();
        get(&stack, asked).await;
        assert_eq!(get(&stack, "/monitor").await["decisions"], counts);
        stack.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_refusal_has_its_code_and_changes_nothing() {
    let stack = service(true).await;
    let policies = async || {
        let mut held = get(&stack, "/policies").await["policies"].clone();
        // A new realm's are numbered by the first answer that reports one.
        for one in held.as_array_mut().unwrap() {
            one.as_object_mut().unwrap().remove("revision");
        }
        held
    };
    let before = policies().await;
    for (action, body, code) in [
        ("enable", json!({ "name": "nope" }), codes::STS_XACML_0033),
        ("set-root", json!({ "name": "nope" }), codes::STS_XACML_0033),
        ("delete", json!({ "name": "nope" }), codes::STS_XACML_0033),
        ("teleport", json!({}), codes::STS_XACML_0032),
        (
            "add-rule",
            json!({ "policy": "nope" }),
            codes::STS_XACML_0033,
        ),
    ] {
        let (status, coded, said) = act(&stack, action, body).await;
        assert_eq!(
            (status, coded.as_str()),
            (400, code.as_str()),
            "{action}: {said}"
        );
        assert_eq!(said["ok"], false);
        assert!(!said.to_string().contains("STS-"), "{said}");
    }
    // A remote enforcement point nobody registered.
    let one = json!({ "name": "pep-1" });
    let (status, _, said) = act(&stack, "forget-pep", one).await;
    assert_eq!((status, &said["ok"]), (400, &json!(false)), "{said}");
    assert_eq!(policies().await, before);
    stack.stop().await;
}

/// What a change takes to be numbered behind the answer.
async fn a_moment(ms: u64) {
    tokio::time::sleep(Duration::from_millis(ms)).await;
}

/// The repository's revision once everything in it is numbered, above
/// `known`: until then a changed policy is told with its last number.
async fn numbered(stack: &Stack, known: u64) -> u64 {
    for _ in 0..200 {
        let now = get(stack, "/policies").await;
        let rows = now["policies"].as_array().unwrap();
        let revision = now["revision"].as_u64().unwrap();
        let highest = rows.iter().map(|row| row["revision"].as_u64()).max();
        let is_whole = rows.iter().all(|row| row["revision"].is_u64());
        if is_whole && highest.flatten() == Some(revision) && revision > known {
            return revision;
        }
        a_moment(20).await;
    }
    panic!("a change was never numbered");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_committed_change_is_numbered_and_the_number_only_rises() {
    for atomic in [false, true] {
        let stack = service(atomic).await;
        let first = numbered(&stack, 0).await;
        let body = json!({ "name": "made", "template": "blank" });
        act(&stack, "create-from-template", body).await;
        let second = numbered(&stack, first).await;
        // The stamp is no change of its own.
        a_moment(300).await;
        assert_eq!(numbered(&stack, first).await, second);
        let body = json!({ "policy": "made", "path": "" });
        act(&stack, "add-rule", body).await;
        numbered(&stack, second).await;
        stack.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn acts_at_once_are_all_kept() {
    let stack = service(true).await;
    let made = json!({ "name": "made", "template": "blank" });
    act(&stack, "create-from-template", made).await;
    let tasks: Vec<_> = (0..12)
        .map(|n| {
            let stack = stack.clone();
            tokio::spawn(async move {
                let body = json!({ "policy": "made", "path": "",
                                   "effect": "Permit" });
                let (status, _, said) = act(&stack, "add-rule", body).await;
                assert_eq!(status, 200, "{said}");
                let name = format!("p{n}");
                let body = json!({ "name": name, "template": "blank" });
                act(&stack, "create-from-template", body).await;
                act(&stack, "set-root", json!({ "name": name })).await.0
            })
        })
        .collect();
    for task in tasks {
        assert_eq!(task.await.unwrap(), 200);
    }
    let editor = get(&stack, "/editor?policy=made").await;
    let document = editor["document"].as_str().unwrap();
    assert_eq!(document.matches("<Rule ").count(), 12);
    let listed = get(&stack, "/policies").await;
    let rows = listed["policies"].as_array().unwrap();
    assert_eq!(rows.len(), 14);
    let roots = rows.iter().filter(|row| row["isRoot"] == true).count();
    assert_eq!(roots, 1);
    stack.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_doors_are_the_management_apis_own() {
    let scratch = Scratch::new("xacml-doors");
    let stack = started(product(&scratch.0)).await;
    let body = json!({ "name": "seeded-rbac" });
    let (status, _, said) = act(&stack, "delete", body).await;
    assert_eq!(status, 401, "{said}");
    let path = "/admin-api/xacml/policies";
    assert_eq!(ask(&stack, "GET", path, None).await.0, 401);
    stack.stop().await;
}

/// The policy a start writes has no number until somebody asks for the
/// policies. Numbered behind the start's back it had one or not by when it
/// was asked for.
#[tokio::test(flavor = "multi_thread")]
async fn the_first_policy_is_numbered_when_it_is_asked_for() {
    let stack = service(false).await;
    a_moment(500).await;
    let first = get(&stack, "/policies").await;
    assert_eq!(first["revision"], 0, "{first}");
    assert_eq!(first["policies"][0]["revision"], Json::Null);
    assert_eq!(numbered(&stack, 0).await, 1);
    stack.stop().await;
}

/// A change that is taken back was never one: it takes no number, and the
/// next that is kept is numbered as if nobody had tried.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_change_that_is_rolled_back_is_not_numbered() {
    let stack = service(true).await;
    let first = numbered(&stack, 0).await;
    let body = |name: &str| json!({ "name": name, "template": "blank" });
    let tried = act(&stack, "create-from-template", body("taken-back"));
    let ended = stack.units.run("a test's", tried, |_| false).await;
    let Ended::RolledBack((status, _, said)) = ended else {
        panic!("{ended:?}");
    };
    assert_eq!(status, 200, "{said}");
    a_moment(300).await;
    assert_eq!(numbered(&stack, 0).await, first);
    act(&stack, "create-from-template", body("kept")).await;
    assert_eq!(numbered(&stack, first).await, first + 1);
    let listed = get(&stack, "/policies").await.to_string();
    assert!(!listed.contains("taken-back"), "{listed}");
    stack.stop().await;
}
