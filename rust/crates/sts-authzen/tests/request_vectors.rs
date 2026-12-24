// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The access requests' rules against Node: the `requests` part of
//! `authzen-node.json`, which `tests/tools/authzen-request-vectors.js`
//! writes. What may be requested, what is bound, how two nodes' copies of a
//! task become one, what a submission asks for, who may be said to act, who
//! is called back and what each reader is shown are as Node has them.
//!
//! The directory is `STS_CRYPTO_VECTORS`, never committed. With it unset
//! this test says so and passes; with it set, a missing file fails.

#![allow(clippy::unwrap_used)] // a test file

use serde_json::{json, Map, Value as Json};
use sts_authzen::access_request::asked::{Acting, Asked, Registered};
use sts_authzen::access_request::asked::{Tries, Vouched};
use sts_authzen::access_request::merge::merge_tasks;
use sts_authzen::access_request::shown::{
    aggregate_of, approval_claims, body_of, bundle_body, view_of, Dress,
};
use sts_authzen::access_request::{
    bound, canonical, relevant, terms_of, texts, Switches,
};

const TRIES: (i64, i64) = (5, 60);

fn vectors() -> Option<Json> {
    let Ok(dir) = std::env::var("STS_CRYPTO_VECTORS") else {
        eprintln!("STS_CRYPTO_VECTORS is unset; nothing compared");
        return None;
    };
    let path = std::path::Path::new(&dir).join("authzen-node.json");
    let mut all: Json =
        serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    Some(all["requests"].take())
}

/// Every case of one kind answered as Node answered it; the first few that
/// are not are drawn.
fn hold(kind: &str, own: impl Fn(&Json, &Json) -> Vec<(&'static str, Json)>) {
    let Some(all) = vectors() else { return };
    let cases = all[kind].as_array().unwrap();
    assert!(!cases.is_empty());
    let mut wrong = Vec::new();
    for case in cases {
        for (name, own) in own(&all, case) {
            // Where Node has `undefined`, JSON has nothing.
            if case[name] != own {
                let mut asked = case.clone();
                asked.as_object_mut().unwrap().remove(name);
                let asked: String =
                    asked.to_string().chars().take(700).collect();
                let node = &case[name];
                wrong.push(format!("{asked}\n {name} node {node}\n own {own}"));
            }
        }
    }
    eprintln!("{kind}: {} compared", cases.len());
    let first = wrong.iter().take(6).cloned().collect::<Vec<_>>();
    assert!(
        first.is_empty(),
        "{} of {kind} differ\n{}",
        wrong.len(),
        first.join("\n")
    );
}

fn text(value: &Json) -> String {
    value.as_str().unwrap_or("").to_string()
}

fn switches(case: &Json) -> Switches {
    let on = texts(&case["on"]);
    Switches::of(|key| on.iter().any(|one| one == key))
}

fn part<'a>(of: &'a Json, name: &str) -> &'a Json {
    of.get(name).unwrap_or(&Json::Null)
}

// An advice of Node's PDP as an outcome holds it here: its values written.
fn as_told(one: &Json) -> Json {
    let all = one["assignments"].as_array().unwrap().iter();
    let all = all.map(|a| {
        let value = &a["value"];
        let value = value
            .as_str()
            .map_or_else(|| value.to_string(), str::to_string);
        json!({ "id": a["attributeId"], "value": value })
    });
    json!({ "id": one["id"], "attributes": all.collect::<Vec<_>>() })
}

#[test]
fn what_an_advice_lets_be_requested_is_the_same() {
    hold("terms", |_, case| {
        let advice = case["advice"].as_array().unwrap();
        let advice: Vec<Json> = advice.iter().map(as_told).collect();
        let terms = terms_of(&advice);
        vec![("terms", terms.unwrap_or(Json::Null))]
    });
}

#[test]
fn what_is_bound_of_a_question_is_the_same() {
    hold("tuples", |_, case| {
        let bound = bound("subject", part(case, "subject"));
        let relevant =
            relevant(part(case, "context"), &texts(&case["members"]));
        let both = json!({ "s": bound, "c": relevant });
        vec![
            ("canonical", json!(canonical(&both))),
            ("bound", bound),
            ("relevant", relevant),
        ]
    });
}

#[test]
fn two_copies_of_a_task_become_the_same_one() {
    hold("merges", |_, case| {
        vec![("merged", merge_tasks(&case["mine"], &case["theirs"]))]
    });
}

#[test]
fn what_a_submission_asks_for_is_read_or_refused_as_node_does() {
    hold("asked", |all, case| {
        let read = Asked::read(
            &case["given"],
            &case["terms"],
            &switches(case),
            case["byForm"] == json!(true),
            all["now"].as_i64().unwrap(),
        );
        let answer = match read {
            Ok(asked) => {
                json!({ "until": asked.until, "emergency": asked.emergency,
                        "justification": asked.justification,
                        "entitlement": asked.entitlement,
                        "entitlementScope": asked.scope })
            }
            Err(no) => {
                json!({ "problem": no.message, "code": no.code.as_str() })
            }
        };
        vec![("answer", answer)]
    });
}

#[test]
fn a_pep_that_follows_the_form_asks_for_the_same_or_not() {
    let every = Switches::of(|_| true);
    hold("same", |all, case| {
        let now = all["now"].as_i64().unwrap();
        let same = Asked::is_of(&case["task"], &case["given"], &every, now);
        vec![("same", json!(same))]
    });
}

#[test]
fn an_actor_chain_is_authorized_as_node_does() {
    hold("actors", |all, case| {
        let caller = &case["caller"];
        let iss = text(&caller["iss"]);
        let mut names = vec![
            text(&caller["name"]),
            text(part(caller, "clientId")),
            text(part(caller, "identifier")),
        ];
        names.retain(|one| !one.is_empty());
        let mut issuers = vec![text(&all["base"]), iss.clone()];
        issuers.retain(|one| !one.is_empty());
        let chain = &caller["actorAssertion"]["chain"];
        let by = Vouched {
            names,
            issuers,
            token_issuer: iss,
            act: caller.get("act").cloned(),
            asserted: chain
                .as_array()
                .into_iter()
                .flatten()
                .map(|one| (text(&one["id"]), text(&one["issuer"])))
                .collect(),
        };
        let read = Acting::read(case.get("client"), &by, &switches(case));
        let answer = match read {
            Ok(acting) => {
                json!({ "actor": acting.actor, "source": acting.source })
            }
            Err(no) => {
                json!({ "problem": no.message, "code": no.code.as_str() })
            }
        };
        vec![("answer", answer)]
    });
}

#[test]
fn a_callback_goes_where_node_lets_it() {
    hold("backs", |_, case| {
        let of = &case["registered"];
        let registered = of.is_object().then(|| Registered {
            is_application: of["kind"] == "application",
            name: text(&of["name"]),
            callbacks: texts(&of["callbacks"]),
            configs: texts(&of["callbackConfigs"]),
        });
        let tries = Tries::of(TRIES.0, TRIES.1);
        let standing = registered.as_ref().and_then(|one| one.standing(tries));
        let read = registered.unwrap_or_default().callback(
            case.get("given"),
            case["bulk"] == json!(true),
            tries,
        );
        let answer = match read {
            Ok(value) => json!({ "value": value }),
            // Node's caller of it gives the one code to every problem.
            Err(no) => json!({ "problem": no.message }),
        };
        vec![
            ("answer", answer),
            ("standing", standing.unwrap_or(Json::Null)),
        ]
    });
}

#[test]
fn a_task_is_shown_to_each_reader_as_node_shows_it() {
    hold("shown", |_, case| {
        let task = &case["task"];
        let approval = &task["approval"];
        let claims = if approval.is_object() {
            approval_claims(task, approval)
        } else {
            Json::Null
        };
        vec![
            ("body", body_of(task, Dress::default())),
            ("view", view_of(task)),
            ("claims", claims),
        ]
    });
}

#[test]
fn several_at_once_have_the_state_node_gives_them() {
    hold("bundles", |_, case| {
        let tasks = case["tasks"].as_array().unwrap().iter();
        let tasks: Vec<Option<Json>> = tasks
            .map(|one| one.is_object().then(|| one.clone()))
            .collect();
        vec![
            ("aggregate", json!(aggregate_of(&tasks))),
            ("body", bundle_body(&case["row"], &tasks, None)),
        ]
    });
}

/// The merge is one answer whichever copy arrives first.
#[test]
fn the_merge_does_not_depend_on_the_order() {
    let Some(all) = vectors() else { return };
    let mut seen: Map<String, Json> = Map::new();
    for case in all["merges"].as_array().unwrap() {
        let one = canonical(&json!([case["mine"], case["theirs"]]));
        let other = canonical(&json!([case["theirs"], case["mine"]]));
        let merged = merge_tasks(&case["mine"], &case["theirs"]);
        if let Some(before) = seen.get(&other) {
            assert_eq!(before, &merged, "{one}");
        }
        seen.insert(one, merged);
    }
}
