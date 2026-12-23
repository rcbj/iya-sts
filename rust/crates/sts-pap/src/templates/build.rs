// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `PolicyBuilders`: the pieces every template is made of, as the editor's
//! tree holds them. Each is one small object, called many times a policy, so
//! none carries a span (the logging rule's exemption).

use serde_json::{json, Value as Json};
use sts_xacml::model::{attribute, category, types};

const F1: &str = "urn:oasis:names:tc:xacml:1.0:function:";
const F3: &str = "urn:oasis:names:tc:xacml:3.0:function:";

pub const ENVIRONMENT: &str = category::ENVIRONMENT;
pub const RESOURCE: &str = category::RESOURCE;
pub const SUBJECT: &str = category::ACCESS_SUBJECT;
pub const ACTION: &str = category::ACTION;

/// A hot path, so it carries no span (the logging rule's exemption).
pub fn value(type_uri: &str, lexical: &str) -> Json {
    json!({ "kind": "value", "type": type_uri, "lexical": lexical })
}

/// A hot path, so it carries no span (the logging rule's exemption).
pub fn text(lexical: &str) -> Json {
    value(types::STRING, lexical)
}

/// A hot path, so it carries no span (the logging rule's exemption).
pub fn designator(category: &str, id: &str, type_uri: &str) -> Json {
    json!({ "kind": "designator", "category": category, "attributeId": id,
            "dataType": type_uri, "issuer": null, "mustBePresent": false })
}

/// A bag of strings the request carries.
/// A hot path, so it carries no span (the logging rule's exemption).
pub fn strings(category: &str, id: &str) -> Json {
    designator(category, id, types::STRING)
}

fn applied(base: &str, name: &str, args: Vec<Json>) -> Json {
    json!({ "kind": "apply", "functionId": format!("{base}{name}"),
            "args": args })
}

/// A function of XACML 1.0.
/// A hot path, so it carries no span (the logging rule's exemption).
pub fn f1(name: &str, args: Vec<Json>) -> Json {
    applied(F1, name, args)
}

/// A function of XACML 3.0.
/// A hot path, so it carries no span (the logging rule's exemption).
pub fn f3(name: &str, args: Vec<Json>) -> Json {
    applied(F3, name, args)
}

fn named(name: &str) -> Json {
    json!({ "kind": "function", "functionId": format!("{F1}{name}") })
}

/// A hot path, so it carries no span (the logging rule's exemption).
pub fn and(args: Vec<Json>) -> Json {
    f1("and", args)
}

/// A hot path, so it carries no span (the logging rule's exemption).
pub fn or(args: Vec<Json>) -> Json {
    f1("or", args)
}

/// A hot path, so it carries no span (the logging rule's exemption).
pub fn not(one: Json) -> Json {
    f1("not", vec![one])
}

/// One of the listed values, as a bag.
/// A hot path, so it carries no span (the logging rule's exemption).
pub fn bag(values: &[String]) -> Json {
    f1("string-bag", values.iter().map(|one| text(one)).collect())
}

/// Two bags of strings share a member.
/// A hot path, so it carries no span (the logging rule's exemption).
pub fn shares(left: Json, right: Json) -> Json {
    f3("any-of-any", vec![named("string-equal"), left, right])
}

/// Every member of the first bag is in the second.
/// A hot path, so it carries no span (the logging rule's exemption).
pub fn all_within(left: Json, right: Json) -> Json {
    f1("all-of-any", vec![named("string-equal"), left, right])
}

/// `string-is-in`: the attribute holds this value.
/// A hot path, so it carries no span (the logging rule's exemption).
pub fn holds(category: &str, id: &str, wanted: &str) -> Json {
    f1("string-is-in", vec![text(wanted), strings(category, id)])
}

/// A bag of booleans holds this one.
/// A hot path, so it carries no span (the logging rule's exemption).
pub fn is_boolean(category: &str, id: &str, wanted: bool) -> Json {
    f3(
        "any-of",
        vec![
            named("boolean-equal"),
            value(types::BOOLEAN, if wanted { "true" } else { "false" }),
            designator(category, id, types::BOOLEAN),
        ],
    )
}

/// How many values an attribute has, compared with a number.
/// A hot path, so it carries no span (the logging rule's exemption).
pub fn counted(category: &str, id: &str, compare: &str, count: &str) -> Json {
    f1(
        compare,
        vec![
            f1("string-bag-size", vec![strings(category, id)]),
            value(types::INTEGER, count),
        ],
    )
}

/// The attribute has no value at all.
/// A hot path, so it carries no span (the logging rule's exemption).
pub fn absent(category: &str, id: &str) -> Json {
    counted(category, id, "integer-equal", "0")
}

/// The action asked about is this one.
/// A hot path, so it carries no span (the logging rule's exemption).
pub fn action_is(action: &str) -> Json {
    holds(ACTION, attribute::ACTION_ID, action)
}

/// A Match of a string.
/// A hot path, so it carries no span (the logging rule's exemption).
pub fn matching(category: &str, id: &str, wanted: &str) -> Json {
    json!({ "matchId": format!("{F1}string-equal"), "value": text(wanted),
            "reference": strings(category, id) })
}

/// A Match by another function and type.
/// A hot path, so it carries no span (the logging rule's exemption).
pub fn matching_as(
    function: &str,
    type_uri: &str,
    (category, id): (&str, &str),
    wanted: &str,
) -> Json {
    json!({ "matchId": format!("{F1}{function}"),
            "value": value(type_uri, wanted),
            "reference": designator(category, id, type_uri) })
}

/// `targetOf()`: every group must match, by any one of its members.
/// A hot path, so it carries no span (the logging rule's exemption).
pub fn target_of(groups: Vec<Vec<Json>>) -> Json {
    let any_of: Vec<Json> = groups
        .into_iter()
        .filter(|group| !group.is_empty())
        .map(|group| {
            let all_of: Vec<Json> = group
                .into_iter()
                .map(|one| json!({ "matches": [one] }))
                .collect();
            json!({ "allOf": all_of })
        })
        .collect();
    if any_of.is_empty() {
        Json::Null
    } else {
        json!({ "anyOf": any_of })
    }
}

/// An obligation, its assignments strings.
/// A hot path, so it carries no span (the logging rule's exemption).
pub fn obligation(id: &str, on: &str, assignments: &[(&str, &str)]) -> Json {
    let assignments: Vec<Json> = assignments
        .iter()
        .map(|(attribute, said)| {
            json!({ "attributeId": attribute, "category": null,
                    "issuer": null, "expression": text(said) })
        })
        .collect();
    json!({ "id": id, "on": on, "assignments": assignments })
}

/// A rule, before anything it does not need.
/// A hot path, so it carries no span (the logging rule's exemption).
pub fn rule(
    id: String,
    effect: &str,
    description: String,
    condition: Json,
) -> Json {
    json!({ "id": id, "effect": effect, "description": description,
            "target": null, "condition": condition, "obligations": [],
            "advice": [] })
}

/// A policy with no target, variables or obligations of its own.
/// A hot path, so it carries no span (the logging rule's exemption).
pub fn policy(
    id: &str,
    description: String,
    algorithm: &str,
    rules: Vec<Json>,
) -> Json {
    json!({ "kind": "Policy", "id": id, "version": "1.0",
            "description": description, "combiningAlgId": algorithm,
            "target": null, "variables": {}, "rules": rules,
            "obligations": [], "advice": [] })
}
