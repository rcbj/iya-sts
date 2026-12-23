// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A POLICY AS THE EDITOR HOLDS IT: the JSON shape `xacml/xacml_xml.js`
//! reads a document into, made from the engine's types and turned back into
//! them.
//!
//! The editor addresses a node by a dotted path of that shape's member
//! names (`rules.0.condition.args.1`) and its page is drawn from those
//! members, so the names and their order are Node's. What comes back is
//! checked member by member: a node an edit left without something it
//! cannot be written without is a refusal here, where Node's writer throws.
//!
//! **Nesting is bounded** ([`MAX_DEPTH`]). Node's recursion ends in a
//! `RangeError` a request survives; a thread's stack here does not.

use std::collections::BTreeMap;

use indexmap::IndexMap;
use serde_json::{json, Map, Value as Json};
use sts_xacml::model::Effect;
use sts_xacml::policy::{
    AllOf, AnyOf, Apply, AssignmentExpression, AttributeValue,
    CombinerParameter, Designator, Expression, ExpressionHolder, Match, Policy,
    PolicyNode, PolicySet, ReferencedParameters, Rule, Selector, Target,
};

/// How deep policies, and the function calls of one expression, may nest.
pub const MAX_DEPTH: usize = 128;

/// Why a tree is not a policy.
pub type Problem = String;

type Object = Map<String, Json>;

fn too_deep(what: &str) -> Problem {
    format!(
        "The policy nests {what} more than {MAX_DEPTH} deep, which this \
         service does not hold."
    )
}

/// Whether a member name is one JavaScript orders as a number (`"7"`), and
/// which.
fn array_index(key: &str) -> Option<u32> {
    let canonical = key == "0" || !key.starts_with('0');
    if !canonical || !key.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    key.parse::<u32>().ok().filter(|n| *n != u32::MAX)
}

/// `Object.keys()`: the names that are numbers first, ascending, then the
/// rest as they were put.
#[tracing::instrument(level = "debug", skip_all)]
pub fn js_keys<'k>(keys: impl Iterator<Item = &'k String>) -> Vec<&'k String> {
    let (mut numbers, names): (Vec<_>, Vec<_>) =
        keys.partition(|k| array_index(k).is_some());
    numbers.sort_by_key(|k| array_index(k));
    numbers.into_iter().chain(names).collect()
}

// ---------------------------------------------------------------------------
// Out: the engine's types as Node's objects.
// ---------------------------------------------------------------------------

/// A policy as the editor holds it.
#[tracing::instrument(level = "debug", skip_all)]
pub fn to_json(policy: &PolicyNode) -> Json {
    node_json(policy)
}

fn node_json(node: &PolicyNode) -> Json {
    match node {
        PolicyNode::Policy(p) => json!({
            "kind": "Policy",
            "id": p.id,
            "description": p.description,
            "version": p.version,
            "combiningAlgId": p.combining_alg_id,
            "xpathVersion": p.xpath_version,
            "target": target_json(p.target.as_ref()),
            "variables": variables_json(&p.variables),
            "rules": p.rules.iter().map(rule_json).collect::<Vec<_>>(),
            "combinerParameters": parameters_json(&p.combiner_parameters),
            "ruleCombinerParameters": groups_json(&p.rule_combiner_parameters),
            "obligations": holders_json(&p.obligations),
            "advice": holders_json(&p.advice),
            "maxDelegationDepth": p.max_delegation_depth,
        }),
        PolicyNode::PolicySet(s) => json!({
            "kind": "PolicySet",
            "id": s.id,
            "description": s.description,
            "version": s.version,
            "combiningAlgId": s.combining_alg_id,
            "xpathVersion": s.xpath_version,
            "target": target_json(s.target.as_ref()),
            "children": s.children.iter().map(node_json).collect::<Vec<_>>(),
            "combinerParameters": parameters_json(&s.combiner_parameters),
            "policyCombinerParameters":
                groups_json(&s.policy_combiner_parameters),
            "policySetCombinerParameters":
                groups_json(&s.policy_set_combiner_parameters),
            "obligations": holders_json(&s.obligations),
            "advice": holders_json(&s.advice),
            "maxDelegationDepth": s.max_delegation_depth,
        }),
        PolicyNode::PolicyIdReference { reference, version } => json!({
            "kind": "PolicyIdReference", "ref": reference, "version": version,
        }),
        PolicyNode::PolicySetIdReference { reference, version } => json!({
            "kind": "PolicySetIdReference", "ref": reference,
            "version": version,
        }),
    }
}

fn variables_json(variables: &IndexMap<String, Expression>) -> Json {
    let mut out = Object::new();
    for id in js_keys(variables.keys()) {
        if let Some(one) = variables.get(id) {
            out.insert(id.clone(), expression_json(one));
        }
    }
    Json::Object(out)
}

fn target_json(target: Option<&Target>) -> Json {
    let Some(target) = target else {
        return Json::Null;
    };
    let any_of: Vec<Json> = target
        .any_of
        .iter()
        .map(|any| {
            let all_of: Vec<Json> = any
                .all_of
                .iter()
                .map(|all| {
                    let matches: Vec<Json> = all
                        .matches
                        .iter()
                        .map(|m| {
                            json!({
                                "matchId": m.match_id,
                                "value": expression_json(&m.value),
                                "reference": expression_json(&m.reference),
                            })
                        })
                        .collect();
                    json!({ "matches": matches })
                })
                .collect();
            json!({ "allOf": all_of })
        })
        .collect();
    json!({ "anyOf": any_of })
}

fn rule_json(rule: &Rule) -> Json {
    json!({
        "id": rule.id,
        "effect": rule.effect.as_str(),
        "description": rule.description,
        "target": target_json(rule.target.as_ref()),
        "condition": rule.condition.as_ref().map(expression_json),
        "obligations": holders_json(&rule.obligations),
        "advice": holders_json(&rule.advice),
    })
}

fn holders_json(holders: &[ExpressionHolder]) -> Json {
    holders
        .iter()
        .map(|one| {
            let assignments: Vec<Json> = one
                .assignments
                .iter()
                .map(|a| {
                    json!({
                        "attributeId": a.attribute_id,
                        "category": a.category,
                        "issuer": a.issuer,
                        "expression": expression_json(&a.expression),
                    })
                })
                .collect();
            json!({ "id": one.id, "on": one.on, "assignments": assignments })
        })
        .collect()
}

fn parameters_json(parameters: &[CombinerParameter]) -> Json {
    parameters
        .iter()
        .map(|p| json!({ "name": p.name, "value": expression_json(&p.value) }))
        .collect()
}

fn groups_json(groups: &[ReferencedParameters]) -> Json {
    groups
        .iter()
        .map(|g| {
            json!({ "ref": g.reference,
                    "parameters": parameters_json(&g.parameters) })
        })
        .collect()
}

/// One expression as the editor holds it. A hot path (once a node), so it
/// carries no span (the logging rule's exemption).
pub fn expression_json(expression: &Expression) -> Json {
    match expression {
        Expression::Value(v) => {
            let mut out = json!({ "kind": "value", "type": v.type_uri,
                                  "lexical": v.lexical });
            if let Some(namespaces) = &v.namespaces {
                out["namespaces"] = json!(namespaces);
                out["xpathCategory"] = json!(v.xpath_category);
            }
            out
        }
        Expression::Designator(d) => json!({
            "kind": "designator", "category": d.category,
            "attributeId": d.attribute_id, "dataType": d.data_type,
            "issuer": d.issuer, "mustBePresent": d.must_be_present,
        }),
        Expression::Selector(s) => json!({
            "kind": "selector", "category": s.category, "path": s.path,
            "dataType": s.data_type,
            "contextSelectorId": s.context_selector_id,
            "mustBePresent": s.must_be_present, "namespaces": s.namespaces,
        }),
        Expression::Apply(a) => json!({
            "kind": "apply", "functionId": a.function_id,
            "description": a.description,
            "args": a.args.iter().map(expression_json).collect::<Vec<_>>(),
        }),
        Expression::Function(id) => {
            json!({ "kind": "function", "functionId": id })
        }
        Expression::VariableRef(id) => {
            json!({ "kind": "variableRef", "variableId": id })
        }
    }
}

// ---------------------------------------------------------------------------
// Back: Node's objects as the engine's types.
// ---------------------------------------------------------------------------

/// The policy an edited tree is, or why it is not one. What the writer
/// would leave out (a member that is absent, null or empty) is empty here,
/// for the reader and the validator to refuse in their own words.
#[tracing::instrument(level = "debug", skip_all)]
pub fn from_json(tree: &Json) -> Result<PolicyNode, Problem> {
    node_of(tree, 0)
}

// `String(value)` of a scalar, and '' of nothing.
fn text(node: &Json, key: &str) -> String {
    optional(node, key).unwrap_or_default()
}

fn optional(node: &Json, key: &str) -> Option<String> {
    match node.get(key) {
        Some(Json::String(s)) if !s.is_empty() => Some(s.clone()),
        Some(Json::Number(n)) => Some(n.to_string()),
        Some(Json::Bool(b)) => Some(b.to_string()),
        _ => None,
    }
}

fn list<'j>(node: &'j Json, key: &str) -> &'j [Json] {
    node.get(key)
        .and_then(Json::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default()
}

fn node_of(node: &Json, depth: usize) -> Result<PolicyNode, Problem> {
    if depth > MAX_DEPTH {
        return Err(too_deep("policies"));
    }
    let reference = || (text(node, "ref"), optional(node, "version"));
    let version = || optional(node, "version").unwrap_or_else(|| "1.0".into());
    match node["kind"].as_str() {
        Some("PolicyIdReference") => {
            let (reference, version) = reference();
            Ok(PolicyNode::PolicyIdReference { reference, version })
        }
        Some("PolicySetIdReference") => {
            let (reference, version) = reference();
            Ok(PolicyNode::PolicySetIdReference { reference, version })
        }
        Some("PolicySet") => Ok(PolicyNode::PolicySet(PolicySet {
            id: text(node, "id"),
            description: text(node, "description"),
            version: version(),
            combining_alg_id: text(node, "combiningAlgId"),
            xpath_version: optional(node, "xpathVersion"),
            target: target_of(&node["target"])?,
            children: list(node, "children")
                .iter()
                .map(|child| node_of(child, depth + 1))
                .collect::<Result<_, _>>()?,
            combiner_parameters: parameters_of(list(
                node,
                "combinerParameters",
            ))?,
            policy_combiner_parameters: groups_of(list(
                node,
                "policyCombinerParameters",
            ))?,
            policy_set_combiner_parameters: groups_of(list(
                node,
                "policySetCombinerParameters",
            ))?,
            obligations: holders_of(list(node, "obligations"))?,
            advice: holders_of(list(node, "advice"))?,
            max_delegation_depth: optional(node, "maxDelegationDepth"),
        })),
        Some("Policy") => Ok(PolicyNode::Policy(Policy {
            id: text(node, "id"),
            description: text(node, "description"),
            version: version(),
            combining_alg_id: text(node, "combiningAlgId"),
            xpath_version: optional(node, "xpathVersion"),
            target: target_of(&node["target"])?,
            variables: variables_of(&node["variables"])?,
            rules: list(node, "rules")
                .iter()
                .map(rule_of)
                .collect::<Result<_, _>>()?,
            combiner_parameters: parameters_of(list(
                node,
                "combinerParameters",
            ))?,
            rule_combiner_parameters: groups_of(list(
                node,
                "ruleCombinerParameters",
            ))?,
            obligations: holders_of(list(node, "obligations"))?,
            advice: holders_of(list(node, "advice"))?,
            max_delegation_depth: optional(node, "maxDelegationDepth"),
        })),
        _ => Err("A policy set holds something that is not a policy.".into()),
    }
}

fn variables_of(
    variables: &Json,
) -> Result<IndexMap<String, Expression>, Problem> {
    let Some(held) = variables.as_object() else {
        return Ok(IndexMap::new());
    };
    js_keys(held.keys())
        .into_iter()
        .map(|id| Ok((id.clone(), expression_of(&held[id])?)))
        .collect()
}

fn target_of(target: &Json) -> Result<Option<Target>, Problem> {
    let clauses = list(target, "anyOf");
    if clauses.is_empty() {
        return Ok(None);
    }
    let all_of = |node: &Json| -> Result<AllOf, Problem> {
        let matches = list(node, "matches")
            .iter()
            .map(|m| {
                Ok(Match {
                    match_id: text(m, "matchId"),
                    value: expression_of(&m["value"])?,
                    reference: expression_of(&m["reference"])?,
                })
            })
            .collect::<Result<_, Problem>>()?;
        Ok(AllOf { matches })
    };
    let any_of = clauses
        .iter()
        .map(|clause| {
            let all_of = list(clause, "allOf")
                .iter()
                .map(all_of)
                .collect::<Result<_, Problem>>()?;
            Ok(AnyOf { all_of })
        })
        .collect::<Result<_, Problem>>()?;
    Ok(Some(Target { any_of }))
}

fn rule_of(rule: &Json) -> Result<Rule, Problem> {
    let effect = text(rule, "effect");
    let effect = Effect::parse(&effect).ok_or_else(|| {
        if effect.is_empty() {
            "<Rule> must carry an Effect.".to_string()
        } else {
            format!(
                "A <Rule> Effect must be \"Permit\" or \"Deny\"; this one is \
                 \"{effect}\"."
            )
        }
    })?;
    let condition = &rule["condition"];
    Ok(Rule {
        id: text(rule, "id"),
        effect,
        description: text(rule, "description"),
        target: target_of(&rule["target"])?,
        condition: if condition.is_null() {
            None
        } else {
            Some(expression_of(condition)?)
        },
        obligations: holders_of(list(rule, "obligations"))?,
        advice: holders_of(list(rule, "advice"))?,
    })
}

fn holders_of(holders: &[Json]) -> Result<Vec<ExpressionHolder>, Problem> {
    holders
        .iter()
        .map(|one| {
            Ok(ExpressionHolder {
                id: text(one, "id"),
                on: text(one, "on"),
                assignments: list(one, "assignments")
                    .iter()
                    .map(|a| {
                        Ok(AssignmentExpression {
                            attribute_id: text(a, "attributeId"),
                            category: optional(a, "category"),
                            issuer: optional(a, "issuer"),
                            expression: expression_of(&a["expression"])?,
                        })
                    })
                    .collect::<Result<_, Problem>>()?,
            })
        })
        .collect()
}

fn parameters_of(rows: &[Json]) -> Result<Vec<CombinerParameter>, Problem> {
    rows.iter()
        .map(|one| {
            Ok(CombinerParameter {
                name: text(one, "name"),
                value: expression_of(&one["value"])?,
            })
        })
        .collect()
}

fn groups_of(rows: &[Json]) -> Result<Vec<ReferencedParameters>, Problem> {
    rows.iter()
        .map(|one| {
            Ok(ReferencedParameters {
                reference: text(one, "ref"),
                parameters: parameters_of(list(one, "parameters"))?,
            })
        })
        .collect()
}

/// One expression of an edited tree. A hot path (once a node), so it
/// carries no span (the logging rule's exemption).
pub fn expression_of(node: &Json) -> Result<Expression, Problem> {
    expression_at(node, 0)
}

fn bindings(node: &Json) -> Option<BTreeMap<String, String>> {
    let held = node.get("namespaces")?.as_object()?;
    Some(
        held.iter()
            .filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_string())))
            .collect(),
    )
}

fn flag(node: &Json, key: &str) -> bool {
    node.get(key).and_then(Json::as_bool).unwrap_or(false)
}

fn expression_at(node: &Json, depth: usize) -> Result<Expression, Problem> {
    if depth > MAX_DEPTH {
        return Err(too_deep("function calls"));
    }
    match node["kind"].as_str() {
        Some("value") => Ok(Expression::Value(AttributeValue {
            type_uri: text(node, "type"),
            lexical: text(node, "lexical"),
            namespaces: bindings(node),
            xpath_category: optional(node, "xpathCategory"),
        })),
        Some("designator") => Ok(Expression::Designator(Designator {
            category: text(node, "category"),
            attribute_id: text(node, "attributeId"),
            data_type: text(node, "dataType"),
            issuer: optional(node, "issuer"),
            must_be_present: flag(node, "mustBePresent"),
        })),
        Some("selector") => Ok(Expression::Selector(Selector {
            category: text(node, "category"),
            path: text(node, "path"),
            data_type: text(node, "dataType"),
            context_selector_id: optional(node, "contextSelectorId"),
            must_be_present: flag(node, "mustBePresent"),
            namespaces: bindings(node).unwrap_or_default(),
        })),
        Some("apply") => Ok(Expression::Apply(Apply {
            function_id: text(node, "functionId"),
            description: text(node, "description"),
            args: list(node, "args")
                .iter()
                .map(|one| expression_at(one, depth + 1))
                .collect::<Result<_, _>>()?,
        })),
        Some("function") => Ok(Expression::Function(text(node, "functionId"))),
        Some("variableRef") => {
            Ok(Expression::VariableRef(text(node, "variableId")))
        }
        Some(other) => {
            Err(format!("Cannot write an expression of kind \"{other}\"."))
        }
        None => Err("An expression of the policy is missing.".to_string()),
    }
}
