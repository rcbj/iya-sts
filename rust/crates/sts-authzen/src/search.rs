// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE THREE SEARCHES (AuthZEN 1.0 section 8), as their rules
//! (`authzen/authzen_search.ts`): which candidates a search names, what a
//! page token stands for, and what a search reads as an evaluation.
//!
//! A search DECIDES NOTHING OF ITS OWN: it names candidates and asks the
//! same question about each as an evaluation would, so it can never permit
//! what an evaluation refuses. The page token holds an offset and a
//! fingerprint of the request, so nothing is stored for one, and a token is
//! good only for the request it was issued to.

use serde_json::{Map, Value};
use sts_xacml::datatypes::utf16_order;
use sts_xacml::js::{canonical_json, js_space, js_text};
use sts_xacml::policy::{
    Expression, ExpressionHolder, Match, PolicyNode, Target,
};

use crate::model::{self, Refusal};

/// What is searched for, the last segment of a search's path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Subject,
    Resource,
    Action,
}

pub const KINDS: [Kind; 3] = [Kind::Subject, Kind::Resource, Kind::Action];

impl Kind {
    /// A hot path, so it carries no span (the logging rule's exemption).
    pub const fn name(self) -> &'static str {
        match self {
            Kind::Subject => "subject",
            Kind::Resource => "resource",
            Kind::Action => "action",
        }
    }
}

pub const RESOURCE_ID: &str =
    "urn:oasis:names:tc:xacml:1.0:resource:resource-id";
pub const ACTION_ID: &str = "urn:oasis:names:tc:xacml:1.0:action:action-id";

/// What stands in the searched entity's place while the rest is read.
const PLACEHOLDER: &str = "__authzen_search__";
/// A policy nested past this is not read for its literals.
const MAX_WALK: usize = 64;

/// A search request, read.
pub struct Search {
    /// The evaluation it asks of every candidate.
    pub body: Value,
    pub token: String,
    pub limit: Option<usize>,
    /// What [`fingerprint_text`] makes of the request, for the caller to
    /// hash.
    pub fingerprint_text: String,
}

/// `read(kind, given)`.
#[tracing::instrument(level = "debug", skip(given))]
pub fn read(kind: Kind, given: &Value) -> Result<Search, Refusal> {
    model::read(&format!("search-{}", kind.name()), given)?;
    let mut body = given.as_object().cloned().unwrap_or_default();
    let page = body.shift_remove("page").unwrap_or(Value::Null);
    if kind == Kind::Action {
        body.insert(
            "action".to_string(),
            serde_json::json!({ "name": PLACEHOLDER }),
        );
    } else {
        let mut entity =
            body.get(kind.name()).cloned().unwrap_or_else(empty_object);
        entity["id"] = Value::String(PLACEHOLDER.to_string());
        body.insert(kind.name().to_string(), entity);
    }
    Ok(Search {
        body: Value::Object(body),
        token: js_text(&page["token"]),
        limit: page["limit"].as_f64().map(|n| n as usize),
        fingerprint_text: fingerprint_text(kind, given),
    })
}

fn empty_object() -> Value {
    Value::Object(Map::new())
}

fn kept(value: &Map<String, Value>, names: &[&str]) -> Value {
    value
        .iter()
        .filter(|(key, _)| names.contains(&key.as_str()))
        .map(|(key, one)| (key.clone(), one.clone()))
        .collect::<Map<String, Value>>()
        .into()
}

// `known()`: the members a search reads, so that one it ignores does not
// change what a page token was issued for.
fn known(kind: Kind, given: &Map<String, Value>) -> Map<String, Value> {
    let id = format!("search-{}", kind.name());
    let mut out = Map::new();
    for name in model::field_names("evaluation", "") {
        if model::flagged(&id, name, "ignored") {
            continue;
        }
        let Some(value) = given.get(name) else {
            continue;
        };
        let read = match value.as_object() {
            Some(members) if !model::flagged("evaluation", name, "open") => {
                kept(members, &model::field_names("evaluation", name))
            }
            _ => value.clone(),
        };
        out.insert(name.to_string(), read);
    }
    if let Some(page) = given.get("page").and_then(Value::as_object) {
        // The token is the answer's, not the question's.
        let mut names = model::field_names(&id, "page");
        names.retain(|name| *name != "token");
        out.insert("page".to_string(), kept(page, &names));
    }
    out
}

fn fingerprint_text(kind: Kind, given: &Value) -> String {
    let known = given
        .as_object()
        .map(|members| known(kind, members))
        .unwrap_or_default();
    format!("{} {}", kind.name(), canonical_json(&Value::Object(known)))
}

/// `offsetOf(token, fingerprint)`: `None` for a token this search did not
/// issue.
#[tracing::instrument(level = "debug", skip_all)]
pub fn offset_of(token: &str, fingerprint: &str) -> Option<usize> {
    if token.is_empty() {
        return Some(0);
    }
    let (offset, held) = token.split_once('.')?;
    let digits = !offset.is_empty()
        && offset.len() <= 9
        && offset.bytes().all(|b| b.is_ascii_digit());
    (digits && !fingerprint.is_empty() && held == fingerprint)
        .then(|| offset.parse().ok())
        .flatten()
}

/// `nextToken(offset, total, fingerprint)`: '' at the end.
#[tracing::instrument(level = "debug", skip_all)]
pub fn next_token(offset: usize, total: usize, fingerprint: &str) -> String {
    if offset < total {
        format!("{offset}.{fingerprint}")
    } else {
        String::new()
    }
}

/// What of an application a search reads.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SearchedApplication {
    pub identifier: String,
    pub is_resource_server: bool,
    pub delegates_to: Vec<String>,
}

/// Where a search finds its candidates.
pub trait Candidates {
    /// At most `most` people's names.
    fn people(&self, most: usize) -> Vec<String>;
    fn applications(&self) -> Vec<SearchedApplication>;
    /// The `oauthPermission` values of one application.
    fn permissions_of(&self, identifier: &str) -> Vec<String>;
    /// Every policy a request can reach: the repository's and the root.
    fn policies(&self) -> Vec<std::sync::Arc<PolicyNode>>;
}

/// The candidates decided, and whether there were more.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Named {
    pub values: Vec<String>,
    pub truncated: bool,
}

/// `candidates()`: a subject only where its type names directory people,
/// a resource by its type, an action from the policies and, for an
/// application, its defined permissions.
#[tracing::instrument(level = "debug", skip(from))]
pub fn candidates(
    kind: Kind,
    resource: (&str, &str),
    resolves: bool,
    most: usize,
    from: &dyn Candidates,
) -> Named {
    let values = match kind {
        Kind::Subject if resolves => from.people(most.saturating_add(1)),
        Kind::Subject => Vec::new(),
        Kind::Resource => resources(resource.0, from),
        Kind::Action => actions(resource, from),
    };
    let mut seen = std::collections::HashSet::new();
    let mut unique: Vec<String> = values
        .into_iter()
        .filter(|one| !one.is_empty() && seen.insert(one.clone()))
        .collect();
    let truncated = unique.len() > most;
    unique.truncate(most);
    Named {
        values: unique,
        truncated,
    }
}

fn resources(kind: &str, from: &dyn Candidates) -> Vec<String> {
    let mut out: Vec<String> = match kind {
        "application" => from
            .applications()
            .into_iter()
            .map(|one| one.identifier)
            .collect(),
        "api" => from
            .applications()
            .into_iter()
            .filter(|one| one.is_resource_server)
            .map(|one| one.identifier)
            .collect(),
        "delegation" => from
            .applications()
            .iter()
            .flat_map(|one| {
                one.delegates_to
                    .iter()
                    .map(move |to| format!("{}|{to}", one.identifier))
            })
            .collect(),
        _ => literals(from, RESOURCE_ID),
    };
    out.sort_by(|a, b| utf16_order(a, b));
    out
}

fn actions(resource: (&str, &str), from: &dyn Candidates) -> Vec<String> {
    let mut out = literals(from, ACTION_ID);
    if resource.0 == "application" || resource.0 == "api" {
        // `resource:action description`: the name is up to the first space.
        out.extend(
            from.permissions_of(resource.1)
                .iter()
                .filter_map(|one| one.split(js_space).next())
                .filter(|name| !name.is_empty())
                .map(str::to_string),
        );
    }
    out.sort_by(|a, b| utf16_order(a, b));
    out
}

fn literals(from: &dyn Candidates, attribute: &str) -> Vec<String> {
    let mut walk = Literals {
        attribute,
        found: Vec::new(),
    };
    for policy in from.policies() {
        walk.node(&policy, 0);
    }
    walk.found
}

/// `policyLiterals()`: the values a policy compares one attribute with, in a
/// `<Match>` or beside its designator in an `<Apply>`.
struct Literals<'a> {
    attribute: &'a str,
    found: Vec<String>,
}

impl Literals<'_> {
    fn is_ours(&self, one: &Expression) -> bool {
        matches!(one, Expression::Designator(d)
                 if d.attribute_id == self.attribute)
    }

    fn node(&mut self, node: &PolicyNode, depth: usize) {
        if depth > MAX_WALK {
            return;
        }
        match node {
            PolicyNode::Policy(policy) => {
                self.target(policy.target.as_ref());
                for one in policy.variables.values() {
                    self.expression(one, 0);
                }
                for rule in &policy.rules {
                    self.target(rule.target.as_ref());
                    if let Some(condition) = &rule.condition {
                        self.expression(condition, 0);
                    }
                    self.holders(&rule.obligations);
                    self.holders(&rule.advice);
                }
                self.holders(&policy.obligations);
                self.holders(&policy.advice);
            }
            PolicyNode::PolicySet(set) => {
                self.target(set.target.as_ref());
                for child in &set.children {
                    self.node(child, depth + 1);
                }
                self.holders(&set.obligations);
                self.holders(&set.advice);
            }
            PolicyNode::PolicyIdReference { .. }
            | PolicyNode::PolicySetIdReference { .. } => {}
        }
    }

    fn holders(&mut self, all: &[ExpressionHolder]) {
        for one in all.iter().flat_map(|holder| &holder.assignments) {
            self.expression(&one.expression, 0);
        }
    }

    fn target(&mut self, target: Option<&Target>) {
        let matches: Vec<&Match> = target
            .into_iter()
            .flat_map(|one| &one.any_of)
            .flat_map(|any| &any.all_of)
            .flat_map(|all| &all.matches)
            .collect();
        for one in matches {
            if self.is_ours(&one.reference) {
                if let Expression::Value(value) = &one.value {
                    self.found.push(value.lexical.clone());
                }
            }
        }
    }

    fn expression(&mut self, one: &Expression, depth: usize) {
        let Expression::Apply(apply) = one else {
            return;
        };
        if depth > MAX_WALK {
            return;
        }
        if apply.args.iter().any(|arg| self.is_ours(arg)) {
            for arg in &apply.args {
                if let Expression::Value(value) = arg {
                    self.found.push(value.lexical.clone());
                }
            }
        }
        for arg in &apply.args {
            self.expression(arg, depth + 1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::Arc;

    struct World;

    impl Candidates for World {
        fn people(&self, most: usize) -> Vec<String> {
            let all = ["alice", "bob", "carol"].iter().map(|s| s.to_string());
            all.take(most).collect()
        }
        fn applications(&self) -> Vec<SearchedApplication> {
            vec![
                SearchedApplication {
                    identifier: "z-app".into(),
                    delegates_to: vec!["an-api".into()],
                    ..Default::default()
                },
                SearchedApplication {
                    identifier: "an-api".into(),
                    is_resource_server: true,
                    ..Default::default()
                },
            ]
        }
        fn permissions_of(&self, identifier: &str) -> Vec<String> {
            assert_eq!(identifier, "an-api");
            vec!["read Read it".into(), "write".into()]
        }
        fn policies(&self) -> Vec<Arc<PolicyNode>> {
            Vec::new()
        }
    }

    #[test]
    fn a_token_is_good_for_the_request_it_was_issued_to() {
        let print = "0123456789abcdef";
        assert_eq!(offset_of("", print), Some(0));
        assert_eq!(offset_of(&next_token(50, 60, print), print), Some(50));
        assert_eq!(next_token(60, 60, print), "");
        for bad in ["50", ".x", "50.0123", "-1.0123456789abcdef", "x"] {
            assert_eq!(offset_of(bad, print), None, "{bad}");
        }
        // A digest that could not be made is nobody's.
        assert_eq!(offset_of("5.", ""), None);
    }

    #[test]
    fn a_member_nobody_reads_does_not_change_the_fingerprint() {
        let one = json!({ "subject": { "type": "user" },
            "action": { "name": "read" },
            "resource": { "type": "api", "id": "a" },
            "page": { "limit": 2 } });
        let mut two = one.clone();
        two["extra"] = json!(1);
        two["page"]["token"] = json!("2.0123456789abcdef");
        let print =
            |v: &Value| read(Kind::Subject, v).unwrap().fingerprint_text;
        let was = print(&one);
        assert_eq!(was, print(&two));
        two["page"]["limit"] = json!(3);
        assert_ne!(was, print(&two));
    }

    #[test]
    fn candidates_by_kind() {
        let of = |kind, resource, resolves, most| {
            candidates(kind, resource, resolves, most, &World)
        };
        let people = of(Kind::Subject, ("api", "a"), true, 2);
        assert_eq!(people.values, ["alice", "bob"]);
        assert!(people.truncated);
        assert!(of(Kind::Subject, ("api", "a"), false, 2).values.is_empty());
        let names = |kind| of(Kind::Resource, (kind, ""), false, 9).values;
        assert_eq!(names("application"), ["an-api", "z-app"]);
        assert_eq!(names("api"), ["an-api"]);
        assert_eq!(names("delegation"), ["z-app|an-api"]);
        assert_eq!(
            of(Kind::Action, ("api", "an-api"), false, 9).values,
            ["read", "write"]
        );
    }
}
