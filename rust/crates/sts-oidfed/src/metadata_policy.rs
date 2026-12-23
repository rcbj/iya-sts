// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `oidfed/metadata_policy.ts`: OpenID Federation 1.1 section 6 — the seven
//! standard operators, a policy validated, merged and applied down a chain,
//! and the three constraints. Pure: it fetches, signs and reads nothing.
//!
//! Equality of two values is equality of their canonical text, whatever the
//! order of their members, and a set is compared through a hash set, so an
//! authority's list costs what its length says.

use std::collections::HashSet;

use serde_json::Value as Json;
use sts_core::errors::{codes, ErrorCode};
use sts_credentials::js::{self, Object};
use url::Url;

use crate::refused::Refused;
use crate::text::{canonical, said, stringify};

/// The standard operators, in their order of application.
pub const OPERATORS: [&str; 7] = [
    "value",
    "add",
    "default",
    "one_of",
    "subset_of",
    "superset_of",
    "essential",
];

const FORBIDDEN_PAIRS: [(&str, &str); 3] = [
    ("one_of", "add"),
    ("one_of", "subset_of"),
    ("one_of", "superset_of"),
];

/// What a resolved chain says of its subject.
#[derive(Clone, Debug, PartialEq)]
pub struct Resolved {
    pub metadata: Object,
    pub policy: Object,
}

// Asked per value of a list; no span.
fn same(a: &Json, b: &Json) -> bool {
    canonical(a) == canonical(b)
}

fn keys_of(list: &[Json]) -> HashSet<String> {
    list.iter().map(canonical).collect()
}

fn subset_of(small: &[Json], big: &[Json]) -> bool {
    let keys = keys_of(big);
    small.iter().all(|one| keys.contains(&canonical(one)))
}

/// The union of two lists as a set, in the first one's order.
fn union(a: &[Json], b: &[Json]) -> Vec<Json> {
    let mut seen = HashSet::new();
    a.iter()
        .chain(b)
        .filter(|one| seen.insert(canonical(one)))
        .cloned()
        .collect()
}

/// The intersection of two lists as a set, in the first one's order.
fn intersection(a: &[Json], b: &[Json]) -> Vec<Json> {
    let keys = keys_of(b);
    union(a, &[])
        .into_iter()
        .filter(|one| keys.contains(&canonical(one)))
        .collect()
}

fn list_of<'a>(ops: &'a Object, name: &str) -> &'a [Json] {
    ops.get(name)
        .and_then(Json::as_array)
        .map_or(&[], Vec::as_slice)
}

/// One operator's configured value, held to its type (6.1.3): the problem,
/// or ''.
#[tracing::instrument(level = "trace", skip_all)]
pub fn operator_value_problem(op: &str, value: &Json) -> &'static str {
    match op {
        "default" if value.is_null() => "may not be null (6.1.3.1.3)",
        "essential" if !value.is_boolean() => "must be a boolean",
        "add" | "one_of" | "subset_of" | "superset_of" => match value {
            Json::Array(list)
                if list.iter().any(|one| one.is_null() || one.is_array()) =>
            {
                "may hold strings, numbers and objects only"
            }
            Json::Array(_) => "",
            _ => "must be an array",
        },
        _ => "",
    }
}

/// The combination rules of one parameter's policy (6.1.3.1), for a single
/// statement's and for a merged one alike: the problem, or ''.
#[tracing::instrument(level = "trace", skip_all)]
pub fn combination_problem(ops: &Object) -> String {
    let has = |name: &str| ops.contains_key(name);
    for (one, other) in FORBIDDEN_PAIRS {
        if has(one) && has(other) {
            return format!("{one} may not be combined with {other}");
        }
    }
    let list = |name: &str| list_of(ops, name);
    let mut problem = "";
    match ops.get("value") {
        None => {}
        Some(Json::Null) => {
            if has("add") {
                problem = "value null may not be combined with add";
            } else if has("default") {
                problem =
                    "value null may not be combined with default (6.1.3.1.1)";
            } else if ops.get("essential") == Some(&Json::Bool(true)) {
                problem = "value null may not be combined with essential true";
            }
        }
        Some(value) => {
            let values = value.as_array();
            if has("add") && !values.is_some_and(|v| subset_of(list("add"), v))
            {
                problem = "the values of add must be a subset of value";
            }
            if problem.is_empty()
                && has("one_of")
                && !list("one_of").iter().any(|one| same(one, value))
            {
                problem = "value must be among the one_of values";
            }
            if problem.is_empty()
                && has("subset_of")
                && !values.is_some_and(|v| subset_of(v, list("subset_of")))
            {
                problem = "the values of value must be a subset of subset_of";
            }
            if problem.is_empty()
                && has("superset_of")
                && !values.is_some_and(|v| subset_of(list("superset_of"), v))
            {
                problem =
                    "the values of value must be a superset of superset_of";
            }
        }
    }
    if problem.is_empty()
        && has("add")
        && has("subset_of")
        && !subset_of(list("add"), list("subset_of"))
    {
        problem = "the values of add must be a subset of subset_of";
    }
    if problem.is_empty()
        && has("subset_of")
        && has("superset_of")
        && !subset_of(list("superset_of"), list("subset_of"))
    {
        problem = "subset_of must be a superset of superset_of";
    }
    problem.to_string()
}

/// One statement's `metadata_policy` (6.1.2, 6.1.4.1). An operator this
/// service does not understand is dropped where nobody made it critical,
/// and is a policy error where somebody did.
#[tracing::instrument(level = "debug", skip_all)]
pub fn validate(policy: &Json, critical: &[String]) -> Result<Object, Refused> {
    let structure = |why: String| Refused::new(codes::STS_OIDFED_0001, why);
    let Json::Object(policy) = policy else {
        return Err(structure(
            "metadata_policy is not a JSON object.".to_string(),
        ));
    };
    let mut out = Object::new();
    for (kind, params) in policy {
        let Json::Object(params) = params else {
            return Err(structure(format!(
                "metadata_policy.{kind} is not a JSON object."
            )));
        };
        let mut kept_params = Object::new();
        for (name, ops) in params {
            let at = format!("metadata_policy.{kind}.{name}");
            let Json::Object(ops) = ops else {
                return Err(structure(format!("{at} is not a JSON object.")));
            };
            let mut kept = Object::new();
            for (op, value) in ops {
                if !OPERATORS.contains(&op.as_str()) {
                    if critical.contains(op) {
                        return Err(Refused::new(
                            codes::STS_OIDFED_0004,
                            format!(
                                "{at} uses the operator \"{op}\", which the \
                                 chain declares critical \
                                 (metadata_policy_crit) and this service \
                                 does not understand (6.1.3.2)."
                            ),
                        ));
                    }
                    continue;
                }
                let problem = operator_value_problem(op, value);
                if !problem.is_empty() {
                    return Err(structure(format!("{at}.{op} {problem}.")));
                }
                kept.insert(op.clone(), value.clone());
            }
            let problem = combination_problem(&kept);
            if !problem.is_empty() {
                return Err(Refused::new(
                    codes::STS_OIDFED_0002,
                    format!("{at}: {problem} (6.1.3.1)."),
                ));
            }
            kept_params.insert(name.clone(), Json::Object(kept));
        }
        out.insert(kind.clone(), Json::Object(kept_params));
    }
    Ok(out)
}

/// One operator's two values, by its own rule; the error is why not.
#[tracing::instrument(level = "trace", skip_all)]
pub fn merge_operator(op: &str, a: &Json, b: &Json) -> Result<Json, String> {
    let empty = Vec::new();
    let (la, lb) = (
        a.as_array().unwrap_or(&empty),
        b.as_array().unwrap_or(&empty),
    );
    match op {
        "value" | "default" if same(a, b) => Ok(a.clone()),
        "value" | "default" => Err(format!(
            "two superiors set different values, and {op} merges only when \
             they are equal"
        )),
        "add" | "superset_of" => Ok(Json::Array(union(la, lb))),
        "subset_of" => Ok(Json::Array(intersection(la, lb))),
        "one_of" => {
            let both = intersection(la, lb);
            if both.is_empty() {
                return Err("the one_of values of two superiors do not \
                            intersect"
                    .to_string());
            }
            Ok(Json::Array(both))
        }
        _ => Ok(Json::Bool(a == &Json::Bool(true) || b == &Json::Bool(true))),
    }
}

/// A subordinate's validated policy merged into the current one (6.1.4.1),
/// the merged combinations checked again.
#[tracing::instrument(level = "debug", skip_all)]
pub fn merge(mut current: Object, next: &Object) -> Result<Object, Refused> {
    for (kind, params) in next {
        let Some(held_params) =
            current.get_mut(kind).and_then(Json::as_object_mut)
        else {
            current.insert(kind.clone(), params.clone());
            continue;
        };
        let nothing = Object::new();
        for (name, sub) in params.as_object().unwrap_or(&nothing) {
            let Some(held) =
                held_params.get_mut(name).and_then(Json::as_object_mut)
            else {
                held_params.insert(name.clone(), sub.clone());
                continue;
            };
            for (op, value) in sub.as_object().unwrap_or(&nothing) {
                let merged = match held.get(op) {
                    None => value.clone(),
                    Some(mine) => {
                        merge_operator(op, mine, value).map_err(|why| {
                            Refused::new(
                                codes::STS_OIDFED_0003,
                                format!(
                                    "metadata_policy.{kind}.{name}.{op}: \
                                     {why} (6.1.3.1)."
                                ),
                            )
                        })?
                    }
                };
                held.insert(op.clone(), merged);
            }
            let problem = combination_problem(held);
            if !problem.is_empty() {
                return Err(Refused::new(
                    codes::STS_OIDFED_0002,
                    format!(
                        "metadata_policy.{kind}.{name}, merged down the \
                         chain: {problem} (6.1.4.1)."
                    ),
                ));
            }
        }
    }
    Ok(current)
}

/// A chain's policy (6.1.4.1): the critical operators of every statement,
/// then each policy validated and merged, the most superior first.
#[tracing::instrument(level = "debug", skip_all)]
pub fn resolve(statements: &[&Json]) -> Result<Object, Refused> {
    let mut critical: Vec<String> = Vec::new();
    for one in statements {
        for name in list_in(one, "metadata_policy_crit") {
            critical.push(js::string(name));
        }
    }
    let mut policy = Object::new();
    for one in statements {
        if let Some(raw) = one.get("metadata_policy") {
            policy = merge(policy, &validate(raw, &critical)?)?;
        }
    }
    Ok(policy)
}

fn list_in<'a>(value: &'a Json, name: &str) -> &'a [Json] {
    value
        .get(name)
        .and_then(Json::as_array)
        .map_or(&[], Vec::as_slice)
}

/// A parameter as the operators see it: `scope` is a list, spelled as a
/// string of words.
struct Parameter<'a> {
    out: &'a mut Object,
    name: &'a str,
}

impl Parameter<'_> {
    fn present(&self) -> bool {
        self.out.contains_key(self.name)
    }

    fn read(&self) -> Json {
        match self.out.get(self.name) {
            Some(Json::String(words)) if self.name == "scope" => words
                .split(' ')
                .filter(|word| !word.is_empty())
                .map(Json::from)
                .collect(),
            Some(value) => value.clone(),
            None => Json::Null,
        }
    }

    fn write(&mut self, value: &Json) {
        let value = match value {
            Json::Array(list) if self.name == "scope" => {
                let words: Vec<String> = list
                    .iter()
                    .map(|one| js::string_or_empty(Some(one)))
                    .collect();
                Json::from(words.join(" "))
            }
            other => other.clone(),
        };
        self.out.insert(self.name.to_string(), value);
    }

    /// One operator applied; the error is its code and why.
    fn apply(
        &mut self,
        op: &str,
        value: &Json,
    ) -> Result<(), (ErrorCode, String)> {
        let refused = |why: String| Err((codes::STS_OIDFED_0005, why));
        let asked = value.as_array().map_or(&[][..], Vec::as_slice);
        match op {
            "value" if value.is_null() => {
                self.out.shift_remove(self.name);
            }
            "value" => self.write(value),
            "add" | "default" if !self.present() => self.write(value),
            "add" => {
                match self.read() {
                    Json::Array(held) => {
                        self.write(&Json::Array(union(&held, asked)));
                    }
                    _ => return refused(
                        "add acts on an array, and the parameter is not one"
                            .to_string(),
                    ),
                }
            }
            "one_of" if self.present() => {
                let held = self.read();
                if held.is_array() || !asked.iter().any(|one| same(one, &held))
                {
                    return refused(format!(
                        "the value is not one of {}",
                        stringify(value)
                    ));
                }
            }
            "subset_of" if self.present() => match self.read() {
                Json::Array(held) => {
                    self.write(&Json::Array(intersection(&held, asked)));
                }
                _ => {
                    return refused(
                        "subset_of acts on an array, and the parameter is \
                         not one"
                            .to_string(),
                    )
                }
            },
            "superset_of" if self.present() => {
                let held = self.read();
                if !held.as_array().is_some_and(|h| subset_of(asked, h)) {
                    return refused(format!(
                        "the values must include {}",
                        stringify(value)
                    ));
                }
            }
            "essential" if value == &Json::Bool(true) && !self.present() => {
                return Err((codes::STS_OIDFED_0006, String::new()));
            }
            _ => {}
        }
        Ok(())
    }
}

/// A resolved policy applied to one entity type's metadata (6.1.4.2), each
/// parameter's operators in their order.
#[tracing::instrument(level = "debug", skip_all)]
pub fn apply_to_type(
    kind: &str,
    metadata: &Object,
    policy: &Object,
) -> Result<Object, Refused> {
    let mut out = metadata.clone();
    for (name, ops) in policy {
        let mut one = Parameter {
            out: &mut out,
            name,
        };
        for op in OPERATORS {
            let Some(value) = ops.get(op) else {
                continue;
            };
            one.apply(op, value).map_err(|(code, why)| {
                let why = if code == codes::STS_OIDFED_0006 {
                    format!(
                        "{kind}.{name} is essential and absent (6.1.3.1.7)."
                    )
                } else {
                    format!("{kind}.{name}: {why} (6.1.4.2).")
                };
                Refused::new(code, why)
            })?;
        }
        if out.get(name).is_some_and(Json::is_null) {
            return Err(Refused::new(
                codes::STS_OIDFED_0005,
                format!(
                    "{kind}.{name}: the result is null, which metadata may \
                     not hold (6.1.4.2)."
                ),
            ));
        }
    }
    Ok(out)
}

/// A resolved policy applied to every entity type the metadata holds and
/// the policy names. A type the metadata lacks is not created.
#[tracing::instrument(level = "debug", skip_all)]
pub fn apply(metadata: &Object, policy: &Object) -> Result<Object, Refused> {
    let mut out = metadata.clone();
    let nothing = Object::new();
    for (kind, held) in &mut out {
        let Some(asked) = policy.get(kind).and_then(Json::as_object) else {
            continue;
        };
        let applied =
            apply_to_type(kind, held.as_object().unwrap_or(&nothing), asked)?;
        *held = Json::Object(applied);
    }
    Ok(out)
}

/// The Immediate Superior's `metadata` (3.1.1) laid over the subject's, for
/// the entity types the subject declares only.
#[tracing::instrument(level = "debug", skip_all)]
pub fn overlay(metadata: &Object, superior: &Object) -> Object {
    let mut out = metadata.clone();
    for (kind, theirs) in superior {
        let mine = out.get_mut(kind).and_then(Json::as_object_mut);
        if let (Some(mine), Some(theirs)) = (mine, theirs.as_object()) {
            for (name, value) in theirs {
                mine.insert(name.clone(), value.clone());
            }
        }
    }
    out
}

/// The host of an Entity Identifier, lower-cased; '' when it has none.
#[tracing::instrument(level = "trace", skip_all)]
pub fn host_of(entity_id: &str) -> String {
    let Ok(url) = Url::parse(entity_id) else {
        return String::new();
    };
    let host = url.host_str().unwrap_or("").to_lowercase();
    let host = host.strip_prefix('[').unwrap_or(&host);
    host.strip_suffix(']').unwrap_or(host).to_string()
}

/// A host against a naming constraint, by RFC 5280 section 4.2.1.10's rule:
/// a leading period matches any host below it, anything else that host.
#[tracing::instrument(level = "trace", skip_all)]
pub fn host_matches(host: &str, constraint: &str) -> bool {
    let (host, constraint) = (host.to_lowercase(), constraint.to_lowercase());
    if constraint.starts_with('.') {
        host.len() > constraint.len() && host.ends_with(&constraint)
    } else {
        host == constraint
    }
}

/// Whether a constraints object is well formed; a member this service does
/// not understand is ignored (6.2). The problem, or ''.
#[tracing::instrument(level = "debug", skip_all)]
pub fn constraints_problem(constraints: &Json) -> String {
    let Json::Object(held) = constraints else {
        return "constraints is not a JSON object".to_string();
    };
    if let Some(max) = held.get("max_path_length") {
        let whole = max.as_f64().is_some_and(|n| n >= 0.0 && n == n.trunc());
        if !whole {
            return "max_path_length must be an integer of zero or more"
                .to_string();
        }
    }
    match held.get("naming_constraints") {
        None => {}
        Some(Json::Object(naming)) => {
            for name in ["permitted", "excluded"] {
                let bad = naming.get(name).is_some_and(|value| {
                    !value.as_array().is_some_and(|list| {
                        list.iter().all(|one| {
                            one.as_str().is_some_and(|s| !s.is_empty())
                        })
                    })
                });
                if bad {
                    return format!(
                        "naming_constraints.{name} must be an array of names"
                    );
                }
            }
        }
        Some(_) => {
            return "naming_constraints is not a JSON object".to_string()
        }
    }
    match held.get("allowed_entity_types") {
        None => String::new(),
        Some(Json::Array(list)) if list.iter().all(Json::is_string) => {
            if list.iter().any(|one| one == "federation_entity") {
                "allowed_entity_types may not name federation_entity, which \
                 is always allowed (6.2.3)"
                    .to_string()
            } else {
                String::new()
            }
        }
        Some(_) => "allowed_entity_types must be an array of entity type \
                    identifiers"
            .to_string(),
    }
}

/// Whether a claim set is a Subordinate Statement.
fn is_subordinate(claims: &Json) -> bool {
    claims.get("iss") != claims.get("sub")
}

/// A chain's `max_path_length` and naming constraints (6.2). The claim sets
/// are in chain order: the subject's Entity Configuration, the Subordinate
/// Statements upwards, and the Trust Anchor's Entity Configuration where it
/// is there.
#[tracing::instrument(level = "debug", skip_all)]
pub fn check_constraints(chain: &[Json]) -> Result<(), Refused> {
    let hosts: Vec<(String, String)> = chain
        .iter()
        .map(|one| {
            let sub = js::string_or(one.get("sub"), "");
            let host = host_of(&sub);
            (sub, host)
        })
        .collect();
    for (j, statement) in chain.iter().enumerate().skip(1) {
        let Some(held) = statement.get("constraints") else {
            continue;
        };
        if !is_subordinate(statement) {
            continue;
        }
        let issuer = said(statement.get("iss"));
        let problem = constraints_problem(held);
        if !problem.is_empty() {
            return Err(Refused::new(
                codes::STS_OIDFED_0009,
                format!(
                    "the statement {issuer} made about {}: {problem} (6.2).",
                    said(statement.get("sub"))
                ),
            ));
        }
        let below = j - 1;
        if let Some(max) = held.get("max_path_length") {
            if below as f64 > max.as_f64().unwrap_or(0.0) {
                return Err(Refused::new(
                    codes::STS_OIDFED_0007,
                    format!(
                        "{issuer} allows {} Intermediate(s) below it and this \
                         chain has {below} (6.2.1).",
                        js::string(max)
                    ),
                ));
            }
        }
        let Some(naming) = held.get("naming_constraints") else {
            continue;
        };
        let any = |name: &str, host: &str| {
            list_in(naming, name)
                .iter()
                .filter_map(Json::as_str)
                .any(|one| host_matches(host, one))
        };
        for (subject, host) in &hosts[..=j] {
            let excluded = any("excluded", host);
            let permitted =
                naming.get("permitted").is_none() || any("permitted", host);
            if host.is_empty() || excluded || !permitted {
                return Err(Refused::new(
                    codes::STS_OIDFED_0008,
                    format!(
                        "{subject} is {} the naming constraints {issuer} set \
                         (6.2.2).",
                        if excluded { "excluded by" } else { "outside" }
                    ),
                ));
            }
        }
    }
    Ok(())
}

/// The metadata without the entity types the chain's
/// `allowed_entity_types` do not allow (6.2.3); `federation_entity` always
/// survives.
#[tracing::instrument(level = "debug", skip_all)]
pub fn strip_entity_types(mut metadata: Object, chain: &[Json]) -> Object {
    for statement in chain.iter().skip(1).filter(|one| is_subordinate(one)) {
        let allowed = statement
            .get("constraints")
            .and_then(|held| held.get("allowed_entity_types"))
            .and_then(Json::as_array);
        if let Some(allowed) = allowed {
            let allowed: HashSet<&str> =
                allowed.iter().filter_map(Json::as_str).collect();
            metadata.retain(|kind, _| {
                kind == "federation_entity" || allowed.contains(kind.as_str())
            });
        }
    }
    metadata
}

/// The subject's metadata through a verified chain, in the order the
/// specification fixes: the superior's `metadata`, the entity types, then
/// the resolved policy.
#[tracing::instrument(level = "debug", skip_all)]
pub fn resolved_metadata(chain: &[Json]) -> Result<Resolved, Refused> {
    let mut subordinates: Vec<&Json> = chain
        .iter()
        .skip(1)
        .filter(|one| is_subordinate(one))
        .collect();
    let mut metadata = chain
        .first()
        .and_then(|one| one.get("metadata"))
        .and_then(Json::as_object)
        .cloned()
        .unwrap_or_default();
    let superior = subordinates
        .first()
        .and_then(|one| one.get("metadata"))
        .and_then(Json::as_object);
    if let Some(superior) = superior {
        metadata = overlay(&metadata, superior);
    }
    metadata = strip_entity_types(metadata, chain);
    subordinates.reverse();
    let policy = resolve(&subordinates)?;
    Ok(Resolved {
        metadata: apply(&metadata, &policy)?,
        policy,
    })
}
