// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE SHARED SIGNALS MODEL (`ssf/ssf_model.ts`, #1579):
//! `models/generated/ssf.json`, the very file the Node service reads, copied
//! here by `tests/tools/regenerate-model-docs.sh`.
//!
//! * the TABLES the catalogue, the subject grammar and the streams are
//!   built from, in the model's order;
//! * [`supplied`]: which stream configuration members each party supplies
//!   (SSF 1.0 section 8.1.1);
//! * [`undeclared`] and [`unknown_error`], the HOLDING: what a document or
//!   the error list does not allow. The caller records what it finds and
//!   sends the document unchanged, because the model describes the wire and
//!   does not reshape it.

use std::sync::LazyLock;

use serde_json::Value as Json;

static MODEL: LazyLock<Json> = LazyLock::new(|| {
    serde_json::from_str(include_str!("generated/ssf.json"))
        .unwrap_or(Json::Null)
});

/// A list of the model's, by its name.
// A hot path of every table: no span.
pub(crate) fn rows(name: &str) -> &'static [Json] {
    MODEL[name].as_array().map_or(&[], Vec::as_slice)
}

fn by(name: &str, key: &str, id: &str) -> Option<&'static Json> {
    let found = rows(name).iter().find(|row| row[key].as_str() == Some(id));
    debug_assert!(found.is_some(), "the model's {name} has no {id}");
    found
}

/// SSF's complex subject: `{ format, memberName, cite, members }`.
#[tracing::instrument(level = "debug")]
pub fn complex() -> &'static Json {
    &MODEL["complex"]
}

/// One list's values: `credential-types` or `stream-statuses`.
#[tracing::instrument(level = "debug")]
pub fn list(id: &str) -> Vec<&'static str> {
    by("lists", "id", id)
        .and_then(|row| row["values"].as_array())
        .map(|values| values.iter().filter_map(Json::as_str).collect())
        .unwrap_or_default()
}

fn members_of(id: &str) -> &'static [Json] {
    by("members", "id", id)
        .and_then(|set| set["list"].as_array())
        .map_or(&[], Vec::as_slice)
}

/// The stream configuration members one party (`transmitter` or
/// `receiver`) supplies, in the model's order.
#[tracing::instrument(level = "debug")]
pub fn supplied(party: &str) -> Vec<&'static str> {
    members_of("stream-configuration")
        .iter()
        .filter(|member| member["supplier"].as_str() == Some(party))
        .filter_map(|member| member["name"].as_str())
        .collect()
}

/// Whether a value is one of the types a member may take.
// A hot path, asked per member: no span.
pub fn fits(value: &Json, types: &[&str]) -> bool {
    types.iter().any(|kind| match *kind {
        "any" => true,
        "array" => value.is_array(),
        "object" => value.is_object(),
        "integer" => value.as_f64().is_some_and(|n| n.fract() == 0.0),
        "number" => value.is_number(),
        "string" => value.is_string(),
        "boolean" => value.is_boolean(),
        _ => false,
    })
}

/// How a document is held to the model.
#[derive(Clone, Copy, Debug, Default)]
pub struct Holding<'a> {
    /// A member the model does not name is not a problem: a partner's
    /// document, which may extend the specification.
    pub open: bool,
    /// A required member may be missing: a request carrying only what it
    /// changes.
    pub partial: bool,
    /// Every member but `stream_id` must be one this party supplies.
    pub supplier: Option<&'a str>,
}

/// What a document carries that the model does not allow, one sentence to a
/// problem.
#[tracing::instrument(level = "debug", skip(value))]
pub fn undeclared(id: &str, value: &Json, how: Holding<'_>) -> Vec<String> {
    let Some(given) = value.as_object() else {
        return vec![format!("{id} is not a JSON object")];
    };
    let list = members_of(id);
    let closed = by("members", "id", id)
        .is_some_and(|set| set["members"].as_str() == Some("closed"));
    let mut problems = Vec::new();
    for (key, held) in given {
        let Some(member) = list.iter().find(|m| m["name"] == key.as_str())
        else {
            if closed && !how.open {
                problems.push(format!("{key} is not a member of {id}"));
            }
            continue;
        };
        if let Some(party) = how.supplier {
            if key != "stream_id" && member["supplier"].as_str() != Some(party)
            {
                problems.push(format!("{key} is not {party}-supplied in {id}"));
            }
        }
        let types: Vec<&str> = member["types"]
            .as_array()
            .map(|all| all.iter().filter_map(Json::as_str).collect())
            .unwrap_or_default();
        if !fits(held, &types) {
            problems.push(format!("{id}.{key} is not {}", types.join(" or ")));
        }
    }
    for member in list {
        let name = member["name"].as_str().unwrap_or("");
        if !how.partial
            && member["required"].as_bool() == Some(true)
            && !given.contains_key(name)
        {
            problems.push(format!("{name} is required in {id}"));
        }
    }
    problems
}

/// Whether an `err` value is one the model does not declare.
#[tracing::instrument(level = "debug")]
pub fn unknown_error(code: &str) -> bool {
    !rows("errors")
        .iter()
        .any(|row| row["code"].as_str() == Some(code))
}
