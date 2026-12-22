// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE GNAP MODEL (`gnap/gnap_model.ts`, #1579): `models/generated/gnap.json`,
//! the very file the Node service reads, copied here by
//! `tests/tools/regenerate-model-docs.sh`.
//!
//! * [`schemas`] — every request document's JSON Schema with the shared
//!   length caps put in;
//! * [`registry`] and [`registry_values`] — the registries the walk and the
//!   keys branch on;
//! * [`hold`] and [`hold_error`] — an answer against its member set, logged
//!   and sent unchanged: the model describes the wire, it does not reshape
//!   it.

use std::sync::LazyLock;

use serde_json::{Map, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;

use crate::js;

static MODEL: LazyLock<Json> = LazyLock::new(|| {
    serde_json::from_str(include_str!("generated/gnap.json"))
        .unwrap_or(Json::Null)
});

/// `common/validation.js`'s CAP: the longest a value of each kind may be.
const CAPS: [(&str, u64); 8] = [
    ("IDENTIFIER", 256),
    ("NAME", 256),
    ("TOKEN", 4096),
    ("URI", 2048),
    ("SCOPE", 2048),
    ("DEFAULT", 4096),
    ("TEXT", 65536),
    ("LARGE", 1_048_576),
];

static SCHEMAS: LazyLock<Json> =
    LazyLock::new(|| resolve_caps(&MODEL["schemas"]));

fn resolve_caps(value: &Json) -> Json {
    match value {
        Json::Array(list) => list.iter().map(resolve_caps).collect(),
        Json::Object(map) => Json::Object(
            map.iter()
                .map(|(key, one)| {
                    let cap = one
                        .as_str()
                        .filter(|_| key == "maxLength")
                        .and_then(|text| text.strip_prefix("$cap:"));
                    let resolved = match cap {
                        // A cap nobody declared allows nothing.
                        Some(name) => {
                            let found = CAPS.iter().find(|c| c.0 == name);
                            debug_assert!(found.is_some(), "no cap {name}");
                            Json::from(found.map_or(0, |c| c.1))
                        }
                        None => resolve_caps(one),
                    };
                    (key.clone(), resolved)
                })
                .collect(),
        ),
        other => other.clone(),
    }
}

/// `GnapModel.SAFE`: no C0 control character and no DEL.
#[tracing::instrument(level = "trace")]
pub fn safe_pattern() -> &'static str {
    MODEL["safePattern"].as_str().unwrap_or("")
}

/// `GnapModel.schemas()`: every request document's schema, by name.
#[tracing::instrument(level = "trace")]
pub fn schemas() -> &'static Json {
    &SCHEMAS
}

/// `GnapModel.registry(id)`, whole: a list, or a table of names.
#[tracing::instrument(level = "trace")]
pub fn registry(id: &str) -> &'static Json {
    let found = &MODEL["registries"][id]["values"];
    debug_assert!(!found.is_null(), "the GNAP model has no registry {id}");
    found
}

/// The names in one registry, in its order.
#[tracing::instrument(level = "trace")]
pub fn registry_values(id: &str) -> Vec<&'static str> {
    match registry(id) {
        Json::Array(list) => list.iter().filter_map(Json::as_str).collect(),
        Json::Object(map) => map.keys().map(String::as_str).collect(),
        _ => Vec::new(),
    }
}

fn list(value: &'static Json) -> &'static [Json] {
    value.as_array().map_or(&[], Vec::as_slice)
}

fn member_set(id: &str) -> Option<&'static Json> {
    let found = list(&MODEL["members"])
        .iter()
        .find(|set| set["id"].as_str() == Some(id));
    debug_assert!(found.is_some(), "the GNAP model has no member set {id}");
    found
}

fn fits(value: &Json, types: &'static [Json]) -> bool {
    types.iter().filter_map(Json::as_str).any(|t| match t {
        "any" => true,
        "array" => value.is_array(),
        "object" => value.is_object(),
        "integer" => value.as_f64().is_some_and(|n| n.fract() == 0.0),
        "string" => value.is_string(),
        "number" => value.is_number(),
        "boolean" => value.is_boolean(),
        _ => false,
    })
}

fn joined(values: &'static [Json], with: &str) -> String {
    values.iter().map(js::string).collect::<Vec<_>>().join(with)
}

/// `GnapModel.undeclared(id, value, where)`: what a value carries that its
/// member set does not allow, one sentence each.
#[tracing::instrument(level = "debug", skip(value))]
pub fn undeclared(id: &str, value: &Json, at: Option<&str>) -> Vec<String> {
    let at = at.unwrap_or(id);
    let Some(set) = member_set(id) else {
        return vec![format!("the GNAP model has no member set {id}")];
    };
    let Some(map) = value.as_object() else {
        return vec![format!("{at} is not an object")];
    };
    let declared = list(&set["list"]);
    let mut problems = Vec::new();
    for key in js::keys(map) {
        let Some(member) =
            declared.iter().find(|m| m["name"].as_str() == Some(key))
        else {
            if set["members"].as_str() == Some("closed") {
                problems.push(format!("{at}.{key} is not a member of {id}"));
            }
            continue;
        };
        let one = &map[key];
        let types = list(&member["types"]);
        if !fits(one, types) {
            problems.push(format!("{at}.{key} is not {}", {
                joined(types, " or ")
            }));
            continue;
        }
        if member["values"].is_array() {
            let values = list(&member["values"]);
            if !values.contains(one) {
                problems.push(format!(
                    "{at}.{key} is not one of {}",
                    joined(values, ", ")
                ));
            }
        }
        for nested in list(&member["sets"]).iter().filter_map(Json::as_str) {
            let items: Vec<(String, &Json)> = match one {
                Json::Array(all) => all
                    .iter()
                    .enumerate()
                    .map(|(i, v)| (format!("{at}.{key}[{i}]"), v))
                    .collect(),
                other => vec![(format!("{at}.{key}"), other)],
            };
            for (path, item) in items {
                if item.is_object() {
                    problems.extend(undeclared(nested, item, Some(&path)));
                }
            }
        }
    }
    for member in declared {
        let name = member["name"].as_str().unwrap_or("");
        if js::truthy(&member["required"]) && !map.contains_key(name) {
            problems.push(format!("{at}.{name} is required in {id}"));
        }
    }
    problems
}

/// `GnapModel.hold(id, body, where)`: an answer about to be sent, held to
/// its member set. What does not fit is logged, and the answer untouched.
#[tracing::instrument(level = "debug", skip(body))]
pub fn hold(id: &str, body: &Json, endpoint: &str) -> Vec<String> {
    let problems = undeclared(id, body, None);
    if !problems.is_empty() {
        tracing::error!(
            "{}the {endpoint} answer is not its model's ({id}): {}",
            tag(codes::STS_GNAP_0910),
            problems.join("; ")
        );
    }
    problems
}

/// `GnapModel.holdError(code, where)`: whether the model does not declare a
/// GNAP error code, which is logged.
#[tracing::instrument(level = "debug")]
pub fn hold_error(error: &str, endpoint: &str) -> bool {
    let unknown = !list(&MODEL["errors"])
        .iter()
        .any(|one| one["code"].as_str() == Some(error));
    if unknown {
        tracing::error!(
            "{}the GNAP error code \"{error}\" sent by {endpoint} is not \
             declared in models/gnap/gnap.tsp.",
            tag(codes::STS_GNAP_0911)
        );
    }
    unknown
}

/// One schema by name.
#[tracing::instrument(level = "trace")]
pub fn schema(name: &str) -> Option<&'static Map<String, Json>> {
    SCHEMAS[name].as_object()
}
