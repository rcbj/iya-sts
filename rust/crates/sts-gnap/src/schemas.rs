// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE SHAPE OF EVERY DOCUMENT A GNAP CLIENT OR RESOURCE SERVER SENDS
//! (`gnap/gnap_schemas.ts` over ajv), checked before a rule reads a member.
//!
//! The keywords the model renders are read here in ajv's order and stopping
//! where ajv stops, because the sentence a client developer is told names
//! ONE member, and which one is chosen among the errors ajv reported. A
//! schema keyword this module does not read is refused, never skipped.

use std::collections::HashMap;
use std::sync::{LazyLock, PoisonError, RwLock};

use regex::Regex;
use serde_json::{Map, Value as Json};

use crate::{js, model};

/// ajv-formats' `uri`, in its full mode.
static URI: LazyLock<Option<Regex>> = LazyLock::new(|| {
    let h16 = "[0-9a-f]{1,4}";
    let octet = r"(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)";
    let v4 = format!(r"(?:{octet}\.){{3}}{octet}");
    let pct = "%[0-9a-f]{2}";
    let reg = r"[a-z0-9\-._~!$\&'()*+,;=]";
    let pchar = format!(r"(?:[a-z0-9\-._~!$\&'()*+,;=:@]|{pct})");
    let extra = format!(r"(?:[a-z0-9\-._~!$\&'()*+,;=:@/?]|{pct})*");
    let v6 = format!(
        "(?:(?:(?:{h16}:){{6}}|::(?:{h16}:){{5}}\
         |(?:{h16})?::(?:{h16}:){{4}}\
         |(?:(?:{h16}:){{0,1}}{h16})?::(?:{h16}:){{3}}\
         |(?:(?:{h16}:){{0,2}}{h16})?::(?:{h16}:){{2}}\
         |(?:(?:{h16}:){{0,3}}{h16})?::{h16}:\
         |(?:(?:{h16}:){{0,4}}{h16})?::)(?:{h16}:{h16}|{v4})\
         |(?:(?:{h16}:){{0,5}}{h16})?::{h16}\
         |(?:(?:{h16}:){{0,6}}{h16})?::)"
    );
    let host = format!(
        r"(?:\[(?:{v6}|[Vv][0-9a-f]+\.[a-z0-9\-._~!$\&'()*+,;=:]+)\]|{v4}|(?:{reg}|{pct})*)"
    );
    Regex::new(&format!(
        r"(?i-u)^(?:[a-z][a-z0-9+\-.]*:)(?:/?/(?:(?:[a-z0-9\-._~!$\&'()*+,;=:]|{pct})*@)?{host}(?::[0-9]*)?(?:/{pchar}*)*|/(?:{pchar}+(?:/{pchar}*)*)?|{pchar}+(?:/{pchar}*)*)(?:\?{extra})?(?:#{extra})?$"
    ))
    .map_err(|e| tracing::error!("the URI format does not compile: {e}"))
    .ok()
});

static PATTERNS: LazyLock<RwLock<HashMap<String, Option<Regex>>>> =
    LazyLock::new(|| RwLock::new(HashMap::new()));

/// Whether text matches a JavaScript pattern of the model. A pattern that
/// does not compile matches nothing.
// A hot path, called for every string of a document: no span.
fn matches(pattern: &str, text: &str) -> bool {
    if let Some(found) = PATTERNS
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .get(pattern)
    {
        return found.as_ref().is_some_and(|r| r.is_match(text));
    }
    // JavaScript's `\s`, which every pattern here uses inside a class.
    let spaces = "\\t\\n\\x0b\\x0c\\r \\x{a0}\\x{1680}\\x{2000}-\\x{200a}\
                  \\x{2028}\\x{2029}\\x{202f}\\x{205f}\\x{3000}\\x{feff}";
    let made = Regex::new(&pattern.replace("\\s", spaces))
        .map_err(|e| tracing::error!("the pattern {pattern}: {e}"))
        .ok();
    let answer = made.as_ref().is_some_and(|r| r.is_match(text));
    PATTERNS
        .write()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(pattern.to_string(), made);
    answer
}

struct Problem {
    path: String,
    message: String,
    /// The pattern a string did not match.
    pattern: Option<String>,
}

struct Walk {
    defs: &'static Map<String, Json>,
    problems: Vec<Problem>,
}

static NONE: LazyLock<Map<String, Json>> = LazyLock::new(Map::new);

const KNOWN: [&str; 15] = [
    "$schema",
    "$id",
    "$defs",
    "$ref",
    "type",
    "maxLength",
    "pattern",
    "format",
    "maxItems",
    "maxProperties",
    "anyOf",
    "propertyNames",
    "additionalProperties",
    "properties",
    "items",
];

fn is_type(value: &Json, name: &str) -> bool {
    match name {
        "object" => value.is_object(),
        "array" => value.is_array(),
        "string" => value.is_string(),
        "boolean" => value.is_boolean(),
        "number" => value.is_number(),
        "integer" => value.as_f64().is_some_and(|n| n.fract() == 0.0),
        "null" => value.is_null(),
        _ => false,
    }
}

impl Walk {
    fn fail(&mut self, path: &str, message: String) -> bool {
        self.problems.push(Problem {
            path: path.to_string(),
            message,
            pattern: None,
        });
        false
    }

    /// Whether `value` meets `schema`; its problems are kept either way, as
    /// ajv keeps those of the branches it tried.
    // Recurses through every node of a document: no span.
    fn check(&mut self, schema: &'static Json, value: &Json, at: &str) -> bool {
        let Some(s) = schema.as_object() else {
            return true;
        };
        if let Some(unread) = s.keys().find(|k| !KNOWN.contains(&k.as_str())) {
            tracing::error!("the GNAP model uses the keyword {unread}");
            return self.fail(at, format!("cannot be checked ({unread})"));
        }
        if let Some(name) = s.get("$ref").and_then(Json::as_str) {
            let defs = self.defs;
            return match name
                .strip_prefix("#/$defs/")
                .and_then(|name| defs.get(name))
            {
                Some(found) => self.check(found, value, at),
                None => self.fail(at, format!("cannot be checked ({name})")),
            };
        }
        if let Some(name) = s.get("type").and_then(Json::as_str) {
            if !is_type(value, name) {
                return self.fail(at, format!("must be {name}"));
            }
        }
        if let Some(text) = value.as_str() {
            if !self.string(s, text, at) {
                return false;
            }
        }
        if let Some(branches) = s.get("anyOf").and_then(Json::as_array) {
            let before = self.problems.len();
            if !branches.iter().any(|b| self.check(b, value, at)) {
                return self
                    .fail(at, "must match a schema in anyOf".to_string());
            }
            self.problems.truncate(before);
        }
        match value {
            Json::Array(items) => self.array(s, items, at),
            Json::Object(map) => self.object(s, map, at),
            _ => true,
        }
    }

    fn string(
        &mut self,
        s: &'static Map<String, Json>,
        text: &str,
        at: &str,
    ) -> bool {
        if let Some(max) = s.get("maxLength").and_then(Json::as_u64) {
            if text.chars().count() as u64 > max {
                return self.fail(
                    at,
                    format!("must NOT have more than {max} characters"),
                );
            }
        }
        if let Some(pattern) = s.get("pattern").and_then(Json::as_str) {
            if !matches(pattern, text) {
                self.problems.push(Problem {
                    path: at.to_string(),
                    message: format!("must match pattern \"{pattern}\""),
                    pattern: Some(pattern.to_string()),
                });
                return false;
            }
        }
        if let Some(format) = s.get("format").and_then(Json::as_str) {
            let holds = format == "uri"
                && URI.as_ref().is_some_and(|r| r.is_match(text));
            if !holds {
                return self
                    .fail(at, format!("must match format \"{format}\""));
            }
        }
        true
    }

    fn array(
        &mut self,
        s: &'static Map<String, Json>,
        items: &[Json],
        at: &str,
    ) -> bool {
        if let Some(max) = s.get("maxItems").and_then(Json::as_u64) {
            if items.len() as u64 > max {
                return self
                    .fail(at, format!("must NOT have more than {max} items"));
            }
        }
        let Some(each) = s.get("items") else {
            return true;
        };
        items
            .iter()
            .enumerate()
            .all(|(i, one)| self.check(each, one, &format!("{at}/{i}")))
    }

    fn object(
        &mut self,
        s: &'static Map<String, Json>,
        map: &Map<String, Json>,
        at: &str,
    ) -> bool {
        if let Some(max) = s.get("maxProperties").and_then(Json::as_u64) {
            if map.len() as u64 > max {
                return self.fail(
                    at,
                    format!("must NOT have more than {max} properties"),
                );
            }
        }
        let named = s
            .get("properties")
            .and_then(Json::as_object)
            .unwrap_or(&NONE);
        if let Some(names) = s.get("propertyNames") {
            for name in js::keys(map) {
                if !self.check(names, &Json::from(name), at) {
                    return false;
                }
            }
        }
        let step = |name: &str| {
            format!("{at}/{}", name.replace('~', "~0").replace('/', "~1"))
        };
        for name in js::keys(map) {
            if named.contains_key(name) {
                continue;
            }
            match s.get("additionalProperties") {
                None | Some(Json::Bool(true)) => break,
                Some(Json::Bool(false)) => {
                    return self.fail(
                        at,
                        "must NOT have additional properties".to_string(),
                    )
                }
                Some(each) => {
                    if !self.check(each, &map[name], &step(name)) {
                        return false;
                    }
                }
            }
        }
        named.iter().all(|(name, schema)| {
            map.get(name)
                .is_none_or(|one| self.check(schema, one, &step(name)))
        })
    }
}

/// `schemas.validate(name, document)`: the sentence about the most useful
/// error, naming the member by its JSON Pointer.
#[tracing::instrument(level = "debug", skip(document))]
pub fn validate(name: &str, document: &Json) -> Result<(), String> {
    let Some(schema) = model::schema(name) else {
        return Err(format!("there is no schema called {name}"));
    };
    let mut walk = Walk {
        defs: schema
            .get("$defs")
            .and_then(Json::as_object)
            .unwrap_or(&NONE),
        problems: Vec::new(),
    };
    if walk.check(&model::schemas()[name], document, "") {
        return Ok(());
    }
    // A control character is named whenever one was found; otherwise the
    // first error at the deepest path.
    let control = walk
        .problems
        .iter()
        .find(|p| p.pattern.as_deref() == Some(model::safe_pattern()));
    let deepest = walk.problems.iter().fold(None, |best, p| match best {
        Some(b) if js::len(&p.path) <= js::len(&(b as &Problem).path) => best,
        _ => Some(p),
    });
    let shown = |path: &str| {
        if path.is_empty() {
            "(the document)".to_string()
        } else {
            path.to_string()
        }
    };
    let detail = match (control, deepest) {
        (Some(p), _) => format!(
            "{} contains a control character, which no member of a GNAP \
             document may carry",
            shown(&p.path)
        ),
        (None, Some(p)) => format!("{} {}", shown(&p.path), p.message),
        (None, None) => "(the document) is not valid".to_string(),
    };
    let id = schema.get("$id").and_then(Json::as_str).unwrap_or("");
    Err(format!("{detail} (JSON Schema {id})"))
}
