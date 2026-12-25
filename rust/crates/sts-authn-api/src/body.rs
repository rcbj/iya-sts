// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A REQUEST'S BODY OR QUERY HELD TO ITS OPERATION'S MODEL, WITH NODE'S
//! REFUSALS: `common/validation.js`'s `checkParsed()` over the zod schema
//! `common/model_zod.ts` builds from the document (`ModelZod.body()`,
//! `ModelZod.query()`).
//!
//! **TWO STEPS, AS NODE TAKES THEM.**
//!
//! 1. `flatten()`: every member a scalar (an array only where the schema
//!    declares one), no polluting key, no control character (a line break
//!    is allowed in a body), and every scalar TURNED INTO A STRING — so a
//!    JSON `5` is the text `"5"` by the time the schema sees it, which is
//!    why no type error is ever said of a scalar here.
//! 2. The schema, and the FIRST issue zod v4 reports, in its words
//!    (`fromZod()`): the shape's members in declaration order, then the
//!    keys a strict object does not name. A union (`anyOf`, `oneOf`)
//!    answers the
//!    one option that failed only on its checks (`too_big`, `too_small`,
//!    `invalid_format` — zod's non-aborting issues), and `Invalid input`
//!    where none or several did. A member missing where it is required and
//!    typed `string` is "required"; one whose schema is a literal or an
//!    enum is said as zod says it (`Invalid option: …`).
//!
//! The keywords handled are the ones the model's request bodies and
//! queries use (`type`, `properties`, `required`, `additionalProperties`,
//! `anyOf`, `oneOf`, `const`, `enum`, `minLength`, `maxLength`, `pattern`, `items`,
//! `maxItems`); `tests/node_vectors.rs` holds the sentences to Node's.

use indexmap::IndexMap;
use regex::Regex;
use serde_json::{Map, Value as Json};

/// What `validation.js` found wrong with a request's shape: its kind
/// (`missing`, `invalid`, `repeated`, …), the field and the sentence. The
/// door that asked attaches the error code (the operation's own, or its
/// access's), as Node's handler marks it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    pub code: &'static str,
    pub field: String,
    pub detail: String,
}

const POLLUTING: &[&str] = &["__proto__", "constructor", "prototype"];

/// `CONTROL_STRICT` (`[\x00-\x1F\x7F]`) and `CONTROL_TEXT`, which lets a
/// tab, a line feed and a carriage return through.
fn has_control(text: &str, allow_text: bool) -> bool {
    text.chars().any(|c| {
        let n = c as u32;
        if allow_text && (n == 0x09 || n == 0x0A || n == 0x0D) {
            return false;
        }
        n <= 0x1F || n == 0x7F
    })
}

/// `String(value)` of a JSON scalar.
fn text_of(value: &Json) -> String {
    match value {
        Json::String(s) => s.clone(),
        Json::Bool(b) => b.to_string(),
        Json::Number(n) => {
            let f = n.as_f64().unwrap_or(0.0);
            if f.fract() == 0.0 && f.abs() < 1e21 {
                format!("{}", f as i64)
            } else {
                n.to_string()
            }
        }
        _ => String::new(),
    }
}

/// `scalar()`.
fn scalar(
    value: &Json,
    field: &str,
    allow_text: bool,
) -> Result<Option<String>, Problem> {
    match value {
        Json::Null => Ok(None),
        Json::Array(list) => Err(Problem {
            code: "repeated",
            field: field.into(),
            detail: format!(
                "the parameter \"{}\" was given {} times and this endpoint \
                 takes it once. It is refused rather than resolved to one of \
                 them, because choosing silently is how two readers of the \
                 same request come to disagree.",
                field,
                list.len()
            ),
        }),
        Json::Object(_) => Err(Problem {
            code: "structured",
            field: field.into(),
            detail: format!(
                "the parameter \"{}\" arrived as a structure rather than a \
                 value. Express parses \"{}[key]=...\" into an object; this \
                 endpoint takes a single value.",
                field, field
            ),
        }),
        other => {
            let text = text_of(other);
            if has_control(&text, allow_text) {
                return Err(Problem {
                    code: "control-character",
                    field: field.into(),
                    detail: format!(
                        "the value of \"{}\" contains a control character. {}",
                        field,
                        if allow_text {
                            "A line break is allowed in this field; the \
                             other control characters are not."
                        } else {
                            "A carriage return or newline here would reach \
                             a response header, a log line or a directory \
                             query as a second instruction rather than as \
                             text."
                        }
                    ),
                });
            }
            Ok(Some(text))
        }
    }
}

fn is_array_schema(schema: &Json) -> bool {
    takes(schema, "array")
}

// Whether a schema, or an option of it, is of `kind`.
fn takes(schema: &Json, kind: &str) -> bool {
    if schema.get("type").and_then(Json::as_str) == Some(kind) {
        return true;
    }
    ["anyOf", "oneOf"].iter().any(|k| {
        let options = schema.get(*k).and_then(Json::as_array);
        options.is_some_and(|list| list.iter().any(|one| takes(one, kind)))
    })
}

/// The patterns that name members beside the declared ones.
fn patterns_of(schema: &Json) -> Vec<(Regex, &Json)> {
    let named = schema.get("patternProperties").and_then(Json::as_object);
    named
        .into_iter()
        .flatten()
        .filter_map(|(k, v)| Regex::new(k).ok().map(|r| (r, v)))
        .collect()
}

/// WHAT A MEMBER NAMED BY A PATTERN MAY HOLD WHERE THE PATTERN SAYS NO MORE:
/// a short text, or the short texts of the boxes that are ticked.
fn text_or_texts() -> Json {
    let text = serde_json::json!({ "type": "string", "maxLength": 1024 });
    serde_json::json!({ "oneOf": [text,
        { "type": "array", "maxItems": 64, "items": text }] })
}

// Whether a schema says what its value is.
fn says_what(schema: &Json) -> bool {
    ["type", "oneOf", "anyOf", "const", "enum"]
        .iter()
        .any(|k| schema.get(*k).is_some())
}

/// A member refused for its name alone.
fn polluting(key: &str) -> Problem {
    tracing::warn!(
        "validation: a request carried the parameter \"{}\", which is \
         refused everywhere in this service.",
        key
    );
    Problem {
        code: "polluting-key",
        field: key.to_string(),
        detail: format!(
            "the parameter name \"{}\" is refused. It is a property of every \
             object in javascript, and a request that sets it is not asking \
             for anything this service offers.",
            key
        ),
    }
}

/// `flatten()`: the members as strings (or lists of strings), in arrival
/// order.
fn flatten(
    input: &Json,
    schema: &Json,
    allow_text: bool,
) -> Result<IndexMap<String, Json>, Problem> {
    let mut out = IndexMap::new();
    let properties = schema.get("properties").and_then(Json::as_object);
    let patterns = patterns_of(schema);
    let Some(source) = input.as_object() else {
        return Ok(out);
    };
    for (key, value) in source {
        if POLLUTING.contains(&key.as_str()) {
            return Err(polluting(key));
        }
        let declared = properties.and_then(|p| p.get(key));
        // A member a pattern names is one value or a list as it was sent.
        let listed = declared.is_none()
            && value.is_array()
            && patterns.iter().any(|(name, one)| {
                name.is_match(key) && (!says_what(one) || is_array_schema(one))
            });
        if listed || declared.is_some_and(is_array_schema) {
            let list: Vec<Json> = match value {
                Json::Array(l) => l.clone(),
                one => vec![one.clone()],
            };
            let mut cleaned = Vec::new();
            for one in &list {
                if let Some(t) = scalar(one, key, allow_text)? {
                    cleaned.push(Json::String(t));
                }
            }
            out.insert(key.clone(), Json::Array(cleaned));
            continue;
        }
        // An object and a boolean are kept where the schema asks for one.
        if let (Json::Object(members), Some(schema)) = (value, declared) {
            if takes(schema, "object") {
                let bad = |name: &&String| POLLUTING.contains(&name.as_str());
                if let Some(name) = members.keys().find(bad) {
                    return Err(polluting(name));
                }
                out.insert(key.clone(), value.clone());
                continue;
            }
        }
        let is_flag = declared.is_some_and(|s| s["type"] == "boolean");
        if is_flag && value.is_boolean() {
            out.insert(key.clone(), value.clone());
            continue;
        }
        if let Some(t) = scalar(value, key, allow_text)? {
            out.insert(key.clone(), Json::String(t));
        }
    }
    Ok(out)
}

/// One zod issue: its code, the member it is at (none for the object) and
/// zod's message.
#[derive(Debug, Clone)]
struct Issue {
    code: &'static str,
    path: Option<String>,
    message: String,
    /// `invalid_type` of an absent value.
    missing: bool,
    /// A check's issue, which does not abort (`continue: true`).
    continues: bool,
}

/// JavaScript's `String(regex)` of the pattern: `/source/`.
fn shown_pattern(pattern: &str) -> String {
    format!("/{}/", pattern.replace('/', "\\/"))
}

fn length(text: &str) -> usize {
    text.encode_utf16().count()
}

/// The issues of a string schema (`stringOf()`), for a present value.
fn string_issues(schema: &Json, value: &str, at: &str) -> Vec<Issue> {
    let issue = |code, message: String, continues| Issue {
        code,
        path: Some(at.to_string()),
        message,
        missing: false,
        continues,
    };
    if let Some(c) = schema.get("const") {
        return if c.as_str() == Some(value) {
            Vec::new()
        } else {
            vec![issue(
                "invalid_value",
                format!(
                    "Invalid input: expected {}",
                    serde_json::to_string(c).unwrap_or_default()
                ),
                false,
            )]
        };
    }
    if let Some(values) = schema.get("enum").and_then(Json::as_array) {
        let allowed: Vec<&Json> =
            values.iter().filter(|v| !v.is_null()).collect();
        return if allowed.iter().any(|v| v.as_str() == Some(value)) {
            Vec::new()
        } else {
            vec![issue(
                "invalid_value",
                format!(
                    "Invalid option: expected one of {}",
                    allowed
                        .iter()
                        .map(|v| serde_json::to_string(v).unwrap_or_default())
                        .collect::<Vec<_>>()
                        .join("|")
                ),
                false,
            )]
        };
    }
    let mut out = Vec::new();
    let n = length(value);
    if let Some(min) = schema.get("minLength").and_then(Json::as_u64) {
        if (n as u64) < min {
            out.push(issue(
                "too_small",
                format!(
                    "Too small: expected string to have >={} characters",
                    min
                ),
                true,
            ));
        }
    }
    if let Some(max) = schema.get("maxLength").and_then(Json::as_u64) {
        if (n as u64) > max {
            out.push(issue(
                "too_big",
                format!(
                    "Too big: expected string to have <={} characters",
                    max
                ),
                true,
            ));
        }
    }
    if let Some(p) = schema.get("pattern").and_then(Json::as_str) {
        let fits = Regex::new(p).map(|r| r.is_match(value)).unwrap_or(true);
        if !fits {
            // A pattern with a message of its own (`vt.base64url`'s) says
            // that, as zod's `regex(pattern, message)` does.
            let message = schema
                .get("x-message")
                .and_then(Json::as_str)
                .map(str::to_string)
                .unwrap_or_else(|| {
                    format!(
                        "Invalid string: must match pattern {}",
                        shown_pattern(p)
                    )
                });
            out.push(issue("invalid_format", message, true));
        }
    }
    out
}

// zod's `invalid_type` of a value that is there.
fn wrong_type(kind: &str, value: &Json, at: &str) -> Issue {
    let received = match value {
        Json::Null => "null",
        Json::Bool(_) => "boolean",
        Json::Number(_) => "number",
        Json::String(_) => "string",
        Json::Array(_) => "array",
        Json::Object(_) => "object",
    };
    let kind = if kind.is_empty() { "string" } else { kind };
    Issue {
        code: "invalid_type",
        path: Some(at.to_string()),
        message: format!("Invalid input: expected {kind}, received {received}"),
        missing: false,
        continues: false,
    }
}

/// The issues of one member's schema for its (flattened) value.
fn member_issues(schema: &Json, value: Option<&Json>, at: &str) -> Vec<Issue> {
    let options = |k: &str| schema.get(k).and_then(Json::as_array);
    let only_one = options("oneOf");
    if let Some(options) = only_one.or_else(|| options("anyOf")) {
        let Some(value) = value else {
            return Vec::new();
        };
        let mut results = Vec::new();
        let mut taken = 0;
        for option in options {
            let found = member_issues(option, Some(value), at);
            if found.is_empty() {
                taken += 1;
            } else {
                results.push(found);
            }
        }
        // `oneOf` is one of them and no other.
        if taken == 1 || (taken > 1 && only_one.is_none()) {
            return Vec::new();
        }
        if taken > 1 {
            results.clear();
        }
        let continuing: Vec<&Vec<Issue>> = results
            .iter()
            .filter(|r| r.iter().all(|i| i.continues))
            .collect();
        if continuing.len() == 1 {
            return continuing[0].clone();
        }
        return vec![Issue {
            code: "invalid_union",
            path: Some(at.to_string()),
            message: "Invalid input".into(),
            missing: false,
            continues: false,
        }];
    }
    let kind = schema.get("type").and_then(Json::as_str).unwrap_or("");
    match (kind, value) {
        ("array", Some(Json::Array(list))) => {
            let mut out = Vec::new();
            if let Some(max) = schema.get("maxItems").and_then(Json::as_u64) {
                if list.len() as u64 > max {
                    out.push(Issue {
                        code: "too_big",
                        path: Some(at.to_string()),
                        message: format!(
                            "Too big: expected array to have <={} items",
                            max
                        ),
                        missing: false,
                        continues: true,
                    });
                }
            }
            // A LIST MEMBER IS NAMED BY ITS PARAMETER, not by its index
            // (Node's `fromZod()` fix of 2026-11-14, #444 D12): the field
            // is the last segment of the path that is a name.
            if let Some(items) = schema.get("items") {
                for one in list.iter() {
                    let mut found = member_issues(items, Some(one), at);
                    out.append(&mut found);
                }
            }
            out
        }
        ("object", Some(Json::Object(map))) => {
            let members: IndexMap<String, Json> = map
                .iter()
                .map(|(name, held)| (name.clone(), held.clone()))
                .collect();
            let mut out: Vec<Issue> =
                first_issue(schema, &members).into_iter().collect();
            // What it does not name is of the one schema it gives the rest.
            let rest = schema.get("additionalProperties");
            if let Some(rest) = rest.filter(|rest| rest.is_object()) {
                let named = &schema["properties"];
                for (name, held) in &members {
                    if named.get(name).is_none() {
                        out.extend(member_issues(rest, Some(held), name));
                    }
                }
            }
            out
        }
        ("boolean", Some(Json::Bool(_))) => Vec::new(),
        ("array" | "object" | "boolean", Some(other))
        | (_, Some(other @ (Json::Object(_) | Json::Bool(_)))) => {
            vec![wrong_type(kind, other, at)]
        }
        (_, Some(Json::String(text))) => string_issues(schema, text, at),
        (_, Some(other)) => vec![wrong_type(kind, other, at)],
        (_, None) => {
            // A required member that is absent. A literal or an enum says
            // so in its own words, a string as an invalid type.
            if schema.get("const").is_some() || schema.get("enum").is_some() {
                string_issues(schema, "\u{0}\u{0}absent", at)
                    .into_iter()
                    .map(|mut i| {
                        i.continues = false;
                        i
                    })
                    .collect()
            } else {
                vec![Issue {
                    code: "invalid_type",
                    path: Some(at.to_string()),
                    message: format!(
                        "Invalid input: expected {}, received undefined",
                        if kind.is_empty() { "string" } else { kind }
                    ),
                    missing: true,
                    continues: false,
                }]
            }
        }
    }
}

/// The first issue of an object schema over the flattened members.
fn first_issue(
    schema: &Json,
    members: &IndexMap<String, Json>,
) -> Option<Issue> {
    let empty = Map::new();
    let properties = schema
        .get("properties")
        .and_then(Json::as_object)
        .unwrap_or(&empty);
    let required: Vec<&str> = schema
        .get("required")
        .and_then(Json::as_array)
        .map(|r| r.iter().filter_map(Json::as_str).collect())
        .unwrap_or_default();
    for (name, member) in properties {
        let value = members.get(name);
        if value.is_none() && !required.contains(&name.as_str()) {
            continue;
        }
        if let Some(first) =
            member_issues(member, value, name).into_iter().next()
        {
            return Some(first);
        }
    }
    let patterns = patterns_of(schema);
    if schema.get("additionalProperties") == Some(&Json::Bool(false)) {
        let unknown: Vec<&String> = members
            .keys()
            .filter(|k| !properties.contains_key(*k))
            .filter(|k| !patterns.iter().any(|(r, _)| r.is_match(k)))
            .collect();
        if !unknown.is_empty() {
            let named = unknown
                .iter()
                .map(|k| serde_json::to_string(k).unwrap_or_default())
                .collect::<Vec<_>>()
                .join(", ");
            return Some(Issue {
                code: "unrecognized_keys",
                path: None,
                message: if unknown.len() == 1 {
                    format!("Unrecognized key: {}", named)
                } else {
                    format!("Unrecognized keys: {}", named)
                },
                missing: false,
                continues: false,
            });
        }
    }
    // A member a pattern names is held to that pattern's schema.
    for (name, held) in members {
        if properties.contains_key(name) {
            continue;
        }
        for (_, one) in patterns.iter().filter(|(p, _)| p.is_match(name)) {
            let found = if says_what(one) {
                member_issues(one, Some(held), name)
            } else {
                member_issues(&text_or_texts(), Some(held), name)
            };
            if let Some(first) = found.into_iter().next() {
                return Some(first);
            }
        }
    }
    None
}

/// `checkParsed(value, where, schema)`: the members as the schema keeps
/// them (`parsed.data`: strings, the ones it names), or the refusal.
#[tracing::instrument(level = "debug", skip_all, fields(where_ = where_))]
pub fn check_parsed(
    value: &Json,
    where_: &str,
    schema: &Json,
) -> Result<Map<String, Json>, Problem> {
    let properties = schema.get("properties").and_then(Json::as_object);
    let members = flatten(value, schema, where_ == "body")?;
    if let Some(issue) = first_issue(schema, &members) {
        let field = issue.path.clone().unwrap_or_else(|| "(request)".into());
        let missing = issue.missing && issue.code == "invalid_type";
        return Err(Problem {
            code: if missing { "missing" } else { "invalid" },
            field: field.clone(),
            detail: if missing {
                format!("the {} parameter \"{}\" is required.", where_, field)
            } else {
                format!(
                    "the {} parameter \"{}\" is not acceptable: {}.",
                    where_, field, issue.message
                )
            },
        });
    }
    // zod's strict object keeps what it names; the patterned one keeps
    // what a pattern names too; a plain object drops the rest.
    let mut out = Map::new();
    let empty = Map::new();
    let named = properties.unwrap_or(&empty);
    for (k, v) in members {
        if named.contains_key(&k) || schema.get("patternProperties").is_some() {
            out.insert(k, v);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // tests

    use serde_json::json;

    use super::*;

    fn schema() -> Json {
        json!({ "type": "object", "additionalProperties": false,
          "required": ["kind"],
          "properties": {
            "username": { "anyOf": [{ "type": "string", "const": "" },
              { "type": "string", "minLength": 1, "maxLength": 256 }] },
            "use": { "anyOf": [{ "type": "string", "const": "" },
              { "type": "string", "enum": ["0", "1"] }] },
            "fp": { "type": "string", "maxLength": 4,
                    "pattern": "^[A-Za-z0-9]*$" },
            "kind": { "type": "string", "enum": ["code", "link"] } } })
    }

    fn said(v: Json) -> String {
        check_parsed(&v, "body", &schema())
            .err()
            .map(|r| r.detail)
            .unwrap()
    }

    /// A field the schema types as an object or a flag keeps it, and one it
    /// does not refuses it as before.
    #[test]
    fn an_object_and_a_flag_are_kept_where_they_are_asked_for() {
        let schema = json!({ "type": "object",
          "properties": {
            "attributes": { "type": "object", "properties": {},
              "additionalProperties": { "anyOf": [{ "type": "string" },
                { "type": "array", "items": { "type": "string" } }] } },
            "confirm": { "type": "boolean" },
            "name": { "type": "string" } } });
        let ask = |v: Json| {
            check_parsed(&v, "body", &schema)
                .map(Json::Object)
                .map_err(|p| (p.code, p.field, p.detail))
        };
        let good = json!({ "attributes": { "a": "x", "b": ["y", "z"] },
                           "confirm": true });
        assert_eq!(ask(good.clone()), Ok(good));
        let no = json!({ "confirm": false });
        assert_eq!(ask(no.clone()), Ok(no));
        let said = |v| ask(v).unwrap_err();
        assert_eq!(said(json!({ "attributes": { "a": 1 } })).1, "a");
        assert_eq!(said(json!({ "attributes": { "a": { "b": 1 } } })).1, "a");
        let (code, field, _) =
            said(json!({ "attributes": { "constructor": "x" } }));
        assert_eq!((code, field.as_str()), ("polluting-key", "constructor"));
        let (_, _, why) = said(json!({ "confirm": "true" }));
        assert!(why.ends_with("expected boolean, received string."), "{why}");
        assert_eq!(said(json!({ "attributes": "x" })).0, "invalid");
        assert_eq!(said(json!({ "name": { "a": "x" } })).0, "structured");
        assert_eq!(ask(json!({ "name": true })), Ok(json!({ "name": "true" })));
    }

    /// One value or several, as a page sends the boxes that are ticked.
    #[test]
    fn a_member_of_one_value_or_several_is_a_list() {
        let one = json!({ "type": "string", "maxLength": 4 });
        let schema = json!({ "type": "object", "properties": {
            "right": { "oneOf": [one, { "type": "array", "items": one }] },
            "both": { "oneOf": [one, one] } } });
        let ask = |v: Json| check_parsed(&v, "body", &schema);
        for (sent, held) in [
            (json!("t0r0"), json!(["t0r0"])),
            (json!(["t0r0", "t0r1"]), json!(["t0r0", "t0r1"])),
        ] {
            assert_eq!(ask(json!({ "right": sent })).unwrap()["right"], held);
        }
        assert!(ask(json!({ "right": ["t0r0", "longer"] })).is_err());
        assert!(ask(json!({ "both": "x" })).is_err());
    }

    /// A member named by a pattern is kept, and held to its schema.
    #[test]
    fn a_member_a_pattern_names_is_held_to_it() {
        let schema = json!({ "type": "object", "properties": {},
            "additionalProperties": false, "patternProperties": {
                "^lim_[a-z]+$": { "type": "string", "maxLength": 4 } } });
        let ask = |v: Json| check_parsed(&v, "body", &schema);
        let good = json!({ "lim_count": "1" });
        assert_eq!(ask(good.clone()).map(Json::Object), Ok(good));
        let long = ask(json!({ "lim_count": "12345" })).unwrap_err();
        assert_eq!(long.field, "lim_count");
        assert!(ask(json!({ "other": "1" })).is_err());
        assert!(ask(json!({ "lim_count": ["1"] })).is_err());
    }

    /// A pattern that says no more takes a text or a list of texts, and a
    /// member it does not name is no list.
    #[test]
    fn a_pattern_takes_the_boxes_that_are_ticked() {
        let schema = json!({ "type": "object",
            "properties": { "shown": { "type": "string" } },
            "patternProperties": { "^lim_": { "description": "a limit" } } });
        let ask = |v: Json| check_parsed(&v, "body", &schema);
        for held in [json!("a"), json!(["a", "b"]), json!(["a"]), json!([])] {
            let sent = json!({ "lim_receiver": held });
            assert_eq!(ask(sent.clone()).map(Json::Object), Ok(sent));
        }
        for wrong in [
            json!({ "lim_receiver": [{ "x": 1 }, "a"] }),
            json!({ "lim_receiver": [["a"]] }),
            json!({ "lim_receiver": { "x": "a" } }),
            json!({ "lim_receiver": ["a".repeat(1025)] }),
            json!({ "lim_receiver": vec!["a"; 65] }),
            json!({ "shown": ["a", "b"] }),
            json!({ "other": ["a", "b"] }),
        ] {
            assert!(ask(wrong.clone()).is_err(), "{wrong}");
        }
    }

    #[test]
    fn the_sentences_are_zods_through_fromzod() {
        assert_eq!(
            said(json!({})),
            "the body parameter \"kind\" is not acceptable: Invalid option: \
             expected one of \"code\"|\"link\"."
        );
        assert_eq!(
            said(json!({ "kind": "code", "zzz": 1, "aaa": 2 })),
            "the body parameter \"(request)\" is not acceptable: \
             Unrecognized keys: \"zzz\", \"aaa\"."
        );
        assert_eq!(
            said(json!({ "kind": "code", "username": "x".repeat(300) })),
            "the body parameter \"username\" is not acceptable: Too big: \
             expected string to have <=256 characters."
        );
        assert_eq!(
            said(json!({ "kind": "code", "use": "2" })),
            "the body parameter \"use\" is not acceptable: Invalid input."
        );
        assert_eq!(
            said(json!({ "kind": "code", "fp": "ab-" })),
            "the body parameter \"fp\" is not acceptable: Invalid string: \
             must match pattern /^[A-Za-z0-9]*$/."
        );
        // A number is a string by the time the schema sees it.
        assert!(check_parsed(
            &json!({ "kind": "code", "username": 5 }),
            "body",
            &schema()
        )
        .is_ok());
        assert!(said(json!({ "kind": "code", "username": {} }))
            .contains("arrived as a structure"));
    }
}
