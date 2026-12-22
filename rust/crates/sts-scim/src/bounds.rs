// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What is refused before a request is worked on: a condition that cannot
//! hold, a document of the wrong shape, and a text too costly to read as an
//! expression.

use serde_json::Value;
use sts_core::errors::codes;

use crate::error::{ScimError, ScimType};
use crate::js;
use crate::list::QUERY_MAX;

/// The most backslashes and line feeds a text read as a filter may hold.
pub const ESCAPES_MAX: usize = 8;

// `common/properties.ts`: how deep a document goes and how many members it
// has.
const DEPTH_MAX: usize = 12;
const MEMBERS_MAX: usize = 4096;
const POLLUTING: [&str; 3] = ["__proto__", "constructor", "prototype"];

/// `preconditionRefusal()`: this service keeps no entity-tags, so a change
/// conditional on one is refused, whatever the tag is.
#[tracing::instrument(level = "debug")]
pub fn precondition(
    changes: bool,
    if_match: Option<&str>,
) -> Option<ScimError> {
    let asked = if_match.filter(|v| changes && js::trim(v) != "*")?;
    Some(
        ScimError::new(
            412,
            None,
            format!(
                "This request is conditional on If-Match: {asked}, and this \
                 service keeps no entity-tags (etag.supported is false in \
                 the ServiceProviderConfig), so no version can match it. \
                 Nothing was changed. Send the request without If-Match, or \
                 with If-Match: *."
            ),
        )
        .coded(codes::STS_SCIM_0081),
    )
}

/// `scimBody()`: the body as a document, or nothing where there is none.
#[tracing::instrument(level = "debug", skip_all, fields(n = raw.len()))]
pub fn read_body(raw: &str) -> Result<Option<Value>, ScimError> {
    if js::trim(raw).is_empty() {
        return Ok(None);
    }
    let syntax =
        |detail| ScimError::new(400, Some(ScimType::InvalidSyntax), detail);
    let parsed: Value = serde_json::from_str(raw).map_err(|e| {
        // The commonest one in V8's words; the rest in serde's.
        let why = e.to_string();
        let cut_short = e.is_eof() && !why.contains("parsing a string");
        let why = if cut_short {
            "Unexpected end of JSON input".to_string()
        } else {
            why
        };
        syntax(format!("The request body is not JSON: {why}"))
            .coded(codes::STS_SCIM_0002)
    })?;
    check_document(&parsed)
        .map_err(|why| syntax(why).coded(codes::STS_SCIM_0003))?;
    Ok(Some(parsed))
}

// `common/validation.js`'s `checkDocument()`.
fn check_document(value: &Value) -> Result<(), String> {
    let mut members = 0;
    walk(value, 0, "", &mut members)
}

fn walk(
    node: &Value,
    depth: usize,
    path: &str,
    members: &mut usize,
) -> Result<(), String> {
    if depth > DEPTH_MAX {
        return Err(format!(
            "the SCIM document is nested more than {DEPTH_MAX} levels deep. \
             Nothing this service accepts is, and what reads it next would \
             recurse as far as the document says."
        ));
    }
    match node {
        Value::Array(items) => items
            .iter()
            .try_for_each(|one| walk(one, depth + 1, path, members)),
        Value::Object(map) => {
            for (name, value) in map {
                *members += 1;
                if *members > MEMBERS_MAX {
                    return Err(format!(
                        "the SCIM document carries more than {MEMBERS_MAX} \
                         members."
                    ));
                }
                if POLLUTING.contains(&name.as_str()) {
                    let under = if path.is_empty() {
                        String::new()
                    } else {
                        format!(" under \"{path}\"")
                    };
                    return Err(format!(
                        "the SCIM document carries a member named \"{name}\"\
                         {under}. It is a property of every object in \
                         javascript, and a document that sets it is not \
                         describing anything this service offers."
                    ));
                }
                let inner = if path.is_empty() {
                    name.clone()
                } else {
                    format!("{path}.{name}")
                };
                walk(value, depth + 1, &inner, members)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

struct Text {
    name: String,
    text: String,
    // Whether its length is bounded somewhere else.
    long: bool,
}

#[derive(Default)]
struct Texts(Vec<Text>);

const EXPRESSIONS: [&str; 3] = ["filter", "attributes", "excludedAttributes"];

impl Texts {
    fn add(&mut self, name: String, value: Option<&Value>) {
        let Some(value) = value.filter(|v| !v.is_null()) else {
            return;
        };
        let text = js::string(value);
        self.0.push(Text {
            name,
            text,
            long: false,
        });
    }

    // Every string in the value of a `remove`, its member names included,
    // and all of them together: they become one filter.
    fn add_removed(&mut self, name: &str, value: &Value) {
        let mut pending = vec![value];
        let mut strings: Vec<&str> = Vec::new();
        while let Some(one) = pending.pop() {
            match one {
                Value::String(s) => strings.push(s),
                Value::Array(items) => pending.extend(items),
                Value::Object(map) => {
                    for (key, value) in map {
                        strings.push(key);
                        pending.push(value);
                    }
                }
                _ => {}
            }
        }
        let whole = strings.join(" ");
        self.0.extend(strings.into_iter().map(|s| Text {
            name: name.to_string(),
            text: s.to_string(),
            long: false,
        }));
        self.0.push(Text {
            name: name.to_string(),
            text: whole,
            long: true,
        });
    }

    fn add_document(&mut self, at: &str, document: &Value, nested: bool) {
        if !document.is_object() {
            return;
        }
        for name in EXPRESSIONS {
            self.add(format!("{at}{name}"), document.get(name));
        }
        let Some(Value::Array(operations)) = document.get("Operations") else {
            return;
        };
        for (i, op) in operations.iter().enumerate() {
            let at = format!("{at}Operations[{i}].");
            self.add(format!("{at}path"), op.get("path"));
            let verb = op
                .get("op")
                .filter(|v| js::truthy(v))
                .map(js::string)
                .unwrap_or_default();
            if verb.to_lowercase() == "remove" {
                if let Some(value) = op.get("value") {
                    self.add_removed(&format!("{at}value"), value);
                }
            }
            if let Some(data) = op.get("data").filter(|_| !nested) {
                self.add_document(&format!("{at}data."), data, true);
            }
        }
    }
}

/// `scimmyTextRefusal()` (#2916): every text of a request that will be read
/// as an expression, wherever it arrives, has a bounded length and a
/// bounded number of escapes.
#[tracing::instrument(level = "debug", skip_all)]
pub fn texts(
    query: &[(String, String)],
    id: Option<&str>,
    raw: &str,
) -> Option<ScimError> {
    let mut texts = Texts::default();
    for name in EXPRESSIONS {
        for (_, value) in query.iter().filter(|(k, _)| k == name) {
            texts.0.push(Text {
                name: format!("{name} parameter"),
                text: value.clone(),
                long: true,
            });
        }
    }
    if let Some(id) = id {
        texts.0.push(Text {
            name: "resource id".to_string(),
            text: id.to_string(),
            long: false,
        });
    }
    // A body that is not JSON is refused when it is read.
    match serde_json::from_str::<Value>(raw) {
        Ok(body) => texts.add_document("body's ", &body, false),
        Err(e) => tracing::debug!("Caught in texts(): {e}"),
    }
    texts.0.iter().find_map(|one| {
        let kind = Some(ScimType::InvalidFilter);
        let long = js::length(&one.text);
        if !one.long && long > QUERY_MAX {
            return Some(
                ScimError::new(
                    400,
                    kind,
                    format!(
                        "The {} is {long} characters and the limit is \
                         {QUERY_MAX}. It is parsed as a filter expression, \
                         so its cost is a property of its length.",
                        one.name
                    ),
                )
                .coded(codes::STS_SCIM_0004),
            );
        }
        let counted = |b: &u8| *b == b'\\' || *b == b'\n';
        let escapes = one.text.bytes().filter(counted).count();
        (escapes > ESCAPES_MAX).then(|| {
            ScimError::new(
                400,
                kind,
                format!(
                    "The {} holds {escapes} escape characters (backslashes \
                     and line feeds), and the limit is {ESCAPES_MAX}. It is \
                     parsed as a filter expression, and the parser is slow \
                     on them.",
                    one.name
                ),
            )
            .coded(codes::STS_SCIM_0092)
        })
    })
}
