// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE AUTHZEN ATTRIBUTE CATALOGUE'S GRAMMAR (`authzen/authzen_catalogue.ts`,
//! which argues every rule): how a realm's administrator says which XACML
//! attribute a request's property becomes. The grammar of a row's path,
//! identifier, category and type is `sts-xacml`'s `attribute_rows`, which an
//! authorization detail type's mapping shares.
//!
//! The remote PEP reads every pulled row again through [`parse`] — never
//! taken on trust because the service sent it — so a row that maps a
//! property onto a RESERVED identifier cannot reach a request at the edge
//! even if it reached the wire. Refused beside those `attribute_rows`
//! refuses: the context members the adapter reads itself, and those the
//! token-exchange binding reads (#1181).
//!
//! `xacml-pep/authzen_cases.json` holds this file and the service's to the
//! same cases (`tests/authzen_map.js` S, and this file's own test).

use std::sync::LazyLock;

use regex::Regex;
use serde_json::{json, Value};
use sts_core::errors::codes;
use sts_xacml::attribute_rows::{self as rows, CATEGORY_NAMES, TYPE_NAMES};
use sts_xacml::js::{js_keys, js_slice, js_trim};
use sts_xacml::model::category;

/// One row of the catalogue, as [`parse`] answers it: the category and the
/// datatype as URIs, the defaults written in.
#[derive(Debug, Clone, PartialEq)]
pub struct Row {
    pub object: String,
    pub property: String,
    pub attribute_id: String,
    pub category: String,
    pub data_type: String,
    pub multiplicity: String,
    pub description: String,
}

impl Row {
    /// `keyOf()`: a catalogue has one row for a key.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn key(&self) -> String {
        key_of(&self.object, &self.property)
    }

    /// The row's members, as the console draws it and the directory keeps
    /// it. The description is always there for a page and left out of the
    /// stored value when it is empty.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn json(&self) -> Value {
        json!({ "object": self.object, "property": self.property,
            "attributeId": self.attribute_id, "category": self.category,
            "dataType": self.data_type, "multiplicity": self.multiplicity,
            "description": self.description })
    }

    /// `valueOf()`: the text `authzenAttribute` holds.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn stored(&self) -> String {
        let mut out = self.json();
        if self.description.is_empty() {
            if let Some(map) = out.as_object_mut() {
                map.shift_remove("description");
            }
        }
        out.to_string()
    }
}

/// `keyOf()`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn key_of(object: &str, property: &str) -> String {
    format!("{object}:{property}")
}

/// Why a value is not a row: the code the service gives the same value,
/// and the sentence.
#[derive(Debug, Clone, PartialEq)]
pub struct Problem {
    pub code: &'static str,
    pub problem: String,
}

/// The four objects an AuthZEN request carries properties on.
pub const OBJECTS: [&str; 4] = ["subject", "resource", "action", "context"];

/// The context members the adapter reads itself (`models/authzen/
/// authzen.tsp`'s `Context`): the obligations a PEP declares it can carry
/// out (#1177), an access request's approval (#1180), and the caller's
/// application. A row may not name one.
pub static RESERVED_CONTEXT: LazyLock<Vec<&'static str>> =
    LazyLock::new(crate::model::reserved_context);

/// The context members the service's OAuth token-exchange binding reads by
/// fixed rules (#1181), which a row may add to but never override.
pub const BINDING_CONTEXT: [&str; 11] = [
    "client_id",
    "acr",
    "amr",
    "auth_time",
    "cnf",
    "jti",
    "subject_token_type",
    "actor_token_type",
    "subject_token",
    "act",
    "may_act",
];

/// The members a row may carry.
const KNOWN: [&str; 7] = [
    "object",
    "property",
    "attributeId",
    "category",
    "dataType",
    "multiplicity",
    "description",
];

fn default_category(object: &str) -> &'static str {
    match object {
        "subject" => category::ACCESS_SUBJECT,
        "resource" => category::RESOURCE,
        "action" => category::ACTION,
        _ => category::ENVIRONMENT,
    }
}

fn refused(problem: impl Into<String>) -> Problem {
    Problem {
        code: codes::STS_AUTHZEN_0010.as_str(),
        problem: problem.into(),
    }
}

fn reserved(problem: impl Into<String>) -> Problem {
    Problem {
        code: codes::STS_AUTHZEN_0011.as_str(),
        problem: problem.into(),
    }
}

/// `operatorCodeProblem()`: a row holding something shaped like one of this
/// service's error codes, which every page listing the catalogue would then
/// draw as though it were one.
#[tracing::instrument(level = "debug", skip_all)]
pub fn operator_code_problem(value: &Value) -> Option<&'static str> {
    static CODE: LazyLock<Option<Regex>> =
        LazyLock::new(|| Regex::new("STS-[A-Z][A-Z0-9]*-[0-9]{4}").ok());
    let text = match value {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    };
    // A pattern that did not compile finds a code in everything.
    CODE.as_ref().is_none_or(|re| re.is_match(&text)).then_some(
        "a catalogue row may not contain an operator error code: the \
             row is returned on every page that lists the catalogue, and a \
             code is recorded rather than sent",
    )
}

/// Reads one value as a catalogue row, or says why it is not one: a JSON
/// object, or the text of one, exactly as `authzen_catalogue.ts`'s
/// `parse()` reads it. The sentence about text that is not JSON quotes this
/// parser's error rather than the JavaScript one's.
#[tracing::instrument(level = "debug", skip_all)]
pub fn parse(value: &Value) -> Result<Row, Problem> {
    let parsed;
    let given = match value {
        Value::String(text) => {
            parsed = serde_json::from_str::<Value>(text).map_err(|error| {
                refused(format!(
                    "a catalogue row is a JSON object, and this is not JSON: \
                     {error}"
                ))
            })?;
            &parsed
        }
        other => other,
    };
    let given = given.as_object().ok_or_else(|| {
        refused(
            "a catalogue row is a JSON object with object, property, \
             attributeId, and optionally category, dataType and multiplicity",
        )
    })?;
    let unknown: Vec<String> = js_keys(given)
        .into_iter()
        .filter(|key| !KNOWN.contains(&key.as_str()))
        .map(|key| format!("\"{}\"", js_slice(key, 40)))
        .collect();
    if !unknown.is_empty() {
        return Err(refused(format!(
            "a catalogue row has no member {}; it takes {}",
            unknown.join(", "),
            KNOWN.join(", ")
        )));
    }
    let text = |key: &str| -> &str {
        given
            .get(key)
            .and_then(Value::as_str)
            .map(js_trim)
            .unwrap_or_default()
    };
    let object = text("object");
    if !OBJECTS.contains(&object) {
        return Err(refused(format!(
            "object must be one of {}",
            OBJECTS.join(", ")
        )));
    }
    let segments = rows::segments_of(text("property")).ok_or_else(|| {
        refused(format!(
            "property must be a member name, or a dotted path of at most {} \
             names, each of letters, digits, _ $ @ : or -",
            rows::MAX_DEPTH
        ))
    })?;
    let first = segments.first().copied().unwrap_or_default();
    if object == "context" && RESERVED_CONTEXT.contains(&first) {
        return Err(reserved(format!(
            "context.{first} is read by the adapter itself (the caller's \
             application, the obligations the PEP can carry out, or an \
             access request's approval), never sent to the policy as a \
             property"
        )));
    }
    if object == "context" && BINDING_CONTEXT.contains(&first) {
        return Err(reserved(format!(
            "context.{first} is read by the OAuth token-exchange binding's \
             fixed conversion rules (docs/v1.2.x/authzen.md), which a \
             catalogue row may add to but never override"
        )));
    }
    let attribute_id = text("attributeId");
    if !rows::id_shaped(attribute_id) {
        return Err(refused(format!(
            "attributeId must be a non-empty identifier with no white space, \
             at most {} characters",
            rows::MAX_ID_LENGTH
        )));
    }
    let category = match text("category") {
        "" => default_category(object),
        named => rows::category_of(named).ok_or_else(|| {
            refused(format!(
                "category must be one of {}, or its XACML URI",
                rows::short_names(&CATEGORY_NAMES)
            ))
        })?,
    };
    let data_type = rows::data_type_of(text("dataType")).ok_or_else(|| {
        refused(format!(
            "dataType must be one of {}, or its URI",
            rows::short_names(&TYPE_NAMES)
        ))
    })?;
    let multiplicity = match text("multiplicity") {
        "" => "single",
        given => given,
    };
    if !rows::MULTIPLICITIES.contains(&multiplicity) {
        return Err(refused("multiplicity must be single or bag"));
    }
    if let Some(problem) = rows::reserved_problem(attribute_id, category) {
        let code = if rows::is_directory_name(attribute_id, category) {
            codes::STS_AUTHZEN_0012.as_str()
        } else {
            codes::STS_AUTHZEN_0011.as_str()
        };
        return Err(Problem { code, problem });
    }
    Ok(Row {
        object: object.to_string(),
        property: segments.join("."),
        attribute_id: attribute_id.to_string(),
        category: category.to_string(),
        data_type: data_type.to_string(),
        multiplicity: multiplicity.to_string(),
        description: js_slice(text("description"), 500),
    })
}

/// `rowsOf()`: every value read. A value that is not a row, and a second
/// row for one object and property, are left out and named.
#[tracing::instrument(level = "debug", skip_all)]
pub fn rows_of(values: &[Value]) -> (Vec<Row>, Vec<String>) {
    let mut rows: Vec<Row> = Vec::new();
    let mut problems = Vec::new();
    for value in values {
        match parse(value) {
            Err(problem) => problems.push(problem.problem),
            Ok(row) => {
                let twin = rows.iter().any(|r| {
                    r.object == row.object && r.property == row.property
                });
                if twin {
                    problems.push(format!(
                        "{}.{} has more than one row; the first is used",
                        row.object, row.property
                    ));
                } else {
                    rows.push(row);
                }
            }
        }
    }
    (rows, problems)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sts_xacml::model::types;

    /// The shared table's catalogue half: the same values, the same codes,
    /// as `tests/authzen_map.js` S holds the service to.
    #[test]
    fn agrees_with_the_shared_catalogue_cases() {
        let table = crate::map::tests::shared_cases();
        let cases = table["catalogue"].as_array().unwrap();
        assert!(cases.len() >= 15);
        for case in cases {
            let code = match parse(&case["value"]) {
                Ok(_) => String::new(),
                Err(problem) => problem.code.to_string(),
            };
            assert_eq!(
                code,
                case["code"].as_str().unwrap(),
                "{}",
                case["what"]
            );
        }
    }

    #[test]
    fn a_row_takes_its_defaults_as_uris() {
        let row = parse(&json!({ "object": "resource",
            "property": "classification", "attributeId": "urn:example:c" }))
        .unwrap();
        assert_eq!(row.category, category::RESOURCE);
        assert_eq!(row.data_type, types::STRING);
        assert_eq!(row.multiplicity, "single");
        assert_eq!(parse(&json!(row.stored())).unwrap(), row);
        assert!(!row.stored().contains("description"));
        let named = parse(&json!(
            "{\"object\":\"context\",\"property\":\"when\",\
             \"attributeId\":\"urn:example:when\",\"category\":\
             \"environment\",\"dataType\":\"dateTime\",\
             \"multiplicity\":\"bag\"}"
        ))
        .unwrap();
        assert_eq!(named.data_type, types::DATETIME);
        assert_eq!(named.category, category::ENVIRONMENT);
    }

    #[test]
    fn a_second_row_and_a_non_row_are_left_out_and_named() {
        let (rows, problems) = rows_of(&[
            json!({ "object": "resource", "property": "x",
                    "attributeId": "u:1" }),
            json!({ "object": "resource", "property": "x",
                    "attributeId": "u:2" }),
            json!("garbage"),
        ]);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].attribute_id, "u:1");
        assert_eq!(problems.len(), 2);
    }
}
