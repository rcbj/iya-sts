// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE ACCESS TYPES AN APPLICATION DECLARES (RFC 9396,
//! `oauthAuthorizationDetailsType`), and how a fine-grained policy reads
//! one's details (#564): `admin_actions.ts`'s `accessTypeAction()` and
//! `accessTypeMappingAction()`.
//!
//! One value of the attribute is one type's definition. A change writes the
//! whole definition again, and puts the ones it replaced back when the
//! register refuses the new one.

use serde_json::{json, Map, Value};
use sts_core::errors::codes;

use super::actions::refused_by;
use super::checks::oauth::{authorization_details_type_of, parse_row};
use super::{refused, ApplicationRegistry, Marked};
use crate::js;

const ATTRIBUTE: &str = "oauthAuthorizationDetailsType";

/// The acts of this file.
pub(crate) const ACTIONS: [&str; 5] = [
    "set-access-type",
    "remove-access-type",
    "set-access-type-row",
    "remove-access-type-row",
    "set-not-for-policy",
];

// `text(name)`: a member as trimmed text, '' when it is absent or null.
fn text(body: &Value, name: &str) -> String {
    js::trim(&js::unless_null(body.get(name))).to_string()
}

// The entries of a list, or of a text split where `at` says, trimmed.
fn listed(value: Option<&Value>, at: fn(char) -> bool) -> Vec<String> {
    let all = match value {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(list)) => list.iter().map(js::string).collect(),
        Some(other) => {
            js::string(other).split(at).map(str::to_string).collect()
        }
    };
    all.iter()
        .map(|one| js::trim(one).to_string())
        .filter(|one| !one.is_empty())
        .collect()
}

// `json(name)`: a member that is JSON, or its text. Text that is not JSON is
// handed on, for the grammar to refuse in a sentence naming the member.
fn parsed(body: &Value, name: &str) -> Option<Value> {
    match body.get(name) {
        None | Some(Value::Null) => None,
        Some(Value::String(text)) if text.is_empty() => None,
        Some(Value::String(text)) => {
            Some(serde_json::from_str(text).unwrap_or_else(|_| json!(text)))
        }
        Some(other) => Some(other.clone()),
    }
}

/// `accessTypeDefinitionFrom(body)`.
fn definition_from(body: &Value) -> Value {
    let mut out = Map::new();
    out.insert("type".into(), json!(text(body, "type")));
    let texts = |out: &mut Map<String, Value>, name: &str| {
        let value = text(body, name);
        if !value.is_empty() {
            out.insert(name.into(), json!(value));
        }
    };
    texts(&mut out, "description");
    for name in [
        "locations",
        "actions",
        "datatypes",
        "privileges",
        "requiredMembers",
        "consentActions",
        "derivableFrom",
        "introspectionClaims",
        "notForPolicy",
    ] {
        let values = listed(body.get(name), |c| c == '\n');
        if !values.is_empty() {
            // `required` in a body would be read as JSON Schema's keyword.
            let member = match name {
                "requiredMembers" => "required",
                other => other,
            };
            out.insert(member.into(), json!(values));
        }
    }
    texts(&mut out, "interaction");
    match text(body, "bearer").as_str() {
        "" => {}
        "true" => drop(out.insert("bearer".into(), json!(true))),
        "false" => drop(out.insert("bearer".into(), json!(false))),
        other => drop(out.insert("bearer".into(), json!(other))),
    }
    let seconds = text(body, "maxLifetimeS");
    if !seconds.is_empty() {
        let value = match (seconds.parse::<i64>(), seconds.parse::<f64>()) {
            (Ok(whole), _) => json!(whole),
            (_, Ok(some)) if some.is_finite() => json!(some),
            _ => json!(seconds),
        };
        out.insert("maxLifetimeS".into(), value);
    }
    texts(&mut out, "acr");
    for name in ["schema", "limits", "xacml"] {
        if let Some(value) = parsed(body, name) {
            out.insert(name.into(), value);
        }
    }
    Value::Object(out)
}

/// `definitionObjectOf(stored)`: a type named alone is a definition of it.
fn definition_of(stored: &str) -> Map<String, Value> {
    let named = match serde_json::from_str(stored) {
        Ok(Value::Object(held)) => return held,
        Ok(Value::String(name)) => name,
        _ => stored.to_string(),
    };
    Map::from_iter([("type".to_string(), json!(named))])
}

/// `mappingFieldOf(problem)`: the field of the row form a sentence is about.
fn field_of(problem: &str) -> &'static str {
    let rest = problem
        .strip_prefix("row.")
        .or_else(|| problem.split_once("].").map(|(_, rest)| rest));
    let fields = [
        "path",
        "attributeId",
        "category",
        "dataType",
        "multiplicity",
        "description",
    ];
    let found = rest.and_then(|rest| {
        fields.into_iter().find(|field| rest.starts_with(field))
    });
    match found {
        Some(field) => field,
        None if problem.contains("notForPolicy") => "notForPolicy",
        None => "",
    }
}

fn path_of(row: &Value) -> String {
    js::trim(&js::or_empty(row.get("path"))).to_string()
}

impl ApplicationRegistry {
    // The definitions of a type the application holds, as they are stored.
    fn held_types(&self, identifier: &str, kind: &str) -> Option<Vec<String>> {
        let entry = self.get(identifier)?;
        let held = js::strings(entry["fields"].get(ATTRIBUTE));
        let is_it = |value: &String| {
            authorization_details_type_of(value).type_name == kind
        };
        Some(held.into_iter().filter(is_it).collect())
    }

    fn one_type(&self, identifier: &str, mode: &str, value: &str) -> Marked {
        self.update_application(
            identifier,
            &json!({ "mode": mode, "attribute": ATTRIBUTE, "value": value }),
        )
    }

    /// `replaceAccessTypeValue()`: what was there is put back when the new
    /// definition is refused.
    fn replace_type(
        &self,
        identifier: &str,
        mine: &[String],
        value: &str,
    ) -> Marked {
        for old in mine {
            let gone = self.one_type(identifier, "remove", old);
            if gone.refused() {
                return gone;
            }
        }
        let added = self.one_type(identifier, "add", value);
        if added.refused() {
            for old in mine {
                if self.one_type(identifier, "add", old).refused() {
                    tracing::warn!(
                        "applications: an access type of \"{identifier}\" \
                         could not be put back after its new definition was \
                         refused."
                    );
                }
            }
        }
        added
    }

    /// The five acts on an application's access types.
    #[tracing::instrument(level = "debug", skip(self, body))]
    pub(super) fn access_type_action(
        &self,
        action: &str,
        identifier: &str,
        body: &Value,
    ) -> Marked {
        let kind = text(body, "type");
        let mapping = action != "set-access-type";
        let code = if mapping {
            codes::STS_REG_0295
        } else {
            codes::STS_REG_0294
        };
        let Some(mine) = self.held_types(identifier, &kind) else {
            // Node answers a type's removal as it answers its declaration.
            let code = match action {
                "remove-access-type" => codes::STS_REG_0294,
                _ => code,
            };
            return refused(
                code,
                vec![format!(
                    "There is no application called \"{identifier}\"."
                )],
            );
        };
        if mapping && mine.is_empty() {
            let mut none = refused(
                code,
                vec![format!(
                    "The application \"{identifier}\" declares no access \
                     type \"{}\".",
                    js::slice_utf16(&kind, 120)
                )],
            );
            if action != "remove-access-type" {
                none.answer["type"] = json!(kind);
            }
            return none;
        }
        match action {
            "set-access-type" => {
                self.set_access_type(identifier, &kind, &mine, body)
            }
            "remove-access-type" => {
                for old in &mine {
                    let gone = self.one_type(identifier, "remove", old);
                    if gone.refused() {
                        return refused_by(codes::STS_REG_0295, gone);
                    }
                }
                Marked::ok(json!({
                    "ok": true, "application": identifier, "type": kind,
                    "message": format!(
                        "The access type \"{kind}\" was taken off \
                         \"{identifier}\". A right of it is now refused by \
                         RFC 9396 in every mode and by GNAP in product mode."
                    ) }))
            }
            _ => self.map_access_type(action, identifier, &kind, &mine, body),
        }
    }

    fn set_access_type(
        &self,
        identifier: &str,
        kind: &str,
        mine: &[String],
        body: &Value,
    ) -> Marked {
        let definition = definition_from(body);
        let value = definition.to_string();
        let read = authorization_details_type_of(&value);
        if !read.problem.is_empty() {
            return refused(
                codes::STS_REG_0294,
                vec![format!(
                    "The access type was not saved: {}.",
                    read.problem
                )],
            );
        }
        let added = self.replace_type(identifier, mine, &value);
        if added.refused() {
            return refused_by(codes::STS_REG_0294, added);
        }
        let done = if mine.is_empty() {
            "declared"
        } else {
            "replaced"
        };
        Marked::ok(json!({
            "ok": true, "application": identifier, "type": kind,
            "definition": definition,
            "message": format!(
                "The access type \"{kind}\" is {done} on \"{identifier}\": \
                 RFC 9396 authorization_details and GNAP access rights of it \
                 are read against this definition from the next request."
            ) }))
    }

    fn map_access_type(
        &self,
        action: &str,
        identifier: &str,
        kind: &str,
        mine: &[String],
        body: &Value,
    ) -> Marked {
        let refuse = |field: &str, why: String| {
            let mut out = refused(codes::STS_FGA_0023, vec![why]);
            out.answer["type"] = json!(kind);
            out.answer["field"] = json!(field);
            out
        };
        let stored = mine.first().map_or("", String::as_str);
        let mut definition = definition_of(stored);
        let rows = match definition.get("xacml") {
            Some(Value::Array(rows)) => rows.clone(),
            _ => Vec::new(),
        };
        let but = |path: &str| -> Vec<Value> {
            let others = rows.iter().filter(|row| path_of(row) != path);
            others.cloned().collect()
        };
        let said = match action {
            "set-access-type-row" => {
                let mut row = json!({ "path": text(body, "path"),
                    "attributeId": text(body, "attributeId") });
                for name in
                    ["category", "dataType", "multiplicity", "description"]
                {
                    let value = text(body, name);
                    if !value.is_empty() {
                        row[name] = json!(value);
                    }
                }
                let read = match parse_row(&row, "row") {
                    Ok(read) => read,
                    Err(why) => {
                        return refuse(
                            field_of(&why),
                            format!("The row was not saved: {why}."),
                        );
                    }
                };
                row["path"] = json!(read.path);
                let mut kept = but(&read.path);
                let done = if kept.len() < rows.len() {
                    "Replaced"
                } else {
                    "Added"
                };
                kept.push(row);
                definition.insert("xacml".into(), json!(kept));
                format!(
                    "{done} the row mapping {} to {}",
                    read.path, read.attribute_id
                )
            }
            "remove-access-type-row" => {
                let path = text(body, "path");
                let kept = but(&path);
                if kept.len() == rows.len() {
                    return refuse(
                        "path",
                        format!(
                            "The access type \"{kind}\" of \"{identifier}\" \
                             has no row mapping \"{}\".",
                            js::slice_utf16(&path, 120)
                        ),
                    );
                }
                if kept.is_empty() {
                    definition.shift_remove("xacml");
                } else {
                    definition.insert("xacml".into(), json!(kept));
                }
                format!("Took off the row mapping {path}")
            }
            _ => {
                let given = body.get("notForPolicy");
                let mut list: Vec<String> = Vec::new();
                for one in listed(given, |c| matches!(c, '\r' | '\n' | ',')) {
                    if !list.contains(&one) {
                        list.push(one);
                    }
                }
                if list.is_empty() {
                    definition.shift_remove("notForPolicy");
                    "notForPolicy is now empty".to_string()
                } else {
                    let said = list.join(", ");
                    definition.insert("notForPolicy".into(), json!(list));
                    format!("notForPolicy is now {said}")
                }
            }
        };
        let definition = Value::Object(definition);
        let value = definition.to_string();
        let read = authorization_details_type_of(&value);
        if !read.problem.is_empty() {
            return refuse(
                field_of(&read.problem),
                format!("The mapping was not saved: {}.", read.problem),
            );
        }
        let mut written = self.replace_type(identifier, mine, &value);
        if written.refused() {
            written.answer["type"] = json!(kind);
            written.answer["field"] = json!(match action {
                "set-not-for-policy" => "notForPolicy",
                _ => "path",
            });
            return refused_by(codes::STS_FGA_0023, written);
        }
        Marked::ok(json!({
            "ok": true, "application": identifier, "type": kind,
            "definition": definition,
            "message": format!(
                "{said} on the access type \"{kind}\" of \"{identifier}\". A \
                 fine-grained policy reads its details through this mapping \
                 from the next request."
            ) }))
    }
}
