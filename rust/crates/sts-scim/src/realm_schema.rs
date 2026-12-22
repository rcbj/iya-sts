// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The realm's half of the schemas (`scim/scim_realm_schema.ts`): its
//! custom attributes as the `CustomAttributes` extension, and what its
//! attribute policy requires on the documents `/Schemas` and
//! `/ResourceTypes` answer.
//!
//! A [`RealmSchema`] is made for one request from the realm's definitions,
//! so every step of the request reads the same ones.

use serde_json::{json, Value};
use sts_directory::Attributes;

use crate::js;
use crate::map::{Mapping, RowKind};
use crate::schema::{
    custom_schema, Attribute, Direction, Kind, Object, Schemas,
};

/// A custom attribute as the realm defines it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Definition {
    pub name: String,
    pub label: String,
    /// `string`, `integer`, `boolean`, `date`, `email`, `uri` or `dn`.
    pub syntax: String,
    pub multi: bool,
    pub description: String,
}

/// What the realm's attribute policy is asked
/// (`common/attribute_policy`, `ldap/person_editor`).
pub trait RealmAttributes: Send + Sync {
    /// The realm's custom attributes.
    fn definitions(&self) -> Vec<Definition>;
    /// The attributes a person must have, and whether that is enforced.
    fn required(&self) -> Option<Vec<String>>;
    /// `personEditor.checkCreateValues()`: the values as they are stored,
    /// or why they are not values of the attribute.
    fn check_values(
        &self,
        name: &str,
        values: &[String],
    ) -> Result<Vec<String>, String>;
}

/// What a resource says about the custom attributes: the ones it may
/// change, and the values it gives.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CustomValues {
    pub window: Vec<String>,
    pub values: Vec<(String, Vec<String>)>,
}

/// Which verb a resource arrived by. Leaving the extension out of a PUT
/// means something different from leaving it out of the others.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verb {
    Create,
    Replace,
    Modify,
}

const NOT_ASKED_OF_SCIM: [&str; 2] = ["uid", "cn"];

/// One realm's custom attributes, read once for a request.
#[derive(Debug, Clone)]
pub struct RealmSchema {
    definitions: Vec<Definition>,
    required: Option<Vec<String>>,
    schemas: Schemas,
}

fn note(syntax: &str) -> &'static str {
    match syntax {
        "integer" => "A whole number.",
        "boolean" => "true or false.",
        "date" => "A date, YYYY-MM-DD (YYYYMMDD is accepted too).",
        "email" => "An email address.",
        "uri" => {
            "An http or https URL, optionally followed by a space and a label."
        }
        "dn" => "A distinguished name.",
        _ => "Text.",
    }
}

// A definition as a SCIM attribute, or nothing where its name is not one
// RFC 7643 section 2.1 allows.
fn attribute(one: &Definition) -> Option<Attribute> {
    let allowed =
        |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '$';
    if !one.name.chars().all(allowed) {
        tracing::debug!("{} is not a SCIM attribute name", one.name);
        return None;
    }
    let more = if one.description.is_empty() {
        String::new()
    } else {
        format!(" — {}", one.description)
    };
    Some(Attribute {
        name: one.name.clone(),
        kind: match one.syntax.as_str() {
            "integer" => Kind::Integer,
            "boolean" => Kind::Boolean,
            _ => Kind::String,
        },
        multi_valued: one.multi,
        description: format!(
            "{}{more} {} (stored as the directory attribute {}).",
            one.label,
            note(&one.syntax),
            one.name
        ),
        required: false,
        case_exact: false,
        mutability: "readWrite".to_string(),
        returned: "default".to_string(),
        uniqueness: "none".to_string(),
        direction: Direction::Both,
        canonical_values: None,
        reference_types: None,
        sub_attributes: Vec::new(),
        shadow: false,
    })
}

// One stored value as the JSON the attribute's type is.
fn scim_value(syntax: &str, value: &str) -> Option<Value> {
    let text = js::trim(value);
    if text.is_empty() {
        return None;
    }
    match syntax {
        "boolean" => Some(json!(text.eq_ignore_ascii_case("true"))),
        "integer" => {
            let n = js::to_number(text);
            is_safe_integer(n).then(|| js::number(n))
        }
        "date" => {
            let digits =
                text.len() == 8 && text.bytes().all(|b| b.is_ascii_digit());
            Some(if digits {
                json!(format!("{}-{}-{}", &text[..4], &text[4..6], &text[6..]))
            } else {
                json!(text)
            })
        }
        _ => Some(json!(text)),
    }
}

fn is_safe_integer(n: f64) -> bool {
    n.fract() == 0.0 && n.abs() <= 9_007_199_254_740_991.0
}

impl RealmSchema {
    /// Reads the realm's definitions and policy.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn read(realm: &dyn RealmAttributes) -> RealmSchema {
        let definitions: Vec<Definition> = realm
            .definitions()
            .into_iter()
            .map(|mut one| {
                if one.label.is_empty() {
                    one.label.clone_from(&one.name);
                }
                if one.syntax.is_empty() {
                    one.syntax = "string".to_string();
                }
                one
            })
            .collect();
        let schemas = Schemas::with_custom(
            definitions.iter().filter_map(attribute).collect(),
        );
        RealmSchema {
            definitions,
            required: realm.required(),
            schemas,
        }
    }

    // A hot path: a field access, so no span.
    /// The realm's schemas.
    pub fn schemas(&self) -> &Schemas {
        &self.schemas
    }

    /// `toScim()`: an entry's custom attributes, or nothing where it holds
    /// none.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn to_scim(&self, attributes: &Attributes) -> Option<Object> {
        let mut out = Object::new();
        for one in &self.definitions {
            let held = attributes
                .iter()
                .find(|(k, _)| k.to_lowercase() == one.name.to_lowercase());
            let values: Vec<Value> = held
                .into_iter()
                .flat_map(|(_, v)| v)
                .filter_map(|v| scim_value(&one.syntax, v))
                .collect();
            let Some(first) = values.first().cloned() else {
                continue;
            };
            let value = if one.multi {
                Value::Array(values)
            } else {
                first
            };
            out.insert(one.name.clone(), value);
        }
        (!out.is_empty()).then_some(out)
    }

    /// `fromScim()`: what a resource says about the custom attributes, or
    /// nothing where it says nothing.
    ///
    /// `raw` is the body as the client sent it. A PUT that names the
    /// extension and gives it nothing clears it; one that never names it
    /// leaves it alone, and the resource read through the schema looks the
    /// same in both.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn from_scim(
        &self,
        data: &Value,
        verb: Verb,
        raw: Option<&Value>,
        realm: &dyn RealmAttributes,
    ) -> Result<Option<CustomValues>, String> {
        if self.definitions.is_empty() {
            return Ok(None);
        }
        let urn = custom_schema();
        let extension = data.get(urn);
        if verb == Verb::Replace && extension.is_none() && !named(raw) {
            return Ok(None);
        }
        let mut out = CustomValues::default();
        for one in &self.definitions {
            out.window.push(one.name.clone());
            let given = extension.and_then(|e| e.get(&one.name));
            let list = match given {
                None | Some(Value::Null) => Vec::new(),
                Some(Value::Array(items)) => items.clone(),
                Some(single) => vec![single.clone()],
            };
            let mut texts = Vec::new();
            for value in &list {
                let whole = value
                    .as_f64()
                    .filter(|_| value.is_number())
                    .is_some_and(is_safe_integer);
                if one.syntax == "integer" && !whole {
                    return Err(format!(
                        "The value for {urn}:{} is not a whole number a JSON \
                         number carries exactly (at most 2^53 - 1 either \
                         way).",
                        one.name
                    ));
                }
                if one.syntax == "boolean" {
                    let word = if js::truthy(value) { "TRUE" } else { "FALSE" };
                    texts.push(word.to_string());
                } else if !value.is_null() {
                    let text = js::string(value);
                    if !js::trim(&text).is_empty() {
                        texts.push(text);
                    }
                }
            }
            if texts.is_empty() {
                continue;
            }
            let values = realm
                .check_values(&one.name, &texts)
                .map_err(|e| format!("{e} ({urn}:{})", one.name))?;
            if !values.is_empty() {
                out.values.push((one.name.clone(), values));
            }
        }
        Ok(Some(out))
    }

    fn definition(&self, lower: &str) -> Option<&Definition> {
        self.definitions
            .iter()
            .find(|d| d.name.to_lowercase() == lower)
    }

    // What the realm's policy requires, as places in the schemas.
    fn required_places(&self) -> Places {
        let mut out = Places::default();
        let Some(names) = &self.required else {
            return out;
        };
        for name in names {
            let lower = name.to_lowercase();
            if NOT_ASKED_OF_SCIM.contains(&lower.as_str()) {
                continue;
            }
            if let Some(custom) = self.definition(&lower) {
                out.add(custom_schema(), &custom.name);
                out.custom = true;
                continue;
            }
            let mut mapped = false;
            for row in &Mapping::get().user {
                let stored = matches!(
                    row.kind,
                    RowKind::Single | RowKind::Multi | RowKind::Complex
                );
                if !stored || row.ldap.to_lowercase() != lower {
                    continue;
                }
                mapped = true;
                let own = Schemas::built_in().user.id.as_str();
                let (urn, path) = if row.extension {
                    row.scim.rsplit_once(':').unwrap_or((own, &row.scim))
                } else {
                    (own, row.scim.as_str())
                };
                let first = path.split('.').next().unwrap_or(path);
                out.add(urn, first);
                out.add(urn, path);
                if let Some(kind) = &row.value_type {
                    out.notes.push((
                        urn.to_string(),
                        first.to_string(),
                        format!("one of type \"{kind}\" ({})", row.ldap),
                    ));
                }
            }
            if !mapped {
                out.unmapped.push(name.clone());
            }
        }
        out
    }

    /// `publishSchemas()`: `/Schemas`' answer, one document or a list, as
    /// this realm publishes it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn publish_schemas(&self, mut answer: Value) -> Value {
        let places = self.required_places();
        if self.definitions.is_empty() {
            if let Some(Value::Array(list)) = answer.get_mut("Resources") {
                list.retain(|doc| {
                    doc.get("id").and_then(Value::as_str)
                        != Some(custom_schema())
                });
                let count = json!(list.len());
                if answer.get("itemsPerPage").is_some() {
                    answer["itemsPerPage"] = count.clone();
                }
                answer["totalResults"] = count;
            }
        }
        for_each_document(&mut answer, |doc| places.mark(doc));
        answer
    }

    /// `publishResourceTypes()`: `/ResourceTypes`' answer, as this realm
    /// publishes it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn publish_resource_types(&self, mut answer: Value) -> Value {
        let none = self.definitions.is_empty();
        let required = !none && self.required_places().custom;
        if !none && !required {
            return answer;
        }
        for_each_document(&mut answer, |doc| {
            let list = doc.get_mut("schemaExtensions");
            let Some(Value::Array(list)) = list else {
                return;
            };
            let custom = |one: &Value| {
                one.get("schema").and_then(Value::as_str)
                    == Some(custom_schema())
            };
            if none {
                list.retain(|one| !custom(one));
            } else {
                for one in list.iter_mut().filter(|one| custom(one)) {
                    one["required"] = json!(true);
                }
            }
        });
        answer
    }
}

fn for_each_document(answer: &mut Value, mut act: impl FnMut(&mut Value)) {
    if let Some(Value::Array(list)) = answer.get_mut("Resources") {
        list.iter_mut().for_each(act);
        return;
    }
    act(answer);
}

// Whether a body names the extension, as an object or by a member.
fn named(raw: Option<&Value>) -> bool {
    let urn = custom_schema().to_lowercase();
    let prefix = format!("{urn}:");
    raw.and_then(Value::as_object).is_some_and(|map| {
        map.keys().any(|k| {
            let k = k.to_lowercase();
            k == urn || k.starts_with(&prefix)
        })
    })
}

/// `applyTo()`: the custom attributes a resource said, over the entry's.
#[tracing::instrument(level = "debug", skip_all)]
pub fn apply_to(attributes: &mut Attributes, converted: &CustomValues) {
    attributes.retain(|name, _| {
        let lower = name.to_lowercase();
        !converted.window.iter().any(|w| w.to_lowercase() == lower)
    });
    for (name, values) in &converted.values {
        attributes.insert(name.clone(), values.clone());
    }
}

#[derive(Debug, Default)]
struct Places {
    paths: Vec<(String, String)>,
    // Schema, attribute, and what is required of it.
    notes: Vec<(String, String, String)>,
    unmapped: Vec<String>,
    custom: bool,
}

fn named_in<'d>(
    list: Option<&'d mut Value>,
    name: &str,
) -> Option<&'d mut Value> {
    list?.as_array_mut()?.iter_mut().find(|one| {
        one.get("name")
            .and_then(Value::as_str)
            .is_some_and(|n| n.to_lowercase() == name.to_lowercase())
    })
}

fn append(doc: &mut Value, more: &str) {
    let held = js::or_empty(doc.get("description"));
    doc["description"] = json!(held + more);
}

impl Places {
    fn add(&mut self, urn: &str, path: &str) {
        let place = (urn.to_string(), path.to_string());
        if !self.paths.contains(&place) {
            self.paths.push(place);
        }
    }

    fn mark(&self, doc: &mut Value) {
        let urn = js::or_empty(doc.get("id"));
        for (_, path) in self.paths.iter().filter(|(u, _)| *u == urn) {
            let mut parts = path.split('.');
            let first = parts.next().unwrap_or_default();
            let Some(top) = named_in(doc.get_mut("attributes"), first) else {
                continue;
            };
            if let Some(second) = parts.next() {
                let sub = named_in(top.get_mut("subAttributes"), second);
                if let Some(sub) = sub {
                    sub["required"] = json!(true);
                }
                continue;
            }
            top["required"] = json!(true);
            let notes: Vec<&str> = self
                .notes
                .iter()
                .filter(|(u, name, _)| *u == urn && name == first)
                .map(|(_, _, note)| note.as_str())
                .collect();
            if !notes.is_empty() {
                let listed = notes.join(", and ");
                append(top, &format!(" This realm requires {listed}."));
            }
        }
        if urn == Schemas::built_in().user.id && !self.unmapped.is_empty() {
            let many = if self.unmapped.len() > 1 {
                "them"
            } else {
                "it"
            };
            append(
                doc,
                &format!(
                    " This realm's attribute policy also requires {}, which \
                     no SCIM member carries, so a User created over SCIM here \
                     is refused (400 invalidValue) until the policy stops \
                     requiring {many}.",
                    self.unmapped.join(", ")
                ),
            );
        }
    }
}
