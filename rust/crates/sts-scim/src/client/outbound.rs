// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The resource an entry is sent as: `outboundUser()`, the custom
//! attributes a service provider defines, and what a PUT clears.

use indexmap::IndexMap;
use serde_json::{json, Map, Value};
use sts_core::errors::{codes, ErrorCode};
use sts_directory::Entry;

use super::provider::{CustomMember, Discovered};
use super::rules::missing_required;
use super::{Owned, What};
use crate::js;
use crate::map::{prune, to_scim_user, Locations};
use crate::realm_schema::{RealmAttributes, RealmSchema};

type Object = Map<String, Value>;

pub const USER_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
pub const GROUP_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";
pub const ENTERPRISE_SCHEMA: &str =
    "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User";
pub const CUSTOM_SCHEMA: &str =
    "urn:ietf:params:scim:schemas:extension:iya-sts:2.0:CustomAttributes";
const USER_EXTENSIONS: [&str; 2] = [ENTERPRISE_SCHEMA, CUSTOM_SCHEMA];

const MOST_SAFE: f64 = 9_007_199_254_740_991.0;

/// `customValue()`: a value as the type the service provider gives it, or
/// nothing where it is not one.
#[tracing::instrument(level = "debug", skip(value))]
pub fn custom_value(kind: &str, value: &Value) -> Option<Value> {
    if value.is_null() {
        return None;
    }
    let text = js::string(value);
    let text = js::trim(&text);
    let shaped = |t: &str| {
        t.len() == 10
            && t.bytes().enumerate().all(|(at, b)| match at {
                4 | 7 => b == b'-',
                _ => b.is_ascii_digit(),
            })
    };
    match kind {
        "integer" => {
            let digits = text.strip_prefix('-').unwrap_or(text);
            let plain = !digits.is_empty()
                && digits.bytes().all(|b| b.is_ascii_digit());
            let n = match value.as_f64() {
                Some(n) => n,
                None if plain => js::to_number(text),
                None => return None,
            };
            (n.fract() == 0.0 && n.abs() <= MOST_SAFE).then(|| js::number(n))
        }
        "decimal" => {
            let n = match value.as_f64() {
                Some(n) => n,
                None if text.is_empty() => return None,
                None => js::to_number(text),
            };
            n.is_finite().then(|| js::number(n))
        }
        "boolean" => match text.to_ascii_lowercase().as_str() {
            "true" => Some(json!(true)),
            "false" => Some(json!(false)),
            _ => None,
        },
        "dateTime" if shaped(text) => Some(json!(format!("{text}T00:00:00Z"))),
        "dateTime" => {
            let dated = text.get(..10).is_some_and(shaped)
                && text[10..].starts_with('T');
            dated.then(|| json!(text))
        }
        _ => (!text.is_empty()).then(|| json!(text)),
    }
}

// The entry's custom attributes the service provider defines too.
fn custom_of(
    entry: &Entry,
    realm: &dyn RealmAttributes,
    found: &Discovered,
) -> Option<Object> {
    if !found.custom.offered {
        return None;
    }
    let there: IndexMap<String, &CustomMember> = found
        .custom
        .members
        .iter()
        .map(|m| (m.name.to_lowercase(), m))
        .collect();
    let held = RealmSchema::read(realm)
        .to_scim(&entry.attributes)
        .unwrap_or_default();
    let mut out = Object::new();
    for local in realm.definitions() {
        let Some(remote) = there.get(&local.name.to_lowercase()) else {
            continue;
        };
        // Several values are not sent where one is taken.
        if local.multi && !remote.multi_valued {
            continue;
        }
        let values = match held.get(&local.name) {
            None => continue,
            Some(Value::Array(list)) => list.clone(),
            Some(one) => vec![one.clone()],
        };
        let mut values: Vec<Value> = values
            .iter()
            .filter_map(|v| custom_value(&remote.kind, v))
            .collect();
        if values.is_empty() {
            continue;
        }
        let value = if remote.multi_valued {
            Value::Array(values)
        } else {
            values.swap_remove(0)
        };
        out.insert(remote.name.clone(), value);
    }
    (!out.is_empty()).then_some(out)
}

/// `outboundUser()`: the User a person is sent as.
///
/// `manager` answers the id the service provider has for the person a DN
/// names, where it has one; a manager it does not know is left out. **No
/// password is ever in it**, and nor are the ids and groups this service
/// gives.
#[tracing::instrument(level = "debug", skip_all, fields(dn = entry.dn))]
pub fn user(
    entry: &Entry,
    user_name: &str,
    uuid: &str,
    realm: &dyn RealmAttributes,
    found: &Discovered,
    manager: impl Fn(&str) -> Option<String>,
) -> Value {
    let nowhere = Locations {
        users: String::new(),
        groups: String::new(),
    };
    let resource = prune(&to_scim_user(entry, &[], &nowhere, user_name));
    let mut out = Object::new();
    let mut enterprise = Object::new();
    for (name, value) in resource.as_object().into_iter().flatten() {
        match name.as_str() {
            "schemas" | "id" | "meta" | "groups" | "password" => {}
            ENTERPRISE_SCHEMA => {
                if let Value::Object(more) = value {
                    enterprise.extend(more.clone());
                }
            }
            other if other.starts_with("urn:") => {
                let own = other
                    .strip_prefix(ENTERPRISE_SCHEMA)
                    .and_then(|rest| rest.strip_prefix(':'));
                if let Some(own) = own {
                    enterprise.insert(own.to_string(), value.clone());
                }
            }
            _ => {
                out.insert(name.clone(), value.clone());
            }
        }
    }
    let named = enterprise
        .get("manager")
        .and_then(|m| m.get("value"))
        .filter(|v| js::truthy(v))
        .map(js::string);
    if let Some(dn) = named {
        match manager(&dn) {
            Some(id) => {
                enterprise
                    .insert("manager".to_string(), json!({ "value": id }));
            }
            None => {
                enterprise.shift_remove("manager");
            }
        }
    }
    let mut schemas = vec![json!(USER_SCHEMA)];
    let mut extensions = Object::new();
    if !enterprise.is_empty() {
        schemas.push(json!(ENTERPRISE_SCHEMA));
        let value = Value::Object(enterprise);
        extensions.insert(ENTERPRISE_SCHEMA.to_string(), value);
    }
    if let Some(custom) = custom_of(entry, realm, found) {
        schemas.push(json!(CUSTOM_SCHEMA));
        extensions.insert(CUSTOM_SCHEMA.to_string(), Value::Object(custom));
    }
    out.insert("schemas".to_string(), Value::Array(schemas));
    out.append(&mut extensions);
    out.insert("externalId".to_string(), json!(uuid));
    Value::Object(out)
}

fn names_schema(body: &Value, schema: &str) -> bool {
    body.get("schemas")
        .and_then(Value::as_array)
        .is_some_and(|list| list.iter().any(|one| one == schema))
}

// Names an extension in `schemas`, and has it there.
fn extend(body: &mut Value, schema: &str) {
    if let Some(list) = body.get_mut("schemas").and_then(Value::as_array_mut) {
        list.push(json!(schema));
    }
    if let Some(body) = body.as_object_mut() {
        body.entry(schema.to_string()).or_insert_with(|| json!({}));
    }
}

/// `unsendable()`: why a resource would be refused, so that it is not sent.
/// An extension the service provider requires, and this service has, is
/// added empty.
#[tracing::instrument(level = "debug", skip(found, body))]
pub fn unsendable(
    found: &Discovered,
    what: What,
    body: &mut Value,
) -> Option<(ErrorCode, String)> {
    let kind = what.as_str();
    if let Some(missing) = missing_required(what, body) {
        return Some((
            codes::STS_SCIMC_0030,
            format!(
                "the {kind} has no {missing}, which RFC 7643 requires; \
                 nothing was sent"
            ),
        ));
    }
    let mut unknown: Vec<&str> = Vec::new();
    for schema in found.required(what) {
        if names_schema(body, schema) {
            continue;
        }
        let custom = found.custom.offered && found.custom.why.is_empty();
        let ours = what == What::User
            && (schema == ENTERPRISE_SCHEMA
                || (schema == CUSTOM_SCHEMA && custom));
        if ours {
            extend(body, schema);
        } else {
            unknown.push(schema);
        }
    }
    if unknown.is_empty() {
        return None;
    }
    Some((
        codes::STS_SCIMC_0029,
        format!(
            "the service provider's {kind} resource type requires the \
             extension {}, which this client has no values for; nothing was \
             sent",
            unknown.join(", ")
        ),
    ))
}

/// `ownedOf()`: the members a resource gives a value.
#[tracing::instrument(level = "debug", skip_all)]
pub fn owned_of(body: &Value) -> IndexMap<String, Owned> {
    let mut out = IndexMap::new();
    let mut note = |key: String, value: &Value| match value {
        Value::Null => {}
        Value::Array(list) if list.is_empty() => {}
        Value::Array(_) => {
            out.insert(key, Owned::Many);
        }
        _ => {
            out.insert(key, Owned::One);
        }
    };
    for (name, value) in body.as_object().into_iter().flatten() {
        if name == "schemas" || name == "externalId" {
            continue;
        }
        if USER_EXTENSIONS.contains(&name.as_str()) {
            for (sub, value) in value.as_object().into_iter().flatten() {
                note(format!("{name}:{sub}"), value);
            }
            continue;
        }
        note(name.clone(), value);
    }
    out
}

// Whether a member may be cleared: any but a custom attribute the service
// provider no longer defines.
fn clearable(found: &Discovered, key: &str) -> bool {
    let own = key
        .strip_prefix(CUSTOM_SCHEMA)
        .and_then(|rest| rest.strip_prefix(':'));
    let Some(own) = own else {
        return true;
    };
    let own = own.to_lowercase();
    let there = &found.custom;
    there.offered && there.members.iter().any(|m| m.name.to_lowercase() == own)
}

/// `withClears()`: the resource, with a null or an empty list for every
/// member that was sent before and has no value now.
#[tracing::instrument(level = "debug", skip_all)]
pub fn with_clears(
    body: &Value,
    owned: &IndexMap<String, Owned>,
    found: &Discovered,
) -> Value {
    let mut out = body.clone();
    for (key, how) in owned {
        let empty = match how {
            Owned::Many => json!([]),
            Owned::One => Value::Null,
        };
        let urn = USER_EXTENSIONS.iter().find_map(|urn| {
            Some((*urn, key.strip_prefix(urn)?.strip_prefix(':')?))
        });
        let Some((urn, sub)) = urn else {
            if let Some(out) = out.as_object_mut() {
                out.entry(key.clone()).or_insert(empty);
            }
            continue;
        };
        let there = out.get(urn).is_some_and(|ext| ext.get(sub).is_some());
        if there || !clearable(found, key) {
            continue;
        }
        if !names_schema(&out, urn) {
            extend(&mut out, urn);
        }
        out[urn][sub] = empty;
    }
    out
}

/// `ownedAfter()`: what is owned once a resource was replaced: what it gave,
/// and what could not be cleared.
#[tracing::instrument(level = "debug", skip_all)]
pub fn owned_after(
    body: &Value,
    before: &IndexMap<String, Owned>,
    found: &Discovered,
) -> IndexMap<String, Owned> {
    let mut out = owned_of(body);
    for (key, how) in before {
        if !out.contains_key(key) && !clearable(found, key) {
            out.insert(key.clone(), *how);
        }
    }
    out
}
