// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What a SCIM resource is in terms of LDAP attributes, in both directions
//! (`scim/scim_map.ts`). The tables are the model's; this reads them.
//!
//! It touches no directory: it is handed an entry and hands back a
//! resource, or the reverse. Three of `scim_map.ts`'s decisions are easy to
//! undo by accident, so they are repeated here:
//!
//!   * **A PUT replaces only what SCIM maps.** Everything else on the entry
//!     is carried through, because a client cannot send back what it never
//!     knew about.
//!   * **`active` is the account's lock** (`pwdAccountLockedTime`), and a
//!     resource that does not say `active` leaves the lock as it was: a
//!     client that never sends the member must not re-enable an account an
//!     administrator disabled.
//!   * **The mapping is total.** Whatever entry it is handed, it answers a
//!     resource; one entry that could not be one would make every other
//!     person in a list unreadable.

use std::sync::OnceLock;

use serde::Deserialize;
use serde_json::{json, Value};
use sts_directory::{Attributes, DomainMap, Entry, FromOptions};

use crate::js;
use crate::schema::{Attribute, Kind, Object, ResourceKind, Schemas};

/// The permanent lock of draft-behera-ldap-password-policy.
const LOCKED: &str = "000001010000Z";

/// What an entry carries that is not stored from a resource.
const NOT_STORED: [&str; 3] = ["entrydn", "createtimestamp", "modifytimestamp"];

/// How a row's value is stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RowKind {
    Single,
    Bool,
    Complex,
    Multi,
    Lock,
    Links,
    Members,
    Derived,
}

/// One row of the mapping: a SCIM member and the LDAP attribute it is in.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Row {
    pub scim: String,
    pub ldap: String,
    pub kind: RowKind,
    #[serde(rename = "type")]
    pub value_type: Option<String>,
    pub parent: Option<String>,
    #[serde(default)]
    pub extension: bool,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub schema: String,
    #[serde(default)]
    pub note: String,
    #[serde(default)]
    pub section: Option<String>,
    #[serde(default)]
    pub transform: Option<String>,
    #[serde(default)]
    pub also_clears: Vec<String>,
}

/// Both mapping tables.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct Mapping {
    pub user: Vec<Row>,
    pub group: Vec<Row>,
}

impl Mapping {
    // A hot path: a constant once read, so no span.
    /// The model's tables.
    pub fn get() -> &'static Mapping {
        static READ: OnceLock<Mapping> = OnceLock::new();
        #[derive(Deserialize)]
        struct Model {
            mapping: Mapping,
        }
        READ.get_or_init(|| {
            serde_json::from_str::<Model>(include_str!("generated/scim.json"))
                .unwrap_or_else(|e| panic!("the generated SCIM model: {e}"))
                .mapping
        })
    }

    /// `describeMapping()`: the tables as a page and `/admin-api/scim`
    /// publish them.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn describe(&self) -> Value {
        let rows = |rows: &[Row]| -> Vec<Value> {
            rows.iter().map(Row::describe).collect()
        };
        json!({ "user": rows(&self.user), "group": rows(&self.group) })
    }
}

impl Row {
    fn describe(&self) -> Value {
        json!({
            "scim": self.scim,
            "ldap": self.ldap,
            "kind": match self.kind {
                RowKind::Single => "single",
                RowKind::Bool => "bool",
                RowKind::Complex => "complex",
                RowKind::Multi => "multi",
                RowKind::Lock => "lock",
                RowKind::Links => "links",
                RowKind::Members => "members",
                RowKind::Derived => "derived",
            },
            "type": self.value_type,
            "parent": self.parent,
            "extension": self.extension,
            "readOnly": self.read_only,
            "required": self.required,
            "schema": self.schema,
            "note": self.note,
        })
    }

    // The member under its parent: `streetAddress` of
    // `addresses.streetAddress`.
    fn leaf(&self) -> &str {
        self.scim.rsplit('.').next().unwrap_or_default()
    }

    // Where the member is written in a resource: an extension's under the
    // member spelled `urn:…:name`, which is how the schema reads it.
    fn egress(&self) -> Vec<String> {
        if !self.extension {
            return self.scim.split('.').map(str::to_string).collect();
        }
        let (urn, path) = self.scim.rsplit_once(':').unwrap_or_default();
        let mut steps = path.split('.');
        let first = steps.next().unwrap_or_default();
        let mut out = vec![format!("{urn}:{first}")];
        out.extend(steps.map(str::to_string));
        out
    }

    // Where the schema leaves it for reading: an object under the URN.
    fn ingress(&self) -> Vec<String> {
        if !self.extension {
            return self.scim.split('.').map(str::to_string).collect();
        }
        let (urn, path) = self.scim.rsplit_once(':').unwrap_or_default();
        let mut out = vec![urn.to_string()];
        out.extend(path.split('.').map(str::to_string));
        out
    }

    fn to_scim(&self, value: &str) -> String {
        match self.transform.as_deref() {
            Some("postalAddress") => value.replace('$', "\n"),
            _ => value.to_string(),
        }
    }

    fn stored(&self, value: &Value) -> String {
        let text = js::string(value);
        match self.transform.as_deref() {
            Some("postalAddress") => text.replace('\n', "$"),
            _ => text,
        }
    }
}

/// A group a person is in, as a User names it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GroupRef {
    pub dn: String,
    pub cn: String,
    /// The group's SCIM id, where it has one.
    pub id: String,
}

/// A member of a group.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MemberRef {
    pub dn: String,
    pub id: String,
    /// Whether the member is itself a group.
    pub is_group: bool,
    /// Whether an entry is there.
    pub present: bool,
}

/// Where the two resource types are, each ending in `/`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Locations {
    pub users: String,
    pub groups: String,
}

/// What a resource made from an entry comes out as.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Converted {
    pub attributes: Attributes,
    /// The required members that were not sent.
    pub errors: Vec<String>,
}

// The attribute's own values, its name in any case.
fn values<'a>(attributes: &'a Attributes, name: &str) -> &'a [String] {
    let lower = name.to_lowercase();
    attributes
        .iter()
        .find(|(k, _)| k.to_lowercase() == lower)
        .map(|(_, v)| v.as_slice())
        .unwrap_or_default()
}

fn drop_named(attributes: &mut Attributes, name: &str) {
    attributes.retain(|k, _| !k.eq_ignore_ascii_case(name));
}

fn set_path(target: &mut Object, path: &[String], value: Value) {
    let Some((first, rest)) = path.split_first() else {
        return;
    };
    if rest.is_empty() {
        target.insert(first.clone(), value);
        return;
    }
    let held = target.entry(first.clone()).or_insert_with(|| json!({}));
    if let Value::Object(inner) = held {
        set_path(inner, rest, value);
    }
}

// A value a client said: not absent, not null and not empty.
fn said<'v>(source: &'v Value, path: &[String]) -> Option<&'v Value> {
    let mut node = source;
    for step in path {
        node = node.get(step)?;
    }
    (!node.is_null() && !js::string(node).is_empty()).then_some(node)
}

/// `isoFromGeneralizedTime()`: the digits of a time as ISO 8601.
// A hot path: twice per resource, so no span.
pub fn iso_from_time(text: &str) -> Option<String> {
    let digits: String = text.chars().filter(char::is_ascii_digit).collect();
    if digits.len() < 14 {
        return (!text.is_empty()).then(|| text.to_string());
    }
    let iso = format!(
        "{}-{}-{}T{}:{}:{}Z",
        &digits[..4],
        &digits[4..6],
        &digits[6..8],
        &digits[8..10],
        &digits[10..12],
        &digits[12..14]
    );
    Some(if js::date_ms(&iso).is_some() {
        iso
    } else {
        text.to_string()
    })
}

fn field(entry: &Entry, name: &str) -> Option<String> {
    DomainMap::default()
        .field_of(
            "DirectoryEntry",
            name,
            &entry.attributes,
            &FromOptions::default(),
        )
        .unwrap_or_else(|e| {
            tracing::debug!("Caught in field(): {e}");
            None
        })
        .map(|v| js::string(&v))
        .filter(|s| !s.is_empty())
}

/// `scimIdOf()`: the entry's `entryUUID`, or its DN where it has none.
// A hot path: once per resource of every list, so no span.
pub fn scim_id(entry: &Entry) -> String {
    field(entry, "entryUuid").unwrap_or_else(|| entry.dn.clone())
}

// The members a schema has a complex value for, each empty: a filter over a
// member nobody holds then finds nothing, rather than nowhere to look.
fn padding(kind: ResourceKind) -> Object {
    let schema = Schemas::built_in().of(kind);
    let complex = |a: &&Attribute| a.kind == Kind::Complex && !a.shadow;
    schema
        .attributes
        .iter()
        .filter(complex)
        .map(|a| {
            let empty = if a.multi_valued { json!([]) } else { json!({}) };
            (a.name.clone(), empty)
        })
        .collect()
}

fn meta(entry: &Entry, kind: ResourceKind, location: &str) -> Value {
    let at = |name: &str, own: &Option<String>| {
        let time = field(entry, name).or_else(|| own.clone());
        iso_from_time(&time.unwrap_or_default())
    };
    let mut out = Object::new();
    out.insert("resourceType".to_string(), json!(kind.name()));
    if let Some(t) = at("createTimestamp", &entry.created_at) {
        out.insert("created".to_string(), json!(t));
    }
    if let Some(t) = at("modifyTimestamp", &entry.modified_at) {
        out.insert("lastModified".to_string(), json!(t));
    }
    let id = js::encode_uri_component(&scim_id(entry));
    out.insert("location".to_string(), json!(format!("{location}{id}")));
    Value::Object(out)
}

/// `toScimUser()`: the User an entry is.
///
/// `rdn_name` is the directory's own name for the person, for an entry with
/// no `uid`; the DN stands in where there is not even that.
#[tracing::instrument(level = "debug", skip_all, fields(dn = entry.dn))]
pub fn to_scim_user(
    entry: &Entry,
    groups: &[GroupRef],
    at: &Locations,
    rdn_name: &str,
) -> Value {
    let rows = &Mapping::get().user;
    let mut out = Object::new();
    out.insert("schemas".to_string(), json!([Schemas::built_in().user.id]));
    out.insert("id".to_string(), json!(scim_id(entry)));
    out.append(&mut padding(ResourceKind::User));
    out.insert(
        "meta".to_string(),
        meta(entry, ResourceKind::User, &at.users),
    );
    for row in rows.iter().filter(|r| r.extension) {
        if let [first, _, ..] = &row.egress()[..] {
            out.entry(first.clone()).or_insert_with(|| json!({}));
        }
    }
    let mut address = Object::new();
    for row in rows {
        let held = values(&entry.attributes, &row.ldap);
        if row.kind == RowKind::Lock {
            set_path(&mut out, &row.egress(), json!(held.is_empty()));
            continue;
        }
        let Some(first) = held.first() else { continue };
        match row.kind {
            RowKind::Single => {
                let value = json!(row.to_scim(first));
                set_path(&mut out, &row.egress(), value);
            }
            RowKind::Bool => {
                let word = js::trim(first).to_lowercase();
                let yes = ["true", "1", "yes"].contains(&word.as_str());
                set_path(&mut out, &row.egress(), json!(yes));
            }
            RowKind::Complex => {
                address
                    .insert(row.leaf().to_string(), json!(row.to_scim(first)));
            }
            RowKind::Multi => {
                if let Some(Value::Array(list)) = out.get_mut(&row.scim) {
                    list.extend(held.iter().map(
                        |v| json!({ "value": v, "type": row.value_type }),
                    ));
                }
            }
            _ => {}
        }
    }
    let named = out
        .get("userName")
        .and_then(Value::as_str)
        .is_some_and(|n| !js::trim(n).is_empty());
    if !named {
        let name = js::trim(rdn_name);
        let name = if name.is_empty() { &entry.dn } else { name };
        out.insert("userName".to_string(), json!(name));
    }
    if !address.is_empty() {
        address.insert("type".to_string(), json!(only_address_type()));
        if let Some(Value::Array(list)) = out.get_mut("addresses") {
            list.push(Value::Object(address));
        }
    }
    let listed = groups.iter().map(|group| {
        let or_dn = |s: &str| {
            if s.is_empty() {
                group.dn.clone()
            } else {
                s.to_string()
            }
        };
        let mut one = json!({
            "value": or_dn(&group.id),
            "display": or_dn(&group.cn),
            "type": "direct",
        });
        if !group.id.is_empty() && !at.groups.is_empty() {
            let id = js::encode_uri_component(&group.id);
            one["$ref"] = json!(format!("{}{id}", at.groups));
        }
        one
    });
    out.insert("groups".to_string(), Value::Array(listed.collect()));
    Value::Object(out)
}

// The one type the schema gives an address.
fn only_address_type() -> &'static str {
    Schemas::built_in()
        .user
        .attribute("addresses")
        .and_then(|a| a.sub("type"))
        .and_then(|t| t.canonical_values.as_ref())
        .and_then(|v| v.first())
        .map_or("", String::as_str)
}

fn carried(existing: &Attributes) -> Attributes {
    existing
        .iter()
        .filter(|(k, _)| !NOT_STORED.contains(&k.to_lowercase().as_str()))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

fn missing(row: &Row) -> String {
    format!(
        "{} is required ({}) and was not sent.",
        row.scim,
        row.section.as_deref().unwrap_or_default()
    )
}

/// `fromScimUser()`: the attributes a User is stored as, over the ones the
/// entry has already.
#[tracing::instrument(level = "debug", skip_all)]
pub fn from_scim_user(resource: &Value, existing: &Attributes) -> Converted {
    let rows = &Mapping::get().user;
    let mut out = carried(existing);
    let written = |row: &&Row| {
        !row.read_only && !matches!(row.kind, RowKind::Derived | RowKind::Links)
    };
    for row in rows.iter().filter(written) {
        if row.kind != RowKind::Lock {
            drop_named(&mut out, &row.ldap);
        }
    }
    let mut errors: Vec<String> = Vec::new();
    let address = resource
        .get("addresses")
        .and_then(|a| a.get(0))
        .cloned()
        .unwrap_or(Value::Null);
    for row in rows.iter().filter(written) {
        match row.kind {
            RowKind::Lock => {
                let Some(value) = said(resource, &row.ingress()) else {
                    continue;
                };
                if js::string(value).eq_ignore_ascii_case("true") {
                    drop_named(&mut out, &row.ldap);
                } else if values(&out, &row.ldap).is_empty()
                    && !out.keys().any(|k| k.eq_ignore_ascii_case(&row.ldap))
                {
                    out.insert(row.ldap.clone(), vec![LOCKED.to_string()]);
                }
            }
            RowKind::Single => {
                if let Some(value) = said(resource, &row.ingress()) {
                    out.insert(row.ldap.clone(), vec![row.stored(value)]);
                }
            }
            RowKind::Bool => {
                if let Some(value) = said(resource, &row.ingress()) {
                    let yes = js::string(value).eq_ignore_ascii_case("true");
                    let word = if yes { "TRUE" } else { "FALSE" };
                    out.insert(row.ldap.clone(), vec![word.to_string()]);
                }
            }
            RowKind::Complex => {
                if let Some(value) = said(&address, &[row.leaf().to_string()]) {
                    out.insert(row.ldap.clone(), vec![row.stored(value)]);
                }
            }
            RowKind::Multi => {
                // A null is not a value, and there is nothing to store it as.
                let empty = resource
                    .get(&row.scim)
                    .and_then(Value::as_array)
                    .is_some_and(|l| l.iter().any(Value::is_null));
                let first = format!("{} holds a null", row.scim);
                if empty && !errors.iter().any(|e| e.starts_with(&first)) {
                    errors.push(format!("{first}, which is not a value."));
                }
                let distinct = distinct_values(resource, row, rows);
                if !distinct.is_empty() {
                    out.insert(row.ldap.clone(), distinct);
                }
            }
            _ => {}
        }
    }
    let absent = rows
        .iter()
        .filter(|r| r.required)
        .filter(|r| {
            let value = r
                .ingress()
                .iter()
                .try_fold(resource, |node, step| node.get(step));
            js::trim(&js::or_empty(value)).is_empty()
        })
        .map(missing);
    errors.extend(absent);
    Converted {
        attributes: out,
        errors,
    }
}

// The values of a multi-valued member that belong to one row: those of its
// type, and the ones with no type where the row is the member's first. Each
// is stored once, compared without case, as the directory compares them.
fn distinct_values(resource: &Value, row: &Row, rows: &[Row]) -> Vec<String> {
    let first = rows
        .iter()
        .find(|r| r.kind == RowKind::Multi && r.scim == row.scim)
        .is_some_and(|r| r.ldap == row.ldap);
    let wanted = row.value_type.as_deref().unwrap_or("null").to_lowercase();
    let mut seen: Vec<String> = Vec::new();
    let mut out = Vec::new();
    let items = resource.get(&row.scim).and_then(Value::as_array);
    for item in items.into_iter().flatten() {
        let kind = js::or_empty(item.get("type")).to_lowercase();
        if kind != wanted && !(kind.is_empty() && first) {
            continue;
        }
        let value = match item {
            Value::Object(m) => m.get("value").map(js::string),
            _ => None,
        }
        .unwrap_or_default();
        let key = value.to_lowercase();
        if value.is_empty() || seen.contains(&key) {
            continue;
        }
        seen.push(key);
        out.push(value);
    }
    out
}

/// `toScimGroup()`: the Group an entry is.
#[tracing::instrument(level = "debug", skip_all, fields(dn = entry.dn))]
pub fn to_scim_group(
    entry: &Entry,
    members: &[MemberRef],
    at: &Locations,
) -> Value {
    let rows = &Mapping::get().group;
    let first = |scim: &str| {
        rows.iter()
            .find(|r| r.scim == scim)
            .and_then(|r| values(&entry.attributes, &r.ldap).first())
            .filter(|v| !v.is_empty())
            .cloned()
    };
    let mut out = Object::new();
    out.insert("schemas".to_string(), json!([Schemas::built_in().group.id]));
    out.insert("id".to_string(), json!(scim_id(entry)));
    let name = first("displayName").unwrap_or_else(|| entry.dn.clone());
    out.insert("displayName".to_string(), json!(name));
    out.append(&mut padding(ResourceKind::Group));
    out.insert(
        "meta".to_string(),
        meta(entry, ResourceKind::Group, &at.groups),
    );
    if let Some(id) = first("externalId") {
        out.insert("externalId".to_string(), json!(id));
    }
    let listed = members.iter().map(|member| {
        let (kind, place) = if member.is_group {
            ("Group", &at.groups)
        } else {
            ("User", &at.users)
        };
        let id = if member.id.is_empty() {
            &member.dn
        } else {
            &member.id
        };
        let mut one = json!({ "value": id, "type": kind });
        // Never for a member that is not there: the address would be of
        // nothing.
        if !member.id.is_empty() && member.present && !place.is_empty() {
            let id = js::encode_uri_component(&member.id);
            one["$ref"] = json!(format!("{place}{id}"));
        }
        one
    });
    out.insert("members".to_string(), Value::Array(listed.collect()));
    Value::Object(out)
}

/// `fromScimGroup()`: the attributes a Group is stored as, its members as
/// the values the client sent.
#[tracing::instrument(level = "debug", skip_all)]
pub fn from_scim_group(resource: &Value, existing: &Attributes) -> Converted {
    let rows = &Mapping::get().group;
    let mut out = carried(existing);
    let mut errors = Vec::new();
    for row in rows.iter().filter(|r| r.kind != RowKind::Derived) {
        drop_named(&mut out, &row.ldap);
        for name in &row.also_clears {
            drop_named(&mut out, name);
        }
    }
    for row in rows {
        let value = resource.get(&row.scim);
        match row.kind {
            RowKind::Single if row.required => {
                let text = js::or_empty(value);
                let text = js::trim(&text);
                if text.is_empty() {
                    errors.push(missing(row));
                } else {
                    out.insert(row.ldap.clone(), vec![text.to_string()]);
                }
            }
            RowKind::Single => {
                let text = js::or_empty(value);
                if !text.is_empty() {
                    out.insert(row.ldap.clone(), vec![text]);
                }
            }
            RowKind::Members => {
                let members: Vec<String> = value
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .map(|m| {
                        js::trim(&js::or_empty(m.get("value"))).to_string()
                    })
                    .filter(|m| !m.is_empty())
                    .collect();
                if !members.is_empty() {
                    out.insert(row.ldap.clone(), members);
                }
            }
            _ => {}
        }
    }
    if !out.keys().any(|k| k.eq_ignore_ascii_case("objectclass")) {
        out.insert(
            "objectClass".to_string(),
            vec!["top".to_string(), "groupOfNames".to_string()],
        );
    }
    Converted {
        attributes: out,
        errors,
    }
}

/// `prune()`: a resource with nothing empty in it.
// A hot path: once per resource of every answer, so no span.
pub fn prune(resource: &Value) -> Value {
    let Value::Object(map) = resource else {
        return resource.clone();
    };
    let mut out = Object::new();
    for (key, value) in map {
        match value {
            Value::Array(items) if items.is_empty() => {}
            Value::Object(_) => {
                let inner = prune(value);
                if inner.as_object().is_some_and(|m| !m.is_empty()) {
                    out.insert(key.clone(), inner);
                }
            }
            Value::Null => {}
            Value::String(s) if s.is_empty() => {}
            other => {
                out.insert(key.clone(), other.clone());
            }
        }
    }
    Value::Object(out)
}
