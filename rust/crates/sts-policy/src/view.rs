// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! DIRECTORY > POLICIES AS IT IS DRAWN (`admin_views.ts`'s
//! `policiesViewAsync()`): every kind with its profile in force, its rows,
//! its schema and its named policies, and what one kind alone has to say.
//!
//! `missing`, how many people lack what the attribute policy requires, is
//! always null, as Node answers over a directory in the store: it would be a
//! walk of every person, and `missingFilter` finds them.

use serde_json::{json, Map, Value};

use crate::describe::{describe, PROSE};
use crate::js::{self, Object};
use crate::kinds::attributes::{
    AttributePolicy, ALWAYS_REQUIRED, MAX_DEFINITIONS,
};
use crate::kinds::authn::AuthnPolicy;
use crate::kinds::common::defaults_of;
use crate::kinds::locale::LocalePolicy;
use crate::kinds::passkey::PasskeyPolicy;
use crate::kinds::password::PasswordPolicy;
use crate::kinds::post_login::PostLoginPolicy;
use crate::kinds::service_account::ServiceAccountPolicy;
use crate::ports::{OfferedRow, Ports};
use crate::registry::{PolicyKind, KINDS};
use crate::selection::Holders;
use crate::tables::{self, Field};

const DEFAULT: &str = "default";

/// The profile of a kind by its name, as `module.read(name)` answers it.
#[tracing::instrument(level = "debug", skip(ports))]
pub fn read(ports: Ports, realm: &str, kind: &str, name: &str) -> Value {
    let named = Some(name);
    match kind {
        "password" => PasswordPolicy::new(ports).read(realm, named),
        "authn" => AuthnPolicy::new(ports).read(realm, named),
        "serviceAccount" => ServiceAccountPolicy::new(ports).read(realm, named),
        "passkey" => PasskeyPolicy::new(ports).read(realm, named),
        "locale" => LocalePolicy::new(ports).read(realm, named),
        "attributes" => AttributePolicy::new(ports).read(realm, &json!(name)),
        _ => PostLoginPolicy::new(ports).read(realm, named),
    }
}

/// `module.FIELDS`.
#[tracing::instrument(level = "debug")]
pub fn fields(kind: &str) -> &'static [Field] {
    match kind {
        "password" => PasswordPolicy::fields(),
        "authn" => AuthnPolicy::fields(),
        "serviceAccount" => ServiceAccountPolicy::fields(),
        "passkey" => PasskeyPolicy::fields(),
        "locale" => LocalePolicy::fields(),
        "attributes" => AttributePolicy::fields(),
        _ => PostLoginPolicy::fields(),
    }
}

/// The rows of a profile and no other member: what an audit row records of
/// a change.
#[tracing::instrument(level = "debug", skip(profile))]
pub fn values_of(kind: &str, profile: &Value) -> Value {
    let rows = fields(kind).iter();
    rows.filter_map(|f| Some((f.key.clone(), profile.get(&f.key)?.clone())))
        .collect::<Map<String, Value>>()
        .into()
}

fn list(ports: Ports, realm: &str, kind: &str) -> Vec<Value> {
    match kind {
        "password" => PasswordPolicy::new(ports).list(realm),
        "authn" => AuthnPolicy::new(ports).list(realm),
        "serviceAccount" => ServiceAccountPolicy::new(ports).list(realm),
        "passkey" => PasskeyPolicy::new(ports).list(realm),
        "locale" => LocalePolicy::new(ports).list(realm),
        "attributes" => AttributePolicy::new(ports).list(realm),
        _ => PostLoginPolicy::new(ports).list(realm),
    }
}

fn named_by(ports: Ports, realm: &str, kind: &str, name: &str) -> Value {
    let named = json!(name);
    let holders: Holders = match kind {
        "password" => PasswordPolicy::new(ports).named_by(realm, name),
        "authn" => AuthnPolicy::new(ports).named_by(realm, &named),
        "serviceAccount" => {
            ServiceAccountPolicy::new(ports).named_by(realm, &named)
        }
        "passkey" => PasskeyPolicy::new(ports).named_by(realm, name),
        "locale" => LocalePolicy::new(ports).named_by(realm, name),
        "attributes" => {
            let (holders, complete) =
                AttributePolicy::new(ports).named_by_people(realm, &named);
            let mut out = holders.json();
            out["peopleComplete"] = json!(complete);
            return out;
        }
        _ => PostLoginPolicy::new(ports).named_by(realm, name),
    };
    holders.json()
}

fn references(kind: &str) -> Value {
    let held: &[(&str, &str)] = match kind {
        "password" => &PasswordPolicy::REFERENCES,
        "authn" => &AuthnPolicy::REFERENCES,
        "serviceAccount" => &ServiceAccountPolicy::REFERENCES,
        "passkey" => &PasskeyPolicy::REFERENCES,
        "locale" => &LocalePolicy::REFERENCES,
        "attributes" => &AttributePolicy::REFERENCES,
        _ => &PostLoginPolicy::REFERENCES,
    };
    js::object(held.iter().map(|(k, v)| (*k, json!(v))).collect())
}

/// One row of the field table; a member the row does not have is absent.
fn field_row(field: &Field, profile: &Value, own: bool) -> Value {
    let mut out = json!({
        "key": field.key, "attribute": field.attribute, "label": field.label,
        "type": field.kind, "unit": field.unit.as_deref().unwrap_or(""),
        "empty": field.empty.as_deref().unwrap_or(""),
        "default": field.dflt, "value": profile[&field.key],
        "source": profile["sources"][&field.key], "what": field.what });
    if !field.values.is_empty() {
        out["values"] = json!(field.values);
    }
    let mut put = |name: &str, value: Option<Value>| {
        if let Some(value) = value {
            out[name] = value;
        }
    };
    put("min", field.min.map(Value::from));
    put("max", field.max.map(Value::from));
    if own {
        put("mechanism", field.mechanism.clone().map(Value::from));
        put("role", field.role.clone().map(Value::from));
        put("email", Some(json!(field.email)));
    }
    out
}

/// `policyKindMember(kind)`.
fn member(ports: Ports, realm: &str, kind: &PolicyKind) -> Value {
    let profile = read(ports, realm, kind.id, DEFAULT);
    let table = tables::table(&format!("policy.{}", kind.id));
    let defaults = match kind.id {
        "passkey" => PasskeyPolicy::new(ports).defaults(realm),
        id => defaults_of(fields(id)),
    };
    let rows: Vec<Value> = fields(kind.id)
        .iter()
        .map(|f| field_row(f, &profile, true))
        .collect();
    let mut out = json!({
        "rules": describe(ports, realm, kind.id, &profile),
        "defaults": defaults, "fields": rows, "schema": table.schema,
        "profile": profile });
    if kind.id == "authn" {
        // Its named policies are its own (`authn_extras()`).
        return out;
    }
    out["selectors"] = table.selectors.iter().map(|s| json!(s.key)).collect();
    out["references"] = references(kind.id);
    out["named"] = list(ports, realm, kind.id)
        .iter()
        .filter(|one| one["name"] != DEFAULT)
        .map(|one| named_row(ports, realm, kind.id, one))
        .collect();
    out
}

fn named_row(
    ports: Ports,
    realm: &str,
    kind: &'static str,
    p: &Value,
) -> Value {
    let name = js::or_empty(p.get("name"));
    let listed = |key: &str| match &p[key] {
        Value::Array(held) => json!(held),
        _ => json!([]),
    };
    let rows: Vec<Value> = fields(kind)
        .iter()
        .map(|f| field_row(f, p, false))
        .collect();
    let mut row = json!({
        "name": name, "dn": p["dn"], "description": p["description"],
        "selectApplications": listed("selectApplications"),
        "selectGroups": listed("selectGroups"),
        "precedence": p["precedence"],
        "namedBy": named_by(ports, realm, kind, &name),
        "rules": describe(ports, realm, kind, p), "fields": rows });
    if let (true, Some(values)) = (kind == "passkey", p.as_object()) {
        let held = PasskeyPolicy::registration_rows(values);
        row["registrationAlgorithms"] = json!(held.registration_algorithms);
        row["registrationMode"] = json!(held.registration_mode);
    }
    row
}

fn put_all(member: &mut Value, extras: Value) {
    if let (Some(into), Value::Object(from)) = (member.as_object_mut(), extras)
    {
        into.extend(from);
    }
}

fn password_extras() -> Value {
    let prose = &PROSE["view"];
    json!({
        "generator": {
            "module": "common/crypto.js randomString()", "version": "",
            "source": prose["generatorSource"],
            "pools": prose["generatorPools"], "excluded": ["\"", "`"],
            "drawsUntil": prose["generatorDrawsUntil"] },
        "doors": prose["doors"], "notDoors": prose["notDoors"] })
}

fn authn_extras(ports: Ports, realm: &str, member: &mut Value) {
    let policy = AuthnPolicy::new(ports);
    let usable = ports.env.mail_available(realm);
    let why = if usable {
        json!("")
    } else {
        PROSE["view"]["mailWhy"].clone()
    };
    let profile = member["profile"].clone();
    let table = AuthnPolicy::fields();
    for (row, field) in member["fields"]
        .as_array_mut()
        .into_iter()
        .flatten()
        .zip(table)
    {
        let disabled = field.email && !usable;
        row["disabled"] = json!(disabled);
        row["disabledWhy"] = if disabled { why.clone() } else { json!("") };
        let Some(target) = field.follows.as_deref().filter(|f| !f.is_empty())
        else {
            continue;
        };
        row["follows"] = json!(target);
        row["followsLabel"] = json!(table
            .iter()
            .find(|f| f.key == target)
            .map_or(target.trim_start_matches("setting:"), |f| &f.label));
        row["following"] = json!(AuthnPolicy::following(&profile, &field.key));
    }
    let what = |id: &str| {
        PROSE["mechanisms"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|m| m["id"] == id)
            .map_or(Value::Null, |m| m["what"].clone())
    };
    let mechanisms: Vec<Value> = AuthnPolicy::mechanisms()
        .iter()
        .map(|m| {
            let on = |takes: Option<bool>, primary| {
                takes.map(|_| {
                    policy.allows(realm, &m.id, primary, Some(&profile))
                })
            };
            let primary = on(m.primary, true);
            let second = on(m.second_factor, false);
            let offered = primary == Some(true) || second == Some(true);
            json!({ "id": m.id, "label": m.label, "email": m.email,
                    "primary": primary, "secondFactor": second,
                    "active": offered && (!m.email || usable),
                    "what": what(&m.id) })
        })
        .collect();
    let named: Vec<Value> = policy
        .named(realm)
        .iter()
        .map(|one| {
            let mut row = one.json();
            row["namedBy"] = named_by(ports, realm, "authn", &one.name);
            row
        })
        .collect();
    let (firsts, seconds) = ports.env.authn_vocabularies();
    let extras = json!({
        "from": profile["from"], "inherited": profile["inherited"],
        "mail": { "usable": usable, "why": why },
        "nistWarning": PROSE["nistWarning"], "mechanisms": mechanisms,
        "selectors": ["precedence"], "references": references("authn"),
        "named": named,
        "vocabulary": { "mechanisms": firsts, "secondFactors": seconds } });
    put_all(member, extras);
}

/// The attributes the person editor offers a profile (`offered()`): the
/// schema's and the catalogue's, the realm's own, then `uid` and `mail`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn offered(
    custom: &[crate::kinds::attributes::Definition],
) -> Vec<OfferedRow> {
    let text = |row: &Value, key: &str| js::or_empty(row.get(key));
    let (managed, mut out): (Vec<OfferedRow>, Vec<OfferedRow>) = PROSE
        ["offered"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|row| OfferedRow {
            name: text(row, "name"),
            label: text(row, "label"),
            schema: text(row, "schema"),
            custom: false,
        })
        .partition(|row| row.name == "uid" || row.name == "mail");
    for one in custom {
        let taken = out
            .iter()
            .chain(&managed)
            .any(|held| held.name.eq_ignore_ascii_case(&one.name));
        if !taken && !one.name.to_lowercase().starts_with("sts") {
            out.push(OfferedRow {
                name: one.name.clone(),
                label: one.label.clone(),
                schema: format!("custom attribute ({})", one.syntax),
                custom: true,
            });
        }
    }
    out.extend(managed);
    out
}

/// `catalogue()`: every attribute a person here may be given, and which are
/// required.
fn catalogue(ports: Ports, realm: &str, required: &[String]) -> Value {
    let rows = match ports.env.offered_attributes(realm) {
        Ok(rows) => rows,
        Err(why) => {
            tracing::debug!("the person editor could not be asked: {why}");
            ALWAYS_REQUIRED
                .iter()
                .map(|name| OfferedRow {
                    name: name.to_string(),
                    label: name.to_string(),
                    schema: "RFC 4519".into(),
                    custom: false,
                })
                .collect()
        }
    };
    let mut seen = std::collections::HashSet::new();
    rows.iter()
        .filter(|row| seen.insert(row.name.to_lowercase()))
        .map(|row| {
            let is = |one: &str| one.eq_ignore_ascii_case(&row.name);
            json!({ "name": row.name, "label": row.label,
                    "schema": row.schema, "custom": row.custom,
                    "locked": ALWAYS_REQUIRED.iter().any(|one| is(one)),
                    "required": required.iter().any(|one| is(one)) })
        })
        .collect()
}

fn attribute_extras(
    ports: Ports,
    realm: &str,
    count: Option<Option<usize>>,
) -> Value {
    let policy = AttributePolicy::new(ports);
    let required = policy.required(realm, None);
    let absent: String =
        required.iter().map(|one| format!("(!({one}=*))")).collect();
    let custom: Vec<Value> =
        policy.definitions(realm).iter().map(|d| d.json()).collect();
    json!({
        "enforced": policy.enforced(realm),
        "alwaysRequired": ALWAYS_REQUIRED,
        "catalogue": catalogue(ports, realm, &required),
        "required": required, "custom": custom,
        "maxCustom": MAX_DEFINITIONS, "syntaxes": PROSE["syntaxes"],
        "missingFilter": format!("(|{absent})"),
        "missingAsked": count.is_some(),
        "missing": count.flatten(),
        "actions": { "define": "define-person-attribute",
                     "update": "update-person-attribute",
                     "remove": "remove-person-attribute" } })
}

/// What the page asks beside the policies themselves.
#[derive(Debug, Clone)]
pub struct Asked {
    /// `mode.current()`.
    pub mode: String,
    /// `missing=count`: how many people lack an attribute their profile
    /// requires, `Some(None)` where they could not be counted.
    pub missing: Option<Option<usize>>,
    /// The learned clients' member (`passkey_clients.view()`).
    pub clients: Value,
}

/// `policiesViewAsync()` before its profiles are paged: the page, and every
/// row of `profiles`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn policies(
    ports: Ports,
    realm: &str,
    asked: Asked,
) -> (Value, Vec<Value>) {
    let enforced = ports.env.verifies_credentials(realm);
    let said = if enforced { "enforced" } else { "notEnforced" };
    let mut out = json!({
        "mode": asked.mode, "actions": crate::registry::actions(),
        "enforced": enforced, "enforcement": PROSE["view"][said] });
    let (mut kinds, mut rows) = (Vec::new(), Vec::new());
    for kind in &KINDS {
        let mut held = member(ports, realm, kind);
        match kind.id {
            "password" => put_all(&mut held, password_extras()),
            "authn" => authn_extras(ports, realm, &mut held),
            "attributes" => put_all(
                &mut held,
                attribute_extras(ports, realm, asked.missing),
            ),
            "passkey" => held["clients"] = asked.clients.clone(),
            _ => {}
        }
        out[kind.id] = held;
        let profiles = list(ports, realm, kind.id);
        let mut actions = vec![kind.save_action(), kind.reset_action()];
        actions.extend(kind.extra_actions.iter().map(|one| one.action.into()));
        kinds.push(json!({
            "id": kind.id, "label": kind.label, "container": kind.container,
            "governs": kind.governs, "tabbed": kind.tabbed,
            "profiles": profiles.len(), "actions": actions }));
        rows.extend(profiles.iter().map(|one| {
            json!({ "kind": kind.id, "name": one["name"],
                    "stored": one["stored"],
                    "inherited": one["inherited"] == true, "dn": one["dn"],
                    "problems": one["problems"] })
        }));
    }
    out["kinds"] = json!(kinds);
    (out, rows)
}

/// `newPolicyJson({ kind })`: the kinds a policy can be made of, and the
/// fields the one named takes.
#[tracing::instrument(level = "debug", skip(ports))]
pub fn new_form(ports: Ports, realm: &str, wanted: &str) -> Value {
    let offered = KINDS.iter().filter(|kind| kind.tabbed);
    let kind = offered.clone().find(|kind| kind.id == js::trim(wanted));
    let field = |name: &str, required: bool| json!({ "name": name, "required": required });
    let mut create = Vec::new();
    if let Some(kind) = kind {
        create = match kind.id {
            "authn" => vec![
                field("name", true),
                field("description", false),
                field("precedence", false),
                field("mechanisms", false),
                field("secondFactors", false),
            ],
            _ => vec![
                field("profile", true),
                field("precedence", false),
                field("description", false),
            ],
        };
        if kind.id != "authn" {
            for (row, refused) in refused_empty(ports, realm, kind.id) {
                create.push(field(&row.key, !row.optional && refused));
            }
        }
    }
    json!({
        "kinds": offered
            .map(|kind| json!({ "id": kind.id, "label": kind.label }))
            .collect::<Vec<_>>(),
        "kind": kind.map(|kind| kind.id),
        "createFields": create,
    })
}

/// `fieldsRefusedEmpty()`: which of a kind's fields its save refuses empty.
/// Several take an empty value and mean something by it, so the kind's own
/// check is asked: the default profile as it stands, then with one field
/// emptied.
fn refused_empty(
    ports: Ports,
    realm: &str,
    kind: &str,
) -> Vec<(&'static Field, bool)> {
    let current = read(ports, realm, kind, "default");
    let rows = fields(kind);
    let mut base = Object::new();
    for row in rows {
        let value = match current.get(&row.key) {
            Some(Value::Array(all)) => {
                all.iter().map(js::text).collect::<Vec<_>>().join(", ")
            }
            Some(Value::Null) | None => String::new(),
            Some(one) => js::text(one),
        };
        base.insert(row.key.clone(), json!(value));
    }
    let as_it_stands = problems(ports, realm, kind, &base);
    let emptied = rows.iter().map(|row| {
        let mut body = base.clone();
        body.insert(row.key.clone(), json!(""));
        (row, problems(ports, realm, kind, &body) > as_it_stands)
    });
    emptied.collect()
}

fn problems(ports: Ports, realm: &str, kind: &str, body: &Object) -> usize {
    let body = Some(body);
    match kind {
        "password" => {
            let policy = PasswordPolicy::new(ports);
            policy.validate(realm, body, "default").1.len()
        }
        "serviceAccount" => {
            let policy = ServiceAccountPolicy::new(ports);
            policy.validate(realm, body).1.len()
        }
        "passkey" => PasskeyPolicy::new(ports).validate(realm, body).1.len(),
        "locale" => LocalePolicy::new(ports).validate(body).1.len(),
        "attributes" => {
            AttributePolicy::new(ports).validate(realm, body).1.len()
        }
        _ => PostLoginPolicy::validate(body).1.len(),
    }
}
