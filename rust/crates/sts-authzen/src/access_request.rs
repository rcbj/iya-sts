// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE ACCESS REQUEST AND APPROVAL PROFILE'S RULES
//! (`authzen/authzen_access_request.ts`, #1180), as far as they need no
//! store, no signature and no clock of their own:
//!
//! * here, what a denial's advice asks for ([`terms_of`]) and which members
//!   of a question an approval is bound to ([`bound`], [`relevant`],
//!   [`same_tuple`]);
//! * [`merge`], what two copies of one task become;
//! * [`asked`], what a submission asks for, and who it says is acting;
//! * [`deliveries`], when a callback is sent, tried again and given up;
//! * [`shown`], every answer that is drawn from a task.
//!
//! A task, a denial and a bundle are the rows Node keeps, member for
//! member, so the two services read one store.

pub mod asked;
pub mod deliveries;
pub mod merge;
pub mod shown;

use serde_json::{json, Map, Value};
use sts_xacml::datatypes::utf16_order;
use sts_xacml::js::{js_slice, js_trim};
use sts_xacml::value::js_number_string;

use crate::model;

pub const ADVICE_ID: &str = "urn:sts:xacml:advice:access-request";
pub const CAPABILITY: &str = "urn:openid:authzen:capability:access-request";
pub const REQUESTS_PATH: &str = "/access/v1/access-requests";
pub const SCHEMA_PATH: &str = "/access/v1/access-requests/schema";
pub const CATALOGS_PATH: &str = "/access/v1/access-requests/catalogs";
pub const FORM_PATH: &str = "/portal/access-request";
pub const BUNDLE_PREFIX: &str = "arb_";

/// The `typ` claims of the three documents this service signs for the
/// profile.
pub const DENIAL_TYPE: &str = "authzen-access-request-denial";
pub const APPROVAL_TYPE: &str = "authzen-access-request-approval";
pub const CALLBACK_TYPE: &str = "authzen-access-request-callback";

pub const PENDING: &str = "pending";
pub const APPROVED: &str = "approved";

/// How long a finished task and a denial are kept, in seconds.
pub const RETENTION_S: i64 = 86_400;
/// How far two clocks may disagree about a denial's end.
pub const SKEW_S: i64 = 30;
pub const MAX_ID: usize = 128;
pub const MAX_TEXT: usize = 1024;
pub const MAX_URL: usize = 2048;
const MAX_LIST: usize = 32;

/// The context members that are the protocol's own, never bound.
const MACHINERY: [&str; 7] = [
    "access_request",
    "evaluation_id",
    "evaluated_at",
    "reason",
    "approval",
    "application",
    "supported_obligations",
];

/// The states of a task, in the model's order. `partial` is a bundle's.
#[tracing::instrument(level = "debug")]
pub fn states() -> Vec<&'static str> {
    let all = model::values_of("task-handle", "status").into_iter();
    all.filter(|one| *one != "partial").collect()
}

/// The states a task ends in, each an event a callback may ask for.
#[tracing::instrument(level = "debug")]
pub fn events() -> Vec<&'static str> {
    states().into_iter().skip(1).collect()
}

/// `instant(ms)`: an RFC 3339 instant of whole seconds.
// Hot path (several in each answer): no span.
pub fn instant(at_s: i64) -> String {
    chrono::DateTime::from_timestamp(at_s, 0)
        .map(sts_core::time::iso_seconds)
        .unwrap_or_default()
}

/// The second an instant names: RFC 3339, or its date alone, or without its
/// offset, which is UTC here.
// Hot path: no span.
pub fn second_of(text: &str) -> Option<i64> {
    use chrono::{DateTime, NaiveDate, NaiveDateTime};
    let read = DateTime::parse_from_rfc3339(text).map(|at| at.timestamp());
    let bare = || NaiveDateTime::parse_from_str(text, "%Y-%m-%dT%H:%M:%S%.f");
    let day = || NaiveDate::parse_from_str(text, "%Y-%m-%d");
    read.or_else(|_| bare().map(|at| at.and_utc().timestamp()))
        .or_else(|_| {
            day()
                .map(|on| on.and_time(Default::default()).and_utc())
                .map(|at| at.timestamp())
        })
        .ok()
        .filter(|at| *at > 0)
}

/// What a realm turned on of the profile and its companions. Every companion
/// is off with the profile.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Switches {
    pub enabled: bool,
    pub display: bool,
    pub form: bool,
    pub catalogs: bool,
    pub item_fields: bool,
    pub scopes: bool,
    pub actor: bool,
    pub actor_routing: bool,
    pub actor_assertions: bool,
    pub bulk: bool,
    pub bulk_callbacks: bool,
    pub standing: bool,
    pub signals: bool,
}

impl Switches {
    /// By how each setting reads: a companion's only with the profile on.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn of(is_on: impl Fn(&str) -> bool) -> Switches {
        let enabled = is_on("authzen.accessRequests");
        let on = |key: &str| enabled && is_on(key);
        let (catalogs, actor, bulk) = (
            on("authzen.accessRequestCatalogs"),
            on("authzen.accessRequestActor"),
            on("authzen.accessRequestBulk"),
        );
        Switches {
            enabled,
            display: on("authzen.accessRequestDisplay"),
            form: on("authzen.accessRequestForm"),
            catalogs,
            item_fields: catalogs
                && on("authzen.accessRequestCatalogItemFields"),
            scopes: catalogs && on("authzen.accessRequestCatalogScopes"),
            actor,
            actor_routing: actor && on("authzen.accessRequestActorRouting"),
            actor_assertions: actor
                && on("authzen.accessRequestActorAssertions"),
            bulk,
            bulk_callbacks: bulk && on("authzen.accessRequestBulkCallbacks"),
            standing: on("authzen.accessRequestStandingCallbacks"),
            signals: on("authzen.accessRequestSignals"),
        }
    }
}

/// A member's text, '' where it has none.
// Hot path: no span.
pub fn text(value: &Value) -> String {
    value.as_str().unwrap_or("").to_string()
}

/// `String(value || '')` of a member that may be no text.
// Hot path: no span.
pub fn said(value: &Value) -> String {
    sts_xacml::js::js_text(value)
}

/// `Number(value) || 0`, in whole seconds.
// Hot path: no span.
pub fn whole(value: &Value) -> i64 {
    value
        .as_i64()
        .or_else(|| value.as_f64().map(|n| n as i64))
        .unwrap_or(0)
}

/// The texts of a list.
// Hot path: no span.
pub fn texts(value: &Value) -> Vec<String> {
    let all = value.as_array().into_iter().flatten();
    all.filter_map(|one| one.as_str().map(str::to_string))
        .collect()
}

/// `canonical()`: JSON with every object's members sorted, which is how two
/// values are compared.
// Hot path (every comparison of two values): no span.
pub fn canonical(value: &Value) -> String {
    let mut out = String::new();
    write(value, &mut out);
    out
}

fn write(value: &Value, out: &mut String) {
    match value {
        Value::Array(all) => {
            out.push('[');
            for (i, one) in all.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write(one, out);
            }
            out.push(']');
        }
        Value::Object(members) => {
            let mut names: Vec<&String> = members.keys().collect();
            names.sort_by(|a, b| utf16_order(a, b));
            out.push('{');
            for (i, name) in names.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&Value::String(name.clone()).to_string());
                out.push(':');
                write(&members[name], out);
            }
            out.push('}');
        }
        Value::Number(n) => {
            out.push_str(&n.as_f64().map(js_number_string).unwrap_or_default())
        }
        other => out.push_str(&other.to_string()),
    }
}

/// `bound(name, value)`: the members of an entity an approval is bound to.
/// A subject's `act` is who asks for it, not who it is.
#[tracing::instrument(level = "debug", skip(value))]
pub fn bound(name: &str, value: &Value) -> Value {
    let Some(given) = value.as_object() else {
        return value.clone();
    };
    let named = model::field_names("evaluation", name);
    let mut out: Map<String, Value> = given
        .iter()
        .filter(|(key, _)| named.contains(&key.as_str()))
        .map(|(key, one)| (key.clone(), one.clone()))
        .collect();
    let properties = out.get_mut("properties").and_then(Value::as_object_mut);
    if let Some(properties) = properties.filter(|_| name == "subject") {
        properties.shift_remove("act");
        if properties.is_empty() {
            out.shift_remove("properties");
        }
    }
    Value::Object(out)
}

/// `relevant(context, members)`: the context members the policy named as
/// ones its answer depends on.
#[tracing::instrument(level = "debug", skip_all)]
pub fn relevant(context: &Value, members: &[String]) -> Value {
    let given = context.as_object();
    let named = members.iter().filter_map(|name| {
        let value = given?.get(name)?;
        (!MACHINERY.contains(&name.as_str()))
            .then(|| (name.clone(), value.clone()))
    });
    Value::Object(named.collect())
}

/// What `binding_hash` is made over.
#[tracing::instrument(level = "debug", skip_all)]
pub fn binding_input(
    subject: &Value,
    resource: &Value,
    action: &Value,
    context: &Value,
) -> Value {
    let context = if context.is_object() {
        context.clone()
    } else {
        json!({})
    };
    json!({ "subject": subject, "resource": resource, "action": action,
            "context": context })
}

/// `sameTuple()`: whether a question is about what was approved. `stored`
/// holds the bound entities and `members` names its context's.
#[tracing::instrument(level = "debug", skip_all)]
pub fn same_tuple(stored: &Value, given: &Value, members: &[String]) -> bool {
    differs(stored, given, members).is_none()
}

/// The first part of a question that is not what was denied; `context` for
/// a member of it.
#[tracing::instrument(level = "debug", skip_all)]
pub fn differs(
    stored: &Value,
    given: &Value,
    members: &[String],
) -> Option<&'static str> {
    let entity = ["subject", "resource", "action"].into_iter().find(|name| {
        canonical(&bound(name, &given[*name])) != canonical(&stored[*name])
    });
    entity.or_else(|| {
        let empty = json!({});
        let held = Some(&stored["context"]).filter(|one| !one.is_null());
        let asked = relevant(&given["context"], members);
        (canonical(&asked) != canonical(held.unwrap_or(&empty)))
            .then_some("context")
    })
}

/// A list a term adds to: each once, short, and not without end.
fn add(list: &mut Vec<String>, one: &str) {
    if !one.is_empty()
        && list.len() < MAX_LIST
        && !list.iter().any(|held| held == one)
    {
        list.push(js_slice(one, 256));
    }
}

fn first(held: &mut String, one: &str, most: usize) {
    if held.is_empty() {
        *held = js_slice(one, most);
    }
}

fn part(one: Option<&str>, most: usize) -> String {
    js_slice(js_trim(one.unwrap_or("")), most)
}

/// The terms as they are gathered.
#[derive(Default)]
struct Terms {
    roles: Vec<String>,
    groups: Vec<String>,
    owners: bool,
    actor_owners: bool,
    max_seconds: i64,
    emergency: bool,
    context_members: Vec<String>,
    template: String,
    reason: String,
    title: String,
    description: String,
    /// Whether the policy names a catalog, whatever is left of it.
    has_catalog: bool,
    /// Each value with its label.
    entitlements: Vec<(String, String)>,
    /// The entitlement each is under, its value and its label.
    scopes: Vec<(String, String, String)>,
    risks: Vec<(String, String)>,
    item_owners: Vec<(String, String)>,
}

impl Terms {
    fn take(&mut self, name: &str, text: &str) {
        match name {
            "approver-role" => add(&mut self.roles, text),
            "approver-group" => add(&mut self.groups, text),
            "approver-owners" => self.owners |= text == "true",
            "approver-actor-owners" => self.actor_owners |= text == "true",
            "max-approval-seconds" => {
                let n = text.parse::<f64>().unwrap_or(0.0);
                let n = if n.is_finite() { n.floor() as i64 } else { 0 };
                if n > 0 && (self.max_seconds == 0 || n < self.max_seconds) {
                    self.max_seconds = n;
                }
            }
            "emergency" => self.emergency |= text == "true",
            "context-member" => add(&mut self.context_members, text),
            "template" => first(&mut self.template, text, 128),
            "reason" => first(&mut self.reason, text, 128),
            "display-title" => first(&mut self.title, text, 256),
            "display-description" => {
                first(&mut self.description, text, MAX_TEXT);
            }
            "entitlement" => self.entitlement(text),
            "entitlement-scope" => self.scope(text),
            "entitlement-risk" => Terms::of_item(&mut self.risks, text, 64),
            "entitlement-owner" => {
                Terms::of_item(&mut self.item_owners, text, 256);
            }
            _ => {}
        }
    }

    // `value|label`.
    fn entitlement(&mut self, text: &str) {
        self.has_catalog = true;
        let (value, label) = text.split_once('|').unwrap_or((text, ""));
        let value = part(Some(value), MAX_ID);
        let mut label = part(Some(label), 256);
        if label.is_empty() {
            label.clone_from(&value);
        }
        if !value.is_empty()
            && self.entitlements.len() < MAX_LIST
            && !self.entitlements.iter().any(|(held, _)| *held == value)
        {
            self.entitlements.push((value, label));
        }
    }

    // `entitlement|value|label`.
    fn scope(&mut self, text: &str) {
        let mut parts = text.splitn(3, '|');
        let under = part(parts.next(), MAX_ID);
        let value = part(parts.next(), MAX_ID);
        let mut label = part(parts.next(), 256);
        if label.is_empty() {
            label.clone_from(&value);
        }
        let is_held =
            |(u, v, _): &(String, String, String)| *u == under && *v == value;
        if !under.is_empty()
            && !value.is_empty()
            && self.scopes.len() < MAX_LIST
            && !self.scopes.iter().any(is_held)
        {
            self.scopes.push((under, value, label));
        }
    }

    fn of_item(into: &mut Vec<(String, String)>, text: &str, most: usize) {
        let Some((value, what)) = text.split_once('|') else {
            return;
        };
        let (value, what) = (part(Some(value), MAX_ID), part(Some(what), most));
        if !value.is_empty()
            && !what.is_empty()
            && !into.iter().any(|(held, _)| *held == value)
        {
            into.push((value, what));
        }
    }

    // As the row and the binding token carry them: a member nothing was
    // said of is left out where Node leaves it out.
    fn json(self) -> Value {
        let mut out = json!({
            "roles": self.roles, "groups": self.groups,
            "owners": self.owners, "maxSeconds": self.max_seconds,
            "emergency": self.emergency,
            "contextMembers": self.context_members,
            "template": self.template, "reason": self.reason
        });
        if !self.title.is_empty() {
            out["displayTitle"] = json!(self.title);
        }
        if !self.description.is_empty() {
            out["displayDescription"] = json!(self.description);
        }
        if self.actor_owners {
            out["actorOwners"] = json!(true);
        }
        let of = |list: &[(String, String)], value: &str| {
            let found = list.iter().find(|(held, _)| held == value);
            found.map(|(_, what)| what.clone())
        };
        let items: Vec<Value> = self
            .entitlements
            .iter()
            .map(|(value, label)| {
                let mut one = json!({ "value": value, "label": label });
                if let Some(risk) = of(&self.risks, value) {
                    one["risk"] = json!(risk);
                }
                if let Some(owner) = of(&self.item_owners, value) {
                    one["owner"] = json!(owner);
                }
                one
            })
            .collect();
        let scopes: Vec<Value> = self
            .scopes
            .iter()
            .filter(|(under, _, _)| {
                self.entitlements.iter().any(|(value, _)| value == under)
            })
            .map(|(under, value, label)| {
                json!({ "entitlement": under, "value": value,
                        "label": label })
            })
            .collect();
        if self.has_catalog {
            out["entitlements"] = Value::Array(items);
        }
        if !scopes.is_empty() {
            out["entitlementScopes"] = Value::Array(scopes);
        }
        out
    }
}

/// `termsOf(advice)`: how a denial may be requested, by the advice of the
/// policy that denied it. `None` is a denial nobody may request. The advice
/// is an [`crate::map::Outcome`]'s.
#[tracing::instrument(level = "debug", skip_all)]
pub fn terms_of(advice: &[Value]) -> Option<Value> {
    let mut found = advice.iter().filter(|one| one["id"] == ADVICE_ID);
    let first = found.next()?;
    let mut terms = Terms::default();
    for one in std::iter::once(first).chain(found) {
        for a in one["attributes"].as_array().into_iter().flatten() {
            let id = a["id"].as_str().unwrap_or("");
            let name = id
                .strip_prefix(ADVICE_ID)
                .and_then(|rest| rest.strip_prefix(':'));
            if let Some(name) = name {
                terms.take(name, js_trim(a["value"].as_str().unwrap_or("")));
            }
        }
    }
    Some(terms.json())
}

/// How many seconds the terms, the request and the realm leave an approval,
/// from `now`: the least of them.
#[tracing::instrument(level = "debug", skip(terms))]
pub fn approved_until(
    terms: &Value,
    requested_until: i64,
    now: i64,
    realm_most_s: i64,
    emergency_s: Option<i64>,
) -> i64 {
    let most = whole(&terms["maxSeconds"]);
    [
        Some(now.saturating_add(realm_most_s)),
        (most > 0).then(|| now.saturating_add(most)),
        (requested_until > now).then_some(requested_until),
        emergency_s.map(|most| now.saturating_add(most)),
    ]
    .into_iter()
    .flatten()
    .min()
    .unwrap_or(now)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn advice(all: &[(&str, &str)]) -> Vec<Value> {
        let attributes: Vec<Value> = all
            .iter()
            .map(|(id, value)| {
                json!({ "id": format!("{ADVICE_ID}:{id}"), "value": value })
            })
            .collect();
        vec![json!({ "id": ADVICE_ID, "attributes": attributes })]
    }

    #[test]
    fn a_denial_without_the_advice_is_nobodys_to_request() {
        assert_eq!(terms_of(&[]), None);
        let other = json!({ "id": "urn:other", "attributes": [] });
        assert_eq!(terms_of(&[other]), None);
    }

    #[test]
    fn the_shorter_of_two_maxima_stands() {
        let said = advice(&[
            ("max-approval-seconds", "600"),
            ("max-approval-seconds", "60"),
            ("max-approval-seconds", "-5"),
            ("max-approval-seconds", "inf"),
        ]);
        assert_eq!(terms_of(&said).unwrap()["maxSeconds"], 60);
    }

    #[test]
    fn an_approval_ends_at_the_least_of_its_limits() {
        let terms = json!({ "maxSeconds": 60 });
        assert_eq!(approved_until(&terms, 0, 100, 3600, None), 160);
        assert_eq!(approved_until(&terms, 130, 100, 3600, None), 130);
        assert_eq!(approved_until(&terms, 0, 100, 3600, Some(10)), 110);
        assert_eq!(approved_until(&json!({}), 50, 100, 30, None), 130);
    }

    #[test]
    fn who_asks_for_a_subject_is_not_bound() {
        let given = json!({ "type": "user", "id": "a", "stray": 1,
            "properties": { "act": { "sub": "x" } } });
        assert_eq!(
            bound("subject", &given),
            json!({ "type": "user", "id": "a" })
        );
    }

    #[test]
    fn another_action_is_another_question() {
        let stored = json!({ "subject": { "type": "user", "id": "a" },
            "resource": { "type": "doc", "id": "1" },
            "action": { "name": "read" }, "context": { "ip": "1" } });
        let members = ["ip".to_string()];
        let mut given = stored.clone();
        given["context"]["other"] = json!(1);
        assert!(same_tuple(&stored, &given, &members));
        given["context"]["ip"] = json!("2");
        assert_eq!(differs(&stored, &given, &members), Some("context"));
        given["action"]["name"] = json!("write");
        assert_eq!(differs(&stored, &given, &members), Some("action"));
    }
}
