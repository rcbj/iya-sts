// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `conditional-access/ca_document.ts`: what an administrator may write,
//! and the document as it is kept.
//!
//! Every error is found, not the first, in Node's words and order.

use serde_json::{json, Value};

use super::{network, time};
use crate::js::{self, get, is_true};

/// What a condition's values are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Double,
    Integer,
    Boolean,
    Text,
    Bag,
    Critical,
    Window,
    Network,
    Attribute,
}

/// `TYPES`: a condition's kind and the operators it takes.
fn kind_of(name: &str) -> Option<(Kind, &'static [&'static str])> {
    const ORDER: &[&str] = &["gt", "gte", "lt", "lte", "eq"];
    const EITHER: &[&str] = &["eq", "in"];
    Some(match name {
        "risk.score" => (Kind::Double, ORDER),
        "freshness" | "session.age" => (Kind::Integer, ORDER),
        "interactive"
        | "mfa.performed"
        | "device.registered"
        | "device.compliant"
        | "federation.federated"
        | "delegation.delegated" => (Kind::Boolean, &["eq"]),
        "risk.indicator" | "audience" | "scope" | "amr" | "identity.group"
        | "identity.role" | "signal.type" => (Kind::Bag, EITHER),
        "risk.indicator.critical" => (Kind::Critical, EITHER),
        "time.window" => (Kind::Window, &[]),
        "network.cidr" => (Kind::Network, EITHER),
        "identity.attribute" => (Kind::Attribute, EITHER),
        "risk.level"
        | "risk.user"
        | "application.id"
        | "application.classification"
        | "application.sensitivity"
        | "resource.id"
        | "operation"
        | "protocol"
        | "flow"
        | "acr"
        | "mfa.origin"
        | "network.country"
        | "device.platform"
        | "identity.kind"
        | "federation.idp"
        | "delegation.actor" => (Kind::Text, EITHER),
        _ => return None,
    })
}

/// `OPS`.
fn operator(said: &str) -> &'static str {
    match said {
        ">" | "gt" => "gt",
        ">=" | "gte" => "gte",
        "<" | "lt" => "lt",
        "<=" | "lte" => "lte",
        "=" | "==" | "eq" => "eq",
        "in" => "in",
        _ => "",
    }
}

/// `String(value == null ? '' : value).trim()`.
fn trimmed(value: Option<&Value>) -> String {
    js::trim(&js::defined(value)).to_string()
}

/// Whether a member is there and not null.
fn is_said(value: Option<&Value>) -> bool {
    value.is_some_and(|value| !value.is_null())
}

fn is_day(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes.len() == 10
        && bytes.iter().enumerate().all(|(i, b)| match i {
            4 | 7 => *b == b'-',
            _ => b.is_ascii_digit(),
        })
}

/// A finite number.
fn finite(value: Option<&Value>) -> Option<f64> {
    js::number(value).filter(|n| n.is_finite())
}

/// A finite whole number.
fn whole(value: Option<&Value>) -> Option<f64> {
    finite(value).filter(|n| n.fract() == 0.0)
}

fn number_text(n: f64) -> String {
    js::string(Some(&js::json_number(n)))
}

/// The errors found so far.
struct Errors(Vec<String>);

impl Errors {
    fn push(&mut self, error: impl Into<String>) {
        self.0.push(error.into());
    }

    /// `oneOf()`.
    fn one_of(
        &mut self,
        value: Option<&Value>,
        fallback: &str,
        allowed: &[&str],
        label: &str,
    ) -> String {
        if js::defined(value).is_empty() {
            return fallback.to_string();
        }
        let text = trimmed(value).to_lowercase();
        if allowed.contains(&text.as_str()) {
            return text;
        }
        self.push(format!("{label} is one of: {}.", allowed.join(", ")));
        fallback.to_string()
    }

    /// `day()`.
    fn day(&mut self, value: Option<&Value>, label: &str) -> String {
        if js::defined(value).is_empty() {
            return String::new();
        }
        let text = trimmed(value);
        if is_day(&text) {
            return text;
        }
        self.push(format!("{label} is a calendar date, YYYY-MM-DD, in UTC."));
        String::new()
    }
}

/// `scan()`: what no document or context may carry, however deep.
#[tracing::instrument(level = "debug", skip_all)]
pub fn scan(value: &Value) -> Vec<String> {
    let mut errors = Errors(Vec::new());
    walk(value, &mut errors);
    errors.0
}

fn walk(value: &Value, errors: &mut Errors) {
    match value {
        Value::Array(list) => {
            for one in list {
                walk(one, errors);
            }
        }
        Value::Object(members) => {
            for (key, one) in members {
                let low = key.to_lowercase();
                let forbidden =
                    ["password", "token", "secret", "authorization"];
                if forbidden.contains(&low.as_str()) {
                    errors.push(format!(
                        "A document may not carry a \"{key}\" field."
                    ));
                }
                if low == "trusted" && one == &Value::Bool(true) {
                    errors.push(
                        "A document may not claim that it is trusted. Facts \
                         are taken from the server, not from the caller.",
                    );
                }
                walk(one, errors);
            }
        }
        _ => {}
    }
}

fn is_id(text: &str) -> bool {
    let plain = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    let bytes = text.as_bytes();
    (1..=64).contains(&bytes.len())
        && plain(bytes[0])
        && bytes.iter().all(|b| plain(*b) || *b == b'-')
}

/// `check(raw)`: the document as it is kept, or every error in it.
#[tracing::instrument(level = "debug", skip_all)]
pub fn check(raw: Option<&Value>) -> Result<Value, Vec<String>> {
    let mut errors = Errors(raw.map(scan).unwrap_or_default());
    let Some(body @ Value::Object(_)) = raw else {
        errors.push("A policy document is an object.");
        return Err(errors.0);
    };
    let of = |name: &str| get(body, name);
    let id = trimmed(of("id"));
    if !is_id(&id) {
        errors.push(
            "A policy id is one to sixty-four characters: a lower-case \
             letter or digit, then letters, digits or hyphens.",
        );
    }
    let name = trimmed(of("name"));
    if name.is_empty() || js::length(&name) > 200 {
        errors.push("A policy needs a name of at most 200 characters.");
    }
    let modes = ["enforce", "report-only", "audit-only"];
    let mode = errors.one_of(of("mode"), "enforce", &modes, "mode");
    let effects = ["deny", "permit"];
    let effect = errors.one_of(of("effect"), "deny", &effects, "effect");
    let combine = if is_said(of("combine")) {
        trimmed(of("combine")).to_lowercase()
    } else {
        "all".to_string()
    };
    let combine = match combine.as_str() {
        "all" | "and" => "all",
        "any" | "or" => "any",
        _ => {
            errors.push("combine is all or any.");
            "all"
        }
    };
    let on_indeterminate = errors.one_of(
        of("onIndeterminate"),
        "deny",
        &["deny", "continue", "permit"],
        "onIndeterminate",
    );
    let mut priority = 100.0;
    if is_said(of("priority")) {
        match whole(of("priority")) {
            Some(number) => priority = number,
            None => errors.push("priority is a whole number."),
        }
    }
    let not_before = errors.day(of("notBefore"), "notBefore");
    let not_after = errors.day(of("notAfter"), "notAfter");
    let mut zone = "UTC".to_string();
    if !js::defined(of("zone")).is_empty() {
        zone = trimmed(of("zone"));
        if !time::zone_ok(&zone) {
            errors.push(
                "The policy zone is not an IANA time zone. It is not the \
                 server's local zone either: an unrecognised zone is refused.",
            );
        }
    }
    let enabled = of("enabled").is_none_or(|on| is_true(Some(on)));
    if of("enabled").is_some_and(|on| !on.is_boolean()) {
        errors.push("enabled is true or false.");
    }
    let conditions = conditions(of("conditions"), &mut errors);
    let actions = actions(of("actions"), &mut errors);
    let sides = ["subjects", "groups", "roles", "applications", "resources"];
    let assignments =
        lists(of("assignments"), &sides, "assignments", &mut errors);
    let exclusions =
        lists(of("exclusions"), &sides[..2], "exclusions", &mut errors);
    if !errors.0.is_empty() {
        return Err(errors.0);
    }
    Ok(json!({
        "id": id, "name": name, "enabled": enabled, "mode": mode,
        "effect": effect, "priority": js::json_number(priority),
        "notBefore": not_before, "notAfter": not_after, "zone": zone,
        "assignments": assignments, "exclusions": exclusions,
        "combine": combine, "onIndeterminate": on_indeterminate,
        "conditions": conditions, "actions": actions,
    }))
}

/// A list of at most so many, each read by `one`.
fn each(
    value: Option<&Value>,
    label: &str,
    most: usize,
    errors: &mut Errors,
    one: fn(&Value, usize, &mut Errors) -> Option<Value>,
) -> Vec<Value> {
    if !is_said(value) {
        return Vec::new();
    }
    let Some(list) = value.and_then(Value::as_array) else {
        errors.push(format!("{label} is a list."));
        return Vec::new();
    };
    if list.len() > most {
        errors.push(format!("A policy has at most {most} {label}."));
    }
    let read = list.iter().enumerate();
    read.filter_map(|(i, raw)| one(raw, i, errors)).collect()
}

fn conditions(value: Option<&Value>, errors: &mut Errors) -> Vec<Value> {
    each(value, "conditions", 64, errors, condition)
}

fn actions(value: Option<&Value>, errors: &mut Errors) -> Vec<Value> {
    each(value, "actions", 32, errors, action)
}

fn condition(raw: &Value, index: usize, errors: &mut Errors) -> Option<Value> {
    let place = format!("conditions[{index}]");
    if !raw.is_object() {
        errors.push(format!("{place} is an object."));
        return None;
    }
    let of = |name: &str| get(raw, name);
    let name = trimmed(of("type"));
    let Some((kind, operators)) = kind_of(&name) else {
        errors.push(format!("{place} has an unknown type."));
        return None;
    };
    let on_missing = errors.one_of(
        of("onMissing"),
        "unknown",
        &["unknown", "not-applicable", "match", "no-match", "permit"],
        &format!("{place}.onMissing"),
    );
    let negate = is_true(of("negate"));
    if of("negate").is_some_and(|on| !on.is_boolean()) {
        errors.push(format!("{place}.negate is true or false."));
    }
    if kind == Kind::Window {
        let window = window(raw, &place, errors)?;
        return Some(json!({
            "type": name, "op": "", "values": [], "negate": negate,
            "onMissing": on_missing, "window": window,
        }));
    }
    let no_values = match of("values") {
        None => true,
        Some(Value::Array(list)) => list.is_empty(),
        Some(_) => false,
    };
    let any_critical =
        kind == Kind::Critical && no_values && js::defined(of("op")).is_empty();
    let op = if any_critical {
        "in"
    } else {
        let op = operator(&trimmed(of("op")).to_lowercase());
        if !operators.contains(&op) {
            errors.push(format!("{place} does not accept that operator."));
        }
        op
    };
    let values = values(of("values"), kind, &place, errors);
    Some(json!({
        "type": name, "op": op, "values": values, "negate": negate,
        "onMissing": on_missing, "window": null,
    }))
}

fn values(
    raw: Option<&Value>,
    kind: Kind,
    place: &str,
    errors: &mut Errors,
) -> Vec<String> {
    let one;
    let list: &[Value] = match raw {
        None | Some(Value::Null) => &[],
        Some(Value::Array(list)) => list,
        Some(single) => {
            one = [single.clone()];
            &one
        }
    };
    if list.len() > 64 {
        errors.push(format!("{place} has at most 64 values."));
    }
    if list.is_empty() {
        if kind != Kind::Critical {
            errors.push(format!("{place} needs at least one value."));
        }
        return Vec::new();
    }
    let read = list.iter();
    read.filter_map(|raw| match one_value(raw, kind) {
        Ok(text) => Some(text),
        Err(why) => {
            errors.push(format!("{place} {why}"));
            None
        }
    })
    .collect()
}

/// `name=value`, or the two as an object's members.
/// A hot path, so it carries no span (the logging rule's exemption).
pub(super) fn attribute_text(raw: &Value) -> String {
    if raw.is_object() {
        let (name, value) = (get(raw, "name"), get(raw, "value"));
        format!("{}={}", trimmed(name), trimmed(value))
    } else {
        trimmed(Some(raw))
    }
}

fn one_value(raw: &Value, kind: Kind) -> Result<String, &'static str> {
    let some = Some(raw);
    match kind {
        Kind::Boolean => match (raw.as_bool(), raw.as_str()) {
            (Some(true), _) | (_, Some("true")) => Ok("true".to_string()),
            (Some(false), _) | (_, Some("false")) => Ok("false".to_string()),
            _ => Err("takes true or false."),
        },
        Kind::Integer => match whole(some).filter(|n| *n >= 0.0) {
            Some(number) => Ok(number_text(number)),
            None => Err("takes a whole number of seconds."),
        },
        Kind::Double => finite(some).map(number_text).ok_or("takes a number."),
        Kind::Network => match network::named(some) {
            Some(named) => Ok(format!("{}={}", named.name, named.cidr)),
            None => Err("takes a named network, name=address/prefix."),
        },
        Kind::Attribute => {
            let text = attribute_text(raw);
            if text.find('=').is_none_or(|at| at == 0) {
                return Err("takes an attribute as name=value.");
            }
            Ok(text)
        }
        _ => {
            let text = trimmed(some);
            if text.is_empty() || js::length(&text) > 200 {
                return Err("has an empty value.");
            }
            Ok(text)
        }
    }
}

fn window(body: &Value, place: &str, errors: &mut Errors) -> Option<Value> {
    let listed = get(body, "values").and_then(Value::as_array);
    let raw = get(body, "window")
        .filter(|w| w.is_object() || w.is_array())
        .or_else(|| listed.and_then(|list| list.first()));
    let Some(raw) = raw.filter(|raw| raw.is_object()) else {
        errors.push(format!(
            "{place} needs a window, with a zone, a start and an end."
        ));
        return None;
    };
    let of = |name: &str| get(raw, name);
    let zone = trimmed(of("zone"));
    if !time::zone_ok(&zone) {
        errors.push(format!(
            "{place} needs an IANA time zone. A missing zone is not filled \
             from the server clock."
        ));
    }
    let start = time::minutes_of(of("start"));
    let end = time::minutes_of(of("end"));
    if start.is_none() || end.is_none() {
        errors.push(format!(
            "{place} start and end are HH:MM, or minutes from midnight."
        ));
    }
    let mut days: Vec<u32> = Vec::new();
    match of("days") {
        None | Some(Value::Null) => {}
        Some(Value::Array(list)) => {
            for one in list {
                let day = whole(Some(one));
                match day.filter(|day| (0.0..=6.0).contains(day)) {
                    None => errors
                        .push(format!("{place}.days has a day outside 0..6.")),
                    Some(day) if days.contains(&(day as u32)) => {}
                    Some(day) => days.push(day as u32),
                }
            }
        }
        Some(_) => errors.push(format!(
            "{place}.days is a list of days, 0 for Sunday through 6 for \
             Saturday. An empty list is every day."
        )),
    }
    let mut holidays: Vec<String> = Vec::new();
    match of("holidays").filter(|given| js::truthy(Some(given))) {
        None => {}
        Some(Value::Array(list)) => {
            for one in list {
                let text = trimmed(Some(one));
                if !is_day(&text) {
                    errors.push(format!(
                        "{place}.holidays has a date that is not YYYY-MM-DD."
                    ));
                } else if !holidays.contains(&text) {
                    holidays.push(text);
                }
            }
        }
        Some(_) => errors
            .push(format!("{place}.holidays is a list of YYYY-MM-DD dates.")),
    }
    let label = |name: &str| format!("{place}.{name}");
    let polarity = errors.one_of(
        of("polarity"),
        "deny",
        &["deny", "allow"],
        &label("polarity"),
    );
    let on_holiday = errors.one_of(
        of("onHoliday"),
        "match",
        &["match", "skip"],
        &label("onHoliday"),
    );
    let not_before = errors.day(of("notBefore"), &label("notBefore"));
    let not_after = errors.day(of("notAfter"), &label("notAfter"));
    let (start, end) = (start?, end?);
    if zone.is_empty() {
        return None;
    }
    Some(json!({
        "zone": zone, "days": days, "start": start, "end": end,
        "polarity": polarity, "holidays": holidays, "onHoliday": on_holiday,
        "notBefore": not_before, "notAfter": not_after,
    }))
}

fn action(raw: &Value, index: usize, errors: &mut Errors) -> Option<Value> {
    let place = format!("actions[{index}]");
    if !raw.is_object() {
        errors.push(format!("{place} is an object."));
        return None;
    }
    let of = |name: &str| get(raw, name);
    let positive = |name: &str| whole(of(name)).filter(|n| *n > 0.0);
    let name = trimmed(of("type"));
    match name.as_str() {
        "deny" | "revoke-session" => Some(json!({ "type": name })),
        "step-up" => {
            let factor = if is_said(of("factor")) {
                trimmed(of("factor"))
            } else {
                "mfa".to_string()
            };
            if !["mfa", "phr", "acr"].contains(&factor.as_str()) {
                errors.push(format!("{place} factor is mfa, phr or acr."));
                return None;
            }
            Some(json!({ "type": name, "factor": factor,
                         "acr": trimmed(of("acr")) }))
        }
        "restrict-session" => {
            let Some(age) = positive("maxAgeSeconds") else {
                errors.push(format!(
                    "{place} maxAgeSeconds is a positive whole number."
                ));
                return None;
            };
            Some(json!({ "type": name,
                         "maxAgeSeconds": js::json_number(age) }))
        }
        "restrict-token" => {
            let mut lifetime = None;
            if is_said(of("maxLifetimeSeconds")) {
                lifetime = positive("maxLifetimeSeconds");
                if lifetime.is_none() {
                    errors.push(format!(
                        "{place} maxLifetimeSeconds is a positive whole \
                         number."
                    ));
                }
            }
            let mut scopes = None;
            if is_said(of("scopes")) {
                match of("scopes") {
                    Some(Value::Array(list)) => {
                        let named = list.iter().map(|one| trimmed(Some(one)));
                        let named = named.filter(|one| !one.is_empty());
                        scopes = Some(named.collect::<Vec<_>>());
                    }
                    _ => errors.push(format!("{place} scopes is a list.")),
                }
            }
            if lifetime.is_none() && scopes.is_none() {
                errors.push(format!(
                    "{place} names a lifetime, a scope list, or both."
                ));
                return None;
            }
            Some(json!({
                "type": name,
                "maxLifetimeSeconds": lifetime.map(js::json_number),
                "scopes": scopes,
            }))
        }
        _ => {
            errors.push(format!(
                "{place} is not an action this service applies."
            ));
            None
        }
    }
}

fn lists(
    raw: Option<&Value>,
    keys: &[&str],
    label: &str,
    errors: &mut Errors,
) -> Value {
    let mut out = json!({});
    for key in keys {
        out[*key] = json!([]);
    }
    let raw = match raw {
        None | Some(Value::Null) => return out,
        Some(raw @ Value::Object(_)) => raw,
        Some(_) => {
            errors.push(format!("{label} is an object."));
            return out;
        }
    };
    for key in keys {
        let list = match get(raw, key) {
            None | Some(Value::Null) => continue,
            Some(Value::Array(list)) => list,
            Some(_) => {
                errors.push(format!("{label}.{key} is a list."));
                continue;
            }
        };
        let mut kept: Vec<String> = Vec::new();
        for one in list {
            let text = trimmed(Some(one));
            if text.is_empty() {
                errors.push(format!("{label}.{key} has an empty entry."));
            } else if !kept.contains(&text) {
                kept.push(text);
            }
        }
        out[*key] = json!(kept);
    }
    out
}
