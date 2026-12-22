// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE EVENT TYPES (`ssf/ssf_events.js`): SSF's two, CAEP's eight, RISC's
//! fourteen and this service's own, read from the model; what a payload of
//! each carries when this service writes one, and what a payload somebody
//! gave is held to.
//!
//! An event nobody has a row for cannot be emitted, and a member a row does
//! not name is CARRIED with a warning: a vocabulary extends.

use std::sync::LazyLock;

use serde_json::{json, Value as Json};
use sts_credentials::js::{self, Object};

use crate::model;
use crate::ports::World;

/// SSF's own event types.
pub const SSF_PREFIX: &str =
    "https://schemas.openid.net/secevent/ssf/event-type/";
/// CAEP 1.0's.
pub const CAEP_PREFIX: &str =
    "https://schemas.openid.net/secevent/caep/event-type/";
/// RISC 1.0's.
pub const RISC_PREFIX: &str =
    "https://schemas.openid.net/secevent/risc/event-type/";
/// This service's own.
pub const STS_PREFIX: &str = "urn:iya:sts:secevent:event-type:";

/// One member of an event's payload.
#[derive(Clone, Debug)]
pub struct EventMember {
    pub name: &'static str,
    pub required: bool,
    /// `string`, `number`, `boolean`, `strings`, `object`, `langmap`,
    /// `enum` or `openenum`.
    pub kind: &'static str,
    pub values: Vec<&'static str>,
}

/// One event type.
#[derive(Clone, Debug)]
pub struct EventType {
    pub uri: &'static str,
    /// `ssf`, `caep`, `risc` or `sts`.
    pub family: &'static str,
    pub name: &'static str,
    /// `none` or `required`.
    pub subject: &'static str,
    pub subject_formats: Option<Vec<&'static str>>,
    /// The type its specification says to use instead.
    pub deprecated: Option<&'static str>,
    pub members: Vec<EventMember>,
}

fn text(v: &'static Json) -> &'static str {
    v.as_str().unwrap_or("")
}

fn texts(v: &'static Json) -> Option<Vec<&'static str>> {
    v.as_array()
        .map(|all| all.iter().filter_map(Json::as_str).collect())
}

fn member_of(row: &'static Json) -> EventMember {
    let named = text(&row["list"]);
    let values = match named {
        "credential-types" | "stream-statuses" => Some(model::list(named)),
        _ => texts(&row["values"]),
    };
    EventMember {
        name: text(&row["name"]),
        required: row["required"].as_bool() == Some(true),
        kind: text(&row["type"]),
        values: values.unwrap_or_default(),
    }
}

static EVENTS: LazyLock<Vec<EventType>> = LazyLock::new(|| {
    model::rows("events")
        .iter()
        .map(|row| EventType {
            uri: text(&row["uri"]),
            family: text(&row["family"]),
            name: text(&row["name"]),
            subject: text(&row["subject"]),
            subject_formats: texts(&row["subjectFormats"]),
            deprecated: row["deprecated"].as_str(),
            members: row["members"]
                .as_array()
                .map_or(&[][..], Vec::as_slice)
                .iter()
                .map(member_of)
                .collect(),
        })
        .collect()
});

/// Every event type, in catalogue order.
// A hot path of every reader of the catalogue: no span.
pub fn all() -> &'static [EventType] {
    &EVENTS
}

/// `EVENT_BY_URI[uri]`.
// A hot path, asked per event and per stream: no span.
pub fn by_uri(uri: &str) -> Option<&'static EventType> {
    EVENTS.iter().find(|row| row.uri == uri)
}

/// One family's event types.
// A hot path of every reader of the catalogue: no span.
pub fn family(name: &str) -> impl Iterator<Item = &'static EventType> + '_ {
    EVENTS.iter().filter(move |row| row.family == name)
}

/// `events.STATUSES`: the stream statuses.
#[tracing::instrument(level = "debug")]
pub fn statuses() -> Vec<&'static str> {
    model::list("stream-statuses")
}

fn choose_from(
    world: World<'_>,
    setting: &str,
    vocabulary: &str,
) -> Vec<String> {
    let mut chosen: Vec<String> = Vec::new();
    for name in world.list(setting) {
        let found = family(vocabulary).find(|row| {
            row.uri == name || row.uri.rsplit('/').next() == Some(&*name)
        });
        let Some(row) = found else {
            tracing::warn!(
                "{setting} names \"{name}\", which is not an event type in \
                 that vocabulary. It is NOT advertised — a transmitter that \
                 offered it would agree a stream it can never deliver on."
            );
            continue;
        };
        if !chosen.iter().any(|one| one == row.uri) {
            chosen.push(row.uri.to_string());
        }
    }
    if chosen.is_empty() {
        return family(vocabulary).map(|r| r.uri.to_string()).collect();
    }
    chosen
}

/// `supportedEventUris()`: what this transmitter offers under its settings.
#[tracing::instrument(level = "debug", skip_all)]
pub fn supported_event_uris(world: World<'_>) -> Vec<String> {
    let mut out = choose_from(world, "ssf.eventsSupported", "ssf");
    if world.on("caep.enabled") {
        out.extend(choose_from(world, "caep.eventsSupported", "caep"));
    }
    if world.on("risc.enabled") {
        out.extend(choose_from(world, "risc.eventsSupported", "risc"));
    }
    out.extend(family("sts").map(|row| row.uri.to_string()));
    out
}

// ---- writing a payload ---------------------------------------------------

/// The members of `values` that are non-empty strings, in this order.
fn strings_of(out: &mut Object, values: &Json, names: &[&str]) {
    for name in names {
        if let Some(one) = values[*name].as_str().filter(|t| !t.is_empty()) {
            out.insert((*name).to_string(), one.into());
        }
    }
}

/// The value where it is one of a list, else the fallback.
fn one_of(value: &Json, allowed: &[&str], fallback: &str) -> Json {
    let held = value.as_str().filter(|t| allowed.contains(t));
    Json::from(held.unwrap_or(fallback))
}

/// The value where it is a non-empty string, else the fallback.
fn string_or(value: &Json, fallback: &str) -> Json {
    let held = value.as_str().filter(|t| !t.is_empty());
    Json::from(held.unwrap_or(fallback))
}

/// `Number(v.event_timestamp) || now`.
fn stamp(world: World<'_>, values: &Json) -> Json {
    match js::number_opt(values.get("event_timestamp")) {
        n if n.is_nan() || n == 0.0 => Json::from(world.now_s()),
        n => js::num(n),
    }
}

fn or(values: &Json, name: &str, fallback: &str) -> Json {
    Json::from(js::string_or(values.get(name), fallback))
}

/// `keyEventGenerator(row)`: the `…-rotated` types beside the signing
/// key's.
fn key_event(world: World<'_>, row: &EventType, values: &Json) -> Object {
    let mut out = Object::new();
    let reasons = row
        .members
        .iter()
        .find(|m| m.name == "reason")
        .map(|m| m.values.clone())
        .unwrap_or_default();
    out.insert("realm".into(), or(values, "realm", "default"));
    out.insert("rotated".into(), or(values, "rotated", ""));
    out.insert(
        "reason".into(),
        one_of(&values["reason"], &reasons, "requested"),
    );
    out.insert("event_timestamp".into(), stamp(world, values));
    let uri = row.members.iter().find(|m| m.name.ends_with("_uri"));
    if let Some(uri) = uri {
        strings_of(&mut out, values, &[uri.name]);
    }
    let shared = ["realm", "rotated", "reason", "event_timestamp"];
    for member in &row.members {
        if shared.contains(&member.name)
            || uri.is_some_and(|u| u.name == member.name)
        {
            continue;
        }
        match member.kind {
            "boolean" if values[member.name].is_boolean() => {
                out.insert(member.name.into(), values[member.name].clone());
            }
            "string" => strings_of(&mut out, values, &[member.name]),
            _ => {}
        }
    }
    out
}

fn sts_event(
    world: World<'_>,
    row: &EventType,
    short: &str,
    values: &Json,
) -> Object {
    let list = |name: &str| -> Vec<String> {
        values[name]
            .as_array()
            .map(|all| all.iter().map(js::string).collect())
            .unwrap_or_default()
    };
    let made = match short {
        "signing-key-rotated" => {
            let mut out = Object::new();
            out.insert("realm".into(), or(values, "realm", "default"));
            out.insert("rotated".into(), or(values, "rotated", ""));
            out.insert(
                "reason".into(),
                one_of(
                    &values["reason"],
                    &["scheduled", "requested", "emergency"],
                    "requested",
                ),
            );
            out.insert("event_timestamp".into(), stamp(world, values));
            strings_of(&mut out, values, &["jwks_uri", "crypto_metadata_uri"]);
            return out;
        }
        "kerberos-tickets-invalidated" => {
            let kvno = js::number_opt(values.get("kvno"));
            json!({
                "realm": or(values, "realm", "default"),
                "kerberos_realm": or(values, "kerberos_realm", ""),
                "kvno": js::num(if kvno.is_nan() { 0.0 } else { kvno }),
                "reason": one_of(&values["reason"], &["nothing-retained"],
                                 "invalidated"),
                "event_timestamp": stamp(world, values),
            })
        }
        "pep-policies-changed" => {
            let asked = list("changed");
            let changed: Vec<&str> = ["policies", "catalogue"]
                .into_iter()
                .filter(|one| asked.iter().any(|a| a == one))
                .collect();
            json!({
                "pep": or(values, "pep", ""),
                "changed": changed,
                "sync_token": or(values, "sync_token", ""),
            })
        }
        "access-request-finished" => {
            let status = Json::from(js::string(&values["status"]));
            json!({
                "task_id": or(values, "task_id", ""),
                "status": one_of(
                    &status,
                    &["approved", "denied", "expired", "cancelled", "failed"],
                    "approved",
                ),
                "status_endpoint": or(values, "status_endpoint", ""),
                "event_timestamp": stamp(world, values),
            })
        }
        "announcement" => json!({
            "realm": or(values, "realm", "default"),
            "message": or(values, "message", ""),
            "surfaces": list("surfaces"),
            "event_timestamp": stamp(world, values),
        }),
        _ if row.members.iter().any(|m| m.name == "rotated") => {
            return key_event(world, row, values);
        }
        _ => json!({}),
    };
    crate::text::as_object(made)
}

fn caep_event(world: World<'_>, short: &str, values: &Json) -> Object {
    let mut out = Object::new();
    match short {
        "session-established" => {
            strings_of(&mut out, values, &["fp_ua", "acr"]);
            if values["amr"].as_array().is_some_and(|l| !l.is_empty()) {
                out.insert("amr".into(), values["amr"].clone());
            }
            strings_of(&mut out, values, &["ext_id"]);
        }
        "session-presented" => {
            strings_of(&mut out, values, &["fp_ua", "ext_id"]);
        }
        "token-claims-change" => {
            let claims = if values["claims"].is_object() {
                values["claims"].clone()
            } else {
                json!({ "groups": ["everyone"] })
            };
            out.insert("claims".into(), claims);
        }
        "credential-change" => {
            out.insert(
                "credential_type".into(),
                string_or(&values["credential_type"], "password"),
            );
            out.insert(
                "change_type".into(),
                one_of(
                    &values["change_type"],
                    &["create", "revoke", "update", "delete"],
                    "update",
                ),
            );
            strings_of(
                &mut out,
                values,
                &[
                    "friendly_name",
                    "x509_issuer",
                    "x509_serial",
                    "fido2_aaguid",
                ],
            );
        }
        "assurance-level-change" => {
            let namespace = world.text("caep.assuranceNamespace", "NIST-AAL");
            out.insert(
                "namespace".into(),
                string_or(&values["namespace"], &namespace),
            );
            out.insert(
                "current_level".into(),
                string_or(&values["current_level"], "aal2"),
            );
            strings_of(&mut out, values, &["previous_level"]);
            let way = values["change_direction"].as_str();
            if matches!(way, Some("increase" | "decrease")) {
                strings_of(&mut out, values, &["change_direction"]);
            }
        }
        "device-compliance-change" => {
            let allowed = ["compliant", "not-compliant"];
            out.insert(
                "previous_status".into(),
                one_of(&values["previous_status"], &allowed, "compliant"),
            );
            out.insert(
                "current_status".into(),
                one_of(&values["current_status"], &allowed, "not-compliant"),
            );
        }
        "risk-level-change" => {
            let levels = ["LOW", "MEDIUM", "HIGH"];
            let usual = world.text("caep.defaultRiskLevel", "MEDIUM");
            out.insert(
                "principal".into(),
                string_or(&values["principal"], "SESSION"),
            );
            out.insert(
                "current_level".into(),
                one_of(&values["current_level"], &levels, &usual),
            );
            let before = values["previous_level"].as_str();
            if before.is_some_and(|l| levels.contains(&l)) {
                strings_of(&mut out, values, &["previous_level"]);
            }
            strings_of(&mut out, values, &["risk_reason"]);
        }
        _ => {}
    }
    out
}

/// `row.generate(values)`: the payload this service writes for a type, from
/// what the act knows. A value it cannot use is left out or replaced by the
/// one the type's rule names, never carried.
#[tracing::instrument(level = "debug", skip(world, values))]
pub fn generate(world: World<'_>, uri: &str, values: &Json) -> Object {
    let Some(row) = by_uri(uri) else {
        return Object::new();
    };
    let mut out = Object::new();
    match row.family {
        "ssf" if uri.ends_with("/verification") => {
            strings_of(&mut out, values, &["state"]);
        }
        "ssf" => {
            out.insert(
                "status".into(),
                one_of(&values["status"], &statuses(), "enabled"),
            );
            strings_of(&mut out, values, &["reason"]);
        }
        "caep" => return caep_event(world, &uri[CAEP_PREFIX.len()..], values),
        "risc" => match &uri[RISC_PREFIX.len()..] {
            "account-disabled" => strings_of(&mut out, values, &["reason"]),
            "identifier-changed" => {
                strings_of(&mut out, values, &["new-value"]);
            }
            "credential-compromise" => {
                out.insert(
                    "credential_type".into(),
                    string_or(&values["credential_type"], "password"),
                );
            }
            _ => {}
        },
        _ => {
            return sts_event(world, row, &uri[STS_PREFIX.len()..], values);
        }
    }
    out
}

// ---- holding a payload ---------------------------------------------------

/// What a payload comes to: refused with an error, carried with a warning.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Verdict {
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
}

impl Verdict {
    /// Whether nothing refuses it.
    // A hot path, one comparison: no span.
    pub fn ok(&self) -> bool {
        self.errors.is_empty()
    }
}

/// `^[A-Za-z]{2,8}(-[A-Za-z0-9]{1,8})*$`.
fn language_tag(tag: &str) -> bool {
    let mut parts = tag.split('-');
    parts.next().is_some_and(|first| {
        (2..=8).contains(&first.len())
            && first.chars().all(|c| c.is_ascii_alphabetic())
    }) && parts.all(|one| {
        (1..=8).contains(&one.len())
            && one.chars().all(|c| c.is_ascii_alphanumeric())
    })
}

fn language_map(name: &str, value: &Json, verdict: &mut Verdict) {
    let Some(map) = value.as_object() else {
        verdict.errors.push(format!(
            "\"{name}\" must be an OBJECT KEYED BY A LANGUAGE TAG — {{\"en\": \
             \"...\"}} — and not a string. That is CAEP section 2, and a \
             receiver indexing it by language reads nothing from a string \
             and reports no error."
        ));
        return;
    };
    for (tag, one) in map {
        if !one.is_string() {
            verdict
                .errors
                .push(format!("\"{name}.{tag}\" must be a string."));
        }
        if !language_tag(tag) {
            verdict.warnings.push(format!(
                "\"{tag}\" is not shaped like a BCP 47 language tag. It is \
                 carried — nothing here owns the registry — and a receiver \
                 looking for \"en\" will not find it."
            ));
        }
    }
}

fn check_member(member: &EventMember, value: &Json, verdict: &mut Verdict) {
    let name = member.name;
    let listed = value.as_str().is_some_and(|t| member.values.contains(&t));
    match member.kind {
        "string" if !value.is_string() => {
            verdict.errors.push(format!("\"{name}\" must be a string."));
        }
        "number" if !value.is_number() => verdict.errors.push(format!(
            "\"{name}\" must be a NUMBER of seconds since the epoch, not a \
             string. A quoted timestamp parses everywhere and is compared \
             numerically nowhere."
        )),
        "boolean" if !value.is_boolean() => {
            verdict
                .errors
                .push(format!("\"{name}\" must be true or false."));
        }
        "strings"
            if !value
                .as_array()
                .is_some_and(|all| all.iter().all(Json::is_string)) =>
        {
            verdict.errors.push(format!(
                "\"{name}\" must be an ARRAY of strings. A bare string is \
                 refused rather than wrapped: a session authenticated two \
                 ways has two values, and wrapping would hide a sender that \
                 can only ever say one."
            ));
        }
        "object" if !value.is_object() => {
            verdict
                .errors
                .push(format!("\"{name}\" must be a JSON object."));
        }
        "langmap" => language_map(name, value, verdict),
        "enum" if !listed => verdict.errors.push(format!(
            "\"{name}\" must be one of {}.",
            member.values.join(", ")
        )),
        "openenum" if !listed => verdict.warnings.push(format!(
            "\"{}\" is not one of the values CAEP lists for \"{name}\" ({}). \
             That list is OPEN — two parties may agree their own — so it is \
             CARRIED rather than refused, and a receiver that has not been \
             told about it will ignore the event.",
            js::string(value),
            member.values.join(", ")
        )),
        _ => {}
    }
}

fn flat(name: &str) -> String {
    name.replace('-', "_")
}

fn unknown_member(row: &EventType, name: &str) -> String {
    let near = row
        .members
        .iter()
        .find(|m| m.name != name && flat(m.name) == flat(name));
    let near = near.map_or(String::new(), |m| {
        format!(
            "It differs from \"{}\", which IS one, only in a hyphen or an \
             underscore — and this is the one place in the three \
             vocabularies where that matters, because \"new-value\" is the \
             only hyphenated member name in any of them. What you sent is \
             CARRIED as an extension and the member the specification \
             defines is absent, so a conforming receiver reads nothing and \
             reports no error. ",
            m.name
        )
    });
    format!(
        "\"{name}\" is not a member \"{}\" defines. {near}It is CARRIED \
         rather than refused: an event vocabulary extends, and a receiver is \
         expected to ignore what it does not know.",
        row.uri
    )
}

/// `validateEvent(uri, payload)`.
#[tracing::instrument(level = "debug", skip(payload))]
pub fn validate_event(uri: &str, payload: &Json) -> Verdict {
    let mut verdict = Verdict::default();
    let Some(row) = by_uri(uri) else {
        let known: Vec<&str> = EVENTS.iter().map(|r| r.uri).collect();
        verdict.errors.push(format!(
            "\"{uri}\" is not an event type this service knows. The ones it \
             does are: {}.",
            known.join(", ")
        ));
        return verdict;
    };
    let Some(body) = payload.as_object() else {
        verdict.errors.push(format!(
            "The payload of \"{uri}\" must be a JSON object. An event with \
             nothing to say still carries {{}} — the event TYPE is the key in \
             the events map and the payload is its value."
        ));
        return verdict;
    };
    if let Some(instead) = row.deprecated {
        verdict.warnings.push(format!(
            "\"{uri}\" is DEPRECATED by its own specification, which says new \
             implementations must use \"{instead}\" instead. It is still \
             built and still sent — a transmitter that could not produce one \
             could not be used to find out what a receiver does with it — \
             and the two names differ by one letter and mean different \
             things, so this is the pair to check when a receiver ends more \
             sessions than anybody intended."
        ));
    }
    for member in row.members.iter().filter(|m| m.required) {
        if !body.contains_key(member.name) {
            verdict.errors.push(format!(
                "\"{uri}\" requires a \"{}\" member.",
                member.name
            ));
        }
    }
    for (name, value) in body {
        match row.members.iter().find(|m| m.name == name) {
            Some(member) => check_member(member, value, &mut verdict),
            None => verdict.warnings.push(unknown_member(row, name)),
        }
    }
    verdict
}

/// `subjectAdvice(uri, subject)`: what is worth saying about a subject the
/// event's own specification did not ask for. It is sent all the same.
#[tracing::instrument(level = "debug", skip(subject))]
pub fn subject_advice(uri: &str, subject: Option<&Json>) -> Vec<String> {
    let Some(formats) = by_uri(uri).and_then(|r| r.subject_formats.as_ref())
    else {
        return Vec::new();
    };
    let Some(subject) = subject.filter(|s| js::truthy(s)) else {
        return Vec::new();
    };
    let format = js::string_or(subject.get("format"), "");
    if format == "complex" {
        return vec![format!(
            "\"{uri}\" wants a subject in one of these formats: {}. This one \
             is a COMPLEX subject, which names a person and possibly a \
             session, and this event is about an IDENTIFIER rather than \
             about either.",
            formats.join(", ")
        )];
    }
    if formats.contains(&format.as_str()) {
        return Vec::new();
    }
    vec![format!(
        "\"{uri}\" says its subject MUST be one of {} and this one is \
         \"{format}\". It is SENT anyway — the event is perfectly \
         deliverable and merely wrong, and refusing would remove the ability \
         to find out what a receiver does with it. What is lost is the \
         message itself: the subject of these two events carries the \
         identifier that changed, so a subject naming the person instead \
         says that something about them moved without saying what.",
        formats.join(" or ")
    )]
}
