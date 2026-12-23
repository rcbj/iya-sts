// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE REGISTER OF REMOTE ENFORCEMENT POINTS
//! (`xacml/xacml_pep_registry.ts`): `ou=peps`, and beside it what each point
//! last said of itself, which is an observation and is kept apart so that a
//! heartbeat does not write the directory.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_crypto::jws_alg::Hash;
use sts_pdp::builtin::BuiltIn;
use sts_pdp::engine::Engine;
use sts_pdp::js::{self, Object};
use sts_pdp::ports::Asked;
use sts_pdp::store::{PolicyRow, Refused, Snapshot};
use sts_xacml::policy::PolicyNode;

use super::ports::{LivenessStore, PepDirectory, PepRegisters, StoredEntry};
use super::{counted, instant, iso, iso_of, listeners, parsed, settings};

const KINDS: [&str; 2] = ["container", "embedded"];
const MODES: [&str; 2] = ["central", "local"];
const POLICY_EVENTS: [&str; 4] = ["none", "requested", "excluded", "down"];
/// `PROTOCOL_VERSIONS`.
pub const PROTOCOL_VERSION: i64 = 1;
const MAX_STREAMS: usize = 64;

/// `VOLATILE_ATTRIBUTES`: what a heartbeat changes and nothing decides by.
const VOLATILE: [&str; 7] = [
    "xacmlPepLastSeen",
    "xacmlPepDecisions",
    "xacmlPepAllowed",
    "xacmlPepRefused",
    "xacmlPepUndischargeable",
    "xacmlPepSignals",
    "xacmlPepLastNotify",
];

/// `LivenessRow`.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Liveness {
    pub registered_at: String,
    pub seen_at: String,
    pub decisions: i64,
    pub allowed: i64,
    pub refused: i64,
    pub undischargeable: i64,
    pub signals: Json,
    pub settings_in_use: Json,
    pub listeners_in_use: Json,
    pub last_notify: String,
}

/// `PepRow`: a point as its entry and its last word have it, and, once
/// [`super::clusters`] has read it, its cluster's documents over its own.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct PepRow {
    pub name: String,
    pub dn: String,
    pub identity: String,
    pub certificate_subject: String,
    pub thumbprint: String,
    pub authenticated: bool,
    pub notify_url: String,
    pub bias: String,
    pub resource: String,
    pub description: String,
    pub version: String,
    pub hostname: String,
    pub enabled: bool,
    pub registered_at: String,
    pub last_seen: String,
    pub sync_token: String,
    pub policy_count: i64,
    pub policy_revision: Option<i64>,
    pub decisions: i64,
    pub allowed: i64,
    pub refused: i64,
    pub undischargeable: i64,
    pub last_notify: String,
    pub proxy: String,
    pub signals: Json,
    pub settings: String,
    pub settings_in_use: Json,
    pub listeners: String,
    pub listeners_in_use: Json,
    pub kind: String,
    pub registered_application: String,
    pub mode: String,
    pub protocol_version: Option<i64>,
    pub policy_events: String,
    pub pull_scope: String,
    pub current: bool,
    pub stale: bool,
    /// The cluster whose configuration it pulls.
    pub cluster: Option<String>,
}

/// The value itself, or none for `null`.
/// A hot path, so it carries no span (the logging rule's exemption).
pub fn some(value: &Json) -> Option<&Json> {
    (!value.is_null()).then_some(value)
}

impl PepRow {
    /// The row as Node answers it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn view(&self) -> Object {
        let mut out = json!({
            "name": self.name, "dn": self.dn, "identity": self.identity,
            "certificateSubject": self.certificate_subject,
            "thumbprint": self.thumbprint,
            "authenticated": self.authenticated,
            "notifyUrl": self.notify_url, "bias": self.bias,
            "resource": self.resource, "description": self.description,
            "version": self.version, "hostname": self.hostname,
            "enabled": self.enabled, "registeredAt": self.registered_at,
            "lastSeen": self.last_seen, "syncToken": self.sync_token,
            "policyCount": self.policy_count,
            "policyRevision": self.policy_revision,
            "decisions": self.decisions, "allowed": self.allowed,
            "refused": self.refused, "undischargeable": self.undischargeable,
            "lastNotify": self.last_notify, "proxy": self.proxy,
            "signals": self.signals, "settings": self.settings,
            "settingsInUse": self.settings_in_use,
            "listeners": self.listeners,
            "listenersInUse": self.listeners_in_use, "kind": self.kind,
            "registeredApplication": self.registered_application,
            "mode": self.mode, "protocolVersion": self.protocol_version,
            "policyEvents": self.policy_events,
            "pullScope": self.pull_scope, "current": self.current,
            "stale": self.stale,
        });
        if let Some(cluster) = &self.cluster {
            out["cluster"] = json!(cluster);
        }
        match out {
            Json::Object(out) => out,
            _ => Object::new(),
        }
    }

    // `attributesOf()`: the entry the row would be written as.
    fn attributes(&self) -> Object {
        let text = |b: bool| if b { "TRUE" } else { "FALSE" };
        let mut out = Object::new();
        let mut set = |name: &str, value: Json| {
            out.insert(name.to_string(), value);
        };
        set("objectClass", json!(["top", "xacmlPep"]));
        for (name, value) in [
            ("xacmlPepIdentity", &self.identity),
            ("xacmlPepCertificateSubject", &self.certificate_subject),
            ("xacmlPepThumbprint", &self.thumbprint),
            ("xacmlPepNotifyUrl", &self.notify_url),
            ("xacmlPepBias", &self.bias),
            ("xacmlPepResource", &self.resource),
            ("xacmlPepVersion", &self.version),
            ("xacmlPepRegisteredAt", &self.registered_at),
            ("xacmlPepLastSeen", &self.last_seen),
            ("xacmlPepSyncToken", &self.sync_token),
            ("xacmlPepLastNotify", &self.last_notify),
        ] {
            set(name, json!(value));
        }
        set("xacmlPepAuthenticated", json!(text(self.authenticated)));
        set("xacmlPepEnabled", json!(text(self.enabled)));
        for (name, value) in [
            ("xacmlPepPolicyCount", self.policy_count),
            ("xacmlPepDecisions", self.decisions),
            ("xacmlPepAllowed", self.allowed),
            ("xacmlPepRefused", self.refused),
            ("xacmlPepUndischargeable", self.undischargeable),
        ] {
            set(name, json!(value.to_string()));
        }
        let embedded = self.kind == "embedded";
        let only = |value: &str| {
            if embedded {
                value.to_string()
            } else {
                String::new()
            }
        };
        let number =
            |n: Option<i64>| n.map_or_else(String::new, |n| n.to_string());
        let document = |value: &Json| {
            some(value).map_or_else(String::new, Json::to_string)
        };
        // What is not there is not written, as Node has it.
        for (name, value) in [
            ("xacmlPepPolicyRevision", number(self.policy_revision)),
            ("description", self.description.clone()),
            ("xacmlPepHostname", self.hostname.clone()),
            ("xacmlPepProxy", self.proxy.clone()),
            ("xacmlPepSignals", document(&self.signals)),
            ("xacmlPepSettings", self.settings.clone()),
            ("xacmlPepSettingsInUse", document(&self.settings_in_use)),
            ("xacmlPepListeners", self.listeners.clone()),
            ("xacmlPepListenersInUse", document(&self.listeners_in_use)),
            ("xacmlPepPullScope", self.pull_scope.clone()),
            ("xacmlPepKind", only("embedded")),
            ("xacmlPepApplication", only(&self.registered_application)),
            ("xacmlPepMode", only(&self.mode)),
            ("xacmlPepProtocolVersion", number(self.protocol_version)),
            ("xacmlPepPolicyEvents", only(&self.policy_events)),
        ] {
            if !value.is_empty() {
                set(name, json!(value));
            }
        }
        out
    }

    // `durableOf()`: what of the entry a heartbeat must write the directory
    // for, as one text two rows are compared by.
    fn durable(&self) -> String {
        let mut kept = self.attributes();
        for name in VOLATILE {
            kept.remove(name);
        }
        if let Some(held) = some(&self.settings_in_use) {
            kept.insert(
                "xacmlPepSettingsInUse".into(),
                json!({ "token": held["token"], "values": held["values"] }),
            );
        }
        let listening = self.listeners_in_use["listeners"].as_array();
        if let Some(list) = listening {
            let list: Vec<Json> = list
                .iter()
                .map(|one| {
                    let mut copy = one.clone();
                    let pool = one["stats"]["pool"].clone();
                    if let Some(copy) = copy.as_object_mut() {
                        copy.remove("stats");
                        if js::truthy(Some(&pool)) {
                            copy.insert(
                                "poolBounds".into(),
                                json!({ "min": pool["min"],
                                        "max": pool["max"] }),
                            );
                        }
                    }
                    copy
                })
                .collect();
            kept.insert("xacmlPepListenersInUse".into(), json!(list));
        }
        let mut rows: Vec<(String, Json)> = kept.into_iter().collect();
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        json!(rows).to_string()
    }
}

/// `DomainMap.valuesOf()`'s first value: whatever the case of the name.
/// A hot path, so it carries no span (the logging rule's exemption).
pub fn first(attributes: &Object, name: &str) -> String {
    attributes
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, held)| match held {
            Json::Array(list) => js::text(list.first()),
            one => js::text(Some(one)),
        })
        .unwrap_or_default()
}

fn whole(attributes: &Object, name: &str) -> Option<i64> {
    first(attributes, name).parse().ok()
}

fn flag(attributes: &Object, name: &str) -> Option<bool> {
    let held = first(attributes, name);
    [("true", true), ("false", false)]
        .into_iter()
        .find(|(text, _)| held.eq_ignore_ascii_case(text))
        .map(|(_, is)| is)
}

/// `signalsOf()`: what a point says of its Shared Signals receivers, in the
/// shape and the bounds of this service. `at` is the instant of a report;
/// none reads a stored one.
#[tracing::instrument(level = "debug", skip_all)]
pub fn signals_of(raw: &Json, at: Option<&str>) -> Json {
    let read;
    let said = match raw {
        Json::String(text) => {
            read = parsed(text).unwrap_or(Json::Null);
            &read
        }
        other => other,
    };
    if !said.is_object() {
        return Json::Null;
    }
    let count = |of: &Json, name: &str| counted(of.get(name)).unwrap_or(0);
    let stamp = match at {
        Some(at) => at.to_string(),
        None => iso_of(said.get("at")).unwrap_or_default(),
    };
    let mut out = json!({ "at": stamp });
    for name in [
        "receivers",
        "healthy",
        "stale",
        "staleAfterMs",
        "pollIntervalMs",
        "mostConsecutiveFailures",
        "setsAccepted",
        "setsRefused",
        "sessionsEnded",
    ] {
        out[name] = json!(count(said, name));
    }
    let oldest = said.get("oldestSuccessAgeMs").filter(|v| !v.is_null());
    out["oldestSuccessAgeMs"] =
        json!(oldest.map(|v| counted(Some(v)).unwrap_or(0)));
    let library = &said["librarySessions"];
    let mut sessions = Object::new();
    for name in ["held", "max", "ttlSec", "evicted", "expired"] {
        sessions.insert(name.into(), json!(count(library, name)));
    }
    out["librarySessions"] = Json::Object(sessions);
    if let Some(streams) = said["streams"].as_array() {
        let base = instant(&stamp);
        let time_of = |age: Option<&Json>, stored: Option<&Json>| {
            if at.is_none() {
                if let Some(held) = iso_of(stored) {
                    return Some(held);
                }
            }
            let (age, base) = (counted(age)?, base?);
            (age <= base).then(|| iso(base - age))
        };
        let ident = |value: &Json, max: usize| {
            value
                .as_str()
                .filter(|text| {
                    text.len() <= max
                        && text.bytes().all(|b| {
                            b.is_ascii_alphanumeric()
                                || b"._:~@/+-".contains(&b)
                        })
                })
                .unwrap_or("")
                .to_string()
        };
        let rows: Vec<Json> = streams
            .iter()
            .take(MAX_STREAMS)
            .filter(|one| one.is_object() || one.is_array())
            .map(|one| {
                let mut row = json!({
                    "clientId": ident(&one["clientId"], 256),
                    "streamId": ident(&one["streamId"], 128),
                    "running": one["running"] == true,
                    "healthy": one["healthy"] == true,
                    "startedAt": time_of(one.get("startedAgeMs"),
                                         one.get("startedAt")),
                    "lastPollAt": time_of(one.get("lastPollAgeMs"),
                                          one.get("lastPollAt")),
                    "lastSuccessAt": time_of(one.get("lastSuccessAgeMs"),
                                             one.get("lastSuccessAt")),
                });
                for name in [
                    "consecutiveFailures",
                    "polls",
                    "failedPolls",
                    "setsAccepted",
                    "setsRefused",
                    "sessionsEnded",
                ] {
                    row[name] = json!(count(one, name));
                }
                row
            })
            .collect();
        out["streams"] = json!(rows);
    }
    out
}

// `signalEvents()`: the signals without what moves by itself.
fn signal_events(signals: &Json) -> String {
    let mut kept = signals.clone();
    let Some(held) = kept.as_object_mut() else {
        return String::new();
    };
    held.remove("at");
    held.remove("oldestSuccessAgeMs");
    let streams = held.get_mut("streams").and_then(Json::as_array_mut);
    for one in streams.into_iter().flatten() {
        if let Some(one) = one.as_object_mut() {
            for name in ["startedAt", "lastPollAt", "lastSuccessAt", "polls"] {
                one.remove(name);
            }
        }
    }
    kept.to_string()
}

/// `hostnameOf()`: the name a point says it has, or empty for none.
#[tracing::instrument(level = "debug", skip_all)]
pub fn hostname_of(value: Option<&Json>) -> Result<String, Refused> {
    let given = match value {
        None | Some(Json::Null) => return Ok(String::new()),
        Some(Json::String(text)) if text.is_empty() => return Ok(String::new()),
        Some(other) => other,
    };
    let text = given.as_str().map(|text| {
        let lower = js::trim(text).to_lowercase();
        lower.strip_suffix('.').unwrap_or(&lower).to_string()
    });
    let label = |one: &str| {
        let plain = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
        (1..=63).contains(&one.len())
            && one.bytes().all(|b| plain(b) || b == b'-')
            && !one.starts_with('-')
            && !one.ends_with('-')
    };
    let good = |text: &String| {
        let bare = text.strip_prefix('[').unwrap_or(text);
        let bare = bare.strip_suffix(']').unwrap_or(bare);
        (1..=253).contains(&text.len())
            && !listeners::is_ip(bare)
            && text.split('.').all(label)
            && !text
                .rsplit('.')
                .next()
                .is_some_and(|last| last.bytes().all(|b| b.is_ascii_digit()))
    };
    text.filter(good).ok_or_else(|| {
        Refused::new(
            codes::STS_XACML_0261,
            "`hostname` must be this PEP's hostname as a DNS name: letters, \
             digits and hyphens in dot-separated labels of at most 63 \
             characters, 253 in all, not an IP address. It is put in the \
             realm's default listener certificate, so nothing else is \
             accepted. Leave it out to report none.",
        )
    })
}

/// `reportProblem()`: what is wrong with a heartbeat's members.
#[tracing::instrument(level = "debug", skip_all)]
pub fn report_problem(said: &Json) -> Option<String> {
    const MOST: &str = "9007199254740991";
    let given = |key: &str| said.get(key).filter(|v| !v.is_null());
    if given("policyRevision").is_some_and(|v| counted(Some(v)).is_none()) {
        return Some(format!(
            "`policyRevision` is not a non-negative integer of at most \
             {MOST}, or null."
        ));
    }
    for key in [
        "policyCount",
        "decisions",
        "allowed",
        "refused",
        "undischargeable",
    ] {
        let wrong = |v: &Json| counted(Some(v)).is_none();
        if said.get(key).is_some_and(wrong) {
            return Some(format!(
                "`{key}` is not a non-negative integer of at most {MOST}."
            ));
        }
    }
    let control = |text: &str| {
        text.chars()
            .any(|c| c < ' ' || ('\u{7f}'..='\u{9f}').contains(&c))
    };
    for key in ["syncToken", "bias", "resource", "version", "notifyUrl"] {
        let wrong = |v: &Json| v.as_str().is_none_or(control);
        if given(key).is_some_and(wrong) {
            return Some(format!(
                "`{key}` is not a string free of control characters."
            ));
        }
    }
    ["signals", "settings", "listeners"]
        .into_iter()
        .find(|key| given(key).is_some_and(|v| !v.is_object()))
        .map(|key| format!("`{key}` is not an object or null."))
}

/// `PepIdentity`: what kind of point registers.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Identity {
    pub kind: String,
    pub application: String,
    pub mode: String,
    pub protocol_version: Option<i64>,
    pub policy_events: String,
}

/// `identityOf()`. `kept` is the row there is already, and `bound_to` the
/// application the account behind the request is bound to. An embedded point
/// is admitted for that application and no other. The status is 400, or 403
/// where the binding refuses.
#[tracing::instrument(level = "debug", skip_all)]
pub fn identity_of(
    body: &Json,
    kept: Option<&PepRow>,
    bound_to: &str,
) -> Result<Identity, (u16, Refused)> {
    let refuse = |code, why: String| Err((400, Refused::new(code, why)));
    let given = |key: &str| body.get(key).filter(|v| !v.is_null());
    let kind = match given("kind") {
        None => kept.map_or("container", |row| row.kind.as_str()),
        Some(kind) => kind.as_str().unwrap_or(""),
    };
    if !KINDS.contains(&kind) {
        return refuse(
            codes::STS_XACML_0344,
            "`kind` is container (or absent) for the xacml-pep image, or \
             embedded for a PEP inside an authentication library; nothing \
             else is a remote PEP here."
                .into(),
        );
    }
    let embedded = kind == "embedded";
    let mode = given("mode").filter(|v| **v != json!(""));
    if !embedded && mode.is_some() {
        return refuse(
            codes::STS_XACML_0343,
            "`mode` (central or local) is an embedded PEP's, and this one \
             registers as a container (kind container, or no kind). Send \
             kind embedded with the application it is embedded in, or leave \
             mode out."
                .into(),
        );
    }
    let mode = match (embedded, mode) {
        (false, _) => "",
        (true, Some(mode)) => mode.as_str().unwrap_or(""),
        (true, None) => kept
            .filter(|row| row.kind == "embedded")
            .map_or("", |row| row.mode.as_str()),
    };
    if embedded && !MODES.contains(&mode) {
        return refuse(
            codes::STS_XACML_0344,
            "An embedded PEP says its mode: central (every decision asked \
             of this service) or local (its application's policies pulled \
             and decided in process)."
                .into(),
        );
    }
    let version = match given("protocolVersion") {
        Some(sent) => Some(sent.clone()),
        None => kept.and_then(|row| row.protocol_version).map(|n| json!(n)),
    };
    let known = version
        .as_ref()
        .is_none_or(|v| js::finite(Some(v)) == Some(PROTOCOL_VERSION as f64));
    if !known || (embedded && version.is_none()) {
        let said = version.map_or("sent none".to_string(), |v| {
            let v: String = js::string(Some(&v)).chars().take(20).collect();
            format!("speaks {v}")
        });
        return refuse(
            codes::STS_XACML_0342,
            format!(
                "This service speaks PEP protocol version \
                 {PROTOCOL_VERSION}, and this PEP {said}. Upgrade the PEP's \
                 package (iya-pep) to one that speaks a supported version."
            ),
        );
    }
    let events = match body.get("policyEvents") {
        None => kept.map_or("", |row| row.policy_events.as_str()),
        Some(Json::Null) => "",
        Some(Json::String(text)) => text,
        Some(_) => "?",
    };
    if !events.is_empty() && !POLICY_EVENTS.contains(&events) {
        return refuse(
            codes::STS_XACML_0344,
            "`policyEvents` is none, requested, excluded or down: whether \
             the stream of the application the PEP is embedded in can carry \
             pep-policies-changed."
                .into(),
        );
    }
    let application = match (embedded, given("application")) {
        (false, _) => String::new(),
        (true, None) => kept
            .map(|row| row.registered_application.clone())
            .unwrap_or_default(),
        (true, Some(one)) => js::string(Some(one)),
    };
    let shown: String = application.chars().take(120).collect();
    if embedded && bound_to.is_empty() {
        return Err((
            403,
            Refused::new(
                codes::STS_XACML_0340,
                format!(
                    "This PEP registers as embedded in \"{shown}\", and its \
                     entry is bound to no application. An administrator \
                     binds it first (set-pep-application, or \
                     issue-pep-credential with an application)."
                ),
            ),
        ));
    }
    if embedded && application != bound_to {
        let why = if application.is_empty() {
            format!(
                "An embedded PEP names the application it is embedded in \
                 (`application`); this one is bound to \"{bound_to}\"."
            )
        } else {
            format!(
                "This PEP registers as embedded in \"{shown}\", and its \
                 entry is bound to \"{bound_to}\". An embedded PEP is \
                 admitted only for the application it is bound to."
            )
        };
        return Err((403, Refused::new(codes::STS_XACML_0341, why)));
    }
    Ok(Identity {
        kind: kind.to_string(),
        application,
        mode: mode.to_string(),
        protocol_version: version.map(|_| PROTOCOL_VERSION),
        policy_events: if embedded {
            events.to_string()
        } else {
            String::new()
        },
    })
}

/// `mergeLiveness()`: the two nodes' word of one point. The later
/// registration, then the later heartbeat; the nudge of either is kept.
#[tracing::instrument(level = "debug", skip_all)]
pub fn merge_liveness(mine: &Json, theirs: &Json) -> Json {
    if !mine.is_object() {
        return theirs.clone();
    }
    if !theirs.is_object() {
        return mine.clone();
    }
    let text = |row: &Json, key: &str| js::text(row.get(key));
    let (a, b) = (text(mine, "registeredAt"), text(theirs, "registeredAt"));
    if a != b {
        return if a > b { mine } else { theirs }.clone();
    }
    let key = |row: &Json| {
        json!([
            row["seenAt"],
            row["decisions"],
            row["allowed"],
            row["refused"],
            row["undischargeable"],
            row["signals"],
            row["settingsInUse"],
            row["listenersInUse"]
        ])
        .to_string()
    };
    let at = |row: &Json| instant(&text(row, "seenAt"));
    let order = at(mine).cmp(&at(theirs)).then_with(|| {
        // Node orders two texts by their UTF-16 units.
        key(mine).encode_utf16().cmp(key(theirs).encode_utf16())
    });
    let mut seen = if order.is_lt() { theirs } else { mine }.clone();
    let (a, b) = (text(mine, "lastNotify"), text(theirs, "lastNotify"));
    seen["lastNotify"] = json!(if a >= b { a } else { b });
    seen
}

/// `referencesIn()`: every policy a policy refers to, once each.
#[tracing::instrument(level = "debug", skip_all)]
pub fn references_in(policy: &PolicyNode) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    let mut waiting = vec![policy];
    while let Some(node) = waiting.pop() {
        match node {
            PolicyNode::Policy(_) => {}
            PolicyNode::PolicySet(set) => {
                waiting.extend(set.children.iter().rev());
            }
            PolicyNode::PolicyIdReference { reference, .. }
            | PolicyNode::PolicySetIdReference { reference, .. } => {
                if !reference.is_empty() && !found.contains(reference) {
                    found.push(reference.clone());
                }
            }
        }
    }
    found
}

/// `sha256` of a text, in base64url.
/// A hot path, so it carries no span (the logging rule's exemption).
pub fn token_of(text: &str) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(Hash::Sha256.digest(text.as_bytes()))
}

/// Node's `sort()` of strings: by UTF-16 code units.
fn sorted(mut rows: Vec<String>) -> Vec<String> {
    rows.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
    rows
}

/// `syncToken()`: the repository as a point that pulls all of it has it.
#[tracing::instrument(level = "debug", skip_all)]
pub fn sync_token(now: &Snapshot) -> String {
    let rows = now.rows.iter().filter(|row| row.enabled && !row.owned());
    let mut parts =
        sorted(rows.map(|r| format!("{} {}", r.name, r.document)).collect());
    let root = now.root().map_or("", |root| root.name.as_str());
    parts.push(format!("root {root}"));
    token_of(&parts.concat())
}

/// `BoundPull`: what a point embedded in one application is sent.
#[derive(Debug, Clone, PartialEq)]
pub struct BoundPull {
    pub application: String,
    /// `application`, `root` or `none`.
    pub source: &'static str,
    pub root: Option<String>,
    pub policies: Vec<Json>,
    pub withheld: Vec<String>,
    pub token: String,
}

/// The register.
pub struct Registry {
    pub(crate) directory: Arc<dyn PepDirectory>,
    pub(crate) registers: Arc<dyn PepRegisters>,
    pub(crate) engine: Arc<Engine>,
    liveness: Arc<dyn LivenessStore>,
    latest: Arc<Latest>,
}

/// The last word of each point as THIS node heard it, by realm and name. The
/// shared record has it only now and then. One of a process, for each of its
/// registries.
pub type Latest = Mutex<HashMap<(String, String), Liveness>>;

/// What a request's rows are compared with, worked out once.
#[derive(Default)]
struct Expected {
    tokens: HashMap<String, String>,
    revision: Option<i64>,
}

/// `nameFrom()`.
#[tracing::instrument(level = "debug")]
pub fn name_from(raw: &str) -> String {
    let strange =
        |c: char| !(c.is_ascii_alphanumeric() || ['.', '_', '-'].contains(&c));
    let mut out = String::new();
    let mut in_strange = false;
    for c in js::trim(raw).chars() {
        if strange(c) {
            if !in_strange {
                out.push('-');
            }
            in_strange = true;
        } else {
            out.push(c);
            in_strange = false;
        }
    }
    out.trim_matches('-').chars().take(128).collect()
}

fn full() -> Refused {
    Refused::new(codes::STS_XACML_0027, "The directory refused the entry.")
}

impl Registry {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(
        directory: Arc<dyn PepDirectory>,
        registers: Arc<dyn PepRegisters>,
        engine: Arc<Engine>,
        liveness: Arc<dyn LivenessStore>,
        latest: Arc<Latest>,
    ) -> Registry {
        Registry {
            directory,
            registers,
            engine,
            liveness,
            latest,
        }
    }

    /// `config.value(key)` of the realm.
    /// A hot path, so it carries no span (the logging rule's exemption).
    pub fn value(&self, realm: &str, key: &str) -> Json {
        self.engine.environment().value(realm, key)
    }

    /// The realm's applications, roles and mode, as the points' documents
    /// are read against.
    /// A hot path, so it carries no span (the logging rule's exemption).
    pub fn registers(&self) -> &dyn PepRegisters {
        self.registers.as_ref()
    }

    /// Lets go of what was heard in a realm that is gone.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn forget_realm(&self, realm: &str) {
        self.heard().retain(|(at, _), _| at != realm);
    }

    fn heard(
        &self,
    ) -> std::sync::MutexGuard<'_, HashMap<(String, String), Liveness>> {
        self.latest.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn unheard(&self, realm: &str, name: &str) {
        self.heard().remove(&(realm.to_string(), name.to_string()));
    }

    /// `withheldNames()`: this service's own policies, in lower case.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn withheld(&self, realm: &str) -> Vec<String> {
        [
            BuiltIn::Access,
            BuiltIn::Issuance,
            BuiltIn::RiskResponse,
            BuiltIn::SignalResponse,
        ]
        .into_iter()
        .map(|kind| self.engine.policy_name(realm, kind).to_lowercase())
        .collect()
    }

    /// `staleAfterS()`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn stale_after_s(&self, realm: &str) -> i64 {
        self.value(realm, "xacml.pepStaleAfterS")
            .as_i64()
            .filter(|n| *n > 0)
            .unwrap_or(300)
    }

    // `journalIntervalMs()`.
    fn journal_interval_ms(&self, realm: &str) -> i64 {
        (self.stale_after_s(realm) * 200).clamp(1000, 60_000)
    }

    /// `syncToken()` of the realm.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn sync_token(&self, realm: &str) -> Asked<String> {
        Ok(sync_token(self.engine.snapshot(realm)?.as_ref()))
    }

    /// `boundPull()`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn bound_pull(
        &self,
        realm: &str,
        application: &str,
    ) -> Asked<BoundPull> {
        let withheld = self.withheld(realm);
        let now = self.engine.snapshot(realm)?;
        let mut rows: Vec<&PolicyRow> = now.rows.iter().collect();
        rows.sort_by(|a, b| a.name.encode_utf16().cmp(b.name.encode_utf16()));
        let enforcing = match self.registers.enforces_fga(realm, application) {
            Ok(is) => is,
            Err(e) => {
                tracing::warn!(
                    "{}xacml: whether \"{application}\" enforces \
                         fine-grained authorization could not be read, so \
                         its PEP is sent the realm root: {e}",
                    tag(codes::STS_XACML_0347)
                );
                false
            }
        };
        let own = rows.iter().copied().find(|row| {
            enforcing
                && row.enabled
                && row.application.as_deref() == Some(application)
                && row.orphaned_at.is_none()
        });
        let is_withheld =
            |row: &PolicyRow| withheld.contains(&row.name.to_lowercase());
        let referable = |id: &str| {
            rows.iter().copied().find(|row| {
                row.enabled
                    && row.id.as_deref() == Some(id)
                    && !row.owned()
                    && !is_withheld(row)
            })
        };
        let entry = own.or_else(|| now.root().filter(|r| !is_withheld(r)));
        let mut sent: Vec<&PolicyRow> = entry.into_iter().collect();
        let mut next = 0;
        while let Some(row) = sent.get(next).copied() {
            next += 1;
            let refs = match self.engine.parsed(&row.document) {
                Ok(policy) => references_in(&policy),
                Err(why) => {
                    tracing::debug!("a policy that does not load: {why}");
                    Vec::new()
                }
            };
            for target in refs.iter().filter_map(|id| referable(id)) {
                if !sent.iter().any(|one| one.name == target.name) {
                    sent.push(target);
                }
            }
        }
        let is_entry =
            |row: &PolicyRow| entry.is_some_and(|entry| entry.name == row.name);
        let policies = sent
            .iter()
            .map(|row| policy_sent(row, is_entry(row)))
            .collect();
        let source = match (own, entry) {
            (Some(_), _) => "application",
            (None, Some(_)) => "root",
            (None, None) => "none",
        };
        let mut parts = sorted(
            sent.iter()
                .map(|row| {
                    let root = if is_entry(row) { "root " } else { "" };
                    format!("{} {root}{}", row.name, row.document)
                })
                .collect(),
        );
        parts.insert(0, format!("bound-application {application} {source}"));
        Ok(BoundPull {
            application: application.to_string(),
            source,
            root: entry.map(|row| row.name.clone()),
            policies,
            withheld,
            token: token_of(&parts.join("\n")),
        })
    }

    // `expectedToken()`: what a point of this kind would hold if it held
    // everything it may.
    fn expected_token(
        &self,
        realm: &str,
        (kind, mode, application): (&str, &str, &str),
        expected: &mut Expected,
    ) -> Asked<String> {
        let bound =
            kind == "embedded" && mode == "local" && !application.is_empty();
        let key = if bound { application } else { "" };
        if let Some(held) = expected.tokens.get(key) {
            return Ok(held.clone());
        }
        let token = if bound {
            self.bound_pull(realm, application)?.token
        } else {
            self.sync_token(realm)?
        };
        expected.tokens.insert(key.to_string(), token.clone());
        Ok(token)
    }

    fn row_of(
        &self,
        realm: &str,
        entry: &StoredEntry,
        expected: &mut Expected,
    ) -> Asked<PepRow> {
        let held = &entry.attributes;
        let text = |name: &str| first(held, name);
        let document = |name: &str| Json::String(first(held, name));
        let kind = if text("xacmlPepKind") == "embedded" {
            "embedded"
        } else {
            "container"
        };
        let last_seen = text("xacmlPepLastSeen");
        let seen = instant(&last_seen).filter(|at| *at > 0);
        let now = chrono::Utc::now().timestamp_millis();
        let stale_ms = self.stale_after_s(realm) * 1000;
        let mode = text("xacmlPepMode");
        let application = text("xacmlPepApplication");
        let sync_token = text("xacmlPepSyncToken");
        let revision = whole(held, "xacmlPepPolicyRevision");
        let mut current = false;
        if !sync_token.is_empty() {
            let of = (kind, mode.as_str(), application.as_str());
            let recorded = *expected.revision.get_or_insert_with(|| {
                i64::try_from(self.registers.revision(realm)).unwrap_or(0)
            });
            current = sync_token == self.expected_token(realm, of, expected)?
                && revision.is_none_or(|n| n == recorded);
        }
        let count = |name: &str| whole(held, name).unwrap_or(0);
        Ok(PepRow {
            name: entry.name.clone(),
            dn: entry.dn.clone(),
            identity: text("xacmlPepIdentity"),
            certificate_subject: text("xacmlPepCertificateSubject"),
            thumbprint: text("xacmlPepThumbprint"),
            authenticated: flag(held, "xacmlPepAuthenticated") == Some(true),
            notify_url: text("xacmlPepNotifyUrl"),
            bias: text("xacmlPepBias"),
            resource: text("xacmlPepResource"),
            description: text("description"),
            version: text("xacmlPepVersion"),
            hostname: text("xacmlPepHostname"),
            enabled: flag(held, "xacmlPepEnabled") != Some(false),
            registered_at: text("xacmlPepRegisteredAt"),
            last_seen,
            sync_token,
            policy_count: count("xacmlPepPolicyCount"),
            policy_revision: revision,
            decisions: count("xacmlPepDecisions"),
            allowed: count("xacmlPepAllowed"),
            refused: count("xacmlPepRefused"),
            undischargeable: count("xacmlPepUndischargeable"),
            last_notify: text("xacmlPepLastNotify"),
            proxy: text("xacmlPepProxy"),
            signals: signals_of(&document("xacmlPepSignals"), None),
            settings: text("xacmlPepSettings"),
            settings_in_use: json!(settings::in_use_of(
                &document("xacmlPepSettingsInUse"),
                None
            )),
            listeners: text("xacmlPepListeners"),
            listeners_in_use: json!(listeners::in_use_of(
                &document("xacmlPepListenersInUse"),
                None
            )),
            kind: kind.to_string(),
            registered_application: application,
            mode,
            protocol_version: whole(held, "xacmlPepProtocolVersion"),
            policy_events: text("xacmlPepPolicyEvents"),
            pull_scope: text("xacmlPepPullScope"),
            current,
            stale: seen.is_none_or(|at| now - at > stale_ms),
            cluster: None,
        })
    }

    // The record of the entry's own registration; one of a registration
    // before it says nothing of this one.
    fn stored_for(&self, realm: &str, entry: &PepRow) -> Option<Liveness> {
        self.liveness
            .get(realm, &entry.name)
            .filter(|held| held.registered_at == entry.registered_at)
    }

    // `withLiveness()`.
    fn with_liveness(&self, realm: &str, mut row: PepRow) -> PepRow {
        let key = (realm.to_string(), row.name.clone());
        let latest = self
            .heard()
            .get(&key)
            .filter(|held| held.registered_at == row.registered_at)
            .cloned();
        let mut newest: Option<Liveness> = None;
        let mut newest_at = instant(&row.last_seen);
        for one in latest.into_iter().chain(self.stored_for(realm, &row)) {
            if one.last_notify > row.last_notify {
                row.last_notify.clone_from(&one.last_notify);
            }
            let at = instant(&one.seen_at);
            if at > newest_at {
                newest_at = at;
                newest = Some(one);
            }
        }
        if let Some(seen) = newest {
            let now = chrono::Utc::now().timestamp_millis();
            let stale_ms = self.stale_after_s(realm) * 1000;
            row.stale = newest_at.is_none_or(|at| now - at > stale_ms);
            row.last_seen = seen.seen_at;
            row.decisions = seen.decisions;
            row.allowed = seen.allowed;
            row.refused = seen.refused;
            row.undischargeable = seen.undischargeable;
            row.signals = seen.signals;
            row.settings_in_use = seen.settings_in_use;
            row.listeners_in_use = seen.listeners_in_use;
        }
        row
    }

    fn entry_rows(&self, realm: &str) -> Asked<Vec<PepRow>> {
        let mut expected = Expected::default();
        self.directory
            .peps(realm)?
            .iter()
            .map(|entry| self.row_of(realm, entry, &mut expected))
            .collect()
    }

    /// `all()`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn all(&self, realm: &str) -> Asked<Vec<PepRow>> {
        let rows = self.entry_rows(realm)?;
        Ok(rows
            .into_iter()
            .map(|row| self.with_liveness(realm, row))
            .collect())
    }

    fn read_entry(&self, realm: &str, name: &str) -> Asked<Option<PepRow>> {
        let entries = self.directory.peps(realm)?;
        entries
            .iter()
            .find(|entry| entry.name == name)
            .map(|entry| self.row_of(realm, entry, &mut Expected::default()))
            .transpose()
    }

    /// `read()`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn read(&self, realm: &str, name: &str) -> Asked<Option<PepRow>> {
        let row = self.read_entry(realm, name)?;
        Ok(row.map(|row| self.with_liveness(realm, row)))
    }

    /// `elsewhere()`: how many points the other realms have.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn elsewhere(&self, realm: &str) -> Json {
        let mut found = Vec::new();
        for (id, name) in self.registers.realms() {
            if id == realm {
                continue;
            }
            match self.directory.peps(&id) {
                Ok(rows) if rows.is_empty() => {}
                Ok(rows) => found.push(json!({
                    "id": id, "count": rows.len(),
                    "name": if name.is_empty() { &id } else { &name },
                })),
                Err(e) => tracing::warn!(
                    "{}xacml: could not read the \"{id}\" realm's remote \
                     PEP register: {e}",
                    tag(codes::STS_XACML_0064)
                ),
            }
        }
        json!(found)
    }

    /// Changes the row there is and writes it. `Ok(false)` where there is
    /// none, or the directory refused it.
    #[tracing::instrument(level = "debug", skip(self, change))]
    pub fn change(
        &self,
        realm: &str,
        name: &str,
        change: impl FnOnce(&mut PepRow),
    ) -> Asked<bool> {
        let Some(mut row) = self.read(realm, name)? else {
            return Ok(false);
        };
        change(&mut row);
        self.directory.write_pep(realm, name, &row.attributes())
    }

    /// `register()`: `given` is the row as the door read it, its name
    /// already folded, its host name and its identity already judged.
    /// Answers whether it is a new one.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn register(
        &self,
        realm: &str,
        given: PepRow,
    ) -> Asked<Result<bool, Refused>> {
        if given.name.is_empty() {
            return Ok(Err(Refused::new(
                codes::STS_XACML_0019,
                "A remote PEP is named from the common name of the client \
                 certificate it registered with, or — when \
                 xacml.pepRequireCertificate is off — from the `name` in \
                 the registration. Neither produced anything usable after \
                 folding to letters, digits, dot, dash and underscore.",
            )));
        }
        let existing = self.read(realm, &given.name)?;
        let now = iso(chrono::Utc::now().timestamp_millis());
        let mut row = given;
        row.registered_at.clone_from(&now);
        row.last_seen.clone_from(&now);
        row.enabled = true;
        row.policy_events = String::new();
        let is_new = existing.is_none();
        if let Some(held) = existing {
            if !held.registered_at.is_empty() {
                row.registered_at = held.registered_at;
            }
            row.sync_token = held.sync_token;
            row.policy_count = held.policy_count;
            row.policy_revision = held.policy_revision;
            row.decisions = held.decisions;
            row.allowed = held.allowed;
            row.refused = held.refused;
            row.undischargeable = held.undischargeable;
            row.last_notify = held.last_notify;
            row.enabled = held.enabled;
            row.proxy = held.proxy;
            row.settings = held.settings;
            row.listeners = held.listeners;
            row.pull_scope = held.pull_scope;
            if row.description.is_empty() {
                row.description = held.description;
            }
        }
        if !self
            .directory
            .write_pep(realm, &row.name, &row.attributes())?
        {
            return Ok(Err(Refused::new(
                codes::STS_XACML_0027,
                format!(
                    "The directory refused the entry. ou=peps may be at its \
                     maximum of {} (xacml.maxPeps).",
                    js::string(Some(&self.value(realm, "xacml.maxPeps")))
                ),
            )));
        }
        self.unheard(realm, &row.name);
        let with = match (row.authenticated, &row.certificate_subject) {
            (true, subject) if subject.is_empty() => {
                format!("a DPoP-bound access token (key {})", row.thumbprint)
            }
            (true, subject) => format!("client certificate {subject}"),
            (false, _) => "NO client certificate \
                           (xacml.pepRequireCertificate is off)"
                .to_string(),
        };
        tracing::info!(
            "xacml: remote PEP \"{}\" {} with {with}.",
            row.name,
            if is_new {
                "registered"
            } else {
                "re-registered"
            }
        );
        Ok(Ok(is_new))
    }

    /// `heartbeat()`: the point's word of itself. Answers the token it would
    /// hold if it held everything.
    #[tracing::instrument(level = "debug", skip(self, said))]
    pub fn heartbeat(
        &self,
        realm: &str,
        name: &str,
        said: &Json,
    ) -> Asked<Result<String, Refused>> {
        let Some(entry) = self.read_entry(realm, name)? else {
            return Ok(Err(Refused::new(
                codes::STS_XACML_0021,
                format!(
                    "No Policy Enforcement Point is registered as \
                     \"{name}\". Register first — POST /xacml/pep/register. \
                     A heartbeat does not create a row, deliberately: a row \
                     created by a heartbeat would carry no certificate, no \
                     notify URL and no registration date, and would be a \
                     PEP nobody could nudge."
                ),
            )));
        };
        let existing = self.with_liveness(realm, entry.clone());
        if let Some(problem) = report_problem(said) {
            return Ok(Err(Refused::new(
                codes::STS_XACML_0331,
                format!(
                    "This heartbeat carries a value the service cannot \
                     hold, and nothing of it was recorded: {problem} A \
                     counter is a non-negative integer of at most 2^53 - 1, \
                     a text member a string with no control character, and \
                     signals, settings and listeners an object or null."
                ),
            )));
        }
        let mut row = existing.clone();
        if let Some(host) = said.get("hostname") {
            match hostname_of(Some(host)) {
                Ok(host) => row.hostname = host,
                Err(refused) => return Ok(Err(refused)),
            }
        }
        // Later than what is held, whatever the two clocks say.
        let clock = chrono::Utc::now().timestamp_millis();
        let floor = instant(&existing.last_seen).unwrap_or(i64::MIN);
        let now = iso(if clock > floor { clock } else { floor + 1 });
        row.last_seen.clone_from(&now);
        if let Some(signals) = said.get("signals") {
            row.signals = signals_of(signals, Some(&now));
        }
        if let Some(held) = said.get("settings") {
            row.settings_in_use = json!(settings::in_use_of(held, Some(&now)));
        }
        if let Some(held) = said.get("listeners") {
            row.listeners_in_use =
                json!(listeners::in_use_of(held, Some(&now)));
        }
        for (key, held) in [
            ("notifyUrl", &mut row.notify_url),
            ("bias", &mut row.bias),
            ("resource", &mut row.resource),
            ("version", &mut row.version),
            ("syncToken", &mut row.sync_token),
            ("application", &mut row.registered_application),
            ("mode", &mut row.mode),
            ("policyEvents", &mut row.policy_events),
            ("pullScope", &mut row.pull_scope),
        ] {
            if let Some(value) = said.get(key) {
                *held = js::text(Some(value));
            }
        }
        if let Some(kind) = said.get("kind") {
            row.kind = match kind.as_str() {
                Some("embedded") => "embedded".to_string(),
                _ => "container".to_string(),
            };
        }
        for (key, held) in [
            ("policyCount", &mut row.policy_count),
            ("decisions", &mut row.decisions),
            ("allowed", &mut row.allowed),
            ("refused", &mut row.refused),
            ("undischargeable", &mut row.undischargeable),
        ] {
            if let Some(value) = said.get(key) {
                *held = counted(Some(value)).unwrap_or(0);
            }
        }
        if let Some(value) = said.get("policyRevision") {
            row.policy_revision = counted(Some(value));
        }
        if let Some(value) = said.get("protocolVersion") {
            row.protocol_version = counted(Some(value));
        }
        if row.kind != "embedded" {
            for held in [
                &mut row.registered_application,
                &mut row.mode,
                &mut row.policy_events,
            ] {
                held.clear();
            }
        }
        let of = (
            row.kind.as_str(),
            row.mode.as_str(),
            row.registered_application.as_str(),
        );
        let current =
            self.expected_token(realm, of, &mut Expected::default())?;
        if row.durable() == entry.durable() {
            self.observed(realm, &entry, &row, now);
            return Ok(Ok(current));
        }
        if !self.directory.write_pep(realm, name, &row.attributes())? {
            return Ok(Err(full()));
        }
        self.unheard(realm, name);
        Ok(Ok(current))
    }

    // A heartbeat that changes nothing the directory holds is kept here, and
    // shared when it says something new or it is time to.
    fn observed(&self, realm: &str, entry: &PepRow, row: &PepRow, now: String) {
        let record = Liveness {
            registered_at: entry.registered_at.clone(),
            seen_at: now,
            decisions: row.decisions,
            allowed: row.allowed,
            refused: row.refused,
            undischargeable: row.undischargeable,
            signals: row.signals.clone(),
            settings_in_use: row.settings_in_use.clone(),
            listeners_in_use: row.listeners_in_use.clone(),
            last_notify: row.last_notify.clone(),
        };
        let is_news = self.is_news(realm, entry, &record);
        self.heard()
            .insert((realm.to_string(), entry.name.clone()), record.clone());
        if is_news {
            self.liveness.set(realm, &entry.name, record);
        }
    }

    // `journalNow()`.
    fn is_news(&self, realm: &str, entry: &PepRow, record: &Liveness) -> bool {
        let stored = self.stored_for(realm, entry);
        let stored_at = stored.as_ref().and_then(|s| instant(&s.seen_at));
        let entry_at = instant(&entry.last_seen);
        let of_entry = (
            [
                entry.decisions,
                entry.allowed,
                entry.refused,
                entry.undischargeable,
            ],
            &entry.signals,
        );
        let held = match &stored {
            Some(s) if stored_at > entry_at => (
                [s.decisions, s.allowed, s.refused, s.undischargeable],
                &s.signals,
            ),
            _ => of_entry,
        };
        let said = [
            record.decisions,
            record.allowed,
            record.refused,
            record.undischargeable,
        ];
        if held.0 != said
            || signal_events(held.1) != signal_events(&record.signals)
        {
            return true;
        }
        let last = stored_at.max(entry_at).unwrap_or(i64::MIN);
        let at = instant(&record.seen_at).unwrap_or(i64::MAX);
        at.saturating_sub(last) >= self.journal_interval_ms(realm)
    }

    /// `recordNotify()`: what became of a nudge.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn record_notify(
        &self,
        realm: &str,
        name: &str,
        sentence: &str,
    ) -> Asked<bool> {
        let Some(entry) = self.read_entry(realm, name)? else {
            return Ok(false);
        };
        let mut record =
            self.stored_for(realm, &entry).unwrap_or_else(|| Liveness {
                registered_at: entry.registered_at.clone(),
                ..Liveness::default()
            });
        let now = iso(chrono::Utc::now().timestamp_millis());
        record.last_notify = format!("{now} — {sentence}");
        self.liveness.set(realm, name, record);
        Ok(true)
    }

    /// `remove()`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn remove(&self, realm: &str, name: &str) -> Asked<bool> {
        let gone = self.directory.delete_pep(realm, name)?;
        self.liveness.delete(realm, name);
        self.unheard(realm, name);
        Ok(gone)
    }
}

/// One policy as a point is sent it.
/// A hot path (once a policy sent), so it carries no span.
pub fn policy_sent(row: &PolicyRow, is_root: bool) -> Json {
    let mut out = json!({
        "name": row.name, "policyId": row.id, "kind": row.kind,
        "version": row.version, "combiningAlgId": row.combining_alg_id,
        "isRoot": is_root, "description": row.description,
        "document": row.document,
    });
    // One not numbered yet has none to say.
    if let Some(revision) = row.revision.filter(|n| *n > 0) {
        out["revision"] = json!(revision);
    }
    out
}
