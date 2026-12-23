// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! CAEP (`ssf/caep.ts`): the session register, the event an act on a
//! session makes due, and what a sent event does to the session's row.
//!
//! The register is what this service has SAID about a session, which
//! outlives the session: a row reading `revoked` for one that is gone is the
//! point of it. Nothing here ends or changes a session.

use serde_json::{json, Value as Json};
use sts_credentials::js::{self, Object};
use sts_oauth::step_up::LEVELS;

use crate::events::{self, CAEP_PREFIX};
use crate::ports::{AuditRow, World};
use crate::register::{
    known_entity, note_sent, Common, CommonStyle, Payload, Reasons, Rows,
};
use crate::subjects;
use crate::text::{as_object, field, push, set, str_of, unshift};

/// The namespace a changed `acr` is reported in.
const ACR_NAMESPACE: &str = "urn:sts:acr";

/// `AUTO_ACTS`: an act this service can observe, and its event type.
pub const AUTO_ACTS: [(&str, &str); 8] = [
    ("established", "session-established"),
    ("presented", "session-presented"),
    ("revoked", "session-revoked"),
    ("credential", "credential-change"),
    ("reauthenticated", "assurance-level-change"),
    ("claims", "token-claims-change"),
    ("risk", "risk-level-change"),
    ("compliance", "device-compliance-change"),
];

/// `caep.enabled()`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn enabled(world: World<'_>) -> bool {
    world.on("caep.enabled")
}

/// The acts a list setting of event types allows, in the setting's order.
#[tracing::instrument(level = "debug", skip(world, acts))]
pub(crate) fn chosen_acts(
    world: World<'_>,
    setting: &str,
    prefix: &str,
    acts: &[(&'static str, &'static str)],
) -> Vec<&'static str> {
    let mut chosen = Vec::new();
    for name in world.list(setting) {
        let short = name.strip_prefix(prefix).unwrap_or(&name);
        match acts.iter().find(|(_, event)| *event == short) {
            None => tracing::warn!(
                "{setting} names \"{name}\", which is not one of the {} acts \
                 this service can observe. It is DROPPED: nothing here would \
                 ever fire it.",
                acts.len()
            ),
            Some((act, _)) if !chosen.contains(act) => chosen.push(*act),
            Some(_) => {}
        }
    }
    chosen
}

/// `autoEmitActs()`: the acts that make an event due by themselves.
#[tracing::instrument(level = "debug", skip_all)]
pub fn auto_emit_acts(world: World<'_>) -> Vec<&'static str> {
    if !enabled(world) || !world.on("caep.autoEmit") {
        return Vec::new();
    }
    chosen_acts(world, "caep.autoEmitTypes", CAEP_PREFIX, &AUTO_ACTS)
}

/// `buildPayload(uri, values, options)`.
#[tracing::instrument(level = "debug", skip(world, values, why))]
pub fn build_payload(
    world: World<'_>,
    uri: &str,
    values: &Json,
    why: &Reasons,
) -> Payload {
    if events::by_uri(uri).is_none() {
        return Payload::default();
    }
    let common = Common {
        family: "caep",
        event_timestamp: why
            .event_timestamp
            .unwrap_or_else(|| world.now_s() as f64),
        reason_admin: why.admin.clone(),
        reason_user: why.user.clone(),
    };
    let mut body = events::generate(world, uri, values);
    body.extend(common.write(
        &CommonStyle::of_realm(world, "caep"),
        known_entity(&why.initiating_entity),
    ));
    Payload {
        body,
        common: Some(common),
        opt_move_counted: false,
    }
}

/// `sessionIdOf(subject)`: the session a complex subject names, or ''.
#[tracing::instrument(level = "debug", skip_all)]
pub fn session_id_of(subject: &Json) -> &str {
    subject["session"]["id"].as_str().unwrap_or("")
}

/// `subjectFor(row)`: the person, the session, the device and the tenant;
/// or the application or workload whose session it is.
#[tracing::instrument(level = "debug", skip_all)]
pub fn subject_for(row: &Object) -> Json {
    let opaque = |id: String| json!({ "format": "opaque", "id": id });
    let session = Some(opaque(field(row, "sessionId")));
    let application = field(row, "application");
    let workload = field(row, "workload");
    if !application.is_empty() || !workload.is_empty() {
        let who = if application.is_empty() {
            json!({ "format": "uri", "uri": workload })
        } else {
            opaque(application)
        };
        return subjects::complex_subject(vec![
            ("application", Some(who)),
            ("session", session),
        ]);
    }
    let named = |sub: String| {
        let iss = field(row, "iss");
        json!({ "format": "iss_sub", "iss": iss, "sub": sub })
    };
    let device = field(row, "deviceId");
    let tenant = field(row, "tenant");
    subjects::complex_subject(vec![
        ("user", Some(named(field(row, "sub")))),
        ("session", session),
        ("device", (!device.is_empty()).then(|| named(device))),
        ("tenant", (!tenant.is_empty()).then(|| opaque(tenant))),
    ])
}

/// What a new row is made from.
#[derive(Clone, Debug, Default)]
struct Seed<'a> {
    sub: &'a str,
    username: &'a str,
    iss: &'a str,
    protocol: &'a str,
    acr: &'a str,
    amr: Json,
}

fn blank_row(world: World<'_>, id: &str, seed: &Seed<'_>) -> Object {
    let now = world.iso();
    as_object(json!({
        "sessionId": id,
        "sub": seed.sub,
        "username": seed.username,
        "iss": seed.iss,
        "deviceId": "",
        "tenant": "",
        "protocol": seed.protocol,
        "acr": seed.acr,
        "amr": if seed.amr.is_array() { seed.amr.clone() } else { json!([]) },
        "establishedAt": now,
        "updatedAt": now,
        "state": "established",
        "assurance": { "namespace": "", "level": "", "previousLevel": "" },
        "compliance": "",
        "risk": { "level": "", "previousLevel": "", "reason": "" },
        "claims": {},
        "credentials": [],
        "counts": {},
        "total": 0,
        "events": [],
        "streams": [],
        "notes": []
    }))
}

/// `trim()`: the oldest rows past `caep.maxSessionsTracked` go.
fn most(world: World<'_>) -> f64 {
    match world.number("caep.maxSessionsTracked") {
        n if n.is_nan() || n == 0.0 => 200.0,
        n => n,
    }
}

/// `caep.maxSessionsTracked`, for a caller that hands [`observe`] and
/// [`note_transmitted`] the one row they read and keeps the rest itself.
#[tracing::instrument(level = "debug", skip_all)]
pub fn most_sessions(world: World<'_>) -> usize {
    most(world).max(0.0) as usize
}

fn trim(world: World<'_>, rows: &mut Rows) {
    let cap = most(world);
    while !rows.is_empty() && rows.len() as f64 > cap {
        rows.shift_remove_index(0);
    }
}

fn note(row: &mut Object, text: &str, keep: usize) {
    push(row, "notes", text.into(), keep);
}

/// `applyToState(row, uri, payload)`: what the event says of the session,
/// said of its row. An error is a sentence that cannot be true, and it is
/// the one thing that leaves the state where it was.
#[tracing::instrument(level = "debug", skip(world, row, payload))]
pub fn apply_to_state(
    world: World<'_>,
    row: &mut Object,
    uri: &str,
    payload: &Json,
) -> events::Verdict {
    let mut verdict = events::Verdict::default();
    let Some(short) = uri.strip_prefix(CAEP_PREFIX).filter(|s| !s.is_empty())
    else {
        return verdict;
    };
    let none = Object::new();
    let body = payload.as_object().unwrap_or(&none);
    let revoked = str_of(row, "state") == "revoked";
    // A previous value the row disagrees with is an event that was missed.
    let missed = |held: &str, name: &str| -> Option<String> {
        body.get(name)
            .and_then(Json::as_str)
            .filter(|said| !held.is_empty() && *said != held)
            .map(str::to_string)
    };
    match short {
        "session-established" => {
            if revoked {
                verdict.warnings.push(
                    "This session was revoked and is being established \
                     again. That is legitimate — the same identifier can be \
                     reused — and a receiver that kept the revocation will \
                     ignore everything about it from here on, so it is worth \
                     seeing."
                        .into(),
                );
            }
            set(row, "state", "established");
            if let Some(acr) = body.get("acr").filter(|v| v.is_string()) {
                set(row, "acr", acr.clone());
            }
            if let Some(amr) = body.get("amr").filter(|v| v.is_array()) {
                set(row, "amr", amr.clone());
            }
        }
        "session-presented" if revoked => verdict.errors.push(
            "This session is REVOKED, so it cannot have been presented and \
             honoured. That sentence is either a transmitter contradicting \
             itself or a receiver about to be told to trust something it was \
             told to stop trusting, and it is the one thing this register \
             refuses outright."
                .into(),
        ),
        "session-presented" => set(row, "state", "presented"),
        "session-revoked" => {
            if revoked {
                verdict.warnings.push(
                    "This session was already revoked. A second revocation \
                     is harmless and a receiver should be idempotent about \
                     it, which is exactly the thing worth testing."
                        .into(),
                );
            }
            set(row, "state", "revoked");
        }
        "token-claims-change" => {
            if revoked {
                verdict.warnings.push(
                    "The claims behind a REVOKED session changed. Nothing is \
                     wrong with saying so and there is nothing left to apply \
                     it to, which is what makes it worth noticing."
                        .into(),
                );
            }
            if let Some(Json::Object(said)) = body.get("claims") {
                let mut held =
                    as_object(row.get("claims").cloned().unwrap_or_default());
                held.extend(said.clone());
                set(row, "claims", held);
            }
        }
        "credential-change" => unshift(
            row,
            "credentials",
            json!({
                "at": world.iso(),
                "credentialType": field(body, "credential_type"),
                "changeType": field(body, "change_type"),
                "friendlyName": field(body, "friendly_name"),
            }),
            world.keep("caep.historyPerSession"),
        ),
        "assurance-level-change" => {
            let held =
                as_object(row.get("assurance").cloned().unwrap_or_default());
            let level = field(&held, "level");
            if let Some(said) = missed(&level, "previous_level") {
                verdict.warnings.push(format!(
                    "This event says the previous assurance level was \
                     \"{said}\" and this register holds \"{level}\". One \
                     event about this session has been missed, or two \
                     transmitters are talking about it."
                ));
            }
            let or = |name: &str, other: String| match field(body, name) {
                one if one.is_empty() => other,
                one => one,
            };
            set(
                row,
                "assurance",
                json!({
                    "namespace": or("namespace", field(&held, "namespace")),
                    "level": field(body, "current_level"),
                    "previousLevel": or("previous_level", level),
                }),
            );
        }
        "device-compliance-change" => {
            let held = field(row, "compliance");
            if let Some(said) = missed(&held, "previous_status") {
                verdict.warnings.push(format!(
                    "This event says the device was \"{said}\" and this \
                     register holds \"{held}\". THAT GAP IS INVISIBLE FROM \
                     EITHER EVENT ON ITS OWN, and it is the whole reason \
                     CAEP makes previous_status required."
                ));
            }
            let now = field(body, "current_status");
            set(row, "compliance", if now.is_empty() { held } else { now });
        }
        "risk-level-change" => {
            let risk = as_object(row.get("risk").cloned().unwrap_or_default());
            let level = field(&risk, "level");
            if let Some(said) = missed(&level, "previous_level") {
                verdict.warnings.push(format!(
                    "This event says the previous risk level was \"{said}\" \
                     and this register holds \"{level}\". One event has been \
                     missed."
                ));
            }
            let before = match field(body, "previous_level") {
                one if one.is_empty() => level,
                one => one,
            };
            set(
                row,
                "risk",
                json!({
                    "level": field(body, "current_level"),
                    "previousLevel": before,
                    "reason": field(body, "risk_reason"),
                }),
            );
        }
        _ => {}
    }
    set(row, "updatedAt", world.iso());
    verdict
}

/// `noteTransmitted(record, claims)`: a SET about a session was put on a
/// stream. A session nobody here held is given a row that says so.
#[tracing::instrument(level = "debug", skip(world, rows, claims))]
pub fn note_transmitted(
    world: World<'_>,
    rows: &mut Rows,
    stream_id: &str,
    claims: &Json,
) -> Option<events::Verdict> {
    let (uri, payload) = claims["events"].as_object()?.iter().next()?;
    let id = session_id_of(&claims["sub_id"]);
    if !enabled(world) || !uri.starts_with(CAEP_PREFIX) || id.is_empty() {
        return None;
    }
    let fresh = !rows.contains_key(id);
    let mut row = rows.get(id).cloned().unwrap_or_else(|| {
        let user = &claims["sub_id"]["user"];
        let mut row = blank_row(
            world,
            id,
            &Seed {
                iss: &js::string_or(claims.get("iss"), ""),
                sub: &js::string_or(user.get("sub"), ""),
                ..Seed::default()
            },
        );
        note(
            &mut row,
            "This row was created by an event rather than by a sign-in, so \
             nothing here has ever held this session.",
            usize::MAX,
        );
        row
    });
    let verdict = apply_to_state(world, &mut row, uri, payload);
    note_sent(
        world,
        &mut row,
        uri,
        &js::string_or(claims.get("jti"), ""),
        stream_id,
        &verdict.warnings,
        world.keep("caep.eventsPerSession"),
    );
    rows.insert(id.to_string(), row);
    if fresh {
        trim(world, rows);
    }
    Some(verdict)
}

/// Whose session a row is, where it is no person's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Principal {
    Workload(String),
    Application(String),
}

/// `classifyPrincipal(username, sub)`.
pub type Classify<'a> = &'a dyn Fn(&str, &str) -> Option<Principal>;

/// An act on a session, as the sign-in service reports it.
#[derive(Clone, Default)]
pub struct SessionNotice<'a> {
    /// One of [`AUTO_ACTS`]' acts.
    pub kind: &'a str,
    pub session_id: &'a str,
    pub sub: &'a str,
    pub username: &'a str,
    pub acr: &'a str,
    /// The session's `amr`, a list.
    pub amr: Json,
    /// The registered device of its latest authentication, or ''.
    pub device_id: &'a str,
    /// The `acr` before a re-authentication, or ''.
    pub previous_acr: &'a str,
    pub issuer: &'a str,
    pub via: &'a str,
    /// `User-Agent` of the request, or ''.
    pub user_agent: &'a str,
    pub by_admin: bool,
    pub expired: bool,
    pub initiating_entity: &'a str,
    pub reason: &'a str,
    /// Asked once, for a session with no row.
    pub classify: Option<Classify<'a>>,
}

/// An event that is due: the caller sends it to the streams that may have
/// it, and only then says so ([`note_transmitted`]).
#[derive(Clone, Debug, PartialEq)]
pub struct SessionDue {
    pub uri: String,
    pub payload: Payload,
    pub subject: Json,
    pub session_id: String,
}

fn reason_for(notice: &SessionNotice<'_>) -> String {
    let via = if notice.via.is_empty() {
        "this service"
    } else {
        notice.via
    };
    match notice.kind {
        "established" => format!("A session was created at {via}."),
        "presented" => format!(
            "An existing session was presented at {via} and honoured without \
             a new authentication."
        ),
        "reauthenticated" => format!(
            "The person re-authenticated at {via} on a session they already \
             held, and its assurance changed. The session was not ended."
        ),
        _ => format!("The session was ended by {via}."),
    }
}

fn reason_for_user(notice: &SessionNotice<'_>) -> &'static str {
    match notice.kind {
        "revoked" if notice.expired => {
            "Your session expired. Sign in again to carry on."
        }
        "revoked" => "You have been signed out.",
        "established" => "You signed in.",
        "reauthenticated" => {
            "You confirmed who you are again, and you are still signed in."
        }
        _ => "You are still signed in.",
    }
}

/// `observe(notice)`: the act is written on the session's row, and the
/// event it makes due is answered where the settings let one go by itself.
#[tracing::instrument(level = "debug", skip_all, fields(kind = notice.kind))]
pub fn observe(
    world: World<'_>,
    rows: &mut Rows,
    notice: &SessionNotice<'_>,
) -> Option<SessionDue> {
    let id = notice.session_id;
    if !enabled(world) || id.is_empty() {
        return None;
    }
    let fresh = !rows.contains_key(id);
    let mut row = rows.get(id).cloned().unwrap_or_else(|| {
        let username = if notice.username.is_empty() {
            notice.sub
        } else {
            notice.username
        };
        let mut row = blank_row(
            world,
            id,
            &Seed {
                sub: notice.sub,
                username,
                iss: notice.issuer,
                protocol: notice.via,
                acr: notice.acr,
                amr: notice.amr.clone(),
            },
        );
        match notice.classify.and_then(|ask| ask(username, notice.sub)) {
            Some(Principal::Workload(id)) => set(&mut row, "workload", id),
            Some(Principal::Application(id)) => {
                set(&mut row, "application", id);
            }
            None => {}
        }
        row
    });
    let due = observed(world, &mut row, notice);
    rows.insert(id.to_string(), row);
    if fresh {
        trim(world, rows);
    }
    due
}

fn observed(
    world: World<'_>,
    row: &mut Object,
    notice: &SessionNotice<'_>,
) -> Option<SessionDue> {
    let act = notice.kind;
    if !notice.issuer.is_empty() && field(row, "iss").is_empty() {
        set(row, "iss", notice.issuer);
    }
    if !notice.device_id.is_empty() {
        set(row, "deviceId", notice.device_id);
    }
    set(row, "updatedAt", world.iso());
    let mut previous = String::new();
    if act == "reauthenticated" {
        previous = if notice.previous_acr.is_empty() {
            field(row, "acr")
        } else {
            notice.previous_acr.to_string()
        };
        set(row, "acr", notice.acr);
        let amr = notice.amr.is_array().then(|| notice.amr.clone());
        set(row, "amr", amr.unwrap_or_else(|| json!([])));
        if previous == notice.acr {
            return None;
        }
    }
    let (_, short) = AUTO_ACTS.iter().find(|(name, _)| *name == act)?;
    if !auto_emit_acts(world).contains(&act) {
        if matches!(act, "revoked" | "established") {
            set(row, "state", act);
        }
        let text = format!(
            "A {short} was NOT emitted for this act: caep.autoEmit or \
             caep.autoEmitTypes excludes it."
        );
        note(row, &text, 5);
        return None;
    }
    let uri = format!("{CAEP_PREFIX}{short}");
    let mut values = Object::new();
    if matches!(act, "established" | "presented") {
        if act == "established" {
            values.insert("acr".into(), row["acr"].clone());
            values.insert("amr".into(), row["amr"].clone());
        }
        values.insert("ext_id".into(), notice.session_id.into());
        values.insert(
            "fp_ua".into(),
            user_agent_fingerprint(notice.user_agent).into(),
        );
    }
    if act == "reauthenticated" {
        values.insert("namespace".into(), ACR_NAMESPACE.into());
        values.insert("current_level".into(), notice.acr.into());
        values.insert("previous_level".into(), previous.as_str().into());
        let at = |level: &str| LEVELS.iter().position(|one| *one == level);
        if let (Some(from), Some(to)) = (at(&previous), at(notice.acr)) {
            let way = if to > from { "increase" } else { "decrease" };
            values.insert("change_direction".into(), way.into());
        }
    }
    let entity = known_entity(notice.initiating_entity).unwrap_or(
        if act == "revoked" && notice.by_admin {
            "admin"
        } else {
            "user"
        },
    );
    let payload = build_payload(
        world,
        &uri,
        &Json::Object(values),
        &Reasons {
            event_timestamp: None,
            initiating_entity: entity.to_string(),
            admin: if notice.reason.is_empty() {
                reason_for(notice)
            } else {
                notice.reason.to_string()
            },
            user: reason_for_user(notice).to_string(),
        },
    );
    world.audit.record(AuditRow {
        action: "caep.event.auto",
        protocol: "CAEP",
        target: notice.session_id.to_string(),
        summary: format!(
            "A CAEP {short} is due for session {}",
            notice.session_id
        ),
        detail: as_object(json!({ "type": uri, "via": notice.via })),
        code: None,
    });
    Some(SessionDue {
        uri,
        payload,
        subject: subject_for(row),
        session_id: notice.session_id.to_string(),
    })
}

/// `userAgentFingerprint(userAgent)`: the base64url SHA-256 of the header as
/// it arrived; '' for no header.
fn user_agent_fingerprint(user_agent: &str) -> String {
    if user_agent.is_empty() {
        return String::new();
    }
    let digest = sts_crypto::jws_alg::Hash::Sha256;
    sts_crypto::b64::encode(&digest.digest(user_agent.as_bytes()))
}

/// `reset(sessionId)`: the console's; the sign-in itself is untouched.
#[tracing::instrument(level = "debug", skip(world, rows))]
pub fn reset(world: World<'_>, rows: &mut Rows, id: &str) -> bool {
    let Some(row) = rows.get_mut(id) else {
        return false;
    };
    let blank = blank_row(world, id, &Seed::default());
    for name in [
        "state",
        "assurance",
        "compliance",
        "risk",
        "claims",
        "credentials",
        "counts",
        "total",
        "events",
        "streams",
    ] {
        set(row, name, blank[name].clone());
    }
    set(
        row,
        "notes",
        json!(["Reset from the console; the sign-in itself is untouched."]),
    );
    set(row, "updatedAt", world.iso());
    world.audit.record(AuditRow {
        action: "caep.session.reset",
        protocol: "CAEP",
        target: id.to_string(),
        summary: format!("The CAEP state of session {id} was reset"),
        detail: Object::new(),
        code: None,
    });
    true
}

/// `clear()`: how many rows went.
#[tracing::instrument(level = "debug", skip_all)]
pub fn clear(world: World<'_>, rows: &mut Rows) -> usize {
    let gone = rows.len();
    rows.clear();
    world.audit.record(AuditRow {
        action: "caep.session.clear",
        protocol: "CAEP",
        target: "caep".to_string(),
        summary: format!("{gone} CAEP session row(s) were dropped"),
        detail: Object::new(),
        code: None,
    });
    gone
}

// ---- token-claims-change -------------------------------------------------

/// A claim read from the directory: its attribute, in lower case, and where
/// in the token it goes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimSource {
    pub attribute: String,
    pub path: Vec<String>,
}

/// A configured claim over an attribute (`stats.attributeClaimRows()`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttributeClaim {
    pub attribute: String,
    pub name: String,
    pub multi: bool,
}

/// What an entry says beside its attributes, read through the model that
/// owns their names (`common/domain_classes`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EntryFacts {
    pub member_of: Vec<String>,
    /// `None` where the entry has no address.
    pub email: Option<String>,
    /// The address a proof of ownership was given for.
    pub mail_verified: String,
}

/// The claims a person's token would carry now.
pub trait ClaimFacts: Send + Sync {
    fn rows_in_realm(&self) -> Vec<ClaimSource>;
    fn attribute_claims(&self) -> Vec<AttributeClaim>;
    fn entry(&self, attributes: &Object) -> EntryFacts;
    /// `groupClaims.groupsOf(username)`: the claim's name and the groups;
    /// `None` where the claim is off or has no name.
    fn groups_of(&self, username: &str) -> Option<(String, Vec<String>)>;
    /// `roles.claimFor(...)`'s roles, `None` where the person holds none.
    fn roles_of(&self, username: &str) -> Option<Vec<String>>;
}

/// What moved about a person.
#[derive(Clone, Debug)]
pub enum ClaimsMoved<'a> {
    /// The claims themselves, already worked out.
    Claims(Object),
    /// A group's members, and whether a role came or went with it.
    Membership {
        roles_moved: bool,
    },
    Roles,
    /// The entry, its attribute names in lower case, each value a list.
    Entry {
        before: &'a Object,
        after: &'a Object,
    },
}

fn values_at(map: &Object, name: &str) -> Vec<String> {
    crate::text::items(map, name)
        .iter()
        .map(js::string)
        .collect()
}

/// null for none, the value for one, the list for several.
fn folded(values: Vec<String>) -> Json {
    match values.as_slice() {
        [] => Json::Null,
        [one] => one.as_str().into(),
        _ => json!(values),
    }
}

fn put_at(claims: &mut Object, path: &[String], value: Json) {
    let Some((name, above)) = path.split_last() else {
        return;
    };
    let mut at = claims;
    for part in above {
        let held = at.entry(part.clone()).or_insert_with(|| json!({}));
        if !held.is_object() {
            *held = json!({});
        }
        let Json::Object(next) = held else {
            return;
        };
        at = next;
    }
    at.insert(name.clone(), value);
}

/// `claimsChangeFor(notice)`: the `claims` member of a token-claims-change,
/// or `None` where nothing a token carries moved.
#[tracing::instrument(level = "debug", skip(world, facts, moved))]
pub fn claims_change_for(
    world: World<'_>,
    facts: &dyn ClaimFacts,
    username: &str,
    moved: &ClaimsMoved<'_>,
) -> Option<Object> {
    if username.is_empty() {
        return None;
    }
    let mut claims = Object::new();
    let (mut groups, mut roles) = (false, false);
    match moved {
        ClaimsMoved::Claims(given) => claims = given.clone(),
        ClaimsMoved::Membership { roles_moved } => {
            groups = true;
            roles = *roles_moved;
        }
        ClaimsMoved::Roles => roles = true,
        ClaimsMoved::Entry { before, after } => {
            for row in facts.rows_in_realm() {
                let name = row.attribute.to_lowercase();
                let now = values_at(after, &name);
                if values_at(before, &name) != now {
                    put_at(&mut claims, &row.path, folded(now));
                }
            }
            for row in facts.attribute_claims() {
                let name = row.attribute.to_lowercase();
                let now = values_at(after, &name);
                if values_at(before, &name) == now {
                    continue;
                }
                let now: Vec<String> =
                    now.into_iter().filter(|one| !one.is_empty()).collect();
                let value = match now.first() {
                    None => Json::Null,
                    Some(_) if row.multi => json!(now),
                    Some(first) => first.as_str().into(),
                };
                claims.insert(row.name, value);
            }
            let (was, now) = (facts.entry(before), facts.entry(after));
            groups = was.member_of != now.member_of;
            let verified = |one: &EntryFacts| {
                let mail = one.email.as_deref().unwrap_or("").to_lowercase();
                !mail.is_empty() && mail == one.mail_verified.to_lowercase()
            };
            if verified(&was) != verified(&now) && now.email.is_some() {
                claims.insert("email_verified".into(), verified(&now).into());
            }
        }
    }
    let mut groups_claim = String::new();
    if groups {
        if let Some((name, held)) = facts.groups_of(username) {
            claims.insert(name.clone(), json!(held));
            groups_claim = name;
        }
    }
    if roles && world.settings.value("roles.claim") != Json::Bool(false) {
        let name = world.text("roles.claimName", "roles");
        if groups_claim.is_empty() {
            groups_claim = facts
                .groups_of(username)
                .map(|(name, _)| name)
                .unwrap_or_default();
        }
        if groups_claim != name {
            let held = facts.roles_of(username).map(|all| json!(all));
            claims.insert(name, held.unwrap_or(Json::Null));
        }
    }
    (!claims.is_empty()).then_some(claims)
}
