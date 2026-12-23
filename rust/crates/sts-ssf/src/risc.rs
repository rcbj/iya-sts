// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! RISC (`ssf/risc.ts`): the account register, the events a directory write
//! or an act makes due, the opt-out of RISC 1.0 section 2.8 and its gate.
//!
//! **THE OPT-OUT IS THE ACCOUNT HOLDER'S CHOICE** and is the one thing in
//! the register nothing here drops: a row that goes leaves the choice
//! behind it, a cap is exceeded before a choice is lost, and two nodes'
//! rows are merged with the choice settled by its own count
//! ([`merge_rows`]).
//!
//! A row that goes is replaced by a MARKER (`dropped`), so another process
//! still holding it cannot bring it back. A marker is no row to a reader,
//! unless it carries a choice.

use std::cmp::Ordering;

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_credentials::js::{self, Object};

use crate::events::{self, RISC_PREFIX};
use crate::ports::{AuditRow, World};
use crate::register::{note_sent, Common, CommonStyle, Payload, Reasons, Rows};
use crate::subjects::{self, PersonFacts};
use crate::text::{
    add_one, as_object, canonical_of, count, date_ms, field, items, push, set,
    str_of, unshift,
};

/// `RISC_MARKER_KEEP_MS`: how long a marker is kept.
const MARKER_KEEP_MS: i64 = 24 * 3600 * 1000;
/// `RISC_MARKER_SETTLE_MS`: how old one is before the cap may take it.
const MARKER_SETTLE_MS: i64 = 10 * 60 * 1000;

/// `AUTO_ACTS`: an act this service can observe, and its event type.
pub const AUTO_ACTS: [(&str, &str); 14] = [
    ("purged", "account-purged"),
    ("disabled", "account-disabled"),
    ("enabled", "account-enabled"),
    ("identifier", "identifier-changed"),
    (
        "credentialChangeRequired",
        "account-credential-change-required",
    ),
    ("recoveryChanged", "recovery-information-changed"),
    ("recycled", "identifier-recycled"),
    ("recoveryActivated", "recovery-activated"),
    ("credentialCompromise", "credential-compromise"),
    ("optOutInitiated", "opt-out-initiated"),
    ("optOutCancelled", "opt-out-cancelled"),
    ("optOutEffective", "opt-out-effective"),
    ("optIn", "opt-in"),
    ("sessionsRevoked", "sessions-revoked"),
];

/// The state an opt-out act or event leaves the account in.
fn opt_state_of(name: &str) -> Option<&'static str> {
    match name {
        "optOutInitiated" | "opt-out-initiated" => Some("opt-out-initiated"),
        "optOutCancelled" | "optIn" | "opt-in" | "opt-out-cancelled" => {
            Some("opt-in")
        }
        "optOutEffective" | "opt-out-effective" => Some("opt-out"),
        _ => None,
    }
}

const EMAIL: [&str; 1] = ["mail"];
const PHONE: [&str; 2] = ["telephonenumber", "mobile"];
const KINDS: [(&str, &[&str]); 2] =
    [("email", &EMAIL), ("phone_number", &PHONE)];

// ---- rows ----------------------------------------------------------------

fn opt_out(row: &Object) -> &str {
    str_of(row, "optOut")
}

fn chose(row: &Object) -> bool {
    !matches!(opt_out(row), "" | "opt-in")
}

fn is_marker(row: &Object) -> bool {
    js::truthy_opt(row.get("dropped"))
}

/// Whether a row is one to a reader.
fn shown(row: &Object) -> bool {
    !is_marker(row) || chose(row)
}

fn opt_time(row: &Object) -> String {
    let at = field(row, "optAt");
    if !at.is_empty() && row.get("optMark") == row.get("optOut") {
        return at;
    }
    field(row, "updatedAt")
}

/// What two holders' choices are ordered by: how many moves were counted,
/// then a person over the job, then a job's claim over the state it
/// claimed, then the time.
fn opt_rank(row: &Object) -> String {
    let person = str_of(row, "optBy") != "job";
    let taken = opt_out(row) == "opt-out-initiated"
        && field(row, "optOutInitiatedAt").is_empty();
    format!(
        "{:012}{:012}{:012}{}",
        count(row, "optGen") as u64,
        u8::from(person),
        u8::from(taken),
        opt_time(row)
    )
}

const OPT_MEMBERS: [&str; 6] = [
    "optOut",
    "optOutInitiatedAt",
    "optGen",
    "optBy",
    "optAt",
    "optMark",
];

fn choice_of(row: &Object) -> Object {
    let mut out = Object::new();
    if let Some(state) = row.get("optOut") {
        out.insert("optOut".into(), state.clone());
    }
    set(
        &mut out,
        "optOutInitiatedAt",
        field(row, "optOutInitiatedAt"),
    );
    set(&mut out, "optAt", opt_time(row));
    if let Some(state) = row.get("optOut") {
        out.insert("optMark".into(), state.clone());
    }
    let moves = count(row, "optGen");
    if moves != 0.0 {
        set(&mut out, "optGen", js::num(moves));
    }
    if js::truthy_opt(row.get("optBy")) {
        out.insert("optBy".into(), row["optBy"].clone());
    }
    out
}

fn rest_of(row: &Object) -> Object {
    row.iter()
        .filter(|(name, _)| !OPT_MEMBERS.contains(&name.as_str()))
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect()
}

/// `RiscRegister.mergeRows(mine, theirs)`: what two nodes' copies of one
/// row come to, whichever is asked. The holder's choice is settled apart
/// from the rest, so a later change of anything else never carries an older
/// choice over a newer one.
#[tracing::instrument(level = "debug", skip_all)]
pub fn merge_rows(mine: &Object, theirs: &Object) -> Object {
    let later = |rank: &dyn Fn(&Object) -> String| {
        if crate::text::order(&rank(mine), &rank(theirs)) == Ordering::Less {
            theirs
        } else {
            mine
        }
    };
    let rest =
        later(&|row| field(row, "updatedAt") + &canonical_of(&rest_of(row)));
    let choice = later(&|row| opt_rank(row) + &canonical_of(&choice_of(row)));
    let mut out = rest_of(rest);
    out.extend(choice_of(choice));
    if canonical_of(&out) == canonical_of(rest) {
        return rest.clone();
    }
    out
}

/// What an entry says, read through the model that owns its attributes'
/// names (`common/domain_map`).
pub trait EntryReader: Send + Sync {
    /// `entryUUID`, '' where the entry has none.
    fn entry_uuid(&self, attributes: &Object) -> String;
    /// Whether the account is locked (`Credential.lockedSince`).
    fn locked(&self, attributes: &Object) -> bool;
    /// `serviceAccounts.isServiceAccount()`.
    fn service_account(&self, attributes: &Object) -> bool;
}

/// `applicationAccountId(identifier)`: an application's row.
#[tracing::instrument(level = "debug")]
pub fn application_account_id(identifier: &str) -> String {
    if identifier.is_empty() {
        return String::new();
    }
    format!("application:{identifier}")
}

/// What a write did to a directory entry.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Write {
    #[default]
    Created,
    Updated,
    Deleted,
}

/// A directory write, as the directory reports it: attribute names in lower
/// case, each value a list.
#[derive(Clone, Default)]
pub struct EntryNotice<'a> {
    pub write: Write,
    pub username: &'a str,
    pub dn: &'a str,
    pub realm: &'a str,
    pub issuer: &'a str,
    pub before: Object,
    pub after: Object,
    pub context: ActContext<'a>,
}

/// What is known about why an act happened.
#[derive(Clone, Default)]
pub struct ActContext<'a> {
    /// `hijacking` or `bulk-account`, for account-disabled.
    pub reason: &'a str,
    pub reason_admin: &'a str,
    pub initiating_entity: &'a str,
    /// The device a sessions-revoked or a compromise is about.
    pub device_subject: Option<Json>,
}

/// An act no directory write shows.
#[derive(Clone, Default)]
pub struct AccountNotice<'a> {
    /// One of [`AUTO_ACTS`]' acts.
    pub act: &'a str,
    pub username: &'a str,
    /// The application whose account it is, or ''.
    pub application: &'a str,
    pub dn: &'a str,
    pub realm: &'a str,
    pub issuer: &'a str,
    pub email: &'a str,
    pub phone: &'a str,
    pub service_account: Option<bool>,
    pub values: Json,
    pub context: ActContext<'a>,
}

/// An event that is due.
#[derive(Clone, Debug, PartialEq)]
pub struct AccountDue {
    pub uri: String,
    pub payload: Payload,
    /// `None` where the account has no identifier the type may name.
    pub subject: Option<Json>,
    pub account_id: String,
    pub act: &'static str,
    pub initiating_entity: String,
}

/// Whether an event about an account may be sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Gate {
    Send,
    /// The opt-out does not apply to this account, and why.
    NotApplicable(&'static str),
    /// The holder opted out, and why nothing is sent.
    Suppressed(&'static str),
}

const NO_HOLDER_APPLICATION: &str =
    "This account is an APPLICATION, and RISC section 2.8's opt-out is the \
     account holder's choice: an application has no holder to make it, so \
     the opt-out gate does not apply and every event about it is exchanged.";
const NO_HOLDER_SERVICE: &str =
    "This account is a SERVICE ACCOUNT, and RISC section 2.8's opt-out is \
     the account holder's choice: a service account is used by software and \
     answered for by its owner, so it has no holder to make it. The opt-out \
     gate does not apply and every event about it is exchanged.";
const OPTED_OUT: &str =
    "This account is in the RISC opt-out state, so nothing but an opt-out \
     event is sent about it (risc.honourOptOut). RISC section 2.8 says an \
     opted-out account is not participating in event exchange. Turn that \
     setting off to send anyway, which is how a receiver that ignores an \
     opt-out gets to be shown doing it.";

/// `optOutApplies(row)`: why the opt-out does not apply, `None` where it
/// does.
#[tracing::instrument(level = "debug", skip_all)]
pub fn opt_out_exempt(row: Option<&Object>) -> Option<&'static str> {
    let row = row?;
    if str_of(row, "kind") == "application" {
        return Some(NO_HOLDER_APPLICATION);
    }
    (row.get("serviceAccount") == Some(&Json::Bool(true)))
        .then_some(NO_HOLDER_SERVICE)
}

fn short_name(uri: &str) -> &str {
    uri.strip_prefix(RISC_PREFIX).unwrap_or("")
}

/// `gate(row, uri)`: an opted-out account is spoken of only by the opt-out
/// events themselves, which a receiver has to hear or it would never learn
/// of the choice.
#[tracing::instrument(level = "debug", skip(world, row))]
pub fn gate(world: World<'_>, row: &Object, uri: &str) -> Gate {
    if let Some(why) = opt_out_exempt(Some(row)) {
        return Gate::NotApplicable(why);
    }
    if opt_state_of(short_name(uri)).is_some()
        || !world.on("risc.honourOptOut")
        || opt_out(row) != "opt-out"
    {
        return Gate::Send;
    }
    Gate::Suppressed(OPTED_OUT)
}

/// `refusals(row, uri)`: the one sentence the register refuses outright.
#[tracing::instrument(level = "debug", skip(row))]
pub fn refusal(row: &Object, uri: &str) -> Option<&'static str> {
    (str_of(row, "lifecycle") == "purged"
        && short_name(uri) == "account-enabled")
        .then_some(
            "This account is PURGED, which RISC defines as permanently \
             deleted, so it cannot be enabled. That sentence is either a \
             transmitter contradicting itself or a receiver about to be told \
             to restore access to something that does not exist, and it is \
             the one thing this register refuses outright. Reset the account \
             to send it.",
        )
}

/// The holder's opt-out, as the portal draws it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OptOut {
    pub state: String,
    pub since: String,
    /// The one move the state allows, `None` where the opt-out does not
    /// apply.
    pub next: Option<&'static str>,
    /// Why it does not apply, '' where it does.
    pub why: &'static str,
}

struct Act {
    act: &'static str,
    values: Json,
    subject: Option<Json>,
    note: &'static str,
}

impl Act {
    fn of(act: &'static str) -> Act {
        Act {
            act,
            values: json!({}),
            subject: None,
            note: "",
        }
    }
}

struct Move {
    from: String,
    to: String,
    format: &'static str,
}

fn identifier(format: &str, value: &str) -> Json {
    if format == "email" {
        json!({ "format": "email", "email": value })
    } else {
        json!({ "format": "phone_number", "phone_number": value })
    }
}

fn values_of(attributes: &Object, names: &[&str]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for name in names {
        for value in items(attributes, name) {
            let text = js::string_or_empty(Some(value));
            let one = js::trim(&text);
            if !one.is_empty() && !out.iter().any(|held| held == one) {
                out.push(one.to_string());
            }
        }
    }
    out
}

fn same(a: &str, b: &str, format: &str) -> bool {
    if format == "email" {
        a.to_lowercase() == b.to_lowercase()
    } else {
        a == b
    }
}

fn holds(list: &[String], value: &str, format: &str) -> bool {
    list.iter().any(|one| same(one, value, format))
}

/// `identifierMoves(before, after)`: which address or number became which,
/// attribute by attribute first and then across them. A value that only
/// changed its attribute did not move.
fn identifier_moves(before: &Object, after: &Object) -> Vec<Move> {
    let mut out = Vec::new();
    if before.is_empty() || after.is_empty() {
        return out;
    }
    for (format, names) in KINDS {
        let (was, now) = (values_of(before, names), values_of(after, names));
        let (mut left_over, mut arrived_over) = (Vec::new(), Vec::new());
        let (mut seen_left, mut seen_arrived) = (Vec::new(), Vec::new());
        for name in names {
            let gone = |held: &Object, other: &[String], seen: &[String]| {
                values_of(held, &[name])
                    .into_iter()
                    .filter(|value| {
                        !holds(other, value, format)
                            && !holds(seen, value, format)
                    })
                    .collect::<Vec<String>>()
            };
            let left = gone(before, &now, &seen_left);
            let arrived = gone(after, &was, &seen_arrived);
            seen_left.extend(left.iter().cloned());
            seen_arrived.extend(arrived.iter().cloned());
            let pairs = left.len().min(arrived.len());
            for (from, to) in left.iter().zip(&arrived) {
                out.push(Move {
                    from: from.clone(),
                    to: to.clone(),
                    format,
                });
            }
            left_over.extend(left.into_iter().skip(pairs));
            arrived_over.extend(arrived.into_iter().skip(pairs));
        }
        let mut arrived = arrived_over.into_iter();
        for from in left_over {
            out.push(Move {
                from,
                to: arrived.next().unwrap_or_default(),
                format,
            });
        }
    }
    out
}

/// `recoveryChannelActs()`: the address an account is recovered through.
fn recovery_acts(write: Write, before: &Object, after: &Object) -> Vec<Act> {
    if write != Write::Updated || before.is_empty() || after.is_empty() {
        return Vec::new();
    }
    let channel = |map: &Object| {
        let first = |names: &[&str]| {
            values_of(map, names)
                .first()
                .map(|one| one.to_lowercase())
                .unwrap_or_default()
        };
        let address = first(&EMAIL);
        let verified =
            !address.is_empty() && first(&["stsmailverified"]) == address;
        (address, verified)
    };
    let (was, now) = (channel(before), channel(after));
    if was == now {
        return Vec::new();
    }
    let note = if was.0.is_empty() {
        "A recovery email address was added."
    } else if now.0.is_empty() {
        "The recovery email address was removed."
    } else if was.0 != now.0 {
        "The recovery email address was changed."
    } else if now.1 {
        "The recovery email address was verified."
    } else {
        "The recovery email address is no longer verified."
    };
    vec![Act {
        note,
        ..Act::of("recoveryChanged")
    }]
}

fn reason_for(act: &Act, context: &ActContext<'_>, dn: &str) -> String {
    if !act.note.is_empty() {
        return act.note.to_string();
    }
    let at = if dn.is_empty() { "this directory" } else { dn };
    let usual = match act.act {
        "purged" => format!("The entry {at} was deleted from this directory."),
        "disabled" => format!("The account at {at} was marked inactive."),
        "enabled" => format!("The account at {at} was marked active again."),
        "recycled" => {
            format!("An identifier another account released was given to {at}.")
        }
        "identifier" => format!("An identifier on {at} was changed."),
        _ if !context.reason_admin.is_empty() => {
            return context.reason_admin.to_string();
        }
        "credentialChangeRequired" => {
            format!("An administrator reset the password of {at}.")
        }
        "recoveryChanged" => {
            format!("The recovery information of {at} changed.")
        }
        "recoveryActivated" => {
            format!("Account recovery was started for {at}.")
        }
        "credentialCompromise" => {
            format!("A credential of {at} was compromised.")
        }
        "sessionsRevoked" => {
            format!("Every session of {at} on one device was ended.")
        }
        _ => format!(
            "The account holder of {at} changed their RISC participation."
        ),
    };
    usual
}

fn reason_for_user(act: &str) -> &'static str {
    match act {
        "purged" => "Your account was deleted.",
        "disabled" => "Your account has been disabled.",
        "enabled" => "Your account has been enabled.",
        "credentialChangeRequired" => {
            "Your password was reset and must be changed."
        }
        "recoveryChanged" => "Your account recovery information changed.",
        "recycled" => {
            "A contact detail you were given used to belong to another account."
        }
        "recoveryActivated" => "Recovery of your account was started.",
        "credentialCompromise" => "A credential of yours was compromised.",
        "sessionsRevoked" => "Your sessions on one of your devices were ended.",
        _ if opt_state_of(act).is_some() => {
            "Your security-event sharing choice changed."
        }
        _ => "One of your contact details was changed.",
    }
}

fn note(row: &mut Object, text: &str) {
    push(row, "notes", text.into(), 5);
}

/// `enabled()`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn enabled(world: World<'_>) -> bool {
    world.on("risc.enabled")
}

/// `autoEmitActs()`: the acts that make an event due by themselves.
#[tracing::instrument(level = "debug", skip_all)]
pub fn auto_emit_acts(world: World<'_>) -> Vec<&'static str> {
    if !enabled(world) || !world.on("risc.autoEmit") {
        return Vec::new();
    }
    crate::caep::chosen_acts(
        world,
        "risc.autoEmitTypes",
        RISC_PREFIX,
        &AUTO_ACTS,
    )
}

/// `buildPayload(uri, values, options)`: the common members only on a type
/// whose row has them.
#[tracing::instrument(level = "debug", skip(world, values, why))]
pub fn build_payload(
    world: World<'_>,
    uri: &str,
    values: &Json,
    why: &Reasons,
) -> Payload {
    let Some(row) = events::by_uri(uri) else {
        return Payload::default();
    };
    let mut body = events::generate(world, uri, values);
    let mut common = None;
    if row.members.iter().any(|m| m.name == "reason_admin") {
        let written = Common {
            family: "risc",
            event_timestamp: why
                .event_timestamp
                .unwrap_or_else(|| world.now_s() as f64),
            reason_admin: why.admin.clone(),
            reason_user: why.user.clone(),
        };
        body.extend(written.write(&CommonStyle::of_realm(world, "risc"), None));
        common = Some(written);
    }
    Payload {
        body,
        common,
        opt_move_counted: false,
    }
}

/// `googleSubjectType(subject)`: `subject_type` in place of `format`, where
/// the mode allows that shape.
#[tracing::instrument(level = "debug", skip_all)]
pub fn google_subject_type(world: World<'_>, subject: Json) -> Json {
    let on = js::truthy(&world.settings.in_force("risc.googleSubjectType"));
    match subject {
        Json::Object(map) if on && map.contains_key("format") => map
            .into_iter()
            .map(|(name, value)| match name.as_str() {
                "format" => ("subject_type".to_string(), value),
                _ => (name, value),
            })
            .collect::<Object>()
            .into(),
        other => other,
    }
}

/// `subjectFor(row, uri)`: who an event of this type is about, in the
/// format the type takes or the realm chose.
#[tracing::instrument(level = "debug", skip(world, row))]
pub fn subject_for(world: World<'_>, row: &Object, uri: &str) -> Option<Json> {
    let application = field(row, "application");
    if str_of(row, "kind") == "application" && !application.is_empty() {
        return subjects::application_subject(&application, "");
    }
    let formats = events::by_uri(uri).and_then(|r| r.subject_formats.clone());
    let formats = formats.unwrap_or_default();
    let (email, phone) = (field(row, "email"), field(row, "phone"));
    let subject = if formats.contains(&"email") {
        let email = if email.is_empty() {
            default_email(world, row)
        } else {
            email
        };
        if !email.is_empty() {
            identifier("email", &email)
        } else if !phone.is_empty() && formats.contains(&"phone_number") {
            identifier("phone_number", &phone)
        } else {
            return None;
        }
    } else {
        let name = match field(row, "sub") {
            sub if sub.is_empty() => field(row, "accountId"),
            sub => sub,
        };
        subjects::subject_for_user(
            world,
            &name,
            &world.text("risc.subjectFormat", "iss_sub"),
            &field(row, "iss"),
            &PersonFacts {
                mail: email,
                phone,
                subject: field(row, "subject"),
                ..PersonFacts::default()
            },
        )
    };
    Some(google_subject_type(world, subject))
}

fn default_email(world: World<'_>, row: &Object) -> String {
    let name = [field(row, "accountId"), field(row, "sub")]
        .into_iter()
        .find(|one| !one.is_empty())
        .unwrap_or_else(|| "unknown".into());
    if name.find('@').is_some_and(|at| at > 0) {
        return name;
    }
    if world.settings.invents_claim_values() {
        return world.people.invented_mail_of(&name);
    }
    String::new()
}

/// What a new row is made from; '' is absent.
#[derive(Clone, Debug, Default)]
struct Seed {
    sub: String,
    username: String,
    iss: String,
    dn: String,
    realm: String,
    email: String,
    phone: String,
}

fn blank_row(world: World<'_>, id: &str, seed: Seed) -> Object {
    let or_id = |text: String| {
        if text.is_empty() {
            id.to_string()
        } else {
            text
        }
    };
    let now = world.iso();
    as_object(json!({
        "accountId": id,
        "sub": or_id(seed.sub),
        "username": or_id(seed.username),
        "iss": seed.iss,
        "dn": seed.dn,
        "realm": seed.realm,
        "email": seed.email,
        "phone": seed.phone,
        "formerIdentifiers": [],
        "releasedIdentifiers": [],
        "createdAt": now,
        "updatedAt": now,
        "lifecycle": "active",
        "optOut": "opt-in",
        "credentialStanding": "",
        "credentialChangeRequired": false,
        "recoveryActivated": false,
        "identifierChanges": [],
        "credentials": [],
        "counts": {},
        "total": 0,
        "suppressed": 0,
        "events": [],
        "streams": [],
        "notes": []
    }))
}

/// `releaseIdentifier(row, value, format)`: an identifier this account no
/// longer has, remembered so that somebody else being given it is seen.
fn release(world: World<'_>, row: &mut Object, value: &str, format: &str) {
    if value.is_empty() {
        return;
    }
    let mut kept: Vec<Json> = items(row, "releasedIdentifiers")
        .iter()
        .filter(|one| one["value"].as_str() != Some(value))
        .cloned()
        .collect();
    kept.push(json!({ "value": value, "format": format, "at": world.iso() }));
    let from = kept.len().saturating_sub(20);
    set(row, "releasedIdentifiers", kept.split_off(from));
}

fn remember_former(row: &mut Object, value: &str) {
    let known = items(row, "formerIdentifiers")
        .iter()
        .any(|one| one.as_str() == Some(value));
    if !value.is_empty() && !known {
        push(row, "formerIdentifiers", value.into(), usize::MAX);
    }
}

/// `moveIdentifier(row, subject, now)`: the identifier the row had, moved
/// to `now`; answers the old one.
fn move_identifier(
    world: World<'_>,
    row: &mut Object,
    subject: &Json,
    now: &str,
) -> String {
    let format = js::string_or(
        subject
            .get("format")
            .or_else(|| subject.get("subject_type")),
        "",
    );
    let (format, member, held) = if format == "phone_number" {
        ("phone_number", "phone_number", "phone")
    } else {
        ("email", "email", "email")
    };
    let current = field(row, held);
    let named = js::string_or(subject.get(member), "");
    let old = if named.is_empty() {
        current.clone()
    } else {
        named
    };
    remember_former(row, &old);
    release(world, row, &old, format);
    if current.is_empty() || (!old.is_empty() && same(&old, &current, format)) {
        set(row, held, now);
    }
    old
}

/// `stampOpt(row, counted, byJob)`.
fn stamp_opt(world: World<'_>, row: &mut Object, counted: bool, job: bool) {
    set(row, "optAt", world.iso());
    let state = row.get("optOut").cloned().unwrap_or_default();
    set(row, "optMark", state);
    if counted {
        add_one(row, "optGen");
        if job {
            set(row, "optBy", "job");
        } else {
            row.shift_remove("optBy");
        }
    }
}

fn set_opt(world: World<'_>, row: &mut Object, state: &str) {
    set(row, "optOut", state);
    let since = if state == "opt-out-initiated" {
        world.iso()
    } else {
        String::new()
    };
    set(row, "optOutInitiatedAt", since);
}

/// `applyOptOut()`: the state a received opt-out event declares. A move the
/// diagram does not have is applied and said, since the state it declares is
/// the one the receiver will believe.
fn apply_opt_out(
    world: World<'_>,
    row: &mut Object,
    short: &str,
    state: &str,
    warnings: &mut Vec<String>,
) {
    let from = opt_out(row).to_string();
    if from == state {
        return;
    }
    let legal: &[&str] = match short {
        "opt-out-initiated" => &["opt-in"],
        "opt-in" => &["opt-out", "opt-out-initiated"],
        _ => &["opt-out-initiated"],
    };
    if !legal.contains(&from.as_str()) {
        warnings.push(format!(
            "RISC section 2.8's state diagram has no {short} out of the \
             \"{from}\" state — it allows one only from {}. It is applied \
             anyway, because the state this event DECLARES is the state the \
             receiver will believe, and a register that refused to follow \
             would be reporting something the far end does not think.",
            legal.join(" or ")
        ));
    }
    if short == "opt-out-effective" && from == "opt-in" {
        warnings.push(
            "This skipped opt-out-initiated, which is the state that exists \
             to stop a hijacker opting out the moment they take an account \
             over and silencing the events that would report them."
                .into(),
        );
    }
    set_opt(world, row, state);
    stamp_opt(world, row, false, false);
}

/// `applyToState(row, uri, payload, subject)`: what a sent event says of an
/// account, said of its row.
#[tracing::instrument(level = "debug", skip(world, row, payload, subject))]
pub fn apply_to_state(
    world: World<'_>,
    row: &mut Object,
    uri: &str,
    payload: &Payload,
    subject: &Json,
) -> events::Verdict {
    let mut verdict = events::Verdict::default();
    let short = short_name(uri);
    if short.is_empty() {
        return verdict;
    }
    let body = &payload.body;
    let lifecycle = field(row, "lifecycle");
    let purged = lifecycle == "purged";
    let mut warn = |text: &str| verdict.warnings.push(text.to_string());
    if purged && short != "account-purged" {
        match refusal(row, uri) {
            Some(why) => verdict.errors.push(why.to_string()),
            None => warn(
                "This account is PURGED and something is still being said \
                 about it. That is not forbidden — a compromise can be \
                 discovered after a deletion — and a receiver that has \
                 already removed the account has nothing left to apply it \
                 to, which is what makes it worth noticing.",
            ),
        }
    }
    match short {
        "account-disabled" => {
            if lifecycle == "disabled" {
                warn(
                    "This account was already disabled. A second disable is \
                     harmless and a receiver should be idempotent about it, \
                     which is exactly the thing worth testing.",
                );
            }
            if !purged {
                set(row, "lifecycle", "disabled");
            }
            let reason = str_of(body, "reason");
            if !reason.is_empty() {
                note(row, &format!("Disabled, reason \"{reason}\"."));
            }
        }
        "account-enabled" => {
            if lifecycle == "active" {
                warn(
                    "This account was not disabled, so there was nothing to \
                     enable. A receiver acting on the pair will have nothing \
                     to undo — which is harmless here and is the shape of a \
                     transmitter that sends the whole state on every write \
                     rather than the change.",
                );
            }
            if !purged {
                set(row, "lifecycle", "active");
            }
        }
        "account-purged" => {
            if purged {
                warn("This account was already purged.");
            }
            set(row, "lifecycle", "purged");
            release_held(world, row);
        }
        "account-credential-change-required" => {
            set(row, "credentialChangeRequired", true);
            warn(
                "This says a credential change was REQUIRED and not that one \
                 happened. Nothing here says the person complied, and they \
                 may never; what a receiver learns is that this provider no \
                 longer trusts what it currently holds.",
            );
        }
        "credential-compromise" => {
            set(row, "credentialStanding", "compromised");
            let at = body.get("event_timestamp").filter(|v| v.is_number());
            unshift(
                row,
                "credentials",
                json!({
                    "at": world.iso(),
                    "credentialType": field(body, "credential_type"),
                    "discoveredAt": at.cloned().unwrap_or_else(|| json!(0)),
                }),
                world.keep("risc.historyPerAccount"),
            );
        }
        "identifier-changed" => {
            let now = field(body, "new-value");
            if now.is_empty() {
                warn(
                    "There is no `new-value`, so this says an identifier the \
                     receiver holds is stale without saying what to hold \
                     instead. That is legal — the member is optional — and \
                     it is nearly useless. Note the HYPHEN: `new_value` is \
                     not the member RISC defines and is silently ignored.",
                );
            }
            let old = move_identifier(world, row, subject, &now);
            unshift(
                row,
                "identifierChanges",
                json!({ "at": world.iso(), "from": old, "to": now }),
                world.keep("risc.historyPerAccount"),
            );
        }
        "identifier-recycled" => {
            warn(
                "THIS IDENTIFIER NOW BELONGS TO SOMEBODY ELSE. A receiver \
                 keyed on an email address rather than on an iss_sub pair \
                 will let the new owner into the old owner's account and \
                 nothing anywhere was compromised — which is the whole \
                 argument for not keying on an address, and the reason this \
                 event type exists.",
            );
            let email = field(row, "email");
            remember_former(row, &email);
        }
        "recovery-activated" => {
            set(row, "recoveryActivated", true);
            warn(
                "A recovery flow is how a legitimate owner gets back in AND \
                 how an attacker who controls the recovery channel takes \
                 over, and this transmitter cannot tell which. A receiver is \
                 expected to weigh it rather than act on it.",
            );
        }
        "recovery-information-changed" => {
            note(row, "Recovery information changed.");
        }
        "sessions-revoked" => warn(
            "This is the PLURAL event: every session this account has, \
             everywhere, which is a far larger instruction than CAEP's \
             session-revoked whose subject names ONE of them. The two names \
             differ by one letter.",
        ),
        _ => {
            if let Some(state) = opt_state_of(short) {
                if !payload.opt_move_counted {
                    let warnings = &mut verdict.warnings;
                    apply_opt_out(world, row, short, state, warnings);
                }
            }
        }
    }
    set(row, "updatedAt", world.iso());
    verdict
}

fn release_held(world: World<'_>, row: &mut Object) {
    let (email, phone) = (field(row, "email"), field(row, "phone"));
    release(world, row, &email, "email");
    release(world, row, &phone, "phone_number");
}

/// `applyActLocally(row, act)`: the act's effect on the row where no event
/// carries it.
fn apply_act(
    world: World<'_>,
    row: &mut Object,
    act: &str,
    values: &Json,
    subject: Option<&Json>,
) {
    match act {
        "purged" => {
            set(row, "lifecycle", "purged");
            release_held(world, row);
        }
        "disabled" => set(row, "lifecycle", "disabled"),
        "enabled" => set(row, "lifecycle", "active"),
        "identifier" => {
            let now = js::string_or(values.get("new-value"), "");
            move_identifier(world, row, subject.unwrap_or(&Json::Null), &now);
        }
        "recycled" => note(
            row,
            "An identifier this account now holds was recycled from another \
             account.",
        ),
        "recoveryActivated" => set(row, "recoveryActivated", true),
        "credentialCompromise" => {
            set(row, "credentialStanding", "compromised");
        }
        "credentialChangeRequired" => {
            set(row, "credentialChangeRequired", true);
        }
        "recoveryChanged" => note(row, "Recovery information changed."),
        "sessionsRevoked" => {
            note(row, "Every session on one device was ended.");
        }
        _ => {
            if let Some(state) = opt_state_of(act) {
                set_opt(world, row, state);
                stamp_opt(world, row, true, act == "optOutEffective");
            }
        }
    }
    set(row, "updatedAt", world.iso());
}

/// One realm's account register, for the length of one change
/// ([`crate::register::Register`]).
pub struct Risc<'a> {
    world: World<'a>,
    rows: &'a mut Rows,
}

impl<'a> Risc<'a> {
    /// Over the rows a change was given.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(world: World<'a>, rows: &'a mut Rows) -> Risc<'a> {
        Risc { world, rows }
    }

    fn has(&self, id: &str) -> bool {
        self.rows.get(id).is_some_and(shown)
    }

    /// `get(accountId)`: a copy, no marker's.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn get(&self, id: &str) -> Option<Object> {
        let mut row = self.rows.get(id).filter(|row| shown(row))?.clone();
        row.shift_remove("dropped");
        Some(row)
    }

    fn each(&self) -> impl Iterator<Item = (&String, &Object)> {
        self.rows.iter().filter(|(_, row)| shown(row))
    }

    fn put(&mut self, id: &str, mut row: Object) {
        row.shift_remove("dropped");
        self.rows.insert(id.to_string(), row);
    }

    /// `rowFor(accountId, { iss })`: the account's row, made where there is
    /// none. `None` for no account.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn row_for(&mut self, id: &str, issuer: &str) -> Option<Object> {
        if id.is_empty() {
            return None;
        }
        if !self.has(id) {
            let seed = Seed {
                iss: issuer.to_string(),
                ..Seed::default()
            };
            let mut row = blank_row(self.world, id, seed);
            push(
                &mut row,
                "notes",
                "This row was created by an event rather than by a directory \
                 write, so nothing here has ever held this account."
                    .into(),
                usize::MAX,
            );
            self.put(id, row);
            self.trim(id);
        }
        self.get(id)
    }

    /// An event about the account was not sent because of its holder's
    /// opt-out.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn count_suppressed(&mut self, id: &str) {
        if let Some(row) = self.rows.get_mut(id) {
            add_one(row, "suppressed");
        }
    }

    /// `list()`: every row, oldest first.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn list(&self) -> Vec<Object> {
        self.each().filter_map(|(id, _)| self.get(id)).collect()
    }

    /// `dropRow(id, keepChoice, note)`.
    fn drop_row(&mut self, id: &str, keep_choice: bool, why: Option<String>) {
        let Some(row) = self.rows.get(id) else {
            return;
        };
        let mut marker = blank_row(
            self.world,
            id,
            Seed {
                sub: field(row, "sub"),
                username: field(row, "username"),
                iss: field(row, "iss"),
                dn: field(row, "dn"),
                realm: field(row, "realm"),
                email: field(row, "email"),
                phone: field(row, "phone"),
            },
        );
        if keep_choice {
            let subject = field(row, "subject");
            if !subject.is_empty() {
                set(&mut marker, "subject", subject);
            }
            let state = opt_out(row);
            let state = if state.is_empty() { "opt-in" } else { state };
            set(&mut marker, "optOut", state);
            let since = field(row, "optOutInitiatedAt");
            set(&mut marker, "optOutInitiatedAt", since);
            set(&mut marker, "optGen", js::num(count(row, "optGen")));
            for (name, with) in [("optBy", None), ("optAt", Some("optMark"))] {
                if js::truthy_opt(row.get(name)) {
                    for one in [Some(name), with].into_iter().flatten() {
                        let held = row.get(one).cloned();
                        set(&mut marker, one, held.unwrap_or_default());
                    }
                }
            }
            if let Some(why) = why {
                set(&mut marker, "notes", json!([why]));
            }
        }
        set(&mut marker, "dropped", self.world.iso());
        self.rows.insert(id.to_string(), marker);
    }

    /// `trim()`: settled markers first, then rows with no choice, never the
    /// one just made (`keep`), whose act would go with it. A register over
    /// its cap with nothing but choices left stays over it (STS-SSF-0130).
    fn trim(&mut self, keep: &str) {
        let cap = match self.world.number("risc.maxAccountsTracked") {
            n if n.is_nan() || n == 0.0 => 200.0,
            n => n,
        };
        let over = |n: usize| n as f64 > cap;
        if !over(self.rows.len()) {
            return;
        }
        let settled = self.world.clock.now_ms() - MARKER_SETTLE_MS;
        let mut markers: Vec<(i64, String)> = self
            .rows
            .iter()
            .filter(|(_, row)| !shown(row))
            .filter_map(|(id, row)| {
                Some((date_ms(&field(row, "dropped"))?, id.clone()))
            })
            .filter(|(at, _)| *at < settled)
            .collect();
        markers.sort_by(|a, b| {
            a.0.cmp(&b.0).then_with(|| crate::text::order(&a.1, &b.1))
        });
        let mut held = self.each().count();
        let evictable: Vec<String> = self
            .each()
            .filter(|(id, row)| !chose(row) && *id != keep)
            .map(|(id, _)| id.clone())
            .collect();
        for (_, id) in markers {
            if !over(self.rows.len()) {
                break;
            }
            self.rows.shift_remove(&id);
        }
        for id in evictable {
            if !over(held) {
                break;
            }
            self.drop_row(&id, true, None);
            held -= 1;
        }
        if over(held) {
            tracing::warn!(
                "{}risc: the account register holds {held} rows over its cap \
                 of {cap} (risc.maxAccountsTracked), and every row left is \
                 an account holder's opt-out, which is never dropped. Raise \
                 the cap.",
                tag(codes::STS_SSF_0130)
            );
        }
    }

    /// `purgeMarkers()`: markers old enough that no process still holds the
    /// row they replaced. A scheduler job's.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn purge_markers(&mut self) -> usize {
        let before = self.world.clock.now_ms() - MARKER_KEEP_MS;
        let had = self.rows.len();
        self.rows.retain(|_, row| {
            shown(row)
                || date_ms(&field(row, "dropped")).is_none_or(|at| at >= before)
        });
        had - self.rows.len()
    }

    /// `accountIdOf(subject)`: the row a subject is about, or ''.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn account_id_of(&self, subject: &Json) -> String {
        if subject["format"].as_str() == Some("complex") {
            let user = &subject["user"];
            if js::truthy(user) {
                return self.account_id_of(user);
            }
            let id =
                application_account_id(&subjects::application_id_of(subject));
            return if self.has(&id) { id } else { String::new() };
        }
        let text = |name: &str| js::string_or(subject.get(name), "");
        let format = match text("format") {
            one if one.is_empty() => text("subject_type"),
            one => one,
        };
        let candidate = match format.as_str() {
            "iss_sub" => text("sub"),
            "email" => text("email"),
            "phone_number" => text("phone_number"),
            "opaque" => text("id"),
            "account" => {
                let uri = text("uri");
                uri.strip_prefix("acct:").unwrap_or(&uri).to_string()
            }
            "uri" => text("uri").rsplit('/').next().unwrap_or("").to_string(),
            _ => String::new(),
        };
        self.match_account(&candidate)
    }

    fn match_account(&self, value: &str) -> String {
        if value.is_empty() || self.has(value) {
            return value.to_string();
        }
        let uuid = value
            .get(..9)
            .is_some_and(|head| head.eq_ignore_ascii_case("urn:uuid:"));
        if uuid {
            let name = self.world.people.name_for_subject(value);
            if !name.is_empty() && self.has(&name) {
                return name;
            }
        }
        let is = |row: &Object, name: &str| str_of(row, name) == value;
        self.each()
            .find(|(_, row)| {
                ["sub", "email", "subject", "phone"]
                    .iter()
                    .any(|name| is(row, name))
                    || items(row, "formerIdentifiers")
                        .iter()
                        .any(|one| one.as_str() == Some(value))
            })
            .map(|(id, _)| id.clone())
            .unwrap_or_default()
    }

    /// `noteTransmitted(record, claims)`: a SET about an account was put on
    /// a stream. `None` where the subject is no account of this register.
    #[tracing::instrument(level = "debug", skip(self, claims, payload))]
    pub fn note_transmitted(
        &mut self,
        stream_id: &str,
        claims: &Json,
        payload: &Payload,
    ) -> Option<events::Verdict> {
        let (uri, _) = claims["events"].as_object()?.iter().next()?;
        if !enabled(self.world) || !uri.starts_with(RISC_PREFIX) {
            return None;
        }
        let id = self.account_id_of(&claims["sub_id"]);
        let mut row = self.get(&id)?;
        let world = self.world;
        let verdict =
            apply_to_state(world, &mut row, uri, payload, &claims["sub_id"]);
        note_sent(
            world,
            &mut row,
            uri,
            &js::string_or(claims.get("jti"), ""),
            stream_id,
            &verdict.warnings,
            world.keep("risc.eventsPerAccount"),
        );
        self.put(&id, row);
        Some(verdict)
    }

    /// `noteOwnAct(row, txn)`: an act of this service, so that the SET a
    /// partner sends back about it is known for its own echo.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn note_own_act(&mut self, id: &str, txn: &str) {
        let Some(mut row) = self.get(id).filter(|_| !txn.is_empty()) else {
            return;
        };
        unshift(
            &mut row,
            "ownActs",
            json!({ "txn": txn, "at": self.world.iso() }),
            self.world.keep("risc.eventsPerAccount"),
        );
        self.put(id, row);
    }

    /// `ownAct(subject, txn)`.
    #[tracing::instrument(level = "debug", skip(self, subject))]
    pub fn own_act(&self, subject: &Json, txn: &str) -> bool {
        if txn.is_empty() {
            return false;
        }
        self.get(&self.account_id_of(subject)).is_some_and(|row| {
            items(&row, "ownActs")
                .iter()
                .any(|one| one["txn"].as_str() == Some(txn))
        })
    }

    /// `retireNamesake(notice)`: a name given to another account starts
    /// without the first one's row, which is filed under its subject.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn retire_namesake(
        &mut self,
        entries: &dyn EntryReader,
        notice: &EntryNotice<'_>,
    ) {
        let id = notice.username;
        if notice.write == Write::Deleted || id.is_empty() {
            return;
        }
        let Some(mut row) = self.get(id) else {
            return;
        };
        let subject = subject_urn(&entries.entry_uuid(&notice.after));
        let held = field(&row, "subject");
        let lifecycle = field(&row, "lifecycle");
        let other = if held.is_empty() {
            lifecycle == "purged"
        } else {
            !subject.is_empty() && held != subject
        };
        if !other {
            return;
        }
        let now = self.world.iso();
        let key = if !held.is_empty() && !self.has(&held) {
            held
        } else {
            let at = match field(&row, "updatedAt") {
                at if at.is_empty() => now.clone(),
                at => at,
            };
            format!("{id}#{at}")
        };
        self.drop_row(id, false, None);
        set(&mut row, "accountId", key.as_str());
        note(
            &mut row,
            &format!(
                "The name {id} was given to a new account on {now}, so this \
                 row is filed under {key} and the new account starts without \
                 it."
            ),
        );
        tracing::info!(
            "risc: the register's row for {id} was about an account that no \
             longer has the name ({lifecycle}); it is filed under {key} and \
             the new account starts fresh."
        );
        self.put(&key, row);
    }

    /// The row filed under a name the account no longer has.
    fn renamed(&mut self, id: &str, subject: &str) -> Option<Object> {
        if subject.is_empty() {
            return None;
        }
        let former = self
            .each()
            .find(|(_, row)| str_of(row, "subject") == subject)
            .map(|(id, _)| id.clone())?;
        let mut row = self.get(&former)?;
        self.drop_row(&former, false, None);
        let mut names: Vec<Json> = items(&row, "formerIdentifiers")
            .iter()
            .filter(|one| one.as_str() != Some(&former))
            .cloned()
            .collect();
        names.push(former.into());
        set(&mut row, "formerIdentifiers", names);
        for name in ["accountId", "username", "sub"] {
            set(&mut row, name, id);
        }
        self.put(id, row.clone());
        Some(row)
    }

    /// `observe(notice)`: one directory write, and every event it makes
    /// due.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn observe(
        &mut self,
        entries: &dyn EntryReader,
        notice: &EntryNotice<'_>,
    ) -> Vec<AccountDue> {
        self.retire_namesake(entries, notice);
        let (world, id) = (self.world, notice.username);
        if !enabled(world) || id.is_empty() {
            return Vec::new();
        }
        let deleted = notice.write == Write::Deleted;
        let (before, after) = (&notice.before, &notice.after);
        let snapshot = if deleted { before } else { after };
        let subject = subject_urn(&entries.entry_uuid(snapshot));
        let held = self.get(id).or_else(|| self.renamed(id, &subject));
        let fresh = held.is_none();
        let first = |names: &[&str]| {
            values_of(snapshot, names)
                .into_iter()
                .next()
                .unwrap_or_default()
        };
        let mut row = held.unwrap_or_else(|| {
            blank_row(
                world,
                id,
                Seed {
                    iss: notice.issuer.into(),
                    dn: notice.dn.into(),
                    realm: notice.realm.into(),
                    email: first(&EMAIL),
                    phone: first(&PHONE),
                    ..Seed::default()
                },
            )
        });
        if !notice.issuer.is_empty() && field(&row, "iss").is_empty() {
            set(&mut row, "iss", notice.issuer);
        }
        if !notice.dn.is_empty() {
            set(&mut row, "dn", notice.dn);
        }
        if !subject.is_empty() {
            set(&mut row, "subject", subject);
        }
        if field(&row, "kind").is_empty() {
            set(&mut row, "kind", "person");
        }
        let service = entries.service_account(snapshot);
        set(&mut row, "serviceAccount", service);
        set(&mut row, "updatedAt", world.iso());
        let acts = if deleted {
            vec![Act::of("purged")]
        } else {
            let mut acts = acts_for(entries, before, after, &notice.context);
            acts.extend(self.recycled_acts(id, before, after));
            acts.extend(recovery_acts(notice.write, before, after));
            acts
        };
        if deleted {
            for ((format, names), held) in KINDS.iter().zip(["email", "phone"])
            {
                let mut gone = values_of(before, names);
                if gone.is_empty() {
                    gone.push(field(&row, held));
                }
                for one in gone {
                    release(world, &mut row, &one, format);
                }
            }
        } else {
            for one in identifier_moves(before, after) {
                release(world, &mut row, &one.from, one.format);
            }
        }
        if fresh && acts.is_empty() && !service {
            return Vec::new();
        }
        let due = self.due_for(&mut row, acts, &notice.context, notice.dn);
        if !deleted && !after.is_empty() {
            set(&mut row, "email", first(&EMAIL));
            set(&mut row, "phone", first(&PHONE));
        }
        self.put(id, row);
        if fresh {
            self.trim(id);
        }
        due
    }

    /// `dueForActs()`: each act either makes its event due, or is written
    /// on the row alone, with a note saying which rule kept it here.
    fn due_for(
        &self,
        row: &mut Object,
        acts: Vec<Act>,
        context: &ActContext<'_>,
        dn: &str,
    ) -> Vec<AccountDue> {
        let world = self.world;
        let id = field(row, "accountId");
        let allowed = auto_emit_acts(world);
        let mut due = Vec::new();
        for act in acts {
            let Some((name, short)) =
                AUTO_ACTS.iter().find(|(name, _)| *name == act.act)
            else {
                continue;
            };
            let subject = act.subject.as_ref();
            if !allowed.contains(name) {
                apply_act(world, row, name, &act.values, subject);
                note(
                    row,
                    &format!(
                        "A {short} was NOT emitted for this write: \
                         risc.autoEmit or risc.autoEmitTypes excludes it."
                    ),
                );
                continue;
            }
            let uri = format!("{RISC_PREFIX}{short}");
            match gate(world, row, &uri) {
                Gate::Send => {}
                Gate::NotApplicable(why) => {
                    let said = items(row, "notes")
                        .iter()
                        .any(|one| one.as_str() == Some(why));
                    if !said {
                        note(row, why);
                    }
                }
                Gate::Suppressed(why) => {
                    apply_act(world, row, name, &act.values, subject);
                    add_one(row, "suppressed");
                    note(row, &format!("A {short} was SUPPRESSED: {why}"));
                    tracing::info!(
                        "risc: a {short} for {id} was suppressed because the \
                         account is opted out (risc.honourOptOut)."
                    );
                    continue;
                }
            }
            // An event about an identifier names THAT identifier, and with
            // none to name it has no subject rather than the account's.
            let named = if matches!(*name, "identifier" | "recycled") {
                act.subject.clone().map(|s| google_subject_type(world, s))
            } else {
                subject_for(world, row, &uri)
            };
            let on_device =
                matches!(*name, "sessionsRevoked" | "credentialCompromise");
            let subject = match (&context.device_subject, named) {
                (Some(device), Some(user)) if on_device => {
                    Some(subjects::complex_subject(vec![
                        ("user", Some(user)),
                        ("device", Some(device.clone())),
                    ]))
                }
                (_, named) => named,
            };
            let payload = build_payload(
                world,
                &uri,
                &act.values,
                &Reasons {
                    admin: reason_for(&act, context, dn),
                    user: reason_for_user(name).to_string(),
                    ..Reasons::default()
                },
            );
            world.audit.record(AuditRow {
                action: "risc.event.auto",
                protocol: "RISC",
                target: id.clone(),
                summary: format!("A RISC {short} is due for account {id}"),
                detail: as_object(json!({ "type": uri, "dn": dn })),
                code: None,
            });
            due.push(AccountDue {
                uri,
                payload,
                subject,
                account_id: id.clone(),
                act: name,
                initiating_entity: context.initiating_entity.to_string(),
            });
        }
        due
    }

    /// `observeAct(notice)`: an act no directory write shows.
    #[tracing::instrument(level = "debug", skip_all, fields(act = notice.act))]
    pub fn observe_act(
        &mut self,
        notice: &AccountNotice<'_>,
    ) -> Vec<AccountDue> {
        let world = self.world;
        let application = notice.application;
        let id = if application.is_empty() {
            notice.username.to_string()
        } else {
            application_account_id(application)
        };
        let known = AUTO_ACTS.iter().find(|(name, _)| *name == notice.act);
        let Some((act, _)) = known.filter(|_| enabled(world)) else {
            return Vec::new();
        };
        if id.is_empty() {
            return Vec::new();
        }
        let held = self.get(&id);
        let fresh = held.is_none();
        let mut row = held.unwrap_or_else(|| {
            let mut row = blank_row(
                world,
                &id,
                Seed {
                    sub: application.into(),
                    username: application.into(),
                    iss: notice.issuer.into(),
                    dn: notice.dn.into(),
                    realm: notice.realm.into(),
                    email: notice.email.into(),
                    phone: notice.phone.into(),
                },
            );
            if !application.is_empty() {
                set(&mut row, "kind", "application");
                set(&mut row, "application", application);
            }
            row
        });
        if let Some(flag) = notice.service_account {
            if application.is_empty() {
                set(&mut row, "serviceAccount", flag);
            }
        }
        if !notice.issuer.is_empty() && field(&row, "iss").is_empty() {
            set(&mut row, "iss", notice.issuer);
        }
        set(&mut row, "updatedAt", world.iso());
        let mut one = Act::of(act);
        one.values = notice.values.clone();
        let due = self.due_for(&mut row, vec![one], &notice.context, notice.dn);
        self.put(&id, row);
        if fresh {
            self.trim(&id);
        }
        due
    }

    /// `countOptMove(due)`: the holder's move is made and counted NOW,
    /// before anybody is told, so that sending the event moves nothing and a
    /// failed send loses no choice.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn count_opt_move(&mut self, due: &mut AccountDue) {
        let Some(state) = opt_state_of(due.act) else {
            return;
        };
        let Some(mut row) = self.get(&due.account_id) else {
            return;
        };
        let world = self.world;
        set_opt(world, &mut row, state);
        stamp_opt(world, &mut row, true, due.act == "optOutEffective");
        set(&mut row, "updatedAt", world.iso());
        due.payload.opt_move_counted = true;
        self.put(&due.account_id, row);
    }

    /// `applyDue(due)`: the act's effect where no stream took its event.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn apply_due(&mut self, due: &AccountDue) {
        if let Some(mut row) = self.get(&due.account_id) {
            let values = Json::Object(due.payload.body.clone());
            let subject = due.subject.as_ref();
            apply_act(self.world, &mut row, due.act, &values, subject);
            self.put(&due.account_id, row);
        }
    }

    /// `recycledActs()`: an identifier this account was given that another
    /// one released inside `risc.recycleWindowDays`.
    fn recycled_acts(
        &self,
        id: &str,
        before: &Object,
        after: &Object,
    ) -> Vec<Act> {
        let days = self.world.number("risc.recycleWindowDays");
        // A value that is no number switches the rule off, as 0 does.
        if days.is_nan() || days <= 0.0 {
            return Vec::new();
        }
        let since = self.world.clock.now_ms() as f64 - days * 86_400_000.0;
        let mut out = Vec::new();
        for (format, names) in KINDS {
            let was = values_of(before, names);
            for value in values_of(after, names) {
                if holds(&was, &value, format) {
                    continue;
                }
                let released = self.each().any(|(other, row)| {
                    other != id
                        && items(row, "releasedIdentifiers").iter().any(|g| {
                            let at = g["at"].as_str().and_then(date_ms);
                            let gone = js::string_or(g.get("value"), "");
                            same(&gone, &value, format)
                                && at.is_some_and(|at| at as f64 >= since)
                        })
                });
                if released {
                    let mut act = Act::of("recycled");
                    act.subject = Some(identifier(format, &value));
                    out.push(act);
                }
            }
        }
        out
    }

    /// `optOutOf(accountId)`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn opt_out_of(&self, id: &str) -> OptOut {
        let row = self.get(id);
        let state = row.as_ref().map_or("opt-in", opt_out).to_string();
        let why = opt_out_exempt(row.as_ref());
        let next = match state.as_str() {
            "opt-in" => "optOutInitiated",
            "opt-out-initiated" => "optOutCancelled",
            _ => "optIn",
        };
        OptOut {
            since: row
                .as_ref()
                .map(|row| field(row, "optOutInitiatedAt"))
                .unwrap_or_default(),
            state,
            next: why.is_none().then_some(next),
            why: why.unwrap_or(""),
        }
    }

    /// `optOutMoveAllowed(accountId, act)`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn opt_out_move_allowed(&self, id: &str, act: &str) -> bool {
        self.opt_out_of(id).next == Some(act)
    }

    /// `optOutsDue()`: the opt-outs whose `risc.optOutDelayHours` passed,
    /// TAKEN: each is answered to one caller only, since its clock is
    /// cleared in the same change.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn opt_outs_due(&mut self) -> Vec<String> {
        let hours = self.world.number("risc.optOutDelayHours");
        let cutoff = self.world.clock.now_ms() as f64 - hours * 3_600_000.0;
        let due: Vec<String> = self
            .each()
            .filter(|(_, row)| {
                opt_out(row) == "opt-out-initiated"
                    && date_ms(&field(row, "optOutInitiatedAt"))
                        .is_some_and(|at| at as f64 <= cutoff)
            })
            .map(|(id, _)| id.clone())
            .collect();
        for id in &due {
            if let Some(mut row) = self.get(id) {
                set(&mut row, "optOutInitiatedAt", "");
                self.put(id, row);
            }
        }
        due
    }

    /// `reset(accountId)`: the console's. The holder's choice is kept.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn reset(&mut self, id: &str) -> bool {
        let Some(mut row) = self.get(id) else {
            return false;
        };
        let blank = blank_row(self.world, id, Seed::default());
        for name in [
            "lifecycle",
            "credentialStanding",
            "credentialChangeRequired",
            "recoveryActivated",
            "identifierChanges",
            "credentials",
            "counts",
            "total",
            "suppressed",
            "events",
            "streams",
        ] {
            set(&mut row, name, blank[name].clone());
        }
        let state = opt_out(&row).to_string();
        let kept = if state == "opt-in" {
            String::new()
        } else {
            format!(" The holder's {state} choice was kept.")
        };
        set(
            &mut row,
            "notes",
            json!([format!(
                "Reset from the console; the directory entry is \
                 untouched.{kept}"
            )]),
        );
        set(&mut row, "updatedAt", self.world.iso());
        self.world.audit.record(AuditRow {
            action: "risc.account.reset",
            protocol: "RISC",
            target: id.to_string(),
            summary: format!("The RISC state of account {id} was reset"),
            detail: as_object(json!({ "optOutKept": state })),
            code: None,
        });
        self.put(id, row);
        true
    }

    /// `clear()`: every row but the holders' choices; how many went.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn clear(&mut self) -> usize {
        let ids: Vec<String> = self.each().map(|(id, _)| id.clone()).collect();
        let mut kept = Vec::new();
        for id in &ids {
            let state = self
                .rows
                .get(id)
                .filter(|row| chose(row))
                .map(|row| opt_out(row).to_string());
            if state.is_some() {
                kept.push(id.clone());
            }
            let why = state.map(|state| {
                format!(
                    "Cleared from the console; the holder's {state} choice \
                     was kept."
                )
            });
            self.drop_row(id, true, why);
        }
        let gone = ids.len() - kept.len();
        let also = if kept.is_empty() {
            String::new()
        } else {
            format!(
                "; {} opted-out row(s) kept their holder's choice",
                kept.len()
            )
        };
        self.world.audit.record(AuditRow {
            action: "risc.account.clear",
            protocol: "RISC",
            target: "risc".to_string(),
            summary: format!("{gone} RISC account row(s) were dropped{also}"),
            detail: as_object(json!({ "kept": kept })),
            code: None,
        });
        gone
    }
}

fn subject_urn(entry_uuid: &str) -> String {
    if entry_uuid.is_empty() {
        return String::new();
    }
    format!("urn:uuid:{}", entry_uuid.to_lowercase())
}

/// `actsFor(before, after, notice)`: what one write did to the account.
fn acts_for(
    entries: &dyn EntryReader,
    before: &Object,
    after: &Object,
    context: &ActContext<'_>,
) -> Vec<Act> {
    let mut out = Vec::new();
    let active = |map: &Object| (!map.is_empty()).then(|| !entries.locked(map));
    let (was, now) = (active(before), active(after));
    if was != now && now == Some(false) {
        let mut act = Act::of("disabled");
        if matches!(context.reason, "hijacking" | "bulk-account") {
            act.values = json!({ "reason": context.reason });
        }
        out.push(act);
    }
    if was == Some(false) && now == Some(true) {
        out.push(Act::of("enabled"));
    }
    for one in identifier_moves(before, after) {
        let mut act = Act::of("identifier");
        if !one.to.is_empty() {
            act.values = json!({ "new-value": one.to });
        }
        act.subject = Some(identifier(one.format, &one.from));
        out.push(act);
    }
    out
}
