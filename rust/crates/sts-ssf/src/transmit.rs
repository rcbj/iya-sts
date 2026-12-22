// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! ONE EVENT ONTO ONE STREAM (`ssf/ssf.ts`'s `transmitNow()`,
//! `pushEntry()`, `changeStatus()`, `probeDeadStream()` and
//! `maintainStreams()`), as steps.
//!
//! 1. [`prepare`] decides whether the stream may carry it, and writes its
//!    claims.
//! 2. [`crate::set::sign_set`] signs them: CPU work (D22), and no store is
//!    held while it runs.
//! 3. [`place`] puts it on the stream, in one change of it, **after asking
//!    again whether the stream may carry it**: a subject removed, a type
//!    withdrawn or a stream stopped while the signature was made is obeyed.
//! 4. A push stream's event is then POSTed ([`crate::push`]) from the
//!    [`PushJob`] this answers, once the operation has committed, and
//!    [`settle`] writes down what came of it.
//!
//! [`transmit`] is the first three. An event stays on the queue until a
//! step takes it off, so one whose push never ran is still there, in
//! [`next_held`]'s order.

use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_credentials::js::{self, Object};

use crate::events::{self, SSF_PREFIX};
use crate::owner::{self, Reach, Receiver, Receivers};
use crate::ports::{AuditRow, World};
use crate::push::{PushOptions, PushResult};
use crate::queue::{
    self, add_dead_letter, count_event, enqueue, is_dead, note_push_failure,
    note_push_success, tally, Entry, Undelivered,
};
use crate::register::{CommonStyle, Payload, StoreError};
use crate::set::{self, SetSigner, Statement};
use crate::streams::{
    self, inactivity_action, inactivity_timeout, method_of, note, set_status,
    StreamRefusal, StreamStore, StreamUnit, DELIVERY_PUSH,
};
use crate::subjects;
use crate::text::{as_object, count, date_ms, field, items, set};

/// An event to send.
#[derive(Clone, Debug, Default)]
pub struct Event {
    pub uri: String,
    pub payload: Payload,
    pub subject: Option<Json>,
    /// One for every stream the same act is sent on; '' makes one.
    pub txn: String,
    pub toe: Option<f64>,
}

impl Event {
    /// The two events about the stream itself, which every stream carries.
    fn of_the_pipe(&self) -> bool {
        self.uri == verification() || self.uri == stream_updated()
    }
}

fn verification() -> String {
    format!("{SSF_PREFIX}verification")
}

fn stream_updated() -> String {
    format!("{SSF_PREFIX}stream-updated")
}

/// Why an event was not put on a stream.
#[derive(Clone, Debug, PartialEq)]
pub struct TransmitRefusal {
    pub code: ErrorCode,
    pub why: String,
    /// The event, where it was signed before it was refused.
    pub built: Option<Box<BuiltSet>>,
}

/// An event's claims, and the token they were signed as ('' where a dead
/// stream's was not signed).
#[derive(Clone, PartialEq)]
pub struct BuiltSet {
    pub claims: Object,
    pub token: String,
}

impl std::fmt::Debug for BuiltSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BuiltSet")
            .field("jti", &self.claims.get("jti"))
            .finish_non_exhaustive()
    }
}

fn refuse(code: ErrorCode, why: impl Into<String>) -> TransmitRefusal {
    TransmitRefusal {
        code,
        why: why.into(),
        built: None,
    }
}

/// An event a stream may carry, with the claims it will.
#[derive(Clone, Debug, PartialEq)]
pub struct Prepared {
    pub stream_id: String,
    pub uri: String,
    pub claims: Object,
    /// The algorithm the receiver's application chose.
    pub algorithm: Option<String>,
    /// The subject as this service knows it, which [`place`] asks about
    /// again; the claims carry the one the receiver is told.
    pub subject: Option<Json>,
    /// It is a dead stream's: it is not signed, and [`place`] makes a dead
    /// letter of it.
    pub dead: bool,
}

/// `subjectUnderStreamIssuer(record, subject)`: this service's own `iss_sub`
/// subjects under the issuer the stream was made with.
#[tracing::instrument(level = "debug", skip(record, subject))]
pub fn under_stream_issuer(
    record: &Object,
    own_issuer: &str,
    subject: &Json,
) -> Json {
    let stream_issuer = field(record, "iss");
    let mut out = subject.clone();
    if stream_issuer.is_empty() || stream_issuer == own_issuer {
        return out;
    }
    let reissue = |one: &mut Json| {
        if one["format"] == "iss_sub" && one["iss"] == *own_issuer {
            one["iss"] = stream_issuer.as_str().into();
        }
    };
    if subjects::is_complex(&out) {
        for (name, one) in out.as_object_mut().into_iter().flatten() {
            if name != "format" && one.is_object() {
                reissue(one);
            }
        }
    } else if out.is_object() {
        reissue(&mut out);
    }
    out
}

/// `subjectForReceiver(record, subject)`: the person and the device under
/// the names THIS receiver knows them by. A name that could not be worked
/// out is an error, and nothing is sent: the local one is not told instead.
fn as_receiver_knows(
    reach: &dyn Reach,
    record: &Object,
    subject: &Json,
) -> Result<Json, StoreError> {
    let client = field(record, "createdBy");
    let mut out = subject.clone();
    if client.is_empty() {
        return Ok(out);
    }
    let complex = subjects::is_complex(subject);
    let session = if complex {
        js::string_or(subject["session"].get("id"), "")
    } else {
        String::new()
    };
    let user = if complex { &mut out["user"] } else { &mut out };
    if user["format"] != "iss_sub" || !js::truthy(&user["sub"]) {
        return Ok(subject.clone());
    }
    let sub = js::string(&user["sub"]);
    user["sub"] = reach.subject_at(&client, &sub, &session)?.into();
    if complex && js::truthy(&subject["device"]["sub"]) {
        let device = js::string(&subject["device"]["sub"]);
        let told = reach.device_at(&client, &device)?;
        if told.is_empty() {
            if let Some(all) = out.as_object_mut() {
                all.shift_remove("device");
            }
        } else {
            out["device"]["sub"] = told.into();
        }
    }
    Ok(out)
}

/// `commonClaimsForStream(record, payload)`: the common members written
/// again where the receiver's application has a setting of its own.
fn payload_for(
    world: World<'_>,
    owner: &Receiver,
    payload: &Payload,
) -> Object {
    let mut body = payload.body.clone();
    let Some(common) = &payload.common else {
        return body;
    };
    let family = common.family;
    let [omit, include, language] =
        ["omitEventTimestamp", "includeReasons", "reasonLanguage"]
            .map(|name| owner.setting(world, &format!("{family}.{name}")));
    if ![&omit, &include, &language]
        .iter()
        .any(|one| one.from_application)
    {
        return body;
    }
    for name in ["event_timestamp", "reason_admin", "reason_user"] {
        body.shift_remove(name);
    }
    let style = CommonStyle {
        omit_timestamp: js::truthy(&omit.value),
        include_reasons: js::truthy(&include.value),
        language: js::string_or(Some(&language.value), "en"),
    };
    body.extend(common.write(&style, None));
    body
}

/// Whether the stream may carry this type and this subject now.
fn permitted(
    world: World<'_>,
    reach: &dyn Reach,
    owner: &Receiver,
    record: &Object,
    event: (&str, bool, Option<&Json>),
) -> Result<(), TransmitRefusal> {
    let (uri, pipe, subject) = event;
    let delivers: Vec<&str> = items(record, "events_delivered")
        .iter()
        .filter_map(Json::as_str)
        .collect();
    if !pipe && !delivers.contains(&uri) {
        return Err(refuse(
            codes::STS_SSF_0026,
            format!(
                "This stream does not deliver \"{uri}\". It delivers {} — \
                 the intersection of what the receiver requested and what \
                 this transmitter supports.",
                if delivers.is_empty() {
                    "nothing at all".to_string()
                } else {
                    delivers.join(", ")
                }
            ),
        ));
    }
    if !pipe && owner.allowed().is_some_and(|all| !all.permits(uri)) {
        return Err(refuse(
            codes::STS_SSF_0081,
            format!(
                "The application that owns this stream (\"{}\") is not \
                 allowed \"{uri}\": ssfAllowedEvents on its entry does not \
                 name it or its profile. Add it there, or ask for an event \
                 type it does allow.",
                field(record, "createdBy")
            ),
        ));
    }
    if !owner::covers(world, reach, owner, record, subject) {
        return Err(refuse(
            codes::STS_SSF_0029,
            format!(
                "This stream names {} subject(s) and {} is not one of them. \
                 A stream with an EMPTY list is about everybody or nobody \
                 depending on ssf.defaultSubjects, which this transmitter \
                 publishes as default_subjects.",
                items(record, "subjects").len(),
                subject.map(subjects::describe_subject).unwrap_or_default()
            ),
        ));
    }
    Ok(())
}

/// The first half of `transmitNow()`.
#[tracing::instrument(level = "debug", skip_all, fields(uri = %event.uri))]
pub fn prepare(
    world: World<'_>,
    reach: &dyn Reach,
    owner: &Receiver,
    own_issuer: &str,
    record: &Object,
    event: &Event,
) -> Result<Result<Prepared, TransmitRefusal>, StoreError> {
    let uri = event.uri.as_str();
    let pipe = event.of_the_pipe();
    let subject = event
        .subject
        .as_ref()
        .filter(|one| js::truthy(one))
        .map(|one| under_stream_issuer(record, own_issuer, one));
    if let Err(no) = permitted(world, reach, owner, record, (uri, pipe, None)) {
        return Ok(Err(no));
    }
    let body = Json::Object(event.payload.body.clone());
    let verdict = events::validate_event(uri, &body);
    if !verdict.ok() {
        let why = verdict.errors.join(" ");
        return Ok(Err(refuse(codes::STS_SSF_0027, why)));
    }
    let row = events::by_uri(uri).filter(|row| row.subject == "required");
    if let (Some(row), None) = (row, &subject) {
        return Ok(Err(refuse(
            codes::STS_SSF_0028,
            format!(
                "\"{uri}\" must carry a subject and this one carries none. A \
                 {} with no sub_id says something happened and does not say \
                 to whom, so a receiver drops it with no error anybody sees. \
                 CAEP's subject is normally SSF's COMPLEX one — the person \
                 is not revoked, one session of theirs is.",
                row.name
            ),
        )));
    }
    for line in events::subject_advice(uri, subject.as_ref()) {
        tracing::warn!("ssf: {line}");
    }
    let asked = (uri, pipe, subject.as_ref());
    if let Err(no) = permitted(world, reach, owner, record, asked) {
        return Ok(Err(no));
    }
    let told = match &subject {
        Some(one) => Some(as_receiver_knows(reach, record, one)?),
        None => pipe.then(
            || json!({ "format": "opaque", "id": field(record, "stream_id") }),
        ),
    };
    let said = Statement {
        issuer: field(record, "iss"),
        audience: record.get("aud").cloned().unwrap_or_default(),
        uri: uri.to_string(),
        payload: payload_for(world, owner, &event.payload),
        subject: told,
        txn: if event.txn.is_empty() {
            world.random.id(16)
        } else {
            event.txn.clone()
        },
        toe: event.toe,
    };
    let algorithm = owner.setting(world, "ssf.signingAlgorithm");
    Ok(Ok(Prepared {
        stream_id: field(record, "stream_id"),
        uri: uri.to_string(),
        claims: set::build_set(world, &said),
        algorithm: algorithm
            .from_application
            .then(|| js::string(&algorithm.value)),
        subject,
        dead: takes_no_push(record, uri),
    }))
}

/// A dead push stream is sent nothing but a verification event.
fn takes_no_push(record: &Object, uri: &str) -> bool {
    method_of(record) == DELIVERY_PUSH
        && is_dead(record)
        && uri != verification()
}

/// One POST to make to a receiver, and what [`settle`] needs after it.
///
/// It carries the receiver's own credential, so it is made just before it
/// is used, is stored nowhere, and is not drawn by `Debug`.
#[derive(Clone, PartialEq)]
pub struct PushJob {
    pub stream_id: String,
    pub endpoint_url: String,
    pub entry: Entry,
    /// `delivery.authorization_header`, '' for none.
    pub credential: String,
    pub options: PushOptions,
}

impl std::fmt::Debug for PushJob {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PushJob")
            .field("stream_id", &self.stream_id)
            .field("jti", &self.entry.jti)
            .finish_non_exhaustive()
    }
}

fn job(
    world: World<'_>,
    owner: &Receiver,
    record: &Object,
    entry: &Entry,
) -> PushJob {
    let held = |name: &str| {
        let delivery = record.get("delivery");
        js::string_or(delivery.and_then(|d| d.get(name)), "")
    };
    PushJob {
        stream_id: field(record, "stream_id"),
        endpoint_url: held("endpoint_url"),
        entry: entry.clone(),
        credential: held("authorization_header"),
        options: PushOptions::of(world, owner),
    }
}

/// What became of an event that was put on a stream.
#[derive(Clone, Debug, PartialEq)]
pub enum Placed {
    /// It waits for the receiver to poll.
    Queued,
    /// The push stream is not enabled: it waits until it is.
    Held { status: String },
    /// It is to be POSTed, once this operation has committed.
    Push(Box<PushJob>),
    /// The stream is dead: it is a dead letter.
    DeadLettered,
}

/// The second half of `transmitNow()`, in one change of the stream.
#[tracing::instrument(level = "debug", skip_all)]
pub fn place(
    world: World<'_>,
    reach: &dyn Reach,
    owner: &Receiver,
    unit: &mut StreamUnit,
    ready: &Prepared,
    token: &str,
) -> Result<Placed, TransmitRefusal> {
    let uri = ready.uri.as_str();
    let pipe = uri == verification() || uri == stream_updated();
    let gone = || {
        refuse(
            codes::STS_SSF_0030,
            "The event was built and signed and NOT queued, because the \
             stream is gone.",
        )
    };
    let record = unit.record.as_mut().ok_or_else(gone)?;
    let asked = (uri, pipe, ready.subject.as_ref());
    permitted(world, reach, owner, record, asked)?;
    let entry = Entry::new(ready.claims.clone(), token.to_string());
    if token.is_empty() || takes_no_push(record, uri) {
        let why = Undelivered {
            why: "the stream is dead (ssf.deadStreamTimeoutS); it is not \
                  pushed to until a probe or an operator revives it"
                .into(),
            code: Some(codes::STS_SSF_0096),
            status: 0,
        };
        add_dead_letter(world, owner, unit, &entry, &why);
        return Ok(Placed::DeadLettered);
    }
    count_event(record, uri);
    if !enqueue(world, owner, unit, &entry) {
        return Err(refuse(
            codes::STS_SSF_0030,
            "The event was built and signed and NOT queued, because the \
             stream is disabled. A disabled stream drops what is waiting; a \
             PAUSED one would have kept this.",
        ));
    }
    let record = unit.record.as_mut().ok_or_else(gone)?;
    let (jti, status) = (&entry.jti, field(record, "status"));
    if method_of(record) != DELIVERY_PUSH {
        let text = format!("Queued {jti} for the receiver to poll.");
        note(world, record, "queued", &text);
        return Ok(Placed::Queued);
    }
    let probing =
        js::truthy_opt(record.get("pausedForHealth")) && uri == verification();
    if status != "enabled" && !probing {
        let text = format!(
            "Held {jti}: the stream is {status}, and it is pushed when the \
             stream is enabled again."
        );
        note(world, record, "held", &text);
        return Ok(Placed::Held { status });
    }
    tally(record, "pushCalls");
    Ok(Placed::Push(Box::new(job(world, owner, record, &entry))))
}

/// `drainHeld()`, one at a time: the oldest event an enabled push stream
/// holds, to be POSTed. `None` where nothing waits, or the stream was
/// stopped or died since the last one.
#[tracing::instrument(level = "debug", skip_all)]
pub fn next_held(
    world: World<'_>,
    owner: &Receiver,
    unit: &mut StreamUnit,
) -> Option<PushJob> {
    let oldest = unit.waiting().first().map(|one| entry_of(one))?;
    let record = unit.record.as_mut().filter(|record| {
        method_of(record) == DELIVERY_PUSH
            && field(record, "status") == "enabled"
            && !is_dead(record)
    })?;
    tally(record, "pushCalls");
    Some(job(world, owner, record, &oldest))
}

/// An entry of the queue or a dead letter.
// A hot path of every event moved: no span.
pub(crate) fn entry_of(row: &Object) -> Entry {
    Entry {
        jti: field(row, "jti"),
        token: field(row, "token"),
        claims: row
            .get("claims")
            .and_then(Json::as_object)
            .cloned()
            .unwrap_or_default(),
    }
}

/// What a push did to its stream.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Settled {
    pub delivered: bool,
    /// THIS failure declared the stream dead, and this many waiting events
    /// became dead letters with it ([`declared_dead`]).
    pub declared_dead: Option<usize>,
    /// THIS delivery revived it ([`revived`]).
    pub revived: bool,
}

/// `pushEntry()` after the answer: the event is delivered, or it is a dead
/// letter; the stream's health with it.
#[tracing::instrument(level = "debug", skip_all, fields(jti = %job.entry.jti))]
pub fn settle(
    world: World<'_>,
    owner: &Receiver,
    unit: &mut StreamUnit,
    job: &PushJob,
    result: &PushResult,
) -> Settled {
    let mut out = Settled::default();
    let Some(record) = &mut unit.record else {
        return out;
    };
    set(record, "lastPushAt", world.iso());
    if result.ok {
        out.delivered = true;
        unit.queue.shift_remove(&job.entry.jti);
        tally(record, "delivered");
        set(record, "lastPushError", "");
        let mut text =
            format!("Delivered {} to {}", job.entry.jti, job.endpoint_url);
        if !result.why.is_empty() {
            text.push_str(&format!(" — {}", result.why));
        }
        note(world, record, "push", &text);
        out.revived = note_push_success(world, record);
        return out;
    }
    tally(record, "failed");
    set(record, "lastPushError", result.why.as_str());
    let why = Undelivered {
        why: result.why.clone(),
        code: Some(result.code.unwrap_or(codes::STS_SSF_0032)),
        status: result.status,
    };
    add_dead_letter(world, owner, unit, &job.entry, &why);
    out.declared_dead = note_push_failure(world, owner, unit, &result.why);
    out
}

/// The audit row of a stream declared dead, whose status the caller then
/// changes with [`pause_for_health`].
#[tracing::instrument(level = "debug", skip(world, record))]
pub fn declared_dead(
    world: World<'_>,
    realm: &str,
    record: &Object,
    moved: usize,
) {
    let id = field(record, "stream_id");
    let reason = js::string_or(record.get("deadReason"), "?");
    let after = js::string(&world.settings.value("ssf.deadStreamTimeoutS"));
    let endpoint =
        js::string_or(record.get("delivery").map(|d| &d["endpoint_url"]), "");
    world.audit.record(AuditRow {
        action: "ssf.stream.dead",
        protocol: "SSF",
        target: id.clone(),
        summary: format!(
            "ssf: stream {id} in the \"{realm}\" realm was declared DEAD \
             after {after}s of failed pushes to {endpoint}; {moved} waiting \
             SET(s) moved to its dead-letter queue and nothing more is \
             pushed until a probe or an operator revives it. Last failure: \
             {reason}"
        ),
        detail: as_object(json!({ "endpoint": endpoint, "moved": moved,
                                  "why": reason })),
        code: Some(codes::STS_SSF_0093),
    });
}

/// The reason a dead stream is paused for, where it is enabled now.
#[tracing::instrument(level = "debug", skip_all)]
pub fn pause_for_health(world: World<'_>, record: &Object) -> Option<String> {
    (field(record, "status") == "enabled").then(|| {
        format!(
            "The transmitter cannot deliver to this stream: its pushes have \
             all failed for {}s ({})",
            js::string(&world.settings.value("ssf.deadStreamTimeoutS")),
            js::string_or(record.get("deadReason"), "?")
        )
    })
}

/// The audit row of a stream revived, and the reason it is enabled again
/// for, where its health is what paused it.
#[tracing::instrument(level = "debug", skip(world, record))]
pub fn revived(world: World<'_>, record: &Object, how: &str) -> Option<String> {
    let id = field(record, "stream_id");
    world.audit.record(AuditRow {
        action: "ssf.stream.revived",
        protocol: "SSF",
        target: id.clone(),
        summary: format!("The dead stream {id} was revived: {how}"),
        detail: Object::new(),
        code: None,
    });
    let paused = field(record, "status") == "paused"
        && js::truthy_opt(record.get("pausedForHealth"));
    paused.then(|| format!("The receiver is reachable again ({how})"))
}

// ---- a change of status --------------------------------------------------

/// The `stream-updated` event a change of status is announced with; `None`
/// where the stream already has that status and nothing is announced.
#[tracing::instrument(level = "debug", skip(world, record))]
pub fn announcement(
    world: World<'_>,
    record: &Object,
    status: &str,
    reason: &str,
) -> Option<Event> {
    if field(record, "status") == status {
        return None;
    }
    let reason = if reason.is_empty() {
        format!("set at {}", world.iso())
    } else {
        reason.to_string()
    };
    Some(Event {
        uri: stream_updated(),
        payload: Payload {
            body: as_object(json!({ "status": status, "reason": reason })),
            ..Payload::default()
        },
        ..Event::default()
    })
}

/// A new status for a stream.
#[derive(Clone, Copy, Debug)]
pub struct NewStatus<'a> {
    pub status: &'a str,
    pub reason: &'a str,
    /// Its own failing pushes are why: it is enabled again when one gets
    /// through.
    pub for_health: bool,
}

/// What a change of status did.
#[derive(Clone, Debug, PartialEq)]
pub struct Changed {
    pub record: Object,
    /// What became of the announcement, where there was one.
    pub announced: Option<Result<Placed, TransmitRefusal>>,
    /// The stream is enabled: what it held is pushed now ([`next_held`]).
    pub drain: bool,
}

/// `changeStatus()`, in one change of the stream: a stream that is stopped
/// is told first, on the stream as it was; one that is enabled is told
/// after. `told` is the signed [`announcement`].
#[tracing::instrument(level = "debug", skip_all, fields(to = to.status))]
pub fn change_status(
    world: World<'_>,
    reach: &dyn Reach,
    owner: &Receiver,
    unit: &mut StreamUnit,
    id: &str,
    to: NewStatus<'_>,
    told: Option<(&Prepared, &str)>,
) -> Result<Changed, StreamRefusal> {
    let known = events::statuses().contains(&to.status);
    let before = unit.record.as_ref().map(|r| field(r, "status"));
    let moves = known && before.as_deref() != Some(to.status);
    let told = told.filter(|_| moves);
    let tell = |unit: &mut StreamUnit| {
        told.map(|(ready, token)| {
            place(world, reach, owner, unit, ready, token)
        })
    };
    let mut announced = None;
    if to.status != "enabled" {
        announced = tell(unit);
    }
    set_status(world, unit, id, to.status, to.reason)?;
    if let Some(record) = &mut unit.record {
        let paused = to.for_health && to.status != "enabled";
        set(record, "pausedForHealth", paused);
    }
    if to.status == "enabled" {
        announced = tell(unit);
    }
    Ok(Changed {
        record: unit.record.clone().unwrap_or_default(),
        announced,
        drain: moves && to.status == "enabled",
    })
}

// ---- the jobs ------------------------------------------------------------

/// What a probe of a dead stream is.
#[derive(Clone, Debug, PartialEq)]
pub enum Probe {
    /// Not dead, or not due yet: another node took it.
    NotDue,
    /// Nothing was left to probe with; the next event is the probe.
    HalfOpen,
    /// The oldest dead letter, to be POSTed once — after it is signed,
    /// where it never was — and then [`settle_probe`].
    Push(Box<PushJob>),
}

/// `probeDeadStream()`'s first half. Taking the probe moves the next one,
/// so of two nodes one has it.
#[tracing::instrument(level = "debug", skip_all)]
pub fn probe(
    world: World<'_>,
    owner: &Receiver,
    unit: &mut StreamUnit,
) -> Probe {
    let now = world.clock.now_ms();
    let oldest = unit.dead_letters().first().map(|one| entry_of(one));
    let Some(record) = unit.record.as_mut().filter(|record| {
        method_of(record) == DELIVERY_PUSH
            && is_dead(record)
            && count(record, "nextProbeAtMs") <= now as f64
    }) else {
        return Probe::NotDue;
    };
    let every = match queue::dead_timeout_ms(world) {
        n if n > 0.0 => n,
        _ => 300_000.0,
    };
    set(record, "nextProbeAtMs", js::num(now as f64 + every));
    set(record, "healthAtMs", now);
    match oldest {
        Some(entry) => Probe::Push(Box::new(job(world, owner, record, &entry))),
        None => {
            queue::half_open(world, record);
            Probe::HalfOpen
        }
    }
}

/// The answer to a probe: whether it revived the stream. A failure leaves
/// the letter, and the stream dead.
#[tracing::instrument(level = "debug", skip_all, fields(jti))]
pub fn settle_probe(
    world: World<'_>,
    unit: &mut StreamUnit,
    jti: &str,
    result: &PushResult,
) -> bool {
    let Some(record) = unit.record.as_mut().filter(|_| result.ok) else {
        return false;
    };
    unit.letters.shift_remove(jti);
    tally(record, "delivered");
    note_push_success(world, record)
}

/// What the maintenance job does to one stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Upkeep {
    Nothing,
    /// Its receiver has been away too long: this status, for this reason.
    Stop {
        status: &'static str,
        reason: String,
        idle_s: i64,
    },
    /// The same, and it is deleted.
    Delete {
        reason: String,
        idle_s: i64,
    },
    /// A verification event is due from the transmitter, and its time is
    /// written.
    Verify,
}

/// `maintainStreams()`, of one stream.
#[tracing::instrument(level = "debug", skip_all)]
pub fn upkeep(
    world: World<'_>,
    owner: &Receiver,
    record: &mut Object,
) -> Upkeep {
    if owner::is_internal(record) {
        return Upkeep::Nothing;
    }
    let now = world.now_s();
    let created = date_ms(&field(record, "createdAt"))
        .map_or(0, |ms| ms.div_euclid(1000));
    let or = |value: f64, other: i64| {
        if value == 0.0 {
            other
        } else {
            value as i64
        }
    };
    let since = if created == 0 { now } else { created };
    let idle = now - or(count(record, "lastActivityAt"), since);
    let timeout = inactivity_timeout(world, owner, record);
    let status = field(record, "status");
    if timeout > 0 && idle >= timeout {
        let away = format!(
            "No activity from the receiver for {idle}s; the stream's \
             inactivity_timeout is {timeout}s"
        );
        let action = inactivity_action(world, owner, record);
        if action == "delete" {
            return Upkeep::Delete {
                reason: format!(
                    "{away}, and this transmitter deletes such a stream \
                     (ssf.inactivityAction)"
                ),
                idle_s: idle,
            };
        }
        let to = if action == "disable" {
            "disabled"
        } else {
            "paused"
        };
        if status == "enabled" || (to == "disabled" && status != "disabled") {
            return Upkeep::Stop {
                status: to,
                reason: away,
                idle_s: idle,
            };
        }
        return Upkeep::Nothing;
    }
    let every = owner.limit(world, "ssf.verificationEveryS", 0.0).floor();
    let last = or(count(record, "lastTransmitterVerificationAt"), created);
    if every > 0.0 && status == "enabled" && (now - last) as f64 >= every {
        set(record, "lastTransmitterVerificationAt", now);
        return Upkeep::Verify;
    }
    Upkeep::Nothing
}

// ---- the three steps together --------------------------------------------

/// What sending an event needs.
#[derive(Clone, Copy)]
pub struct Desk<'a> {
    pub world: World<'a>,
    pub reach: &'a dyn Reach,
    pub receivers: &'a dyn Receivers,
    pub store: &'a dyn StreamStore,
    pub signer: &'a dyn SetSigner,
    /// This realm's issuer as a transmitter.
    pub issuer: &'a str,
}

/// An event that was put on a stream. [`crate::caep::note_transmitted`] and
/// [`crate::risc::Risc::note_transmitted`] are owed its claims.
#[derive(Clone, Debug, PartialEq)]
pub struct Sent {
    pub set: BuiltSet,
    pub placed: Placed,
}

/// `transmit()`, up to the push. A refusal is audited; a store that could
/// not be read or written is an error, and nothing was sent.
#[tracing::instrument(level = "debug", skip_all, fields(uri = %event.uri))]
pub async fn transmit(
    desk: &Desk<'_>,
    record: &Object,
    event: &Event,
) -> Result<Result<Sent, TransmitRefusal>, StoreError> {
    let out = attempt(desk, record, event).await?;
    let id = field(record, "stream_id");
    let row = events::by_uri(&event.uri);
    let (action, summary, detail, code) = match &out {
        Ok(sent) if sent.placed == Placed::DeadLettered => return Ok(out),
        Ok(sent) => (
            "ssf.event.transmit",
            format!(
                "Queued {} on {id}",
                row.map_or("undefined", |row| row.name)
            ),
            json!({
                "jti": sent.set.claims.get("jti"),
                "type": event.uri,
                "subject": event.subject.as_ref()
                    .map(subjects::describe_subject).unwrap_or_default(),
            }),
            None,
        ),
        Err(no) => (
            "protocol.failure",
            format!(
                "A {} was not transmitted on {id}",
                row.map_or("Security Event Token", |row| row.name)
            ),
            json!({ "type": event.uri, "why": no.why }),
            Some(no.code),
        ),
    };
    desk.world.audit.record(AuditRow {
        action,
        protocol: "SSF",
        target: id,
        summary,
        detail: as_object(detail),
        code,
    });
    Ok(out)
}

/// The signed form of a prepared event; '' for a dead stream's, which is
/// not signed.
#[tracing::instrument(level = "debug", skip_all)]
pub async fn sign(
    world: World<'_>,
    signer: &dyn SetSigner,
    ready: &Prepared,
) -> Result<String, TransmitRefusal> {
    if ready.dead {
        return Ok(String::new());
    }
    set::sign_set(world, signer, &ready.claims, ready.algorithm.as_deref())
        .await
        .map_err(|why| {
            tracing::error!(
                "{}ssf: a Security Event Token could not be signed: {why}",
                tag(codes::STS_SSF_0031)
            );
            refuse(
                codes::STS_SSF_0031,
                format!(
                    "The event could not be signed with {}: {why}. Check \
                     ssf.signingAlgorithm.",
                    signer.usable_algorithm(
                        &world.text("ssf.signingAlgorithm", "RS256")
                    )
                ),
            )
        })
}

async fn attempt(
    desk: &Desk<'_>,
    record: &Object,
    event: &Event,
) -> Result<Result<Sent, TransmitRefusal>, StoreError> {
    let Desk { world, reach, .. } = *desk;
    let owner = owner::receiver_of(desk.receivers, record)?;
    let ready = match prepare(world, reach, &owner, desk.issuer, record, event)?
    {
        Ok(ready) => ready,
        Err(no) => return Ok(Err(no)),
    };
    let token = match sign(world, desk.signer, &ready).await {
        Ok(token) => token,
        Err(no) => return Ok(Err(no)),
    };
    // Read again: what the application allows may have changed meanwhile.
    let owner = owner::receiver_of(desk.receivers, record)?;
    let placed = streams::change(desk.store, &ready.stream_id, |unit| {
        place(world, reach, &owner, unit, &ready, &token)
    })?;
    let set = BuiltSet {
        claims: ready.claims,
        token,
    };
    Ok(match placed {
        Ok(placed) => Ok(Sent { set, placed }),
        Err(mut no) => {
            if no.code == codes::STS_SSF_0030 {
                no.built = Some(Box::new(set));
            }
            Err(no)
        }
    })
}
