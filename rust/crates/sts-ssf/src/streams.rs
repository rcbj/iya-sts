// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! STREAMS (`ssf/ssf_streams.ts`): a stream's configuration, its status and
//! its subjects. What waits on one is [`crate::queue`]'s.
//!
//! **A stream is ONE UNIT: its row, its queue and its dead letters**
//! ([`StreamUnit`]). A change works on the whole of it and is stored whole
//! or not at all ([`StreamStore::change`]), so an event cannot be put on a
//! stream that is being disabled, nor an acknowledged one handed out again.

use indexmap::IndexMap;
use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_credentials::js::{self, Object};

use crate::events;
use crate::model;
use crate::owner::{self, Principal, Reach, Receiver};
use crate::ports::World;
use crate::register::StoreError;
use crate::stream_rows::{mark, mark_subject};
use crate::subjects;
use crate::text::{
    as_object, count, field, items, push, quoted, set, stringify,
};

/// RFC 8935.
pub const DELIVERY_PUSH: &str = "urn:ietf:rfc:8935";
/// RFC 8936.
pub const DELIVERY_POLL: &str = "urn:ietf:rfc:8936";

/// A stream, what waits on it and what it could not deliver, each entry by
/// its `jti`. The rows are the ones Node stored.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct StreamUnit {
    /// `None`: no such stream.
    pub record: Option<Object>,
    pub queue: IndexMap<String, Object>,
    pub letters: IndexMap<String, Object>,
}

/// The realm's streams (`ssf_streams.streams`, `.queued`, `.deadLetters`).
///
/// **One change is one atomic operation**, as
/// [`crate::register::Register::change`] says it: `work` may be run again,
/// on the unit as another change left it.
pub trait StreamStore: Send + Sync {
    /// Changes one stream. A unit left with no record is deleted, with its
    /// queue and its letters.
    fn change(
        &self,
        stream_id: &str,
        work: &mut dyn FnMut(&mut StreamUnit),
    ) -> Result<(), StoreError>;
    /// Makes a stream where `work` answers one, given how many the principal
    /// holds. The count and the new row are one atomic operation, so
    /// `ssf.maxStreams` holds however many are asked for at once.
    fn create(
        &self,
        principal: &str,
        work: &mut dyn FnMut(usize) -> Option<Object>,
    ) -> Result<(), StoreError>;
    /// Every stream's row, oldest first.
    fn records(&self) -> Result<Vec<Object>, StoreError>;
}

/// [`StreamStore::change`] with an answer.
#[tracing::instrument(level = "debug", skip(store, work))]
pub fn change<T>(
    store: &dyn StreamStore,
    stream_id: &str,
    mut work: impl FnMut(&mut StreamUnit) -> T,
) -> Result<T, StoreError> {
    let mut answer = None;
    store.change(stream_id, &mut |unit| answer = Some(work(unit)))?;
    answer.ok_or_else(|| StoreError("the stream ran no change".into()))
}

/// Why a stream was not made or changed: `invalid_request` in every case
/// but the limit's, which is `access_denied`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamRefusal {
    pub code: ErrorCode,
    pub errors: Vec<String>,
}

fn refuse(code: ErrorCode, errors: Vec<String>) -> StreamRefusal {
    StreamRefusal { code, errors }
}

fn no_stream(id: &str) -> StreamRefusal {
    refuse(
        codes::STS_SSF_0014,
        vec![format!("No stream with stream_id \"{id}\".")],
    )
}

/// Whether an endpoint may be pushed to ([`crate::push`]).
pub trait Endpoints: Send + Sync {
    /// Why it may not, and the code; `None` where it may.
    fn problem(&self, url: &str) -> Option<(ErrorCode, String)>;
}

/// Who is asking for a stream.
#[derive(Clone, Debug, Default)]
pub struct Asker {
    pub who: Principal,
    /// The remote PEP the receiver says it is, already read.
    pub pep_member: String,
    /// One of this service's own receivers: the surface, the stream's fixed
    /// id and its audience.
    pub internal: Option<InternalStream>,
}

/// One of this service's own streams.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InternalStream {
    pub surface: String,
    pub stream_id: String,
    pub audience: String,
}

/// What a change of a stream is decided with.
#[derive(Clone, Copy)]
pub struct Rules<'a> {
    pub world: World<'a>,
    pub reach: &'a dyn Reach,
    pub endpoints: &'a dyn Endpoints,
    /// This realm's issuer as a transmitter ([`crate::push`]).
    pub issuer: &'a str,
    /// The receiver whose stream it is, read before the change.
    pub owner: &'a Receiver,
}

/// `note(record, kind, text)`: a line of the stream's own log.
// A hot path of every write of a stream: no span.
pub(crate) fn note(
    world: World<'_>,
    record: &mut Object,
    kind: &str,
    text: &str,
) {
    let max = match world.number("ssf.maxStreamLogEntries") {
        n if n.is_finite() && n > 0.0 => n,
        _ => 200.0,
    };
    let line = json!({ "at": world.iso(), "kind": kind, "text": text });
    push(record, "log", line, max as usize);
}

/// `deliveryName(method)`.
#[tracing::instrument(level = "debug")]
pub fn delivery_name(method: &str) -> String {
    let row = model::rows("deliveries")
        .iter()
        .find(|row| row["method"].as_str() == Some(method));
    match row.and_then(|row| row["name"].as_str()) {
        Some(name) => name.to_string(),
        None if method.is_empty() => "(none)".to_string(),
        None => method.to_string(),
    }
}

/// `offeredDeliveryMethods()`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn offered_methods(world: World<'_>) -> Vec<&'static str> {
    let mut chosen = Vec::new();
    for name in world.list("ssf.deliveryMethods") {
        let urn = match name.as_str() {
            "push" | DELIVERY_PUSH => DELIVERY_PUSH,
            "poll" | DELIVERY_POLL => DELIVERY_POLL,
            _ => {
                tracing::warn!(
                    "ssf.deliveryMethods names \"{name}\", which is not a \
                     delivery method SSF defines. It is ignored."
                );
                continue;
            }
        };
        if !chosen.contains(&urn) {
            chosen.push(urn);
        }
    }
    if chosen.is_empty() {
        return vec![DELIVERY_PUSH, DELIVERY_POLL];
    }
    chosen
}

/// `delivery.method` of a row.
// A hot path of every event of every stream: no span.
pub(crate) fn method_of(record: &Object) -> &str {
    record
        .get("delivery")
        .and_then(|d| d["method"].as_str())
        .unwrap_or("")
}

fn event_list(asked: Option<&Json>) -> Vec<String> {
    asked
        .and_then(Json::as_array)
        .map(|all| {
            all.iter()
                .map(js::string)
                .filter(|one| !one.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

/// What a request for events comes to under what is offered and what the
/// receiver's application allows.
struct Narrowed {
    supported: Vec<String>,
    requested: Vec<String>,
    delivered: Vec<String>,
    withheld: Vec<String>,
}

fn narrowed(rules: Rules<'_>, asked: Option<&Json>) -> Narrowed {
    let requested = event_list(asked);
    let supported = events::supported_event_uris(rules.world);
    let offered: Vec<String> = if requested.is_empty() {
        supported.clone()
    } else {
        requested
            .iter()
            .filter(|uri| supported.contains(uri))
            .cloned()
            .collect()
    };
    let allowed = rules.owner.allowed();
    let (delivered, withheld) = offered
        .into_iter()
        .partition(|uri| allowed.as_ref().is_none_or(|a| a.permits(uri)));
    Narrowed {
        supported,
        requested,
        delivered,
        withheld,
    }
}

/// `normaliseDelivery(asked, errors)`. `held` is the delivery a replacement
/// is of: a push endpoint kept as it is keeps the credential it was given,
/// since no answer ever shows one to give back.
fn delivery_of(
    rules: Rules<'_>,
    asked: Option<&Json>,
    held: Option<&Json>,
    errors: &mut Vec<String>,
    code: &mut ErrorCode,
) -> Json {
    let offered = offered_methods(rules.world);
    let none = Object::new();
    let body = asked.and_then(Json::as_object).unwrap_or(&none);
    let method = field(body, "method");
    let made = |method: &str, url: &str, credential: &str| {
        json!({ "method": method, "endpoint_url": url,
                "authorization_header": credential })
    };
    if method.is_empty() {
        let usual = if offered.contains(&DELIVERY_POLL) {
            DELIVERY_POLL
        } else {
            offered[0]
        };
        return made(usual, "", "");
    }
    if !offered.contains(&method.as_str()) {
        errors.push(format!(
            "\"delivery.method\" is \"{method}\". This transmitter offers {} \
             (ssf.deliveryMethods). Note the values are the RFC numbers as \
             URNs — \"push\" and \"poll\" are not method identifiers, which \
             catches everybody once.",
            offered.join(" and ")
        ));
        return made(&method, "", "");
    }
    let url = field(body, "endpoint_url");
    if method == DELIVERY_POLL {
        if !url.is_empty() {
            errors.push(
                "\"delivery.endpoint_url\" was sent with a POLL method. On \
                 poll delivery the endpoint is the TRANSMITTER's and this \
                 service publishes it in the stream configuration it hands \
                 back — a receiver-supplied one would be a URL nothing calls."
                    .into(),
            );
        }
        return made(DELIVERY_POLL, "", "");
    }
    if url.is_empty() {
        errors.push(
            "\"delivery.endpoint_url\" is required for push delivery — it is \
             where this transmitter POSTs each SET."
                .into(),
        );
    } else if let Some((why_code, why)) = rules.endpoints.problem(&url) {
        *code = why_code;
        errors.push(format!(
            "delivery.endpoint_url cannot be dialled by this transmitter: \
             {why}. It is refused now rather than at delivery time, because \
             a stream that is accepted and then silently delivers nothing is \
             the worst outcome available here."
        ));
    }
    let mut credential = field(body, "authorization_header");
    if !body.contains_key("authorization_header") {
        let same = held.filter(|held| {
            held["method"] == DELIVERY_PUSH && held["endpoint_url"] == *url
        });
        if let Some(held) = same {
            credential = js::string_or(held.get("authorization_header"), "");
        }
    }
    made(DELIVERY_PUSH, &url, &credential)
}

/// `assignAudience(body, ctx, errors)`: `aud` is Transmitter-Supplied, one
/// of the names the receiver authenticated or is registered under.
fn audience_of(
    owner: &Receiver,
    asked: Option<&Json>,
    errors: &mut Vec<String>,
) -> Json {
    let allowed = owner.audiences();
    let Some(first) = allowed.first() else {
        errors.push(
            "This stream has no authenticated receiver to address its events \
             to. \"aud\" is Transmitter-Supplied (SSF 1.0 section 8.1.1): it \
             is the identifier the receiver authenticated as."
                .into(),
        );
        return "".into();
    };
    let Some(aud) = asked.filter(|aud| !aud.is_null() && *aud != "") else {
        return first.as_str().into();
    };
    let named: Vec<String> = match aud {
        Json::Array(all) => all.iter().map(js::string).collect(),
        Json::String(one) => vec![one.clone()],
        _ => Vec::new(),
    };
    if named.is_empty() {
        errors.push(
            "\"aud\" is a string or a non-empty array of strings.".into(),
        );
        return "".into();
    }
    let foreign: Vec<String> = named
        .iter()
        .filter(|one| !allowed.contains(one))
        .map(|one| quoted(one))
        .collect();
    if !foreign.is_empty() {
        let others: Vec<String> =
            allowed[1..].iter().map(|one| quoted(one)).collect();
        errors.push(format!(
            "\"aud\" names {}, which this receiver is not associated with. \
             \"aud\" is Transmitter-Supplied (SSF 1.0 section 8.1.1): it is \
             the identifier the receiver authenticated as ({}){}. Leave it \
             out to be given the first; an operator associates another name \
             by adding an ssfReceiverId to the application.",
            foreign.join(", "),
            quoted(first),
            if others.is_empty() {
                String::new()
            } else {
                format!(
                    " or one of the others its application is registered \
                     under ({})",
                    others.join(", ")
                )
            }
        ));
        return "".into();
    }
    if aud.is_array() {
        json!(named)
    } else {
        named[0].as_str().into()
    }
}

fn format_problem(format: &str, more: &str) -> Option<String> {
    let person = subjects::person_formats();
    (!format.is_empty() && !person.contains(&format)).then(|| {
        format!(
            "\"format\" is \"{format}\", which is not a Subject Identifier \
             format a person can be named in: {}.{more}",
            person.join(", ")
        )
    })
}

/// `createStream(asked, context)`: the new row, for [`StreamStore::create`]
/// to store. `held` is how many streams the receiver has.
#[tracing::instrument(level = "debug", skip_all)]
pub fn create_stream(
    rules: Rules<'_>,
    asker: &Asker,
    asked: &Json,
    held: usize,
) -> Result<Object, StreamRefusal> {
    let Rules { world, owner, .. } = rules;
    let internal = asker.internal.as_ref();
    let max = owner.limit(world, "ssf.maxStreams", 25.0);
    if internal.is_none() && held as f64 >= max {
        return Err(refuse(
            codes::STS_SSF_0101,
            vec![format!(
                "This receiver already holds {held} stream(s) and \
                 ssf.maxStreams, the limit per receiver, is {}. Delete one, \
                 or raise the setting on /admin/ssf.",
                js::number_text(max)
            )],
        ));
    }
    let none = Object::new();
    let body = asked.as_object().unwrap_or(&none);
    let mut errors = Vec::new();
    let mut code = codes::STS_SSF_0013;
    let delivery =
        delivery_of(rules, body.get("delivery"), None, &mut errors, &mut code);
    let audience = match internal {
        Some(own) => own.audience.as_str().into(),
        None => audience_of(owner, body.get("aud"), &mut errors),
    };
    let events = narrowed(rules, body.get("events_requested"));
    let format = field(body, "format");
    errors.extend(format_problem(
        &format,
        " It is the format this transmitter will name a DEFAULT subject in.",
    ));
    let configured = owner.limit(world, "ssf.minVerificationInterval", 60.0);
    let interval = js::number_opt(body.get("min_verification_interval"));
    if interval.is_finite() && interval > 0.0 && interval < configured {
        errors.push(format!(
            "\"min_verification_interval\" is {} seconds and this \
             transmitter will not go below {} (ssf.minVerificationInterval). \
             The member is the TRANSMITTER's statement rather than the \
             receiver's request, which is why a smaller value is refused \
             instead of being accepted and ignored.",
            js::number_text(interval),
            js::number_text(configured)
        ));
    }
    if !errors.is_empty() {
        return Err(refuse(code, errors));
    }
    let now = world.iso();
    let status = owner.setting(world, "ssf.streamStatusOnCreate").value;
    let mut record = as_object(json!({
        "stream_id": match internal {
            Some(own) => own.stream_id.clone(),
            None => format!("ssf-{}", world.random.id(12)),
        },
        "iss": rules.issuer,
        "aud": audience,
        "delivery": delivery,
        "events_supported": events.supported,
        "events_requested": events.requested,
        "events_delivered": events.delivered,
        "format": format,
        "min_verification_interval": js::num(configured),
        "description": field(body, "description"),
        "status": js::string_or(Some(&status), "enabled"),
        "statusReason": "created",
        "createdAt": now,
        "updatedAt": now,
        "createdBy": if owner.principal.is_empty() {
            owner::NOBODY
        } else {
            &owner.principal
        },
        "lastActivityAt": world.now_s(),
        "subjects": [],
        "log": [],
        "counters": { "queued": 0, "delivered": 0, "failed": 0,
                      "acknowledged": 0, "pollCalls": 0, "pushCalls": 0,
                      "receiverErrors": 0 },
        "eventCounts": {},
        "lastPushError": "",
        "lastPushAt": "",
        "lastVerificationAt": 0
    }));
    match internal {
        Some(own) => {
            set(&mut record, "internalSurface", own.surface.as_str());
        }
        None => {
            let person = owner::person_of(world, rules.reach, &asker.who);
            if let Some(person) = person {
                set(&mut record, "ownerPerson", person.to_json());
            }
            if !asker.pep_member.is_empty() {
                set(&mut record, "pepMember", asker.pep_member.as_str());
            }
        }
    }
    if !events.withheld.is_empty() {
        let text = format!(
            "{} event type(s) this transmitter supports are not delivered, \
             because ssfAllowedEvents on the owning application does not \
             allow them: {}",
            events.withheld.len(),
            events.withheld.join(", ")
        );
        note(world, &mut record, "withheld", &text);
    }
    let text = format!(
        "The stream was created with {} event type(s) and {} delivery.",
        events.delivered.len(),
        delivery_name(method_of(&record))
    );
    note(world, &mut record, "created", &text);
    Ok(record)
}

/// `updateStream(id, asked, mode)`: a PUT (`replace`) or a PATCH.
#[tracing::instrument(level = "debug", skip(rules, unit, asked))]
pub fn update_stream(
    rules: Rules<'_>,
    unit: &mut StreamUnit,
    id: &str,
    asked: &Json,
    replace: bool,
) -> Result<Object, StreamRefusal> {
    let Rules { world, .. } = rules;
    let record = unit.record.as_mut().ok_or_else(|| no_stream(id))?;
    let none = Object::new();
    let body = asked.as_object().unwrap_or(&none);
    if let Some(why) = supplied_mismatch(rules, record, body) {
        return Err(refuse(codes::STS_SSF_0015, vec![why]));
    }
    let has = |name: &str| replace || body.contains_key(name);
    let mut errors = Vec::new();
    let mut code = codes::STS_SSF_0015;
    let mut next: Vec<(&str, Json)> = Vec::new();
    let mut parts = Vec::new();
    if has("delivery") {
        let made = delivery_of(
            rules,
            body.get("delivery"),
            record.get("delivery"),
            &mut errors,
            &mut code,
        );
        next.push(("delivery", made));
        parts.push("delivery");
    }
    if has("events_requested") {
        let events = narrowed(rules, body.get("events_requested"));
        next.push(("events_requested", json!(events.requested)));
        next.push(("events_supported", json!(events.supported)));
        next.push(("events_delivered", json!(events.delivered)));
        parts.push("events");
    }
    if has("format") {
        let format = field(body, "format");
        errors.extend(format_problem(&format, ""));
        next.push(("format", format.into()));
        parts.push("format");
    }
    if has("description") {
        next.push(("description", field(body, "description").into()));
        parts.push("description");
    }
    if !errors.is_empty() {
        return Err(refuse(code, errors));
    }
    for (name, value) in next {
        set(record, name, value);
    }
    mark(record, &parts, world.clock.now_ms());
    let text = format!(
        "{} — now delivering {} event type(s) over {}.",
        if replace { "Replaced" } else { "Merged" },
        items(record, "events_delivered").len(),
        delivery_name(method_of(record))
    );
    note(world, record, "updated", &text);
    Ok(record.clone())
}

/// `transmitterSuppliedMismatch(record, body)`: SSF 1.0 section 8.1.1.3
/// lets an update carry such a member only unchanged.
fn supplied_mismatch(
    rules: Rules<'_>,
    record: &Object,
    body: &Object,
) -> Option<String> {
    let expected = configuration(rules.world, rules.owner, record, "");
    let same = |value: Option<&Json>| match value {
        Some(Json::Array(all)) => {
            let mut all: Vec<String> = all.iter().map(js::string).collect();
            all.sort_by(|a, b| crate::text::order(a, b));
            stringify(&json!(all))
        }
        Some(other) => stringify(other),
        None => "undefined".to_string(),
    };
    model::supplied("transmitter")
        .into_iter()
        .filter(|name| *name != "stream_id" && body.contains_key(*name))
        .find(|name| same(body.get(*name)) != same(expected.get(*name)))
        .map(|name| {
            format!(
                "\"{name}\" is Transmitter-Supplied and does not match this \
                 stream's value, {}. SSF 1.0 section 8.1.1.3 lets an update \
                 carry it only unchanged; leave it out to leave it alone.",
                expected
                    .get(name)
                    .map_or("undefined".to_string(), stringify)
            )
        })
}

/// `setStatus(id, status, reason)`: a disabled stream drops what waits, a
/// paused one keeps it.
#[tracing::instrument(level = "debug", skip(world, unit))]
pub fn set_status(
    world: World<'_>,
    unit: &mut StreamUnit,
    id: &str,
    status: &str,
    reason: &str,
) -> Result<Object, StreamRefusal> {
    let record = unit.record.as_mut().ok_or_else(|| no_stream(id))?;
    let known = events::statuses();
    if !known.contains(&status) {
        return Err(refuse(
            codes::STS_SSF_0016,
            vec![format!(
                "\"{status}\" is not a stream status. SSF 1.0 section 8.1.2 \
                 defines {}.",
                known.join(", ")
            )],
        ));
    }
    let before = field(record, "status");
    set(record, "status", status);
    set(record, "statusReason", reason);
    mark(record, &["status"], world.clock.now_ms());
    let had = unit.queue.len();
    if status == "disabled" {
        // An announcement that it was disabled is still collected.
        unit.queue.retain(|_, one| is_stream_updated(one));
    }
    let dropped = had - unit.queue.len();
    let text = if dropped > 0 {
        format!(
            "Disabled — {dropped} queued event(s) were DROPPED. A paused \
             stream would have kept them; that is the whole difference \
             between the two."
        )
    } else if reason.is_empty() {
        format!("{before} -> {status}")
    } else {
        format!("{before} -> {status} ({reason})")
    };
    note(world, record, "status", &text);
    Ok(record.clone())
}

/// `isStreamUpdated(entry)`.
// A hot path of every queue read: no span.
pub fn is_stream_updated(entry: &Object) -> bool {
    entry
        .get("claims")
        .and_then(|claims| claims["events"].as_object())
        .is_some_and(|all| {
            all.contains_key(&format!("{}stream-updated", events::SSF_PREFIX))
        })
}

/// What naming or removing a subject comes to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubjectChange {
    Added,
    /// It was there: its `verified` was set again.
    Again,
    Removed,
    /// It was not there. SSF 1.0 makes a removal idempotent.
    NotThere,
}

/// `addSubject(id, subject, verified, options)`, and the two rules of whose
/// events a stream may carry: a person's carries that person's, and an
/// application's those of the people with a session on it.
#[tracing::instrument(level = "debug", skip(rules, unit, subject, critical))]
pub fn add_subject(
    rules: Rules<'_>,
    unit: &mut StreamUnit,
    id: &str,
    subject: &Json,
    verified: bool,
    critical: &[String],
) -> Result<SubjectChange, StreamRefusal> {
    let Rules { world, owner, .. } = rules;
    let record = unit.record.as_mut().ok_or_else(|| no_stream(id))?;
    let verdict = subjects::validate_subject_id(subject, "subject", critical);
    if !verdict.ok() {
        return Err(refuse(codes::STS_SSF_0017, verdict.errors));
    }
    if owner::person_covers(world, rules.reach, record, subject) == Some(false)
    {
        return Err(refuse(
            codes::STS_SSF_0131,
            vec!["This stream belongs to a person, who was authenticated \
                  with their own credential, and it carries events only \
                  about that person. The subject names somebody else. A \
                  receiver that is a relying party creates its stream with \
                  its own client credentials token."
                .into()],
        ));
    }
    let known =
        crate::transmit::under_stream_issuer(record, rules.issuer, subject);
    if !rules.reach.in_application_scope(record, &known) {
        return Err(refuse(
            codes::STS_SSF_0164,
            vec!["This stream belongs to an application, and it carries \
                  events only about people with an active session on that \
                  application (ssf.applicationStreamScope). The subject \
                  names a person who has no live sign-on session this \
                  application is a relying party of, and no live GNAP grant \
                  they approved to it."
                .into()],
        ));
    }
    let (now, now_ms) = (world.iso(), world.clock.now_ms());
    let key = subjects::subject_key(subject);
    let at = items(record, "subjects")
        .iter()
        .position(|one| one["key"].as_str() == Some(&key));
    let mut entry = match at {
        Some(at) => as_object(items(record, "subjects")[at].clone()),
        None => {
            let max = owner.limit(world, "ssf.maxSubjectsPerStream", 100.0);
            let held = items(record, "subjects").len();
            if held as f64 >= max {
                return Err(refuse(
                    codes::STS_SSF_0017,
                    vec![format!(
                        "This stream already names {held} subject(s) and \
                         ssf.maxSubjectsPerStream is {}.",
                        js::number_text(max)
                    )],
                ));
            }
            as_object(json!({ "key": key, "subject": subject,
                              "verified": verified, "addedAt": now,
                              "updatedAt": now }))
        }
    };
    set(&mut entry, "verified", verified);
    mark_subject(record, &key, Some(&mut entry), now_ms);
    set(&mut entry, "updatedAt", now);
    let list = crate::text::items_mut(record, "subjects");
    let Some(list) = list else {
        return Err(no_stream(id));
    };
    if let Some(at) = at {
        list[at] = Json::Object(entry);
        return Ok(SubjectChange::Again);
    }
    list.push(Json::Object(entry));
    let text = format!(
        "Added {}{}",
        subjects::describe_subject(subject),
        if verified { "" } else { " (unverified)" }
    );
    note(world, record, "subject", &text);
    Ok(SubjectChange::Added)
}

/// `removeSubject(id, subject)`.
#[tracing::instrument(level = "debug", skip(world, unit, subject))]
pub fn remove_subject(
    world: World<'_>,
    unit: &mut StreamUnit,
    id: &str,
    subject: &Json,
) -> Result<SubjectChange, StreamRefusal> {
    let record = unit.record.as_mut().ok_or_else(|| no_stream(id))?;
    let verdict = subjects::validate_subject_id(subject, "subject", &[]);
    if !verdict.ok() {
        return Err(refuse(codes::STS_SSF_0018, verdict.errors));
    }
    let key = subjects::subject_key(subject);
    mark_subject(record, &key, None, world.clock.now_ms());
    let mut removed = false;
    if let Some(list) = crate::text::items_mut(record, "subjects") {
        let had = list.len();
        list.retain(|one| one["key"].as_str() != Some(&key));
        removed = had != list.len();
    }
    let who = subjects::describe_subject(subject);
    let text = if removed {
        format!("Removed {who}")
    } else {
        format!(
            "Asked to remove {who}, which was not on this stream. SSF 1.0 \
             says a remove is idempotent, so this is a 204 rather than a 404."
        )
    };
    note(world, record, "subject", &text);
    Ok(if removed {
        SubjectChange::Removed
    } else {
        SubjectChange::NotThere
    })
}

/// `streamOwnedBy(id, principal)`, with the activity it is: every request a
/// receiver makes about its own stream. Another's is answered as absent.
#[tracing::instrument(level = "debug", skip(world, unit))]
pub fn owned_activity(
    world: World<'_>,
    unit: &mut StreamUnit,
    id: &str,
    principal: &str,
) -> Result<Object, StreamRefusal> {
    let record = unit
        .record
        .as_mut()
        .filter(|record| owner::owned_by(record, principal));
    let Some(record) = record else {
        return Err(refuse(
            codes::STS_SSF_0014,
            vec![format!(
                "No stream with stream_id \"{id}\" for this receiver."
            )],
        ));
    };
    set(record, "lastActivityAt", world.now_s());
    Ok(record.clone())
}

/// `streamConfiguration(record, options)`: the document a receiver reads.
/// **It never carries the receiver's own `authorization_header`**: a
/// credential given to this service is used, and is not shown again.
#[tracing::instrument(level = "debug", skip(world, owner, record))]
pub fn configuration(
    world: World<'_>,
    owner: &Receiver,
    record: &Object,
    poll_endpoint: &str,
) -> Object {
    let method = method_of(record);
    let url = if method == DELIVERY_PUSH {
        record["delivery"]["endpoint_url"].clone()
    } else if poll_endpoint.is_empty() {
        "".into()
    } else {
        let id = field(record, "stream_id");
        let with = if poll_endpoint.contains('?') {
            '&'
        } else {
            '?'
        };
        Json::from(format!(
            "{poll_endpoint}{with}stream_id={}",
            encode_component(&id)
        ))
    };
    let held = |name: &str| record.get(name).cloned().unwrap_or_default();
    let mut out = as_object(json!({
        "stream_id": held("stream_id"),
        "iss": held("iss"),
        "aud": held("aud"),
        "events_supported": held("events_supported"),
        "events_requested": held("events_requested"),
        "events_delivered": owner.delivered(record),
        "delivery": { "method": method, "endpoint_url": url },
        "min_verification_interval": held("min_verification_interval"),
        "format": held("format"),
        "description": held("description"),
    }));
    let timeout = inactivity_timeout(world, owner, record);
    if timeout > 0 && !owner::is_internal(record) {
        out.insert("inactivity_timeout".into(), timeout.into());
    }
    out
}

/// `encodeURIComponent(text)`.
fn encode_component(text: &str) -> String {
    let mut out = String::new();
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || b"-_.!~*'()".contains(&byte) {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn is_person_poll(world: World<'_>, record: &Object) -> bool {
    method_of(record) == DELIVERY_POLL
        && owner::person_of_record(world, record).is_some()
}

/// `inactivityTimeout(record)`, in seconds; 0 is none. A person's poll
/// stream, which nobody else will clean up, has a default of its own.
#[tracing::instrument(level = "debug", skip_all)]
pub fn inactivity_timeout(
    world: World<'_>,
    owner: &Receiver,
    record: &Object,
) -> i64 {
    let owned = owner.setting(world, "ssf.inactivityTimeoutS");
    let mut value = js::number(&owned.value);
    // A value that is no number is not a timeout.
    if (value.is_nan() || value <= 0.0)
        && !owned.from_application
        && is_person_poll(world, record)
    {
        value = world.number("ssf.personStreamInactivityTimeoutS");
    }
    if value.is_finite() && value > 0.0 {
        value.floor() as i64
    } else {
        0
    }
}

/// `inactivityAction(record)`: `pause`, `disable` or `delete`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn inactivity_action(
    world: World<'_>,
    owner: &Receiver,
    record: &Object,
) -> String {
    let owned = owner.setting(world, "ssf.inactivityAction");
    let timeout = owner.setting(world, "ssf.inactivityTimeoutS");
    let set_here = js::number(&timeout.value) > 0.0;
    let value = if !set_here
        && !timeout.from_application
        && !owned.from_application
        && is_person_poll(world, record)
    {
        world.settings.value("ssf.personStreamInactivityAction")
    } else {
        owned.value
    };
    js::string_or(Some(&value), "pause")
}

/// `criticalMembers()`: the complex subject members this transmitter
/// promises, a name no subject could carry left out.
#[tracing::instrument(level = "debug", skip_all)]
pub fn critical_members(world: World<'_>) -> Vec<String> {
    world
        .list("ssf.criticalSubjectMembers")
        .into_iter()
        .filter(|name| {
            let known = name != "format" && subjects::is_member_name(name);
            if !known {
                tracing::warn!(
                    "ssf.criticalSubjectMembers names \"{name}\", which is \
                     not a complex subject member name. It is not published."
                );
            }
            known
        })
        .collect()
}

/// Why a verification event a receiver asked for is not sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyRefusal {
    pub code: ErrorCode,
    pub why: String,
    /// `Retry-After`, where asking again later is the answer.
    pub retry_after_s: Option<i64>,
}

/// `POST /ssf/verify`'s decision, and its time written on the row: two
/// requests at once inside one interval are one verification.
#[tracing::instrument(level = "debug", skip(world, record))]
pub fn ask_verification(
    world: World<'_>,
    record: &mut Object,
) -> Result<(), VerifyRefusal> {
    let interval = count(record, "min_verification_interval");
    let last = count(record, "lastVerificationAt");
    let since = world.now_s() as f64 - last;
    if world.on("ssf.verificationRateLimit")
        && interval > 0.0
        && last != 0.0
        && since < interval
    {
        return Err(VerifyRefusal {
            code: codes::STS_SSF_0019,
            why: format!(
                "This stream was verified {} second(s) ago and its \
                 min_verification_interval is {}. That interval is published \
                 on every stream configuration and is normally NOT enforced \
                 here — ssf.verificationRateLimit turns the refusal on, so \
                 that a receiver's back-off path is reachable at all.",
                js::number_text(since),
                js::number_text(interval)
            ),
            retry_after_s: Some((interval - since) as i64),
        });
    }
    if field(record, "status") == "disabled" {
        return Err(VerifyRefusal {
            code: codes::STS_SSF_0020,
            why: format!(
                "Stream {} is disabled, so no verification event can be sent \
                 on it. Enable it with POST /ssf/status first.",
                field(record, "stream_id")
            ),
            retry_after_s: None,
        });
    }
    set(record, "lastVerificationAt", world.now_s());
    Ok(())
}
