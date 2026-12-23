// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT AN ADMINISTRATOR READS OF THIS FAMILY, as Node's reports have it:
//! the streams with everything on them (`consoleReport()`), the CAEP and
//! RISC registers (`report()` of `caep.ts` and `risc.ts`), the receivers and
//! what each of them takes, and what a surface of this service's own was
//! sent (`view()` of `ssf_receivers.ts`).
//!
//! Every function here reads rows it is given and changes none.

use std::collections::HashSet;

use indexmap::IndexMap;
use serde_json::{json, Value as Json};
use sts_credentials::js::{self, Object};

use crate::events::{self, CAEP_PREFIX, RISC_PREFIX, SSF_PREFIX};
use crate::ports::World;
use crate::receivers::{self, Surface};
use crate::set::describe_set;
use crate::streams::{delivery_name, DELIVERY_POLL};
use crate::subjects::describe_subject;
use crate::text::{count, field, iso, items, order};
use crate::{caep, queue, risc};

/// CAEP or RISC, where one report does for both.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Profile {
    Caep,
    Risc,
}

impl Profile {
    /// The family's name in the catalogue. A hot path (every row of a
    /// report), so it carries no span.
    pub fn family(self) -> &'static str {
        match self {
            Profile::Caep => "caep",
            Profile::Risc => "risc",
        }
    }

    /// What its event types begin with. A hot path, so it carries no span.
    pub fn prefix(self) -> &'static str {
        match self {
            Profile::Caep => CAEP_PREFIX,
            Profile::Risc => RISC_PREFIX,
        }
    }

    // What a row of the register is, in a receiver's row.
    fn things(self) -> &'static str {
        match self {
            Profile::Caep => "sessions",
            Profile::Risc => "accounts",
        }
    }
}

/// `signalEventTypes()`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn event_types(world: World<'_>) -> Json {
    let supported = events::supported_event_uris(world);
    events::all()
        .iter()
        .map(|row| {
            json!({ "uri": row.uri, "name": row.name,
                    "offered": supported.iter().any(|one| one == row.uri) })
        })
        .collect()
}

/// An instant of a record, '' where it has none.
fn when(record: &Object, name: &str) -> String {
    let ms = count(record, name);
    if ms > 0.0 {
        iso(ms as i64)
    } else {
        String::new()
    }
}

fn picked(row: &Object, names: &[&str]) -> Object {
    names
        .iter()
        .filter_map(|name| {
            row.get(*name)
                .map(|value| (name.to_string(), value.clone()))
        })
        .collect()
}

/// A row of `streamDetail`: the stream, what waits on it and what could not
/// be delivered, both in the order [`queue`] keeps them.
#[tracing::instrument(level = "debug", skip_all)]
pub fn stream_detail(
    record: &Object,
    waiting: &[&Object],
    letters: &[&Object],
) -> Json {
    let delivery = record.get("delivery").unwrap_or(&Json::Null);
    let mut out = picked(
        record,
        &["stream_id", "iss", "aud", "status", "statusReason"],
    );
    out.insert(
        "delivery".into(),
        json!({ "method": delivery["method"],
                "endpoint_url": delivery["endpoint_url"] }),
    );
    out.extend(picked(
        record,
        &[
            "events_delivered",
            "events_requested",
            "format",
            "description",
            "createdAt",
            "updatedAt",
            "createdBy",
        ],
    ));
    out.insert("internal".into(), crate::owner::is_internal(record).into());
    out.extend(picked(record, &["counters", "lastPushError", "lastPushAt"]));
    let subjects: Json = items(record, "subjects")
        .iter()
        .map(|one| {
            json!({ "text": describe_subject(&one["subject"]),
                    "verified": one["verified"], "addedAt": one["addedAt"],
                    "subject": one["subject"] })
        })
        .collect();
    let summary = |row: &Object| match row.get("claims") {
        Some(claims) if js::truthy(claims) => describe_set(claims),
        _ => Json::Null,
    };
    let queued: Json = waiting
        .iter()
        .map(|row| {
            let mut one = picked(row, &["jti", "queuedAt", "deliveredAt"]);
            one.insert("summary".into(), summary(row));
            Json::Object(one)
        })
        .collect();
    // The newest first.
    let dead: Json = letters
        .iter()
        .rev()
        .map(|row| {
            let names = [
                "jti",
                "queuedAt",
                "deadAt",
                "reason",
                "errorCode",
                "status",
                "signed",
            ];
            let mut one = picked(row, &names);
            one.insert("summary".into(), summary(row));
            Json::Object(one)
        })
        .collect();
    let log: Json = items(record, "log").iter().rev().cloned().collect();
    for (name, value) in [
        ("subjects", subjects),
        ("queue", queued),
        ("dead", queue::is_dead(record).into()),
        ("deadSince", when(record, "deadSinceMs").into()),
        ("deadReason", field(record, "deadReason").into()),
        ("failingSince", when(record, "failingSinceMs").into()),
        ("nextProbeAt", when(record, "nextProbeAtMs").into()),
        ("deadLetters", dead),
        ("log", log),
    ] {
        out.insert(name.into(), value);
    }
    Json::Object(out)
}

/// `streamTotals` of `ssfJson()`, over every row of `streamDetail`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn stream_totals(rows: &[Json]) -> Json {
    let sum = |of: &dyn Fn(&Json) -> f64| js::num(rows.iter().map(of).sum());
    let counter = |name: &'static str| {
        move |row: &Json| js::number_or_fallback(row["counters"].get(name), 0.0)
    };
    let held = |name: &'static str| {
        move |row: &Json| row[name].as_array().map_or(0, Vec::len) as f64
    };
    json!({
        "streams": rows.len(),
        "enabled": rows.iter().filter(|r| r["status"] == "enabled").count(),
        "delivered": sum(&counter("delivered")),
        "failed": sum(&counter("failed")),
        "waiting": sum(&held("queue")),
        "dead": rows.iter().filter(|r| r["dead"] == json!(true)).count(),
        "deadLetters": sum(&held("deadLetters")),
    })
}

// ---- the two registers ----------------------------------------------------

/// `caep.report()` and `risc.report()`, over the register's rows, the oldest
/// first.
#[tracing::instrument(level = "debug", skip(world, rows))]
pub fn register_report(
    world: World<'_>,
    profile: Profile,
    rows: &[Object],
) -> Json {
    let on = |key: &str| world.on(key);
    let named = |acts: Vec<&'static str>, all: &[(&str, &'static str)]| {
        acts.iter()
            .filter_map(|act| all.iter().find(|(name, _)| name == act))
            .map(|(_, short)| *short)
            .collect::<Vec<_>>()
    };
    let mut totals = Object::new();
    let types: Json = events::family(profile.family())
        .map(|row| {
            totals.insert(row.uri.into(), 0.into());
            let mut one = json!({ "uri": row.uri, "name": row.name,
                                  "short": row.uri.rsplit('/').next() });
            if profile == Profile::Risc {
                one["deprecated"] = json!(row.deprecated.unwrap_or(""));
            }
            one
        })
        .collect();
    for row in rows {
        let counts = row.get("counts").and_then(Json::as_object);
        for (uri, n) in counts.into_iter().flatten() {
            let so_far = count(&totals, uri);
            totals.insert(uri.clone(), js::num(so_far + js::number(n)));
        }
    }
    let held: Json = rows
        .iter()
        .rev()
        .map(|row| match profile {
            Profile::Caep => session_row(row),
            Profile::Risc => account_row(world, row),
        })
        .collect();
    let cap = |key: &str| match world.number(key) {
        n if n.is_nan() || n == 0.0 => json!(200),
        n => js::num(n),
    };
    match profile {
        Profile::Caep => json!({
            "enabled": caep::enabled(world),
            "autoEmit": on("caep.autoEmit"),
            "autoEmitActs":
                named(caep::auto_emit_acts(world), &caep::AUTO_ACTS),
            "omitEventTimestamp": on("caep.omitEventTimestamp"),
            "eventTypes": types,
            "totals": totals,
            "sessions": held,
            "tracked": rows.len(),
            "cap": cap("caep.maxSessionsTracked"),
        }),
        Profile::Risc => json!({
            "enabled": risc::enabled(world),
            "autoEmit": on("risc.autoEmit"),
            "autoEmitActs":
                named(risc::auto_emit_acts(world), &risc::AUTO_ACTS),
            "honourOptOut": on("risc.honourOptOut"),
            "googleSubjectType": js::truthy(
                &world.settings.in_force("risc.googleSubjectType")),
            "subjectFormat": world.text("risc.subjectFormat", "iss_sub"),
            "omitEventTimestamp": on("risc.omitEventTimestamp"),
            "eventTypes": types,
            "optStates": ["opt-in", "opt-out-initiated", "opt-out"],
            "lifecycleStates": ["active", "disabled", "purged"],
            "totals": totals,
            "accounts": held,
            "tracked": rows.len(),
            "cap": cap("risc.maxAccountsTracked"),
        }),
    }
}

fn session_row(row: &Object) -> Json {
    let mut out = picked(
        row,
        &[
            "sessionId",
            "sub",
            "username",
            "iss",
            "protocol",
            "establishedAt",
            "updatedAt",
            "state",
            "acr",
            "amr",
            "assurance",
            "compliance",
            "risk",
            "claims",
            "credentials",
            "counts",
            "total",
            "events",
            "streams",
            "notes",
        ],
    );
    let subject = describe_subject(&caep::subject_for(row));
    out.insert("subject".into(), subject.into());
    Json::Object(out)
}

fn account_row(world: World<'_>, row: &Object) -> Json {
    let mut out = picked(
        row,
        &[
            "accountId",
            "sub",
            "username",
            "iss",
            "dn",
            "realm",
            "email",
            "phone",
            "formerIdentifiers",
            "createdAt",
            "updatedAt",
            "lifecycle",
        ],
    );
    let subject = risc::subject_for(
        world,
        row,
        &format!("{RISC_PREFIX}account-disabled"),
    );
    out.insert(
        "kind".into(),
        js::string_or(row.get("kind"), "person").into(),
    );
    out.insert("application".into(), field(row, "application").into());
    let service = row.get("serviceAccount") == Some(&json!(true));
    out.insert("serviceAccount".into(), service.into());
    out.extend(picked(row, &["optOut"]));
    let applies = risc::opt_out_exempt(Some(row)).is_none();
    out.insert("optOutApplies".into(), applies.into());
    out.extend(picked(
        row,
        &[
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
            "notes",
        ],
    ));
    let subject = subject.as_ref().unwrap_or(&Json::Null);
    out.insert("subject".into(), describe_subject(subject).into());
    Json::Object(out)
}

// ---- the receivers --------------------------------------------------------

/// A registered application that is, or was, a Shared Signals receiver.
#[derive(Clone, Debug, Default)]
pub struct Registered {
    pub identifier: String,
    pub name: String,
    pub dn: String,
    pub declared: bool,
    pub endpoints: Vec<String>,
}

/// A stream, and the event types it carries now.
pub struct Carrying<'a> {
    pub record: &'a Object,
    pub delivers: Vec<String>,
}

impl Carrying<'_> {
    // Those of one profile, in the catalogue's order, by their last segment.
    fn takes(&self, profile: Profile) -> Vec<&'static str> {
        events::family(profile.family())
            .filter(|row| self.delivers.iter().any(|uri| uri == row.uri))
            .filter_map(|row| row.uri.strip_prefix(profile.prefix()))
            .collect()
    }
}

/// `report.streams` of `caepReport()` and `riscReport()`.
#[tracing::instrument(level = "debug", skip(streams))]
pub fn streams_taking(profile: Profile, streams: &[Carrying<'_>]) -> Json {
    streams
        .iter()
        .map(|one| {
            let mut out = picked(one.record, &["stream_id", "aud", "status"]);
            let delivery = one.record.get("delivery").unwrap_or(&Json::Null);
            out.insert("delivery".into(), delivery["method"].clone());
            let subjects = items(one.record, "subjects").len();
            out.insert("subjects".into(), subjects.into());
            out.insert("takes".into(), one.takes(profile).into());
            Json::Object(out)
        })
        .collect()
}

const NOBODY: &str = "(no application — the stream was agreed unauthenticated)";

#[derive(Default)]
struct Party {
    name: String,
    registered: bool,
    app: Option<Registered>,
    streams: Vec<String>,
    enabled: usize,
    deliveries: Vec<String>,
    audiences: Vec<String>,
    takes: Vec<&'static str>,
    counts: IndexMap<&'static str, f64>,
    tallies: IndexMap<&'static str, f64>,
    last_push_at: String,
    last_push_error: String,
}

fn once<T: PartialEq>(all: &mut Vec<T>, one: T) {
    if !all.contains(&one) {
        all.push(one);
    }
}

const TALLIES: [&str; 5] = [
    "queued",
    "delivered",
    "failed",
    "acknowledged",
    "receiverErrors",
];

/// `caepApplications()` and `riscApplications()`: each receiver, registered
/// or only seen, with what its streams take and have been sent. `rows` are
/// the register's.
#[tracing::instrument(level = "debug", skip(apps, streams, rows))]
pub fn receivers(
    profile: Profile,
    apps: &[Registered],
    streams: &[Carrying<'_>],
    rows: &[Object],
) -> Json {
    let mut all: IndexMap<String, Party> = IndexMap::new();
    let party = |name: &str| Party {
        name: name.to_string(),
        ..Party::default()
    };
    for app in apps {
        let row = all.entry(app.identifier.clone()).or_insert_with(|| Party {
            registered: true,
            ..party(&app.name)
        });
        row.app = Some(app.clone());
    }
    for one in streams {
        let who = field(one.record, "createdBy");
        let who = match who.as_str() {
            "" | "(unauthenticated)" => NOBODY,
            who => who,
        };
        let row = all.entry(who.to_string()).or_insert_with(|| party(who));
        row.streams.push(field(one.record, "stream_id"));
        row.enabled += usize::from(field(one.record, "status") == "enabled");
        let delivery = one.record.get("delivery").unwrap_or(&Json::Null);
        let method = delivery["method"].as_str().unwrap_or("");
        once(&mut row.deliveries, delivery_name(method));
        let audience = match one.record.get("aud") {
            Some(Json::Array(list)) => {
                list.iter().map(js::string).collect::<Vec<_>>().join(" ")
            }
            other => js::string_or(other, ""),
        };
        if !audience.is_empty() {
            once(&mut row.audiences, audience);
        }
        for short in one.takes(profile) {
            once(&mut row.takes, short);
        }
        let sent = one.record.get("eventCounts").unwrap_or(&Json::Null);
        for kind in events::family(profile.family()) {
            *row.counts.entry(kind.uri).or_default() +=
                js::number_or_fallback(sent.get(kind.uri), 0.0);
        }
        let counters = one.record.get("counters").unwrap_or(&Json::Null);
        for name in TALLIES {
            *row.tallies.entry(name).or_default() +=
                js::number_or_fallback(counters.get(name), 0.0);
        }
        let at = field(one.record, "lastPushAt");
        if at > row.last_push_at {
            row.last_push_at = at;
        }
        let error = field(one.record, "lastPushError");
        if !error.is_empty() {
            row.last_push_error = error;
        }
    }
    let mut out: Vec<(f64, String, Json)> = all
        .into_iter()
        .map(|(id, row)| {
            let total = row.counts.values().sum();
            let shown = party_row(profile, &id, &row, total, rows);
            (total, id, shown)
        })
        .collect();
    out.sort_by(|a, b| {
        let streams = |row: &Json| row["streamCount"].as_u64();
        b.0.total_cmp(&a.0)
            .then_with(|| streams(&b.2).cmp(&streams(&a.2)))
            .then_with(|| order(&a.1, &b.1))
    });
    out.into_iter().map(|(_, _, row)| row).collect()
}

fn party_row(
    profile: Profile,
    id: &str,
    row: &Party,
    total: f64,
    rows: &[Object],
) -> Json {
    let about = rows
        .iter()
        .filter(|one| {
            items(one, "streams")
                .iter()
                .filter_map(Json::as_str)
                .any(|stream| row.streams.iter().any(|mine| mine == stream))
        })
        .count();
    let counts: Object = events::family(profile.family())
        .map(|kind| {
            let n = row.counts.get(kind.uri).copied().unwrap_or(0.0);
            (kind.uri.to_string(), js::num(n))
        })
        .collect();
    let mut out = json!({
        "identifier": id, "name": row.name, "registered": row.registered,
        "dn": "", "declared": false,
        "streams": row.streams, "streamCount": row.streams.len(),
        "enabled": row.enabled, "deliveries": row.deliveries,
        "audiences": row.audiences, "takes": row.takes,
        "counts": counts, "total": js::num(total),
    });
    out[profile.things()] = json!(about);
    for name in TALLIES {
        let n = row.tallies.get(name).copied().unwrap_or(0.0);
        out[name] = js::num(n);
    }
    out["lastPushAt"] = json!(row.last_push_at);
    out["lastPushError"] = json!(row.last_push_error);
    if let Some(app) = &row.app {
        out["dn"] = json!(app.dn);
        out["declared"] = json!(app.declared);
        out["endpoints"] = json!(app.endpoints);
    }
    out
}

// ---- a surface of this service's own --------------------------------------

/// `describeEntry(entry)`: a SET as a surface took it in.
#[tracing::instrument(level = "debug", skip_all)]
pub fn describe_entry(entry: &Object) -> Json {
    let claims = entry.get("claims").unwrap_or(&Json::Null);
    let none = Object::new();
    let sent = claims["events"].as_object().unwrap_or(&none);
    let first = sent.iter().next();
    let uri = first.map_or("", |(uri, _)| uri.as_str());
    let name = match events::by_uri(uri) {
        Some(row) => row.name,
        None if uri.is_empty() => "(no event)",
        None => uri,
    };
    let vocabulary = if uri.starts_with(CAEP_PREFIX) {
        "CAEP"
    } else if uri.starts_with(RISC_PREFIX) {
        "RISC"
    } else if uri.starts_with(SSF_PREFIX) {
        "SSF"
    } else {
        "other"
    };
    let audience = match &claims["aud"] {
        Json::Array(list) => {
            list.iter().map(js::string).collect::<Vec<_>>().join(", ")
        }
        other => js::string_or(Some(other), ""),
    };
    let subject = Some(&claims["sub_id"])
        .filter(|one| js::truthy(one))
        .map(describe_subject)
        .unwrap_or_default();
    let payload = first
        .map(|(_, body)| body.clone())
        .filter(js::truthy)
        .unwrap_or_else(|| json!({}));
    let is = |name: &str| js::truthy_opt(entry.get(name));
    let mut out = picked(entry, &["jti", "at"]);
    out.insert("tokenDigest".into(), field(entry, "tokenDigest").into());
    out.extend(picked(entry, &["surface", "stream"]));
    for (name, value) in [
        ("name", json!(name)),
        ("types", sent.keys().cloned().collect()),
        ("vocabulary", json!(vocabulary)),
        ("issuer", js::string_or(claims.get("iss"), "").into()),
        ("audience", json!(audience)),
        (
            "audienceOk",
            json!(entry.get("audienceOk") != Some(&json!(false))),
        ),
        ("subject", json!(subject)),
        ("payload", payload),
        ("verified", json!(is("verified"))),
    ] {
        out.insert(name.into(), value);
    }
    out.extend(picked(entry, &["verificationNote"]));
    let reactions = items(entry, "reactions").to_vec();
    out.insert("reactions".into(), reactions.into());
    out.extend(picked(entry, &["contentType"]));
    out.insert("correctMediaType".into(), is("correctMediaType").into());
    out.insert("problem".into(), field(entry, "problem").into());
    Json::Object(out)
}

/// What a surface's own stream looks like now.
pub struct Feed<'a> {
    pub record: &'a Object,
    /// Where a poll of it goes.
    pub poll_url: String,
    pub waiting: usize,
}

/// `status(surfaceId)`: whether anything can arrive, and why nothing does.
#[tracing::instrument(level = "debug", skip(world, surface, feed))]
pub fn surface_status(
    world: World<'_>,
    realm: &str,
    surface: &Surface,
    held: usize,
    feed: Option<&Feed<'_>>,
) -> Json {
    let on = |key: &str| world.on(key);
    let max = match world.number("ssf.maxReceivedEvents") {
        n if n.is_finite() && n > 0.0 => js::num(n),
        _ => json!(200),
    };
    let mut why: Vec<String> = Vec::new();
    let stream = feed.map(|feed| stream_status(world, feed));
    if !on("ssf.enabled") {
        why.push(
            "ssf.enabled is off, so this service is not a Shared Signals \
             transmitter at all and nothing is built, queued or sent."
                .into(),
        );
    } else if !on("ssf.internalReceivers") {
        why.push(
            "ssf.internalReceivers is off, so this service does not register \
             its own surfaces as receivers. Everything else about Shared \
             Signals is unaffected."
                .into(),
        );
    } else if let (Some(feed), Some(stream)) = (feed, &stream) {
        nothing_arrives(world, feed.record, stream, &mut why);
    } else {
        why.push(format!(
            "There is no stream for the {} in the \"{realm}\" realm. It is \
             seeded at startup and is an ordinary stream, so if it was \
             deleted at /admin/ssf or through /admin-api it stays deleted \
             until a restart.",
            surface.label
        ));
    }
    json!({
        "id": surface.id,
        "label": surface.label,
        "audience": surface.audience,
        "receivePath": surface.receive_path,
        "inboxPath": surface.inbox_path,
        "sees": if surface.sees_all { "all" } else { "own" },
        "realm": realm,
        "enabled": receivers::enabled(world),
        "ssfEnabled": on("ssf.enabled"),
        "internalReceivers": on("ssf.internalReceivers"),
        "pushDelivery": on("ssf.pushDelivery"),
        "caepEnabled": on("caep.enabled"),
        "riscEnabled": on("risc.enabled"),
        "held": held,
        "max": max,
        "stream": stream,
        "why": why,
    })
}

fn stream_status(world: World<'_>, feed: &Feed<'_>) -> Json {
    let record = feed.record;
    let delivery = record.get("delivery").unwrap_or(&Json::Null);
    let polled = delivery["method"] == DELIVERY_POLL;
    let url = if polled {
        feed.poll_url.clone()
    } else {
        js::string_or(delivery.get("endpoint_url"), "")
    };
    let every = js::number_or_fallback(
        Some(&world.settings.value("ssf.internalPollMs")),
        0.0,
    );
    let delivered = items(record, "events_delivered");
    let of = |family: &str| {
        let known: HashSet<&str> =
            events::family(family).map(|row| row.uri).collect();
        delivered
            .iter()
            .filter_map(Json::as_str)
            .filter(|uri| known.contains(uri))
            .count()
    };
    let mut out = picked(
        record,
        &["stream_id", "iss", "aud", "status", "statusReason"],
    );
    for (name, value) in [
        ("delivery", json!(if polled { "poll" } else { "push" })),
        ("endpoint_url", json!(url)),
        ("pollEveryMs", js::num(every)),
        ("delivers", json!(delivered.len())),
        ("requested", json!(items(record, "events_requested").len())),
        ("caepDelivered", json!(of("caep"))),
        ("riscDelivered", json!(of("risc"))),
        ("queued", json!(feed.waiting)),
    ] {
        out.insert(name.into(), value);
    }
    out.extend(picked(record, &["counters", "lastPushAt", "lastPushError"]));
    Json::Object(out)
}

fn nothing_arrives(
    world: World<'_>,
    record: &Object,
    stream: &Json,
    why: &mut Vec<String>,
) {
    let polled = stream["delivery"] == "poll";
    let queued = js::string(&stream["queued"]);
    if polled && !js::truthy(&stream["pollEveryMs"]) {
        why.push(format!(
            "ssf.internalPollMs is 0, so the ssf.internal-poll job is off and \
             this surface collects nothing from its poll stream. Events are \
             still built and QUEUED on it ({queued} waiting) and are visible \
             at /admin/ssf."
        ));
    }
    if !polled && !world.on("ssf.pushDelivery") {
        why.push(format!(
            "ssf.pushDelivery is off, so this service makes no outbound \
             request — including the one to itself. Events are still built \
             and QUEUED on the stream ({queued} waiting) and are visible at \
             /admin/ssf; nothing reaches this page."
        ));
    }
    let status = field(record, "status");
    if status != "enabled" {
        why.push(format!(
            "The stream is {status} ({}). A PAUSED stream keeps queueing and \
             a DISABLED one drops what arrives, which is the difference \
             between \"I was not listening\" and \"it did not happen\".",
            field(record, "statusReason")
        ));
    }
    if !world.on("caep.enabled") {
        why.push(
            "caep.enabled is off, so no CAEP event type is supported and none \
             is delivered on this stream however it was requested."
                .into(),
        );
    }
    if !world.on("risc.enabled") {
        why.push(
            "risc.enabled is off, so no RISC event type is supported and none \
             is delivered on this stream."
                .into(),
        );
    }
    let failed = &stream["counters"]["failed"];
    if js::truthy(failed) {
        let last =
            js::string_or(record.get("lastPushError"), "(no reason recorded)");
        why.push(format!(
            "{} push(es) to this receiver have failed and nothing here \
             retries. The last said: {last}",
            js::string(failed)
        ));
    }
}
