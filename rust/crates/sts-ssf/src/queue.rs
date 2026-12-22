// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT WAITS ON A STREAM (`ssf_streams.ts`): the queue, a poll with its
//! acknowledgements (RFC 8936), the dead letters, and the health of a push
//! stream.
//!
//! Every function works on one [`StreamUnit`], so what it does to the queue,
//! to the letters and to the counters is stored together: an event leaves
//! the queue in the same operation that acknowledges it or makes a dead
//! letter of it, and in no other.

use std::cmp::Ordering;

use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_credentials::js::{self, Object};

use crate::owner::Receiver;
use crate::ports::World;
use crate::streams::{is_stream_updated, note, StreamUnit};
use crate::text::{add_one, as_object, bump, count, field, iso, set, str_of};

/// How long an entry may wait (`QUEUED_KEEP_MS`).
pub const QUEUED_KEEP_MS: i64 = 7 * 24 * 3600 * 1000;

fn counters(record: &mut Object) -> Option<&mut Object> {
    if !record.get("counters").is_some_and(Json::is_object) {
        set(record, "counters", Object::new());
    }
    record.get_mut("counters").and_then(Json::as_object_mut)
}

/// `record.counters[name] += 1`.
// A hot path of every event of a stream: no span.
pub(crate) fn tally(record: &mut Object, name: &str) {
    if let Some(all) = counters(record) {
        add_one(all, name);
    }
}

/// The order entries are handed out in: when queued, then their `jti`.
fn by(name: &'static str) -> impl Fn(&Object, &Object) -> Ordering {
    move |a, b| {
        count(a, name).total_cmp(&count(b, name)).then_with(|| {
            sts_registers::js::locale_compare(
                str_of(a, "jti"),
                str_of(b, "jti"),
            )
        })
    }
}

impl StreamUnit {
    /// `queueOf(record)`: what waits, in order.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn waiting(&self) -> Vec<&Object> {
        let mut out: Vec<&Object> = self.queue.values().collect();
        let order = by("order");
        out.sort_by(|a, b| order(a, b));
        out
    }

    /// `deadLettersOf(record)`: the oldest first.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn dead_letters(&self) -> Vec<&Object> {
        let mut out: Vec<&Object> = self.letters.values().collect();
        let order = by("deadAtMs");
        out.sort_by(|a, b| order(a, b));
        out
    }

    /// `queueOrder()`: after everything that waits, and by the clock.
    fn next_order(&self, world: World<'_>) -> f64 {
        let now = world.clock.now_ms() as f64 * 1000.0;
        self.queue
            .values()
            .map(|one| count(one, "order") + 1.0)
            .fold(now, f64::max)
    }

    /// Drops the oldest until `room` more fit under `ssf.maxQueuedEvents`,
    /// each with a line in the stream's log.
    fn make_room(&mut self, world: World<'_>, owner: &Receiver, room: usize) {
        let max = owner.limit(world, "ssf.maxQueuedEvents", 200.0);
        while !self.queue.is_empty() && (self.queue.len() + room) as f64 > max {
            let oldest = self.waiting().first().map(|one| field(one, "jti"));
            let Some(jti) = oldest else { return };
            self.queue.shift_remove(&jti);
            if let Some(record) = &mut self.record {
                let text = format!(
                    "The queue was full (ssf.maxQueuedEvents={}), so the \
                     oldest event ({jti}) was dropped.",
                    js::number_text(max)
                );
                note(world, record, "queue", &text);
            }
        }
    }
}

/// An event ready to be put on a stream: signed, and its claims.
#[derive(Clone, Debug, PartialEq)]
pub struct Entry {
    pub jti: String,
    /// '' on a dead letter nobody signed.
    pub token: String,
    pub claims: Object,
}

impl Entry {
    /// From the claims of a SET and its signed form.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(claims: Object, token: String) -> Entry {
        Entry {
            jti: field(&claims, "jti"),
            token,
            claims,
        }
    }
}

/// `enqueue(record, entry)`: `false` where the stream is disabled or gone,
/// and nothing was queued.
#[tracing::instrument(level = "debug", skip_all, fields(jti = %entry.jti))]
pub fn enqueue(
    world: World<'_>,
    owner: &Receiver,
    unit: &mut StreamUnit,
    entry: &Entry,
) -> bool {
    let open = |record: &Object| field(record, "status") != "disabled";
    if !unit.record.as_ref().is_some_and(open) {
        return false;
    }
    unit.make_room(world, owner, 1);
    let order = unit.next_order(world);
    let Some(record) = &mut unit.record else {
        return false;
    };
    let row = as_object(json!({
        "jti": entry.jti, "token": entry.token, "claims": entry.claims,
        "queuedAt": world.iso(), "deliveredAt": "", "counted": false,
        "stream_id": record.get("stream_id").cloned().unwrap_or_default(),
        "order": js::num(order),
    }));
    tally(record, "queued");
    unit.queue.insert(entry.jti.clone(), row);
    true
}

/// What a poll answers (RFC 8936 section 2.4).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Polled {
    /// The SETs by their `jti`, in order.
    pub sets: Object,
    pub more_available: bool,
}

impl Polled {
    /// The document.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn document(&self) -> Object {
        as_object(json!({ "sets": self.sets,
                          "moreAvailable": self.more_available }))
    }
}

/// `poll(record, request)`: the acknowledged and the refused leave the
/// queue, and what still waits is handed out, up to the cap. A stream that
/// is not enabled hands out only the news that it is not.
#[tracing::instrument(level = "debug", skip_all)]
pub fn poll(
    world: World<'_>,
    owner: &Receiver,
    unit: &mut StreamUnit,
    asked: &Json,
) -> Polled {
    let Some(record) = &mut unit.record else {
        return Polled::default();
    };
    tally(record, "pollCalls");
    for jti in asked["ack"].as_array().into_iter().flatten() {
        if unit.queue.shift_remove(&js::string(jti)).is_some() {
            tally(record, "acknowledged");
        }
    }
    for (jti, problem) in asked["setErrs"].as_object().into_iter().flatten() {
        unit.queue.shift_remove(jti);
        tally(record, "receiverErrors");
        let text = format!(
            "The receiver REFUSED {jti}: {} — {}. It is off the queue: a \
             receiver that could not process an event will not process it \
             next time either, and redelivering would poll-loop.",
            js::string_or(problem.get("err"), "(no err)"),
            js::string_or(problem.get("description"), "(no description)")
        );
        note(world, record, "error", &text);
    }
    let stopped = field(record, "status") != "enabled";
    unit.make_room(world, owner, 0);
    let cap = owner.limit(world, "ssf.pollMaxEvents", 20.0);
    let wanted = js::number_opt(asked.get("maxEvents"));
    let take = if wanted.is_finite() && wanted >= 0.0 {
        wanted.min(cap)
    } else {
        cap
    } as usize;
    let ready: Vec<String> = unit
        .waiting()
        .into_iter()
        .filter(|one| !stopped || is_stream_updated(one))
        .map(|one| field(one, "jti"))
        .collect();
    let mut out = Polled {
        sets: Object::new(),
        more_available: ready.len() > take,
    };
    let now = world.iso();
    for jti in ready.into_iter().take(take) {
        let Some(one) = unit.queue.get_mut(&jti) else {
            continue;
        };
        out.sets
            .insert(jti, one.get("token").cloned().unwrap_or_default());
        if !js::truthy_opt(one.get("counted")) {
            set(one, "counted", true);
            set(one, "deliveredAt", now.as_str());
            if let Some(record) = &mut unit.record {
                tally(record, "delivered");
            }
        }
    }
    out
}

/// Entries nobody collected in [`QUEUED_KEEP_MS`] go; how many.
#[tracing::instrument(level = "debug", skip_all)]
pub fn expire_queue(world: World<'_>, unit: &mut StreamUnit) -> usize {
    let now = world.clock.now_ms();
    let had = unit.queue.len();
    unit.queue.retain(|_, one| {
        crate::text::date_ms(&field(one, "queuedAt"))
            .is_none_or(|at| at + QUEUED_KEEP_MS > now)
    });
    had - unit.queue.len()
}

// ---- dead letters --------------------------------------------------------

/// Why an event was not delivered.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Undelivered {
    pub why: String,
    pub code: Option<ErrorCode>,
    /// The receiver's HTTP status, 0 for none.
    pub status: u16,
}

/// `addDeadLetter(record, entry, why)`: the event leaves the queue, where
/// it was on it, and is a dead letter; past the cap the oldest letters go.
/// Answers how many went.
#[tracing::instrument(level = "debug", skip_all, fields(jti = %entry.jti))]
pub fn add_dead_letter(
    world: World<'_>,
    owner: &Receiver,
    unit: &mut StreamUnit,
    entry: &Entry,
    why: &Undelivered,
) -> usize {
    let queued = unit.queue.shift_remove(&entry.jti);
    let Some(record) = &mut unit.record else {
        return 0;
    };
    let queued_at = queued
        .map(|one| field(&one, "queuedAt"))
        .unwrap_or_else(|| world.iso());
    let now = world.clock.now_ms();
    let letter = as_object(json!({
        "stream_id": record.get("stream_id").cloned().unwrap_or_default(),
        "jti": entry.jti, "token": entry.token, "claims": entry.claims,
        "queuedAt": queued_at, "deadAt": iso(now), "deadAtMs": now,
        "reason": why.why,
        "errorCode": why.code.map_or("", |code| code.as_str()),
        "status": why.status, "signed": !entry.token.is_empty(),
    }));
    tally(record, "deadLettered");
    unit.letters.insert(entry.jti.clone(), letter);
    trim_letters(world, owner, unit)
}

fn trim_letters(
    world: World<'_>,
    owner: &Receiver,
    unit: &mut StreamUnit,
) -> usize {
    let max = owner.limit(world, "ssf.deadLetterMaxPerStream", 1000.0);
    let over = unit.letters.len().saturating_sub(max as usize);
    let oldest: Vec<String> = unit
        .dead_letters()
        .into_iter()
        .take(over)
        .map(|one| field(one, "jti"))
        .collect();
    for jti in &oldest {
        unit.letters.shift_remove(jti);
    }
    oldest.len()
}

/// What a sweep of one stream's letters did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Swept {
    pub expired: usize,
    /// Letters of a stream that is gone.
    pub orphaned: usize,
    pub trimmed: usize,
    pub held: usize,
}

/// `sweepDeadLetters(now)`, of one stream: a job's.
#[tracing::instrument(level = "debug", skip_all)]
pub fn sweep_letters(
    world: World<'_>,
    owner: &Receiver,
    unit: &mut StreamUnit,
) -> Swept {
    let had = unit.letters.len();
    if unit.record.is_none() {
        unit.letters.clear();
        return Swept {
            orphaned: had,
            ..Swept::default()
        };
    }
    let keep = match world.number("ssf.deadLetterRetentionS") {
        n if n.is_finite() && n > 0.0 => n * 1000.0,
        _ => 3_600_000.0,
    };
    let now = world.clock.now_ms() as f64;
    unit.letters
        .retain(|_, one| count(one, "deadAtMs") + keep > now);
    let expired = had - unit.letters.len();
    let trimmed = trim_letters(world, owner, unit);
    Swept {
        expired,
        orphaned: 0,
        trimmed,
        held: unit.letters.len(),
    }
}

// ---- the health of a push stream -----------------------------------------

/// `deadTimeoutMs()`: how long every push may fail before a stream is
/// declared dead; 0 never declares one.
#[tracing::instrument(level = "debug", skip_all)]
pub fn dead_timeout_ms(world: World<'_>) -> f64 {
    match world.number("ssf.deadStreamTimeoutS") {
        n if n.is_finite() && n > 0.0 => n * 1000.0,
        _ => 0.0,
    }
}

/// `isDead(record)`.
// A hot path of every event of every stream: no span.
pub fn is_dead(record: &Object) -> bool {
    count(record, "deadSinceMs") > 0.0
}

fn alive(record: &mut Object, now: i64) {
    set(record, "deadSinceMs", 0);
    set(record, "nextProbeAtMs", 0);
    set(record, "deadReason", "");
    set(record, "healthAtMs", now);
}

/// `notePushFailure(record, why)`: `Some(moved)` where this failure is the
/// one that declared the stream dead, and how many waiting events went with
/// it to its dead letters. Two failures at once declare it once.
#[tracing::instrument(level = "debug", skip_all)]
pub fn note_push_failure(
    world: World<'_>,
    owner: &Receiver,
    unit: &mut StreamUnit,
    why: &str,
) -> Option<usize> {
    let now = world.clock.now_ms();
    let timeout = dead_timeout_ms(world);
    let after = js::number_text((timeout / 1000.0).round());
    let record = unit.record.as_mut()?;
    if count(record, "failingSinceMs") <= 0.0 {
        set(record, "failingSinceMs", now);
        set(record, "healthAtMs", now);
        let then = if timeout > 0.0 {
            format!(
                ", and if nothing is delivered for {after}s the stream is \
                 declared dead."
            )
        } else {
            ".".to_string()
        };
        let text = format!(
            "Pushes are failing: {} Undeliverable SETs go to the dead-letter \
             queue{then}",
            if why.is_empty() { "?" } else { why }
        );
        note(world, record, "failing", &text);
    }
    if is_dead(record)
        || timeout == 0.0
        || now as f64 - count(record, "failingSinceMs") < timeout
    {
        return None;
    }
    set(record, "deadSinceMs", now);
    set(record, "healthAtMs", now);
    set(record, "nextProbeAtMs", js::num(now as f64 + timeout));
    set(record, "deadReason", why);
    let waiting: Vec<Entry> = unit
        .waiting()
        .into_iter()
        .map(crate::transmit::entry_of)
        .collect();
    let dead = Undelivered {
        why: format!("the stream was declared dead: {why}"),
        code: Some(codes::STS_SSF_0093),
        status: 0,
    };
    for entry in &waiting {
        add_dead_letter(world, owner, unit, entry, &dead);
    }
    let moved = waiting.len();
    let record = unit.record.as_mut()?;
    let text = format!(
        "Declared DEAD after {after}s of failed pushes \
         (ssf.deadStreamTimeoutS). Nothing more is pushed to it; {moved} \
         waiting SET(s) and every later one go to its dead-letter queue, and \
         one is pushed as a probe every {after}s. Last failure: {why}"
    );
    note(world, record, "dead", &text);
    Some(moved)
}

/// `notePushSuccess(record)`: whether this delivery is the one that revived
/// a dead stream.
#[tracing::instrument(level = "debug", skip_all)]
pub fn note_push_success(world: World<'_>, record: &mut Object) -> bool {
    let now = world.clock.now_ms();
    let (dead, failing) =
        (is_dead(record), count(record, "failingSinceMs") > 0.0);
    set(record, "failingSinceMs", 0);
    if failing {
        set(record, "healthAtMs", now);
    }
    if dead {
        alive(record, now);
        note(
            world,
            record,
            "revived",
            "A push was delivered, so the stream is alive again and is \
             pushed to as before. Its dead-letter queue is kept for \
             inspection until ssf.deadLetterRetentionS passes.",
        );
    }
    dead
}

/// `revive(record, reason)`: an operator's. `false` where it is not dead.
#[tracing::instrument(level = "debug", skip(world, record))]
pub fn revive(world: World<'_>, record: &mut Object, reason: &str) -> bool {
    if !is_dead(record) {
        return false;
    }
    alive(record, world.clock.now_ms());
    set(record, "failingSinceMs", 0);
    let why = if reason.is_empty() {
        String::new()
    } else {
        format!(" ({reason})")
    };
    let text = format!("Revived by hand{why}. It is pushed to as before.");
    note(world, record, "revived", &text);
    true
}

/// `halfOpen(record, now)`: a dead stream with nothing left to probe with.
#[tracing::instrument(level = "debug", skip_all)]
pub fn half_open(world: World<'_>, record: &mut Object) {
    let now = world.clock.now_ms();
    // Why it died stays on the row: nothing has been delivered since.
    set(record, "deadSinceMs", 0);
    set(record, "nextProbeAtMs", 0);
    set(record, "healthAtMs", now);
    let failing = js::num(now as f64 - dead_timeout_ms(world));
    set(record, "failingSinceMs", failing);
    note(
        world,
        record,
        "half-open",
        "Its dead letters have all expired, so there is nothing to probe \
         with: the next SET will be pushed, and a failure declares the \
         stream dead again at once.",
    );
}

/// `countEvent(record, uri)`.
// A hot path of every event of a stream: no span.
pub(crate) fn count_event(record: &mut Object, uri: &str) {
    bump(record, "eventCounts", uri);
}
