// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `GET /admin-api/ssf/dead-letters` (`ssf/ssf_dead_letter_report.ts`): what
//! could not be delivered in a realm, why, when, on which streams, and what
//! the sweeps did about it.

use std::collections::HashMap;
use std::hash::Hash;

use indexmap::IndexMap;
use serde_json::{json, Value as Json};
use sts_core::errors;
use sts_credentials::js::{self, Object};

use crate::ports::World;
use crate::queue;
use crate::set::describe_set;
use crate::streams::DELIVERY_PUSH;
use crate::text::{count, field, iso, order};

/// Why a SET became a dead letter.
pub struct Cause {
    pub id: &'static str,
    pub label: &'static str,
    /// Its code, '' for the cause that has many.
    pub code: &'static str,
    pub what: &'static str,
}

/// `CAUSES`. The first is any code no other names.
pub static CAUSES: [Cause; 4] = [
    Cause {
        id: "push-failed",
        label: "Push failed",
        code: "",
        what: "A push was made and did not deliver after ssf.pushRetries: \
               the receiver refused it, answered an error, timed out or \
               could not be reached. The code says which.",
    },
    Cause {
        id: "backlog-full",
        label: "Backlog full",
        code: errors::codes::STS_SSF_0092.as_str(),
        what: "No push was made: ssf.pushBacklog pushes were already waiting \
               for one of ssf.pushConcurrency slots in the process that sent \
               it. A burst, not a receiver fault.",
    },
    Cause {
        id: "declared-dead",
        label: "Waiting when declared dead",
        code: errors::codes::STS_SSF_0093.as_str(),
        what: "The SET was queued when its stream was declared dead, and was \
               moved off the live queue.",
    },
    Cause {
        id: "dead-stream",
        label: "Sent to a dead stream",
        code: errors::codes::STS_SSF_0096.as_str(),
        what: "The stream was already dead, so the SET was dead-lettered \
               unsigned instead of being pushed.",
    },
];

/// `causeOf(letter)`, by its code.
#[tracing::instrument(level = "debug")]
pub fn cause_of(code: &str) -> &'static str {
    CAUSES
        .iter()
        .find(|one| !one.code.is_empty() && one.code == code)
        .map_or(CAUSES[0].id, |one| one.id)
}

fn no_counts() -> Object {
    CAUSES.iter().map(|one| (one.id.into(), 0.into())).collect()
}

const BUCKET_STEPS_S: [i64; 12] = [
    60, 120, 300, 600, 900, 1800, 3600, 7200, 10800, 21600, 43200, 86400,
];
const MAX_BUCKETS: i64 = 60;

// `Math.ceil(a / b)` of a positive whole `b`.
fn ceil_div(a: i64, b: i64) -> i64 {
    a.div_euclid(b) + i64::from(a.rem_euclid(b) != 0)
}

/// `bucketSecondsFor(windowS)`.
#[tracing::instrument(level = "debug")]
pub fn bucket_seconds_for(window_s: i64) -> i64 {
    BUCKET_STEPS_S
        .into_iter()
        .find(|step| ceil_div(window_s, *step) <= MAX_BUCKETS)
        .unwrap_or(86400)
}

fn or_empty(ms: f64) -> String {
    if ms > 0.0 {
        iso(ms as i64)
    } else {
        String::new()
    }
}

fn timeline(letters: &[Letter<'_>], now: i64, window_s: i64) -> Json {
    let bucket_s = bucket_seconds_for(window_s);
    let bucket = bucket_s * 1000;
    let end = ceil_div(now, bucket) * bucket;
    let number = ceil_div(window_s, bucket_s).max(1);
    let start = end - number * bucket;
    let mut rows: Vec<(i64, Object)> = vec![(0, no_counts()); number as usize];
    let mut older = 0;
    for letter in letters {
        if letter.at < start as f64 {
            older += 1;
            continue;
        }
        let at = (letter.at as i64 - start).div_euclid(bucket);
        let index = at.clamp(0, number - 1) as usize;
        rows[index].0 += 1;
        crate::text::add_one(&mut rows[index].1, letter.cause);
    }
    let peak = rows.iter().map(|(n, _)| *n).max().unwrap_or(0);
    let buckets: Json = rows
        .into_iter()
        .zip(0..)
        .map(|((total, counts), i)| {
            let from = start + i * bucket;
            json!({ "start": iso(from), "startMs": from, "total": total,
                    "counts": counts })
        })
        .collect();
    json!({ "bucketS": bucket_s, "windowS": window_s, "from": iso(start),
            "to": iso(end), "buckets": buckets, "peak": peak,
            "olderThanWindow": older })
}

/// The most frequent first, and by name.
fn counted<K: Clone + Hash + Eq>(
    all: impl Iterator<Item = K>,
    name: impl Fn(&K) -> String,
) -> Vec<(K, usize)> {
    let mut held: IndexMap<K, usize> = IndexMap::new();
    for one in all {
        *held.entry(one).or_default() += 1;
    }
    let mut rows: Vec<(K, usize)> = held.into_iter().collect();
    rows.sort_by(|a, b| {
        b.1.cmp(&a.1).then_with(|| order(&name(&a.0), &name(&b.0)))
    });
    rows
}

struct Letter<'a> {
    stream: &'a str,
    row: &'a Object,
    at: f64,
    cause: &'static str,
    summary: Json,
}

impl Letter<'_> {
    fn code(&self) -> String {
        field(self.row, "errorCode")
    }
    fn status(&self) -> i64 {
        count(self.row, "status") as i64
    }
    fn kind(&self) -> String {
        js::string_or(self.summary["types"].get(0), "")
    }
}

// `deliveryStateOf()`.
fn delivery_state(record: &Object, now: i64, timeout: f64) -> &'static str {
    let delivery = record.get("delivery").unwrap_or(&Json::Null);
    let since = count(record, "failingSinceMs");
    if delivery["method"] != DELIVERY_PUSH {
        "poll"
    } else if queue::is_dead(record) {
        "dead"
    } else if since <= 0.0 {
        "healthy"
    } else if timeout > 0.0 && now as f64 - since >= timeout {
        "half-open"
    } else {
        "failing"
    }
}

#[derive(Default)]
struct OfStream {
    held: usize,
    oldest: f64,
    newest: f64,
    causes: Option<Object>,
}

/// What the report is made of.
pub struct Held<'a> {
    pub realm: &'a str,
    pub records: &'a [Object],
    /// Every dead letter, and the stream it is of.
    pub letters: &'a [(String, Object)],
    /// `process`: what this process says of itself and its sweeps.
    pub process: Json,
}

/// `report()`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn report(world: World<'_>, held: Held<'_>) -> Json {
    let now = world.clock.now_ms();
    let window = match world.number("ssf.deadLetterRetentionS") {
        n if n.is_nan() || n == 0.0 => 3600,
        n => n as i64,
    };
    let timeout = queue::dead_timeout_ms(world);
    let mut letters: Vec<Letter<'_>> = held
        .letters
        .iter()
        .map(|(stream, row)| Letter {
            stream,
            row,
            at: count(row, "deadAtMs"),
            cause: cause_of(&field(row, "errorCode")),
            summary: match row.get("claims") {
                Some(claims) if js::truthy(claims) => describe_set(claims),
                _ => Json::Null,
            },
        })
        .collect();
    letters.sort_by(|a, b| {
        b.at.total_cmp(&a.at)
            .then_with(|| order(&field(a.row, "jti"), &field(b.row, "jti")))
    });

    let mut by_stream: IndexMap<&str, OfStream> = IndexMap::new();
    for letter in &letters {
        let mine = by_stream.entry(letter.stream).or_default();
        mine.held += 1;
        mine.oldest = if mine.oldest > 0.0 {
            mine.oldest.min(letter.at)
        } else {
            letter.at
        };
        mine.newest = mine.newest.max(letter.at);
        let causes = mine.causes.get_or_insert_with(no_counts);
        crate::text::add_one(causes, letter.cause);
    }
    let mut states: HashMap<&str, usize> = HashMap::new();
    let mut streams: Vec<(&str, usize, String, Json)> = Vec::new();
    for record in held.records {
        let state = delivery_state(record, now, timeout);
        *states.entry(state).or_default() += 1;
        let id = field(record, "stream_id");
        let mine = by_stream.shift_remove(id.as_str());
        if mine.is_none() && matches!(state, "healthy" | "poll") {
            continue;
        }
        let mine = mine.unwrap_or_default();
        streams.push((state, mine.held, id.clone(), {
            stream_row(&id, Some(record), state, mine)
        }));
    }
    // Letters whose stream is gone.
    let holding = by_stream.len()
        + streams.iter().filter(|(_, held, _, _)| *held > 0).count();
    for (id, mine) in by_stream {
        let row = stream_row(id, None, "unknown", mine);
        let held = row["held"].as_u64().unwrap_or(0) as usize;
        streams.push(("unknown", held, id.to_string(), row));
    }
    let place = |state: &str| {
        ["dead", "half-open", "failing", "unknown", "healthy", "poll"]
            .iter()
            .position(|one| *one == state)
    };
    streams.sort_by(|a, b| {
        place(a.0)
            .cmp(&place(b.0))
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| order(&a.2, &b.2))
    });

    let oldest = letters.last().map_or(0.0, |one| one.at);
    let newest = letters.first().map_or(0.0, |one| one.at);
    let age = |at: f64| {
        (at > 0.0).then(|| js::num(((now as f64 - at) / 1000.0).round()))
    };
    let signed = letters
        .iter()
        .filter(|one| js::truthy_opt(one.row.get("signed")))
        .count();
    let of = |state: &str| states.get(state).copied().unwrap_or(0);
    let known =
        |id: &str| held.records.iter().any(|one| field(one, "stream_id") == id);
    let pushed = held.records.iter().filter(|record| {
        record.get("delivery").map(|d| &d["method"])
            == Some(&json!(DELIVERY_PUSH))
    });
    let ever = |record: &Object| {
        let counters = record.get("counters").unwrap_or(&Json::Null);
        js::number_or_fallback(counters.get("deadLettered"), 0.0)
    };
    let setting = |key: &str| world.settings.value(key);
    let causes: Json = CAUSES
        .iter()
        .map(|one| {
            let n = letters.iter().filter(|l| l.cause == one.id).count();
            json!({ "id": one.id, "label": one.label, "code": one.code,
                    "what": one.what, "count": n })
        })
        .collect();
    let by_code: Json =
        counted(letters.iter().map(Letter::code), String::clone)
            .into_iter()
            .map(|(code, n)| {
                let said =
                    errors::describe(&code).map_or("", |row| row.summary);
                json!({ "errorCode": code, "count": n,
                    "cause": cause_of(&code), "summary": said })
            })
            .collect();
    let by_status: Json =
        counted(letters.iter().map(Letter::status), i64::to_string)
            .into_iter()
            .map(|(status, n)| json!({ "status": status, "count": n }))
            .collect();
    let by_type: Json =
        counted(letters.iter().map(Letter::kind), String::clone)
            .into_iter()
            .map(|(kind, n)| {
                let name = letters
                    .iter()
                    .find(|one| one.kind() == kind)
                    .and_then(|one| one.summary["name"].as_str())
                    .unwrap_or("(unreadable)");
                json!({ "type": kind, "name": name, "count": n })
            })
            .collect();
    let listed: Json = letters
        .iter()
        .map(|one| {
            let event = one.summary.is_object().then(|| {
                json!({ "name": one.summary["name"],
                        "types": one.summary["types"],
                        "subject": one.summary["subject"] })
            });
            json!({
                "stream_id": one.stream,
                "jti": one.row.get("jti"),
                "queuedAt": field(one.row, "queuedAt"),
                "deadAt": js::string_or(
                    one.row.get("deadAt"), &or_empty(one.at)),
                "ageS": age(one.at).map(|n| {
                    js::num(js::number(&n).max(0.0))
                }),
                "cause": one.cause,
                "reason": field(one.row, "reason"),
                "errorCode": one.code(),
                "status": one.status(),
                "signed": js::truthy_opt(one.row.get("signed")),
                "streamKnown": known(one.stream),
                "event": event,
            })
        })
        .collect();
    json!({
        "realm": held.realm,
        "generatedAt": iso(now),
        "enabled": world.on("ssf.enabled"),
        "pushDelivery": world.on("ssf.pushDelivery"),
        "causes": causes,
        "totals": {
            "held": letters.len(),
            "streamsHolding": holding,
            "signed": signed,
            "unsigned": letters.len() - signed,
            "deadStreams": of("dead"),
            "halfOpenStreams": of("half-open"),
            "failingStreams": of("failing"),
            "pushStreams": pushed.count(),
            "oldestAt": or_empty(oldest),
            "newestAt": or_empty(newest),
            "oldestAgeS": age(oldest),
            "newestAgeS": age(newest),
            "deadLetteredEver":
                js::num(held.records.iter().map(ever).sum()),
        },
        "timeline": timeline(&letters, now, window),
        "byCode": by_code,
        "byStatus": by_status,
        "byEventType": by_type,
        "streams": streams.into_iter().map(|one| one.3).collect::<Json>(),
        "letters": listed,
        "settings": {
            "retentionS": setting("ssf.deadLetterRetentionS"),
            "maxPerStream": setting("ssf.deadLetterMaxPerStream"),
            "deadStreamTimeoutS": setting("ssf.deadStreamTimeoutS"),
            "sweepS": setting("ssf.deadLetterSweepS"),
            "pushConcurrency": setting("ssf.pushConcurrency"),
            "pushBacklog": setting("ssf.pushBacklog"),
            "pushRetries": setting("ssf.pushRetries"),
        },
        "process": held.process,
    })
}

fn stream_row(
    id: &str,
    record: Option<&Object>,
    state: &str,
    mine: OfStream,
) -> Json {
    let none = Object::new();
    let row = record.unwrap_or(&none);
    let delivery = row.get("delivery").unwrap_or(&Json::Null);
    let counters = row.get("counters").unwrap_or(&Json::Null);
    json!({
        "stream_id": id,
        "aud": row.get("aud").cloned().unwrap_or_else(|| json!("")),
        "endpoint_url": js::string_or(delivery.get("endpoint_url"), ""),
        "status": field(row, "status"),
        "state": state,
        "held": mine.held,
        "causes": mine.causes.unwrap_or_else(no_counts),
        "oldestAt": or_empty(mine.oldest),
        "newestAt": or_empty(mine.newest),
        "deadLetteredEver":
            js::num(js::number_or_fallback(counters.get("deadLettered"), 0.0)),
        "deadSince": or_empty(count(row, "deadSinceMs")),
        "failingSince": or_empty(count(row, "failingSinceMs")),
        "nextProbeAt": or_empty(count(row, "nextProbeAtMs")),
        "deadReason": field(row, "deadReason"),
        "lastPushError": field(row, "lastPushError"),
        "lastPushAt": field(row, "lastPushAt"),
    })
}

/// The sweeps a process remembers: the last twenty, and all since it
/// started.
#[derive(Clone, Debug, Default)]
pub struct Sweeps {
    recent: Vec<Json>,
    since: Object,
    first_at: String,
}

const SWEEPS_KEPT: usize = 20;
const SINCE: [&str; 6] = [
    "sweeps", "letters", "expired", "orphaned", "trimmed", "probes",
];

impl Sweeps {
    /// `noteSweep(summary, extra)`; `row` has `held`, `letters`, `expired`,
    /// `orphaned`, `trimmed`, `deadStreams` and `probes`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn note(&mut self, world: World<'_>, row: &[(&str, usize)]) {
        let at = world.iso();
        let mut one = Object::new();
        one.insert("at".into(), at.as_str().into());
        one.extend(row.iter().map(|(name, n)| (name.to_string(), json!(n))));
        for name in SINCE {
            let n = match name {
                "sweeps" => 1.0,
                name => count(&one, name),
            };
            let so_far = count(&self.since, name);
            self.since.insert(name.into(), js::num(so_far + n));
        }
        if self.first_at.is_empty() {
            self.first_at = at;
        }
        self.recent.insert(0, Json::Object(one));
        self.recent.truncate(SWEEPS_KEPT);
    }

    /// `process.sweeps` and `process.sinceStart`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn to_json(&self) -> (Json, Json) {
        let mut since = Object::new();
        since.insert("firstSweepAt".into(), self.first_at.as_str().into());
        for name in SINCE {
            since.insert(name.into(), js::num(count(&self.since, name)));
        }
        (json!(self.recent), Json::Object(since))
    }
}
