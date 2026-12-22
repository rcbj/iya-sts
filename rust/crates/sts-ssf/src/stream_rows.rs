// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! TWO COPIES OF ONE STREAM'S ROW (`ssf/ssf_stream_rows.ts`): what they come
//! to, whichever node is asked.
//!
//! A row is merged BY PART. Each part an operator or a receiver sets
//! (status, delivery, events, format, description) carries a mark, the time
//! it was last set, and the later one is taken whole; subjects are merged
//! one by one, a removal carrying a mark of its own; a counter only grows;
//! the health of a push stream goes with its own time.

use std::cmp::Ordering;

use indexmap::IndexMap;
use serde_json::{json, Value as Json};
use sts_credentials::js::{self, Object};

use crate::text::{
    canonical, canonical_of, count, date_ms, field, iso, items, order, set,
};

/// How long a removed subject is remembered.
const REMOVED_KEEP_MS: f64 = 3_600_000.0;
/// How many removed subjects are.
const REMOVED_KEPT: usize = 1000;

const LATEST: [&str; 3] = [
    "lastActivityAt",
    "lastVerificationAt",
    "lastTransmitterVerificationAt",
];
const MARKED: [(&str, &[&str]); 5] = [
    ("status", &["status", "statusReason", "pausedForHealth"]),
    ("delivery", &["delivery"]),
    (
        "events",
        &["events_requested", "events_supported", "events_delivered"],
    ),
    ("format", &["format"]),
    ("description", &["description"]),
];
const HEALTH: [&str; 5] = [
    "failingSinceMs",
    "deadSinceMs",
    "nextProbeAtMs",
    "deadReason",
    "healthAtMs",
];
const LAST_PUSH: [&str; 2] = ["lastPushAt", "lastPushError"];
const TALLIES: [&str; 2] = ["counters", "eventCounts"];
const APART: [&str; 5] =
    ["subjects", "removedSubjects", "log", "marks", "updatedAt"];

/// `text([row[name], ...])`: what settles two copies of the same age.
fn only(row: &Object, names: &[&str]) -> String {
    let parts: Vec<String> = names
        .iter()
        .map(|name| match row.get(*name) {
            Some(one) => canonical(one),
            None => "null".to_string(),
        })
        .collect();
    format!("[{}]", parts.join(","))
}

/// `x > y` where each is a number, a string or nothing.
fn compare(x: Option<&Json>, y: Option<&Json>) -> Ordering {
    let held = |v: Option<&Json>| js::truthy_opt(v);
    match (x, y) {
        (Some(x), Some(y)) if held(Some(x)) && held(Some(y)) => {
            match (x.as_str(), y.as_str()) {
                (Some(x), Some(y)) => order(x, y),
                _ => js::number(x)
                    .partial_cmp(&js::number(y))
                    .unwrap_or(Ordering::Equal),
            }
        }
        _ => held(x).cmp(&held(y)),
    }
}

/// Whether `a` is the copy to take these members from.
fn first(
    a: &Object,
    b: &Object,
    x: Option<&Json>,
    y: Option<&Json>,
    names: &[&str],
) -> bool {
    match compare(x, y) {
        Ordering::Equal => {
            order(&only(a, names), &only(b, names)) != Ordering::Less
        }
        way => way == Ordering::Greater,
    }
}

/// `marksOf(row)`: every part's mark. A row written by something that knew
/// no marks has its whole age counted for each.
fn marks_of(row: &Object) -> IndexMap<&'static str, f64> {
    let none = Object::new();
    let marks = row.get("marks").and_then(Json::as_object);
    let at = match marks {
        Some(marks) => marks.get("at"),
        None => row.get("createdAt"),
    };
    let since = if row.get("updatedAt") == at {
        0.0
    } else {
        date_ms(&field(row, "updatedAt")).unwrap_or(0) as f64
    };
    let marks = marks.unwrap_or(&none);
    MARKED
        .iter()
        .map(|(name, _)| (*name, count(marks, name).max(since)))
        .collect()
}

fn marks_json(marks: &IndexMap<&'static str, f64>, at: &Json) -> Json {
    let mut out = Object::new();
    out.insert("at".into(), at.clone());
    for (name, mark) in marks {
        out.insert((*name).to_string(), js::num(*mark));
    }
    Json::Object(out)
}

fn subject_mark(one: &Object) -> f64 {
    let updated = date_ms(&field(one, "updatedAt")).unwrap_or(0) as f64;
    count(one, "mark").max(updated)
}

type Removed = IndexMap<String, f64>;

fn removed_of(row: &Object) -> Removed {
    row.get("removedSubjects")
        .and_then(Json::as_object)
        .map(|all| {
            all.iter()
                .map(|(key, at)| (key.clone(), js::number(at)))
                .collect()
        })
        .unwrap_or_default()
}

/// `recent(row, removed)`: the removals still worth remembering.
fn recent(row: &Object, removed: Removed) -> Object {
    let updated = date_ms(&field(row, "updatedAt")).unwrap_or(0) as f64;
    let active = count(row, "lastActivityAt") * 1000.0;
    let since = updated.max(active) - REMOVED_KEEP_MS;
    let mut kept: Vec<(String, f64)> =
        removed.into_iter().filter(|(_, at)| *at > since).collect();
    kept.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| order(&a.0, &b.0)));
    kept.truncate(REMOVED_KEPT);
    kept.into_iter()
        .map(|(key, at)| (key, js::num(at)))
        .collect()
}

/// `mark(record, names, now)`: these parts were set now, and later than
/// they ever were.
// A hot path of every write of a stream: no span.
pub(crate) fn mark(record: &mut Object, names: &[&str], now_ms: i64) {
    let mut marks = marks_of(record);
    let at = Json::from(iso(now_ms));
    set(record, "updatedAt", at.clone());
    for (name, mark) in &mut marks {
        if names.contains(name) {
            *mark = (*mark + 1.0).max(now_ms as f64);
        }
    }
    set(record, "marks", marks_json(&marks, &at));
}

/// `markSubject(record, key, entry, now)`: a subject was named or removed.
/// `entry` is given its mark; a removal keeps one of its own.
// A hot path of every write of a stream: no span.
pub(crate) fn mark_subject(
    record: &mut Object,
    key: &str,
    entry: Option<&mut Object>,
    now_ms: i64,
) {
    let mut removed = removed_of(record);
    let held = items(record, "subjects")
        .iter()
        .filter_map(Json::as_object)
        .find(|one| field(one, "key") == key)
        .map_or(0.0, |one| subject_mark(one) + 1.0);
    let gone = removed.shift_remove(key).unwrap_or(0.0) + 1.0;
    let at = gone.max(held).max(now_ms as f64);
    mark(record, &[], now_ms);
    match entry {
        Some(entry) => set(entry, "mark", js::num(at)),
        None => {
            removed.insert(key.to_string(), at);
        }
    }
    let kept = recent(record, removed);
    set(record, "removedSubjects", kept);
}

fn take(out: &mut Object, from: &Object, names: &[&str]) {
    for name in names {
        if let Some(one) = from.get(*name) {
            out.insert((*name).to_string(), one.clone());
        }
    }
}

fn merge_subjects(out: &mut Object, a: &Object, b: &Object) {
    let mut removed = Removed::new();
    let mut named: IndexMap<String, Object> = IndexMap::new();
    for row in [a, b] {
        for (key, at) in removed_of(row) {
            let held = removed.entry(key).or_insert(0.0);
            *held = held.max(at);
        }
        for one in items(row, "subjects").iter().filter_map(Json::as_object) {
            let key = field(one, "key");
            let newer = named.get(&key).is_none_or(|held| {
                let mut names: Vec<&str> =
                    one.keys().chain(held.keys()).map(String::as_str).collect();
                names.sort_by(|a, b| order(a, b));
                let mark = |row| js::num(subject_mark(row));
                first(one, held, Some(&mark(one)), Some(&mark(held)), &names)
            });
            if newer {
                named.insert(key, one.clone());
            }
        }
    }
    let mut subjects: Vec<Object> = named
        .into_values()
        .filter(|one| {
            let gone = removed.get(&field(one, "key")).copied();
            subject_mark(one) > gone.unwrap_or(0.0)
        })
        .collect();
    let place = |one: &Object| {
        let added = one.get("addedAt").map_or("undefined".into(), js::string);
        format!("{added}\u{0}{}", field(one, "key"))
    };
    subjects.sort_by(|x, y| order(&place(x), &place(y)));
    for one in &subjects {
        removed.shift_remove(&field(one, "key"));
    }
    set(
        out,
        "subjects",
        Json::Array(subjects.into_iter().map(Json::Object).collect()),
    );
    let kept = recent(out, removed);
    if !kept.is_empty() {
        set(out, "removedSubjects", kept);
    }
}

fn merge_tally(a: Option<&Json>, b: Option<&Json>) -> Json {
    let none = Object::new();
    let a = a.and_then(Json::as_object).unwrap_or(&none);
    let b = b.and_then(Json::as_object).unwrap_or(&none);
    let mut names: Vec<&String> = a.keys().chain(b.keys()).collect();
    names.sort_by(|x, y| order(x, y));
    names.dedup();
    names
        .into_iter()
        .map(|name| {
            let most = count(a, name).max(count(b, name));
            (name.clone(), js::num(most))
        })
        .collect::<Object>()
        .into()
}

/// `lines(a, b)`: both logs' lines, each once, as many as the longer had.
fn merge_lines(a: &[Json], b: &[Json]) -> Json {
    let mut seen: Vec<(String, &Json)> = a
        .iter()
        .chain(b)
        .map(|one| {
            let none = Object::new();
            let row = one.as_object().unwrap_or(&none);
            let at = row.get("at").map_or("undefined".into(), js::string);
            (format!("{at}\u{0}{}", canonical_of(row)), one)
        })
        .collect();
    seen.sort_by(|x, y| order(&x.0, &y.0));
    seen.dedup_by(|x, y| x.0 == y.0);
    let keep = a.len().max(b.len());
    let from = seen.len().saturating_sub(keep);
    json!(seen[from..].iter().map(|(_, one)| *one).collect::<Vec<_>>())
}

/// `merge(mine, theirs)`: the same row whichever of the two is asked.
#[tracing::instrument(level = "debug", skip_all)]
pub fn merge(mine: &Object, theirs: &Object) -> Object {
    let mut apart: Vec<&str> = [
        &LATEST[..],
        &TALLIES[..],
        &HEALTH[..],
        &LAST_PUSH[..],
        &APART[..],
    ]
    .concat();
    apart.extend(MARKED.iter().flat_map(|(_, names)| names.iter()));
    let mut made: Vec<&str> = mine
        .keys()
        .chain(theirs.keys())
        .map(String::as_str)
        .filter(|name| !apart.contains(name))
        .collect();
    made.sort_by(|a, b| order(a, b));
    made.dedup();
    let pick = |x: Option<&Json>, y: Option<&Json>, names: &[&str]| {
        if first(mine, theirs, x, y, names) {
            mine
        } else {
            theirs
        }
    };
    let by = |name: &str, names: &[&str]| {
        pick(mine.get(name), theirs.get(name), names)
    };
    let mut out = Object::new();
    take(&mut out, pick(None, None, &made), &made);
    let (x, y) = (marks_of(mine), marks_of(theirs));
    let mut marks = IndexMap::new();
    for (name, names) in MARKED {
        let (a, b) = (x[name], y[name]);
        let from = pick(Some(&js::num(a)), Some(&js::num(b)), names);
        take(&mut out, from, names);
        marks.insert(name, a.max(b));
    }
    let (a, b) = (field(mine, "updatedAt"), field(theirs, "updatedAt"));
    let at = Json::from(if order(&a, &b) == Ordering::Greater {
        a
    } else {
        b
    });
    set(&mut out, "updatedAt", at.clone());
    set(&mut out, "marks", marks_json(&marks, &at));
    take(&mut out, by("healthAtMs", &HEALTH), &HEALTH);
    take(&mut out, by("lastPushAt", &LAST_PUSH), &LAST_PUSH);
    for name in LATEST {
        if mine.contains_key(name) || theirs.contains_key(name) {
            let most = count(mine, name).max(count(theirs, name));
            set(&mut out, name, js::num(most));
        }
    }
    for name in TALLIES {
        let both = merge_tally(mine.get(name), theirs.get(name));
        set(&mut out, name, both);
    }
    let lines = merge_lines(items(mine, "log"), items(theirs, "log"));
    set(&mut out, "log", lines);
    merge_subjects(&mut out, mine, theirs);
    out
}
