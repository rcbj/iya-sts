// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The JavaScript the rows and the sentences lean on beside
//! `sts_credentials::js`: `JSON.stringify`, string order by UTF-16 unit,
//! `Date.parse` of an instant this service wrote, and reading a member of a
//! row. Every function here is a hot path, called per member, and carries
//! no span.

use std::cmp::Ordering;

use chrono::{DateTime, TimeZone, Utc};
use serde_json::Value as Json;
use sts_credentials::js::{self, Object};

/// `new Date(ms).toISOString()`.
pub(crate) fn iso(ms: i64) -> String {
    Utc.timestamp_millis_opt(ms)
        .single()
        .map(sts_core::time::iso)
        .unwrap_or_default()
}

/// `Date.parse(text)` of an ISO 8601 instant with an offset or a date
/// alone; `None` is NaN.
pub(crate) fn date_ms(text: &str) -> Option<i64> {
    if let Ok(at) = DateTime::parse_from_rfc3339(text) {
        return Some(at.timestamp_millis());
    }
    let day = chrono::NaiveDate::parse_from_str(text, "%Y-%m-%d").ok()?;
    Some(day.and_hms_opt(0, 0, 0)?.and_utc().timestamp_millis())
}

/// `a < b` for two strings.
pub(crate) fn order(a: &str, b: &str) -> Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

/// `JSON.stringify(value)`.
pub(crate) fn stringify(value: &Json) -> String {
    write(value, false)
}

fn write(value: &Json, sorted: bool) -> String {
    match value {
        Json::Number(n) => js::number_text(n.as_f64().unwrap_or(f64::NAN)),
        Json::Array(list) => {
            let parts: Vec<String> =
                list.iter().map(|one| write(one, sorted)).collect();
            format!("[{}]", parts.join(","))
        }
        Json::Object(map) => object(map, sorted),
        other => other.to_string(),
    }
}

fn object(map: &Object, sorted: bool) -> String {
    let mut members: Vec<(&String, &Json)> = map.iter().collect();
    if sorted {
        members.sort_by(|a, b| order(a.0, b.0));
    }
    let parts: Vec<String> = members
        .into_iter()
        .map(|(name, one)| {
            format!("{}:{}", Json::from(name.as_str()), write(one, sorted))
        })
        .collect();
    format!("{{{}}}", parts.join(","))
}

/// `JSON.stringify(value)` with every object's members in name order.
pub(crate) fn canonical(value: &Json) -> String {
    write(value, true)
}

/// `JSON.stringify(map)` with every object's members in name order.
pub(crate) fn canonical_of(map: &Object) -> String {
    object(map, true)
}

/// `JSON.stringify(text)`.
pub(crate) fn quoted(text: &str) -> String {
    Json::from(text).to_string()
}

/// `String(row[name] || '')`.
pub(crate) fn field(row: &Object, name: &str) -> String {
    js::string_or(row.get(name), "")
}

/// `typeof row[name] === 'string'`'s value, '' for anything else.
pub(crate) fn str_of<'a>(row: &'a Object, name: &str) -> &'a str {
    row.get(name).and_then(Json::as_str).unwrap_or("")
}

/// `Number(row[name]) || 0`.
pub(crate) fn count(row: &Object, name: &str) -> f64 {
    let n = js::number_opt(row.get(name));
    if n.is_nan() {
        0.0
    } else {
        n
    }
}

/// `row[name]` where it is a list, else an empty one.
pub(crate) fn items<'a>(row: &'a Object, name: &str) -> &'a [Json] {
    row.get(name)
        .and_then(Json::as_array)
        .map_or(&[], Vec::as_slice)
}

/// The list at `row[name]`, made where there is none.
pub(crate) fn items_mut<'a>(
    row: &'a mut Object,
    name: &str,
) -> Option<&'a mut Vec<Json>> {
    if !row.get(name).is_some_and(Json::is_array) {
        row.insert(name.to_string(), Json::Array(Vec::new()));
    }
    row.get_mut(name).and_then(Json::as_array_mut)
}

/// `list.unshift(one); list = list.slice(0, keep)`.
pub(crate) fn unshift(row: &mut Object, name: &str, one: Json, keep: usize) {
    if let Some(list) = items_mut(row, name) {
        list.insert(0, one);
        list.truncate(keep);
    }
}

/// `list.push(one); list = list.slice(-keep)`.
pub(crate) fn push(row: &mut Object, name: &str, one: Json, keep: usize) {
    if let Some(list) = items_mut(row, name) {
        list.push(one);
        if list.len() > keep {
            list.drain(..list.len() - keep);
        }
    }
}

/// `row[name] = value`.
pub(crate) fn set(row: &mut Object, name: &str, value: impl Into<Json>) {
    row.insert(name.to_string(), value.into());
}

/// `row.counts[uri] += 1; row.total += 1`.
pub(crate) fn bump(row: &mut Object, name: &str, key: &str) {
    if !row.get(name).is_some_and(Json::is_object) {
        set(row, name, Object::new());
    }
    if let Some(map) = row.get_mut(name).and_then(Json::as_object_mut) {
        let next = count(map, key) + 1.0;
        set(map, key, js::num(next));
    }
}

/// `row[name] += 1`.
pub(crate) fn add_one(row: &mut Object, name: &str) {
    let next = count(row, name) + 1.0;
    set(row, name, js::num(next));
}

/// A JSON object's members, or none.
pub(crate) fn as_object(value: Json) -> Object {
    match value {
        Json::Object(map) => map,
        _ => Object::new(),
    }
}
