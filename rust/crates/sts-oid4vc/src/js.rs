// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The JavaScript behaviours this crate's values and sentences depend on,
//! beside `sts_oauth::js`: `String(x)` where `undefined` is told from
//! `null`, `JSON.stringify` as V8 writes a number and orders a member,
//! `Number.isSafeInteger`, `[].concat(x)`, the whitespace `\s` means, and
//! `Date.parse` of an XML Schema dateTime.
//!
//! THESE ARE A HOT PATH, read for every member of every document, so they
//! carry no span.

use serde_json::{Map, Value as Json};

/// `Number.MAX_SAFE_INTEGER`.
pub const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

/// `String(x)` of a number (ECMAScript, Number::toString): the shortest
/// digits that read back as it, with an exponent from 1e21 and below 1e-6.
pub fn js_number(x: f64) -> String {
    if x.is_nan() {
        return "NaN".to_string();
    }
    if x.is_infinite() {
        return if x > 0.0 { "Infinity" } else { "-Infinity" }.to_string();
    }
    if x == 0.0 {
        return "0".to_string();
    }
    if (1e-6..1e21).contains(&x.abs()) {
        // Rust writes the same digits, and never an exponent.
        return x.to_string();
    }
    let written = format!("{:e}", x);
    match written.split_once('e') {
        Some((digits, power)) if !power.starts_with('-') => {
            format!("{}e+{}", digits, power)
        }
        _ => written,
    }
}

/// `JSON.stringify` of a string.
pub fn js_string(text: &str) -> String {
    Json::from(text).to_string()
}

fn number_text(n: &serde_json::Number) -> String {
    js_number(n.as_f64().unwrap_or(f64::NAN))
}

/// `String(value)`; `None` is `undefined`.
pub fn text(value: Option<&Json>) -> String {
    match value {
        None => "undefined".to_string(),
        Some(Json::Null) => "null".to_string(),
        Some(Json::Bool(b)) => b.to_string(),
        Some(Json::Number(n)) => number_text(n),
        Some(Json::String(s)) => s.clone(),
        Some(Json::Array(list)) => list
            .iter()
            .map(|one| match one {
                Json::Null => String::new(),
                other => text(Some(other)),
            })
            .collect::<Vec<_>>()
            .join(","),
        Some(Json::Object(_)) => "[object Object]".to_string(),
    }
}

/// `String(value || '')`.
pub fn or_empty(value: Option<&Json>) -> String {
    if sts_oauth::js::truthy(value) {
        text(value)
    } else {
        String::new()
    }
}

/// An array index as JavaScript orders object members: `'0'`, `'17'`, but
/// not `'017'`; those come first, ascending.
fn array_index(key: &str) -> Option<u32> {
    let n: u32 = key.parse().ok()?;
    (n != u32::MAX && n.to_string() == key).then_some(n)
}

/// An object's members in JavaScript's own order.
pub fn members(map: &Map<String, Json>) -> Vec<(&String, &Json)> {
    let mut indexed: Vec<(u32, (&String, &Json))> = map
        .iter()
        .filter_map(|(k, v)| array_index(k).map(|n| (n, (k, v))))
        .collect();
    indexed.sort_by_key(|(n, _)| *n);
    indexed
        .into_iter()
        .map(|(_, member)| member)
        .chain(map.iter().filter(|(k, _)| array_index(k).is_none()))
        .collect()
}

/// `JSON.stringify(value)`; `None` is `undefined`, which concatenates as
/// that word.
pub fn stringify(value: Option<&Json>) -> String {
    match value {
        None => "undefined".to_string(),
        Some(Json::Null) => "null".to_string(),
        Some(Json::Bool(b)) => b.to_string(),
        Some(Json::Number(n)) => number_text(n),
        Some(Json::String(s)) => js_string(s),
        Some(Json::Array(list)) => {
            let parts: Vec<String> =
                list.iter().map(|one| stringify(Some(one))).collect();
            format!("[{}]", parts.join(","))
        }
        Some(Json::Object(map)) => {
            let parts: Vec<String> = members(map)
                .into_iter()
                .map(|(k, v)| {
                    format!("{}:{}", js_string(k), stringify(Some(v)))
                })
                .collect();
            format!("{{{}}}", parts.join(","))
        }
    }
}

/// The JSON Canonicalization Scheme (RFC 8785): members by the UTF-16 code
/// units of their names, and numbers and strings as `JSON.stringify` writes
/// them.
pub fn jcs(value: &Json) -> String {
    match value {
        Json::Array(list) => {
            let parts: Vec<String> = list.iter().map(jcs).collect();
            format!("[{}]", parts.join(","))
        }
        Json::Object(map) => {
            let mut members: Vec<(Vec<u16>, &String, &Json)> = map
                .iter()
                .map(|(k, v)| (k.encode_utf16().collect(), k, v))
                .collect();
            members.sort_by(|a, b| a.0.cmp(&b.0));
            let parts: Vec<String> = members
                .into_iter()
                .map(|(_, k, v)| format!("{}:{}", js_string(k), jcs(v)))
                .collect();
            format!("{{{}}}", parts.join(","))
        }
        other => stringify(Some(other)),
    }
}

/// `Number.isInteger(value)`, and the value.
pub fn integer(value: Option<&Json>) -> Option<f64> {
    match value {
        Some(Json::Number(n)) => {
            n.as_f64().filter(|f| f.is_finite() && f.fract() == 0.0)
        }
        _ => None,
    }
}

/// `Number.isSafeInteger(value) && value >= 0`, and the value.
pub fn safe_index(value: Option<&Json>) -> Option<u64> {
    integer(value)
        .filter(|f| *f >= 0.0 && *f <= MAX_SAFE_INTEGER as f64)
        .map(|f| f as u64)
}

/// `Number(value)` of a JSON value a caller sent; NaN for what is none, and
/// for the names of infinities.
pub fn to_number(value: Option<&Json>) -> f64 {
    match value {
        Some(Json::Null) => 0.0,
        Some(Json::Bool(b)) => f64::from(u8::from(*b)),
        Some(Json::Number(n)) => n.as_f64().unwrap_or(f64::NAN),
        Some(Json::String(text)) => match text.trim_matches(is_space) {
            "" => 0.0,
            named if named.contains(['n', 'N']) => f64::NAN,
            digits => digits.parse().unwrap_or(f64::NAN),
        },
        _ => f64::NAN,
    }
}

/// `[].concat(value)`, with an absent value an empty list: what a caller
/// means by "one or more". `null` is a value.
pub fn many(value: Option<&Json>) -> Vec<&Json> {
    match value {
        None => Vec::new(),
        Some(Json::Array(list)) => list.iter().collect(),
        Some(one) => vec![one],
    }
}

/// What a regular expression's `\s` matches.
pub fn is_space(c: char) -> bool {
    matches!(
        c,
        '\u{9}'..='\u{d}'
            | ' '
            | '\u{a0}'
            | '\u{1680}'
            | '\u{2000}'..='\u{200a}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{202f}'
            | '\u{205f}'
            | '\u{3000}'
            | '\u{feff}'
    )
}

/// `/^[A-Za-z][A-Za-z0-9+.-]*:\S+$/`: a scheme, and something after it.
pub fn is_uri(text: &str) -> bool {
    let Some((scheme, rest)) = text.split_once(':') else {
        return false;
    };
    let mut letters = scheme.chars();
    letters.next().is_some_and(|c| c.is_ascii_alphabetic())
        && letters
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-'))
        && !rest.is_empty()
        && !rest.chars().any(is_space)
}

/// Which zone a dateTime must carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Zone {
    /// XML Schema `dateTimeStamp`.
    Required,
    /// XML Schema `dateTime`; without one it is read as UTC, the zone this
    /// service runs in.
    Optional,
}

fn digits(text: &str, from: usize, count: usize) -> Option<i64> {
    let part = text.get(from..from + count)?;
    part.bytes()
        .all(|b| b.is_ascii_digit())
        .then(|| part.parse().ok())
        .flatten()
}

/// Days from 1970-01-01 to a civil date (Howard Hinnant's algorithm); a day
/// past the month's end runs on into the next, as `Date` counts it.
pub(crate) fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let (y, m) = if m <= 2 { (y - 1, m + 9) } else { (y, m - 3) };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + (153 * m + 2) / 5 + d - 1;
    era * 146_097 + doe - 719_468
}

/// `Date.parse()` of an XML Schema dateTime in the data model's two
/// patterns, in milliseconds; `None` for one that is not of the pattern, or
/// that V8 reads as `NaN` — a year that is neither four digits nor a signed
/// six.
pub fn date_time(text: &str, zone: Zone) -> Option<i64> {
    let negative = text.starts_with('-');
    let body = text.strip_prefix('-').unwrap_or(text);
    let width = body.bytes().take_while(u8::is_ascii_digit).count();
    if width != if negative { 6 } else { 4 } {
        return None;
    }
    let year = digits(body, 0, width)?;
    if negative && year == 0 {
        return None;
    }
    let rest = body.get(width..)?;
    let bytes = rest.as_bytes();
    let marks = [(0, b'-'), (3, b'-'), (6, b'T'), (9, b':'), (12, b':')];
    if marks.iter().any(|(at, c)| bytes.get(*at) != Some(c)) {
        return None;
    }
    let within = |at: usize, low: i64, high: i64| {
        digits(rest, at, 2).filter(|n| (low..=high).contains(n))
    };
    let (month, day) = (within(1, 1, 12)?, within(4, 1, 31)?);
    let (hour, minute) = (within(7, 0, 23)?, within(10, 0, 59)?);
    let second = within(13, 0, 59)?;
    let mut tail = rest.get(15..)?;
    let mut milli = 0;
    if let Some(fraction) = tail.strip_prefix('.') {
        let n = fraction.bytes().take_while(u8::is_ascii_digit).count();
        if n == 0 {
            return None;
        }
        let three: String =
            fraction[..n].chars().chain("00".chars()).take(3).collect();
        milli = three.parse().ok()?;
        tail = fraction.get(n..)?;
    }
    let offset = match tail {
        "Z" => 0,
        "" if zone == Zone::Optional => 0,
        _ => {
            let sign = match tail.as_bytes().first()? {
                b'+' => 1,
                b'-' => -1,
                _ => return None,
            };
            let (h, m) = (digits(tail, 1, 2)?, digits(tail, 4, 2)?);
            if tail.len() != 6
                || tail.as_bytes()[3] != b':'
                || m > 59
                || h > 14
                || (h == 14 && m != 0)
            {
                return None;
            }
            sign * (h * 60 + m)
        }
    };
    let year = if negative { -year } else { year };
    let at = days_from_civil(year, month, day) * 86_400_000
        + ((hour * 60 + minute - offset) * 60 + second) * 1000
        + milli;
    // `Date`'s own range (ECMAScript, TimeClip).
    (at.abs() <= 8_640_000_000_000_000).then_some(at)
}

/// `new Date(ms).toISOString()`; empty for an instant no `Date` holds.
#[tracing::instrument(level = "trace")]
pub fn iso(ms: i64) -> String {
    chrono::DateTime::from_timestamp_millis(ms)
        .map(sts_core::time::iso)
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn dates_read_as_v8_reads_them() {
        let z = |t| date_time(t, Zone::Required);
        assert_eq!(z("2024-02-30T00:00:00Z"), Some(1_709_251_200_000));
        assert_eq!(z("2024-01-01T00:00:00.1Z"), Some(1_704_067_200_100));
        assert_eq!(z("2024-01-01T00:00:00.9999Z"), Some(1_704_067_200_999));
        assert_eq!(z("2024-01-01T23:59:59-13:59"), Some(1_704_203_939_000));
        assert_eq!(z("-012024-01-01T00:00:00Z"), Some(-441_608_025_600_000));
        assert_eq!(z("12024-01-01T00:00:00Z"), None);
        assert_eq!(z("-2024-01-01T00:00:00Z"), None);
        assert_eq!(z("-000000-01-01T00:00:00Z"), None);
        assert_eq!(z("2024-01-01T00:00:00"), None);
        assert_eq!(z("2024-01-01T00:00:00+14:01"), None);
        assert_eq!(z("2024-01-01T00:00:00.Z"), None);
        assert_eq!(z("2024-01-01T00:00:00Z\n"), None);
        assert_eq!(z("2024-01-01T00:00:0é"), None);
        assert_eq!(
            date_time("2024-01-01T00:00:00", Zone::Optional),
            Some(1_704_067_200_000)
        );
    }

    #[test]
    fn numbers_and_members_are_written_as_javascript_writes_them() {
        assert_eq!(
            stringify(Some(&json!({"b": 1.0, "2": 1e21, "1": [null]}))),
            r#"{"1":[null],"2":1e+21,"b":1}"#
        );
        for (x, node) in [
            (-1.5e300, "-1.5e+300"),
            (1e21, "1e+21"),
            (123456789012345680000.0, "123456789012345680000"),
            (1e-6, "0.000001"),
            (1.5e-7, "1.5e-7"),
            (-0.0, "0"),
            (5e-324, "5e-324"),
        ] {
            assert_eq!(js_number(x), node);
        }
        assert_eq!(stringify(None), "undefined");
        assert_eq!(text(Some(&json!([1, null, "a"]))), "1,,a");
    }
}
