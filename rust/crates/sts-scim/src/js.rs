// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What JavaScript does to a value, where a SCIM answer shows it:
//! `String()`, truthiness, `Number()`, `new Date()` and `localeCompare()`.
//!
//! Every function here is asked once per value of every resource in a list:
//! a hot path, so none carries a span.
//!
//! `undefined` is an absent member (`None`), and `null` is JSON's.

use std::cmp::Ordering;

use serde_json::{Number, Value};
use unicode_normalization::char::is_combining_mark;
use unicode_normalization::UnicodeNormalization;

/// `String(value)`.
// A hot path: once per value of every resource, no span.
pub fn string(value: &Value) -> String {
    match value {
        Value::Null => "null".to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => number_text(n),
        Value::String(s) => s.clone(),
        Value::Array(items) => items
            .iter()
            .map(|one| match one {
                Value::Null => String::new(),
                other => string(other),
            })
            .collect::<Vec<_>>()
            .join(","),
        Value::Object(_) => "[object Object]".to_string(),
    }
}

/// `String(value || '')`.
// A hot path, as `string()`.
pub fn or_empty(value: Option<&Value>) -> String {
    match value {
        Some(v) if truthy(v) => string(v),
        _ => String::new(),
    }
}

/// `!!value`.
// A hot path, as `string()`.
pub fn truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|f| f != 0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(_) | Value::Object(_) => true,
    }
}

/// `typeof value`, for the sentences that name a type.
// A hot path, as `string()`.
pub fn type_of(value: &Value) -> &'static str {
    match value {
        Value::Null | Value::Array(_) | Value::Object(_) => "object",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
    }
}

/// `String(number)`.
// A hot path, as `string()`.
pub fn number_text(n: &Number) -> String {
    if let Some(i) = n.as_i64() {
        // Past 2^53 a JavaScript number has already lost the last digits.
        if i.unsigned_abs() <= 1 << 53 {
            return i.to_string();
        }
    }
    float_text(n.as_f64().unwrap_or(f64::NAN))
}

/// `String(f)` for a double.
// A hot path, as `string()`.
pub fn float_text(f: f64) -> String {
    if f.is_nan() {
        return "NaN".to_string();
    }
    if f.is_infinite() {
        return if f > 0.0 { "Infinity" } else { "-Infinity" }.to_string();
    }
    if f == 0.0 {
        return "0".to_string();
    }
    let size = f.abs();
    if (1e-6..1e21).contains(&size) {
        return format!("{f}");
    }
    let text = format!("{f:e}");
    match text.split_once('e') {
        Some((digits, power)) if !power.starts_with('-') => {
            format!("{digits}e+{power}")
        }
        _ => text,
    }
}

/// A double as the JSON number a JavaScript program would write for it.
// A hot path, as `string()`.
pub fn number(f: f64) -> Value {
    if f.fract() == 0.0 && f.abs() <= 9_007_199_254_740_992.0 {
        return Value::from(f as i64);
    }
    // Written out in full, as JavaScript writes one below 1e21; past what
    // an integer holds here it is written with an exponent, and is the same
    // number.
    if f.fract() == 0.0 && (0.0..1.8e19).contains(&f) {
        return Value::from(f as u64);
    }
    Number::from_f64(f).map_or(Value::Null, Value::Number)
}

/// JavaScript's white space.
// A hot path, as `string()`.
pub fn is_space(c: char) -> bool {
    c == '\u{feff}' || (c.is_whitespace() && c != '\u{85}')
}

/// `text.trim()`.
// A hot path, as `string()`.
pub fn trim(text: &str) -> &str {
    text.trim_matches(is_space)
}

/// The length of a string as JavaScript counts it, in UTF-16 units.
// A hot path, as `string()`.
pub fn length(text: &str) -> usize {
    text.chars().map(char::len_utf16).sum()
}

/// `Number(text)` for a string: `NaN` where it is not one.
// A hot path, as `string()`.
pub fn to_number(text: &str) -> f64 {
    let t = trim(text);
    if t.is_empty() {
        return 0.0;
    }
    for (prefix, radix) in [
        ("0x", 16),
        ("0X", 16),
        ("0o", 8),
        ("0O", 8),
        ("0b", 2),
        ("0B", 2),
    ] {
        if let Some(rest) = t.strip_prefix(prefix) {
            return u64::from_str_radix(rest, radix)
                .ok()
                .filter(|_| !rest.starts_with('+'))
                .map_or(f64::NAN, |n| n as f64);
        }
    }
    match t {
        "Infinity" | "+Infinity" => return f64::INFINITY,
        "-Infinity" => return f64::NEG_INFINITY,
        _ => {}
    }
    // Rust's parser also reads "inf" and "nan", which are not numbers here.
    let decimal = t
        .bytes()
        .all(|b| b.is_ascii_digit() || b"+-.eE".contains(&b));
    if !decimal {
        return f64::NAN;
    }
    t.parse::<f64>().unwrap_or(f64::NAN)
}

/// `encodeURIComponent(text)`.
// A hot path, as `string()`.
pub fn encode_uri_component(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.!~*'()".contains(&b) {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Dates.
// ---------------------------------------------------------------------------

fn digits(text: &str) -> Option<i64> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

/// Days from 1970-01-01 to a civil date, a day past the month's end running
/// into the next month, as `MakeDay` does.
fn days(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * ((month + 9) % 12) + 2) / 5;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468 + day - 1
}

fn civil(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, doy - (153 * mp + 2) / 5 + 1)
}

/// `new Date(text).getTime()` for the ISO 8601 forms, the ones this service
/// writes and RFC 7643 section 2.3.5 allows. A date with no offset is read
/// as UTC, which is the zone the service runs in.
///
/// V8 also reads a family of informal dates ("Dec 1 2026"). None is a SCIM
/// dateTime, and they are not dates here.
// A hot path, as `string()`.
pub fn date_ms(text: &str) -> Option<i64> {
    let (sign, body, year_len) = match text.as_bytes().first()? {
        b'+' => (1, &text[1..], 6),
        b'-' => (-1, &text[1..], 6),
        _ => (1, text, 4),
    };
    let (date, time) = match body.split_once(['T', 't']) {
        Some((d, t)) => (d, Some(t)),
        None => (body, None),
    };
    let mut parts = date.split('-');
    let year = parts.next()?;
    if year.len() != year_len {
        return None;
    }
    let year = sign * digits(year)?;
    let mut two = |max: i64| -> Option<Option<i64>> {
        match parts.next() {
            None => Some(None),
            Some(p) if p.len() == 2 => {
                let n = digits(p)?;
                (1..=max).contains(&n).then_some(Some(n))
            }
            Some(_) => None,
        }
    };
    let month = two(12)?.unwrap_or(1);
    let day = two(31)?.unwrap_or(1);
    if parts.next().is_some() {
        return None;
    }
    let mut ms = days(year, month, day) * 86_400_000;
    if let Some(time) = time {
        ms += time_ms(time)?;
    }
    (ms.abs() <= 8_640_000_000_000_000).then_some(ms)
}

fn clock(text: &str) -> Option<(i64, i64)> {
    let (h, m) = text.split_once(':')?;
    if h.len() != 2 || m.len() != 2 {
        return None;
    }
    Some((digits(h)?, digits(m)?))
}

fn time_ms(text: &str) -> Option<i64> {
    let zone = text.find(['Z', 'z', '+', '-']);
    let (clock_text, zone) = match zone {
        Some(at) => (&text[..at], &text[at..]),
        None => (text, ""),
    };
    let offset = match zone {
        "" | "Z" | "z" => 0,
        z => {
            let (h, m) = clock(&z[1..])?;
            if h > 23 || m > 59 {
                return None;
            }
            let minutes = h * 60 + m;
            if z.starts_with('-') {
                -minutes
            } else {
                minutes
            }
        }
    };
    let (hm, rest) = clock_text.split_at_checked(5)?;
    let (h, m) = clock(hm)?;
    let (mut s, mut milli) = (0, 0);
    if !rest.is_empty() {
        let rest = rest.strip_prefix(':')?;
        let (whole, part) = rest.split_once('.').unwrap_or((rest, "0"));
        if whole.len() != 2 {
            return None;
        }
        s = digits(whole)?;
        digits(part.get(..part.len().min(18))?)?;
        if !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let three: String = part.chars().chain("000".chars()).take(3).collect();
        milli = digits(&three)?;
    }
    let midnight = h == 24 && m == 0 && s == 0 && milli == 0;
    if (h > 23 && !midnight) || m > 59 || s > 59 {
        return None;
    }
    Some(((h * 60 + m - offset) * 60 + s) * 1000 + milli)
}

/// `new Date(ms).toISOString()`.
// A hot path, as `string()`.
pub fn iso(ms: i64) -> String {
    let day = ms.div_euclid(86_400_000);
    let rest = ms.rem_euclid(86_400_000);
    let (year, month, date) = civil(day);
    let year = if (0..=9999).contains(&year) {
        format!("{year:04}")
    } else {
        format!("{}{:06}", if year < 0 { '-' } else { '+' }, year.abs())
    };
    format!(
        "{year}-{month:02}-{date:02}T{:02}:{:02}:{:02}.{:03}Z",
        rest / 3_600_000,
        rest / 60_000 % 60,
        rest / 1000 % 60,
        rest % 1000
    )
}

/// The library's ISO 8601 pattern: a date, or a date and a time to the
/// second with an optional fraction and offset.
// A hot path, as `string()`.
pub fn is_iso_date(text: &str) -> bool {
    let t = text.strip_prefix('-').unwrap_or(text);
    let (date, time) = match t.split_once('T') {
        Some((d, t)) => (d, Some(t)),
        None => (t, None),
    };
    let parts: Vec<&str> = date.split('-').collect();
    let [year, month, day] = parts[..] else {
        return false;
    };
    let ranged = |p: &str, low: i64, high: i64| {
        p.len() == 2 && digits(p).is_some_and(|n| (low..=high).contains(&n))
    };
    let year_ok = year.len() >= 4
        && year.bytes().all(|b| b.is_ascii_digit())
        && (year.len() == 4 || !year.starts_with('0'));
    if !year_ok || !ranged(month, 1, 12) || !ranged(day, 1, 31) {
        return false;
    }
    let Some(time) = time else { return true };
    let (clock_text, zone) = match time.find(['Z', '+', '-']) {
        Some(at) => (&time[..at], &time[at..]),
        None => (time, ""),
    };
    let zone_ok = matches!(zone, "" | "Z")
        || zone[1..]
            .split_once(':')
            .is_some_and(|(h, m)| ranged(h, 0, 23) && ranged(m, 0, 59));
    let (whole, part) = match clock_text.split_once('.') {
        Some((w, p)) => (w, Some(p)),
        None => (clock_text, None),
    };
    let part_ok = part
        .is_none_or(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
    let units: Vec<&str> = whole.split(':').collect();
    let [h, m, s] = units[..] else { return false };
    zone_ok
        && part_ok
        && ranged(h, 0, 23)
        && ranged(m, 0, 59)
        && ranged(s, 0, 59)
}

// ---------------------------------------------------------------------------
// localeCompare(), as ICU's root collation orders names: the letters without
// accent or case, then the accents, then the case, lower before upper.
// Letters outside Latin follow it by code point, which is where ICU puts
// most scripts.
// ---------------------------------------------------------------------------

const PUNCTUATION: &str = "\t\n\u{b}\u{c}\r _-,;:!?.'\"()[]{}@*/\\&#%`^+<=>|~$";

fn primary(c: char) -> (u32, u32) {
    if let Some(at) = PUNCTUATION.find(c) {
        return (0, at as u32);
    }
    if c.is_ascii_digit() {
        return (1, u32::from(c));
    }
    let folded = c.to_lowercase().next().unwrap_or(c);
    if folded.is_ascii_alphabetic() {
        return (2, u32::from(folded));
    }
    (3, u32::from(folded))
}

/// `a.localeCompare(b)`.
// A hot path: once per comparison of a sort.
pub fn locale_compare(a: &str, b: &str) -> Ordering {
    let decompose = |text: &str| -> (Vec<char>, Vec<Vec<char>>) {
        let mut bases = Vec::new();
        let mut marks: Vec<Vec<char>> = Vec::new();
        for c in text.nfd() {
            match marks.last_mut() {
                Some(last) if is_combining_mark(c) => last.push(c),
                _ => {
                    bases.push(c);
                    marks.push(Vec::new());
                }
            }
        }
        (bases, marks)
    };
    let (ba, ma) = decompose(a);
    let (bb, mb) = decompose(b);
    ba.iter()
        .map(|c| primary(*c))
        .cmp(bb.iter().map(|c| primary(*c)))
        .then_with(|| ma.cmp(&mb))
        .then_with(|| {
            ba.iter()
                .map(|c| c.is_uppercase())
                .cmp(bb.iter().map(|c| c.is_uppercase()))
        })
}

/// Node's `Buffer.from(text, 'base64')`: either alphabet, padding and
/// unused bits ignored, anything else skipped.
#[tracing::instrument(level = "debug", skip_all)]
pub fn base64(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len() / 4 * 3 + 2);
    let (mut held, mut bits) = (0u32, 0);
    for c in text.bytes().take_while(|c| *c != b'=') {
        let six = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => continue,
        };
        held = (held << 6 | u32::from(six)) & 0xffff;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((held >> bits & 0xff) as u8);
        }
    }
    out
}
