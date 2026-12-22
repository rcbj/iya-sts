// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The JavaScript readings of a JSON value the GNAP rules rest on, so that a
//! sentence, a canonical form and a comparison are Node's.
//!
//! Each is a hot path — called for every value and comparison — and carries
//! no span.

use std::cmp::Ordering;

use serde_json::Value as Json;

/// `!!value`.
pub fn truthy(value: &Json) -> bool {
    match value {
        Json::Null => false,
        Json::Bool(b) => *b,
        Json::Number(n) => n.as_f64().is_some_and(|x| x != 0.0),
        Json::String(s) => !s.is_empty(),
        _ => true,
    }
}

/// `String(number)`: ECMA-262's Number::toString, base 10.
pub fn number(value: f64) -> String {
    if value == 0.0 {
        return "0".to_string();
    }
    if !value.is_finite() {
        return if value.is_nan() {
            "NaN"
        } else if value > 0.0 {
            "Infinity"
        } else {
            "-Infinity"
        }
        .to_string();
    }
    let sign = if value < 0.0 { "-" } else { "" };
    // Rust's shortest round-trip digits, as `d.ddde±x`.
    let text = format!("{:e}", value.abs());
    let (mantissa, exponent) = text.split_once('e').unwrap_or((&text, "0"));
    let digits: String = mantissa.chars().filter(|c| *c != '.').collect();
    let k = digits.len() as i32;
    let n = exponent.parse::<i32>().unwrap_or(0) + 1;
    let zeros = |count: i32| "0".repeat(count.max(0) as usize);
    let body = if k <= n && n <= 21 {
        format!("{digits}{}", zeros(n - k))
    } else if 0 < n && n <= 21 {
        let (whole, rest) = digits.split_at(n as usize);
        format!("{whole}.{rest}")
    } else if -6 < n && n <= 0 {
        format!("0.{}{digits}", zeros(-n))
    } else {
        let e = n - 1;
        let sign = if e < 0 { '-' } else { '+' };
        let (first, rest) = digits.split_at(1);
        let point = if rest.is_empty() { "" } else { "." };
        format!("{first}{point}{rest}e{sign}{}", e.abs())
    };
    format!("{sign}{body}")
}

/// `String(value)`.
pub fn string(value: &Json) -> String {
    match value {
        Json::Null => "null".to_string(),
        Json::Bool(b) => b.to_string(),
        Json::Number(n) => number(n.as_f64().unwrap_or(f64::NAN)),
        Json::String(s) => s.clone(),
        Json::Array(list) => list
            .iter()
            .map(|one| match one {
                Json::Null => String::new(),
                other => string(other),
            })
            .collect::<Vec<_>>()
            .join(","),
        Json::Object(_) => "[object Object]".to_string(),
    }
}

/// `String(value)` of a member that may be absent.
pub fn string_of(value: Option<&Json>) -> String {
    value.map_or_else(|| "undefined".to_string(), string)
}

/// `String(value || '')`.
pub fn or_empty(value: Option<&Json>) -> String {
    match value {
        Some(v) if truthy(v) => string(v),
        _ => String::new(),
    }
}

/// `Number(value) || 0` of a stored number.
pub fn number_or_zero(value: Option<&Json>) -> f64 {
    let n = match value {
        Some(Json::Number(n)) => n.as_f64().unwrap_or(0.0),
        Some(Json::Bool(b)) => f64::from(u8::from(*b)),
        Some(Json::String(s)) => s.trim().parse::<f64>().unwrap_or(0.0),
        _ => 0.0,
    };
    if n.is_nan() {
        0.0
    } else {
        n
    }
}

/// A number as JSON: a whole one as an integer.
pub fn num(value: f64) -> Json {
    if value.fract() == 0.0 && value.abs() <= 9_007_199_254_740_991.0 {
        Json::from(value as i64)
    } else {
        Json::from(value)
    }
}

/// The order JavaScript sorts strings in: UTF-16 code units.
pub fn compare(a: &str, b: &str) -> Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

/// `Object.keys()`: the array-index names first, ascending, then the rest
/// as they were written.
pub fn keys(value: &serde_json::Map<String, Json>) -> Vec<&str> {
    let index = |k: &str| {
        k.parse::<u32>()
            .ok()
            .filter(|n| *n != u32::MAX && n.to_string() == k)
    };
    let mut first: Vec<(u32, &str)> = value
        .keys()
        .filter_map(|k| index(k).map(|n| (n, k.as_str())))
        .collect();
    first.sort();
    first
        .into_iter()
        .map(|(_, k)| k)
        .chain(
            value
                .keys()
                .map(String::as_str)
                .filter(|k| index(k).is_none()),
        )
        .collect()
}

/// `JSON.stringify(value)`.
pub fn stringify(value: &Json) -> String {
    match value {
        Json::Number(n) => number(n.as_f64().unwrap_or(0.0)),
        Json::Array(list) => format!(
            "[{}]",
            list.iter().map(stringify).collect::<Vec<_>>().join(",")
        ),
        Json::Object(map) => format!(
            "{{{}}}",
            keys(map)
                .into_iter()
                .map(|k| format!("{}:{}", quoted(k), stringify(&map[k])))
                .collect::<Vec<_>>()
                .join(",")
        ),
        other => other.to_string(),
    }
}

/// A string as JSON writes it.
pub fn quoted(text: &str) -> String {
    Json::from(text).to_string()
}

/// JSON with every object's members sorted: `canonicalJson()`.
pub fn canonical(value: &Json) -> String {
    match value {
        Json::Array(list) => format!(
            "[{}]",
            list.iter().map(canonical).collect::<Vec<_>>().join(",")
        ),
        Json::Object(map) => {
            let mut names: Vec<&str> = map.keys().map(String::as_str).collect();
            names.sort_by(|a, b| compare(a, b));
            format!(
                "{{{}}}",
                names
                    .into_iter()
                    .map(|k| format!("{}:{}", quoted(k), canonical(&map[k])))
                    .collect::<Vec<_>>()
                    .join(",")
            )
        }
        other => stringify(other),
    }
}

/// Whether two values are the same JSON: a number is its value, and a
/// member's place does not count.
pub fn same(a: &Json, b: &Json) -> bool {
    canonical(a) == canonical(b)
}

/// The strings of a list, when it is one of strings alone.
pub fn string_list(value: &Json) -> Option<Vec<&str>> {
    value.as_array()?.iter().map(Json::as_str).collect()
}

/// `text.slice(0, n)` in UTF-16 units, never half a character.
pub fn slice(text: &str, n: usize) -> &str {
    let mut units = 0;
    for (at, c) in text.char_indices() {
        units += c.len_utf16();
        if units > n {
            return &text[..at];
        }
    }
    text
}

/// `text.length`.
pub fn len(text: &str) -> usize {
    text.encode_utf16().count()
}

/// Whether text carries a C0 control character or DEL.
pub fn has_control(text: &str) -> bool {
    text.chars().any(|c| c < ' ' || c == '\u{7f}')
}
