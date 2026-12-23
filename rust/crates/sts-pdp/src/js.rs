// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What Node does to a loosely typed question without saying so:
//! `String(x)`, `x || ''`, `(list || []).map(String)` and truthiness.
//!
//! The enforcement points are written against questions that are plain
//! objects, and a request's lexical values, an audit row and a refusal's
//! sentence are all made from them with those four; the port has to make the
//! same text, or a decision differs for a reason nobody can see. Every
//! function here is called several times per decision: a hot path, so they
//! carry no span (the logging rule's exemption).

use serde_json::{Map, Value};
use sts_xacml::value::js_number_string;

/// A question, a fact or an answer's parts, as Node holds them.
pub type Object = Map<String, Value>;

/// The member of an object; `None` for JavaScript's `undefined`.
pub fn get<'a>(value: &'a Value, name: &str) -> Option<&'a Value> {
    value.as_object().and_then(|o| o.get(name))
}

/// `String(value)`, with `None` as `undefined`.
pub fn string(value: Option<&Value>) -> String {
    match value {
        None => "undefined".to_string(),
        Some(Value::Null) => "null".to_string(),
        Some(Value::Bool(b)) => b.to_string(),
        Some(Value::Number(n)) => match (n.as_i64(), n.as_u64()) {
            (Some(i), _) => i.to_string(),
            (None, Some(u)) => u.to_string(),
            _ => js_number_string(n.as_f64().unwrap_or(0.0)),
        },
        Some(Value::String(s)) => s.clone(),
        Some(Value::Array(items)) => items
            .iter()
            .map(|v| {
                if v.is_null() {
                    String::new()
                } else {
                    string(Some(v))
                }
            })
            .collect::<Vec<_>>()
            .join(","),
        Some(Value::Object(_)) => "[object Object]".to_string(),
    }
}

/// Whether JavaScript reads the value as true.
pub fn truthy(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => {
            n.as_f64().is_some_and(|f| f != 0.0 && !f.is_nan())
        }
        Some(Value::String(s)) => !s.is_empty(),
        Some(_) => true,
    }
}

/// `String(value || fallback)`.
pub fn text_or(value: Option<&Value>, fallback: &str) -> String {
    if truthy(value) {
        string(value)
    } else {
        fallback.to_string()
    }
}

/// `String(value || '')`.
pub fn text(value: Option<&Value>) -> String {
    text_or(value, "")
}

/// `String(value == null ? '' : value)`.
pub fn defined(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null) => String::new(),
        some => string(some),
    }
}

/// `value === true`.
pub fn is_true(value: Option<&Value>) -> bool {
    value == Some(&Value::Bool(true))
}

/// `value === false`.
pub fn is_false(value: Option<&Value>) -> bool {
    value == Some(&Value::Bool(false))
}

/// `(value || []).map(String)` for a value that is a list or nothing.
pub fn strings(value: Option<&Value>) -> Vec<String> {
    value
        .and_then(Value::as_array)
        .map(|list| list.iter().map(|v| string(Some(v))).collect())
        .unwrap_or_default()
}

/// `(value || []).map(String).filter(v => !!v)`.
pub fn named_strings(value: Option<&Value>) -> Vec<String> {
    strings(value)
        .into_iter()
        .filter(|one| !one.is_empty())
        .collect()
}

/// `Number(value)` for a JSON value: `None` for NaN.
pub fn number(value: Option<&Value>) -> Option<f64> {
    match value {
        None => None,
        Some(Value::Null) => Some(0.0),
        Some(Value::Bool(b)) => Some(f64::from(u8::from(*b))),
        Some(Value::Number(n)) => n.as_f64(),
        Some(Value::String(s)) => number_of_text(s),
        Some(Value::Array(items)) => match items.len() {
            0 => Some(0.0),
            1 => number(Some(&items[0])),
            _ => None,
        },
        Some(Value::Object(_)) => None,
    }
}

/// `Number(text)`: the decimal, exponent and `0x`/`0o`/`0b` forms, '' as 0.
pub fn number_of_text(text: &str) -> Option<f64> {
    let t = trim(text);
    if t.is_empty() {
        return Some(0.0);
    }
    for (prefixes, radix) in
        [(["0x", "0X"], 16), (["0o", "0O"], 8), (["0b", "0B"], 2)]
    {
        for prefix in prefixes {
            if let Some(digits) = t.strip_prefix(prefix) {
                return u64::from_str_radix(digits, radix)
                    .ok()
                    .filter(|_| !digits.starts_with('+'))
                    .map(|n| n as f64);
            }
        }
    }
    match t {
        "Infinity" | "+Infinity" => return Some(f64::INFINITY),
        "-Infinity" => return Some(f64::NEG_INFINITY),
        _ => {}
    }
    // Rust's parser also reads "inf", "nan" and "infinity".
    if !t.bytes().all(|b| {
        b.is_ascii_digit() || matches!(b, b'.' | b'+' | b'-' | b'e' | b'E')
    }) {
        return None;
    }
    t.parse::<f64>().ok()
}

/// A number that is finite and whole, as `isFinite(n) && Math.floor(n) === n`.
pub fn whole(value: Option<&Value>) -> Option<f64> {
    number(value).filter(|n| n.is_finite() && n.floor() == *n)
}

/// `typeof value === 'number' && Number.isInteger(value)`.
pub fn integer(value: Option<&Value>) -> Option<f64> {
    value
        .filter(|v| v.is_number())
        .and_then(Value::as_f64)
        .filter(|n| n.is_finite() && n.fract() == 0.0)
}

/// `typeof value === 'number' && isFinite(value)`.
pub fn finite(value: Option<&Value>) -> Option<f64> {
    value
        .filter(|v| v.is_number())
        .and_then(Value::as_f64)
        .filter(|n| n.is_finite())
}

/// A JavaScript number as JSON writes it: an integer without a point.
pub fn json_number(n: f64) -> Value {
    if n.fract() == 0.0 && n.abs() < 9_007_199_254_740_992.0 {
        Value::from(n as i64)
    } else {
        Value::from(n)
    }
}

/// Whether `String.prototype.trim()` removes the character. It is not
/// `char::is_whitespace`: U+FEFF is removed, U+0085 is not.
pub fn is_space(c: char) -> bool {
    matches!(
        c,
        '\u{9}'..='\u{d}' | ' ' | '\u{a0}' | '\u{1680}'
            | '\u{2000}'..='\u{200a}' | '\u{2028}' | '\u{2029}'
            | '\u{202f}' | '\u{205f}' | '\u{3000}' | '\u{feff}'
    )
}

/// `text.trim()`.
pub fn trim(text: &str) -> &str {
    text.trim_matches(is_space)
}

/// `text.split(/\s+/)` without the empty pieces.
pub fn words(text: &str) -> Vec<String> {
    text.split(is_space)
        .filter(|one| !one.is_empty())
        .map(str::to_string)
        .collect()
}

/// `text.length`, in UTF-16 code units.
pub fn length(text: &str) -> usize {
    text.encode_utf16().count()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use serde_json::json;

    #[test]
    fn text_is_made_as_javascript_makes_it() {
        assert_eq!(string(None), "undefined");
        assert_eq!(string(Some(&json!(null))), "null");
        assert_eq!(string(Some(&json!(1.0))), "1");
        assert_eq!(string(Some(&json!(0.5))), "0.5");
        assert_eq!(string(Some(&json!(["a", null, 2]))), "a,,2");
        assert_eq!(text(Some(&json!(0))), "");
        assert_eq!(text(Some(&json!(false))), "");
        assert_eq!(defined(Some(&json!(false))), "false");
    }

    #[test]
    fn numbers_are_read_as_number_reads_them() {
        assert_eq!(number(Some(&json!(" 12 "))), Some(12.0));
        assert_eq!(number(Some(&json!(""))), Some(0.0));
        assert_eq!(number(Some(&json!("0x10"))), Some(16.0));
        assert_eq!(number(Some(&json!("inf"))), None);
        assert_eq!(number(Some(&json!("nan"))), None);
        assert_eq!(number(Some(&json!("1e3"))), Some(1000.0));
        assert_eq!(number(Some(&json!({}))), None);
        assert_eq!(whole(Some(&json!("2.5"))), None);
        assert_eq!(integer(Some(&json!("2"))), None);
        assert_eq!(integer(Some(&json!(2.0))), Some(2.0));
    }
}
