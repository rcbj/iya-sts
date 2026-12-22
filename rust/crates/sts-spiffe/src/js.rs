// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! JAVASCRIPT'S STRING RULES, where Node's answers depend on them: what it
//! trims, what it counts (UTF-16 units) and how `String(value)` reads.

use std::cmp::Ordering;

use serde_json::Value as Json;

/// The white space of `String.prototype.trim()` and `\s`: ECMAScript's
/// WhiteSpace and LineTerminator, which has U+FEFF and not U+0085.
// A hot path, once per character: no span.
pub(crate) fn is_space(c: char) -> bool {
    c == '\u{feff}' || (c != '\u{85}' && c.is_whitespace())
}

/// `text.trim()`.
// A hot path, every reader's one-line helper: no span.
pub(crate) fn trim(text: &str) -> &str {
    text.trim_matches(is_space)
}

/// `text.slice(from, to)` over UTF-16 units, a cut surrogate replaced.
// A hot path, every reader's one-line helper: no span.
pub(crate) fn slice(text: &str, from: usize, to: usize) -> String {
    let units: Vec<u16> = text.encode_utf16().collect();
    let to = to.min(units.len());
    String::from_utf16_lossy(&units[from.min(to)..to])
}

/// `String(number)`: the shortest digits, with an exponent where
/// JavaScript writes one.
// A hot path, every reader's one-line helper: no span.
pub(crate) fn number_text(n: f64) -> String {
    if n == 0.0 {
        return "0".to_string();
    }
    let size = n.abs();
    if (1e-6..1e21).contains(&size) {
        return n.to_string();
    }
    let short = format!("{n:e}");
    if size < 1.0 {
        short
    } else {
        short.replace('e', "e+")
    }
}

/// `String(value)`.
// A hot path, every reader's one-line helper: no span.
pub(crate) fn string(value: Option<&Json>) -> String {
    match value {
        None => "undefined".to_string(),
        Some(Json::Null) => "null".to_string(),
        Some(Json::Bool(b)) => b.to_string(),
        Some(Json::Number(n)) => {
            n.as_f64().map(number_text).unwrap_or_default()
        }
        Some(Json::String(s)) => s.clone(),
        // Array.prototype.toString(): null reads as nothing inside a list.
        Some(Json::Array(list)) => list
            .iter()
            .map(|one| match one {
                Json::Null => String::new(),
                other => string(Some(other)),
            })
            .collect::<Vec<_>>()
            .join(","),
        Some(Json::Object(_)) => "[object Object]".to_string(),
    }
}

/// `a.localeCompare(b)` for text in the characters of a SPIFFE ID and of an
/// entry's id: ICU's root collation, which orders punctuation before digits
/// before letters, and lets case decide only when nothing else does, lower
/// first. Anything beyond ASCII comes after the letters.
// A hot path, every comparison of a sort: no span.
pub(crate) fn locale_compare(a: &str, b: &str) -> Ordering {
    const PUNCTUATION: &str = "_-,;:!?.'\"()[]{}@*/\\&#%`^+<=>|~$";
    let primary = |c: char| {
        let folded = u32::from(c.to_lowercase().next().unwrap_or(c));
        match PUNCTUATION.find(c) {
            Some(at) => (1, at as u32),
            None if c.is_whitespace() => (0, folded),
            None if c.is_ascii_digit() => (2, folded),
            None if c.is_ascii_alphabetic() => (3, folded),
            None => (4, folded),
        }
    };
    let upper = |text: &str| text.chars().map(char::is_uppercase).collect();
    a.chars()
        .map(primary)
        .cmp(b.chars().map(primary))
        .then_with(|| {
            let (a, b): (Vec<bool>, Vec<bool>) = (upper(a), upper(b));
            a.cmp(&b)
        })
}

/// `String(value || '')`: nothing for an absent, null, false, zero or empty
/// value.
// A hot path, every reader's one-line helper: no span.
pub(crate) fn text_or_empty(value: &Json) -> String {
    if truthy(value) {
        string(Some(value))
    } else {
        String::new()
    }
}

/// `Number(value)`, `None` for an absent one.
// A hot path, every reader's one-line helper: no span.
pub(crate) fn number(value: Option<&Json>) -> f64 {
    match value {
        Some(Json::Number(n)) => n.as_f64().unwrap_or(f64::NAN),
        Some(Json::Null) => 0.0,
        Some(Json::Bool(b)) => f64::from(u8::from(*b)),
        None | Some(Json::Object(_)) => f64::NAN,
        other => {
            let text = string(other);
            match trim(&text) {
                "" => 0.0,
                some => some.parse().unwrap_or(f64::NAN),
            }
        }
    }
}

/// `list.sort()`: by UTF-16 units.
// A hot path, every reader's one-line helper: no span.
pub(crate) fn sort(list: &mut [String]) {
    list.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
}

/// `encodeURIComponent(text)`.
// A hot path, every reader's one-line helper: no span.
pub(crate) fn encode_uri_component(text: &str) -> String {
    let mut out = String::new();
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.!~*'()".contains(&b) {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Whether JavaScript takes the value for true.
// A hot path, every reader's one-line helper: no span.
pub(crate) fn truthy(value: &Json) -> bool {
    match value {
        Json::Null => false,
        Json::Bool(b) => *b,
        Json::Number(n) => n.as_f64().is_some_and(|x| x != 0.0),
        Json::String(s) => !s.is_empty(),
        _ => true,
    }
}

/// `Number.isInteger(value)`.
// A hot path, every reader's one-line helper: no span.
pub(crate) fn is_integer(value: &Json) -> bool {
    value.is_number() && value.as_f64().is_some_and(|x| x.fract() == 0.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_read_as_javascripts() {
        for (n, text) in [
            (0.0, "0"),
            (-0.0, "0"),
            (12.0, "12"),
            (-0.5, "-0.5"),
            (1e20, "100000000000000000000"),
            (1e21, "1e+21"),
            (1.5e300, "1.5e+300"),
            (1e-6, "0.000001"),
            (1.2e-7, "1.2e-7"),
        ] {
            assert_eq!(number_text(n), text);
        }
    }
}
