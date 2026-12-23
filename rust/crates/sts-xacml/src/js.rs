// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE FEW THINGS JAVASCRIPT DOES TO TEXT AND OBJECTS THAT A PORTED CHECK
//! DEPENDS ON: the white space `trim()` takes, a length in UTF-16 units, and
//! the order `Object.keys()` answers. A request with two problems must be
//! refused for the same one by both implementations, and a length limit must
//! fall on the same character.
//!
//! Every function here runs once a member, so none carries a span (the
//! logging rule's exemption for a hot path).

use serde_json::{Map, Value};

/// JavaScript's `String.prototype.trim()`: Unicode white space and the
/// byte-order mark, which Rust's `trim()` leaves.
pub fn js_trim(text: &str) -> &str {
    text.trim_matches(js_space)
}

/// JavaScript's `/\s/`: white space or the byte-order mark. NEXT LINE
/// (U+0085) is white space to Rust and not to JavaScript.
pub fn js_space(c: char) -> bool {
    (c.is_whitespace() && c != '\u{85}') || c == '\u{feff}'
}

/// A string's JavaScript `length`, in UTF-16 code units.
pub fn js_length(text: &str) -> usize {
    text.encode_utf16().count()
}

/// JavaScript's `slice(0, n)`, in UTF-16 code units, never cutting a
/// character in two (where JavaScript would leave half a surrogate pair).
pub fn js_slice(text: &str, n: usize) -> String {
    let mut units = 0;
    let mut out = String::new();
    for c in text.chars() {
        units += c.len_utf16();
        if units > n {
            break;
        }
        out.push(c);
    }
    out
}

/// `Object.keys()` order: the canonical array-index names first, ascending,
/// then every other member in insertion order.
pub fn js_keys(object: &Map<String, Value>) -> Vec<&String> {
    let index = |key: &str| -> Option<u64> {
        if key.is_empty()
            || (key.len() > 1 && key.starts_with('0'))
            || !key.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        key.parse::<u64>().ok().filter(|n| *n < 4_294_967_295)
    };
    let mut numbered: Vec<(u64, &String)> = object
        .keys()
        .filter_map(|key| index(key).map(|n| (n, key)))
        .collect();
    numbered.sort_by_key(|(n, _)| *n);
    let mut out: Vec<&String> = numbered.into_iter().map(|(_, k)| k).collect();
    out.extend(object.keys().filter(|key| index(key).is_none()));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn keys_are_read_in_javascript_order() {
        let value = json!({ "b": 1, "10": 1, "a": 1, "2": 1, "01": 1 });
        let keys: Vec<&str> = js_keys(value.as_object().unwrap())
            .into_iter()
            .map(String::as_str)
            .collect();
        assert_eq!(keys, ["2", "10", "b", "a", "01"]);
    }

    #[test]
    fn text_is_measured_and_cut_in_utf16_units() {
        assert_eq!(js_length("a\u{1f600}"), 3);
        assert_eq!(js_slice("a\u{1f600}b", 2), "a");
        assert_eq!(js_slice("a\u{1f600}b", 3), "a\u{1f600}");
        assert_eq!(js_trim("\u{feff} x\u{a0}"), "x");
        assert_eq!(js_trim("\u{85}x"), "\u{85}x");
    }
}
