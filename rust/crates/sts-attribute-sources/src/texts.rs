// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! ONE VALUE OF A ROW AS THE TEXTS AN ATTRIBUTE HOLDS
//! (`AttributeSourceDrivers.textsOf()`, over what `pg` and `mysql2` make of
//! a column): nothing for a NULL and for bytes, several for an array, an
//! instant in its ISO form, a document as `JSON.stringify()` writes it.

use serde_json::Value as Json;
use sts_credentials::js;

/// A PostgreSQL value, from the text its type writes and the type's name
/// (`pg_typeof()`).
// Hot path (each value of a row): no span.
pub fn postgres(kind: &str, text: &str) -> Vec<String> {
    match kind.strip_suffix("[]") {
        Some(element) => elements(text)
            .iter()
            .filter_map(|one| scalar(element, one))
            .collect(),
        None => scalar(kind, text).into_iter().collect(),
    }
}

fn scalar(kind: &str, text: &str) -> Option<String> {
    Some(match kind {
        "bytea" => return None,
        "boolean" => match text {
            "t" => "true".into(),
            "f" => "false".into(),
            other => other.into(),
        },
        "real" | "double precision" => match text {
            "Infinity" | "-Infinity" => text.into(),
            number => js::number_text(js::number_of_text(number)),
        },
        "json" | "jsonb" => match serde_json::from_str::<Json>(text) {
            // `null` in a document is no value, as a NULL is none.
            Ok(Json::Null) => return None,
            Ok(Json::String(text)) => text,
            Ok(value @ (Json::Number(_) | Json::Bool(_))) => js::string(&value),
            Ok(value) => value.to_string(),
            Err(e) => {
                tracing::debug!("a document does not parse: {e}");
                text.into()
            }
        },
        "date" | "timestamp without time zone" | "timestamp with time zone" => {
            instant(text)
        }
        _ => text.into(),
    })
}

/// `new Date(…).toISOString()` of a date in PostgreSQL's ISO style, its
/// session in UTC. What is no such date (an infinity, a year before ours)
/// is left as it is written.
fn instant(text: &str) -> String {
    match text {
        "infinity" => return "Infinity".into(),
        "-infinity" => return "-Infinity".into(),
        _ => {}
    }
    let (date, time) = text.split_once(' ').unwrap_or((text, "00:00:00"));
    let time = time.strip_suffix("+00").unwrap_or(time);
    let (clock, fraction) = time.split_once('.').unwrap_or((time, ""));
    let digits = |t: &str| t.chars().all(|c| c.is_ascii_digit());
    let plain = date.len() == 10
        && clock.len() == 8
        && date.split('-').all(digits)
        && clock.split(':').all(digits)
        && digits(fraction);
    if !plain {
        return text.to_string();
    }
    let ms: String = fraction.chars().chain("000".chars()).take(3).collect();
    format!("{date}T{clock}.{ms}Z")
}

/// The elements of an array as PostgreSQL writes one, `{a,"b c",NULL}`,
/// however deep; a NULL among them is not there.
fn elements(text: &str) -> Vec<String> {
    // Bounds other than one come first: `[0:1]={a,b}`.
    let text = match text.find("={") {
        Some(at) if text.starts_with('[') => &text[at + 1..],
        _ => text,
    };
    let mut out = Vec::new();
    let (mut one, mut quoted, mut was_quoted) = (String::new(), false, false);
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => one.extend(chars.next()),
            '"' => {
                quoted = !quoted;
                was_quoted = true;
            }
            '{' if !quoted => {}
            ',' | '}' if !quoted => {
                let value = std::mem::take(&mut one);
                let there = was_quoted
                    || (!value.is_empty()
                        && !value.eq_ignore_ascii_case("null"));
                if there {
                    out.push(value);
                }
                was_quoted = false;
            }
            other => one.push(other),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_value_is_the_texts_node_makes_of_it() {
        let one = |kind: &str, text: &str| postgres(kind, text).join("|");
        assert_eq!(one("text", " a "), " a ");
        assert_eq!(one("boolean", "t"), "true");
        assert_eq!(one("numeric", "1.50"), "1.50");
        assert_eq!(one("double precision", "1e+15"), "1000000000000000");
        assert_eq!(one("jsonb", r#"{"a": 1}"#), r#"{"a":1}"#);
        assert_eq!(one("jsonb", "null"), "");
        assert_eq!(one("json", r#""x""#), "x");
        assert_eq!(one("date", "2026-12-23"), "2026-12-23T00:00:00.000Z");
        assert_eq!(
            one("timestamp with time zone", "2026-12-23 01:02:03.4567+00"),
            "2026-12-23T01:02:03.456Z"
        );
        assert_eq!(one("date", "0044-03-15 BC"), "0044-03-15 BC");
        assert!(postgres("bytea", "\\x00").is_empty());
    }

    #[test]
    fn an_array_is_several_values() {
        let all = |kind: &str, text: &str| postgres(kind, text);
        assert_eq!(
            all("text[]", r#"{a,"b, c",NULL,"NULL","\"q\"",""}"#),
            ["a", "b, c", "NULL", "\"q\"", ""]
        );
        assert_eq!(all("integer[]", "{{1,2},{3,4}}"), ["1", "2", "3", "4"]);
        assert_eq!(all("boolean[]", "[0:1]={t,f}"), ["true", "false"]);
        assert!(all("text[]", "{}").is_empty());
        assert!(all("bytea[]", "{\"\\\\x00\"}").is_empty());
    }
}
