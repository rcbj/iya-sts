// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A message's arguments, an instant and a list, in a language's words
//! (`web_messages.ts`'s `render()` and `date()`, `mail.ts`'s `listOf()`):
//! what the catalogs' messages use of ICU MessageFormat on this side, which
//! is `{name}` and `{name, select, …}`, and CLDR's patterns as Node's ICU
//! writes them (`generated/date_formats.json`, by
//! `tests/tools/export-date-formats.js`).

use std::collections::HashMap;
use std::sync::LazyLock;

use chrono::{DateTime, Datelike, Timelike};
use serde::Deserialize;
use serde_json::{Map, Value as Json};

/// How deep a message may nest: a catalog is this service's own, and one
/// that is not a message is written as it is.
const DEEPEST: usize = 8;

#[derive(Deserialize)]
struct Format {
    /// Each field and the digits it is padded to, or a literal.
    parts: Vec<(String, Json)>,
    months: Vec<String>,
    /// By the hour, where the locale has them.
    periods: Vec<String>,
    /// Whether its hours are 1 to 12.
    twelve: bool,
    /// Its ten digits, where they are not ours.
    digits: String,
    /// Between two; and the first, the inner and the last of more.
    list: [String; 4],
}

#[derive(Deserialize)]
struct Table {
    formats: HashMap<String, Format>,
}

static TABLE: LazyLock<HashMap<String, Format>> = LazyLock::new(|| {
    let table = include_str!("generated/date_formats.json");
    serde_json::from_str::<Table>(table)
        .map(|table| table.formats)
        .unwrap_or_default()
});

/// The closest format this service has to a locale's.
fn of(locale: &str) -> Option<&'static Format> {
    let mut tags = vec![locale.to_string()];
    if let Some(p) = crate::i18n::parts_of(locale) {
        tags.push(format!("{}-{}-{}", p.language, p.script, p.region));
        tags.push(format!("{}-{}", p.language, p.region));
        tags.push(format!("{}-{}", p.language, p.script));
        tags.push(p.language);
    }
    tags.push("en".to_string());
    tags.iter().find_map(|tag| TABLE.get(tag))
}

/// `date()`: an instant, in UTC and saying so; `None` for what is none.
#[tracing::instrument(level = "debug")]
pub fn date(locale: &str, at_ms: i64) -> Option<String> {
    let at = DateTime::from_timestamp_millis(at_ms)?;
    let format = of(locale)?;
    let digits: Vec<char> = format.digits.chars().collect();
    let hour = at.hour() as usize;
    let mut out = String::new();
    for (field, more) in &format.parts {
        let value = match field.as_str() {
            "literal" => {
                out.push_str(more.as_str().unwrap_or(""));
                continue;
            }
            "month" => {
                out.push_str(format.months.get(at.month0() as usize)?);
                continue;
            }
            "dayPeriod" => {
                out.push_str(format.periods.get(hour)?);
                continue;
            }
            "day" => i64::from(at.day()),
            "year" => i64::from(at.year()),
            "hour" if format.twelve => ((hour + 11) % 12 + 1) as i64,
            "hour" => hour as i64,
            "minute" => i64::from(at.minute()),
            _ => i64::from(at.second()),
        };
        // A year is as long as it is; the others are padded, or not.
        let width = more.as_u64().unwrap_or(1) as usize;
        for c in format!("{value:0width$}").chars() {
            let own = c.to_digit(10).and_then(|d| digits.get(d as usize));
            out.push(own.copied().unwrap_or(c));
        }
    }
    Some(out)
}

/// `listOf()`: these and those, as a sentence of the language has them.
#[tracing::instrument(level = "debug", skip(items))]
pub fn list(locale: &str, items: &[String]) -> String {
    let Some(format) = of(locale) else {
        return items.join("; ");
    };
    let last = items.len().saturating_sub(1);
    let spanish = locale == "es" || locale.starts_with("es-");
    let mut out = String::new();
    for (at, item) in items.iter().enumerate() {
        if at > 0 {
            let joint = &format.list[match at {
                1 if last == 1 => 0,
                _ if at == last => 3,
                1 => 1,
                _ => 2,
            }];
            // Spanish says "e" before the sound of an i.
            let next = item.to_lowercase();
            let i = next.starts_with('i')
                || (next.starts_with("hi")
                    && !next.starts_with("hia")
                    && !next.starts_with("hie"));
            let e = spanish && at == last && i;
            out.push_str(if e { " e " } else { joint });
        }
        out.push_str(item);
    }
    out
}

/// A message with its arguments filled: `{name}`, and the branch of a
/// `{name, select, …}` its argument names. What is not a message, or names an
/// argument nobody gave, stays as it is written.
#[tracing::instrument(level = "trace", skip_all)]
pub fn message(text: &str, params: &Map<String, Json>) -> String {
    let mut out = String::new();
    write(text, params, 0, &mut out);
    out
}

/// Where the brace opened at the start of `text` closes.
fn closes(text: &str) -> Option<usize> {
    let mut depth = 0usize;
    for (at, c) in text.char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(at);
                }
            }
            _ => {}
        }
    }
    None
}

fn said(value: &Json) -> String {
    match value {
        Json::Null => String::new(),
        Json::String(text) => text.clone(),
        other => other.to_string(),
    }
}

fn write(
    text: &str,
    params: &Map<String, Json>,
    depth: usize,
    out: &mut String,
) {
    let mut rest = text;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        let from = &rest[open..];
        let Some(end) = closes(from).filter(|_| depth < DEEPEST) else {
            out.push_str(from);
            return;
        };
        let inside = &from[1..end];
        rest = &from[end + 1..];
        let (name, how) = match inside.split_once(',') {
            Some((name, how)) => (name.trim(), how.trim()),
            None => (inside.trim(), ""),
        };
        let value = params.get(name).map(said);
        let branches = how.strip_prefix("select");
        let branches = branches.and_then(|b| b.trim_start().strip_prefix(','));
        match (value, branches) {
            (Some(value), Some(branches)) => match branch(branches, &value) {
                Some(chosen) => write(chosen, params, depth + 1, out),
                None => out.push_str(&from[..=end]),
            },
            (Some(value), None) if how.is_empty() => out.push_str(&value),
            _ => out.push_str(&from[..=end]),
        }
    }
    out.push_str(rest);
}

/// The branch a value names, or `other`.
fn branch<'a>(branches: &'a str, value: &str) -> Option<&'a str> {
    let mut rest = branches;
    let mut other = None;
    while let Some(open) = rest.find('{') {
        let name = rest[..open].trim();
        let end = closes(&rest[open..])?;
        let body = &rest[open + 1..open + end];
        if name == value {
            return Some(body);
        }
        if name == "other" {
            other = Some(body);
        }
        rest = &rest[open + end + 1..];
    }
    other
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn filled(text: &str, params: Json) -> String {
        message(text, &params.as_object().cloned().unwrap_or_default())
    }

    #[test]
    fn a_message_is_filled_and_its_branch_chosen() {
        let by = "by {who, select, user {you} admin {an {what}} other {{who}}}";
        let said = |who: &str| filled(by, json!({"who": who, "what": "admin"}));
        assert_eq!(said("user"), "by you");
        assert_eq!(said("admin"), "by an admin");
        assert_eq!(said("a cat"), "by a cat");
        // An argument is what it is, whatever it looks like.
        assert_eq!(filled("{a}", json!({"a": "{b}", "b": "no"})), "{b}");
        assert_eq!(filled("{n} of {m}", json!({"n": 3})), "3 of {m}");
        for torn in ["{", "a {b", "{a, select, x {y}", "}{"] {
            assert_eq!(filled(torn, json!({"a": "x"})), torn);
        }
        let deep = "{a, select, other ".repeat(50_000);
        assert_eq!(filled(&deep, json!({"a": "x"})), deep);
    }

    /// As Node 24 wrote 2026-12-03T00:05:09Z, 2026-05-23T18:45:00Z and a list.
    const NODES: [[&str; 4]; 11] = [
        [
            "en",
            "Dec 3, 2026, 12:05:09 AM UTC",
            "May 23, 2026, 6:45:00 PM UTC",
            "a, b, and c",
        ],
        [
            "es-PA",
            "12/03/2026, 12:05:09 a. m. UTC",
            "05/23/2026, 6:45:00 p. m. UTC",
            "a, b y c",
        ],
        [
            "zh-TW",
            "2026年12月3日 凌晨12:05:09 [UTC]",
            "2026年5月23日 下午6:45:00 [UTC]",
            "a、b和c",
        ],
        [
            "zh-CN",
            "2026年12月3日 UTC 00:05:09",
            "2026年5月23日 UTC 18:45:00",
            "a、b和c",
        ],
        [
            "zh-HK",
            "2026年12月3日 上午12:05:09 [UTC]",
            "2026年5月23日 下午6:45:00 [UTC]",
            "a、b及c",
        ],
        [
            "ar-EG",
            "٠٣\u{200f}/١٢\u{200f}/٢٠٢٦، ١٢:٠٥:٠٩ ص UTC",
            "٢٣\u{200f}/٠٥\u{200f}/٢٠٢٦، ٦:٤٥:٠٠ م UTC",
            "a وb وc",
        ],
        [
            "de-AT",
            "03.12.2026, 00:05:09 UTC",
            "23.05.2026, 18:45:00 UTC",
            "a, b und c",
        ],
        [
            "hi",
            "3 दिस॰ 2026, 12:05:09 am UTC",
            "23 मई 2026, 6:45:00 pm UTC",
            "a, b, और c",
        ],
        [
            "sv-SE",
            "3 dec. 2026 00:05:09 UTC",
            "23 maj 2026 18:45:00 UTC",
            "a, b och c",
        ],
        [
            "fr-CA",
            "3 déc. 2026, 00 h 05 min 09 s UTC",
            "23 mai 2026, 18 h 45 min 00 s UTC",
            "a, b et c",
        ],
        [
            "en-GB",
            "3 Dec 2026, 00:05:09 UTC",
            "23 May 2026, 18:45:00 UTC",
            "a, b and c",
        ],
    ];

    #[test]
    fn an_instant_and_a_list_are_written_as_node_writes_them() {
        for [locale, night, evening, three] in NODES {
            let at = |ms| date(locale, ms).unwrap_or_default();
            assert_eq!(at(1_796_256_309_000), night, "{locale}");
            assert_eq!(at(1_779_561_900_000), evening, "{locale}");
            let items = ["a", "b", "c"].map(String::from);
            assert_eq!(list(locale, &items), three, "{locale}");
        }
        let pair = ["Ana", "Inés"].map(String::from);
        assert_eq!(list("es", &pair), "Ana e Inés");
        assert_eq!(list("en", &pair[..1]), "Ana");
        assert_eq!(list("en", &[]), "");
        assert_eq!(date("en", i64::MAX), None);
    }
}
