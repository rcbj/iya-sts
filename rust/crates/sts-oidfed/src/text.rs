// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The JavaScript the sentences and the comparisons lean on beside
//! `sts_credentials::js`. Every function here is a hot path, called per
//! member of a document, and carries no span.

use serde_json::Value as Json;
use sts_credentials::js::{self, Object};

use crate::properties::MAX_DATE_MS;

/// `'' + value`, where an absent member is `undefined`.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn said(value: Option<&Json>) -> String {
    value.map_or_else(|| "undefined".to_string(), js::string)
}

/// `JSON.stringify(value)`.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn stringify(value: &Json) -> String {
    let mut out = String::new();
    write(value, false, &mut out);
    out
}

/// `JSON.stringify(value)` with every object's members in name order, so
/// that two values that say the same thing are the same text.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn canonical(value: &Json) -> String {
    let mut out = String::new();
    write(value, true, &mut out);
    out
}

fn write(value: &Json, sorted: bool, out: &mut String) {
    match value {
        Json::Number(n) => {
            out.push_str(&js::number_text(n.as_f64().unwrap_or(f64::NAN)));
        }
        Json::Array(list) => {
            out.push('[');
            for (at, one) in list.iter().enumerate() {
                if at > 0 {
                    out.push(',');
                }
                write(one, sorted, out);
            }
            out.push(']');
        }
        Json::Object(map) => {
            let mut members: Vec<(&String, &Json)> = map.iter().collect();
            if sorted {
                members
                    .sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
            }
            out.push('{');
            for (at, (name, one)) in members.into_iter().enumerate() {
                if at > 0 {
                    out.push(',');
                }
                out.push_str(&Json::from(name.as_str()).to_string());
                out.push(':');
                write(one, sorted, out);
            }
            out.push('}');
        }
        other => out.push_str(&other.to_string()),
    }
}

/// `new Date(ms).toISOString()` for a time a `Date` can hold, else ''.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn iso(ms: f64) -> String {
    if !ms.is_finite() || ms.abs() > MAX_DATE_MS {
        return String::new();
    }
    let ms = ms.trunc() as i64;
    let (days, rest) = (ms.div_euclid(86_400_000), ms.rem_euclid(86_400_000));
    // The civil date of a day number, by eras of 400 years.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    let year = match year {
        0..=9999 => format!("{year:04}"),
        10_000.. => format!("+{year:06}"),
        _ => format!("-{:06}", -year),
    };
    format!(
        "{year}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        rest / 3_600_000,
        rest / 60_000 % 60,
        rest / 1000 % 60,
        rest % 1000
    )
}

/// `String(row[name] || '')`.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn field(row: &Json, name: &str) -> String {
    js::string_or(row.get(name), "")
}

/// `Number(row[name]) || 0`.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn count(row: &Json, name: &str) -> f64 {
    let n = js::number_opt(row.get(name));
    if n.is_nan() {
        0.0
    } else {
        n
    }
}

/// A JSON object's members, or none.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn as_object(value: Json) -> Object {
    match value {
        Json::Object(map) => map,
        _ => Object::new(),
    }
}

/// The strings of a list; anything else is none.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn strings_of(value: Option<&Json>) -> Vec<String> {
    value
        .and_then(Json::as_array)
        .map(|list| list.iter().map(js::string).collect())
        .unwrap_or_default()
}

/// The first `keep` UTF-16 units of a text (`slice(0, keep)`), never half a
/// character.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn clip(text: &str, keep: usize) -> String {
    let mut units = 0;
    text.chars()
        .take_while(|c| {
            units += c.len_utf16();
            units <= keep
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_time_is_written_as_a_date_writes_it() {
        for (ms, text) in [
            (0.0, "1970-01-01T00:00:00.000Z"),
            (1_798_804_800_123.9, "2027-01-01T12:00:00.123Z"),
            (-1.0, "1969-12-31T23:59:59.999Z"),
            (951_782_400_000.0, "2000-02-29T00:00:00.000Z"),
            (253_402_300_800_000.0, "+010000-01-01T00:00:00.000Z"),
            (MAX_DATE_MS, "+275760-09-13T00:00:00.000Z"),
            (-MAX_DATE_MS, "-271821-04-20T00:00:00.000Z"),
            (MAX_DATE_MS + 1.0, ""),
        ] {
            assert_eq!(iso(ms), text);
        }
    }
}
