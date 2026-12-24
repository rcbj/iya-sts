// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A PERSON'S ENTRY, AS A SOURCE LEAVES IT (`applySourcedAttributes()`,
//! `attributeSourceSeen()`): what a row becomes there, what it changed, and
//! where each value came from.

use sts_core::errors::codes;
use sts_core::log::tag;
use sts_directory::entry::Attributes;

use crate::definition::{refused_target, Source};
use crate::pool::Row;

/// `<source>:<attribute>`, for each attribute a source wrote.
const SOURCED: &str = "stsattributesourced";
/// `<source>=<when>`, when a source first read the person or last changed
/// them.
const SEEN: &str = "stsattributesourceseen";

/// The key a person has in a source; '' where the entry holds none.
// Hot path (each source at each sign-in): no span.
pub fn key_of<'a>(attributes: &'a Attributes, source: &Source) -> &'a str {
    attributes
        .get(&source.text("keyAttribute").to_lowercase())
        .and_then(|values| values.first())
        .map_or("", String::as_str)
}

/// Whether a source has read this person before, which is once and for all
/// for a source read `once`.
// Hot path (each source at each sign-in): no span.
pub fn seen(attributes: &Attributes, id: &str) -> bool {
    attributes.get(SEEN).is_some_and(|all| {
        all.iter().any(|one| {
            one.strip_prefix(id)
                .is_some_and(|rest| rest.starts_with('='))
        })
    })
}

/// What a row did to an entry.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Applied {
    /// The attributes that are not what they were, lower-cased.
    pub changed: Vec<String>,
    /// Whether anything of the entry is to be written: a steady sign-in is
    /// no write.
    pub touched: bool,
}

/// Puts a row onto the attributes of an entry: the source wins, and a column
/// that holds nothing takes the attribute away. An attribute no source may
/// write is left alone, whatever a definition says.
#[tracing::instrument(level = "debug", skip_all, fields(id = source.id()))]
pub fn apply(
    attributes: &mut Attributes,
    source: &Source,
    row: &Row,
    now: &str,
) -> Applied {
    let id = source.id();
    let mut out = Applied::default();
    let mut written: Vec<String> = Vec::new();
    for (column, attribute) in source.columns() {
        if let Some(why) = refused_target(attribute) {
            tracing::warn!(
                "{}ldap: attribute source {id} may not write {attribute} \
                 onto a person: {why}.",
                tag(codes::STS_ATTR_0008)
            );
            continue;
        }
        let lower = attribute.to_lowercase();
        let found = row.iter().find(|(name, _)| name == column);
        let values = found.map_or(&[][..], |(_, values)| values.as_slice());
        if values.is_empty() {
            if attributes.shift_remove(&lower).is_some() {
                out.changed.push(lower);
            }
            continue;
        }
        let values: Vec<String> =
            values.iter().filter(|v| !v.is_empty()).cloned().collect();
        let held = attributes.get(&lower);
        if held.map_or(&[][..], Vec::as_slice) != values.as_slice() {
            if values.is_empty() {
                attributes.shift_remove(&lower);
            } else {
                attributes.insert(lower.clone(), values);
            }
            out.changed.push(lower);
        }
        // In the SOURCE's spelling: an attribute the directory was never
        // told of has no other.
        written.push(format!("{id}:{attribute}"));
    }
    let from = attributes.get(SOURCED).cloned().unwrap_or_default();
    let more: Vec<String> = written
        .into_iter()
        .filter(|one| !from.contains(one))
        .collect();
    out.touched = !out.changed.is_empty() || !more.is_empty();
    if !more.is_empty() {
        attributes.insert(SOURCED.into(), [from, more].concat());
    }
    if !seen(attributes, id) || !out.changed.is_empty() {
        let mut all = attributes.get(SEEN).cloned().unwrap_or_default();
        all.retain(|one| {
            !one.strip_prefix(id)
                .is_some_and(|rest| rest.starts_with('='))
        });
        all.push(format!("{id}={now}"));
        attributes.insert(SEEN.into(), all);
        out.touched = true;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn source() -> Source {
        let body = json!({ "id": "hr", "columns": {
            "cc": "costCenter", "kind": "employeeType", "m": "mail" } });
        Source::from_body(&body, None)
    }

    fn row(cells: &[(&str, &[&str])]) -> Row {
        cells
            .iter()
            .map(|(column, values)| {
                let values = values.iter().map(|v| v.to_string()).collect();
                (column.to_string(), values)
            })
            .collect()
    }

    #[test]
    fn a_row_is_written_once_and_a_steady_one_is_no_write() {
        let mut entry = Attributes::new();
        entry.insert("employeetype".into(), vec!["temp".into()]);
        let read = row(&[("cc", &["42"]), ("kind", &[]), ("m", &["x@y"])]);
        let first = apply(&mut entry, &source(), &read, "T1");
        assert_eq!(first.changed, ["costcenter", "employeetype"]);
        assert!(first.touched);
        assert_eq!(entry["costcenter"], ["42"]);
        assert!(!entry.contains_key("employeetype"));
        assert!(!entry.contains_key("mail"));
        assert_eq!(entry[SOURCED], ["hr:costCenter"]);
        assert_eq!(entry[SEEN], ["hr=T1"]);

        let again = apply(&mut entry, &source(), &read, "T2");
        assert_eq!(again, Applied::default());
        assert_eq!(entry[SEEN], ["hr=T1"]);

        let moved = row(&[("cc", &["43"]), ("kind", &[])]);
        let third = apply(&mut entry, &source(), &moved, "T3");
        assert_eq!(third.changed, ["costcenter"]);
        assert_eq!(entry[SEEN], ["hr=T3"]);
    }

    #[test]
    fn a_source_is_not_taken_for_one_whose_name_it_begins() {
        let mut entry = Attributes::new();
        entry.insert(SEEN.into(), vec!["hr-2=T1".into()]);
        assert!(!seen(&entry, "hr"));
        apply(&mut entry, &source(), &row(&[("cc", &["1"])]), "T2");
        assert_eq!(entry[SEEN], ["hr-2=T1", "hr=T2"]);
    }
}
