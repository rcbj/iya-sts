// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! jsonld.js's `types.js`, `graphTypes.js` and the part of `util.js` its
//! algorithms use.
//!
//! THESE ARE A HOT PATH, called for every member of every document, so they
//! carry no span.

use serde_json::{Map, Value as Json};

use crate::sigstore::utf16_cmp;
use crate::CryptoResult;

use super::Work;

pub(super) type Object = Map<String, Json>;

/// `Object.keys(map).sort()`.
pub(super) fn sorted_keys(map: &Object) -> Vec<&String> {
    let mut keys: Vec<&String> = map.keys().collect();
    keys.sort_by(|a, b| utf16_cmp(a, b));
    keys
}

/// About what copying a value costs.
pub(super) fn weight(value: &Json) -> usize {
    match value {
        Json::String(text) => 1 + text.len() / 8,
        Json::Array(list) => 1 + list.iter().map(weight).sum::<usize>(),
        Json::Object(map) => {
            1 + map.iter().map(|(_, one)| 1 + weight(one)).sum::<usize>()
        }
        _ => 1,
    }
}

/// `REGEX_KEYWORD`: `@` and ASCII letters.
pub(super) fn keyword_like(text: &str) -> bool {
    text.strip_prefix('@').is_some_and(|rest| {
        !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_alphabetic())
    })
}

/// `isKeyword()`.
pub(super) fn is_keyword(text: &str) -> bool {
    matches!(
        text,
        "@base"
            | "@container"
            | "@context"
            | "@default"
            | "@direction"
            | "@embed"
            | "@explicit"
            | "@graph"
            | "@id"
            | "@included"
            | "@index"
            | "@json"
            | "@language"
            | "@list"
            | "@nest"
            | "@none"
            | "@omitDefault"
            | "@prefix"
            | "@preserve"
            | "@protected"
            | "@requireAll"
            | "@reverse"
            | "@set"
            | "@type"
            | "@value"
            | "@version"
            | "@vocab"
    )
}

/// `REGEX_BCP47`.
pub(super) fn is_language(text: &str) -> bool {
    text.split('-').enumerate().all(|(at, part)| {
        (1..=8).contains(&part.len())
            && part.bytes().all(|b| {
                b.is_ascii_alphabetic() || (at > 0 && b.is_ascii_digit())
            })
    })
}

/// `asArray()`.
pub(super) fn as_array(value: Json) -> Vec<Json> {
    match value {
        Json::Array(list) => list,
        one => vec![one],
    }
}

/// The same of a value that is only looked at.
pub(super) fn each(value: &Json) -> &[Json] {
    match value {
        Json::Array(list) => list,
        one => std::slice::from_ref(one),
    }
}

fn has(value: &Json, name: &str) -> bool {
    value.as_object().is_some_and(|map| map.contains_key(name))
}

pub(super) fn is_value(value: &Json) -> bool {
    has(value, "@value")
}

pub(super) fn is_list(value: &Json) -> bool {
    has(value, "@list")
}

pub(super) fn is_graph(value: &Json) -> bool {
    value.as_object().is_some_and(|map| {
        map.contains_key("@graph")
            && map.keys().filter(|k| *k != "@id" && *k != "@index").count() == 1
    })
}

pub(super) fn is_simple_graph(value: &Json) -> bool {
    is_graph(value) && !has(value, "@id")
}

pub(super) fn is_subject(value: &Json) -> bool {
    value.as_object().is_some_and(|map| {
        !["@value", "@set", "@list"]
            .iter()
            .any(|k| map.contains_key(*k))
            && (map.len() > 1 || !map.contains_key("@id"))
    })
}

pub(super) fn is_subject_reference(value: &Json) -> bool {
    value
        .as_object()
        .is_some_and(|map| map.len() == 1 && map.contains_key("@id"))
}

pub(super) fn is_blank_node(value: &Json) -> bool {
    value.as_object().is_some_and(|map| match map.get("@id") {
        Some(Json::String(id)) => id.starts_with("_:"),
        Some(_) => true,
        None => !["@value", "@set", "@list"]
            .iter()
            .any(|k| map.contains_key(*k)),
    })
}

/// `===`: two objects are never the same one here.
fn same(a: Option<&Json>, b: Option<&Json>) -> bool {
    match (a, b) {
        (None, None) | (Some(Json::Null), Some(Json::Null)) => true,
        (Some(Json::Bool(a)), Some(Json::Bool(b))) => a == b,
        (Some(Json::Number(a)), Some(Json::Number(b))) => {
            a.as_f64() == b.as_f64()
        }
        (Some(Json::String(a)), Some(Json::String(b))) => a == b,
        _ => false,
    }
}

/// `compareValues()`. It does not look at `@direction`.
fn compare_values(a: &Json, b: &Json) -> bool {
    if same(Some(a), Some(b)) {
        return true;
    }
    if is_value(a)
        && is_value(b)
        && ["@value", "@type", "@language", "@index"]
            .iter()
            .all(|k| same(a.get(k), b.get(k)))
    {
        return true;
    }
    matches!((a.get("@id"), b.get("@id")), (Some(x), Some(y))
        if same(Some(x), Some(y)))
}

fn has_value(work: &Work, held: &Json, value: &Json) -> CryptoResult<bool> {
    let list = match held {
        Json::Array(list) => list.as_slice(),
        Json::Object(map) if map.contains_key("@list") => {
            map["@list"].as_array().map_or(&[][..], Vec::as_slice)
        }
        one => return Ok(!value.is_array() && compare_values(value, one)),
    };
    work.spend(list.len())?;
    Ok(list.iter().any(|one| compare_values(value, one)))
}

/// `addValue()`'s options.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Add {
    pub property_is_array: bool,
    pub no_duplicate: bool,
    pub prepend: bool,
}

impl Add {
    pub(super) const PLAIN: Add = Add {
        property_is_array: false,
        no_duplicate: false,
        prepend: false,
    };
    pub(super) const ARRAY: Add = Add {
        property_is_array: true,
        no_duplicate: false,
        prepend: false,
    };
    pub(super) const SET: Add = Add {
        property_is_array: true,
        no_duplicate: true,
        prepend: false,
    };
}

/// `addValue()`: a member's value, or one more of them.
pub(super) fn add_value(
    work: &Work,
    subject: &mut Object,
    property: &str,
    value: Json,
    how: Add,
) -> CryptoResult<()> {
    if let Json::Array(list) = value {
        if list.is_empty()
            && how.property_is_array
            && !subject.contains_key(property)
        {
            subject.insert(property.to_string(), Json::Array(Vec::new()));
        }
        for one in list {
            add_value(work, subject, property, one, how)?;
        }
        return Ok(());
    }
    let Some(held) = subject.get_mut(property) else {
        let first = if how.property_is_array {
            Json::Array(vec![value])
        } else {
            value
        };
        subject.insert(property.to_string(), first);
        return Ok(());
    };
    let known = how.no_duplicate && has_value(work, held, &value)?;
    if !held.is_array() && (!known || how.property_is_array) {
        *held = Json::Array(vec![held.take()]);
    }
    if !known {
        if let Json::Array(list) = held {
            if how.prepend {
                list.insert(0, value);
            } else {
                list.push(value);
            }
        }
    }
    Ok(())
}
