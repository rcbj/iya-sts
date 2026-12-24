// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! LANGUAGE-TAGGED CLIENT METADATA (`common/localized_text.ts`, #1329): a
//! registration's `client_name#fr` and the three display URIs like it, as
//! `oauthLocalizedClientMetadata` stores them (`member tag value`).

use std::collections::BTreeSet;

use icu_locale::{Locale, LocaleCanonicalizer};
use serde_json::{Map, Value};

use super::uris;
use crate::js;

const MEMBERS: [&str; 4] = ["client_name", "logo_uri", "policy_uri", "tos_uri"];
const CLIENT_NAME_MAX: usize = 256;

// `LocalizedText.hasOperatorCode(value)`: `/STS-[A-Z]+-[0-9]{4}/`.
fn has_operator_code(text: &str) -> bool {
    text.match_indices("STS-").any(|(at, _)| {
        let rest = &text[at + 4..];
        let name = rest.bytes().take_while(|b| b.is_ascii_uppercase()).count();
        let tail = rest.as_bytes().get(name..).unwrap_or_default();
        name > 0
            && tail.first() == Some(&b'-')
            && tail.len() >= 5
            && tail[1..5].iter().all(u8::is_ascii_digit)
    })
}

// `LocalizedText.canonicalTag(tag)`: `Intl.getCanonicalLocales()`'s answer,
// empty for a tag that is not well-formed. An underscore is refused by hand,
// because the parser takes one and `Intl` does not.
fn canonical_tag(tag: &str) -> String {
    let text = js::trim(tag);
    if text.is_empty()
        || js::len_utf16(text) > 64
        || text == "*"
        || text.contains('_')
    {
        return String::new();
    }
    let Ok(mut locale) = Locale::try_from_str(text) else {
        return String::new();
    };
    LocaleCanonicalizer::new_extended().canonicalize(&mut locale);
    locale.to_string()
}

// What is wrong with one member's text (`metadataProblem()`, whose value is
// here in its parts already).
fn body_problem(member: &str, body: &str) -> Option<String> {
    if member != "client_name" {
        return uris::client_display_uri_problem(member, body);
    }
    if body.is_empty() {
        return Some(
            "A language-tagged client_name may not be empty.".to_string(),
        );
    }
    (js::len_utf16(body) > CLIENT_NAME_MAX).then(|| {
        format!(
            "A language-tagged client_name is at most {} characters.",
            CLIENT_NAME_MAX
        )
    })
}

// `LocalizedText.taggedMembers(document)`: the key, its member, the tag as
// written and the value.
fn tagged(
    document: &Map<String, Value>,
) -> impl Iterator<Item = (&String, &'static str, &str, &Value)> {
    document.iter().filter_map(|(key, value)| {
        let (member, tag) = key.split_once('#')?;
        let member = MEMBERS.iter().find(|m| **m == member)?;
        (!tag.is_empty()).then_some((key, *member, tag, value))
    })
}

/// `LocalizedText.registrationProblem(document)`: what a registration is
/// refused for (STS-REG-0377), or none.
#[tracing::instrument(level = "debug", skip_all)]
pub fn registration_problem(document: &Map<String, Value>) -> Option<String> {
    let mut seen: BTreeSet<(&'static str, String)> = BTreeSet::new();
    for (key, member, raw_tag, value) in tagged(document) {
        let text = value.as_str().unwrap_or("");
        if has_operator_code(key) || has_operator_code(text) {
            return Some(
                "Language-tagged client metadata may not contain an operator \
                 error code. A client name is drawn on the sign-in screen, \
                 and a code is recorded rather than sent."
                    .into(),
            );
        }
        if !value.is_string() {
            return Some(format!("{} must be a string.", key));
        }
        let tag = canonical_tag(raw_tag);
        if tag.is_empty() {
            return Some(format!("\"{}\" is not a language tag.", raw_tag));
        }
        if text.is_empty() {
            return Some(
                "Language-tagged client metadata is \"member tag value\": \
                 member is client_name, logo_uri, policy_uri or tos_uri; tag \
                 is a BCP 47 language tag; value is the rest."
                    .into(),
            );
        }
        if let Some(why) = body_problem(member, js::trim(text)) {
            return Some(why);
        }
        if !seen.insert((member, tag.clone())) {
            return Some(format!(
                "This registration already has {} in {}.",
                member, tag
            ));
        }
    }
    None
}

/// `LocalizedText.registrationValues(document)`: the values stored.
#[tracing::instrument(level = "debug", skip_all)]
pub fn registration_values(document: &Map<String, Value>) -> Vec<String> {
    tagged(document)
        .filter_map(|(_, member, raw_tag, value)| {
            let tag = canonical_tag(raw_tag);
            let body = js::trim(value.as_str()?);
            (!tag.is_empty()
                && !body.is_empty()
                && body_problem(member, body).is_none())
            .then(|| format!("{} {} {}", member, tag, body))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use serde_json::json;

    fn problem(document: Value) -> Option<String> {
        registration_problem(document.as_object().unwrap())
    }

    #[test]
    fn a_tagged_member_is_stored_under_its_canonical_tag() {
        let document = json!({ "client_name#fr-ca": " Essai ",
            "client_name": "A test", "logo_uri#de": "https://a.example/l.png",
            "contacts#fr": "nobody" });
        assert_eq!(problem(document.clone()), None);
        assert_eq!(
            registration_values(document.as_object().unwrap()),
            vec![
                "client_name fr-CA Essai".to_string(),
                "logo_uri de https://a.example/l.png".to_string()
            ]
        );
    }

    #[test]
    fn what_a_screen_could_not_draw_is_refused() {
        for (document, said) in [
            (json!({ "client_name#fr": 5 }), "must be a string"),
            (json!({ "client_name#fr": " " }), "may not be empty"),
            (json!({ "client_name#f_r": "a" }), "is not a language tag"),
            (json!({ "logo_uri#fr": "http://a.example/" }), "https"),
            (
                json!({ "client_name#fr": "a", "client_name#FR": "b" }),
                "already has client_name in fr",
            ),
            (
                json!({ "client_name#fr": format!("see STS-{}-0001", "REG") }),
                "operator error code",
            ),
        ] {
            let why = problem(document).unwrap();
            assert!(why.contains(said), "{why}");
        }
    }
}

/// `LocalizedText.metadataLists(values)`: the stored values a page may show,
/// as `(member, tag, value)`; one that carries an operator's code, or does
/// not parse any more, is left out.
#[tracing::instrument(level = "debug", skip_all)]
pub fn metadata_rows(values: &[String]) -> Vec<(&'static str, String, String)> {
    let row = |value: &String| {
        if has_operator_code(value) {
            return None;
        }
        let (member, rest) = js::trim(value).split_once(js::is_space)?;
        let (tag, body) = js::trim(rest).split_once(js::is_space)?;
        let member = MEMBERS.iter().find(|m| **m == member)?;
        let (tag, body) = (canonical_tag(tag), js::trim(body));
        (!tag.is_empty() && body_problem(member, body).is_none())
            .then(|| (*member, tag, body.to_string()))
    };
    values.iter().filter_map(row).collect()
}
