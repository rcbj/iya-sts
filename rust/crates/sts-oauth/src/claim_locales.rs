// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! CLAIMS IN THE LANGUAGE THAT WAS ASKED FOR (#1328, `common/claim_locales.ts`;
//! OpenID Connect Core section 5.2): what a person stored in other languages,
//! in one JSON document on their entry, put into an ID Token or a UserInfo
//! response after every other layer.
//!
//! It adds no claim the answer left out. One language that is stored
//! replaces the untagged claim; several set it to the first stored of them
//! and add `claim#tag` for each. A claim asked for as `family_name#fr`
//! stands in the answer already, as a mark that it was asked, and is given
//! its value here or taken out: the entry's own value is never labelled as
//! a language nobody stored it for.
//!
//! `claims_locales_supported` names what `oauth2.claimsLocales` offers and
//! then the languages people have stored. Those come from the directory's
//! index, which every write keeps, wherever it was made; Node walks the
//! realm's entries for them once.

use serde_json::{Map, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::settings::Settings;
use sts_http::i18n;

/// `CLAIMS`: the eight a language is stored for.
pub const CLAIMS: [&str; 8] = [
    "name",
    "given_name",
    "family_name",
    "middle_name",
    "nickname",
    "address",
    "profile",
    "website",
];

/// `ADDRESS_MEMBERS`.
pub const ADDRESS_MEMBERS: [&str; 6] = [
    "formatted",
    "street_address",
    "locality",
    "region",
    "postal_code",
    "country",
];

/// The attribute the document is kept in.
pub const ATTRIBUTE: &str = "stsLocalizedClaims";

type Doc = Map<String, Json>;

/// `cleanClaim()`: one claim's languages; `skipped` where one was not.
fn clean_claim(claim: &str, cell: &Json, skipped: &mut bool) -> Doc {
    let mut out = Doc::new();
    let Some(row) = cell.as_object() else {
        *skipped = true;
        return out;
    };
    for (raw, value) in row {
        let tag = i18n::canonical(raw);
        if tag.is_empty() {
            *skipped = true;
            continue;
        }
        if claim != "address" {
            match value.as_str() {
                Some("") => {}
                Some(_) => {
                    out.insert(tag, value.clone());
                }
                None => *skipped = true,
            }
            continue;
        }
        let Some(members) = value.as_object() else {
            *skipped = true;
            continue;
        };
        let mut address = Doc::new();
        for member in ADDRESS_MEMBERS {
            match members.get(member) {
                None => {}
                Some(Json::String(one)) if one.is_empty() => {}
                Some(one @ Json::String(_)) => {
                    address.insert(member.into(), one.clone());
                }
                Some(_) => *skipped = true,
            }
        }
        if !address.is_empty() {
            out.insert(tag, Json::Object(address));
        }
    }
    out
}

/// `parseStored(raw)`; an attribute that is not there is an empty document.
#[tracing::instrument(level = "debug", skip_all)]
pub fn parse_stored(raw: &str) -> Doc {
    if raw.is_empty() {
        return Doc::new();
    }
    let read = serde_json::from_str::<Json>(raw);
    let Ok(Json::Object(row)) = read else {
        tracing::error!(
            "{}localized claims: a stored document could not be read and is \
             treated as absent.",
            tag(codes::STS_LDAP_0300)
        );
        return Doc::new();
    };
    let mut skipped = row.keys().any(|key| !CLAIMS.contains(&key.as_str()));
    let mut doc = Doc::new();
    for claim in CLAIMS {
        let Some(cell) = row.get(claim) else {
            continue;
        };
        let clean = clean_claim(claim, cell, &mut skipped);
        if !clean.is_empty() {
            doc.insert(claim.into(), Json::Object(clean));
        }
    }
    if skipped {
        tracing::error!(
            "{}localized claims: a stored document held a value that is not \
             a language of one of the eight claims; that value was skipped.",
            tag(codes::STS_LDAP_0300)
        );
    }
    doc
}

/// `offered()`: `oauth2.claimsLocales`, `en-US` where it names none.
#[tracing::instrument(level = "debug", skip_all)]
pub fn offered(settings: &Settings) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for part in settings.value_of("oauth2.claimsLocales").as_list() {
        let tag = i18n::canonical(part);
        if !tag.is_empty() && !out.contains(&tag) {
            out.push(tag);
        }
    }
    if out.is_empty() {
        out.push("en-US".into());
    }
    out
}

/// `supported()`: the offer, then what is stored and not in it.
#[tracing::instrument(level = "debug", skip_all)]
pub fn supported(settings: &Settings, stored: &[String]) -> Vec<String> {
    let mut out = offered(settings);
    for tag in stored.iter().map(|one| i18n::canonical(one)) {
        if !tag.is_empty() && !out.contains(&tag) {
            out.push(tag);
        }
    }
    out
}

/// `cellOf()`.
fn cell_of<'a>(doc: &'a Doc, claim: &str, tag: &str) -> Option<&'a Json> {
    doc.get(claim)?.get(tag).filter(|value| {
        !value.is_null() && value.as_str().is_none_or(|text| !text.is_empty())
    })
}

/// `overlayAddress()`: the stored members over the answer's own.
fn overlaid(base: Option<&Json>, stored: &Json) -> Json {
    let mut out = Doc::new();
    for from in [base, Some(stored)].into_iter().flatten() {
        for member in ADDRESS_MEMBERS {
            if let Some(one) = from
                .get(member)
                .filter(|one| one.as_str().is_some_and(|text| !text.is_empty()))
            {
                out.insert(member.into(), one.clone());
            }
        }
    }
    Json::Object(out)
}

/// `select(claims, locales, doc)`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn select(claims: &mut Doc, locales: &[String], doc: &Doc) {
    let tagged: Vec<String> = claims
        .keys()
        .filter(|key| key.contains('#'))
        .cloned()
        .collect();
    for key in tagged {
        let (name, asked) = key.split_once('#').unwrap_or_default();
        if !CLAIMS.contains(&name) {
            continue;
        }
        let tag = i18n::canonical(asked);
        match cell_of(doc, name, &tag) {
            None => {
                claims.shift_remove(&key);
            }
            Some(value) if name == "address" => {
                let whole = overlaid(claims.get("address"), value);
                claims.insert(key, whole);
            }
            Some(value) => {
                claims.insert(key, value.clone());
            }
        }
    }
    for name in CLAIMS {
        let Some(own) = claims.get(name).cloned() else {
            continue;
        };
        let stored: Vec<(&String, Json)> = locales
            .iter()
            .filter_map(|tag| Some((tag, cell_of(doc, name, tag)?)))
            .map(|(tag, value)| match name {
                "address" => (tag, overlaid(Some(&own), value)),
                _ => (tag, value.clone()),
            })
            .collect();
        if let Some((_, first)) = stored.first() {
            claims.insert(name.into(), first.clone());
        }
        // One language that was asked for needs no name of its own.
        if locales.len() > 1 {
            for (tag, value) in stored {
                claims.insert(format!("{name}#{tag}"), value);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn selected(claims: Json, locales: &[&str]) -> Json {
        let doc = parse_stored(
            &json!({ "family_name": { "fr": "Dupont", "ja": "山田" },
                     "address": { "fr": { "locality": "Lyon" } } })
            .to_string(),
        );
        let mut claims = claims.as_object().unwrap().clone();
        let locales: Vec<String> =
            locales.iter().map(ToString::to_string).collect();
        select(&mut claims, &locales, &doc);
        Json::Object(claims)
    }

    #[test]
    fn a_language_is_chosen_and_never_invented() {
        let own = json!({ "family_name": "Smith", "email": "e" });
        assert_eq!(selected(own.clone(), &[]), own);
        assert_eq!(selected(own.clone(), &["de"]), own);
        assert_eq!(
            selected(own.clone(), &["fr"]),
            json!({ "family_name": "Dupont", "email": "e" })
        );
        assert_eq!(
            selected(own, &["de", "ja", "fr"]),
            json!({ "family_name": "山田", "email": "e",
                    "family_name#ja": "山田", "family_name#fr": "Dupont" })
        );
        // Not in the answer, so not added in a language either.
        assert_eq!(selected(json!({}), &["fr", "ja"]), json!({}));
    }

    #[test]
    fn a_claim_asked_for_by_its_tag_is_answered_or_left_out() {
        assert_eq!(
            selected(
                json!({ "family_name#fr": "Smith", "family_name#de": "Smith",
                        "email#fr": "e" }),
                &[]
            ),
            json!({ "family_name#fr": "Dupont", "email#fr": "e" })
        );
        assert_eq!(
            selected(
                json!({ "address": { "locality": "York", "country": "UK" } }),
                &["fr"]
            ),
            json!({ "address": { "locality": "Lyon", "country": "UK" } })
        );
    }
}
