// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A PERSON'S CLAIMS IN OTHER LANGUAGES (#1328): `portal_claim_locales.ts`
//! over `common/claim_locales.ts`'s `read()` and `writeCell()`.
//!
//! One JSON document on the entry, `stsLocalizedClaims`: claim, then
//! language tag, then the value (an address is an object of its members).
//! A stored document is read as Node reads it: what is not a language of one
//! of the eight claims is skipped and said (`STS-LDAP-0300`), and a document
//! that is not JSON counts as none.
//!
//! What a client is ANSWERED in another language is the token endpoint's and
//! UserInfo's own work (`select()`, `supported()`) and is not here.

use serde_json::{json, Map, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_http::i18n;
use sts_mgmt_api::account::{refuse, Asked as Request, Out};

use super::Account;

/// `CLAIMS`: the eight a language is stored for.
const CLAIMS: [&str; 8] = [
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
const ADDRESS_MEMBERS: [&str; 6] = [
    "formatted",
    "street_address",
    "locality",
    "region",
    "postal_code",
    "country",
];

pub(crate) const ATTRIBUTE: &str = "stsLocalizedClaims";
/// `MAX_VALUE`, `MAX_LOCALES` and `MAX_DOCUMENT`.
const MOST_VALUE: usize = 4000;
const MOST_LOCALES: usize = 32;
const MOST_DOCUMENT: usize = 64 * 1024;

const TOO_LONG: &str = "A value may be at most 4000 characters.";
const TOO_MANY: &str = "A claim may hold at most 32 languages.";
pub(crate) const NOBODY: &str = "That person is not in this realm.";

type Doc = Map<String, Json>;

// JavaScript's `length`: UTF-16 units, which the limits are counted in.
fn length(text: &str) -> usize {
    text.encode_utf16().count()
}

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
fn parse_stored(raw: &str) -> Doc {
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

/// One cell, as the form names it.
struct Cell<'a> {
    claim: &'a str,
    locale: &'a str,
    value: &'a str,
    remove: bool,
    address: Vec<(&'static str, String)>,
}

impl Cell<'_> {
    /// Whether the cell takes its language away, asked for or left blank.
    fn blank(&self) -> bool {
        let empty = if self.claim == "address" {
            self.address.iter().all(|(_, one)| one.is_empty())
        } else {
            self.value.is_empty()
        };
        self.remove || empty
    }

    /// The value to store, or why it may not be.
    fn wanted(&self) -> Result<Json, &'static str> {
        if self.claim == "address" {
            if self.address.iter().any(|(_, v)| length(v) > MOST_VALUE) {
                return Err(TOO_LONG);
            }
            let kept = self.address.iter().filter(|(_, v)| !v.is_empty());
            let kept = kept.map(|(k, v)| (k.to_string(), json!(v)));
            return Ok(Json::Object(kept.collect()));
        }
        if length(self.value) > MOST_VALUE {
            return Err(TOO_LONG);
        }
        let link = matches!(self.claim, "profile" | "website");
        if link && !is_http_url(self.value) {
            return Err(
                "A profile or website value must be an http or https URL.",
            );
        }
        Ok(json!(self.value))
    }
}

/// `isHttpUrl()`: `/^https?:\/\/[^\s]+$/i`.
fn is_http_url(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    let rest = lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"));
    rest.is_some_and(|rest| {
        !rest.is_empty()
            && !rest.chars().any(|c| c.is_whitespace() || c == '\u{feff}')
    })
}

/// `applyCell(doc, cell)`.
fn apply_cell(doc: &mut Doc, cell: &Cell<'_>) -> Result<(), &'static str> {
    if !CLAIMS.contains(&cell.claim) {
        return Err("Name a claim this service stores a language for.");
    }
    let tag = i18n::canonical(cell.locale);
    if tag.is_empty() {
        return Err("That language tag is not well-formed.");
    }
    let mut bag = match doc.get(cell.claim) {
        Some(Json::Object(bag)) => bag.clone(),
        _ => Doc::new(),
    };
    if cell.blank() {
        bag.shift_remove(&tag);
    } else {
        let value = cell.wanted()?;
        if !bag.contains_key(&tag) && bag.len() >= MOST_LOCALES {
            return Err(TOO_MANY);
        }
        bag.insert(tag, value);
    }
    if bag.is_empty() {
        doc.shift_remove(cell.claim);
    } else {
        doc.insert(cell.claim.into(), Json::Object(bag));
    }
    Ok(())
}

/// A cell as a form or a request names it.
pub(crate) struct Asked {
    claim: String,
    locale: String,
    value: String,
    remove: bool,
    address: Vec<(&'static str, String)>,
}

impl Asked {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn of(said: impl Fn(&str) -> String) -> Asked {
        let removing = said("remove").to_lowercase();
        Asked {
            claim: said("claim"),
            locale: said("locale"),
            value: said("value"),
            remove: matches!(removing.as_str(), "true" | "on" | "1"),
            address: ADDRESS_MEMBERS
                .map(|member| (member, said(member)))
                .to_vec(),
        }
    }

    fn cell(&self) -> Cell<'_> {
        Cell {
            claim: &self.claim,
            locale: &self.locale,
            value: &self.value,
            remove: self.remove,
            address: self.address.clone(),
        }
    }
}

/// The stored document with the cell changed, or the sentence that says why
/// it is not: each door has a code of its own for it.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn changed(
    stored: &str,
    asked: &Asked,
) -> Result<Map<String, Json>, &'static str> {
    let mut doc = parse_stored(stored);
    apply_cell(&mut doc, &asked.cell())?;
    if length(&Json::Object(doc.clone()).to_string()) > MOST_DOCUMENT {
        let why = "The language document may be at most 64 KB.";
        return Err(why);
    }
    Ok(doc)
}

/// `offered()`: `oauth2.claimsLocales`, `en-US` where it names none.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn offered(settings: &sts_core::settings::Settings) -> Vec<String> {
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

impl Account {
    /// `GET /account-api/localized-claims`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn localized_claims(&self, asked: &Request<'_>) -> Out {
        let who = asked.who();
        if self.person_dn(who).is_none() {
            let code = codes::STS_ACCOUNT_0101;
            return refuse(400, code, NOBODY.into(), json!({}));
        }
        let doc = parse_stored(&self.first(who, "stslocalizedclaims"));
        Out::ok(
            json!({ "claims": doc, "offered": offered(&self.shared.deps.settings) }),
        )
    }

    /// `POST /account-api/localized-claims`: one claim in one language kept
    /// or taken away. Read and written in one turn, since what is written is
    /// the whole document.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn change_localized_claims(&self, asked: &Request<'_>) -> Out {
        let who = asked.who();
        let cell = Asked::of(|key| asked.said(key));
        let no = |code, why: String| refuse(400, code, why, json!({}));
        let door = &self.shared.door;
        let _turn = door.turn();
        door.refresh();
        if self.person_dn(who).is_none() {
            tracing::error!(
                "{}localized claims: \"{who}\" has no entry in this realm, \
                 so nothing was written.",
                tag(codes::STS_LDAP_0301)
            );
            return no(codes::STS_ACCOUNT_0101, NOBODY.into());
        }
        let stored = self.first(who, "stslocalizedclaims");
        let doc = match changed(&stored, &cell) {
            Ok(doc) => doc,
            Err(why) => {
                return no(codes::STS_ACCOUNT_0100, why.into());
            }
        };
        let text = Json::Object(doc.clone()).to_string();
        let values = (!doc.is_empty()).then(|| vec![text]);
        let people = &self.shared.deps.people;
        match people.write_attribute(who, ATTRIBUTE, values) {
            Ok(true) => {}
            other => {
                if let Err(e) = other {
                    tracing::error!(
                        "account-api: the languages of {who} were not \
                         stored: {e}"
                    );
                }
                let why = "The directory did not store the language document.";
                return no(codes::STS_ACCOUNT_0101, why.into());
            }
        }
        door.refresh();
        let message = if cell.cell().blank() {
            "That language was removed."
        } else {
            "That language was saved."
        };
        Out::ok(json!({ "ok": true, "message": message }))
    }

    fn person_dn(&self, who: &str) -> Option<String> {
        self.shared
            .door
            .read(|tree, r| {
                tree.existing_user_entry(r, who).map(|e| e.dn.clone())
            })
            .flatten()
    }
}

#[cfg(test)]
#[path = "claim_locales_tests.rs"]
mod tests;
