// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! TWO RECORDS AN ADMINISTRATOR KEEPS ON A PERSON'S ENTRY, each a list or a
//! document of which one part is changed: the account id a client knows them
//! by (`users/set-aud-sub`, `stsAudSub`) and a claim in another language
//! (`users/set-localized-claims`, `stsLocalizedClaims`).
//!
//! Each is read and written in one turn of the directory, since what is
//! written is the whole.
//!
//! NOT PORTED: the ID Token's `aud_sub`, which the first is recorded for.

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_core::realm;
use sts_directory::EntryExt;
use sts_mgmt_api::gate::Caller;
use sts_mgmt_api::setup::Answered;

use super::person_delete::{text, PersonActs};
use super::LiveDir;
use crate::family_account::claim_locales;

/// `setAudSubAction()`'s ceiling, in JavaScript's `length`.
const MOST_AUD_SUB: usize = 255;

const AUD_SUBS: &str = "stsAudSub";

fn named(body: &Json) -> String {
    match text(body, "user") {
        none if none.is_empty() => text(body, "username"),
        who => who,
    }
}

impl PersonActs {
    fn row(&self, actor: &str, action: &str, ok: bool, what: Json) {
        let mut row = json!({
            "category": "admin", "action": action, "actor": actor,
            "outcome": if ok { "success" } else { "failure" },
        });
        for (name, value) in what.as_object().into_iter().flatten() {
            row[name] = value.clone();
        }
        self.audit.audit(&row);
    }

    /// `credentials.audSubsOf()`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(super) fn aud_subs_of(&self, who: &str) -> Vec<String> {
        self.registers.dir.with(|tree| {
            let Some(r) = LiveDir::realm_index(tree, &realm::current_id())
            else {
                return Vec::new();
            };
            let held = tree.locate(r, who);
            held.map(|e| e.values(&AUD_SUBS.to_lowercase()).to_vec())
                .unwrap_or_default()
        })
    }

    /// `setAudSubAction()`: the value one client is known by, the others
    /// kept; an empty one removes it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn set_aud_sub(
        &self,
        body: &Json,
        caller: Option<&Caller>,
    ) -> Answered {
        let who = named(body);
        let (client, value) = (text(body, "client"), text(body, "value"));
        if who.is_empty()
            || client.is_empty()
            || client.contains(char::is_whitespace)
            || value.encode_utf16().count() > MOST_AUD_SUB
            || value.contains(|c: char| c <= '\u{1f}')
        {
            return Answered::refused(
                codes::STS_ADMIN_0817,
                vec!["Name the person and the client (a client_id, no \
                      spaces), and give an aud_sub of at most 255 characters \
                      with no control characters — or none, to remove it."
                    .to_string()],
            );
        }
        let written = self.change(&who, AUD_SUBS, |held| {
            let prefix = format!("{client} ");
            let mut kept: Vec<String> = held
                .iter()
                .filter(|one| !one.starts_with(&prefix))
                .cloned()
                .collect();
            if !value.is_empty() {
                kept.push(format!("{prefix}{value}"));
            }
            Ok::<_, ()>(kept)
        });
        let ok = matches!(written, Some(Ok(_)));
        let did = match (ok, value.is_empty()) {
            (false, _) => "could not set",
            (true, true) => "removed",
            (true, false) => "set",
        };
        self.row(
            caller.map_or("", |c| c.name.as_str()),
            "admin.aud-sub.set",
            ok,
            json!({ "target": who,
                    "summary": format!(
                        "{did} the aud_sub of {who} at {client}"),
                    "detail": { "username": who, "client": client,
                                "via": "api" } }),
        );
        if !ok {
            return Answered::refused(
                codes::STS_ADMIN_0818,
                vec![format!(
                    "There is no person called \"{who}\" in this realm, or \
                     the directory would not write the aud_sub."
                )],
            );
        }
        let message = if value.is_empty() {
            format!("The aud_sub of {who} at {client} was removed.")
        } else {
            format!(
                "The ID Tokens {client} is issued for {who} carry aud_sub \
                 \"{value}\"."
            )
        };
        Answered::ok(json!({ "ok": true, "message": message }))
    }

    /// `setLocalizedClaimsAction()`: one claim in one language, kept or
    /// taken away. The value is in no audit row.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn set_localized_claims(
        &self,
        body: &Json,
        caller: Option<&Caller>,
    ) -> Answered {
        let who = named(body);
        if who.is_empty() {
            return Answered::refused(
                codes::STS_ADMIN_1100,
                vec!["Name the person.".to_string()],
            );
        }
        let cell = claim_locales::Asked::of(|key| text(body, key));
        let mut kept = json!({});
        let written = self.change(&who, claim_locales::ATTRIBUTE, |held| {
            let stored = held.first().map_or("", String::as_str);
            let doc = claim_locales::changed(stored, &cell)?;
            kept = Json::Object(doc.clone());
            Ok(if doc.is_empty() {
                Vec::new()
            } else {
                vec![kept.to_string()]
            })
        });
        let refused = match written {
            Some(Ok(())) => None,
            Some(Err::<(), &str>(why)) => {
                Some((codes::STS_ADMIN_1100, why.to_string()))
            }
            None => {
                tracing::error!(
                    "{}localized claims: \"{who}\" has no entry in this \
                     realm, so nothing was written.",
                    sts_core::log::tag(codes::STS_LDAP_0301)
                );
                Some((codes::STS_ADMIN_1101, claim_locales::NOBODY.into()))
            }
        };
        let did = if refused.is_none() {
            "changed"
        } else {
            "could not change"
        };
        self.row(
            caller.map_or("", |c| c.name.as_str()),
            "admin.localized-claims.set",
            refused.is_none(),
            json!({ "target": who,
                    "summary": format!("{did} a language of {who}"),
                    "detail": { "username": who, "via": "api",
                                "claim": text(body, "claim"),
                                "locale": text(body, "locale") } }),
        );
        if let Some((code, why)) = refused {
            return Answered::refused(code, vec![why]);
        }
        Answered::ok(json!({
            "ok": true, "claims": kept,
            "offered": claim_locales::offered(&self.settings),
            "message": format!("The languages of {who} were changed."),
        }))
    }
}
