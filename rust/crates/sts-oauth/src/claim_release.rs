// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE LAST TWO LAYERS of an ID Token's and a UserInfo response's claims:
//! the `did` claim (`did_claim.ts`, #693), then the languages asked for
//! ([`crate::claim_locales`], #1328).
//!
//! **THE `did` CLAIM IS DECIDED HERE AND NOWHERE ELSE.** Whatever another
//! layer put under the name is taken out first, a claims request's and a
//! reference to a Claims Provider's included. A person's preferred DID goes
//! in only where the realm releases it, the scope was granted and the client
//! declares it (in both modes), the client's subject is public or it opted
//! in, the account is not disabled, the person consented to it themselves,
//! and the DID is one they proved. Where one fails the claim is absent, not
//! an error, which would tell the client something about the person.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use serde_json::{Map, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::settings::Settings;

use crate::claim_locales;

/// The claim's name, and the scope's.
const DID: &str = "did";
/// How often one omission is said again: UserInfo may be polled.
const SAID_EVERY_MS: i64 = 10 * 60 * 1000;
const SAID_MOST: usize = 1000;

/// What is read of a person for these two.
pub trait PersonFacts: Send + Sync {
    /// `accountState.isDisabled()`.
    fn is_disabled(&self, username: &str) -> bool;
    /// `siop.preferredSubjectOf()`: a DID the person proved, or this realm
    /// published for them, and marked; '' for none.
    fn preferred_did(&self, username: &str) -> String;
    /// The document of [`claim_locales::ATTRIBUTE`]; '' for none.
    fn localized_claims(&self, username: &str) -> String;
}

/// Whom an answer is about, and for whom it is.
pub struct Released<'a> {
    pub username: &'a str,
    pub client_id: &'a str,
    /// The scope as it was granted.
    pub scope: &'a str,
    pub locales: &'a [String],
    /// `ID Token` or `UserInfo response`, for the log.
    pub place: &'a str,
}

/// `claims_locales` as a token or a grant holds it.
#[tracing::instrument(level = "debug", skip_all)]
pub fn listed(held: Option<&Json>) -> Vec<String> {
    let list = held.and_then(Json::as_array).into_iter().flatten();
    list.filter_map(Json::as_str).map(String::from).collect()
}

/// The two layers.
pub struct ClaimRelease {
    settings: Arc<Settings>,
    clients: Arc<sts_registers::applications::ApplicationRegistry>,
    scopes: Arc<crate::scopes::ScopePolicy>,
    consents: Arc<crate::consent::ConsentRegister>,
    people: Arc<dyn PersonFacts>,
    /// When an omission was last said, by its code and client.
    said: Mutex<HashMap<(&'static str, String), i64>>,
}

impl ClaimRelease {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(
        settings: Arc<Settings>,
        clients: Arc<sts_registers::applications::ApplicationRegistry>,
        scopes: Arc<crate::scopes::ScopePolicy>,
        consents: Arc<crate::consent::ConsentRegister>,
        people: Arc<dyn PersonFacts>,
    ) -> Arc<ClaimRelease> {
        Arc::new(ClaimRelease {
            settings,
            clients,
            scopes,
            consents,
            people,
            said: Mutex::default(),
        })
    }

    /// `firstProblem()`: the DID to release, or the code and why not; no
    /// code where nobody asked for it.
    fn did_for(
        &self,
        of: &Released<'_>,
    ) -> Result<String, Option<(ErrorCode, String)>> {
        let (who, client) = (of.username.trim(), of.client_id.trim());
        let asked = of.scope.split_whitespace().any(|one| one == DID);
        if !self.settings.value_of("oauth2.didClaim").as_bool()
            || !asked
            || who.is_empty()
            || client.is_empty()
        {
            return Err(None);
        }
        let no = |code, why: &str| Err(Some((code, why.to_string())));
        if !self.scopes.declares(client, DID) {
            return no(
                codes::STS_OAUTH_0972,
                "the client does not declare the did scope on \
                 oauthAllowedScope",
            );
        }
        let registered = self.clients.load(client).record.fields;
        let subject = crate::js::string_of(registered.get("oauthSubjectType"));
        let subject = subject.trim();
        if !matches!(subject, "" | "public")
            && !self.clients.did_claim_with_pairwise_of(client)
        {
            let why = format!(
                "the client uses {subject} subject identifiers and does not \
                 set oauthDidClaimWithPairwise TRUE"
            );
            return Err(Some((codes::STS_OAUTH_0974, why)));
        }
        if self.people.is_disabled(who) {
            return no(codes::STS_OAUTH_0976, "the account is disabled");
        }
        let own = self.consents.consents_of(who);
        if !own
            .iter()
            .any(|one| one.client == client && one.scope == DID)
        {
            return no(
                codes::STS_OAUTH_0973,
                "the person has not consented to the did scope for this \
                 client themselves",
            );
        }
        match self.people.preferred_did(who) {
            did if did.starts_with("did:") => Ok(did),
            _ => no(
                codes::STS_OAUTH_0975,
                "the person has no preferred DID they proved",
            ),
        }
    }

    /// Both layers over the claims of one answer.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn finish(&self, claims: &mut Map<String, Json>, of: &Released<'_>) {
        let named = claims
            .get_mut("_claim_names")
            .and_then(Json::as_object_mut)
            .and_then(|names| names.shift_remove(DID));
        if claims.shift_remove(DID).or(named).is_some() {
            self.say(codes::STS_OAUTH_0977, of, || {
                "a claim named did from another layer was removed; the name \
                 is released only as the DID claim"
                    .into()
            });
        }
        match self.did_for(of) {
            Ok(did) => {
                claims.insert(DID.into(), Json::from(did));
            }
            Err(Some((code, why))) => self.say(code, of, || {
                format!(
                    "the did claim was left out for client \"{}\": {why}",
                    of.client_id
                )
            }),
            Err(None) => {}
        }
        let tagged = claims.keys().any(|key| key.contains('#'));
        if !of.locales.is_empty() || tagged {
            let stored = self.people.localized_claims(of.username);
            let doc = claim_locales::parse_stored(&stored);
            claim_locales::select(claims, of.locales, &doc);
        }
    }

    /// `note()`: one omission's line, at most once a client and code in
    /// [`SAID_EVERY_MS`].
    fn say(
        &self,
        code: ErrorCode,
        of: &Released<'_>,
        what: impl Fn() -> String,
    ) {
        let now = chrono::Utc::now().timestamp_millis();
        let key = (code.as_str(), of.client_id.to_string());
        {
            let mut said =
                self.said.lock().unwrap_or_else(PoisonError::into_inner);
            let last = said.get(&key).copied();
            if last.is_some_and(|last| now - last < SAID_EVERY_MS) {
                return;
            }
            if last.is_none() && said.len() >= SAID_MOST {
                said.clear();
            }
            said.insert(key, now);
        }
        tracing::info!("{}oauth2: {}: {}.", tag(code), of.place, what());
    }
}
