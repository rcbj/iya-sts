// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE `did` CLAIM (`oauth-oidc/did_claim.ts`, #693): the DID a person
//! proved and prefers, in an ID Token and at UserInfo, only where every
//! condition holds. It is decided last: a claim of the name that any other
//! layer made is taken out first, so the name says this and nothing else.
//!
//! A person's DIDs and their consent are other modules', asked through
//! [`DidFacts`], which the service fills in. **An empty slot releases
//! nothing**, and what another layer put under the name still goes.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use serde_json::{json, Map, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;

/// The claim, and the scope that asks for it.
const DID: &str = "did";
/// One line for a client and a reason in this long.
const LOG_EVERY_MS: i64 = 10 * 60 * 1000;
const LOG_KEYS_MAX: usize = 1000;

/// What the decision reads, of the ambient realm.
pub trait DidFacts: Send + Sync {
    /// `oauth2.didClaim`.
    fn enabled(&self) -> bool;
    /// Whether the client may ask for the scope (`scopePolicy.declares()`).
    fn declares(&self, client: &str, scope: &str) -> bool;
    /// The client's registered `subject_type`, or empty.
    fn subject_type(&self, client: &str) -> String;
    /// Whether a client whose subjects are not public takes it all the same.
    fn with_pairwise(&self, client: &str) -> bool;
    /// An account that cannot be read is disabled.
    fn is_disabled(&self, username: &str) -> bool;
    /// Whether the person consented to this themselves.
    fn consented(&self, username: &str, client: &str, scope: &str) -> bool;
    /// The DID they proved and prefer, or empty.
    fn preferred(&self, username: &str) -> String;
}

/// Whose claim it is, and who is told.
#[derive(Debug, Clone, Copy)]
pub struct Asked<'a> {
    pub username: &'a str,
    pub client: &'a str,
    /// The scope that was granted.
    pub scope: &'a str,
}

/// Why it is not released. No code where nobody asked for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Withheld {
    pub code: Option<ErrorCode>,
    pub why: String,
}

/// The claim as the ID Token and UserInfo add it.
#[derive(Default)]
pub struct DidClaim {
    /// Filled once, by the service, after the DIDs are there.
    pub facts: OnceLock<Arc<dyn DidFacts>>,
    // realm: only which log lines were said.
    logged: Mutex<HashMap<String, i64>>,
}

impl DidClaim {
    /// `decide()`: the DID, or the first reason there is none.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn decide(&self, asked: &Asked<'_>) -> Result<String, Withheld> {
        let no = |code: Option<ErrorCode>, why: &str| {
            let why = why.to_string();
            Err(Withheld { code, why })
        };
        let Some(facts) = self.facts.get() else {
            let why = "nothing here says whose DID it is".to_string();
            return Err(Withheld { code: None, why });
        };
        if !facts.enabled() {
            return no(None, "oauth2.didClaim is off");
        }
        let (username, client) = (asked.username.trim(), asked.client.trim());
        let granted = asked.scope.split_whitespace().any(|one| one == DID);
        if !granted || username.is_empty() || client.is_empty() {
            return no(None, "the did scope was not granted");
        }
        if !facts.declares(client, DID) {
            return no(
                Some(codes::STS_OAUTH_0972),
                "the client does not declare the did scope on \
                 oauthAllowedScope",
            );
        }
        let kind = facts.subject_type(client);
        let public = kind.is_empty() || kind == "public";
        if !public && !facts.with_pairwise(client) {
            return no(
                Some(codes::STS_OAUTH_0974),
                &format!(
                    "the client uses {kind} subject identifiers and does not \
                     set oauthDidClaimWithPairwise TRUE"
                ),
            );
        }
        if facts.is_disabled(username) {
            let code = Some(codes::STS_OAUTH_0976);
            return no(code, "the account is disabled");
        }
        if !facts.consented(username, client, DID) {
            return no(
                Some(codes::STS_OAUTH_0973),
                "the person has not consented to the did scope for this \
                 client themselves",
            );
        }
        match facts.preferred(username) {
            none if none.is_empty() => no(
                Some(codes::STS_OAUTH_0975),
                "the person has no preferred DID they proved",
            ),
            did => Ok(did),
        }
    }

    /// `apply()`: after every other claim. `place` is what the claims are
    /// of, for the log.
    #[tracing::instrument(level = "debug", skip(self, target))]
    pub fn apply(
        &self,
        target: &mut Map<String, Json>,
        asked: &Asked<'_>,
        place: &str,
    ) {
        let beneath = target.shift_remove(DID).is_some();
        let names = target.get_mut("_claim_names");
        let named = names
            .and_then(Json::as_object_mut)
            .is_some_and(|names| names.shift_remove(DID).is_some());
        if beneath || named {
            self.note(codes::STS_OAUTH_0977, asked.client, || {
                format!(
                    "{place}: a claim named did from another layer was \
                     removed; the name is released only as the DID claim."
                )
            });
        }
        match self.decide(asked) {
            Ok(did) => {
                target.insert(DID.to_string(), json!(did));
            }
            Err(Withheld {
                code: Some(code),
                why,
            }) => self.note(code, asked.client, || {
                format!(
                    "{place}: the did claim was left out for client \"{}\": \
                     {why}.",
                    asked.client
                )
            }),
            Err(_) => {}
        }
    }

    /// Said once in a while for a client and a reason: every token of a
    /// client that is set up wrongly would say it.
    fn note(
        &self,
        code: ErrorCode,
        client: &str,
        message: impl FnOnce() -> String,
    ) {
        let now = sts_core::time::now_ms_f64() as i64;
        let realm = sts_core::realm::current_id();
        let key = format!("{} {realm} {client}", code.as_str());
        {
            let logged = self.logged.lock();
            let mut logged = logged.unwrap_or_else(PoisonError::into_inner);
            match logged.get(&key) {
                Some(last) if now - last < LOG_EVERY_MS => return,
                None if logged.len() >= LOG_KEYS_MAX => logged.clear(),
                _ => {}
            }
            logged.insert(key, now);
        }
        tracing::info!("{}oauth2: {}", tag(code), message());
    }
}
