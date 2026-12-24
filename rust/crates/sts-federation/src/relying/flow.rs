// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A SIGN-IN IN FLIGHT: what is kept between the request a partner was sent
//! and its answer, and what is kept while the person does something else
//! first. The rows are Node's, name for name, so a store both have written
//! reads the same.
//!
//! A handle is a browser's to hold and never this store's: a row is filed
//! under the handle's digest. A nonce is kept as a digest for the same
//! reason.

use serde::{Deserialize, Serialize};
use serde_json::Value as Json;
use sts_crypto::{b64, random, secrets, CryptoResult};

use super::fapi::ProofKey;
use super::sign_in::SignIn;
use crate::record::Record;

/// What `nonce` holds: the value itself is a digest beside it.
pub const NONCE_IS_A_DIGEST: &str = "sts:nonce-kept-as-a-digest (#2866)";

/// How early an authentication may be of a sign-in that asked for a fresh
/// one (`FRESH_SIGN_IN_SKEW_S`).
fn fresh_skew() -> f64 {
    crate::surface::number("FRESH_SIGN_IN_SKEW_S")
}

/// One row of `federation_sp.contexts`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Flow {
    pub started_at: f64,
    pub expires: f64,
    /// Empty for a sign-in; `link`, `stepup`, `profile` for one held
    /// between two steps.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub kind: String,
    /// The relationship.
    pub id: String,
    pub protocol: String,
    pub return_to: String,
    pub authn_pending: String,
    /// When a fresh sign-in was asked for, in seconds; 0 where none was.
    pub reauth_asked_at: f64,
    pub application: String,
    pub login_hint: String,
    pub nonce: String,
    pub nonce_digest: String,
    pub pkce_verifier: String,
    pub pkce_challenge: String,
    /// The ID of the AuthnRequest that was sent.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub request_id: String,
    /// The cookie that says which browser started it, and its value's hash.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub browser_cookie: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub browser_binding: String,
    /// The endpoints the partner's discovery document named at the start.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub discovered: Option<Json>,
    /// What a FAPI 2.0 sign-in binds its access token to, and the nonce the
    /// partner last asked its proofs to carry.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fapi_key: Option<ProofKey>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub fapi_nonce: String,
    /// The issuer a person's identifier led to (`kind` is `webfinger`).
    #[serde(skip_serializing_if = "String::is_empty")]
    pub issuer: String,
    /// A request object (`kind` is `request-object`), for the partner to
    /// fetch.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub jwt: String,
    /// Who is linking or registering through the portal.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connect: Option<Json>,
    /// The session a sign-out is about (`kind` is `wsfed-signout`).
    #[serde(skip_serializing_if = "String::is_empty")]
    pub session_id: String,
    // Of a held answer.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub username: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub link: String,
    #[serde(skip_serializing_if = "is_zero")]
    pub link_started_at: f64,
    #[serde(skip_serializing_if = "is_zero")]
    pub step_started_at: f64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub binding_hash: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<SignIn>,
    // Of a newcomer who is asked for what their entry lacks (`kind` is
    // `profile`): the attributes, how often they were answered wrongly, the
    // form's token and what was wrong last.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub asked: Vec<String>,
    #[serde(skip_serializing_if = "is_zero")]
    pub attempts: f64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub csrf: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub problem: String,
}

fn is_zero(n: &f64) -> bool {
    *n == 0.0
}

/// A flow, and the handle it is held under.
#[derive(Debug, Clone)]
pub struct Started {
    pub handle: String,
    pub flow: Flow,
    /// The nonce, which only the request to the partner carries.
    pub nonce: String,
}

impl Flow {
    /// A new sign-in through a relationship, with its PKCE pair.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn begin(record: &Record) -> CryptoResult<Flow> {
        let verifier = b64::encode(&random::random_bytes(32)?);
        Ok(Flow {
            id: record.id().to_string(),
            protocol: record.protocol().to_string(),
            nonce: NONCE_IS_A_DIGEST.to_string(),
            pkce_challenge: secrets::credential_digest(&verifier)?,
            pkce_verifier: verifier,
            ..Flow::default()
        })
    }

    /// Gives the flow a handle, and a nonce where the partner is to answer
    /// with an ID Token.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn start(mut self, nonce: bool) -> CryptoResult<Started> {
        let handle = new_handle()?;
        let mut sent = String::new();
        if nonce {
            sent = format!("n-{}", b64::encode(&random::random_bytes(16)?));
            self.nonce_digest = secrets::credential_digest(&sent)?;
        }
        Ok(Started {
            handle,
            flow: self,
            nonce: sent,
        })
    }

    /// `expectsNonce(context)`.
    // A hot path: no span.
    pub fn expects_nonce(&self) -> bool {
        !self.nonce_digest.is_empty()
            || (!self.nonce.is_empty() && self.nonce != NONCE_IS_A_DIGEST)
    }

    /// `nonceMatches(context, presented)`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn nonce_matches(&self, presented: &Json) -> bool {
        let Some(presented) = presented.as_str().filter(|n| !n.is_empty())
        else {
            return false;
        };
        if !self.expects_nonce() {
            return false;
        }
        let held = match self.nonce_digest.as_str() {
            "" => secrets::credential_digest(&self.nonce),
            held => Ok(held.to_string()),
        };
        match (held, secrets::credential_digest(presented)) {
            (Ok(held), Ok(sent)) => {
                secrets::constant_time_equals(held.as_bytes(), sent.as_bytes())
            }
            _ => false,
        }
    }

    /// `partnerIgnoredFreshSignIn()`: a fresh sign-in was asked for, and
    /// the partner says it authenticated the person before that.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn ignored_fresh(&self, authenticated_at: f64) -> bool {
        self.reauth_asked_at > 0.0
            && authenticated_at > 0.0
            && authenticated_at < self.reauth_asked_at - fresh_skew()
    }
}

/// `fed-` and a random value.
#[tracing::instrument(level = "debug")]
pub fn new_handle() -> CryptoResult<String> {
    Ok(format!("fed-{}", b64::encode(&random::random_bytes(18)?)))
}

/// Whether a text could be a handle at all.
// A hot path: no span.
pub fn is_handle(text: &str) -> bool {
    text.strip_prefix("fed-").is_some_and(|rest| {
        (1..=64).contains(&rest.len())
            && rest
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    })
}

/// Whether a text could be the id of a sign-in step.
// A hot path: no span.
pub fn is_step(text: &str) -> bool {
    (1..=64).contains(&text.len())
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// `bindingHashOf(value)`, compared with what the row holds.
#[tracing::instrument(level = "debug", skip_all)]
pub fn same_browser(presented: &str, held: &str) -> bool {
    !presented.is_empty()
        && !held.is_empty()
        && secrets::credential_digest(presented).is_ok_and(|hash| {
            secrets::constant_time_equals(hash.as_bytes(), held.as_bytes())
        })
}

/// `returnToOf(raw)`: a path of this service, or nothing.
#[tracing::instrument(level = "debug", skip_all)]
pub fn return_to(raw: &str) -> String {
    let bad = !raw.starts_with('/')
        || raw[1..].starts_with('/')
        || raw
            .chars()
            .any(|c| c == '\\' || c <= '\u{1f}' || c == '\u{7f}');
    if raw.is_empty() {
        return String::new();
    }
    if bad {
        tracing::warn!(
            "federation: refused a returnTo that is not a path on this \
             service. The sign-in continues and ends on the result page \
             instead."
        );
        return String::new();
    }
    raw.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_return_address_is_a_path_here() {
        assert_eq!(return_to("/portal?a=b"), "/portal?a=b");
        for bad in ["", "https://x", "//x", "/\\x", "/a\nb", "portal", "é"] {
            assert_eq!(return_to(bad), "", "{bad}");
        }
    }

    #[test]
    fn a_nonce_is_kept_as_a_digest_and_matches_itself_alone() {
        let started = Flow::default().start(true).unwrap();
        let kept = serde_json::to_string(&started.flow).unwrap();
        assert!(!kept.contains(&started.nonce));
        assert!(started.flow.nonce_matches(&json!(started.nonce)));
        for other in [json!("n-x"), json!(""), json!(null), json!(["a"])] {
            assert!(!started.flow.nonce_matches(&other));
        }
        let none = Flow::default().start(false).unwrap().flow;
        assert!(!none.nonce_matches(&json!("")));
    }

    #[test]
    fn an_old_authentication_does_not_answer_a_fresh_request() {
        let flow = Flow {
            reauth_asked_at: 1_000_000.0,
            ..Flow::default()
        };
        assert!(flow.ignored_fresh(1_000_000.0 - 100_000.0));
        assert!(!flow.ignored_fresh(1_000_001.0));
        assert!(!Flow::default().ignored_fresh(5.0));
    }
}
