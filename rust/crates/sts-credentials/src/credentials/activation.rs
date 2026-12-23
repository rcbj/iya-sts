// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE LINK THAT SETS A NEW ACCOUNT UP: `credentials.ts`'s
//! `issueActivation()`, `checkActivation()`, `consumeActivation()` and
//! `noteActivationRecovery()`.
//!
//! The token is answered once and is never logged; the entry keeps its hash
//! and when it ends. A link lets somebody CREATE a credential and signs
//! nobody in. That one link is spent by one request, on any node, is the
//! claim's business: the door that takes the link holds it
//! (`family_account/activation.rs`).

use serde_json::json;
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_crypto::secrets::ScryptCost;

use super::{errors, trimmed, Credentials};
use crate::js;
use crate::webauthn::policy::WebauthnPolicy;
use crate::Verdict;

/// The least an activation link lives, in minutes.
const LEAST_MINUTES: f64 = 1.0;
const MINUTE_MS: f64 = 60_000.0;

/// What the entry keeps of an activation link.
#[derive(Clone, Debug, PartialEq)]
pub struct ActivationLink {
    /// The token's hash, never the token.
    pub hash: String,
    /// When it ends, in milliseconds; 0 where the entry does not say.
    pub expires_ms: i64,
}

fn no(code: ErrorCode, reason: &str) -> Verdict {
    Verdict::coded(code, json!({ "ok": false, "reason": reason }))
}

impl Credentials {
    fn activation_ttl_ms(&self) -> f64 {
        let minutes = js::number_opt(Some(
            &self.d.env.setting("security.activationTtlMinutes"),
        ));
        // `max` answers the other where one is not a number.
        minutes.max(LEAST_MINUTES) * MINUTE_MS
    }

    /// `issueActivation(username)`: `{ ok, username, token, expires,
    /// expiresAt }`. Another takes the place of the one outstanding.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn issue_activation(&self, username: &str) -> Verdict {
        let name = trimmed(username);
        if name.is_empty() {
            return errors(
                codes::STS_AUTHN_0058,
                "Name the person to issue a link for.".into(),
            );
        }
        let Some(directory) = self.d.directory.clone() else {
            return errors(
                codes::STS_AUTHN_0059,
                "No credential store is installed, so an activation link \
                 cannot be issued."
                    .into(),
            );
        };
        let expires = (self.now() + self.activation_ttl_ms()) as i64;
        let made = sts_crypto::random::random_token(None).and_then(|token| {
            let cost =
                ScryptCost::asked(|key| self.d.env.setting(key).as_i64());
            sts_crypto::secrets::hash_secret(&token, cost)
                .map(|hash| (token, hash))
        });
        let written = made.map_err(|e| e.to_string()).and_then(|(token, h)| {
            let link = ActivationLink {
                hash: h,
                expires_ms: expires,
            };
            directory
                .write_activation(&name, Some(link))
                .map(|done| done.then_some(token))
        });
        let token = match written {
            Ok(Some(token)) => token,
            Ok(None) => {
                return errors(
                    codes::STS_AUTHN_0061,
                    format!(
                        "There is nobody called \"{name}\" in this realm's \
                         directory. A person is provisioned first — through \
                         /admin-api, SCIM or an LDAP add — and activated \
                         after."
                    ),
                )
            }
            Err(e) => {
                tracing::error!(
                    "{}credentials: writing an activation token for {} \
                     failed: {}",
                    tag(codes::STS_AUTHN_0101),
                    name,
                    e
                );
                return errors(
                    codes::STS_AUTHN_0101,
                    format!("The credential store refused the write: {e}"),
                );
            }
        };
        let until = sts_pki::foreign::iso_ms(expires);
        tracing::info!(
            "credentials: an activation link was issued for {}, valid until \
             {}. It is shown to the caller ONCE and stored only as a hash — \
             this service cannot produce it again, only replace it.",
            name,
            until
        );
        Verdict::of(json!({ "ok": true, "username": name, "token": token,
            "expires": expires, "expiresAt": until }))
    }

    /// `checkActivation(username, token)`: `{ ok, reason, expires }`. The
    /// reason is for the log alone: a caller is told one thing whatever was
    /// wrong, or it would learn which names are worth trying.
    #[tracing::instrument(level = "debug", skip(self, token))]
    pub fn check_activation(&self, username: &str, token: &str) -> Verdict {
        let name = trimmed(username);
        if name.is_empty() || token.is_empty() {
            return no(codes::STS_AUTHN_0096, "incomplete");
        }
        let Some(directory) = self.d.directory.as_ref() else {
            return no(codes::STS_AUTHN_0059, "no-store");
        };
        let held = match directory.read_activation(&name) {
            Ok(Some(held)) => held,
            Ok(None) => return no(codes::STS_AUTHN_0098, "none-issued"),
            Err(e) => {
                tracing::error!(
                    "{}credentials: reading the activation token for {} \
                     failed: {}",
                    tag(codes::STS_AUTHN_0097),
                    name,
                    e
                );
                return no(codes::STS_AUTHN_0097, "store-error");
            }
        };
        if self.has_run_out(&held) {
            return Verdict::coded(
                codes::STS_AUTHN_0099,
                json!({ "ok": false, "reason": "expired", "expired": true }),
            );
        }
        if !sts_crypto::secrets::verify_secret(token, &held.hash) {
            return no(codes::STS_AUTHN_0100, "mismatch");
        }
        Verdict::of(json!({ "ok": true, "reason": "valid",
                            "expires": held.expires_ms }))
    }

    fn has_run_out(&self, link: &ActivationLink) -> bool {
        link.expires_ms != 0 && link.expires_ms as f64 <= self.now()
    }

    /// `consumeActivation(username)`, when the setup FINISHES and not when
    /// the link is opened. Whether the entry was written.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn consume_activation(&self, username: &str) -> bool {
        let name = trimmed(username);
        let Some(directory) = self.d.directory.as_ref() else {
            return false;
        };
        if let Err(e) = directory.write_activation(&name, None) {
            tracing::error!(
                "{}credentials: the activation token for {} could not be \
                 cleared: {}",
                tag(codes::STS_AUTHN_0102),
                name,
                e
            );
            return false;
        }
        tracing::info!(
            "credentials: the activation link for {} was spent and is now \
             invalid.",
            name
        );
        true
    }

    /// How long the link outstanding still lives, in milliseconds; 0 where
    /// there is none or it does not say.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn activation_remaining_ms(&self, username: &str) -> f64 {
        let held = self.activation_of(username);
        held.filter(|h| h.expires_ms != 0)
            .map_or(0.0, |h| h.expires_ms as f64 - self.now())
    }

    fn activation_of(&self, username: &str) -> Option<ActivationLink> {
        let directory = self.d.directory.as_ref()?;
        match directory.read_activation(&trimmed(username)) {
            Ok(held) => held,
            Err(e) => {
                tracing::error!(
                    "{}credentials: an activation token could not be read: \
                     {}",
                    tag(codes::STS_AUTHN_0097),
                    e
                );
                None
            }
        }
    }

    /// `noteActivationRecovery(username)`: a link issued to somebody who
    /// held a passkey BEFORE it is a recovery, and is recorded as one.
    /// Whether one was.
    #[tracing::instrument(level = "debug", skip(self, rules))]
    pub fn note_activation_recovery(
        &self,
        rules: &WebauthnPolicy,
        username: &str,
    ) -> bool {
        let issued_at = self
            .activation_of(username)
            .filter(|held| held.expires_ms != 0)
            .map_or(0.0, |h| h.expires_ms as f64 - self.activation_ttl_ms());
        let before = issued_at > 0.0
            && self.keys_of(username).iter().any(|key| {
                let at = js::number_opt(key.get("enrolledAt"));
                at > 0.0 && at < issued_at
            });
        before && self.note_recovery(rules, username, "activation")
    }
}
