// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A PASSWORD TAKEN AWAY, AND THE LINK THAT SETS ANOTHER: `credentials.ts`'s
//! `removePassword()`, `issuePasswordReset()` and `consumePasswordReset()`.
//!
//! The token is answered once and is never logged; the entry keeps its hash,
//! when it ends and who issued it. The checking and the spending of a link
//! belong to the pages that take one, and are not here.

use serde_json::json;
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_crypto::secrets::ScryptCost;

use super::{errors, trimmed, Credentials};
use crate::js;
use crate::Verdict;

/// Another password written while one is taken away is the one to take away
/// then. More rounds than this is a loop, not a race.
const ROUNDS: usize = 5;

/// The least a reset link lives, in minutes.
const LEAST_MINUTES: f64 = 1.0;
const MINUTE_MS: f64 = 60_000.0;

impl Credentials {
    /// `removePassword(username)`: nothing verifies against the entry until
    /// a password is set again. The one removed joins the history the
    /// policy keeps, so it cannot be chosen next.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn remove_password(&self, username: &str) -> Verdict {
        let name = trimmed(username);
        if name.is_empty() {
            return errors(
                codes::STS_AUTHN_0058,
                "Name the person whose password to remove.".into(),
            );
        }
        let Some(directory) = self.d.directory.clone() else {
            return errors(
                codes::STS_AUTHN_0059,
                "No credential store is installed, so a password cannot be \
                 removed."
                    .into(),
            );
        };
        if !self.entry_exists(&name) {
            return errors(
                codes::STS_AUTHN_0061,
                format!(
                    "There is nobody called \"{name}\" in this realm's \
                     directory."
                ),
            );
        }
        let failed = |why: &str| {
            tracing::error!(
                "{}credentials: removing the password of {} failed: {}",
                tag(codes::STS_AUTHN_0169),
                name,
                why
            );
            errors(
                codes::STS_AUTHN_0169,
                format!(
                    "The password of {name} could not be removed from their \
                     entry."
                ),
            )
        };
        for _ in 0..ROUNDS {
            // A password that cannot be read is not "none held".
            let current = match directory.read_password(&name) {
                Ok(held) => held.unwrap_or_default(),
                Err(e) => return failed(&e),
            };
            if current.is_empty() {
                return Verdict::of(json!({ "ok": true, "username": name,
                                           "removed": false }));
            }
            let earlier = match directory.read_password_history(&name) {
                Ok(held) => held,
                Err(e) => return failed(&e),
            };
            let profile = self.d.policies.password_profile_for(&name, "");
            let mut history = Vec::new();
            if sts_crypto::secrets::is_hashed_secret(&current) {
                history.push(self.d.policies.password_history_value(&current));
            }
            history.extend(earlier);
            let keep = js::number_opt(profile.get("history"));
            history.truncate(if keep > 0.0 { keep as usize } else { 0 });
            match directory.clear_password(&name, &current, &history) {
                Ok(Some(true)) => {
                    tracing::info!(
                        "credentials: the password of {} was removed. \
                         Nothing verifies against their entry until a new \
                         one is set.",
                        name
                    );
                    return Verdict::of(json!({ "ok": true,
                        "username": name, "removed": true }));
                }
                // Another was written since it was read.
                Ok(None) => {}
                Ok(Some(false)) => return failed("nothing was written"),
                Err(e) => return failed(&e),
            }
        }
        failed("it was changed at every attempt")
    }

    /// `issuePasswordReset(username, { source })`: `{ ok, username, token,
    /// expires, expiresAt }`. `by_themselves` is the forgot-password form;
    /// else an operator issued it, which the recovery question asks when
    /// the link is spent (#724).
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn issue_password_reset(
        &self,
        username: &str,
        by_themselves: bool,
    ) -> Verdict {
        let name = trimmed(username);
        if name.is_empty() {
            return errors(
                codes::STS_AUTHN_0058,
                "Name the person to issue a password reset link for.".into(),
            );
        }
        let Some(directory) = self.d.directory.clone() else {
            return errors(
                codes::STS_AUTHN_0059,
                "No credential store is installed, so a password reset link \
                 cannot be issued."
                    .into(),
            );
        };
        if !self.entry_exists(&name) {
            return errors(
                codes::STS_AUTHN_0061,
                format!(
                    "There is nobody called \"{name}\" in this realm's \
                     directory."
                ),
            );
        }
        let minutes = js::number_opt(Some(
            &self.d.env.setting("security.passwordResetTtlMinutes"),
        ));
        // `max` answers the other where one is not a number.
        let lives = minutes.max(LEAST_MINUTES) * MINUTE_MS;
        let expires = (self.now() + lives) as i64;
        let made = sts_crypto::random::random_token(None).and_then(|token| {
            let cost =
                ScryptCost::asked(|key| self.d.env.setting(key).as_i64());
            sts_crypto::secrets::hash_secret(&token, cost)
                .map(|hash| (token, hash))
        });
        let written = made.map_err(|e| e.to_string()).and_then(|(token, h)| {
            directory
                .write_password_reset_link(
                    &name,
                    Some(ResetLink {
                        hash: h,
                        expires_ms: expires,
                        source: if by_themselves { "self" } else { "operator" },
                    }),
                )
                .map(|done| done.then_some(token))
        });
        let token = match written {
            Ok(Some(token)) => token,
            other => {
                tracing::error!(
                    "{}credentials: a password reset link for {} could not \
                     be written: {}",
                    tag(codes::STS_AUTHN_0164),
                    name,
                    other.err().unwrap_or_default()
                );
                return errors(
                    codes::STS_AUTHN_0164,
                    format!(
                        "The password reset link could not be written onto \
                         {name}'s entry."
                    ),
                );
            }
        };
        let until = sts_pki::foreign::iso_ms(expires);
        tracing::info!(
            "credentials: a password reset link was issued for {}, valid \
             until {}. It is shown ONCE and stored only as a hash.",
            name,
            until
        );
        Verdict::of(json!({ "ok": true, "username": name, "token": token,
            "expires": expires, "expiresAt": until }))
    }

    /// `consumePasswordReset(username)`: the link outstanding, if any, is
    /// no longer one. Whether the entry was written.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn consume_password_reset(&self, username: &str) -> bool {
        let name = trimmed(username);
        let Some(directory) = self.d.directory.as_ref() else {
            return false;
        };
        if name.is_empty() {
            return false;
        }
        directory
            .write_password_reset_link(&name, None)
            .unwrap_or_else(|e| {
                tracing::error!(
                    "{}credentials: the password reset link of {} could not \
                     be cleared: {}",
                    tag(codes::STS_AUTHN_0164),
                    name,
                    e
                );
                false
            })
    }
}

/// What the entry keeps of a password reset link.
#[derive(Clone)]
pub struct ResetLink {
    /// The token's hash, never the token.
    pub hash: String,
    pub expires_ms: i64,
    /// Who issued it: `self` or `operator`.
    pub source: &'static str,
}
