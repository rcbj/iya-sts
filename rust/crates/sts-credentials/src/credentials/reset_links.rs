// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A PASSWORD TAKEN AWAY, AND THE LINK THAT SETS ANOTHER: `credentials.ts`'s
//! `removePassword()`, `issuePasswordReset()` and `consumePasswordReset()`.
//!
//! The token is answered once and is never logged; the entry keeps its hash,
//! when it ends and who issued it. **A LINK IS GOOD ONCE, AT EVERY NODE**:
//! the page claims it ([`Credentials::spend_password_reset`]) before a
//! password is written, and takes it off the entry only as the link it
//! claimed ([`Credentials::finish_password_reset`]).

use serde_json::json;
use sts_cluster::scheduler::{Claim, ClaimRefused};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::realm;
use sts_crypto::secrets::ScryptCost;

use super::{coded, errors, trimmed, Credentials};
use crate::js;
use crate::Verdict;

/// Another password written while one is taken away is the one to take away
/// then. More rounds than this is a loop, not a race.
const ROUNDS: usize = 5;

/// The least a reset link lives, in minutes.
const LEAST_MINUTES: f64 = 1.0;
const MINUTE_MS: f64 = 60_000.0;
/// The claim of a link, as Node makes it.
const SCOPE: &str = "credentials.password-reset";
/// Past the link's own end, for clocks that differ.
const SKEW_MS: f64 = 60_000.0;

fn no(code: ErrorCode, reason: &str) -> Verdict {
    coded(code, json!({ "ok": false, "reason": reason }))
}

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

    /// `checkPasswordReset(username, token)`: the link the entry holds where
    /// it is this one and stands. The reason is for the log and the audit
    /// row: whoever typed it is told one thing whatever was wrong.
    #[tracing::instrument(level = "debug", skip(self, token))]
    pub fn check_password_reset(
        &self,
        username: &str,
        token: &str,
    ) -> Result<ResetLink, Verdict> {
        let name = trimmed(username);
        if name.is_empty() || token.is_empty() {
            return Err(no(codes::STS_AUTHN_0168, "incomplete"));
        }
        let Some(directory) = self.d.directory.as_ref() else {
            return Err(no(codes::STS_AUTHN_0059, "no-store"));
        };
        let held = match directory.read_password_reset_link(&name) {
            Ok(Some(held)) if !held.hash.is_empty() => held,
            Ok(_) => return Err(no(codes::STS_AUTHN_0165, "none-issued")),
            Err(e) => {
                tracing::error!(
                    "{}credentials: the password reset link of {name} could \
                     not be read: {e}",
                    tag(codes::STS_AUTHN_0165)
                );
                return Err(no(codes::STS_AUTHN_0165, "none-issued"));
            }
        };
        if held.expires_ms as f64 <= self.now() {
            return Err(no(codes::STS_AUTHN_0166, "expired"));
        }
        if !sts_crypto::secrets::verify_secret(token, &held.hash) {
            return Err(no(codes::STS_AUTHN_0167, "mismatch"));
        }
        Ok(held)
    }

    /// `spendPasswordReset(username, token)`: the link claimed. Whoever does
    /// not finish gives it back ([`Credentials::release_link`]), so that it
    /// works again.
    #[tracing::instrument(level = "debug", skip(self, token, link))]
    pub async fn spend_password_reset(
        &self,
        username: &str,
        token: &str,
        link: &ResetLink,
    ) -> Result<Claim, Verdict> {
        let name = trimmed(username);
        let value = format!("{name}\n{token}");
        let left = link.expires_ms as f64 - self.now();
        let ttl = (left + SKEW_MS).max(SKEW_MS);
        let here = realm::current_id();
        match self.d.claims.claim(SCOPE, &value, &here, ttl).await {
            Ok(claim) => Ok(claim),
            Err(ClaimRefused::Held) => {
                tracing::warn!(
                    "credentials: a password-reset link for {name} was \
                     REFUSED: another request is spending it or has spent \
                     it, on this node or another."
                );
                Err(no(codes::STS_AUTHN_0183, "spent"))
            }
            Err(ClaimRefused::Store(why)) => {
                tracing::error!(
                    "{}credentials: a password-reset link for {name} could \
                     not be proved unspent ({why}), so it was refused.",
                    tag(codes::STS_AUTHN_0182)
                );
                Err(no(codes::STS_AUTHN_0182, "store"))
            }
        }
    }

    /// `releaseLink(handle)`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn release_link(&self, claim: &Claim) {
        self.d.claims.release(&claim.handle).await;
    }

    /// The link that was spent taken off the entry: false where the entry
    /// holds another by now, which an administrator issued meanwhile.
    #[tracing::instrument(level = "debug", skip(self, link))]
    pub fn finish_password_reset(
        &self,
        username: &str,
        link: &ResetLink,
    ) -> bool {
        let name = trimmed(username);
        let Some(directory) = self.d.directory.as_ref() else {
            return false;
        };
        let taken = directory.take_password_reset_link(&name, &link.hash);
        taken.unwrap_or_else(|e| {
            tracing::error!(
                "{}credentials: the password reset link of {name} could not \
                 be cleared: {e}",
                tag(codes::STS_AUTHN_0164)
            );
            false
        })
    }
}

/// What the entry keeps of a password reset link.
/// It has the hash, so it has no `Debug`.
#[derive(Clone)]
pub struct ResetLink {
    /// The token's hash, never the token.
    pub hash: String,
    pub expires_ms: i64,
    /// Who issued it: `self` or `operator`.
    pub source: &'static str,
}
