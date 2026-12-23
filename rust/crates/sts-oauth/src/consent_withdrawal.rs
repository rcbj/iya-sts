// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A CONSENT WITHDRAWN (`common/consent.ts`, #172): the instant written on
//! the person's entry (`oauthConsentWithdrawn`), the consent taken off it,
//! and every access and refresh token issued under it revoked, a refresh
//! token with its whole grant. [`ConsentRegister::refresh_refusal`] is the
//! enforcement: it asks the directory at every refresh, so a token the walk
//! never saw, one minted on another node at that instant, is refused at its
//! first use, and a consent given again revives none.
//!
//! An application's GLOBAL consent is withdrawn for everybody but those who
//! agreed to the scope themselves ([`TokenEndpoint::withdraw_global_consent`]);
//! its entry is the caller's to write.

use std::collections::HashMap;

use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};

use crate::consent::{Agreed, ConsentRegister, USER_ATTRIBUTE};
use crate::grant_signals::Act;
use crate::token_endpoint::TokenEndpoint;

/// The attribute that holds a person's withdrawals, one per application
/// and scope: only the latest can refuse anything.
pub const WITHDRAWN_ATTRIBUTE: &str = "oauthConsentWithdrawn";

/// Which of a person's consents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Withdrawing<'a> {
    /// `revoke()`: one scope for one application.
    Scope { client: &'a str, scope: &'a str },
    /// `revokeApplication()`: everything one application holds.
    Application(&'a str),
    /// `forget()`: everything they agreed to.
    Everything,
}

/// What a withdrawal did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Withdrawn {
    /// The person's name in the directory.
    pub key: String,
    pub removed: usize,
    pub revoked: usize,
    pub at: String,
    pub message: String,
}

/// Whose tokens a withdrawal reaches.
#[derive(Debug, Clone, Copy)]
enum Whose<'a> {
    Person(&'a str),
    /// Everybody's who did not agree to one of the scopes themselves.
    NobodysOwn,
}

/// `revokedSentence(count)`.
fn revoked_sentence(revoked: usize) -> String {
    let tokens = if revoked == 0 {
        "No live token had been issued under it; ".to_string()
    } else {
        format!("{revoked} token(s) issued under it were revoked, ")
    };
    format!(
        "{tokens}and every refresh token granted before now is refused at \
         the token endpoint even if consent is given again."
    )
}

/// `withdrawnStamp(ms)`: a GeneralizedTime with its milliseconds.
fn withdrawn_stamp(now_ms: f64) -> String {
    format!(
        "{}.{:03}Z",
        &ConsentRegister::generalized_time(now_ms)[..14],
        now_ms as i64 % 1000
    )
}

/// Why nothing was withdrawn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotWithdrawn {
    pub code: ErrorCode,
    pub why: String,
}

/// Why a refresh token's grant no longer stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantGone {
    pub code: ErrorCode,
    pub scope: String,
    pub description: String,
}

/// `stampMs(stamp)`: a consent's stamp, to the second, or a withdrawal's,
/// to the millisecond.
fn stamp_ms(stamp: &str) -> Option<f64> {
    let (seconds, rest) = stamp.split_at_checked(14)?;
    let ms = match rest {
        "Z" => 0,
        _ => rest
            .strip_prefix('.')
            .and_then(|r| r.strip_suffix('Z'))
            .filter(|r| r.len() == 3 && r.bytes().all(|b| b.is_ascii_digit()))?
            .parse()
            .ok()?,
    };
    let at =
        chrono::NaiveDateTime::parse_from_str(seconds, "%Y%m%d%H%M%S").ok()?;
    Some((at.and_utc().timestamp_millis() + ms) as f64)
}

/// A withdrawal read off an entry: when, of which scope, for whom.
struct Gone {
    at_ms: f64,
    scope: String,
    client: String,
    raw: String,
}

/// `<stamp> <scope> <client_id>` on a person's entry, `<stamp> <scope>` on
/// an application's. A stamp that cannot be read is no withdrawal.
fn withdrawal(value: &str, of_a_person: bool) -> Option<Gone> {
    let raw = value.trim();
    let (at, rest) = raw.split_once(' ')?;
    let (scope, client) = if of_a_person {
        rest.split_once(' ')?
    } else {
        (rest, "")
    };
    if at.len() != 19 || scope.is_empty() || scope.contains(' ') {
        return None;
    }
    Some(Gone {
        at_ms: stamp_ms(at)?,
        scope: scope.to_string(),
        client: client.to_string(),
        raw: raw.to_string(),
    })
}

impl ConsentRegister {
    fn withdrawals_of(&self, key: &str) -> Vec<Gone> {
        self.directory
            .values_of(key, WITHDRAWN_ATTRIBUTE)
            .unwrap_or_default()
            .iter()
            .filter_map(|v| withdrawal(v, true))
            .collect()
    }

    /// `refreshRefusal()`: whether the consent a grant stood on still
    /// stands. `granted_at` is the refresh token's `grant_at`, 0 for one
    /// that names none, which is judged as the oldest there could be.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn refresh_refusal(
        &self,
        username: &str,
        client: &str,
        scope: &str,
        granted_at: f64,
        grant_type: &str,
    ) -> Option<GrantGone> {
        let client = client.trim();
        if username.is_empty() || client.is_empty() {
            return None;
        }
        // A token with no instant is judged as the oldest grant there could
        // be.
        let granted_at = if granted_at.is_finite() && granted_at > 0.0 {
            granted_at
        } else {
            0.0
        };
        let key = self.identity_key_of(username);
        let held: Vec<Agreed> = self
            .consents_of(username)
            .into_iter()
            .filter(|one| one.client == client)
            .collect();
        let withdrawn = self.withdrawals_of(&key);
        let of_everybody: Vec<Gone> = self
            .clients
            .global_withdrawals_of(client)
            .iter()
            .filter_map(|v| withdrawal(v, false))
            .collect();
        let globals = self.global_consents_in_force(client);
        let recorded = grant_type == "authorization_code"
            && self.required()
            && self
                .settings
                .value_of("oauth2.refreshRequiresConsent")
                .as_bool();
        let gone = |code, scope: &str, description| {
            Some(GrantGone {
                code,
                scope: scope.to_string(),
                description,
            })
        };
        for scope in Self::scopes_of(scope) {
            // A withdrawal in the grant's own millisecond refuses it.
            if withdrawn.iter().any(|one| {
                one.client == client
                    && one.scope == scope
                    && one.at_ms >= granted_at
            }) {
                return gone(
                    codes::STS_OAUTH_0615,
                    &scope,
                    format!(
                        "The person this refresh token was issued for \
                         withdrew their consent to \"{scope}\" for this \
                         client after it was granted, so the grant it \
                         represents no longer exists (RFC 6749 section \
                         1.5). A new authorization request asks them again."
                    ),
                );
            }
            let personal = held.iter().any(|one| {
                one.scope == scope
                    && stamp_ms(&one.at).is_some_and(|at| at <= granted_at)
            });
            let override_gone = of_everybody
                .iter()
                .any(|one| one.scope == scope && one.at_ms >= granted_at);
            if override_gone && !personal {
                return gone(
                    codes::STS_OAUTH_0615,
                    &scope,
                    format!(
                        "This client's consent to \"{scope}\" for everybody \
                         was withdrawn after this refresh token was \
                         granted, and the person had not agreed to it \
                         themselves, so the grant it represents no longer \
                         exists (RFC 6749 section 1.5)."
                    ),
                );
            }
            let global = !override_gone && globals.contains(&scope);
            if recorded && !personal && !global {
                return gone(
                    codes::STS_OAUTH_0616,
                    &scope,
                    format!(
                        "Consent is required here and nothing records the \
                         person agreeing to \"{scope}\" for this client \
                         before this refresh token was granted, so it is \
                         not renewed (oauth2.refreshRequiresConsent). A new \
                         authorization request asks them."
                    ),
                );
            }
        }
        None
    }

    /// `noteWithdrawn()`: the instant, replacing an earlier one for the
    /// same application and scope. The stamp written, or why none was.
    fn note_withdrawn(
        &self,
        key: &str,
        gone: &[Agreed],
        now_ms: f64,
    ) -> (String, Result<bool, String>) {
        let stamp = withdrawn_stamp(now_ms);
        let earlier: Vec<String> = self
            .withdrawals_of(key)
            .into_iter()
            .filter(|one| {
                gone.iter()
                    .any(|g| g.client == one.client && g.scope == one.scope)
            })
            .map(|one| one.raw)
            .collect();
        let now: Vec<String> = gone
            .iter()
            .map(|g| format!("{stamp} {} {}", g.scope, g.client))
            .collect();
        let written = self.directory.replace_values(
            key,
            WITHDRAWN_ATTRIBUTE,
            &earlier,
            &now,
        );
        (stamp, written)
    }
}

impl TokenEndpoint {
    /// `consent.revoke()`, `revokeApplication()` and `forget()`. `actor` is
    /// who asked, the person themselves on the portal. The instant is
    /// written before the tokens are walked, so that a refresh racing the
    /// walk at another node is already refused.
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn withdraw_consent(
        &self,
        username: &str,
        what: Withdrawing<'_>,
        actor: &str,
    ) -> Result<Withdrawn, NotWithdrawn> {
        let refused = |code, why: String| Err(NotWithdrawn { code, why });
        let Some(register) = &self.consents else {
            return refused(
                codes::STS_REG_0029,
                "This service has no directory installed, so there is \
                 nothing to withdraw."
                    .into(),
            );
        };
        let key = register.identity_key_of(username);
        let (client, scope) = match what {
            Withdrawing::Scope { client, scope } => {
                (Some(client.trim()), Some(scope.trim()))
            }
            Withdrawing::Application(client) => (Some(client.trim()), None),
            Withdrawing::Everything => (None, None),
        };
        if key.is_empty() || client == Some("") || scope == Some("") {
            return refused(
                codes::STS_REG_0031,
                "A consent is a person, an application and a scope: send \
                 every one that this withdrawal names."
                    .into(),
            );
        }
        let held: Vec<Agreed> = register
            .consents_of(&key)
            .into_iter()
            .filter(|one| client.is_none_or(|c| c == one.client))
            .filter(|one| scope.is_none_or(|s| s == one.scope))
            .collect();
        if held.is_empty() {
            return refused(
                codes::STS_REG_0032,
                format!(
                    "\"{key}\" holds no such consent, so there is nothing to \
                     withdraw. A scope under GLOBAL consent is on nobody's \
                     entry."
                ),
            );
        }
        let now = (register.now_ms)();
        let (at, noted) = register.note_withdrawn(&key, &held, now);
        if !matches!(noted, Ok(true)) {
            // What is lost is the instant, so a consent given again could
            // revive a refresh token the walk does not reach.
            tracing::error!(
                "{}consent: the withdrawal of {} consent(s) by \"{key}\" \
                 could not be written down ({}). Their tokens are revoked; a \
                 refresh token minted on another node at this instant is \
                 refused only while the consent stays withdrawn.",
                sts_core::log::tag(codes::STS_REG_0192),
                held.len(),
                noted.err().unwrap_or_else(|| "no entry".into())
            );
        }
        let gone: Vec<String> = held
            .iter()
            .map(|g| format!("{} {} {}", g.at, g.scope, g.client))
            .collect();
        let removed =
            register
                .directory
                .replace_values(&key, USER_ATTRIBUTE, &gone, &[]);
        let own = actor.is_empty() || actor == key;
        let act = Act::by(if own { "user" } else { "admin" });
        let via = if own {
            "consent withdrawn by the person".to_string()
        } else {
            format!("consent withdrawn by {actor}")
        };
        let mut clients: Vec<&str> =
            held.iter().map(|g| g.client.as_str()).collect();
        clients.sort_unstable();
        clients.dedup();
        let mut revoked = 0;
        for client in clients {
            let scopes: Vec<&str> = held
                .iter()
                .filter(|g| g.client == client)
                .map(|g| g.scope.as_str())
                .collect();
            revoked += self
                .revoke_issued_under(
                    Whose::Person(&key),
                    client,
                    &scopes,
                    &via,
                    act,
                )
                .await;
        }
        if let Err(why) = removed {
            // The tokens are gone and the consent is not: said, because the
            // person would not be asked again.
            tracing::error!(
                "{}consent: the consent \"{key}\" withdrew could not be \
                 taken off their entry ({why}).",
                sts_core::log::tag(codes::STS_REG_0192)
            );
            return refused(
                codes::STS_REG_0192,
                "The tokens issued under this consent were revoked, but the \
                 consent itself could not be removed; try again."
                    .into(),
            );
        }
        tracing::info!(
            "consent: {} consent(s) of \"{key}\" were withdrawn ({via}), and \
             {revoked} token(s) issued under them were revoked.",
            held.len()
        );
        let subject = match what {
            Withdrawing::Scope { client, scope } => {
                format!(
                    "\"{key}\" no longer consents <code>{scope}</code> for \
                     \"{client}\". The next authorization request from that \
                     application naming that scope draws the consent screen \
                     again"
                )
            }
            Withdrawing::Application(client) => format!(
                "\"{key}\" no longer consents anything for \"{client}\" ({} \
                 scope(s))",
                held.len()
            ),
            Withdrawing::Everything => {
                format!(
                    "{} consent(s) were removed from \"{key}\". Every \
                     application that asks them for a scope now draws the \
                     consent screen again — except for the scopes under \
                     GLOBAL consent, which were never on their entry to \
                     begin with",
                    held.len()
                )
            }
        };
        Ok(Withdrawn {
            key: key.clone(),
            removed: held.len(),
            revoked,
            at,
            message: format!("{subject}. {}", revoked_sentence(revoked)),
        })
    }

    /// `revokeGlobal()` once the value is off the application's entry:
    /// `note` writes the instant beside it, and every token carrying the
    /// scope is revoked, for everybody but those who agreed to it
    /// themselves. This service's own surfaces are not spared: a session of
    /// theirs ends at its next renewal, and the person is asked.
    #[tracing::instrument(level = "debug", skip(self, note))]
    pub async fn withdraw_global_consent(
        &self,
        client: &str,
        scope: &str,
        actor: &str,
        note: &(dyn Fn(&str) -> bool + Sync),
    ) -> Withdrawn {
        let at = withdrawn_stamp(self.clock.now_ms() as f64);
        if !note(&at) {
            tracing::error!(
                "{}consent: the withdrawal of the global consent to \
                 \"{scope}\" for \"{client}\" could not be written onto its \
                 entry. Its tokens are revoked; adding it again before they \
                 expire would let a refresh token the walk did not reach \
                 renew.",
                sts_core::log::tag(codes::STS_REG_0192)
            );
        }
        let mut via = format!("the global consent to {scope} was withdrawn");
        if !actor.is_empty() {
            via.push_str(&format!(" by {actor}"));
        }
        let revoked = self
            .revoke_issued_under(
                Whose::NobodysOwn,
                client,
                &[scope],
                &via,
                Act::by("admin"),
            )
            .await;
        tracing::info!(
            "consent: \"{client}\" no longer consents \"{scope}\" for \
             everybody; {revoked} token(s) issued under it were revoked."
        );
        let surface = if crate::consent::HOSTED.contains(&client) {
            " <strong>This is one of this service's own surfaces</strong>: \
             every session of it that held this scope through the override \
             is ended at its next token renewal, and the person signs in \
             again and is asked."
        } else {
            ""
        };
        Withdrawn {
            key: String::new(),
            removed: 1,
            revoked,
            message: format!(
                "\"{client}\" no longer consents <code>{scope}</code> for \
                 everybody. The next person to sign in asking for it is \
                 PROMPTED — including anybody who was covered by this \
                 override, because an override records nothing about the \
                 people it covered. Somebody who agreed to it personally, \
                 before or after, still has that on their entry and is not \
                 asked. {} Tokens of people who agreed to it themselves \
                 were left alone.{surface}",
                revoked_sentence(revoked)
            ),
            at,
        }
    }

    /// `holderKeyOf(username, sub)`: by the subject where it still names
    /// somebody, else by the name.
    fn holder_of(&self, register: &ConsentRegister, record: &Json) -> String {
        let sub = crate::js::string_of(record.get("sub"));
        if sub.to_lowercase().starts_with("urn:uuid:") {
            let named = register.directory.name_for_subject(&sub);
            if !named.is_empty() {
                return named;
            }
        }
        let name = crate::js::string_of(record.get("username"));
        register.identity_key_of(if name.is_empty() { &sub } else { &name })
    }

    /// `revokeIssuedUnder()`: every access and refresh token
    /// of the client that carries one of the scopes, and with a refresh
    /// token everything of its grant. How many were newly revoked.
    async fn revoke_issued_under(
        &self,
        whose: Whose<'_>,
        client: &str,
        scopes: &[&str],
        via: &str,
        act: Act<'_>,
    ) -> usize {
        let (mut count, refreshes) =
            self.revoke_carriers_of(whose, client, scopes, via, act);
        let realm = sts_core::realm::current_id();
        let now = self.clock.now_ms();
        let with = format!("{via}, with the refresh token of its grant");
        for jti in refreshes {
            let family = self.grants.family_of_refresh(&json!({ "jti": jti }));
            for member in self.grants.grant_members_of(&family, &jti) {
                count += usize::from(
                    self.register.revoke(&realm, &member, &with, act, now),
                );
            }
            // By id too, for a member minted at another node this instant;
            // the claim store's failure is logged there, and the refresh
            // grant refuses such a member anyway.
            if !family.is_empty() {
                self.revoke_family_by_id(&family, client).await;
            }
        }
        count
    }

    /// The walk of the register: how many tokens carrying one of the scopes
    /// were revoked, and the refresh tokens among them, whether revoked now
    /// or before.
    fn revoke_carriers_of(
        &self,
        whose: Whose<'_>,
        client: &str,
        scopes: &[&str],
        via: &str,
        act: Act<'_>,
    ) -> (usize, Vec<String>) {
        let Some(register) = &self.consents else {
            return (0, Vec::new());
        };
        let text = |record: &Json, member: &str| {
            crate::js::string_of(record.get(member))
        };
        let realm = sts_core::realm::current_id();
        let now = self.clock.now_ms();
        let refreshes = std::cell::RefCell::new(Vec::new());
        // Asked once for each holder, however many tokens they hold.
        let agreed = std::cell::RefCell::new(HashMap::new());
        let reached = |holder: String| match whose {
            Whose::Person(key) => holder == key,
            Whose::NobodysOwn if holder.is_empty() => false,
            Whose::NobodysOwn => {
                let own = |holder: &String| {
                    register.consents_of(holder).iter().any(|one| {
                        one.client == client
                            && scopes.contains(&one.scope.as_str())
                    })
                };
                let mut asked = agreed.borrow_mut();
                !*asked.entry(holder).or_insert_with_key(own)
            }
        };
        let under = |record: &Json| {
            let kind = text(record, "kind");
            if !["access_token", "refresh_token"].contains(&kind.as_str())
                || text(record, "client_id") != client
            {
                return false;
            }
            // An access token names a permission's application by audience.
            let mut carried = text(record, "scope");
            if kind == "access_token" {
                carried = format!("{carried} {}", text(record, "audience"));
            }
            if !carried.split_whitespace().any(|one| scopes.contains(&one))
                || !reached(self.holder_of(register, record))
            {
                return false;
            }
            if kind == "refresh_token" {
                refreshes.borrow_mut().push(text(record, "jti"));
            }
            true
        };
        let count = self.register.revoke_where(&realm, &under, via, act, now);
        (count, refreshes.into_inner())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // tests

    use super::*;

    #[test]
    fn a_withdrawal_is_read_to_the_millisecond() {
        let at = stamp_ms("20261222193000.250Z").unwrap();
        assert_eq!(stamp_ms("20261222193000Z").unwrap(), at - 250.0);
        for wrong in ["", "20261222", "20261322193000Z", "20261222193000.2Z"] {
            assert_eq!(stamp_ms(wrong), None, "{wrong}");
        }
        let one = withdrawal("20261222193000.250Z openid a client", true);
        let one = one.unwrap();
        assert_eq!(
            (one.scope, one.client),
            ("openid".into(), "a client".into())
        );
        assert!(withdrawal("20261222193000.250Z openid", true).is_none());
        assert!(withdrawal("20261222193000.250Z openid", false).is_some());
        assert!(withdrawal("20261222193000Z openid rp", true).is_none());
    }
}
