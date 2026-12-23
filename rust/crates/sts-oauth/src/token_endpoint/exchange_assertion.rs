// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! AN ASSERTION FROM A DECLARED ISSUER, EXCHANGED
//! (`oauth-oidc/exchange_assertions.ts`, and `oauth2.ts`'s
//! `assertionSubject()`, #114): an RFC 7523 JWT, an RFC 7522 SAML 2.0
//! assertion or a SAML 1.1 assertion, presented as an RFC 8693
//! subject_token or actor_token.
//!
//! It is verified as the assertion grants verify one, and spent in the
//! history they spend in: one assertion is used once, whichever door it
//! comes to. What the exchange decides otherwise is
//! [`crate::assertion_grant::Exchange`]. Who may exchange it is the
//! delegation policy's to say, as of any subject token: an assertion
//! addressed to this server was issued for whoever presents it, and a
//! FORWARDED one for the application its audience names.

use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};

use super::exchange::{JWT_TYPE, SAML1_TYPE, SAML2_TYPE};
use super::{s, Issuing, TokenEndpoint};
use crate::assertion_grant::{Asserted, Exchange, GrantAsk};

/// An assertion that verified, and the claims the exchange reads.
pub(super) struct Exchanged {
    pub held: Asserted,
    pub claims: Json,
}

/// Why one is not exchanged.
pub(super) struct NotExchanged {
    pub code: ErrorCode,
    pub description: String,
    /// It verified, and who it names has no entry here.
    pub nobody: bool,
}

/// `isAssertionType()`.
#[tracing::instrument(level = "trace")]
pub(super) fn is_assertion_type(declared: &str) -> bool {
    [JWT_TYPE, SAML2_TYPE, SAML1_TYPE].contains(&declared)
}

fn label(format: &str) -> &'static str {
    match format {
        "jwt" => "RFC 7523 JWT assertion",
        "saml11" => "SAML 1.1 assertion",
        _ => "RFC 7522 SAML 2.0 assertion",
    }
}

/// `consumedInput()` of an assertion.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn consumed(which: &str, held: &Asserted) -> Json {
    json!({
        "kind": format!("{which} ({})", label(held.format)),
        "identifier": held.identifier,
        "note": format!(
            "from the declared issuer \"{}\", verified{}",
            held.issuer,
            if held.relying_party.is_empty() {
                String::new()
            } else {
                format!(
                    "; FORWARDED — addressed to \"{}\", a relying party \
                     registered here, rather than to this authorization \
                     server",
                    held.audience
                )
            }
        ),
    })
}

impl TokenEndpoint {
    /// Verifies one, and finds the person it names.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn exchanged_assertion(
        &self,
        issuing: &Issuing<'_>,
        issuer: &str,
        (token, declared): (&str, &str),
        which: &str,
    ) -> Result<Exchanged, NotExchanged> {
        let client_id = &issuing.client.client_id;
        let base = &issuing.ask.base;
        let forwarding = self
            .settings
            .value_of("oauth2.tokenExchangeAudience")
            .as_str()
            == "any-declared-relying-party";
        let ask = GrantAsk {
            assertion: token.to_string(),
            audiences: vec![
                format!("{base}/oauth2/token"),
                issuer.to_string(),
                base.clone(),
            ],
            client_id: client_id.clone(),
            registered: self.clients.client_config_of(client_id),
            exchange: Some(Exchange {
                version: if declared == SAML1_TYPE { "1.1" } else { "2.0" },
                forwarding,
            }),
            ..GrantAsk::default()
        };
        let checked = if declared == JWT_TYPE {
            self.auth.verify_jwt_grant(&ask).await
        } else {
            self.auth.verify_saml_grant(&ask).await
        };
        let held = checked.map_err(|refused| NotExchanged {
            code: refused.code,
            description: refused.description,
            nobody: false,
        })?;
        self.record_exchanged(&held, client_id, which);
        let user = self.people.user_for(&held.subject);
        if s(user.get("sub")).is_empty() && self.people.has_subject_resolver() {
            return Err(NotExchanged {
                code: codes::STS_OAUTH_0798,
                description: format!(
                    "The {which}'s assertion names \"{}\", who has no \
                     directory entry here, so there is nobody to issue a \
                     token about; the person has to be provisioned first.",
                    held.subject
                ),
                nobody: true,
            });
        }
        let or_subject = |value: String| {
            if value.is_empty() {
                held.subject.clone()
            } else {
                value
            }
        };
        let forwarded = !held.relying_party.is_empty();
        let mut claims = json!({
            "sub": or_subject(s(user.get("sub"))),
            "username": or_subject(s(user.get("username"))),
            "iss": held.issuer,
            // As a subject_token's `aud` names who it was issued for.
            "aud": if forwarded { vec![held.audience.clone()] }
                   else { Vec::new() },
            "client_id": if forwarded { "" } else { client_id.as_str() },
            "jti": held.identifier,
        });
        if held.said["scope"].is_string() {
            claims["scope"] = held.said["scope"].clone();
        }
        for name in ["may_act", "act"] {
            let said = &held.said[name];
            if said.is_object() || said.is_array() {
                claims[name] = said.clone();
            }
        }
        Ok(Exchanged { held, claims })
    }

    /// Recorded before the person is looked for: it makes their entry where
    /// this service makes entries.
    fn record_exchanged(&self, held: &Asserted, client_id: &str, which: &str) {
        let Some(records) = &self.records else {
            return;
        };
        let article = if held.format == "saml11" { "a" } else { "an" };
        let vouched = if held.person.is_empty() {
            format!(
                "A declared issuer, \"{}\", asserted this person.",
                held.issuer
            )
        } else {
            "This person asserted THEMSELVES, with a key this service issued \
             to them."
                .to_string()
        };
        let forwarded = if held.relying_party.is_empty() {
            String::new()
        } else {
            format!(
                ", FORWARDED: it was addressed to {}, a relying party \
                 registered here",
                held.audience
            )
        };
        records.record_authentication(
            &json!({
                "presented": held.subject, "protocol": "OAuth 2.0",
                "method": format!(
                    "RFC 8693 token exchange of {article} {} ({which})",
                    label(held.format)
                ),
                "client_id": client_id,
                "note": format!(
                    "{vouched} The assertion was verified for real — \
                     signature, chain, issuer, audience, expiry, and an \
                     identifier spent once — and presented as the {which} of \
                     a token exchange{forwarded}. No password was checked \
                     and no browser was involved."
                ),
            }),
            None,
        );
    }
}
