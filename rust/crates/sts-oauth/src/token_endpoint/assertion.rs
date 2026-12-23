// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The two assertion grants at the token endpoint (`oauth2.ts`'s RFC 7523
//! and RFC 7522 branches): what [`crate::assertion_grant`] and
//! [`crate::saml_assertion`] verified becomes an authentication on record,
//! a token about the subject, and a row in the delegation register.
//!
//! NOT HERE: a refused assertion is not written to the login history of
//! the person it named (`refusedAttempt()`), and `authorization_details`
//! are not granted.

use serde_json::{json, Value as Json};
use sts_core::errors::codes;

use super::{s, Issuing, Mint, TokenEndpoint};
use crate::answer::Answer;
use crate::assertion_grant::{Asserted, GrantAsk, Profile};
use crate::delegation_acts::Act;

/// The delegation register's sentences for a profile.
struct Told {
    act: Act,
    document: &'static str,
    attribute: &'static str,
    method: &'static str,
}

fn told(profile: Profile) -> Told {
    match profile {
        Profile::Jwt => Told {
            act: Act::OauthAssertionGrant,
            document: "RFC 7523 section 2.1",
            attribute: "oauthAssertionIssuer",
            method: "RFC 7523 JWT bearer assertion",
        },
        Profile::Saml => Told {
            act: Act::OauthSamlAssertionGrant,
            document: "RFC 7522 section 2.1",
            attribute: "oauthSamlAssertionIssuer",
            method: "RFC 7522 SAML 2.0 bearer assertion",
        },
    }
}

impl TokenEndpoint {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn assertion_grant(
        &self,
        issuing: &Issuing<'_>,
        profile: Profile,
        resources: &[String],
    ) -> Answer {
        let client_id = &issuing.client.client_id;
        let base = &issuing.ask.base;
        let ask = GrantAsk {
            assertion: s(issuing.body.get("assertion")),
            scope: s(issuing.body.get("scope")),
            audiences: vec![
                format!("{base}/oauth2/token"),
                crate::jwt_access_token::JwtAccessTokens::new(
                    self.settings.clone(),
                )
                .issuer_for(base),
                base.clone(),
            ],
            client_id: client_id.clone(),
            registered: self.clients.client_config_of(client_id),
            exchange: None,
        };
        let checked = match profile {
            Profile::Jwt => self.auth.verify_jwt_grant(&ask).await,
            Profile::Saml => self.auth.verify_saml_grant(&ask).await,
        };
        let held = match checked {
            Ok(held) => held,
            Err(refused) => {
                let error = if refused.error.is_empty() {
                    "invalid_grant"
                } else {
                    &refused.error
                };
                return self.refusal(
                    refused.code,
                    400,
                    error,
                    &refused.description,
                );
            }
        };
        let told = told(profile);
        // Recorded first: it makes the person's entry where this service
        // makes entries, and the subject is read off the entry.
        if let Some(records) = &self.records {
            records.record_authentication(
                &json!({
                    "presented": held.subject, "protocol": "OAuth 2.0",
                    "method": format!("{}{}", told.method,
                        if held.encryption.is_empty() { "" }
                        else { " (encrypted)" }),
                    "client_id": client_id,
                    "note": authentication_note(&held),
                }),
                None,
            );
        }
        let user = self.people.user_for(&held.subject);
        if s(user.get("sub")).is_empty() && self.people.has_subject_resolver() {
            return self.refusal(
                codes::STS_OAUTH_0510,
                400,
                "invalid_grant",
                "There is no directory entry for the assertion's subject, so \
                 there is no subject to issue a token about; the person has \
                 to be provisioned first.",
            );
        }
        let opts = Mint {
            sub: s(user.get("sub")),
            username: s(user.get("username")),
            user: user.clone(),
            client_id: client_id.clone(),
            scope: held.scope.join(" "),
            audience: resources.to_vec(),
            resources: resources.to_vec(),
            grant: issuing.grant.clone(),
            jkt: issuing.dpop_jkt.clone(),
            with_refresh: true,
            asserted: held.claims.clone(),
            ..Mint::default()
        };
        let built = self.issue(issuing, opts).await;
        if let (Ok(payload), Some(acts)) = (&built, &self.acts) {
            acts.record(told.act, &delegated(&told, &held, client_id, payload));
        }
        self.respond(built)
    }
}

fn authentication_note(held: &Asserted) -> String {
    format!(
        "{} It was verified — signature, issuer, audience, expiry and an \
         identifier that cannot be replayed — against a key registered for \
         \"{}\"{}. No password was checked and no browser was involved.{}",
        if held.person.is_empty() {
            "A trusted party asserted this person."
        } else {
            "This person asserted THEMSELVES, with a signing key pair this \
             service issued to them."
        },
        held.issuer,
        if held.by_chain {
            ", presented as a certificate chain this service issued"
        } else {
            ""
        },
        if held.directly_authenticated {
            " The issuer says it authenticated this person itself (RFC 7522 \
             section 3 item 7)."
        } else {
            ""
        }
    )
}

/// One party asked for a credential in another's name, which is what the
/// register is of.
fn delegated(
    told: &Told,
    held: &Asserted,
    client_id: &str,
    issued: &Json,
) -> Json {
    let jti = crate::js::segment_json(&s(issued.get("access_token")), 1)
        .map(|claims| s(claims.get("jti")))
        .unwrap_or_default();
    let carried: Vec<&str> = held.claims.keys().map(String::as_str).collect();
    json!({
        "protocol": "OAuth 2.0",
        "outcome": "issued",
        "initial": {
            "presented": held.subject,
            "what": "the subject of the assertion — the person this token is \
                     for. They authenticated at the ASSERTION ISSUER and not \
                     here",
        },
        "intermediary": {
            "presented": held.issuer,
            "application": if held.application.is_empty() { &held.issuer }
                           else { &held.application },
            "what": if !held.person.is_empty() {
                "the person who signed the assertion, which is the same \
                 person the token is for; a person's key may only assert \
                 about that person".to_string()
            } else if held.declared {
                format!("the party that signed the assertion, declared on an \
                         application entry as {}", told.attribute)
            } else {
                format!("the party that signed the assertion. No application \
                         declares this issuer on {}", told.attribute)
            },
        },
        "target": {
            "application": client_id,
            "what": if client_id.is_empty() {
                "unstated — this request named no client, which RFC 7521 \
                 section 6.2 permits when the assertion identifies the party"
            } else {
                "the client the token was handed to"
            },
        },
        "authorizedBy": if held.declared {
            format!("{} on an entry in this realm, and a signature that \
                     verified against a key registered for it", told.attribute)
        } else {
            format!("a signature that verified against a key this service \
                     holds for \"{}\"", held.issuer)
        },
        "consumed": [{
            "kind": "assertion", "identifier": held.identifier,
            "note": format!("{}, signed {}{}. It cannot be presented twice.",
                told.document, held.alg,
                if held.encryption.is_empty() { String::new() }
                else { format!(" and encrypted {}", held.encryption) }),
        }],
        "produced": [{
            "kind": "access_token", "identifier": jti,
            "note": if carried.is_empty() {
                "carries nothing from the assertion beyond the subject"
                    .to_string()
            } else {
                format!("carries {} claim(s) copied off the assertion: {}",
                        carried.len(), carried.join(", "))
            },
        }],
        "sessionId": "",
    })
}
