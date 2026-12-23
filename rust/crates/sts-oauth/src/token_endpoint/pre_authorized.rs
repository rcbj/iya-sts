// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! OpenID4VCI's pre-authorized code grant (section 6.1, `oauth2.ts`'s
//! branch): the person was identified when the Credential Offer was made,
//! and the code in it, with its Transaction Code where it has one, is the
//! authorization. The code itself is the OpenID4VC family's
//! ([`CredentialOffers`]): it checks it and spends it, once across the
//! cluster.
//!
//! `authorization_details` may name a part of what was offered, and claims
//! of it (section 6.1.1), and nothing that was not offered.

use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};

use super::{s, Awaited, Issuing, Mint, TokenEndpoint};
use crate::answer::Answer;
use crate::authorization_details::{with_identifiers, Place};

pub const GRANT: &str = "urn:ietf:params:oauth:grant-type:pre-authorized_code";

/// Who the token names where the wallet names no client
/// (`ANONYMOUS_WALLET_CLIENT_ID`).
const ANONYMOUS_WALLET: &str = "urn:sts:oid4vci:anonymous-wallet";

/// A Credential Offer whose code this request redeemed.
#[derive(Debug, Clone, Default)]
pub struct Offered {
    /// The credential configurations it is for.
    pub configurations: Vec<String>,
    /// The scope of each.
    pub scopes: Vec<String>,
    /// The person, as they were when it was made.
    pub user: Json,
    /// The sign-on session it was made on, '' for none.
    pub session_id: String,
    pub with_tx_code: bool,
    /// Whether the credential is collected later.
    pub deferred: bool,
    /// What a portal chose to sign the credential with, or ''.
    pub signing_alg: String,
}

/// The Credential Offers, which another crate holds.
pub trait CredentialOffers: Send + Sync {
    /// The code checked with its Transaction Code and spent, or the code
    /// and the sentence of an `invalid_grant`.
    fn redeem<'a>(
        &'a self,
        code: &'a str,
        tx_code: &'a str,
    ) -> Awaited<'a, Result<Offered, (ErrorCode, String)>>;
    /// One `openid_credential` authorization detail, as this issuer reads it
    /// (`vciAuthorizationDetail()`), or why it cannot be granted.
    fn detail(&self, asked: &Json) -> Result<Json, String>;
    /// The access token an offer was answered with, for the credential
    /// endpoint: whether it is for a deferred credential, and what signs it.
    fn answered(&self, offered: &Offered, access_token: &str);
}

/// The slot, for whoever fills it.
pub type OffersSlot = std::sync::OnceLock<Arc<dyn CredentialOffers>>;

impl TokenEndpoint {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn pre_authorized_grant(
        &self,
        issuing: &Issuing<'_>,
        resources: &[String],
    ) -> Answer {
        let refused = |code, description: &str| {
            self.refusal(code, 400, "invalid_grant", description)
        };
        let Some(offers) = self.offers.get() else {
            return refused(
                codes::STS_OAUTH_0207,
                "Unknown or already-used pre-authorized code.",
            );
        };
        let details = match self.rich().parse(
            issuing.body.get("authorization_details"),
            "",
            Place::Token,
        ) {
            Ok(details) => details,
            // Node's one code here, whatever is wrong with them.
            Err((_, why)) => {
                return self.details_refused(codes::STS_OAUTH_0153, &why)
            }
        };
        let code = s(issuing.body.get("pre-authorized_code"));
        let tx_code = s(issuing.body.get("tx_code"));
        let offered = match offers.redeem(&code, &tx_code).await {
            Ok(offered) => offered,
            Err((code, description)) => return refused(code, &description),
        };
        let client_id = &issuing.client.client_id;
        let named = if client_id.is_empty() {
            ANONYMOUS_WALLET
        } else {
            client_id
        };
        let username = s(offered.user.get("username"));
        if let Some(records) = &self.records {
            records.record_authentication(
                &json!({
                    "presented": username,
                    "protocol": "OpenID4VCI",
                    "method": if offered.with_tx_code {
                        "pre-authorized code with a Transaction Code"
                    } else {
                        "pre-authorized code"
                    },
                    "sub": s(offered.user.get("sub")),
                    "client_id": named,
                    "note": "Identified out of band when the Credential \
                             Offer was made; no browser session exists.",
                }),
                None,
            );
        }
        // An offer made on a session carries its subject. One made for a
        // name is resolved now, after the authentication that makes the
        // entry (#158).
        let user = if s(offered.user.get("sub")).is_empty() {
            self.people.user_for(&username)
        } else {
            offered.user.clone()
        };
        if s(user.get("sub")).is_empty() && self.people.has_subject_resolver() {
            return refused(
                codes::STS_OAUTH_0938,
                "There is no directory entry for the person this Credential \
                 Offer was made for, so there is no subject to issue a token \
                 about; the person has to be provisioned first.",
            );
        }
        let asked = details.unwrap_or_default();
        let stranger = |one: &&Json| {
            let named = s(one.get("credential_configuration_id"));
            !offered.configurations.contains(&named)
        };
        let strangers: Vec<String> = asked
            .iter()
            .filter(stranger)
            .map(|one| {
                format!("\"{}\"", s(one.get("credential_configuration_id")))
            })
            .collect();
        if !strangers.is_empty() {
            return self.details_refused(
                codes::STS_OAUTH_0212,
                &format!(
                    "this Credential Offer is for {}, so {} cannot be \
                     authorized by it.",
                    offered.configurations.join(", "),
                    strangers.join(", ")
                ),
            );
        }
        let details = if asked.is_empty() {
            Json::Null
        } else {
            json!(with_identifiers(asked, &s(user.get("sub"))))
        };
        let opts = Mint {
            details,
            jkt: issuing.dpop_jkt.clone(),
            sub: s(user.get("sub")),
            username: s(user.get("username")),
            user,
            client_id: client_id.clone(),
            token_client_id: named.to_string(),
            scope: if offered.scopes.is_empty() {
                "identity_credential".into()
            } else {
                offered.scopes.join(" ")
            },
            offer_scopes: offered.scopes.clone(),
            audience: resources.to_vec(),
            resources: resources.to_vec(),
            grant: "pre-authorized code".into(),
            decided_on_session: offered.session_id.clone(),
            ..Mint::default()
        };
        let issued = self.issue(issuing, opts).await;
        if let Ok(payload) = &issued {
            offers.answered(&offered, &s(payload.get("access_token")));
        }
        self.respond(issued)
    }
}
