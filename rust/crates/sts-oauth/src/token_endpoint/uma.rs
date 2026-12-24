// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Where User-Managed Access meets this endpoint (`common/uma_gate.ts`):
//! the ticket grant, a requesting party token at introspection, and a
//! persisted claims token at revocation. What each decides is that
//! family's, behind [`UserManagedAccess`]; what is minted is minted here,
//! as every other grant's tokens are.

use std::sync::{Arc, OnceLock};

use serde_json::{Map, Value as Json};

use super::{s, Awaited, Issuing, Mint, TokenEndpoint};
use crate::answer::Answer;
use crate::introspection::EndpointAsk;
use sts_core::errors::codes;

pub const GRANT: &str = "urn:ietf:params:oauth:grant-type:uma-ticket";

/// One request at the ticket grant, its client known.
pub struct TicketAsk<'a> {
    pub base: &'a str,
    pub client_id: &'a str,
    /// Where the request came from, for what is recorded of it.
    pub address: &'a str,
    pub body: &'a Map<String, Json>,
}

/// The token a decided request comes to.
#[derive(Debug, Clone, Default)]
pub struct ToIssue {
    /// Who the resource owner let in.
    pub username: String,
    /// The resource server it is for.
    pub audience: Vec<String>,
    /// What it carries of the decision: `permissions`, and the details of a
    /// type the resource server declares.
    pub claims: Map<String, Json>,
    pub most_s: i64,
    pub with_refresh: bool,
    pub acr: String,
}

/// Why nothing was issued.
#[derive(Debug)]
pub enum NotIssued {
    /// The issuance policy, and its sentence.
    Policy(String),
    /// Anything else, answered as it stands.
    Answered(Answer),
}

/// What mints the token.
pub trait Issuer: Send + Sync {
    fn issue(&self, asked: ToIssue) -> Awaited<'_, Result<Json, NotIssued>>;
}

/// What a caller holding a protection API token is told of a token.
pub enum Introspected {
    /// The request carries no such credential: it is any other's.
    NotOurs,
    Said(Json),
    Refused(Answer),
}

/// What became of a persisted claims token somebody revokes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevokedPct {
    NotFound,
    /// It is another client's.
    Anothers,
    Gone,
}

/// The family, as this endpoint asks it.
pub trait UserManagedAccess: Send + Sync {
    /// Whether this realm offers the grant.
    fn offered(&self) -> bool;
    fn grant<'a>(
        &'a self,
        ask: &'a TicketAsk<'a>,
        issuer: &'a dyn Issuer,
    ) -> Awaited<'a, Answer>;
    /// `introspection_of` is the answer every other caller is given.
    fn introspect<'a>(
        &'a self,
        ask: &'a EndpointAsk,
        introspection_of: &'a (dyn Fn() -> Json + Send + Sync),
    ) -> Awaited<'a, Introspected>;
    /// The permissions of a live answer, for the resource server's own
    /// client.
    fn permissions_for(&self, answer: &Json, client_id: &str) -> Option<Json>;
    /// `client_id` is `None` for a caller nobody identified.
    fn revoke_pct(&self, token: &str, client_id: Option<&str>) -> RevokedPct;
}

/// The slot, for whoever fills it. Empty, the grant is neither advertised
/// nor answered.
pub type UmaSlot = OnceLock<Arc<dyn UserManagedAccess>>;

struct Minting<'a> {
    endpoint: &'a TokenEndpoint,
    issuing: &'a Issuing<'a>,
}

impl Issuer for Minting<'_> {
    fn issue(&self, asked: ToIssue) -> Awaited<'_, Result<Json, NotIssued>> {
        Box::pin(async move {
            let user = self.endpoint.people.user_for(&asked.username);
            if s(user.get("sub")).is_empty() {
                let why = "There is no directory entry for the requesting \
                           party, so there is no subject to issue a token \
                           about.";
                let code = codes::STS_OAUTH_0510;
                let no = Answer::refusal(code, 400, "invalid_grant", why);
                return Err(NotIssued::Answered(no));
            }
            let acr = match asked.acr.as_str() {
                "" => Json::Null,
                acr => Json::from(acr),
            };
            let mut opts = Mint {
                sub: s(user.get("sub")),
                username: s(user.get("username")),
                user,
                client_id: self.issuing.client.client_id.clone(),
                audience: asked.audience.clone(),
                resources: asked.audience,
                asserted: asked.claims,
                grant: GRANT.to_string(),
                jkt: self.issuing.dpop_jkt.clone(),
                with_refresh: asked.with_refresh,
                cap_s: Some(asked.most_s.max(1)),
                acr,
                ..Mint::default()
            };
            let endpoint = self.endpoint;
            endpoint
                .admitted(self.issuing, &mut opts)
                .map_err(|refused| NotIssued::Policy(refused.why))?;
            endpoint
                .issue_admitted(self.issuing, opts)
                .await
                .map_err(NotIssued::Answered)
        })
    }
}

impl TokenEndpoint {
    /// Whether the realm offers it. A hot path: no span.
    pub(super) fn offers_uma(&self) -> bool {
        self.uma.get().is_some_and(|uma| uma.offered())
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn uma_grant(&self, issuing: &Issuing<'_>) -> Answer {
        let Some(uma) = self.uma.get().filter(|uma| uma.offered()) else {
            return self.refusal(
                codes::STS_UMA_0200,
                400,
                "unsupported_grant_type",
                "The UMA grant is not performed in this realm.",
            );
        };
        let minting = Minting {
            endpoint: self,
            issuing,
        };
        let ask = TicketAsk {
            base: &issuing.ask.base,
            client_id: &issuing.client.client_id,
            address: &issuing.ask.address,
            body: issuing.body,
        };
        uma.grant(&ask, &minting).await
    }
}
