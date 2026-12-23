// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHO REGISTERS, ASKS AND INTROSPECTS (`uma/uma_pat.ts`): the bearer of a
//! protection API token, an access token of this realm for its `/uma`. It
//! names a resource server, and the resource owner that authorized it.
//!
//! **THE RULES ARE ASKED IN NODE'S ORDER**, the DPoP proof after every rule
//! of the token itself, so a token refused by one spends no proof.
//!
//! An access token that is a handle is not issued by this runtime, so one
//! presented here is a token nobody knows.

use serde_json::Value as Json;
use sts_core::errors::{codes, ErrorCode};
use sts_oauth::jwt_access_token::JwtAccessTokens;
use sts_oauth::presented::{AccessToken, Shown, Unproved};
use sts_oauth::sender_constraints;
use sts_uma::properties::{API_GRANT, API_OBJECT, BASE_PATH, SCOPE};

use super::Uma;

/// How the protection API was reached.
pub struct Asking<'a> {
    pub base: &'a str,
    pub method: &'a str,
    /// The address asked, as a proof names it.
    pub htu: &'a str,
    pub authorization: &'a str,
    /// The `DPoP` header, where one was sent.
    pub dpop: Option<&'a str>,
    /// The certificate of the connection.
    pub certificate: Option<&'a [u8]>,
}

/// `PatCaller`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Caller {
    /// Whether the owner is an application, and not a person.
    pub is_application: bool,
    /// The person's subject, or the application's identifier.
    pub owner: String,
    pub client: String,
    /// The application the client is of.
    pub resource_server: String,
}

impl Caller {
    /// A hot path and a plain table: no span.
    pub fn owner_kind(&self) -> &'static str {
        if self.is_application {
            "application"
        } else {
            "user"
        }
    }
}

/// Why nobody was admitted.
#[derive(Clone, Debug)]
pub struct Unadmitted {
    pub status: u16,
    pub code: ErrorCode,
    pub error: &'static str,
    pub why: String,
    pub challenge: Option<String>,
    pub nonce: Option<String>,
}

/// Whether a request carries a token for this door.
// A hot path (every introspection): no span.
pub fn is_presented(authorization: &str) -> bool {
    !presented(authorization).0.is_empty()
}

fn presented(authorization: &str) -> (String, String) {
    sts_mgmt_api::gate::presented_token_of(Some(authorization))
}

struct Door<'a> {
    uma: &'a Uma,
    asking: &'a Asking<'a>,
}

impl Door<'_> {
    fn unauthenticated(
        &self,
        code: ErrorCode,
        error: &'static str,
        why: impl Into<String>,
    ) -> Unadmitted {
        let realm = self.asking.base.replace('"', "");
        let named = match error {
            "" => String::new(),
            error => format!(", error=\"{error}\""),
        };
        Unadmitted {
            status: 401,
            code,
            error,
            why: why.into(),
            challenge: Some(format!("Bearer realm=\"{realm}\"{named}")),
            nonce: None,
        }
    }

    fn invalid(&self, code: ErrorCode, why: impl Into<String>) -> Unadmitted {
        self.unauthenticated(code, "invalid_token", why)
    }

    // What the token itself says, before anything it is bound to.
    fn problem(
        &self,
        token: &str,
        claims: &Json,
        now: i64,
    ) -> Option<Unadmitted> {
        let deps = &self.uma.shared.deps;
        let no = |why: &str| Some(self.invalid(codes::STS_UMA_0101, why));
        if claims["exp"].as_f64().is_some_and(|exp| exp <= now as f64) {
            return no("That token has expired.");
        }
        let kind = JwtAccessTokens::typ_of(token);
        if !JwtAccessTokens::is_access_token_type(&kind) {
            return no("That token is not an access token.");
        }
        let issuer = claims["iss"].as_str().unwrap_or("");
        let tokens = JwtAccessTokens::new(deps.settings.clone());
        if !tokens.is_hosted_issuer(issuer, self.asking.base) {
            return no("That token was issued by another authorization \
                       server.");
        }
        let wanted = format!("{}{BASE_PATH}", self.asking.base);
        let is_ours = |one: &Json| {
            let one = one.as_str().unwrap_or("");
            one.strip_suffix('/').unwrap_or(one) == wanted
        };
        let is_for_us = match &claims["aud"] {
            Json::Array(all) => all.iter().any(is_ours),
            one => is_ours(one),
        };
        if !is_for_us {
            return Some(self.invalid(
                codes::STS_UMA_0102,
                "That token is not a protection API token for this realm: \
                 its audience must be this realm's /uma.",
            ));
        }
        let jti = claims["jti"].as_str().unwrap_or("");
        if !jti.is_empty() && deps.oauth.tokens.register.is_revoked(jti) {
            return Some(
                self.invalid(
                    codes::STS_UMA_0106,
                    "That token has been revoked.",
                ),
            );
        }
        None
    }

    async fn proved(
        &self,
        token: &str,
        scheme: &str,
    ) -> Result<Json, Unadmitted> {
        let deps = &self.uma.shared.deps;
        let oauth = &deps.oauth.tokens;
        let now = oauth.clock.now_s();
        let held = AccessToken::verified(token, |jws| {
            oauth.signer.verify_own(jws, now).ok()
        })
        .ok_or_else(|| {
            self.invalid(
                codes::STS_UMA_0101,
                "That token was not issued by this realm, or its signature \
                 does not verify.",
            )
        })?;
        if let Some(no) = held.refused(|c| self.problem(token, c, now)) {
            return Err(no);
        }
        let unbound = |why: String| self.invalid(codes::STS_UMA_0107, why);
        let held = held
            .certificate(self.asking.certificate)
            .map_err(|refused| unbound(refused.description))?;
        if held.wants_dpop(scheme) {
            return Err(unbound(
                "That token is DPoP-bound, so it must be sent as DPoP."
                    .to_string(),
            ));
        }
        let client = held.client_id().to_string();
        let shown = Shown {
            scheme,
            dpop: self.asking.dpop,
            htm: self.asking.method,
            htu: self.asking.htu,
            now,
            unbound_proof_too: false,
        };
        let proved = held.proof_reserved(
            &shown,
            oauth.claims.as_ref(),
            oauth.dpop.as_ref(),
        );
        let bound = proved.await.map_err(|unproved| match unproved {
            Unproved::Scheme => {
                unbound("The DPoP proof was refused.".to_string())
            }
            Unproved::Proof(failure) => {
                let mut no = unbound(failure.description);
                if failure.need_nonce {
                    no.nonce = oauth
                        .dpop
                        .issue_nonce()
                        .inspect_err(|e| {
                            tracing::error!("uma: no nonce was made: {e}");
                        })
                        .ok();
                }
                no
            }
        })?;
        let clients = &self.uma.shared.registers.clients;
        let config = clients.client_config_of(&client);
        let method = config["token_endpoint_auth_method"].as_str();
        let required = sender_constraints::access_token_refusal(
            &deps.settings,
            &bound.binding.constraints(
                "the UMA protection API",
                !bound.jkt.is_empty(),
                deps.settings.value_of("global.https").as_bool(),
                sender_constraints::dpop_bound_public_client(
                    &client,
                    method.unwrap_or(""),
                ),
            ),
        );
        match required {
            Some(refused) => Err(unbound(refused.description)),
            None => Ok(bound.claims),
        }
    }

    fn forbidden(
        code: ErrorCode,
        error: &'static str,
        why: String,
    ) -> Unadmitted {
        Unadmitted {
            status: 403,
            code,
            error,
            why,
            challenge: None,
            nonce: None,
        }
    }

    // Whose token it is, and for which resource server.
    fn caller(&self, claims: &Json) -> Result<Caller, Unadmitted> {
        let shared = &self.uma.shared;
        let said = |name: &str| claims[name].as_str().unwrap_or("");
        let client = said("client_id").to_string();
        if !said("scope").split_whitespace().any(|one| one == SCOPE)
            || !shared.declares(&client, SCOPE)
        {
            let realm = self.asking.base.replace('"', "");
            let mut no = Door::forbidden(
                codes::STS_UMA_0103,
                "insufficient_scope",
                format!(
                    "That token does not carry {SCOPE}, or its client no \
                     longer holds a delegated permission grant of \
                     {API_GRANT} on {API_OBJECT}."
                ),
            );
            no.challenge = Some(format!(
                "Bearer realm=\"{realm}\", error=\"insufficient_scope\", \
                 scope=\"{SCOPE}\""
            ));
            return Err(no);
        }
        let resource_server = self.uma.resource_server_of(&client);
        let Some(resource_server) = resource_server else {
            return Err(Door::forbidden(
                codes::STS_UMA_0104,
                "invalid_token",
                "The client this token was issued to is not an application \
                 declared for the protocol uma (appAllowedProtocol), so it \
                 is no UMA resource server in this realm."
                    .to_string(),
            ));
        };
        let sub = said("sub").to_string();
        if sub == client
            || sub.strip_prefix("urn:sts:client:") == Some(client.as_str())
        {
            if !self.uma.owns_resources(&resource_server) {
                return Err(Door::forbidden(
                    codes::STS_UMA_0105,
                    "invalid_token",
                    format!(
                        "That token was issued to the client as itself, and \
                         the application \"{resource_server}\" does not \
                         carry umaOwnsResources TRUE, so there is no \
                         resource owner for what it would register. Obtain \
                         the PAT by the code flow, as the resource owner, or \
                         let the application own resources."
                    ),
                ));
            }
            return Ok(Caller {
                is_application: true,
                owner: resource_server.clone(),
                client,
                resource_server,
            });
        }
        if sub.is_empty() || self.uma.name_of(&sub).is_empty() {
            return Err(self.invalid(
                codes::STS_UMA_0101,
                "That token's subject is not a person of this realm.",
            ));
        }
        Ok(Caller {
            is_application: false,
            owner: sub,
            client,
            resource_server,
        })
    }
}

impl Uma {
    /// `UmaPat.authenticate()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn authenticate(
        &self,
        asking: &Asking<'_>,
    ) -> Result<Caller, Unadmitted> {
        let door = Door { uma: self, asking };
        let (token, scheme) = presented(asking.authorization);
        if token.is_empty() {
            return Err(door.unauthenticated(
                codes::STS_UMA_0100,
                "",
                "The UMA protection API takes a protection API token (PAT): \
                 an access token of this realm audienced to its /uma and \
                 carrying uma_protection, sent as Authorization: Bearer (or \
                 DPoP).",
            ));
        }
        let claims = door.proved(&token, &scheme).await?;
        door.caller(&claims)
    }
}
