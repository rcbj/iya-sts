// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The access token a remote enforcement point's proxy sends on to the
//! application behind it (`pep_proxy.ts`'s `issueToken()`). Who it is about
//! and whether it may be issued were decided by the caller.

use serde_json::{json, Value as Json};

use super::{s, Mint, TokenEndpoint};
use crate::answer::Answer;
use crate::minted::IssuedUnder;

/// What the token is to say.
#[derive(Debug, Clone, Default)]
pub struct Proxied {
    /// `helpers.userFor()` of the person.
    pub user: Json,
    pub client_id: String,
    /// None is the realm's default audience.
    pub audiences: Vec<String>,
    /// Seconds, `0` where it is not known.
    pub auth_time: f64,
    pub amr: Vec<String>,
}

impl TokenEndpoint {
    /// `accessTokenAsync()` for the grant `xacml-pep`: the token, and the
    /// instant it expires. It carries no scope and is bound to no key.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn proxied_token(
        &self,
        base: &str,
        of: &Proxied,
    ) -> Result<(String, f64), Answer> {
        const GRANT: &str = "xacml-pep";
        let opts = Mint {
            sub: s(of.user.get("sub")),
            username: s(of.user.get("username")),
            user: of.user.clone(),
            client_id: of.client_id.clone(),
            grant: GRANT.to_string(),
            auth_time: of.auth_time,
            amr: if of.amr.is_empty() {
                Json::Null
            } else {
                json!(of.amr)
            },
            ..Mint::default()
        };
        let under = IssuedUnder {
            grant: GRANT.to_string(),
            ..IssuedUnder::default()
        };
        let (token, payload) = self
            .access_token(base, &opts, "", &of.audiences, &under)
            .await?;
        Ok((token, crate::js::to_number(&payload["exp"])))
    }

    /// `authenticationOf()`: the methods an active token of this realm
    /// states, none where it is not active.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn authentication_of(&self, token: &str) -> Vec<String> {
        // The claims read below are those this has just verified.
        if self.introspection_of(token)["active"] != json!(true) {
            return Vec::new();
        }
        let claims = crate::js::segment_json(token, 1).unwrap_or(Json::Null);
        super::values_of(claims.get("amr").filter(|amr| amr.is_array()))
    }
}
