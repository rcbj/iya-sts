// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `oidfed/oidfed_rp.ts`: THIS SERVICE AS A FEDERATED RELYING PARTY (OpenID
//! Federation for OpenID Connect 1.1) — an `oidc` federation relationship
//! whose OP is resolved through its Trust Chain to a configured Trust
//! Anchor. The relationships are `sts-federation`'s, which hands them over;
//! their protocol key and its signer are the realm's.

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_credentials::js::{self, Object};
use sts_crypto::error::CryptoResult;
use sts_crypto::random::random_uuid;
use url::form_urlencoded;

use crate::entity::Entity;
use crate::entity_statement::is_endpoint_url;
use crate::refused::Refused;
use crate::text::{as_object, field, said};
use crate::trust_chain::Chain;

/// The algorithm of the relying party's protocol key.
pub const RP_ALG: &str = "ES256";
/// The `typ` of the request object it signs.
pub const REQUEST_TYP: &str = "oauth-authz-req+jwt";
const LIFETIME_S: f64 = 300.0;

/// Whether a relationship's OP is found through a Trust Chain.
#[tracing::instrument(level = "debug", skip_all)]
pub fn is_federated(relationship: &Json) -> bool {
    field(relationship, "fedRole") == "service-provider"
        && field(relationship, "fedProtocol") == "oidc"
        && !js::trim(&field(relationship, "fedTrustAnchor")).is_empty()
}

/// The realm's `openid_relying_party` metadata: the assertion consumer
/// service and the scope of every relationship that trusts an OP through
/// the federation. `None` where there is none, or no key to publish.
#[tracing::instrument(level = "debug", skip_all)]
pub fn metadata(
    relationships: &[Json],
    acs_url: impl Fn(&Json) -> String,
    public_jwk: Option<&Json>,
) -> Option<Json> {
    let held: Vec<&Json> =
        relationships.iter().filter(|r| is_federated(r)).collect();
    let jwk = public_jwk?;
    if held.is_empty() {
        return None;
    }
    let mut scopes: Vec<String> = Vec::new();
    for one in &held {
        let scope = field(one, "fedScope");
        for word in scope.split(js::is_space) {
            if !word.is_empty() && !scopes.iter().any(|s| s == word) {
                scopes.push(word.to_string());
            }
        }
    }
    let uris: Vec<String> = held.into_iter().map(acs_url).collect();
    let mut out = as_object(json!({
        "redirect_uris": uris, "response_types": ["code"],
        "grant_types": ["authorization_code"], "application_type": "web",
        "token_endpoint_auth_method": "private_key_jwt",
        "token_endpoint_auth_signing_alg": RP_ALG,
        "request_object_signing_alg": RP_ALG,
        "client_registration_types": ["automatic"],
        "jwks": { "keys": [jwk] },
    }));
    if !scopes.is_empty() {
        out.insert("scope".to_string(), json!(scopes.join(" ")));
    }
    Some(Json::Object(out))
}

/// Why an OP cannot be used, or ''.
fn provider_problem(op: Option<&Json>, peer: &str) -> String {
    let Some(op) = op.filter(|op| js::truthy(op)) else {
        return "it resolves with no openid_provider metadata".to_string();
    };
    let issuer = op.get("issuer").filter(|one| !one.is_null());
    if issuer.is_some_and(|one| one.as_str() != Some(peer)) {
        return format!(
            "its issuer is {}, not its Entity Identifier (Connect 1.1, 5.1.2)",
            said(issuer)
        );
    }
    if !is_endpoint_url(op.get("authorization_endpoint"))
        || !is_endpoint_url(op.get("token_endpoint"))
    {
        return "it publishes no https authorization_endpoint and \
                token_endpoint"
            .to_string();
    }
    let automatic = op
        .get("client_registration_types_supported")
        .and_then(Json::as_array)
        .is_some_and(|types| types.contains(&json!("automatic")));
    if !automatic {
        return "it does not offer automatic registration, which is the only \
                kind this service makes as a relying party"
            .to_string();
    }
    let keyed = ["jwks", "signed_jwks_uri", "jwks_uri"]
        .iter()
        .any(|name| js::truthy_opt(op.get(name)));
    if !keyed {
        return "it publishes no keys for its OpenID Provider role".to_string();
    }
    String::new()
}

impl Entity {
    /// A relationship as `sts-federation` reads it, its OP's endpoints and
    /// keys and this realm's client_id resolved through the Trust Chain.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn effective_relationship(
        &self,
        relationship: &Object,
    ) -> Result<Object, Refused> {
        let held = Json::Object(relationship.clone());
        let peer = field(&held, "fedPeer");
        let anchor = field(&held, "fedTrustAnchor");
        let got = self
            .resolve(&peer, std::slice::from_ref(&anchor), true)
            .await
            .map_err(|denied| {
                Refused::new(
                    codes::STS_FED_0148,
                    format!(
                        "{peer} could not be resolved to the Trust Anchor \
                         {anchor}: {}",
                        denied.why
                    ),
                )
            })?;
        self.effective_through(relationship, &got.chain).await
    }

    /// The same, through a chain its OP was resolved by.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn effective_through(
        &self,
        relationship: &Object,
        chain: &Chain,
    ) -> Result<Object, Refused> {
        let held = Json::Object(relationship.clone());
        let peer = field(&held, "fedPeer");
        let op = chain.metadata.get("openid_provider");
        let problem = provider_problem(op, &peer);
        let (Some(op), true) = (op, problem.is_empty()) else {
            return Err(Refused::new(
                codes::STS_FED_0149,
                format!(
                    "{peer} cannot be used as an OpenID Provider here: \
                     {problem}."
                ),
            ));
        };
        let mut jwks = op.get("jwks").filter(|one| js::truthy(one)).cloned();
        let signed = field(op, "signed_jwks_uri");
        if jwks.is_none() && !signed.is_empty() {
            let own = chain.claims.first();
            let keys = own.and_then(|own| own.get("jwks")).cloned();
            let set = self.signed_jwks(&signed, keys, &peer).await;
            jwks = Some(set.map_err(|why| {
                Refused::new(
                    codes::STS_FED_0149,
                    format!(
                        "the signed_jwks_uri of {peer} did not yield a JWK \
                         Set it signed: {why}"
                    ),
                )
            })?);
        }
        let userinfo = match field(&held, "fedUserinfoUrl") {
            own if own.is_empty() => field(op, "userinfo_endpoint"),
            own => own,
        };
        let jwks_uri = match jwks {
            Some(_) => String::new(),
            None => field(op, "jwks_uri"),
        };
        let mut out = relationship.clone();
        for (name, value) in [
            ("fedSsoUrl", field(op, "authorization_endpoint")),
            ("fedTokenUrl", field(op, "token_endpoint")),
            ("fedUserinfoUrl", userinfo),
            (
                "fedJwks",
                jwks.map(|set| set.to_string()).unwrap_or_default(),
            ),
            ("fedJwksUri", jwks_uri),
            ("fedClientId", self.entity_id()),
            ("fedClientSecret", String::new()),
            ("fedResponseType", "code".to_string()),
            ("fedTokenAuth", "private_key_jwt".to_string()),
            ("fedOpIssuer", peer),
        ] {
            out.insert(name.to_string(), json!(value));
        }
        Ok(out)
    }
}

/// The claims of the Request Object an authorization request is signed as
/// (12.1.1.1), typed [`REQUEST_TYP`].
#[tracing::instrument(level = "debug", skip_all)]
pub fn request_claims(
    effective: &Object,
    params: &[(String, String)],
    now_s: f64,
) -> CryptoResult<Object> {
    let held = Json::Object(effective.clone());
    let mut claims = as_object(json!({
        "iss": field(&held, "fedClientId"), "aud": field(&held, "fedOpIssuer"),
        "jti": random_uuid()?, "iat": js::num(now_s),
        "exp": js::num(now_s + LIFETIME_S),
    }));
    for (name, value) in params {
        claims.insert(name.clone(), json!(value));
    }
    Ok(claims)
}

/// Where the browser is sent with the signed Request Object, with the outer
/// query OpenID Connect requires.
#[tracing::instrument(level = "debug", skip_all)]
pub fn authorization_url(
    effective: &Object,
    params: &[(String, String)],
    request: &str,
) -> String {
    let mut outer = form_urlencoded::Serializer::new(String::new());
    for name in ["client_id", "response_type", "scope"] {
        let given = params.iter().find(|(one, _)| one == name);
        if let Some((_, value)) = given.filter(|(_, v)| !v.is_empty()) {
            outer.append_pair(name, value);
        }
    }
    outer.append_pair("request", request);
    let at = js::string_or(effective.get("fedSsoUrl"), "");
    let join = if at.contains('?') { '&' } else { '?' };
    format!("{at}{join}{}", outer.finish())
}

/// The claims of the `private_key_jwt` of the token request (RFC 7523).
#[tracing::instrument(level = "debug", skip_all)]
pub fn assertion_claims(
    effective: &Object,
    now_s: f64,
) -> CryptoResult<Object> {
    let held = Json::Object(effective.clone());
    let client = field(&held, "fedClientId");
    Ok(as_object(json!({
        "iss": client, "sub": client, "aud": field(&held, "fedTokenUrl"),
        "jti": random_uuid()?, "iat": js::num(now_s),
        "exp": js::num(now_s + LIFETIME_S),
    })))
}
