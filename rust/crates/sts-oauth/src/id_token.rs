// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE CORE OF AN ID TOKEN (`oauth2.ts`'s `idToken()`), as far as the code
//! flow of this service's own surfaces needs it: `iss`, `sub` (the public
//! subject), `aud` and `azp` (the client), `iat`, `nbf`, `exp`
//! (`oauth2.idTokenTtlS`, or the client's own), `auth_time`, `jti`, `amr`,
//! `acr`, the request's `nonce`, `sid` where front- or back-channel logout
//! is on, and `at_hash` of the access token beside it — signed with
//! RS256, the default `id_token_signed_response_alg`, under the realm's
//! key, `typ` JWT.
//!
//! THE CLIENT'S OWN ALGORITHM (OIDC Core section 3.1.3.7): the token is
//! signed with the `id_token_signed_response_alg` the client registered —
//! PS256 under a FAPI profile where it registered none, RS256 otherwise
//! — with the realm's own RSA or curve key, or with the client's secret for
//! an HMAC algorithm; `at_hash`, `c_hash` and `s_hash` use that algorithm's
//! hash (#118). One it cannot sign with issues no ID Token, logged, where
//! Node throws (`server_error`).
//!
//! THE SUBJECT is the client's ([`crate::pairwise`]): public, pairwise per
//! sector, or ephemeral per authentication.
//!
//! WHAT IS NOT HERE, and what is answered meanwhile: the enterprise claims,
//! the Claims Providers, and `oauth2.breakIdTokenNonce`.
//!
//! A POST-QUANTUM ALGORITHM (ML-DSA, SLH-DSA, the composites) is signed with
//! the realm's `pqKeys`, made on first use and stored in Node's format
//! (`sts_store::key_sets::KeySets::with_pq_keys`), and refused with Node's
//! sentence where `keys.postQuantumSigning` is off.

use std::sync::Arc;

use serde_json::{json, Map, Value as Json};
use sts_core::settings::Settings;

use crate::clients::Clients;
use crate::minted::{IssuedUnder, TokenRegister};
use crate::token_endpoint::{Awaited, IdTokens, Signer};

/// The core ID Token.
pub struct CoreIdTokens {
    pub settings: Arc<Settings>,
    pub clients: Arc<dyn Clients>,
    pub signer: Arc<dyn Signer>,
    pub now_s: Arc<dyn Fn() -> i64 + Send + Sync>,
    /// The client-facing subject; `None` tells every client the public
    /// one.
    pub pairwise: Option<Arc<crate::pairwise::PairwiseSubjects>>,
    /// The realm's claim sets, which every ID Token is given.
    pub custom: Option<Arc<dyn crate::custom_claims::CustomClaims>>,
    /// Where each one is recorded, as every other token issued is.
    pub register: Arc<TokenRegister>,
    pub encryption: crate::id_token_encryption::ClientEncryption,
    /// The `did` claim and the languages asked for, last of all.
    pub release: Option<Arc<crate::claim_release::ClaimRelease>>,
}

fn s(v: Option<&Json>) -> String {
    crate::js::string_of(v)
}

/// `idTokenHalfHash(value, 'RS256')`: the left half of SHA-256,
/// base64url.
#[tracing::instrument(level = "debug", skip_all)]
pub fn half_hash(value: &str) -> String {
    let digest = sts_crypto::jws_alg::Hash::Sha256.digest(value.as_bytes());
    sts_crypto::b64::encode(&digest[..digest.len() / 2])
}

impl CoreIdTokens {
    /// `idTokenHalfHash(value, alg)`.
    fn half(value: &str, alg: &str) -> String {
        sts_crypto::jws_alg::id_token_half_hash(value, alg)
    }
}

/// The signature of a token for one client: an HMAC with its secret, or the
/// realm's key. The ID Token's and the Logout Token's.
#[tracing::instrument(level = "debug", skip_all)]
pub async fn client_signature(
    settings: &Settings,
    signer: &dyn Signer,
    payload: &Map<String, Json>,
    typ: &str,
    alg: &str,
    registered: &Json,
) -> Result<String, String> {
    if alg.starts_with("HS") {
        let secret = s(registered.get("client_secret"));
        if secret.is_empty() {
            return Err(format!(
                "{} is signed with the client_secret, and this client \
                 has none — a public client cannot use a symmetric \
                 algorithm.",
                alg
            ));
        }
        let key = sts_crypto::keys::JwsKey::from_jwk(&json!({
            "kty": "oct",
            "k": sts_crypto::b64::encode(secret.as_bytes()),
        }))
        .map_err(|e| e.to_string())?;
        return sts_crypto::jws::sign_jws(
            payload,
            &key,
            &sts_crypto::jws::SignOptions {
                algorithm: Some(alg.to_string()),
                header: Map::from_iter([("typ".to_string(), json!(typ))]),
                ..sts_crypto::jws::SignOptions::default()
            },
        )
        .map_err(|e| e.to_string());
    }
    // `pqSignatureRefusal(alg)`: a post-quantum signature only where
    // the realm publishes a post-quantum key to verify it with.
    if sts_store::key_sets::is_pq_alg(alg)
        && matches!(
            settings.value_of("keys.postQuantumSigning"),
            sts_core::settings::SettingValue::Bool(false)
        )
    {
        tracing::warn!(
            "{}helpers: the \"{}\" realm was asked for a {} signature \
             while keys.postQuantumSigning is off there, and refused it; \
             a client or setting still names a post-quantum algorithm.",
            sts_core::log::tag(sts_core::errors::codes::STS_KEYS_0158),
            sts_core::realm::current_id(),
            alg
        );
        return Err(format!(
            "this realm does not sign with {}: keys.postQuantumSigning \
             is off, so it publishes no post-quantum key to verify the \
             signature with.",
            alg
        ));
    }
    signer.sign(payload, typ, alg).await
}

impl CoreIdTokens {
    /// `recordJwt()` under `issuanceContext(opts)`. The kind is said, for an
    /// ID Token has no `typ` claim to read it off (#118).
    fn record(&self, claims: Map<String, Json>, signed: &str, issuing: &Json) {
        let text = |name: &str| s(issuing.get(name));
        let set_id = text("set_id");
        let grant = text("grant");
        let grant_id = match text("grant_id") {
            id if !id.is_empty() => id,
            _ => set_id.clone(),
        };
        self.register.record_jwt(
            &sts_core::realm::current_id(),
            &Json::Object(claims),
            signed,
            &IssuedUnder {
                kind: "id_token".to_string(),
                session_id: text("session_id"),
                session_authenticated: issuing["session_authenticated"]
                    != false,
                origin_grant: match grant.as_str() {
                    "refresh_token" => text("origin_grant"),
                    _ => String::new(),
                },
                grant_refresh: issuing["grant_refresh"] == true,
                grant,
                set_id,
                grant_id,
                ..IssuedUnder::default()
            },
            sts_core::time::now_ms_f64() as i64,
        );
    }

    /// Signed, then encrypted where the client registered it: both, for
    /// the register is told the one and the client is given the other.
    async fn sealed(
        &self,
        claims: &Map<String, Json>,
        alg: &str,
        registered: &Json,
    ) -> Result<(String, String), String> {
        // Key Binding section 4: a bound ID Token says so in its header, so
        // it can never be mistaken for an ordinary one.
        let typ = match claims.get("cnf") {
            Some(cnf) if !cnf.is_null() => "dpop+id_token",
            _ => "JWT",
        };
        let signed = client_signature(
            &self.settings,
            self.signer.as_ref(),
            claims,
            typ,
            alg,
            registered,
        )
        .await?;
        let made = self
            .encryption
            .protect(signed.clone(), registered, "JWT")
            .await?;
        Ok((signed, made.token))
    }

    /// `idToken()`: the claims, and the token over them.
    async fn minted(
        &self,
        base: &str,
        issuing: &Json,
        caps: &crate::issuance::Caps,
    ) -> Option<String> {
        let client_id = s(issuing.get("client_id"));
        let registered = self.clients.client_config_of(&client_id);
        let alg = match s(registered.get("id_token_signed_response_alg")) {
            a if !a.is_empty() => a,
            _ => crate::token_algorithms::response_default(&self.settings)
                .to_string(),
        };
        // Refused and never downgraded: a client that registered one
        // algorithm and is sent another has no way to notice.
        let barred = crate::fapi::Fapi::of(&self.settings)
            .algorithm_refusal(&alg, "an ID Token");
        if barred.is_some()
            || sts_crypto::jws_alg::JwsAlg::by_name(&alg).is_none()
        {
            tracing::warn!(
                "{}oauth2: \"{}\" registered id_token_signed_response_alg \
                 \"{}\", which this service does not sign ID Tokens with; \
                 no ID Token is issued.",
                sts_core::log::tag(sts_core::errors::codes::STS_OAUTH_0184),
                client_id,
                alg
            );
            return None;
        }
        let iat = (self.now_s)();
        let ttl = self
            .clients
            .setting_for(&client_id, "oauth2.idTokenTtlS")
            .map(|v| crate::js::to_number(&v) as i64)
            .unwrap_or_else(|| {
                self.settings.value_of("oauth2.idTokenTtlS").as_int()
            });
        let ttl = crate::issuance::capped(ttl, caps);
        let user = issuing.get("user").cloned().unwrap_or(Json::Null);
        let sub = match s(issuing.get("sub")) {
            v if !v.is_empty() => v,
            _ => {
                let local = s(user.get("sub"));
                match &self.pairwise {
                    None => local,
                    Some(p) => match p.subject_for(
                        &client_id,
                        &local,
                        &s(issuing.get("session_id")),
                    ) {
                        Ok(v) => v,
                        Err(why) => {
                            tracing::error!(
                                "{}oauth2: no ID Token: {}",
                                sts_core::log::tag(
                                    sts_core::errors::codes::STS_OAUTH_0184
                                ),
                                why
                            );
                            return None;
                        }
                    },
                }
            }
        };
        let mut p = Map::new();
        p.insert(
            "iss".into(),
            json!(crate::jwt_access_token::JwtAccessTokens::new(
                self.settings.clone()
            )
            .issuer_for(base)),
        );
        p.insert("sub".into(), json!(sub));
        p.insert("aud".into(), json!(client_id));
        p.insert("iat".into(), json!(iat));
        p.insert("nbf".into(), json!(iat));
        p.insert("exp".into(), json!(iat + ttl));
        let auth_time = crate::js::to_number(
            issuing.get("auth_time").unwrap_or(&Json::Null),
        );
        if auth_time.is_finite() && auth_time > 0.0 {
            p.insert("auth_time".into(), json!(auth_time as i64));
        }
        p.insert("azp".into(), json!(client_id));
        p.insert(
            "jti".into(),
            json!(sts_crypto::b64::encode(&sts_crypto::random::or_stop(
                sts_crypto::random::random_bytes(16)
            ))),
        );
        if let Some(amr) = issuing.get("amr").filter(|a| a.is_array()) {
            p.insert("amr".into(), amr.clone());
        }
        let acr = s(issuing.get("acr"));
        if !acr.is_empty() {
            p.insert("acr".into(), json!(acr));
        }
        let nonce = s(issuing.get("nonce"));
        if !nonce.is_empty() {
            p.insert("nonce".into(), json!(nonce));
        }
        let sid = s(issuing.get("session_id"));
        let device_secret = s(issuing.get("device_secret"));
        if !sid.is_empty()
            && (self
                .settings
                .value_of("oauth2.frontchannelLogout")
                .as_bool()
                || self.settings.value_of("oauth2.backchannelLogout").as_bool()
                // Native SSO section 3.4: the exchange checks it.
                || !device_secret.is_empty())
        {
            p.insert("sid".into(), json!(sid));
        }
        if let Some(Json::Object(claims)) = issuing.get("scope_claims") {
            for (k, v) in claims {
                if !p.contains_key(k) {
                    p.insert(k.clone(), v.clone());
                }
            }
        }
        let grant = s(issuing.get("grant"));
        let context = crate::custom_claims::context_of(
            base,
            &p,
            &user,
            &grant,
            crate::issuance::selection_session(
                &grant,
                &s(issuing.get("origin_grant")),
                &sid,
            ),
        );
        if let Some(custom) = &self.custom {
            let mut configured = custom.jwt_claims("id_token", &context);
            sts_registers::claim_rows::gate(
                &mut configured,
                &s(issuing.get("scope")),
                "ID Token",
                &[],
            );
            p = crate::custom_claims::beneath(configured, p);
        }
        // A claim THIS CLIENT asked for by name (OIDC Core 5.5's `id_token`
        // member) is the most specific statement of all, so it wins over
        // every layer below.
        if let Some(Json::Object(asked)) = issuing.get("requested_claims") {
            let mut asked = asked.clone();
            if let Some(custom) = &self.custom {
                custom.release(&mut asked, &context, "requested claim(s)");
            }
            p.extend(asked);
        }
        if !device_secret.is_empty() {
            let half = Self::half(&device_secret, &alg);
            p.insert("ds_hash".into(), json!(half));
        }
        // OpenID Connect Key Binding section 4 (#150): the key the token
        // request proved, where `bound_key` was granted.
        if let Some(jwk) = issuing.get("bound_jwk").filter(|k| k.is_object()) {
            p.insert("cnf".into(), json!({ "jwk": jwk }));
        }
        let device = s(issuing.get("device_id"));
        if !device.is_empty() {
            p.insert("device_id".into(), json!(device));
        }
        let access = s(issuing.get("access_token"));
        if !access.is_empty() {
            p.insert("at_hash".into(), json!(Self::half(&access, &alg)));
        }
        let code = s(issuing.get("code"));
        if !code.is_empty() {
            p.insert("c_hash".into(), json!(Self::half(&code, &alg)));
        }
        // CIBA's push (section 10.3.1): the ID Token names the request it
        // answers, and hashes the refresh token beside it.
        let asked = s(issuing.get("ciba_auth_req_id"));
        if !asked.is_empty() {
            p.insert(
                "urn:openid:params:jwt:claim:auth_req_id".into(),
                json!(asked),
            );
            let refresh = s(issuing.get("refresh_token"));
            if !refresh.is_empty() {
                let half = Self::half(&refresh, &alg);
                p.insert("rt_hash".into(), json!(half));
            }
        }
        let state = s(issuing.get("state"));
        if !state.is_empty() {
            p.insert("s_hash".into(), json!(Self::half(&state, &alg)));
        }
        if let Some(release) = &self.release {
            let released = crate::claim_release::Released {
                username: &s(user.get("username")),
                client_id: &client_id,
                scope: &s(issuing.get("scope")),
                locales: &crate::claim_release::listed(
                    issuing.get("claims_locales"),
                ),
                place: "ID Token",
            };
            release.finish(&mut p, &released);
        }
        match self.sealed(&p, &alg, &registered).await {
            Ok((signed, token)) => {
                self.record(p, &signed, issuing);
                Some(token)
            }
            Err(e) => {
                tracing::error!(
                    "{}the ID Token could not be made: {}",
                    sts_core::log::tag(sts_core::errors::codes::STS_OAUTH_0184),
                    e
                );
                None
            }
        }
    }
}

impl IdTokens for CoreIdTokens {
    #[tracing::instrument(level = "debug", skip_all)]
    fn id_token<'a>(
        &'a self,
        base: &'a str,
        issuing: &'a Json,
        caps: &'a crate::issuance::Caps,
    ) -> Awaited<'a, Option<String>> {
        Box::pin(self.minted(base, issuing, caps))
    }
}
