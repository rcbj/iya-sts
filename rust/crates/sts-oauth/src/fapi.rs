// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE FAPI PROFILES (`oauth-oidc/fapi.js`, #138 to #143): what FAPI 1.0
//! Baseline and Advanced and FAPI 2.0's Security Profile and Message
//! Signing ask of an authorization server beyond RFC 9700 mode, which every
//! one of them turns on; and `GET /oauth2/fapi`, which reports them.
//!
//! The profile in force is the named authorization server's own, then the
//! realm's `oauth2.fapi` ([`crate::authorization_servers::fapi_profile`]).
//! The rules for what this service signs with are
//! [`crate::token_algorithms`]'s, for a token's binding
//! [`crate::sender_constraints`]'s; the rest is here, for a registration in
//! `fapi/registration.rs`. A refusal cites the
//! section and names the profile, as Node's does.
//!
//! THE HOSTED PUBLIC CLIENTS ARE EXEMPT from the rules that a client which
//! holds no key cannot meet (#446, #568): a realm would otherwise have no
//! console and no portal. Their tokens are bound to a DPoP key all the
//! same, and the report says that they do not conform.

mod registration;

use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::settings::Settings;

use crate::authorization_servers::fapi_profile;
use crate::js::{string_of, to_number};
use crate::token_algorithms::{fapi_algorithms, fapi_allows};

const BASELINE: &str = "FAPI 1.0 Part 1: Baseline Security Profile (final)";
const ADVANCED: &str = "FAPI 1.0 Part 2: Advanced Security Profile (final)";
const SECOND: &str = "FAPI 2.0 Security Profile (final)";
const SIGNING: &str = "FAPI 2.0 Message Signing (final), over FAPI 2.0 \
                       Security Profile (final)";

/// `BASELINE_METHODS`, `ADVANCED_METHODS` and `ATTESTATION_METHODS`.
const ADVANCED_METHODS: [&str; 3] = [
    "tls_client_auth",
    "self_signed_tls_client_auth",
    "private_key_jwt",
];
const BASELINE_METHODS: [&str; 5] = [
    "tls_client_auth",
    "self_signed_tls_client_auth",
    "private_key_jwt",
    "client_secret_jwt",
    "none",
];
const ATTESTATION_METHODS: [&str; 2] =
    ["attest_jwt_client_auth", "attest_jwt_client_auth_dpop"];

/// `PUBLIC_CLIENT_EXEMPT`.
const PUBLIC_CLIENT_EXEMPT: [&str; 3] =
    ["sts-admin-console", "sts-user-portal", "sts-report"];

/// `MAX_REQUEST_OBJECT_LIFETIME_S` and `MAX_REQUEST_OBJECT_AGE_S`.
const REQUEST_OBJECT_S: f64 = 3600.0;
/// `FAPI2_MAX_FUTURE_S`.
const FUTURE_S: f64 = 60.0;
/// `FAPI2_MAX_CODE_LIFETIME_S`.
const CODE_LIFETIME_S: i64 = 60;
/// `FAPI2_MAX_REQUEST_URI_LIFETIME_S`.
const REQUEST_URI_LIFETIME_S: i64 = 599;
/// `MAX_UNBOUND_ACCESS_TOKEN_S`.
const UNBOUND_ACCESS_TOKEN_S: i64 = 600;

const SIGNING_LISTS: [&str; 10] = [
    "id_token_signing_alg_values_supported",
    "userinfo_signing_alg_values_supported",
    "request_object_signing_alg_values_supported",
    "token_endpoint_auth_signing_alg_values_supported",
    "authorization_signing_alg_values_supported",
    "introspection_signing_alg_values_supported",
    "revocation_endpoint_auth_signing_alg_values_supported",
    "introspection_endpoint_auth_signing_alg_values_supported",
    "backchannel_authentication_request_signing_alg_values_supported",
    // FAPI 2.0's alone.
    "dpop_signing_alg_values_supported",
];
const ENCRYPTION_LISTS: [&str; 5] = [
    "id_token_encryption_alg_values_supported",
    "userinfo_encryption_alg_values_supported",
    "request_object_encryption_alg_values_supported",
    "authorization_encryption_alg_values_supported",
    "introspection_encryption_alg_values_supported",
];

/// A refusal: its code, the OAuth error and the sentence.
#[derive(Clone, Debug, PartialEq)]
pub struct Refusal {
    pub code: ErrorCode,
    pub error: &'static str,
    pub description: String,
}

/// What an authorization request carries, or a pushed one.
#[derive(Clone, Copy, Debug)]
pub struct Asked<'a> {
    pub params: &'a Json,
    /// Whether it arrived by PAR, on which Advanced's PKCE rule turns.
    pub pushed: bool,
}

/// The profile in force for the request being answered.
#[derive(Clone)]
pub struct Fapi<'a> {
    settings: &'a Settings,
    profile: String,
}

impl<'a> Fapi<'a> {
    // Hot path (every OAuth request asks), here and in the readers below:
    // no span.
    pub fn of(settings: &'a Settings) -> Fapi<'a> {
        Fapi {
            settings,
            profile: fapi_profile(settings),
        }
    }

    /// `enabled()`.
    // Hot path: no span.
    pub fn enabled(&self) -> bool {
        !self.profile.is_empty()
    }

    /// `advanced()`.
    // Hot path: no span.
    pub fn advanced(&self) -> bool {
        self.profile == "1-advanced"
    }

    /// `messageSigning()`.
    // Hot path: no span.
    pub fn message_signing(&self) -> bool {
        self.profile == "2-message-signing"
    }

    /// `fapi2()`: the Security Profile, and Message Signing over it.
    // Hot path: no span.
    pub fn second(&self) -> bool {
        self.profile == "2-security" || self.message_signing()
    }

    /// `v1()`.
    // Hot path: no span.
    pub fn first(&self) -> bool {
        self.enabled() && !self.second()
    }

    /// `requiresSignedRequestObject()`.
    // Hot path: no span.
    pub fn requires_signed_request_object(&self) -> bool {
        self.advanced() || self.message_signing()
    }

    fn refusal(
        &self,
        code: ErrorCode,
        error: &'static str,
        why: String,
    ) -> Option<Refusal> {
        let name = match self.profile.as_str() {
            "1-advanced" => ADVANCED,
            "2-message-signing" => SIGNING,
            "2-security" => SECOND,
            _ => BASELINE,
        };
        Some(Refusal {
            code,
            error,
            description: format!(
                "{why} ({name}, oauth2.fapi={}).",
                self.profile
            ),
        })
    }

    /// `allowedMethods()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn methods(&self) -> Vec<&'static str> {
        if !(self.advanced() || self.second()) {
            return BASELINE_METHODS.to_vec();
        }
        let mut out = ADVANCED_METHODS.to_vec();
        let attested = "oauth2.fapiAllowClientAttestation";
        if self.second() && self.settings.value_of(attested).as_bool() {
            out.extend(ATTESTATION_METHODS);
        }
        out
    }

    /// `redirectUriAllowed()`: https, and under FAPI 2.0 http to a loopback
    /// address.
    fn redirect_allowed(&self, uri: &str) -> bool {
        url::Url::parse(uri).is_ok_and(|url| {
            let loopback = ["localhost", "127.0.0.1", "[::1]"]
                .contains(&url.host_str().unwrap_or_default());
            url.scheme() == "https"
                || (self.second() && url.scheme() == "http" && loopback)
        })
    }

    /// `authorizationRefusal()`: an authorization request, pushed or not.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn authorization_refusal(&self, asked: Asked<'_>) -> Option<Refusal> {
        if !self.enabled() {
            return None;
        }
        let q = |name: &str| match &asked.params[name] {
            Json::Null => String::new(),
            one => string_of(Some(one)),
        };
        self.redirect_and_pkce_refusal(&q, asked.pushed)
            .or_else(|| self.response_refusal(&q))
            .or_else(|| self.binding_refusal(&q))
    }

    fn redirect_and_pkce_refusal(
        &self,
        q: &dyn Fn(&str) -> String,
        pushed: bool,
    ) -> Option<Refusal> {
        let uri = q("redirect_uri");
        if uri.is_empty() {
            return self.refusal(
                codes::STS_OAUTH_0574,
                "invalid_request",
                "redirect_uri is required in the authorization request \
                 (section 5.2.2 item 9)"
                    .into(),
            );
        }
        if !self.redirect_allowed(&uri) {
            let section = if self.second() {
                "FAPI 2.0 section 5.3.2.2 item 8; http is allowed only to a \
                 loopback address"
            } else {
                "section 5.2.2 item 20"
            };
            return self.refusal(
                codes::STS_OAUTH_0574,
                "invalid_request",
                format!("redirect_uri must use the https scheme ({section})"),
            );
        }
        // Advanced asks it of a pushed request alone. A challenge that IS
        // sent is held to S256 under every profile.
        let asked = self.second() || !self.advanced() || pushed;
        let challenged = !q("code_challenge").is_empty();
        if (asked && !challenged)
            || (challenged && q("code_challenge_method") != "S256")
        {
            return self.refusal(
                codes::STS_OAUTH_0573,
                "invalid_request",
                format!(
                    "a code_challenge with code_challenge_method=S256 is \
                     required {}",
                    if self.advanced() {
                        "of a pushed request (Part 2 section 5.2.2 item 18)"
                    } else {
                        "of every client (section 5.2.2 item 7)"
                    }
                ),
            );
        }
        None
    }

    fn response_refusal(&self, q: &dyn Fn(&str) -> String) -> Option<Refusal> {
        let (named, mode) = (q("response_type"), q("response_mode"));
        let mut words: Vec<&str> = named.split_whitespace().collect();
        words.sort_unstable();
        let kind = words.join(" ");
        let jarm = crate::jarm::is_jarm(&mode);
        if self.second() && kind != "code" {
            let said = if named.is_empty() {
                "this request names no response_type, and code is required"
                    .to_string()
            } else {
                format!("response_type \"{named}\" is not code")
            };
            return self.refusal(
                codes::STS_OAUTH_0582,
                "unsupported_response_type",
                format!(
                    "{said}, the only one this profile allows (FAPI 2.0 \
                     section 5.3.2.2 item 1)"
                ),
            );
        }
        if self.message_signing() && !jarm {
            let said = if mode.is_empty() {
                "this request names no response_mode".to_string()
            } else {
                format!("response_mode \"{mode}\" is not a JWT-secured one")
            };
            return self.refusal(
                codes::STS_OAUTH_0591,
                "invalid_request",
                format!(
                    "{said}; this profile requires JARM (FAPI 2.0 Message \
                     Signing section 5.4.2 item 1) — response_mode=jwt"
                ),
            );
        }
        if !self.advanced() {
            return None;
        }
        // `code` is a type the profile allows, so without JARM it is the
        // MODE that is wrong: invalid_request (RFC 9126 section 2.3).
        if kind == "code" && !jarm {
            let said = if mode.is_empty() {
                "names no response_mode".to_string()
            } else {
                format!("asks for response_mode \"{mode}\"")
            };
            return self.refusal(
                codes::STS_OAUTH_0783,
                "invalid_request",
                format!(
                    "response_type \"code\" is allowed only with \
                     response_mode=jwt (JARM), and this request {said} (Part \
                     2 section 5.2.2 item 2)"
                ),
            );
        }
        if kind != "code" && kind != "code id_token" {
            let said = match (named.is_empty(), mode.is_empty()) {
                (true, _) => "this request names no response_type, and this \
                              profile requires one"
                    .to_string(),
                (_, true) => format!(
                    "response_type \"{named}\" is not one this profile allows"
                ),
                _ => format!(
                    "response_type \"{named}\" with response_mode \"{mode}\" \
                     is not one this profile allows"
                ),
            };
            return self.refusal(
                codes::STS_OAUTH_0582,
                "unsupported_response_type",
                format!(
                    "{said}: it allows `code id_token`, or `code` with \
                     response_mode=jwt (JARM) (Part 2 section 5.2.2 item 2)"
                ),
            );
        }
        // A signed object that names no scope is far more often a client
        // that put it outside, and a default would grant what the signed
        // request never asked for (#187).
        if q("scope").trim().is_empty() {
            return self.refusal(
                codes::STS_OAUTH_0784,
                "invalid_request",
                "the request names no scope; under this profile only the \
                 parameters of the signed request object are used (Part 2 \
                 section 5.2.2 item 10), so scope belongs in it, and RFC 6749 \
                 section 3.3 lets this server refuse a request without one \
                 rather than apply a default"
                    .into(),
            );
        }
        None
    }

    // FAPI 1.0's two parameter rules; FAPI 2.0 leans on PKCE instead.
    fn binding_refusal(&self, q: &dyn Fn(&str) -> String) -> Option<Refusal> {
        if self.second() {
            return None;
        }
        let openid = q("scope").split_whitespace().any(|one| one == "openid");
        if openid && q("nonce").is_empty() {
            return self.refusal(
                codes::STS_OAUTH_0575,
                "invalid_request",
                "nonce is required when openid is requested (section \
                 5.2.2.2)"
                    .into(),
            );
        }
        if !openid && q("state").is_empty() {
            return self.refusal(
                codes::STS_OAUTH_0576,
                "invalid_request",
                "state is required when openid is not requested (section \
                 5.2.2.3)"
                    .into(),
            );
        }
        None
    }

    /// `clientIdentifierRefusal()`: every identifier one request carries
    /// names one client.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn identifier_refusal(&self, ids: &[&str]) -> Option<Refusal> {
        let mut named: Vec<&str> = Vec::new();
        for id in ids {
            if !id.is_empty() && !named.contains(id) {
                named.push(id);
            }
        }
        if !self.enabled() || named.len() < 2 {
            return None;
        }
        let quoted: Vec<String> =
            named.iter().map(|id| format!("\"{id}\"")).collect();
        self.refusal(
            codes::STS_OAUTH_0581,
            "invalid_client",
            format!(
                "this request names {} different clients ({}) in the ways it \
                 identifies one (section 5.2.2 item 19)",
                named.len(),
                quoted.join(", ")
            ),
        )
    }

    /// `clientAuthenticationRefusal()`: what the client's entry declares.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn authentication_refusal(
        &self,
        method: &str,
        client_id: &str,
    ) -> Option<Refusal> {
        if !self.enabled()
            || method.is_empty()
            || public_client_exempt(client_id, method)
        {
            return None;
        }
        let allowed = self.methods();
        if allowed.contains(&method) {
            return None;
        }
        let why = if method == "none" {
            format!(
                "this client is a public client, and this profile supports \
                 none ({})",
                if self.second() {
                    "FAPI 2.0 section 5.3.2.1 item 3"
                } else {
                    "Part 2 section 5.2.2 item 16"
                }
            )
        } else {
            let mut allowed = allowed;
            allowed.retain(|one| *one != "none");
            format!(
                "this client authenticates with {method}, and a confidential \
                 client must use {} ({})",
                allowed.join(", "),
                if self.second() {
                    "FAPI 2.0 section 5.3.2.1 item 6"
                } else if self.advanced() {
                    "Part 2 section 5.2.2 item 14"
                } else {
                    "section 5.2.2 item 4"
                }
            )
        };
        self.refusal(codes::STS_OAUTH_0580, "invalid_client", why)
    }

    /// `parAuthenticationRefusal()`: a push is client-authenticated.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn push_refusal(&self, authenticated: bool) -> Option<Refusal> {
        if !self.second() || authenticated {
            return None;
        }
        self.refusal(
            codes::STS_OAUTH_0589,
            "invalid_client",
            "a pushed authorization request must authenticate its client \
             (FAPI 2.0 section 5.3.2.2 item 4)"
                .into(),
        )
    }

    /// `cibaRefusal()`: what FAPI-CIBA asks of an authentication request.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn ciba_refusal(
        &self,
        mode: &str,
        binding_message: &str,
    ) -> Option<Refusal> {
        if !self.enabled() {
            return None;
        }
        if mode == "push" {
            return self.refusal(
                codes::STS_OAUTH_0662,
                "unauthorized_client",
                "this client registered the push delivery mode, which this \
                 profile does not allow; it must register poll or ping \
                 (FAPI-CIBA section 5.2.2 item 3)"
                    .into(),
            );
        }
        if binding_message.is_empty() {
            return self.refusal(
                codes::STS_OAUTH_0663,
                "invalid_request",
                "a binding_message is required: it is what binds the \
                 consumption device to the approval (FAPI-CIBA section 5.2.2 \
                 item 2)"
                    .into(),
            );
        }
        None
    }

    /// `futureTimestampRefusal()`: a JWT's `iat` or `nbf` more than a
    /// minute ahead. `what` names the JWT.
    #[tracing::instrument(level = "debug", skip(self, claims))]
    pub fn future_refusal(
        &self,
        claims: &Json,
        what: &str,
        now_s: i64,
    ) -> Option<Refusal> {
        if !self.second() {
            return None;
        }
        let ahead: Vec<&str> = ["iat", "nbf"]
            .into_iter()
            .filter(|name| {
                let at = to_number(&claims[*name]);
                !claims[*name].is_null() && at - now_s as f64 > FUTURE_S
            })
            .collect();
        if ahead.is_empty() {
            return None;
        }
        self.refusal(
            codes::STS_OAUTH_0590,
            "invalid_request",
            format!(
                "{what}'s {} is more than {FUTURE_S} seconds in the future \
                 (FAPI 2.0 section 5.3.2.1 item 13)",
                ahead.join(" and ")
            ),
        )
    }

    /// `signingAlgRefusal()`: a JWS that a client presented.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn algorithm_refusal(&self, alg: &str, what: &str) -> Option<Refusal> {
        if fapi_allows(self.settings, alg) {
            return None;
        }
        let allowed = fapi_algorithms(self.settings).unwrap_or_default();
        self.refusal(
            codes::STS_OAUTH_0586,
            "invalid_request",
            format!(
                "{what} is signed {alg}, and this profile allows {} ({})",
                allowed.join(" or "),
                if self.second() {
                    "FAPI 2.0 section 5.4.1"
                } else {
                    "Part 2 section 8.6"
                }
            ),
        )
    }

    /// `requestObjectRefusal()`: a verified request object's `exp`, `nbf`
    /// and `aud` (Part 2 section 5.2.2 items 13, 15 and 17).
    #[tracing::instrument(level = "debug", skip(self, claims))]
    pub fn request_object_refusal(
        &self,
        claims: &Json,
        issuer: &str,
        now_s: i64,
    ) -> Option<Refusal> {
        if !self.requires_signed_request_object() {
            return None;
        }
        let no = |code, why| self.refusal(code, "invalid_request_object", why);
        let (exp, nbf) = (to_number(&claims["exp"]), to_number(&claims["nbf"]));
        let absent = |name: &str| claims.get(name).is_none();
        if !exp.is_finite()
            || !nbf.is_finite()
            || absent("exp")
            || absent("nbf")
        {
            let named: Vec<&str> =
                ["exp", "nbf"].into_iter().filter(|n| absent(n)).collect();
            return no(
                codes::STS_OAUTH_0584,
                format!(
                    "the request object carries no {}, and both are required \
                     (Part 2 section 5.2.2 items 13 and 17)",
                    named.join(" and no ")
                ),
            );
        }
        if exp - nbf > REQUEST_OBJECT_S {
            return no(
                codes::STS_OAUTH_0584,
                format!(
                    "the request object's exp is {} seconds after its nbf, \
                     and the limit is {REQUEST_OBJECT_S} (Part 2 section \
                     5.2.2 item 13)",
                    exp - nbf
                ),
            );
        }
        let age = now_s as f64 - nbf;
        if age > REQUEST_OBJECT_S {
            return no(
                codes::STS_OAUTH_0584,
                format!(
                    "the request object's nbf is {age} seconds in the past, \
                     and the limit is {REQUEST_OBJECT_S} (Part 2 section \
                     5.2.2 item 17)"
                ),
            );
        }
        let named = match &claims["aud"] {
            Json::Array(all) => all.iter().any(|one| one == issuer),
            one => one == issuer,
        };
        if !named || issuer.is_empty() {
            return no(
                codes::STS_OAUTH_0585,
                format!(
                    "the request object's aud is {}, and it must be this \
                     server's issuer \"{issuer}\" (Part 2 section 5.2.2 item \
                     15)",
                    claims.get("aud").map_or_else(
                        || "undefined".to_string(),
                        Json::to_string
                    )
                ),
            );
        }
        None
    }

    /// `jarm.protectionFor()`'s two questions of the profile: what a client
    /// registered its authorization responses to be signed and encrypted
    /// with (Part 2 section 8.6).
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn response_protection_refusal(
        &self,
        registered: &Json,
    ) -> Option<String> {
        let text = |name: &str| match &registered[name] {
            Json::Null => String::new(),
            one => string_of(Some(one)).trim().to_string(),
        };
        let alg = text("authorization_signed_response_alg");
        if !alg.is_empty() && !fapi_allows(self.settings, &alg) {
            return Some(format!(
                "authorization_signed_response_alg \"{alg}\" is not PS256 or \
                 ES256, which FAPI 1.0 Advanced requires (Part 2 section \
                 8.6)."
            ));
        }
        let alg = text("authorization_encrypted_response_alg");
        ((self.advanced() || self.second()) && alg == "RSA1_5").then(|| {
            format!(
                "authorization_encrypted_response_alg \"{alg}\" may not be \
                 used under FAPI 1.0 Advanced (Part 2 section 8.6.1)."
            )
        })
    }

    /// `codeLifetimeMs()`.
    // Hot path: no span.
    pub fn code_lifetime_ms(&self, asked: i64) -> i64 {
        if self.second() {
            asked.min(CODE_LIFETIME_S * 1000)
        } else {
            asked
        }
    }

    /// `requestUriLifetimeS()`.
    // Hot path: no span.
    pub fn request_uri_lifetime_s(&self, asked: i64) -> i64 {
        if self.second() {
            asked.min(REQUEST_URI_LIFETIME_S)
        } else {
            asked
        }
    }

    /// `accessTokenLifetime()`: `bound` is whether it carries a `cnf`.
    // Hot path: no span.
    pub fn access_token_lifetime_s(&self, asked: i64, bound: bool) -> i64 {
        if !self.first() || bound {
            asked
        } else {
            asked.min(UNBOUND_ACCESS_TOKEN_S)
        }
    }

    /// `applyToMetadata()`, after RFC 9700 mode's own narrowing.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn apply_to_metadata(&self, metadata: &mut Json) {
        if !self.enabled() {
            return;
        }
        let keep =
            |metadata: &mut Json, name: &str, of: &dyn Fn(&str) -> bool| {
                if let Some(Json::Array(list)) = metadata.get_mut(name) {
                    list.retain(|one| one.as_str().is_some_and(of));
                }
            };
        metadata["code_challenge_methods_supported"] = json!(["S256"]);
        let methods = self.methods();
        keep(metadata, "token_endpoint_auth_methods_supported", &|one| {
            methods.contains(&one)
        });
        // FAPI-CIBA, under every profile.
        keep(
            metadata,
            "backchannel_token_delivery_modes_supported",
            &|one| one != "push",
        );
        if !self.advanced() && !self.second() {
            return;
        }
        let types: &[&str] = if self.second() {
            &["code"]
        } else {
            &["code id_token", "code"]
        };
        keep(metadata, "response_types_supported", &|one| {
            let mut words: Vec<&str> = one.split_whitespace().collect();
            words.sort_unstable();
            types.contains(&words.join(" ").as_str())
        });
        // The implicit grant follows the response types that use it (#1295).
        let implicit = metadata["response_types_supported"]
            .as_array()
            .is_none_or(|all| {
                all.iter().filter_map(Json::as_str).any(|one| {
                    one.split_whitespace()
                        .any(|word| word == "token" || word == "id_token")
                })
            });
        if !implicit {
            keep(metadata, "grant_types_supported", &|one| one != "implicit");
        }
        let lists = SIGNING_LISTS.len() - usize::from(!self.second());
        for name in &SIGNING_LISTS[..lists] {
            keep(metadata, name, &|one| fapi_allows(self.settings, one));
        }
        for name in ENCRYPTION_LISTS {
            keep(metadata, name, &|one| one != "RSA1_5");
        }
        if self.requires_signed_request_object() {
            metadata["require_signed_request_object"] = json!(true);
        }
        if self.message_signing() {
            keep(metadata, "response_modes_supported", &|one| {
                crate::jarm::is_jarm(one)
            });
        }
        // Advanced answers nothing in a plain query (Part 2 section 5.2.2
        // item 2), so a client that reads the document asks for JARM.
        if self.advanced() {
            keep(metadata, "response_modes_supported", &|one| one != "query");
        }
        if self.second() {
            metadata["require_pushed_authorization_requests"] = json!(true);
        }
    }

    /// `fapiReport()`: `state()` as exported for each profile, and what the
    /// settings and the authorization server say. `own` is the named
    /// server's own profile.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn report(&self, own: &str, access_token_alg: &str) -> Json {
        let set = |key: &str| self.settings.value_of(key).as_bool();
        let some = |value: &str| match value {
            "" => Json::Null,
            one => json!(one),
        };
        let mut out = json!({
            "authorization_server": crate::authorization_servers::current(),
            "server_setting": some(own),
            "access_token_signing_alg": access_token_alg,
        });
        let state = &crate::reports::tables()["fapi"][&self.profile];
        for (name, value) in state.as_object().into_iter().flatten() {
            out[name] = value.clone();
        }
        let mtls = set("oauth2.fapiRequireMtls");
        out["require_mtls"] = json!(self.advanced() && mtls);
        out["settings"] = json!({
            "oauth2.fapi":
                some(self.settings.value_of("oauth2.fapi").as_str()),
            "oauth2.fapiRequireMtls": mtls,
            "oauth2.rfc9700": set("oauth2.rfc9700"),
        });
        out
    }
}

/// `publicClientExempt()`: one of this service's own public clients, while
/// it is one.
// Hot path (every token request asks): no span.
pub fn public_client_exempt(client_id: &str, method: &str) -> bool {
    method == "none" && PUBLIC_CLIENT_EXEMPT.contains(&client_id)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // tests

    use super::*;
    use crate::authorization_servers::inside_fapi;

    fn under<R>(profile: &str, work: impl FnOnce(Fapi<'_>) -> R) -> R {
        let settings =
            Settings::new(Json::Null, std::collections::HashMap::new());
        inside_fapi(profile.to_string(), || work(Fapi::of(&settings)))
    }

    fn request() -> Json {
        json!({ "redirect_uri": "https://rp.example/cb", "scope": "openid",
                "response_type": "code id_token", "nonce": "n",
                "code_challenge": "c", "code_challenge_method": "S256" })
    }

    fn refused(profile: &str, params: &Json, pushed: bool) -> Option<String> {
        under(profile, |fapi| {
            let asked = Asked { params, pushed };
            let no = fapi.authorization_refusal(asked)?;
            Some(no.code.as_str().to_string())
        })
    }

    #[test]
    fn each_profile_holds_an_authorization_request_to_its_own_rules() {
        let ok = request();
        assert_eq!(refused("off", &json!({}), false), None);
        assert_eq!(refused("1-baseline", &ok, false), None);
        assert_eq!(refused("1-advanced", &ok, false), None);
        let no = |profile, name: &str, value: Json, pushed| {
            let mut params = request();
            params[name] = value;
            refused(profile, &params, pushed).unwrap_or_default()
        };
        let plain = json!("http://rp.example/cb");
        assert_eq!(
            no("1-baseline", "redirect_uri", plain, false),
            "STS-OAUTH-0574"
        );
        let none = || json!("");
        for (profile, name, pushed, code) in [
            ("1-baseline", "code_challenge", false, "STS-OAUTH-0573"),
            ("1-advanced", "code_challenge", true, "STS-OAUTH-0573"),
            ("1-baseline", "nonce", false, "STS-OAUTH-0575"),
            ("1-baseline", "scope", false, "STS-OAUTH-0576"),
            ("1-advanced", "scope", false, "STS-OAUTH-0784"),
        ] {
            assert_eq!(no(profile, name, none(), pushed), code, "{name}");
        }
        assert_eq!(no("1-advanced", "code_challenge", none(), false), "");
        let code = || json!("code");
        assert_eq!(
            no("1-advanced", "response_type", code(), false),
            "STS-OAUTH-0783"
        );
        assert_eq!(no("2-security", "response_type", code(), true), "");
        assert_eq!(
            no("2-message-signing", "response_type", code(), true),
            "STS-OAUTH-0591"
        );
        assert_eq!(refused("2-security", &ok, true).unwrap(), "STS-OAUTH-0582");
    }

    #[test]
    fn a_client_is_held_to_the_methods_of_the_profile() {
        let code = |profile: &str, method: &str, client: &str| {
            under(profile, |fapi| {
                let no = fapi.authentication_refusal(method, client);
                no.map(|no| no.code.as_str())
            })
        };
        assert_eq!(code("1-baseline", "none", "an-app"), None);
        assert_eq!(code("1-baseline", "client_secret_jwt", "an-app"), None);
        let refused = Some("STS-OAUTH-0580");
        assert_eq!(code("1-baseline", "client_secret_post", "x"), refused);
        assert_eq!(code("1-advanced", "client_secret_jwt", "x"), refused);
        assert_eq!(code("2-security", "none", "an-app"), refused);
        assert_eq!(code("2-security", "none", "sts-user-portal"), None);
        assert_eq!(code("off", "client_secret_basic", "an-app"), None);
    }

    #[test]
    fn a_request_object_is_dated_and_meant_for_this_server() {
        let code = |claims: Json| {
            under("2-message-signing", |fapi| {
                let at = "https://sts.example";
                let no = fapi.request_object_refusal(&claims, at, 10_000);
                no.map(|no| no.code.as_str())
            })
        };
        let good = json!({ "nbf": 9_900, "exp": 10_200,
                           "aud": ["https://sts.example"] });
        assert_eq!(code(good.clone()), None);
        let with = |name: &str, value: Json| {
            let mut claims = good.clone();
            claims[name] = value;
            code(claims)
        };
        assert_eq!(with("exp", json!(20_000)), Some("STS-OAUTH-0584"));
        assert_eq!(with("nbf", json!(6_000)), Some("STS-OAUTH-0584"));
        assert_eq!(with("aud", json!("x")), Some("STS-OAUTH-0585"));
        assert_eq!(code(json!({ "exp": 1 })), Some("STS-OAUTH-0584"));
        under("2-security", |fapi| {
            let ahead = json!({ "iat": 10_061 });
            assert!(fapi.future_refusal(&ahead, "it", 10_000).is_some());
            let near = json!({ "iat": 10_060 });
            assert!(fapi.future_refusal(&near, "it", 10_000).is_none());
        });
    }

    #[test]
    fn every_profile_has_its_report() {
        for (profile, rows) in [
            ("off", 17),
            ("1-baseline", 17),
            ("1-advanced", 28),
            ("2-security", 18),
            ("2-message-signing", 30),
        ] {
            let report = under(profile, |fapi| fapi.report("", "PS256"));
            let all = report["requirements"].as_array().unwrap();
            assert_eq!(all.len(), rows, "{profile}");
            assert_eq!(report["enabled"], json!(profile != "off"));
            let row = all.iter().find(|row| row["id"] == "pkce-s256").unwrap();
            assert_eq!(row["enforced"] == "relaxed", profile == "1-advanced");
        }
    }
}
