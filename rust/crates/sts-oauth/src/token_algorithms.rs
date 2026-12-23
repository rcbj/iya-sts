// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What this service signs its own tokens with, and seals its refresh
//! tokens under (`oauth2.ts`'s `accessTokenAlg()`, `refreshTokenAlg()` and
//! `refreshTokenEncryption()`): the named authorization server's own
//! choice, then the realm's setting, then the FAPI profile's default, then
//! RS256.
//!
//! No client asked for these signatures, so an algorithm that cannot be
//! used is replaced and not refused: the realm's signature policy is asked
//! first (#1348, #1368) and the FAPI profile in force after it.

use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::mode::Mode;
use sts_core::settings::Settings;
use sts_crypto::algorithms::{Registry, Surface};

use crate::authorization_servers::{
    self as servers, AuthorizationServers, DEFAULT_ID,
};
use crate::js::string_of;

/// `ADVANCED_SIGNING_ALGS` and `FAPI2_SIGNING_ALGS`: what the profile in
/// force allows; `None` for no limit (`profileSigningAlgs()`).
#[tracing::instrument(level = "trace", skip_all)]
pub fn fapi_algorithms(settings: &Settings) -> Option<&'static [&'static str]> {
    match servers::fapi_profile(settings).as_str() {
        "1-advanced" => Some(&["PS256", "ES256"]),
        "2-security" | "2-message-signing" => {
            Some(&["PS256", "ES256", "EdDSA"])
        }
        _ => None,
    }
}

/// `fapi.signingAlgAllowed(alg)`.
#[tracing::instrument(level = "trace", skip(settings))]
pub fn fapi_allows(settings: &Settings, alg: &str) -> bool {
    fapi_algorithms(settings).is_none_or(|list| list.contains(&alg))
}

/// `fapi.defaultSigningAlg() || 'RS256'`: what a client that registered no
/// algorithm has its responses signed with.
#[tracing::instrument(level = "trace", skip_all)]
pub fn response_default(settings: &Settings) -> &'static str {
    match fapi_algorithms(settings) {
        Some(_) => "PS256",
        None => "RS256",
    }
}

/// `signaturePolicy.defaultJoseAlg()`: the first this realm may sign with.
fn realm_default(settings: &Settings) -> String {
    let policy = sts_crypto::signature_policy::installed();
    let listed = settings.value_of("keys.signingAlgorithms");
    let mut names = listed.as_list().to_vec();
    if names.is_empty() {
        names.push("RS256".to_string());
        names.extend(Registry::get().jose_names(|_| true));
    }
    names
        .into_iter()
        .filter(|alg| !alg.starts_with("HS"))
        .find(|alg| policy.sign_cause(Surface::Jose, alg).is_none())
        .unwrap_or_else(|| "RS256".to_string())
}

/// `helpers.usableSigningAlg(alg)`: the algorithm, or the realm's default
/// where the signature policy no longer signs with it.
#[tracing::instrument(level = "debug", skip(settings))]
pub(crate) fn usable_in_realm(settings: &Settings, alg: String) -> String {
    let policy = sts_crypto::signature_policy::installed();
    let Some(cause) = policy.sign_cause(Surface::Jose, &alg) else {
        return alg;
    };
    let instead = realm_default(settings);
    tracing::warn!(
        "{}oauth2: the \"{}\" realm signs with {instead} where a setting \
         names {alg}: {}",
        tag(codes::STS_KEYS_0178),
        sts_core::realm::current_id(),
        cause.message
    );
    instead
}

/// The algorithms of the authorization server a request is for.
pub struct TokenAlgorithms<'a> {
    pub settings: &'a Settings,
    pub mode: &'a Mode,
    pub servers: Option<&'a Arc<AuthorizationServers>>,
}

impl TokenAlgorithms<'_> {
    /// The named authorization server's own members, which it publishes
    /// nowhere; the default one has the realm's settings.
    fn own(&self) -> Json {
        let id = servers::current();
        match self.servers {
            Some(held) if id != DEFAULT_ID => {
                held.capabilities_of(&id, json!({}), "server")
            }
            _ => Json::Null,
        }
    }

    /// `helpers.usableSigningAlg()`, then the FAPI profile.
    fn usable(&self, alg: String) -> String {
        let alg = usable_in_realm(self.settings, alg);
        if fapi_allows(self.settings, &alg) {
            return alg;
        }
        response_default(self.settings).to_string()
    }

    /// `accessTokenAlg(req)`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn access(&self) -> String {
        let named = string_of(self.own().get("access_token_signing_alg"));
        let set = self.settings.value_of("oauth2.accessTokenSigningAlg");
        self.usable(if !named.is_empty() {
            named
        } else if !["", "default"].contains(&set.as_str()) {
            set.as_str().to_string()
        } else if fapi_algorithms(self.settings).is_some() {
            response_default(self.settings).to_string()
        } else {
            realm_default(self.settings)
        })
    }

    /// `refreshTokenAlg(req)`: the access token's where nothing says
    /// otherwise.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn refresh(&self) -> String {
        let named = string_of(self.own().get("refresh_token_signing_alg"));
        let set = self.settings.value_of("oauth2.refreshTokenSigningAlg");
        if !named.is_empty() {
            self.usable(named)
        } else if !["", "access-token"].contains(&set.as_str()) {
            self.usable(set.as_str().to_string())
        } else {
            self.access()
        }
    }

    /// `refreshTokenEncryption(req)`: `alg` and `enc`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn refresh_encryption(&self) -> (String, String) {
        let set = |key: &str| self.settings.value_of(key).as_str().to_string();
        let (mut alg, mut enc) = crate::refresh_crypto::configured(
            &set("oauth2.refreshTokenEncryptionAlg"),
            &set("oauth2.refreshTokenEncryptionEnc"),
        );
        let own = self.own();
        let not_used = |member: &str, named: &str, instead: &str| {
            tracing::warn!(
                "{}authorization server \"{}\" names {member} \"{named}\", \
                 which refresh tokens are not sealed with here; {instead} \
                 instead.",
                tag(codes::STS_OAUTH_0241),
                servers::current()
            );
        };
        let named = string_of(own.get("refresh_token_encryption_alg"));
        if !named.is_empty() {
            if sts_crypto::jwe::alg(&named).is_some()
                && !named.starts_with("PBES2-")
            {
                alg = named;
            } else {
                not_used("refresh_token_encryption_alg", &named, &alg);
            }
        }
        let named = string_of(own.get("refresh_token_encryption_enc"));
        if !named.is_empty() {
            if sts_crypto::jwe::enc(&named).is_some()
                && (self.mode.allows_cbc_jwe() || !named.contains("CBC"))
            {
                enc = named;
            } else {
                not_used("refresh_token_encryption_enc", &named, &enc);
            }
        }
        (alg, enc)
    }
}
