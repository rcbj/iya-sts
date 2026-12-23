// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A JWT A PARTNER SIGNED (`verifyForeignJwt()`): the `kid` selects among
//! the partner's keys, the key decides the algorithm family, and
//! `federation.jwtAlgorithms` what is accepted of it. Never the token.

use serde_json::Value as Json;
use sts_core::errors::{codes, ErrorCode};
use sts_crypto::algorithms::Registry;
use sts_crypto::jws::{self, ClaimChecks, ClaimError, JwtError};
use sts_crypto::keys::{JwsKey, KeyPolicy};
use sts_registers::js;

use crate::providers::Issuers;

/// What the realm says of a partner's signatures.
#[derive(Debug, Clone)]
pub struct Rules {
    /// `federation.jwtAlgorithms`.
    pub algorithms: Vec<String>,
    /// `oauth2.clockSkewS`.
    pub skew: i64,
    /// Seconds since the epoch.
    pub now: i64,
    pub keys: KeyPolicy,
    /// Whether post-quantum algorithms are on.
    pub post_quantum: bool,
    /// `federation.maxPartnerAuthAgeS`; 0 asks nothing.
    pub max_auth_age: i64,
}

/// What a token is held to beside its signature.
#[derive(Debug, Clone)]
pub struct Expected {
    pub issuers: Issuers,
    /// '' for no audience of ours.
    pub audience: String,
    /// The one algorithm registered at the partner, or ''.
    pub algorithm: String,
}

/// A token that verified.
#[derive(Debug, Clone, PartialEq)]
pub struct Verified {
    pub claims: Json,
    /// The key it verified under, to be asked about again.
    pub jwk: Json,
    pub algorithm: String,
}

/// Why one did not: the code, and words for the page.
pub type No = (ErrorCode, String);

/// The first of three parts, as JSON.
#[tracing::instrument(level = "debug", skip_all)]
pub fn header_of(token: &str) -> Result<Json, String> {
    let first = token.split('.').next().unwrap_or("");
    let bytes = sts_crypto::b64::decode_as_node(first);
    serde_json::from_slice(&bytes).map_err(|e| e.to_string())
}

impl Rules {
    /// `familyAlgorithms(kty, alg)`: what a key of this type may verify.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn algorithms_for(&self, key: &Json) -> Vec<String> {
        let family: Vec<String> = match key["kty"].as_str() {
            Some("AKP") => {
                let own = key["alg"].as_str().unwrap_or("").to_string();
                let known = self.post_quantum
                    && Registry::get().post_quantum_jose_names().contains(&own);
                known.then_some(own).into_iter().collect()
            }
            Some("EC") => ["ES256", "ES384", "ES512"].map(String::from).into(),
            Some("RSA") => {
                ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512"]
                    .map(String::from)
                    .into()
            }
            _ => Vec::new(),
        };
        family
            .into_iter()
            .filter(|one| self.algorithms.contains(one))
            .collect()
    }

    /// `verifyForeignJwt()`. `ours` says whether a key is one this process
    /// signs with, which is held to the RFC's floor and not to the
    /// product's.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn verify(
        &self,
        token: &str,
        keys: &[Json],
        expected: &Expected,
        ours: &dyn Fn(&JwsKey) -> bool,
    ) -> Result<Verified, No> {
        let header = header_of(token).map_err(|e| {
            (
                codes::STS_FED_0032,
                format!("its header is not base64url JSON: {e}"),
            )
        })?;
        let alg = header["alg"].as_str().unwrap_or("");
        if alg.is_empty() {
            let why = "it has no alg in its header".to_string();
            return Err((codes::STS_FED_0032, why));
        }
        if alg.eq_ignore_ascii_case("none") {
            return Err((
                codes::STS_FED_0033,
                "its header says alg=none, which is an unsigned token \
                 presented as a signed one. It is refused by name rather \
                 than by failing to find a key"
                    .to_string(),
            ));
        }
        let wanted = expected.algorithm.trim();
        if !wanted.is_empty() && alg != wanted {
            return Err((
                codes::STS_FED_0208,
                format!(
                    "its header says alg={alg}, and this relationship \
                     registered {wanted} (fedIdTokenSignedResponseAlg)"
                ),
            ));
        }
        let kid = js::or_empty(header.get("kid"));
        let candidates: Vec<&Json> = keys
            .iter()
            .filter(|key| {
                let own = js::or_empty(key.get("kid"));
                kid.is_empty() || own.is_empty() || own == kid
            })
            .collect();
        if candidates.is_empty() {
            return Err(if kid.is_empty() {
                let why = "the partner's key set is empty".to_string();
                (codes::STS_FED_0035, why)
            } else {
                (
                    codes::STS_FED_0034,
                    format!(
                        "its header names kid \"{kid}\" and the partner's \
                         key set has no such key. That is what a key \
                         rotation looks like — refetch or repaste the keys"
                    ),
                )
            });
        }
        let mut last = None;
        for jwk in candidates {
            match self.verify_under(token, jwk, expected, ours) {
                Ok(claims) => {
                    return Ok(Verified {
                        claims,
                        jwk: jwk.clone(),
                        algorithm: alg.to_string(),
                    })
                }
                Err(no) => last = Some(no),
            }
        }
        Err(last.unwrap_or_else(|| {
            let why = "no key in the partner's set verified it".to_string();
            (codes::STS_FED_0036, why)
        }))
    }

    fn verify_under(
        &self,
        token: &str,
        jwk: &Json,
        expected: &Expected,
        ours: &dyn Fn(&JwsKey) -> bool,
    ) -> Result<Json, No> {
        let key = JwsKey::from_jwk(jwk).map_err(|e| {
            (
                codes::STS_FED_0036,
                format!("a key in the set could not be read: {e}"),
            )
        })?;
        let allowed = self.algorithms_for(jwk);
        let allowed: Vec<&str> = allowed.iter().map(String::as_str).collect();
        let audience = Some(expected.audience.clone());
        let checks = ClaimChecks {
            issuer: None,
            audience: audience.filter(|a| !a.is_empty()).into_iter().collect(),
            clock_tolerance: self.skew,
            now: Some(self.now),
        };
        let once = |key: &JwsKey| {
            jws::verify_jws(token, key, Some(&allowed), &checks, self.keys)
        };
        let claims = match once(&key) {
            Err(e) if e.code() == Some(codes::STS_KEYS_0274) && ours(&key) => {
                once(&key.clone().held_to_rfc_floor())
            }
            done => done,
        }
        .map_err(|e| (code_of(&e), e.to_string()))?;
        if let Issuers::Of(all) = &expected.issuers {
            let said = claims["iss"].as_str();
            if !said.is_some_and(|iss| all.iter().any(|one| one == iss)) {
                return Err((
                    codes::STS_FED_0038,
                    format!(
                        "jwt issuer invalid. expected: {}",
                        all.join(" or ")
                    ),
                ));
            }
        }
        Ok(claims)
    }
}

fn code_of(e: &JwtError) -> ErrorCode {
    match e {
        JwtError::Claims(ClaimError::Expired { .. })
        | JwtError::Claims(ClaimError::NotActive)
        | JwtError::Claims(ClaimError::NotANumber(_)) => codes::STS_FED_0037,
        JwtError::Claims(ClaimError::Invalid(_)) => codes::STS_FED_0038,
        JwtError::Signature(_) => codes::STS_FED_0036,
    }
}
