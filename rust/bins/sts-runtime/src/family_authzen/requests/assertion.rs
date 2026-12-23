// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE WORD OF ANOTHER ISSUER ABOUT WHO ACTS (`actorAssertionOf()`): a JWT
//! in `client.actor.assertion`, under a key set an administrator bound to
//! its issuer, for this endpoint, naming the caller, short-lived, and good
//! for one submission. It is spent once all else about it holds and before
//! the submission is read, as in Node, and it is never kept.

use serde_json::Value as Json;
use sts_authzen::access_request::asked::asserted_chain;
use sts_authzen::access_request::{text, MAX_ID, MAX_URL, REQUESTS_PATH};
use sts_cluster::scheduler::ClaimRefused;
use sts_core::errors::codes;
use sts_core::realm;
use sts_crypto::jws::{self, ClaimChecks};
use sts_crypto::keys::JwsKey;
use sts_oauth::dpop::ProofContext as _;
use sts_xacml::js::js_slice;

use super::submit::Problem;
use super::{wait, Requests};

const USE_CASE: &str = "authzen-actor-assertion";
/// The scope of the claim that spends one, which is Node's.
const SPENT: &str = "authzen.actor-assertion";
const MAX_LIFETIME_S: f64 = 600.0;
const MAX_CHARS: usize = 16_384;

/// Whether it is three parts of base64url, which is all that is read of it
/// before its issuer is known.
fn is_compact(jwt: &str) -> bool {
    let is_part = |part: &str| {
        let mut all = part.bytes();
        !part.is_empty()
            && all.all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
    };
    jwt.len() <= MAX_CHARS
        && jwt.split('.').count() == 3
        && jwt.split('.').all(is_part)
}

fn refuse(why: &str) -> Problem {
    Problem::of(
        400,
        "",
        codes::STS_AUTHZEN_0166,
        format!("client.actor.assertion does not verify: {why}."),
    )
}

fn part(jwt: &str, at: usize) -> Json {
    jwt.split('.')
        .nth(at)
        .and_then(|part| sts_crypto::b64::decode_loose(part).ok())
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or(Json::Null)
}

/// What an assertion says of itself, before anything vouches for it.
struct Peeked {
    alg: String,
    iss: String,
    kid: String,
}

impl Peeked {
    fn of(jwt: &str) -> Option<Peeked> {
        let (header, claims) = (part(jwt, 0), part(jwt, 1));
        let alg = text(&header["alg"]);
        let iss = js_slice(claims["iss"].as_str().unwrap_or(""), MAX_URL);
        let upper = alg.to_ascii_uppercase();
        // Nobody holds a secret of an issuer's, so no HMAC says anything.
        let is_public =
            !alg.is_empty() && upper != "NONE" && !upper.starts_with("HS");
        (header.is_object() && is_public && !iss.is_empty()).then(|| Peeked {
            alg,
            iss,
            kid: text(&header["kid"]),
        })
    }
}

impl Requests {
    fn skew(&self) -> i64 {
        let settings = &self.shared.deps.settings;
        settings.value_of("oauth2.clockSkewS").as_int().max(0)
    }

    /// The chain an assertion of this body states, once it is verified and
    /// spent; none where there is no assertion, or the realm takes none.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn asserted(
        &self,
        given: &Json,
        names: &[String],
        base: &str,
    ) -> Result<Vec<(String, String)>, Problem> {
        let said = given["client"]["actor"].get("assertion");
        let Some(said) = said.filter(|_| self.on().actor_assertions) else {
            return Ok(Vec::new());
        };
        let jwt = said.as_str().filter(|jwt| is_compact(jwt));
        let jwt = jwt.ok_or_else(|| refuse("it is not a compact JWS"))?;
        let peeked = Peeked::of(jwt).ok_or_else(|| {
            refuse(
                "it names no issuer, or an algorithm a public key cannot \
                 verify",
            )
        })?;
        let audience = format!("{base}{REQUESTS_PATH}");
        let claims = self
            .verified(jwt, &peeked, audience)
            .map_err(|why| refuse(&why))?;
        let now = self.now();
        let numbers = claims["exp"].as_f64().zip(claims["iat"].as_f64());
        let jti = claims["jti"].as_str().unwrap_or("");
        let exp = numbers
            .filter(|(exp, iat)| {
                exp - iat <= MAX_LIFETIME_S && *exp > now as f64
            })
            .filter(|_| !jti.is_empty() && jti.len() <= MAX_ID)
            .map(|(exp, _)| exp)
            .ok_or_else(|| {
                refuse(&format!(
                    "it needs exp, iat and jti, and lives at most \
                     {MAX_LIFETIME_S} seconds"
                ))
            })?;
        let azp = text(&claims["azp"]);
        if azp.is_empty() || !names.contains(&azp) {
            return Err(refuse("its azp is not the caller submitting it"));
        }
        let chain = asserted_chain(&claims, &peeked.iss).ok_or_else(|| {
            refuse(
                "its sub and act chain are not a chain of at most the \
                 depth allowed",
            )
        })?;
        let left = (exp - now as f64).max(1.0) + self.skew() as f64;
        self.spend(&format!("{}\n{jti}", peeked.iss), left * 1000.0)?;
        Ok(chain)
    }

    // Kept whatever becomes of the submission, as in Node: an assertion is
    // presented once.
    fn spend(&self, what: &str, ttl_ms: f64) -> Result<(), Problem> {
        let value = sts_gnap::store::digest(what);
        let claims = &self.shared.deps.claims;
        let here = realm::current_id();
        match wait(claims.claim(SPENT, &value, &here, ttl_ms)) {
            Ok(_) => Ok(()),
            Err(ClaimRefused::Held) => Err(Problem::of(
                400,
                "",
                codes::STS_AUTHZEN_0167,
                "client.actor.assertion was already presented; an assertion \
                 is spent by the first submission that carries it.",
            )),
            Err(ClaimRefused::Store(why)) => {
                tracing::debug!("authzen: an assertion's claim: {why}");
                Err(Problem::of(
                    503,
                    "",
                    codes::STS_AUTHZEN_0168,
                    "client.actor.assertion could not be checked against \
                     the ones already presented; try again.",
                ))
            }
        }
    }

    fn verified(
        &self,
        jwt: &str,
        by: &Peeked,
        audience: String,
    ) -> Result<Json, String> {
        let trust = &self.shared.deps.trust;
        let sources = trust
            .truststores
            .key_sources(USE_CASE, "actor-issuer", &by.iss, None)
            .map_err(|fault| {
                format!("the truststores could not be read ({fault})")
            })?;
        // Only the keys an administrator gave: none is fetched for an
        // assertion.
        let keys: Vec<Json> = sources
            .sets
            .iter()
            .flat_map(|set| set.keys.iter().flatten().cloned())
            .filter(|key| {
                let kid = text(&key["kid"]);
                by.kid.is_empty() || kid.is_empty() || kid == by.kid
            })
            .collect();
        let none = format!(
            "no key set bound to actor-issuer:{} is assigned to the \
             {USE_CASE} truststore use case",
            by.iss
        );
        let checks = ClaimChecks {
            issuer: Some(by.iss.clone()),
            audience: vec![audience],
            clock_tolerance: self.skew(),
            now: Some(self.now()),
        };
        let policy = self.shared.deps.oauth.tokens.dpop.key_policy();
        let (door, alg) = (trust.door.clone(), by.alg.clone());
        let jwt = jwt.to_string();
        let work = self.shared.deps.threads.crypto.run(move || {
            let ask = sts_trust::checks::Ask::default();
            let mut why = none;
            for jwk in &keys {
                match door.bare_key(jwk, &ask) {
                    Ok(held) if held.ok => {}
                    Ok(_) => {
                        why = "its key's certificate is not trusted".into();
                        continue;
                    }
                    Err(fault) => {
                        why = fault.to_string();
                        continue;
                    }
                }
                let once = JwsKey::from_jwk(jwk)
                    .map_err(|e| e.to_string())
                    .and_then(|key| {
                        let algs = [alg.as_str()];
                        let algs = Some(algs.as_slice());
                        jws::verify_jws(&jwt, &key, algs, &checks, policy)
                            .map_err(|e| e.to_string())
                    });
                match once {
                    Ok(claims) => return Ok(claims),
                    Err(e) => {
                        why = format!(
                            "its signature or a claim did not verify ({})",
                            js_slice(&e, 200)
                        );
                    }
                }
            }
            Err(why)
        });
        wait(work).unwrap_or_else(|e| Err(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_an_issuers_public_key_is_asked() {
        let jwt = |header: Json, claims: Json| {
            let part =
                |one: Json| sts_crypto::b64::encode(one.to_string().as_bytes());
            format!("{}.{}.c2ln", part(header), part(claims))
        };
        let iss = serde_json::json!({ "iss": "https://idp" });
        let of = |alg: &str| {
            let header = serde_json::json!({ "alg": alg, "kid": "k" });
            Peeked::of(&jwt(header, iss.clone()))
        };
        assert!(of("ES256").is_some_and(|one| one.iss == "https://idp"));
        for alg in ["none", "NONE", "HS256", "hs512", ""] {
            assert!(of(alg).is_none(), "{alg}");
        }
        let header = serde_json::json!({ "alg": "ES256" });
        assert!(Peeked::of(&jwt(header, Json::Null)).is_none());
        assert!(is_compact("a.b-_.c") && !is_compact("a.b"));
        assert!(!is_compact("a..c") && !is_compact("a.b.c.d"));
    }
}
