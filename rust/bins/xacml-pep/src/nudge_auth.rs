// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE NUDGE IS SIGNED, AND ONLY A SIGNED ONE IS ACTED ON (#2397, rcbj,
//! 2026-12-01). `POST /notify` was answered for anybody who reached the
//! HTTPS listener: it carried nothing a pull does not fetch, but it made
//! this PEP pull, and `full` made the PDP send every document. The service
//! now signs each nudge with the realm's signing key, a short-lived JWS in
//! the body's `jws` member, and this module decides whether one is the
//! PDP's:
//!
//! * **the key** is in the realm's JWKS, fetched from THIS PEP'S OWN PDP
//!   (`PEP_PDP_URL` + `/oauth2/jwks`, beside the `/oauth2/token` the
//!   credential already asks there) over the channel every pull uses, the
//!   PDP's certificate verified. The cache and its refetch are
//!   `proxy_auth.rs`'s `Authenticator`, an instance of its own: fresh for
//!   [`JWKS_TTL_MS`], fetched again once on an unknown `kid`, a forced
//!   fetch at most once per five seconds after that, ONE fetch in flight
//!   whoever is waiting, and no fetch within five seconds of one that
//!   failed. **Only a nudge addressed to this PEP may cause a fetch**: its
//!   header, and its claims read UNVERIFIED (audience, issuer, time, jti),
//!   are checked first, so an invented nudge costs nothing but parsing
//!   (#2397's review);
//! * **the algorithm** is one `jwt.rs` verifies (RS, PS and ES, 256 to 512):
//!   the service signs with the first of those its realm's signature policy
//!   allows, and a realm that allows none of them (a post-quantum-only
//!   realm) sends a nudge this PEP refuses and converges by polling;
//! * **the header** says `typ: pep-nudge+jwt`, so no other token the realm
//!   signs — an ID Token issued to a client named like this PEP — is a
//!   nudge;
//! * **the claims**: `event` is `policy-repository-changed`, `aud` is this
//!   PEP's name (`PEP_NAME`, or the name the PDP registered it under),
//!   `iss` names this PEP's PDP — its path, the realm prefix, is compared
//!   with `PEP_PDP_URL`'s, because the host a service calls itself
//!   (`global.publicBaseUrl`, or the request that made the change) and the
//!   host a PEP dials it by legitimately differ; which PDP signed it is the
//!   key's to prove — `iat` and `exp` within [`SKEW_S`], and a lifetime of
//!   at most [`MAX_LIFETIME_S`]. Checked again on the verified claims, at
//!   the time verification ends;
//! * **the header** carries no `crit`: this PEP understands no extension,
//!   and RFC 7515 section 4.1.11 refuses a JWS naming one it does not;
//! * **the `jti` is accepted once**: a bounded set of the ones seen, each
//!   kept until its `exp` (and the skew) passes, checked and recorded under
//!   ONE lock, so two copies of a nudge arriving together are one pull. The
//!   clock is read INSIDE that lock, after verification: a nudge whose key
//!   fetch was slow cannot be admitted on a time read before it, past the
//!   moment its first copy was pruned. The set is in memory, so a restart
//!   forgets it: a nudge captured within its window (about ninety seconds)
//!   of a restart can be replayed once, at the cost of one pull.
//!
//! A refused nudge is 401 and pulls nothing; the PEP converges by polling,
//! as it always has without a nudge. Each reason is logged once at warn
//! under its code and at debug afterwards — never per event. `full` is
//! read from the verified claims, never from the body beside them.

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

use serde_json::Value;
use sts_core::errors::codes;
use sts_core::log::tag;

use crate::jwt;
use crate::pdp_client::PdpClient;
use crate::proxy_auth::{now_s, Authenticator};

/// The protected header's `typ` a nudge carries.
pub const NUDGE_TYP: &str = "pep-nudge+jwt";
/// The one event a nudge announces.
pub const NUDGE_EVENT: &str = "policy-repository-changed";
/// Where the realm's key set is, under `PEP_PDP_URL`. Not a `pub const
/// *_PATH`: it is a path this PEP CALLS, which `tests/model_pep.js` would
/// otherwise read as one it serves.
const JWKS_SUFFIX: &str = "/oauth2/jwks";
/// How long a fetched key set is used before it is fetched again.
pub const JWKS_TTL_MS: u64 = 300_000;
/// How far the service's clock and this one may disagree, in seconds.
pub const SKEW_S: i64 = 30;
/// The longest a nudge may be valid for, `exp` less `iat`. The service
/// signs sixty seconds.
pub const MAX_LIFETIME_S: i64 = 120;
/// The most `jti`s held at once. Only a nudge whose signature verified is
/// recorded, so only the PDP can fill it; full, a nudge is refused (and the
/// poll converges) until the oldest expire.
pub const MAX_SEEN: usize = 4096;
/// The longest `jti` accepted.
const MAX_JTI: usize = 256;

/// Why a nudge was refused: its code, a short reason it is logged once
/// under, and the sentence.
#[derive(Debug, Clone, PartialEq)]
pub struct Refused {
    pub code: &'static str,
    pub reason: &'static str,
    pub why: String,
}

impl Refused {
    fn new(code: &'static str, reason: &'static str, why: &str) -> Refused {
        Refused {
            code,
            reason,
            why: why.to_string(),
        }
    }
}

/// Unsigned: no `jws` member, or a body that is not JSON.
pub const UNSIGNED_CODE: &str = codes::STS_XPEP_0144.as_str();
/// The signature, its header or its key.
pub const SIGNATURE_CODE: &str = codes::STS_XPEP_0145.as_str();
/// The claims: event, audience, issuer, time.
pub const CLAIMS_CODE: &str = codes::STS_XPEP_0146.as_str();
/// A `jti` seen before, or the set of them full.
pub const REPLAY_CODE: &str = codes::STS_XPEP_0147.as_str();

/// What an admitted nudge asks for.
#[derive(Debug, Clone, PartialEq)]
pub struct Admitted {
    pub full: bool,
}

/// The nudge's verifier: the key set and the `jti`s seen.
pub struct NudgeAuth {
    keys: Authenticator,
    seen: Mutex<HashMap<String, i64>>,
    said: Mutex<HashSet<&'static str>>,
}

/// The `jws` member of a nudge's body.
pub fn token_of(body: &[u8]) -> Option<String> {
    serde_json::from_slice::<Value>(body)
        .ok()?
        .get("jws")?
        .as_str()
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// The path of a URL, or a path itself, without its trailing `/`: the
/// realm prefix the PDP is served under.
pub fn realm_path(said: &str) -> Option<String> {
    let lowered = said.to_ascii_lowercase();
    let path =
        if lowered.starts_with("https://") || lowered.starts_with("http://") {
            reqwest::Url::parse(said).ok()?.path().to_string()
        } else if said.starts_with('/') {
            said.split(['?', '#']).next().unwrap_or("").to_string()
        } else {
            return None;
        };
    Some(path.trim_end_matches('/').to_string())
}

/// Whether `iss` names the PDP at `pdp_url`: `PEP_PDP_URL`'s path is the
/// issuer's path, or a prefix of its own (a proxy's) followed by it. The
/// default realm's path is empty, so behind a proxy the whole of the own
/// path is that prefix, and it matches as a named realm's does (#2397's
/// review).
pub fn issuer_matches(iss: &str, pdp_url: &str) -> bool {
    let (Some(said), Some(own)) = (realm_path(iss), realm_path(pdp_url)) else {
        return false;
    };
    // A non-empty path starts with `/`, so a suffix match is at a segment
    // boundary: `/stsrealm/r1` does not end with `/realm/r1`. The empty
    // path is the suffix of every path, at its end.
    own.ends_with(&said)
}

/// The claims of a compact JWS, NOT verified: what decides whether the
/// nudge is addressed to this PEP before anything is fetched to verify it.
pub fn unverified_claims(token: &str) -> Option<Value> {
    let payload = jwt::b64url_decode(token.split('.').nth(1)?)?;
    serde_json::from_slice::<Value>(&payload)
        .ok()
        .filter(Value::is_object)
}

/// The protected header's problem, if it has one: `typ` and the algorithm.
pub fn header_problem(token: &str) -> Option<Refused> {
    let Some(header) = jwt::header_of(token) else {
        return Some(Refused::new(
            SIGNATURE_CODE,
            "not-a-jws",
            "the nudge's jws is not a compact JWS",
        ));
    };
    if header["typ"].as_str() != Some(NUDGE_TYP) {
        return Some(Refused::new(
            SIGNATURE_CODE,
            "typ",
            "the nudge's JWS is not typed pep-nudge+jwt",
        ));
    }
    if header.get("crit").is_some() {
        return Some(Refused::new(
            SIGNATURE_CODE,
            "crit",
            "the nudge's JWS names a critical extension (crit), and this PEP \
             understands none",
        ));
    }
    let alg = header["alg"].as_str().unwrap_or("");
    if !jwt::SUPPORTED.contains(&alg) {
        return Some(Refused::new(
            SIGNATURE_CODE,
            "alg",
            &format!(
                "the nudge is signed with {}, which this PEP does not \
                 verify (RS, PS and ES, 256 to 512)",
                if alg.is_empty() { "no algorithm" } else { alg }
            ),
        ));
    }
    None
}

/// The verified claims' problem, if they have one.
pub fn claims_problem(
    claims: &Value,
    pdp_url: &str,
    names: &[String],
    now: i64,
) -> Option<Refused> {
    let claim = |why: &str, reason: &'static str| {
        Some(Refused::new(CLAIMS_CODE, reason, why))
    };
    if claims["event"].as_str() != Some(NUDGE_EVENT) {
        return claim("the nudge announces no policy change", "event");
    }
    if !names
        .iter()
        .filter(|n| !n.is_empty())
        .any(|n| jwt::audience_has(&claims["aud"], n))
    {
        return claim("the nudge is addressed to another PEP", "aud");
    }
    let iss = claims["iss"].as_str().unwrap_or("");
    if iss.is_empty() || !issuer_matches(iss, pdp_url) {
        return claim("the nudge's issuer is not this PEP's PDP", "iss");
    }
    let (Some(iat), Some(exp)) =
        (claims["iat"].as_i64(), claims["exp"].as_i64())
    else {
        return claim("the nudge has no iat or exp", "time");
    };
    if exp + SKEW_S <= now {
        return claim("the nudge has expired", "expired");
    }
    if iat - SKEW_S > now || exp < iat || exp - iat > MAX_LIFETIME_S {
        return claim("the nudge's iat and exp are not a short window", "time");
    }
    match claims["jti"].as_str() {
        Some(jti) if !jti.is_empty() && jti.len() <= MAX_JTI => None,
        _ => claim("the nudge has no usable jti", "jti"),
    }
}

/// How much of a key set's life must be left for the poll to leave it
/// alone: two poll intervals, so the set is refreshed before it goes stale
/// rather than after, at least a minute and at most half the set's life,
/// so a long poll interval cannot make every poll fetch.
pub fn warm_ahead(poll_interval_ms: u64) -> std::time::Duration {
    let floor = 60_000;
    let ceiling = JWKS_TTL_MS / 2;
    std::time::Duration::from_millis(
        poll_interval_ms.saturating_mul(2).clamp(floor, ceiling),
    )
}

impl NudgeAuth {
    pub fn new(client: PdpClient) -> NudgeAuth {
        NudgeAuth {
            keys: Authenticator::new(client, JWKS_TTL_MS),
            seen: Mutex::new(HashMap::new()),
            said: Mutex::new(HashSet::new()),
        }
    }

    /// THE KEY SET FETCHED BEFORE A NUDGE NEEDS IT (#2559). `admit()`
    /// runs before `POST /notify` is answered, and the PDP waits for that
    /// answer only `xacml.pepNotifyTimeoutMs` (2000 ms by default) before
    /// it records the nudge as undelivered. A set that had to be fetched
    /// there put a round trip to the PDP — two on an unknown `kid` —
    /// inside that bound: on a loaded cluster run it took longer, and a
    /// nudge this PEP went on to act on was recorded as never delivered.
    /// So the poll warms it (`main.rs`): while this PEP is registered and
    /// has a notify URL in force, a set that is missing or has less than
    /// [`warm_ahead`] of its [`JWKS_TTL_MS`] left is fetched on the poll,
    /// with nobody waiting. What is verified, and against what, is
    /// unchanged: a nudge still takes a set that is fresh, and a `kid`
    /// the set does not hold is still fetched for once.
    pub async fn warm(&self, pdp_url: &str, poll_interval_ms: u64) {
        let uri = format!("{}{}", pdp_url.trim_end_matches('/'), JWKS_SUFFIX);
        self.keys
            .refresh_ahead(&uri, warm_ahead(poll_interval_ms))
            .await;
    }

    /// The `jti` recorded if it has not been seen, under ONE lock: the
    /// check and the insert cannot interleave with another nudge's. The
    /// clock is read inside it.
    pub fn remember(&self, jti: &str, exp: i64) -> Result<(), Refused> {
        self.remember_with(jti, exp, now_s)
    }

    /// [`Self::remember`] with the clock given, read once the lock is
    /// held: a nudge already past its `exp` (and the skew) is refused, the
    /// expired entries are dropped, and the `jti` is checked and recorded.
    pub fn remember_with(
        &self,
        jti: &str,
        exp: i64,
        clock: impl FnOnce() -> i64,
    ) -> Result<(), Refused> {
        let mut seen = match self.seen.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let now = clock();
        if exp + SKEW_S <= now {
            return Err(Refused::new(
                CLAIMS_CODE,
                "expired",
                "the nudge has expired",
            ));
        }
        seen.retain(|_, until| *until + SKEW_S > now);
        if seen.contains_key(jti) {
            return Err(Refused::new(
                REPLAY_CODE,
                "replay",
                "the nudge's jti was seen before",
            ));
        }
        if seen.len() >= MAX_SEEN {
            return Err(Refused::new(
                REPLAY_CODE,
                "replay-full",
                "too many nudges are held as seen; this one is refused until \
                 the oldest expire",
            ));
        }
        seen.insert(jti.to_string(), exp);
        Ok(())
    }

    /// A nudge admitted, or why not. `pdp_url` is `PEP_PDP_URL`; `names`
    /// those this PEP answers to. Nothing is fetched for a nudge whose
    /// header or unverified claims already refuse it.
    pub async fn admit(
        &self,
        body: &[u8],
        pdp_url: &str,
        names: &[String],
    ) -> Result<Admitted, Refused> {
        let Some(token) = token_of(body) else {
            return Err(Refused::new(
                UNSIGNED_CODE,
                "unsigned",
                "the nudge carries no signed jws",
            ));
        };
        if let Some(problem) = header_problem(&token) {
            return Err(problem);
        }
        let Some(said) = unverified_claims(&token) else {
            return Err(Refused::new(
                SIGNATURE_CODE,
                "not-a-jws",
                "the nudge's jws carries no JSON claims",
            ));
        };
        if let Some(problem) = claims_problem(&said, pdp_url, names, now_s()) {
            return Err(problem);
        }
        let uri = format!("{}{}", pdp_url.trim_end_matches('/'), JWKS_SUFFIX);
        let claims =
            match self.keys.verified_claims(&token, &uri).await {
                Ok(Some(claims)) => claims,
                Ok(None) => return Err(Refused::new(
                    SIGNATURE_CODE,
                    "key",
                    "no key in the realm's key set verifies the nudge (the \
                     set could not be fetched, or names no such kid)",
                )),
                Err(why) => {
                    return Err(Refused::new(SIGNATURE_CODE, "signature", why))
                }
            };
        // The VERIFIED claims, at the time verification ended.
        if let Some(problem) = claims_problem(&claims, pdp_url, names, now_s())
        {
            return Err(problem);
        }
        let jti = claims["jti"].as_str().unwrap_or("");
        let exp = claims["exp"].as_i64().unwrap_or(0);
        self.remember(jti, exp)?;
        Ok(Admitted {
            full: claims["full"].as_bool() == Some(true),
        })
    }

    /// Says a refusal: at warn the first time its reason is seen in this
    /// process, at debug from then on — never a line per nudge at warn.
    pub fn say(&self, refused: &Refused) {
        let first = match self.said.lock() {
            Ok(mut g) => g.insert(refused.reason),
            Err(p) => p.into_inner().insert(refused.reason),
        };
        if first {
            tracing::warn!(
                "{}xacml-pep: a nudge was refused 401 and nothing was pulled: \
                 {}. This PEP converges by polling. Said once for this \
                 reason; later ones are logged at debug.",
                tag(refused.code),
                refused.why
            );
        } else {
            tracing::debug!(
                "{}xacml-pep: a nudge was refused: {}.",
                tag(refused.code),
                refused.why
            );
        }
    }
}

#[cfg(test)]
pub mod testing {
    //! A signed nudge, made the way the service makes one.
    use super::*;
    use openssl::pkey::{PKey, Private};
    use serde_json::json;

    /// The claims the service signs, for `aud` from `iss`, now.
    pub fn claims(aud: &str, iss: &str, jti: &str, full: bool) -> Value {
        let now = chrono::Utc::now().timestamp();
        let mut claims = json!({ "iss": iss, "aud": aud, "iat": now,
                                 "exp": now + 60, "jti": jti,
                                 "event": NUDGE_EVENT });
        if full {
            claims["full"] = json!(true);
        }
        claims
    }

    /// The body the service sends: the plain members and the `jws`.
    pub fn body(key: &PKey<Private>, kid: &str, claims: &Value) -> String {
        let header = json!({ "alg": "RS256", "kid": kid, "typ": NUDGE_TYP });
        let jws = jwt::testing::sign_header(key, &header, claims);
        json!({ "event": NUDGE_EVENT, "at": "2026-12-01T00:00:00.000Z",
                "pdp": claims["iss"], "full": claims["full"],
                "jws": jws })
        .to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const PDP: &str = "https://sts.example:8081/realm/r1";

    fn names() -> Vec<String> {
        vec!["pep-1".to_string()]
    }

    fn good(now: i64) -> Value {
        json!({ "iss": "https://elsewhere:443/realm/r1/", "aud": "pep-1",
                "iat": now, "exp": now + 60, "jti": "j1",
                "event": NUDGE_EVENT })
    }

    #[test]
    fn the_poll_refreshes_the_key_set_before_it_goes_stale() {
        use std::time::Duration;
        // Two poll intervals, at least a minute, at most half the life.
        assert_eq!(warm_ahead(5_000), Duration::from_secs(60));
        assert_eq!(warm_ahead(45_000), Duration::from_secs(90));
        assert_eq!(warm_ahead(600_000), Duration::from_millis(JWKS_TTL_MS / 2));
        assert_eq!(
            warm_ahead(u64::MAX),
            Duration::from_millis(JWKS_TTL_MS / 2)
        );
    }

    #[test]
    fn the_issuer_is_compared_by_its_realm_path() {
        assert!(issuer_matches("https://a:1/realm/r1", PDP));
        assert!(issuer_matches("/realm/r1", PDP));
        assert!(issuer_matches("https://a/realm/r1/", PDP));
        assert!(!issuer_matches("https://a/realm/r2", PDP));
        assert!(!issuer_matches("https://a/realm/r", PDP));
        assert!(!issuer_matches("", PDP));
        assert!(!issuer_matches("pdp", PDP));
        // The default realm: nothing beyond the origin on either side.
        assert!(issuer_matches("https://a:8081", "https://sts:8081"));
        assert!(issuer_matches("/", "https://sts:8081/"));
        // ... and behind a proxy's prefix, as a named realm is.
        assert!(issuer_matches("/", "https://p/sts"));
        assert!(issuer_matches("https://a:8081/", "https://p/sts/"));
        assert!(!issuer_matches("/realm/r1", "https://p/sts"));
        // A PEP_PDP_URL that reaches the service under a proxy's prefix.
        assert!(issuer_matches("/realm/r1", "https://p/sts/realm/r1"));
        assert!(!issuer_matches("/realm/r1", "https://p/stsrealm/r1"));
    }

    #[test]
    fn every_claim_is_held() {
        let now = 1_000_000;
        assert_eq!(claims_problem(&good(now), PDP, &names(), now), None);
        let refused =
            |c: &Value| claims_problem(c, PDP, &names(), now).map(|r| r.reason);
        let mut c = good(now);
        c["aud"] = json!("pep-2");
        assert_eq!(refused(&c), Some("aud"));
        c["aud"] = json!(["pep-2", "pep-1"]);
        assert_eq!(refused(&c), None);
        let mut c = good(now);
        c["iss"] = json!("https://sts.example:8081/realm/r2");
        assert_eq!(refused(&c), Some("iss"));
        let mut c = good(now);
        c["event"] = json!("other");
        assert_eq!(refused(&c), Some("event"));
        let mut c = good(now);
        c["exp"] = json!(now - SKEW_S);
        c["iat"] = json!(now - SKEW_S - 60);
        assert_eq!(refused(&c), Some("expired"));
        let mut c = good(now);
        c["iat"] = json!(now + SKEW_S + 1);
        c["exp"] = json!(now + SKEW_S + 61);
        assert_eq!(refused(&c), Some("time"), "issued in the future");
        let mut c = good(now);
        c["exp"] = json!(now + MAX_LIFETIME_S + 1);
        assert_eq!(refused(&c), Some("time"), "too long a lifetime");
        let mut c = good(now);
        c["jti"] = json!("");
        assert_eq!(refused(&c), Some("jti"));
        // An empty name is no audience.
        let c = json!({ "aud": "" });
        assert_eq!(
            claims_problem(&c, PDP, &[String::new()], now).map(|r| r.reason),
            Some("event")
        );
    }

    #[test]
    fn the_header_must_be_a_nudge_s() {
        let key = jwt::testing::rsa_key();
        let claims = good(0);
        let typed = |typ: &str, alg: &str| {
            let header = json!({ "alg": alg, "typ": typ });
            jwt::testing::sign_header(&key, &header, &claims)
        };
        assert_eq!(header_problem(&typed(NUDGE_TYP, "RS256")), None);
        assert_eq!(
            header_problem(&typed("JWT", "RS256")).map(|r| r.reason),
            Some("typ")
        );
        let none = format!(
            "{}.{}.",
            jwt::b64url_encode(br#"{"alg":"none","typ":"pep-nudge+jwt"}"#),
            jwt::b64url_encode(b"{}")
        );
        assert_eq!(header_problem(&none).map(|r| r.reason), Some("alg"));
        assert_eq!(
            header_problem("not-a-jws").map(|r| r.reason),
            Some("not-a-jws")
        );
        // RFC 7515 section 4.1.11: a critical extension this PEP does not
        // understand — any, since it understands none — refuses the JWS.
        let critical = jwt::testing::sign_header(
            &key,
            &json!({ "alg": "RS256", "typ": NUDGE_TYP, "crit": ["exp"],
                     "exp": 1 }),
            &claims,
        );
        assert_eq!(header_problem(&critical).map(|r| r.reason), Some("crit"));
    }

    #[test]
    fn a_jti_is_accepted_once_and_forgotten_after_it_expires() {
        let options = crate::options::Options::from_env("0.0.0");
        let auth = NudgeAuth::new(PdpClient::new(&options).unwrap());
        assert!(auth.remember_with("a", 100, || 50).is_ok());
        assert_eq!(
            auth.remember_with("a", 100, || 60).map_err(|r| r.reason),
            Err("replay")
        );
        // Past its exp and the skew, it is pruned and may not be confused
        // with a replay any more (its own exp refuses it by then anyway).
        assert!(auth.remember_with("a", 200, || 100 + SKEW_S).is_ok());
    }

    /// THE CLOCK IS READ INSIDE THE LOCK (#2397's review): a nudge whose
    /// verification outlasted its `exp` is refused at the insert, so it
    /// cannot slip in after another nudge's prune dropped its first copy.
    #[test]
    fn a_nudge_past_its_exp_at_the_insert_is_refused() {
        let options = crate::options::Options::from_env("0.0.0");
        let auth = NudgeAuth::new(PdpClient::new(&options).unwrap());
        assert!(auth.remember_with("a", 100, || 50).is_ok());
        // Another nudge's prune, after a's exp and the skew, drops a.
        assert!(auth.remember_with("b", 300, || 100 + SKEW_S).is_ok());
        // A copy of a whose fetch was slow is refused as expired, not
        // admitted a second time.
        assert_eq!(
            auth.remember_with("a", 100, || 100 + SKEW_S)
                .map_err(|r| r.reason),
            Err("expired")
        );
    }

    #[test]
    fn the_set_of_jtis_is_bounded() {
        let options = crate::options::Options::from_env("0.0.0");
        let auth = NudgeAuth::new(PdpClient::new(&options).unwrap());
        for i in 0..MAX_SEEN {
            assert!(auth.remember_with(&format!("j{}", i), 1000, || 0).is_ok());
        }
        assert_eq!(
            auth.remember_with("one-more", 1000, || 0)
                .map_err(|r| r.reason),
            Err("replay-full")
        );
        // Once they expire there is room again.
        assert!(auth
            .remember_with("one-more", 2000, || 1000 + SKEW_S)
            .is_ok());
    }

    /// TWO COPIES AT ONCE ARE ONE NUDGE: sixteen threads released together
    /// present the same `jti`, two hundred rounds; exactly one is admitted
    /// each round.
    #[test]
    fn concurrent_copies_of_one_jti_are_accepted_once() {
        let options = crate::options::Options::from_env("0.0.0");
        let auth = std::sync::Arc::new(NudgeAuth::new(
            PdpClient::new(&options).unwrap(),
        ));
        for round in 0..200 {
            let barrier = std::sync::Arc::new(std::sync::Barrier::new(16));
            let jti = format!("round-{}", round);
            let handles: Vec<_> = (0..16)
                .map(|_| {
                    let (auth, barrier, jti) =
                        (auth.clone(), barrier.clone(), jti.clone());
                    std::thread::spawn(move || {
                        barrier.wait();
                        auth.remember_with(&jti, 1000, || 0).is_ok()
                    })
                })
                .collect();
            let admitted = handles
                .into_iter()
                .map(|h| h.join().unwrap())
                .filter(|ok| *ok)
                .count();
            assert_eq!(admitted, 1, "round {}", round);
        }
    }
}
