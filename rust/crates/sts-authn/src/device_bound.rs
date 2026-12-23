// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! DEVICE BOUND SESSION CREDENTIALS (#725, `authn/device_bound_sessions.ts`;
//! the W3C WebAppSec draft, whose sections are named below): the sign-on
//! session bound to a key the browser holds.
//!
//! * THE OFFER (9.1): the answer that sets the session cookie carries
//!   `Secure-Session-Registration`. A browser that does not know it ignores
//!   it, and its session stays the bearer session it was.
//! * REGISTRATION proves a new key over the offered challenge, once; from
//!   then on the session needs a short-lived second cookie beside its own.
//! * REFRESH renews that cookie for a proof with the bound key. A proof by
//!   another key, or over a challenge already spent, ends the session.
//! * NO CHALLENGE AND NO COOKIE IS STORED: both are MACs under the cluster's
//!   `dbsc` secret, so any node verifies what another made. A challenge is
//!   spent once, by a claim of the cluster's, which the door makes between
//!   the two halves here ([`Step::Spend`]).
//! * NO REFUSAL IS A 403: to a browser that means "sign this challenge"
//!   (8.8).
//!
//! Off by default and per realm (`authn.deviceBoundSessions`). The door
//! verifies the proof's signature on a crypto thread ([`Proof::verified`]).

use std::sync::Arc;

use serde_json::{json, Map, Value};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::mode::Mode;
use sts_core::settings::Settings;
use sts_crypto::structured_fields::{
    self as sf, Bare, InnerList, Item, Member,
};

use crate::js::{self, Object};
use crate::ports::{AuditLog, DeviceBinding, Request};

/// The registration endpoint, below the realm's prefix.
pub const REGISTER_PATH: &str = "/authn/dbsc/register";
/// The refresh endpoint, below the realm's prefix.
pub const REFRESH_PATH: &str = "/authn/dbsc/refresh";
/// The cookie a bound session needs beside `sts_session`.
pub const BOUND_COOKIE: &str = "sts_session_bound";
/// The claim scope a spent challenge is recorded under.
pub const CLAIM_SCOPE: &str = "authn.dbsc-challenge";

const ALGORITHMS: [&str; 2] = ["ES256", "RS256"];
const PROOF_TYP: &str = "dbsc+jwt";
const CHALLENGE_LABEL: &str = "sts-dbsc-challenge-v1";
const COOKIE_LABEL: &str = "sts-dbsc-cookie-v1";
// A challenge outlives the cookie it was handed out with.
const CHALLENGE_GRACE_S: i64 = 120;
const PRIVATE_MEMBERS: [&str; 8] =
    ["d", "p", "q", "dp", "dq", "qi", "k", "priv"];

/// What the module is built over.
pub struct Parts {
    pub settings: Arc<Settings>,
    pub mode: Arc<Mode>,
    pub audit: Arc<dyn AuditLog>,
    /// The cluster's `dbsc` secret.
    pub secret: Arc<dyn Fn() -> Result<String, String> + Send + Sync>,
    pub now_ms: Arc<dyn Fn() -> i64 + Send + Sync>,
    /// The hosts of the other listeners and of the debugger, which a
    /// session of the whole site must not cover (#742).
    pub siblings: Arc<dyn Fn() -> Vec<String> + Send + Sync>,
}

/// The two acts of a browser that speaks the draft.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Act {
    Register,
    Refresh,
}

impl Act {
    fn purpose(self) -> &'static str {
        match self {
            Act::Register => "register",
            Act::Refresh => "refresh",
        }
    }

    fn noun(self) -> &'static str {
        match self {
            Act::Register => "registration",
            Act::Refresh => "refresh",
        }
    }
}

/// A request to one of the two endpoints.
#[derive(Debug, Clone, Default)]
pub struct Arrival {
    pub request: Request,
    pub host: String,
    /// The realm's path prefix.
    pub prefix: String,
    /// `Secure-Session-Response`.
    pub response: String,
    /// `Sec-Secure-Session-Id`.
    pub id: String,
}

/// Finds the session a test holds of.
type Finding<'a> = &'a dyn Fn(&dyn Fn(&Value) -> bool) -> Found;
/// Changes the binding of the session named, where the change gives one.
type Keeping<'a> =
    &'a dyn Fn(&str, &dyn Fn(&Object) -> Option<Value>) -> Option<Value>;

/// The session a request is for, chosen among the browser's
/// (`sessionFor()`).
#[derive(Debug, Clone, Default)]
pub struct Found {
    pub session: Option<Value>,
    /// The browser holds signed-in sessions, none of which is the one.
    pub others: bool,
}

/// A proof read and not yet verified.
#[derive(Debug, Clone)]
pub struct Proof {
    raw: String,
    header: Value,
    jti: String,
}

impl Proof {
    /// Whether it is signed with `jwk` by `alg`: work for a crypto thread.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn verified(&self, jwk: &Value, alg: &str) -> bool {
        let read = sts_crypto::keys::JwsKey::from_jwk(jwk).and_then(|key| {
            sts_crypto::jws::verify_compact(
                &self.raw,
                &key,
                &sts_crypto::jws::VerifyOptions {
                    algorithms: &[alg],
                    empty_payload: false,
                    policy: sts_crypto::keys::KeyPolicy::STRICT,
                },
            )
        });
        if let Err(e) = &read {
            tracing::debug!("a device-bound session's proof: {e}");
        }
        read.is_ok()
    }
}

/// What a request is answered with.
#[derive(Debug, Default)]
pub struct Reply {
    pub status: u16,
    pub code: Option<ErrorCode>,
    pub body: Value,
    pub headers: Vec<(&'static str, String)>,
    /// `Set-Cookie` lines.
    pub cookies: Vec<String>,
    /// The session this evidence ends, and what is said of it.
    pub ends: Option<(Value, String)>,
}

/// What the door does next.
pub enum Step {
    Answer(Reply),
    /// Verify the proof with this key, then come back
    /// ([`DeviceBound::proved`]).
    Verify {
        session: Value,
        proof: Proof,
        jwk: Value,
        alg: String,
    },
    /// Spend this challenge for so long, then come back
    /// ([`DeviceBound::spent`]).
    Spend {
        session: Value,
        proof: Proof,
        challenge: String,
        ttl_ms: f64,
    },
}

/// What became of the claim on a challenge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Spent {
    Ok,
    Used,
    Store,
}

/// The module.
pub struct DeviceBound(Parts);

impl DeviceBound {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(parts: Parts) -> DeviceBound {
        DeviceBound(parts)
    }

    /// `enabled()`.
    // A hot path: asked by every session read; no span.
    pub fn enabled(&self) -> bool {
        self.0
            .settings
            .value_of("authn.deviceBoundSessions")
            .as_bool()
    }

    fn lifetime_s(&self) -> i64 {
        let set = self
            .0
            .settings
            .value_of("authn.deviceBoundCookieLifetimeS")
            .as_int();
        if set >= 1 {
            set
        } else {
            600
        }
    }

    fn whole_site(&self) -> bool {
        self.0
            .settings
            .value_of("authn.deviceBoundIncludeSite")
            .as_bool()
    }

    fn multiple_accounts(&self) -> bool {
        self.0.settings.value_of("authn.multipleAccounts").as_bool()
    }

    fn now(&self) -> i64 {
        (self.0.now_ms)()
    }

    // --- the MACs --------------------------------------------------------

    fn mac(&self, parts: &[&str]) -> Result<String, String> {
        let key = (self.0.secret)()?;
        let mac = sts_crypto::raw_sig::hmac_sha256(
            key.as_bytes(),
            parts.join("\n").as_bytes(),
        );
        Ok(sts_crypto::b64::encode(&mac.map_err(|e| e.to_string())?))
    }

    fn matches(&self, parts: &[&str], presented: &str) -> bool {
        match self.mac(parts) {
            Ok(mac) => sts_crypto::secrets::constant_time_equals(
                mac.as_bytes(),
                presented.as_bytes(),
            ),
            Err(why) => {
                tracing::warn!("a device-bound session's MAC: {why}");
                false
            }
        }
    }

    fn mint(&self, act: Act, sid: &str, id: &str) -> Result<String, String> {
        let expires = self.now() / 1000 + self.lifetime_s() + CHALLENGE_GRACE_S;
        let nonce = sts_crypto::random::random_bytes(16);
        let nonce = nonce.map_err(|e| e.to_string())?;
        let (expires, nonce) =
            (expires.to_string(), sts_crypto::b64::encode(&nonce));
        let realm = sts_core::realm::current_id();
        let parts = [
            CHALLENGE_LABEL,
            &realm,
            sid,
            id,
            act.purpose(),
            &expires,
            &nonce,
        ];
        Ok(format!("{expires}.{nonce}.{}", self.mac(&parts)?))
    }

    // `checkChallenge()`: `ok`, `foreign` or `expired`.
    fn challenge_is(
        &self,
        challenge: &str,
        act: Act,
        sid: &str,
        id: &str,
    ) -> &'static str {
        let parts: Vec<&str> = challenge.split('.').collect();
        let [expires, nonce, mac] = parts.as_slice() else {
            return "foreign";
        };
        let Some(expires_s) = seconds(expires) else {
            return "foreign";
        };
        let realm = sts_core::realm::current_id();
        let over = [
            CHALLENGE_LABEL,
            &realm,
            sid,
            id,
            act.purpose(),
            expires,
            nonce,
        ];
        if !self.matches(&over, mac) {
            "foreign"
        } else if expires_s * 1000 <= self.now() {
            "expired"
        } else {
            "ok"
        }
    }

    fn cookie_mac(
        &self,
        session: &Value,
        expires: &str,
        presented: Option<&str>,
    ) -> Result<String, String> {
        let realm = sts_core::realm::current_id();
        let (sid, id, jkt) = (
            text(session, "id"),
            text(&session["dbsc"], "id"),
            text(&session["dbsc"], "jkt"),
        );
        let over = [COOKIE_LABEL, &realm, &sid, &id, &jkt, expires];
        match presented {
            None => self.mac(&over),
            Some(mac) if self.matches(&over, mac) => Ok(String::new()),
            Some(_) => Err("not this binding's".to_string()),
        }
    }

    // --- the cookie ------------------------------------------------------

    // The attributes the cookie is set with are those the instructions
    // declare: a cookie that differs is one a browser refreshes for ever.
    fn attributes(&self, host: &str) -> String {
        let value = |key: &str| self.0.settings.value_of(key);
        let own = value("authn.cookieDomain").as_str().trim().to_string();
        let site = if self.whole_site() {
            self.widens_to(host)
        } else {
            String::new()
        };
        let domain = if site.is_empty() { own } else { site };
        let mut out = vec!["Path=/".to_string()];
        if !domain.is_empty() {
            out.push(format!("Domain={domain}"));
        }
        if value("global.https").as_bool() {
            out.push("Secure".to_string());
        }
        out.push("HttpOnly".to_string());
        out.push("SameSite=Lax".to_string());
        out.join("; ")
    }

    // `registrableDomain()` and `widensTo()`: `webauthn.rpId` where it
    // covers the host, else its last two labels; "" where there is no
    // wider site.
    fn widens_to(&self, host: &str) -> String {
        let name = bare_host(host);
        if !is_dns_site(&name) {
            return String::new();
        }
        let rp = self.0.settings.value_of("webauthn.rpId");
        let rp = bare_host(rp.as_str());
        if rp.contains('.') && (name == rp || is_below(&name, &rp)) {
            return if is_dns_site(&rp) { rp } else { String::new() };
        }
        let labels: Vec<&str> = name.split('.').collect();
        labels[labels.len().saturating_sub(2)..].join(".")
    }

    fn exclusions(&self, host: &str) -> Vec<Value> {
        let site = self.widens_to(host);
        if site.is_empty() {
            return Vec::new();
        }
        let own = bare_host(host);
        let mut found: Vec<String> = Vec::new();
        for one in (self.0.siblings)() {
            let bare = bare_host(&one);
            if !bare.is_empty()
                && bare != own
                && (bare == site || is_below(&bare, &site))
                && !found.contains(&bare)
            {
                found.push(bare);
            }
        }
        found
            .iter()
            .map(|domain| {
                json!({ "type": "exclude", "domain": domain, "path": "/" })
            })
            .collect()
    }

    fn bound_cookie(
        &self,
        session: &Value,
        host: &str,
    ) -> Result<String, String> {
        let now_s = self.now() / 1000;
        let ends = js::number_or_zero(session.get("expires"));
        let ends_s = (ends / 1000.0).floor() as i64;
        let wanted = now_s + self.lifetime_s();
        let least = if ends_s != 0 {
            wanted.min(ends_s)
        } else {
            wanted
        };
        let expires = least.max(now_s + 1);
        let mac = self.cookie_mac(session, &expires.to_string(), None)?;
        Ok(format!(
            "{}={expires}.{mac}; Max-Age={}; {}",
            cookie_name_of(session),
            expires - now_s,
            self.attributes(host)
        ))
    }

    fn challenge_header(&self, session: &Value) -> Result<String, String> {
        let id = text(&session["dbsc"], "id");
        let made = self.mint(Act::Refresh, &text(session, "id"), &id)?;
        Ok(sf::list_text(&[Member::Item(Item {
            value: Bare::String(made),
            params: vec![("id".into(), Bare::String(id))],
        })]))
    }

    /// `Secure-Session-Registration` for a session just signed in, where
    /// it is offered a binding ([`DeviceBinding::offer`] says when).
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn registration(
        &self,
        session: &Value,
        prefix: &str,
    ) -> Option<String> {
        if !self.offers(session) {
            return None;
        }
        let made = self.mint(Act::Register, &text(session, "id"), "");
        match made {
            Ok(challenge) => {
                Some(sf::list_text(&[Member::InnerList(InnerList {
                    items: ALGORITHMS
                        .iter()
                        .map(|alg| Item {
                            value: Bare::Token(alg.to_string()),
                            params: Vec::new(),
                        })
                        .collect(),
                    params: vec![
                        (
                            "path".into(),
                            Bare::String(format!("{prefix}{REGISTER_PATH}")),
                        ),
                        ("challenge".into(), Bare::String(challenge)),
                    ],
                })]))
            }
            Err(why) => {
                tracing::warn!(
                    "{}authn: session {} could not be offered device \
                     binding: {why}",
                    tag(codes::STS_AUTHN_0408),
                    text(session, "id")
                );
                None
            }
        }
    }

    fn offers(&self, session: &Value) -> bool {
        let no = Some(&Value::Bool(false));
        self.enabled()
            && !is_bound(session)
            && session.get("authenticated") != no
            && session.get("chosen") != no
            && !js::truthy(session.get("credentialKey"))
            && !js::truthy(session.get("rpSurface"))
    }

    // Section 9.6.
    fn instructions(&self, session: &Value, arrival: &Arrival) -> Value {
        let site = self.whole_site();
        let attributes = self.attributes(&arrival.host);
        let name = cookie_name_of(session);
        // The name the browser holds it by (#1441).
        let wire = if self.prefixes() {
            format!("{}{name}", wire_prefix(&attributes))
        } else {
            name
        };
        json!({
            "session_identifier": text(&session["dbsc"], "id"),
            "refresh_url": format!("{}{REFRESH_PATH}", arrival.prefix),
            "continue": true,
            "scope": {
                "include_site": site,
                "scope_specification": if site {
                    self.exclusions(&arrival.host)
                } else {
                    Vec::new()
                },
            },
            "credentials": [{ "type": "cookie", "name": wire,
                              "attributes": attributes }],
            "allowed_refresh_initiators": [],
        })
    }

    fn prefixes(&self) -> bool {
        self.0.mode.prefixes_cookies()
            && self.0.settings.value_of("global.https").as_bool()
    }

    // --- the endpoints ---------------------------------------------------

    fn refuse(
        &self,
        act: Act,
        status: u16,
        code: ErrorCode,
        why: &str,
        session: Option<&Value>,
    ) -> Reply {
        let act = act.noun();
        tracing::info!(
            "{}authn: a device-bound session {act} was refused: {why}.",
            tag(code)
        );
        let session = session.unwrap_or(&Value::Null);
        let who = js::or_empty(session["user"].get("username"));
        self.0.audit.audit(&json!({
            "action": format!("authn.session.{act}.refused"),
            "outcome": "failure", "actor": who, "target": who,
            "channel": "http", "protocol": "Authentication",
            "errorCode": code.as_str(),
            "summary": format!(
                "a device-bound session {act} was refused: {why}"),
            "detail": { "sessionId": text(session, "id") },
        }));
        let mut said = why.to_string();
        if let Some(first) = said.get(..1).map(str::to_uppercase) {
            said.replace_range(..1, &first);
        }
        Reply {
            status,
            code: Some(code),
            body: json!({ "error": "invalid_request",
                          "error_description": format!("{said}.") }),
            ..Reply::default()
        }
    }

    // Evidence that the cookie is in the wrong hands.
    fn ending(&self, session: Value, code: ErrorCode, why: &str) -> Reply {
        let said = format!("the refresh {why}; the session was ended");
        let mut reply =
            self.refuse(Act::Refresh, 401, code, &said, Some(&session));
        reply.cookies.push(format!(
            "{}=; Max-Age=0; {}",
            cookie_name_of(&session),
            self.attributes("")
        ));
        let by = format!("a device-bound session refresh that {why}");
        reply.ends = Some((session, by));
        reply
    }

    fn broken(&self, act: Act, session: &Value, why: &str) -> Reply {
        tracing::error!(
            "{}authn: a device-bound session's {}: {why}",
            tag(codes::STS_AUTHN_0399),
            act.noun()
        );
        let said = "the service could not make the next challenge";
        self.refuse(act, 503, codes::STS_AUTHN_0399, said, Some(session))
    }

    /// Either endpoint, up to where the proof's key is known. `find` reads
    /// the session the request is for: the one `pick` accepts among
    /// several accounts, else the browser's own.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn begin(
        &self,
        act: Act,
        arrival: &Arrival,
        find: Finding<'_>,
    ) -> Step {
        let no = |status, code, why: &str, session: Option<&Value>| {
            Step::Answer(self.refuse(act, status, code, why, session))
        };
        if !self.enabled() {
            return no(
                404,
                codes::STS_AUTHN_0390,
                "this realm does not bind sessions to a browser key \
                 (authn.deviceBoundSessions)",
                None,
            );
        }
        match act {
            Act::Register => self.begin_register(arrival, find, &no),
            Act::Refresh => self.begin_refresh(arrival, find, &no),
        }
    }

    fn begin_register(
        &self,
        arrival: &Arrival,
        find: Finding<'_>,
        no: &No<'_>,
    ) -> Step {
        let act = Act::Register;
        let proof = read_proof(&arrival.response);
        // Read first only to choose among a browser's accounts (#561).
        let jti = proof.as_ref().map_or("", |p| p.jti.as_str());
        let found = find(&|one| {
            self.challenge_is(jti, act, &text(one, "id"), "") != "foreign"
        });
        let Some(session) = found.session else {
            return match (found.others, &proof) {
                (false, _) => no(
                    401,
                    codes::STS_AUTHN_0391,
                    "no signed-in session is behind this request",
                    None,
                ),
                (true, Err((code, why))) => no(400, *code, why, None),
                (true, Ok(_)) => no(
                    400,
                    codes::STS_AUTHN_0397,
                    "the registration proof's challenge is not one this \
                     service offered any of this browser's signed-in \
                     accounts",
                    None,
                ),
            };
        };
        if is_bound(&session) {
            return no(
                409,
                codes::STS_AUTHN_0392,
                "the session is already bound to a key, and a second key is \
                 never accepted for it",
                Some(&session),
            );
        }
        let proof = match proof {
            Ok(proof) => proof,
            Err((code, why)) => return no(400, code, &why, Some(&session)),
        };
        let alg = text(&proof.header, "alg");
        if let Some(why) = key_problem(&proof.header) {
            return no(400, codes::STS_AUTHN_0395, &why, Some(&session));
        }
        Step::Verify {
            jwk: proof.header["jwk"].clone(),
            session,
            proof,
            alg,
        }
    }

    fn begin_refresh(
        &self,
        arrival: &Arrival,
        find: Finding<'_>,
        no: &No<'_>,
    ) -> Step {
        let id = header_string(&arrival.id, |bare| {
            (1..=128).contains(&bare.len()) && bare.bytes().all(is_url_safe)
        });
        if id.is_empty() {
            return no(
                400,
                codes::STS_AUTHN_0400,
                "the refresh carries no Sec-Secure-Session-Id",
                None,
            );
        }
        let names =
            |one: &Value| is_bound(one) && text(&one["dbsc"], "id") == id;
        let found = find(&names);
        let Some(session) = found.session else {
            return if found.others {
                no(
                    401,
                    codes::STS_AUTHN_0401,
                    "the refresh names a device-bound session none of this \
                     browser's signed-in accounts is",
                    None,
                )
            } else {
                no(
                    401,
                    codes::STS_AUTHN_0391,
                    "no signed-in session is behind this request",
                    None,
                )
            };
        };
        // The browser's stale registration is ended, not this session: it
        // may be left over from the one before.
        if !names(&session) {
            return no(
                401,
                codes::STS_AUTHN_0401,
                "the refresh names a device-bound session this sign-on \
                 session is not",
                Some(&session),
            );
        }
        let bare = |bare: &str| !bare.contains(char::is_whitespace);
        if header_string(&arrival.response, bare).is_empty() {
            return Step::Answer(self.challenged(
                &session,
                codes::STS_AUTHN_0402,
                "Sign the challenge in Secure-Session-Challenge.",
            ));
        }
        let proof = match read_proof(&arrival.response) {
            Ok(proof) => proof,
            Err((code, why)) => return no(400, code, &why, Some(&session)),
        };
        Step::Verify {
            jwk: session["dbsc"]["jwk"].clone(),
            alg: text(&session["dbsc"], "alg"),
            session,
            proof,
        }
    }

    // A 403 with a challenge: "sign this one and try again" (8.8).
    fn challenged(&self, session: &Value, code: ErrorCode, why: &str) -> Reply {
        tracing::debug!(
            "{}authn: a refresh of {}: a challenge is sent.",
            tag(code),
            text(session, "id")
        );
        match self.challenge_header(session) {
            Ok(challenge) => Reply {
                status: 403,
                code: Some(code),
                body: json!({ "error": "invalid_request",
                              "error_description": why }),
                headers: vec![("Secure-Session-Challenge", challenge)],
                ..Reply::default()
            },
            Err(why) => self.broken(Act::Refresh, session, &why),
        }
    }

    /// The proof's signature was checked: is its challenge this session's?
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn proved(
        &self,
        act: Act,
        session: Value,
        proof: Proof,
        verified: bool,
    ) -> Step {
        let id = match act {
            Act::Register => String::new(),
            Act::Refresh => text(&session["dbsc"], "id"),
        };
        // THE KEY FIRST at a refresh, whatever the challenge: another key
        // is what shows that the cookie is somewhere else.
        let same = act == Act::Register
            || proof.header["alg"] == session["dbsc"]["alg"];
        let no = |status, code, why: &str| {
            let refused = self.refuse(act, status, code, why, Some(&session));
            Step::Answer(refused)
        };
        if act == Act::Refresh && (!verified || !same) {
            return Step::Answer(self.ending(
                session,
                codes::STS_AUTHN_0403,
                "was not signed by the key the session is bound to",
            ));
        }
        if !verified {
            return no(
                400,
                codes::STS_AUTHN_0396,
                "the registration proof does not verify with the key in its \
                 own header",
            );
        }
        if act == Act::Refresh && proof.header.get("jwk").is_some() {
            return no(
                400,
                codes::STS_AUTHN_0405,
                "a refresh proof must not carry a jwk (section 9.10)",
            );
        }
        let fresh =
            self.challenge_is(&proof.jti, act, &text(&session, "id"), &id);
        if fresh != "ok" && act == Act::Refresh {
            let why = format!(
                "The challenge is {fresh}; sign the one in \
                 Secure-Session-Challenge."
            );
            let code = codes::STS_AUTHN_0397;
            return Step::Answer(self.challenged(&session, code, &why));
        }
        if fresh != "ok" {
            let why = format!(
                "the registration proof's challenge is {}",
                if fresh == "expired" {
                    "expired"
                } else {
                    "not one this service offered this session"
                }
            );
            return no(400, codes::STS_AUTHN_0397, &why);
        }
        let expires =
            proof.jti.split('.').next().and_then(seconds).unwrap_or(0);
        let left = expires * 1000 - self.now() + 60 * 1000;
        Step::Spend {
            challenge: proof.jti.clone(),
            ttl_ms: left.max(1000) as f64,
            session,
            proof,
        }
    }

    /// The challenge was spent, or was not: the answer, with the binding
    /// to keep on the session where there is one. `keep` writes it on the
    /// held row and answers the session as it then stands, or `None` where
    /// the session has gone or another request has bound it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn spent(
        &self,
        act: Act,
        arrival: &Arrival,
        session: Value,
        proof: &Proof,
        spent: Spent,
        keep: Keeping<'_>,
    ) -> Reply {
        match (spent, act) {
            (Spent::Ok, _) => {}
            (Spent::Used, Act::Refresh) => {
                return self.ending(
                    session,
                    codes::STS_AUTHN_0404,
                    "replayed a challenge already spent",
                );
            }
            (Spent::Used, Act::Register) => {
                let why = "the registration challenge was already used";
                let code = codes::STS_AUTHN_0398;
                return self.refuse(act, 400, code, why, Some(&session));
            }
            (Spent::Store, _) => {
                let why = "the cluster store could not record the challenge \
                           as spent";
                let code = codes::STS_AUTHN_0399;
                return self.refuse(act, 503, code, why, Some(&session));
            }
        }
        let sid = text(&session, "id");
        let id = match act {
            Act::Register => match sts_crypto::random::random_bytes(16) {
                Ok(drawn) => sts_crypto::b64::encode(&drawn),
                Err(e) => return self.broken(act, &session, &e.to_string()),
            },
            Act::Refresh => text(&session["dbsc"], "id"),
        };
        let kept = keep(&sid, &|row| self.binding(act, row, proof, &id));
        let Some(kept) = kept else {
            return match act {
                Act::Register => self.refuse(
                    act,
                    409,
                    codes::STS_AUTHN_0392,
                    "the session is already bound to a key, and a second key \
                     is never accepted for it",
                    Some(&session),
                ),
                Act::Refresh => self.refuse(
                    act,
                    401,
                    codes::STS_AUTHN_0391,
                    "no signed-in session is behind this request",
                    Some(&session),
                ),
            };
        };
        let lines = self.bound_cookie(&kept, &arrival.host);
        let (cookie, challenge) = match (lines, self.challenge_header(&kept)) {
            (Ok(cookie), Ok(challenge)) => (cookie, challenge),
            (Err(why), _) | (_, Err(why)) => {
                return self.broken(act, &kept, &why)
            }
        };
        self.done(act, &kept);
        Reply {
            status: 200,
            body: self.instructions(&kept, arrival),
            headers: vec![("Secure-Session-Challenge", challenge)],
            cookies: vec![cookie],
            ..Reply::default()
        }
    }

    // The binding as the held row is to have it.
    fn binding(
        &self,
        act: Act,
        row: &Object,
        proof: &Proof,
        id: &str,
    ) -> Option<Value> {
        let held = js::object_of(row.get("dbsc"));
        let mine = js::or_empty(held.get("id"));
        let bound = !mine.is_empty() && js::truthy(held.get("jkt"));
        let now = self.now();
        if act == Act::Refresh {
            if !bound || mine != id {
                return None;
            }
            let count = js::number_or_zero(held.get("refreshes")) + 1.0;
            let mut out = held;
            out.insert("refreshes".into(), js::num(count));
            out.insert("refreshedAt".into(), json!(now));
            return Some(Value::Object(out));
        }
        if bound {
            return None;
        }
        let public: Map<String, Value> = ["kty", "crv", "x", "y", "n", "e"]
            .iter()
            .filter_map(|m| {
                let v = proof.header["jwk"].get(*m)?;
                Some((m.to_string(), v.clone()))
            })
            .collect();
        let public = Value::Object(public);
        let jkt = sts_crypto::keys::jwk_thumbprint(&public)?;
        let offered = js::number_or_zero(held.get("offeredAt"));
        let mut out = json!({
            "id": id, "alg": proof.header["alg"], "jwk": public, "jkt": jkt,
            "boundAt": now, "refreshes": 0, "refreshedAt": 0,
            "offeredAt": if offered > 0.0 { js::num(offered) }
                         else { json!(now) },
        });
        if self.multiple_accounts() {
            // A cookie of this binding's own: one name for two accounts'
            // would have each refresh overwrite the other's (#561).
            out["cookie"] = json!(format!("{BOUND_COOKIE}_{id}"));
        }
        Some(out)
    }

    fn done(&self, act: Act, session: &Value) {
        let who = js::or_empty(session["user"].get("username"));
        let (sid, binding) = (text(session, "id"), &session["dbsc"]);
        let (action, summary, detail) = match act {
            Act::Register => (
                "authn.session.bound",
                format!(
                    "session {sid} was bound to a {} key the browser holds",
                    text(binding, "alg")
                ),
                json!({ "sessionId": sid, "alg": binding["alg"],
                        "jkt": binding["jkt"] }),
            ),
            Act::Refresh => (
                "authn.session.refreshed",
                format!(
                    "the bound cookie of session {sid} was renewed on a \
                     proof of its key"
                ),
                json!({ "sessionId": sid,
                        "refreshes": binding["refreshes"] }),
            ),
        };
        self.0.audit.audit(&json!({
            "action": action, "outcome": "success", "actor": who,
            "target": who, "channel": "http", "protocol": "Authentication",
            "summary": summary, "detail": detail,
        }));
    }

    // `factOf()`: the issuance gate reads the same.
    fn fact_of(&self, binding: &Object, bound: bool) -> &'static str {
        let offered = js::number_or_zero(binding.get("offeredAt"));
        if bound {
            "bound"
        } else if !js::strings(binding.get("skippedReasons")).is_empty() {
            "skipped"
        } else if offered == 0.0 {
            "none"
        } else {
            let wait = self
                .0
                .settings
                .value_of("authn.deviceBoundIssuanceWaitS")
                .as_int();
            if self.now() as f64 - offered > wait as f64 * 1000.0 {
                "timedout"
            } else {
                "pending"
            }
        }
    }
}

type No<'a> = dyn Fn(u16, ErrorCode, &str, Option<&Value>) -> Step + 'a;

impl DeviceBinding for DeviceBound {
    /// THE OFFER: the binding with the instant it was offered, which a
    /// second offer does not move. The header goes on the answer where it
    /// leaves ([`DeviceBound::registration`]).
    fn offer(&self, session: &Value) -> Option<Value> {
        let mut held = js::object_of(session.get("dbsc"));
        let offered = js::number_or_zero(held.get("offeredAt"));
        if !self.offers(session) || offered > 0.0 {
            return None;
        }
        held.insert("offeredAt".into(), json!(self.now()));
        Some(Value::Object(held))
    }

    /// Always, but for a bound session without its bound cookie. That is
    /// not an ending: a browser that holds the key refreshes the cookie.
    fn honours(&self, session: &Value, request: Option<&Request>) -> bool {
        if !is_bound(session) || !self.enabled() {
            return true;
        }
        let name = cookie_name_of(session);
        let value = request.map_or("", |r| raw_cookie(&r.cookie, &name));
        let (expires, mac) = value.split_once('.').unwrap_or(("", ""));
        // As it was written: no leading zero.
        let ok = seconds(expires).is_some_and(|s| {
            s.to_string() == expires
                && s * 1000 > self.now()
                && self.cookie_mac(session, expires, Some(mac)).is_ok()
        });
        if !ok {
            tracing::debug!(
                "{}authn: the device-bound session {} was presented without \
                 a valid bound cookie ({}) and was not honoured for this \
                 request.",
                tag(codes::STS_AUTHN_0406),
                text(session, "id"),
                if value.is_empty() {
                    "none"
                } else {
                    "expired or not this binding's"
                }
            );
        }
        ok
    }

    /// `Secure-Session-Skipped` (9.5, #743) on a session not yet bound:
    /// the binding with the reasons, where they are news.
    fn note_skipped(
        &self,
        session: &Value,
        request: Option<&Request>,
    ) -> Option<Value> {
        let said = request.map_or("", |r| r.skipped.trim());
        if said.is_empty() || is_bound(session) || !self.enabled() {
            return None;
        }
        let who = js::or_empty(session["user"].get("username"));
        let sid = text(session, "id");
        let (reasons, ids) = match skipped(said) {
            Ok(read) => read,
            Err(why) => {
                tracing::debug!(
                    "{}authn: Secure-Session-Skipped on session {sid} was \
                     not a list of sf-tokens ({why}) and was not recorded.",
                    tag(codes::STS_AUTHN_0460)
                );
                self.0.audit.audit(&json!({
                    "action": "authn.session.binding-skipped",
                    "outcome": "failure",
                    "errorCode": codes::STS_AUTHN_0460.as_str(),
                    "actor": who, "target": sid, "channel": "http",
                    "protocol": "Authentication",
                    "summary": format!(
                        "Secure-Session-Skipped on session {sid} was \
                         malformed and was not recorded"),
                    "detail": { "sessionId": sid, "why": why },
                }));
                return None;
            }
        };
        let mut held = js::object_of(session.get("dbsc"));
        if reasons.is_empty()
            || js::strings(held.get("skippedReasons")) == reasons
                && js::strings(held.get("skippedIds")) == ids
        {
            return None;
        }
        held.insert("skippedReasons".into(), json!(reasons));
        held.insert("skippedIds".into(), json!(ids));
        self.0.audit.audit(&json!({
            "action": "authn.session.binding-skipped", "outcome": "success",
            "actor": who, "target": who, "channel": "http",
            "protocol": "Authentication",
            "summary": format!("session {sid} skipped device binding ({})",
                               reasons.join(", ")),
            "detail": { "sessionId": sid, "reasons": reasons, "ids": ids },
        }));
        Some(Value::Object(held))
    }

    fn binding_of(&self, session: &Value) -> Value {
        let bound = is_bound(session);
        let held = js::object_of(session.get("dbsc"));
        let number = |name: &str| {
            if bound {
                js::num(js::number_or_zero(held.get(name)))
            } else {
                json!(0)
            }
        };
        json!({
            "bound": bound,
            "alg": if bound { js::or_empty(held.get("alg")) }
                   else { String::new() },
            "boundAt": number("boundAt"),
            "refreshes": number("refreshes"),
            "refreshedAt": number("refreshedAt"),
            "fact": self.fact_of(&held, bound),
            "reasons": js::strings(held.get("skippedReasons")),
        })
    }
}

fn text(row: &Value, name: &str) -> String {
    js::or_empty(row.get(name))
}

fn is_bound(session: &Value) -> bool {
    let has = |name: &str| js::truthy(session["dbsc"].get(name));
    has("jkt") && has("id")
}

/// The cookie a binding asks for: its own where the browser may hold
/// several accounts, kept on the binding whatever the setting does later.
fn cookie_name_of(session: &Value) -> String {
    let named = session["dbsc"]["cookie"].as_str().unwrap_or("");
    if (1..=160).contains(&named.len()) && named.bytes().all(is_url_safe) {
        named.to_string()
    } else {
        BOUND_COOKIE.to_string()
    }
}

// The value as it stands, the last of a name.
fn raw_cookie<'a>(header: &'a str, name: &str) -> &'a str {
    let named = |part: &'a str| {
        let (key, value) = part.split_once('=')?;
        (key.trim() == name).then(|| value.trim())
    };
    header
        .split(';')
        .filter_map(named)
        .next_back()
        .unwrap_or("")
}

// One to twelve digits.
fn seconds(said: &str) -> Option<i64> {
    let digits = said.bytes().all(|c| c.is_ascii_digit());
    if digits && (1..=12).contains(&said.len()) {
        said.parse().ok()
    } else {
        None
    }
}

fn is_url_safe(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'-' || c == b'_'
}

// A cookie's prefix on the wire (`CookieWire.prefixFor()`).
fn wire_prefix(attributes: &str) -> &'static str {
    if attributes.contains("Domain=") {
        "__Secure-"
    } else {
        "__Host-"
    }
}

// `bareHost()`: the host of an address or a Host header.
fn bare_host(value: &str) -> String {
    let mut name = value.trim().to_lowercase();
    if let Some((_, rest)) = name.split_once("://") {
        name = rest.to_string();
    }
    let cut = name.split(['/', '?']).next().unwrap_or("");
    let bare = if let Some(rest) = cut.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else if cut.matches(':').count() == 1 {
        cut.split(':').next().unwrap_or("")
    } else {
        cut
    };
    bare.strip_suffix('.').unwrap_or(bare).to_string()
}

fn is_below(name: &str, site: &str) -> bool {
    name.strip_suffix(site)
        .is_some_and(|sub| sub.ends_with('.'))
}

// A name of two labels or more, and no address.
fn is_dns_site(name: &str) -> bool {
    name.contains('.')
        && !name.contains(':')
        && name.parse::<std::net::Ipv4Addr>().is_err()
}

// A header that is an sf-string (9.3, 9.4). A bare value of the field's own
// shape is taken as it stands: a refusal would sign the person out over
// quotes that nobody sees.
fn header_string(raw: &str, is_bare: impl Fn(&str) -> bool) -> String {
    let raw = raw.trim();
    if raw.is_empty() {
        return String::new();
    }
    match sf::parse_item(raw) {
        Ok(item) => match item.value {
            Bare::String(text) => text,
            _ => String::new(),
        },
        Err(e) => {
            tracing::debug!("a device-bound session's header: {e}");
            if is_bare(raw) {
                raw.to_string()
            } else {
                String::new()
            }
        }
    }
}

fn read_proof(raw: &str) -> Result<Proof, (ErrorCode, String)> {
    let is_jws = |bare: &str| {
        let parts: Vec<&str> = bare.split('.').collect();
        parts.len() == 3
            && !parts[0].is_empty()
            && !parts[1].is_empty()
            && parts.iter().all(|p| p.bytes().all(is_url_safe))
    };
    let raw = header_string(raw, is_jws);
    if raw.is_empty() {
        return Err((
            codes::STS_AUTHN_0393,
            "the request carries no Secure-Session-Response, or one that is \
             not a structured string"
                .to_string(),
        ));
    }
    let no = |why: String| Err((codes::STS_AUTHN_0394, why));
    let read = sts_crypto::jws::decode_jws(&raw)
        .filter(|r| r.header.is_object() && r.payload.is_object());
    let Some(read) = read else {
        return no(
            "the DBSC proof is not a compact JWS of JSON objects".to_string()
        );
    };
    if read.header["typ"] != PROOF_TYP {
        return no(format!(
            "the DBSC proof has typ {}, not \"{PROOF_TYP}\"",
            shown(read.header.get("typ"))
        ));
    }
    let jti = read.payload["jti"].as_str().unwrap_or("").to_string();
    if jti.is_empty() {
        return no("the DBSC proof carries no jti".to_string());
    }
    Ok(Proof {
        raw,
        header: read.header,
        jti,
    })
}

// `JSON.stringify()`.
fn shown(value: Option<&Value>) -> String {
    value.map_or_else(|| "undefined".to_string(), js::stringify)
}

// `keyProblem()`: an offered algorithm, and a public key of its type.
fn key_problem(header: &Value) -> Option<String> {
    let (kty, crv) = match header["alg"].as_str() {
        Some("ES256") => ("EC", "P-256"),
        Some("RS256") => ("RSA", ""),
        _ => {
            return Some(format!(
                "the DBSC proof is signed with {}, which was not offered \
                 ({})",
                shown(header.get("alg")),
                ALGORITHMS.join(", ")
            ))
        }
    };
    let jwk = &header["jwk"];
    let (held, curve) = (text(jwk, "kty"), text(jwk, "crv"));
    if held.is_empty() {
        return Some("the registration proof carries no jwk".to_string());
    }
    if PRIVATE_MEMBERS.iter().any(|m| jwk.get(*m).is_some()) {
        return Some(
            "the registration proof's jwk carries private key material"
                .to_string(),
        );
    }
    if held != kty || (!crv.is_empty() && curve != crv) {
        let curve = match curve.as_str() {
            "" => String::new(),
            curve => format!("/{curve}"),
        };
        return Some(format!(
            "the registration proof's jwk ({held}{curve}) does not match its \
             alg {}",
            text(header, "alg")
        ));
    }
    None
}

// `parseSkipped()`: the tokens, and each one's `session_identifier`.
fn skipped(said: &str) -> Result<(Vec<String>, Vec<String>), &'static str> {
    let list = sf::parse_list(said).map_err(|e| {
        tracing::debug!("Secure-Session-Skipped: {e}");
        "it is not a Structured Field list"
    })?;
    let mut out = (Vec::new(), Vec::new());
    for member in list {
        let Member::Item(Item {
            value: Bare::Token(reason),
            params,
        }) = member
        else {
            return Err("a member is not an sf-token");
        };
        let id = match sf::param(&params, "session_identifier") {
            None => String::new(),
            Some(Bare::String(id)) => id.clone(),
            Some(_) => return Err("session_identifier is not an sf-string"),
        };
        out.0.push(reason);
        out.1.push(id);
    }
    Ok(out)
}

#[cfg(test)]
#[path = "device_bound_tests.rs"]
mod tests;
