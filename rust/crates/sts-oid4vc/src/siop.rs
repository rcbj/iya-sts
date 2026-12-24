// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `siop.ts`: a self-issued ID Token (SIOPv2), whose key it is, and the
//! person who enrolled it.
//!
//! A TOKEN THAT NAMES ITSELF PROVES ONLY THAT ITS KEY SIGNED IT. A
//! [`VerifiedIdToken`] says that; [`sign_in_outcome`] asks who enrolled the
//! subject, and only a subject its person's wallet proved, or an
//! administrator enrolled by value, signs anybody in.

use async_trait::async_trait;
use serde_json::{json, Map, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_crypto::algorithms::{Registry, SignaturePolicy};
use sts_crypto::jws::{verify_compact_under, VerifyOptions};
use sts_crypto::keys::{JwsKey, KeyPolicy};
use sts_crypto::secrets::constant_time_equals;
use sts_oauth::dpop::thumbprint;
use sts_oauth::js::{iso_instant, node_segment_json, truthy};

use crate::checks::Checks;
use crate::js;
use crate::multikey::{public_jwk_of, resolve_verification_method};
use crate::person_did::ProvedKey;
use crate::ports::{Claimed, OneTimeValues, Settings};
use crate::properties::{
    CLAIM_SKEW_MS, MAX_SUBJECTS, REPORTED_NAME_MAX, SKEW_S,
};
use crate::vp_answer::{Outcome, Person, Refused};
use crate::{VcError, VcResult};

/// `SUBJECT_SYNTAX_TYPES`.
pub const SUBJECT_SYNTAX_TYPES: [&str; 4] = [
    "urn:ietf:params:oauth:jwk-thumbprint",
    "did:jwk",
    "did:key",
    "did:web",
];
/// `THUMBPRINT_URI_PREFIX` (RFC 9278).
pub const THUMBPRINT_URI: &str =
    "urn:ietf:params:oauth:jwk-thumbprint:sha-256:";

/// How a subject came to be enrolled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proof {
    /// Its person's wallet proved it.
    Wallet,
    /// An administrator named it by value.
    Admin,
    /// Published with a key this realm keeps.
    Realm,
    /// Published with a key this realm handed over, not proved since.
    Issued,
}

impl Proof {
    #[tracing::instrument(level = "trace")]
    pub fn as_str(self) -> &'static str {
        match self {
            Proof::Wallet => "wallet",
            Proof::Admin => "admin",
            Proof::Realm => "realm",
            Proof::Issued => "issued",
        }
    }

    /// `RELEASABLE_PROOFS`: whether a claim may carry the subject.
    #[tracing::instrument(level = "trace")]
    pub fn releasable(self) -> bool {
        self != Proof::Admin
    }
}

/// A subject enrolled for a person.
#[derive(Debug, Clone, PartialEq)]
pub struct Enrolled {
    pub subject: String,
    pub label: String,
    pub enrolled_at: String,
    pub by: String,
    pub proof: Proof,
    pub proved_at: String,
    pub key_alg: String,
    pub location: Option<Json>,
    pub preferred: bool,
    /// The thumbprints a did:web may sign in with.
    pub pinned_keys: Vec<String>,
}

impl Enrolled {
    /// One of the values the directory keeps (`parseValue()`,
    /// `provenanceOf()`). A value that says no proof it knows is an
    /// administrator's, unless its person enrolled it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn read(value: &str) -> Option<Enrolled> {
        let one: Json = serde_json::from_str(value).ok()?;
        let subject = one["subject"].as_str()?.to_string();
        let by = js::or_empty(one.get("by"));
        let own = by.strip_prefix("self").is_some_and(|rest| {
            !rest.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
        });
        let proof = match one["proof"].as_str() {
            Some("wallet") => Proof::Wallet,
            Some("admin") => Proof::Admin,
            Some("realm") => Proof::Realm,
            Some("issued") => Proof::Issued,
            _ if own => Proof::Wallet,
            _ => Proof::Admin,
        };
        let pins = one["pinnedKeys"].as_array().into_iter().flatten();
        Some(Enrolled {
            subject,
            label: js::or_empty(one.get("label")),
            enrolled_at: js::or_empty(one.get("enrolledAt")),
            by,
            proof,
            proved_at: js::or_empty(one.get("provedAt")),
            key_alg: js::or_empty(one.get("keyAlg")),
            location: one.get("location").cloned(),
            preferred: proof.releasable() && one["preferred"] == true,
            pinned_keys: pins
                .filter_map(Json::as_str)
                .map(String::from)
                .collect(),
        })
    }

    /// The value the directory keeps of it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn value(&self) -> String {
        let mut out = json!({
            "subject": self.subject,
            "label": self.label,
            "enrolledAt": self.enrolled_at,
            "by": self.by,
            "proof": self.proof.as_str(),
        });
        for (name, held) in
            [("provedAt", &self.proved_at), ("keyAlg", &self.key_alg)]
        {
            if !held.is_empty() {
                out[name] = json!(held);
            }
        }
        if let Some(location) = &self.location {
            out["location"] = location.clone();
        }
        if self.preferred {
            out["preferred"] = json!(true);
        }
        if !self.pinned_keys.is_empty() {
            out["pinnedKeys"] = json!(self.pinned_keys);
        }
        js::stringify(Some(&out))
    }
}

/// What pinning a key on first use answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pinning {
    Pinned,
    /// Keys were pinned meanwhile, and these are they.
    Held(Vec<String>),
    NotStored,
}

/// The subjects enrolled in the ambient realm.
pub trait SubjectRegister: Send + Sync {
    /// Whom a subject is enrolled for, or empty.
    fn owner_of(&self, subject: &str) -> String;
    /// `None` where the realm has no such person.
    fn list(&self, username: &str) -> Option<Vec<Enrolled>>;
}

/// The same register where a sign-in may pin a key as well.
pub trait PinningRegister: SubjectRegister {
    /// Pins a key where none is, in one step.
    fn pin(&self, username: &str, subject: &str, thumbprint: &str) -> Pinning;
}

/// The DID documents a did:web is resolved from.
#[async_trait]
pub trait WebDids: Send + Sync {
    /// `hostedKey()`: the key a DID URL names in the current version of a
    /// did:web this realm publishes, `None` for any other DID, and in words
    /// why there is no such key.
    fn hosted_key(&self, did_url: &str) -> Option<Result<Json, String>>;
    /// Fetches a DID document, within the federation's rules for a URL
    /// somebody else chose (`fedHttp.fetchPublished()`).
    async fn fetch(&self, url: &str) -> VcResult<Json>;
}

/// The members SIOP adds to `client_metadata`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn client_metadata(algs: &[String]) -> Map<String, Json> {
    let mut out = Map::new();
    out.insert(
        "subject_syntax_types_supported".to_string(),
        json!(SUBJECT_SYNTAX_TYPES),
    );
    out.insert(
        "id_token_signing_alg_values_supported".to_string(),
        json!(algs),
    );
    out
}

#[tracing::instrument(level = "trace", skip_all)]
pub(crate) fn is_thumbprint(text: &str) -> bool {
    text.len() == 43
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// `normalise()`: a subject in the one spelling it is enrolled under, or
/// empty for what is none.
#[tracing::instrument(level = "debug", skip_all)]
pub fn normalise(raw: &str) -> String {
    let text = raw.trim_matches(js::is_space);
    let (did, fragment) = text.split_once('#').unwrap_or((text, ""));
    let id = ["did:jwk:", "did:key:", "did:web:"]
        .into_iter()
        .find_map(|method| did.strip_prefix(method));
    let plain = |id: &str| {
        !id.is_empty()
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._%:-".contains(&b))
    };
    let one_line = !fragment.contains(['\n', '\r', '\u{2028}', '\u{2029}']);
    if id.is_some_and(plain) && one_line {
        return did.to_string();
    }
    if text.strip_prefix(THUMBPRINT_URI).is_some_and(is_thumbprint) {
        return text.to_string();
    }
    if is_thumbprint(text) {
        return format!("{}{}", THUMBPRINT_URI, text);
    }
    if text.starts_with('{') {
        let jwk: Json = serde_json::from_str(text).unwrap_or_default();
        if jwk.is_object() && jwk.get("d").is_none() {
            let public = public_jwk_of(&jwk).ok();
            if let Some(print) = public.as_ref().and_then(thumbprint) {
                return format!("{}{}", THUMBPRINT_URI, print);
            }
        }
    }
    String::new()
}

/// `didWebUrl()`.
#[tracing::instrument(level = "debug")]
pub fn did_web_url(did: &str) -> VcResult<String> {
    let id = did
        .strip_prefix("did:web:")
        .ok_or_else(|| VcError::new(format!("{} is not a did:web.", did)))?;
    let mut parts = Vec::new();
    for part in id.split(':') {
        let read = percent_decoded(part)
            .ok_or_else(|| VcError::new("URI malformed"))?;
        parts.push(read);
    }
    let host = parts.remove(0);
    Ok(if parts.is_empty() {
        format!("https://{}/.well-known/did.json", host)
    } else {
        format!("https://{}/{}/did.json", host, parts.join("/"))
    })
}

fn percent_decoded(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] == b'%' {
            let digits = text.get(at + 1..at + 3)?;
            if !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            out.push(u8::from_str_radix(digits, 16).ok()?);
            at += 3;
        } else {
            out.push(bytes[at]);
            at += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// The id of a method, or of a reference to one, with its DID.
fn full_id(did: &str, one: &Json) -> String {
    let id = one.as_str().or_else(|| one["id"].as_str()).unwrap_or("");
    if id.starts_with('#') {
        format!("{}{}", did, id)
    } else {
        id.to_string()
    }
}

fn authentication(document: &Json) -> &[Json] {
    document["authentication"].as_array().map_or(&[], |one| one)
}

fn names_itself(document: &Json, did: &str) -> VcResult<()> {
    if document["id"] == did {
        return Ok(());
    }
    let named = if document.is_null() {
        Some(document)
    } else {
        document.get("id")
    };
    Err(VcError::new(format!(
        "the did:web document fetched for {} names id \"{}\".",
        did,
        js::text(named)
    )))
}

/// `didWebMethodKey()`: the key of a method the document lists under
/// `authentication`.
fn method_key(document: &Json, did: &str, absolute: &str) -> VcResult<Json> {
    names_itself(document, did)?;
    let listed = authentication(document);
    if !listed.iter().any(|one| full_id(did, one) == absolute) {
        return Err(VcError::new(format!(
            "{} is not in the DID document's authentication relationship.",
            absolute
        )));
    }
    let methods = document["verificationMethod"].as_array();
    let key = methods
        .into_iter()
        .flatten()
        .chain(listed.iter())
        .find(|one| one.is_object() && full_id(did, one) == absolute)
        .and_then(|method| method.get("publicKeyJwk"))
        .filter(|jwk| truthy(Some(jwk)))
        .ok_or_else(|| {
            VcError::new(format!(
                "{} has no publicKeyJwk in the DID document.",
                absolute
            ))
        })?;
    public_jwk_of(key)
}

/// `authenticationKeys()`: the thumbprints a did:web enrolled by value is
/// pinned to.
#[tracing::instrument(level = "debug", skip(document))]
pub fn authentication_keys(
    document: &Json,
    did: &str,
) -> VcResult<Vec<String>> {
    names_itself(document, did)?;
    let mut out = Vec::new();
    for one in authentication(document) {
        let key = method_key(document, did, &full_id(did, one)).ok();
        let print = key.as_ref().and_then(thumbprint);
        out.extend(print.filter(|print| !out.contains(print)));
    }
    if out.is_empty() {
        return Err(VcError::new(
            "the DID document names no authentication method with a \
             publicKeyJwk.",
        ));
    }
    Ok(out)
}

/// The enrolment an ID Token was asked for, which may fetch one DID
/// document.
pub struct Enrolment<'a> {
    pub username: &'a str,
    /// The state of its transaction, and when that expires.
    pub state: &'a str,
    pub expires_ms: i64,
}

/// What an ID Token is checked against.
pub struct Expected<'a> {
    pub client_id: &'a str,
    pub nonce: &'a str,
    pub enrolment: Option<Enrolment<'a>>,
}

/// An ID Token its subject's own key signed, for this request.
#[derive(Debug, Clone, PartialEq)]
pub struct VerifiedIdToken {
    subject: String,
    jwk: Json,
    key_thumbprint: String,
    alg: String,
    claims: Json,
}

impl VerifiedIdToken {
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn subject(&self) -> &str {
        &self.subject
    }

    #[tracing::instrument(level = "trace", skip_all)]
    pub fn jwk(&self) -> &Json {
        &self.jwk
    }

    #[tracing::instrument(level = "trace", skip_all)]
    pub fn key_thumbprint(&self) -> &str {
        &self.key_thumbprint
    }

    #[tracing::instrument(level = "trace", skip_all)]
    pub fn alg(&self) -> &str {
        &self.alg
    }

    #[tracing::instrument(level = "trace", skip_all)]
    pub fn claims(&self) -> &Json {
        &self.claims
    }
}

/// An ID Token as it was read, and what each check of it answered.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct IdTokenReport {
    pub checks: Checks,
    /// Where one check has a code and a sentence of its own.
    pub refused: Option<(ErrorCode, String)>,
    /// What it names, where its own key signed it.
    read: Option<VerifiedIdToken>,
}

impl IdTokenReport {
    /// It, where every check passed.
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn verified(&self) -> Option<&VerifiedIdToken> {
        self.read.as_ref().filter(|_| self.checks.ok())
    }

    /// The subject its own key signed for, or empty.
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn subject(&self) -> &str {
        self.read.as_ref().map_or("", |one| one.subject.as_str())
    }

    /// What its own key signed, whatever else was wrong with it: for the
    /// report of a refusal, and for nothing that acts on it.
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn said(&self) -> Option<&Json> {
        self.read.as_ref().map(|one| &one.claims)
    }
}

/// `Siop`, over the ambient realm.
pub struct Siop<'a> {
    pub settings: &'a dyn Settings,
    /// The realm's accept lists.
    pub policy: &'a dyn SignaturePolicy,
    pub key_policy: KeyPolicy,
    pub register: &'a dyn PinningRegister,
    pub dids: &'a dyn WebDids,
    pub once: &'a dyn OneTimeValues,
    /// `mode.pinsSelfIssuedKeysOnFirstUse()`, which product answers no.
    pub pins_on_first_use: bool,
    pub now_ms: i64,
}

impl Siop<'_> {
    /// `verifyIdToken()`. A signature is CPU work, and a did:web is fetched
    /// only for a token that passed everything else.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn verify(
        &self,
        token: &str,
        expected: &Expected<'_>,
    ) -> IdTokenReport {
        let mut report = IdTokenReport::default();
        let checks = &mut report.checks;
        let text = token.trim_matches(js::is_space);
        let parts: Vec<&str> = text.split('.').collect();
        let read = |at: usize| {
            let part = parts.get(at)?;
            node_segment_json(part).ok().filter(|v| truthy(Some(v)))
        };
        let read = read(0).zip(read(1)).filter(|_| parts.len() == 3);
        let detail = "a compact JWS with a JSON header and payload";
        checks.add("id_token", read.is_some(), detail);
        let Some((header, claims)) = read else {
            return report;
        };
        let sub = claims["sub"].as_str().unwrap_or("");
        let itself = checks.add(
            "iss equals sub",
            !sub.is_empty() && claims["iss"] == sub,
            format!(
                "iss \"{}\", sub \"{}\" (a self-issued ID Token names itself)",
                js::text(claims.get("iss")),
                sub
            ),
        );
        if !itself {
            return report;
        }
        let about = self.claim_checks(&claims, expected);
        let claims_ok = about.iter().all(|(_, ok, _)| *ok);
        let named = self.subject_key(&header, &claims, claims_ok, expected);
        let (subject, jwk) = match named.await {
            Ok(named) => named,
            Err(e) => {
                if let Some(code) = e.code {
                    let why = format!(
                        "The self-issued ID Token's key could not be \
                         resolved: {}",
                        e.message
                    );
                    report.refused = Some((code, why));
                }
                checks.add("subject key", false, e.message);
                for (name, ok, detail) in about {
                    checks.add(name, ok, detail);
                }
                return report;
            }
        };
        checks.add("subject key", true, subject.clone());
        let algorithms = Registry::get().asymmetric_jose_names();
        let algorithms: Vec<&str> =
            algorithms.iter().map(String::as_str).collect();
        let options = VerifyOptions {
            algorithms: &algorithms,
            empty_payload: false,
            policy: self.key_policy,
        };
        let verified = JwsKey::from_jwk(&jwk).and_then(|key| {
            verify_compact_under(text, &key, &options, self.policy)
        });
        let alg = js::or_empty(header.get("alg"));
        if let Err(e) = verified {
            checks.add("signature", false, e.to_string());
            return report;
        }
        let detail = format!("{}, by the subject's own key", alg);
        checks.add("signature", true, detail);
        for (name, ok, detail) in about {
            checks.add(name, ok, detail);
        }
        let Some(key_thumbprint) = thumbprint(&jwk) else {
            checks.add("subject key", false, "it has no thumbprint");
            return report;
        };
        let web = subject.starts_with("did:web:");
        if claims_ok && web && expected.enrolment.is_none() {
            match self.pinned(&subject, &key_thumbprint) {
                Ok(detail) => {
                    checks.add("pinned key", true, detail);
                }
                Err(e) => {
                    checks.add("pinned key", false, e.message.clone());
                    report.refused = e.code.map(|code| (code, e.message));
                }
            }
        }
        report.read = Some(VerifiedIdToken {
            subject,
            jwk,
            key_thumbprint,
            alg,
            claims,
        });
        report
    }

    fn claim_checks(
        &self,
        claims: &Json,
        expected: &Expected,
    ) -> Vec<(&'static str, bool, String)> {
        let now_s = self.now_ms.div_euclid(1000);
        let now = now_s as f64;
        let skew = SKEW_S as f64;
        let max_age = self.settings.number("oid4vp.siopIdTokenMaxAgeS");
        let audience = js::many(claims.get("aud"));
        let nonce = claims["nonce"].as_str().unwrap_or("");
        let exp = js::to_number(claims.get("exp"));
        let iat = js::to_number(claims.get("iat"));
        vec![
            (
                "aud",
                audience.iter().any(|one| **one == expected.client_id),
                format!(
                    "must name this Verifier, \"{}\"; it names {}",
                    expected.client_id,
                    js::stringify(claims.get("aud"))
                ),
            ),
            (
                "nonce",
                !nonce.is_empty()
                    && constant_time_equals(
                        nonce.as_bytes(),
                        expected.nonce.as_bytes(),
                    ),
                "must be this request's nonce".to_string(),
            ),
            (
                "exp",
                exp.is_finite() && exp + skew > now,
                format!(
                    "expires {}, now {}",
                    js::text(claims.get("exp")),
                    now_s
                ),
            ),
            (
                "iat",
                iat.is_finite()
                    && iat <= now + skew
                    && now - iat <= max_age as f64,
                format!(
                    "issued {}, now {}, at most {} s old \
                     (oid4vp.siopIdTokenMaxAgeS)",
                    js::text(claims.get("iat")),
                    now_s,
                    max_age
                ),
            ),
        ]
    }

    /// The key a token's subject is, or names.
    async fn subject_key(
        &self,
        header: &Json,
        claims: &Json,
        claims_ok: bool,
        expected: &Expected<'_>,
    ) -> VcResult<(String, Json)> {
        let sub = claims["sub"].as_str().unwrap_or("");
        if sub.starts_with("did:") {
            if normalise(sub) != sub {
                return Err(VcError::new(format!(
                    "\"{}\" is not a did:jwk, did:key or did:web this \
                     Verifier resolves.",
                    sub
                )));
            }
            let kid = js::or_empty(header.get("kid"));
            let jwk = self.did_key(sub, &kid, claims_ok, expected).await?;
            return Ok((sub.to_string(), jwk));
        }
        let given = claims.get("sub_jwk").filter(|one| one.is_object());
        let private = given.is_some_and(|one| one.get("d").is_some());
        let Some(given) = given.filter(|_| !private) else {
            return Err(VcError::new(format!(
                "a JWK Thumbprint subject carries its public key in sub_jwk, \
                 and this token carries {}.",
                if private {
                    "a PRIVATE key there"
                } else {
                    "none"
                }
            )));
        };
        let jwk = public_jwk_of(given)?;
        let print = thumbprint(&jwk)
            .ok_or_else(|| VcError::new("sub_jwk has no thumbprint."))?;
        let subject = format!("{}{}", THUMBPRINT_URI, print);
        if sub != print && sub != subject {
            return Err(VcError::new(format!(
                "sub \"{}\" is not the SHA-256 JWK thumbprint of sub_jwk \
                 ({}).",
                sub, print
            )));
        }
        Ok((subject, jwk))
    }

    async fn did_key(
        &self,
        did: &str,
        kid: &str,
        claims_ok: bool,
        expected: &Expected<'_>,
    ) -> VcResult<Json> {
        let absolute = if kid.starts_with('#') {
            format!("{}{}", did, kid)
        } else {
            kid.to_string()
        };
        if absolute.split('#').next() != Some(did) {
            return Err(VcError::new(format!(
                "the kid \"{}\" is not a verification method of {}.",
                kid, did
            )));
        }
        if !did.starts_with("did:web:") {
            let found = resolve_verification_method(&absolute)?;
            if found.controller != did {
                return Err(VcError::new(format!(
                    "the kid resolves to a key controlled by {}, not {}.",
                    found.controller, did
                )));
            }
            return Ok(found.jwk);
        }
        if let Some(hosted) = self.dids.hosted_key(&absolute) {
            return public_jwk_of(&hosted.map_err(VcError::new)?);
        }
        let enrolment = expected.enrolment.as_ref();
        if enrolment.is_none() && self.register.owner_of(did).is_empty() {
            return Err(VcError::new(format!(
                "{} is not enrolled for anybody in this realm, and a did:web \
                 is fetched only when it is, or for the enrolment of it.",
                did
            )));
        }
        if !claims_ok {
            return Err(VcError::new(format!(
                "the DID document of {} was not fetched, because the ID \
                 Token's other checks (below) failed and a did:web is fetched \
                 only for a token that passed them.",
                did
            )));
        }
        if let Some(enrolment) = enrolment {
            self.may_fetch(enrolment).await?;
        }
        let document =
            self.dids.fetch(&did_web_url(did)?).await.map_err(|e| {
                match enrolment {
                    Some(_) => VcError::coded(
                        format!(
                            "the DID document of {} could not be fetched: {}",
                            did, e.message
                        ),
                        codes::STS_VC_0128,
                    ),
                    None => e,
                }
            })?;
        method_key(&document, did, &absolute)
    }

    /// One enrolment fetches one document, by one atomic claim.
    async fn may_fetch(&self, enrolment: &Enrolment<'_>) -> VcResult<()> {
        let left = (enrolment.expires_ms - self.now_ms).max(0);
        let ttl_ms = left + CLAIM_SKEW_MS;
        let scope = "siop.enrolment-fetch";
        let refused =
            |message: &str| Err(VcError::coded(message, codes::STS_VC_0128));
        match self.once.claim(scope, enrolment.state, ttl_ms).await {
            Claimed::First => Ok(()),
            Claimed::Used => refused(
                "this enrolment has already fetched a DID document, which is \
                 all one enrolment may; start it again.",
            ),
            Claimed::Unavailable(why) => {
                tracing::error!(
                    "{}siop: whether an enrolment already fetched a DID \
                     document could not be asked of the claim store ({}).",
                    tag(codes::STS_VC_0128),
                    why
                );
                refused(
                    "this realm could not confirm that this enrolment has \
                     fetched no DID document yet; start it again shortly.",
                )
            }
        }
    }

    /// `pinCheck()`: a did:web signs in with the key its enrolment pinned,
    /// whatever its document says now.
    fn pinned(&self, subject: &str, print: &str) -> VcResult<String> {
        let owner = self.register.owner_of(subject);
        let held = self.register.list(&owner).unwrap_or_default();
        let record = held.into_iter().find(|one| one.subject == subject);
        let Some(record) = record.filter(|_| !owner.is_empty()) else {
            return Err(VcError::new(format!("{} is not enrolled.", subject)));
        };
        let refuse = |code: ErrorCode, detail: String| {
            tracing::info!("{}siop: {}", tag(code), detail);
            Err(VcError::coded(detail, code))
        };
        let by_pins = |pins: &[String]| {
            if pins.iter().any(|one| one == print) {
                return Ok(format!(
                    "{}, pinned when {} was enrolled",
                    print, subject
                ));
            }
            refuse(
                codes::STS_VC_0126,
                format!(
                    "the DID document of {} now names a key ({}) its \
                     enrolment did not pin, so it signs nobody in. If the \
                     wallet's key really changed, enrol the DID again by \
                     proving it on your portal's Self-issued IDs page.",
                    subject, print
                ),
            )
        };
        if !record.pinned_keys.is_empty() {
            return by_pins(&record.pinned_keys);
        }
        if !self.pins_on_first_use {
            return refuse(
                codes::STS_VC_0127,
                format!(
                    "{} was enrolled before keys were pinned, and no key is \
                     pinned for it, so it signs nobody in here: enrol it \
                     again by proving it on your portal's Self-issued IDs \
                     page.",
                    subject
                ),
            );
        }
        match self.register.pin(&owner, subject, print) {
            Pinning::Held(pins) => return by_pins(&pins),
            Pinning::Pinned => {}
            Pinning::NotStored => tracing::error!(
                "{}siop: the key of {} could not be pinned on first use; the \
                 sign-in stands and the pin is tried again at the next.",
                tag(codes::STS_VC_0129),
                subject
            ),
        }
        Ok(format!(
            "{}, pinned now on first use (development mode)",
            print
        ))
    }
}

/// `signInOutcome()`: whom a self-issued ID Token signs in.
#[tracing::instrument(level = "debug", skip_all)]
pub fn sign_in_outcome(
    report: &IdTokenReport,
    register: &dyn SubjectRegister,
) -> Outcome {
    let subject_is = |code, key, subject: &str| {
        let params = vec![("subject", subject.to_string())];
        Outcome::refused(Refused::new(code, key, params))
    };
    let Some(verified) = report.verified() else {
        return not_verified(report);
    };
    let subject = &verified.subject;
    let username = register.owner_of(subject);
    let held = register.list(&username).unwrap_or_default();
    let row = held.iter().find(|one| one.subject == *subject);
    match row.map(|one| one.proof) {
        None => subject_is(
            codes::STS_VC_0091,
            "refusals.wallet.subjectNotEnrolled",
            subject,
        ),
        Some(Proof::Realm) => subject_is(
            codes::STS_VC_0164,
            "refusals.wallet.didRealmKey",
            subject,
        ),
        Some(Proof::Issued) => subject_is(
            codes::STS_VC_0164,
            "refusals.wallet.didUnproved",
            subject,
        ),
        Some(Proof::Wallet | Proof::Admin) => {
            Outcome::signs_in(person(username, subject))
        }
    }
}

fn not_verified(report: &IdTokenReport) -> Outcome {
    Outcome::refused(match &report.refused {
        // The sentence is not the catalog's: it is what fills the refusal.
        Some((code, why)) => {
            Refused::new(*code, "", vec![("reason", why.clone())])
        }
        None => Refused::new(
            codes::STS_VC_0090,
            "refusals.wallet.idTokenNotVerified",
            Vec::new(),
        ),
    })
}

/// Whom a verified ID Token enrols its subject for: the person who asked.
/// It is no sign-in.
#[tracing::instrument(level = "debug", skip_all)]
pub fn enrolment_outcome(report: &IdTokenReport, username: &str) -> Outcome {
    match report.verified() {
        Some(one) => Outcome::signs_in(Person {
            proved: Some(ProvedKey::of(one)),
            ..person(username.to_string(), &one.subject)
        }),
        None => not_verified(report),
    }
}

fn person(username: String, subject: &str) -> Person {
    Person {
        username,
        subject: subject.to_string(),
        amr: vec!["swk".into()],
        acr: "1".into(),
        key_storage: "".into(),
        format: "siopv2".to_string(),
        holder_key: String::new(),
        proved: None,
    }
}

/// `slice(0, most)`, in UTF-16 units and whole characters.
#[tracing::instrument(level = "trace", skip_all)]
pub(crate) fn cut(text: &str, most: usize) -> String {
    let mut left = most;
    text.chars()
        .take_while(|c| {
            let fits = c.len_utf16() <= left;
            left = left.saturating_sub(c.len_utf16());
            fits
        })
        .collect()
}

/// A subject to be enrolled.
pub struct NewSubject<'a> {
    pub username: &'a str,
    pub subject: &'a str,
    pub label: &'a str,
    pub by: &'a str,
    pub proof: Proof,
    pub pinned_keys: &'a [String],
    pub location: Option<Json>,
    pub key_alg: &'a str,
}

/// `reportedName()`: the product names a wallet called itself by, without
/// its comments.
#[tracing::instrument(level = "debug", skip_all)]
pub fn reported_name(value: &str) -> String {
    let mut text: String = cut(value, 4096)
        .chars()
        .map(|c| if matches!(c, ' '..='~') { c } else { ' ' })
        .collect();
    while let Some((open, close)) = innermost(&text) {
        text.replace_range(open..=close, " ");
    }
    let token = |part: &str| {
        !part.is_empty()
            && part.bytes().all(|b| {
                b.is_ascii_alphanumeric() || b"!#$%&'*+.^_`|~-".contains(&b)
            })
    };
    let mut out = String::new();
    for one in text.split(' ') {
        let named = match one.split_once('/') {
            Some((name, version)) => token(name) && token(version),
            None => token(one),
        };
        if !named {
            continue;
        }
        if out.len() + usize::from(!out.is_empty()) + one.len()
            > REPORTED_NAME_MAX
        {
            break;
        }
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(one);
    }
    out
}

/// The first pair of parentheses that holds no other.
fn innermost(text: &str) -> Option<(usize, usize)> {
    let mut open = None;
    for (at, c) in text.char_indices() {
        match (c, open) {
            ('(', _) => open = Some(at),
            (')', Some(from)) => return Some((from, at)),
            _ => {}
        }
    }
    None
}

/// `locationOf()`: where a wallet was, as far as it said, or `None`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn location_of(given: &Json) -> Option<Json> {
    let kind = js::or_empty(given.get("kind"));
    let raw = match given.get("value") {
        None | Some(Json::Null) => String::new(),
        held => js::text(held),
    };
    let after = raw
        .strip_prefix("https://")
        .or_else(|| raw.strip_prefix("http://"))
        .filter(|rest| !rest.is_empty());
    let value = match kind.as_str() {
        "web" => after
            .filter(|rest| rest.bytes().all(|b| b.is_ascii_graphic()))
            .map(|_| cut(&raw, 2048)),
        "app" => Some(reported_name(&raw)),
        "dc_api" => after
            .filter(|rest| {
                rest.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".:[]-".contains(&b))
            })
            .map(|_| cut(&raw, 256)),
        "admin" => None,
        _ => return None,
    };
    Some(json!({ "kind": kind, "value": value.unwrap_or_default() }))
}

/// `enrolProblem()`: the subjects a person has, where `wanted`, a
/// [`normalise`]d subject, may be enrolled for them, and whether it is
/// already. An enrolment by value asks this before it fetches the document
/// whose [`authentication_keys`] it pins.
#[tracing::instrument(level = "debug", skip(register, published))]
pub fn may_enrol(
    name: &str,
    wanted: &str,
    proof: Proof,
    register: &dyn SubjectRegister,
    published: &[String],
) -> VcResult<(Vec<Enrolled>, bool)> {
    if wanted.is_empty() {
        return Err(VcError::new(
            "not a self-issued subject: give a did:jwk, did:key or did:web, \
             an RFC 9278 JWK thumbprint URI, a base64url SHA-256 JWK \
             thumbprint, or a public JWK.",
        ));
    }
    let Some(held) = register.list(name) else {
        return Err(VcError::new(format!(
            "there is no directory entry for \"{}\" in this realm.",
            name
        )));
    };
    let owner = register.owner_of(wanted);
    let again = !owner.is_empty();
    if again && owner.to_lowercase() != name.to_lowercase() {
        return Err(VcError::new(
            "that subject is already enrolled for another person in this \
             realm; one key signs in one person.",
        ));
    }
    if again && proof == Proof::Admin {
        return Err(VcError::new(format!(
            "that subject is already enrolled for {}.",
            name
        )));
    }
    if !again && held.len() >= MAX_SUBJECTS {
        return Err(VcError::new(format!(
            "{} already has {} self-issued subjects enrolled; remove one \
             first.",
            name, MAX_SUBJECTS
        )));
    }
    if !again && !wanted.starts_with("did:web:") {
        let print = match wanted.strip_prefix(THUMBPRINT_URI) {
            Some(print) => Some(print.to_string()),
            None => resolve_verification_method(wanted)
                .ok()
                .and_then(|found| thumbprint(&found.jwk)),
        };
        if print.is_some_and(|print| published.contains(&print)) {
            return Err(VcError::coded(
                format!(
                    "that key is named by a DID this realm publishes for {}. \
                     A sign-in key is not a key a public document names; \
                     enrol another key.",
                    name
                ),
                codes::STS_VC_0179,
            ));
        }
    }
    Ok((held, again))
}

/// `enrol()`: the person's subjects with this one among them, for the
/// caller to store in the unit of work that read them, or why not.
/// `published` is `publishedThumbprints(username)`: the keys of the DIDs
/// this realm publishes for them.
#[tracing::instrument(level = "debug", skip_all)]
pub fn enrol(
    new: &NewSubject,
    register: &dyn SubjectRegister,
    published: &[String],
    now_ms: i64,
) -> VcResult<Vec<Enrolled>> {
    let name = new.username.trim_matches(js::is_space);
    let wanted = normalise(new.subject);
    let (mut held, _) =
        may_enrol(name, &wanted, new.proof, register, published)?;
    let web = wanted.starts_with("did:web:");
    let mut pins: Vec<String> = Vec::new();
    for pin in new.pinned_keys {
        if web && is_thumbprint(pin) && !pins.contains(pin) {
            pins.push(pin.clone());
        }
    }
    if web && pins.is_empty() {
        return Err(VcError::new(
            "a did:web is enrolled with the key it signs in with pinned: by \
             proving it with a wallet, or by value from a DID document that \
             could be fetched.",
        ));
    }
    let before = held.iter().position(|one| one.subject == wanted);
    let was = before.map(|at| held[at].clone());
    let label = if new.label.is_empty() {
        was.as_ref().map_or("", |one| one.label.as_str())
    } else {
        new.label
    };
    let now = iso_instant(now_ms);
    let record = Enrolled {
        subject: wanted,
        label: cut(label.trim_matches(js::is_space), 64),
        enrolled_at: was
            .as_ref()
            .map_or(now.clone(), |one| one.enrolled_at.clone()),
        by: new.by.to_string(),
        proof: new.proof,
        proved_at: if new.proof == Proof::Wallet {
            now
        } else {
            String::new()
        },
        key_alg: cut(new.key_alg, 32),
        location: if new.proof == Proof::Admin {
            Some(json!({ "kind": "admin", "value": "" }))
        } else {
            new.location.as_ref().and_then(location_of)
        },
        preferred: was.is_some_and(|one| one.preferred)
            && new.proof.releasable(),
        pinned_keys: pins,
    };
    match before {
        Some(at) => held[at] = record,
        None => held.push(record),
    }
    Ok(held)
}

/// `remove()`: the person's subjects without this one.
#[tracing::instrument(level = "debug", skip(register))]
pub fn remove(
    username: &str,
    subject: &str,
    register: &dyn SubjectRegister,
) -> VcResult<Vec<Enrolled>> {
    let name = username.trim_matches(js::is_space);
    let wanted = normalise(subject);
    let mut held = register.list(name).unwrap_or_default();
    let before = held.len();
    held.retain(|one| one.subject != wanted);
    if wanted.is_empty() || held.len() == before {
        return Err(not_enrolled(name));
    }
    Ok(held)
}

fn not_enrolled(name: &str) -> VcError {
    VcError::new(format!("that subject is not enrolled for \"{}\".", name))
}

/// `setPreferred()`: the person's subjects with this DID the one they are
/// known by, or with none where `subject` is empty.
#[tracing::instrument(level = "debug", skip(register))]
pub fn set_preferred(
    username: &str,
    subject: &str,
    register: &dyn SubjectRegister,
) -> VcResult<Vec<Enrolled>> {
    let name = username.trim_matches(js::is_space);
    let Some(mut held) = register.list(name) else {
        return Err(VcError::new(format!(
            "there is no directory entry for \"{}\" in this realm.",
            name
        )));
    };
    let clearing = subject.trim_matches(js::is_space).is_empty();
    let wanted = normalise(subject);
    if !clearing {
        let target = held.iter().find(|one| one.subject == wanted);
        let proof = target.ok_or_else(|| not_enrolled(name))?.proof;
        if !proof.releasable() {
            return Err(VcError::new(format!(
                "only a subject the person proved with their wallet may be \
                 preferred; {} was enrolled by value. The person proves it \
                 on /portal/self-issued.",
                wanted
            )));
        }
        if !wanted.starts_with("did:") {
            return Err(VcError::new(format!(
                "only a DID may be preferred; {} is a JWK thumbprint, which \
                 names a key and not a DID.",
                wanted
            )));
        }
    }
    for one in &mut held {
        one.preferred = !clearing && one.subject == wanted;
    }
    Ok(held)
}
