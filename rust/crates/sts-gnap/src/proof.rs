// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE KEY PROOFS (RFC 9635 section 7.3; `gnap/gnap_proof.ts`): HTTP message
//! signatures, mutual TLS, and detached and attached JWS, with key rotation.
//!
//! **The types carry the rule.** [`verify`] turns a [`PresentedKey`] into an
//! [`Unspent`] proof: its signature is good, and it may have been used
//! before. [`Unspent::spend`] claims its replay keys and only then hands
//! back a [`VerifiedKey`], which nothing else makes.
//!
//! [`verify`] and [`verify_rotation`] are CPU work (rust/DESIGN.md D22): the
//! caller runs them on the crypto threads. Spending waits for the store and
//! does no cryptography beyond one digest.

use std::future::Future;

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use serde_json::Value as Json;
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_crypto::algorithms::{Registry, SignaturePolicy, Surface};
use sts_crypto::jws::{certificate_spki_der, signature_valid_under};
use sts_crypto::jws_alg::{Family, Hash, ALGS};
use sts_crypto::keys::{KeyPolicy, Material};
use sts_crypto::pq_x509;
use sts_oauth::dpop::ath_of;
use sts_oauth::mtls::certificate_thumbprint;
use sts_pki::foreign::node_base64;
use sts_pki::path::Entry;

use crate::js;
use crate::keys::{CertificateRules, Format, Method, PresentedKey};
use crate::refusal::Refusal;
use sts_crypto::httpsig::{self, Expectation, Request, VerifiedSignature};
use sts_crypto::structured_fields::{self as sf, Bare};

/// The age a proof may have when the setting says nothing usable.
const DEFAULT_MAX_AGE_S: i64 = 300;

fn refuse<T>(code: ErrorCode, why: impl Into<String>) -> Result<T, Refusal> {
    let refusal = Refusal::new(code, why).answered("invalid_client");
    tracing::debug!("{}{refusal}", tag(code));
    Err(refusal)
}

/// `gnap.signatureMaxAgeS`, or its default when it is not above zero.
// A hot path, one comparison: no span.
pub fn max_age_s(setting: i64) -> i64 {
    if setting > 0 {
        setting
    } else {
        DEFAULT_MAX_AGE_S
    }
}

/// `presentedToken(req)`: the token of `Authorization: GNAP …`. A request
/// with more than one Authorization field presents none.
#[tracing::instrument(level = "debug", skip_all)]
pub fn presented_token(request: &Request) -> Option<String> {
    let lines = request.lines("authorization");
    let [header] = lines.as_slice() else {
        return None;
    };
    let rest = header.strip_prefix("GNAP")?;
    let token = rest.trim();
    if !rest.starts_with(char::is_whitespace) {
        return None;
    }
    let body = token.trim_end_matches('=');
    let shaped = !body.is_empty()
        && body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~+/".contains(&b));
    shaped.then(|| token.to_string())
}

/// `readBody(req)`: the content, and the JWS it came in when it did.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Body {
    pub raw: Vec<u8>,
    pub json: Option<Json>,
    pub jose: Option<String>,
}

impl Body {
    fn had_content(&self) -> bool {
        !self.raw.is_empty()
    }
}

fn from_b64(text: &str) -> String {
    String::from_utf8_lossy(&node_base64(text)).into_owned()
}

/// The middle part of a compact JWS, decoded.
fn payload_of(compact: &str) -> Option<String> {
    let parts: Vec<&str> = compact.split('.').collect();
    match parts.as_slice() {
        [_, middle, _] => Some(from_b64(middle)),
        _ => None,
    }
}

fn is_compact(text: &str) -> bool {
    let parts: Vec<&str> = text.split('.').collect();
    parts.len() == 3
        && parts.iter().all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
        })
}

/// `readBody(req)`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn read_body(request: &Request, raw: Vec<u8>) -> Result<Body, Refusal> {
    if raw.is_empty() {
        return Ok(Body::default());
    }
    let text = String::from_utf8_lossy(&raw).into_owned();
    let jose = request
        .lines("content-type")
        .first()
        .is_some_and(|t| t.to_lowercase().starts_with("application/jose"));
    let trimmed = text.trim();
    if !jose && !is_compact(trimmed) {
        return match serde_json::from_str(&text) {
            Ok(json) => Ok(Body {
                raw,
                json: Some(json),
                jose: None,
            }),
            Err(e) => {
                tracing::debug!("read_body(): {e}");
                Err(Refusal::new(
                    codes::STS_GNAP_0261,
                    "the request content is not JSON (RFC 9635 section 2 \
                     requires a JSON object with Content-Type \
                     application/json).",
                ))
            }
        };
    }
    let payload = from_b64(trimmed.split('.').nth(1).unwrap_or_default());
    let parse = |text: &str| serde_json::from_str::<Json>(text).ok();
    // A rotation wraps the old key's JWS, as a JSON string or as itself.
    let json = match parse(&payload) {
        Some(Json::String(inner)) => match payload_of(&inner) {
            Some(within) => parse(&within),
            None => Some(Json::String(inner)),
        },
        Some(json) => Some(json),
        None => payload_of(&payload).and_then(|within| parse(&within)),
    };
    let Some(json) = json else {
        return Err(Refusal::new(
            codes::STS_GNAP_0260,
            "the request content is a JWS whose payload is not a JSON object \
             (RFC 9635 section 7.3.4).",
        ));
    };
    let jose = Some(trimmed.to_string());
    Ok(Body {
        raw,
        json: Some(json),
        jose,
    })
}

/// Which certificates prove a key under mutual TLS (`gnap.mtlsTrust`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MtlsTrust {
    /// One a trusted authority vouches for.
    Pki,
    /// The certificate the key names, whoever signed it.
    SelfSigned,
}

impl MtlsTrust {
    /// The setting's word.
    pub const fn name(self) -> &'static str {
        match self {
            MtlsTrust::Pki => "pki",
            MtlsTrust::SelfSigned => "self-signed",
        }
    }
}

/// A certificate refused on revocation at the handshake.
#[derive(Debug, Clone)]
pub struct Revoked {
    pub code: ErrorCode,
    pub policy: String,
    pub why: String,
}

/// Why no trusted authority vouches for a certificate.
#[derive(Debug, Clone, Default)]
pub struct NotVouched {
    pub error: String,
    pub why: String,
}

/// The identity this realm issued a certificate as.
#[derive(Debug, Clone)]
pub struct IssuedIdentity {
    pub accepted: bool,
    pub kind: String,
    pub username: String,
    pub serial_hex: String,
    /// The holder's record still lists it.
    pub held: bool,
}

/// The certificate of the TLS connection.
#[derive(Debug, Clone)]
pub struct TlsPeer {
    pub certificate: Vec<u8>,
    pub revoked: Option<Revoked>,
    pub verified: Result<(), NotVouched>,
    /// `None` when this realm did not issue it.
    pub issued: Option<IssuedIdentity>,
}

/// A request whose proof is checked.
pub struct Proving<'a> {
    pub request: Request<'a>,
    pub body: &'a Body,
    pub peer: Option<&'a TlsPeer>,
    /// The token the request presents, which the proof has to cover.
    pub access_token: Option<&'a str>,
    pub mtls_trust: MtlsTrust,
    pub now: i64,
    /// [`max_age_s`]'s answer.
    pub max_age_s: i64,
    pub policy: &'a dyn SignaturePolicy,
    pub rules: &'a dyn CertificateRules,
}

/// Which proof a replay key is of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Spent {
    Nonce,
    Jws,
}

/// A proof whose signature is good and which has not been claimed. It is
/// not a key anything may be granted to.
#[must_use = "a proof is not verified until it is spent"]
pub struct Unspent<T> {
    held: T,
    replay: Vec<(Spent, String)>,
    lifetime_s: i64,
}

/// A key whose proof verified and was spent.
#[derive(Debug)]
pub struct VerifiedKey {
    key: PresentedKey,
}

impl VerifiedKey {
    /// The key.
    pub const fn key(&self) -> &PresentedKey {
        &self.key
    }
}

/// A rotation both keys proved (section 6.1.1).
#[derive(Debug)]
pub struct VerifiedRotation {
    pub old: VerifiedKey,
    pub new: VerifiedKey,
}

/// What claiming a replay key answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Claimed {
    New,
    /// Somebody claimed it first.
    Used,
    /// The history holds as many live keys as it may.
    Full,
    Unavailable,
}

/// The replay history of the proofs, one for the whole service.
pub trait ProofHistory: Send + Sync {
    /// Remember `digest` for `lifetime_s` seconds unless it is remembered
    /// already: ONE atomic operation, outside any unit of work, so that of
    /// two requests carrying one proof exactly one is told
    /// [`Claimed::New`], on whichever node each arrives.
    fn claim(
        &self,
        digest: &str,
        lifetime_s: i64,
    ) -> impl Future<Output = Claimed> + Send;
}

impl<T> Unspent<T> {
    /// `spendProof(verified)`: claim every replay key, and hand back what
    /// the proof was for.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn spend(
        self,
        history: &impl ProofHistory,
    ) -> Result<T, Refusal> {
        for (kind, key) in &self.replay {
            let digest =
                URL_SAFE_NO_PAD.encode(Hash::Sha256.digest(key.as_bytes()));
            match (history.claim(&digest, self.lifetime_s).await, kind) {
                (Claimed::New, _) => {}
                (Claimed::Used, Spent::Nonce) => {
                    return refuse(
                        codes::STS_GNAP_0276,
                        "the signature nonce has already been used (RFC 9635 \
                         section 7.3.1).",
                    )
                }
                (Claimed::Used, Spent::Jws) => {
                    return refuse(
                        codes::STS_GNAP_0271,
                        "this key proof has already been used.",
                    )
                }
                (Claimed::Full, _) => {
                    return Err(Refusal::new(
                        codes::STS_GNAP_0718,
                        "this server cannot remember another key proof right \
                         now: its replay history is full of live ones. Retry \
                         shortly.",
                    ))
                }
                (Claimed::Unavailable, _) => {
                    return refuse(
                        codes::STS_GNAP_0716,
                        "this authorization server could not confirm the key \
                         proof is unused; retry with a fresh signature.",
                    )
                }
            }
        }
        Ok(self.held)
    }
}

type Replay = Vec<(Spent, String)>;

/// `verifyRequest(req, body, descriptor, options)`: the request is proved
/// with the key it names.
#[tracing::instrument(level = "debug", skip_all)]
pub fn verify(
    proving: &Proving,
    key: PresentedKey,
) -> Result<Unspent<VerifiedKey>, Refusal> {
    provable(&key)?;
    let mut replay = Replay::new();
    match key.proof.method {
        Method::Mtls => mutual_tls(proving, &key)?,
        Method::Httpsig => {
            http_signature(proving, &key, "gnap", &mut replay)?;
        }
        Method::Jwsd => {
            let header = detached(
                proving,
                "the key is proved by a detached JWS and the request has no \
                 Detached-JWS header (RFC 9635 section 7.3.3).",
            )?;
            layer(
                proving,
                &header,
                &key,
                &["gnap-binding-jwsd"],
                Payload::Digest(&proving.body.raw),
                &mut replay,
            )?;
        }
        Method::Jws if !proving.body.had_content() => {
            let header = detached(
                proving,
                "a request with no content proved by \"jws\" carries its \
                 signature in the Detached-JWS header (RFC 9635 section \
                 7.3.4).",
            )?;
            layer(
                proving,
                &header,
                &key,
                &["gnap-binding-jws", "gnap-binding-jwsd"],
                Payload::Digest(&[]),
                &mut replay,
            )?;
        }
        Method::Jws => {
            let jose = attached(
                proving,
                "the key is proved by an attached JWS and the request \
                 content is not one (RFC 9635 section 7.3.4).",
            )?;
            layer(
                proving,
                jose,
                &key,
                &["gnap-binding-jws"],
                Payload::Attached,
                &mut replay,
            )?;
        }
    }
    Ok(Unspent {
        held: VerifiedKey { key },
        replay,
        lifetime_s: proving.max_age_s * 2,
    })
}

/// [`verify`] of a key rotation (section 6.1.1): the old key and the new
/// each prove the request, by the same method. Every failure is
/// `invalid_rotation`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn verify_rotation(
    proving: &Proving,
    old: PresentedKey,
    new: PresentedKey,
) -> Result<Unspent<VerifiedRotation>, Refusal> {
    provable(&old)?;
    if new.proof != old.proof {
        return refuse(
            codes::STS_GNAP_0281,
            "a key rotation must keep the proofing method and its parameters \
             (RFC 9635 section 6.1.1).",
        )
        .map_err(|e| e.answered("invalid_rotation"));
    }
    let mut replay = Replay::new();
    let outcome = match old.proof.method {
        Method::Mtls => {
            return refuse(
                codes::STS_GNAP_0282,
                "key rotation is not defined for mutual TLS (RFC 9635 \
                 section 7.3.2.1).",
            )
            .map_err(|e| e.answered("key_rotation_not_supported"))
        }
        Method::Httpsig => {
            http_signature_rotation(proving, &old, &new, &mut replay)
        }
        Method::Jwsd => detached_rotation(proving, &old, &new, &mut replay),
        Method::Jws => attached_rotation(proving, &old, &new, &mut replay),
    };
    outcome.map_err(|e| e.answered("invalid_rotation"))?;
    Ok(Unspent {
        held: VerifiedRotation {
            old: VerifiedKey { key: old },
            new: VerifiedKey { key: new },
        },
        replay,
        lifetime_s: proving.max_age_s * 2,
    })
}

fn provable(key: &PresentedKey) -> Result<(), Refusal> {
    if key.format == Format::CertThumbprint && key.proof.method != Method::Mtls
    {
        return refuse(
            codes::STS_GNAP_0280,
            "a \"cert#S256\" key carries no public key and can only be proved \
             by mutual TLS (RFC 9635 section 7.1).",
        );
    }
    Ok(())
}

fn detached(proving: &Proving, missing: &str) -> Result<String, Refusal> {
    match proving.request.field("detached-jws") {
        Some(header) if !header.is_empty() => Ok(header),
        _ => refuse(codes::STS_GNAP_0284, missing),
    }
}

fn attached<'a>(
    proving: &Proving<'a>,
    missing: &str,
) -> Result<&'a str, Refusal> {
    match proving.body.jose.as_deref() {
        Some(jose) => Ok(jose),
        None => refuse(codes::STS_GNAP_0285, missing),
    }
}

// ---------------------------------------------------------------------------
// HTTP message signatures.
// ---------------------------------------------------------------------------

/// `httpsigAlgorithm(descriptor)`.
fn httpsig_algorithm(key: &PresentedKey) -> Option<&str> {
    if let Some(params) = &key.proof.params {
        return Some(&params.alg);
    }
    match key.alg.as_deref() {
        Some("HS256") | None if key.is_secret() => Some("hmac-sha256"),
        alg => alg,
    }
}

fn http_signature(
    proving: &Proving,
    key: &PresentedKey,
    tag: &str,
    replay: &mut Replay,
) -> Result<Vec<VerifiedSignature>, Refusal> {
    let content = proving.body.had_content();
    if content {
        let accepted = key
            .proof
            .params
            .as_ref()
            .map_or("sha-256", |p| p.content_digest_alg.as_str());
        let sent = proving.request.field("content-digest");
        if let Err(e) = httpsig::verify_content_digest(
            sent.as_deref(),
            &proving.body.raw,
            &[accepted],
        ) {
            return refuse(
                e.code,
                format!(
                    "the Content-Digest does not match the request content: \
                     {}",
                    e.why
                ),
            );
        }
    }
    let mut components = vec!["@method", "@target-uri"];
    if content {
        components.push("content-digest");
    }
    if proving.access_token.is_some() {
        components.push("authorization");
    }
    let expect = Expectation {
        tag,
        keyid: key.kid(),
        key: key.key.as_ref(),
        algorithm: httpsig_algorithm(key),
        now: proving.now,
        max_age_s: proving.max_age_s,
        components: &components,
        policy: proving.policy,
    };
    let verified = match httpsig::verify(&proving.request, &expect) {
        Ok(verified) => verified,
        Err(e) => {
            return refuse(
                e.code,
                format!(
                    "the HTTP message signature does not verify: {}",
                    e.why
                ),
            )
        }
    };
    // Each nonce the request was signed with, whichever signature carries it.
    let from = replay.len();
    for nonce in verified.iter().filter_map(|v| v.nonce.as_ref()) {
        let once = (Spent::Nonce, format!("httpsig|{}|{nonce}", key.identity));
        if !replay[from..].contains(&once) {
            replay.push(once);
        }
    }
    Ok(verified)
}

fn covers(one: &VerifiedSignature, name: &str, label: &str) -> bool {
    one.components.iter().any(|item| {
        item.value == Bare::String(name.to_string())
            && matches!(sf::param(&item.params, "key"),
                Some(Bare::String(key)) if key == label)
    })
}

fn http_signature_rotation(
    proving: &Proving,
    old: &PresentedKey,
    new: &PresentedKey,
    replay: &mut Replay,
) -> Result<(), Refusal> {
    let first = http_signature(proving, old, "gnap", replay)?;
    let second = http_signature(proving, new, "gnap-rotate", replay)?;
    let covered = second.iter().any(|one| {
        first.iter().any(|by_old| {
            covers(one, "signature", &by_old.label)
                && covers(one, "signature-input", &by_old.label)
        })
    });
    if !covered {
        return refuse(
            codes::STS_GNAP_0286,
            "the new key's signature must cover the old key's \"signature\" \
             and \"signature-input\" (RFC 9635 section 7.3.1.1).",
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// JWS, detached and attached.
// ---------------------------------------------------------------------------

/// What the payload of a layer has to be.
#[derive(Clone, Copy)]
enum Payload<'a> {
    /// The digest of the content (section 7.3.3), once or, as some clients
    /// send it, twice encoded; nothing for a request without content.
    Digest(&'a [u8]),
    /// What it carries is what is signed.
    Attached,
}

impl Payload<'_> {
    /// The payloads the signature may be over.
    fn candidates(self, middle: &str) -> Result<Vec<String>, Refusal> {
        let Payload::Digest(raw) = self else {
            return Ok(vec![middle.to_string()]);
        };
        if raw.is_empty() {
            if !middle.is_empty() {
                return refuse(
                    codes::STS_GNAP_0272,
                    "a request with no content is signed over an empty \
                     payload (RFC 9635 section 7.3.3).",
                );
            }
            return Ok(vec![String::new()]);
        }
        let once = URL_SAFE_NO_PAD.encode(Hash::Sha256.digest(raw));
        let twice = URL_SAFE_NO_PAD.encode(once.as_bytes());
        if middle.is_empty() {
            return Ok(vec![once, twice]);
        }
        if middle != once && middle != twice {
            return refuse(
                codes::STS_GNAP_0273,
                "the detached JWS does not carry the SHA-256 digest of this \
                 request's content (RFC 9635 section 7.3.3).",
            );
        }
        Ok(vec![middle.to_string()])
    }
}

/// `checkJwsLayer()`: one JWS, by one key. Its payload, encoded.
fn layer(
    proving: &Proving,
    compact: &str,
    key: &PresentedKey,
    types: &[&str],
    payload: Payload,
    replay: &mut Replay,
) -> Result<String, Refusal> {
    let parts: Vec<&str> = compact.split('.').collect();
    let [protected, middle, signature] = parts.as_slice() else {
        return refuse(
            codes::STS_GNAP_0262,
            "the key proof is not a compact JWS (RFC 7515).",
        );
    };
    let header = match serde_json::from_str::<Json>(&from_b64(protected)) {
        Ok(header) if !header.is_null() => header,
        _ => {
            return refuse(
                codes::STS_GNAP_0262,
                "the key proof's JOSE header is not JSON.",
            )
        }
    };
    if let Some(problem) = crit_problem(&header) {
        return refuse(
            codes::STS_KEYS_0271,
            format!("the key proof cannot be accepted: {problem}."),
        );
    }
    let text = |name: &str| header.get(name).and_then(Json::as_str);
    if !text("typ").is_some_and(|t| types.contains(&t)) {
        return refuse(
            codes::STS_GNAP_0263,
            format!(
                "the key proof's typ is \"{}\"; this request needs {} (RFC \
                 9635 section 7.3).",
                js::string_of(header.get("typ")),
                types.join(" or ")
            ),
        );
    }
    let expected = key.alg.as_deref();
    let alg = text("alg")
        .filter(|a| !a.is_empty() && *a != "none" && Some(*a) == expected);
    let Some(alg) = alg else {
        return refuse(
            codes::STS_GNAP_0264,
            format!(
                "the key proof's alg must be the key's own (\"{}\") and never \
                 \"none\" (RFC 9635 section 7.3.3).",
                expected.unwrap_or("null")
            ),
        );
    };
    if let Some(cause) = proving.policy.accept_cause(Surface::Jose, alg) {
        return refuse(
            cause.code,
            format!("the key proof cannot be accepted: {}", cause.message),
        );
    }
    if key.format == Format::Jwk && text("kid") != key.kid() {
        return refuse(
            codes::STS_GNAP_0265,
            "the key proof's kid does not name the presented JWK (RFC 9635 \
             section 7.3.3).",
        );
    }
    let request = &proving.request;
    if text("htm") != Some(request.method) {
        return refuse(
            codes::STS_GNAP_0266,
            format!(
                "the key proof's htm is \"{}\" and the request method is {}.",
                js::string_of(header.get("htm")),
                request.method
            ),
        );
    }
    if text("uri") != Some(request.target_uri) {
        return refuse(
            codes::STS_GNAP_0267,
            format!(
                "the key proof's uri is not the URI this request was sent to \
                 ({}).",
                request.target_uri
            ),
        );
    }
    let created = header
        .get("created")
        .and_then(Json::as_f64)
        .filter(|at| at.fract() == 0.0);
    let (now, most) = (proving.now as f64, proving.max_age_s as f64);
    if !created.is_some_and(|at| (now - at).abs() <= most) {
        return refuse(
            codes::STS_GNAP_0268,
            format!(
                "the key proof's created time is missing or more than {} \
                 seconds from now.",
                proving.max_age_s
            ),
        );
    }
    if let Some(token) = proving.access_token {
        if text("ath") != Some(ath_of(token).as_str()) {
            return refuse(
                codes::STS_GNAP_0269,
                "the key proof does not carry the hash of the presented \
                 access token in \"ath\" (RFC 9635 section 7.3.3).",
            );
        }
    }
    let bytes = node_base64(signature);
    let good = payload.candidates(middle)?.iter().any(|middle| {
        jws_valid(proving, alg, key, &format!("{protected}.{middle}"), &bytes)
    });
    if !good {
        return refuse(
            codes::STS_GNAP_0270,
            "the key proof's signature does not verify against the presented \
             key.",
        );
    }
    replay.push((
        Spent::Jws,
        format!("jws|{}", URL_SAFE_NO_PAD.encode(once_of(alg, &bytes))),
    ));
    Ok((*middle).to_string())
}

/// What a verified signature is remembered by: its octets — of an ECDSA one
/// its r, and of a composite one the commitment its ML-DSA half opens with,
/// each of which is one signing's and no other's.
fn once_of<'a>(alg: &str, signature: &'a [u8]) -> &'a [u8] {
    let family = ALGS.iter().find(|row| row.name == alg).map(|r| r.family);
    let kept = match family {
        Some(Family::Ec { .. }) => signature.len() / 2,
        Some(Family::Composite(_)) => signature.len().min(32),
        _ => signature.len(),
    };
    &signature[..kept]
}

/// `verifyJwsBytes(alg, descriptor, signingInput, signature)`.
fn jws_valid(
    proving: &Proving,
    alg: &str,
    key: &PresentedKey,
    input: &str,
    signature: &[u8],
) -> bool {
    let known = ALGS.iter().any(|row| row.name == alg);
    let Some(material) = key.key.as_ref().filter(|_| known) else {
        return false;
    };
    match signature_valid_under(
        alg,
        material,
        input.as_bytes(),
        signature,
        KeyPolicy::STRICT,
        proving.policy,
    ) {
        Ok(good) => good,
        Err(e) => {
            tracing::debug!("jws_valid(): {e}");
            false
        }
    }
}

/// The header parameters RFC 7515, 7516 and 7518 define, which `crit` may
/// not list.
const REGISTERED_HEADERS: [&str; 20] = [
    "alg", "jku", "jwk", "kid", "x5u", "x5c", "x5t", "x5t#S256", "typ", "cty",
    "crit", "enc", "zip", "epk", "apu", "apv", "iv", "tag", "p2s", "p2c",
];

/// `joseCritProblem(header)`. Nothing is understood, so the first name
/// decides.
fn crit_problem(header: &Json) -> Option<String> {
    let crit = header.as_object()?.get("crit")?;
    let Some(first) = crit.as_array().and_then(|names| names.first()) else {
        return Some(
            "its \"crit\" header parameter is not a non-empty array of \
             header parameter names (RFC 7515 section 4.1.11)"
                .to_string(),
        );
    };
    let Some(name) = first.as_str().filter(|n| !n.is_empty()) else {
        return Some(
            "its \"crit\" header parameter lists something that is not a \
             header parameter name (RFC 7515 section 4.1.11)"
                .to_string(),
        );
    };
    let lists = format!("its \"crit\" header parameter lists \"{name}\"");
    Some(if REGISTERED_HEADERS.contains(&name) {
        format!(
            "{lists}, which RFC 7515, 7516 or 7518 defines and \"crit\" may \
             not list (RFC 7515 section 4.1.11)"
        )
    } else if header.get(name).is_none() {
        format!(
            "{lists}, which the protected header does not carry (RFC 7515 \
             section 4.1.11)"
        )
    } else {
        format!(
            "it marks the extension \"{name}\" critical, and this service \
             does not understand it, so it MUST be rejected (RFC 7515 \
             section 4.1.11)"
        )
    })
}

/// `verifyJwsdRotation()`: the new key's JWS carries the old key's.
fn detached_rotation(
    proving: &Proving,
    old: &PresentedKey,
    new: &PresentedKey,
    replay: &mut Replay,
) -> Result<(), Refusal> {
    let outer = detached(
        proving,
        "a detached-JWS key rotation carries its proof in the Detached-JWS \
         header (RFC 9635 section 7.3.3.1).",
    )?;
    let middle = layer(
        proving,
        &outer,
        new,
        &["gnap-binding-jwsd"],
        Payload::Attached,
        replay,
    )?;
    layer(
        proving,
        &from_b64(&middle),
        old,
        &["gnap-binding-rotation-jwsd"],
        Payload::Digest(&proving.body.raw),
        replay,
    )?;
    Ok(())
}

/// `verifyJwsRotation()`: the same, with the content inside.
fn attached_rotation(
    proving: &Proving,
    old: &PresentedKey,
    new: &PresentedKey,
    replay: &mut Replay,
) -> Result<(), Refusal> {
    let outer = attached(
        proving,
        "an attached-JWS key rotation sends a JWS as the content (RFC 9635 \
         section 7.3.4.1).",
    )?;
    let middle = layer(
        proving,
        outer,
        new,
        &["gnap-binding-jws"],
        Payload::Attached,
        replay,
    )?;
    let mut inner = from_b64(&middle);
    if inner.starts_with('"') {
        if let Ok(Json::String(within)) = serde_json::from_str(&inner) {
            inner = within;
        }
    }
    layer(
        proving,
        &inner,
        old,
        &["gnap-binding-rotation-jws"],
        Payload::Attached,
        replay,
    )?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Mutual TLS.
// ---------------------------------------------------------------------------

const NO_CERTIFICATE: &str =
    "the key is proved by mutual TLS and this connection presented no client \
     certificate (RFC 9635 section 7.3.2).";

/// `verifyMtls(req, descriptor, trust)`.
fn mutual_tls(proving: &Proving, key: &PresentedKey) -> Result<(), Refusal> {
    let Some(peer) = proving.peer else {
        return refuse(codes::STS_GNAP_0277, NO_CERTIFICATE);
    };
    if let Some(revoked) = &peer.revoked {
        return refuse(
            revoked.code,
            format!(
                "the TLS client certificate that proves this key was refused \
                 on revocation (pki.revocationCheck is {}): {}",
                revoked.policy, revoked.why
            ),
        );
    }
    match proving.mtls_trust {
        MtlsTrust::Pki => {
            if let Err(no) = &peer.verified {
                let error = if no.error.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", no.error)
                };
                return refuse(
                    codes::STS_GNAP_0287,
                    format!(
                        "this key is proved by mutual TLS under a PKI \
                         (gnap.mtlsTrust is pki; RFC 9635 section 11.4), and \
                         the TLS client certificate is not one a trusted \
                         authority vouches for{error}: {}",
                        no.why
                    ),
                );
            }
        }
        MtlsTrust::SelfSigned => {
            if let Some(held) = proving.rules.pinned_problem(&peer.certificate)
            {
                return refuse(
                    held.code,
                    format!(
                        "the TLS client certificate that proves this key is \
                         refused: {}",
                        held.why
                    ),
                );
            }
        }
    }
    if matches!(key.format, Format::Cert | Format::CertThumbprint) {
        let presented = certificate_thumbprint(&peer.certificate);
        if key.thumbprint.as_deref() != Some(presented.as_str()) {
            return refuse(
                codes::STS_GNAP_0278,
                "the TLS client certificate is not the certificate the key \
                 names.",
            );
        }
        return Ok(());
    }
    if carries(&peer.certificate, key) != Some(true) {
        return refuse(
            codes::STS_GNAP_0278,
            "the TLS client certificate does not carry the presented key.",
        );
    }
    Ok(())
}

/// Whether a certificate's key is this one. `None` when either cannot be
/// read.
fn carries(der: &[u8], key: &PresentedKey) -> Option<bool> {
    let key = key.key.as_ref()?;
    if let Material::Akp { alg, public, .. } = &key.material {
        let x509 = Registry::get().spelling(alg.as_deref()?, Surface::X509)?;
        let expected = pq_x509::encode_spki(x509.as_str()?, public).ok()?;
        let presented = certificate_spki_der(&STANDARD.encode(der)).ok()?;
        return Some(presented == expected);
    }
    let expected = key.public_key().ok()?.public_key_to_der().ok()?;
    let read = Entry::from_der(der)?;
    let presented = read.x509.public_key().ok()?.public_key_to_der().ok()?;
    Some(presented == expected)
}

/// How a certificate is bound to an application under a PKI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mapping {
    /// This realm issued it to the application.
    Issued { serial_hex: String },
    /// It carries the subject the application registers.
    Subject { member: String },
}

/// `certificateBinding(req, app)`: whether the certificate a trusted
/// authority vouched for is this application's. `subjects` is
/// `certificateSubject.registeredOf()` of its entry.
#[tracing::instrument(level = "debug", skip_all)]
pub fn certificate_binding(
    peer: Option<&TlsPeer>,
    application: Option<&str>,
    subjects: &[(String, String)],
    rules: &dyn CertificateRules,
) -> Result<Mapping, Refusal> {
    let Some(peer) = peer else {
        return refuse(codes::STS_GNAP_0277, NO_CERTIFICATE);
    };
    let name = application.unwrap_or("");
    if let Some(issued) = peer.issued.as_ref().filter(|i| i.accepted) {
        if name.is_empty()
            || issued.kind != "application"
            || issued.username != name
        {
            let not = if name.is_empty() {
                String::new()
            } else {
                format!(" — not the application \"{name}\"")
            };
            return refuse(
                codes::STS_GNAP_0291,
                format!(
                    "the TLS client certificate was issued by this realm to \
                     the {} \"{}\", and a certificate this service issued as \
                     somebody's identity proves that holder and nobody \
                     else{not} (RFC 9635 section 11.3).",
                    issued.kind, issued.username
                ),
            );
        }
        if !issued.held {
            return refuse(
                codes::STS_GNAP_0292,
                format!(
                    "the TLS client certificate was issued to \"{name}\" \
                     (serial {}), and its record no longer lists it — it was \
                     taken off or replaced.",
                    issued.serial_hex
                ),
            );
        }
        return Ok(Mapping::Issued {
            serial_hex: issued.serial_hex.clone(),
        });
    }
    let (member, value) = match subjects {
        [one] => one,
        [] => {
            let (whom, holds) = if name.is_empty() {
                (
                    "any application entry".to_string(),
                    "no entry holds this key or registers a",
                )
            } else {
                (format!("the application \"{name}\""), "it registers no")
            };
            return refuse(
                codes::STS_GNAP_0288,
                format!(
                    "the TLS client certificate verified and was not issued \
                     by this realm to {whom}, and {holds} certificate subject \
                     to bind it by — oauthTlsClientAuthSubjectDn or one of \
                     the oauthTlsClientAuthSan* attributes (gnap.mtlsTrust is \
                     pki; RFC 9635 section 11.4)."
                ),
            );
        }
        many => {
            let names: Vec<&str> = many.iter().map(|m| m.0.as_str()).collect();
            return refuse(
                codes::STS_GNAP_0289,
                format!(
                    "the application \"{name}\" registers {} certificate \
                     subject parameters ({}) where it uses exactly one (RFC \
                     8705 section 2.1.2), so there is no single subject to \
                     expect.",
                    many.len(),
                    names.join(", ")
                ),
            );
        }
    };
    if let Err(carried) =
        rules.subject_matches(member, value, &peer.certificate)
    {
        let label = sts_oauth::client_auth::SUBJECT_MEMBERS
            .iter()
            .find(|m| m.0 == member)
            .map_or("subject", |m| m.1);
        let kind = if member == "tls_client_auth_subject_dn" {
            ""
        } else {
            " subjectAltName"
        };
        let carried: Vec<String> =
            carried.iter().map(|one| format!("\"{one}\"")).collect();
        return refuse(
            codes::STS_GNAP_0290,
            format!(
                "the application \"{name}\" registers {member} \"{value}\", \
                 and the TLS client certificate carries {}.",
                if carried.is_empty() {
                    format!("no {label}{kind}")
                } else {
                    format!("{label}{kind} {}", carried.join(", "))
                }
            ),
        );
    }
    Ok(Mapping::Subject {
        member: member.clone(),
    })
}
