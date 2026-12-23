// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The proofs of possession of `vc_issuer.ts` (OpenID4VCI section 8.2 and
//! Appendix F), the key attestations (Appendix D), and the `c_nonce`s both
//! are made over.
//!
//! WHAT MAY BE ISSUED TO IS A TYPE. A proof is read into a [`Proven`] key,
//! which says its signature and its claims held; [`Nonces::spend`] turns
//! every one of a request's into [`HolderKeys`], once, and nothing else
//! makes one.

use async_trait::async_trait;
use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_crypto::algorithms::{Registry, SignaturePolicy};
use sts_crypto::jws::{
    verify_compact_under, verify_jws_under, ClaimChecks, VerifyOptions,
};
use sts_crypto::keys::{JwsKey, KeyPolicy};
use sts_oauth::dpop::thumbprint;
use sts_oauth::js::{node_segment_json, truthy};

use crate::algorithms::Algorithms;
use crate::did_resolver::{is_did, Resolver};
use crate::js;
use crate::multikey::resolve_verification_method;
use crate::offers::{key_of, random_id};
use crate::ports::{
    Claimed, OneTimeValues, Randomness, Settings, VersionAsked,
};
use crate::properties::{CLAIM_SKEW_MS, VCI_NONCE_TTL_MS};
use crate::{VcError, VcResult};

const DEFAULT_IAT_WINDOW_S: i64 = 600;

/// The scope of the claim that spends a c_nonce: only who won it
/// takes the row out (`StoreSpec::spent_by`).
pub const NONCE_CLAIM: &str = "oid4vci.c_nonce";

/// A refusal at the credential endpoint: OpenID4VCI's error, and the
/// operator's code, which is recorded and never sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VciRefusal {
    pub error: &'static str,
    pub description: String,
    pub code: ErrorCode,
}

impl VciRefusal {
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn new(
        error: &'static str,
        code: ErrorCode,
        description: impl Into<String>,
    ) -> VciRefusal {
        VciRefusal {
            error,
            description: description.into(),
            code,
        }
    }
}

/// What a proof refused with no code of its own is recorded as.
fn proof(message: impl Into<String>) -> VciRefusal {
    VciRefusal::new("invalid_proof", codes::STS_VC_0019, message)
}

fn nonce_refused(message: &str) -> VciRefusal {
    VciRefusal::new("invalid_nonce", codes::STS_VC_0019, message)
}

impl From<VcError> for VciRefusal {
    fn from(e: VcError) -> VciRefusal {
        proof(e.message)
    }
}

type Outcome<T> = Result<T, VciRefusal>;

/// The `c_nonce`s handed out and not yet spent, keyed by digest.
pub trait NonceStore: Send + Sync {
    fn put(&self, key: &str, expires_ms: i64);
    /// When one this realm handed out expires.
    fn expires_ms(&self, key: &str) -> Option<i64>;
    fn remove(&self, key: &str);
}

/// The nonce endpoint's answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewNonce {
    pub c_nonce: String,
    pub expires_in_s: i64,
}

/// `vciNonces`, and how one is used once.
pub struct Nonces<'a> {
    pub settings: &'a dyn Settings,
    pub store: &'a dyn NonceStore,
    pub once: &'a dyn OneTimeValues,
    pub now_ms: i64,
}

impl Nonces<'_> {
    fn ttl_ms(&self) -> i64 {
        match self.settings.number("oid4vci.cNonceTtlS") {
            seconds if seconds > 0 => seconds.saturating_mul(1000),
            _ => VCI_NONCE_TTL_MS,
        }
    }

    /// `POST /oid4vci/nonce`. Bounding the store at
    /// `oid4vci.cNonceCacheSize` is the store's, at the insert.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn issue(&self, random: &dyn Randomness) -> VcResult<NewNonce> {
        let c_nonce = random_id(random, 24)?;
        let ttl_ms = self.ttl_ms();
        self.store.put(&key_of(&c_nonce)?, self.now_ms + ttl_ms);
        Ok(NewNonce {
            c_nonce,
            expires_in_s: (ttl_ms + 500) / 1000,
        })
    }

    fn live(&self, nonce: &str) -> VcResult<Option<i64>> {
        Ok(self.store.expires_ms(&key_of(nonce)?))
    }

    /// `spendProofNonces()`: every distinct nonce the proofs were made
    /// over, each by one atomic claim. Of any number of requests with one
    /// nonce, one is answered its keys.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn spend(&self, proven: Proven) -> Outcome<HolderKeys> {
        let mut lifetimes: Vec<(&str, i64)> = Vec::new();
        for nonce in &proven.nonces {
            if lifetimes.iter().any(|(one, _)| one == nonce) {
                continue;
            }
            let ttl_ms = match self.live(nonce)? {
                Some(expires) if expires > 0 => (expires - self.now_ms).max(0),
                _ => self.ttl_ms(),
            };
            lifetimes.push((nonce, ttl_ms));
        }
        for (nonce, ttl_ms) in lifetimes {
            let ttl_ms = ttl_ms + CLAIM_SKEW_MS;
            match self.once.claim(NONCE_CLAIM, nonce, ttl_ms).await {
                // Only the request that won it writes: a loser that took the
                // row out would end first, and undo the one still signing.
                Claimed::First => self.store.remove(&key_of(nonce)?),
                Claimed::Used => {
                    tracing::warn!(
                        "{}vc_issuer: a c_nonce the proofs verified against \
                         was ALREADY SPENT by another Credential Request, on \
                         this node or another against the same store. \
                         Refused.",
                        tag(codes::STS_VC_0050)
                    );
                    return Err(VciRefusal::new(
                        "invalid_nonce",
                        codes::STS_VC_0050,
                        "the proof nonce is not one this issuer handed out \
                         (or was already used).",
                    ));
                }
                Claimed::Unavailable(why) => {
                    tracing::error!(
                        "{}vc_issuer: whether a c_nonce was already spent \
                         could not be asked of the claim store ({}). The \
                         Credential Request is refused.",
                        tag(codes::STS_VC_0051),
                        why
                    );
                    return Err(VciRefusal::new(
                        "invalid_proof",
                        codes::STS_VC_0051,
                        "this issuer could not confirm the proof nonce is \
                         unused; request a new c_nonce and retry.",
                    ));
                }
            }
        }
        Ok(HolderKeys { keys: proven.keys })
    }
}

/// A key a trusted attester signs with.
pub struct AttesterKey {
    pub label: String,
    pub key: JwsKey,
    /// `jwsAlgorithmsForKey(key)`.
    pub algorithms: Vec<String>,
}

/// The keys an attestation may be signed with, in the order they are tried.
#[derive(Default)]
pub struct AttesterKeys {
    pub keys: Vec<AttesterKey>,
    /// Why the `x5c` gave none, to end a sentence with, or empty.
    pub refused_x5c: String,
}

/// `oid4vci.keyAttestationTrustedCertificates`, and the paths to them
/// (`certificate_trust.ts`, for the purpose `vc-key-attestation`).
#[async_trait]
pub trait Attesters: Send + Sync {
    /// The post-quantum algorithms of the certificates named.
    fn post_quantum_algs(&self) -> Vec<String>;
    /// `x5c` is DER, the signer's certificate first; it may be empty.
    async fn keys(&self, x5c: &[Vec<u8>]) -> AttesterKeys;
}

/// A did:web this realm publishes for a person (#1291).
#[async_trait]
pub trait HostedKeys: Send + Sync {
    /// `personPublishing()`.
    fn publishing(&self) -> bool;
    /// `hostedProofKey(kid)`: `None` for a DID this realm does not publish,
    /// and in words why there is no such key.
    fn proof_key(&self, kid: &str) -> Option<Result<NamedKey, String>>;
}

/// A key a DID URL names. `kid` names the version of the DID document it
/// was read from where there are versions.
#[derive(Debug, Clone, PartialEq)]
pub struct NamedKey {
    pub jwk: Json,
    pub kid: String,
    pub did: String,
}

/// What a trusted attester said of some keys.
#[derive(Debug, Clone, PartialEq)]
pub struct Attestation {
    keys: Vec<Json>,
    pub key_storage: Vec<String>,
    pub user_authentication: Vec<String>,
    pub attester: String,
    nonce: String,
}

impl Attestation {
    /// The public keys attested.
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn keys(&self) -> &[Json] {
        &self.keys
    }
}

/// A key its holder was shown to hold, or a trusted attester attested.
#[derive(Debug, Clone, PartialEq)]
pub struct HolderKey {
    jwk: Json,
    kid: String,
    attestation: Option<Attestation>,
}

impl HolderKey {
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn jwk(&self) -> &Json {
        &self.jwk
    }

    /// The DID URL the proof named its key by, or empty.
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn kid(&self) -> &str {
        &self.kid
    }

    #[tracing::instrument(level = "trace", skip_all)]
    pub fn attestation(&self) -> Option<&Attestation> {
        self.attestation.as_ref()
    }
}

/// A request's keys, whose nonces are live and not spent yet.
#[derive(Debug, Default)]
pub struct Proven {
    keys: Vec<HolderKey>,
    nonces: Vec<String>,
}

impl Proven {
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn keys(&self) -> &[HolderKey] {
        &self.keys
    }
}

/// The keys a credential may be issued to: every proof held, and this
/// request alone has used their nonces.
#[derive(Debug, PartialEq)]
pub struct HolderKeys {
    keys: Vec<HolderKey>,
}

impl HolderKeys {
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn keys(&self) -> &[HolderKey] {
        &self.keys
    }
}

/// The proofs a Credential Request carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Proofs {
    Jwt(Vec<String>),
    /// Key attestations with no proof of possession (Appendix F.3).
    Attestation(Vec<String>),
}

fn present(value: Option<&Json>) -> Option<&Json> {
    value.filter(|one| !one.is_null())
}

fn quoted(value: Option<&Json>) -> String {
    format!("\"{}\"", js::text(value))
}

/// Verifies proofs for the ambient realm.
pub struct ProofVerifier<'a> {
    pub algorithms: &'a Algorithms,
    /// The realm's accept lists.
    pub policy: &'a dyn SignaturePolicy,
    pub key_policy: KeyPolicy,
    /// The Credential Issuer Identifier.
    pub issuer: &'a str,
    pub nonces: &'a Nonces<'a>,
    pub attesters: &'a dyn Attesters,
    pub hosted: &'a dyn HostedKeys,
    pub resolver: &'a Resolver<'a>,
}

impl ProofVerifier<'_> {
    fn settings(&self) -> &dyn Settings {
        self.algorithms.settings()
    }

    fn attestation_required(&self) -> bool {
        self.settings().flag("oid4vci.keyAttestationRequired")
    }

    /// `attestationAlgs()`: the classical ones, and those of a
    /// post-quantum attester an administrator named.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn attestation_algs(&self) -> Vec<String> {
        attestation_algs(self.attesters)
    }

    /// The proofs of one request, whose keys may be `batch` at most. CPU
    /// work, a signature a proof.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn verify(
        &self,
        proofs: &Proofs,
        batch: usize,
    ) -> Outcome<Proven> {
        let mut out = Proven::default();
        match proofs {
            Proofs::Jwt(list) => {
                for one in list {
                    let (key, nonce) = self.verify_jwt(one).await?;
                    out.keys.push(key);
                    out.nonces.push(nonce);
                }
            }
            Proofs::Attestation(list) => {
                for one in list {
                    let read = self.verify_attestation(one, None).await?;
                    out.nonces.push(read.nonce.clone());
                    out.keys.extend(read.keys.iter().map(|jwk| HolderKey {
                        jwk: jwk.clone(),
                        kid: String::new(),
                        attestation: Some(read.clone()),
                    }));
                }
            }
        }
        if out.keys.len() > batch {
            return Err(proof(format!(
                "the key attestations attest {} keys, and this issuer issues \
                 at most {} credentials per request.",
                out.keys.len(),
                batch
            )));
        }
        Ok(out)
    }

    /// `verifyProofJwt()`, and the nonce it was made over.
    async fn verify_jwt(&self, jwt: &str) -> Outcome<(HolderKey, String)> {
        let parts: Vec<&str> = jwt.split('.').collect();
        let [first, second, _] = parts[..] else {
            return Err(proof("the proof is not a three-part JWS."));
        };
        let read = |part| {
            node_segment_json(part).map_err(|e| {
                proof(format!("the proof is not a readable JWT: {}", e))
            })
        };
        let (header, claims) = (read(first)?, read(second)?);
        if header["typ"] != "openid4vci-proof+jwt" {
            return Err(proof(format!(
                "the proof typ must be openid4vci-proof+jwt, got {}.",
                quoted(header.get("typ"))
            )));
        }
        let jwk = present(header.get("jwk"));
        let kid = present(header.get("kid"));
        if jwk.is_some() && kid.is_some() {
            return Err(VciRefusal::new(
                "invalid_proof",
                codes::STS_VC_0140,
                "the proof header carries both a jwk and a kid, and \
                 OpenID4VCI Appendix F.1 says neither may be present with \
                 the other.",
            ));
        }
        if jwk.is_none() && kid.is_none() {
            return Err(proof(
                "the proof header carries neither a jwk nor a kid naming a \
                 DID (this issuer binds to a JWK, or to a did:jwk or \
                 did:key).",
            ));
        }
        let accepted = Registry::get().asymmetric_jose_names();
        let alg = header["alg"].as_str().unwrap_or("");
        if !accepted.iter().any(|one| one == alg) {
            return Err(proof(format!(
                "unsupported proof alg {}; this issuer accepts {}.",
                quoted(header.get("alg")),
                accepted.join(", ")
            )));
        }
        let refused = self.algorithms.acceptance_refusal(alg, "the proof");
        if let Some(refused) = refused {
            return Err(refused.into());
        }
        if claims["aud"] != self.issuer {
            return Err(proof(format!(
                "the proof aud ({}) is not this credential issuer (\"{}\").",
                quoted(claims.get("aud")),
                self.issuer
            )));
        }
        let window = match self.settings().number("oid4vci.proofIatWindowS") {
            window if window > 0 => window,
            _ => DEFAULT_IAT_WINDOW_S,
        };
        let now = self.nonces.now_ms as f64 / 1000.0;
        let iat = claims.get("iat").filter(|iat| truthy(Some(iat)));
        let near =
            |iat| (now - js::to_number(Some(iat))).abs() <= window as f64;
        if !iat.is_some_and(near) {
            return Err(proof(format!(
                "the proof iat is missing or more than {} seconds from now \
                 (oid4vci.proofIatWindowS).",
                window
            )));
        }
        let nonce = js::or_empty(claims.get("nonce"));
        match self.nonces.live(&nonce)? {
            None => {
                return Err(nonce_refused(
                    "the proof nonce is not one this issuer handed out (or \
                     was already used).",
                ))
            }
            Some(expires) if expires < self.nonces.now_ms => {
                // The next nonce handed out sweeps it.
                return Err(nonce_refused("the proof nonce has expired."));
            }
            Some(_) => {}
        }
        let (jwk, kid) = match (jwk, kid) {
            (Some(jwk), _) => (jwk.clone(), String::new()),
            (None, kid) => {
                let named = self.key_of_kid(kid).await?;
                (named.jwk, named.kid)
            }
        };
        let algorithms: Vec<&str> =
            accepted.iter().map(String::as_str).collect();
        let verified = JwsKey::from_jwk(&jwk).and_then(|key| {
            verify_compact_under(
                jwt,
                &key,
                &VerifyOptions {
                    algorithms: &algorithms,
                    empty_payload: false,
                    policy: self.key_policy,
                },
                self.policy,
            )
        });
        if let Err(e) = verified {
            let whose = if kid.is_empty() {
                "in its own header".to_string()
            } else {
                format!("its kid names ({})", kid)
            };
            return Err(proof(format!(
                "the proof signature does not verify with the key {}: {}",
                whose, e
            )));
        }
        let attestation = match header.get("key_attestation") {
            held if truthy(held) => {
                let token = js::text(held);
                Some(self.verify_attestation(&token, Some(&jwk)).await?)
            }
            _ if self.attestation_required() => {
                return Err(proof(
                    "this issuer requires a key attestation \
                     (key_attestations_required), and the proof carries none \
                     in its key_attestation header.",
                ))
            }
            _ => None,
        };
        let key = HolderKey {
            jwk,
            kid,
            attestation,
        };
        Ok((key, nonce))
    }

    /// `proofKeyOfKid()`: a did:jwk, a did:key, or a did:web this realm
    /// publishes for a person.
    async fn key_of_kid(&self, kid: Option<&Json>) -> Outcome<NamedKey> {
        let text = kid.and_then(Json::as_str).unwrap_or("");
        let short = |most: usize| text.chars().take(most).collect::<String>();
        let refuse = |code, message: String| {
            Err(VciRefusal::new("invalid_proof", code, message))
        };
        let (did, fragment) = match text.split_once('#') {
            Some((did, fragment)) if !did.is_empty() => (did, fragment),
            _ => (text, ""),
        };
        if did.starts_with("did:web:") {
            let hosted = if self.hosted.publishing() {
                self.hosted.proof_key(text)
            } else {
                None
            };
            return match hosted {
                Some(Ok(key)) if !key.kid.is_empty() => Ok(key),
                Some(found) => refuse(
                    codes::STS_VC_0143,
                    format!(
                        "the proof's kid {} names no key of the current \
                         version of the DID: {}.",
                        short(160),
                        found.err().unwrap_or("a version is named".into())
                    ),
                ),
                None => refuse(
                    codes::STS_VC_0142,
                    "the proof's kid names a did:web this realm does not \
                     publish for a person, and this issuer binds a \
                     credential to a did:jwk, a did:key, or such a did:web \
                     only."
                        .to_string(),
                ),
            };
        }
        let read = did.starts_with("did:jwk:") || did.starts_with("did:key:");
        if fragment.is_empty() || !read || !is_did(did) {
            return refuse(
                codes::STS_VC_0141,
                format!(
                    "the proof's kid \"{}\" is not a DID URL naming a \
                     did:jwk or did:key verification method (a DID and a \
                     #fragment).",
                    short(120)
                ),
            );
        }
        let resolved = self
            .resolver
            .resolve(did, None, &VersionAsked::default())
            .await?;
        let names = |one: &Json| one["id"] == text || *one == *text;
        let list = |name: &str| -> Vec<Json> {
            let document = resolved.document.as_ref();
            js::many(document.and_then(|doc| doc.get(name)))
                .into_iter()
                .cloned()
                .collect()
        };
        if !list("verificationMethod")
            .iter()
            .any(|one| one["id"] == text)
        {
            let why = resolved.error.map(|e| format!(": {}", e.message));
            return refuse(
                codes::STS_VC_0143,
                format!(
                    "the proof's kid {} did not resolve to a verification \
                     method{}",
                    text,
                    why.unwrap_or(".".to_string())
                ),
            );
        }
        if !list("authentication").iter().any(names) {
            return refuse(
                codes::STS_VC_0144,
                format!(
                    "the proof's kid {} is not a verification method its DID \
                     document lists under authentication.",
                    text
                ),
            );
        }
        match resolve_verification_method(text) {
            Ok(found) => Ok(NamedKey {
                jwk: found.jwk,
                kid: text.to_string(),
                did: did.to_string(),
            }),
            Err(e) => refuse(
                codes::STS_VC_0143,
                format!(
                    "the proof's kid {} names no key this issuer reads: {}",
                    text, e
                ),
            ),
        }
    }

    /// `verifyKeyAttestation()`. In a `jwt` proof's header the attestation
    /// must attest `proof_jwk` and carry an `exp`; on its own it must be
    /// over a live `c_nonce`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn verify_attestation(
        &self,
        token: &str,
        proof_jwk: Option<&Json>,
    ) -> Outcome<Attestation> {
        let parts: Vec<&str> = token.split('.').collect();
        let [first, ..] = parts[..] else {
            return Err(proof("the key attestation is not a three-part JWS."));
        };
        if parts.len() != 3 {
            return Err(proof("the key attestation is not a three-part JWS."));
        }
        let header = node_segment_json(first)
            .map_err(|_| proof("the key attestation header cannot be read."))?;
        if header["typ"] != "key-attestation+jwt" {
            return Err(proof(format!(
                "a key attestation's typ must be key-attestation+jwt, not {}.",
                quoted(header.get("typ"))
            )));
        }
        let accepted = self.attestation_algs();
        let alg = header["alg"].as_str().unwrap_or("");
        if !accepted.iter().any(|one| one == alg) {
            return Err(proof(format!(
                "the key attestation is signed with {}, and this issuer \
                 accepts {}.",
                quoted(header.get("alg")),
                accepted.join(", ")
            )));
        }
        let x5c: Vec<Vec<u8>> = header["x5c"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|one| sts_oauth::js::node_base64url(&js::text(Some(one))))
            .collect();
        let held = self.attesters.keys(&x5c).await;
        let (claims, attester) = self.attested(token, held)?;
        self.read_attestation(claims, attester, proof_jwk)
    }

    /// The claims, and which attester's key they verified with.
    fn attested(
        &self,
        token: &str,
        held: AttesterKeys,
    ) -> Outcome<(Json, String)> {
        let mut last = "no certificate in \
                        oid4vci.keyAttestationTrustedCertificates verifies it"
            .to_string();
        for one in held.keys {
            let algorithms: Vec<&str> =
                one.algorithms.iter().map(String::as_str).collect();
            let verified = verify_jws_under(
                token,
                &one.key,
                Some(&algorithms),
                &ClaimChecks {
                    now: Some(self.nonces.now_ms.div_euclid(1000)),
                    clock_tolerance: self
                        .settings()
                        .number("oauth2.clockSkewS"),
                    ..ClaimChecks::default()
                },
                self.key_policy,
                self.policy,
            );
            match verified {
                Ok(claims) => return Ok((claims, one.label)),
                Err(e) => last = e.to_string(),
            }
        }
        Err(proof(format!(
            "the key attestation does not verify: {}{}",
            last, held.refused_x5c
        )))
    }

    fn read_attestation(
        &self,
        claims: Json,
        attester: String,
        proof_jwk: Option<&Json>,
    ) -> Outcome<Attestation> {
        if !truthy(claims.get("iat")) {
            return Err(proof("the key attestation carries no iat."));
        }
        if proof_jwk.is_some() && !truthy(claims.get("exp")) {
            return Err(proof(
                "a key attestation in a jwt proof must carry exp (OpenID4VCI \
                 Appendix D.1).",
            ));
        }
        let attested = claims.get("attested_keys");
        let private =
            |jwk: &Json| truthy(jwk.get("d")) || truthy(jwk.get("priv"));
        let keys: Vec<Json> = js::many(attested)
            .into_iter()
            .filter(|jwk| jwk.is_object() && !private(jwk))
            .cloned()
            .collect();
        if keys.is_empty() {
            return Err(proof("the key attestation attests no public key."));
        }
        let nonce = js::or_empty(claims.get("nonce"));
        if let Some(jwk) = proof_jwk {
            let wanted = thumbprint(jwk);
            let named = keys.iter().any(|one| thumbprint(one) == wanted);
            if wanted.is_none() || !named {
                return Err(proof(
                    "the proof is signed by a key its key attestation does \
                     not attest.",
                ));
            }
        } else if !self
            .nonces
            .live(&nonce)?
            .is_some_and(|expires| expires >= self.nonces.now_ms)
        {
            return Err(nonce_refused(
                "the key attestation's nonce is not a c_nonce this issuer \
                 handed out (or it was already used).",
            ));
        }
        let levels = |name: &str| -> Vec<String> {
            let value = claims.get(name).filter(|one| truthy(Some(one)));
            js::many(value)
                .into_iter()
                .map(|one| js::text(Some(one)))
                .collect()
        };
        Ok(Attestation {
            keys,
            key_storage: levels("key_storage"),
            user_authentication: levels("user_authentication"),
            attester,
            nonce,
        })
    }
}

fn attestation_algs(attesters: &dyn Attesters) -> Vec<String> {
    let registry = Registry::get();
    let quantum = |alg: &str| {
        registry.by_id(alg).is_some_and(|row| row.is_post_quantum())
    };
    let mut out = registry.asymmetric_jose_names();
    out.retain(|alg| !quantum(alg));
    for alg in attesters.post_quantum_algs() {
        if !out.contains(&alg) {
            out.push(alg);
        }
    }
    out
}

/// `proofTypesSupported()`: `algs` is what a `jwt` proof may be signed with.
#[tracing::instrument(level = "debug", skip_all)]
pub fn proof_types(
    settings: &dyn Settings,
    attesters: &dyn Attesters,
    algs: &[String],
) -> Json {
    let signing = "proof_signing_alg_values_supported";
    let mut out = json!({
        "jwt": { signing: algs },
        "attestation": { signing: attestation_algs(attesters) },
    });
    if settings.flag("oid4vci.keyAttestationRequired") {
        for kind in ["jwt", "attestation"] {
            out[kind]["key_attestations_required"] = json!({});
        }
    }
    out
}
