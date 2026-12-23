// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What the Verifier asks of the rest of the service: whose signatures it
//! accepts, whether a credential still stands, and the keys its answers are
//! encrypted to.

use std::sync::Arc;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::realm;
use sts_crypto::jwe::{
    decrypt_compact, generate_kem_key_pair, AlgKind, DecryptOptions, JwePolicy,
};
use sts_crypto::jws::{verify_jws_under, ClaimChecks};
use sts_crypto::jws_alg::JwsAlg;
use sts_crypto::keys::{JwsKey, KeyPolicy, Material};
use sts_oid4vc::algorithms::Algorithms;
use sts_oid4vc::checks::Checks;
use sts_oid4vc::configs::Format;
use sts_oid4vc::issued::{Issued, IssuedCredential, IssuedRow};
use sts_oid4vc::sd_jwt::IssuerSignatures;
use sts_oid4vc::siop::{Enrolled, Pinning, SubjectRegister, WebDids};
use sts_oid4vc::vp_answer::{
    Disowned, Facts, IssuedRegister, Later, LdpPresentations, Standing,
};
use sts_oid4vc::vp_request::{ResponseKeys, Transaction, RESPONSE_ENC_VALUES};
use sts_oid4vc::{js, VcError, VcResult};
use sts_trust::checks::Ask;
use sts_trust::material::Cert;
use sts_trust::revocation::registered::Material as Registered;

use super::fetched::{fetch_published, Standings};
use super::keys::Keys;
use super::ports::{algorithms_of, Trusted};
use super::stores::Stores;
use super::Vc;

const ISSUERS: &str = "vc-issuer";
const CONFIGURED: &str = "oid4vp.trustedIssuerCertificates";

/// The keys a credential's issuer may have signed it with: this realm's,
/// and those of the certificates an administrator named.
pub struct IssuerKeys {
    algorithms: Algorithms,
    key_policy: KeyPolicy,
    /// This realm's, as JWKs with their kid: those it publishes and those
    /// its credentials are signed with.
    own: Vec<Json>,
    /// The PEM of each certificate, and its key.
    named: Vec<(String, JwsKey)>,
}

/// `kidNamesKey()`: a kid in either of the two forms a key is published
/// under.
fn names_key(kid: &str, jwk: &Json) -> bool {
    if jwk["kid"] == kid {
        return true;
    }
    let print =
        kid.strip_prefix("urn:ietf:params:oauth:jwk-thumbprint:sha-256:");
    print.is_some() && sts_oauth::dpop::thumbprint(jwk).as_deref() == print
}

impl IssuerKeys {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(
        algorithms: &Algorithms,
        key_policy: KeyPolicy,
        own: Vec<Json>,
        trusted: &Trusted,
    ) -> IssuerKeys {
        IssuerKeys {
            algorithms: algorithms.clone(),
            key_policy,
            own,
            named: Self::certificates(trusted),
        }
    }

    /// `trustedIssuerKeys()` and `trustedIssuerPqKeys()`.
    fn certificates(trusted: &Trusted) -> Vec<(String, JwsKey)> {
        let mut out = Vec::new();
        for (i, pem) in trusted.configured(ISSUERS).into_iter().enumerate() {
            let place = i + 1;
            let ignored = |code, why: &str| {
                tracing::error!(
                    "{}{CONFIGURED}: certificate {place} is ignored: {why}",
                    tag(code)
                );
            };
            let cert = Cert::from(pem.as_str());
            match trusted.trust.door.pinned(ISSUERS, &cert, &Ask::default()) {
                Ok(held) if held.ok => {}
                Ok(held) => {
                    let code = held.code.unwrap_or(codes::STS_PKI_0238);
                    ignored(code, &held.why);
                    continue;
                }
                Err(fault) => {
                    ignored(codes::STS_PKI_0238, &fault.why);
                    continue;
                }
            }
            match JwsKey::from_pem(&pem) {
                Ok(key) => out.push((pem, key)),
                Err(e) => {
                    let why = format!("it could not be read: {e}");
                    ignored(codes::STS_VC_0031, &why);
                }
            }
        }
        out
    }

    fn accepts(&self, alg: &str) -> VcResult<()> {
        let known = JwsAlg::by_name(alg);
        let registry = sts_crypto::algorithms::Registry::get();
        if !known.is_some_and(JwsAlg::is_asymmetric) {
            let classical: Vec<String> = registry
                .asymmetric_jose_names()
                .into_iter()
                .map(|one| one.to_string())
                .filter(|one| {
                    !JwsAlg::by_name(one).is_some_and(JwsAlg::is_post_quantum)
                })
                .collect();
            return Err(VcError::new(format!(
                "the credential is signed with \"{alg}\", and this Verifier \
                 accepts {}.",
                classical.join(", ")
            )));
        }
        let quantum = known.is_some_and(JwsAlg::is_post_quantum);
        let refused = quantum
            .then(|| self.algorithms.acceptance_refusal(alg, "the credential"))
            .flatten();
        match refused {
            Some(refused) => Err(refused),
            None => Ok(()),
        }
    }
}

/// Whether a key of the realm's signs with an algorithm.
fn signs_with(jwk: &Json, alg: &str) -> bool {
    if jwk["kty"] == "RSA" {
        alg.starts_with("RS") || alg.starts_with("PS")
    } else {
        jwk["alg"] == alg
    }
}

#[async_trait]
impl IssuerSignatures for IssuerKeys {
    async fn verify(&self, issuer_jwt: &str) -> VcResult<Option<String>> {
        let first = issuer_jwt.split('.').next().unwrap_or("");
        let header = sts_oauth::js::node_segment_json(first).map_err(|e| {
            VcError::new(format!(
                "the issuer-signed JWT header cannot be read: {e}"
            ))
        })?;
        let alg = js::or_empty(header.get("alg"));
        self.accepts(&alg)?;
        let kid = js::or_empty(header.get("kid"));
        let mut last =
            format!("no key this Verifier trusts can verify a {alg} signature");
        let policy = sts_crypto::signature_policy::installed();
        let checks = ClaimChecks::default();
        let mut verified = |key: &JwsKey| {
            let algs = [alg.as_str()];
            let read = verify_jws_under(
                issuer_jwt,
                key,
                Some(&algs),
                &checks,
                self.key_policy,
                &*policy,
            );
            read.map_err(|e| last = e.to_string()).is_ok()
        };
        let own = self.own.iter().filter(|jwk| {
            signs_with(jwk, &alg) && (kid.is_empty() || names_key(&kid, jwk))
        });
        for jwk in own {
            if JwsKey::from_jwk(jwk).is_ok_and(|key| verified(&key)) {
                return Ok(None);
            }
        }
        let quantum =
            JwsAlg::by_name(&alg).is_some_and(JwsAlg::is_post_quantum);
        for (pem, key) in &self.named {
            // A certificate's post-quantum key has one algorithm.
            let of_kind = if matches!(key.material, Material::Akp { .. }) {
                algorithms_of(key).contains(&alg)
            } else {
                !quantum
            };
            if of_kind && verified(key) {
                return Ok(Some(pem.clone()));
            }
        }
        Err(VcError::new(last))
    }

    // No did:web is published for a person here.
    fn hosted_key(&self, _: &str) -> Option<Json> {
        None
    }
}

/// `ldp_vc` presentations: their derived proofs need BBS signatures, which
/// this service cannot check yet, so none verifies.
pub struct NoLdp;

#[async_trait]
impl LdpPresentations for NoLdp {
    async fn verify(
        &self,
        _: &Json,
        _: &Transaction,
        _: &str,
    ) -> (Checks, Facts) {
        let mut checks = Checks::default();
        checks.add(
            "Cryptosuite",
            false,
            "a bbs-2023 proof cannot be verified by this service yet.",
        );
        (checks, Facts::empty(Format::LdpVc))
    }
}

/// Whether a presented credential still stands.
pub struct Stands<'a> {
    pub trusted: &'a Trusted,
    pub lists: Standings<'a>,
}

#[async_trait]
impl Standing for Stands<'_> {
    async fn issuer_certificate(&self, pem: &str) -> Later {
        let asked = Registered {
            certificate: Some(Cert::from(pem)),
            chain: Vec::new(),
            source: format!("a certificate in {CONFIGURED}"),
        };
        let revocation = self.trusted.trust.door.revocation();
        match revocation.registered_verdict_for(&asked).await {
            Ok(verdict) => Later {
                ok: !verdict.refused,
                detail: verdict.why,
                code: None,
            },
            Err(fault) => Later {
                ok: false,
                detail: fault.why,
                code: None,
            },
        }
    }

    async fn status(&self, facts: &Facts) -> Later {
        self.lists.status(facts).await
    }
}

/// The register of issued credentials, as the Verifier reads it.
pub struct Register<'a>(pub Issued<'a>);

impl IssuedRegister for Register<'_> {
    fn lookup(&self, credential_digest: &str) -> Option<IssuedRow> {
        self.0.lookup(credential_digest)
    }
    fn lookup_holder(&self, jkt: &str) -> Vec<IssuedRow> {
        self.0.lookup_holder(jkt)
    }
    fn disowned(
        &self,
        row: &IssuedRow,
        candidates: &[IssuedCredential],
    ) -> Option<Disowned> {
        self.0.disowned(row, candidates)
    }
}

/// The self-issued subjects people enrolled. Nothing here writes one, so a
/// token signs nobody in and a did:web, which only an enrolled subject may
/// be, is refused.
pub struct NoSubjects;

impl SubjectRegister for NoSubjects {
    fn owner_of(&self, _: &str) -> String {
        String::new()
    }
    fn list(&self, _: &str) -> Option<Vec<Enrolled>> {
        None
    }
    fn pin(&self, _: &str, _: &str, _: &str) -> Pinning {
        Pinning::NotStored
    }
}

/// The DID documents of others, through the one outbound door.
pub struct OthersDids(pub Arc<Vc>);

#[async_trait]
impl WebDids for OthersDids {
    fn hosted_key(&self, _: &str) -> Option<Result<Json, String>> {
        None
    }
    async fn fetch(&self, url: &str) -> VcResult<Json> {
        let d = &self.0.shared.deps;
        let accept = "application/did+json, application/json";
        let got = fetch_published(&d.trust.outbound, &d.settings, url, accept);
        let body = got.await.map_err(VcError::new)?;
        serde_json::from_slice(&body).map_err(|e| VcError::new(e.to_string()))
    }
}

/// The private half of a key an answer may be encrypted to.
#[derive(Debug, Serialize, Deserialize)]
struct SealedKey {
    kid: String,
    alg: String,
    /// PEM for ECDH-ES, a JWK for a KEM.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    sealed: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    plain: String,
}

const ECDH_ES: &str = "ECDH-ES";
const LABEL: &str = "oid4vp.response-encryption-key";

/// `responseKeys()` and `openResponse()`.
///
/// A key is made on the thread that asks, which is one of the crypto
/// pool's: a request is started by an act of `/admin-api`.
pub struct AnswerKeys<'a> {
    pub keys: &'a Keys,
    pub stores: &'a Stores,
}

impl AnswerKeys<'_> {
    fn algorithms(&self) -> Vec<String> {
        let named = self
            .keys
            .settings
            .value_of("oid4vp.responseEncryptionKeyAlgs");
        let mut out: Vec<String> = Vec::new();
        for one in named.as_list() {
            let one = one.trim();
            let kem = sts_crypto::jwe::alg(one).is_some_and(|alg| {
                matches!(
                    alg.kind,
                    AlgKind::MlKem { .. }
                        | AlgKind::Hpke {
                            integrated: false,
                            ..
                        }
                )
            });
            if (one == ECDH_ES || kem) && !out.iter().any(|held| held == one) {
                out.push(one.to_string());
            }
        }
        if out.is_empty() {
            out.push(ECDH_ES.to_string());
        }
        out
    }

    /// `keystore.seal()`: kept as it is only where this service seals
    /// nothing.
    fn sealed(&self, secret: &str) -> VcResult<(String, String)> {
        let data_keys = self.keys.persistence.data_keys();
        if !data_keys.sealed() {
            return Ok((String::new(), secret.to_string()));
        }
        let realm = realm::current_id();
        match data_keys.seal(secret, LABEL, &realm) {
            Some(sealed) => Ok((sealed, String::new())),
            None => Err(VcError::coded(
                "the response encryption key could not be sealed: its data \
                 key has no encryptions held here",
                codes::STS_KEYS_0245,
            )),
        }
    }

    /// The one key with this `kid`, and its private half.
    fn held(&self, kid: &str) -> VcResult<(String, String)> {
        let base = match kid.rsplit_once('.') {
            Some((base, _)) if self.stores.response_keys(base).is_some() => {
                base
            }
            _ => kid,
        };
        let held: Vec<SealedKey> = self
            .stores
            .response_keys(base)
            .and_then(|row| serde_json::from_value(row["keys"].clone()).ok())
            .unwrap_or_default();
        let Some(one) = held.into_iter().find(|one| one.kid == kid) else {
            return Err(VcError::new(format!(
                "the JWE kid \"{}\" names none of the keys this request \
                 offered",
                if kid.is_empty() { "(absent)" } else { kid }
            )));
        };
        if one.sealed.is_empty() {
            return Ok((one.alg, one.plain));
        }
        let data_keys = self.keys.persistence.data_keys();
        let secret = data_keys.open(&one.sealed, LABEL).ok_or_else(|| {
            VcError::new("the response encryption key cannot be opened")
        })?;
        Ok((one.alg, secret))
    }
}

/// `decryptJweCompact()` of an answer, by its key's own algorithm and the
/// two encryptions the request offered. CPU work.
fn decrypted(
    alg: &str,
    secret: &str,
    kid: &str,
    compact: &str,
) -> VcResult<String> {
    let (key, jwk) = if alg == ECDH_ES {
        (Some(JwsKey::from_pem(secret)?), None)
    } else {
        let jwk: Json = serde_json::from_str(secret)
            .map_err(|e| VcError::new(e.to_string()))?;
        (None, Some(jwk))
    };
    let private_key = match key.as_ref().map(|key| &key.material) {
        Some(Material::Private(key)) => Some(key),
        _ => None,
    };
    let read = decrypt_compact(
        compact,
        &DecryptOptions {
            private_key,
            private_jwk: jwk.as_ref(),
            secret: None,
            allowed_alg: Some(&[alg]),
            allowed_enc: Some(&RESPONSE_ENC_VALUES),
            expected_kid: Some(kid),
            psk: None,
            recipient_extra_info: &[],
            hpke_info: &[],
            pbes2: None,
            pbes2_min_iterations: 0,
            policy: JwePolicy::PRODUCT,
        },
    )?;
    String::from_utf8(read.plaintext).map_err(|e| VcError::new(e.to_string()))
}

#[async_trait]
impl ResponseKeys for AnswerKeys<'_> {
    async fn make(&self, kid_base: &str) -> VcResult<Vec<Json>> {
        let (mut public, mut kept) = (Vec::new(), Vec::new());
        for alg in self.algorithms() {
            let (kid, jwk, secret) = if alg == ECDH_ES {
                let made = sts_crypto::jws::generate_key("ES256")?;
                let Material::Private(key) = &made.material else {
                    return Err(VcError::new("no private key was made"));
                };
                let pem = key
                    .private_key_to_pem_pkcs8()
                    .map_err(|e| VcError::new(e.to_string()))?;
                let mut jwk = made.public_jwk()?.unwrap_or_default();
                jwk["use"] = json!("enc");
                jwk["alg"] = json!(ECDH_ES);
                jwk["kid"] = json!(kid_base);
                let pem = String::from_utf8_lossy(&pem).to_string();
                (kid_base.to_string(), jwk, pem)
            } else {
                let suffix: String = alg
                    .to_lowercase()
                    .chars()
                    .filter(char::is_ascii_alphanumeric)
                    .collect();
                let kid = format!("{kid_base}.{suffix}");
                let (public, private) =
                    generate_kem_key_pair(&alg, Some(&kid))?;
                (kid, public, private.to_string())
            };
            let (sealed, plain) = self.sealed(&secret)?;
            public.push(jwk);
            kept.push(json!(SealedKey {
                kid,
                alg,
                sealed,
                plain
            }));
        }
        self.stores
            .keep_response_keys(kid_base, json!({ "keys": kept }));
        Ok(public)
    }

    async fn open(&self, kid: &str, compact: &str) -> VcResult<String> {
        let (alg, secret) = self.held(kid)?;
        let (kid, compact) = (kid.to_string(), compact.to_string());
        let work = move || decrypted(&alg, &secret, &kid, &compact);
        self.keys
            .threads
            .crypto
            .run(work)
            .await
            .map_err(sts_crypto::CryptoError::from)?
    }
}
