// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The keys this family signs with: the realm's own, the dedicated
//! credential signer and its certificate (`common/credential_signer.js`),
//! the certificate members of a JWS header
//! (`common/jose_certificate_header.js`), and the mdoc authority
//! (`oid4vc/mdoc_authority.ts`).
//!
//! A key is made on the crypto pool and JOINED to the realm's key set,
//! where the first row of a slot stands: whatever two nodes made at once,
//! both sign with the one that is stored. The claim only spares the work.

use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::{json, Map, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::mode::Mode;
use sts_core::realm::{self, RealmRegistry};
use sts_core::settings::Settings;
use sts_crypto::algorithms::{Cause, Registry, Surface};
use sts_crypto::bbs::{kid_of as kid_of_bbs, BbsKeyPair};
use sts_crypto::cose::{cose_sign1_sign, CoseSigningKey, Sign1};
use sts_crypto::jws_alg::{Hash, JwsAlg};
use sts_crypto::keys::{JwsKey, Material};
use sts_oauth::jwks::{JwksPolicy, CREDENTIAL_SLOT as PKI_SLOT, RECERTIFIABLE};
use sts_oid4vc::ldp_vc::{BbsGeneration, BbsKeys};
use sts_oid4vc::multikey::{did_jwk_of, did_key_of, public_jwk_of};
use sts_oid4vc::ports::{CoseSigner, HeldKey, JosePolicy};
use sts_oid4vc::{VcError, VcResult};
use sts_pki::authority::hierarchy::{ms_of, thumbprint_of, CertifySpec};
use sts_pki::authority::Authority;
use sts_store::key_sets::KeySet;
use sts_store::persistence::Persistence;

use crate::key_certification::Certifier;
use crate::threads::Threads;

const GROUP: &str = "vc-issuer";
const CERTIFICATE_WAIT: Duration = Duration::from_secs(5);
const MAX_URIS: usize = 64;
const HOUR_MS: i64 = 3_600_000;
const YEAR_MS: i64 = 365 * 86_400_000;
const IACA_SLOT: &str = "mdoc-iaca";
const DS_SLOT: &str = "mdoc-ds";
const PQ_IACA_SLOT: &str = "mdoc-iaca-pq";
const PQ_IACA_ALG: &str = "ML-DSA-87";
const PQ_IACA_PKI: &str = "ml-dsa-87";
const VERIFIER_SLOT: &str = "oid4vp-verifier";
const MAX_VERIFIER_CERTIFICATES: usize = 16;
/// One this close to its end is renewed first, so a wallet is never handed
/// a certificate that ends while its request is in flight.
const VERIFIER_RENEW_BEFORE_MS: i64 = 86_400_000;
const DS_EKU: &str = "1.0.18013.5.1.2";

/// `USE_CASES`: the setting that says which certificate members a
/// signature carries, what it is where that names none, and whether the
/// service Root is left off (HAIP 1.0 section 6.1.1).
#[derive(Clone, Copy)]
pub struct HeaderUse {
    setting: &'static str,
    otherwise: &'static str,
    without_root: bool,
}

impl HeaderUse {
    /// Another family's signature.
    // A constant: no span.
    pub const fn new(
        setting: &'static str,
        otherwise: &'static str,
        without_root: bool,
    ) -> HeaderUse {
        HeaderUse {
            setting,
            otherwise,
            without_root,
        }
    }
}

pub const CREDENTIAL: HeaderUse = HeaderUse {
    setting: "oid4vci.credentialCertificateHeader",
    otherwise: "x5c",
    without_root: true,
};
pub const SIGNED_METADATA: HeaderUse = HeaderUse {
    setting: "oid4vci.signedMetadataCertificateHeader",
    otherwise: "none",
    without_root: false,
};
pub const REQUEST_OBJECT: HeaderUse = HeaderUse {
    setting: "oid4vp.requestObjectCertificateHeader",
    otherwise: "none",
    without_root: true,
};

/// A key in use: signing is a crypto thread's work.
#[derive(Clone)]
pub struct Signing {
    alg: String,
    kid: String,
    key: Arc<JwsKey>,
    /// Where its certificate is recorded, under `jose`.
    slot: String,
    internal_kid: String,
    threads: Threads,
}

impl Signing {
    /// The public key, as a JWK without a `kid`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn public_jwk(&self) -> VcResult<Json> {
        self.key
            .public_jwk()?
            .ok_or_else(|| VcError::new("the key has no public half"))
    }

    /// `signJws()`: the header is `alg`, the members given, and `kid`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn jws(
        &self,
        header: Map<String, Json>,
        payload: &Json,
    ) -> VcResult<String> {
        let input = self.input(header, payload);
        let signature = HeldKey::sign(self, input.as_bytes()).await?;
        Ok(format!("{}.{}", input, sts_crypto::b64::encode(&signature)))
    }

    fn input(&self, header: Map<String, Json>, payload: &Json) -> String {
        // In the order Node writes them: `alg`, `typ`, `kid`, the others.
        let mut protected = json!({ "alg": self.alg });
        if let Some(typ) = header.get("typ") {
            protected["typ"] = typ.clone();
        }
        protected["kid"] = json!(self.kid);
        for (name, value) in header {
            protected[name] = value;
        }
        format!(
            "{}.{}",
            sts_crypto::b64::encode(protected.to_string().as_bytes()),
            sts_crypto::b64::encode(payload.to_string().as_bytes())
        )
    }

    /// The same on this thread, which is one of the crypto pool's.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn jws_here(
        &self,
        header: Map<String, Json>,
        payload: &Json,
    ) -> VcResult<String> {
        let input = self.input(header, payload);
        let signature = sts_crypto::jws::sign_input(
            &self.alg,
            &self.key,
            input.as_bytes(),
        )?;
        Ok(format!("{}.{}", input, sts_crypto::b64::encode(&signature)))
    }

    /// The kid with no form of the published one on it.
    // Hot path: a field.
    pub fn internal_kid(&self) -> &str {
        &self.internal_kid
    }

    /// `ownPublicKeyFor()`: the public key as PEM.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn public_pem(&self) -> VcResult<String> {
        spki_pem(&json!({ "publicJwk": self.public_jwk()?, "alg": self.alg }))
    }
}

#[async_trait]
impl HeldKey for Signing {
    fn alg(&self) -> &str {
        &self.alg
    }
    fn kid(&self) -> &str {
        &self.kid
    }
    async fn sign(&self, input: &[u8]) -> VcResult<Vec<u8>> {
        let (alg, key) = (self.alg.clone(), self.key.clone());
        let input = input.to_vec();
        let work = move || sts_crypto::jws::sign_input(&alg, &key, &input);
        Ok(self
            .threads
            .crypto
            .run(work)
            .await
            .map_err(sts_crypto::CryptoError::from)??)
    }
}

/// A key signing COSE in the algorithm a setting of this realm names.
pub struct ChosenIn<'a> {
    key: &'a Signing,
    setting: &'static str,
}

#[async_trait]
impl CoseSigner for ChosenIn<'_> {
    async fn sign(
        &self,
        cose_alg: i64,
        protected: &[u8],
        payload: &[u8],
    ) -> VcResult<Vec<u8>> {
        let chosen_by = Some(self.setting);
        self.key.cose(cose_alg, protected, payload, chosen_by).await
    }
}

#[async_trait]
impl CoseSigner for Signing {
    async fn sign(
        &self,
        cose_alg: i64,
        protected: &[u8],
        payload: &[u8],
    ) -> VcResult<Vec<u8>> {
        self.cose(cose_alg, protected, payload, None).await
    }
}

impl Signing {
    /// This key, for a COSE signature in the algorithm `setting` names.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn chosen_in(&self, setting: &'static str) -> ChosenIn<'_> {
        ChosenIn { key: self, setting }
    }

    async fn cose(
        &self,
        cose_alg: i64,
        protected: &[u8],
        payload: &[u8],
        chosen_by: Option<&'static str>,
    ) -> VcResult<Vec<u8>> {
        let key = self.key.clone();
        let (protected, payload) = (protected.to_vec(), payload.to_vec());
        let work = move || {
            let key = match &key.material {
                Material::Private(key) => CoseSigningKey::Private(key),
                Material::Akp {
                    private: Some(raw), ..
                } => CoseSigningKey::PostQuantum(raw),
                _ => {
                    return Err(sts_crypto::CryptoError::new(
                        "a COSE signature needs a private key",
                    ))
                }
            };
            let message = Sign1 {
                protected: &protected,
                payload: &payload,
                external: &[],
            };
            let policy = sts_crypto::signature_policy::installed();
            cose_sign1_sign(cose_alg, key, &message, &*policy, chosen_by)
        };
        Ok(self
            .threads
            .crypto
            .run(work)
            .await
            .map_err(sts_crypto::CryptoError::from)??)
    }
}

/// A key that is its own identifier: a did:key or a did:jwk, and the
/// verification method a proof names it by.
#[derive(Clone)]
pub struct DidNamed {
    /// Its kid is the method.
    pub key: Signing,
    pub public_jwk: Json,
    pub did: String,
    pub method: String,
}

fn public_of(key: &JwsKey) -> VcResult<Json> {
    let jwk = key
        .public_jwk()?
        .ok_or_else(|| VcError::new("the key has no public half"))?;
    public_jwk_of(&jwk)
}

/// The realm's `jose` lists, as `sts-oid4vc` asks them.
pub struct RealmJose(pub Arc<Settings>);

impl JosePolicy for RealmJose {
    fn post_quantum_on(&self) -> bool {
        use sts_core::settings::SettingValue;
        let on = self.0.value_of("keys.postQuantumSigning");
        !matches!(on, SettingValue::Bool(false))
    }
    fn eddsa_on(&self) -> bool {
        self.0.value_of("keys.eddsaSigning").as_bool()
    }
    fn sign_cause(&self, alg: &str) -> Option<Cause> {
        sts_crypto::signature_policy::installed().sign_cause(Surface::Jose, alg)
    }
    // `defaultJoseAlg()`: the first of the realm's list it may sign with,
    // or with no list RS256 and then the registry's order.
    fn default_alg(&self) -> String {
        let listed = self.0.value_of("keys.signingAlgorithms");
        let mut names: Vec<String> = listed.as_list().to_vec();
        if names.is_empty() {
            names.push("RS256".to_string());
            names.extend(Registry::get().jose_names(|_| true));
        }
        names
            .into_iter()
            .find(|alg| {
                JwsAlg::by_name(alg).is_some_and(JwsAlg::is_asymmetric)
                    && self.sign_cause(alg).is_none()
            })
            .unwrap_or_else(|| "RS256".to_string())
    }
}

/// What signs an mdoc, and the authority a reader trusts it by.
pub struct MdocPair {
    pub signer_der: Vec<u8>,
    pub alg: String,
    pub signer: Signing,
}

/// `familyOf()`: which key an algorithm is signed with.
struct KeyFamily {
    slot: String,
    kind: &'static str,
    alg: String,
}

enum Trust {
    Good,
    Recertify,
    /// An administrator asked for a new key.
    Rotated,
    Distrusted(String),
}

pub struct Keys {
    pub settings: Arc<Settings>,
    pub mode: Arc<Mode>,
    pub registry: Arc<RealmRegistry>,
    pub persistence: Arc<Persistence>,
    /// Who makes a realm's set and has it certified.
    pub certifier: Arc<Certifier>,
    pub threads: Threads,
    pub authority: OnceLock<Arc<Authority>>,
    /// One certificate is issued at a time, on a blocking thread, so the
    /// second of two requests finds the first one's.
    pub certifying: Arc<Mutex<()>>,
}

fn text<'a>(row: &'a Json, key: &str) -> &'a str {
    row[key].as_str().unwrap_or("")
}

fn family_slot(slot: &str) -> &str {
    slot.split('~').next().unwrap_or("")
}

fn generation(slot: &str) -> u64 {
    slot.split_once('~')
        .and_then(|(_, n)| n.parse().ok())
        .unwrap_or(0)
}

/// `kidOf()`.
fn kid_of(slot: &str, material: &str) -> String {
    let mut name = String::new();
    for c in slot.to_lowercase().chars() {
        if c.is_ascii_lowercase() || c.is_ascii_digit() {
            name.push(c);
        } else if !name.ends_with('-') {
            name.push('-');
        }
    }
    let digest = Hash::Sha256.digest(material.as_bytes());
    let hex: String =
        digest.iter().take(4).map(|b| format!("{b:02x}")).collect();
    format!("sts-vc-{name}-{hex}")
}

fn pem_body(pem: &str) -> String {
    pem.lines()
        .filter(|line| !line.starts_with("-----"))
        .flat_map(str::split_whitespace)
        .collect()
}

/// The key of a stored signer row, a private one.
fn key_of_row(row: &Json) -> VcResult<JwsKey> {
    if !text(row, "privateKeyPem").is_empty() {
        return Ok(JwsKey::from_pem(text(row, "privateKeyPem"))?);
    }
    let raw = STANDARD
        .decode(text(row, "privateKey"))
        .map_err(|e| VcError::new(e.to_string()))?;
    let mut jwk = row["publicJwk"].clone();
    jwk["priv"] = json!(sts_crypto::b64::encode(&raw));
    Ok(JwsKey::from_jwk(&jwk)?)
}

/// `spkiPemOf()`.
fn spki_pem(row: &Json) -> VcResult<String> {
    let jwk = &row["publicJwk"];
    let key = JwsKey::from_jwk(jwk)?;
    if let Material::Akp { public, .. } = &key.material {
        let id = text(row, "alg").to_lowercase();
        return Ok(sts_crypto::pq_x509::public_pem(&id, public)?);
    }
    let pem = key.public_key()?.public_key_to_pem();
    let pem = pem.map_err(|e| VcError::new(e.to_string()))?;
    String::from_utf8(pem).map_err(|e| VcError::new(e.to_string()))
}

/// `makeMember()`: a row over a new key. CPU work.
fn make_member(family: &KeyFamily, rsa_bits: u32) -> VcResult<Json> {
    let mut row = json!({
        "group": GROUP, "slot": family.slot, "alg": family.alg,
        "kind": family.kind, "pairedSlot": null,
    });
    if family.kind == "pq" {
        let key = sts_crypto::jws::generate_key(&family.alg)?;
        let Material::Akp {
            public,
            private: Some(private),
            ..
        } = &key.material
        else {
            return Err(VcError::new("no raw key pair was made"));
        };
        let kid = kid_of(&family.slot, &STANDARD.encode(public));
        row["privateKey"] = json!(STANDARD.encode(private));
        row["publicJwk"] = json!({
            "kty": "AKP", "alg": family.alg, "use": "sig",
            "pub": sts_crypto::b64::encode(public), "kid": kid,
        });
        return Ok(row);
    }
    let pem = if family.kind == "rsa" {
        let id = format!("rsa-{rsa_bits}");
        let alg = sts_pki::authority::catalog::key_alg(&id)
            .ok_or_else(|| VcError::new(format!("no key kind {id}")))?;
        alg.generate().map_err(|e| VcError::new(e.to_string()))?.0
    } else {
        let curve = family.slot.strip_prefix("EdDSA:");
        let made = match curve {
            Some(curve) => {
                sts_crypto::jws::generate_eddsa_key(family_slot(curve))?
            }
            None => sts_crypto::jws::generate_key(&family.alg)?,
        };
        let Material::Private(key) = &made.material else {
            return Err(VcError::new("no private key was made"));
        };
        let pem = key.private_key_to_pem_pkcs8();
        let pem = pem.map_err(|e| VcError::new(e.to_string()))?;
        String::from_utf8(pem).map_err(|e| VcError::new(e.to_string()))?
    };
    let mut jwk = JwsKey::from_pem(&pem)?
        .public_jwk()?
        .ok_or_else(|| VcError::new("the key has no public half"))?;
    let parts = ["kty", "n", "e", "crv", "x", "y"]
        .map(|name| text(&jwk, name).to_string());
    let kid = kid_of(&family.slot, &json!(parts).to_string());
    jwk["use"] = json!("sig");
    jwk["alg"] = json!(family.alg);
    jwk["kid"] = json!(kid);
    row["privateKeyPem"] = json!(pem);
    row["publicJwk"] = jwk;
    Ok(row)
}

#[async_trait]
impl BbsKeys for Keys {
    async fn generations(&self) -> VcResult<Vec<BbsGeneration>> {
        let set = self.bbs_set().await?;
        let held = set
            .bbs_key()
            .ok_or_else(|| VcError::new("this realm holds no BBS key"))?;
        let mut out = vec![BbsGeneration {
            kid: kid_of_bbs(&held.public),
            public: held.public.clone(),
            role: "current".to_string(),
        }];
        let more = set.standby_bbs_keys(sts_core::time::now_ms_f64());
        out.extend(more.into_iter().map(|(kid, role, public)| BbsGeneration {
            kid,
            public,
            role,
        }));
        Ok(out)
    }
}

impl Keys {
    /// The realm's keys for one family; [`Keys::opened`] gives them the
    /// certificate authority.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn over(d: &crate::family::FamilyDeps) -> Arc<Keys> {
        Arc::new(Keys {
            settings: d.settings.clone(),
            mode: d.mode.clone(),
            registry: d.registry.clone(),
            persistence: d.persistence.clone(),
            certifier: d.certifier.clone(),
            threads: d.threads.clone(),
            authority: OnceLock::new(),
            certifying: Arc::default(),
        })
    }

    /// The certificate authority, once it is open.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn opened(&self, services: &crate::family::Opened) {
        if self.authority.set(services.pki.clone()).is_err() {
            tracing::error!("a family's authority was opened twice.");
        }
    }

    fn say(&self, key: &str) -> String {
        self.settings.value_of(key).as_str().to_string()
    }

    fn eddsa_curve(&self) -> String {
        match self.say("oauth2.eddsaCurve") {
            curve if curve.is_empty() => "Ed25519".to_string(),
            curve => curve,
        }
    }

    /// The ambient realm's key set, with its post-quantum keys where one of
    /// them is wanted, and certified: the first signature of a new realm
    /// names its certificate as every later one does.
    async fn set(&self, post_quantum: bool) -> VcResult<KeySet> {
        let here = realm::current_id();
        let set = self.certifier.set(&here, post_quantum).await;
        set.map_err(VcError::new)
    }

    fn signing(
        &self,
        alg: &str,
        key: JwsKey,
        kid: &str,
        slot: String,
    ) -> VcResult<Signing> {
        let policy = JwksPolicy::from_settings(&self.settings, &self.mode);
        let mut published = kid.to_string();
        if policy.thumbprint_uri_kids {
            let print = key
                .public_jwk()?
                .as_ref()
                .and_then(sts_oauth::dpop::thumbprint);
            if let Some(print) = print {
                published = format!(
                    "urn:ietf:params:oauth:jwk-thumbprint:sha-256:{print}"
                );
            }
        }
        Ok(Signing {
            alg: alg.to_string(),
            kid: published,
            key: Arc::new(key),
            slot,
            internal_kid: kid.to_string(),
            threads: self.threads.clone(),
        })
    }

    /// `signingKeyFor(alg)`: the realm's own key.
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn realm_key(&self, alg: &str) -> VcResult<Signing> {
        let quantum = sts_store::key_sets::is_pq_alg(alg);
        let set = self.set(quantum).await?;
        self.signer_of(&set, alg)
    }

    /// The same for work on a thread of its own. A realm nobody has asked
    /// for a key yet has none: they are made now, as `stsKeysFor()` makes
    /// them, where this thread may wait for it.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn held_key(&self, alg: &str) -> VcResult<Signing> {
        let sets = self.persistence.key_sets();
        let set = sets.and_then(|sets| sets.open(&realm::current_id()));
        if let Some(held) = set.and_then(|set| self.signer_of(&set, alg).ok()) {
            return Ok(held);
        }
        let runtime = tokio::runtime::Handle::try_current().map_err(|e| {
            VcError::new(format!("no key set is held for this realm: {e}"))
        })?;
        tokio::task::block_in_place(|| runtime.block_on(self.realm_key(alg)))
    }

    /// `realmKeyFor('Ed25519')`: the key embedded proofs of this realm are
    /// made with, whatever curve its EdDSA tokens are signed on.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn ed25519(&self) -> VcResult<Signing> {
        let set = self.set(false).await?;
        let (key, kid) =
            set.signer_for("EdDSA", "Ed25519").map_err(VcError::new)?;
        self.signing("EdDSA", key, &kid, "EdDSA:Ed25519".to_string())
    }

    /// `vcApiKeyFor(curve)`: the VC API's own key of a curve, under its
    /// did:key. It signs what a caller wrote, so no token is signed with it
    /// and no JWKS lists it.
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn vc_api_key(&self, curve: &str) -> VcResult<DidNamed> {
        let set = self.vc_api_set().await?;
        let (alg, key, _) = set.vc_api_key(curve).ok_or_else(|| {
            VcError::new(format!("the VC-API has no {curve} key."))
        })?;
        let jwk = public_of(&key)?;
        let did = did_key_of(&jwk)?;
        let multikey = did.strip_prefix("did:key:").unwrap_or(&did);
        let method = format!("{did}#{multikey}");
        Ok(self.did_named(&alg, key, jwk, did, method))
    }

    /// `vcApiCompositeKeyFor(alg)` (#2635, #2685): the VC API's key of a
    /// post-quantum algorithm, under its did:jwk. It is derived from the
    /// P-384 key each time, so every node has the same one and nothing more
    /// is kept.
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn vc_api_derived(&self, alg: &str) -> VcResult<DidNamed> {
        let set = self.vc_api_set().await?;
        let (_, base, _) = set
            .vc_api_key("P-384")
            .ok_or_else(|| VcError::new("the VC-API has no P-384 key."))?;
        let info = format!("iya-sts vc-api composite key v1 {alg}");
        let named = alg.to_string();
        let work = move || sts_crypto::jws::derived_key(&base, &info, &named);
        let key = self
            .threads
            .crypto
            .run(work)
            .await
            .map_err(sts_crypto::CryptoError::from)??;
        let jwk = public_of(&key)?;
        let did = did_jwk_of(&jwk)?;
        let method = format!("{did}#0");
        Ok(self.did_named(alg, key, jwk, did, method))
    }

    fn did_named(
        &self,
        alg: &str,
        key: JwsKey,
        public_jwk: Json,
        did: String,
        method: String,
    ) -> DidNamed {
        let key = Signing {
            alg: alg.to_string(),
            kid: method.clone(),
            key: Arc::new(key),
            slot: String::new(),
            internal_kid: method.clone(),
            threads: self.threads.clone(),
        };
        DidNamed {
            key,
            public_jwk,
            did,
            method,
        }
    }

    async fn vc_api_set(&self) -> VcResult<KeySet> {
        let sets = self
            .persistence
            .key_sets()
            .ok_or_else(|| VcError::new("no key set is held for this realm"))?;
        let set = sets.with_vc_api_keys(&realm::current_id()).await;
        set.map_err(VcError::new)
    }

    /// `bbsKeyPair()`: the realm's BBS key, made on first use.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn bbs_pair(&self) -> VcResult<BbsKeyPair> {
        let set = self.bbs_set().await?;
        set.bbs_key()
            .ok_or_else(|| VcError::new("this realm holds no BBS key"))
    }

    async fn bbs_set(&self) -> VcResult<KeySet> {
        let sets = self
            .persistence
            .key_sets()
            .ok_or_else(|| VcError::new("no key set is held for this realm"))?;
        let set = sets.with_bbs_key(&realm::current_id()).await;
        set.map_err(VcError::new)
    }

    fn signer_of(&self, set: &KeySet, alg: &str) -> VcResult<Signing> {
        let (key, kid) = set
            .signer_for(alg, &self.eddsa_curve())
            .map_err(VcError::new)?;
        // The slot its certificate is kept in: a curve key's names its curve.
        let slot = match alg {
            "ES256" => "ES256:P-256".to_string(),
            "ES384" => "ES384:P-384".to_string(),
            "ES512" => "ES512:P-521".to_string(),
            "ES256K" => "ES256K:secp256k1".to_string(),
            "EdDSA" => format!("EdDSA:{}", self.eddsa_curve()),
            _ if alg.starts_with("RS") || alg.starts_with("PS") => {
                "RS256".to_string()
            }
            _ => alg.to_string(),
        };
        self.signing(alg, key, &kid, slot)
    }

    fn family_of(&self, alg: &str) -> VcResult<KeyFamily> {
        let family = |slot: String, kind, alg: &str| KeyFamily {
            slot,
            kind,
            alg: alg.to_string(),
        };
        let known = JwsAlg::by_name(alg).filter(|one| one.is_asymmetric());
        let Some(known) = known else {
            return Err(VcError::coded(
                format!(
                    "a credential cannot be signed with \"{alg}\": it is not \
                     an asymmetric JWS algorithm this service holds a key \
                     family for."
                ),
                codes::STS_PKI_0282,
            ));
        };
        Ok(if known.is_post_quantum() {
            family(alg.to_string(), "pq", alg)
        } else if alg.starts_with("RS") || alg.starts_with("PS") {
            family("RSA".to_string(), "rsa", "RS256")
        } else if alg == "EdDSA" {
            family(format!("EdDSA:{}", self.eddsa_curve()), "curve", alg)
        } else {
            family(alg.to_string(), "curve", alg)
        })
    }

    /// `trustOf()`: what its certificate's revocation says of a signer.
    fn trust_of(&self, row: &Json) -> Trust {
        let realm = realm::current_id();
        let Some(authority) = self.authority.get() else {
            return Trust::Good;
        };
        let slot = format!("{PKI_SLOT}{}", text(row, "slot"));
        let Some(held) = self.certificate(&slot) else {
            return Trust::Good;
        };
        let serial = text(&held, "serialHex");
        let Some(entry) = authority.is_revoked(&realm, "jose", serial) else {
            return Trust::Good;
        };
        let reason = match text(&entry, "reason") {
            "" => "unspecified",
            reason => reason,
        };
        if !RECERTIFIABLE.contains(&reason) {
            return Trust::Distrusted(reason.to_string());
        }
        let kid = text(&row["publicJwk"], "kid");
        if !kid.is_empty() && text(&entry, "rotates") == kid {
            Trust::Rotated
        } else {
            Trust::Recertify
        }
    }

    /// `pki.certificateFor(realm, 'jose', slot)`.
    fn certificate(&self, slot: &str) -> Option<Json> {
        let row = self.authority.get()?.raw_row_for(&realm::current_id())?;
        row["certs"].get(format!("jose:{slot}")).cloned()
    }

    fn row_in(set: &KeySet, slot: &str) -> Option<Json> {
        let rows = set.credential_signers();
        rows.iter().find(|one| one["slot"] == slot).cloned()
    }

    /// Rows for slots no node has filled: `make` runs on the crypto pool,
    /// and what is answered is what the store holds afterwards. Several may
    /// make one at once, here or on another node: the first stored is every
    /// one's, and the others' are dropped unused.
    async fn mint(
        &self,
        slots: &[&str],
        code: ErrorCode,
        make: impl FnOnce() -> VcResult<Vec<Json>> + Send + 'static,
    ) -> VcResult<Vec<Json>> {
        let held = |set: &KeySet| -> Option<Vec<Json>> {
            slots.iter().map(|slot| Self::row_in(set, slot)).collect()
        };
        let set = self.set(false).await?;
        if let Some(rows) = held(&set) {
            return Ok(rows);
        }
        let realm = realm::current_id();
        let made = self.threads.crypto.run(make).await;
        let made = made.map_err(sts_crypto::CryptoError::from)??;
        let sets = self
            .persistence
            .key_sets()
            .ok_or_else(|| VcError::new("no key set is held for this realm"))?;
        let set = sets
            .join_credential_signers(&realm, made)
            .await
            .map_err(VcError::new)?;
        held(&set).ok_or_else(|| {
            VcError::coded("the signing key could not be kept", code)
        })
    }

    async fn member(&self, family: KeyFamily) -> VcResult<Json> {
        let bits = self.mode.default_rsa_bits() as u32;
        let slot = family.slot.clone();
        let rows = self
            .mint(&[&slot], codes::STS_PKI_0285, move || {
                Ok(vec![make_member(&family, bits)?])
            })
            .await?;
        rows.into_iter().next().ok_or_else(|| {
            VcError::coded("no signer was made", codes::STS_PKI_0285)
        })
    }

    /// `credentialSignerFor()`: the key credentials are signed with, whose
    /// certificate names this issuer where one could be had.
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn credential_key(
        &self,
        alg: &str,
        issuer: &str,
    ) -> VcResult<Signing> {
        if self.say("keys.credentialSigner") == "realm-key" {
            return self.realm_key(alg).await;
        }
        let family = self.family_of(alg)?;
        let set = self.set(false).await?;
        let current = set
            .credential_signers()
            .iter()
            .filter(|one| one["group"] != "mdoc")
            .filter(|one| family_slot(text(one, "slot")) == family.slot)
            .max_by_key(|one| generation(text(one, "slot")))
            .cloned();
        let mut row = match current {
            Some(row) => row,
            None => self.member(self.family_of(alg)?).await?,
        };
        let trust = self.trust_of(&row);
        let next = |row: &Json| KeyFamily {
            slot: format!(
                "{}~{}",
                family.slot,
                generation(text(row, "slot")) + 1
            ),
            kind: family.kind,
            alg: family.alg.clone(),
        };
        match trust {
            Trust::Good | Trust::Recertify => {}
            Trust::Rotated => row = self.member(next(&row)).await?,
            Trust::Distrusted(reason) => {
                tracing::warn!(
                    "{}credential_signer: the {} certificate was revoked \
                     ({reason}), which distrusts its key, so credentials are \
                     signed by a new one.",
                    tag(codes::STS_PKI_0287),
                    text(&row, "slot")
                );
                row = self.member(next(&row)).await?;
            }
        }
        let uris = self.issuer_uris();
        self.ensure_certificate(&row, &uris).await;
        if !issuer.is_empty() && !uris.iter().any(|one| one == issuer) {
            tracing::warn!(
                "{}credential_signer: a credential has iss \"{issuer}\", \
                 which its credential-signing certificate does not name, so a \
                 wallet that compares the two refuses it. Pin \
                 global.publicBaseUrl, or add the host to tls.hostnames.",
                tag(codes::STS_PKI_0283)
            );
        }
        let slot = format!("{PKI_SLOT}{}", text(&row, "slot"));
        let kid = text(&row["publicJwk"], "kid").to_string();
        self.signing(alg, key_of_row(&row)?, &kid, slot)
    }

    /// `trustedMembersOf()`: the public keys a credential of this realm may
    /// be signed with, a retired one included and a distrusted one not.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn credential_rows(&self) -> VcResult<Vec<Json>> {
        let set = self.set(false).await?;
        Ok(set
            .credential_signers()
            .iter()
            .filter(|one| one["group"] != "mdoc")
            .filter(|one| !matches!(self.trust_of(one), Trust::Distrusted(_)))
            .map(|one| {
                json!({ "alg": one["alg"], "slot": one["slot"],
                        "publicJwk": one["publicJwk"] })
            })
            .collect())
    }

    /// The realm's whole key set, its post-quantum keys included.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn key_set(&self) -> VcResult<KeySet> {
        self.set(RealmJose(self.settings.clone()).post_quantum_on())
            .await
    }

    /// The keys the realm's JWKS lists.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn published(&self, set: &KeySet) -> VcResult<Vec<Json>> {
        let sets = self
            .persistence
            .key_sets()
            .ok_or_else(|| VcError::new("no key set is held for this realm"))?;
        let now_ms = sts_core::time::now_ms_f64();
        let sources = sts_oauth::jwks::StoredSources {
            realm: sets.pki_row(&realm::current_id()),
            service: sets.pki_row("*service"),
            now_ms,
        };
        sts_oauth::jwks::jwks_keys(&sts_oauth::jwks::JwksInputs {
            blob: &set.blob,
            pq_keys: None,
            sources: &sources,
            policy: &JwksPolicy::from_settings(&self.settings, &self.mode),
            now_ms,
        })
        .map_err(VcError::new)
    }

    /// `issuerUris()`: every identifier this realm's issuer answers to.
    fn issuer_uris(&self) -> Vec<String> {
        let prefix = self.registry.current_prefix();
        let pinned = self.say("global.publicBaseUrl");
        let pinned = pinned.trim().trim_end_matches('/');
        let mut bases = Vec::new();
        if pinned.is_empty() {
            let https = self.settings.value_of("global.https").as_bool();
            let scheme = if https { "https" } else { "http" };
            let port = self.settings.value_of("global.port").as_int();
            let mut names: Vec<String> = Vec::new();
            for key in ["tls.hostnames", "tls.ips"] {
                for one in self.settings.value_of(key).as_list() {
                    let one = one.trim().to_lowercase();
                    if !one.is_empty() && !names.contains(&one) {
                        names.push(one);
                    }
                }
            }
            for name in names {
                let host = if name.contains(':') && !name.starts_with('[') {
                    format!("[{name}]")
                } else {
                    name
                };
                bases.push(format!("{scheme}://{host}:{port}{prefix}"));
                if port == if https { 443 } else { 80 } {
                    bases.push(format!("{scheme}://{host}{prefix}"));
                }
            }
        } else {
            bases.push(format!("{pinned}{prefix}"));
        }
        let mut out: Vec<String> = bases
            .iter()
            .flat_map(|base| [base.clone(), sts_oid4vc::did::realm_did(base)])
            .collect();
        out.sort();
        out.dedup();
        if out.len() > MAX_URIS {
            tracing::warn!(
                "{}credential_signer: this realm answers to {} issuer \
                 identifiers, and its credential-signing certificate names \
                 the first {MAX_URIS}. Pin global.publicBaseUrl, or shorten \
                 tls.hostnames.",
                tag(codes::STS_PKI_0284),
                out.len()
            );
            out.truncate(MAX_URIS);
        }
        out
    }

    /// `ensureCertificate()`. A signer with none still signs, with no x5c.
    async fn ensure_certificate(&self, row: &Json, uris: &[String]) {
        let Some(authority) = self.authority.get().cloned() else {
            return;
        };
        let public_key_pem = match spki_pem(row) {
            Ok(pem) => pem,
            Err(e) => {
                tracing::error!(
                    "{}credential_signer: {} could not be read to certify \
                     it: {}",
                    tag(codes::STS_PKI_0286),
                    text(row, "slot"),
                    e.message
                );
                return;
            }
        };
        let realm = realm::current_id();
        let slot = text(row, "slot").to_string();
        let pki_slot = format!("{PKI_SLOT}{slot}");
        if is_current(&authority, &realm, &pki_slot, &public_key_pem, uris) {
            return;
        }
        let alg = text(row, "alg").to_string();
        let key_alg = match (text(row, "kind"), text(&row["publicJwk"], "crv"))
        {
            ("pq", _) => alg.to_lowercase(),
            (_, "") => format!("rsa-{}", self.mode.default_rsa_bits()),
            (_, curve) => curve.to_lowercase(),
        };
        let names: Vec<Json> = uris
            .iter()
            .map(|uri| json!({ "kind": "uri", "value": uri }))
            .collect();
        let spec = CertifySpec {
            slot: pki_slot,
            label: Some(format!("Credential signing ({alg})")),
            common_name: Some(format!(
                "Credential signing ({})",
                family_slot(&slot)
            )),
            public_key_pem,
            alg,
            key_alg,
            kid: Some(text(&row["publicJwk"], "kid").to_string()),
            profile: Some("digital-signature".to_string()),
            key_usage: Some(vec!["digitalSignature".to_string()]),
            extensions: Some(json!({
                "subjectAltName": { "present": true, "critical": false,
                                    "names": names },
                "extKeyUsage": { "present": true, "critical": false,
                                 "usages": ["documentSigning"] },
            })),
            ..CertifySpec::default()
        };
        let uris = uris.to_vec();
        let (one, entered) = (self.certifying.clone(), realm::current());
        let issuing = self.threads.blocking.run(move || {
            realm::run_sync(entered, || {
                let _one = one.lock().unwrap_or_else(PoisonError::into_inner);
                let key = &spec.public_key_pem;
                if is_current(&authority, &realm, &spec.slot, key, &uris) {
                    return Ok(());
                }
                let row = authority.raw_row_for(&realm);
                if row.is_none_or(|row| row["issuing"]["jose"].is_null()) {
                    authority.ensure_scope(&realm)?;
                }
                authority.certify(&realm, "jose", &spec).map(|_| ())
            })
        });
        let why = match tokio::time::timeout(CERTIFICATE_WAIT, issuing).await {
            Ok(Ok(Ok(()))) => return,
            Ok(Ok(Err(refused))) => refused.errors.join(" "),
            Ok(Err(e)) => e.to_string(),
            Err(_) => "not issued in time".to_string(),
        };
        tracing::warn!(
            "{}pki: the credential signer {slot} could not be certified: \
             {why} It still signs; its credentials carry no x5c until it is.",
            tag(codes::STS_PKI_0286)
        );
    }

    /// `headerFor()`: the certificate members of a JWS header. `origin` is
    /// what an `x5u` is on.
    #[tracing::instrument(level = "debug", skip(self, wanted, key))]
    pub fn certificate_header(
        &self,
        wanted: HeaderUse,
        key: &Signing,
        origin: &str,
    ) -> Map<String, Json> {
        let mut out = Map::new();
        let named = self.say(wanted.setting);
        let named = match named.as_str() {
            one @ ("none" | "x5c" | "x5u" | "both") => one,
            _ => wanted.otherwise,
        };
        if named == "none" {
            return out;
        }
        let Some((authority, held)) =
            self.authority.get().zip(self.certificate(&key.slot))
        else {
            return out;
        };
        if held.get("kid").is_some_and(|kid| *kid != *key.internal_kid) {
            tracing::warn!(
                "{}The \"{}\" certificate does not hold the key that is \
                 signing under that slot, so it is not named.",
                tag(codes::STS_PKI_0163),
                key.slot
            );
            return out;
        }
        if named != "x5u" {
            let own = text(&held, "certificatePem");
            let chain: Vec<String> = held["chainPem"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|one| one.as_str().map(str::to_string))
                .collect();
            let full = authority.chain_through_root(
                own,
                &chain,
                &[],
                wanted.without_root,
            );
            let list: Vec<String> =
                full.iter().map(|pem| pem_body(pem)).collect();
            out.insert("x5c".to_string(), json!(list));
        }
        if named != "x5c" && !origin.is_empty() {
            let url = format!(
                "{origin}/pki/chain/{}/{}.pem",
                sts_store::keystore::dek_realm(&realm::current_id()),
                text(&held, "thumbprint")
            );
            out.insert("x5u".to_string(), json!(url));
        }
        out
    }

    /// `certifyVerifierKey()`: the certificate over the key a request with
    /// an `x509` Client Identifier is signed with, issued where there is
    /// none or it is about to end. It waits for no thread but may write.
    #[tracing::instrument(level = "debug", skip(self, key))]
    pub fn certify_verifier(
        &self,
        dns_name: &str,
        key: &Signing,
    ) -> VcResult<Json> {
        let refused = |why: String| {
            VcError::coded(
                format!(
                    "The Verifier's certificate could not be issued: {why}"
                ),
                codes::STS_VC_0112,
            )
        };
        if let Some(problem) = verifier_name_problem(dns_name) {
            return Err(refused(problem));
        }
        let Some(authority) = self.authority.get() else {
            return Err(refused("no certificate authority is held".into()));
        };
        let realm = realm::current_id();
        let slot = if dns_name.is_empty() {
            VERIFIER_SLOT.to_string()
        } else {
            format!("{VERIFIER_SLOT}:{dns_name}")
        };
        let public_key_pem = key.public_pem()?;
        let current = || {
            self.certificate(&slot).filter(|held| {
                let ends = ms_of(text(held, "notAfter")).unwrap_or(0);
                let left = ends - sts_core::time::now_ms_f64() as i64;
                Some(text(held, "subjectKeyFingerprint"))
                    == thumbprint_of(&public_key_pem).as_deref()
                    && left > VERIFIER_RENEW_BEFORE_MS
            })
        };
        if let Some(held) = current() {
            return Ok(held);
        }
        let _one = self
            .certifying
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(held) = current() {
            return Ok(held);
        }
        let was = self.certificate(&slot);
        if was.is_none() {
            let named = format!("{VERIFIER_SLOT}:");
            let all = authority.certificates_for(&realm, "jose");
            let held = all
                .iter()
                .map(|one| text(one, "slot"))
                .filter(|one| *one == VERIFIER_SLOT || one.starts_with(&named))
                .count();
            if held >= MAX_VERIFIER_CERTIFICATES {
                tracing::warn!(
                    "{}this realm holds {held} OpenID4VP Verifier \
                     certificates, so none was issued for \"{dns_name}\". \
                     Set oid4vp.x509DnsName, or pin global.publicBaseUrl.",
                    tag(codes::STS_PKI_0205)
                );
                return Err(refused(format!(
                    "This realm already holds {held} OpenID4VP Verifier \
                     certificates, the most it keeps."
                )));
            }
        }
        let quantum = sts_store::key_sets::is_pq_alg(&key.alg);
        let names = json!([{ "kind": "dns", "value": dns_name }]);
        let spec = CertifySpec {
            slot: slot.clone(),
            label: Some(if dns_name.is_empty() {
                "OpenID4VP Verifier".to_string()
            } else {
                format!("OpenID4VP Verifier ({dns_name})")
            }),
            common_name: Some(if dns_name.is_empty() {
                "OpenID4VP Verifier".to_string()
            } else {
                dns_name.to_string()
            }),
            public_key_pem,
            alg: key.alg.clone(),
            key_alg: if quantum {
                key.alg.to_lowercase()
            } else {
                String::new()
            },
            profile: Some("digital-signature".to_string()),
            key_usage: Some(vec!["digitalSignature".to_string()]),
            extensions: (!dns_name.is_empty()).then(|| {
                json!({ "subjectAltName": { "present": true,
                    "critical": false, "names": names } })
            }),
            ..CertifySpec::default()
        };
        let made = authority
            .ensure_scope(&realm)
            .and_then(|_| authority.certify(&realm, "jose", &spec))
            .map_err(|e| refused(e.errors.join(" ")))?;
        let serial = |row: &Json| {
            let serial = text(row, "serialHex").to_lowercase();
            serial.trim_start_matches('0').to_string()
        };
        let now = self.certificate(&slot).unwrap_or(made);
        if let Some(was) = was.filter(|was| serial(was) != serial(&now)) {
            authority.supersede(
                &realm,
                "jose",
                &was,
                &format!(
                    "replaced by a new OpenID4VP Verifier certificate for \
                     \"{}\"",
                    if dns_name.is_empty() {
                        "(no DNS name)"
                    } else {
                        dns_name
                    }
                ),
            );
        }
        Ok(now)
    }

    /// A certificate's chain without the service Root, as an `x5c` has it,
    /// and the Root as PEM.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn x5c_of(&self, held: &Json) -> (Vec<String>, String) {
        let Some(authority) = self.authority.get() else {
            return (Vec::new(), String::new());
        };
        let chain: Vec<String> = held["chainPem"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|one| one.as_str().map(str::to_string))
            .collect();
        let own = text(held, "certificatePem");
        let full = authority.chain_through_root(own, &chain, &[], true);
        let root = authority.service_root().unwrap_or_default();
        (
            full.iter().map(|pem| pem_body(pem)).collect(),
            text(&root, "certificatePem").to_string(),
        )
    }

    /// `mdocAuthority.ensure()`: the document signer for an algorithm and
    /// the Issuing Authority CA above it, made the first time.
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn mdoc(&self, issuer: &str, alg: &str) -> VcResult<MdocPair> {
        let country = self.say("oid4vci.mdocIssuingCountry");
        let country = match country.trim().to_uppercase() {
            one if one.is_empty() => "US".to_string(),
            one => one,
        };
        if country.len() != 2
            || !country.bytes().all(|b| b.is_ascii_uppercase())
        {
            return Err(mdoc_fail(
                "oid4vci.mdocIssuingCountry must be an ISO 3166-1 alpha-2 \
                 country code.",
            ));
        }
        let name = match self.say("oid4vci.mdocIssuingAuthority") {
            one if one.is_empty() => "Iya STS".to_string(),
            one => one,
        };
        let about = Authorship {
            country,
            name,
            issuer: issuer.trim_end_matches('/').to_string(),
        };
        let quantum = sts_oid4vc::mdoc_issue::post_quantum_algs()
            .iter()
            .any(|(one, _)| *one == alg);
        let code = codes::STS_PKI_0288;
        let rows = if quantum {
            let first = about.clone();
            let made = move || Ok(vec![first.quantum_iaca()?]);
            let iaca = self.mint(&[PQ_IACA_SLOT], code, made).await?.remove(0);
            let slot = format!("{DS_SLOT}-{}", alg.to_lowercase());
            let (above, named) = (iaca.clone(), alg.to_string());
            let made = move || Ok(vec![about.quantum_signer(&above, &named)?]);
            let mut signer = self.mint(&[&slot], code, made).await?;
            vec![iaca, signer.remove(0)]
        } else if ["", "ES256", "ESP256"].contains(&alg) {
            let slots = [IACA_SLOT, DS_SLOT];
            self.mint(&slots, code, move || about.classical()).await?
        } else {
            return Err(mdoc_fail(&format!(
                "no mdoc document signer is made for {alg}: it is ES256, \
                 ESP256, ML-DSA or one of the five COSE composites."
            )));
        };
        let [_, signer] = &rows[..] else {
            return Err(mdoc_fail("the mdoc authority is not whole."));
        };
        let der = STANDARD.decode(pem_body(text(signer, "certPem")));
        Ok(MdocPair {
            signer_der: der.map_err(|e| mdoc_fail(&e.to_string()))?,
            alg: text(signer, "alg").to_string(),
            signer: self.signing(
                text(signer, "alg"),
                key_of_row(signer)?,
                text(&signer["publicJwk"], "kid"),
                text(signer, "slot").to_string(),
            )?,
        })
    }

    /// `currentPqPem()` and the P-256 IACA: the authorities held, which are
    /// what this realm's own mdocs verify under.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn mdoc_anchors(&self) -> VcResult<Vec<String>> {
        let set = self.set(false).await?;
        Ok([IACA_SLOT, PQ_IACA_SLOT]
            .iter()
            .filter_map(|slot| Self::row_in(&set, slot))
            .map(|row| text(&row, "certPem").to_string())
            .filter(|pem| !pem.is_empty())
            .collect())
    }
}

/// Why a certificate of the Verifier's cannot carry a name, if it cannot.
fn verifier_name_problem(name: &str) -> Option<String> {
    let label = |one: &str| {
        let edge = |b: Option<&u8>| b.is_some_and(u8::is_ascii_alphanumeric);
        let bytes = one.as_bytes();
        bytes.len() <= 63
            && edge(bytes.first())
            && edge(bytes.last())
            && bytes
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
    };
    if name.contains('*') {
        return Some(format!(
            "\"{name}\" is a wildcard; the Verifier's certificate names one \
             host."
        ));
    }
    let good =
        name.is_empty() || (name.len() <= 253 && name.split('.').all(label));
    (!good).then(|| {
        format!(
            "\"{name}\" is not a DNS name a certificate can carry: labels of \
             letters, digits and hyphens separated by dots, with an optional \
             leading \"*.\"."
        )
    })
}

/// `credentialSignerCertificateCurrent()`.
fn is_current(
    authority: &Authority,
    realm: &str,
    slot: &str,
    public_key_pem: &str,
    uris: &[String],
) -> bool {
    let row = authority.raw_row_for(realm).unwrap_or_default();
    let held = &row["certs"][format!("jose:{slot}")];
    let extensions = &held["issuedAs"]["extensions"];
    let mut named: Vec<&str> = extensions["subjectAltName"]["names"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|one| one["kind"] == "uri")
        .filter_map(|one| one["value"].as_str())
        .collect();
    named.sort_unstable();
    let now = sts_core::time::now_ms_f64() as i64;
    let from = ms_of(text(held, "notBefore"));
    let to = ms_of(text(held, "notAfter"));
    let fresh = from.zip(to).is_some_and(|(from, to)| {
        from <= now && (to - now) as f64 > (to - from) as f64 / 3.0
    });
    let issuing = &row["issuing"]["jose"]["certificatePem"];
    !text(held, "certificatePem").is_empty()
        && Some(text(held, "subjectKeyFingerprint"))
            == thumbprint_of(public_key_pem).as_deref()
        && authority
            .is_revoked(realm, "jose", text(held, "serialHex"))
            .is_none()
        && !issuing.is_null()
        && held["chainPem"][0] == *issuing
        && authority.scope_chains_to_root(realm)
        && extensions["extKeyUsage"]["usages"] == json!(["documentSigning"])
        && named == uris
        && fresh
}

fn mdoc_fail(why: &str) -> VcError {
    VcError::coded(why, codes::STS_PKI_0288)
}

/// Whom an mdoc authority's certificates name.
#[derive(Clone)]
struct Authorship {
    country: String,
    name: String,
    issuer: String,
}

/// A certificate's key pair, as PEM.
struct Pair {
    private_pem: String,
    public_pem: String,
}

fn pair(id: &str) -> VcResult<Pair> {
    let alg = sts_pki::authority::catalog::key_alg(id)
        .ok_or_else(|| mdoc_fail(&format!("no key kind {id}")))?;
    let made = alg.generate().map_err(|e| mdoc_fail(&e.to_string()))?;
    Ok(Pair {
        private_pem: made.0,
        public_pem: made.1,
    })
}

impl Authorship {
    fn issue(
        &self,
        what: &str,
        key: &Pair,
        above: Option<(&str, &str, &str)>,
        signature: &str,
    ) -> VcResult<String> {
        let now = sts_core::time::now_ms_f64() as i64;
        let serial: String = sts_crypto::random::random_bytes(8)?
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let years = if above.is_some() { 2 } else { 10 };
        let mut spec = json!({
            "subject": [{ "name": "C", "value": self.country },
                        { "name": "CN",
                          "value": format!("{} {what}", self.name) }],
            "subjectPublicKey": key.public_pem,
            "signatureAlg": signature,
            "serial": serial,
            "notBefore": sts_oid4vc::js::iso(now - HOUR_MS),
            "notAfter": sts_oid4vc::js::iso(now + years * YEAR_MS),
        });
        match above {
            None => {
                spec["issuerPrivateKey"] = json!(key.private_pem);
                spec["extensions"] = json!({
                    "basicConstraints": { "present": true, "critical": true,
                                          "ca": true, "pathLen": 0 },
                    "keyUsage": { "present": true, "critical": true,
                                  "usages": ["keyCertSign", "cRLSign"] },
                    "subjectKeyIdentifier": { "present": true },
                    "issuerAltName": { "present": true, "names": [
                        { "kind": "uri", "value": self.issuer }] },
                    "cRLDistributionPoints": { "present": true, "urls": [
                        format!("{}/oid4vci/mdoc-crl", self.issuer)] },
                });
            }
            Some((certificate, private, key_alg)) => {
                spec["issuer"] = json!({ "certificatePem": certificate,
                    "privateKeyPem": private, "keyAlg": key_alg });
                spec["extensions"] = json!({
                    "keyUsage": { "present": true, "critical": true,
                                  "usages": ["digitalSignature"] },
                    "extKeyUsage": { "present": true, "critical": true,
                                     "usages": [DS_EKU] },
                    "subjectKeyIdentifier": { "present": true },
                    "authorityKeyIdentifier": { "present": true },
                });
            }
        }
        sts_pki::x509::issue::issue_certificate(&spec)
            .map(|issued| issued.pem)
            .map_err(|e| {
                mdoc_fail(&format!(
                    "the mdoc IACA or document signer could not be minted: {e}"
                ))
            })
    }

    fn classical(&self) -> VcResult<Vec<Json>> {
        let row = |slot: &str, paired: &str, key: &Pair, pem: &str| {
            let public = JwsKey::from_pem(&key.private_pem)?.public_jwk()?;
            let mut jwk = public.unwrap_or_default();
            jwk["kid"] = json!(format!("sts-{slot}"));
            jwk["alg"] = json!("ES256");
            jwk["use"] = json!("sig");
            VcResult::Ok(json!({
                "group": "mdoc", "slot": slot, "alg": "ES256", "kind": "ec",
                "pairedSlot": paired, "publicJwk": jwk,
                "privateKeyPem": key.private_pem, "certPem": pem,
            }))
        };
        let ca = pair("ec-p256")?;
        let ca_pem = self.issue("IACA", &ca, None, "sha256-ecdsa")?;
        let ds = pair("ec-p256")?;
        let above = Some((&*ca_pem, &*ca.private_pem, "ec-p256"));
        let ds_pem =
            self.issue("document signer", &ds, above, "sha256-ecdsa")?;
        Ok(vec![
            row(IACA_SLOT, DS_SLOT, &ca, &ca_pem)?,
            row(DS_SLOT, IACA_SLOT, &ds, &ds_pem)?,
        ])
    }

    fn quantum_row(
        slot: &str,
        paired: Json,
        alg: &str,
        key: &Pair,
        pem: &str,
    ) -> VcResult<Json> {
        let der = |pem: &str| {
            let body = STANDARD.decode(pem_body(pem));
            body.map_err(|e| mdoc_fail(&e.to_string()))
        };
        let unread = || mdoc_fail("the key pair could not be read back.");
        let private =
            sts_crypto::pq_x509::decode_pkcs8(&der(&key.private_pem)?)?
                .and_then(|read| read.private)
                .ok_or_else(unread)?;
        let (_, public) =
            sts_crypto::pq_x509::decode_spki(&der(&key.public_pem)?)
                .ok_or_else(unread)?;
        Ok(json!({
            "group": "mdoc", "slot": slot, "alg": alg, "kind": "pq",
            "pairedSlot": paired,
            "publicJwk": { "kty": "AKP", "alg": alg,
                           "pub": sts_crypto::b64::encode(&public),
                           "kid": format!("sts-{slot}"), "use": "sig" },
            "privateKey": STANDARD.encode(&private),
            "certPem": pem,
        }))
    }

    fn quantum_iaca(&self) -> VcResult<Json> {
        let key = pair(PQ_IACA_PKI)?;
        let pem = self.issue("IACA (ML-DSA-87)", &key, None, PQ_IACA_PKI)?;
        Self::quantum_row(PQ_IACA_SLOT, Json::Null, PQ_IACA_ALG, &key, &pem)
    }

    fn quantum_signer(&self, above: &Json, alg: &str) -> VcResult<Json> {
        let raw = STANDARD
            .decode(text(above, "privateKey"))
            .map_err(|e| mdoc_fail(&e.to_string()))?;
        let ca = sts_crypto::pq_x509::private_pem(PQ_IACA_PKI, &raw, None)?;
        // A composite's X.509 name is not the one JOSE has for it.
        let kind = Registry::get()
            .by_id(alg)
            .and_then(|row| row.spelled(Surface::X509))
            .ok_or_else(|| mdoc_fail(&format!("no key kind {alg}")))?;
        let key = pair(&kind)?;
        let what = format!("document signer ({alg})");
        let above = Some((text(above, "certPem"), &*ca, PQ_IACA_PKI));
        let pem = self.issue(&what, &key, above, PQ_IACA_PKI)?;
        let slot = format!("{DS_SLOT}-{}", alg.to_lowercase());
        Self::quantum_row(&slot, json!(PQ_IACA_SLOT), alg, &key, &pem)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn a_signers_kid_says_its_slot_and_generation() {
        let kid = kid_of("EdDSA:Ed25519~2", "[]");
        assert!(kid.starts_with("sts-vc-eddsa-ed25519-2-"), "{kid}");
        assert_eq!(family_slot("RSA~3"), "RSA");
        assert_eq!((generation("RSA~3"), generation("RSA")), (3, 0));
    }

    #[test]
    fn a_document_signer_is_made_in_every_algorithm_an_mdoc_takes() {
        let about = Authorship {
            country: "US".to_string(),
            name: "Example".to_string(),
            issuer: "https://issuer.example".to_string(),
        };
        let iaca = about.quantum_iaca().unwrap();
        for (alg, _) in sts_oid4vc::mdoc_issue::post_quantum_algs() {
            let row = about.quantum_signer(&iaca, alg).unwrap();
            let key = key_of_row(&row).unwrap();
            let signed = sts_crypto::jws::sign_input(alg, &key, b"input");
            assert!(signed.is_ok(), "{alg}: {:?}", signed.err());
        }
    }

    #[test]
    fn every_kind_of_signer_signs_what_its_row_verifies() {
        for (slot, kind, alg) in [
            ("ES256", "curve", "ES256"),
            ("EdDSA:Ed448~1", "curve", "EdDSA"),
            ("ML-DSA-44", "pq", "ML-DSA-44"),
        ] {
            let family = KeyFamily {
                slot: slot.to_string(),
                kind,
                alg: alg.to_string(),
            };
            let row = make_member(&family, 2048).unwrap();
            let key = key_of_row(&row).unwrap();
            let public = JwsKey::from_jwk(&row["publicJwk"]).unwrap();
            let signed = sts_crypto::jws::sign_input(alg, &key, b"x").unwrap();
            let policy = sts_crypto::keys::KeyPolicy::STRICT;
            assert!(sts_crypto::jws::verify_input(
                alg, &public, b"x", &signed, policy
            )
            .unwrap());
            assert!(spki_pem(&row).unwrap().contains("PUBLIC KEY"));
        }
    }

    #[test]
    fn an_mdoc_signer_is_issued_under_its_authority() {
        let about = Authorship {
            country: "US".to_string(),
            name: "Test".to_string(),
            issuer: "https://issuer.test".to_string(),
        };
        let rows = about.classical().unwrap();
        assert_eq!(rows[1]["publicJwk"]["kid"], "sts-mdoc-ds");
        let iaca = about.quantum_iaca().unwrap();
        let signer = about.quantum_signer(&iaca, "ML-DSA-44").unwrap();
        assert_eq!(signer["slot"], "mdoc-ds-ml-dsa-44");
        assert!(key_of_row(&signer).is_ok());
    }
}
