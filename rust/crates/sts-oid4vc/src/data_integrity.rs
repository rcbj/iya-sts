// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `vc_data_integrity.ts`: embedded proofs (W3C Data Integrity) in the
//! suites that canonicalize with JCS — ecdsa-jcs-2019, eddsa-jcs-2022,
//! mldsa44-jcs-2024 and slhdsa128-jcs-2024 — and those over RDF
//! canonicalization, ecdsa-rdfc-2019, eddsa-rdfc-2022 and ecdsa-sd-2023.
//!
//! **THE SECOND KIND ONLY WHERE A CALLER NAMES THEM.** A verifier that
//! names no suite accepts the first ([`supported`]). bbs-2023 is not a
//! suite of this module, as it is not of Node's: its proofs go through
//! `sts_crypto::data_integrity::bbs2023`.

use serde_json::{Map, Value as Json};
use sts_core::log::tag;
use sts_crypto::algorithms::{SignaturePolicy, Surface};
use sts_crypto::data_integrity::ecdsa_sd;
use sts_crypto::jsonld::JsonLd;
use sts_crypto::jws_alg::Hash;
use sts_crypto::keys::{JwsKey, Material};
use sts_crypto::raw_sig::{
    public_key_from_spki, verify_raw_signature, verify_raw_signature_named,
    EcdsaEncoding, RawFamily, RawHash, RawScheme,
};
use sts_oauth::js::{iso_instant, node_base64url, truthy};

use crate::checks::Checks;
use crate::js::{self, Zone};
use crate::multikey::{
    did_jwk_of, multibase_decode, multibase_encode, public_jwk_of,
    resolve_verification_method, Multibase, ResolvedMethod,
};
use crate::ports::HeldKey;
use crate::{VcError, VcResult};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyKind {
    Ec,
    Ed25519,
    PostQuantum,
}

/// What a suite hashes: the document's text, or its statements.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Canon {
    Jcs,
    Rdfc,
}

/// A cryptosuite.
#[derive(Debug, PartialEq, Eq)]
pub struct Suite {
    pub id: &'static str,
    kind: KeyKind,
    multibase: Multibase,
    canon: Canon,
    /// Whether a holder derives from its proof one that shows less.
    selective: bool,
    /// The one algorithm a post-quantum suite has.
    pq_alg: &'static str,
    pub spec: &'static str,
}

/// The suites this service signs and verifies, in the order it offers them.
pub static SUITES: [Suite; 7] = [
    Suite {
        id: "ecdsa-jcs-2019",
        kind: KeyKind::Ec,
        multibase: Multibase::Base58Btc,
        canon: Canon::Jcs,
        selective: false,
        pq_alg: "",
        spec: "W3C Data Integrity ECDSA Cryptosuites v1.0, section 3.3",
    },
    Suite {
        id: "eddsa-jcs-2022",
        kind: KeyKind::Ed25519,
        multibase: Multibase::Base58Btc,
        canon: Canon::Jcs,
        selective: false,
        pq_alg: "",
        spec: "W3C Data Integrity EdDSA Cryptosuites v1.0, section 3.3",
    },
    Suite {
        id: "mldsa44-jcs-2024",
        kind: KeyKind::PostQuantum,
        multibase: Multibase::Base64Url,
        canon: Canon::Jcs,
        selective: false,
        pq_alg: "ML-DSA-44",
        spec: "W3C Quantum-Resistant Cryptosuites v1.0 (FPWD), section 3.3",
    },
    Suite {
        id: "slhdsa128-jcs-2024",
        kind: KeyKind::PostQuantum,
        multibase: Multibase::Base64Url,
        canon: Canon::Jcs,
        selective: false,
        pq_alg: "SLH-DSA-SHA2-128s",
        spec: "W3C Quantum-Resistant Cryptosuites v1.0 (FPWD), section 3.4",
    },
    Suite {
        id: "ecdsa-rdfc-2019",
        kind: KeyKind::Ec,
        multibase: Multibase::Base58Btc,
        canon: Canon::Rdfc,
        selective: false,
        pq_alg: "",
        spec: "W3C Data Integrity ECDSA Cryptosuites v1.0, section 3.2",
    },
    Suite {
        id: "eddsa-rdfc-2022",
        kind: KeyKind::Ed25519,
        multibase: Multibase::Base58Btc,
        canon: Canon::Rdfc,
        selective: false,
        pq_alg: "",
        spec: "W3C Data Integrity EdDSA Cryptosuites v1.0, section 3.2",
    },
    Suite {
        id: ecdsa_sd::CRYPTOSUITE,
        kind: KeyKind::Ec,
        multibase: Multibase::Base64Url,
        canon: Canon::Rdfc,
        selective: true,
        pq_alg: "",
        spec: "W3C Data Integrity ECDSA Cryptosuites v1.0, section 3.6",
    },
];

/// `SUPPORTED_CRYPTOSUITES`: the suites a verifier accepts that names none.
#[tracing::instrument(level = "trace")]
pub fn supported() -> Vec<&'static str> {
    SUITES
        .iter()
        .filter(|one| one.canon == Canon::Jcs)
        .map(|one| one.id)
        .collect()
}

#[tracing::instrument(level = "trace")]
pub fn suite(id: &str) -> Option<&'static Suite> {
    SUITES.iter().find(|one| one.id == id)
}

/// `cryptosuiteForJwk()`: the suite a key signs with.
#[tracing::instrument(level = "debug", skip_all)]
pub fn suite_for(jwk: &Json) -> Option<&'static Suite> {
    let member = |name: &str| jwk[name].as_str().unwrap_or("");
    let id = match (member("kty"), member("crv"), member("alg")) {
        ("EC", "P-256" | "P-384", _) => "ecdsa-jcs-2019",
        ("OKP", "Ed25519", _) => "eddsa-jcs-2022",
        ("AKP", _, "ML-DSA-44") => "mldsa44-jcs-2024",
        ("AKP", _, "SLH-DSA-SHA2-128s") => "slhdsa128-jcs-2024",
        _ => return None,
    };
    suite(id)
}

/// `unsupportedReason()`: why no suite signs with a key; empty where one
/// does.
#[tracing::instrument(level = "debug", skip_all)]
pub fn unsupported_reason(jwk: &Json) -> String {
    if suite_for(jwk).is_some() {
        return String::new();
    }
    let or = |name: &str, other: &str| {
        let value = js::or_empty(jwk.get(name));
        if value.is_empty() {
            other.to_string()
        } else {
            value
        }
    };
    match jwk["kty"].as_str() {
        Some("RSA") => "no Data Integrity cryptosuite signs with RSA; an RSA \
                        holder key cannot make a holder proof on a \
                        presentation."
            .to_string(),
        Some("EC") => format!(
            "ecdsa-jcs-2019 defines P-256 and P-384 only; {} has no Data \
             Integrity cryptosuite.",
            or("crv", "this curve")
        ),
        Some("OKP") => format!(
            "eddsa-jcs-2022 defines Ed25519 only; {} has no Data Integrity \
             cryptosuite.",
            or("crv", "this curve")
        ),
        Some("AKP") => format!(
            "the W3C Quantum-Resistant Cryptosuites draft defines ML-DSA-44 \
             (mldsa44-jcs-2024) and SLH-DSA-SHA2-128s (slhdsa128-jcs-2024) \
             of the algorithms this service holds, so {} has none there; \
             ML-DSA-65, ML-DSA-87, SLH-DSA-SHAKE-128s and the composites \
             have none.",
            or("alg", "this algorithm")
        ),
        _ => format!(
            "a key of kty \"{}\" has no Data Integrity cryptosuite.",
            js::or_empty(jwk.get("kty"))
        ),
    }
}

/// `keyMismatch()`.
fn key_mismatch(suite: &Suite, jwk: &Json) -> Option<String> {
    let actual = suite_for(jwk);
    if suite.selective && !(jwk["kty"] == "EC" && jwk["crv"] == "P-256") {
        let mut named = js::or_empty(jwk.get("crv"));
        if named.is_empty() {
            named = js::or_empty(jwk.get("kty"));
        }
        if named.is_empty() {
            named = "another kind of key".to_string();
        }
        return Some(format!(
            "ecdsa-sd-2023 signs with a P-256 key (its derived proof encodes \
             a 64-byte signature, section 3.5.8); this is {}.",
            named
        ));
    }
    if actual.is_some_and(|actual| {
        actual.kind == suite.kind && actual.pq_alg == suite.pq_alg
    }) {
        return None;
    }
    let mut named = js::or_empty(jwk.get("crv"));
    if named.is_empty() {
        named = js::or_empty(jwk.get("alg"));
    }
    let kty = js::or_empty(jwk.get("kty"));
    Some(format!(
        "the verification method is {} {}, which {} does not sign with{}.",
        if kty.is_empty() { "?" } else { &kty },
        named,
        suite.id,
        actual.map_or(String::new(), |a| format!(" (it is a {} key)", a.id))
    ))
}

fn sha384(suite: &Suite, jwk: &Json) -> bool {
    suite.kind == KeyKind::Ec && jwk["crv"] == "P-384"
}

/// `hashDataAsync()`: the proof configuration's hash, then the document's.
fn hash_data(
    suite: &Suite,
    jwk: &Json,
    config: &Map<String, Json>,
    doc: &Map<String, Json>,
) -> VcResult<Vec<u8>> {
    let hash = if sha384(suite, jwk) {
        Hash::Sha384
    } else {
        Hash::Sha256
    };
    let (config, doc) = match suite.canon {
        Canon::Jcs => (
            js::jcs(&Json::Object(config.clone())),
            js::jcs(&Json::Object(doc.clone())),
        ),
        Canon::Rdfc => {
            let mut config = config.clone();
            config.shift_remove("@context");
            if let Some(context) = doc.get("@context") {
                config.insert("@context".to_string(), context.clone());
            }
            let ld = JsonLd::new();
            let (config, _) = ld.canonize(&Json::Object(config))?;
            let (doc, _) = ld.canonize(&Json::Object(doc.clone()))?;
            (config, doc)
        }
    };
    let mut out = hash.digest(config.as_bytes()).to_vec();
    out.extend(hash.digest(doc.as_bytes()));
    Ok(out)
}

fn signature_bytes(suite: &Suite, jwk: &Json) -> usize {
    match suite.kind {
        KeyKind::Ec if jwk["crv"] == "P-384" => 96,
        KeyKind::Ec | KeyKind::Ed25519 => 64,
        KeyKind::PostQuantum if suite.pq_alg == "ML-DSA-44" => 2420,
        KeyKind::PostQuantum => 7856,
    }
}

fn key_spki(jwk: &Json) -> VcResult<Vec<u8>> {
    let key = JwsKey::from_jwk(jwk)?;
    let Material::Public(public) = &key.material else {
        return Err(VcError::new("the verification method is no public key."));
    };
    public
        .public_key_to_der()
        .map_err(|e| VcError::new(e.to_string()))
}

/// `verifyBytes()`: whether the signature verifies, the realm's `di` accept
/// list asked first.
fn verify_bytes(
    suite: &Suite,
    jwk: &Json,
    data: &[u8],
    signature: &[u8],
    policy: &dyn SignaturePolicy,
) -> VcResult<bool> {
    if let Some(cause) = policy.accept_cause(Surface::Di, suite.id) {
        tracing::warn!("{}{}", tag(cause.code), cause.message);
        return Ok(false);
    }
    if suite.kind == KeyKind::PostQuantum {
        let public = node_base64url(jwk["pub"].as_str().unwrap_or(""));
        return Ok(verify_raw_signature_named(
            suite.pq_alg,
            &public,
            data,
            signature,
        ));
    }
    let scheme = match suite.kind {
        KeyKind::Ed25519 => RawScheme::new(RawFamily::EdDsa, None),
        _ => {
            let hash = if sha384(suite, jwk) {
                RawHash::Sha384
            } else {
                RawHash::Sha256
            };
            RawScheme::new(RawFamily::Ecdsa, Some(hash))
                .with_encoding(EcdsaEncoding::P1363)
        }
    };
    let described = public_key_from_spki(&key_spki(jwk)?);
    Ok(verify_raw_signature(&scheme, &described, data, signature))
}

/// What a proof made here says of itself.
#[derive(Debug, Clone, Default)]
pub struct NewProof<'a> {
    /// The suite, or the one the key signs with.
    pub cryptosuite: Option<&'a str>,
    /// Whole seconds, or now.
    pub created: Option<&'a str>,
    /// Or the key's did:jwk.
    pub verification_method: Option<&'a str>,
    /// Or `authentication`.
    pub purpose: Option<&'a str>,
    pub challenge: Option<&'a str>,
    pub domain: Option<&'a str>,
    pub expires: Option<&'a str>,
    pub id: Option<&'a str>,
    /// The `id`s of the proofs of the document this one is chained to.
    pub previous: Vec<&'a str>,
    /// Members a profile adds; none may be one this function sets.
    pub members: Map<String, Json>,
    /// What a proof derived from an ecdsa-sd-2023 one must show.
    pub mandatory: &'a [String],
}

/// `signDocument()`: the document with a proof added, by the key whose
/// public half is `public_jwk`. Canonicalizing is CPU work, so this runs on
/// a crypto thread, and the signature is awaited there; `key` signs in the JOSE algorithm of that half, whose raw signature is the
/// suite's.
#[tracing::instrument(level = "debug", skip_all)]
pub async fn sign_document(
    unsecured: &Json,
    public_jwk: &Json,
    key: &dyn HeldKey,
    new: &NewProof<'_>,
    policy: &dyn SignaturePolicy,
    now_ms: i64,
) -> VcResult<Json> {
    let public = public_jwk_of(public_jwk)?;
    let chosen = match new.cryptosuite {
        Some(id) => suite(id),
        None => suite_for(&public),
    };
    let suite = chosen.ok_or_else(|| {
        let why = unsupported_reason(&public);
        VcError::new(format!(
            "no cryptosuite for this key: {}",
            if why.is_empty() {
                new.cryptosuite.unwrap_or("")
            } else {
                &why
            }
        ))
    })?;
    if let Some(why) = key_mismatch(suite, &public) {
        return Err(VcError::new(why));
    }
    let now = || {
        let now = iso_instant(now_ms);
        format!("{}Z", now.split('.').next().unwrap_or(""))
    };
    if suite.selective {
        return sign_selective(unsecured, &public, key, new, now()).await;
    }
    let reserved: Vec<&str> = ["type", "cryptosuite", "proofValue", "@context"]
        .into_iter()
        .filter(|name| new.members.contains_key(*name))
        .collect();
    if !reserved.is_empty() {
        return Err(VcError::new(format!(
            "proofMembers may not set {}; this function sets them.",
            reserved.join(", ")
        )));
    }
    let mut document = unsecured.as_object().cloned().unwrap_or_default();
    let existing: Vec<Json> = js::many(document.get("proof"))
        .into_iter()
        .cloned()
        .collect();
    document.shift_remove("proof");
    let mut proof = Map::new();
    let mut set = |name: &str, value: Json| {
        proof.insert(name.to_string(), value);
    };
    set("type", Json::from("DataIntegrityProof"));
    set("cryptosuite", Json::from(suite.id));
    let created = new.created.map(str::to_string).unwrap_or_else(now);
    set("created", Json::from(created));
    let method = match new.verification_method {
        Some(method) => method.to_string(),
        None => format!("{}#0", did_jwk_of(&public)?),
    };
    set("verificationMethod", Json::from(method));
    set(
        "proofPurpose",
        Json::from(new.purpose.unwrap_or("authentication")),
    );
    for (name, value) in [
        ("challenge", new.challenge),
        ("domain", new.domain),
        ("expires", new.expires.filter(|one| !one.is_empty())),
    ] {
        if let Some(value) = value {
            set(name, Json::from(value));
        }
    }
    for (name, value) in &new.members {
        set(name, value.clone());
    }
    let context = document.get("@context");
    if let Some(context) = context.filter(|_| suite.canon == Canon::Jcs) {
        set("@context", context.clone());
    }
    if let Some(id) = new.id {
        set("id", Json::from(id));
    }
    let mut signed_over = document.clone();
    if !new.previous.is_empty() {
        set("previousProof", one_or_list(&new.previous));
        let matching: Vec<Json> = existing
            .iter()
            .filter(|one| {
                one["id"]
                    .as_str()
                    .is_some_and(|id| new.previous.contains(&id))
            })
            .cloned()
            .collect();
        if matching.len() != new.previous.len() {
            return Err(VcError::new(
                "previousProof names a proof the document does not carry.",
            ));
        }
        signed_over.insert("proof".to_string(), single(matching));
    }
    if let Some(cause) = policy.sign_cause(Surface::Di, suite.id) {
        return Err(VcError::coded(cause.message, cause.code));
    }
    let data = hash_data(suite, &public, &proof, &signed_over)?;
    let signature = key.sign(&data).await?;
    proof.insert(
        "proofValue".to_string(),
        Json::from(multibase_encode(&signature, suite.multibase)),
    );
    let mut proofs = existing;
    proofs.push(Json::Object(proof));
    document.insert("proof".to_string(), single(proofs));
    Ok(Json::Object(document))
}

/// `signDocument()` for ecdsa-sd-2023.
async fn sign_selective(
    unsecured: &Json,
    public: &Json,
    key: &dyn HeldKey,
    new: &NewProof<'_>,
    now: String,
) -> VcResult<Json> {
    let method = match new.verification_method {
        Some(method) => method.to_string(),
        None => format!("{}#0", did_jwk_of(public)?),
    };
    let unsigned = ecdsa_sd::prepare_base_proof(
        unsecured,
        &ecdsa_sd::BaseProof {
            created: new.created.unwrap_or(&now),
            verification_method: &method,
            purpose: new.purpose,
            mandatory: new.mandatory,
        },
    )?;
    let signature = key.sign(unsigned.to_sign()).await?;
    let mut based = unsigned.signed(signature)?;
    let mut proofs: Vec<Json> = js::many(unsecured.get("proof"))
        .into_iter()
        .cloned()
        .collect();
    proofs.push(based["proof"].take());
    based["proof"] = single(proofs);
    Ok(based)
}

fn one_or_list(values: &[&str]) -> Json {
    single(values.iter().map(|one| Json::from(*one)).collect())
}

/// One value as itself, several as a list.
fn single(mut values: Vec<Json>) -> Json {
    if values.len() == 1 {
        values.remove(0)
    } else {
        Json::Array(values)
    }
}

/// What a caller expects a proof to be bound to. There is no way to say
/// nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expected<'a> {
    NotAskedFor,
    Is(&'a str),
}

/// Who a verification method is.
pub type ResolveMethod<'a> =
    &'a (dyn Fn(&Json) -> VcResult<ResolvedMethod> + Send + Sync);

/// How a proof is verified.
#[derive(Clone, Copy)]
pub struct Expectations<'a> {
    /// `authentication`, or `assertionMethod` for a credential's.
    pub purpose: &'a str,
    pub challenge: Expected<'a>,
    pub domain: Expected<'a>,
    /// Suites by name, or the [`supported`] ones.
    pub cryptosuites: Option<&'a [&'a str]>,
    pub created_required: bool,
    pub max_age_s: Option<i64>,
    pub clock_skew_s: i64,
    pub now_ms: i64,
    /// The caller's own directory of keys, or did:key and did:jwk alone.
    pub resolve: Option<ResolveMethod<'a>>,
    /// The realm's accept lists.
    pub policy: &'a dyn SignaturePolicy,
}

/// What one proof's checks answered.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct ProofReport {
    pub checks: Checks,
    /// The key the proof names. It made the proof only when
    /// [`ProofReport::ok`] is true.
    pub jwk: Option<Json>,
    pub verification_method: String,
    pub controller: String,
    pub cryptosuite: String,
}

/// The key that made a proof, and who controls it.
#[derive(Debug, Clone, PartialEq)]
pub struct VerifiedProof {
    jwk: Json,
    controller: String,
}

impl VerifiedProof {
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn jwk(&self) -> &Json {
        &self.jwk
    }

    #[tracing::instrument(level = "trace", skip_all)]
    pub fn controller(&self) -> &str {
        &self.controller
    }
}

impl ProofReport {
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn ok(&self) -> bool {
        self.checks.ok()
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub fn verified(self) -> Option<VerifiedProof> {
        if !self.ok() {
            return None;
        }
        Some(VerifiedProof {
            jwk: self.jwk?,
            controller: self.controller,
        })
    }
}

/// `chooseProof()`: of a proof set, the one made for this request.
fn choose<'a>(proof: Option<&'a Json>, how: &Expectations) -> Option<&'a Json> {
    let Some(Json::Array(set)) = proof else {
        return proof;
    };
    let members = || set.iter().filter(|one| one.is_object() || one.is_array());
    let purposed =
        || members().filter(|one| one["proofPurpose"] == how.purpose);
    let challenged = |one: &&Json| match how.challenge {
        Expected::Is(challenge) => one["challenge"] == challenge,
        // `undefined === null` is false.
        Expected::NotAskedFor => one.get("challenge") == Some(&Json::Null),
    };
    let exact = purposed().find(challenged);
    exact
        .or_else(|| purposed().next())
        .or_else(|| members().next())
}

/// `dateCheck()`: an XML Schema dateTime.
fn date_check(value: Option<&Json>) -> Option<i64> {
    js::date_time(value?.as_str()?, Zone::Optional)
}

/// `verifyProof()`: the proof of a document, or of a proof set the one made
/// for this request. A proof chained to another is refused. CPU work.
#[tracing::instrument(level = "debug", skip_all)]
pub fn verify_proof(secured: &Json, how: &Expectations) -> ProofReport {
    check_proof(secured, None, how)
}

/// The proofs a chained proof names, which it was made over.
fn chained<'a>(
    doc: &'a Json,
    previous: &Json,
    checks: &mut Checks,
) -> Vec<&'a Json> {
    let wanted = js::many(Some(previous));
    let found: Vec<&Json> = js::many(doc.get("proof"))
        .into_iter()
        .filter(|one| one.get("id").is_some_and(|id| wanted.contains(&id)))
        .collect();
    let complete = found.len() == wanted.len();
    let detail = if complete {
        let names: Vec<String> =
            wanted.iter().map(|one| js::text(Some(one))).collect();
        format!("a proof chained to {}.", names.join(", "))
    } else {
        format!(
            "previousProof names {}, and the document carries no proof with \
             that id.",
            js::stringify(Some(previous))
        )
    };
    let named = wanted.iter().all(|one| one.is_string());
    checks.add("Proof", complete && named, detail);
    found
}

fn check_proof(
    secured: &Json,
    only: Option<&Json>,
    how: &Expectations,
) -> ProofReport {
    let mut report = ProofReport::default();
    let Some(doc) = secured.as_object() else {
        report.checks.add(
            "Document",
            false,
            "a secured document is a JSON object.",
        );
        return report;
    };
    let whole = only.or_else(|| choose(doc.get("proof"), how));
    let Some(proof) = whole.and_then(Json::as_object) else {
        report.checks.add(
            "Proof",
            false,
            "the document carries no proof, or its proof is not a map.",
        );
        return report;
    };
    let checks = &mut report.checks;
    let previous = proof.get("previousProof");
    let mut chain = Vec::new();
    match previous.filter(|_| only.is_some()) {
        Some(previous) => chain = chained(secured, previous, checks),
        None => {
            let detail = if truthy(previous) {
                "the proof names previousProof — a proof chain, which this \
                 Verifier does not follow."
                    .to_string()
            } else {
                match doc.get("proof") {
                    Some(Json::Array(set)) => format!(
                        "one member of a proof set of {} chosen.",
                        set.len()
                    ),
                    _ => "one proof.".to_string(),
                }
            };
            checks.add("Proof", previous.is_none(), detail);
        }
    }
    let member = |name: &str| js::text(proof.get(name));
    let is = |name: &str, value: &str| {
        proof.get(name).and_then(Json::as_str) == Some(value)
    };
    checks.add(
        "Proof type",
        is("type", "DataIntegrityProof"),
        format!(
            "type is \"{}\"; a Data Integrity proof is \
             \"DataIntegrityProof\".",
            member("type")
        ),
    );
    report.cryptosuite = js::or_empty(proof.get("cryptosuite"));
    let named = proof.get("cryptosuite").and_then(Json::as_str);
    let allowed: Vec<&str> = match how.cryptosuites {
        Some(list) => list
            .iter()
            .copied()
            .filter(|one| suite(one).is_some())
            .collect(),
        None => supported(),
    };
    let suite = named.and_then(suite);
    checks.add(
        "Cryptosuite",
        suite.is_some_and(|suite| allowed.contains(&suite.id)),
        format!(
            "cryptosuite is \"{}\"; this Verifier accepts {}.",
            member("cryptosuite"),
            allowed.join(", ")
        ),
    );
    checks.add(
        "Proof purpose",
        is("proofPurpose", how.purpose),
        format!(
            "proofPurpose is \"{}\"; this request needs \"{}\".",
            member("proofPurpose"),
            how.purpose
        ),
    );
    match how.challenge {
        Expected::NotAskedFor => {
            checks.add("Challenge", true, "not asked for.");
        }
        Expected::Is(nonce) => {
            let said = proof
                .get("challenge")
                .map_or("—".to_string(), |one| js::text(Some(one)));
            checks.add(
                "Challenge",
                is("challenge", nonce),
                format!(
                    "challenge is \"{}\"; this request's nonce is \"{}\".",
                    said, nonce
                ),
            );
        }
    }
    match how.domain {
        Expected::NotAskedFor => {
            checks.add("Domain", true, "not asked for.");
        }
        Expected::Is(domain) => {
            let domains = js::many(proof.get("domain"));
            checks.add(
                "Domain",
                domains.iter().any(|one| *one == domain),
                format!(
                    "domain is {}; this Verifier is \"{}\".",
                    js::stringify(proof.get("domain").or(Some(&Json::Null))),
                    domain
                ),
            );
        }
    }
    check_dates(proof, how, checks);
    let resolved = resolve(proof, how);
    if let Err(e) = &resolved {
        checks.add("Verification method", false, e.message.as_str());
    }
    let resolved = resolved.ok();
    if let Some(found) = &resolved {
        report.jwk = Some(found.jwk.clone());
        report.controller = found.controller.clone();
        report.verification_method = member("verificationMethod");
        check_method(doc, suite, found, checks);
    }
    let signature = suite.and_then(|suite| {
        proof_value(suite, proof.get("proofValue"), resolved.as_ref(), checks)
    });
    let mut unsecured = doc.clone();
    unsecured.shift_remove("proof");
    if !chain.is_empty() {
        let chain = chain.into_iter().cloned().collect();
        unsecured.insert("proof".to_string(), single(chain));
    }
    let mut config = proof.clone();
    config.shift_remove("proofValue");
    let mut configs = Vec::new();
    let rdfc = suite.is_some_and(|suite| suite.canon == Canon::Rdfc);
    match (config.get("@context").cloned(), doc.get("@context")) {
        (context, of_document) if rdfc => {
            if let Some(context) = context {
                check_context(&context, of_document, checks);
            }
            configs.push(config);
        }
        (Some(context), of_document) => {
            check_context(&context, of_document, checks);
            unsecured.insert("@context".to_string(), context);
            configs.push(config);
        }
        (None, Some(context)) => {
            let mut with = config.clone();
            with.insert("@context".to_string(), context.clone());
            configs.push(with);
            if suite.is_some_and(|s| s.kind != KeyKind::PostQuantum) {
                configs.push(config);
            }
        }
        (None, None) => configs.push(config),
    }
    let (true, Some(suite), Some(found), Some(signature)) =
        (checks.ok(), suite, resolved, signature)
    else {
        checks.add("Signature", false, "not checked: an earlier check failed.");
        return report;
    };
    if suite.selective {
        unsecured.insert("proof".to_string(), Json::Object(proof.clone()));
        let one = Json::Object(unsecured);
        match key_spki(&found.jwk) {
            Ok(issuer) => {
                let answer = ecdsa_sd::verify_derived_proof(&one, &issuer);
                checks.add("Signature", answer.ok, answer.detail);
            }
            Err(e) => {
                checks.add("Signature", false, e.message);
            }
        }
        return report;
    }
    let mut verified = false;
    for config in configs {
        let answer = hash_data(suite, &found.jwk, &config, &unsecured)
            .and_then(|data| {
                verify_bytes(suite, &found.jwk, &data, &signature, how.policy)
            });
        match answer {
            Ok(true) => {
                verified = true;
                break;
            }
            Ok(false) => {}
            Err(e) => {
                checks.add("Canonicalization", false, e.message);
            }
        }
    }
    let detail = if verified {
        format!(
            "verifies against the verification method's key ({}).",
            suite.id
        )
    } else {
        "does not verify against the verification method's key: the document \
         or the proof configuration was not what was signed, or another key \
         signed it."
            .to_string()
    };
    checks.add("Signature", verified, detail);
    report
}

fn resolve(
    proof: &Map<String, Json>,
    how: &Expectations,
) -> VcResult<ResolvedMethod> {
    let method = proof.get("verificationMethod").unwrap_or(&Json::Null);
    if let Some(resolve) = how.resolve {
        return resolve(method);
    }
    let named = method.as_str().or_else(|| method["id"].as_str());
    resolve_verification_method(named.unwrap_or(""))
}

fn check_method(
    doc: &Map<String, Json>,
    suite: Option<&Suite>,
    found: &ResolvedMethod,
    checks: &mut Checks,
) {
    let mismatch = suite.and_then(|suite| key_mismatch(suite, &found.jwk));
    let ok = mismatch.is_none();
    let detail = mismatch.unwrap_or_else(|| {
        let crv = found.jwk.get("crv").filter(|one| truthy(Some(one)));
        format!(
            "resolves to a {} key ({}).",
            js::text(found.jwk.get("kty")),
            js::text(crv.or_else(|| found.jwk.get("alg")))
        )
    });
    checks.add("Verification method", ok, detail);
    let holder = doc.get("holder").and_then(|holder| {
        holder.as_str().or_else(|| holder.get("id")?.as_str())
    });
    if let Some(holder) = holder.filter(|one| !one.is_empty()) {
        checks.add(
            "Holder",
            holder == found.controller,
            format!(
                "the presentation's holder is \"{}\"; the proof was made by \
                 a key of \"{}\".",
                holder, found.controller
            ),
        );
    }
}

fn check_dates(
    proof: &Map<String, Json>,
    how: &Expectations,
    checks: &mut Checks,
) {
    let skew = how.clock_skew_s.max(0) * 1000;
    let created = proof.get("created");
    let said = js::text(created);
    let (ok, detail) = match (created, date_check(created)) {
        (None, _) if !how.created_required => {
            (true, "no created, which a proof may omit.".to_string())
        }
        (_, None) => (
            false,
            format!(
                "created is {}; a holder proof must say when it was made, as \
                 an XML Schema dateTime.",
                js::stringify(created.or(Some(&Json::Null)))
            ),
        ),
        (_, Some(at)) if at > how.now_ms + skew => {
            (false, format!("created ({}) is in the future.", said))
        }
        (_, Some(at)) => {
            let age = how.now_ms - at;
            match how.max_age_s.filter(|max| age > max * 1000 + skew) {
                Some(max) => (
                    false,
                    format!(
                        "created ({}) is {}s ago; at most {}s is accepted.",
                        said,
                        (age + 500).div_euclid(1000),
                        max
                    ),
                ),
                None => (true, format!("created {}.", said)),
            }
        }
    };
    checks.add("Created", ok, detail);
    if let Some(expires) = proof.get("expires") {
        checks.add(
            "Expires",
            date_check(Some(expires)).is_some_and(|at| at + skew > how.now_ms),
            format!("expires is {}.", js::stringify(Some(expires))),
        );
    }
}

fn proof_value(
    suite: &Suite,
    value: Option<&Json>,
    resolved: Option<&ResolvedMethod>,
    checks: &mut Checks,
) -> Option<Vec<u8>> {
    let text = value.and_then(Json::as_str).unwrap_or("");
    let signature = match multibase_decode(text, suite.multibase) {
        Ok(signature) => signature,
        Err(e) => {
            let detail = format!("proofValue: {}", e.message);
            checks.add("Proof value", false, detail);
            return None;
        }
    };
    let want = resolved
        .filter(|_| !suite.selective)
        .map(|found| signature_bytes(suite, &found.jwk));
    if let Some(want) = want.filter(|want| *want != signature.len()) {
        checks.add(
            "Proof value",
            false,
            format!(
                "the signature is {} bytes; {} with this key makes {}.",
                signature.len(),
                suite.id,
                want
            ),
        );
        return None;
    }
    let detail = format!("a {}-byte signature.", signature.len());
    checks.add("Proof value", true, detail);
    Some(signature)
}

fn check_context(proof: &Json, document: Option<&Json>, checks: &mut Checks) {
    let of_document = js::many(document);
    let prefix = js::many(Some(proof)).iter().enumerate().all(|(i, one)| {
        of_document.get(i).is_some_and(|other| {
            js::stringify(Some(one)) == js::stringify(Some(other))
        })
    });
    checks.add(
        "Context",
        prefix,
        if prefix {
            "the document's @context starts with the proof's."
        } else {
            "the document's @context does not start with the proof's \
             @context, in order."
        },
    );
}

/// What every proof of a document answered.
#[derive(Debug, Clone, PartialEq)]
pub struct AllProofs {
    pub results: Vec<ProofReport>,
    /// Why there was nothing to verify; empty where there was.
    pub reason: &'static str,
}

impl AllProofs {
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn ok(&self) -> bool {
        !self.results.is_empty() && self.results.iter().all(ProofReport::ok)
    }
}

/// `verifyAllProofs()`: every member of a proof set or chain. CPU work.
#[tracing::instrument(level = "debug", skip_all)]
pub fn verify_all_proofs(secured: &Json, how: &Expectations) -> AllProofs {
    let none = |reason| AllProofs {
        results: Vec::new(),
        reason,
    };
    if !secured.is_object() {
        return none("a secured document is a JSON object.");
    }
    let members = match secured.get("proof") {
        None | Some(Json::Null) => Vec::new(),
        proof => js::many(proof),
    };
    if members.is_empty() {
        return none("the document carries no proof.");
    }
    AllProofs {
        results: members
            .into_iter()
            .map(|one| check_proof(secured, Some(one), how))
            .collect(),
        reason: "",
    }
}
