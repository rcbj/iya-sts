// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `vc_ecdsa_sd.ts`: the cryptosuite ecdsa-sd-2023 (W3C Data Integrity
//! ECDSA Cryptosuites v1.0, section 3.6). A P-256 key made for the one
//! proof signs every statement that is not mandatory, the issuer's P-256
//! key signs that key with the mandatory ones, and the holder passes on the
//! signatures of what it shows.

use std::collections::{BTreeMap, HashSet};

use openssl::ec::{EcGroup, EcKey, EcPoint, PointConversionForm};
use openssl::nid::Nid;
use openssl::pkey::{PKey, PKeyRef, Private, Public};
use serde_json::{Map, Value as Json};

use crate::cbor::Cbor;
use crate::jsonld::JsonLd;
use crate::random::random_bytes;
use crate::raw_sig::{
    ephemeral_key_pair, public_key_from_spki, sign_raw_signature,
    verify_raw_signature, EcdsaEncoding, RawFamily, RawHash, RawScheme,
};
use crate::{CryptoError, CryptoResult};

use super::selective::{
    canonical_statements, canonicalize_and_group, check_pointers,
    mandatory_indexes, select_json_ld, verifier_labels, Relabel,
};
use super::{
    bytes_of, five_parts, proof_bytes, proof_hash, proof_value, sha256,
    texts_of, with_proof, Secured, Verdict, PROOF_TYPE,
};

pub const CRYPTOSUITE: &str = "ecdsa-sd-2023";

const BASE_HEADER: [u8; 3] = [0xd9, 0x5d, 0x00];
const DERIVED_HEADER: [u8; 3] = [0xd9, 0x5d, 0x01];

/// The most statements one proof signs, each a signature of its own.
const MAX_STATEMENTS: usize = crate::bbs::MAX_MESSAGES;

fn scheme() -> RawScheme {
    RawScheme::new(RawFamily::Ecdsa, Some(RawHash::Sha256))
        .with_encoding(EcdsaEncoding::P1363)
}

fn p256() -> CryptoResult<EcGroup> {
    Ok(EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?)
}

/// `p256MultikeyBytes()`: a P-256 key's multicodec and compressed point.
fn multikey(key: &PKeyRef<Private>) -> CryptoResult<Vec<u8>> {
    let mut out = vec![0x80, 0x24];
    let mut context = openssl::bn::BigNumContext::new()?;
    out.extend(key.ec_key()?.public_key().to_bytes(
        p256()?.as_ref(),
        PointConversionForm::COMPRESSED,
        &mut context,
    )?);
    Ok(out)
}

/// `p256JwkOfMultikeyBytes()`: that key again.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn key_of(bytes: &[u8]) -> CryptoResult<PKey<Public>> {
    let refused = |_| {
        CryptoError::new(
            "PROOF_VERIFICATION_ERROR: the proof-scoped key is not a \
             compressed P-256 Multikey.",
        )
    };
    let point = bytes.strip_prefix(&[0x80, 0x24]).unwrap_or_default();
    let group = p256()?;
    let mut context = openssl::bn::BigNumContext::new()?;
    let point =
        EcPoint::from_bytes(&group, point, &mut context).map_err(refused)?;
    let key = EcKey::from_public_key(&group, &point).map_err(refused)?;
    key.check_key().map_err(refused)?;
    PKey::from_ec_key(key).map_err(refused)
}

/// What a base proof is made with, but for the issuer's key.
#[derive(Debug, Clone, Copy)]
pub struct BaseProof<'a> {
    /// Whole seconds.
    pub created: &'a str,
    pub verification_method: &'a str,
    /// Or `assertionMethod`.
    pub purpose: Option<&'a str>,
    /// What every derived proof must show.
    pub mandatory: &'a [String],
}

/// A base proof that wants only the issuer's signature, which may be made
/// somewhere else.
#[derive(Debug)]
pub struct Unsigned {
    document: Json,
    proof: Map<String, Json>,
    to_sign: Vec<u8>,
    parts: [Cbor; 4],
}

/// `createBaseProof()`, up to the issuer's signature.
#[tracing::instrument(level = "debug", skip_all)]
pub fn prepare_base_proof(
    unsecured: &Json,
    new: &BaseProof<'_>,
) -> CryptoResult<Unsigned> {
    check_pointers(new.mandatory)?;
    let document = Secured::of(unsecured).document;
    let mut proof = Map::new();
    for (name, value) in [
        ("type", PROOF_TYPE),
        ("cryptosuite", CRYPTOSUITE),
        ("created", new.created),
        ("verificationMethod", new.verification_method),
        ("proofPurpose", new.purpose.unwrap_or("assertionMethod")),
    ] {
        proof.insert(name.to_string(), Json::from(value));
    }
    let hmac_key = random_bytes(32)?;
    let ld = JsonLd::new();
    let (all, [mandatory]) = canonicalize_and_group(
        &ld,
        &document,
        Relabel::Hmac(&hmac_key),
        [new.mandatory],
    )?;
    let (shown, signed) = all.split(|at| mandatory.matching.contains(&at));
    if signed.len() > MAX_STATEMENTS {
        return Err(CryptoError::new(format!(
            "PROOF_GENERATION_ERROR: {} statements; at most {} are signed \
             one by one.",
            signed.len(),
            MAX_STATEMENTS
        )));
    }
    let scoped = ephemeral_key_pair(Some("prime256v1"))?;
    let signatures = signed
        .iter()
        .map(|line| {
            sign_raw_signature(&scheme(), &scoped, line.as_bytes())
                .map(Cbor::Bytes)
        })
        .collect::<CryptoResult<Vec<_>>>()?;
    let public = multikey(&scoped)?;
    let mut to_sign = proof_hash(&ld, &document, &proof)?;
    to_sign.extend(&public);
    to_sign.extend(sha256(shown.concat().as_bytes()));
    let mandatory = new
        .mandatory
        .iter()
        .map(|one| Cbor::from(one.as_str()))
        .collect();
    Ok(Unsigned {
        document,
        proof,
        to_sign,
        parts: [
            Cbor::Bytes(public),
            Cbor::Bytes(hmac_key),
            Cbor::Array(signatures),
            Cbor::Array(mandatory),
        ],
    })
}

impl Unsigned {
    /// What the issuer's P-256 key signs, with ECDSA and SHA-256.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn to_sign(&self) -> &[u8] {
        &self.to_sign
    }

    /// The document with the proof on it, `signature` being r || s.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn signed(mut self, signature: Vec<u8>) -> CryptoResult<Json> {
        let mut parts = vec![Cbor::Bytes(signature)];
        parts.extend(self.parts);
        let value = proof_value(BASE_HEADER, parts)?;
        self.proof
            .insert("proofValue".to_string(), Json::String(value));
        Ok(with_proof(Some(self.document), self.proof))
    }
}

fn signatures_of(item: &Cbor) -> Option<Vec<Vec<u8>>> {
    item.as_array()?
        .iter()
        .map(|one| bytes_of(one, Some(64)))
        .collect()
}

/// `deriveProof()`: the holder's step.
#[tracing::instrument(level = "debug", skip_all)]
pub fn derive_proof(
    secured: &Json,
    selective: &[String],
) -> CryptoResult<Json> {
    let secured = Secured::of(secured);
    if !secured.is(CRYPTOSUITE) {
        return Err(CryptoError::new(
            "the credential carries no ecdsa-sd-2023 proof.",
        ));
    }
    let bytes = proof_bytes(CRYPTOSUITE, secured.value())?;
    let rest = bytes.strip_prefix(&BASE_HEADER).ok_or_else(|| {
        CryptoError::new(
            "PROOF_VERIFICATION_ERROR: not an ecdsa-sd-2023 base proof \
             (header 0xd95d00).",
        )
    })?;
    let (signature, public, hmac_key, signatures, pointers) = five_parts(rest)?
        .and_then(|[signature, public, hmac_key, signatures, pointers]| {
            Some((
                bytes_of(&signature, None)?,
                bytes_of(&public, None)?,
                bytes_of(&hmac_key, None)?,
                signatures_of(&signatures)?,
                texts_of(&pointers)?,
            ))
        })
        .ok_or_else(|| {
            CryptoError::new(
                "PROOF_VERIFICATION_ERROR: an ecdsa-sd-2023 base proof \
                     is five components.",
            )
        })?;
    let mut both = pointers.clone();
    both.extend_from_slice(selective);
    let ld = JsonLd::new();
    let (all, [mandatory, chosen, combined]) = canonicalize_and_group(
        &ld,
        &secured.document,
        Relabel::Hmac(&hmac_key),
        [&pointers, selective, &both],
    )?;
    let labels = verifier_labels(&ld, &combined, &all.labels)?
        .into_iter()
        .map(|(verifier, label)| {
            let label = crate::sigstore::node_base64(&label[1..]);
            (Cbor::Int(verifier), Cbor::Bytes(label))
        })
        .collect();
    let shown = (0..all.lines.len())
        .filter(|at| !mandatory.matching.contains(at))
        .zip(signatures)
        .filter(|(at, _)| chosen.matching.contains(at))
        .map(|(_, signature)| Cbor::Bytes(signature))
        .collect();
    let mandatory_at = mandatory_indexes(&combined, &mandatory)
        .into_iter()
        .map(|at| Cbor::Int(at as i64))
        .collect();
    let value = proof_value(
        DERIVED_HEADER,
        vec![
            Cbor::Bytes(signature),
            Cbor::Bytes(public),
            Cbor::Array(shown),
            Cbor::Map(labels),
            Cbor::Array(mandatory_at),
        ],
    )?;
    let document = select_json_ld(&secured.document, &both)?;
    Ok(secured.reveal(document, value))
}

struct Derived {
    signature: Vec<u8>,
    public: Vec<u8>,
    signatures: Vec<Vec<u8>>,
    labels: BTreeMap<String, String>,
    mandatory: HashSet<i64>,
}

/// `parseDerivedProofValue()`.
fn parse_derived(value: Option<&str>) -> CryptoResult<Derived> {
    let bytes = proof_bytes(CRYPTOSUITE, value)?;
    let rest = bytes.strip_prefix(&DERIVED_HEADER).ok_or_else(|| {
        CryptoError::new(format!(
            "PROOF_VERIFICATION_ERROR: not an ecdsa-sd-2023 derived proof \
             (header 0xd95d01){}.",
            if bytes.starts_with(&BASE_HEADER) {
                "; this is a BASE proof, which is the holder's to derive \
                 from and never a verifier's to accept"
            } else {
                ""
            }
        ))
    })?;
    let natural = |item: &Cbor| match item {
        Cbor::Int(n) if *n >= 0 => Some(*n),
        _ => None,
    };
    five_parts(rest)?
        .and_then(|[signature, public, signatures, labels, mandatory]| {
            let labels = labels
                .as_map()?
                .iter()
                .map(|(key, value)| {
                    let label = bytes_of(value, Some(32))?;
                    Some((
                        format!("c14n{}", natural(key)?),
                        format!("u{}", crate::b64::encode(&label)),
                    ))
                })
                .collect::<Option<_>>()?;
            Some(Derived {
                signature: bytes_of(&signature, Some(64))?,
                public: bytes_of(&public, Some(35))
                    .filter(|key| key.starts_with(&[0x80, 0x24]))?,
                signatures: signatures_of(&signatures)?,
                labels,
                mandatory: mandatory
                    .as_array()?
                    .iter()
                    .map(natural)
                    .collect::<Option<_>>()?,
            })
        })
        .ok_or_else(|| {
            CryptoError::new(
                "PROOF_VERIFICATION_ERROR: an ecdsa-sd-2023 derived proof is \
                 a 64-byte base signature, a 35-byte P-256 Multikey, 64-byte \
                 signatures, a map of integers to 32-byte labels and an \
                 array of integers (section 3.5.8).",
            )
        })
}

/// `verifyDerivedProof()`: the verifier's step, `issuer` being the
/// SubjectPublicKeyInfo of a P-256 key.
#[tracing::instrument(level = "debug", skip_all)]
pub fn verify_derived_proof(secured: &Json, issuer: &[u8]) -> Verdict {
    derived_verdict(secured, issuer).unwrap_or_else(|e| Verdict {
        ok: false,
        detail: e.0,
    })
}

fn derived_verdict(secured: &Json, issuer: &[u8]) -> CryptoResult<Verdict> {
    let issuer = public_key_from_spki(issuer);
    if issuer.curve != "prime256v1" {
        return Err(CryptoError::new(
            "the verification method is not a P-256 key, which \
             ecdsa-sd-2023 signs with.",
        ));
    }
    let secured = Secured::of(secured);
    let derived = parse_derived(secured.value())?;
    let ld = JsonLd::new();
    let mut signed_over = proof_hash(&ld, &secured.document, &secured.proof)?;
    let all = canonical_statements(
        &ld,
        &secured.document,
        Relabel::Given(&derived.labels),
    )?;
    let (shown, revealed) =
        all.split(|at| derived.mandatory.contains(&(at as i64)));
    if derived.signatures.len() != revealed.len() {
        return Err(CryptoError::new(format!(
            "PROOF_VERIFICATION_ERROR: the signature count ({}) does not \
             match the non-mandatory statement count ({}).",
            derived.signatures.len(),
            revealed.len()
        )));
    }
    if revealed.len() > MAX_STATEMENTS {
        return Err(CryptoError::new(format!(
            "PROOF_VERIFICATION_ERROR: {} statement signatures; at most {} \
             are checked.",
            revealed.len(),
            MAX_STATEMENTS
        )));
    }
    signed_over.extend(&derived.public);
    signed_over.extend(sha256(shown.concat().as_bytes()));
    let scoped =
        public_key_from_spki(&key_of(&derived.public)?.public_key_to_der()?);
    let ok = verify_raw_signature(
        &scheme(),
        &issuer,
        &signed_over,
        &derived.signature,
    ) && revealed.iter().zip(&derived.signatures).all(
        |(line, signature)| {
            verify_raw_signature(&scheme(), &scoped, line.as_bytes(), signature)
        },
    );
    let detail = if ok {
        format!(
            "the base signature and {} statement signature(s) verify ({} \
             mandatory).",
            revealed.len(),
            shown.len()
        )
    } else {
        "a signature does not verify: the base signature over the proof, the \
         proof-scoped key and the mandatory statements, or a disclosed \
         statement's own."
            .to_string()
    };
    Ok(Verdict { ok, detail })
}
