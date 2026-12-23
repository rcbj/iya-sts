// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `vc_bbs.ts`: the cryptosuite bbs-2023 (W3C Data Integrity BBS
//! Cryptosuites v1.0), its baseline proofs. The issuer makes a BASE proof,
//! which is the holder's to keep; the holder derives from it one that shows
//! the mandatory statements and those it chooses, and no two of those can
//! be told to come from one base proof.
//!
//! The feature options the specification marks at risk (anonymous holder
//! binding, pseudonyms) are refused by name, as Node refuses them.

use std::collections::BTreeMap;

use serde_json::{Map, Value as Json};

use crate::cbor::Cbor;
use crate::jsonld::JsonLd;
use crate::random::random_bytes;
use crate::{bbs, CryptoError, CryptoResult};

use super::selective::{
    canonical_statements, canonicalize_and_group, check_pointers,
    mandatory_indexes, select_json_ld, verifier_labels, Relabel,
};
use super::{
    bytes_of, five_parts, proof_bytes, proof_hash, proof_value, sha256,
    texts_of, with_proof, Secured, PROOF_TYPE,
};

pub const CRYPTOSUITE: &str = "bbs-2023";

const BASE_HEADER: [u8; 3] = [0xd9, 0x5d, 0x02];
const DERIVED_HEADER: [u8; 3] = [0xd9, 0x5d, 0x03];

/// What a base proof is made with.
#[derive(Debug, Clone, Copy)]
pub struct BaseProof<'a> {
    pub secret: &'a [u8],
    pub public: &'a [u8],
    pub verification_method: &'a str,
    /// Or `assertionMethod`.
    pub purpose: Option<&'a str>,
    /// Left out of the proof where there is none.
    pub created: Option<&'a str>,
    /// What every derived proof must show.
    pub mandatory: &'a [String],
}

/// What [`verify_base_proof`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaseVerdict {
    pub ok: bool,
    /// How many statements are mandatory, and how many are signed as
    /// messages of their own.
    pub mandatory: usize,
    pub messages: usize,
    pub detail: String,
}

/// What [`verify_derived_proof`] found.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DerivedVerdict {
    pub ok: bool,
    pub detail: String,
    /// The statements shown; empty unless the proof verifies.
    pub statements: Vec<String>,
    /// What the holder bound the proof to, once it was read.
    pub presentation_header: Option<Vec<u8>>,
}

fn messages(statements: &[String]) -> Vec<Vec<u8>> {
    statements
        .iter()
        .map(|one| one.as_bytes().to_vec())
        .collect()
}

/// `headerOf()`: the bytes after the three that say what the proof is.
fn after_header<'a>(
    bytes: &'a [u8],
    expected: [u8; 3],
    what: &str,
) -> CryptoResult<&'a [u8]> {
    if let Some(rest) = bytes.strip_prefix(&expected) {
        return Ok(rest);
    }
    let feature = match bytes {
        [0xd9, 0x5d, 0x04 | 0x05, ..] => "anonymous_holder_binding",
        [0xd9, 0x5d, 0x06 | 0x07, ..] => "pseudonym",
        [0xd9, 0x5d, 0x08 | 0x09, ..] => "holder_binding_pseudonym",
        _ => "",
    };
    let mut why = String::new();
    if !feature.is_empty() {
        why = format!(
            "; this is the \"{}\" feature option, which the CRD marks at \
             risk and this service does not implement",
            feature
        );
    }
    if expected == DERIVED_HEADER && bytes.starts_with(&BASE_HEADER) {
        why.push_str(
            "; this is a BASE proof, which is the holder's to derive from \
             and never a verifier's to accept",
        );
    }
    Err(CryptoError::new(format!(
        "PROOF_VERIFICATION_ERROR: not a bbs-2023 baseline {} (header \
         0x{:02x}{:02x}{:02x}){}.",
        what, expected[0], expected[1], expected[2], why
    )))
}

struct Base {
    signature: Vec<u8>,
    header: Vec<u8>,
    public: Vec<u8>,
    hmac_key: Vec<u8>,
    mandatory: Vec<String>,
}

/// `parseBaseProofValue()`.
fn parse_base(value: Option<&str>) -> CryptoResult<Base> {
    let bytes = proof_bytes(CRYPTOSUITE, value)?;
    let parts = five_parts(after_header(&bytes, BASE_HEADER, "base proof")?)?;
    parts
        .and_then(|[signature, header, public, hmac_key, mandatory]| {
            Some(Base {
                signature: bytes_of(&signature, None)?,
                header: bytes_of(&header, Some(64))?,
                public: bytes_of(&public, Some(bbs::PUBLIC_KEY_LEN))?,
                hmac_key: bytes_of(&hmac_key, Some(32))?,
                mandatory: texts_of(&mandatory)?,
            })
        })
        .ok_or_else(|| {
            CryptoError::new(
                "PROOF_VERIFICATION_ERROR: a bbs-2023 base proof is a BBS \
                 signature, a 64-byte header, a 96-byte public key, a \
                 32-byte HMAC key and an array of JSON pointers (section \
                 3.2.1).",
            )
        })
}

struct Derived {
    proof: Vec<u8>,
    labels: BTreeMap<String, String>,
    mandatory: Vec<usize>,
    selective: Vec<usize>,
    presentation_header: Vec<u8>,
}

fn natural(item: &Cbor) -> Option<u64> {
    match item {
        Cbor::Int(n) => u64::try_from(*n).ok(),
        // An integer past the safe ones, which no index or label is.
        _ => None,
    }
}

fn indexes_of(item: &Cbor) -> Option<Vec<usize>> {
    item.as_array()?
        .iter()
        .map(|one| usize::try_from(natural(one)?).ok())
        .collect()
}

/// `parseDerivedProofValue()`.
fn parse_derived(value: Option<&str>) -> CryptoResult<Derived> {
    let bytes = proof_bytes(CRYPTOSUITE, value)?;
    let parts =
        five_parts(after_header(&bytes, DERIVED_HEADER, "derived proof")?)?;
    parts
        .and_then(|[proof, labels, mandatory, selective, header]| {
            let labels = labels
                .as_map()?
                .iter()
                .map(|(key, value)| {
                    Some((
                        format!("c14n{}", natural(key)?),
                        format!("b{}", natural(value)?),
                    ))
                })
                .collect::<Option<_>>()?;
            Some(Derived {
                proof: bytes_of(&proof, None)?,
                labels,
                mandatory: indexes_of(&mandatory)?,
                selective: indexes_of(&selective)?,
                presentation_header: bytes_of(&header, None)?,
            })
        })
        .ok_or_else(|| {
            CryptoError::new(
                "PROOF_VERIFICATION_ERROR: a bbs-2023 derived proof is a BBS \
                 proof, a map of integers to integers, two arrays of \
                 integers and a presentation header (section 3.2.3).",
            )
        })
}

/// `createBaseProof()`: the document with the issuer's proof on it.
#[tracing::instrument(level = "debug", skip_all)]
pub fn create_base_proof(
    unsecured: &Json,
    new: &BaseProof<'_>,
) -> CryptoResult<Json> {
    base_proof_with(unsecured, new, &random_bytes(32)?)
}

/// [`create_base_proof`] under a given HMAC key, which the specification's
/// vectors fix and nothing else may.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn base_proof_with(
    unsecured: &Json,
    new: &BaseProof<'_>,
    hmac_key: &[u8],
) -> CryptoResult<Json> {
    if new.public.len() != bbs::PUBLIC_KEY_LEN || new.secret.is_empty() {
        return Err(CryptoError::new(
            "PROOF_GENERATION_ERROR: bbs-2023 signs with a BLS12-381 key \
             pair (a 96-byte G2 public key).",
        ));
    }
    check_pointers(new.mandatory)?;
    let document = Secured::of(unsecured).document;
    let mut proof = Map::new();
    let mut set = |name: &str, value: &str| {
        proof.insert(name.to_string(), Json::from(value));
    };
    set("type", PROOF_TYPE);
    set("cryptosuite", CRYPTOSUITE);
    if let Some(created) = new.created.filter(|one| !one.is_empty()) {
        set("created", created);
    }
    set("verificationMethod", new.verification_method);
    set("proofPurpose", new.purpose.unwrap_or("assertionMethod"));
    let ld = JsonLd::new();
    let (all, [mandatory]) = canonicalize_and_group(
        &ld,
        &document,
        Relabel::Shuffled(hmac_key),
        [new.mandatory],
    )?;
    let (shown, signed) = all.split(|at| mandatory.matching.contains(&at));
    let mut header = proof_hash(&ld, &document, &proof)?;
    header.extend(sha256(shown.concat().as_bytes()));
    let signature =
        bbs::sign(new.secret, new.public, &header, &messages(&signed))?;
    let value = proof_value(
        BASE_HEADER,
        vec![
            Cbor::Bytes(signature),
            Cbor::Bytes(header),
            Cbor::Bytes(new.public.to_vec()),
            Cbor::Bytes(hmac_key.to_vec()),
            Cbor::Array(
                new.mandatory
                    .iter()
                    .map(|one| Cbor::from(one.as_str()))
                    .collect(),
            ),
        ],
    )?;
    proof.insert("proofValue".to_string(), Json::String(value));
    Ok(with_proof(Some(document), proof))
}

/// `verifyBaseProof()`: the issuer's check of what it made, and a holder's
/// of what it was given. Never a verifier's.
#[tracing::instrument(level = "debug", skip_all)]
pub fn verify_base_proof(secured: &Json, public: &[u8]) -> BaseVerdict {
    base_verdict(secured, public).unwrap_or_else(|e| BaseVerdict {
        ok: false,
        mandatory: 0,
        messages: 0,
        detail: e.0,
    })
}

fn not_this_suite(secured: &Secured) -> CryptoResult<()> {
    let typed = secured.proof.get("type").and_then(Json::as_str);
    if typed != Some(PROOF_TYPE) || !secured.is(CRYPTOSUITE) {
        return Err(CryptoError::new(
            "the proof is not a bbs-2023 DataIntegrityProof.",
        ));
    }
    Ok(())
}

fn base_verdict(secured: &Json, public: &[u8]) -> CryptoResult<BaseVerdict> {
    let secured = Secured::of(secured);
    not_this_suite(&secured)?;
    let base = parse_base(secured.value())?;
    let ld = JsonLd::new();
    let (all, [mandatory]) = canonicalize_and_group(
        &ld,
        &secured.document,
        Relabel::Shuffled(&base.hmac_key),
        [&base.mandatory],
    )?;
    let (shown, signed) = all.split(|at| mandatory.matching.contains(&at));
    let mut header = proof_hash(&ld, &secured.document, &secured.proof)?;
    header.extend(sha256(shown.concat().as_bytes()));
    let (ok, detail) = if header != base.header {
        (
            false,
            "the document does not hash to the header the proof carries: it \
             changed, or canonicalizes differently."
                .to_string(),
        )
    } else if public != base.public.as_slice() {
        (
            false,
            "the proof carries a different public key.".to_string(),
        )
    } else if !bbs::verify_signature(
        public,
        &base.signature,
        &header,
        &messages(&signed),
    ) {
        (false, "the BBS signature does not verify.".to_string())
    } else {
        (
            true,
            format!(
                "the base signature verifies over {} message(s) and {} \
                 mandatory statement(s).",
                signed.len(),
                shown.len()
            ),
        )
    };
    Ok(BaseVerdict {
        ok,
        mandatory: shown.len(),
        messages: signed.len(),
        detail,
    })
}

/// `deriveProof()`: the holder's step. The document less everything but
/// what the issuer made mandatory and `selective` names, with a proof of
/// that, bound to `presentation_header`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn derive_proof(
    secured: &Json,
    selective: &[String],
    presentation_header: &[u8],
) -> CryptoResult<Json> {
    let secured = Secured::of(secured);
    if !secured.is(CRYPTOSUITE) {
        return Err(CryptoError::new(
            "PROOF_GENERATION_ERROR: the credential carries no bbs-2023 \
             proof.",
        ));
    }
    let base = parse_base(secured.value())?;
    let mut both = base.mandatory.clone();
    both.extend_from_slice(selective);
    let ld = JsonLd::new();
    let (all, [mandatory, chosen, combined]) = canonicalize_and_group(
        &ld,
        &secured.document,
        Relabel::Shuffled(&base.hmac_key),
        [&base.mandatory, selective, &both],
    )?;
    let labels = verifier_labels(&ld, &combined, &all.labels)?;
    let mandatory_at = mandatory_indexes(&combined, &mandatory);
    let mut disclosed = Vec::new();
    let mut signed = Vec::new();
    for (at, line) in all.lines.iter().enumerate() {
        if mandatory.matching.contains(&at) {
            continue;
        }
        if chosen.matching.contains(&at) {
            disclosed.push(signed.len());
        }
        signed.push(line.as_bytes().to_vec());
    }
    let proof = bbs::derive_proof(
        &base.public,
        &base.signature,
        &base.header,
        presentation_header,
        &signed,
        &disclosed,
    )?;
    let labels = labels
        .into_iter()
        .map(|(verifier, label)| {
            let number = label.strip_prefix('b').and_then(|n| n.parse().ok());
            number
                .map(|n: i64| (Cbor::Int(verifier), Cbor::Int(n)))
                .ok_or_else(|| {
                    CryptoError::new(
                        "PROOF_GENERATION_ERROR: a blank node has no label.",
                    )
                })
        })
        .collect::<CryptoResult<_>>()?;
    let indexes = |list: &[usize]| {
        Cbor::Array(list.iter().map(|at| Cbor::Int(*at as i64)).collect())
    };
    let value = proof_value(
        DERIVED_HEADER,
        vec![
            Cbor::Bytes(proof),
            Cbor::Map(labels),
            indexes(&mandatory_at),
            indexes(&disclosed),
            Cbor::Bytes(presentation_header.to_vec()),
        ],
    )?;
    let shown = select_json_ld(&secured.document, &both)?;
    Ok(secured.reveal(shown, value))
}

/// `verifyDerivedProof()`: the verifier's step.
#[tracing::instrument(level = "debug", skip_all)]
pub fn verify_derived_proof(secured: &Json, public: &[u8]) -> DerivedVerdict {
    derived_verdict(secured, public).unwrap_or_else(|e| DerivedVerdict {
        detail: e.0,
        ..DerivedVerdict::default()
    })
}

fn derived_verdict(
    secured: &Json,
    public: &[u8],
) -> CryptoResult<DerivedVerdict> {
    let secured = Secured::of(secured);
    not_this_suite(&secured)?;
    let derived = parse_derived(secured.value())?;
    let ld = JsonLd::new();
    let mut header = proof_hash(&ld, &secured.document, &secured.proof)?;
    let all = canonical_statements(
        &ld,
        &secured.document,
        Relabel::Given(&derived.labels),
    )?;
    let statements = all.lines.clone();
    let mandatory: std::collections::HashSet<usize> =
        derived.mandatory.iter().copied().collect();
    let (shown, revealed) = all.split(|at| mandatory.contains(&at));
    if derived.selective.len() != revealed.len() {
        return Err(CryptoError::new(format!(
            "PROOF_VERIFICATION_ERROR: {} selective index(es) for {} \
             non-mandatory statement(s).",
            derived.selective.len(),
            revealed.len()
        )));
    }
    header.extend(sha256(shown.concat().as_bytes()));
    let ok = bbs::verify_proof(
        public,
        &derived.proof,
        &header,
        &derived.presentation_header,
        &messages(&revealed),
        &derived.selective,
    );
    let detail = if ok {
        format!(
            "the BBS proof verifies over {} mandatory statement(s) and {} \
             revealed message(s).",
            shown.len(),
            revealed.len()
        )
    } else {
        "the BBS proof does not verify: the reveal document, the key, or the \
         presentation header is not the one it was derived for."
            .to_string()
    };
    Ok(DerivedVerdict {
        ok,
        detail,
        statements: if ok { statements } else { Vec::new() },
        presentation_header: Some(derived.presentation_header),
    })
}

/// `bbs2023.js`'s format from before bbs-2023 was a specification, which
/// a deployment can still ask for (`oid4vc.bbs2023LegacyFormat`): every
/// statement is a message, and the proof value the bare signature.
pub mod legacy {
    use super::*;

    pub const CRYPTOSUITE: &str = "iya-bbs-2023-legacy";

    /// `legacyCanonicalizedStatements()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn statements(document: &Json) -> CryptoResult<Vec<String>> {
        let (canonical, _) = JsonLd::legacy().canonize(document)?;
        Ok(canonical
            .split_inclusive('\n')
            .filter(|line| !line.trim().is_empty())
            .map(str::to_string)
            .collect())
    }

    /// `legacyHeaderFor()`: a proof's own statements, `proof` holding the
    /// `@context` they are read under.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn header(proof: &Json) -> CryptoResult<Vec<u8>> {
        let mut config = proof.as_object().cloned().unwrap_or_default();
        config.shift_remove("proofValue");
        Ok(statements(&Json::Object(config))?.concat().into_bytes())
    }

    fn header_under(
        context: Option<&Json>,
        proof: &Map<String, Json>,
    ) -> CryptoResult<Vec<u8>> {
        let mut config = Map::new();
        if let Some(context) = context {
            config.insert("@context".to_string(), context.clone());
        }
        config.extend(proof.clone());
        header(&Json::Object(config))
    }

    /// `legacyIssue()`: the credential, and the statements signed. A
    /// member of `options` is a member of the proof.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn issue(
        unsecured: &Json,
        options: &Map<String, Json>,
        secret: &[u8],
        public: &[u8],
    ) -> CryptoResult<(Json, Vec<String>)> {
        let mut proof = Map::new();
        for (name, value) in [
            ("type", PROOF_TYPE),
            ("cryptosuite", CRYPTOSUITE),
            ("proofPurpose", "assertionMethod"),
        ] {
            proof.insert(name.to_string(), Json::from(value));
        }
        proof.extend(options.clone());
        let document = Secured::of(unsecured).document;
        let statements = statements(&document)?;
        let header = header_under(document.get("@context"), &proof)?;
        let signature =
            bbs::sign(secret, public, &header, &messages(&statements))?;
        let value = format!("u{}", crate::b64::encode(&signature));
        proof.insert("proofValue".to_string(), Json::String(value));
        Ok((with_proof(Some(document), proof), statements))
    }

    /// `legacyVerifyBase()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn verify_base(secured: &Json, public: &[u8]) -> bool {
        let secured = Secured::of(secured);
        let check = || -> CryptoResult<bool> {
            let statements = statements(&secured.document)?;
            let context = secured.document.get("@context");
            let header = header_under(context, &secured.proof)?;
            let signature = proof_bytes(CRYPTOSUITE, secured.value())?;
            Ok(bbs::verify_signature(
                public,
                &signature,
                &header,
                &messages(&statements),
            ))
        };
        check().unwrap_or_else(|e| {
            tracing::debug!(error = %e, "no legacy credential");
            false
        })
    }

    /// `legacyVerifyDerived()`: the statements shown, and the place each
    /// has in the credential.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn verify_derived(
        public: &[u8],
        proof: &[u8],
        header: &[u8],
        presentation_header: &[u8],
        disclosed: &[String],
        indexes: &[usize],
    ) -> bool {
        let mut indexes = indexes.to_vec();
        indexes.sort_unstable();
        bbs::verify_proof(
            public,
            proof,
            header,
            presentation_header,
            &messages(disclosed),
            &indexes,
        )
    }
}
