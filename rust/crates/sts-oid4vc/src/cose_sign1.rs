// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `vc_status_codec.ts`'s COSE_Sign1 (RFC 9052), which a CWT status list
//! and an mdoc's IssuerAuth and DeviceSignature are.
//!
//! Three types keep the stages apart: an [`Unsigned`] structure has no
//! signature, a parsed one is private to [`verify`], and only [`verify`]
//! makes a [`Verified`], whose fields nothing else can set.

use sts_crypto::algorithms::{Registry, SignaturePolicy, Surface};
use sts_crypto::cose::{cose_sign1_verify, sig_structure, Sign1};
use sts_crypto::webauthn::{CoseKey, CoseOptions};

use crate::cbor::{decode, encode, Cbor};
use crate::ports::CoseSigner;
use crate::properties::TAG_COSE_SIGN1;
use crate::{VcError, VcResult};

/// The `alg` header parameter's label.
const ALG: i64 = 1;

/// An algorithm a COSE_Sign1 is signed with here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sign1Alg {
    pub id: i64,
    pub name: &'static str,
    /// The length of an ECDSA signature, r||s; `None` for another family.
    sig_bytes: Option<usize>,
}

/// `COSE_ALGS`: the registry's `cose.status` list, by name. The provisional
/// composite identifiers are in it.
fn algorithms() -> impl Iterator<Item = Sign1Alg> {
    let registry = Registry::get();
    registry
        .cose_ids("cose.status")
        .into_iter()
        .filter_map(move |id| {
            let row = registry.by_spelling(Surface::Cose, &id.to_string())?;
            let sig_bytes = row
                .engine(Surface::Jose)
                .filter(|_| row.family == "ec")
                .and_then(|engine| engine["sigBytes"].as_u64())
                .map(|n| n as usize);
            Some(Sign1Alg {
                id,
                name: row.id.as_str(),
                sig_bytes,
            })
        })
}

/// The names a COSE_Sign1 may be signed with, in the registry's order.
#[tracing::instrument(level = "debug")]
pub fn algorithm_names() -> Vec<&'static str> {
    algorithms().map(|alg| alg.name).collect()
}

fn unknown(alg: &str) -> VcError {
    VcError::new(format!(
        "COSE: algorithm {} is not one this service signs or verifies ({}).",
        alg,
        algorithm_names().join(", ")
    ))
}

/// The algorithm a name means.
#[tracing::instrument(level = "debug")]
pub fn algorithm(name: &str) -> VcResult<Sign1Alg> {
    algorithms()
        .find(|alg| alg.name == name)
        .ok_or_else(|| unknown(name))
}

/// A COSE_Sign1 before its signature.
#[derive(Debug, Clone)]
pub struct Unsigned {
    alg: Sign1Alg,
    protected: Vec<u8>,
    unprotected: Vec<(Cbor, Cbor)>,
    payload: Vec<u8>,
}

impl Unsigned {
    /// `coseSetup()`: `alg` is the first member of the protected header,
    /// whatever `protected` says of it.
    #[tracing::instrument(level = "debug", skip_all, fields(alg))]
    pub fn new(
        alg: &str,
        protected: Vec<(Cbor, Cbor)>,
        unprotected: Vec<(Cbor, Cbor)>,
        payload: Vec<u8>,
    ) -> VcResult<Unsigned> {
        let alg = algorithm(alg)?;
        let mut header = vec![(Cbor::Int(ALG), Cbor::Int(alg.id))];
        header.extend(
            protected
                .into_iter()
                .filter(|(label, _)| *label != Cbor::Int(ALG)),
        );
        Ok(Unsigned {
            alg,
            protected: encode(&Cbor::Map(header))?,
            unprotected,
            payload,
        })
    }

    #[tracing::instrument(level = "trace", skip_all)]
    pub fn alg(&self) -> Sign1Alg {
        self.alg
    }

    /// The Sig_structure (RFC 9052 section 4.4).
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn to_be_signed(&self) -> Vec<u8> {
        sig_structure(&self.protected, &[], &self.payload)
    }

    /// `coseAssemble()`: the untagged structure, as an mdoc embeds it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn with_signature(self, signature: Vec<u8>) -> Cbor {
        Cbor::Array(vec![
            Cbor::Bytes(self.protected),
            Cbor::Map(self.unprotected),
            Cbor::Bytes(self.payload),
            Cbor::Bytes(signature),
        ])
    }

    /// `coseSign1SignAsync()`: signed, still untagged. CPU work, or another
    /// machine's, in the signer.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn sign(self, signer: &dyn CoseSigner) -> VcResult<Cbor> {
        let signature = signer
            .sign(self.alg.id, &self.protected, &self.payload)
            .await?;
        Ok(self.with_signature(signature))
    }
}

/// A COSE_Sign1 as COSE_Sign1_Tagged bytes.
#[tracing::instrument(level = "debug", skip_all)]
pub fn tagged(signed: Cbor) -> VcResult<Vec<u8>> {
    Ok(encode(&Cbor::tagged(TAG_COSE_SIGN1, signed))?)
}

/// A COSE_Sign1 whose signature verified.
#[derive(Debug, Clone, PartialEq)]
pub struct Verified {
    alg: &'static str,
    protected: Cbor,
    unprotected: Cbor,
    payload: Vec<u8>,
}

impl Verified {
    /// The algorithm's name.
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn alg(&self) -> &'static str {
        self.alg
    }

    #[tracing::instrument(level = "trace", skip_all)]
    pub fn protected(&self) -> &Cbor {
        &self.protected
    }

    /// NOT covered by the signature (RFC 9052 section 3).
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn unprotected(&self) -> &Cbor {
        &self.unprotected
    }

    #[tracing::instrument(level = "trace", skip_all)]
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }
}

struct Parsed<'a> {
    alg: Sign1Alg,
    protected_bytes: &'a [u8],
    protected: Cbor,
    unprotected: &'a Cbor,
    payload: &'a [u8],
    signature: &'a [u8],
}

/// The algorithm a protected header names: an identifier, or a name in
/// text.
fn named(alg: Option<&Cbor>) -> VcResult<Sign1Alg> {
    match alg {
        Some(Cbor::Int(id)) => algorithms()
            .find(|one| one.id == *id)
            .ok_or_else(|| unknown(&id.to_string())),
        Some(Cbor::Text(name)) => algorithm(name),
        None => Err(unknown("undefined")),
        Some(_) => Err(unknown("of another type")),
    }
}

/// `coseParse()`: every check that needs no key, in Node's order.
fn parse<'a>(item: &'a Cbor, allowed: &[&str]) -> VcResult<Parsed<'a>> {
    let parts = item
        .as_tag()
        .filter(|tagged| tagged.tag == TAG_COSE_SIGN1)
        .and_then(|tagged| tagged.value.as_array())
        .filter(|parts| parts.len() == 4)
        .ok_or_else(|| {
            VcError::new("COSE: not a COSE_Sign1_Tagged (tag 18) structure.")
        })?;
    let shape =
        || VcError::new("COSE: a COSE_Sign1 is [bstr, map, bstr, bstr].");
    let protected_bytes = parts[0].as_bytes().ok_or_else(shape)?;
    let unprotected = Some(&parts[1])
        .filter(|header| header.as_map().is_some())
        .ok_or_else(shape)?;
    let payload = parts[2].as_bytes().ok_or_else(shape)?;
    let signature = parts[3].as_bytes().ok_or_else(shape)?;
    let protected = if protected_bytes.is_empty() {
        Cbor::Map(Vec::new())
    } else {
        decode(protected_bytes)?
    };
    if protected.as_map().is_none() {
        return Err(VcError::new("COSE: the protected header is not a map."));
    }
    if allowed.is_empty() {
        return Err(VcError::new(
            "COSE: the caller must name the acceptable algorithms (RFC 8725 \
             section 3.1, read for COSE).",
        ));
    }
    if unprotected.at(ALG).is_some() {
        return Err(VcError::new(
            "COSE: the algorithm must be in the protected header.",
        ));
    }
    let alg = named(protected.at(ALG))?;
    if !allowed.contains(&alg.name) {
        return Err(VcError::new(format!(
            "COSE: signed with {}, and only {} accepted here.",
            alg.name,
            allowed.join(", ")
        )));
    }
    if let Some(length) = alg.sig_bytes.filter(|n| *n != signature.len()) {
        return Err(VcError::new(format!(
            "COSE: an {} signature is {} bytes; this is {}.",
            alg.name,
            length,
            signature.len()
        )));
    }
    Ok(Parsed {
        alg,
        protected_bytes,
        protected,
        unprotected,
        payload,
        signature,
    })
}

/// What a signature is checked against.
pub struct Check<'a> {
    pub key: CoseKey<'a>,
    /// The algorithms this caller accepts, by name. An empty list accepts
    /// nothing.
    pub algorithms: &'a [&'a str],
    /// The mode's RSA floor.
    pub options: &'a CoseOptions,
    /// The realm's `cose` accept list.
    pub policy: &'a dyn SignaturePolicy,
}

/// `coseSign1Verify()`: a COSE_Sign1_Tagged. CPU work.
#[tracing::instrument(level = "debug", skip_all)]
pub fn verify(bytes: &[u8], check: Check) -> VcResult<Verified> {
    let item = decode(bytes)?;
    let parsed = parse(&item, check.algorithms)?;
    let message = Sign1 {
        protected: parsed.protected_bytes,
        payload: parsed.payload,
        external: &[],
    };
    let ok = cose_sign1_verify(
        parsed.alg.id,
        check.key,
        &message,
        parsed.signature,
        check.options,
        check.policy,
    )?;
    if !ok {
        return Err(VcError::new(format!(
            "COSE: the {} signature does not verify.",
            parsed.alg.name
        )));
    }
    Ok(Verified {
        alg: parsed.alg.name,
        payload: parsed.payload.to_vec(),
        unprotected: parsed.unprotected.clone(),
        protected: parsed.protected,
    })
}
