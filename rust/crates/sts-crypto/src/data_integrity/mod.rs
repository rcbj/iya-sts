// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The two W3C Data Integrity cryptosuites with selective disclosure:
//! [`bbs2023`] (`oid4vc/vc_bbs.ts`, and `bbs2023.js`'s older format) and
//! [`ecdsa_sd`] (`oid4vc/vc_ecdsa_sd.ts`), over what they share
//! ([`selective`]).
//!
//! The suites that sign a whole document are `sts-oid4vc`'s, over this
//! crate's signatures and [`crate::jsonld`].

pub mod bbs2023;
pub mod ecdsa_sd;
pub mod selective;

#[cfg(test)]
mod suite_tests;

use serde_json::{Map, Value as Json};

use crate::cbor::{self, Cbor};
use crate::jsonld::JsonLd;
use crate::jws_alg::Hash;
use crate::{CryptoError, CryptoResult};

/// The `type` every proof here has.
pub const PROOF_TYPE: &str = "DataIntegrityProof";

/// Whether a proof verified, and why or why not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    pub ok: bool,
    pub detail: String,
}

/// A secured document apart from its proof.
struct Secured {
    document: Json,
    proof: Map<String, Json>,
}

impl Secured {
    fn of(secured: &Json) -> Secured {
        let mut document = secured.as_object().cloned().unwrap_or_default();
        let proof = match document.shift_remove("proof") {
            Some(Json::Object(proof)) => proof,
            _ => Map::new(),
        };
        Secured {
            document: Json::Object(document),
            proof,
        }
    }

    fn is(&self, suite: &str) -> bool {
        self.proof.get("cryptosuite").and_then(Json::as_str) == Some(suite)
    }

    fn value(&self) -> Option<&str> {
        self.proof.get("proofValue").and_then(Json::as_str)
    }

    /// `document` with this proof, its value another one.
    fn reveal(self, document: Option<Json>, value: String) -> Json {
        let mut proof = self.proof;
        proof.insert("proofValue".to_string(), Json::String(value));
        with_proof(document, proof)
    }
}

fn with_proof(document: Option<Json>, proof: Map<String, Json>) -> Json {
    let mut out = match document {
        Some(Json::Object(map)) => map,
        _ => Map::new(),
    };
    out.insert("proof".to_string(), Json::Object(proof));
    Json::Object(out)
}

fn sha256(data: &[u8]) -> Vec<u8> {
    Hash::Sha256.digest(data)
}

/// `proofHash()`: the proof without its value, under the document's
/// context.
fn proof_hash(
    ld: &JsonLd,
    document: &Json,
    proof: &Map<String, Json>,
) -> CryptoResult<Vec<u8>> {
    let mut config = proof.clone();
    config.shift_remove("proofValue");
    let context = document.get("@context").ok_or_else(|| {
        CryptoError::new("Invalid JSON-LD syntax; @context must be an object.")
    })?;
    config.insert("@context".to_string(), context.clone());
    let (canonical, _) = ld.canonize(&Json::Object(config))?;
    Ok(sha256(canonical.as_bytes()))
}

/// `multibaseU()`: a `proofValue`'s bytes.
fn proof_bytes(suite: &str, value: Option<&str>) -> CryptoResult<Vec<u8>> {
    let alphabet = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'-';
    let body = value
        .and_then(|value| value.strip_prefix('u'))
        .filter(|body| body.bytes().all(alphabet))
        .ok_or_else(|| {
            let article = if suite.starts_with('e') { "an" } else { "a" };
            CryptoError::new(format!(
                "PROOF_VERIFICATION_ERROR: {} {} proofValue is multibase \
                 base64url-no-pad (\"u\").",
                article, suite
            ))
        })?;
    Ok(crate::sigstore::node_base64(body))
}

/// A proof value: three bytes of header, and CBOR.
fn proof_value(header: [u8; 3], parts: Vec<Cbor>) -> CryptoResult<String> {
    let mut out = header.to_vec();
    out.extend(cbor::encode(&Cbor::Array(parts))?);
    Ok(format!("u{}", crate::b64::encode(&out)))
}

/// The five components after a header, where there are five.
fn five_parts(bytes: &[u8]) -> CryptoResult<Option<[Cbor; 5]>> {
    Ok(match cbor::decode(bytes)? {
        Cbor::Array(parts) => parts.try_into().ok(),
        _ => None,
    })
}

fn bytes_of(item: &Cbor, length: Option<usize>) -> Option<Vec<u8>> {
    match item {
        Cbor::Bytes(bytes) if length.is_none_or(|n| n == bytes.len()) => {
            Some(bytes.clone())
        }
        _ => None,
    }
}

fn texts_of(item: &Cbor) -> Option<Vec<String>> {
    let Cbor::Array(list) = item else {
        return None;
    };
    list.iter()
        .map(|one| match one {
            Cbor::Text(text) => Some(text.clone()),
            _ => None,
        })
        .collect()
}
