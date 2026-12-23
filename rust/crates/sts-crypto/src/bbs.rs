// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `bbs2023.js`'s signature: BBS over BLS12-381 with SHA-256
//! (draft-irtf-cfrg-bbs-signatures), which signs a list of messages once and
//! lets the holder prove any of them without the others.
//!
//! The pairing arithmetic is `zkryptium`'s and none is written here. OpenSSL
//! has none, which is why this is the one signature that is not its; the
//! blinding scalars of a proof come from that library's generator, seeded
//! by the operating system.
//!
//! **ONE MESSAGE COSTS ONE HASH TO THE CURVE** before anything can be
//! checked, and a proof says for itself how many there were, so a proof or
//! a document of more than [`MAX_MESSAGES`] is refused first.

use zkryptium::bbsplus::keys::{BBSplusPublicKey, BBSplusSecretKey};
use zkryptium::keys::pair::KeyPair;
use zkryptium::schemes::algorithms::BbsBls12381Sha256;
use zkryptium::schemes::generics::{PoKSignature, Signature};

use crate::random::random_bytes;
use crate::{CryptoError, CryptoResult};

/// The most messages one signature covers.
pub const MAX_MESSAGES: usize = 4096;

/// A compressed G2 point.
pub const PUBLIC_KEY_LEN: usize = 96;

/// Bytes of a proof with nothing undisclosed, and of each undisclosed
/// message in it.
const PROOF_FLOOR: usize = 3 * 48 + 4 * 32;
const PROOF_SCALAR: usize = 32;

/// A BLS12-381 key pair. The secret half is not printed.
#[derive(Clone)]
pub struct BbsKeyPair {
    pub secret: Vec<u8>,
    pub public: Vec<u8>,
}

impl std::fmt::Debug for BbsKeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BbsKeyPair").finish_non_exhaustive()
    }
}

fn failed(what: &str, error: impl std::fmt::Debug) -> CryptoError {
    tracing::debug!(?error, what, "the BBS library refused");
    CryptoError::new(format!("BBS: {}.", what))
}

fn public_key(bytes: &[u8]) -> CryptoResult<BBSplusPublicKey> {
    BBSplusPublicKey::from_bytes(bytes)
        .map_err(|e| failed("not a BLS12-381 G2 public key", e))
}

fn counted(messages: usize) -> CryptoResult<()> {
    if messages > MAX_MESSAGES {
        return Err(CryptoError::new(format!(
            "BBS: {} messages; at most {} are signed or verified at once.",
            messages, MAX_MESSAGES
        )));
    }
    Ok(())
}

/// `generateKeyPair()`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn generate_key_pair() -> CryptoResult<BbsKeyPair> {
    let material = random_bytes(64)?;
    let pair = KeyPair::<BbsBls12381Sha256>::generate(&material, None, None)
        .map_err(|e| failed("no key pair could be made", e))?;
    Ok(BbsKeyPair {
        secret: pair.private_key().to_bytes().to_vec(),
        public: pair.public_key().to_bytes().to_vec(),
    })
}

/// `bbsKidOf()`: what names a key, in a DID document and in a proof.
#[tracing::instrument(level = "debug", skip_all)]
pub fn kid_of(public: &[u8]) -> String {
    let digest =
        crate::b64::encode(&crate::jws_alg::Hash::Sha256.digest(public));
    format!("bbs-{}", &digest[..22])
}

/// The public half of a secret key.
#[tracing::instrument(level = "debug", skip_all)]
pub fn public_key_of(secret: &[u8]) -> CryptoResult<Vec<u8>> {
    let secret = BBSplusSecretKey::from_bytes(secret)
        .map_err(|e| failed("not a BLS12-381 secret key", e))?;
    Ok(secret.public_key().to_bytes().to_vec())
}

/// `sign()`: 80 bytes over the header and the messages, in order.
#[tracing::instrument(level = "debug", skip_all)]
pub fn sign(
    secret: &[u8],
    public: &[u8],
    header: &[u8],
    messages: &[Vec<u8>],
) -> CryptoResult<Vec<u8>> {
    counted(messages.len())?;
    let secret = BBSplusSecretKey::from_bytes(secret)
        .map_err(|e| failed("not a BLS12-381 secret key", e))?;
    let signature = Signature::<BbsBls12381Sha256>::sign(
        Some(messages),
        &secret,
        &public_key(public)?,
        Some(header),
    )
    .map_err(|e| failed("the messages could not be signed", e))?;
    Ok(signature.to_bytes().to_vec())
}

/// `verifySignature()`. Anything malformed is `false`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn verify_signature(
    public: &[u8],
    signature: &[u8],
    header: &[u8],
    messages: &[Vec<u8>],
) -> bool {
    let check = || -> CryptoResult<()> {
        counted(messages.len())?;
        let bytes: &[u8; 80] = signature
            .try_into()
            .map_err(|e| failed("a signature is 80 bytes", e))?;
        Signature::<BbsBls12381Sha256>::from_bytes(bytes)
            .map_err(|e| failed("not a signature", e))?
            .verify(&public_key(public)?, Some(messages), Some(header))
            .map_err(|e| failed("the signature does not verify", e))
    };
    check().is_ok()
}

/// `deriveProof()`: that the holder has a signature over the messages, the
/// ones at `disclosed` (ascending) to be shown beside it.
#[tracing::instrument(level = "debug", skip_all)]
pub fn derive_proof(
    public: &[u8],
    signature: &[u8],
    header: &[u8],
    presentation_header: &[u8],
    messages: &[Vec<u8>],
    disclosed: &[usize],
) -> CryptoResult<Vec<u8>> {
    counted(messages.len())?;
    if disclosed.iter().any(|at| *at >= messages.len()) {
        return Err(CryptoError::new(
            "BBS: a disclosed index names no message.",
        ));
    }
    let proof = PoKSignature::<BbsBls12381Sha256>::proof_gen(
        &public_key(public)?,
        signature,
        Some(header),
        Some(presentation_header),
        Some(messages),
        Some(disclosed),
    )
    .map_err(|e| failed("no proof could be derived", e))?;
    Ok(proof.to_bytes())
}

/// `verifyProof()`: whether the proof holds for these messages at these
/// indexes. Anything malformed is `false`, and so are indexes that do not
/// ascend: the challenge is over them in the order given.
#[tracing::instrument(level = "debug", skip_all)]
pub fn verify_proof(
    public: &[u8],
    proof: &[u8],
    header: &[u8],
    presentation_header: &[u8],
    messages: &[Vec<u8>],
    indexes: &[usize],
) -> bool {
    let check = || -> CryptoResult<()> {
        let hidden = proof
            .len()
            .checked_sub(PROOF_FLOOR)
            .filter(|rest| rest % PROOF_SCALAR == 0)
            .map(|rest| rest / PROOF_SCALAR)
            .ok_or_else(|| failed("not the length of a proof", ()))?;
        counted(hidden + messages.len())?;
        if messages.len() != indexes.len()
            || indexes.windows(2).any(|pair| pair[0] >= pair[1])
            || indexes.iter().any(|at| *at >= hidden + messages.len())
        {
            return Err(failed("the indexes are not the messages'", ()));
        }
        PoKSignature::<BbsBls12381Sha256>::from_bytes(proof)
            .map_err(|e| failed("not a proof", e))?
            .proof_verify(
                &public_key(public)?,
                Some(messages),
                Some(indexes),
                Some(header),
                Some(presentation_header),
            )
            .map_err(|e| failed("the proof does not verify", e))
    };
    check().is_ok()
}
