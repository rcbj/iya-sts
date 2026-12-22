// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What PKINIT asks of the service beside [`super::PreauthRealm`]: whom a
//! certificate is trusted for, the KDC's own certificate, and the key
//! agreement `sts-crypto` has no door for.

use std::sync::Arc;

use sts_crypto::signer::{CryptoThreads, SigningKey};
use sts_crypto::{pq, CryptoError, CryptoResult};

use crate::kdc::ports::KdcFuture;
use crate::ports::Secret;

/// Why a certificate has no path to an anchor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathProblem {
    /// A signature on the way did not verify.
    pub bad_signature: bool,
    pub reason: String,
}

/// The register's word on which of this service's authorities signed a
/// certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuingAuthority {
    /// The use case of its Issuing CA: `tls-client`, `acme`, ….
    pub ca: String,
    /// The trust realm it belongs to.
    pub realm_id: String,
}

/// Why `pki.revocationCheck` refuses a certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevocationProblem {
    /// It is revoked; otherwise its status is not known.
    pub revoked: bool,
    pub why: String,
}

/// The person a certificate was issued to.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CertificatePerson {
    pub username: String,
    /// The trust realm they are of.
    pub realm_id: String,
    /// `stillHeld()`: it is on their entry now.
    pub held: bool,
    /// Who made its key, as its enrolment recorded it: `server` for this
    /// service, or empty.
    pub key_source: String,
}

/// What is known of the key's hardware.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HardwareEvidence {
    pub hardware: bool,
    pub smart_card: bool,
    /// Whether the smart-card logon purpose may stand for evidence.
    pub inference_allowed: bool,
    /// Why this is a card authentication key, which signs nobody in; empty
    /// where it is none.
    pub card_auth: String,
}

/// Trust in client certificates, for one trust realm.
pub trait ClientCertificates: Send + Sync {
    /// The `pkinit` truststore's anchors, as DER.
    fn anchors(&self) -> Vec<Vec<u8>>;
    /// The use cases of this realm's identity Issuing CAs.
    fn identity_cas(&self) -> Vec<String>;
    /// The path from a certificate to an anchor at an instant, both ends in
    /// it, the certificate first. It may go through what the client sent
    /// and through this realm's own Issuing CAs.
    fn path<'a>(
        &'a self,
        leaf: &'a [u8],
        others: &'a [Vec<u8>],
        now_ms: i64,
        skew_ms: i64,
    ) -> KdcFuture<'a, Result<Vec<Vec<u8>>, PathProblem>>;
    /// Which authority of this service signed the leaf, by the register of
    /// what they issued. `None` for any other, and when it cannot be read.
    fn issuer(
        &self,
        leaf: &[u8],
        chain: &[Vec<u8>],
    ) -> Option<IssuingAuthority>;
    /// The revocation verdict on a path that verified. A status that cannot
    /// be read is a problem.
    fn revocation<'a>(
        &'a self,
        leaf: &'a [u8],
        chain: &'a [Vec<u8>],
    ) -> KdcFuture<'a, Result<(), RevocationProblem>>;
    /// The person it was issued to; `None` for one issued to nobody. `Err`
    /// where the directory cannot say, and the certificate is refused.
    fn person(
        &self,
        leaf: &[u8],
        chain: &[Vec<u8>],
    ) -> Result<Option<CertificatePerson>, String>;
    fn evidence(&self, leaf: &[u8], username: &str) -> HardwareEvidence;
}

/// The certificate a KDC certificate is asked for with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KdcCertificateAsk {
    pub realm_id: String,
    /// What keeps two processes from superseding each other's.
    pub slot: String,
    /// The KRB5PrincipalName of its id-pkinit-san, as DER.
    pub principal_name: Vec<u8>,
    pub common_name: String,
    /// `krb5.pkinitKdcKeyAlgorithm`.
    pub key_algorithm: String,
}

/// A KDC certificate and the key it certifies.
#[derive(Debug, Clone)]
pub struct KdcCredential {
    pub certificate: Vec<u8>,
    /// Its issuers up to the Root, which is not among them.
    pub chain: Vec<Vec<u8>>,
    pub not_after_ms: i64,
    /// Signs by an awaitable operation, wherever the key is (D22).
    pub key: Arc<dyn SigningKey>,
}

/// `pki.issueKdcKeyPair()`.
pub trait KdcCertificateAuthority: Send + Sync {
    /// Makes a key and certifies it. **CPU WORK** (D22). `Err` says why
    /// not.
    fn issue<'a>(
        &'a self,
        ask: &'a KdcCertificateAsk,
    ) -> KdcFuture<'a, Result<KdcCredential, String>>;
}

/// The groups a client may agree on a key in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Group {
    P256,
    P384,
    P521,
    /// RFC 3526's group of this many bits.
    Modp(usize),
}

/// What one agreement came to.
#[derive(Debug, Clone)]
pub struct Agreed {
    /// The KDC's half: an uncompressed point, or `g^x mod p`.
    pub public: Vec<u8>,
    /// The shared secret, as long as the field or the modulus.
    pub secret: Secret<Vec<u8>>,
}

/// What an encapsulation came to.
#[derive(Debug, Clone)]
pub struct Encapsulated {
    pub ciphertext: Vec<u8>,
    pub secret: Secret<Vec<u8>>,
}

/// An ML-KEM shared secret's length.
const KEM_SECRET_BYTES: usize = 32;

/// Key agreement with an ephemeral key: **one key an agreement, never used
/// again**.
pub trait KeyAgreement: Send + Sync {
    /// The prime of an RFC 3526 group, whose generator is 2.
    fn prime(&self, bits: usize) -> Vec<u8>;
    /// Agrees with a client's public value. `None` where it is not a value
    /// of the group. **CPU WORK** (D22).
    fn agree<'a>(
        &'a self,
        group: Group,
        peer: &'a [u8],
    ) -> KdcFuture<'a, CryptoResult<Option<Agreed>>>;
    /// Encapsulates to an ML-KEM key. **CPU WORK** (D22), on the crypto
    /// threads.
    fn encapsulate<'a>(
        &'a self,
        threads: &'a dyn CryptoThreads,
        algorithm: &'static str,
        key: &'a [u8],
    ) -> KdcFuture<'a, CryptoResult<Encapsulated>> {
        let key = key.to_vec();
        Box::pin(async move {
            let mut both = threads
                .run(Box::new(move || {
                    let key = pq::public_from_raw(algorithm, &key)?;
                    let (ciphertext, secret) = pq::encapsulate(&key)?;
                    Ok([ciphertext, secret].concat())
                }))
                .await?;
            let at = both
                .len()
                .checked_sub(KEM_SECRET_BYTES)
                .ok_or_else(|| CryptoError::new("no shared secret"))?;
            let secret = Secret(both.split_off(at));
            Ok(Encapsulated {
                ciphertext: both,
                secret,
            })
        })
    }
}
