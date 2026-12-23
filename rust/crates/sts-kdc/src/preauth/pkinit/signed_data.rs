// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The CMS SignedData of PKINIT, read, verified and written
//! (`common/crypto.js` section 16).
//!
//! **A signature is checked with a certificate that was validated and bound
//! to its client, and with no other**: [`SignedData::prove`] takes a
//! [`ValidatedCertificate`], and what it gives back is the only thing a
//! ticket is issued for.

use serde_json::Value as Json;
use sts_core::errors::{codes, ErrorCode};
use sts_crypto::algorithms::{Registry, Surface};
use sts_crypto::der_lite::{
    context, null, octet_string, oid, sequence, small_integer, tlv,
};
use sts_crypto::jws_alg::Hash;
use sts_crypto::pq_x509;
use sts_crypto::raw_sig::{
    public_key_from_spki, verify_raw_signature, EcdsaEncoding, RawFamily,
    RawHash, RawScheme,
};
use sts_crypto::signer::SignatureScheme;
use sts_crypto::{CryptoError, CryptoResult};
use sts_kerberos::primitives::equal_constant_time;
use sts_pki::x509::read::Certificate;

use super::ber::{Ber, INTEGER, SEQUENCE, SET};
use super::certificate::{
    PresentedCertificate, ProvenCertificate, ValidatedCertificate,
};
use super::ports::KdcCredential;

const SIGNED_DATA: &str = "1.2.840.113549.1.7.2";
const CONTENT_TYPE: &str = "1.2.840.113549.1.9.3";
const MESSAGE_DIGEST: &str = "1.2.840.113549.1.9.4";
const ALGORITHM_PROTECTION: &str = "1.2.840.113549.1.9.52";
/// `id-pkinit-authData`.
pub const AUTH_DATA: &str = "1.3.6.1.5.2.3.1";
/// `id-pkinit-DHKeyData`.
pub const DH_KEY_DATA: &str = "1.3.6.1.5.2.3.2";
/// `id-pkinit-KEMKeyData`.
pub const KEM_KEY_DATA: &str = "1.3.6.1.5.2.3.7";
const SHA256: &str = "2.16.840.1.101.3.4.2.1";
const SHA384: &str = "2.16.840.1.101.3.4.2.2";
const SHA512: &str = "2.16.840.1.101.3.4.2.3";
const SET_TAG: u8 = 0x31;

/// A digest a signature may be over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Digest {
    oid: &'static str,
    id: &'static str,
    label: &'static str,
    hash: Hash,
    raw: RawHash,
}

const DIGESTS: [Digest; 3] = [
    Digest {
        oid: SHA256,
        id: "sha256",
        label: "SHA-256",
        hash: Hash::Sha256,
        raw: RawHash::Sha256,
    },
    Digest {
        oid: SHA384,
        id: "sha384",
        label: "SHA-384",
        hash: Hash::Sha384,
        raw: RawHash::Sha384,
    },
    Digest {
        oid: SHA512,
        id: "sha512",
        label: "SHA-512",
        hash: Hash::Sha512,
        raw: RawHash::Sha512,
    },
];

/// `pkinitDigestAlgorithms()`: the digests accepted, as
/// AlgorithmIdentifiers.
#[tracing::instrument(level = "debug", skip_all)]
pub fn digest_algorithms() -> CryptoResult<Vec<Vec<u8>>> {
    DIGESTS.iter().map(|d| algorithm(d.oid)).collect()
}

/// Whom a SignerInfo says signed.
#[derive(Debug, Clone, PartialEq, Eq)]
enum SignerId {
    SubjectKeyIdentifier(Vec<u8>),
    /// The issuer's Name and the serial INTEGER, each whole.
    IssuerAndSerial(Vec<u8>, Vec<u8>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Protection {
    Absent,
    Once(Vec<u8>),
    Repeated,
}

/// A SignerInfo as it arrived.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Signer {
    sid: SignerId,
    digest: String,
    digest_has_parameters: bool,
    /// The signed attributes' whole encoding, tag included.
    signed_attributes: Option<Vec<u8>>,
    content_type: Option<String>,
    message_digest: Option<Vec<u8>>,
    protection: Protection,
    algorithm: String,
    algorithm_has_parameters: bool,
    signature: Vec<u8>,
}

/// A SignedData as it arrived. Nothing in it is believed yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedData {
    pub content_type: String,
    pub content: Vec<u8>,
    certificates: Vec<PresentedCertificate>,
    signers: Vec<Signer>,
}

/// Why a signature does not count.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CmsRefusal {
    pub error_code: ErrorCode,
    /// It is the digest: the reply names the ones accepted.
    pub digest: bool,
    pub why: String,
}

fn bad(why: impl Into<String>) -> CmsRefusal {
    CmsRefusal {
        error_code: codes::STS_KRB_0192,
        digest: false,
        why: why.into(),
    }
}

fn bad_digest(why: impl Into<String>) -> CmsRefusal {
    CmsRefusal {
        error_code: codes::STS_KRB_0191,
        digest: true,
        why: why.into(),
    }
}

fn malformed(what: &str) -> CryptoError {
    CryptoError::new(format!("pkinit: {what}"))
}

const NOT_WELL_FORMED: &str = "the SignedData is not well formed";

fn read_signer(info: &Ber<'_>) -> CryptoResult<Signer> {
    let wrong = || malformed(NOT_WELL_FORMED);
    let f = &info.kids;
    let sid = f.get(1).ok_or_else(wrong)?;
    let sid = if sid.is_context(0) {
        SignerId::SubjectKeyIdentifier(sid.octets())
    } else {
        match sid.kids.as_slice() {
            [issuer, serial, ..] => SignerId::IssuerAndSerial(
                issuer.raw.to_vec(),
                serial.raw.to_vec(),
            ),
            _ => return Err(wrong()),
        }
    };
    let digest = f.get(2).ok_or_else(wrong)?;
    let mut out = Signer {
        sid,
        digest: digest.algorithm().unwrap_or_default(),
        digest_has_parameters: digest.kids.len() > 1,
        signed_attributes: None,
        content_type: None,
        message_digest: None,
        protection: Protection::Absent,
        algorithm: String::new(),
        algorithm_has_parameters: false,
        signature: Vec::new(),
    };
    let mut at = 3;
    if let Some(attributes) = f.get(at).filter(|one| one.is_context(0)) {
        out.signed_attributes = Some(attributes.raw.to_vec());
        for attribute in &attributes.kids {
            let [kind, values, ..] = attribute.kids.as_slice() else {
                return Err(wrong());
            };
            let [value] = values.kids.as_slice() else {
                return Err(malformed(&format!(
                    "a signed attribute has {} values",
                    values.kids.len()
                )));
            };
            match kind.oid().as_deref() {
                Some(CONTENT_TYPE) => out.content_type = value.oid(),
                Some(MESSAGE_DIGEST) => {
                    out.message_digest = Some(value.octets());
                }
                Some(ALGORITHM_PROTECTION) => {
                    out.protection = match out.protection {
                        Protection::Absent => {
                            Protection::Once(value.raw.to_vec())
                        }
                        _ => Protection::Repeated,
                    };
                }
                _ => {}
            }
        }
        at += 1;
    }
    let algorithm = f.get(at).ok_or_else(wrong)?;
    out.algorithm = algorithm.algorithm().unwrap_or_default();
    out.algorithm_has_parameters = algorithm.kids.len() > 1;
    out.signature = f.get(at + 1).map(Ber::octets).unwrap_or_default();
    Ok(out)
}

impl SignedData {
    /// `pkinitReadSignedData()`: a ContentInfo holding one.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn read(bytes: &[u8]) -> CryptoResult<SignedData> {
        let wrong = || malformed(NOT_WELL_FORMED);
        let info = Ber::one(bytes)
            .ok_or_else(|| malformed("the ContentInfo is not one BER value"))?;
        let signed = match info.kids.as_slice() {
            [kind, held, ..]
                if info.is(SEQUENCE)
                    && kind.oid().as_deref() == Some(SIGNED_DATA)
                    && held.is_context(0) =>
            {
                held.kids.first()
            }
            _ => {
                return Err(malformed(
                    "the ContentInfo does not hold a SignedData",
                ))
            }
        };
        let signed = &signed.ok_or_else(wrong)?.kids;
        let encap = signed.get(2).ok_or_else(wrong)?;
        let content_type = encap.algorithm().ok_or_else(wrong)?;
        let content = encap
            .kids
            .get(1)
            .filter(|one| one.is_context(0))
            .and_then(|one| one.kids.first())
            .map(Ber::octets)
            .unwrap_or_default();
        let mut at = 3;
        let mut certificates = Vec::new();
        if let Some(set) = signed.get(at).filter(|one| one.is_context(0)) {
            certificates = set
                .kids
                .iter()
                .filter(|one| one.is(SEQUENCE))
                .map(|one| PresentedCertificate::new(one.raw))
                .collect();
            at += 1;
        }
        if signed.get(at).is_some_and(|one| one.is_context(1)) {
            at += 1;
        }
        let signers = signed
            .get(at)
            .filter(|one| one.is(SET) && signed.len() == at + 1)
            .ok_or_else(wrong)?;
        Ok(SignedData {
            content_type,
            content,
            certificates,
            signers: signers
                .kids
                .iter()
                .map(read_signer)
                .collect::<CryptoResult<_>>()?,
        })
    }

    /// Neither a signature nor a certificate: an anonymous client's.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn unsigned(&self) -> bool {
        self.signers.is_empty() && self.certificates.is_empty()
    }

    /// The one SignerInfo there may be.
    fn signer(&self) -> Result<&Signer, CmsRefusal> {
        match self.signers.as_slice() {
            [one] => Ok(one),
            all => Err(bad(format!(
                "the SignedData has {} SignerInfos; RFC 4556 section 3.2.1 \
                 item 4 requires one",
                all.len()
            ))),
        }
    }

    /// The certificate the first signer names, and the others sent.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn presented(
        &self,
    ) -> Option<(&PresentedCertificate, Vec<&PresentedCertificate>)> {
        let signer = self.signers.first()?;
        let at = self
            .certificates
            .iter()
            .position(|one| identifies(&signer.sid, one.der()))?;
        let mut others: Vec<_> = self.certificates.iter().collect();
        let leaf = others.remove(at);
        Some((leaf, others))
    }

    /// `pkinitVerifySignedData()`: the content is signed by the key of THIS
    /// certificate. `post_quantum` is `keys.postQuantumSigning`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn prove(
        &self,
        certificate: ValidatedCertificate,
        post_quantum: bool,
    ) -> Result<ProvenCertificate, CmsRefusal> {
        let signer = self.signer()?;
        if !identifies(&signer.sid, certificate.der()) {
            return Err(bad(
                "the SignerInfo names another certificate than the one \
                 validated",
            ));
        }
        self.verify(signer, certificate.der(), post_quantum)?;
        Ok(ProvenCertificate::of(certificate))
    }

    fn verify(
        &self,
        signer: &Signer,
        certificate: &[u8],
        post_quantum: bool,
    ) -> Result<(), CmsRefusal> {
        let Some(digest) = DIGESTS.iter().find(|d| d.oid == signer.digest)
        else {
            return Err(bad_digest(format!(
                "the AuthPack is signed over {}; this KDC accepts SHA-256, \
                 SHA-384 and SHA-512",
                match signer.digest.as_str() {
                    "1.3.14.3.2.26" => "SHA-1".to_string(),
                    "1.2.840.113549.2.5" => "MD5".to_string(),
                    other => format!("an unknown digest ({other})"),
                }
            )));
        };
        let row = Registry::get()
            .by_spelling(Surface::Cms, &signer.algorithm)
            .and_then(|row| row.engine(Surface::Cms));
        let spki = Certificate::from_der(certificate)
            .map_err(|e| {
                bad(format!("the signer's certificate does not read: {e}"))
            })?
            .spki;
        match row.map(|row| (row, word(row, "key"))) {
            Some((row, "composite")) => {
                self.verify_composite(signer, digest, row, &spki, post_quantum)
            }
            Some((row, "pq")) => {
                self.verify_ml_dsa(signer, digest, word(row, "alg"), &spki)
            }
            found => {
                let kind = key_kind(&spki);
                let family = match kind.as_str() {
                    "rsa" => RawFamily::RsaPkcs1,
                    _ => RawFamily::Ecdsa,
                };
                let agrees = found.is_some_and(|(row, key)| {
                    key == kind
                        && matches!(key, "rsa" | "ec")
                        && row["digest"]
                            .as_str()
                            .is_none_or(|named| named == digest.id)
                });
                if !agrees {
                    return Err(bad(format!(
                        "the signature algorithm ({}) is not one this KDC \
                         verifies, or does not agree with the digest or \
                         with the {} key in the signer's certificate",
                        signer.algorithm,
                        if kind.is_empty() { "unreadable" } else { &kind }
                    )));
                }
                let signed = self.signed_bytes(signer, digest, "AuthPack")?;
                let scheme = RawScheme::new(family, Some(digest.raw))
                    .with_encoding(EcdsaEncoding::Der);
                let key = public_key_from_spki(&spki);
                if verify_raw_signature(
                    &scheme,
                    &key,
                    &signed,
                    &signer.signature,
                ) {
                    return Ok(());
                }
                Err(bad(
                    "the signature over the AuthPack does not verify with \
                     the signer's certificate",
                ))
            }
        }
    }

    /// The bytes a signature is over: the signed attributes, which name
    /// this content's type and digest.
    fn signed_bytes(
        &self,
        signer: &Signer,
        digest: &Digest,
        what: &str,
    ) -> Result<Vec<u8>, CmsRefusal> {
        let attributes = signer
            .signed_attributes
            .as_ref()
            .filter(|_| {
                signer.content_type.as_ref() == Some(&self.content_type)
            })
            .ok_or_else(|| {
                bad(format!(
                    "the SignedData carries no content-type signed \
                     attribute naming its content ({})",
                    self.content_type
                ))
            })?;
        let computed = digest.hash.digest(&self.content);
        if !signer
            .message_digest
            .as_ref()
            .is_some_and(|given| equal_constant_time(given, &computed))
        {
            return Err(bad(format!(
                "the message-digest signed attribute is not the {} of the \
                 {what}",
                digest.label
            )));
        }
        // Signed as the SET OF they are, not under the tag they are sent
        // with (RFC 5652 section 5.4).
        let mut signed = attributes.clone();
        signed[0] = SET_TAG;
        Ok(signed)
    }

    /// RFC 9882.
    fn verify_ml_dsa(
        &self,
        signer: &Signer,
        digest: &Digest,
        name: &str,
        spki: &[u8],
    ) -> Result<(), CmsRefusal> {
        let accepted: &[&str] = match name {
            "ML-DSA-44" => &["sha256", "sha384", "sha512"],
            "ML-DSA-65" => &["sha384", "sha512"],
            _ => &["sha512"],
        };
        if !accepted.contains(&digest.id) {
            return Err(bad_digest(format!(
                "{name} accepts {} as the CMS message-digest when signed \
                 attributes are present (RFC 9882 Table 1); this SignerInfo \
                 names {}",
                accepted.join(", "),
                digest.label
            )));
        }
        let signed = self.signed_bytes(signer, digest, "signed content")?;
        let Some((_, public)) =
            pq_x509::decode_spki(spki).filter(|(alg, _)| alg.id == name)
        else {
            return Err(bad(format!(
                "the signer's certificate does not carry an {name} public \
                 key"
            )));
        };
        if verifies(name, &signer.signature, &signed, &public) {
            return Ok(());
        }
        Err(bad(
            "the ML-DSA signature over the signed attributes does not \
             verify with the signer's certificate",
        ))
    }

    /// RFC 10082's composites.
    fn verify_composite(
        &self,
        signer: &Signer,
        digest: &Digest,
        row: &Json,
        spki: &[u8],
        post_quantum: bool,
    ) -> Result<(), CmsRefusal> {
        let (label, id) = (word(row, "label"), word(row, "pki"));
        if !post_quantum {
            return Err(CmsRefusal {
                error_code: codes::STS_KRB_0271,
                digest: false,
                why: format!(
                    "a {label} signature is not accepted while \
                     keys.postQuantumSigning is off"
                ),
            });
        }
        if signer.algorithm_has_parameters {
            return Err(bad(format!(
                "the {label} signatureAlgorithm carries parameters, which \
                 RFC 10082 section 2 requires absent"
            )));
        }
        if digest.id != word(row, "digest") || signer.digest_has_parameters {
            return Err(bad_digest(format!(
                "{label} requires SHA-512, parameters omitted, as the \
                 SignerInfo digestAlgorithm (RFC 10082 section 3.4, Table \
                 1); this one names {}{}",
                digest.label,
                if signer.digest_has_parameters {
                    " with parameters"
                } else {
                    ""
                }
            )));
        }
        if signer.signed_attributes.is_none() {
            return Err(bad("the SignerInfo carries no signed attributes"));
        }
        let signed = self.signed_bytes(signer, digest, "signed content")?;
        if !protection_agrees(signer) {
            return Err(bad(
                "the CMSAlgorithmProtection signed attribute does not name \
                 this SignerInfo's digest and signature algorithms (RFC \
                 6211 section 3)",
            ));
        }
        let Some((_, public)) =
            pq_x509::decode_spki(spki).filter(|(alg, _)| alg.id == id)
        else {
            return Err(bad(format!(
                "the signer's certificate does not carry a {label} public \
                 key"
            )));
        };
        if verifies(id, &signer.signature, &signed, &public) {
            return Ok(());
        }
        Err(bad(format!(
            "the {label} signature does not verify with the signer's \
             certificate: both halves must"
        )))
    }
}

fn verifies(id: &str, sig: &[u8], signed: &[u8], public: &[u8]) -> bool {
    pq_x509::verify(id, sig, signed, public).unwrap_or_else(|e| {
        tracing::debug!("Caught in verifies(): {e}");
        false
    })
}

fn word<'a>(row: &'a Json, name: &str) -> &'a str {
    row[name].as_str().unwrap_or_default()
}

/// The kind of a certificate's key, by what its SubjectPublicKeyInfo calls
/// it: an RSASSA-PSS key makes no PKCS #1 v1.5 signature.
fn key_kind(spki: &[u8]) -> String {
    let named = Ber::one(spki)
        .and_then(|one| one.kids.first().and_then(Ber::algorithm));
    match named.as_deref() {
        Some("1.2.840.113549.1.1.1") => "rsa".to_string(),
        Some("1.2.840.113549.1.1.10") => "rsa-pss".to_string(),
        Some("1.2.840.10045.2.1") => "ec".to_string(),
        Some("1.3.101.112") => "ed25519".to_string(),
        Some("1.3.101.113") => "ed448".to_string(),
        _ => pq_x509::decode_spki(spki)
            .map(|(alg, _)| alg.id.to_ascii_lowercase())
            .unwrap_or_default(),
    }
}

fn identifies(sid: &SignerId, der: &[u8]) -> bool {
    let certificate = match Certificate::from_der(der) {
        Ok(certificate) => certificate,
        Err(e) => {
            tracing::debug!("Caught in identifies(): {e}");
            return false;
        }
    };
    match sid {
        SignerId::SubjectKeyIdentifier(id) => certificate
            .extension("2.5.29.14")
            .and_then(|ext| Ber::one(&ext.value).map(|v| v.octets()))
            .is_some_and(|held| !id.is_empty() && held == *id),
        SignerId::IssuerAndSerial(issuer, serial) => {
            certificate.issuer_der == *issuer
                && tlv(INTEGER as u8, &certificate.serial) == *serial
        }
    }
}

/// `cmsAlgorithmProtectionAgrees()`, or there is none.
fn protection_agrees(signer: &Signer) -> bool {
    let raw = match &signer.protection {
        Protection::Absent => return true,
        Protection::Repeated => return false,
        Protection::Once(raw) => raw,
    };
    let Some(value) = Ber::one(raw).filter(|one| one.is(SEQUENCE)) else {
        return false;
    };
    matches!(value.kids.as_slice(), [digest, signature]
        if digest.is(SEQUENCE)
            && digest.algorithm().as_ref() == Some(&signer.digest)
            && signature.is_context(1)
            && signature.algorithm().as_ref() == Some(&signer.algorithm))
}

// ---- Writing one ----------------------------------------------------------

fn algorithm(dotted: &str) -> CryptoResult<Vec<u8>> {
    Ok(sequence(&[oid(dotted)?]))
}

/// DER's SET OF: in the order of the encodings.
fn set_of(mut elements: Vec<Vec<u8>>) -> Vec<u8> {
    elements.sort();
    tlv(SET_TAG, &elements.concat())
}

fn attribute(kind: &str, value: Vec<u8>) -> CryptoResult<Vec<u8>> {
    Ok(sequence(&[oid(kind)?, set_of(vec![value])]))
}

/// How a key signs a SignedData here.
struct Signing {
    scheme: SignatureScheme,
    algorithm: Vec<u8>,
    digest: &'static Digest,
    /// RFC 6211's attribute, which a composite's signature carries.
    protection: Option<Vec<u8>>,
}

/// By the certificate's key: RSA with SHA-256, ECDSA with its curve's
/// digest, ML-DSA and the composites with SHA-512.
fn signing_of(spki: &[u8], post_quantum: bool) -> CryptoResult<Signing> {
    let key = public_key_from_spki(spki);
    let plain = |jose: &str, sig: &str, digest| -> CryptoResult<Signing> {
        Ok(Signing {
            scheme: SignatureScheme::x509(jose)?,
            algorithm: algorithm(sig)?,
            digest,
            protection: None,
        })
    };
    match (key.kind, key.curve.as_str(), key.pq_algorithm) {
        ("rsa", ..) => Ok(Signing {
            algorithm: sequence(&[oid("1.2.840.113549.1.1.1")?, null()]),
            ..plain("RS256", "1.2.840.113549.1.1.1", &DIGESTS[0])?
        }),
        ("ec", "prime256v1", _) => {
            plain("ES256", "1.2.840.10045.4.3.2", &DIGESTS[0])
        }
        ("ec", "secp384r1", _) => {
            plain("ES384", "1.2.840.10045.4.3.3", &DIGESTS[1])
        }
        ("pq", _, Some(id)) => {
            let row = Registry::get().rows().iter().find_map(|row| {
                let engine = row.engine(Surface::Cms)?;
                let named = match word(engine, "key") {
                    "pq" => word(engine, "alg"),
                    "composite" => word(engine, "pki"),
                    _ => return None,
                };
                (named == id)
                    .then(|| (row.spelled(Surface::Cms), engine.clone()))
            });
            let Some((Some(sig), engine)) = row else {
                return Err(malformed(&format!(
                    "a KDC does not sign with {id}"
                )));
            };
            let composite = word(&engine, "key") == "composite";
            if composite && !post_quantum {
                return Err(CryptoError::new(format!(
                    "cms: a {} signature is not made while \
                     keys.postQuantumSigning is off",
                    word(&engine, "label")
                )));
            }
            let mut out = plain(word(&engine, "alg"), &sig, &DIGESTS[2])?;
            if composite {
                out.protection = Some(sequence(&[
                    algorithm(SHA512)?,
                    context(1, true, &oid(&sig)?),
                ]));
            }
            Ok(out)
        }
        (kind, curve, _) => Err(malformed(&format!(
            "a KDC signs with RSA, or with ECDSA on P-256 or P-384, not \
             {kind} {curve}"
        ))),
    }
}

/// `pkinitSignedData()`: content signed by the KDC's key, its certificate
/// and the issuers up to the Root beside it.
///
/// **CPU WORK** (D22), awaited: the key signs wherever it is.
#[tracing::instrument(level = "debug", skip_all)]
pub async fn sign(
    content_type: &str,
    content: &[u8],
    credential: &KdcCredential,
    post_quantum: bool,
) -> CryptoResult<Vec<u8>> {
    let certificate = Certificate::from_der(&credential.certificate)
        .map_err(|e| malformed(&e.to_string()))?;
    let signing = signing_of(&certificate.spki, post_quantum)?;
    let digest = signing.digest;
    let mut attributes = vec![
        attribute(CONTENT_TYPE, oid(content_type)?)?,
        attribute(MESSAGE_DIGEST, octet_string(&digest.hash.digest(content)))?,
    ];
    if let Some(protection) = signing.protection {
        attributes.push(attribute(ALGORITHM_PROTECTION, protection)?);
    }
    let attributes = set_of(attributes);
    let signature = credential.key.sign(signing.scheme, &attributes).await?;
    // Sent under [0], signed as a SET.
    let mut sent = attributes;
    sent[0] = 0xa0;
    let signer = sequence(&[
        small_integer(1),
        sequence(&[
            certificate.issuer_der.clone(),
            tlv(INTEGER as u8, &certificate.serial),
        ]),
        algorithm(digest.oid)?,
        sent,
        signing.algorithm,
        octet_string(&signature),
    ]);
    let certificates = [
        vec![credential.certificate.clone()],
        credential.chain.clone(),
    ]
    .concat()
    .concat();
    let signed = sequence(&[
        small_integer(3),
        set_of(vec![algorithm(digest.oid)?]),
        sequence(&[
            oid(content_type)?,
            context(0, true, &octet_string(content)),
        ]),
        context(0, true, &certificates),
        set_of(vec![signer]),
    ]);
    Ok(sequence(&[oid(SIGNED_DATA)?, context(0, true, &signed)]))
}
