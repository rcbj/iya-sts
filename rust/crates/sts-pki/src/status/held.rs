// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A certificate as the revocation walk holds it: node's `X509Certificate`
//! and the pkijs reading beside it, in one value (`x509Of()`, `pkijsOf()`),
//! with the questions `revocation_status.js` asks of the pair.
//!
//! Every function here is a hot path, asked of every certificate of every
//! chain, and carries no span; the walk above them has its own.

use std::sync::{Arc, OnceLock};

use openssl::x509::{X509VerifyResult, X509};

use super::names::Name;
use super::oid;
use crate::der;
use crate::path::entry::name_lines;
use crate::x509::keys::pem_to_der;
use crate::x509::read::Certificate;

/// One parsed certificate. Shared by reference: a walk names the same
/// issuer from several links.
pub struct Held {
    pub der: Vec<u8>,
    x509: X509,
    /// The parts RFC 5280 names; every certificate OpenSSL reads and pkijs
    /// does not is held without them, and is then never a target.
    pub parts: Option<Certificate>,
    /// As node prints them: one RDN a line.
    pub subject: String,
    pub issuer: String,
    /// Lower-case hex without leading zeros (`normalSerial()`).
    pub serial_hex: String,
    /// Colon-separated upper-case SHA-256.
    pub fingerprint256: String,
    pub not_before_ms: i64,
    pub not_after_ms: i64,
    self_signed: OnceLock<bool>,
}

impl std::fmt::Debug for Held {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Held")
            .field("subject", &self.subject)
            .field("fingerprint256", &self.fingerprint256)
            .finish_non_exhaustive()
    }
}

fn printed(name: Result<Vec<u8>, openssl::error::ErrorStack>) -> String {
    name.map(|d| name_lines(&d).join("\n")).unwrap_or_default()
}

impl Held {
    /// `x509Of(der)`: `None` when OpenSSL cannot read it.
    #[must_use]
    pub fn from_der(input: &[u8]) -> Option<Arc<Held>> {
        let x509 = X509::from_der(input).ok()?;
        let der = x509.to_der().ok()?;
        let parts = Certificate::from_der(&der).ok();
        let serial_hex = x509
            .serial_number()
            .to_bn()
            .ok()
            .and_then(|n| n.to_hex_str().ok().map(|s| s.to_string()))
            .map(|s| crate::authority::merge::normal_serial(&s))
            .unwrap_or_default();
        let (not_before_ms, not_after_ms) =
            parts.as_ref().map_or((0, 0), |p| {
                (
                    p.not_before.timestamp() * 1000,
                    p.not_after.timestamp() * 1000,
                )
            });
        Some(Arc::new(Held {
            subject: printed(x509.subject_name().to_der()),
            issuer: printed(x509.issuer_name().to_der()),
            serial_hex,
            fingerprint256: crate::listener::fingerprint_colon_hex(&der),
            not_before_ms,
            not_after_ms,
            parts,
            x509,
            der,
            self_signed: OnceLock::new(),
        }))
    }

    /// `x509Of(pem)`: the first certificate of a PEM text.
    #[must_use]
    pub fn from_pem(pem: &str) -> Option<Arc<Held>> {
        let first = crate::listener::split_pem_certificates(pem);
        Held::from_der(&pem_to_der(first.first()?).ok()?)
    }

    /// The subject on one line, for a sentence.
    #[must_use]
    pub fn subject_line(&self) -> String {
        self.subject.replace('\n', ", ")
    }

    /// `signedBy()`: the names match, OpenSSL agrees it could have issued
    /// it, and the key verifies the signature.
    #[must_use]
    pub fn signed_by(&self, issuer: &Held) -> bool {
        self.issuer == issuer.subject
            && self.may_be_issued_by(issuer)
            && self.verifies_under(issuer)
    }

    /// node's `x509.checkIssued(issuer)`: the names and the key identifiers
    /// agree, and the issuer may sign certificates.
    #[must_use]
    pub fn may_be_issued_by(&self, issuer: &Held) -> bool {
        issuer.x509.issued(&self.x509) == X509VerifyResult::OK
    }

    /// node's `x509.verify(issuer.publicKey)`; `Err` where OpenSSL cannot
    /// load the key, which throws there.
    pub fn verify_under(
        &self,
        issuer: &Held,
    ) -> Result<bool, openssl::error::ErrorStack> {
        issuer
            .x509
            .public_key()
            .and_then(|key| self.x509.verify(&key))
    }

    fn verifies_under(&self, issuer: &Held) -> bool {
        self.verify_under(issuer).unwrap_or(false)
    }

    /// The SubjectPublicKeyInfo as OpenSSL encodes it, or as the
    /// certificate has it where OpenSSL has no such key
    /// (`certificateSpkiDer()`, #1713).
    #[must_use]
    pub fn spki_der(&self) -> Option<Vec<u8>> {
        self.x509
            .public_key()
            .and_then(|key| key.public_key_to_der())
            .ok()
            .or_else(|| self.parts.as_ref().map(|p| p.spki.clone()))
    }

    /// `selfSigned()`: subject and issuer are one name and its own key
    /// verifies it — which `CA=false, issuer=subject` alone does not show.
    #[must_use]
    pub fn self_signed(&self) -> bool {
        *self.self_signed.get_or_init(|| {
            self.subject == self.issuer && self.verifies_under(self)
        })
    }

    /// `validAt()`: inside its window, widened by the skew.
    #[must_use]
    pub fn valid_at(&self, now_ms: i64, skew_ms: i64) -> bool {
        self.not_before_ms - skew_ms <= now_ms
            && self.not_after_ms + skew_ms >= now_ms
    }

    /// The content of an extension's OCTET STRING.
    #[must_use]
    pub fn extension(&self, wanted: &str) -> Option<&[u8]> {
        self.parts
            .as_ref()?
            .extension(wanted)
            .map(|e| e.value.as_slice())
    }

    #[must_use]
    pub fn subject_name(&self) -> Option<Name> {
        Name::from_der(&self.parts.as_ref()?.subject_der)
    }

    #[must_use]
    pub fn issuer_name(&self) -> Option<Name> {
        Name::from_der(&self.parts.as_ref()?.issuer_der)
    }

    /// `isCaCertificate()`.
    #[must_use]
    pub fn is_ca(&self) -> bool {
        self.extension(oid::BASIC_CONSTRAINTS)
            .and_then(der::read)
            .and_then(|seq| der::children(seq.content))
            .and_then(|parts| {
                parts
                    .first()
                    .map(|p| p.tag == der::BOOLEAN && p.content != [0])
            })
            .unwrap_or(false)
    }

    /// `keyUsageAllows()`: a certificate without the extension is not
    /// limited by it.
    #[must_use]
    pub fn key_usage_allows(&self, bit: usize) -> bool {
        let Some(value) = self.extension(oid::KEY_USAGE) else {
            return true;
        };
        let Some(bits) = der::read(value).filter(|e| e.tag == der::BIT_STRING)
        else {
            return true;
        };
        let octets = bits.content.get(1..).unwrap_or_default();
        octets
            .get(bit >> 3)
            .is_some_and(|b| (b >> (7 - (bit & 7))) & 1 == 1)
    }

    /// `hasExtendedKeyUsage()`.
    #[must_use]
    pub fn has_extended_key_usage(&self, wanted: &str) -> bool {
        self.extension(oid::EXT_KEY_USAGE)
            .and_then(der::read)
            .and_then(|seq| der::children(seq.content))
            .is_some_and(|ids| {
                ids.iter().any(|i| {
                    der::oid_string(i.content).as_deref() == Some(wanted)
                })
            })
    }

    /// The subjectPublicKey's own bits (`keyBitsOf()`), which RFC 6960
    /// hashes into a CertID and a responder's key identifier.
    #[must_use]
    pub fn key_bits(&self) -> Vec<u8> {
        self.parts
            .as_ref()
            .and_then(|p| der::read(&p.spki))
            .and_then(|spki| der::children(spki.content))
            .and_then(|parts| {
                parts
                    .get(1)
                    .and_then(|b| b.content.get(1..))
                    .map(<[u8]>::to_vec)
            })
            .unwrap_or_default()
    }
}

/// `certificatesOfDocument()`: every certificate an answer from a caIssuers
/// address holds — PEM text, one DER certificate, or a PKCS#7 certs-only
/// message (RFC 5280 section 4.2.2.1).
#[must_use]
pub fn certificates_of_document(documents: &[Vec<u8>]) -> Vec<Arc<Held>> {
    let mut out = Vec::new();
    for document in documents {
        let head = &document[..document.len().min(64)];
        if head.windows(10).any(|w| w == b"-----BEGIN") {
            let text: String =
                document.iter().map(|&b| char::from(b)).collect();
            out.extend(
                crate::listener::split_pem_certificates(&text)
                    .iter()
                    .filter_map(|pem| Held::from_pem(pem)),
            );
        } else if let Some(one) = Held::from_der(document) {
            out.push(one);
        } else {
            out.extend(pkcs7_certificates(document).unwrap_or_default());
        }
    }
    out
}

fn pkcs7_certificates(document: &[u8]) -> Option<Vec<Arc<Held>>> {
    let info = der::read(document)?;
    let parts = der::children(info.content)?;
    let signed = der::read(parts.get(1)?.content)?;
    let certificates = der::children(signed.content)?
        .into_iter()
        .find(|e| e.is_context(0))?;
    Some(
        der::children(certificates.content)?
            .iter()
            .filter(|c| c.tag == der::SEQUENCE)
            .filter_map(|c| Held::from_der(c.raw))
            .collect(),
    )
}
