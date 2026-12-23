// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT AN EncryptedKey MAY NAME ITS RECIPIENT BY (#1668, #2601): the
//! `wss*Handle*()` functions of `common/crypto.js`, and
//! `decryptionKeyPairProblem()`, which says whether an uploaded certificate
//! and private key are one pair this service can decrypt with.
//!
//! A HANDLE is one of the forms the X.509 Token Profile 1.1 and XML
//! Signature give a recipient, written as one string: `sha1:<hex>` (the
//! `#ThumbprintSHA1`, or the certificate itself), `ski:<hex>`,
//! `is:<serial>:<issuer>`, and for an ML-KEM key `pk:<hex>`, the SHA-256 of
//! its encapsulation key. It is an IDENTIFIER, compared for equality and
//! never trusted for anything: the key it chooses still has to open the
//! ciphertext. SHA-1 is here because the profile fixes it, and nowhere else
//! does anything new hash with it.

use openssl::hash::{hash, MessageDigest};
use openssl::pkey::{Id, PKey};
use openssl::x509::X509;
use sts_core::errors::{codes, ErrorCode};

use crate::der_lite as der;
use crate::pq;
use crate::pq_x509;
use crate::xmldsig::{js_trim, node_base64};
use crate::xmlenc::{
    self, kem_by_key_type, recipient_public_key_der, strip_armor,
    DecryptionKey, RecipientKey,
};

/// `CommonProperties.DECRYPTION_KEY_RSA_MIN_BITS`.
pub const DECRYPTION_KEY_RSA_MIN_BITS: u32 = 2048;

const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
const END: &str = "-----END CERTIFICATE-----";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Every PEM CERTIFICATE block, its armor included.
fn certificate_blocks(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find(BEGIN) {
        let Some(end) = rest[start..].find(END) else {
            break;
        };
        let stop = start + end + END.len();
        out.push(&rest[start..stop]);
        rest = &rest[stop..];
    }
    out
}

/// `wssThumbprintSha1()`: the X.509 Token Profile 1.1 `#ThumbprintSHA1` of a
/// certificate, PEM or base64 DER — the base64 SHA-1 of its DER.
#[tracing::instrument(level = "debug", skip_all)]
pub fn wss_thumbprint_sha1(certificate: &str) -> String {
    use base64::Engine;
    let text = certificate_blocks(certificate)
        .first()
        .copied()
        .unwrap_or(certificate);
    let der = node_base64(&strip_armor(text));
    hash(MessageDigest::sha1(), &der)
        .map(|d| base64::engine::general_purpose::STANDARD.encode(d))
        .unwrap_or_default()
}

/// Whether what follows a comma starts another RDN: `\s*[A-Za-z0-9.]+\s*=`.
fn starts_rdn(text: &str) -> bool {
    let text = text.trim_start();
    let end = text
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '.'))
        .unwrap_or(text.len());
    end > 0 && text[end..].trim_start().starts_with('=')
}

/// `wssIssuerName()`: a name's RDNs, each `TYPE=value` upper-cased with the
/// space around the separator removed, sorted and joined, so `CN=a, O=b` and
/// `o=B,cn=A` are one name.
#[tracing::instrument(level = "debug", skip_all)]
pub fn wss_issuer_name(name: &str) -> String {
    let mut rdns: Vec<&str> = Vec::new();
    let mut start = 0;
    for (at, _) in name.match_indices(',') {
        if starts_rdn(&name[at + 1..]) {
            rdns.push(&name[start..at]);
            start = at + 1;
        }
    }
    rdns.push(&name[start..]);
    let mut out: Vec<String> = rdns
        .iter()
        .map(|rdn| match rdn.split_once('=') {
            None => js_trim(rdn).to_uppercase(),
            Some((kind, value)) => format!(
                "{}={}",
                js_trim(kind).to_uppercase(),
                js_trim(value).to_uppercase()
            ),
        })
        .filter(|rdn| !rdn.is_empty())
        .collect();
    // JavaScript sorts by UTF-16 code unit.
    out.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
    out.join(",")
}

/// `wssIssuerSerialHandle()`: `is:<serial>:<issuer>` of an
/// X509IssuerSerial's two values, the serial in hex.
#[tracing::instrument(level = "debug", skip_all)]
pub fn wss_issuer_serial_handle(issuer: &str, serial_hex: &str) -> String {
    let digits: String = serial_hex
        .to_lowercase()
        .chars()
        .filter(char::is_ascii_hexdigit)
        .collect();
    let trimmed = digits.trim_start_matches('0');
    // One zero stays: `/^0+(?=[0-9a-f])/`.
    let serial = if trimmed.is_empty() && !digits.is_empty() {
        "0"
    } else {
        trimmed
    };
    format!("is:{}:{}", serial, wss_issuer_name(issuer))
}

/// The `pk:` handle of raw encapsulation key octets.
fn pk_handle(raw: &[u8]) -> String {
    hash(MessageDigest::sha256(), raw)
        .map(|d| format!("pk:{}", hex(&d)))
        .unwrap_or_default()
}

/// `wssKemKeyHandle()`: `None` for a key that is not ML-KEM.
fn kem_key_handle(key: &RecipientKey) -> Option<String> {
    kem_by_key_type(&key.key_type())?;
    match key {
        RecipientKey::CompositeKem { raw, .. } => Some(pk_handle(raw)),
        RecipientKey::Key(key) => {
            key.raw_public_key().ok().map(|raw| pk_handle(&raw))
        }
        RecipientKey::CompositeSignature { .. } => None,
    }
}

/// `pkinitCertificateIds().ski`: `Err` when the certificate does not read,
/// `Ok(None)` where it carries no Subject Key Identifier.
fn subject_key_identifier(certificate: &[u8]) -> Result<Option<Vec<u8>>, ()> {
    let fields = der::read(certificate)
        .and_then(|c| der::children(c.content))
        .and_then(|c| c.first().and_then(|tbs| der::children(tbs.content)))
        .ok_or(())?;
    let Some(extensions) = fields
        .iter()
        .find(|f| f.is_context(3))
        .and_then(|f| der::read(f.content))
    else {
        return Ok(None);
    };
    for ext in der::children(extensions.content).ok_or(())? {
        let parts = der::children(ext.content).ok_or(())?;
        let named = parts.first().and_then(|o| der::oid_string(o.content));
        if named.as_deref() != Some("2.5.29.14") {
            continue;
        }
        return Ok(parts
            .last()
            .and_then(|value| der::read(value.content))
            .filter(|inner| inner.rest.is_empty())
            .map(|inner| inner.content.to_vec()));
    }
    Ok(None)
}

/// `certificateIdentifiers()`: `(issuer, serial)`, the issuer in RFC 4514
/// order.
fn issuer_and_serial(certificate: &X509) -> Option<(String, String)> {
    let printed = pq::name_lines(certificate.issuer_name()).ok()?;
    let mut lines: Vec<&str> =
        printed.split('\n').filter(|l| !l.is_empty()).collect();
    lines.reverse();
    let serial = certificate.serial_number().to_bn().ok()?;
    let serial = serial.to_hex_str().ok()?.to_lowercase();
    Some((lines.join(","), serial))
}

/// `certificateIdentifiers(pem)`'s issuer (RFC 4514) and serial (lowercase
/// hexadecimal); `None` for anything that is not a certificate.
#[tracing::instrument(level = "debug", skip_all)]
pub fn certificate_names(pem: &str) -> Option<(String, String)> {
    issuer_and_serial(&X509::from_pem(pem.as_bytes()).ok()?)
}

/// `wssCertificateHandles()`: every handle a certificate (PEM, or base64
/// DER) may be named by; empty for anything that is not a certificate, which
/// is named by nothing and so chosen by nothing.
#[tracing::instrument(level = "debug", skip_all)]
pub fn wss_certificate_handles(certificate: &str) -> Vec<String> {
    let parsed = if certificate.contains("-----BEGIN") {
        X509::from_pem(certificate.as_bytes())
    } else {
        X509::from_der(&node_base64(certificate))
    };
    parsed.ok().and_then(|c| handles_of(&c)).unwrap_or_default()
}

fn handles_of(certificate: &X509) -> Option<Vec<String>> {
    let der = certificate.to_der().ok()?;
    let sha1 = hash(MessageDigest::sha1(), &der).ok()?;
    let mut out = vec![format!("sha1:{}", hex(&sha1))];
    if let Some(ski) = subject_key_identifier(&der).ok()? {
        if !ski.is_empty() {
            out.push(format!("ski:{}", hex(&ski)));
        }
    }
    let (issuer, serial) = issuer_and_serial(certificate)?;
    if !serial.is_empty() {
        out.push(wss_issuer_serial_handle(&issuer, &serial));
    }
    // A key this build cannot read leaves the certificate with no handles
    // at all, as Node's one `try` does.
    let key = recipient_public_key_der(&der).ok()?;
    out.extend(kem_key_handle(&key));
    Some(out)
}

/// `wssKeyValueHandle()`: the handle a `dsig11:DEREncodedKeyValue` names a
/// recipient by — its value read as a SubjectPublicKeyInfo, or as a raw
/// ML-KEM or composite encapsulation key by its size — or `""` for a key
/// that is not one.
#[tracing::instrument(level = "debug", skip_all)]
pub fn wss_key_value_handle(base64: &str) -> String {
    let bytes = node_base64(base64);
    if let Ok(key) = PKey::public_key_from_der(&bytes) {
        return kem_key_handle(&RecipientKey::Key(key)).unwrap_or_default();
    }
    if let Some((alg, raw)) = pq_x509::decode_spki(&bytes) {
        if alg.composite_kem.is_some() {
            return pk_handle(&raw);
        }
    }
    // ML-KEM-512, -768 and -1024, then the three composites.
    if [800, 1184, 1568, 1216, 1249, 1665].contains(&bytes.len()) {
        return pk_handle(&bytes);
    }
    String::new()
}

// ---------------------------------------------------------------------------
// An application's own decryption key pair.
// ---------------------------------------------------------------------------

/// A pair this service can decrypt an XML Encryption key with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecryptionKeyPair {
    /// Node's key type: `rsa`, `ec`, `ml-kem-768`, `ml-kem-768-x25519`.
    pub key_type: String,
    /// The kind for a person: `RSA 2048`, `EC P-256`, the KEM's label.
    pub key_detail: String,
    pub certificate_pem: String,
}

/// What is wrong with a pair.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PairProblem {
    Certificate,
    Key,
    Mismatch,
    Algorithm,
    Usage,
    Expired,
}

impl PairProblem {
    /// Node's word for it.
    pub const fn as_str(self) -> &'static str {
        match self {
            PairProblem::Certificate => "certificate",
            PairProblem::Key => "key",
            PairProblem::Mismatch => "mismatch",
            PairProblem::Algorithm => "algorithm",
            PairProblem::Usage => "usage",
            PairProblem::Expired => "expired",
        }
    }

    /// The code an upload is refused under (`ws_decryption_key.ts`'s
    /// `UPLOAD_CODES`).
    pub const fn code(self) -> ErrorCode {
        match self {
            PairProblem::Certificate | PairProblem::Key => {
                codes::STS_ADMIN_0946
            }
            PairProblem::Mismatch => codes::STS_ADMIN_0947,
            PairProblem::Algorithm => codes::STS_ADMIN_0948,
            PairProblem::Usage | PairProblem::Expired => codes::STS_ADMIN_0949,
        }
    }
}

/// A refused pair: the problem, and the sentence a caller shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairRefusal {
    pub problem: PairProblem,
    pub code: ErrorCode,
    pub why: String,
}

fn refuse<T>(
    problem: PairProblem,
    why: impl Into<String>,
) -> Result<T, PairRefusal> {
    Err(PairRefusal {
        problem,
        code: problem.code(),
        why: why.into(),
    })
}

/// The names of a keyUsage's bits, `None` where the extension is absent.
fn key_usage(certificate: &[u8]) -> Option<Vec<&'static str>> {
    const BITS: [&str; 9] = [
        "digitalSignature",
        "nonRepudiation",
        "keyEncipherment",
        "dataEncipherment",
        "keyAgreement",
        "keyCertSign",
        "cRLSign",
        "encipherOnly",
        "decipherOnly",
    ];
    let outer = der::children(der::read(certificate)?.content)?;
    let fields = der::children(outer.first()?.content)?;
    let extensions = fields.iter().find(|f| f.is_context(3))?;
    for ext in der::children(der::read(extensions.content)?.content)? {
        let parts = der::children(ext.content)?;
        if der::oid_string(parts.first()?.content)? != "2.5.29.15" {
            continue;
        }
        let bits = der::read(parts.last()?.content)?.content;
        let octets = bits.get(1..).unwrap_or_default();
        return Some(
            BITS.iter()
                .enumerate()
                .filter(|(bit, _)| {
                    octets
                        .get(bit / 8)
                        .is_some_and(|o| (o >> (7 - bit % 8)) & 1 == 1)
                })
                .map(|(_, name)| *name)
                .collect(),
        );
    }
    None
}

/// RFC 5280 section 4.2: one instance of each extension. A second keyUsage
/// would be one reading among several, so `certificateFacts()` refuses it.
fn repeats_an_extension(certificate: &[u8]) -> bool {
    let named = || -> Option<Vec<String>> {
        let outer = der::children(der::read(certificate)?.content)?;
        let fields = der::children(outer.first()?.content)?;
        let extensions = fields.iter().find(|f| f.is_context(3))?;
        der::children(der::read(extensions.content)?.content)?
            .iter()
            .map(|e| {
                der::children(e.content)
                    .and_then(|p| der::oid_string(p.first()?.content))
            })
            .collect()
    };
    let oids = named().unwrap_or_default();
    oids.iter()
        .enumerate()
        .any(|(at, oid)| oids[..at].contains(oid))
}

/// `decryptionKeyPairProblem()`: that a certificate and an unencrypted
/// private key are one pair this service can decrypt with, at `now`
/// (seconds since the epoch, the caller's clock).
///
/// The kinds are the ones [`xmlenc::decrypt_element`] opens with. A
/// certificate with no keyUsage may encrypt (RFC 5280 section 4.2.1.3).
#[tracing::instrument(level = "debug", skip_all)]
pub fn decryption_key_pair_problem(
    certificate_pem: &str,
    private_key_pem: &str,
    now: i64,
) -> Result<DecryptionKeyPair, PairRefusal> {
    const NOT_X509: &str = "the certificate does not parse as X.509";
    const NOT_ITS_KEY: &str =
        "the private key is not the private half of the certificate";
    let blocks = certificate_blocks(certificate_pem);
    let [block] = blocks[..] else {
        return refuse(
            PairProblem::Certificate,
            format!(
                "the certificate must be exactly one PEM CERTIFICATE block; \
                 {} were given",
                blocks.len()
            ),
        );
    };
    let parsed = X509::from_pem(block.as_bytes())
        .ok()
        .and_then(|c| c.to_der().ok().map(|der| (c, der)));
    let Some((certificate, der)) = parsed else {
        return refuse(PairProblem::Certificate, NOT_X509);
    };
    if private_key_pem.contains("-----BEGIN ENCRYPTED PRIVATE KEY-----")
        || legacy_encrypted(private_key_pem)
    {
        return refuse(
            PairProblem::Key,
            "the private key is encrypted; give it as an unencrypted PEM \
             private key",
        );
    }
    let held = recipient_public_key_der(&der);
    let (key_type, key_detail, matches) =
        match DecryptionKey::from_pem(private_key_pem) {
            DecryptionKey::Unreadable(_) => {
                return refuse(
                    PairProblem::Key,
                    "the private key does not parse as a PEM private key",
                )
            }
            DecryptionKey::CompositeKem { kem, private } => {
                let same = match &held {
                    Ok(RecipientKey::CompositeKem { kem: theirs, raw }) => {
                        theirs.id == kem.id
                            && kem.public_of(&private).ok().as_ref()
                                == Some(raw)
                    }
                    _ => false,
                };
                let id = kem.id.to_lowercase();
                let label = kem_label(&id);
                (id, label, same)
            }
            DecryptionKey::Key(key) => {
                let kind = xmlenc::key_type_of(&key);
                let detail = openssl_detail(&key, &kind)?;
                let same = match &held {
                    Ok(RecipientKey::Key(theirs)) => theirs.public_eq(&key),
                    _ => false,
                };
                (kind, detail, same)
            }
        };
    if !matches {
        return refuse(PairProblem::Mismatch, NOT_ITS_KEY);
    }
    if repeats_an_extension(&der) {
        return refuse(PairProblem::Certificate, NOT_X509);
    }
    // ML-KEM's is keyEncipherment, and only that (RFC 9935 section 5).
    let (needed, doing) = match key_type.as_str() {
        "ec" => ("keyAgreement", "agreeing"),
        "rsa" => ("keyEncipherment", "transporting"),
        _ => ("keyEncipherment", "encapsulating"),
    };
    if let Some(usage) = key_usage(&der) {
        if !usage.contains(&needed) {
            return refuse(
                PairProblem::Usage,
                format!(
                    "the certificate's keyUsage ({}) does not include {}, \
                     which a key {} a content key needs",
                    usage.join(", "),
                    needed,
                    doing
                ),
            );
        }
    }
    let ends = certificate.not_after();
    let current = openssl::asn1::Asn1Time::from_unix(now)
        .ok()
        .and_then(|t| ends.compare(&t).ok())
        .is_some_and(|order| order == std::cmp::Ordering::Greater);
    if !current {
        return refuse(
            PairProblem::Expired,
            format!("the certificate's validity ended at {}", ends),
        );
    }
    Ok(DecryptionKeyPair {
        key_type,
        key_detail,
        certificate_pem: format!("{}\n", block),
    })
}

/// `/Proc-Type:\s*4,ENCRYPTED/`.
fn legacy_encrypted(pem: &str) -> bool {
    pem.match_indices("Proc-Type:").any(|(at, tag)| {
        pem[at + tag.len()..]
            .trim_start()
            .starts_with("4,ENCRYPTED")
    })
}

fn kem_label(key_type: &str) -> String {
    kem_by_key_type(key_type)
        .map(|k| k.label.to_string())
        .unwrap_or_default()
}

/// A key's description, or why XML Encryption cannot use its kind.
fn openssl_detail(
    key: &PKey<openssl::pkey::Private>,
    kind: &str,
) -> Result<String, PairRefusal> {
    if key.id() == Id::RSA {
        let bits = key.bits();
        if bits < DECRYPTION_KEY_RSA_MIN_BITS {
            return refuse(
                PairProblem::Algorithm,
                format!(
                    "the RSA key has {} bits, and this service decrypts \
                     with RSA keys of at least {} bits",
                    bits, DECRYPTION_KEY_RSA_MIN_BITS
                ),
            );
        }
        return Ok(format!("RSA {}", bits));
    }
    let curve = key
        .ec_key()
        .ok()
        .and_then(|k| k.group().curve_name())
        .and_then(|n| n.short_name().ok())
        .unwrap_or("");
    let named = match curve {
        "prime256v1" => "P-256",
        "secp384r1" => "P-384",
        "secp521r1" => "P-521",
        _ => "",
    };
    if !named.is_empty() {
        return Ok(format!("EC {}", named));
    }
    let label = kem_label(kind);
    if !label.is_empty() {
        return Ok(label);
    }
    refuse(
        PairProblem::Algorithm,
        format!(
            "the key is {}{}, and XML Encryption here unwraps a content key \
             only with RSA (key transport), EC on P-256, P-384 or P-521 \
             (ECDH-ES), ML-KEM-512, -768 or -1024 or a composite ML-KEM (key \
             encapsulation)",
            if kind.is_empty() {
                "of no known type"
            } else {
                kind
            },
            if curve.is_empty() {
                String::new()
            } else {
                format!(" on {}", curve)
            }
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_issuer_is_one_name_in_any_order_and_case() {
        assert_eq!(wss_issuer_name("CN=a, O=b"), "CN=A,O=B");
        assert_eq!(wss_issuer_name("o = B ,cn=A"), "CN=A,O=B");
        // A comma inside a value starts no RDN.
        assert_eq!(wss_issuer_name("O=Acme, Inc,CN=x"), "CN=X,O=ACME, INC");
        assert_eq!(wss_issuer_name(""), "");
    }

    #[test]
    fn a_serial_is_compared_without_its_zeros() {
        assert_eq!(wss_issuer_serial_handle("CN=a", "00:0A"), "is:a:CN=A");
        assert_eq!(wss_issuer_serial_handle("CN=a", "00"), "is:0:CN=A");
        assert_eq!(wss_issuer_serial_handle("CN=a", ""), "is::CN=A");
    }

    #[test]
    fn nothing_names_what_is_not_a_certificate() {
        assert!(wss_certificate_handles("AAAA").is_empty());
        assert_eq!(wss_key_value_handle("AAAA"), "");
    }
}
