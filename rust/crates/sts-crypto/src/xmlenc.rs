// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! XML Encryption: `common/crypto.js` section 2, `encryptElement()` and
//! `decryptElement()`, on `sts-xml`.
//!
//! **IT IS SECTION 2 THAT IS PORTED, NOT THE VENDORED encryptXml()**, for
//! the reason that section gives: its output is the vendored one's, and
//! what it has besides is the DIAGNOSIS — an unknown cipher and an unknown
//! key transport named apart, the unwrapped key's length checked (RSA-1_5
//! unwraps a wrong key to plausible garbage), the plaintext parsed before
//! CBC is called a success, every AES-CBC failure one refusal (the padding
//! oracle, #202). Every refusal here has Node's code and Node's words.
//!
//! * Content: AES-GCM (128, 192, 256; IV 12, tag 16) and AES-CBC (IV 16,
//!   XML Encryption's padding — the last octet counts it, the rest is
//!   arbitrary, so NOT PKCS#7 on the way in).
//! * Key transport: `rsa-oaep` (a named digest, MGF1 the same), `rsa-oaep-
//!   mgf1p` (SHA-1), `rsa-1_5` (development only — section 6.1.2).
//! * Key agreement: ECDH-ES over P-256/384/521 with ConcatKDF and an AES
//!   key wrap, or the agreed key as the content key.
//! * Key encapsulation (#2601): ML-KEM-512, -768 and -1024 under the
//!   identifiers of draft-eastlake-rfc9231bis-xmlsec-uris, and the three
//!   composite ML-KEMs (#2696) where the caller's XML surface lists them
//!   ([`crate::xml_composites`]). The CipherValue is an encapsulation and the
//!   content key is DERIVED from its secret with the HKDF the document
//!   states. ML-KEM rejects implicitly, so a wrong key is the AES-GCM tag's
//!   refusal.
//!
//! The recipient's key chooses between the three, whatever transport the
//! caller named: nothing else reaches it.
//!
//! It ANSWERS RATHER THAN FAILS: [`decrypt_element`] returns a
//! [`Decrypted`] whose `code` names the refusal.

use openssl::bn::BigNumContext;
use openssl::derive::Deriver;
use openssl::ec::{EcGroup, EcKey, EcPoint, PointConversionForm};
use openssl::encrypt::{Decrypter, Encrypter};
use openssl::hash::{hash, MessageDigest};
use openssl::nid::Nid;
use openssl::pkey::{Id, PKey, PKeyRef, Private, Public};
use openssl::pkey_ctx::PkeyCtx;
use openssl::rand::rand_bytes;
use openssl::rsa::Padding;
use openssl::symm::{
    decrypt_aead, encrypt_aead, Cipher as SymmCipher, Crypter, Mode,
};
use openssl::x509::X509;
use sts_core::errors::{codes, ErrorCode};
use sts_xml::dom::{Document, NodeId};

use crate::algorithms::{Registry, Surface};
use crate::composite_kem::CompositeKem;
use crate::der_lite as der;
use crate::error::{CryptoError, CryptoResult};
use crate::jwe::{aes_key_unwrap, aes_key_wrap};
use crate::pq;
use crate::pq_x509::{self, Family};
use crate::xml_composites::{XmlComposites, PROVISIONAL_XML};
use crate::xmldsig;

const DS_NS: &str = "http://www.w3.org/2000/09/xmldsig#";
const XENC_NS: &str = "http://www.w3.org/2001/04/xmlenc#";
const XENC11_NS: &str = "http://www.w3.org/2009/xmlenc11#";
const DSIG11_NS: &str = "http://www.w3.org/2009/xmldsig11#";
const NS_SAML: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
const NS_SAMLP: &str = "urn:oasis:names:tc:SAML:2.0:protocol";

/// One block cipher.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockCipher {
    pub name: &'static str,
    pub uri: &'static str,
    pub key_bytes: usize,
    pub gcm: bool,
}

// No spans: two constants.
impl BlockCipher {
    pub const fn iv_bytes(self) -> usize {
        if self.gcm {
            12
        } else {
            16
        }
    }

    pub const fn tag_bytes(self) -> usize {
        if self.gcm {
            16
        } else {
            0
        }
    }

    fn symm(self) -> SymmCipher {
        match (self.gcm, self.key_bytes) {
            (true, 16) => SymmCipher::aes_128_gcm(),
            (true, 24) => SymmCipher::aes_192_gcm(),
            (true, _) => SymmCipher::aes_256_gcm(),
            (false, 16) => SymmCipher::aes_128_cbc(),
            (false, 24) => SymmCipher::aes_192_cbc(),
            (false, _) => SymmCipher::aes_256_cbc(),
        }
    }
}

/// Every block cipher, in `BLOCK_CIPHERS`' order.
pub const BLOCK_CIPHERS: [BlockCipher; 6] = [
    BlockCipher {
        name: "aes256-gcm",
        uri: "http://www.w3.org/2009/xmlenc11#aes256-gcm",
        key_bytes: 32,
        gcm: true,
    },
    BlockCipher {
        name: "aes128-gcm",
        uri: "http://www.w3.org/2009/xmlenc11#aes128-gcm",
        key_bytes: 16,
        gcm: true,
    },
    BlockCipher {
        name: "aes256-cbc",
        uri: "http://www.w3.org/2001/04/xmlenc#aes256-cbc",
        key_bytes: 32,
        gcm: false,
    },
    BlockCipher {
        name: "aes128-cbc",
        uri: "http://www.w3.org/2001/04/xmlenc#aes128-cbc",
        key_bytes: 16,
        gcm: false,
    },
    BlockCipher {
        name: "aes192-gcm",
        uri: "http://www.w3.org/2009/xmlenc11#aes192-gcm",
        key_bytes: 24,
        gcm: true,
    },
    BlockCipher {
        name: "aes192-cbc",
        uri: "http://www.w3.org/2001/04/xmlenc#aes192-cbc",
        key_bytes: 24,
        gcm: false,
    },
];

/// One key transport.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyTransport {
    pub name: &'static str,
    pub uri: &'static str,
    /// Node's name for the padding: `RSA-OAEP` or `RSAES-PKCS1-V1_5`.
    pub scheme: &'static str,
    /// The digest this service writes `rsa-oaep` with; `None` where the
    /// method fixes it.
    pub hash: Option<&'static str>,
}

/// The three key transports, in `KEY_TRANSPORTS`' order.
pub const KEY_TRANSPORTS: [KeyTransport; 3] = [
    KeyTransport {
        name: "rsa-oaep",
        uri: "http://www.w3.org/2009/xmlenc11#rsa-oaep",
        scheme: "RSA-OAEP",
        hash: Some("sha256"),
    },
    KeyTransport {
        name: "rsa-oaep-mgf1p",
        uri: "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p",
        scheme: "RSA-OAEP",
        hash: None,
    },
    KeyTransport {
        name: "rsa-1_5",
        uri: "http://www.w3.org/2001/04/xmlenc#rsa-1_5",
        scheme: "RSAES-PKCS1-V1_5",
        hash: None,
    },
];

/// `cipherByUri()`: the block cipher an EncryptionMethod names.
// No span: a table lookup, as are the two below.
#[tracing::instrument(level = "debug", skip_all)]
pub fn cipher_by_uri(uri: &str) -> Option<BlockCipher> {
    BLOCK_CIPHERS.iter().find(|c| c.uri == uri).copied()
}

/// `transportByUri()`: the key transport an EncryptionMethod names.
// No span: see above.
#[tracing::instrument(level = "debug", skip_all)]
pub fn transport_by_uri(uri: &str) -> Option<KeyTransport> {
    KEY_TRANSPORTS.iter().find(|t| t.uri == uri).copied()
}

/// An ML-KEM EncryptedKey method, by the key type of its recipient.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct XmlKem {
    pub name: &'static str,
    /// The label a page shows.
    pub label: &'static str,
    pub uri: &'static str,
    pub ciphertext_len: usize,
    /// Whether it is a composite (#2696), enabled per XML surface.
    pub composite: bool,
}

/// `XML_KEMS`, in its order.
pub const XML_KEMS: [XmlKem; 6] = [
    XmlKem {
        name: "ml-kem-512",
        label: "ML-KEM-512 (FIPS 203, category 1 — draft)",
        uri: "http://www.w3.org/2026/08/xmldsig-more#ml-kem-512",
        ciphertext_len: 768,
        composite: false,
    },
    XmlKem {
        name: "ml-kem-768",
        label: "ML-KEM-768 (FIPS 203, category 3 — draft)",
        uri: "http://www.w3.org/2026/08/xmldsig-more#ml-kem-768",
        ciphertext_len: 1088,
        composite: false,
    },
    XmlKem {
        name: "ml-kem-1024",
        label: "ML-KEM-1024 (FIPS 203, category 5 — draft)",
        uri: "http://www.w3.org/2026/08/xmldsig-more#ml-kem-1024",
        ciphertext_len: 1568,
        composite: false,
    },
    XmlKem {
        name: "ml-kem-768-x25519",
        label: "MLKEM768-X25519 (draft-ietf-lamps-pq-composite-kem — provisional identifier)",
        uri: PROVISIONAL_XML[2].1,
        ciphertext_len: 1088 + 32,
        composite: true,
    },
    XmlKem {
        name: "ml-kem-768-p256",
        label: "MLKEM768-ECDH-P256 (draft-ietf-lamps-pq-composite-kem — provisional identifier)",
        uri: PROVISIONAL_XML[3].1,
        ciphertext_len: 1088 + 65,
        composite: true,
    },
    XmlKem {
        name: "ml-kem-1024-p384",
        label: "MLKEM1024-ECDH-P384 (draft-ietf-lamps-pq-composite-kem — provisional identifier)",
        uri: PROVISIONAL_XML[4].1,
        ciphertext_len: 1568 + 97,
        composite: true,
    },
];

/// `xmlKemByUri()`.
// No span: see above.
#[tracing::instrument(level = "debug", skip_all)]
pub fn kem_by_uri(uri: &str) -> Option<XmlKem> {
    XML_KEMS.iter().find(|k| k.uri == uri).copied()
}

/// The KEM a key of this type is encapsulated to with.
// No span: see above.
#[tracing::instrument(level = "debug", skip_all)]
pub fn kem_by_key_type(key_type: &str) -> Option<XmlKem> {
    XML_KEMS.iter().find(|k| k.name == key_type).copied()
}

const HKDF_URI: &str = "http://www.w3.org/2021/04/xmldsig-more#hkdf";
const DSIG_MORE_2021: &str = "http://www.w3.org/2021/04/xmldsig-more#";

/// `XML_HKDF_PRFS`: the PRFs an HKDFParams may name, and their digests.
const HKDF_PRFS: [(&str, &str); 4] = [
    ("sha1", "http://www.w3.org/2000/09/xmldsig#hmac-sha1"),
    (
        "sha256",
        "http://www.w3.org/2001/04/xmldsig-more#hmac-sha256",
    ),
    (
        "sha384",
        "http://www.w3.org/2001/04/xmldsig-more#hmac-sha384",
    ),
    (
        "sha512",
        "http://www.w3.org/2001/04/xmldsig-more#hmac-sha512",
    ),
];

/// The AES key wraps an agreed key wraps the content key with.
pub const KEY_WRAPS: [(&str, &str, usize); 3] = [
    (
        "kw-aes128",
        "http://www.w3.org/2001/04/xmlenc#kw-aes128",
        16,
    ),
    (
        "kw-aes192",
        "http://www.w3.org/2001/04/xmlenc#kw-aes192",
        24,
    ),
    (
        "kw-aes256",
        "http://www.w3.org/2001/04/xmlenc#kw-aes256",
        32,
    ),
];

/// The digests an `rsa-oaep` (and a ConcatKDF) may name.
const OAEP_DIGESTS: [(&str, &str); 4] = [
    ("sha1", "http://www.w3.org/2000/09/xmldsig#sha1"),
    ("sha256", "http://www.w3.org/2001/04/xmlenc#sha256"),
    ("sha384", "http://www.w3.org/2001/04/xmldsig-more#sha384"),
    ("sha512", "http://www.w3.org/2001/04/xmlenc#sha512"),
];

const MGF1_URIS: [(&str, &str); 4] = [
    ("sha1", "http://www.w3.org/2009/xmlenc11#mgf1sha1"),
    ("sha256", "http://www.w3.org/2009/xmlenc11#mgf1sha256"),
    ("sha384", "http://www.w3.org/2009/xmlenc11#mgf1sha384"),
    ("sha512", "http://www.w3.org/2009/xmlenc11#mgf1sha512"),
];

const ECDH_ES_URI: &str = "http://www.w3.org/2009/xmlenc11#ECDH-ES";
const CONCAT_KDF_URI: &str = "http://www.w3.org/2009/xmlenc11#ConcatKDF";

/// The curves an ECKeyValue may name: `(oid URI, crv, coordinate octets,
/// nid)`.
const XML_EC_CURVES: [(&str, &str, usize, Nid); 3] = [
    (
        "urn:oid:1.2.840.10045.3.1.7",
        "P-256",
        32,
        Nid::X9_62_PRIME256V1,
    ),
    ("urn:oid:1.3.132.0.34", "P-384", 48, Nid::SECP384R1),
    ("urn:oid:1.3.132.0.35", "P-521", 66, Nid::SECP521R1),
];

const CURVE_LIST: &str = "P-256, P-384, P-521";

fn name_of(table: &[(&'static str, &str)], uri: &str) -> &'static str {
    table
        .iter()
        .find(|(_, u)| *u == uri)
        .map(|(n, _)| *n)
        .unwrap_or("")
}

fn uri_of(table: &[(&str, &'static str)], name: &str) -> &'static str {
    table
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, u)| *u)
        .unwrap_or("")
}

fn md_of(name: &str) -> MessageDigest {
    match name {
        "sha256" => MessageDigest::sha256(),
        "sha384" => MessageDigest::sha384(),
        "sha512" => MessageDigest::sha512(),
        _ => MessageDigest::sha1(),
    }
}

fn b64(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// Node's `Buffer.from(text, 'base64')`: lenient, never failing.
fn b64_lenient(text: &str) -> Vec<u8> {
    use base64::alphabet::STANDARD;
    use base64::engine::{
        DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig,
    };
    use base64::Engine;
    let cleaned: String = text
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '+' || *c == '/')
        .collect();
    let engine = GeneralPurpose::new(
        &STANDARD,
        GeneralPurposeConfig::new()
            .with_decode_padding_mode(DecodePaddingMode::Indifferent)
            .with_decode_allow_trailing_bits(true),
    );
    let usable = cleaned.len() - cleaned.len() % 4
        + if cleaned.len() % 4 >= 2 {
            cleaned.len() % 4
        } else {
            0
        };
    engine.decode(&cleaned[..usable]).unwrap_or_default()
}

/// Section 5.4.1's KDF over Z.
fn concat_kdf(
    z: &[u8],
    key_bytes: usize,
    digest: &str,
    other: &[u8],
) -> CryptoResult<Vec<u8>> {
    let md = md_of(digest);
    let mut out = Vec::new();
    let mut counter: u32 = 1;
    while out.len() < key_bytes {
        let mut input = counter.to_be_bytes().to_vec();
        input.extend_from_slice(z);
        input.extend_from_slice(other);
        out.extend(hash(md, &input)?.to_vec());
        counter += 1;
    }
    out.truncate(key_bytes);
    Ok(out)
}

fn hex_bits(bytes: &[u8]) -> String {
    let mut out = String::from("00");
    for b in bytes {
        out.push_str(&format!("{:02X}", b));
    }
    out
}

// ---------------------------------------------------------------------------
// The keys at either end.
// ---------------------------------------------------------------------------

/// The public key a recipient's certificate holds. OpenSSL reads every kind
/// but a composite, whose octets are carried instead.
#[derive(Clone, Debug)]
pub enum RecipientKey {
    Key(PKey<Public>),
    CompositeKem {
        kem: &'static CompositeKem,
        raw: Vec<u8>,
    },
    /// A composite ML-DSA certificate: a signer's, never a recipient's, and
    /// answered so that a caller can say which.
    CompositeSignature {
        alg: &'static str,
        raw: Vec<u8>,
    },
}

impl RecipientKey {
    /// Node's `asymmetricKeyType`: `rsa`, `ec`, `ml-kem-768`,
    /// `ml-kem-768-x25519`, `ml-dsa-composite`, or `""`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn key_type(&self) -> String {
        match self {
            RecipientKey::Key(key) => key_type_of(key),
            RecipientKey::CompositeKem { kem, .. } => kem.id.to_lowercase(),
            RecipientKey::CompositeSignature { .. } => {
                "ml-dsa-composite".to_string()
            }
        }
    }
}

/// [`xmldsig::key_type`], and the key-establishment keys it has no use for.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn key_type_of<T>(key: &PKeyRef<T>) -> String {
    match key.id() {
        Id::X25519 => return "x25519".to_string(),
        Id::X448 => return "x448".to_string(),
        _ => {}
    }
    let named = xmldsig::key_type(key);
    if !named.is_empty() {
        return named;
    }
    ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"]
        .iter()
        .find(|name| pq::is_a(key, name))
        .map(|name| name.to_lowercase())
        .unwrap_or_default()
}

/// The SubjectPublicKeyInfo of a certificate, its own encoding.
fn spki_of(certificate: &[u8]) -> Option<Vec<u8>> {
    let outer = der::children(der::read(certificate)?.content)?;
    let fields = der::children(outer.first()?.content)?;
    // [0] version, serial, signature, issuer, validity, subject, then the
    // key: the sixth element where the version is absent.
    let offset = usize::from(fields.first()?.is_context(0));
    fields.get(5 + offset).map(|e| e.raw.to_vec())
}

/// `compositeCertificateKey()`: a composite out of a certificate, `None`
/// for a key OpenSSL reads or a composite XML has no identifier for.
fn composite_certificate_key(certificate: &[u8]) -> Option<RecipientKey> {
    let (alg, raw) = pq_x509::decode_spki(&spki_of(certificate)?)?;
    if let Some(kem) = alg.composite_kem {
        return Some(RecipientKey::CompositeKem { kem, raw });
    }
    if alg.family != Family::Composite {
        return None;
    }
    let row =
        Registry::get().by_spelling(Surface::X509, &alg.id.to_lowercase())?;
    let (name, _) = PROVISIONAL_XML.iter().find(|(n, _)| *n == row.id)?;
    Some(RecipientKey::CompositeSignature { alg: name, raw })
}

/// `recipientPublicKey()`: the key a certificate holds, a composite's
/// included.
#[tracing::instrument(level = "debug", skip_all)]
pub fn recipient_public_key(cert_pem: &str) -> CryptoResult<RecipientKey> {
    recipient_key_of(&X509::from_pem(cert_pem.as_bytes())?)
}

/// [`recipient_public_key`] of a DER certificate.
#[tracing::instrument(level = "debug", skip_all)]
pub fn recipient_public_key_der(
    certificate: &[u8],
) -> CryptoResult<RecipientKey> {
    recipient_key_of(&X509::from_der(certificate)?)
}

fn recipient_key_of(certificate: &X509) -> CryptoResult<RecipientKey> {
    match composite_certificate_key(&certificate.to_der()?) {
        Some(composite) => Ok(composite),
        None => Ok(RecipientKey::Key(certificate.public_key()?)),
    }
}

/// The private key an element is opened with.
///
/// A key that cannot be read is carried rather than refused, because Node
/// reads it only when a key operation needs it: a document refused for its
/// algorithms is refused for those, whatever the key is.
#[derive(Clone)]
pub enum DecryptionKey {
    Key(PKey<Private>),
    /// A composite ML-KEM (#2696), in the serialization
    /// [`CompositeKem::decapsulate`] takes.
    CompositeKem {
        kem: &'static CompositeKem,
        private: Vec<u8>,
    },
    Unreadable(String),
}

impl std::fmt::Debug for DecryptionKey {
    /// The kind only: this holds a private key.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            DecryptionKey::Key(_) => "DecryptionKey::Key",
            DecryptionKey::CompositeKem { .. } => "DecryptionKey::CompositeKem",
            DecryptionKey::Unreadable(_) => "DecryptionKey::Unreadable",
        })
    }
}

impl From<PKey<Private>> for DecryptionKey {
    fn from(key: PKey<Private>) -> DecryptionKey {
        DecryptionKey::Key(key)
    }
}

impl DecryptionKey {
    /// A private key PEM, a composite ML-KEM's PKCS#8 included.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn from_pem(pem: &str) -> DecryptionKey {
        if pem.contains("-----BEGIN PRIVATE KEY-----") {
            let decoded =
                pq_x509::decode_pkcs8(&b64_lenient(&strip_armor(pem)));
            if let Ok(Some(read)) = decoded {
                if let (Some(kem), Some(private)) =
                    (read.alg.composite_kem, read.private)
                {
                    return DecryptionKey::CompositeKem { kem, private };
                }
            }
        }
        match PKey::private_key_from_pem(pem.as_bytes()) {
            Ok(key) => DecryptionKey::Key(key),
            Err(e) => DecryptionKey::Unreadable(reasons(&e)),
        }
    }

    /// The key for an operation OpenSSL does, or node's words for a PEM its
    /// decoder does not know.
    fn openssl(&self) -> Result<&PKeyRef<Private>, String> {
        match self {
            DecryptionKey::Key(key) => Ok(key),
            DecryptionKey::CompositeKem { .. } => Err("unsupported".into()),
            DecryptionKey::Unreadable(why) => Err(why.clone()),
        }
    }
}

// ---------------------------------------------------------------------------
// The KEM's derivation.
// ---------------------------------------------------------------------------

/// The HKDF an HKDFParams states.
struct HkdfParams {
    prf: &'static str,
    salt: Vec<u8>,
    info: Vec<u8>,
    length: usize,
}

/// `xmlKemContentKey()`. An absent salt is RFC 5869 section 2.2's zeros.
fn kem_content_key(secret: &[u8], p: &HkdfParams) -> CryptoResult<Vec<u8>> {
    let mut ctx = PkeyCtx::new_id(Id::HKDF)?;
    ctx.derive_init()?;
    ctx.set_hkdf_md(match p.prf {
        "sha256" => openssl::md::Md::sha256(),
        "sha384" => openssl::md::Md::sha384(),
        "sha512" => openssl::md::Md::sha512(),
        _ => openssl::md::Md::sha1(),
    })?;
    ctx.set_hkdf_key(secret)?;
    if !p.salt.is_empty() {
        ctx.set_hkdf_salt(&p.salt)?;
    }
    ctx.add_hkdf_info(&p.info)?;
    let mut out = vec![0u8; p.length];
    ctx.derive(Some(&mut out))?;
    Ok(out)
}

/// `parseInt(text, 10)`: `None` is NaN.
fn parse_int(text: &str) -> Option<f64> {
    let t = text.trim_start();
    let (sign, digits) = match t.strip_prefix('-') {
        Some(rest) => (-1.0, rest),
        None => (1.0, t.strip_prefix('+').unwrap_or(t)),
    };
    let end = digits
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(digits.len());
    digits[..end].parse::<f64>().ok().map(|n| sign * n)
}

/// `xmlKemParams()`: the HKDF an ML-KEM EncryptedKey's EncryptionMethod
/// states, or the refusal, before any key operation.
fn kem_params(
    doc: &Document,
    method: Option<NodeId>,
    cipher: BlockCipher,
    allows_legacy_hashes: bool,
) -> Result<HkdfParams, Box<Decrypted>> {
    let refuse = |why: String, code| {
        Err(Box::new(Decrypted {
            refused: true,
            ..refusal(why, code)
        }))
    };
    let kdf = method
        .and_then(|m| first(doc, m, "KeyDerivationMethod"))
        .filter(|&k| attr(doc, k, "Algorithm") == HKDF_URI);
    let Some(kdf) = kdf else {
        return refuse(
            "the key is encapsulated with ML-KEM and its EncryptionMethod \
             states no HKDF KeyDerivationMethod, so there is no way to know \
             how its shared secret became the content key"
                .to_string(),
            codes::STS_KEYS_0278,
        );
    };
    let uri = first(doc, kdf, "PRF")
        .map_or(HKDF_PRFS[1].1, |p| attr(doc, p, "Algorithm"));
    let prf = name_of(&HKDF_PRFS, uri);
    if prf.is_empty() {
        return refuse(
            format!(
                "the HKDF names {} as its PRF, and this service derives with \
                 HMAC-SHA-256, HMAC-SHA-384 or HMAC-SHA-512",
                if uri.is_empty() { "(no PRF)" } else { uri }
            ),
            codes::STS_KEYS_0278,
        );
    }
    // An empty KeyLength is `parseInt('0')`, as an absent one is 0.
    let text = first(doc, kdf, "KeyLength")
        .map(|l| doc.text(l))
        .unwrap_or_default();
    let length = if text.is_empty() {
        Some(0.0)
    } else {
        parse_int(&text)
    };
    if length != Some(cipher.key_bytes as f64) {
        return refuse(
            format!(
                "the HKDF derives {} octets and {} takes a {}-octet key",
                length.map_or("NaN".to_string(), |n| n.to_string()),
                cipher.name,
                cipher.key_bytes
            ),
            codes::STS_KEYS_0278,
        );
    }
    if prf == "sha1" && !allows_legacy_hashes {
        return refuse(
            "the HKDF derives with HMAC-SHA-1, which this realm does not use \
             unless crypto.allowLegacyHashes is on"
                .to_string(),
            codes::STS_KEYS_0280,
        );
    }
    let bytes = |local: &str| {
        first(doc, kdf, local)
            .map(|e| b64_lenient(&doc.text(e)))
            .unwrap_or_default()
    };
    Ok(HkdfParams {
        prf,
        salt: bytes("Salt"),
        info: bytes("Info"),
        length: cipher.key_bytes,
    })
}

// ---------------------------------------------------------------------------
// Encryption.
// ---------------------------------------------------------------------------

/// `encryptElement()`'s options, by the names Node takes.
#[derive(Clone, Debug, Default)]
pub struct EncryptOptions<'a> {
    /// The element around the result; `saml:EncryptedAssertion` by default.
    pub wrapper: Option<&'a str>,
    /// A [`BLOCK_CIPHERS`] name; `aes256-gcm` when absent or unknown.
    pub algorithm: Option<&'a str>,
    /// A [`KEY_TRANSPORTS`] name; `rsa-oaep-mgf1p` when absent or unknown.
    pub key_transport: Option<&'a str>,
    /// A [`KEY_WRAPS`] name, for an EC recipient; `kw-aes256` by default.
    pub key_wrap: Option<&'a str>,
    /// `mode.allowsLegacyHashes()`: development, or product with
    /// `crypto.allowLegacyHashes` on. Without it `rsa-oaep-mgf1p` — named
    /// or the default — is written as `rsa-oaep` (#1469, ASVS 5.0.0
    /// 11.4.1), whose digest and mask are not SHA-1.
    pub allows_legacy_hashes: bool,
    /// The EncryptedData alone, with no wrapper: WS-Security's form.
    pub bare: bool,
    /// The XML surface the caller is on, for a composite ML-KEM recipient.
    pub composites: XmlComposites,
}

fn random(n: usize) -> CryptoResult<Vec<u8>> {
    let mut out = vec![0u8; n];
    rand_bytes(&mut out)?;
    Ok(out)
}

/// The content, encrypted: IV || ciphertext [|| tag].
fn seal_content(
    cipher: BlockCipher,
    key: &[u8],
    plain: &[u8],
) -> CryptoResult<Vec<u8>> {
    let iv = random(cipher.iv_bytes())?;
    let mut out = iv.clone();
    if cipher.gcm {
        let mut tag = vec![0u8; 16];
        out.extend(encrypt_aead(
            cipher.symm(),
            key,
            Some(&iv),
            &[],
            plain,
            &mut tag,
        )?);
        out.extend(tag);
    } else {
        // forge's CBC pads with PKCS#7, which is one of the paddings XML
        // Encryption's rule accepts.
        out.extend(openssl::symm::encrypt(
            cipher.symm(),
            key,
            Some(&iv),
            plain,
        )?);
    }
    Ok(out)
}

/// `encryptElement()`: one element encrypted to a recipient's certificate,
/// wrapped in the element the caller names. RSA recipients get the content
/// key transported, EC ones agreed with ECDH-ES, ML-KEM ones encapsulated.
///
/// The refusal of a composite the surface does not list carries its code
/// ([`CryptoError::code`]).
#[tracing::instrument(level = "debug", skip_all)]
pub fn encrypt_element(
    xml: &str,
    cert_pem: &str,
    o: &EncryptOptions,
) -> CryptoResult<String> {
    let wrapper = o.wrapper.unwrap_or("saml:EncryptedAssertion");
    let cipher = o
        .algorithm
        .and_then(|a| BLOCK_CIPHERS.iter().find(|c| c.name == a))
        .copied()
        .unwrap_or(BLOCK_CIPHERS[0]);
    let named = o
        .key_transport
        .filter(|t| KEY_TRANSPORTS.iter().any(|k| k.name == *t))
        .unwrap_or("rsa-oaep-mgf1p");
    let transport = if named == "rsa-oaep-mgf1p" && !o.allows_legacy_hashes {
        "rsa-oaep"
    } else {
        named
    };
    let wrap = o
        .key_wrap
        .and_then(|w| KEY_WRAPS.iter().find(|k| k.0 == w))
        .copied()
        .unwrap_or(KEY_WRAPS[2]);
    let recipient = recipient_public_key(cert_pem)?;
    let recipient_info = format!(
        "<ds:X509Data><ds:X509Certificate>{}</ds:X509Certificate></ds:X509Data>",
        strip_armor(cert_pem)
    );
    // An ML-KEM recipient's content key is derived rather than drawn, so the
    // key is worked out before the content is sealed under it.
    let (content_key, encrypted_key) =
        match kem_by_key_type(&recipient.key_type()) {
            Some(kem) => kem_key(
                &recipient,
                kem,
                cipher,
                &recipient_info,
                &o.composites,
            )?,
            None => {
                let RecipientKey::Key(key) = &recipient else {
                    return Err(CryptoError::new(
                    "a composite ML-DSA certificate holds a signing key, and \
                     nothing is encrypted to one",
                ));
                };
                let content_key = random(cipher.key_bytes)?;
                let element = if key.id() == Id::EC {
                    ecdh_es_key(key, &content_key, wrap, &recipient_info)?
                } else {
                    rsa_key(key, &content_key, transport, &recipient_info)?
                };
                (content_key, element)
            }
        };
    let body = seal_content(cipher, &content_key, xml.as_bytes())?;
    let data = format!(
        "<xenc:EncryptedData xmlns:xenc=\"{xenc}\" \
         Type=\"{xenc}Element\"><xenc:EncryptionMethod Algorithm=\"{alg}\"/>\
         <ds:KeyInfo xmlns:ds=\"{ds}\">{key}</ds:KeyInfo><xenc:CipherData>\
         <xenc:CipherValue>{body}</xenc:CipherValue></xenc:CipherData>\
         </xenc:EncryptedData>",
        xenc = XENC_NS,
        alg = cipher.uri,
        ds = DS_NS,
        key = encrypted_key,
        body = b64(&body)
    );
    Ok(if o.bare {
        data
    } else {
        format!("<{w} xmlns:saml=\"{NS_SAML}\">{data}</{w}>", w = wrapper)
    })
}

/// The content key an encapsulation yields, and its EncryptedKey: every
/// parameter of the derivation is written into the document, so a recipient
/// agrees with nothing by default.
fn kem_key(
    recipient: &RecipientKey,
    kem: XmlKem,
    cipher: BlockCipher,
    recipient_info: &str,
    composites: &XmlComposites,
) -> CryptoResult<(Vec<u8>, String)> {
    let (ciphertext, secret) = match recipient {
        RecipientKey::CompositeKem { kem: engine, raw } => {
            if let Some(cause) = composites.cause(kem.name) {
                return Err(CryptoError::coded(cause.message, cause.code));
            }
            let made = engine.encapsulate(raw)?;
            (made.ciphertext, made.shared_secret)
        }
        RecipientKey::Key(key) => pq::encapsulate(key)?,
        RecipientKey::CompositeSignature { .. } => {
            return Err(CryptoError::new("not a key to encapsulate to"))
        }
    };
    let info = format!("{}|{}", kem.uri, cipher.uri);
    let content_key = kem_content_key(
        &secret,
        &HkdfParams {
            prf: "sha256",
            salt: Vec::new(),
            info: info.clone().into_bytes(),
            length: cipher.key_bytes,
        },
    )?;
    let element = format!(
        "<xenc:EncryptedKey><xenc:EncryptionMethod Algorithm=\"{kem}\">\
         <xenc11:KeyDerivationMethod xmlns:xenc11=\"{XENC11_NS}\" \
         Algorithm=\"{HKDF_URI}\"><dsig-more:HKDFParams \
         xmlns:dsig-more=\"{DSIG_MORE_2021}\"><dsig-more:PRF \
         Algorithm=\"{prf}\"/><dsig-more:Info>{info}</dsig-more:Info>\
         <dsig-more:KeyLength>{length}</dsig-more:KeyLength>\
         </dsig-more:HKDFParams></xenc11:KeyDerivationMethod>\
         </xenc:EncryptionMethod><ds:KeyInfo>{recipient_info}</ds:KeyInfo>\
         <xenc:CipherData><xenc:CipherValue>{value}</xenc:CipherValue>\
         </xenc:CipherData></xenc:EncryptedKey>",
        kem = kem.uri,
        prf = uri_of(&HKDF_PRFS, "sha256"),
        info = b64(info.as_bytes()),
        length = cipher.key_bytes,
        value = b64(&ciphertext),
    );
    Ok((content_key, element))
}

/// The certificate's base64, its `-----…-----` lines and whitespace gone.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn strip_armor(pem: &str) -> String {
    let mut out = String::new();
    let mut rest = pem;
    while let Some(start) = rest.find("-----") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 5..];
        match after.find("-----") {
            Some(end) => rest = &after[end + 5..],
            None => {
                rest = "";
            }
        }
    }
    out.push_str(rest);
    out.chars().filter(|c| !c.is_whitespace()).collect()
}

fn rsa_key(
    recipient: &PKeyRef<Public>,
    content_key: &[u8],
    transport: &str,
    recipient_info: &str,
) -> CryptoResult<String> {
    let mut enc = Encrypter::new(recipient)?;
    let oaep = transport != "rsa-1_5";
    let hash_name = if transport == "rsa-oaep" {
        "sha256"
    } else {
        "sha1"
    };
    if oaep {
        enc.set_rsa_padding(Padding::PKCS1_OAEP)?;
        enc.set_rsa_oaep_md(md_of(hash_name))?;
        enc.set_rsa_mgf1_md(md_of(hash_name))?;
    } else {
        enc.set_rsa_padding(Padding::PKCS1)?;
    }
    let mut wrapped = vec![0u8; enc.encrypt_len(content_key)?];
    let n = enc.encrypt(content_key, &mut wrapped)?;
    wrapped.truncate(n);
    let digest = if oaep {
        format!(
            "<ds:DigestMethod xmlns:ds=\"{}\" Algorithm=\"{}\"/>",
            DS_NS,
            uri_of(&OAEP_DIGESTS, hash_name)
        )
    } else {
        String::new()
    };
    let mgf = if transport == "rsa-oaep" {
        format!(
            "<xenc11:MGF xmlns:xenc11=\"{}\" Algorithm=\"{}\"/>",
            XENC11_NS,
            uri_of(&MGF1_URIS, hash_name)
        )
    } else {
        String::new()
    };
    Ok(format!(
        "<xenc:EncryptedKey><xenc:EncryptionMethod Algorithm=\"{}\">{}{}\
         </xenc:EncryptionMethod><ds:KeyInfo>{}</ds:KeyInfo><xenc:CipherData>\
         <xenc:CipherValue>{}</xenc:CipherValue></xenc:CipherData>\
         </xenc:EncryptedKey>",
        KEY_TRANSPORTS
            .iter()
            .find(|t| t.name == transport)
            .map_or("", |t| t.uri),
        digest,
        mgf,
        recipient_info,
        b64(&wrapped)
    ))
}

fn ecdh_es_key(
    recipient: &PKeyRef<Public>,
    content_key: &[u8],
    wrap: (&str, &str, usize),
    recipient_info: &str,
) -> CryptoResult<String> {
    let ec = recipient.ec_key()?;
    let nid = ec.group().curve_name();
    let curve =
        XML_EC_CURVES
            .iter()
            .find(|c| Some(c.3) == nid)
            .ok_or_else(|| {
                CryptoError::new(format!(
                    "the recipient's EC key is on curve {}, and this service \
                 agrees over {}",
                    nid.and_then(|n| n.short_name().ok())
                        .unwrap_or("(unnamed)"),
                    CURVE_LIST
                ))
            })?;
    let group = EcGroup::from_curve_name(curve.3)?;
    let ephemeral = PKey::from_ec_key(EcKey::generate(&group)?)?;
    let mut deriver = Deriver::new(&ephemeral)?;
    deriver.set_peer(recipient)?;
    let z = deriver.derive_to_vec()?;
    let algorithm_id = wrap.1.as_bytes();
    let kek = concat_kdf(&z, wrap.2, "sha256", algorithm_id)?;
    let wrapped = aes_key_wrap(&kek, content_key)?;
    let mut ctx = BigNumContext::new()?;
    let point = ephemeral.ec_key()?.public_key().to_bytes(
        &group,
        PointConversionForm::UNCOMPRESSED,
        &mut ctx,
    )?;
    Ok(format!(
        "<xenc:EncryptedKey><xenc:EncryptionMethod Algorithm=\"{wrap}\"/>\
         <ds:KeyInfo><xenc:AgreementMethod Algorithm=\"{ecdh}\">\
         <xenc11:KeyDerivationMethod xmlns:xenc11=\"{xenc11}\" Algorithm=\"{kdf}\">\
         <xenc11:ConcatKDFParams AlgorithmID=\"{aid}\" PartyUInfo=\"00\" \
         PartyVInfo=\"00\"><ds:DigestMethod Algorithm=\"{sha256}\"/>\
         </xenc11:ConcatKDFParams></xenc11:KeyDerivationMethod>\
         <xenc:OriginatorKeyInfo><ds:KeyValue><dsig11:ECKeyValue \
         xmlns:dsig11=\"{dsig11}\"><dsig11:NamedCurve URI=\"{oid}\"/>\
         <dsig11:PublicKey>{point}</dsig11:PublicKey></dsig11:ECKeyValue>\
         </ds:KeyValue></xenc:OriginatorKeyInfo><xenc:RecipientKeyInfo>{rcpt}\
         </xenc:RecipientKeyInfo></xenc:AgreementMethod></ds:KeyInfo>\
         <xenc:CipherData><xenc:CipherValue>{value}</xenc:CipherValue>\
         </xenc:CipherData></xenc:EncryptedKey>",
        wrap = wrap.1,
        ecdh = ECDH_ES_URI,
        xenc11 = XENC11_NS,
        kdf = CONCAT_KDF_URI,
        aid = hex_bits(algorithm_id),
        sha256 = uri_of(&OAEP_DIGESTS, "sha256"),
        dsig11 = DSIG11_NS,
        oid = curve.0,
        point = b64(&point),
        rcpt = recipient_info,
        value = b64(&wrapped)
    ))
}

// ---------------------------------------------------------------------------
// Decryption.
// ---------------------------------------------------------------------------

/// The caller's allow-lists and the mode. `None` allows everything.
#[derive(Clone, Debug, Default)]
pub struct DecryptOptions {
    pub allowed_ciphers: Option<Vec<String>>,
    pub allowed_key_management: Option<Vec<String>>,
    pub allowed_oaep_digests: Option<Vec<String>>,
    /// `mode.usesBrokenAlgorithms()`: whether an `rsa-1_5` key is
    /// unwrapped, and AES-CBC data read (#1455).
    pub broken_algorithms: bool,
    /// `mode.allowsLegacyHashes()`: whether a key wrapped with OAEP over
    /// SHA-1 is unwrapped (#1469).
    pub allows_legacy_hashes: bool,
    /// The `xmlns` declarations in scope where the element stood (#1668),
    /// by attribute name (`xmlns:soap`): a decrypted SOAP header may rely on
    /// a prefix its Envelope declared.
    pub namespaces: Vec<(String, String)>,
    /// The XML surface the caller is on, for a composite ML-KEM.
    pub composites: XmlComposites,
}

/// `decryptElement()`'s answer.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Decrypted {
    pub ok: bool,
    pub xml: String,
    pub why: String,
    pub code: Option<ErrorCode>,
    /// An algorithm this door does not take, as opposed to a document that
    /// did not decrypt.
    pub refused: bool,
    pub algorithm: String,
    pub key_transport: String,
    pub key_wrap: String,
    pub oaep_digest: String,
}

fn refusal(why: impl Into<String>, code: ErrorCode) -> Decrypted {
    Decrypted {
        why: why.into(),
        code: Some(code),
        ..Decrypted::default()
    }
}

fn refused_by_name(algorithm: &str, why: String, code: ErrorCode) -> Decrypted {
    Decrypted {
        refused: true,
        algorithm: algorithm.to_string(),
        ..refusal(why, code)
    }
}

/// `refusedAlgorithm()`: the caller's allow-list, asked before any key.
fn not_allowed(
    list: &Option<Vec<String>>,
    name: &str,
    what: &str,
) -> Option<Decrypted> {
    let allowed = list.as_ref()?;
    if allowed.iter().any(|a| a == name) {
        return None;
    }
    Some(refused_by_name(
        name,
        format!(
            "the {} is {}, and this recipient accepts only {}",
            what,
            name,
            if allowed.is_empty() {
                "nothing".to_string()
            } else {
                allowed.join(", ")
            }
        ),
        codes::STS_KEYS_0071,
    ))
}

fn attr<'d>(doc: &'d Document, el: NodeId, name: &str) -> &'d str {
    doc.element(el).and_then(|e| e.attr(name)).unwrap_or("")
}

fn child(doc: &Document, el: Option<NodeId>, local: &str) -> Option<NodeId> {
    let el = el?;
    doc.child_elements(el)
        .into_iter()
        .find(|&c| doc.element(c).is_some_and(|e| e.local == local))
}

/// `getElementsByTagNameNS('*', local)[0]` under `el` (never `el` itself),
/// or anywhere in the document when `el` is the document.
fn first(doc: &Document, el: NodeId, local: &str) -> Option<NodeId> {
    doc.descendants(el)
        .into_iter()
        .filter(|&n| n != el)
        .find(|&n| doc.element(n).is_some_and(|e| e.local == local))
}

/// An attribute name that declares a namespace, as the fragment check
/// writes one: `/^xmlns(:[A-Za-z_][\w.-]*)?$/`.
fn declares_namespace(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("xmlns") else {
        return false;
    };
    if rest.is_empty() {
        return true;
    }
    let Some(prefix) = rest.strip_prefix(':') else {
        return false;
    };
    prefix.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && prefix
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c))
}

/// `parsesAsFragment()`: as it stands, or inside a container declaring the
/// prefixes a SAML fragment may inherit and those the caller had in scope.
/// Each value is escaped, so a declaration adds no markup of the sender's.
#[tracing::instrument(level = "debug", skip_all)]
pub fn parses_as_fragment(text: &str, namespaces: &[(String, String)]) -> bool {
    if Document::parse(text).is_ok_and(|d| d.document_element().is_some()) {
        return true;
    }
    let mut scope: Vec<(&str, &str)> = vec![
        ("xmlns:saml", NS_SAML),
        ("xmlns:samlp", NS_SAMLP),
        ("xmlns:ds", DS_NS),
        ("xmlns:xenc", XENC_NS),
    ];
    for (name, value) in namespaces.iter().filter(|n| declares_namespace(&n.0))
    {
        match scope.iter_mut().find(|(n, _)| n == name) {
            Some(own) => own.1 = value,
            None => scope.push((name, value)),
        }
    }
    let declared: String = scope
        .iter()
        .map(|(name, value)| {
            let value = value
                .replace('&', "&amp;")
                .replace('"', "&quot;")
                .replace('<', "&lt;");
            format!(" {name}=\"{value}\"")
        })
        .collect();
    Document::parse(&format!("<x{declared}>{text}</x>")).is_ok()
}

/// `concatKdfBits()`.
fn concat_kdf_bits(hex: &str, what: &str) -> Result<Vec<u8>, String> {
    if hex.is_empty() {
        return Ok(Vec::new());
    }
    if hex.len() % 2 != 0 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!("the ConcatKDFParams {} is not hexBinary", what));
    }
    let bytes: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap_or(0))
        .collect();
    if bytes[0] != 0 {
        return Err(format!(
            "the ConcatKDFParams {} declares {} padding bits, and this \
             service reads whole octets",
            what, bytes[0]
        ));
    }
    Ok(bytes[1..].to_vec())
}

/// The ConcatKDF's digest name, when it is one this service derives with.
fn kdf_digest(
    doc: &Document,
    agreement: NodeId,
) -> Option<(NodeId, Option<NodeId>, &'static str)> {
    let kdf = first(doc, agreement, "KeyDerivationMethod")?;
    let params = first(doc, kdf, "ConcatKDFParams")?;
    let digest_el = first(doc, params, "DigestMethod");
    let hash = name_of(
        &OAEP_DIGESTS,
        digest_el.map_or("", |d| attr(doc, d, "Algorithm")),
    );
    Some((params, digest_el, hash))
}

/// `agreementRefusal()`: what an ECDH-ES agreement asks for that this
/// service does not perform, before any key operation; `None` when usable.
fn agreement_refusal(doc: &Document, agreement: NodeId) -> Option<String> {
    let kdf = first(doc, agreement, "KeyDerivationMethod");
    let kdf_uri = kdf.map_or("", |k| attr(doc, k, "Algorithm"));
    if kdf_uri != CONCAT_KDF_URI {
        return Some(format!(
            "the ECDH-ES agreement derives its key with {}, and this service \
             derives with ConcatKDF only (XML Encryption 1.1 section 5.4.1)",
            if kdf_uri.is_empty() {
                "no KeyDerivationMethod"
            } else {
                kdf_uri
            }
        ));
    }
    let params = kdf.and_then(|k| first(doc, k, "ConcatKDFParams"));
    let digest_el = params.and_then(|p| first(doc, p, "DigestMethod"));
    let hash = name_of(
        &OAEP_DIGESTS,
        digest_el.map_or("", |d| attr(doc, d, "Algorithm")),
    );
    if params.is_none() || hash.is_empty() || hash == "sha1" {
        return Some(format!(
            "the ConcatKDF names {}, and this service derives with SHA-256, \
             SHA-384 or SHA-512 only",
            digest_el.map_or("no digest", |d| attr(doc, d, "Algorithm"))
        ));
    }
    let originator = first(doc, agreement, "OriginatorKeyInfo");
    let curve = originator
        .and_then(|o| first(doc, o, "NamedCurve"))
        .map(|c| attr(doc, c, "URI"));
    if !curve.is_some_and(|c| XML_EC_CURVES.iter().any(|x| x.0 == c)) {
        return Some(format!(
            "the agreement carries no originator ECKeyValue on a curve this \
             service agrees over ({})",
            CURVE_LIST
        ));
    }
    None
}

/// `agreedKey()`: Z from our key and the originator's, and the KDF over it.
fn agreed_key(
    doc: &Document,
    agreement: NodeId,
    private: &PKeyRef<Private>,
    key_bytes: usize,
) -> Result<Vec<u8>, String> {
    let Some((params, _, hash)) = kdf_digest(doc, agreement) else {
        return Err("the ConcatKDF names no digest this service derives with \
                    (SHA-256, SHA-384 or SHA-512)"
            .to_string());
    };
    if hash.is_empty() || hash == "sha1" {
        return Err("the ConcatKDF names no digest this service derives with \
                    (SHA-256, SHA-384 or SHA-512)"
            .to_string());
    }
    let mut other = Vec::new();
    for name in [
        "AlgorithmID",
        "PartyUInfo",
        "PartyVInfo",
        "SuppPubInfo",
        "SuppPrivInfo",
    ] {
        other.extend(concat_kdf_bits(attr(doc, params, name), name)?);
    }
    let originator = first(doc, agreement, "OriginatorKeyInfo");
    let ec_value = originator.and_then(|o| first(doc, o, "ECKeyValue"));
    let curve =
        ec_value
            .and_then(|e| first(doc, e, "NamedCurve"))
            .and_then(|c| {
                XML_EC_CURVES.iter().find(|x| x.0 == attr(doc, c, "URI"))
            });
    let point_el = ec_value.and_then(|e| first(doc, e, "PublicKey"));
    let (Some(curve), Some(point_el)) = (curve, point_el) else {
        return Err(format!(
            "the agreement carries no originator ECKeyValue on a curve this \
             service agrees over ({})",
            CURVE_LIST
        ));
    };
    let point = b64_lenient(doc.text(point_el).trim());
    if point.len() != 1 + 2 * curve.2 || point[0] != 4 {
        return Err(format!(
            "the originator's public key is not an uncompressed point on {}",
            curve.1
        ));
    }
    // Node builds the originator's key from a JWK, which refuses a point
    // off the curve as "Invalid JWK EC key"; the agreement itself fails with
    // OpenSSL's own reason, which is what its catch-all then classifies.
    let originator =
        (|| -> Result<PKey<Public>, openssl::error::ErrorStack> {
            let group = EcGroup::from_curve_name(curve.3)?;
            let mut ctx = BigNumContext::new()?;
            let p = EcPoint::from_bytes(&group, &point, &mut ctx)?;
            PKey::from_ec_key(EcKey::from_public_key(&group, &p)?)
        })()
        .map_err(|_| "Invalid JWK EC key".to_string())?;
    let z = (|| {
        let mut deriver = Deriver::new(private)?;
        deriver.set_peer(&originator)?;
        deriver.derive_to_vec()
    })()
    .map_err(|e| reasons(&e))?;
    concat_kdf(&z, key_bytes, hash, &other).map_err(|e| e.to_string())
}

/// `openXmlContent()`: `(plain, padding ok)`, or `None` when the cipher
/// refuses it outright.
fn open_content(
    cipher: BlockCipher,
    key: &[u8],
    raw: &[u8],
) -> Option<(Vec<u8>, bool)> {
    if raw.len() < cipher.iv_bytes() + cipher.tag_bytes() {
        return None;
    }
    let iv = &raw[..cipher.iv_bytes()];
    if cipher.gcm {
        let tag = &raw[raw.len() - 16..];
        let body = &raw[cipher.iv_bytes()..raw.len() - 16];
        return decrypt_aead(cipher.symm(), key, Some(iv), &[], body, tag)
            .ok()
            .map(|p| (p, true));
    }
    let body = &raw[cipher.iv_bytes()..];
    if body.is_empty() || body.len() % 16 != 0 {
        return None;
    }
    let mut crypter =
        Crypter::new(cipher.symm(), Mode::Decrypt, key, Some(iv)).ok()?;
    crypter.pad(false);
    let mut padded = vec![0u8; body.len() + 16];
    let mut n = crypter.update(body, &mut padded).ok()?;
    n += crypter.finalize(&mut padded[n..]).ok()?;
    padded.truncate(n);
    // No early return on the padding: the caller decodes and parses either
    // way and refuses the three failures as one.
    let count = *padded.last()? as usize;
    let pad_ok = (1..=16).contains(&count);
    let keep = padded.len() - if pad_ok { count } else { 0 };
    padded.truncate(keep);
    Some((padded, pad_ok))
}

const CBC_REFUSAL: &str = "the AES-CBC ciphertext did not decrypt to a \
     well-formed XML element — the key, the ciphertext or its padding is \
     wrong, and which of those it was is deliberately not said (XML \
     Encryption 1.1 section 6.1.3). AES-CBC is unauthenticated; AES-GCM \
     would have detected an altered ciphertext";

/// OpenSSL's reasons for an error, without the codes and source paths a
/// keyword search would match on.
fn reasons(e: &openssl::error::ErrorStack) -> String {
    let all: Vec<String> = e
        .errors()
        .iter()
        .map(|x| x.reason().unwrap_or("an OpenSSL error").to_string())
        .collect();
    if all.is_empty() {
        "an OpenSSL error".to_string()
    } else {
        all.join("; ")
    }
}

/// Node's catch-all: is a thrown message about the key?
fn about_the_key(message: &str) -> bool {
    let lower = message.to_lowercase();
    [
        "oaep", "padding", "rsa", "decrypt", "key", "wrap", "agree", "ecdh",
        "kdf",
    ]
    .iter()
    .any(|w| lower.contains(w))
}

fn thrown(message: String) -> Decrypted {
    if about_the_key(&message) {
        refusal(
            format!(
                "the wrapped key could not be unwrapped with this service's \
                 private key ({}). It was encrypted to a different \
                 certificate — and this service regenerates its key on every \
                 start, so a stale copy of its metadata is the usual cause",
                message
            ),
            codes::STS_KEYS_0024,
        )
    } else {
        refusal(
            format!("the encrypted element could not be read: {}", message),
            codes::STS_KEYS_0025,
        )
    }
}

/// `decryptElement()`: one encrypted element opened with this service's
/// private key. It answers rather than fails.
#[tracing::instrument(level = "debug", skip_all)]
pub fn decrypt_element(
    xml: &str,
    private: &DecryptionKey,
    o: &DecryptOptions,
) -> Decrypted {
    let doc = match Document::parse(xml) {
        Ok(d) => d,
        Err(e) => {
            return refusal(
                format!("the encrypted element is not well-formed XML: {}", e),
                codes::STS_KEYS_0015,
            )
        }
    };
    let root = Document::ROOT;
    let Some(data) = first(&doc, root, "EncryptedData") else {
        return refusal(
            "there is no <xenc:EncryptedData> inside it",
            codes::STS_KEYS_0016,
        );
    };
    let data_method = child(&doc, Some(data), "EncryptionMethod");
    let data_uri = data_method.map_or("", |m| attr(&doc, m, "Algorithm"));
    let Some(cipher) = cipher_by_uri(data_uri) else {
        return refusal(
            format!(
                "the data is encrypted with {}, and this service reads only {}",
                if data_uri.is_empty() {
                    "(no algorithm stated)"
                } else {
                    data_uri
                },
                BLOCK_CIPHERS.map(|c| c.name).join(", ")
            ),
            codes::STS_KEYS_0017,
        );
    };
    if let Some(r) =
        not_allowed(&o.allowed_ciphers, cipher.name, "block cipher")
    {
        return r;
    }
    // AES-CBC IS NOT AUTHENTICATED (#1455, ASVS 5.0.0 11.3.2): product reads
    // only AES-GCM, and refuses before any key is unwrapped.
    if !cipher.gcm && !o.broken_algorithms {
        return refused_by_name(
            cipher.name,
            format!(
                "the data is encrypted with {}, and this realm reads only \
                 AES-GCM in product mode",
                cipher.name
            ),
            codes::STS_KEYS_0195,
        );
    }
    let data_key_info = child(&doc, Some(data), "KeyInfo");
    let key_el = child(&doc, data_key_info, "EncryptedKey")
        .or_else(|| first(&doc, root, "EncryptedKey"));
    let direct_agreement = if key_el.is_none() {
        child(&doc, data_key_info, "AgreementMethod")
    } else {
        None
    };
    if key_el.is_none() && direct_agreement.is_none() {
        return refusal(
            "there is no <xenc:EncryptedKey> inside the KeyInfo or beside the \
             EncryptedData, and no key agreement. A key pointed at with \
             <ds:RetrievalMethod> is legal and is not implemented here",
            codes::STS_KEYS_0018,
        );
    }
    let key_method = child(&doc, key_el, "EncryptionMethod");
    let key_uri = key_method.map_or("", |m| attr(&doc, m, "Algorithm"));
    let transport = key_el.and(transport_by_uri(key_uri).map(|t| t.name));
    let wrap = if key_el.is_some() && transport.is_none() {
        KEY_WRAPS.iter().find(|w| w.1 == key_uri).copied()
    } else {
        None
    };
    // An ML-KEM encapsulation (#2601): neither a transport nor a wrap.
    let kem = if key_el.is_some() && transport.is_none() && wrap.is_none() {
        kem_by_uri(key_uri)
    } else {
        None
    };
    let key_info_of_key = child(&doc, key_el, "KeyInfo");
    let agreement = direct_agreement.or(if wrap.is_some() {
        child(&doc, key_info_of_key, "AgreementMethod")
    } else {
        None
    });
    if key_el.is_some()
        && transport.is_none()
        && kem.is_none()
        && !(wrap.is_some() && agreement.is_some())
    {
        return refusal(
            format!(
                "the key is wrapped with {}, and this service unwraps only {}, \
                 or {} under an ECDH-ES agreement, or decapsulates {}",
                if key_uri.is_empty() {
                    "(no algorithm stated)"
                } else {
                    key_uri
                },
                KEY_TRANSPORTS.map(|t| t.name).join(", "),
                KEY_WRAPS.map(|w| w.0).join(", "),
                XML_KEMS.map(|k| k.name).join(", ")
            ),
            codes::STS_KEYS_0019,
        );
    }
    if let Some(a) = agreement {
        let alg = attr(&doc, a, "Algorithm");
        if alg != ECDH_ES_URI {
            return refused_by_name(
                alg,
                format!(
                    "the key is agreed with {}, and this service agrees only \
                     with ECDH-ES",
                    if alg.is_empty() {
                        "(no algorithm)"
                    } else {
                        alg
                    }
                ),
                codes::STS_KEYS_0073,
            );
        }
        if let Some(why) = agreement_refusal(&doc, a) {
            return refused_by_name("ecdh-es", why, codes::STS_KEYS_0090);
        }
    }
    let management = transport.or(kem.map(|k| k.name)).unwrap_or("ecdh-es");
    if let Some(r) =
        not_allowed(&o.allowed_key_management, management, "key management")
    {
        return r;
    }
    if transport == Some("rsa-1_5") && !o.broken_algorithms {
        return refused_by_name(
            "rsa-1_5",
            "the key is wrapped with rsa-1_5 (RSAES-PKCS1-v1_5), which this \
             realm does not unwrap in product mode — XML Encryption 1.1 \
             section 6.1.2. Encrypt to it with rsa-oaep"
                .to_string(),
            codes::STS_KEYS_0070,
        );
    }
    let mut oaep_hash = "";
    if let Some(t @ ("rsa-oaep" | "rsa-oaep-mgf1p")) = transport {
        let mgf1p = t == "rsa-oaep-mgf1p";
        let digest_el = child(&doc, key_method, "DigestMethod");
        let mgf_el = if mgf1p {
            None
        } else {
            child(&doc, key_method, "MGF")
        };
        let digest = match digest_el {
            Some(d) => name_of(&OAEP_DIGESTS, attr(&doc, d, "Algorithm")),
            None => "sha1",
        };
        let mgf = match mgf_el {
            Some(m) => name_of(&MGF1_URIS, attr(&doc, m, "Algorithm")),
            None => "sha1",
        };
        if digest.is_empty() || mgf.is_empty() || digest != mgf {
            return refused_by_name(
                t,
                format!(
                    "the {} key transport names {} as its digest and {} as \
                     its mask generation function{}; this service unwraps \
                     only a matching pair of SHA-1, SHA-256, SHA-384 or \
                     SHA-512",
                    t,
                    digest_el.map_or("SHA-1", |d| attr(&doc, d, "Algorithm")),
                    mgf_el.map_or("MGF1-SHA-1", |m| attr(&doc, m, "Algorithm")),
                    if mgf1p {
                        " (rsa-oaep-mgf1p fixes MGF1 at SHA-1)"
                    } else {
                        ""
                    }
                ),
                codes::STS_KEYS_0072,
            );
        }
        if !mgf1p {
            if let Some(r) =
                not_allowed(&o.allowed_oaep_digests, digest, "OAEP digest")
            {
                return r;
            }
        }
        // OAEP OVER SHA-1 ONLY WHERE AN OPERATOR ALLOWS IT (#1469).
        if (mgf1p || digest == "sha1") && !o.allows_legacy_hashes {
            return refused_by_name(
                t,
                "the key is wrapped with OAEP over SHA-1, which this realm \
                 does not unwrap unless crypto.allowLegacyHashes is on"
                    .to_string(),
                codes::STS_KEYS_0196,
            );
        }
        oaep_hash = digest;
    }
    let derivation = match kem
        .map(|_| kem_params(&doc, key_method, cipher, o.allows_legacy_hashes))
    {
        None => None,
        Some(Ok(params)) => Some(params),
        Some(Err(refused)) => return *refused,
    };
    let data_cipher =
        child(&doc, child(&doc, Some(data), "CipherData"), "CipherValue");
    let key_cipher =
        child(&doc, child(&doc, key_el, "CipherData"), "CipherValue");
    let Some(data_cipher) =
        data_cipher.filter(|_| key_el.is_none() || key_cipher.is_some())
    else {
        return refusal(
            "the element is missing one of its two <xenc:CipherValue>s — the \
             wrapped key, or the data",
            codes::STS_KEYS_0020,
        );
    };
    let oaep_label = child(&doc, key_method, "OAEPparams")
        .map(|p| b64_lenient(doc.text(p).trim()));
    let wrapped =
        key_cipher.map_or_else(Vec::new, |k| b64_lenient(doc.text(k).trim()));

    // The key.
    let key: Result<Vec<u8>, String> = if let Some(a) = agreement {
        let private = match private.openssl() {
            Ok(key) => key,
            Err(message) => return thrown(message),
        };
        if private.id() != Id::EC {
            return refusal(
                "the element is encrypted by ECDH-ES key agreement and this \
                 recipient's key is not an EC key",
                codes::STS_KEYS_0074,
            );
        }
        let needed = wrap.map_or(cipher.key_bytes, |w| w.2);
        agreed_key(&doc, a, private, needed).and_then(|agreed| match wrap {
            // A wrong key fails the wrap's integrity check, which OpenSSL
            // (node's id-aes*-wrap) reports in these words.
            Some(_) => aes_key_unwrap(&agreed, &wrapped).map_err(|e| {
                if wrapped.len() < 24 || wrapped.len() % 8 != 0 {
                    e.to_string()
                } else {
                    "cipher operation failed".to_string()
                }
            }),
            None => Ok(agreed),
        })
    } else if let (Some(kem), Some(params)) = (kem, derivation) {
        match kem_secret(kem, private, &wrapped, &o.composites) {
            Ok(secret) => {
                kem_content_key(&secret, &params).map_err(|e| e.to_string())
            }
            Err(KemFailure::Refused(refused)) => return *refused,
            Err(KemFailure::Threw(message)) => Err(message),
        }
    } else {
        let t = transport.unwrap_or("");
        private.openssl().and_then(|key| {
            rsa_unwrap(key, t, oaep_hash, oaep_label.as_deref(), &wrapped)
        })
    };
    let key = match key {
        Ok(k) => k,
        Err(message) => return thrown(message),
    };
    if key.len() != cipher.key_bytes {
        return refusal(
            format!(
                "the wrapped key did not unwrap to a {}-byte key, so it was \
                 encrypted to a different certificate. This service \
                 regenerates its key on every start, so a stale copy of its \
                 metadata is the usual cause — fetch /saml2/metadata again",
                cipher.key_bytes
            ),
            codes::STS_KEYS_0021,
        );
    }
    let opened =
        open_content(cipher, &key, &b64_lenient(doc.text(data_cipher).trim()));
    let plain =
        if !cipher.gcm {
            // AES-CBC: one refusal for the padding, the encoding and the parse,
            // all three checked whatever the first said.
            let (bytes, pad_ok) = opened.clone().unwrap_or_default();
            let (text, utf8_ok) = match String::from_utf8(bytes) {
                Ok(t) => (t, true),
                Err(e) => {
                    (String::from_utf8_lossy(e.as_bytes()).into_owned(), false)
                }
            };
            let xml_ok = parses_as_fragment(&text, &o.namespaces);
            if !(pad_ok && utf8_ok && xml_ok && opened.is_some()) {
                return refusal(CBC_REFUSAL, codes::STS_KEYS_0078);
            }
            text
        } else {
            let Some((bytes, _)) = opened else {
                return refusal(
                    "the AES-GCM authentication tag did not verify, so the \
                 ciphertext was altered after it was encrypted",
                    codes::STS_KEYS_0022,
                );
            };
            match String::from_utf8(bytes) {
                Ok(t) => t,
                Err(_) => return refusal(
                    "the decryption produced octets that are not UTF-8 text, \
                     so not an XML element — binary data, which this service \
                     does not decrypt",
                    codes::STS_KEYS_0023,
                ),
            }
        };
    if !parses_as_fragment(&plain, &o.namespaces) {
        return refusal(
            "the decryption produced something that is not well-formed XML",
            codes::STS_KEYS_0023,
        );
    }
    Decrypted {
        ok: true,
        xml: plain,
        algorithm: cipher.name.to_string(),
        key_transport: management.to_string(),
        key_wrap: wrap.map_or(String::new(), |w| w.0.to_string()),
        oaep_digest: oaep_hash.to_string(),
        ..Decrypted::default()
    }
}

/// Why a KEM yielded no secret: a refusal with its own words, or what Node
/// throws and its catch classifies.
enum KemFailure {
    Refused(Box<Decrypted>),
    Threw(String),
}

/// The secret an EncryptedKey encapsulates, by the recipient's own key. A
/// wrong key of the right kind yields a wrong secret and no error.
fn kem_secret(
    kem: XmlKem,
    private: &DecryptionKey,
    ciphertext: &[u8],
    composites: &XmlComposites,
) -> Result<Vec<u8>, KemFailure> {
    let refuse = |why, code| KemFailure::Refused(Box::new(refusal(why, code)));
    let other_key = |ours: &str| {
        refuse(
            format!(
                "the key is encapsulated with {} and this recipient's key is \
                 {}",
                kem.name, ours
            ),
            codes::STS_KEYS_0279,
        )
    };
    let check_length = |article: &str| {
        if ciphertext.len() == kem.ciphertext_len {
            return Ok(());
        }
        Err(refuse(
            format!(
                "{} {} ciphertext is {} octets and this one is {}",
                article,
                kem.name,
                kem.ciphertext_len,
                ciphertext.len()
            ),
            codes::STS_KEYS_0277,
        ))
    };
    if kem.composite {
        if let Some(cause) = composites.cause(kem.name) {
            return Err(KemFailure::Refused(Box::new(refused_by_name(
                kem.name,
                cause.message,
                cause.code,
            ))));
        }
        let DecryptionKey::CompositeKem {
            kem: engine,
            private,
        } = private
        else {
            return Err(other_key("not that composite"));
        };
        let ours = engine.id.to_lowercase();
        if ours != kem.name {
            return Err(other_key(&ours));
        }
        check_length("a")?;
        return engine
            .decapsulate(ciphertext, private)
            .map_err(|e| KemFailure::Threw(e.to_string()));
    }
    let key = private.openssl().map_err(KemFailure::Threw)?;
    let ours = key_type_of(key);
    if ours != kem.name {
        return Err(other_key(if ours.is_empty() {
            "of no known type"
        } else {
            &ours
        }));
    }
    check_length("an")?;
    pq::decapsulate(key, ciphertext)
        .map_err(|e| KemFailure::Threw(e.to_string()))
}

fn rsa_unwrap(
    private: &PKeyRef<Private>,
    transport: &str,
    oaep_hash: &str,
    label: Option<&[u8]>,
    wrapped: &[u8],
) -> Result<Vec<u8>, String> {
    let run = || -> Result<Vec<u8>, openssl::error::ErrorStack> {
        let mut dec = Decrypter::new(private)?;
        if transport == "rsa-1_5" {
            // OpenSSL's implicit rejection, as node's: a padding that does
            // not check unwraps to a deterministic random value, and the
            // length check names the wrong key.
            dec.set_rsa_padding(Padding::PKCS1)?;
        } else {
            let hash = if transport == "rsa-oaep" {
                oaep_hash
            } else {
                "sha1"
            };
            dec.set_rsa_padding(Padding::PKCS1_OAEP)?;
            dec.set_rsa_oaep_md(md_of(hash))?;
            dec.set_rsa_mgf1_md(md_of(hash))?;
            if let Some(label) = label.filter(|l| !l.is_empty()) {
                dec.set_rsa_oaep_label(label)?;
            }
        }
        let mut out = vec![0u8; dec.decrypt_len(wrapped)?];
        let n = dec.decrypt(wrapped, &mut out)?;
        out.truncate(n);
        Ok(out)
    };
    run().map_err(|e| format!("RSA decryption failed: {}", e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use openssl::asn1::Asn1Time;
    use openssl::rsa::Rsa;
    use openssl::x509::{X509Builder, X509NameBuilder};

    fn certificate(key: &PKey<Private>) -> String {
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_nid(Nid::COMMONNAME, "enc").unwrap();
        let name = name.build();
        let mut b = X509Builder::new().unwrap();
        b.set_version(2).unwrap();
        b.set_subject_name(&name).unwrap();
        b.set_issuer_name(&name).unwrap();
        b.set_pubkey(key).unwrap();
        b.set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        b.set_not_after(&Asn1Time::days_from_now(1).unwrap())
            .unwrap();
        b.sign(key, MessageDigest::sha256()).unwrap();
        String::from_utf8(b.build().to_pem().unwrap()).unwrap()
    }

    const PLAIN: &str = "<saml:NameID>alice \u{e9}</saml:NameID>";

    #[test]
    fn every_cipher_and_transport_round_trips() {
        let rsa = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let cert = certificate(&rsa);
        let rsa = DecryptionKey::from(rsa);
        let open = DecryptOptions {
            broken_algorithms: true,
            allows_legacy_hashes: true,
            ..DecryptOptions::default()
        };
        for cipher in BLOCK_CIPHERS {
            for transport in KEY_TRANSPORTS.map(|t| t.name) {
                let enc = encrypt_element(
                    PLAIN,
                    &cert,
                    &EncryptOptions {
                        wrapper: Some("saml:EncryptedID"),
                        algorithm: Some(cipher.name),
                        key_transport: Some(transport),
                        allows_legacy_hashes: true,
                        ..EncryptOptions::default()
                    },
                )
                .unwrap();
                let d = decrypt_element(&enc, &rsa, &open);
                assert!(d.ok, "{} {}: {}", cipher.name, transport, d.why);
                assert_eq!(d.xml, PLAIN);
            }
        }
        let product = DecryptOptions::default();
        let enc = encrypt_element(
            PLAIN,
            &cert,
            &EncryptOptions {
                key_transport: Some("rsa-1_5"),
                ..EncryptOptions::default()
            },
        )
        .unwrap();
        assert_eq!(
            decrypt_element(&enc, &rsa, &product).code,
            Some(codes::STS_KEYS_0070)
        );
        // Product reads no AES-CBC (#1455) and unwraps no OAEP over SHA-1
        // (#1469); and writes rsa-oaep where rsa-oaep-mgf1p was asked.
        let cbc = encrypt_element(
            PLAIN,
            &cert,
            &EncryptOptions {
                algorithm: Some("aes128-cbc"),
                ..EncryptOptions::default()
            },
        )
        .unwrap();
        assert_eq!(
            decrypt_element(&cbc, &rsa, &product).code,
            Some(codes::STS_KEYS_0195)
        );
        let asked = EncryptOptions {
            key_transport: Some("rsa-oaep-mgf1p"),
            ..EncryptOptions::default()
        };
        let oaep = encrypt_element(PLAIN, &cert, &asked).unwrap();
        assert!(oaep.contains("xmlenc11#rsa-oaep\""), "{}", oaep);
        assert!(decrypt_element(&oaep, &rsa, &product).ok);
        let legacy = encrypt_element(
            PLAIN,
            &cert,
            &EncryptOptions {
                allows_legacy_hashes: true,
                ..asked
            },
        )
        .unwrap();
        assert_eq!(
            decrypt_element(&legacy, &rsa, &product).code,
            Some(codes::STS_KEYS_0196)
        );
    }

    #[test]
    fn ecdh_es_on_every_curve() {
        for nid in [Nid::X9_62_PRIME256V1, Nid::SECP384R1, Nid::SECP521R1] {
            let group = EcGroup::from_curve_name(nid).unwrap();
            let key =
                PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
            let cert = certificate(&key);
            let key = DecryptionKey::from(key);
            for (wrap, _, _) in KEY_WRAPS {
                let enc = encrypt_element(
                    PLAIN,
                    &cert,
                    &EncryptOptions {
                        key_wrap: Some(wrap),
                        ..EncryptOptions::default()
                    },
                )
                .unwrap();
                let d = decrypt_element(&enc, &key, &DecryptOptions::default());
                assert!(d.ok, "{:?} {}: {}", nid, wrap, d.why);
                assert_eq!(d.key_transport, "ecdh-es");
            }
        }
    }

    #[test]
    fn a_fragment_may_rely_on_the_callers_namespaces() {
        let text = "<soap:Body/>";
        assert!(!parses_as_fragment(text, &[]));
        let scope = |name: &str, value: &str| {
            vec![(name.to_string(), value.to_string())]
        };
        assert!(parses_as_fragment(text, &scope("xmlns:soap", "urn:a\"<&")));
        assert!(!parses_as_fragment(text, &scope("soap", "urn:a")));
        assert!(!declares_namespace("xmlns:a b"));
    }

    #[test]
    fn a_length_is_read_as_parse_int_reads_it() {
        assert_eq!(parse_int(" 32 octets"), Some(32.0));
        assert_eq!(parse_int("x"), None);
        assert_eq!(parse_int("-1"), Some(-1.0));
    }

    #[test]
    fn concat_kdf_bits_read_whole_octets() {
        assert_eq!(concat_kdf_bits("00AB", "x").unwrap(), vec![0xab]);
        assert!(concat_kdf_bits("01AB", "x").is_err());
        assert!(concat_kdf_bits("0", "x").is_err());
        assert!(concat_kdf_bits("", "x").unwrap().is_empty());
    }
}
