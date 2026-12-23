// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! XML Signature: what the Node service's `common/crypto.js` section 1 and
//! 1a do over `common/crypto_impl/xmldsig.js`, as one module on `sts-xml`.
//!
//! **THE SIGNATURE POLICY IS THE CALLER'S, AS SETTINGS (#1368).** Which
//! methods a realm signs with and accepts, which digests it accepts,
//! `keys.pqcOnly` and the mode arrive in an [`XmlPolicy`], and the four
//! answers `common/signature_policy.ts` gives for the `xml` surface —
//! [`XmlPolicy::sign_cause`], [`XmlPolicy::accept_cause`],
//! [`XmlPolicy::accept_digest_cause`] and the JOSE ES256K question
//! secp256k1 is asked under — are worked out from it here, in Node's order
//! and words, at the same chokepoints: every signer, and the algorithm
//! verdict before any key operation.
//!
//! * [`sign_enveloped`] — `crypto.signXml()`: the ten SignatureMethods
//!   `saml.signatureAlgorithm` offers, each down the path Node sends it. RSA
//!   and the post-quantum rows take `signEnveloped()`'s fixed shape, ECDSA
//!   the general engine's — the two shapes differ (a namespace declaration
//!   on `SignedInfo`, the Reference's transforms, the digest's
//!   canonicalization) and both are reproduced, so an RSA signature, which
//!   is deterministic, is the same BYTES Node makes.
//! * [`verify_xml_signature`] — `crypto.verifyXmlSignature()`: the
//!   signature the document's ROOT carries, against the key the caller names
//!   and never the document's own, every refusal under the code and in the
//!   words Node uses; [`verify_xml_element_signature`] for one nested
//!   element.
//! * [`sign_query_string`] / [`verify_query_string`] — the SAML HTTP Redirect
//!   binding's detached signature.
//!
//! **THE TABLES ARE NODE'S TWO, MERGED.** The vendored registry names what
//! is signed and each method's default digest; `crypto.js` adds what is
//! VERIFIED and names what is refused and why. [`signature_method`] answers
//! from the union, as the vendored engine does once `crypto.js` has
//! registered its rows.
//!
//! **CANONICALIZED IN PLACE.** Node verifies from a serialized copy — the
//! `<ds:Signature>` on its own, and the signed element with the signature
//! removed — onto which it copies the namespaces in scope (#2020). This
//! module canonicalizes in place, where every in-scope declaration is
//! visible already, which is the same octets.
//!
//! A reference resolves within the signature first and then within the
//! signed element, as Node's does; it can only name the element itself,
//! because the reference check runs before.
//!
//! The XPath transforms are refused with Node's own message: xmldom has no
//! `document.evaluate`, so the service has never performed them.

use std::collections::{HashSet, VecDeque};
use std::sync::{LazyLock, Mutex};

use base64::alphabet::STANDARD;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use base64::Engine;
use openssl::bn::BigNum;
use openssl::dsa::DsaSig;
use openssl::ecdsa::EcdsaSig;
use openssl::hash::{hash, MessageDigest};
use openssl::nid::Nid;
use openssl::pkey::{Id, PKey, PKeyRef, Private, Public};
use openssl::rsa::Padding;
use openssl::sign::{RsaPssSaltlen, Signer, Verifier};
use openssl::x509::X509;
use sts_core::errors::{codes, ErrorCode};
use sts_xml::c14n;
use sts_xml::dom::{Document, NodeId};

use crate::error::{CryptoError, CryptoResult};
use crate::keys::{rsa_key_problem, KeyPolicy};
use crate::pq;
use crate::signer::{SignatureScheme, SigningKey};

/// The namespaces and algorithm identifiers.
pub mod uri {
    pub const DS_NS: &str = "http://www.w3.org/2000/09/xmldsig#";
    pub const XENC_NS: &str = "http://www.w3.org/2001/04/xmlenc#";
    pub const XMLDSIG_MORE: &str = "http://www.w3.org/2001/04/xmldsig-more#";
    pub const XMLDSIG_MORE_2007: &str =
        "http://www.w3.org/2007/05/xmldsig-more#";
    pub const XMLDSIG_MORE_2021: &str =
        "http://www.w3.org/2021/04/xmldsig-more#";
    /// draft-eastlake-rfc9231bis-xmlsec-uris' namespace — a DRAFT.
    pub const XMLDSIG_MORE_2026: &str =
        "http://www.w3.org/2026/08/xmldsig-more#";
    pub const XMLDSIG11: &str = "http://www.w3.org/2009/xmldsig11#";
    pub const C14N_EXCLUSIVE: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
    pub const C14N_EXCLUSIVE_WC: &str =
        "http://www.w3.org/2001/10/xml-exc-c14n#WithComments";
    pub const C14N_INCLUSIVE: &str =
        "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";
    pub const C14N_INCLUSIVE_WC: &str =
        "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments";
    pub const TRANSFORM_ENVELOPED: &str =
        "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
    pub const TRANSFORM_BASE64: &str =
        "http://www.w3.org/2000/09/xmldsig#base64";
    pub const TRANSFORM_XPATH: &str =
        "http://www.w3.org/TR/1999/REC-xpath-19991116";
    pub const TRANSFORM_XPATH_FILTER2: &str =
        "http://www.w3.org/2002/06/xmldsig-filter2";
    pub const RSA_SHA256: &str =
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
    pub const SHA1: &str = "http://www.w3.org/2000/09/xmldsig#sha1";
    pub const SHA256: &str = "http://www.w3.org/2001/04/xmlenc#sha256";
    pub const SHA384: &str = "http://www.w3.org/2001/04/xmldsig-more#sha384";
    pub const SHA512: &str = "http://www.w3.org/2001/04/xmlenc#sha512";
}

use uri::*;

mod wssec;
pub use wssec::*;

// ---------------------------------------------------------------------------
// The hashes.
// ---------------------------------------------------------------------------

/// A hash an XML signature or digest names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hash {
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
    Sha3_224,
    Sha3_256,
    Sha3_384,
    Sha3_512,
    Ripemd160,
}

impl Hash {
    /// Node's name for it, which `crypto.js` keys its tables by.
    pub fn node_name(self) -> &'static str {
        match self {
            Hash::Sha1 => "sha1",
            Hash::Sha224 => "sha224",
            Hash::Sha256 => "sha256",
            Hash::Sha384 => "sha384",
            Hash::Sha512 => "sha512",
            Hash::Sha3_224 => "sha3-224",
            Hash::Sha3_256 => "sha3-256",
            Hash::Sha3_384 => "sha3-384",
            Hash::Sha3_512 => "sha3-512",
            Hash::Ripemd160 => "ripemd160",
        }
    }

    pub fn md(self) -> MessageDigest {
        match self {
            Hash::Sha1 => MessageDigest::sha1(),
            Hash::Sha224 => MessageDigest::sha224(),
            Hash::Sha256 => MessageDigest::sha256(),
            Hash::Sha384 => MessageDigest::sha384(),
            Hash::Sha512 => MessageDigest::sha512(),
            Hash::Sha3_224 => MessageDigest::sha3_224(),
            Hash::Sha3_256 => MessageDigest::sha3_256(),
            Hash::Sha3_384 => MessageDigest::sha3_384(),
            Hash::Sha3_512 => MessageDigest::sha3_512(),
            Hash::Ripemd160 => MessageDigest::ripemd160(),
        }
    }

    /// SHA-1 is governed by a setting. RIPEMD-160 (#2584), SHA-224 and
    /// SHA3-224 (#3037) give under the 256 bits of output a signature's hash
    /// is owed: accepted in development, and in product only where an accept
    /// list names them ([`XmlPolicy::refuses_weak`]).
    pub fn weak(self) -> bool {
        matches!(
            self,
            Hash::Sha1 | Hash::Ripemd160 | Hash::Sha224 | Hash::Sha3_224
        )
    }

    /// `hashLabel()`: `SHA3-256`; with `digest`, `SHA-256` and `RIPEMD-160`.
    fn label(self, digest: bool) -> String {
        let upper = self.node_name().to_uppercase();
        if !digest {
            return upper;
        }
        match self {
            Hash::Ripemd160 => "RIPEMD-160".to_string(),
            Hash::Sha3_224
            | Hash::Sha3_256
            | Hash::Sha3_384
            | Hash::Sha3_512 => upper,
            _ => upper.replacen("SHA", "SHA-", 1),
        }
    }

    fn digest_len(self) -> usize {
        self.md().size()
    }
}

// ---------------------------------------------------------------------------
// The SignatureMethods.
// ---------------------------------------------------------------------------

/// How a SignatureMethod is computed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    /// RSASSA-PKCS1-v1_5.
    Rsa,
    /// RSASSA-PSS, MGF1 over the message digest.
    RsaPss,
    Ecdsa,
    EdDsa,
    Dsa,
    /// ML-DSA and SLH-DSA, pure, empty context.
    PostQuantum,
    /// A WS-Security signature with a Kerberos token's session key (#658).
    /// Read, so that a SignedInfo naming one is answered by name; nothing
    /// here holds a shared key, so none is ever verified or made.
    Hmac,
}

/// One SignatureMethod, as the merged registry knows it.
#[derive(Clone, Debug)]
pub struct SignatureMethod {
    pub uri: String,
    /// The algorithm registry's row id (`common/crypto_impl/
    /// algorithm_registry.js`): what `saml.signatureAlgorithms` and
    /// `saml.acceptedSignatureAlgorithms` name.
    pub id: String,
    pub family: Family,
    pub hash: Option<Hash>,
    /// Node's `asymmetricKeyType` values a key must have.
    pub key_types: Vec<String>,
    /// `crypto.js`'s label.
    pub label: String,
    /// The DigestMethod a new Reference pairs with it by default.
    pub default_digest: &'static str,
    /// The OpenSSL algorithm name of a post-quantum row.
    pub pq_alg: Option<&'static str>,
    pub weak: bool,
    pub sha1: bool,
}

const PQ_SIGS: [(&str, &str, &str, &str); 15] = [
    (
        "ml-dsa-44",
        "ML-DSA-44",
        SHA256,
        "ML-DSA-44 (FIPS 204, category 2 — draft)",
    ),
    (
        "ml-dsa-65",
        "ML-DSA-65",
        SHA384,
        "ML-DSA-65 (FIPS 204, category 3 — draft)",
    ),
    (
        "ml-dsa-87",
        "ML-DSA-87",
        SHA512,
        "ML-DSA-87 (FIPS 204, category 5 — draft)",
    ),
    (
        "slh-dsa-sha2-128s",
        "SLH-DSA-SHA2-128s",
        SHA256,
        "SLH-DSA-SHA2-128s (FIPS 205, small — draft)",
    ),
    (
        "slh-dsa-sha2-128f",
        "SLH-DSA-SHA2-128f",
        SHA256,
        "SLH-DSA-SHA2-128f (FIPS 205, fast — draft)",
    ),
    (
        "slh-dsa-sha2-192s",
        "SLH-DSA-SHA2-192s",
        SHA384,
        "SLH-DSA-SHA2-192s (FIPS 205, small — draft)",
    ),
    (
        "slh-dsa-sha2-192f",
        "SLH-DSA-SHA2-192f",
        SHA384,
        "SLH-DSA-SHA2-192f (FIPS 205, fast — draft)",
    ),
    (
        "slh-dsa-sha2-256s",
        "SLH-DSA-SHA2-256s",
        SHA512,
        "SLH-DSA-SHA2-256s (FIPS 205, small — draft)",
    ),
    (
        "slh-dsa-sha2-256f",
        "SLH-DSA-SHA2-256f",
        SHA512,
        "SLH-DSA-SHA2-256f (FIPS 205, fast — draft)",
    ),
    (
        "slh-dsa-shake-128s",
        "SLH-DSA-SHAKE-128s",
        SHA256,
        "SLH-DSA-SHAKE-128s (FIPS 205, small — draft)",
    ),
    (
        "slh-dsa-shake-128f",
        "SLH-DSA-SHAKE-128f",
        SHA256,
        "SLH-DSA-SHAKE-128f (FIPS 205, fast — draft)",
    ),
    (
        "slh-dsa-shake-192s",
        "SLH-DSA-SHAKE-192s",
        SHA384,
        "SLH-DSA-SHAKE-192s (FIPS 205, small — draft)",
    ),
    (
        "slh-dsa-shake-192f",
        "SLH-DSA-SHAKE-192f",
        SHA384,
        "SLH-DSA-SHAKE-192f (FIPS 205, fast — draft)",
    ),
    (
        "slh-dsa-shake-256s",
        "SLH-DSA-SHAKE-256s",
        SHA512,
        "SLH-DSA-SHAKE-256s (FIPS 205, small — draft)",
    ),
    (
        "slh-dsa-shake-256f",
        "SLH-DSA-SHAKE-256f",
        SHA512,
        "SLH-DSA-SHAKE-256f (FIPS 205, fast — draft)",
    ),
];

/// The one stateful scheme: named, never verified.
pub const HSS_LMS_URI: &str = "http://www.w3.org/2026/08/xmldsig-more#hss-lms";

struct Row {
    uri: String,
    family: Family,
    hash: Option<Hash>,
    key_types: Vec<String>,
    label: String,
}

fn row(
    uri: String,
    family: Family,
    hash: Option<Hash>,
    key_types: &[&str],
    label: String,
) -> Row {
    Row {
        uri,
        family,
        hash,
        key_types: key_types.iter().map(|s| s.to_string()).collect(),
        label,
    }
}

/// The registry's row id for a method: the JOSE name where the method has
/// one, else the family and the hash spelled out — as
/// `algorithm_registry.js` names its rows. `tests/xmldsig_vectors.rs` holds
/// every one to the registry's.
fn registry_id(uri: &str, family: Family, hash: Option<Hash>) -> String {
    let h = hash.map(|h| h.label(false)).unwrap_or_default();
    match (family, hash) {
        (Family::Rsa, Some(Hash::Sha1)) => "RS1".to_string(),
        (Family::Rsa, Some(Hash::Sha256 | Hash::Sha384 | Hash::Sha512))
        | (
            Family::RsaPss | Family::Ecdsa | Family::Hmac,
            Some(Hash::Sha256 | Hash::Sha384 | Hash::Sha512),
        ) if !uri.ends_with("#rsa-pss") => {
            let prefix = match family {
                Family::Rsa => "RS",
                Family::RsaPss => "PS",
                Family::Ecdsa => "ES",
                _ => "HS",
            };
            format!("{}{}", prefix, &h[3..])
        }
        (Family::Rsa, _) => format!("RSA-{}", h),
        (Family::RsaPss, _) if uri.ends_with("#rsa-pss") => {
            "RSA-PSS-PARAMS".to_string()
        }
        (Family::RsaPss, _) => format!("RSA-PSS-{}", h),
        (Family::Ecdsa, _) => format!("ECDSA-{}", h),
        (Family::Hmac, _) => format!("HMAC-{}", h),
        (Family::Dsa, _) => format!("DSA-{}", h),
        (Family::EdDsa, _) => {
            if uri.ends_with("ed448") {
                "Ed448".to_string()
            } else {
                "Ed25519".to_string()
            }
        }
        (Family::PostQuantum, _) => PQ_SIGS
            .iter()
            .find(|p| uri.ends_with(&format!("#{}", p.0)))
            .map_or_else(String::new, |p| p.1.to_string()),
    }
}

/// `crypto.js`'s XML_SIGNATURE_METHODS, in its order.
fn verified_rows() -> Vec<Row> {
    let mut out = Vec::new();
    for (hash, uri) in [
        (Hash::Sha1, format!("{}rsa-sha1", DS_NS)),
        (Hash::Sha224, format!("{}rsa-sha224", XMLDSIG_MORE)),
        (Hash::Sha224, format!("{}rsa-sha224", XMLDSIG_MORE_2007)),
        (Hash::Sha256, format!("{}rsa-sha256", XMLDSIG_MORE)),
        (Hash::Sha384, format!("{}rsa-sha384", XMLDSIG_MORE)),
        (Hash::Sha512, format!("{}rsa-sha512", XMLDSIG_MORE)),
        (Hash::Ripemd160, format!("{}rsa-ripemd160", XMLDSIG_MORE)),
    ] {
        let label = format!("RSA-{}", hash.label(false));
        out.push(row(uri, Family::Rsa, Some(hash), &["rsa"], label));
    }
    for hash in [
        Hash::Sha1,
        Hash::Sha224,
        Hash::Sha256,
        Hash::Sha384,
        Hash::Sha512,
        Hash::Sha3_224,
        Hash::Sha3_256,
        Hash::Sha3_384,
        Hash::Sha3_512,
        Hash::Ripemd160,
    ] {
        out.push(row(
            format!("{}{}-rsa-MGF1", XMLDSIG_MORE_2007, hash.node_name()),
            Family::RsaPss,
            Some(hash),
            &["rsa", "rsa-pss"],
            format!("RSASSA-PSS {} with MGF1", hash.label(false)),
        ));
    }
    out.push(row(
        format!("{}rsa-pss", XMLDSIG_MORE_2007),
        Family::RsaPss,
        Some(Hash::Sha256),
        &["rsa", "rsa-pss"],
        "RSASSA-PSS with parameters (RFC 9231 section 2.3.9)".to_string(),
    ));
    for (hash, uri) in [
        (Hash::Sha1, format!("{}ecdsa-sha1", XMLDSIG_MORE)),
        (Hash::Sha224, format!("{}ecdsa-sha224", XMLDSIG_MORE)),
        (Hash::Sha256, format!("{}ecdsa-sha256", XMLDSIG_MORE)),
        (Hash::Sha384, format!("{}ecdsa-sha384", XMLDSIG_MORE)),
        (Hash::Sha512, format!("{}ecdsa-sha512", XMLDSIG_MORE)),
        (
            Hash::Sha3_224,
            format!("{}ecdsa-sha3-224", XMLDSIG_MORE_2021),
        ),
        (
            Hash::Sha3_256,
            format!("{}ecdsa-sha3-256", XMLDSIG_MORE_2021),
        ),
        (
            Hash::Sha3_384,
            format!("{}ecdsa-sha3-384", XMLDSIG_MORE_2021),
        ),
        (
            Hash::Sha3_512,
            format!("{}ecdsa-sha3-512", XMLDSIG_MORE_2021),
        ),
        (
            Hash::Ripemd160,
            format!("{}ecdsa-ripemd160", XMLDSIG_MORE_2007),
        ),
    ] {
        let label = format!("ECDSA-{}", hash.label(false));
        out.push(row(uri, Family::Ecdsa, Some(hash), &["ec"], label));
    }
    out.push(row(
        format!("{}eddsa-ed25519", XMLDSIG_MORE_2021),
        Family::EdDsa,
        None,
        &["ed25519"],
        "EdDSA Ed25519 (RFC 9231)".to_string(),
    ));
    out.push(row(
        format!("{}eddsa-ed448", XMLDSIG_MORE_2021),
        Family::EdDsa,
        None,
        &["ed448"],
        "EdDSA Ed448 (RFC 9231)".to_string(),
    ));
    out.push(row(
        format!("{}dsa-sha1", DS_NS),
        Family::Dsa,
        Some(Hash::Sha1),
        &["dsa"],
        "DSA-SHA1".to_string(),
    ));
    // The HMAC rows (#658), where the registry puts them.
    for (hash, uri) in [
        (Hash::Sha1, format!("{}hmac-sha1", DS_NS)),
        (Hash::Sha256, format!("{}hmac-sha256", XMLDSIG_MORE)),
        (Hash::Sha384, format!("{}hmac-sha384", XMLDSIG_MORE)),
        (Hash::Sha512, format!("{}hmac-sha512", XMLDSIG_MORE)),
    ] {
        let label = format!(
            "HMAC-{} (a Kerberos token's session key)",
            hash.label(false)
        );
        out.push(row(uri, Family::Hmac, Some(hash), &["secret"], label));
    }
    out.push(row(
        format!("{}dsa-sha256", XMLDSIG11),
        Family::Dsa,
        Some(Hash::Sha256),
        &["dsa"],
        "DSA-SHA256 (XMLDSig 1.1)".to_string(),
    ));
    for (suffix, alg, _, label) in PQ_SIGS {
        out.push(row(
            format!("{}{}", XMLDSIG_MORE_2026, suffix),
            Family::PostQuantum,
            None,
            &[alg.to_lowercase().as_str()],
            label.to_string(),
        ));
    }
    out
}

/// The DigestMethod each of the vendored registry's classical rows pairs
/// with by default.
const VENDORED: [(&str, &str); 15] = [
    ("http://www.w3.org/2000/09/xmldsig#rsa-sha1", SHA1),
    ("http://www.w3.org/2001/04/xmldsig-more#rsa-sha256", SHA256),
    ("http://www.w3.org/2001/04/xmldsig-more#rsa-sha384", SHA384),
    ("http://www.w3.org/2001/04/xmldsig-more#rsa-sha512", SHA512),
    (
        "http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1",
        SHA256,
    ),
    (
        "http://www.w3.org/2007/05/xmldsig-more#sha384-rsa-MGF1",
        SHA384,
    ),
    (
        "http://www.w3.org/2007/05/xmldsig-more#sha512-rsa-MGF1",
        SHA512,
    ),
    ("http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha1", SHA1),
    (
        "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256",
        SHA256,
    ),
    (
        "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384",
        SHA384,
    ),
    (
        "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512",
        SHA512,
    ),
    ("http://www.w3.org/2000/09/xmldsig#hmac-sha1", SHA1),
    ("http://www.w3.org/2001/04/xmldsig-more#hmac-sha256", SHA256),
    ("http://www.w3.org/2001/04/xmldsig-more#hmac-sha384", SHA384),
    ("http://www.w3.org/2001/04/xmldsig-more#hmac-sha512", SHA512),
];

static METHODS: LazyLock<Vec<SignatureMethod>> = LazyLock::new(|| {
    verified_rows()
        .into_iter()
        .map(|r| {
            let vendored = VENDORED.iter().find(|v| v.0 == r.uri);
            let pq = PQ_SIGS
                .iter()
                .find(|p| format!("{}{}", XMLDSIG_MORE_2026, p.0) == r.uri);
            let default_digest = match (vendored, pq) {
                (Some(v), _) => v.1,
                (None, Some(p)) => p.2,
                // Registered by crypto.js: SHA-256 paired.
                (None, None) => SHA256,
            };
            let weak = r.hash.is_some_and(Hash::weak);
            let sha1 = r.hash == Some(Hash::Sha1);
            SignatureMethod {
                pq_alg: pq.map(|p| p.1),
                id: registry_id(&r.uri, r.family, r.hash),
                uri: r.uri,
                family: r.family,
                hash: r.hash,
                key_types: r.key_types,
                label: r.label,
                default_digest,
                weak,
                sha1,
            }
        })
        .collect()
});

/// A SignatureMethod this service verifies, or `None`.
pub fn signature_method(uri: &str) -> Option<&'static SignatureMethod> {
    METHODS.iter().find(|m| m.uri == uri)
}

/// Every verified SignatureMethod, in `crypto.js`'s order.
pub fn signature_methods() -> &'static [SignatureMethod] {
    &METHODS
}

/// Why a SignatureMethod is refused by name, or `None`.
pub fn refused_signature_method(method: &str) -> Option<&'static str> {
    let in_ns = |ns: &str, names: &[&str]| {
        names.iter().any(|n| format!("{}{}", ns, n) == method)
    };
    if in_ns(XMLDSIG_MORE, &["rsa-md5", "hmac-md5"]) {
        return Some("MD5 is broken and RFC 9231 says it MUST NOT be used");
    }
    if in_ns(XMLDSIG_MORE_2007, &["md2-rsa-MGF1", "md5-rsa-MGF1"]) {
        return Some("MD2 and MD5 are broken");
    }
    if in_ns(
        XMLDSIG_MORE_2007,
        &[
            "rsa-whirlpool",
            "ecdsa-whirlpool",
            "whirlpool-rsa-MGF1",
            "ripemd128-rsa-MGF1",
        ],
    ) {
        return Some(
            "Whirlpool and RIPEMD-128 are not in node's OpenSSL default \
             provider",
        );
    }
    if in_ns(
        XMLDSIG_MORE,
        &[
            "esign-sha1",
            "esign-sha224",
            "esign-sha256",
            "esign-sha384",
            "esign-sha512",
        ],
    ) {
        return Some("ESIGN has no implementation in OpenSSL");
    }
    if in_ns(
        XMLDSIG_MORE_2021,
        &["eddsa-ed25519ph", "eddsa-ed25519ctx", "eddsa-ed448ph"],
    ) {
        return Some(
            "node verifies pure EdDSA only, not the pre-hashed or context \
             variants",
        );
    }
    if method == HSS_LMS_URI {
        return Some(
            "HSS/LMS is a stateful hash-based scheme and OpenSSL 3.5 (node \
             24) has no verifier for it",
        );
    }
    None
}

// ---------------------------------------------------------------------------
// The DigestMethods.
// ---------------------------------------------------------------------------

/// The DigestMethods computed, `(uri, hash)`, in `crypto.js`'s order.
pub fn digest_methods() -> Vec<(String, Hash)> {
    vec![
        (format!("{}sha1", DS_NS), Hash::Sha1),
        (format!("{}sha224", XMLDSIG_MORE), Hash::Sha224),
        (format!("{}sha256", XENC_NS), Hash::Sha256),
        (format!("{}sha384", XMLDSIG_MORE), Hash::Sha384),
        (format!("{}sha512", XENC_NS), Hash::Sha512),
        (format!("{}sha3-224", XMLDSIG_MORE_2007), Hash::Sha3_224),
        (format!("{}sha3-256", XMLDSIG_MORE_2007), Hash::Sha3_256),
        (format!("{}sha3-384", XMLDSIG_MORE_2007), Hash::Sha3_384),
        (format!("{}sha3-512", XMLDSIG_MORE_2007), Hash::Sha3_512),
        (format!("{}ripemd160", XENC_NS), Hash::Ripemd160),
    ]
}

/// The hash a DigestMethod names, or `None`.
pub fn digest_method(uri: &str) -> Option<Hash> {
    digest_methods()
        .into_iter()
        .find(|(u, _)| u == uri)
        .map(|(_, h)| h)
}

fn refused_digest_method(uri: &str) -> Option<&'static str> {
    if uri == format!("{}md5", XMLDSIG_MORE) {
        return Some("MD5 is broken");
    }
    if uri == format!("{}whirlpool", XMLDSIG_MORE_2007) {
        return Some("Whirlpool is not in node's OpenSSL default provider");
    }
    None
}

// ---------------------------------------------------------------------------
// The policy, and the verdict before any cryptography.
// ---------------------------------------------------------------------------

/// What the mode and the settings decide: every input section 1a and the
/// `xml` surface of `common/signature_policy.ts` read, as the ambient realm
/// holds them. The lists are the settings parsed as that file's `parsed()`
/// parses a csv (trimmed, empty members dropped); an empty list is no list.
/// `Default` is a development realm with no list set and SHA-1 off.
#[derive(Clone, Debug, Default)]
pub struct XmlPolicy {
    /// `saml.allowSha1Signatures` as in force (always off in product).
    pub sha1_allowed: bool,
    /// `mode.usesBrokenAlgorithms()`: development keeps every ECDSA curve.
    pub broken_algorithms: bool,
    /// `saml.signatureAlgorithms`: the row ids this realm signs XML with.
    pub signature_algorithms: Vec<String>,
    /// `saml.acceptedSignatureAlgorithms`: the row ids it accepts.
    pub accepted_signature_algorithms: Vec<String>,
    /// `saml.acceptedDigestAlgorithms`: DigestMethod labels (`SHA-256`).
    pub accepted_digest_algorithms: Vec<String>,
    /// `keys.pqcOnly`.
    pub pqc_only: bool,
    /// `keys.signingAlgorithms`, which decides ES256K for JOSE.
    pub jose_signing_algorithms: Vec<String>,
    /// `keys.acceptedSigningAlgorithms`, the same.
    pub jose_accepted_algorithms: Vec<String>,
    /// `mode.omitsUnapprovedSigningCurves()`: product mode.
    pub omits_unapproved_curves: bool,
    /// `saml.xmlSignatureMinRsaBits`: the smallest RSA key an XML signature
    /// is accepted from; 0 is no floor, which is development's.
    pub min_rsa_bits: u32,
    /// `saml.xmlSignatureRsaExemptKeys`: the SHA-256 of each
    /// SubjectPublicKeyInfo the floor does not hold.
    pub rsa_exempt_keys: Vec<String>,
    /// The keys registered before the floor (#2404), where
    /// `saml.xmlSignatureRsaHonourGrandfathered` is on and the record can be
    /// read; `None` grandfathers nobody.
    pub rsa_grandfathered: Option<GrandfatheredKeys>,
}

/// `xmlRsaGrandfathered`'s slot: whether a key, by the hex SHA-256 of its
/// SubjectPublicKeyInfo and its size, was registered before the floor
/// (`common/xml_rsa_grandfathered.js`). The record is a per-realm store this
/// crate does not read, so the caller hands in how it is asked.
#[derive(Clone)]
pub struct GrandfatheredKeys(pub std::sync::Arc<GrandfatheredKey>);

/// The question: a key's hash and its size.
pub type GrandfatheredKey = dyn Fn(&str, u32) -> bool + Send + Sync;

impl std::fmt::Debug for GrandfatheredKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("GrandfatheredKeys")
    }
}

/// Why the policy refuses an algorithm: `signature_policy.ts`'s `Cause`. The
/// code is never in the message, which callers copy into an
/// `error_description`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cause {
    pub code: ErrorCode,
    pub message: String,
}

impl XmlPolicy {
    // -----------------------------------------------------------------
    // THE ANSWERS BELOW ARE A HOT PATH in Node too, asked for every
    // signature made or checked, and carry no tracing span for the reason
    // its own comment gives: they would drown the log.
    // -----------------------------------------------------------------

    /// `signIds('xml')`: the sign list, or `None`. Under `keys.pqcOnly` a
    /// list naming nothing post-quantum is not a list.
    fn sign_ids(&self) -> Option<&[String]> {
        let list = &self.signature_algorithms;
        if list.is_empty() {
            return None;
        }
        if self.pqc_only
            && !list.iter().any(|id| {
                METHODS
                    .iter()
                    .any(|m| &m.id == id && m.family == Family::PostQuantum)
            })
        {
            return None;
        }
        Some(list)
    }

    /// `signCause('xml', alg)`: why this realm may not sign XML with a
    /// method, or `None`. `alg` is a SignatureMethod URI or a row id; a name
    /// no row has is refused only by a list, and otherwise left to the
    /// signer's own refusal, as in Node.
    ///
    /// One narrowing: Node's `rowOf()` also finds a row id of ANOTHER
    /// surface (`ES256K`, `EdDSA`) and refuses it under `keys.pqcOnly`;
    /// this knows the XML rows only, so such a name reaches the signer,
    /// which refuses it as a method it does not sign with.
    pub fn sign_cause(&self, alg: &str) -> Option<Cause> {
        if alg == "none" {
            return None;
        }
        let row = METHODS.iter().find(|m| m.uri == alg || m.id == alg);
        if let Some(ids) = self.sign_ids() {
            let id = row.map_or(alg, |m| m.id.as_str());
            if !ids.iter().any(|i| i == id) {
                return Some(Cause {
                    code: codes::STS_KEYS_0187,
                    message: format!(
                        "this realm does not sign with {}: \
                         saml.signatureAlgorithms does not list it.",
                        alg
                    ),
                });
            }
        }
        if row.is_some_and(|m| m.family != Family::PostQuantum) && self.pqc_only
        {
            return Some(Cause {
                code: codes::STS_KEYS_0191,
                message: format!(
                    "this realm does not sign with {}: keys.pqcOnly is on.",
                    alg
                ),
            });
        }
        None
    }

    /// `acceptCause('xml', method)`: why this realm may not accept an XML
    /// signature in a method, asked before any key operation. A URI no row
    /// spells is `None`: the verdict's own refusal answers it.
    pub fn accept_cause(&self, method: &str) -> Option<Cause> {
        let row = METHODS.iter().find(|m| m.uri == method)?;
        let accepted = &self.accepted_signature_algorithms;
        if !accepted.is_empty() && !accepted.iter().any(|a| a == &row.id) {
            return Some(Cause {
                code: codes::STS_KEYS_0182,
                message: format!(
                    "this signature is in {}, which \
                     saml.acceptedSignatureAlgorithms does not list.",
                    row.id
                ),
            });
        }
        // `refusesUnapprovedCurve()` asks this of the row id ES256K, which
        // no XML row has; it is kept for the day one does.
        if row.id == "ES256K"
            && accepted.is_empty()
            && self.omits_unapproved_curves
        {
            return Some(Cause {
                code: codes::STS_KEYS_0182,
                message: format!(
                    "this signature is in {}: secp256k1 is not an approved \
                     curve, and in product mode a signature on it is \
                     accepted only where saml.acceptedSignatureAlgorithms \
                     lists it.",
                    row.id
                ),
            });
        }
        if self.refuses_weak(row.weak, row.sha1, &row.id, accepted) {
            return Some(Cause {
                code: codes::STS_KEYS_0275,
                message: format!(
                    "this signature is in {}, a weak algorithm, and in \
                     product mode a weak algorithm is accepted only where \
                     saml.acceptedSignatureAlgorithms lists it.",
                    row.id
                ),
            });
        }
        None
    }

    /// `refusesWeak()` (#2584, #3037): a weak row is accepted in product
    /// only where the accept list names it. A SHA-1 row is left to
    /// `saml.allowSha1Signatures`, which product ignores, so naming one in a
    /// list never admits it.
    fn refuses_weak(
        &self,
        weak: bool,
        sha1: bool,
        id: &str,
        accepted: &[String],
    ) -> bool {
        weak && !sha1
            && !accepted.iter().any(|a| a == id)
            && !self.broken_algorithms
    }

    /// `acceptXmlDigestCause(label)`: why this realm may not accept a
    /// DigestMethod, by its label (`SHA-256`).
    pub fn accept_digest_cause(&self, label: &str) -> Option<Cause> {
        let accepted = &self.accepted_digest_algorithms;
        if !accepted.is_empty() && !accepted.iter().any(|a| a == label) {
            return Some(Cause {
                code: codes::STS_KEYS_0183,
                message: format!(
                    "the DigestMethod {} is not one \
                     saml.acceptedDigestAlgorithms lists",
                    label
                ),
            });
        }
        let hash = digest_methods()
            .into_iter()
            .map(|(_, h)| h)
            .find(|h| h.label(true) == label);
        if hash.is_some_and(|h| {
            self.refuses_weak(h.weak(), h == Hash::Sha1, label, accepted)
        }) {
            return Some(Cause {
                code: codes::STS_KEYS_0275,
                message: format!(
                    "the DigestMethod {} is weak, and in product mode a weak \
                     digest is accepted only where \
                     saml.acceptedDigestAlgorithms lists it",
                    label
                ),
            });
        }
        None
    }

    /// Whether `acceptCause('jose', 'ES256K')` is null, which is what
    /// `xmlEcdsaCurveProblem()` asks before a secp256k1 key verifies an XML
    /// signature (ASVS 5.0.0 11.6.1). JOSE's own list decides where there is
    /// one; without one, product refuses it unless `keys.signingAlgorithms`
    /// names it (`joseSignList()`, which adds RS256 to a list and names
    /// ES256K only where the operator did).
    pub fn accepts_es256k(&self) -> bool {
        let accepted = &self.jose_accepted_algorithms;
        if !accepted.is_empty() {
            return accepted.iter().any(|a| a == "ES256K");
        }
        !self.omits_unapproved_curves
            || self.jose_signing_algorithms.iter().any(|a| a == "ES256K")
    }
}

/// `xmlAlgorithmVerdict()`.
#[derive(Clone, Debug, Default)]
pub struct AlgorithmVerdict {
    pub problem: String,
    pub code: Option<ErrorCode>,
    pub weak: bool,
    pub sha1: bool,
    pub label: String,
}

/// What a SignatureMethod and a set of DigestMethods amount to, before any
/// cryptography; `problem` is empty when they are verified here and the
/// policy allows them.
pub fn algorithm_verdict(
    signature: &str,
    digests: &[String],
    policy: &XmlPolicy,
) -> AlgorithmVerdict {
    algorithm_verdict_keyed(signature, digests, policy, false)
}

/// [`algorithm_verdict`] with `xmlAlgorithmVerdict()`'s `sharedKey`: true
/// only for a WS-Security signature whose KeyInfo names a Kerberos token
/// (#658), where an HMAC is a method this service can check.
#[tracing::instrument(level = "debug", skip_all)]
pub fn algorithm_verdict_keyed(
    signature: &str,
    digests: &[String],
    policy: &XmlPolicy,
    shared_key: bool,
) -> AlgorithmVerdict {
    let Some(sig) = signature_method(signature) else {
        let why = refused_signature_method(signature);
        return AlgorithmVerdict {
            problem: format!(
                "the SignatureMethod {} is not one this service verifies{}",
                if signature.is_empty() {
                    "(none)".to_string()
                } else {
                    format!("\"{}\"", signature)
                },
                why.map(|w| format!(": {}", w)).unwrap_or_default()
            ),
            code: Some(codes::STS_KEYS_0061),
            label: signature.to_string(),
            ..AlgorithmVerdict::default()
        };
    };
    let mut out = AlgorithmVerdict {
        label: sig.label.clone(),
        ..AlgorithmVerdict::default()
    };
    // AN HMAC NEEDS A SHARED KEY (#658). Node's only one is a Kerberos
    // token's session key, in a WS-Security signature whose KeyInfo names
    // the token (`verifyWsSecurityHmac()`, which passes `sharedKey`, and
    // `wssec`'s reading); every other caller answers an HMAC as a method a
    // certificate cannot check.
    if sig.family == Family::Hmac && !shared_key {
        out.problem = format!(
            "the SignatureMethod \"{}\" is an HMAC, which needs a shared \
             key; a certificate cannot check one",
            signature
        );
        out.code = Some(codes::STS_KEYS_0061);
        return out;
    }
    // THE XML ACCEPT CHOKEPOINT (#1368), before any key operation; `weak`
    // and `sha1` are said only of a method the policy lets through.
    if let Some(cause) = policy.accept_cause(signature) {
        out.problem = cause.message;
        out.code = Some(cause.code);
        return out;
    }
    out.weak = sig.weak;
    out.sha1 = sig.sha1;
    let mut sha1_digest = false;
    let mut weak_labels: Vec<String> = Vec::new();
    if sig.weak && !sig.sha1 {
        weak_labels.push(sig.label.clone());
    }
    for uri in digests {
        let Some(hash) = digest_method(uri) else {
            out.problem = format!(
                "the DigestMethod \"{}\" is not one this service computes{}",
                uri,
                refused_digest_method(uri)
                    .map(|w| format!(": {}", w))
                    .unwrap_or_default()
            );
            out.code = Some(codes::STS_KEYS_0061);
            return out;
        };
        if let Some(cause) = policy.accept_digest_cause(&hash.label(true)) {
            out.problem = cause.message;
            out.code = Some(cause.code);
            return out;
        }
        out.weak = out.weak || hash.weak();
        out.sha1 = out.sha1 || hash == Hash::Sha1;
        sha1_digest = sha1_digest || hash == Hash::Sha1;
        if hash.weak()
            && hash != Hash::Sha1
            && !weak_labels.contains(&hash.label(true))
        {
            weak_labels.push(hash.label(true));
        }
    }
    if out.sha1 && !policy.sha1_allowed {
        out.problem = format!(
            "the signature uses SHA-1 ({}{}), which is weak and refused while \
             saml.allowSha1Signatures is off — and always in product mode",
            out.label,
            if sha1_digest {
                ", or a SHA-1 DigestMethod"
            } else {
                ""
            }
        );
        out.code = Some(codes::STS_KEYS_0062);
        return out;
    }
    // A weak method product accepted got here only because an accept list
    // names it (#2584).
    if !policy.broken_algorithms {
        warn_weak_admitted(&weak_labels);
    }
    out
}

/// The weak labels this process has warned of, bounded by the registry's
/// weak rows (`weakXmlAnnounced`).
static WEAK_ANNOUNCED: LazyLock<Mutex<HashSet<String>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));

/// `warnWeakXmlAdmitted()`: once per process and label, never per signature.
fn warn_weak_admitted(labels: &[String]) {
    let Ok(mut said) = WEAK_ANNOUNCED.lock() else {
        return;
    };
    for label in labels {
        if said.insert(label.clone()) {
            tracing::warn!(
                "{}An XML signature in {}, a WEAK algorithm, was accepted in \
                 product mode because saml.acceptedSignatureAlgorithms or \
                 saml.acceptedDigestAlgorithms names it. Remove it from the \
                 list once the partner signs with SHA-256 or better. Said \
                 once per process.",
                sts_core::log::tag(codes::STS_KEYS_0276),
                label
            );
        }
    }
}

/// `signaturePolicy.xmlAlgorithmSupport(digests)` (#1368): what the SAML
/// metadata's Algorithm Support elements publish — `(digests, signing)`.
/// The signing methods are the registry's XML rows in its order, neither
/// weak nor an HMAC, that the policy accepts; the digests are the ones
/// computed here, neither weak nor refused, strongest first.
#[tracing::instrument(level = "debug", skip_all)]
pub fn xml_algorithm_support(policy: &XmlPolicy) -> (Vec<String>, Vec<String>) {
    use crate::algorithms::{Registry, Surface};
    let signing: Vec<String> = Registry::get()
        .on(Surface::Xml)
        .into_iter()
        // A composite is an XML surface's own choice (#2696, STS-KEYS-0296)
        // and this engine makes none, so none is ever enabled here.
        .filter(|row| {
            !row.weak
                && row.family != "hmac"
                && row.pqc.as_deref() != Some("composite")
        })
        .filter_map(|row| row.spelled(Surface::Xml))
        .filter(|uri| policy.accept_cause(uri).is_none())
        .collect();
    const RANK: [&str; 8] = [
        "SHA-512", "SHA-384", "SHA-256", "SHA3-512", "SHA3-384", "SHA3-256",
        "SHA-224", "SHA3-224",
    ];
    let rank = |h: Hash| {
        RANK.iter()
            .position(|r| *r == h.label(true))
            .map(|p| p as i64)
            .unwrap_or(-1)
    };
    let mut digests: Vec<(String, Hash)> = digest_methods()
        .into_iter()
        .filter(|(_, h)| {
            !h.weak() && policy.accept_digest_cause(&h.label(true)).is_none()
        })
        .collect();
    digests.sort_by_key(|(_, h)| rank(*h));
    (digests.into_iter().map(|(u, _)| u).collect(), signing)
}

// ---------------------------------------------------------------------------
// Keys.
// ---------------------------------------------------------------------------

/// Node's `asymmetricKeyType` of a key, or `""`.
pub fn key_type<T>(key: &PKeyRef<T>) -> String {
    let named = match key.id() {
        Id::RSA => "rsa",
        Id::RSA_PSS => "rsa-pss",
        Id::EC => "ec",
        Id::ED25519 => "ed25519",
        Id::ED448 => "ed448",
        Id::DSA => "dsa",
        _ => "",
    };
    if !named.is_empty() {
        return named.to_string();
    }
    PQ_SIGS
        .iter()
        .find(|p| pq::is_a(key, p.1))
        .map(|p| p.1.to_lowercase())
        .unwrap_or_default()
}

/// A key to verify with, and the certificate's subject CN.
pub struct VerificationKey {
    pub key: PKey<Public>,
    pub subject: String,
}

fn first_cn(cert: &X509) -> String {
    cert.subject_name()
        .entries_by_nid(Nid::COMMONNAME)
        .next()
        .and_then(|e| e.data().to_string().ok())
        .unwrap_or_default()
}

/// `verificationKeyFrom()`: a certificate (PEM, or bare base64 DER) or a
/// public key PEM. Never panics; a problem is the `Err`.
pub fn verification_key_from(
    cert: Option<&str>,
    public_key_pem: Option<&str>,
) -> Result<VerificationKey, String> {
    if let Some(cert) = cert.filter(|c| !c.is_empty()) {
        let text = cert.trim();
        let parsed = if text.starts_with("-----BEGIN") {
            X509::from_pem(text.as_bytes()).map_err(|e| e.to_string())
        } else {
            let der: String =
                text.chars().filter(|c| !c.is_whitespace()).collect();
            decode_base64(&der)
                .ok_or_else(|| "not base64".to_string())
                .and_then(|d| X509::from_der(&d).map_err(|e| e.to_string()))
        };
        return parsed
            .and_then(|c| {
                let key = c.public_key().map_err(|e| e.to_string())?;
                Ok(VerificationKey {
                    key,
                    subject: first_cn(&c),
                })
            })
            .map_err(|e| format!("the certificate could not be read: {}", e));
    }
    if let Some(pem) = public_key_pem.filter(|p| !p.is_empty()) {
        return PKey::public_key_from_pem(pem.as_bytes())
            .map(|key| VerificationKey {
                key,
                subject: String::new(),
            })
            .map_err(|e| format!("the public key could not be read: {}", e));
    }
    Err("no certificate or public key was given".to_string())
}

/// The curves of at least 256 bits an XML ECDSA key may be on in product.
const XML_ECDSA_CURVES: [Nid; 8] = [
    Nid::X9_62_PRIME256V1,
    Nid::SECP384R1,
    Nid::SECP521R1,
    Nid::SECP256K1,
    Nid::BRAINPOOL_P256R1,
    Nid::BRAINPOOL_P320R1,
    Nid::BRAINPOOL_P384R1,
    Nid::BRAINPOOL_P512R1,
];

/// `xmlEcdsaCurveProblem()`: a curve weaker than P-256, refused in product.
pub fn ecdsa_curve_problem(
    key: &PKeyRef<Public>,
    policy: &XmlPolicy,
) -> Option<String> {
    let curve = key.ec_key().ok().and_then(|ec| ec.group().curve_name());
    // secp256k1 is at least 256 bits and still not an approved curve (ASVS
    // 5.0.0 11.6.1): it verifies an XML signature only where JOSE's ES256K
    // is accepted — in product, where keys.acceptedSigningAlgorithms or
    // keys.signingAlgorithms names it; in development, unless a JOSE accept
    // list leaves it out.
    if curve == Some(Nid::SECP256K1) && !policy.accepts_es256k() {
        return Some(
            "an ECDSA key on secp256k1, which is not an approved curve and \
             verifies an XML signature in product mode only where \
             keys.acceptedSigningAlgorithms lists ES256K"
                .to_string(),
        );
    }
    if curve.is_some_and(|c| XML_ECDSA_CURVES.contains(&c))
        || policy.broken_algorithms
    {
        return None;
    }
    let name = curve
        .and_then(|c| c.short_name().ok())
        .unwrap_or("an unnamed curve");
    Some(format!(
        "an ECDSA key on {}, weaker than P-256, which verifies no XML \
         signature in product mode",
        name
    ))
}

/// `xmlRsaFloorRegistrationProblem(certificate)`: why a certificate (DER) that is
/// being registered to verify XML signatures is refused for the size of its
/// RSA key, or `None`; one that cannot be read is another rule's to refuse.
#[tracing::instrument(level = "debug", skip_all)]
pub fn rsa_floor_registration_problem(
    certificate: &[u8],
    policy: &XmlPolicy,
) -> Option<String> {
    let key = X509::from_der(certificate).ok()?.public_key().ok()?;
    under_the_floor(&key, policy)
}

fn under_the_floor(
    key: &PKeyRef<Public>,
    policy: &XmlPolicy,
) -> Option<String> {
    let v = rsa_floor_verdict(key, policy, true, false)?;
    Some(format!(
        "its RSA key is {} bits, under the {} bits \
         saml.xmlSignatureMinRsaBits requires of a key that signs XML, so \
         every signature it made would be refused. Lower \
         saml.xmlSignatureMinRsaBits, or list this key's SHA-256 {} in \
         saml.xmlSignatureRsaExemptKeys, to register it",
        v.bits, v.floor, v.thumbprint
    ))
}

/// Why a certificate's key can make no XML signature verified here, or
/// `None` — what a registration asks before trusting one.
pub fn xml_signature_key_problem(
    certificate: &str,
    policy: &XmlPolicy,
) -> Option<String> {
    let found = match verification_key_from(Some(certificate), None) {
        Ok(found) => found,
        Err(problem) => return Some(problem),
    };
    let kind = key_type(&found.key);
    if kind == "ec" {
        if let Some(weak) = ecdsa_curve_problem(&found.key, policy) {
            return Some(format!("its public key is {}", weak));
        }
    }
    // Under the realm's RSA floor: a certificate every signature of which
    // would be refused is refused where it is registered. The grandfather
    // record is not asked, since a NEW registration is not grandfathered.
    if let Some(weak) = under_the_floor(&found.key, policy) {
        return Some(weak);
    }
    let usable = METHODS.iter().any(|m| m.key_types.contains(&kind));
    if usable {
        return None;
    }
    Some(format!(
        "its public key is {}, which makes no XML signature this service \
         verifies",
        if kind.is_empty() {
            "of an unknown type"
        } else {
            &kind
        }
    ))
}

// ---------------------------------------------------------------------------
// THE RSA FLOOR (ASVS 5.0.0 11.2.3; #2404, #2461, #2479). XMLDSig names no
// floor; `saml.xmlSignatureMinRsaBits` does, 3072 in product and 0 in
// development. One partner is let through by its KEY
// (`saml.xmlSignatureRsaExemptKeys`) rather than by lowering the realm, and
// a key registered before the floor by the grandfather record. Asked where a
// verifier resolves its key, before any cryptography, so the refusal has its
// own code and does not read as a signature that does not verify.
// ---------------------------------------------------------------------------

/// `PEER_RSA_RFC_BITS`: RFC 7518's own floor, which `rfcRsaFloor` holds this
/// service's own keys to.
const RFC_RSA_BITS: u32 = 2048;

/// `XML_RSA_FLOOR_LOG_LIMIT`: how many keys a process remembers saying a
/// refusal, or a grandfathered use, of.
const RSA_FLOOR_LOG_LIMIT: usize = 256;

/// `xmlRsaFloorVerdict()`'s facts about a refused key.
struct RsaFloorVerdict {
    bits: u32,
    floor: u32,
    thumbprint: String,
}

/// `xmlRsaThumbprint()`: the hex SHA-256 of the SubjectPublicKeyInfo.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn rsa_thumbprint(key: &PKeyRef<Public>) -> String {
    // It only names the key in a log line, so none is ''.
    let spki = key.public_key_to_der().unwrap_or_default();
    hash(MessageDigest::sha256(), &spki)
        .map(|d| d.iter().map(|b| format!("{:02x}", b)).collect())
        .unwrap_or_default()
}

/// Whether a key is new to a bounded list of the ones already said, moving
/// it to the end: one line per key per process, the oldest forgotten.
fn first_said(said: &Mutex<VecDeque<String>>, thumbprint: &str) -> bool {
    let Ok(mut said) = said.lock() else {
        return false;
    };
    let new = match said.iter().position(|t| t == thumbprint) {
        Some(at) => {
            said.remove(at);
            false
        }
        None => {
            if said.len() >= RSA_FLOOR_LOG_LIMIT {
                said.pop_front();
            }
            true
        }
    };
    said.push_back(thumbprint.to_string());
    new
}

static FLOOR_SAID: LazyLock<Mutex<VecDeque<String>>> =
    LazyLock::new(|| Mutex::new(VecDeque::new()));
static GRANDFATHERED_SAID: LazyLock<Mutex<VecDeque<String>>> =
    LazyLock::new(|| Mutex::new(VecDeque::new()));

/// `xmlRsaFloorVerdict()`: `None` when the key may sign. `registration` asks
/// for a key being registered, which the grandfather record does not admit;
/// `rfc_floor` is a verification with one of this service's OWN keys, held
/// to 2048 bits (#2479).
fn rsa_floor_verdict(
    key: &PKeyRef<Public>,
    policy: &XmlPolicy,
    registration: bool,
    rfc_floor: bool,
) -> Option<RsaFloorVerdict> {
    if !matches!(key.id(), Id::RSA | Id::RSA_PSS) {
        return None;
    }
    let (bits, floor) = (key.bits(), policy.min_rsa_bits);
    if floor == 0
        || bits >= floor
        || (rfc_floor && !registration && bits >= RFC_RSA_BITS)
    {
        return None;
    }
    let thumbprint = rsa_thumbprint(key);
    if policy
        .rsa_exempt_keys
        .iter()
        .any(|k| k.trim().to_lowercase().replace(':', "") == thumbprint)
    {
        return None;
    }
    if !registration
        && policy
            .rsa_grandfathered
            .as_ref()
            .is_some_and(|held| (held.0)(&thumbprint, bits))
    {
        if first_said(&GRANDFATHERED_SAID, &thumbprint) {
            tracing::warn!(
                "{}an XML signature by a {}-bit RSA key, under the {} bits \
                 saml.xmlSignatureMinRsaBits requires, was accepted because \
                 the key was already registered when that floor was first \
                 recorded (grandfathered). This stops in 1.3.0: add {} to \
                 saml.xmlSignatureRsaExemptKeys to keep it. Logged once per \
                 key.",
                sts_core::log::tag(codes::STS_SAML_0122),
                bits,
                floor,
                thumbprint
            );
        }
        return None;
    }
    Some(RsaFloorVerdict {
        bits,
        floor,
        thumbprint,
    })
}

/// `xmlRsaFloorProblem()`: why a key is under the realm's floor, or `None`,
/// logging a refused key once.
fn rsa_floor_problem(
    found: &VerificationKey,
    policy: &XmlPolicy,
    rfc_floor: bool,
) -> Option<String> {
    let v = rsa_floor_verdict(&found.key, policy, false, rfc_floor)?;
    if first_said(&FLOOR_SAID, &v.thumbprint) {
        tracing::warn!(
            "{}an XML signature by {} was refused: its RSA key is {} bits \
             and saml.xmlSignatureMinRsaBits is {}. To accept this one \
             partner, add its key digest {} to \
             saml.xmlSignatureRsaExemptKeys. Logged once per key.",
            sts_core::log::tag(codes::STS_KEYS_0255),
            if found.subject.is_empty() {
                "a bare key".to_string()
            } else {
                format!("\"{}\"", found.subject)
            },
            v.bits,
            v.floor,
            v.thumbprint
        );
    }
    Some(format!(
        "a {}-bit RSA key, under the {} bits saml.xmlSignatureMinRsaBits \
         requires of an XML signature",
        v.bits, v.floor
    ))
}

/// RFC 9231 section 2.3.9's RSAPSSParams, read: `(hash, salt length)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PssParameters {
    pub hash: Hash,
    pub salt_length: usize,
}

/// `pssParameters()` over a `rsa-pss` SignatureMethod element.
fn pss_parameters(
    doc: &Document,
    method: NodeId,
) -> Result<PssParameters, String> {
    let mut hash = Hash::Sha256;
    let mut salt: Option<usize> = None;
    if let Some(params) =
        first_descendant(doc, method, Some(XMLDSIG_MORE_2007), "RSAPSSParams")
    {
        if let Some(digest) =
            first_descendant(doc, params, Some(DS_NS), "DigestMethod")
        {
            hash = digest_method(attr(doc, digest, "Algorithm")).ok_or(
                "its RSAPSSParams names a DigestMethod this service does not \
                 compute",
            )?;
        }
        if let Some(mgf) = first_descendant(
            doc,
            params,
            Some(XMLDSIG_MORE_2007),
            "MaskGenerationFunction",
        ) {
            let mgf_hash =
                match first_descendant(doc, mgf, Some(DS_NS), "DigestMethod") {
                    Some(d) => digest_method(attr(doc, d, "Algorithm")),
                    None => Some(Hash::Sha256),
                };
            let mgf1 = format!("{}MGF1", XMLDSIG_MORE_2007);
            if attr(doc, mgf, "Algorithm") != mgf1 || mgf_hash != Some(hash) {
                return Err("its RSAPSSParams asks for a mask generation \
                            function other than MGF1 with the message \
                            digest, which node cannot verify"
                    .to_string());
            }
        }
        if let Some(s) =
            first_descendant(doc, params, Some(XMLDSIG_MORE_2007), "SaltLength")
        {
            match js_parse_int(doc.text(s).trim()) {
                Some(n) if n >= 0 => salt = Some(n as usize),
                _ => {
                    return Err("its RSAPSSParams SaltLength is not a number"
                        .to_string())
                }
            }
        }
        if let Some(t) = first_descendant(
            doc,
            params,
            Some(XMLDSIG_MORE_2007),
            "TrailerField",
        ) {
            if doc.text(t).trim() != "1" {
                return Err(
                    "its RSAPSSParams TrailerField is not 1".to_string()
                );
            }
        }
    }
    Ok(PssParameters {
        hash,
        salt_length: salt.unwrap_or_else(|| hash.digest_len()),
    })
}

/// JavaScript's `parseInt(s, 10)`: a leading integer, or `None` for NaN.
fn js_parse_int(s: &str) -> Option<i64> {
    let s = s.trim_start();
    let (sign, rest) = match s.strip_prefix('-') {
        Some(r) => (-1, r),
        None => (1, s.strip_prefix('+').unwrap_or(s)),
    };
    let digits: String =
        rest.chars().take_while(char::is_ascii_digit).collect();
    if digits.is_empty() {
        return None;
    }
    digits.parse::<i64>().ok().map(|n| sign * n)
}

/// An IEEE P1363 `r||s` value as DER, when it is exactly twice `width`.
fn p1363_to_der(signature: &[u8], width: usize, dsa: bool) -> Option<Vec<u8>> {
    if width == 0 || signature.len() != 2 * width {
        return None;
    }
    let r = BigNum::from_slice(&signature[..width]).ok()?;
    let s = BigNum::from_slice(&signature[width..]).ok()?;
    if dsa {
        DsaSig::from_private_components(r, s).ok()?.to_der().ok()
    } else {
        EcdsaSig::from_private_components(r, s).ok()?.to_der().ok()
    }
}

fn digest_verify(
    md: MessageDigest,
    key: &PKeyRef<Public>,
    octets: &[u8],
    signature: &[u8],
    padding: Option<(Padding, Option<usize>)>,
) -> bool {
    let attempt = || -> Result<bool, openssl::error::ErrorStack> {
        let mut verifier = Verifier::new(md, key)?;
        if let Some((pad, salt)) = padding {
            verifier.set_rsa_padding(pad)?;
            if let Some(salt) = salt {
                verifier.set_rsa_pss_saltlen(RsaPssSaltlen::custom(
                    i32::try_from(salt).unwrap_or(i32::MAX),
                ))?;
                verifier.set_rsa_mgf1_md(md)?;
            }
        }
        verifier.verify_oneshot(signature, octets)
    };
    attempt().unwrap_or(false)
}

/// `verifyXmlSignatureValue()`: whether `signature` verifies over `octets`
/// under a method with a key. A key of the wrong type is `false` — another
/// registered certificate may be the right one — and never an error.
pub fn verify_signature_value(
    method: &SignatureMethod,
    key: &PKeyRef<Public>,
    octets: &[u8],
    signature: &[u8],
    pss: Option<PssParameters>,
    policy: &XmlPolicy,
) -> bool {
    let kind = key_type(key);
    if !method.key_types.contains(&kind) {
        return false;
    }
    if matches!(method.family, Family::Rsa | Family::RsaPss) {
        let public = key
            .public_key_to_der()
            .and_then(|der| PKey::public_key_from_der(&der));
        // A key that cannot be read again is one nobody has checked.
        let Ok(public) = public else {
            return false;
        };
        // An exponent or a modulus that makes a forgery. The SIZE floor
        // is asked where each verifier resolves its key
        // (`rsa_floor_problem`), under a code of its own.
        if rsa_key_problem(&public, 0, KeyPolicy::LENIENT).is_some() {
            return false;
        }
    }
    if method.family == Family::Ecdsa {
        if let Some(problem) = ecdsa_curve_problem(key, policy) {
            tracing::info!(
                "{}an XML signature was refused: {}",
                sts_core::log::tag(codes::STS_KEYS_0077),
                problem
            );
            return false;
        }
    }
    let hash = method.hash.unwrap_or(Hash::Sha256);
    match method.family {
        Family::Rsa => digest_verify(
            hash.md(),
            key,
            octets,
            signature,
            Some((Padding::PKCS1, None)),
        ),
        Family::RsaPss => {
            let p = pss.unwrap_or(PssParameters {
                hash,
                salt_length: hash.digest_len(),
            });
            digest_verify(
                p.hash.md(),
                key,
                octets,
                signature,
                Some((Padding::PKCS1_PSS, Some(p.salt_length))),
            )
        }
        Family::Ecdsa | Family::Dsa => {
            let dsa = method.family == Family::Dsa;
            let width = if dsa {
                key.dsa()
                    .ok()
                    .map(|d| (d.q().num_bits() as usize).div_ceil(8))
            } else {
                key.ec_key()
                    .ok()
                    .map(|e| (e.group().order_bits() as usize).div_ceil(8))
            }
            .unwrap_or(0);
            let p1363 =
                p1363_to_der(signature, width, dsa).is_some_and(|der| {
                    digest_verify(hash.md(), key, octets, &der, None)
                });
            // A DER Ecdsa-Sig-Value where XMLDSig 1.1 asks for r||s.
            p1363
                || (signature.first() == Some(&0x30)
                    && digest_verify(hash.md(), key, octets, signature, None))
        }
        Family::EdDsa => Verifier::new_without_digest(key)
            .and_then(|mut v| v.verify_oneshot(signature, octets))
            .unwrap_or(false),
        Family::PostQuantum => method
            .pq_alg
            .and_then(|alg| {
                pq::verify_message(key, alg, octets, signature, None).ok()
            })
            .unwrap_or(false),
        // No public key checks a MAC; `algorithm_verdict` has refused it.
        Family::Hmac => false,
    }
}

// ---------------------------------------------------------------------------
// DOM helpers, each the Node function it is named for.
// ---------------------------------------------------------------------------

fn decode_base64(text: &str) -> Option<Vec<u8>> {
    let engine = GeneralPurpose::new(
        &STANDARD,
        GeneralPurposeConfig::new()
            .with_decode_padding_mode(DecodePaddingMode::Indifferent)
            .with_decode_allow_trailing_bits(true),
    );
    engine.decode(text).ok()
}

fn standard_b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn strip_ws(s: &str) -> String {
    s.chars().filter(|c| !c.is_whitespace()).collect()
}

/// `getAttribute()`, `""` when absent.
fn attr<'d>(doc: &'d Document, el: NodeId, name: &str) -> &'d str {
    doc.element(el).and_then(|e| e.attr(name)).unwrap_or("")
}

/// The first DESCENDANT (never the element itself) with a local name, in
/// any namespace or the one given: `getElementsByTagNameNS(ns, local)[0]`.
fn first_descendant(
    doc: &Document,
    el: NodeId,
    ns: Option<&str>,
    local: &str,
) -> Option<NodeId> {
    all_descendants(doc, el, ns, local).into_iter().next()
}

fn all_descendants(
    doc: &Document,
    el: NodeId,
    ns: Option<&str>,
    local: &str,
) -> Vec<NodeId> {
    doc.descendants(el)
        .into_iter()
        .skip(1)
        .filter(|&n| {
            doc.element(n).is_some_and(|e| {
                e.local == local
                    && ns.is_none_or(|ns| e.ns.as_deref() == Some(ns))
            })
        })
        .collect()
}

/// `directChildByLocal()`, optionally namespace-checked.
fn direct_child(
    doc: &Document,
    el: NodeId,
    local: &str,
    ns: Option<&str>,
) -> Option<NodeId> {
    doc.child_elements(el).into_iter().find(|&c| {
        doc.element(c).is_some_and(|e| {
            e.local == local && ns.is_none_or(|ns| e.ns.as_deref() == Some(ns))
        })
    })
}

/// `crypto.js`'s `idOf()`: the six spellings of an id, in its order.
pub fn id_of(doc: &Document, el: NodeId) -> String {
    for name in ["ID", "AssertionID", "ResponseID", "RequestID", "Id", "id"] {
        let v = attr(doc, el, name);
        if !v.is_empty() {
            return v.to_string();
        }
    }
    String::new()
}

/// The vendored engine's `idOf()`, which its general signer uses.
fn engine_id_of(doc: &Document, el: NodeId) -> String {
    for name in ["ID", "Id", "id", "AssertionID"] {
        let v = attr(doc, el, name);
        if !v.is_empty() {
            return v.to_string();
        }
    }
    String::new()
}

/// The vendored `findById()` over a subtree, the subtree's root included,
/// skipping what lies under `except`.
fn find_by_id(
    doc: &Document,
    root: NodeId,
    id: &str,
    except: Option<NodeId>,
) -> Option<NodeId> {
    doc.descendants(root).into_iter().find(|&n| {
        if except.is_some_and(|x| doc.is_within(n, x)) {
            return false;
        }
        doc.element(n).is_some_and(|e| {
            e.attrs.iter().any(|a| {
                matches!(
                    a.local.as_str(),
                    "Id" | "ID"
                        | "id"
                        | "AssertionID"
                        | "ResponseID"
                        | "RequestID"
                ) && a.value == id
            })
        })
    })
}

// ---------------------------------------------------------------------------
// Canonicalization and the transform chain.
// ---------------------------------------------------------------------------

/// The four canonicalization methods: `(exclusive, comments)`.
fn c14n_method(uri: &str) -> Option<(bool, bool)> {
    match uri {
        C14N_EXCLUSIVE => Some((true, false)),
        C14N_EXCLUSIVE_WC => Some((true, true)),
        C14N_INCLUSIVE => Some((false, false)),
        C14N_INCLUSIVE_WC => Some((false, true)),
        _ => None,
    }
}

/// `prefixSet()`: the PrefixList's names, or `None` when it names none.
fn prefix_set(list: &str) -> Option<Vec<String>> {
    let names: Vec<String> =
        list.split_whitespace().map(str::to_string).collect();
    (!names.is_empty()).then_some(names)
}

/// `canonicalizeBy()` as UTF-8 octets.
fn canonicalize_by(
    doc: &Document,
    node: NodeId,
    uri: &str,
    prefixes: Option<Vec<String>>,
    include: Option<&dyn Fn(NodeId) -> bool>,
) -> CryptoResult<Vec<u8>> {
    c14n::by_method(doc, node, uri, prefixes, include)
        .map(String::into_bytes)
        .ok_or_else(|| {
            CryptoError::new(format!(
                "Unsupported CanonicalizationMethod: {}",
                uri
            ))
        })
}

/// One `ds:Transform`, as `readTransforms()` reads it.
#[derive(Clone, Debug, Default)]
pub struct Transform {
    pub algorithm: String,
    pub prefix_list: Option<String>,
    pub has_xpath: bool,
}

/// `readTransforms()`: a Reference's `ds:Transforms`' `ds:Transform`
/// children and nothing else (XMLDSIG 1.1 section 4.4.3.4). One in another
/// namespace, a second `Transforms`, or any other element inside one is
/// neither run nor skipped: it is an error, and the Reference fails.
fn read_transforms(
    doc: &Document,
    reference: NodeId,
) -> CryptoResult<Vec<Transform>> {
    let in_ds = |n: NodeId| {
        doc.element(n)
            .is_some_and(|e| e.ns.as_deref() == Some(DS_NS))
    };
    let mut container = None;
    for c in doc.child_elements(reference) {
        if doc.element(c).is_none_or(|e| e.local != "Transforms") {
            continue;
        }
        if !in_ds(c) {
            return Err(CryptoError::new(
                "The Reference carries a <Transforms> outside the XML \
                 Signature namespace.",
            ));
        }
        if container.is_some() {
            return Err(CryptoError::new(
                "The Reference carries more than one <Transforms>.",
            ));
        }
        container = Some(c);
    }
    let Some(container) = container else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for el in doc.child_elements(container) {
        if !in_ds(el) || doc.element(el).is_none_or(|e| e.local != "Transform")
        {
            return Err(CryptoError::new(
                "The <Transforms> holds an element that is not a \
                 ds:Transform in the XML Signature namespace.",
            ));
        }
        out.push(Transform {
            algorithm: attr(doc, el, "Algorithm").to_string(),
            prefix_list: first_descendant(doc, el, None, "InclusiveNamespaces")
                .map(|i| attr(doc, i, "PrefixList").to_string()),
            has_xpath: first_descendant(doc, el, None, "XPath").is_some(),
        });
    }
    Ok(out)
}

/// `signatureParts()`: the ONE `ds:SignedInfo` and the ONE
/// `ds:SignatureValue` of a signature, its direct children in the XML
/// Signature namespace. A second, or one in another namespace, is refused
/// rather than chosen between: a reader that picked differently from the
/// verifier would judge a SignedInfo nobody checked.
fn signature_parts(
    doc: &Document,
    sig: NodeId,
) -> Result<(NodeId, NodeId), String> {
    let mut infos = Vec::new();
    let mut values = Vec::new();
    for c in doc.child_elements(sig) {
        let Some(e) = doc.element(c) else { continue };
        let held = match e.local.as_str() {
            "SignedInfo" => &mut infos,
            "SignatureValue" => &mut values,
            _ => continue,
        };
        if e.ns.as_deref() != Some(DS_NS) {
            return Err(format!(
                "The Signature carries a <{}> outside the XML Signature \
                 namespace.",
                e.local
            ));
        }
        held.push(c);
    }
    if infos.len() > 1 || values.len() > 1 {
        return Err(format!(
            "The Signature carries more than one {}.",
            if infos.len() > 1 {
                "<SignedInfo>"
            } else {
                "<SignatureValue>"
            }
        ));
    }
    match (infos.first(), values.first()) {
        (Some(&si), Some(&sv)) => Ok((si, sv)),
        _ => {
            Err("The Signature has no SignedInfo or no SignatureValue."
                .to_string())
        }
    }
}

/// `verifyXml()`'s refusal of a transform: one outside the XML Signature
/// namespace, or a `ds:Transform` outside [`XML_ACCEPTED_TRANSFORMS`],
/// before anything is canonicalized or digested. `None` when all are
/// accepted.
fn transform_refusal(doc: &Document, si: NodeId) -> Option<String> {
    for local in ["Transforms", "Transform"] {
        for t in all_descendants(doc, si, None, local) {
            let ns = doc.element(t).and_then(|e| e.ns.as_deref());
            if ns != Some(DS_NS) {
                return Some(format!(
                    "A Reference carries a <{}> outside the XML Signature \
                     namespace ({}).",
                    local,
                    ns.filter(|n| !n.is_empty()).unwrap_or("no namespace")
                ));
            }
        }
    }
    all_descendants(doc, si, Some(DS_NS), "Transform")
        .into_iter()
        .map(|t| attr(doc, t, "Algorithm"))
        .find(|alg| !XML_ACCEPTED_TRANSFORMS.contains(alg))
        .map(|alg| {
            format!(
                "The Transform \"{}\" is not one this verifier accepts \
                 ({}).",
                alg,
                XML_ACCEPTED_TRANSFORMS.join(", ")
            )
        })
}

const NO_XPATH: &str = "The XPath transforms need the DOM XPath engine \
     (document.evaluate), which this environment does not provide. They work \
     in the browser; they do not work under @xmldom/xmldom.";

/// `transformOctets()`. `removed` is a subtree outside the node-set from the
/// start: the signature Node takes out before it verifies.
fn transform_octets(
    doc: &Document,
    target: NodeId,
    transforms: &[Transform],
    signature: NodeId,
    removed: Option<NodeId>,
) -> CryptoResult<Vec<u8>> {
    let mut enveloped = false;
    let mut octets: Option<Vec<u8>> = None;
    for (i, t) in transforms.iter().enumerate() {
        let alg = t.algorithm.as_str();
        if octets.is_some() {
            return Err(CryptoError::new(format!(
                "Transform {} ({}) follows one that already produced \
                 octets. A canonicalization or the base64 transform ends the \
                 chain.",
                i + 1,
                alg
            )));
        }
        let exclude = |n: NodeId| {
            !(removed.is_some_and(|r| doc.is_within(n, r))
                || (enveloped && doc.is_within(n, signature)))
        };
        if alg == TRANSFORM_ENVELOPED {
            enveloped = true;
        } else if c14n_method(alg).is_some() {
            let prefixes = t.prefix_list.as_deref().and_then(prefix_set);
            octets = Some(canonicalize_by(
                doc,
                target,
                alg,
                prefixes,
                Some(&exclude),
            )?);
        } else if alg == TRANSFORM_BASE64 {
            let mut text = String::new();
            text_of_node_set(doc, target, &exclude, &mut text);
            let read = decode_base64(&strip_ws(&text));
            octets = Some(read.ok_or_else(|| {
                CryptoError::new("The base64 transform's text is not base64.")
            })?);
        } else if alg == TRANSFORM_XPATH {
            if !t.has_xpath {
                return Err(CryptoError::new(
                    "The XPath transform needs an expression.",
                ));
            }
            return Err(CryptoError::new(NO_XPATH));
        } else if alg == TRANSFORM_XPATH_FILTER2 {
            if t.has_xpath {
                return Err(CryptoError::new(NO_XPATH));
            }
        } else {
            return Err(CryptoError::new(format!(
                "Unsupported Transform: {}",
                alg
            )));
        }
    }
    match octets {
        Some(octets) => Ok(octets),
        None => {
            // XMLDSIG section 4.3.3.2: a node-set left over is serialized
            // with INCLUSIVE Canonical XML, omitting comments.
            let exclude = |n: NodeId| {
                !(removed.is_some_and(|r| doc.is_within(n, r))
                    || (enveloped && doc.is_within(n, signature)))
            };
            canonicalize_by(doc, target, C14N_INCLUSIVE, None, Some(&exclude))
        }
    }
}

fn text_of_node_set(
    doc: &Document,
    node: NodeId,
    include: &dyn Fn(NodeId) -> bool,
    out: &mut String,
) {
    match doc.kind(node) {
        sts_xml::dom::NodeKind::Text(t) | sts_xml::dom::NodeKind::CData(t) => {
            if include(node) {
                out.push_str(t);
            }
        }
        _ => {
            for &c in doc.children(node) {
                text_of_node_set(doc, c, include, out);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Signing.
// ---------------------------------------------------------------------------

/// Where an enveloped signature goes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Placement {
    /// After the first child element named `Issuer`, else first.
    #[default]
    AfterIssuer,
    First,
    Last,
}

/// `crypto.signXml()`'s options.
#[derive(Clone, Debug, Default)]
pub struct EnvelopedOptions<'a> {
    /// The SignatureMethod; RSA-SHA256 when `None`.
    pub sig_alg: Option<&'a str>,
    /// The CanonicalizationMethod; exclusive C14N when `None`.
    pub c14n_alg: Option<&'a str>,
    /// The Reference URI; the root's id (`#id`) or `""` when `None`.
    pub ref_uri: Option<&'a str>,
    pub placement: Placement,
    /// Embedded as `ds:X509Data` unless `omit_key_info`.
    pub cert_pem: Option<&'a str>,
    /// `keyInfoXml` (#1064): the signer's `ds:X509Data` — its leaf, chain
    /// and the service Root, as `helpers.xmlSignerKeyInfo()` builds it —
    /// written inside `ds:KeyInfo` in place of the bare certificate, by the
    /// RSA and ECDSA paths. A post-quantum signature takes none.
    pub key_info_xml: Option<&'a str>,
    pub omit_key_info: bool,
    /// The sign chokepoint's settings (#1368).
    pub policy: XmlPolicy,
}

/// Why a document or a query string was not signed: refused by the policy
/// (`signCause()`, with its code — Node marks it on the error it throws), or
/// a signer's own failure.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum XmlSignError {
    #[error("{}", .0.message)]
    Refused(Cause),
    #[error(transparent)]
    Failed(#[from] CryptoError),
}

impl XmlSignError {
    /// The refusal's code, where the policy refused.
    pub fn code(&self) -> Option<ErrorCode> {
        match self {
            XmlSignError::Refused(cause) => Some(cause.code),
            XmlSignError::Failed(_) => None,
        }
    }
}

fn cert_pem_to_b64(pem: &str) -> String {
    strip_ws(
        &pem.replace("-----BEGIN CERTIFICATE-----", "")
            .replace("-----END CERTIFICATE-----", ""),
    )
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// `signEnveloped()`'s `sigAlgSpec()`: the four RSA URIs it signs.
fn rsa_spec(uri: &str) -> Option<(Hash, &'static str)> {
    match uri {
        "http://www.w3.org/2000/09/xmldsig#rsa-sha1" => {
            Some((Hash::Sha1, SHA1))
        }
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256" => {
            Some((Hash::Sha256, SHA256))
        }
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384" => {
            Some((Hash::Sha384, SHA384))
        }
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512" => {
            Some((Hash::Sha512, SHA512))
        }
        _ => None,
    }
}

/// `forgeMdFor()`, for the post-quantum rows' digest pairing.
fn md_for(uri: &str) -> Hash {
    match uri {
        SHA1 => Hash::Sha1,
        SHA384 => Hash::Sha384,
        SHA512 => Hash::Sha512,
        _ => Hash::Sha256,
    }
}

/// `c14nForAlg()`: exclusive or inclusive by substring, never comments,
/// exclusive when neither — `signEnveloped()`'s reading of the URI.
fn c14n_for_alg(alg: &str) -> &'static str {
    if alg.contains("exc-c14n") {
        C14N_EXCLUSIVE
    } else if alg.contains("xml-c14n") {
        C14N_INCLUSIVE
    } else {
        C14N_EXCLUSIVE
    }
}

fn digest_b64(hash: Hash, octets: &[u8]) -> CryptoResult<String> {
    Ok(standard_b64(&openssl::hash::hash(hash.md(), octets)?))
}

fn place(doc: &mut Document, root: NodeId, sig: NodeId, placement: Placement) {
    let before = match placement {
        Placement::Last => None,
        Placement::First => doc.children(root).first().copied(),
        Placement::AfterIssuer => {
            let issuer = doc
                .child_elements(root)
                .into_iter()
                .find(|&c| doc.element(c).is_some_and(|e| e.local == "Issuer"));
            match issuer {
                Some(i) => {
                    let kids = doc.children(root);
                    let at = kids.iter().position(|&k| k == i);
                    at.and_then(|p| kids.get(p + 1).copied())
                }
                None => doc.children(root).first().copied(),
            }
        }
    };
    doc.insert_before(root, sig, before);
}

fn text_into(doc: &mut Document, el: NodeId, text: &str) {
    let t = doc.create_text(text);
    doc.append(el, t);
}

/// The signer for a method: RSA PKCS#1 v1.5, ECDSA as `r||s`, or a pure
/// post-quantum signature.
#[tracing::instrument(level = "debug", skip(key, octets))]
pub(crate) fn sign_octets(
    method: &str,
    key: &PKeyRef<Private>,
    octets: &[u8],
) -> CryptoResult<Vec<u8>> {
    if let Some((hash, _)) = rsa_spec(method) {
        let mut signer = Signer::new(hash.md(), key)?;
        signer.set_rsa_padding(Padding::PKCS1)?;
        return Ok(signer.sign_oneshot_to_vec(octets)?);
    }
    let m = signature_method(method)
        .ok_or_else(|| CryptoError::new(format!("no signer for {}", method)))?;
    match m.family {
        Family::Ecdsa => {
            let hash = m.hash.unwrap_or(Hash::Sha256);
            let ec = key.ec_key()?;
            let width = (ec.group().order_bits() as usize).div_ceil(8);
            let der = {
                let mut signer = Signer::new(hash.md(), key)?;
                signer.sign_oneshot_to_vec(octets)?
            };
            let sig = EcdsaSig::from_der(&der)?;
            let mut out = sig.r().to_vec_padded(width as i32)?;
            out.extend(sig.s().to_vec_padded(width as i32)?);
            Ok(out)
        }
        Family::PostQuantum => {
            let alg =
                m.pq_alg.ok_or_else(|| CryptoError::new("no algorithm"))?;
            pq::sign_message(key, alg, octets, None)
        }
        // These two sign a WS-Security message only: `signs_with()` keeps
        // them from every other caller.
        Family::RsaPss => {
            let hash = m.hash.ok_or_else(|| {
                CryptoError::new(format!("{} names no digest", method))
            })?;
            let mut signer = Signer::new(hash.md(), key)?;
            signer.set_rsa_padding(Padding::PKCS1_PSS)?;
            signer.set_rsa_mgf1_md(hash.md())?;
            signer.set_rsa_pss_saltlen(RsaPssSaltlen::DIGEST_LENGTH)?;
            Ok(signer.sign_oneshot_to_vec(octets)?)
        }
        Family::EdDsa => crate::jws::eddsa_sign(key, octets),
        _ => Err(CryptoError::new(format!(
            "{} is not a SignatureMethod this service signs with",
            method
        ))),
    }
}

/// A DOCUMENT LAID OUT FOR SIGNING, waiting for its SignatureValue: the
/// octets a key signs, and the document the value goes into. Split so that
/// the key may be anywhere — in this process, or in an HSM that answers
/// later.
#[derive(Debug)]
pub struct PreparedSignature {
    method: String,
    octets: Vec<u8>,
    doc: Document,
    value: NodeId,
}

impl PreparedSignature {
    /// The SignatureMethod's URI.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn method(&self) -> &str {
        &self.method
    }

    /// SignedInfo's canonical octets.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn octets(&self) -> &[u8] {
        &self.octets
    }

    /// Writes the SignatureValue and answers the signed document.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn finish(mut self, signature: &[u8]) -> String {
        text_into(&mut self.doc, self.value, &standard_b64(signature));
        self.doc.serialize()
    }

    /// Signs with a key that may be elsewhere.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn sign_by(self, key: &dyn SigningKey) -> CryptoResult<String> {
        let scheme = SignatureScheme::xml(&self.method)?;
        let value = key.sign(scheme, &self.octets).await?;
        Ok(self.finish(&value))
    }

    /// Signs with a key in this process, on this thread.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn sign_with(self, key: &PKeyRef<Private>) -> CryptoResult<String> {
        let value = sign_octets(&self.method, key, &self.octets)?;
        Ok(self.finish(&value))
    }
}

/// The ten SignatureMethods `saml.signatureAlgorithm` offers, and every
/// other post-quantum row of the registry: what [`sign_enveloped`] signs.
pub fn signs_with(method: &str) -> bool {
    rsa_spec(method).is_some()
        || signature_method(method).is_some_and(|m| {
            m.family == Family::PostQuantum
                || (m.family == Family::Ecdsa
                    && VENDORED.iter().any(|v| v.0 == method))
        })
}

/// `crypto.signXml()`: an enveloped signature over the document's root.
///
/// THE XML SIGN CHOKEPOINT (#1368) comes first, and only for a method the
/// caller NAMED, as in Node: the default (RSA-SHA256) is what
/// `xmlSignatureChoice()` already chose within the list.
pub fn sign_enveloped(
    xml: &str,
    key: &PKeyRef<Private>,
    o: &EnvelopedOptions,
) -> Result<String, XmlSignError> {
    Ok(prepare_enveloped(xml, o)?.sign_with(key)?)
}

/// `signXmlOffLoop()`: [`sign_enveloped`] with a key that may be elsewhere.
#[tracing::instrument(level = "debug", skip_all)]
pub async fn sign_enveloped_by(
    xml: &str,
    key: &dyn SigningKey,
    o: &EnvelopedOptions<'_>,
) -> Result<String, XmlSignError> {
    Ok(prepare_enveloped(xml, o)?.sign_by(key).await?)
}

/// The document laid out for [`sign_enveloped`], refused here where the
/// realm does not sign with the method.
#[tracing::instrument(level = "debug", skip_all)]
pub fn prepare_enveloped(
    xml: &str,
    o: &EnvelopedOptions,
) -> Result<PreparedSignature, XmlSignError> {
    if let Some(cause) = o.sig_alg.and_then(|alg| o.policy.sign_cause(alg)) {
        return Err(XmlSignError::Refused(cause));
    }
    Ok(prepare_enveloped_as_asked(xml, o)?)
}

fn prepare_enveloped_as_asked(
    xml: &str,
    o: &EnvelopedOptions,
) -> CryptoResult<PreparedSignature> {
    let sig_alg = o.sig_alg.unwrap_or(RSA_SHA256);
    // `chainKeyInfo`: nothing where no KeyInfo is wanted at all.
    let chain = if o.omit_key_info {
        ""
    } else {
        o.key_info_xml.unwrap_or("")
    };
    if !signs_with(sig_alg) {
        return Err(CryptoError::new(format!(
            "{} is not a SignatureMethod this service signs with",
            sig_alg
        )));
    }
    let mut doc = Document::parse(xml).map_err(|e| {
        CryptoError::new(format!("malformed XML — cannot sign: {}", e))
    })?;
    let root = doc
        .document_element()
        .ok_or_else(|| CryptoError::new("malformed XML — cannot sign."))?;
    let ref_uri = match o.ref_uri {
        Some(r) => r.to_string(),
        None => {
            let id = id_of(&doc, root);
            if id.is_empty() {
                String::new()
            } else {
                format!("#{}", id)
            }
        }
    };
    let method = signature_method(sig_alg);
    if method.is_some_and(|m| m.family == Family::Ecdsa) {
        return prepare_general(doc, root, sig_alg, &ref_uri, chain, o);
    }
    let post_quantum = method.is_some_and(|m| m.family == Family::PostQuantum);
    // signEnveloped(): RSA, and the post-quantum rows.
    let (hash, digest_uri) = match rsa_spec(sig_alg) {
        Some(spec) => spec,
        None => {
            let d = method.map_or(SHA256, |m| m.default_digest);
            (md_for(d), d)
        }
    };
    let c14n_alg = o.c14n_alg.unwrap_or(C14N_EXCLUSIVE);
    let c14n_fn = c14n_for_alg(c14n_alg);
    let digest =
        digest_b64(hash, &canonicalize_by(&doc, root, c14n_fn, None, None)?)?;
    let signed_info = format!(
        "<ds:SignedInfo xmlns:ds=\"{ds}\"><ds:CanonicalizationMethod \
         Algorithm=\"{c}\"/><ds:SignatureMethod Algorithm=\"{s}\"/>\
         <ds:Reference URI=\"{r}\"><ds:Transforms><ds:Transform \
         Algorithm=\"{env}\"/><ds:Transform Algorithm=\"{c}\"/>\
         </ds:Transforms><ds:DigestMethod Algorithm=\"{d}\"/>\
         <ds:DigestValue>{v}</ds:DigestValue></ds:Reference></ds:SignedInfo>",
        ds = DS_NS,
        c = c14n_alg,
        s = sig_alg,
        r = ref_uri,
        env = TRANSFORM_ENVELOPED,
        d = digest_uri,
        v = digest
    );
    let key_info = match o.cert_pem {
        // signEnveloped() wraps a caller's keyInfoXml in ds:KeyInfo itself;
        // crypto.signXml() hands its post-quantum path none.
        _ if !post_quantum && !chain.is_empty() => {
            format!("<ds:KeyInfo>{}</ds:KeyInfo>", chain)
        }
        Some(cert) if !o.omit_key_info && !cert.is_empty() => format!(
            "<ds:KeyInfo><ds:X509Data><ds:X509Certificate>{}\
             </ds:X509Certificate></ds:X509Data></ds:KeyInfo>",
            cert_pem_to_b64(cert)
        ),
        _ => String::new(),
    };
    let signature = format!(
        "<ds:Signature xmlns:ds=\"{}\">{}<ds:SignatureValue>\
         </ds:SignatureValue>{}</ds:Signature>",
        DS_NS, signed_info, key_info
    );
    let sig = import(&mut doc, &signature)?;
    place(&mut doc, root, sig, o.placement);
    let si = direct_child(&doc, sig, "SignedInfo", None)
        .ok_or_else(|| CryptoError::new("no SignedInfo"))?;
    let octets = canonicalize_by(&doc, si, c14n_fn, None, None)?;
    let value = direct_child(&doc, sig, "SignatureValue", None)
        .ok_or_else(|| CryptoError::new("no SignatureValue"))?;
    Ok(PreparedSignature {
        method: sig_alg.to_string(),
        octets,
        doc,
        value,
    })
}

fn import(doc: &mut Document, xml: &str) -> CryptoResult<NodeId> {
    let nodes = doc
        .parse_fragment(xml, &[])
        .map_err(|e| CryptoError::new(e.to_string()))?;
    nodes
        .into_iter()
        .find(|&n| doc.element(n).is_some())
        .ok_or_else(|| CryptoError::new("an empty fragment"))
}

/// The general engine's `signXml()` in enveloped mode — `crypto.signXml()`'s
/// ECDSA path: the one enveloped-signature transform (added, as the engine
/// adds it), so the Reference is digested over INCLUSIVE C14N of the
/// node-set, and the SignedInfo under the method's own comments flag.
fn prepare_general(
    mut doc: Document,
    root: NodeId,
    sig_alg: &str,
    ref_uri: &str,
    chain: &str,
    o: &EnvelopedOptions,
) -> CryptoResult<PreparedSignature> {
    let method = signature_method(sig_alg)
        .ok_or_else(|| CryptoError::new("no method"))?;
    let digest_uri = method.default_digest;
    let digest_hash = digest_method(digest_uri).unwrap_or(Hash::Sha256);
    let c14n_alg = o.c14n_alg.unwrap_or(C14N_EXCLUSIVE);
    if c14n_method(c14n_alg).is_none() {
        return Err(CryptoError::new(format!(
            "Unsupported CanonicalizationMethod: {}",
            c14n_alg
        )));
    }
    let ref_uri = if ref_uri.is_empty() {
        let id = engine_id_of(&doc, root);
        if id.is_empty() {
            String::new()
        } else {
            format!("#{}", id)
        }
    } else {
        ref_uri.to_string()
    };
    // The general engine's buildKeyInfo() answers a caller's keyInfoXml AS
    // IS and ahead of its `none` check, so crypto.signXml() hands it in
    // already wrapped, and only when KeyInfo is wanted.
    let key_info = if !chain.is_empty() {
        format!("<ds:KeyInfo>{}</ds:KeyInfo>", chain)
    } else if o.omit_key_info {
        String::new()
    } else {
        let cert = o.cert_pem.filter(|c| !c.is_empty()).ok_or_else(|| {
            CryptoError::new(
                "KeyInfo was set to X509Data but no certificate was supplied.",
            )
        })?;
        format!(
            "<ds:KeyInfo><ds:X509Data><ds:X509Certificate>{}\
             </ds:X509Certificate></ds:X509Data></ds:KeyInfo>",
            cert_pem_to_b64(cert)
        )
    };
    let signed_info = format!(
        "<ds:SignedInfo><ds:CanonicalizationMethod Algorithm=\"{c}\">\
         </ds:CanonicalizationMethod><ds:SignatureMethod Algorithm=\"{s}\"/>\
         <ds:Reference URI=\"{r}\"><ds:Transforms><ds:Transform \
         Algorithm=\"{env}\"></ds:Transform></ds:Transforms>\
         <ds:DigestMethod Algorithm=\"{d}\"/><ds:DigestValue>\
         </ds:DigestValue></ds:Reference></ds:SignedInfo>",
        c = xml_escape(c14n_alg),
        s = xml_escape(sig_alg),
        r = xml_escape(&ref_uri),
        env = xml_escape(TRANSFORM_ENVELOPED),
        d = xml_escape(digest_uri)
    );
    let signature = format!(
        "<ds:Signature xmlns:ds=\"{}\">{}<ds:SignatureValue>\
         </ds:SignatureValue>{}</ds:Signature>",
        DS_NS, signed_info, key_info
    );
    let sig = import(&mut doc, &signature)?;
    place(&mut doc, root, sig, o.placement);
    let transforms = [Transform {
        algorithm: TRANSFORM_ENVELOPED.to_string(),
        ..Transform::default()
    }];
    let octets = transform_octets(&doc, root, &transforms, sig, None)?;
    let digest = digest_b64(digest_hash, &octets)?;
    let si = direct_child(&doc, sig, "SignedInfo", None)
        .ok_or_else(|| CryptoError::new("no SignedInfo"))?;
    let dv = first_descendant(&doc, si, None, "DigestValue")
        .ok_or_else(|| CryptoError::new("no DigestValue"))?;
    text_into(&mut doc, dv, &digest);
    let octets = canonicalize_by(&doc, si, c14n_alg, None, None)?;
    let value = direct_child(&doc, sig, "SignatureValue", None)
        .ok_or_else(|| CryptoError::new("no SignatureValue"))?;
    Ok(PreparedSignature {
        method: sig_alg.to_string(),
        octets,
        doc,
        value,
    })
}

/// `crypto.signQueryString()`: the base64 signature over the query string
/// exactly as given. The sign chokepoint (#1368) is asked of the method
/// whether or not the caller named one — Node asks it of `sigAlg` as passed
/// — so with a list set the default is held to it as well.
pub fn sign_query_string(
    query: &str,
    key: &PKeyRef<Private>,
    sig_alg: Option<&str>,
    policy: &XmlPolicy,
) -> Result<String, XmlSignError> {
    let sig_alg = query_method(sig_alg, policy)?;
    Ok(standard_b64(&sign_octets(sig_alg, key, query.as_bytes())?))
}

/// `signQueryStringOffLoop()`: [`sign_query_string`] with a key that may be
/// elsewhere.
#[tracing::instrument(level = "debug", skip_all)]
pub async fn sign_query_string_by(
    query: &str,
    key: &dyn SigningKey,
    sig_alg: Option<&str>,
    policy: &XmlPolicy,
) -> Result<String, XmlSignError> {
    let scheme = SignatureScheme::xml(query_method(sig_alg, policy)?)?;
    Ok(standard_b64(&key.sign(scheme, query.as_bytes()).await?))
}

/// The method a query string is signed with, or the refusal.
fn query_method<'a>(
    sig_alg: Option<&'a str>,
    policy: &XmlPolicy,
) -> Result<&'a str, XmlSignError> {
    if let Some(cause) = policy.sign_cause(sig_alg.unwrap_or("undefined")) {
        return Err(XmlSignError::Refused(cause));
    }
    let sig_alg = sig_alg.unwrap_or(RSA_SHA256);
    if !signs_with(sig_alg) {
        return Err(CryptoError::new(format!(
            "{} is not a SignatureMethod this service signs with",
            sig_alg
        ))
        .into());
    }
    Ok(sig_alg)
}

// ---------------------------------------------------------------------------
// Verification.
// ---------------------------------------------------------------------------

/// THE TRANSFORMS A SIGNATURE FROM OUTSIDE MAY NAME (ASVS 5.0.0 1.2.7, 5.0.0
/// 15.3): `crypto.js`'s `XML_ACCEPTED_TRANSFORMS`, enveloped-signature and
/// the four canonicalizations, in its order — its refusal quotes the list.
/// An XPath, XPath Filter 2.0, XSLT or base64 transform is work a verifier
/// would do on the sender's terms, and is refused before anything is
/// canonicalized or digested.
pub const XML_ACCEPTED_TRANSFORMS: [&str; 5] = [
    TRANSFORM_ENVELOPED,
    C14N_EXCLUSIVE,
    C14N_EXCLUSIVE_WC,
    C14N_INCLUSIVE,
    C14N_INCLUSIVE_WC,
];

/// What to verify, and against what.
#[derive(Clone, Debug, Default)]
pub struct VerifyOptions<'a> {
    /// The local name of the element whose own signature is checked.
    pub element: &'a str,
    pub cert_pem: Option<&'a str>,
    pub public_key_pem: Option<&'a str>,
    /// `nested`: the first `element` anywhere carrying a signature of its
    /// own, for a caller that reads nothing it did not verify. Off, only the
    /// document's ROOT is a candidate, so what verified is what is read; one
    /// nested element is verified with [`verify_xml_element_signature`].
    pub nested: bool,
    /// `rfcRsaFloor` (#2479): a verification with one of this service's OWN
    /// keys, held to 2048 bits and not to the realm's floor.
    pub rfc_rsa_floor: bool,
    pub policy: XmlPolicy,
}

/// `verifyXmlSignature()`'s answer. `present` apart from `ok`: no signature
/// and a wrong one are different facts.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct XmlVerdict {
    pub ok: bool,
    pub present: bool,
    pub why: String,
    pub code: Option<ErrorCode>,
    pub signature_valid: bool,
    pub references_valid: bool,
    pub signature_method: String,
    pub canonicalization: String,
    pub signer_subject: String,
    pub signer_cert_b64: String,
    pub reference_uri: String,
    pub digest_methods: Vec<String>,
    pub weak: bool,
    pub sha1: bool,
}

fn refused(present: bool, why: String, code: ErrorCode) -> XmlVerdict {
    XmlVerdict {
        present,
        why,
        code: Some(code),
        ..XmlVerdict::default()
    }
}

/// One Reference's outcome, as the engine reports it.
struct ReferenceOutcome {
    uri: String,
    ok: bool,
    reason: String,
}

/// `verifyXmlSignature()`: the signature the document's root `element`
/// carries as a child of its own, against the key the CALLER named. It
/// answers rather than panics.
///
/// **The key is never the document's.** A certificate or an `RSAKeyValue` in
/// `ds:KeyInfo` arrives with the signature and proves nothing about who made
/// it, so a call naming neither a certificate nor a public key is refused
/// before anything is read (STS-KEYS-0265). **And only the root is a
/// candidate** unless `nested` is asked: "the first signed element of that
/// name" let a caller verify one element and read another, an unsigned one
/// wrapped around it or placed ahead of it.
#[tracing::instrument(level = "debug", skip_all)]
pub fn verify_xml_signature(xml: &str, o: &VerifyOptions) -> XmlVerdict {
    let wanted = o.element;
    let cert_pem = o.cert_pem.filter(|c| !c.is_empty());
    let public_key_pem = o.public_key_pem.filter(|p| !p.is_empty());
    if cert_pem.is_none() && public_key_pem.is_none() {
        return refused(
            false,
            "no certificate or public key was named to verify the signature \
             against; a key carried in the document itself is never used"
                .to_string(),
            codes::STS_KEYS_0265,
        );
    }
    let doc = match Document::parse(xml) {
        Ok(doc) => doc,
        Err(e) => {
            return refused(
                false,
                format!("the document is not well-formed XML: {}", e),
                codes::STS_KEYS_0007,
            )
        }
    };
    let candidates: Vec<NodeId> = if o.nested {
        doc.descendants(Document::ROOT)
    } else {
        doc.document_element().into_iter().collect()
    };
    let named: Vec<NodeId> = candidates
        .into_iter()
        .filter(|&n| doc.element(n).is_some_and(|e| e.local == wanted))
        .collect();
    let found = named.iter().find_map(|&t| {
        direct_child(&doc, t, "Signature", Some(DS_NS)).map(|s| (t, s))
    });
    let Some((target, sig)) = found else {
        return refused(
            false,
            match (named.is_empty(), o.nested) {
                (true, true) => {
                    format!("the document contains no <{}> at all", wanted)
                }
                (true, false) => {
                    format!("the document's root element is not a <{}>", wanted)
                }
                (false, true) => format!(
                    "the <{}> carries no ds:Signature of its own",
                    wanted
                ),
                (false, false) => format!(
                    "the document's root <{}> carries no ds:Signature of its \
                     own (a signature on a nested element does not vouch for \
                     the root that is read)",
                    wanted
                ),
            },
            codes::STS_KEYS_0008,
        );
    };

    // One SignedInfo and one SignatureValue: the SignedInfo judged below is
    // then the one verified.
    let (si, sv) = match signature_parts(&doc, sig) {
        Ok(parts) => parts,
        Err(problem) => {
            return refused(
                true,
                format!(
                    "the signature on this <{}> cannot be checked: {}",
                    wanted, problem
                ),
                codes::STS_KEYS_0267,
            )
        }
    };

    // The reference must name THIS element.
    let reference_uri = first_descendant(&doc, si, None, "Reference")
        .map(|r| attr(&doc, r, "URI").to_string())
        .unwrap_or_default();
    let target_id = id_of(&doc, target);
    if !reference_uri.is_empty()
        && reference_uri.strip_prefix('#').unwrap_or(&reference_uri)
            != target_id
    {
        return refused(
            true,
            format!(
                "the signature on this <{}> references \"{}\" rather than \
                 the element it is attached to ({}), so it says nothing \
                 about this element",
                wanted,
                reference_uri,
                if target_id.is_empty() {
                    "which carries no id".to_string()
                } else {
                    format!("#{}", target_id)
                }
            ),
            codes::STS_KEYS_0009,
        );
    }

    // Inclusive canonicalization on a nested element is refused, as Node
    // refuses it (its octets depend on the ancestors').
    let c14n_alg = first_descendant(&doc, si, None, "CanonicalizationMethod")
        .map(|c| attr(&doc, c, "Algorithm").to_string())
        .unwrap_or_default();
    let nested = Some(target) != doc.document_element();
    if nested && !c14n_alg.is_empty() && !c14n_alg.contains("xml-exc-c14n") {
        return refused(
            true,
            format!(
                "this nested <{}> is signed with {}, an INCLUSIVE \
                 canonicalization whose digest depends on namespace \
                 declarations inherited from its ancestors. This service \
                 verifies a nested element from its own subtree and cannot \
                 reproduce those octets, so it refuses rather than \
                 reporting a failure it did not really test",
                wanted, c14n_alg
            ),
            codes::STS_KEYS_0010,
        );
    }

    // The algorithms, before any cryptography.
    let method_el = first_descendant(&doc, si, None, "SignatureMethod");
    let signature_method_uri = method_el
        .map(|m| attr(&doc, m, "Algorithm").to_string())
        .unwrap_or_default();
    let reference_els = all_descendants(&doc, si, None, "Reference");
    let digest_methods: Vec<String> = reference_els
        .iter()
        .map(|&r| {
            first_descendant(&doc, r, None, "DigestMethod")
                .map(|d| attr(&doc, d, "Algorithm").to_string())
                .unwrap_or_default()
        })
        .collect();
    let algorithms =
        algorithm_verdict(&signature_method_uri, &digest_methods, &o.policy);
    let with_algorithms = |mut v: XmlVerdict| {
        v.signature_method = signature_method_uri.clone();
        v.digest_methods = digest_methods.clone();
        v.weak = algorithms.weak;
        v.sha1 = algorithms.sha1;
        v
    };
    let pss = match (algorithms.problem.is_empty(), method_el) {
        (true, Some(m))
            if signature_method_uri
                == format!("{}rsa-pss", XMLDSIG_MORE_2007) =>
        {
            Some(pss_parameters(&doc, m))
        }
        _ => None,
    };
    if !algorithms.problem.is_empty() {
        return with_algorithms(refused(
            true,
            algorithms.problem.clone(),
            algorithms.code.unwrap_or(codes::STS_KEYS_0061),
        ));
    }
    if let Some(Err(problem)) = &pss {
        return with_algorithms(refused(
            true,
            format!("the RSASSA-PSS signature cannot be checked: {}", problem),
            codes::STS_KEYS_0061,
        ));
    }
    let pss = pss.and_then(Result::ok);
    let Some(method) = signature_method(&signature_method_uri) else {
        return with_algorithms(refused(
            true,
            algorithms.problem.clone(),
            codes::STS_KEYS_0061,
        ));
    };

    // The key, in the order a caller meant: the certificate it named, else
    // the public key. The document's own certificate is only reported back.
    let key_info_cert = first_descendant(&doc, sig, None, "X509Certificate")
        .map(|c| strip_ws(&doc.text(c)))
        .unwrap_or_default();
    let key = match verification_key_from(cert_pem, public_key_pem) {
        Ok(k) => k,
        Err(problem) => {
            let mut v = with_algorithms(refused(
                true,
                format!("the signature cannot be checked: {}", problem),
                codes::STS_KEYS_0014,
            ));
            v.signer_cert_b64 = key_info_cert;
            return v;
        }
    };
    if let Some(problem) = rsa_floor_problem(&key, &o.policy, o.rfc_rsa_floor) {
        let mut v = with_algorithms(refused(
            true,
            format!("the signature cannot be accepted: {}", problem),
            codes::STS_KEYS_0255,
        ));
        v.signer_cert_b64 = key_info_cert;
        return v;
    }

    // The engine's own checks.
    let mut verdict = with_algorithms(XmlVerdict {
        present: true,
        reference_uri: reference_uri.clone(),
        signer_subject: key.subject.clone(),
        signer_cert_b64: key_info_cert,
        ..XmlVerdict::default()
    });
    let cm = first_descendant(&doc, si, None, "CanonicalizationMethod");
    let engine_c14n = match cm {
        Some(c) => attr(&doc, c, "Algorithm").to_string(),
        None => C14N_EXCLUSIVE.to_string(),
    };
    verdict.canonicalization = engine_c14n.clone();
    if c14n_method(&engine_c14n).is_none() {
        verdict.why =
            format!("Unsupported CanonicalizationMethod: {}", engine_c14n);
        verdict.code = Some(codes::STS_KEYS_0014);
        return verdict;
    }
    let cm_prefixes = cm
        .and_then(|c| first_descendant(&doc, c, None, "InclusiveNamespaces"))
        .and_then(|i| prefix_set(attr(&doc, i, "PrefixList")));
    if let Some(problem) = transform_refusal(&doc, si) {
        verdict.why = format!("the signature cannot be checked: {}", problem);
        verdict.code = Some(codes::STS_KEYS_0266);
        return verdict;
    }
    let si_octets =
        canonicalize_by(&doc, si, &engine_c14n, cm_prefixes, None).ok();
    let signature_bytes = decode_base64(&strip_ws(&doc.text(sv)));
    // What was not read is not checked as if it were empty.
    let signature_valid =
        si_octets
            .zip(signature_bytes)
            .is_some_and(|(octets, signature)| {
                verify_signature_value(
                    method, &key.key, &octets, &signature, pss, &o.policy,
                )
            });

    // The references.
    let mut references = Vec::new();
    for &r in &reference_els {
        references.push(check_reference(&doc, r, sig, target));
    }
    let references_valid =
        !references.is_empty() && references.iter().all(|r| r.ok);
    verdict.ok = signature_valid && references_valid;
    verdict.signature_valid = signature_valid;
    verdict.references_valid = references_valid;
    if let Some(first) = references.first() {
        verdict.reference_uri = first.uri.clone();
    }
    if !verdict.ok {
        let first = references.first();
        if !signature_valid {
            verdict.code = Some(codes::STS_KEYS_0012);
            verdict.why = "the signature value does not verify against the \
                           expected certificate"
                .to_string();
        } else if first.is_some_and(|f| !f.ok) {
            let reason = first.map(|f| f.reason.clone()).unwrap_or_default();
            verdict.code = Some(codes::STS_KEYS_0013);
            verdict.why = format!(
                "the signature value is genuine but the digest does not \
                 match, so the <{}> was altered after it was signed{}",
                wanted,
                if reason.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", reason)
                }
            );
        } else {
            verdict.code = Some(codes::STS_KEYS_0014);
            verdict.why = "the signature did not verify".to_string();
        }
    }
    verdict
}

/// `verifyXmlElementSignature()`: the signature on ONE element the caller
/// will read, serialized on its own with the namespaces in scope where it
/// stood and verified as the root of that document — so the element whose
/// signature verified and the one the caller reads are the same node.
#[tracing::instrument(level = "debug", skip_all)]
pub fn verify_xml_element_signature(
    doc: &Document,
    element: NodeId,
    o: &VerifyOptions,
) -> XmlVerdict {
    let Some(e) = doc.element(element) else {
        return refused(
            false,
            "there is no element to verify".to_string(),
            codes::STS_KEYS_0008,
        );
    };
    verify_xml_signature(
        &wssec::serialize_in_scope(doc, element),
        &VerifyOptions {
            element: &e.local,
            nested: false,
            ..o.clone()
        },
    )
}

/// One Reference: resolved within the signature first and then within the
/// signed element (whose own signature Node removes before it looks).
fn check_reference(
    doc: &Document,
    reference: NodeId,
    sig: NodeId,
    target: NodeId,
) -> ReferenceOutcome {
    let uri = attr(doc, reference, "URI").to_string();
    let fail = |reason: String| ReferenceOutcome {
        uri: uri.clone(),
        ok: false,
        reason,
    };
    let digest_uri = first_descendant(doc, reference, None, "DigestMethod")
        .map(|d| attr(doc, d, "Algorithm").to_string())
        .unwrap_or_default();
    let declared = first_descendant(doc, reference, None, "DigestValue")
        .map(|d| strip_ws(&doc.text(d)))
        .unwrap_or_default();
    let bare = uri.strip_prefix('#').unwrap_or(&uri);
    let (resolved, removed) = if uri.is_empty() {
        (Some(target), Some(sig))
    } else {
        match find_by_id(doc, sig, bare, None) {
            Some(n) => (Some(n), None),
            None => (find_by_id(doc, target, bare, Some(sig)), Some(sig)),
        }
    };
    let Some(resolved) = resolved else {
        // error-code: none — one Reference's outcome; the verdict
        // carries STS-KEYS-0013 or STS-KEYS-0014 for it.
        return fail("the referenced element was not found".to_string());
    };
    let octets = match read_transforms(doc, reference)
        .and_then(|t| transform_octets(doc, resolved, &t, sig, removed))
    {
        Ok(o) => o,
        // error-code: none — one Reference's outcome; the verdict
        // carries STS-KEYS-0013 or STS-KEYS-0014 for it.
        Err(e) => return fail(e.to_string()),
    };
    let Some(hash) = digest_method(&digest_uri) else {
        // error-code: none — one Reference's outcome; the verdict
        // carries STS-KEYS-0013 or STS-KEYS-0014 for it.
        return fail(format!("Unsupported DigestMethod: {}", digest_uri));
    };
    let computed = match hash_b64(hash, &octets) {
        Some(c) => c,
        // error-code: none — one Reference's outcome; the verdict
        // carries STS-KEYS-0013 or STS-KEYS-0014 for it.
        None => return fail("the digest could not be computed".to_string()),
    };
    if computed == declared {
        ReferenceOutcome {
            uri,
            ok: true,
            reason: String::new(),
        }
    } else {
        fail("the digest does not match".to_string())
    }
}

fn hash_b64(h: Hash, octets: &[u8]) -> Option<String> {
    hash(h.md(), octets).ok().map(|d| standard_b64(&d))
}

/// `crypto.verifyQueryString()`'s answer: `usable` apart from `ok` — "this
/// signature is wrong" and "this could not be checked" are refused under
/// different codes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct QueryVerdict {
    pub ok: bool,
    pub usable: bool,
    pub signature_method: String,
    pub signer_subject: String,
    pub why: String,
    pub code: Option<ErrorCode>,
    pub weak: bool,
    pub sha1: bool,
}

/// `crypto.verifyQueryString()`: a service provider's HTTP Redirect binding
/// signature over the query string as it arrived.
pub fn verify_query_string(
    query: &str,
    signature: Option<&str>,
    sig_alg: &str,
    cert_pem: Option<&str>,
    policy: &XmlPolicy,
) -> QueryVerdict {
    let unusable = |why: &str, code: ErrorCode| QueryVerdict {
        signature_method: sig_alg.to_string(),
        why: why.to_string(),
        code: Some(code),
        ..QueryVerdict::default()
    };
    let Some(cert_pem) = cert_pem.filter(|c| !c.is_empty()) else {
        return unusable(
            "no certificate was given to verify the detached signature \
             against",
            codes::STS_KEYS_0060,
        );
    };
    let Some(signature) = signature.filter(|s| !s.is_empty()) else {
        return unusable(
            "there is no Signature parameter",
            codes::STS_KEYS_0060,
        );
    };
    let algorithms = algorithm_verdict(sig_alg, &[], policy);
    if !algorithms.problem.is_empty() {
        let mut v = unusable(
            &algorithms.problem,
            algorithms.code.unwrap_or(codes::STS_KEYS_0061),
        );
        v.weak = algorithms.weak;
        v.sha1 = algorithms.sha1;
        return v;
    }
    let found = match verification_key_from(Some(cert_pem), None) {
        Ok(f) => f,
        Err(problem) => return unusable(&problem, codes::STS_KEYS_0060),
    };
    if let Some(problem) = rsa_floor_problem(&found, policy, false) {
        return unusable(
            &format!("the signature cannot be accepted: {}", problem),
            codes::STS_KEYS_0255,
        );
    }
    let signature = strip_ws(signature);
    let base64_shape = signature
        .trim_end_matches('=')
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/')
        && signature.len() - signature.trim_end_matches('=').len() <= 2;
    if !base64_shape {
        return unusable(
            "the Signature parameter is not base64",
            codes::STS_KEYS_0060,
        );
    }
    if signature.is_empty() {
        return unusable(
            "No Signature parameter to verify.",
            codes::STS_KEYS_0060,
        );
    }
    let Some(method) = signature_method(sig_alg) else {
        return unusable(&algorithms.problem, codes::STS_KEYS_0061);
    };
    let verified = decode_base64(&signature).is_some_and(|bytes| {
        verify_signature_value(
            method,
            &found.key,
            query.as_bytes(),
            &bytes,
            None,
            policy,
        )
    });
    if verified {
        return QueryVerdict {
            ok: true,
            usable: true,
            signature_method: sig_alg.to_string(),
            signer_subject: found.subject,
            why: String::new(),
            code: None,
            weak: algorithms.weak,
            sha1: algorithms.sha1,
        };
    }
    QueryVerdict {
        ok: false,
        usable: true,
        signature_method: sig_alg.to_string(),
        signer_subject: String::new(),
        why: "the Signature parameter does not verify against the \
              certificate over the parameters as they arrived"
            .to_string(),
        code: Some(codes::STS_KEYS_0059),
        weak: algorithms.weak,
        sha1: algorithms.sha1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openssl::rsa::Rsa;

    #[test]
    fn hash_labels_are_node_s() {
        assert_eq!(Hash::Sha256.label(false), "SHA256");
        assert_eq!(Hash::Sha256.label(true), "SHA-256");
        assert_eq!(Hash::Sha3_256.label(true), "SHA3-256");
        assert_eq!(Hash::Ripemd160.label(true), "RIPEMD-160");
        assert_eq!(Hash::Ripemd160.label(false), "RIPEMD160");
    }

    #[test]
    fn the_registry() {
        // 47 verified, and the four HMAC rows of #658, read and refused.
        assert_eq!(signature_methods().len(), 51);
        let rsa = signature_method(RSA_SHA256).unwrap();
        assert_eq!(rsa.label, "RSA-SHA256");
        assert_eq!(rsa.id, "RS256");
        let hmac = signature_method(
            "http://www.w3.org/2001/04/xmldsig-more#hmac-sha256",
        )
        .unwrap();
        assert_eq!((hmac.family, hmac.id.as_str()), (Family::Hmac, "HS256"));
        let verdict = algorithm_verdict(&hmac.uri, &[], &XmlPolicy::default());
        assert_eq!(verdict.code, Some(codes::STS_KEYS_0061));
        let pq = signature_method(
            "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65",
        )
        .unwrap();
        assert_eq!(pq.key_types, vec!["ml-dsa-65".to_string()]);
        assert_eq!(pq.default_digest, SHA384);
        assert!(signature_method(HSS_LMS_URI).is_none());
        assert!(refused_signature_method(HSS_LMS_URI).is_some());
        assert!(signs_with(RSA_SHA256));
        assert!(!signs_with(
            "http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1"
        ));
    }

    #[test]
    fn sha1_is_a_policy() {
        let off = XmlPolicy::default();
        let v = algorithm_verdict(
            "http://www.w3.org/2000/09/xmldsig#rsa-sha1",
            &[SHA256.to_string()],
            &off,
        );
        assert_eq!(v.code, Some(codes::STS_KEYS_0062));
        let on = XmlPolicy {
            sha1_allowed: true,
            ..off
        };
        let v = algorithm_verdict(
            "http://www.w3.org/2000/09/xmldsig#rsa-sha1",
            &[SHA1.to_string()],
            &on,
        );
        assert!(v.problem.is_empty() && v.weak && v.sha1);
    }

    #[test]
    fn parse_int_is_javascript_s() {
        assert_eq!(js_parse_int("32"), Some(32));
        assert_eq!(js_parse_int("  20abc"), Some(20));
        assert_eq!(js_parse_int("-1"), Some(-1));
        assert_eq!(js_parse_int("x"), None);
    }

    #[test]
    fn rsa_round_trip_in_every_placement() {
        let rsa = Rsa::generate(2048).unwrap();
        let key = PKey::from_rsa(rsa).unwrap();
        let public =
            String::from_utf8(key.public_key_to_pem().unwrap()).unwrap();
        let xml = r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_a"><saml:Issuer>me</saml:Issuer><saml:Subject>x</saml:Subject></saml:Assertion>"#;
        for placement in
            [Placement::AfterIssuer, Placement::First, Placement::Last]
        {
            let signed = sign_enveloped(
                xml,
                &key,
                &EnvelopedOptions {
                    placement,
                    ..EnvelopedOptions::default()
                },
            )
            .unwrap();
            let v = verify_xml_signature(
                &signed,
                &VerifyOptions {
                    element: "Assertion",
                    public_key_pem: Some(&public),
                    ..VerifyOptions::default()
                },
            );
            assert!(v.ok, "{:?}: {}", placement, v.why);
            let tampered = signed.replace(">x<", ">y<");
            let v = verify_xml_signature(
                &tampered,
                &VerifyOptions {
                    element: "Assertion",
                    public_key_pem: Some(&public),
                    ..VerifyOptions::default()
                },
            );
            assert_eq!(v.code, Some(codes::STS_KEYS_0013));
        }
    }
}
