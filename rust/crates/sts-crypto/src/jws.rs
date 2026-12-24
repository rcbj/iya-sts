// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! JWS: the signature over octets for every algorithm in [`crate::jws_alg`],
//! and the compact serialization around it. A port of `common/crypto.js`
//! section 3 and `common/pq_jose.js`.
//!
//! **THE CALLER NAMES THE ACCEPTABLE ALGORITHMS AND THE TOKEN DOES NOT**
//! (RFC 8725 section 3.1). [`verify_compact`] has no default list: a
//! verifier that let the token choose is the algorithm-confusion defect.
//!
//! **The order of the refusals is part of the contract**: a token whose
//! `alg` the caller did not name is refused for that and never for its
//! signature.
//!
//! The ECDSA signature is the R||S concatenation of RFC 7518 section 3.4,
//! converted here from the DER OpenSSL speaks; a ~70-byte one is refused by
//! name, because it is the DER a general-purpose API returns, sent without
//! converting it.

use openssl::bn::BigNum;
use openssl::ec::{EcGroup, EcKey};
use openssl::ecdsa::EcdsaSig;
use openssl::pkey::{Id, KeyType, PKey, PKeyRef, Private, Public};
use openssl::rsa::Padding;
use openssl::sign::{RsaPssSaltlen, Signer, Verifier};
use serde_json::{Map, Value as Json};
use sts_core::errors::{codes, ErrorCode};

use crate::algorithms::{AcceptAll, SignaturePolicy, Surface};
use crate::b64;
use crate::error::{CryptoError, CryptoResult};
use crate::jws_alg::{Composite, Family, Hash, JwsAlg, Traditional};
use crate::keys::{
    curve_of, ec_point_of, hmac_key_problem, peer_rsa_key_problem, JwsKey,
    KeyPolicy, Material, Source,
};
use crate::pq;
use crate::signer::{SignatureScheme, SigningKey};

fn alg_row(name: &str) -> CryptoResult<&'static JwsAlg> {
    JwsAlg::by_name(name).ok_or_else(|| {
        CryptoError::new(format!(
            "unsupported JWS algorithm \"{}\"; this service implements {}.",
            name,
            crate::jws_alg::signing_algs().join(", ")
        ))
    })
}

// ---------------------------------------------------------------------------
// The signature over octets.
// ---------------------------------------------------------------------------

fn hmac(hash: Hash, key: &[u8], input: &[u8]) -> CryptoResult<Vec<u8>> {
    let pkey = crate::mac::key(key)?;
    let mut signer = Signer::new(hash.message_digest(), &pkey)?;
    Ok(signer.sign_oneshot_to_vec(input)?)
}

fn rsa_sign(
    key: &PKeyRef<Private>,
    hash: Hash,
    pss: bool,
    input: &[u8],
) -> CryptoResult<Vec<u8>> {
    let mut signer = Signer::new(hash.message_digest(), key)?;
    if pss {
        signer.set_rsa_padding(Padding::PKCS1_PSS)?;
        signer.set_rsa_pss_saltlen(RsaPssSaltlen::DIGEST_LENGTH)?;
        signer.set_rsa_mgf1_md(hash.message_digest())?;
    } else {
        // Said, though it is the default: OpenSSL refuses it of a key that
        // is not RSA, which would otherwise sign in its own scheme under an
        // RS256 header.
        signer.set_rsa_padding(Padding::PKCS1)?;
    }
    Ok(signer.sign_oneshot_to_vec(input)?)
}

fn rsa_verify(
    key: &PKeyRef<Public>,
    hash: Hash,
    pss: bool,
    input: &[u8],
    signature: &[u8],
) -> CryptoResult<bool> {
    let mut verifier = Verifier::new(hash.message_digest(), key)?;
    if pss {
        verifier.set_rsa_padding(Padding::PKCS1_PSS)?;
        verifier.set_rsa_pss_saltlen(RsaPssSaltlen::DIGEST_LENGTH)?;
        verifier.set_rsa_mgf1_md(hash.message_digest())?;
    }
    Ok(verifier.verify_oneshot(signature, input).unwrap_or(false))
}

/// ECDSA, as R||S of `length` bytes.
fn ec_sign(
    key: &PKeyRef<Private>,
    hash: Hash,
    length: usize,
    input: &[u8],
) -> CryptoResult<Vec<u8>> {
    let mut signer = Signer::new(hash.message_digest(), key)?;
    let der = signer.sign_oneshot_to_vec(input)?;
    let signature = EcdsaSig::from_der(&der)?;
    let half = (length / 2) as i32;
    let mut out = signature.r().to_vec_padded(half)?;
    out.extend(signature.s().to_vec_padded(half)?);
    Ok(out)
}

fn ec_verify(
    key: &PKeyRef<Public>,
    hash: Hash,
    input: &[u8],
    signature: &[u8],
) -> CryptoResult<bool> {
    let half = signature.len() / 2;
    let r = BigNum::from_slice(&signature[..half])?;
    let s = BigNum::from_slice(&signature[half..])?;
    let der = EcdsaSig::from_private_components(r, s)?.to_der()?;
    let mut verifier = Verifier::new(hash.message_digest(), key)?;
    Ok(verifier.verify_oneshot(&der, input).unwrap_or(false))
}

/// EdDSA, by an Edwards key and no other: with no digest named OpenSSL signs
/// with an RSA or EC key under that key's default one.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn eddsa_sign(
    key: &PKeyRef<Private>,
    input: &[u8],
) -> CryptoResult<Vec<u8>> {
    use openssl::pkey::Id;
    if !matches!(key.id(), Id::ED25519 | Id::ED448) {
        return Err(CryptoError::new("EdDSA needs an Ed25519 or Ed448 key"));
    }
    let mut signer = Signer::new_without_digest(key)?;
    Ok(signer.sign_oneshot_to_vec(input)?)
}

fn eddsa_verify(
    key: &PKeyRef<Public>,
    input: &[u8],
    signature: &[u8],
) -> CryptoResult<bool> {
    let mut verifier = Verifier::new_without_digest(key)?;
    Ok(verifier.verify_oneshot(signature, input).unwrap_or(false))
}

fn curve_matches<T: openssl::pkey::HasPublic>(
    key: &PKeyRef<T>,
    curve: openssl::nid::Nid,
) -> bool {
    key.ec_key()
        .ok()
        .and_then(|ec| ec.group().curve_name())
        .is_some_and(|nid| nid == curve)
}

// ---------------------------------------------------------------------------
// THE KEY MUST BE OF THE ALGORITHM'S KIND (RFC 8725 section 3.1). The
// caller's list bounds which `alg` a token may name and the key decides what
// can verify; these compare the two before any signature is checked, so an
// RS256 token never meets an EC key nor an HS256 one a public key.
// ---------------------------------------------------------------------------

fn wrong_kind(what: &str) -> CryptoError {
    CryptoError::coded(
        format!(
            "this JWS cannot be verified with {} (RFC 8725 section 3.1).",
            what
        ),
        codes::STS_KEYS_0272,
    )
}

/// `hmacKeyKindProblem()`: the secret, or why this is not one — an
/// asymmetric key, a JWK of another kind, or PEM text, which is RFC 8725
/// section 2.1's HS256 keyed by the public key.
fn hmac_secret_of<'a>(alg: &str, key: &'a JwsKey) -> CryptoResult<&'a [u8]> {
    if let Source::Jwk(kty) = key.source() {
        if kty != "oct" {
            return Err(wrong_kind(&format!(
                "a \"{}\" JWK, where {} needs a secret",
                kty, alg
            )));
        }
    }
    let pem = || {
        wrong_kind(&format!(
            "PEM key or certificate text, where {} needs a secret",
            alg
        ))
    };
    if *key.source() == Source::Pem {
        return Err(pem());
    }
    match &key.material {
        Material::Secret(secret) => {
            let text =
                String::from_utf8_lossy(&secret[..secret.len().min(4096)]);
            let is_pem = *key.source() == Source::Bare
                && text.split("-----BEGIN ").skip(1).any(|rest| {
                    rest.split_once("-----").is_some_and(|(label, _)| {
                        ["PUBLIC KEY", "PRIVATE KEY", "CERTIFICATE"]
                            .iter()
                            .any(|kind| label.ends_with(kind))
                    })
                });
            if is_pem {
                return Err(pem());
            }
            Ok(secret)
        }
        Material::Private(_) => Err(wrong_kind(&format!(
            "an asymmetric private key, where {} needs a secret",
            alg
        ))),
        _ => Err(wrong_kind(&format!(
            "an asymmetric public key, where {} needs a secret",
            alg
        ))),
    }
}

/// Node's `asymmetricKeyType`.
fn key_type_name(key: &PKeyRef<Public>) -> &'static str {
    match key.id() {
        Id::RSA => "rsa",
        Id::RSA_PSS => "rsa-pss",
        Id::EC => "ec",
        Id::ED25519 => "ed25519",
        Id::ED448 => "ed448",
        Id::X25519 => "x25519",
        Id::X448 => "x448",
        Id::DSA => "dsa",
        Id::DH => "dh",
        _ => "",
    }
}

/// `keyKindProblem()`: what is wrong with a loaded public key for a
/// classical asymmetric algorithm. An RSA-PSS key cannot do PKCS#1 v1.5.
fn key_kind_problem(row: &JwsAlg, key: &PKeyRef<Public>) -> Option<String> {
    let kind = key_type_name(key);
    match row.family {
        Family::Rsa(_) | Family::RsaPss(_) => {
            let fits = kind == "rsa"
                || (kind == "rsa-pss"
                    && matches!(row.family, Family::RsaPss(_)));
            (!fits).then(|| {
                format!(
                    "a{} key, where {} needs an RSA key",
                    if kind.is_empty() {
                        " non-RSA".to_string()
                    } else {
                        format!("n {}", kind)
                    },
                    row.name
                )
            })
        }
        Family::Ec { curve, crv, .. } => {
            let held = key.ec_key().ok().and_then(|ec| ec.group().curve_name());
            if kind == "ec" && held == Some(curve) {
                return None;
            }
            let shown = match kind {
                "ec" => format!(
                    "n EC key on {}",
                    held.and_then(|nid| nid.short_name().ok())
                        .unwrap_or("an unknown curve")
                ),
                "" => "n unknown key".to_string(),
                other => format!(" {} key", other),
            };
            Some(format!(
                "a{}, where {} needs an EC key on {}",
                shown, row.name, crv
            ))
        }
        Family::EdDsa => (!matches!(kind, "ed25519" | "ed448")).then(|| {
            format!(
                "a{} key, where {} needs an Ed25519 or Ed448 key",
                if kind.is_empty() {
                    "n unknown".to_string()
                } else {
                    format!(" {}", kind)
                },
                row.name
            )
        }),
        _ => None,
    }
}

/// `pqKeyKindProblem()` and `pqKeyShapeProblem()` (#2685): an AKP JWK names
/// its `alg`, the token's (RFC 9964 section 3), and its `pub` has a length a
/// key of that algorithm has. Raw bytes carry no type and are held to the
/// length alone.
fn pq_key_problem(row: &JwsAlg, key: &JwsKey) -> CryptoResult<()> {
    let alg = row.name;
    let shape = |what: String| {
        Err(CryptoError::coded(
            format!("this JWS cannot be verified with {}.", what),
            codes::STS_KEYS_0295,
        ))
    };
    if let Source::Jwk(kty) = key.source() {
        if kty != "AKP" {
            return Err(wrong_kind(&format!(
                "a \"{}\" JWK, where {} needs an AKP key",
                kty, alg
            )));
        }
    }
    let Material::Akp {
        alg: named, public, ..
    } = &key.material
    else {
        if *key.source() == Source::Pem {
            return shape(format!(
                "a bare string, where {} needs an AKP JWK (RFC 9964 section \
                 3) or the key's bytes",
                alg
            ));
        }
        // Not a key at all here; `akp_parts()` says so.
        return Ok(());
    };
    match named.as_deref().filter(|n| !n.is_empty()) {
        None if matches!(key.source(), Source::Jwk(_)) => {
            return Err(wrong_kind(
                "an AKP key with no \"alg\", which RFC 9964 section 3 \
                 requires",
            ));
        }
        Some(named) if named != alg => {
            return Err(wrong_kind(&format!(
                "an AKP key for \"{}\", where the token names {}",
                named, alg
            )));
        }
        _ => {}
    }
    let lengths = row.akp_public_lengths();
    if !lengths.is_empty() && !lengths.contains(&public.len()) {
        return shape(format!(
            "an AKP \"pub\" of {} bytes, where an {} public key is {} bytes",
            public.len(),
            alg,
            lengths
                .iter()
                .map(usize::to_string)
                .collect::<Vec<_>>()
                .join(" or ")
        ));
    }
    Ok(())
}

/// The peer RSA floor (#2479), refused under STS-KEYS-0274.
fn rsa_floor(
    public: &PKey<Public>,
    key: &JwsKey,
    keys: KeyPolicy,
    policy: &dyn SignaturePolicy,
) -> CryptoResult<()> {
    match peer_rsa_key_problem(public, key.is_held_to_rfc_floor(), keys, policy)
    {
        Some(weak) => Err(CryptoError::coded(
            format!("this JWS cannot be verified with {}.", weak),
            codes::STS_KEYS_0274,
        )),
        None => Ok(()),
    }
}

// ---------------------------------------------------------------------------
// THE `crit` HEADER PARAMETER (RFC 7515 section 4.1.11, RFC 7516 section
// 4.1.13): extensions a recipient MUST understand. This service understands
// none — `b64: false` (RFC 7797) is the usual one — so every well-formed
// `crit` is refused as naming something not understood, and a malformed one
// for its form.
// ---------------------------------------------------------------------------

/// `JOSE_REGISTERED_HEADER_PARAMS`: what RFC 7515, 7516 and 7518 define and
/// `crit` may not list.
const REGISTERED_HEADER_PARAMS: [&str; 20] = [
    "alg", "jku", "jwk", "kid", "x5u", "x5c", "x5t", "x5t#S256", "typ", "cty",
    "crit", "enc", "zip", "epk", "apu", "apv", "iv", "tag", "p2s", "p2c",
];

/// `joseCritProblem()`: what is wrong with a protected header's `crit`.
fn crit_problem(header: &Map<String, Json>) -> Option<String> {
    let crit = header.get("crit")?;
    let Some(names) = crit.as_array().filter(|l| !l.is_empty()) else {
        return Some(
            "its \"crit\" header parameter is not a non-empty array of \
             header parameter names (RFC 7515 section 4.1.11)"
                .to_string(),
        );
    };
    // The first name decides: nothing is understood, so no list is read past
    // it, and Node's refusal of a name listed twice is never reached.
    let Some(name) = names
        .first()
        .and_then(Json::as_str)
        .filter(|n| !n.is_empty())
    else {
        return Some(
            "its \"crit\" header parameter lists something that is not a \
             header parameter name (RFC 7515 section 4.1.11)"
                .to_string(),
        );
    };
    if REGISTERED_HEADER_PARAMS.contains(&name) {
        return Some(format!(
            "its \"crit\" header parameter lists \"{}\", which RFC 7515, \
             7516 or 7518 defines and \"crit\" may not list (RFC 7515 \
             section 4.1.11)",
            name
        ));
    }
    if !header.contains_key(name) {
        return Some(format!(
            "its \"crit\" header parameter lists \"{}\", which the \
             protected header does not carry (RFC 7515 section 4.1.11)",
            name
        ));
    }
    Some(format!(
        "it marks the extension \"{}\" critical, and this service does not \
         understand it, so it MUST be rejected (RFC 7515 section 4.1.11)",
        name
    ))
}

/// `refuseCriticalExtensions(header, kind)`: `kind` is `JWS` or `JWE`.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn refuse_critical_extensions(
    header: &Map<String, Json>,
    kind: &str,
) -> CryptoResult<()> {
    match crit_problem(header) {
        Some(problem) => Err(CryptoError::coded(
            format!("this {} cannot be accepted: {}.", kind, problem),
            codes::STS_KEYS_0271,
        )),
        None => Ok(()),
    }
}

// --- the post-quantum algorithms and the composites -----------------------

fn ml_dsa_key_type(name: &str) -> KeyType {
    match name {
        "ML-DSA-44" => KeyType::ML_DSA_44,
        "ML-DSA-87" => KeyType::ML_DSA_87,
        _ => KeyType::ML_DSA_65,
    }
}

/// An ML-DSA private key from RFC 9964's 32-byte seed.
pub fn ml_dsa_private(name: &str, seed: &[u8]) -> CryptoResult<PKey<Private>> {
    if seed.len() != 32 {
        return Err(CryptoError::new(format!(
            "an ML-DSA \"priv\" is the 32-byte seed of RFC 9964 section 3.2; \
             this one is {} bytes.",
            seed.len()
        )));
    }
    Ok(PKey::private_key_from_seed(
        None,
        ml_dsa_key_type(name),
        None,
        seed,
    )?)
}

const COMPOSITE_PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";

/// M' = prefix || label || 0x00 || PH(message), which both halves sign.
fn composite_message(composite: &Composite, message: &[u8]) -> Vec<u8> {
    let mut out = COMPOSITE_PREFIX.to_vec();
    out.extend_from_slice(composite.label.as_bytes());
    out.push(0x00);
    out.extend(composite.prehash.digest(message));
    out
}

fn traditional_curve(traditional: Traditional) -> openssl::nid::Nid {
    match traditional {
        Traditional::Es384 => openssl::nid::Nid::SECP384R1,
        _ => openssl::nid::Nid::X9_62_PRIME256V1,
    }
}

/// The privateKey OCTET STRING of an ECPrivateKey that names no curve,
/// which another producer may write and OpenSSL will not load.
fn scalar_of_ec_private_key(der: &[u8]) -> Option<&[u8]> {
    let [0x30, length, 0x02, 0x01, 0x01, 0x04, n, rest @ ..] = der else {
        return None;
    };
    if usize::from(*length) != der.len() - 2 {
        return None;
    }
    rest.get(..usize::from(*n))
}

/// The ECDSA half's scalar from either form (`ecPrivateKeyOf()`): the -03
/// scalar, exactly the field's width, or a -07 ECPrivateKey, whose curve
/// must be the algorithm's.
fn traditional_scalar(
    traditional: Traditional,
    half: &[u8],
) -> CryptoResult<BigNum> {
    if half.len() == traditional.private_len() {
        return Ok(BigNum::from_slice(half)?);
    }
    match EcKey::private_key_from_der(half) {
        Ok(key) => {
            if key.group().curve_name() != Some(traditional_curve(traditional))
            {
                return Err(CryptoError::new(
                    "the ECDSA half of this composite private key is on \
                     another curve than its algorithm's.",
                ));
            }
            Ok(key.private_key().to_owned()?)
        }
        Err(e) => {
            let scalar = scalar_of_ec_private_key(half).ok_or_else(|| {
                CryptoError::new(format!(
                    "the ECDSA half of this composite private key is neither \
                     a {}-byte scalar nor an ECPrivateKey: {}",
                    traditional.private_len(),
                    e
                ))
            })?;
            Ok(BigNum::from_slice(scalar)?)
        }
    }
}

fn traditional_private(
    traditional: Traditional,
    raw: &[u8],
) -> CryptoResult<PKey<Private>> {
    match traditional {
        Traditional::Es256 | Traditional::Es384 => {
            let group =
                EcGroup::from_curve_name(traditional_curve(traditional))?;
            let scalar = traditional_scalar(traditional, raw)?;
            let point = ec_point_of(&group, &scalar)?;
            let key = EcKey::from_private_components(&group, &scalar, &point)?;
            Ok(PKey::from_ec_key(key)?)
        }
        Traditional::Ed25519 => {
            Ok(PKey::private_key_from_raw_bytes(raw, Id::ED25519)?)
        }
        Traditional::Ed448 => {
            Ok(PKey::private_key_from_raw_bytes(raw, Id::ED448)?)
        }
    }
}

fn traditional_public(
    traditional: Traditional,
    raw: &[u8],
) -> CryptoResult<PKey<Public>> {
    match traditional {
        Traditional::Es256 | Traditional::Es384 => {
            let group =
                EcGroup::from_curve_name(traditional_curve(traditional))?;
            // `x || y` (-03) or `0x04 || x || y` (-07); the caller held the
            // length to the one or the other.
            let raw =
                match raw {
                    [0x04, point @ ..]
                        if raw.len() == traditional.public_len() + 1 =>
                    {
                        point
                    }
                    _ if raw.len() == traditional.public_len() => raw,
                    _ => return Err(CryptoError::new(
                        "the ECDSA half of this composite public key is not \
                         a point of its curve",
                    )),
                };
            let half = raw.len() / 2;
            let x = BigNum::from_slice(&raw[..half])?;
            let y = BigNum::from_slice(&raw[half..])?;
            let key =
                EcKey::from_public_key_affine_coordinates(&group, &x, &y)?;
            Ok(PKey::from_ec_key(key)?)
        }
        Traditional::Ed25519 => {
            Ok(PKey::public_key_from_raw_bytes(raw, Id::ED25519)?)
        }
        Traditional::Ed448 => {
            Ok(PKey::public_key_from_raw_bytes(raw, Id::ED448)?)
        }
    }
}

fn traditional_hash(traditional: Traditional) -> Hash {
    match traditional {
        Traditional::Es384 => Hash::Sha384,
        _ => Hash::Sha256,
    }
}

fn composite_sign(
    alg: &str,
    composite: &Composite,
    private: &[u8],
    message: &[u8],
) -> CryptoResult<Vec<u8>> {
    let trad_len = composite.traditional.private_len();
    let ecdsa = composite.traditional.is_ecdsa();
    if private.len() < 32 + trad_len
        || (!ecdsa && private.len() != 32 + trad_len)
    {
        return Err(CryptoError::new(format!(
            "a {} private key is a 32-byte ML-DSA seed followed by the \
             traditional key ({} bytes{}); this one is {} bytes in total.",
            alg,
            trad_len,
            if ecdsa { ", or an ECPrivateKey" } else { "" },
            private.len()
        )));
    }
    let m_prime = composite_message(composite, message);
    let ml_key = ml_dsa_private(composite.ml_dsa, &private[..32])?;
    // The ML-DSA half signs M' WITH THE LABEL AS ITS CONTEXT STRING.
    let mut signature = pq::sign_message(
        &ml_key,
        composite.ml_dsa,
        &m_prime,
        Some(composite.label.as_bytes()),
    )?;
    let trad = traditional_private(composite.traditional, &private[32..])?;
    // In the key's own form (#2545): a key kept from before the draft's -07
    // is the bare scalar and goes on signing `r || s`, because its published
    // `pub` and `kid` were fixed when it was made; a -07 key signs DER.
    signature.extend(if !ecdsa {
        eddsa_sign(&trad, &m_prime)?
    } else if private.len() == 32 + trad_len {
        ec_sign(
            &trad,
            traditional_hash(composite.traditional),
            composite.traditional.signature_len(),
            &m_prime,
        )?
    } else {
        openssl::sign::Signer::new(
            traditional_hash(composite.traditional).message_digest(),
            &trad,
        )?
        .sign_oneshot_to_vec(&m_prime)?
    });
    Ok(signature)
}

fn ml_dsa_sizes(name: &str) -> (usize, usize) {
    match JwsAlg::by_name(name).map(|alg| alg.family) {
        Some(Family::MlDsa {
            public_len,
            signature_len,
            ..
        }) => (public_len, signature_len),
        _ => (0, 0),
    }
}

fn composite_verify(
    composite: &Composite,
    public: &[u8],
    message: &[u8],
    signature: &[u8],
) -> CryptoResult<bool> {
    let (ml_pub, ml_sig) = ml_dsa_sizes(composite.ml_dsa);
    let trad = composite.traditional;
    // The ML-DSA halves are fixed and the traditional ones follow. An ECDSA
    // signature is `r || s` (-03) or a DER Ecdsa-Sig-Value (-07), at most two
    // INTEGERs of the field with a sign byte each and three headers; its
    // public key is `x || y` or one byte longer.
    let sig_fits = if trad.is_ecdsa() {
        (ml_sig + 8..=ml_sig + trad.signature_len() + 8)
            .contains(&signature.len())
    } else {
        signature.len() == ml_sig + trad.signature_len()
    };
    let pub_fits = public.len() == ml_pub + trad.public_len()
        || (trad.is_ecdsa() && public.len() == ml_pub + trad.public_len() + 1);
    if !sig_fits || !pub_fits {
        return Ok(false);
    }
    let m_prime = composite_message(composite, message);
    let ml_key = pq::public_from_raw(composite.ml_dsa, &public[..ml_pub])?;
    let ml_ok = pq::verify_message(
        &ml_key,
        composite.ml_dsa,
        &m_prime,
        &signature[..ml_sig],
        Some(composite.label.as_bytes()),
    )?;
    let Ok(trad_key) = traditional_public(trad, &public[ml_pub..]) else {
        return Ok(false);
    };
    let trad_sig = &signature[ml_sig..];
    let trad_ok = match trad {
        Traditional::Es256 | Traditional::Es384 => {
            let hash = traditional_hash(trad);
            Verifier::new(hash.message_digest(), &trad_key)?
                .verify_oneshot(trad_sig, &m_prime)
                .unwrap_or(false)
                || (trad_sig.len() == trad.signature_len()
                    && ec_verify(&trad_key, hash, &m_prime, trad_sig)?)
        }
        _ => eddsa_verify(&trad_key, &m_prime, trad_sig)?,
    };
    Ok(ml_ok && trad_ok)
}

fn akp_parts(key: &JwsKey) -> CryptoResult<(&[u8], Option<&[u8]>)> {
    match &key.material {
        Material::Akp {
            public, private, ..
        } => Ok((public.as_slice(), private.as_deref())),
        _ => Err(CryptoError::new(
            "a post-quantum JWS needs an AKP key (RFC 9964)",
        )),
    }
}

fn private_of(key: &JwsKey) -> CryptoResult<&PKey<Private>> {
    match &key.material {
        Material::Private(private) => Ok(private),
        _ => Err(CryptoError::new("signing needs a private key")),
    }
}

/// The signature a JWS carries over `input`, for any algorithm.
pub fn sign_input(
    alg: &str,
    key: &JwsKey,
    input: &[u8],
) -> CryptoResult<Vec<u8>> {
    let row = alg_row(alg)?;
    match row.family {
        Family::Hmac(hash) => match &key.material {
            Material::Secret(secret) => hmac(hash, secret, input),
            _ => Err(CryptoError::new("an HMAC JWS needs a shared secret")),
        },
        Family::Rsa(hash) => rsa_sign(private_of(key)?, hash, false, input),
        Family::RsaPss(hash) => rsa_sign(private_of(key)?, hash, true, input),
        Family::Ec {
            hash,
            curve,
            signature_len,
            ..
        } => {
            let private = private_of(key)?;
            if !curve_matches(private, curve) {
                return Err(CryptoError::new(format!(
                    "an {} key must be on the alg's curve",
                    alg
                )));
            }
            ec_sign(private, hash, signature_len, input)
        }
        Family::EdDsa => eddsa_sign(private_of(key)?, input),
        Family::MlDsa { name, .. } => {
            let (_, private) = akp_parts(key)?;
            let seed = private.ok_or_else(|| {
                CryptoError::new("signing needs the AKP \"priv\"")
            })?;
            let private = ml_dsa_private(name, seed)?;
            pq::sign_message(&private, name, input, None)
        }
        Family::SlhDsa { name } => {
            let (_, private) = akp_parts(key)?;
            let raw = private.ok_or_else(|| {
                CryptoError::new("signing needs the AKP \"priv\"")
            })?;
            let private = pq::private_from_raw(name, raw)?;
            pq::sign_message(&private, name, input, None)
        }
        Family::Composite(composite) => {
            let (_, private) = akp_parts(key)?;
            let raw = private.ok_or_else(|| {
                CryptoError::new("signing needs the AKP \"priv\"")
            })?;
            composite_sign(alg, &composite, raw, input)
        }
    }
}

/// Whether `signature` over `input` verifies; an error where `crypto.js`
/// throws (an ECDSA signature of the wrong length, a key that will not load
/// or may not be used, an algorithm this service does not implement).
pub fn verify_input(
    alg: &str,
    key: &JwsKey,
    input: &[u8],
    signature: &[u8],
    policy: KeyPolicy,
) -> CryptoResult<bool> {
    verify_input_under(alg, key, input, signature, policy, &AcceptAll)
}

/// [`verify_input`] with the realm's RSA floor and what it recorded before
/// it.
fn verify_input_under(
    alg: &str,
    key: &JwsKey,
    input: &[u8],
    signature: &[u8],
    policy: KeyPolicy,
    signature_policy: &dyn SignaturePolicy,
) -> CryptoResult<bool> {
    let row = alg_row(alg)?;
    if row.is_post_quantum() {
        pq_key_problem(row, key)?;
        let (public, _) = akp_parts(key)?;
        return match row.family {
            Family::MlDsa { name, .. } | Family::SlhDsa { name } => {
                let public = pq::public_from_raw(name, public)?;
                pq::verify_message(&public, name, input, signature, None)
            }
            Family::Composite(composite) => {
                composite_verify(&composite, public, input, signature)
            }
            _ => Ok(false),
        };
    }
    if let Some(misuse) = key.use_problem() {
        return Err(CryptoError::new(format!(
            "this JWS cannot be verified with {}.",
            misuse
        )));
    }
    if let Family::Hmac(hash) = row.family {
        let secret = hmac_secret_of(alg, key)?;
        if let Some(weak) = hmac_key_problem(secret, hash, policy) {
            return Err(CryptoError::new(format!(
                "this JWS cannot be verified with {}.",
                weak
            )));
        }
        let expected = hmac(hash, secret, input)?;
        return Ok(expected.len() == signature.len()
            && openssl::memcmp::eq(&expected, signature));
    }
    if let Family::Ec { signature_len, .. } = row.family {
        if signature.len() != signature_len {
            return Err(CryptoError::new(format!(
                "an {} signature is {} bytes — the R||S concatenation of RFC \
                 7518 section 3.4 — and this one is {}. A ~70-byte one is the \
                 DER SEQUENCE a general-purpose crypto API returns, sent \
                 without converting it.",
                alg,
                signature_len,
                signature.len()
            )));
        }
    }
    let public = key.public_key().map_err(|e| {
        CryptoError::new(format!(
            "the verification key could not be read: {}",
            e
        ))
    })?;
    if let Some(wrong) = key_kind_problem(row, &public) {
        return Err(wrong_kind(&wrong));
    }
    match row.family {
        Family::Rsa(hash) | Family::RsaPss(hash) => {
            rsa_floor(&public, key, policy, signature_policy)?;
            let pss = matches!(row.family, Family::RsaPss(_));
            rsa_verify(&public, hash, pss, input, signature)
        }
        Family::Ec { hash, .. } => ec_verify(&public, hash, input, signature),
        Family::EdDsa => eddsa_verify(&public, input, signature),
        _ => Ok(false),
    }
}

// ---------------------------------------------------------------------------
// A fresh key for an algorithm.
// ---------------------------------------------------------------------------

fn random(length: usize) -> CryptoResult<Vec<u8>> {
    let mut bytes = vec![0u8; length];
    openssl::rand::rand_bytes(&mut bytes)?;
    Ok(bytes)
}

/// An ECDSA half in -07's form of both (#2545): `(ECPrivateKey, point)`.
fn ecdsa_halves(
    traditional: Traditional,
    group: &openssl::ec::EcGroupRef,
    scalar: &openssl::bn::BigNumRef,
) -> CryptoResult<(Vec<u8>, Vec<u8>)> {
    let half = traditional.private_len() as i32;
    let mut context = openssl::bn::BigNumContext::new()?;
    let (mut x, mut y) = (BigNum::new()?, BigNum::new()?);
    ec_point_of(group, scalar)?.affine_coordinates(
        group,
        &mut x,
        &mut y,
        &mut context,
    )?;
    let mut public = vec![0x04];
    public.extend(x.to_vec_padded(half)?);
    public.extend(y.to_vec_padded(half)?);
    let curve = match traditional {
        Traditional::Es384 => "P-384",
        _ => "P-256",
    };
    let scalar = scalar.to_vec_padded(half)?;
    Ok((crate::pq_x509::ec_private_key_der(curve, &scalar)?, public))
}

/// The traditional half as a composite carries it: `(private, public)`.
fn traditional_pair(
    traditional: Traditional,
) -> CryptoResult<(Vec<u8>, Vec<u8>)> {
    match traditional {
        Traditional::Es256 | Traditional::Es384 => {
            let group =
                EcGroup::from_curve_name(traditional_curve(traditional))?;
            let key = EcKey::generate(&group)?;
            ecdsa_halves(traditional, &group, key.private_key())
        }
        Traditional::Ed25519 => {
            let key = PKey::generate_ed25519()?;
            Ok((key.raw_private_key()?, key.raw_public_key()?))
        }
        Traditional::Ed448 => {
            let key = PKey::generate_ed448()?;
            Ok((key.raw_private_key()?, key.raw_public_key()?))
        }
    }
}

/// A new EdDSA key on the curve named, Ed25519 where it is not Ed448.
#[tracing::instrument(level = "debug")]
pub fn generate_eddsa_key(curve: &str) -> CryptoResult<JwsKey> {
    let mut made = generate_key("EdDSA")?;
    if curve == "Ed448" {
        made.material = Material::Private(PKey::generate_ed448()?);
    }
    Ok(made)
}

/// `SIGNING_JWK_PAIR_ALGS`: what [`generate_signing_jwk_pair`] makes where
/// post-quantum signing was not asked for.
pub const SIGNING_JWK_PAIR_ALGS: [&str; 3] = ["ES256", "ES384", "EdDSA"];

/// `PQ_SIGNING_JWK_PAIR_ALGS`: ML-DSA and its composites. SLH-DSA is not
/// here: a signature of one takes hundreds of milliseconds.
#[tracing::instrument(level = "debug")]
pub fn pq_signing_jwk_pair_algs() -> Vec<String> {
    let ml_dsa = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"];
    let mut out: Vec<String> = ml_dsa.map(str::to_string).to_vec();
    out.extend(crate::algorithms::Registry::get().composite_jose_names());
    out
}

/// `generateSigningJwkPair()`: a new key's public and private JWK, without
/// a `kid`, which is the caller's thumbprint of it.
#[tracing::instrument(level = "debug")]
pub fn generate_signing_jwk_pair(alg: &str) -> CryptoResult<(Json, Json)> {
    let post_quantum = pq_signing_jwk_pair_algs();
    let offered = SIGNING_JWK_PAIR_ALGS.contains(&alg)
        || post_quantum.iter().any(|one| one == alg);
    if !offered {
        return Err(CryptoError::new(format!(
            "the algorithm must be one of {}, {}, not {alg}.",
            SIGNING_JWK_PAIR_ALGS.join(", "),
            post_quantum.join(", ")
        )));
    }
    let key = generate_key(alg)?;
    let mut public = key
        .public_jwk()?
        .ok_or_else(|| CryptoError::new("the key has no public form"))?;
    let mut private = match &key.material {
        Material::Akp {
            private: Some(raw), ..
        } => {
            let mut jwk = public.clone();
            jwk["priv"] = Json::from(b64::encode(raw));
            jwk
        }
        Material::Private(key) => {
            let pem = key.private_key_to_pem_pkcs8()?;
            let pem = String::from_utf8_lossy(&pem);
            crate::keys::private_jwk_of_pem(&pem)?
        }
        _ => return Err(CryptoError::new("the key has no private form")),
    };
    // An AKP key names its algorithm itself.
    if public.get("alg").is_none() {
        for jwk in [&mut public, &mut private] {
            jwk["alg"] = Json::from(alg);
            jwk["use"] = Json::from("sig");
        }
    }
    Ok((public, private))
}

/// A fresh key for `alg`: an HMAC secret of the hash's size, RSA-2048, a key
/// on the alg's curve, Ed25519 for EdDSA, and the RFC 9964 AKP layouts —
/// an ML-DSA seed, an SLH-DSA secret key, a composite's seed followed by its
/// traditional key (`pq_jose.generate()`).
pub fn generate_key(alg: &str) -> CryptoResult<JwsKey> {
    let row = alg_row(alg)?;
    let material = match row.family {
        Family::Hmac(hash) => Material::Secret(random(hash.output_len())?),
        Family::Rsa(_) | Family::RsaPss(_) => Material::Private(
            PKey::from_rsa(openssl::rsa::Rsa::generate(2048)?)?,
        ),
        Family::Ec { curve, .. } => {
            let group = EcGroup::from_curve_name(curve)?;
            Material::Private(PKey::from_ec_key(EcKey::generate(&group)?)?)
        }
        Family::EdDsa => Material::Private(PKey::generate_ed25519()?),
        Family::MlDsa { name, .. } => {
            let seed = random(32)?;
            let key = ml_dsa_private(name, &seed)?;
            Material::Akp {
                alg: Some(alg.into()),
                public: key.raw_public_key()?,
                private: Some(seed),
            }
        }
        Family::SlhDsa { name } => {
            let key = pq::generate(name)?;
            Material::Akp {
                alg: Some(alg.into()),
                public: key.raw_public_key()?,
                private: Some(key.raw_private_key()?),
            }
        }
        Family::Composite(composite) => {
            let seed = random(32)?;
            let ml = ml_dsa_private(composite.ml_dsa, &seed)?;
            let (trad_private, trad_public) =
                traditional_pair(composite.traditional)?;
            let mut public = ml.raw_public_key()?;
            public.extend(trad_public);
            let mut private = seed;
            private.extend(trad_private);
            Material::Akp {
                alg: Some(alg.into()),
                public,
                private: Some(private),
            }
        }
    };
    Ok(JwsKey::of(material))
}

/// `(private, public)` of a traditional half made from 64 secret bytes: a
/// scalar in `[1, n-1]`, whose bias is below 2^-128 over 64 bytes, or an
/// EdDSA key's leading bytes.
fn traditional_from(
    traditional: Traditional,
    material: &[u8],
) -> CryptoResult<(Vec<u8>, Vec<u8>)> {
    match traditional {
        Traditional::Es256 | Traditional::Es384 => {
            let group =
                EcGroup::from_curve_name(traditional_curve(traditional))?;
            let mut context = openssl::bn::BigNumContext::new()?;
            let (mut order, mut limit) = (BigNum::new()?, BigNum::new()?);
            group.order(&mut order, &mut context)?;
            let one = BigNum::from_u32(1)?;
            limit.checked_sub(&order, &one)?;
            let (mut left, mut scalar) = (BigNum::new()?, BigNum::new()?);
            let material = BigNum::from_slice(material)?;
            left.nnmod(&material, &limit, &mut context)?;
            scalar.checked_add(&left, &one)?;
            ecdsa_halves(traditional, &group, &scalar)
        }
        Traditional::Ed25519 | Traditional::Ed448 => {
            let raw = &material[..traditional.private_len()];
            let key = traditional_private(traditional, raw)?;
            Ok((raw.to_vec(), key.raw_public_key()?))
        }
    }
}

/// A post-quantum key derived from an EC private key that is kept: the
/// scalar at the field's width, through HKDF-SHA-384 with no salt and an
/// `info` that names the use, is what [`key_from_seed`] makes it of
/// (`vcApiCompositeKeyFor()`).
#[tracing::instrument(level = "debug", skip(base))]
pub fn derived_key(
    base: &JwsKey,
    info: &str,
    alg: &str,
) -> CryptoResult<JwsKey> {
    let Material::Private(base) = &base.material else {
        return Err(CryptoError::new(
            "a key is derived from a private EC key alone.",
        ));
    };
    let base = base.ec_key()?;
    let width = i32::try_from(base.group().degree().div_ceil(8))
        .map_err(|e| CryptoError::new(e.to_string()))?;
    let mut secret = base.private_key().to_vec_padded(width)?;
    let material = crate::secrets::hkdf_sha384(&secret, info.as_bytes(), 96);
    secret.fill(0);
    let mut material = material?;
    let key = key_from_seed(alg, &material);
    material.fill(0);
    key
}

/// `generateFromSeed()`: the key a secret names, the same every time. The
/// first 32 bytes are the ML-DSA seed and, for a composite, the 64 after
/// them its traditional half.
#[tracing::instrument(level = "debug", skip(material))]
pub fn key_from_seed(alg: &str, material: &[u8]) -> CryptoResult<JwsKey> {
    let short = || {
        CryptoError::new(format!(
            "a {} key is not made from {} bytes.",
            alg,
            material.len()
        ))
    };
    let seed = material.get(..32).ok_or_else(short)?;
    let (public, private) = match alg_row(alg)?.family {
        Family::MlDsa { name, .. } => {
            (ml_dsa_private(name, seed)?.raw_public_key()?, seed.to_vec())
        }
        Family::Composite(composite) => {
            let rest = material.get(32..96).ok_or_else(short)?;
            let mut public =
                ml_dsa_private(composite.ml_dsa, seed)?.raw_public_key()?;
            let (half, point) = traditional_from(composite.traditional, rest)?;
            public.extend(point);
            (public, [seed, &half[..]].concat())
        }
        _ => {
            return Err(CryptoError::new(format!(
                "{} is not a composite or ML-DSA algorithm.",
                alg
            )))
        }
    };
    Ok(JwsKey::of(Material::Akp {
        alg: Some(alg.into()),
        public,
        private: Some(private),
    }))
}

// ---------------------------------------------------------------------------
// The compact serialization.
// ---------------------------------------------------------------------------

/// What a signature may vary by — `crypto.js`'s `SIGN_OPTIONS`, a whitelist
/// so a caller cannot set `alg: none` or swap the key through it.
#[derive(Debug, Clone, Default)]
pub struct SignOptions {
    /// RS256 when not given.
    pub algorithm: Option<String>,
    /// Merged into the header; `alg` and `kid` are this function's.
    pub header: Map<String, Json>,
    pub keyid: Option<String>,
    /// Seconds after `iat`.
    pub expires_in: Option<i64>,
    pub no_timestamp: bool,
    pub issuer: Option<String>,
    pub audience: Option<Json>,
    pub subject: Option<String>,
    pub jwtid: Option<String>,
    /// The clock, for `iat`; the system's when not given.
    pub now: Option<i64>,
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// The protected header: `typ: JWT` unless the caller's header says
/// otherwise, the caller's members, then `alg` and `kid`, which are what was
/// actually used. A Security Event Token's `typ: secevent+jwt` reaching every
/// algorithm alike is why it is one function (`protectedHeaderFor()`).
fn header_for(alg: &str, options: &SignOptions) -> Map<String, Json> {
    let mut header = Map::new();
    header.insert("typ".into(), Json::from("JWT"));
    for (key, value) in &options.header {
        header.insert(key.clone(), value.clone());
    }
    header.insert("alg".into(), Json::from(alg));
    if let Some(kid) = &options.keyid {
        header.insert("kid".into(), Json::from(kid.as_str()));
    }
    header
}

/// Signs a JWT payload as a compact JWS: `iat` added unless asked not to,
/// then `exp`, then the claim conveniences.
pub fn sign_jws(
    payload: &Map<String, Json>,
    key: &JwsKey,
    options: &SignOptions,
) -> CryptoResult<String> {
    let (alg, input) = signing_input(payload, options)?;
    let signature = sign_input(alg, key, input.as_bytes())?;
    Ok(format!("{}.{}", input, b64::encode(&signature)))
}

/// `signJwsOffLoop()`: [`sign_jws`] with a key that may be elsewhere. An
/// HMAC is keyed by a secret both sides hold and is refused.
#[tracing::instrument(level = "debug", skip_all)]
pub async fn sign_jws_by(
    payload: &Map<String, Json>,
    key: &dyn SigningKey,
    options: &SignOptions,
) -> CryptoResult<String> {
    let (alg, input) = signing_input(payload, options)?;
    let scheme = SignatureScheme::jose(alg)?;
    let signature = key.sign(scheme, input.as_bytes()).await?;
    Ok(format!("{}.{}", input, b64::encode(&signature)))
}

/// The algorithm, and the framed header and payload it signs.
fn signing_input<'a>(
    payload: &Map<String, Json>,
    options: &'a SignOptions,
) -> CryptoResult<(&'a str, String)> {
    let alg = options.algorithm.as_deref().unwrap_or("RS256");
    alg_row(alg)?;
    let header = header_for(alg, options);
    let mut body = payload.clone();
    let now = options.now.unwrap_or_else(unix_now);
    let iat = body.get("iat").and_then(Json::as_i64).unwrap_or(now);
    if options.no_timestamp {
        body.shift_remove("iat");
    } else if !body.contains_key("iat") {
        body.insert("iat".into(), Json::from(iat));
    }
    if let Some(seconds) = options.expires_in {
        if body.contains_key("exp") {
            return Err(CryptoError::new(
                "Bad \"options.expiresIn\" option the payload already has an \
                 \"exp\" property.",
            ));
        }
        body.insert("exp".into(), Json::from(iat + seconds));
    }
    let claims = [
        ("aud", options.audience.clone()),
        ("iss", options.issuer.clone().map(Json::from)),
        ("sub", options.subject.clone().map(Json::from)),
        ("jti", options.jwtid.clone().map(Json::from)),
    ];
    for (name, value) in claims {
        if let Some(value) = value {
            body.insert(name.into(), value);
        }
    }
    let input = format!(
        "{}.{}",
        b64::encode(Json::Object(header).to_string().as_bytes()),
        b64::encode(Json::Object(body).to_string().as_bytes())
    );
    Ok((alg, input))
}

/// What a verified JWS says.
#[derive(Debug, Clone, PartialEq)]
pub struct Verified {
    pub header: Map<String, Json>,
    /// `None` for an empty payload the caller allowed (RFC 8555's
    /// POST-as-GET).
    pub claims: Option<Json>,
}

/// How a compact JWS is verified.
#[derive(Debug, Clone)]
pub struct VerifyOptions<'a> {
    /// REQUIRED: the algorithms the caller accepts.
    pub algorithms: &'a [&'a str],
    /// An empty payload is a message, for the one caller that says so.
    pub empty_payload: bool,
    pub policy: KeyPolicy,
}

/// Verifies a compact JWS somebody else signed — a DPoP proof, a client
/// assertion, a request object — and checks no claims: each profile checks
/// its own. The ambient realm's signature policy is asked
/// ([`crate::signature_policy::installed`]); [`verify_compact_under`] takes
/// one.
pub fn verify_compact(
    token: &str,
    key: &JwsKey,
    options: &VerifyOptions,
) -> CryptoResult<Verified> {
    verify_compact_under(
        token,
        key,
        options,
        &*crate::signature_policy::installed(),
    )
}

/// A compact JWS read without being verified ([`decode_jws`]).
#[derive(Debug, Clone, PartialEq)]
pub struct Decoded {
    pub header: Json,
    pub payload: Json,
    /// The third segment as it was carried.
    pub signature: String,
}

/// `decodeJws()`: a compact JWS read WITHOUT verifying it, for the places
/// that must look at a token before choosing how to treat it. Strict
/// base64url, as the verifier's, so a token this reads and the verifier
/// refuses cannot exist. Nothing read here is evidence of anything. `None`
/// where it is not three segments with JSON in the first two.
pub fn decode_jws(token: &str) -> Option<Decoded> {
    let parts: Vec<&str> = token.split('.').collect();
    let [header, payload, signature] = parts.as_slice() else {
        return None;
    };
    let json = |segment: &str, what: &str| -> Option<Json> {
        let bytes = b64::decode_strict(segment, what).ok()?;
        serde_json::from_slice(&bytes).ok()
    };
    Some(Decoded {
        header: json(header, "JWS protected header")?,
        payload: json(payload, "JWS payload")?,
        signature: (*signature).to_string(),
    })
}

/// `certificateSpkiDer()`: a certificate's SubjectPublicKeyInfo, as the
/// DER the issuer signed, read structurally rather than through OpenSSL so
/// that a post-quantum key OpenSSL cannot load is still a key (#1713). The
/// certificate is PEM (the first CERTIFICATE block) or base64 DER, read as
/// leniently as Node's `Buffer.from(…, 'base64')`.
pub fn certificate_spki_der(certificate: &str) -> CryptoResult<Vec<u8>> {
    use crate::der_lite as der;
    let refused = || {
        CryptoError::new(
            "this is not a DER X.509 certificate with a \
             SubjectPublicKeyInfo where RFC 5280 puts it.",
        )
    };
    let begin = "-----BEGIN CERTIFICATE-----";
    let end = "-----END CERTIFICATE-----";
    let block = certificate
        .find(begin)
        .and_then(|at| {
            certificate[at..]
                .find(end)
                .map(|to| &certificate[at..at + to + end.len()])
        })
        .unwrap_or(certificate);
    // stripPem(): every `-----…-----` marker and all white space go.
    let mut body = String::new();
    let mut rest = block;
    while let Some(at) = rest.find("-----") {
        body.push_str(&rest[..at]);
        let after = &rest[at + 5..];
        match after.find("-----") {
            Some(to) if to > 0 && !after[..to].contains('-') => {
                rest = &after[to + 5..];
            }
            _ => {
                body.push_str("-----");
                rest = after;
            }
        }
    }
    body.push_str(rest);
    let body: String = body.chars().filter(|c| !c.is_whitespace()).collect();
    let bytes = crate::secrets::node_base64(&body);
    let top = der::read(&bytes).ok_or_else(refused)?;
    let outer = der::children(top.content).ok_or_else(refused)?;
    if top.tag != der::SEQUENCE || outer.len() != 3 {
        return Err(refused());
    }
    let fields = der::children(outer[0].content).ok_or_else(refused)?;
    let versioned = fields.first().is_some_and(|f| f.is_context(0));
    let spki = fields
        .get(if versioned { 6 } else { 5 })
        .filter(|f| f.tag == der::SEQUENCE)
        .filter(|f| der::children(f.content).is_some_and(|c| c.len() == 2))
        .ok_or_else(refused)?;
    Ok(spki.raw.to_vec())
}

/// `verifyCompactJwsWithCertificate()` (#1713): [`verify_compact_under`]
/// with the key a certificate holds — what a document whose `x5c[0]` names
/// its signer is checked with. A post-quantum key is its BIT STRING's
/// octets (RFC 9881), as an AKP `pub`. Whether the CERTIFICATE is to be
/// relied on is the validation door's question, never this function's.
pub fn verify_compact_with_certificate(
    token: &str,
    certificate: &str,
    options: &VerifyOptions,
    policy: &dyn SignaturePolicy,
) -> CryptoResult<Verified> {
    let read = crate::raw_sig::public_key_from_spki(&certificate_spki_der(
        certificate,
    )?);
    let key = if read.kind == "pq" {
        crate::pq_x509::decode_spki(&read.spki).map(|(_, public)| {
            JwsKey::of(Material::Akp {
                alg: None,
                public,
                private: None,
            })
        })
    } else {
        read.key.map(|public| JwsKey::of(Material::Public(public)))
    };
    let key = key.ok_or_else(|| {
        CryptoError::new(
            "the certificate holds no key this service can verify a \
             signature with.",
        )
    })?;
    verify_compact_under(token, &key, options, policy)
}

/// `refuseUnacceptableJws()`: THE ONE JOSE ACCEPT CHOKEPOINT (#1368). The
/// policy's refusal, with its code beside the sentence.
fn refuse_unacceptable_jws(
    policy: &dyn SignaturePolicy,
    alg: &str,
) -> CryptoResult<()> {
    match policy.accept_cause(Surface::Jose, alg) {
        Some(cause) => Err(CryptoError::coded(cause.message, cause.code)),
        None => Ok(()),
    }
}

/// `jwsSignatureValid()`: [`verify_input`] after the realm's policy has
/// been asked — GNAP's `jws` and `jwsd` proofs come this way, and until
/// #1368 were never asked.
pub fn signature_valid_under(
    alg: &str,
    key: &JwsKey,
    input: &[u8],
    signature: &[u8],
    key_policy: KeyPolicy,
    policy: &dyn SignaturePolicy,
) -> CryptoResult<bool> {
    refuse_unacceptable_jws(policy, alg)?;
    let keys = policy.key_policy().unwrap_or(key_policy);
    verify_input_under(alg, key, input, signature, keys, policy)
}

/// [`verify_compact`], asking the realm's signature policy after the
/// caller's own list and before the signature (`prepareVerification()`),
/// so no verifier accepts what the realm no longer publishes, whatever list
/// it was handed.
pub fn verify_compact_under(
    token: &str,
    key: &JwsKey,
    options: &VerifyOptions,
    policy: &dyn SignaturePolicy,
) -> CryptoResult<Verified> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(CryptoError::new(format!(
            "a compact JWS has three dot-separated parts; this has {}.",
            parts.len()
        )));
    }
    let readable = (|| {
        b64::decode_strict(parts[1], "JWS payload")?;
        let signature = b64::decode_strict(parts[2], "JWS signature")?;
        let header_bytes =
            b64::decode_strict(parts[0], "JWS protected header")?;
        let header: Map<String, Json> =
            serde_json::from_slice(&header_bytes)
                .map_err(|e| CryptoError::new(e.to_string()))?;
        Ok::<_, CryptoError>((header, signature))
    })();
    let (header, signature) = readable.map_err(|e| {
        CryptoError::new(format!(
            "the JWS protected header is not readable base64url JSON: {}",
            e
        ))
    })?;
    if options.algorithms.is_empty() {
        return Err(CryptoError::new(
            "verifyCompactJws: the caller must name the acceptable \
             algorithms. A verifier that takes them from the token is the \
             algorithm-confusion defect (RFC 8725 section 3.1).",
        ));
    }
    let alg = header.get("alg").and_then(Json::as_str).unwrap_or("");
    if !options.algorithms.contains(&alg) {
        let shown = header
            .get("alg")
            .map(|a| a.as_str().map(str::to_string).unwrap_or(a.to_string()))
            .unwrap_or_else(|| "undefined".into());
        return Err(CryptoError::new(format!(
            "this JWS is signed with \"{}\" and only {} {} accepted here.",
            shown,
            options.algorithms.join(", "),
            if options.algorithms.len() == 1 {
                "is"
            } else {
                "are"
            }
        )));
    }
    refuse_unacceptable_jws(policy, alg)?;
    refuse_critical_extensions(&header, "JWS")?;
    alg_row(alg)?;
    let input = format!("{}.{}", parts[0], parts[1]);
    if !verify_input_under(
        alg,
        key,
        input.as_bytes(),
        &signature,
        policy.key_policy().unwrap_or(options.policy),
        policy,
    )? {
        return Err(CryptoError::new(format!(
            "the {} signature does not verify.",
            alg
        )));
    }
    if options.empty_payload && parts[1].is_empty() {
        return Ok(Verified {
            header,
            claims: None,
        });
    }
    let claims = b64::decode_loose(parts[1])
        .and_then(|bytes| {
            serde_json::from_slice::<Json>(&bytes)
                .map_err(|e| CryptoError::new(e.to_string()))
        })
        .map_err(|e| {
            CryptoError::new(format!(
                "the JWS payload is not readable base64url JSON: {}",
                e
            ))
        })?;
    Ok(Verified {
        header,
        claims: Some(claims),
    })
}

/// The claim checks for one of this service's own tokens.
#[derive(Debug, Clone, Default)]
pub struct ClaimChecks {
    pub issuer: Option<String>,
    /// Any one of these in `aud` is a match (RFC 7519 section 4.1.3).
    pub audience: Vec<String>,
    /// Seconds of allowance; the caller passes `oauth2.clockSkewS` unless it
    /// deliberately wants the strict reading.
    pub clock_tolerance: i64,
    pub now: Option<i64>,
}

/// Why a JWT's claims are refused: `jwt expired`, `jwt not active` and the
/// rest in `jsonwebtoken`'s words, which callers distinguish.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClaimError {
    Expired {
        expired_at: i64,
    },
    NotActive,
    /// `exp` or `nbf` is present and is not a number (RFC 7519 sections
    /// 4.1.4 and 4.1.5): never read as a token that does not expire.
    NotANumber(&'static str),
    Invalid(String),
}

impl ClaimError {
    /// The code Node marks, if any.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn code(&self) -> Option<ErrorCode> {
        matches!(self, ClaimError::NotANumber(_))
            .then_some(codes::STS_KEYS_0270)
    }
}

impl std::fmt::Display for ClaimError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ClaimError::Expired { .. } => f.write_str("jwt expired"),
            ClaimError::NotActive => f.write_str("jwt not active"),
            ClaimError::NotANumber(name) => {
                write!(f, "invalid {} value", name)
            }
            ClaimError::Invalid(message) => f.write_str(message),
        }
    }
}

/// `exp`, `nbf`, `iss` and `aud`, with the clock allowance.
pub fn check_claims(
    claims: &Json,
    checks: &ClaimChecks,
) -> Result<(), ClaimError> {
    let now = checks.now.unwrap_or_else(unix_now);
    let skew = checks.clock_tolerance;
    // Both, before either is compared.
    let time = |name: &'static str| match claims.get(name) {
        None => Ok(None),
        Some(value) => value
            .as_f64()
            .filter(|n| n.is_finite())
            .map(Some)
            .ok_or(ClaimError::NotANumber(name)),
    };
    let (exp, nbf) = (time("exp")?, time("nbf")?);
    if let Some(exp) = exp {
        if now as f64 > exp + skew as f64 {
            return Err(ClaimError::Expired {
                expired_at: exp as i64,
            });
        }
    }
    if let Some(nbf) = nbf {
        if ((now + skew) as f64) < nbf {
            return Err(ClaimError::NotActive);
        }
    }
    if let Some(issuer) = &checks.issuer {
        if claims.get("iss").and_then(Json::as_str) != Some(issuer.as_str()) {
            return Err(ClaimError::Invalid(format!(
                "jwt issuer invalid. expected: {}",
                issuer
            )));
        }
    }
    if !checks.audience.is_empty() {
        let held: Vec<&str> = match claims.get("aud") {
            Some(Json::Array(list)) => {
                list.iter().filter_map(Json::as_str).collect()
            }
            Some(Json::String(one)) => vec![one.as_str()],
            _ => Vec::new(),
        };
        if !checks
            .audience
            .iter()
            .any(|want| held.contains(&want.as_str()))
        {
            return Err(ClaimError::Invalid(format!(
                "jwt audience invalid. expected: {}",
                checks.audience.join(" or ")
            )));
        }
    }
    Ok(())
}

/// Why one of this service's own JWTs is refused.
#[derive(Debug, Clone, PartialEq)]
pub enum JwtError {
    Signature(CryptoError),
    Claims(ClaimError),
}

impl JwtError {
    /// The code Node marked, if any.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn code(&self) -> Option<ErrorCode> {
        match self {
            JwtError::Signature(e) => e.code(),
            JwtError::Claims(e) => e.code(),
        }
    }
}

impl std::fmt::Display for JwtError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            JwtError::Signature(e) => e.fmt(f),
            JwtError::Claims(e) => e.fmt(f),
        }
    }
}

/// Verifies a JWT and checks its claims — `verifyJws()`: the one entry
/// point for "verify a JWT", for every algorithm. THE CALLER NAMES THE
/// ALGORITHMS: `None` and an empty list are refused (STS-KEYS-0258), never
/// read off the token (RFC 8725 section 3.1). An RSA key under 2048 bits is refused here in
/// both modes, as `jsonwebtoken` refused it. The ambient realm's signature
/// policy is asked, as [`verify_compact`] asks it.
pub fn verify_jws(
    token: &str,
    key: &JwsKey,
    algorithms: Option<&[&str]>,
    checks: &ClaimChecks,
    policy: KeyPolicy,
) -> Result<Json, JwtError> {
    verify_jws_under(
        token,
        key,
        algorithms,
        checks,
        policy,
        &*crate::signature_policy::installed(),
    )
}

/// [`verify_jws`] with the realm's signature policy asked.
///
/// THE LIBRARY PATH PASSES THE ACCEPT CHOKEPOINT TOO (Node's fix of
/// 2026-11-14, #444 D12). `prepareVerification()` asked it for every
/// algorithm the shared verifier checks, and `verifyJws()`'s jsonwebtoken
/// path (RS, PS, ES and HS) never did: under
/// `keys.acceptedSigningAlgorithms=RS256` an ES256 `private_key_jwt` was
/// still accepted and STS-KEYS-0179 never recorded. Asked after the
/// caller's own list, before the signature; with no list, for the token's
/// own algorithm before anything else, as Node asks it.
#[tracing::instrument(level = "debug", skip_all)]
pub fn verify_jws_under(
    token: &str,
    key: &JwsKey,
    algorithms: Option<&[&str]>,
    checks: &ClaimChecks,
    policy: KeyPolicy,
    signature_policy: &dyn SignaturePolicy,
) -> Result<Json, JwtError> {
    if algorithms.is_none_or(|l| l.is_empty() || l.contains(&"")) {
        return Err(JwtError::Signature(CryptoError::coded(
            "verifyJws: the caller must name the acceptable algorithms. A \
             verifier that takes them from the token is the \
             algorithm-confusion defect (RFC 8725 section 3.1).",
            codes::STS_KEYS_0258,
        )));
    }
    let peeked = token
        .split('.')
        .next()
        .and_then(|h| b64::decode_loose(h).ok())
        .and_then(|bytes| {
            serde_json::from_slice::<Map<String, Json>>(&bytes).ok()
        });
    let own_signer = peeked
        .as_ref()
        .and_then(|h| h.get("alg").and_then(Json::as_str))
        .and_then(JwsAlg::by_name)
        .is_some_and(|row| {
            row.is_post_quantum()
                || row.family == Family::EdDsa
                || row.name == "ES256K"
        });
    let allowed = algorithms.unwrap_or_default();
    let keys = signature_policy.key_policy().unwrap_or(policy);
    if !own_signer {
        library_checks(
            token,
            key,
            allowed,
            peeked.as_ref(),
            keys,
            signature_policy,
        )
        .map_err(JwtError::Signature)?;
    }
    let verified = verify_compact_under(
        token,
        key,
        &VerifyOptions {
            algorithms: allowed,
            empty_payload: false,
            policy,
        },
        signature_policy,
    )
    .map_err(|e| {
        let library = (!own_signer && e.code() == Some(codes::STS_KEYS_0272))
            .then(|| library_key_problem(peeked.as_ref(), key))
            .flatten();
        // error-code: none — the library's refusal, which Node marks nothing
        // on; the caller's own code is recorded.
        JwtError::Signature(library.map_or(e, CryptoError::new))
    })?;
    let claims = verified.claims.unwrap_or(Json::Null);
    check_claims(&claims, checks).map_err(|e| {
        // `jsonwebtoken` refuses these in the same words and marks nothing.
        JwtError::Claims(match e {
            ClaimError::NotANumber(_) if !own_signer => {
                ClaimError::Invalid(e.to_string())
            }
            other => other,
        })
    })?;
    Ok(claims)
}

/// Whether an id-RSASSA-PSS key's AlgorithmIdentifier has parameters.
fn names_pss_parameters(key: &PKeyRef<Public>) -> bool {
    use crate::der_lite as der;
    let Ok(spki) = key.public_key_to_der() else {
        return false;
    };
    der::read(&spki)
        .and_then(|outer| der::children(outer.content))
        .and_then(|parts| der::children(parts.first()?.content))
        .is_some_and(|algorithm| algorithm.len() > 1)
}

/// `jsonwebtoken`'s `validateAsymmetricKey()`: its sentence for a key of the
/// wrong type or curve, which is what an RS, PS or ES token is refused with.
fn library_key_problem(
    header: Option<&Map<String, Json>>,
    key: &JwsKey,
) -> Option<String> {
    let alg = header?.get("alg")?.as_str()?;
    let public = key.public_key().ok()?;
    let (kind, allowed): (&str, &[&str]) = match public.id() {
        Id::EC => ("ec", &["ES256", "ES384", "ES512"]),
        Id::RSA => (
            "rsa",
            &["RS256", "PS256", "RS384", "PS384", "RS512", "PS512"],
        ),
        Id::RSA_PSS => ("rsa-pss", &["PS256", "PS384", "PS512"]),
        Id::ED25519 => return Some("Unknown key type \"ed25519\".".into()),
        Id::ED448 => return Some("Unknown key type \"ed448\".".into()),
        _ => return None,
    };
    if !allowed.contains(&alg) {
        return Some(format!(
            "\"alg\" parameter for \"{}\" key type must be one of: {}.",
            kind,
            allowed.join(", ")
        ));
    }
    let curve = match alg {
        "ES256" => "prime256v1",
        "ES384" => "secp384r1",
        "ES512" => "secp521r1",
        _ => return None,
    };
    Some(format!(
        "\"alg\" parameter \"{}\" requires curve \"{}\".",
        alg, curve
    ))
}

/// What `verifyJws()` asks before it hands RS, PS, ES and HS tokens to
/// `jsonwebtoken`, in its order: `crit` ahead of the caller's list, then the
/// RSA floor ahead of the accept list. The rest is the shared verifier's.
fn library_checks(
    token: &str,
    key: &JwsKey,
    allowed: &[&str],
    peeked: Option<&Map<String, Json>>,
    keys: KeyPolicy,
    policy: &dyn SignaturePolicy,
) -> CryptoResult<()> {
    let Some(header) = peeked else {
        return Ok(());
    };
    let parts: Vec<&str> = token.split('.').collect();
    if let [header, payload, signature] = parts[..] {
        b64::decode_strict(header, "JWS protected header")?;
        b64::decode_strict(payload, "JWS payload")?;
        b64::decode_strict(signature, "JWS signature")?;
    }
    refuse_critical_extensions(header, "JWS")?;
    let alg = header.get("alg").and_then(Json::as_str).unwrap_or("");
    let rsa = JwsAlg::by_name(alg).is_some_and(|r| {
        matches!(r.family, Family::Rsa(_) | Family::RsaPss(_))
    });
    if !rsa || !allowed.contains(&alg) {
        return Ok(());
    }
    let Ok(public) = key.public_key() else {
        return Ok(());
    };
    rsa_floor(&public, key, keys, policy)?;
    // `jsonwebtoken` takes an RSASSA-PSS key only where its own parameters
    // name the algorithm's digest; OpenSSL holds a key that names one to it.
    if public.id() == Id::RSA_PSS && !names_pss_parameters(&public) {
        // error-code: none — the library's refusal, which Node marks nothing
        // on; the caller's own code is recorded.
        return Err(CryptoError::new(format!(
            "Invalid key for this operation, its RSA-PSS parameters do not \
             meet the requirements of \"alg\" {}.",
            alg
        )));
    }
    Ok(())
}

/// A JWK's EC curve name, for a caller choosing an alg from a key.
pub fn ec_alg_for_crv(crv: &str) -> Option<&'static str> {
    curve_of(crv).and_then(|nid| {
        crate::jws_alg::ALGS
            .iter()
            .find_map(|row| match row.family {
                Family::Ec { curve, .. } if curve == nid => Some(row.name),
                _ => None,
            })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_signing_pair_is_two_halves_of_one_key() {
        let quantum = pq_signing_jwk_pair_algs();
        let classical = SIGNING_JWK_PAIR_ALGS.map(str::to_string);
        for alg in classical.iter().chain(&quantum) {
            let (public, private) = generate_signing_jwk_pair(alg).unwrap();
            assert_eq!(public["alg"], alg.as_str());
            for name in ["d", "priv"] {
                assert!(public.get(name).is_none(), "{alg} publishes {name}");
            }
            let read = JwsKey::from_jwk(&private).unwrap();
            let again = read.public_jwk().unwrap().unwrap();
            for name in ["x", "y", "pub"] {
                assert_eq!(again.get(name), public.get(name), "{alg} {name}");
            }
        }
        for alg in ["RS256", "HS256", "SLH-DSA-SHA2-128s", "none"] {
            assert!(generate_signing_jwk_pair(alg).is_err(), "{alg}");
        }
    }

    fn generated(alg: &str) -> JwsKey {
        generate_key(alg).unwrap()
    }

    #[test]
    fn every_alg_signs_and_verifies() {
        for row in crate::jws_alg::ALGS.iter() {
            let key = generated(row.name);
            let mut payload = Map::new();
            payload.insert("sub".into(), json!("alice"));
            let options = SignOptions {
                algorithm: Some(row.name.into()),
                keyid: Some("k1".into()),
                now: Some(1000),
                ..SignOptions::default()
            };
            let token = sign_jws(&payload, &key, &options).unwrap();
            let verified = verify_compact(
                &token,
                &key,
                &VerifyOptions {
                    algorithms: &[row.name],
                    empty_payload: false,
                    policy: KeyPolicy::STRICT,
                },
            )
            .unwrap_or_else(|e| panic!("{}: {}", row.name, e));
            assert_eq!(verified.header["alg"], row.name);
            assert_eq!(verified.header["kid"], "k1");
            assert_eq!(verified.claims.unwrap()["iat"], 1000);
            // One flipped bit in the signature is refused.
            let mut tampered = token.clone().into_bytes();
            let last = tampered.len() - 3;
            tampered[last] = if tampered[last] == b'A' { b'B' } else { b'A' };
            let tampered = String::from_utf8(tampered).unwrap();
            let refused = verify_compact(
                &tampered,
                &key,
                &VerifyOptions {
                    algorithms: &[row.name],
                    empty_payload: false,
                    policy: KeyPolicy::STRICT,
                },
            );
            assert!(refused.is_err(), "{} accepted a tampered token", row.name);
        }
    }

    #[test]
    fn the_caller_names_the_algorithms() {
        let key = generated("HS256");
        let token = sign_jws(
            &Map::new(),
            &key,
            &SignOptions {
                algorithm: Some("HS256".into()),
                ..SignOptions::default()
            },
        )
        .unwrap();
        let refused = verify_compact(
            &token,
            &key,
            &VerifyOptions {
                algorithms: &["RS256"],
                empty_payload: false,
                policy: KeyPolicy::STRICT,
            },
        );
        assert_eq!(
            refused.err().map(|e| e.0),
            Some(
                "this JWS is signed with \"HS256\" and only RS256 is \
                 accepted here."
                    .to_string()
            )
        );
        // verify_jws with no list: an HMAC token is not the default RS256.
        assert!(verify_jws(
            &token,
            &key,
            None,
            &ClaimChecks::default(),
            KeyPolicy::STRICT
        )
        .is_err());
    }

    #[test]
    fn claims() {
        let claims = json!({"exp": 100, "iss": "a", "aud": ["x", "y"]});
        let checks = ClaimChecks {
            issuer: Some("a".into()),
            audience: vec!["y".into()],
            clock_tolerance: 30,
            now: Some(120),
        };
        assert!(check_claims(&claims, &checks).is_ok());
        let late = ClaimChecks {
            now: Some(131),
            ..checks.clone()
        };
        assert_eq!(
            check_claims(&claims, &late),
            Err(ClaimError::Expired { expired_at: 100 })
        );
        let wrong = ClaimChecks {
            audience: vec!["z".into()],
            ..checks
        };
        assert!(check_claims(&claims, &wrong).is_err());
    }

    #[test]
    fn an_ecdsa_der_signature_is_refused_by_name() {
        let key = generated("ES256");
        let input = b"x.y";
        let error =
            verify_input("ES256", &key, input, &[0u8; 70], KeyPolicy::STRICT);
        assert!(error.is_err_and(|e| e.0.contains("DER SEQUENCE")));
    }

    #[test]
    fn half_hashes() {
        // The left half of SHA-256, as node's crypto computes it.
        assert_eq!(
            crate::jws_alg::id_token_half_hash(
                "jHkWEdUXMU1BwAsC4vtUsZwnNdrmBQ6fFTvZsNYtl_0",
                "RS256"
            ),
            "dnI-Ky-fHTSREBAdNyebSA"
        );
    }

    #[test]
    fn the_realm_policy_refuses_with_its_code() {
        use crate::algorithms::Cause;
        struct NoPq;
        impl SignaturePolicy for NoPq {
            fn accept_cause(
                &self,
                surface: Surface,
                alg: &str,
            ) -> Option<Cause> {
                (surface == Surface::Jose && alg.starts_with("ML-DSA")).then(
                    || Cause {
                        code: sts_core::errors::codes::STS_KEYS_0157,
                        message: format!("this JWS is signed with \"{}\"", alg),
                    },
                )
            }
        }
        let key = generate_key("ML-DSA-44").unwrap();
        let mut payload = Map::new();
        payload.insert("sub".into(), Json::from("a"));
        let token = sign_jws(
            &payload,
            &key,
            &SignOptions {
                algorithm: Some("ML-DSA-44".into()),
                ..SignOptions::default()
            },
        )
        .unwrap();
        let options = VerifyOptions {
            algorithms: &["ML-DSA-44"],
            empty_payload: false,
            policy: KeyPolicy::STRICT,
        };
        assert!(verify_compact(&token, &key, &options).is_ok());
        let refused =
            verify_compact_under(&token, &key, &options, &NoPq).unwrap_err();
        assert_eq!(refused.0, "this JWS is signed with \"ML-DSA-44\"");
        assert_eq!(
            refused.code(),
            Some(sts_core::errors::codes::STS_KEYS_0157)
        );
    }

    #[test]
    fn decode_jws_reads_strictly_and_verifies_nothing() {
        let token = "eyJhbGciOiJub25lIn0.eyJzdWIiOiJhIn0.c2ln";
        let read = decode_jws(token).unwrap();
        assert_eq!(read.header["alg"], "none");
        assert_eq!(read.payload["sub"], "a");
        assert_eq!(read.signature, "c2ln");
        assert!(decode_jws("eyJhbGciOiJub25lIn0=.eyJzdWIiOiJhIn0.x").is_none());
        assert!(decode_jws("a.b").is_none());
        assert!(decode_jws("e30.bm90IGpzb24.x").is_none());
    }
}
