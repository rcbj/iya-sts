// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `vc_data_integrity.ts`'s key identifiers: Multikey and multibase, and
//! the two DIDs that ARE a key, did:jwk and did:key. Each is read without
//! asking anybody, which is why a verification method naming anything else
//! is refused here: resolving it would be a request to an address a caller
//! chose.

use serde_json::{Map, Value as Json};
use sts_crypto::keys::{JwsKey, Material};
use sts_crypto::raw_sig::public_key_from_spki;
use sts_oauth::js::{node_base64url, node_segment_json};

use crate::js;
use crate::{VcError, VcResult};

const BASE58: &[u8; 58] =
    b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/// The longest base58 text that is read, past the longest key here in it:
/// decoding costs the square of the length.
const BASE58_MAX: usize = 4096;

/// A multibase prefix this service writes and reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Multibase {
    /// `z`.
    Base58Btc,
    /// `u`, with no padding.
    Base64Url,
}

impl Multibase {
    #[tracing::instrument(level = "trace")]
    pub fn prefix(self) -> char {
        match self {
            Multibase::Base58Btc => 'z',
            Multibase::Base64Url => 'u',
        }
    }
}

/// `base58Encode()`.
#[tracing::instrument(level = "trace", skip_all)]
pub fn base58_encode(bytes: &[u8]) -> String {
    let zeros = bytes.iter().take_while(|b| **b == 0).count();
    // Base 58 digits, the least significant first.
    let mut digits: Vec<u32> = Vec::new();
    for byte in &bytes[zeros..] {
        let mut carry = u32::from(*byte);
        for digit in &mut digits {
            carry += *digit << 8;
            *digit = carry % 58;
            carry /= 58;
        }
        while carry > 0 {
            digits.push(carry % 58);
            carry /= 58;
        }
    }
    std::iter::repeat_n('1', zeros)
        .chain(digits.iter().rev().map(|d| char::from(BASE58[*d as usize])))
        .collect()
}

/// `base58Decode()`.
#[tracing::instrument(level = "trace", skip_all)]
pub fn base58_decode(text: &str) -> VcResult<Vec<u8>> {
    if text.len() > BASE58_MAX {
        return Err(VcError::new(format!(
            "a base58-btc value of more than {} characters is not read.",
            BASE58_MAX
        )));
    }
    let zeros = text.bytes().take_while(|b| *b == b'1').count();
    let mut bytes: Vec<u32> = Vec::new();
    for c in text[zeros..].chars() {
        let digit = BASE58.iter().position(|b| char::from(*b) == c);
        let mut carry = digit.ok_or_else(|| {
            VcError::new(format!("\"{}\" is not a base58-btc character.", c))
        })? as u32;
        for byte in &mut bytes {
            carry += *byte * 58;
            *byte = carry & 0xff;
            carry >>= 8;
        }
        while carry > 0 {
            bytes.push(carry & 0xff);
            carry >>= 8;
        }
    }
    Ok(std::iter::repeat_n(0, zeros)
        .chain(bytes.iter().rev().map(|b| *b as u8))
        .collect())
}

/// Bytes as multibase.
#[tracing::instrument(level = "trace", skip(bytes))]
pub fn multibase_encode(bytes: &[u8], base: Multibase) -> String {
    let body = match base {
        Multibase::Base58Btc => base58_encode(bytes),
        Multibase::Base64Url => sts_crypto::b64::encode(bytes),
    };
    format!("{}{}", base.prefix(), body)
}

/// `multibaseDecode()`: a value of the base expected, and no other.
#[tracing::instrument(level = "trace", skip(value))]
pub fn multibase_decode(value: &str, expected: Multibase) -> VcResult<Vec<u8>> {
    let Some(body) = value.strip_prefix(expected.prefix()) else {
        let first = value.chars().next();
        return Err(VcError::new(format!(
            "expected a multibase {} value; this one starts \"{}\".",
            match expected {
                Multibase::Base58Btc => "base58-btc (\"z\")",
                Multibase::Base64Url => "base64url (\"u\")",
            },
            first.map(String::from).unwrap_or_default()
        )));
    };
    match expected {
        Multibase::Base58Btc => base58_decode(body),
        Multibase::Base64Url => {
            let alphabet =
                |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-');
            if !body.bytes().all(alphabet) {
                return Err(VcError::new(
                    "the multibase value is not base64url.",
                ));
            }
            Ok(node_base64url(body))
        }
    }
}

/// The multicodec of a BLS12-381 G2 public key.
const G2_MULTICODEC: [u8; 2] = [0xeb, 0x01];

/// `publicKeyMultibase()`: a BBS key as the Multikey bbs-2023 names, always
/// in base58btc.
#[tracing::instrument(level = "debug", skip_all)]
pub fn bbs_multikey_of(public: &[u8]) -> VcResult<String> {
    if public.len() != sts_crypto::bbs::PUBLIC_KEY_LEN {
        return Err(VcError::new(format!(
            "a BLS12-381 G2 public key is 96 bytes; got {}.",
            public.len()
        )));
    }
    let bytes = [&G2_MULTICODEC[..], public].concat();
    Ok(multibase_encode(&bytes, Multibase::Base58Btc))
}

/// `publicKeyFromMultibase()`: the BBS key a Multikey is.
#[tracing::instrument(level = "debug", skip_all)]
pub fn bbs_key_of_multikey(value: &str) -> VcResult<Vec<u8>> {
    let Some(body) = value.strip_prefix('z') else {
        return Err(VcError::new(format!(
            "a bbs-2023 publicKeyMultibase starts with \"z\" (base58btc); \
             got \"{}\".",
            value.chars().take(12).collect::<String>()
        )));
    };
    let bytes = base58_decode(body)?;
    match bytes.strip_prefix(&G2_MULTICODEC) {
        Some(key) if key.len() == sts_crypto::bbs::PUBLIC_KEY_LEN => {
            Ok(key.to_vec())
        }
        _ => Err(VcError::new(
            "not a bls12_381-g2-pub Multikey (0xeb01 and 96 bytes).",
        )),
    }
}

/// `publicJwkOf()`: the members of a public JWK its thumbprint is of, `kty`
/// first, and nothing else the caller sent.
#[tracing::instrument(level = "debug", skip_all)]
pub fn public_jwk_of(jwk: &Json) -> VcResult<Json> {
    let kty = jwk.get("kty");
    let members: &[&str] = match kty.and_then(Json::as_str) {
        Some("EC") => &["crv", "x", "y"],
        Some("OKP") => &["crv", "x"],
        Some("RSA") => &["n", "e"],
        Some("AKP") => &["alg", "pub"],
        _ => {
            return Err(VcError::new(format!(
                "a JWK of kty \"{}\" has no public form this file knows.",
                js::text(kty)
            )))
        }
    };
    let kty = js::text(kty);
    let mut out = Map::new();
    out.insert("kty".to_string(), Json::from(kty.as_str()));
    for name in members {
        let value = jwk
            .get(*name)
            .and_then(Json::as_str)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                VcError::new(format!("a {} JWK needs \"{}\".", kty, name))
            })?;
        out.insert((*name).to_string(), Json::from(value));
    }
    Ok(Json::Object(out))
}

/// `didJwkOf()`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn did_jwk_of(jwk: &Json) -> VcResult<String> {
    let text = js::stringify(Some(&public_jwk_of(jwk)?));
    Ok(format!(
        "did:jwk:{}",
        sts_crypto::b64::encode(text.as_bytes())
    ))
}

/// The JWK a did:jwk's method-specific identifier holds, unchecked.
#[tracing::instrument(level = "trace")]
pub(crate) fn raw_did_jwk(did: &str) -> VcResult<Json> {
    let text = did.split('#').next().unwrap_or("");
    let body = text.strip_prefix("did:jwk:").filter(|body| {
        !body.is_empty()
            && body
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    });
    let body = body.ok_or_else(|| {
        VcError::new(format!("\"{}\" is not a did:jwk.", text))
    })?;
    node_segment_json(body).map_err(|e| {
        VcError::new(format!(
            "the did:jwk does not decode to a JSON JWK: {}",
            e
        ))
    })
}

/// `jwkOfDidJwk()`: the public JWK a did:jwk is. One carrying a private
/// member is refused.
#[tracing::instrument(level = "debug")]
pub fn jwk_of_did_jwk(did: &str) -> VcResult<Json> {
    let jwk = raw_did_jwk(did)?;
    let private =
        |jwk: &Json| jwk.get("d").is_some() || jwk.get("priv").is_some();
    if !(jwk.is_object() || jwk.is_array()) || private(&jwk) {
        return Err(VcError::new(
            "the did:jwk is not a public JWK (it is not an object, or it \
             carries a private member).",
        ));
    }
    public_jwk_of(&jwk)
}

/// A key type with a Multikey here.
struct KeyType {
    /// The multicodec prefix, as a varint.
    prefix: [u8; 2],
    name: &'static str,
    kind: KeyKind,
}

enum KeyKind {
    /// A curve: the size of a coordinate, and its object identifier.
    Ec(usize, &'static [u8]),
    Ed25519,
    /// A post-quantum key of this many bytes.
    Akp(usize),
}

static KEY_TYPES: [KeyType; 5] = [
    KeyType {
        prefix: [0x80, 0x24],
        name: "P-256",
        kind: KeyKind::Ec(
            32,
            &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07],
        ),
    },
    KeyType {
        prefix: [0x81, 0x24],
        name: "P-384",
        kind: KeyKind::Ec(48, &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22]),
    },
    KeyType {
        prefix: [0xed, 0x01],
        name: "Ed25519",
        kind: KeyKind::Ed25519,
    },
    KeyType {
        prefix: [0x90, 0x24],
        name: "ML-DSA-44",
        kind: KeyKind::Akp(1312),
    },
    KeyType {
        prefix: [0xa0, 0x24],
        name: "SLH-DSA-SHA2-128s",
        kind: KeyKind::Akp(32),
    },
];

/// `multikeyOf()`: a classical key in base58-btc, a post-quantum one in
/// base64url.
#[tracing::instrument(level = "debug", skip_all)]
pub fn multikey_of(jwk: &Json) -> VcResult<String> {
    let public = public_jwk_of(jwk)?;
    let member = |name: &str| public[name].as_str().unwrap_or("");
    let named = match member("kty") {
        "EC" | "OKP" => member("crv"),
        "AKP" => member("alg"),
        _ => "",
    };
    let found = KEY_TYPES.iter().find(|one| {
        let kty = match one.kind {
            KeyKind::Ec(..) => "EC",
            KeyKind::Ed25519 => "OKP",
            KeyKind::Akp(_) => "AKP",
        };
        one.name == named && kty == member("kty")
    });
    let found = found.ok_or_else(|| {
        VcError::new("no Multikey this file knows for this key.")
    })?;
    let mut bytes = found.prefix.to_vec();
    let base = match found.kind {
        KeyKind::Ec(..) => {
            let odd = node_base64url(member("y"))
                .last()
                .is_some_and(|b| b & 1 == 1);
            bytes.push(if odd { 3 } else { 2 });
            bytes.extend(node_base64url(member("x")));
            Multibase::Base58Btc
        }
        KeyKind::Ed25519 => {
            bytes.extend(node_base64url(member("x")));
            Multibase::Base58Btc
        }
        KeyKind::Akp(_) => {
            bytes.extend(node_base64url(member("pub")));
            Multibase::Base64Url
        }
    };
    Ok(multibase_encode(&bytes, base))
}

/// `didKeyOf()`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn did_key_of(jwk: &Json) -> VcResult<String> {
    Ok(format!("did:key:{}", multikey_of(jwk)?))
}

/// `ecSpki()`: a point as a SubjectPublicKeyInfo.
fn ec_spki(curve: &[u8], point: &[u8]) -> Vec<u8> {
    const EC_PUBLIC_KEY: [u8; 9] =
        [0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
    let der = |tag: u8, body: Vec<u8>| {
        // Every body here is under 256 bytes.
        let length = body.len() as u8;
        let mut out = vec![tag];
        if length >= 0x80 {
            out.push(0x81);
        }
        out.push(length);
        out.extend(body);
        out
    };
    let algorithm = der(0x30, [&EC_PUBLIC_KEY[..], curve].concat());
    let bits = der(0x03, [&[0][..], point].concat());
    der(0x30, [algorithm, bits].concat())
}

/// `jwkOfMultikey()`: the public JWK a Multikey is. A point that is not on
/// its curve is refused.
#[tracing::instrument(level = "debug")]
pub fn jwk_of_multikey(multikey: &str) -> VcResult<Json> {
    let base =
        match multikey.chars().next() {
            Some('z') => Multibase::Base58Btc,
            Some('u') => Multibase::Base64Url,
            _ => return Err(VcError::new(
                "a did:key Multikey must be base58-btc (\"z\") or base64url \
                 (\"u\").",
            )),
        };
    let bytes = multibase_decode(multikey, base)?;
    let found = KEY_TYPES
        .iter()
        .find(|one| bytes.len() > 2 && bytes.starts_with(&one.prefix));
    let found = found.ok_or_else(|| {
        VcError::new(
            "the did:key names a key type this file does not resolve (P-256, \
             P-384, Ed25519, ML-DSA-44 and SLH-DSA-SHA2-128s only).",
        )
    })?;
    let raw = &bytes[2..];
    let encoded = || sts_crypto::b64::encode(raw);
    match found.kind {
        KeyKind::Ed25519 => {
            if raw.len() != 32 {
                return Err(VcError::new("an Ed25519 Multikey is 32 bytes."));
            }
            Ok(serde_json::json!({
                "kty": "OKP", "crv": "Ed25519", "x": encoded()
            }))
        }
        KeyKind::Akp(size) => {
            if raw.len() != size {
                return Err(VcError::new(format!(
                    "an {} Multikey is {} bytes.",
                    found.name, size
                )));
            }
            Ok(serde_json::json!({
                "kty": "AKP", "alg": found.name, "pub": encoded()
            }))
        }
        KeyKind::Ec(size, curve) => {
            if raw.len() != size + 1 && raw.len() != 2 * size + 1 {
                return Err(VcError::new(format!(
                    "a {} Multikey is a {}-byte compressed point.",
                    found.name,
                    size + 1
                )));
            }
            let read = public_key_from_spki(&ec_spki(curve, raw));
            let key = read.key.ok_or_else(|| {
                VcError::new(format!(
                    "the did:key is not a point on {}.",
                    found.name
                ))
            })?;
            let jwk = JwsKey::of(Material::Public(key)).public_jwk()?;
            let jwk = jwk.unwrap_or_default();
            Ok(serde_json::json!({
                "kty": "EC", "crv": found.name, "x": jwk["x"], "y": jwk["y"]
            }))
        }
    }
}

/// A verification method's key, and the DID that controls it.
#[derive(Debug, Clone, PartialEq)]
pub struct ResolvedMethod {
    pub jwk: Json,
    pub controller: String,
}

/// `resolveVerificationMethod()`: a did:jwk's `#0`, or a did:key's one
/// method.
#[tracing::instrument(level = "debug")]
pub fn resolve_verification_method(method: &str) -> VcResult<ResolvedMethod> {
    let (did, fragment) = match method.split_once('#') {
        Some((did, fragment)) => (did, Some(fragment)),
        None => (method, None),
    };
    if did.starts_with("did:jwk:") {
        if let Some(other) = fragment.filter(|f| *f != "0") {
            return Err(VcError::new(format!(
                "a did:jwk has one verification method, \"#0\"; this names \
                 \"#{}\".",
                other
            )));
        }
        return Ok(ResolvedMethod {
            jwk: jwk_of_did_jwk(did)?,
            controller: did.to_string(),
        });
    }
    let multikey = did.strip_prefix("did:key:").filter(|key| {
        key.len() > 1
            && key.starts_with(['z', 'u'])
            && key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    });
    if let Some(multikey) = multikey {
        if fragment.is_some_and(|f| f != multikey) {
            return Err(VcError::new(format!(
                "a did:key's one verification method is fragment \"#{}\".",
                multikey
            )));
        }
        return Ok(ResolvedMethod {
            jwk: jwk_of_multikey(multikey)?,
            controller: did.to_string(),
        });
    }
    Err(VcError::new(format!(
        "the verification method \"{}\" is neither a did:jwk nor a did:key; \
         this Verifier resolves no identifier it would have to fetch.",
        method
    )))
}
