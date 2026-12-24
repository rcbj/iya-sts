// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A key a JWS is signed or verified with, read from what the service
//! actually holds: a JWK (a client's registration, a proof's own header), a
//! PEM (this service's certificate, a registered key) or a shared secret
//! (a client secret). `crypto.js`'s verifier takes all three, and so does
//! this.
//!
//! **And the keys a JWS may NOT be verified with** (#202, Wycheproof's
//! `json_web_key` vectors): an RSA public exponent below 3 or even and an RSA
//! modulus with the ROCA fingerprint are refused in EVERY mode — the first is
//! a forgery, the second factorable; an RSA modulus under 2048 bits and an
//! HMAC key shorter than its hash output are refused unless the caller's
//! [`KeyPolicy`] allows them (development, `usesBrokenAlgorithms()`); a JWK
//! whose `use` or `key_ops` say it is not for verifying is refused.

use openssl::bn::{BigNum, BigNumContext, BigNumRef};
use openssl::ec::{EcGroup, EcKey, EcPoint};
use openssl::nid::Nid;
use openssl::pkey::{Id, PKey, Private, Public};
use openssl::rsa::{Rsa, RsaPrivateKeyBuilder};
use openssl::x509::X509;
use serde_json::Value as Json;

use crate::b64;
use crate::error::{CryptoError, CryptoResult};

/// `PEER_RSA_RFC_BITS`: RFC 7518 section 3.3's and RFC 8230 section 5's
/// floor, the least `keys.peerRsaMinBits` may say.
pub const PEER_RSA_RFC_BITS: u32 = 2048;

/// What the mode allows: the two size floors are refused in product and
/// accepted in development (`mode.usesBrokenAlgorithms()`), which this leaf
/// crate is told rather than asks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyPolicy {
    pub weak_rsa_allowed: bool,
    pub short_hmac_allowed: bool,
}

impl KeyPolicy {
    /// Product's: neither floor relaxed.
    pub const STRICT: KeyPolicy = KeyPolicy {
        weak_rsa_allowed: false,
        short_hmac_allowed: false,
    };

    /// Development's.
    pub const LENIENT: KeyPolicy = KeyPolicy {
        weak_rsa_allowed: true,
        short_hmac_allowed: true,
    };
}

/// The key itself.
#[derive(Clone)]
pub enum Material {
    /// An HMAC key: the octets (a client_secret's UTF-8).
    Secret(Vec<u8>),
    Private(PKey<Private>),
    Public(PKey<Public>),
    /// RFC 9964 `AKP`: the raw public key and, to sign, the raw private one
    /// (an ML-DSA seed, an SLH-DSA secret key, a composite's concatenation).
    Akp {
        alg: Option<String>,
        public: Vec<u8>,
        private: Option<Vec<u8>>,
    },
}

/// A key, and what its JWK said it may be used for.
#[derive(Clone)]
pub struct JwsKey {
    pub material: Material,
    jwk_use: Option<String>,
    key_ops: Option<Vec<String>>,
    source: Source,
    rfc_rsa_floor: bool,
}

/// How a key was handed over, which decides what a verifier says is wrong
/// with one of the wrong kind (`hmacKeyKindProblem()`,
/// `pqKeyKindProblem()`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    /// Bytes or a loaded key, which carry no type of their own.
    Bare,
    /// A JWK, by its `kty`.
    Jwk(String),
    Pem,
}

fn member<'a>(jwk: &'a Json, name: &str) -> Option<&'a str> {
    jwk.get(name).and_then(Json::as_str)
}

fn bytes_of(jwk: &Json, name: &str) -> CryptoResult<Vec<u8>> {
    let text = member(jwk, name).ok_or_else(|| {
        CryptoError::new(format!("the JWK has no \"{}\"", name))
    })?;
    b64::decode_loose(text)
        .map_err(|e| CryptoError::new(format!("the JWK's \"{}\": {}", name, e)))
}

fn bignum(jwk: &Json, name: &str) -> CryptoResult<BigNum> {
    Ok(BigNum::from_slice(&bytes_of(jwk, name)?)?)
}

/// `crypto.jwkThumbprint()`: RFC 7638's SHA-256 thumbprint, never
/// truncated, over the members of the key's type (RFC 9964's for AKP).
/// `None` for a type with no list, or a member missing.
#[tracing::instrument(level = "debug", skip_all)]
pub fn jwk_thumbprint(jwk: &Json) -> Option<String> {
    let members: &[&str] = match member(jwk, "kty")? {
        "RSA" => &["e", "kty", "n"],
        "EC" => &["crv", "kty", "x", "y"],
        "OKP" => &["crv", "kty", "x"],
        "AKP" => &["alg", "kty", "pub"],
        "oct" => &["k", "kty"],
        _ => return None,
    };
    let mut parts = Vec::new();
    for name in members {
        let value = member(jwk, name).filter(|v| !v.is_empty())?;
        parts.push(format!("\"{}\":{}", name, Json::from(value)));
    }
    let canonical = format!("{{{}}}", parts.join(","));
    Some(b64::encode(&openssl::sha::sha256(canonical.as_bytes())))
}

/// The curve of a JWK `crv`.
pub fn curve_of(crv: &str) -> Option<Nid> {
    match crv {
        "P-256" => Some(Nid::X9_62_PRIME256V1),
        "P-384" => Some(Nid::SECP384R1),
        "P-521" => Some(Nid::SECP521R1),
        "secp256k1" => Some(Nid::SECP256K1),
        _ => None,
    }
}

impl JwsKey {
    pub fn secret(bytes: impl Into<Vec<u8>>) -> JwsKey {
        JwsKey::of(Material::Secret(bytes.into()))
    }

    pub fn of(material: Material) -> JwsKey {
        JwsKey {
            material,
            jwk_use: None,
            key_ops: None,
            source: Source::Bare,
            rfc_rsa_floor: false,
        }
    }

    /// How it was handed over.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn source(&self) -> &Source {
        &self.source
    }

    /// `rfcRsaFloor: true` (#2479): an RSA key held to RFC 7518's 2048 bits
    /// and not to `keys.peerRsaMinBits`, which is about a key a PARTNER
    /// chose. For this service's own keys, whose replacement is a rotation
    /// and not a verifier's refusal. Never from a request.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn held_to_rfc_floor(mut self) -> JwsKey {
        self.rfc_rsa_floor = true;
        self
    }

    /// Whether [`JwsKey::held_to_rfc_floor`] was asked.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn is_held_to_rfc_floor(&self) -> bool {
        self.rfc_rsa_floor
    }

    /// A JWK of any type this service reads: RSA, EC, OKP, oct and AKP.
    pub fn from_jwk(jwk: &Json) -> CryptoResult<JwsKey> {
        let material = match member(jwk, "kty") {
            Some("RSA") => JwsKey::rsa_from_jwk(jwk)?,
            Some("EC") => JwsKey::ec_from_jwk(jwk)?,
            Some("OKP") => JwsKey::okp_from_jwk(jwk)?,
            Some("oct") => Material::Secret(bytes_of(jwk, "k")?),
            Some("AKP") => Material::Akp {
                alg: member(jwk, "alg").map(str::to_string),
                public: bytes_of(jwk, "pub")?,
                private: match member(jwk, "priv") {
                    Some(_) => Some(bytes_of(jwk, "priv")?),
                    None => None,
                },
            },
            Some(other) => {
                return Err(CryptoError::new(format!(
                    "a JWK of kty \"{}\" is not one this service reads",
                    other
                )))
            }
            None => return Err(CryptoError::new("the JWK has no \"kty\"")),
        };
        Ok(JwsKey {
            material,
            jwk_use: member(jwk, "use").map(str::to_string),
            key_ops: jwk.get("key_ops").and_then(Json::as_array).map(|ops| {
                ops.iter()
                    .filter_map(Json::as_str)
                    .map(str::to_string)
                    .collect()
            }),
            source: Source::Jwk(
                member(jwk, "kty").unwrap_or_default().to_string(),
            ),
            rfc_rsa_floor: false,
        })
    }

    fn rsa_from_jwk(jwk: &Json) -> CryptoResult<Material> {
        let (n, e) = (bignum(jwk, "n")?, bignum(jwk, "e")?);
        if jwk.get("d").is_none() {
            let rsa = Rsa::from_public_components(n, e)?;
            return Ok(Material::Public(PKey::from_rsa(rsa)?));
        }
        let mut builder = RsaPrivateKeyBuilder::new(n, e, bignum(jwk, "d")?)?;
        if jwk.get("p").is_some() && jwk.get("q").is_some() {
            builder =
                builder.set_factors(bignum(jwk, "p")?, bignum(jwk, "q")?)?;
        }
        if jwk.get("dp").is_some() {
            builder = builder.set_crt_params(
                bignum(jwk, "dp")?,
                bignum(jwk, "dq")?,
                bignum(jwk, "qi")?,
            )?;
        }
        Ok(Material::Private(PKey::from_rsa(builder.build())?))
    }

    fn ec_from_jwk(jwk: &Json) -> CryptoResult<Material> {
        let crv = member(jwk, "crv").unwrap_or("");
        let nid = curve_of(crv).ok_or_else(|| {
            CryptoError::new(format!("an EC JWK on curve \"{}\"", crv))
        })?;
        let group = EcGroup::from_curve_name(nid)?;
        let (x, y) = (bignum(jwk, "x")?, bignum(jwk, "y")?);
        let public = EcKey::from_public_key_affine_coordinates(&group, &x, &y)?;
        public.check_key()?;
        if jwk.get("d").is_none() {
            return Ok(Material::Public(PKey::from_ec_key(public)?));
        }
        let d = bignum(jwk, "d")?;
        let private =
            EcKey::from_private_components(&group, &d, public.public_key())?;
        private.check_key()?;
        Ok(Material::Private(PKey::from_ec_key(private)?))
    }

    fn okp_from_jwk(jwk: &Json) -> CryptoResult<Material> {
        let id = match member(jwk, "crv") {
            Some("Ed25519") => Id::ED25519,
            Some("Ed448") => Id::ED448,
            other => {
                return Err(CryptoError::new(format!(
                    "an OKP JWK on curve {:?} cannot sign",
                    other
                )))
            }
        };
        if jwk.get("d").is_some() {
            return Ok(Material::Private(PKey::private_key_from_raw_bytes(
                &bytes_of(jwk, "d")?,
                id,
            )?));
        }
        Ok(Material::Public(PKey::public_key_from_raw_bytes(
            &bytes_of(jwk, "x")?,
            id,
        )?))
    }

    /// A PEM: a private key, a public key, or a certificate whose key is
    /// meant.
    pub fn from_pem(pem: &str) -> CryptoResult<JwsKey> {
        let bytes = pem.as_bytes();
        let material = if pem.contains("PRIVATE KEY") {
            Material::Private(PKey::private_key_from_pem(bytes)?)
        } else if pem.contains("CERTIFICATE") {
            Material::Public(X509::from_pem(bytes)?.public_key()?)
        } else {
            Material::Public(PKey::public_key_from_pem(bytes)?)
        };
        let mut key = JwsKey::of(material);
        key.source = Source::Pem;
        Ok(key)
    }

    /// Why a JWK says it is not for verifying signatures (RFC 7517 sections
    /// 4.2 and 4.3), or `None`.
    pub fn use_problem(&self) -> Option<String> {
        if let Some(used) = &self.jwk_use {
            if used != "sig" {
                return Some(format!(
                    "a JWK whose \"use\" is \"{}\" (RFC 7517 section 4.2)",
                    used
                ));
            }
        }
        if let Some(ops) = &self.key_ops {
            if !ops.iter().any(|op| op == "verify") {
                return Some(
                    "a JWK whose \"key_ops\" do not include \"verify\" (RFC \
                     7517 section 4.3)"
                        .to_string(),
                );
            }
        }
        None
    }

    /// The PUBLIC JWK of this key — what a JWKS publishes — or `None` for a
    /// shared secret, which is never published.
    pub fn public_jwk(&self) -> CryptoResult<Option<Json>> {
        let b64 = |bytes: &[u8]| Json::from(b64::encode(bytes));
        let public = match &self.material {
            Material::Secret(_) => return Ok(None),
            Material::Akp { alg, public, .. } => {
                let mut jwk = serde_json::Map::new();
                jwk.insert("kty".into(), Json::from("AKP"));
                if let Some(alg) = alg {
                    jwk.insert("alg".into(), Json::from(alg.as_str()));
                }
                jwk.insert("pub".into(), b64(public));
                return Ok(Some(Json::Object(jwk)));
            }
            _ => self.public_key()?,
        };
        if let Ok(rsa) = public.rsa() {
            return Ok(Some(serde_json::json!({
                "kty": "RSA",
                "n": b64(&rsa.n().to_vec()),
                "e": b64(&rsa.e().to_vec()),
            })));
        }
        if let Ok(ec) = public.ec_key() {
            let group = ec.group();
            let crv = match group.curve_name() {
                Some(Nid::X9_62_PRIME256V1) => "P-256",
                Some(Nid::SECP384R1) => "P-384",
                Some(Nid::SECP521R1) => "P-521",
                Some(Nid::SECP256K1) => "secp256k1",
                _ => {
                    return Err(CryptoError::new("an EC key on no JOSE curve"))
                }
            };
            let size = (group.degree() as i32 + 7) / 8;
            let mut context = BigNumContext::new()?;
            let (mut x, mut y) = (BigNum::new()?, BigNum::new()?);
            ec.public_key().affine_coordinates(
                group,
                &mut x,
                &mut y,
                &mut context,
            )?;
            return Ok(Some(serde_json::json!({
                "kty": "EC",
                "crv": crv,
                "x": b64(&x.to_vec_padded(size)?),
                "y": b64(&y.to_vec_padded(size)?),
            })));
        }
        let crv = match public.id() {
            Id::ED25519 => "Ed25519",
            Id::ED448 => "Ed448",
            _ => return Err(CryptoError::new("a key with no JWK form")),
        };
        Ok(Some(serde_json::json!({
            "kty": "OKP",
            "crv": crv,
            "x": b64(&public.raw_public_key()?),
        })))
    }

    /// The public half, for verifying.
    pub fn public_key(&self) -> CryptoResult<PKey<Public>> {
        match &self.material {
            Material::Public(key) => Ok(key.clone()),
            Material::Private(key) => {
                Ok(PKey::public_key_from_der(&key.public_key_to_der()?)?)
            }
            _ => Err(CryptoError::new(
                "this key has no public half an asymmetric JWS uses",
            )),
        }
    }
}

/// The primes and subgroups of the ROCA test (CVE-2017-15361): a modulus
/// whose residue modulo every one of these lies in the subgroup 65537
/// generates was made by Infineon's RSALib, and is factorable.
const ROCA_PRIMES: [u32; 38] = [
    3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71,
    73, 79, 83, 89, 97, 101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151,
    157, 163, 167,
];

fn in_roca_subgroup(residue: u64, p: u32) -> bool {
    let p = u64::from(p);
    let g = 65537 % p;
    let mut x = 1u64;
    loop {
        if x == residue {
            return true;
        }
        x = (x * g) % p;
        if x == 1 {
            return false;
        }
    }
}

fn has_roca_fingerprint(n: &BigNumRef) -> bool {
    ROCA_PRIMES.iter().all(|&p| {
        n.mod_word(p)
            .map(|residue| in_roca_subgroup(residue, p))
            .unwrap_or(false)
    })
}

/// Why an RSA public key may not verify a JWS, or `None`. `minimum_bits`:
/// RFC 7518 section 3.3's 2048, relaxed where the policy allows.
pub fn rsa_key_problem(
    key: &PKey<Public>,
    minimum_bits: u32,
    policy: KeyPolicy,
) -> Option<String> {
    let rsa = key.rsa().ok()?;
    let e = rsa.e();
    let three = BigNum::from_u32(3).ok()?;
    if e < &three || !e.is_bit_set(0) {
        let shown = e.to_dec_str().map(|s| s.to_string()).unwrap_or_default();
        return Some(format!(
            "an RSA public exponent of {} (RFC 8017 section 3.1 requires an \
             odd e of at least 3)",
            shown
        ));
    }
    if has_roca_fingerprint(rsa.n()) {
        return Some(
            "an RSA modulus with the ROCA fingerprint (CVE-2017-15361), \
             which is factorable"
                .to_string(),
        );
    }
    let bits = rsa.n().num_bits().max(0) as u32;
    if bits < minimum_bits && !policy.weak_rsa_allowed {
        // RFC 7518 is cited only for its own floor: it does not ask 3072.
        if minimum_bits > PEER_RSA_RFC_BITS && bits >= PEER_RSA_RFC_BITS {
            return Some(format!(
                "a {}-bit RSA key, under the {}-bit floor \
                 keys.peerRsaMinBits holds a new peer key to (NIST SP \
                 800-57 puts about 128 bits of security at RSA-3072; \
                 RSA-2048 is about 112 bits)",
                bits, minimum_bits
            ));
        }
        return Some(format!(
            "a {}-bit RSA key, where {} bits or more MUST be used (RFC 7518 \
             section 3.3, RFC 8230 section 5)",
            bits, minimum_bits
        ));
    }
    None
}

/// `rsaKeyProblem(key, peerRsaFloorBits())` (#2461, #2479): a peer's RSA key
/// under the ambient realm's floor, which `policy` reads. The exponent, ROCA
/// and RFC 7518's 2048 bits are never waived; above them a key the realm
/// recorded before the floor existed is.
#[tracing::instrument(level = "debug", skip_all)]
pub fn peer_rsa_key_problem(
    key: &PKey<Public>,
    held_to_rfc_floor: bool,
    keys: KeyPolicy,
    policy: &dyn crate::algorithms::SignaturePolicy,
) -> Option<String> {
    let floor = if held_to_rfc_floor {
        PEER_RSA_RFC_BITS
    } else {
        policy.peer_rsa_floor().max(PEER_RSA_RFC_BITS)
    };
    let problem = rsa_key_problem(key, floor, keys)?;
    let waived = rsa_key_problem(key, PEER_RSA_RFC_BITS, keys).is_none()
        && policy.rsa_grandfathered(key);
    (!waived).then_some(problem)
}

/// Why an HMAC key may not be used with a hash, or `None`: an empty key in
/// every mode, one shorter than the hash output where the policy says.
pub fn hmac_key_problem(
    key: &[u8],
    hash: crate::jws_alg::Hash,
    policy: KeyPolicy,
) -> Option<String> {
    if key.is_empty() {
        return Some("an empty HMAC key".to_string());
    }
    let need = hash.output_len();
    if key.len() < need && !policy.short_hmac_allowed {
        return Some(format!(
            "a {}-bit HMAC key for {}, where a key of the hash output's size \
             ({} bits) or larger MUST be used (RFC 7518 section 3.2)",
            key.len() * 8,
            hash.name(),
            need * 8
        ));
    }
    None
}

/// The public point of a private EC scalar, for a composite's key.
pub fn ec_point_of(
    group: &openssl::ec::EcGroupRef,
    scalar: &BigNumRef,
) -> CryptoResult<EcPoint> {
    let mut context = BigNumContext::new()?;
    let mut point = EcPoint::new(group)?;
    point.mul_generator2(group, scalar, &mut context)?;
    Ok(point)
}

/// Any PEM private key — PKCS#1 RSA, SEC1 EC, or PKCS#8 already — as
/// PKCS#8 PEM: node's `crypto.createPrivateKey(pem).export({ type:
/// 'pkcs8', format: 'pem' })`, the form a TLS client takes. OpenBao's
/// seeded client key is PKCS#1 (`openbao/seed.js`); `sts-core`'s
/// `KeyNormalizer` is filled from this. An encrypted key is refused, as
/// node refuses one without its passphrase.
#[tracing::instrument(level = "debug", skip_all)]
pub fn private_key_pem_to_pkcs8(pem: &[u8]) -> CryptoResult<Vec<u8>> {
    let key = PKey::private_key_from_pem(pem).map_err(|e| {
        CryptoError::new(format!("the private key does not read: {}", e))
    })?;
    key.private_key_to_pem_pkcs8().map_err(|e| {
        CryptoError::new(format!("the private key will not export: {}", e))
    })
}

/// `exportSpkiDer(publicKeyFromJwk(jwk))`: a public JWK as a
/// SubjectPublicKeyInfo.
#[tracing::instrument(level = "debug", skip_all)]
pub fn spki_of_jwk(jwk: &Json) -> CryptoResult<Vec<u8>> {
    let key = JwsKey::from_jwk(jwk)?.public_key()?;
    Ok(key.public_key_to_der()?)
}

/// The SubjectPublicKeyInfo of a `PUBLIC KEY` PEM, where it is a key
/// something here verifies with.
#[tracing::instrument(level = "debug", skip_all)]
pub fn spki_of_public_pem(pem: &str) -> Option<Vec<u8>> {
    crate::sigstore::spki_from_public_key_pem(pem)
}

/// `exportJwk(publicKeyOf(spki))`: a SubjectPublicKeyInfo as a public JWK.
#[tracing::instrument(level = "debug", skip_all)]
pub fn jwk_of_spki(spki: &[u8]) -> CryptoResult<Json> {
    let pem = PKey::public_key_from_der(spki)?.public_key_to_pem()?;
    JwsKey::from_pem(&String::from_utf8_lossy(&pem))?
        .public_jwk()?
        .ok_or_else(|| CryptoError::new("the key has no public form"))
}

/// Whether a certificate's signature verifies under another's public key
/// (`X509Certificate#verify(issuer.publicKey)` in node), both PEM; false
/// where either does not parse.
#[tracing::instrument(level = "debug", skip_all)]
pub fn certificate_signed_by(certificate_pem: &str, issuer_pem: &str) -> bool {
    let (Ok(cert), Ok(issuer)) = (
        X509::from_pem(certificate_pem.as_bytes()),
        X509::from_pem(issuer_pem.as_bytes()),
    ) else {
        return false;
    };
    issuer
        .public_key()
        .and_then(|key| cert.verify(&key))
        .unwrap_or(false)
}

/// A private key, as the JWE decryption takes it.
pub type PrivateKey = PKey<Private>;

/// A private key from PEM (PKCS#8 or the traditional forms).
#[tracing::instrument(level = "debug", skip_all)]
pub fn private_key_from_pem(pem: &str) -> CryptoResult<PrivateKey> {
    Ok(PKey::private_key_from_pem(pem.as_bytes())?)
}

/// The PKCS#12 an Azure client certificate in PEM is handed to
/// `azure_identity` as (#444, phase 3). Node's `@azure/identity` reads
/// `AZURE_CLIENT_CERTIFICATE_PATH` as a PEM itself
/// (`ClientCertificateCredential`'s `parseCertificate()`): every
/// CERTIFICATE block, in order, the first the one whose thumbprint is sent
/// and the rest its chain, and the private key `createPrivateKey({ key,
/// passphrase })` finds, `AZURE_CLIENT_CERTIFICATE_PASSWORD` decrypting it
/// when it is encrypted. The Rust SDK takes only PKCS#12, so the same parts
/// go into one: the first certificate as the bag's own, the rest as its CA
/// chain in the PEM's order, the key, all under `password` (empty for
/// none, as the SDK then opens it). A PEM with no certificate is refused
/// with Node's sentence.
#[tracing::instrument(level = "debug", skip_all)]
pub fn pkcs12_of_pem(pem: &[u8], password: &str) -> CryptoResult<Vec<u8>> {
    let certs = X509::stack_from_pem(pem).unwrap_or_default();
    let Some((leaf, chain)) = certs.split_first() else {
        return Err(CryptoError::new(
            "The file at the specified path does not contain a PEM-encoded \
             certificate."
                .to_string(),
        ));
    };
    let key = if password.is_empty() {
        PKey::private_key_from_pem(pem)
    } else {
        PKey::private_key_from_pem_passphrase(pem, password.as_bytes())
    }
    .map_err(|e| {
        CryptoError::new(format!("the private key does not read: {}", e))
    })?;
    let mut ca = openssl::stack::Stack::new()?;
    for one in chain {
        ca.push(one.clone())?;
    }
    let mut builder = openssl::pkcs12::Pkcs12::builder();
    builder.pkey(&key).cert(leaf);
    if !chain.is_empty() {
        builder.ca(ca);
    }
    let bag = builder.build2(password).map_err(|e| {
        CryptoError::new(format!("the PKCS#12 was not built: {}", e))
    })?;
    Ok(bag.to_der()?)
}

/// A private key PEM as a private JWK (`key_material.js`'s `privToJwk()`):
/// RSA, EC and Ed25519. A post-quantum key is written in PEM only.
#[tracing::instrument(level = "debug", skip_all)]
pub fn private_jwk_of_pem(pem: &str) -> CryptoResult<Json> {
    let key = PKey::private_key_from_pem(pem.as_bytes())?;
    let mut jwk = JwsKey::from_pem(pem)?
        .public_jwk()?
        .ok_or_else(|| CryptoError::new("the key has no public form"))?;
    let mut set = |name: &str, bytes: Vec<u8>| {
        jwk[name] = Json::from(b64::encode(&bytes));
    };
    match key.id() {
        Id::RSA => {
            let rsa = key.rsa()?;
            set("d", rsa.d().to_vec());
            for (name, value) in [
                ("p", rsa.p()),
                ("q", rsa.q()),
                ("dp", rsa.dmp1()),
                ("dq", rsa.dmq1()),
                ("qi", rsa.iqmp()),
            ] {
                if let Some(value) = value {
                    set(name, value.to_vec());
                }
            }
        }
        Id::EC => {
            let ec = key.ec_key()?;
            // RFC 7518 section 6.2.2.1: as long as the curve's order.
            let octets = (ec.group().order_bits() as i32 + 7) / 8;
            set("d", ec.private_key().to_vec_padded(octets)?);
        }
        Id::ED25519 => set("d", key.raw_private_key()?),
        _ => {
            return Err(CryptoError::new(
                "a private key of this type has no JWK here",
            ))
        }
    }
    Ok(jwk)
}

/// A private JWK as PKCS#8 PEM (`privToPem()`).
#[tracing::instrument(level = "debug", skip_all)]
pub fn private_pem_of_jwk(jwk: &Json) -> CryptoResult<String> {
    match JwsKey::from_jwk(jwk)?.material {
        Material::Private(key) => {
            let pem = key.private_key_to_pem_pkcs8()?;
            Ok(String::from_utf8_lossy(&pem).into_owned())
        }
        _ => Err(CryptoError::new("the JWK holds no private key")),
    }
}

/// A JWK's public half as SubjectPublicKeyInfo PEM (`pubToPem()`).
#[tracing::instrument(level = "debug", skip_all)]
pub fn public_pem_of_jwk(jwk: &Json) -> CryptoResult<String> {
    let pem = JwsKey::from_jwk(jwk)?.public_key()?.public_key_to_pem()?;
    Ok(String::from_utf8_lossy(&pem).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn roca_and_exponents() {
        let weak = Rsa::from_public_components(
            BigNum::from_dec_str("3233").unwrap(),
            BigNum::from_u32(1).unwrap(),
        )
        .unwrap();
        let key = PKey::from_rsa(weak).unwrap();
        let problem = rsa_key_problem(&key, 2048, KeyPolicy::LENIENT);
        assert!(problem.is_some_and(|p| p.contains("exponent of 1")));
        let good = Rsa::generate(2048).unwrap();
        let public = PKey::public_key_from_der(
            &PKey::from_rsa(good).unwrap().public_key_to_der().unwrap(),
        )
        .unwrap();
        assert!(rsa_key_problem(&public, 2048, KeyPolicy::STRICT).is_none());
        let small = Rsa::generate(1024).unwrap();
        let small = PKey::public_key_from_der(
            &PKey::from_rsa(small).unwrap().public_key_to_der().unwrap(),
        )
        .unwrap();
        assert!(rsa_key_problem(&small, 2048, KeyPolicy::STRICT).is_some());
        assert!(rsa_key_problem(&small, 2048, KeyPolicy::LENIENT).is_none());
    }

    #[test]
    fn the_subgroup_test() {
        // 65537 mod 3 is 2, which generates {1, 2}; 0 is in no subgroup.
        assert!(in_roca_subgroup(1, 3) && in_roca_subgroup(2, 3));
        assert!(!in_roca_subgroup(0, 3));
    }

    #[test]
    fn jwk_use() {
        let enc =
            JwsKey::from_jwk(&json!({"kty":"oct","k":"AAAA","use":"enc"}))
                .unwrap();
        assert!(enc.use_problem().is_some());
        let ops = JwsKey::from_jwk(
            &json!({"kty":"oct","k":"AAAA","key_ops":["sign"]}),
        )
        .unwrap();
        assert!(ops.use_problem().is_some());
        let fine = JwsKey::from_jwk(&json!({"kty":"oct","k":"AAAA"})).unwrap();
        assert!(fine.use_problem().is_none());
    }
}
