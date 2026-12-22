// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE TPM'S BYTE LAYOUT (`spiffe/spiffe_tpm.ts`): TPMT_PUBLIC, the certify
//! attestation and its signature, and what `tpm_devid` asks of them. A codec:
//! every signature and derivation is `sts-crypto`'s.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::json;
use sts_crypto::jws_alg::Hash;
use sts_crypto::keys::JwsKey;
use sts_crypto::raw_sig::{
    public_key_from_spki, tpm_make_credential, verify_raw_signature,
    DescribedKey, MadeCredential, RawFamily, RawHash, RawScheme,
};

const RSA: u16 = 0x0001;
const AES: u16 = 0x0006;
const NULL: u16 = 0x0010;
const RSASSA: u16 = 0x0014;
const RSAPSS: u16 = 0x0016;
const ECC: u16 = 0x0023;
const CFB: u16 = 0x0043;

const GENERATED: u32 = 0xff54_4347;
const ST_ATTEST_CERTIFY: u16 = 0x8017;

/// The attributes an attestation key must have, as TPM 2.0 names them.
const KEY_ATTRIBUTES: [(u32, &str); 4] = [
    (0x0004_0000, "sign"),
    (0x0001_0000, "restricted"),
    (0x0000_0002, "fixedTPM"),
    (0x0000_0010, "fixedParent"),
];

struct Reader<'a> {
    left: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        if n > self.left.len() {
            return Err("the TPM structure is truncated".into());
        }
        let (out, left) = self.left.split_at(n);
        self.left = left;
        Ok(out)
    }

    fn u16(&mut self) -> Result<u16, String> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    fn u32(&mut self) -> Result<u32, String> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn sized(&mut self) -> Result<&'a [u8], String> {
        let n = self.u16()?;
        self.take(usize::from(n))
    }

    /// An algorithm and, unless it is TPM_ALG_NULL, what follows it.
    fn scheme(&mut self) -> Result<(u16, u16), String> {
        let alg = self.u16()?;
        Ok((alg, if alg == NULL { 0 } else { self.u16()? }))
    }
}

/// The key inside a TPMT_PUBLIC.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Parameters {
    Rsa { exponent: u32, modulus: Vec<u8> },
    Ecc { curve: u16, x: Vec<u8>, y: Vec<u8> },
}

/// A TPMT_PUBLIC.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TpmPublic {
    name_alg: u16,
    attributes: u32,
    /// The symmetric algorithm, its key's bits and its mode.
    symmetric: (u16, u16, u16),
    scheme_hash: u16,
    parameters: Parameters,
    raw: Vec<u8>,
}

fn hash_of(alg: u16) -> Result<RawHash, String> {
    match alg {
        0x0004 => Ok(RawHash::Sha1),
        0x000b => Ok(RawHash::Sha256),
        0x000c => Ok(RawHash::Sha384),
        0x000d => Ok(RawHash::Sha512),
        _ => Err(format!("the TPM hash algorithm {alg:#x} is not supported")),
    }
}

fn digest(hash: RawHash, bytes: &[u8]) -> Vec<u8> {
    match hash {
        RawHash::Sha1 => sts_crypto::content_hash::sha1(bytes).to_vec(),
        RawHash::Sha256 => Hash::Sha256.digest(bytes),
        RawHash::Sha384 => Hash::Sha384.digest(bytes),
        RawHash::Sha512 => Hash::Sha512.digest(bytes),
    }
}

impl TpmPublic {
    /// `decodePublic(bytes)`: a TPMT_PUBLIC, or one inside a TPM2B_PUBLIC.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn decode(bytes: &[u8]) -> Result<TpmPublic, String> {
        Self::decode_tpmt(bytes).or_else(|why| match bytes {
            [a, b, inner @ ..]
                if usize::from(u16::from_be_bytes([*a, *b])) == inner.len() =>
            {
                Self::decode_tpmt(inner)
            }
            _ => Err(why),
        })
    }

    fn decode_tpmt(bytes: &[u8]) -> Result<TpmPublic, String> {
        let mut r = Reader { left: bytes };
        let (kind, name_alg, attributes) = (r.u16()?, r.u16()?, r.u32()?);
        r.sized()?;
        if kind != RSA && kind != ECC {
            return Err(format!(
                "the TPM object type {kind:#x} is not supported (RSA and ECC \
                 are)"
            ));
        }
        let alg = r.u16()?;
        let symmetric = if alg == NULL {
            (alg, 0, 0)
        } else {
            (alg, r.u16()?, r.u16()?)
        };
        let (_, scheme_hash) = r.scheme()?;
        let parameters = if kind == RSA {
            r.u16()?;
            Parameters::Rsa {
                exponent: r.u32()?,
                modulus: r.sized()?.to_vec(),
            }
        } else {
            let curve = r.u16()?;
            r.scheme()?;
            Parameters::Ecc {
                curve,
                x: r.sized()?.to_vec(),
                y: r.sized()?.to_vec(),
            }
        };
        if !r.left.is_empty() {
            return Err("trailing bytes after TPMT_PUBLIC".into());
        }
        Ok(TpmPublic {
            name_alg,
            attributes,
            symmetric,
            scheme_hash,
            parameters,
            raw: bytes.to_vec(),
        })
    }

    /// Whether it is an RSA key.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn is_rsa(&self) -> bool {
        matches!(self.parameters, Parameters::Rsa { .. })
    }

    /// `keyOf(pub)`: the public key itself.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn key(&self) -> Result<DescribedKey, String> {
        let b64 = |bytes: &[u8]| URL_SAFE_NO_PAD.encode(bytes);
        let jwk = match &self.parameters {
            Parameters::Rsa { exponent, modulus } => {
                let e = if *exponent == 0 { 65537 } else { *exponent };
                let e = e.to_be_bytes();
                let from = e.iter().position(|b| *b != 0).unwrap_or(3);
                json!({ "kty": "RSA", "n": b64(modulus), "e": b64(&e[from..]) })
            }
            Parameters::Ecc { curve, x, y } => {
                let (crv, size) = match curve {
                    0x0003 => ("P-256", 32),
                    0x0004 => ("P-384", 48),
                    0x0005 => ("P-521", 66),
                    other => {
                        return Err(format!(
                            "the TPM curve {other:#x} is not supported"
                        ))
                    }
                };
                let wide = |n: &[u8]| {
                    let all = [&vec![0; size], n].concat();
                    b64(&all[all.len() - size..])
                };
                json!({ "kty": "EC", "crv": crv, "x": wide(x), "y": wide(y) })
            }
        };
        let spki = JwsKey::from_jwk(&jwk)
            .and_then(|key| key.public_key())
            .map_err(|e| e.to_string())?
            .public_key_to_der()
            .map_err(|e| e.to_string())?;
        Ok(public_key_from_spki(&spki))
    }

    /// Whether a certificate's SubjectPublicKeyInfo is this very key.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn is_key_of(&self, spki: &[u8]) -> bool {
        let certified = public_key_from_spki(spki);
        let Ok(mine) = self.key() else {
            return false;
        };
        match (&certified.key, &mine.key) {
            (Some(a), Some(b)) => certified.kind == mine.kind && a.public_eq(b),
            _ => false,
        }
    }

    /// `name(pub)`: the TPM's name for the object.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn name(&self) -> Result<Vec<u8>, String> {
        let hash = hash_of(self.name_alg)?;
        let mut out = self.name_alg.to_be_bytes().to_vec();
        out.extend(digest(hash, &self.raw));
        Ok(out)
    }

    /// `nameMatches(name, pub)`: whether a name is this object's, under the
    /// hash the name itself states.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn is_named(&self, name: &[u8]) -> bool {
        let [a, b, rest @ ..] = name else {
            return false;
        };
        hash_of(u16::from_be_bytes([*a, *b]))
            .is_ok_and(|hash| digest(hash, &self.raw) == rest)
    }

    /// `attestationKeyProblem(ak)`: a restricted signing key of this TPM
    /// signs only what the TPM itself made, which is what makes its
    /// signature evidence. `None` when it is one.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn attestation_key_problem(&self) -> Option<String> {
        let missing: Vec<&str> = KEY_ATTRIBUTES
            .iter()
            .filter(|(bit, _)| self.attributes & bit == 0)
            .map(|(_, name)| *name)
            .collect();
        (!missing.is_empty()).then(|| {
            format!("the attestation key is not {}", missing.join(", "))
        })
    }

    /// `checkSignature(ak, data, signature)`: a TPMT_SIGNATURE of this
    /// attestation key over `data`.
    ///
    /// CPU work: one RSA verification.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn check_signature(
        &self,
        data: &[u8],
        signature: &[u8],
    ) -> Result<(), String> {
        if let Some(problem) = self.attestation_key_problem() {
            return Err(problem);
        }
        if !self.is_rsa() {
            return Err("only RSA keys are supported".into());
        }
        let hash = hash_of(self.scheme_hash)?;
        let mut r = Reader { left: signature };
        let family = match r.u16()? {
            RSASSA => RawFamily::RsaPkcs1,
            RSAPSS => RawFamily::RsaPss,
            _ => {
                return Err("the certification signature is not an RSA \
                            signature"
                    .into())
            }
        };
        r.u16()?;
        let raw = r.sized()?;
        let scheme = RawScheme::new(family, Some(hash));
        if verify_raw_signature(&scheme, &self.key()?, data, raw) {
            Ok(())
        } else {
            Err("crypto/rsa: verification error".into())
        }
    }

    /// The length of a digest under this object's name algorithm, which is
    /// how long an activation secret for it is.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn digest_size(&self) -> Result<usize, String> {
        Ok(digest(hash_of(self.name_alg)?, b"").len())
    }

    /// `makeCredential(akName, ek, secret)`: what only the TPM holding this
    /// endorsement key can open, and only for the object so named.
    ///
    /// CPU work: one RSA encryption.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn make_credential(
        &self,
        ak_name: &[u8],
        secret: &[u8],
    ) -> Result<MadeCredential, String> {
        let (alg, bits, mode) = self.symmetric;
        if !self.is_rsa() || alg != AES || mode != CFB {
            return Err("unsupported algorithm: the EK must be an RSA key \
                        with an AES-CFB symmetric scheme"
                .into());
        }
        // The size is the presenter's to state, and a seed of a few bits
        // could be guessed without the TPM.
        if ![128, 192, 256].contains(&bits) {
            return Err(format!("unsupported algorithm: AES-{bits}"));
        }
        let [a, b, ..] = ak_name else {
            return Err("the TPM structure is truncated".into());
        };
        let hash = hash_of(u16::from_be_bytes([*a, *b]))?;
        let key = self.key()?;
        let ek = key.key.as_ref().ok_or("the EK cannot be read")?;
        tpm_make_credential(ak_name, ek, usize::from(bits / 8), secret, hash)
            .map_err(|e| e.to_string())
    }
}

/// `decodeCertifyName(bytes)`: the name a TPMS_ATTEST of type certify
/// certifies.
#[tracing::instrument(level = "debug", skip_all)]
pub fn decode_certify_name(bytes: &[u8]) -> Result<Vec<u8>, String> {
    let mut r = Reader { left: bytes };
    if r.u32()? != GENERATED {
        return Err(
            "the attestation was not generated by a TPM (magic is not \
                    TPM_GENERATED_VALUE)"
                .into(),
        );
    }
    let kind = r.u16()?;
    r.sized()?;
    r.sized()?;
    // clockInfo (clock, resetCount, restartCount, safe) and firmwareVersion.
    r.take(8 + 4 + 4 + 1 + 8)?;
    if kind != ST_ATTEST_CERTIFY {
        return Err("missing certify info".into());
    }
    let name = r.sized()?;
    r.sized()?;
    Ok(name.to_vec())
}
