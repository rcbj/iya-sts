// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A KEY PAIR AS FILES (`key_material.js`'s `exportKeyPair()`): PEM, DER, a
//! JWK set, or a PKCS#12 with its certificates. It is the one writer, so
//! the Certificate Workbench and the key list hand over the same file.
//!
//! **A PASSWORD IS SLOW ON PURPOSE** (600,000 rounds of PBKDF2), so this
//! runs on the crypto pool and never on a thread that answers requests.

use serde_json::{json, Value as Json};
use sts_crypto::algorithms::{Registry, Surface};
use sts_crypto::jwe::{encrypt_compact_derived, EncryptOptions};
use sts_crypto::key_files;
use sts_crypto::keys::{private_jwk_of_pem, JwsKey};
use sts_crypto::pq_x509;

use crate::der;
use crate::x509::keys::{der_to_pem, pem_to_der};

/// `KEYSTORE_FORMATS`.
pub const FORMATS: [&str; 4] = ["pem", "der", "jwk", "pkcs12"];

/// What to write, and how.
#[derive(Debug, Clone, Default)]
pub struct Export<'a> {
    pub format: &'a str,
    /// PKCS#8.
    pub private_pem: &'a str,
    /// SubjectPublicKeyInfo.
    pub public_pem: &'a str,
    /// Required for PKCS#12; it encrypts the private half of the others.
    pub password: &'a str,
    /// The stem of the files' names.
    pub base_name: &'a str,
    /// The PKCS#12's name for the pair; the stem where it is empty.
    pub friendly_name: &'a str,
    /// PEM, the leaf first.
    pub certificates: &'a [String],
    /// What a JWK says of itself; '' for nothing.
    pub alg: &'a str,
    pub key_use: &'a str,
}

/// One file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct File {
    pub name: String,
    pub mime: &'static str,
    pub data: Vec<u8>,
}

impl File {
    /// As an answer in JSON carries it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn described(&self) -> Json {
        json!({
            "name": self.name,
            "mime": self.mime,
            "base64": openssl::base64::encode_block(&self.data),
        })
    }
}

/// The files, and the sentence that says what they are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exported {
    pub files: Vec<File>,
    pub status: String,
}

/// The `priv` of an AKP key: an ML-DSA key's seed (RFC 9964 section 3.2),
/// any other's private key as it is.
fn akp_private(pkcs8: &[u8], alg: &str) -> Result<Vec<u8>, String> {
    let unread = || "The private key does not read as PKCS#8.".to_string();
    let whole = der::read(pkcs8).ok_or_else(unread)?;
    let parts = der::children(whole.content).ok_or_else(unread)?;
    let key = parts
        .get(2)
        .filter(|one| one.tag == der::OCTET_STRING)
        .ok_or_else(unread)?
        .content;
    if !["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"].contains(&alg) {
        return Ok(key.to_vec());
    }
    // RFC 9881 section 6: the seed, the expanded key, or both.
    let held = der::read(key).ok_or_else(unread)?;
    let both = match held.tag {
        0x80 => return Ok(held.content.to_vec()),
        der::SEQUENCE => der::children(held.content).ok_or_else(unread)?,
        _ => Vec::new(),
    };
    match both.first() {
        Some(seed) if seed.tag == der::OCTET_STRING => {
            Ok(seed.content.to_vec())
        }
        _ => Err(
            "This private key was written in the expandedKey arm of RFC \
                  9881 section 6, which carries no seed — and an AKP \"priv\" \
                  for ML-DSA IS the seed (RFC 9964 section 3.2). There is \
                  nothing to convert: the derivation is one-way."
                .into(),
        ),
    }
}

/// A post-quantum public key as an AKP JWK (RFC 9964 section 3), or `None`
/// for a key that is not one. A composite is written under the name JOSE
/// has for it, over the same octets, and one JOSE does not name is refused.
fn akp_public(pem: &str) -> Result<Option<Json>, String> {
    let spki = pem_to_der(pem).map_err(|e| e.to_string())?;
    let Some((alg, key)) = pq_x509::decode_spki(&spki) else {
        return Ok(None);
    };
    let named = if alg.composite.is_none() {
        alg.id.to_string()
    } else {
        Registry::get()
            .by_oid(alg.oid)
            .into_iter()
            .find_map(|row| row.spelled(Surface::Jose))
            .ok_or_else(|| {
                format!(
                    "This composite ML-DSA key ({}) has no JWK form: JOSE \
                     defines no algorithm for it, and writing it under one \
                     would produce a JWK that verifies nowhere. Export it as \
                     PEM or DER.",
                    alg.id
                )
            })?
    };
    Ok(Some(json!({
        "kty": "AKP",
        "alg": named,
        "pub": sts_crypto::b64::encode(&key),
    })))
}

/// An AKP JWK's private or public half as PEM (`pqcPemFromJwk()`); `None`
/// for a JWK of another type.
#[tracing::instrument(level = "debug", skip_all)]
pub fn akp_pem(jwk: &Json, private: bool) -> Result<Option<String>, String> {
    if jwk["kty"] != "AKP" {
        return Ok(None);
    }
    let named = jwk["alg"].as_str().unwrap_or_default();
    // A JOSE composite is written under its X.509 name, the same octets.
    let id = Registry::get()
        .by_spelling(Surface::Jose, named)
        .and_then(|row| row.spelled(Surface::X509))
        .unwrap_or_else(|| named.to_string());
    let alg = pq_x509::alg(&id).ok_or_else(|| {
        format!(
            "This build has no X.509 encoding for the AKP algorithm {named}."
        )
    })?;
    let member = if private { "priv" } else { "pub" };
    let key = jwk[member]
        .as_str()
        .filter(|text| !text.is_empty())
        .ok_or_else(|| {
            format!("This AKP JWK carries no \"{member}\" parameter.")
        })
        .and_then(|text| {
            sts_crypto::b64::decode_strict(text, member)
                .map_err(|e| e.to_string())
        })?;
    let (der, label) = if private {
        (pq_x509::encode_pkcs8(alg.id, &key, None), "PRIVATE KEY")
    } else {
        (pq_x509::encode_spki(alg.id, &key), "PUBLIC KEY")
    };
    der.map(|der| Some(der_to_pem(&der, label)))
        .map_err(|e| e.to_string())
}

/// `keysToJwk()`: the public JWK and the private one.
fn jwks(of: &Export<'_>) -> Result<[Json; 2], String> {
    let said = |e: sts_crypto::error::CryptoError| e.to_string();
    let mut public = match akp_public(of.public_pem)? {
        Some(jwk) => jwk,
        None => JwsKey::from_pem(of.public_pem)
            .and_then(|key| key.public_jwk())
            .map_err(said)?
            .ok_or("The public key has no JWK.")?,
    };
    let mut private = if public["kty"] == "AKP" {
        let der = pem_to_der(of.private_pem).map_err(|e| e.to_string())?;
        let alg = public["alg"].as_str().unwrap_or_default();
        let mut jwk = public.clone();
        let secret = akp_private(&der, alg)?;
        jwk["priv"] = json!(sts_crypto::b64::encode(&secret));
        jwk
    } else {
        private_jwk_of_pem(of.private_pem).map_err(said)?
    };
    for jwk in [&mut public, &mut private] {
        // An RSA key is exported as one for RSASSA-PKCS1-v1_5 with SHA-256
        // where nothing else is said of it.
        let alg = match of.alg {
            "" if jwk["kty"] == "RSA" => "RS256",
            alg => alg,
        };
        if !alg.is_empty() && jwk["kty"] != "AKP" {
            jwk["alg"] = json!(alg);
        }
        if !of.key_use.is_empty() {
            jwk["use"] = json!(of.key_use);
        }
    }
    Ok([public, private])
}

/// `exportKeyPair(options)`. An error is a sentence for the person who
/// asked.
#[tracing::instrument(level = "debug", skip_all)]
pub fn export(of: &Export<'_>) -> Result<Exported, String> {
    if !FORMATS.contains(&of.format) {
        return Err(format!("Unknown keystore format: {}", of.format));
    }
    if of.private_pem.trim().is_empty() || of.public_pem.trim().is_empty() {
        return Err(
            "No key pair to export. Generate or paste one first.".into()
        );
    }
    let base = match of.base_name {
        "" => "key-pair",
        base => base,
    };
    let file = |suffix: &str, mime, data| File {
        name: format!("{base}{suffix}"),
        mime,
        data,
    };
    let one = |file: File, status: &str| Exported {
        files: vec![file],
        status: status.to_string(),
    };
    let locked = !of.password.is_empty();
    let private = || pem_to_der(of.private_pem).map_err(|e| e.to_string());
    let sealed = || {
        key_files::encrypted_pkcs8(&private()?, of.password)
            .map_err(|e| e.to_string())
    };
    match of.format {
        "pkcs12" => {
            if !locked {
                return Err("PKCS#12 requires a password. Enter one in the \
                            password field."
                    .into());
            }
            let certificates = of
                .certificates
                .iter()
                .map(|pem| pem_to_der(pem).map_err(|e| e.to_string()))
                .collect::<Result<Vec<_>, _>>()?;
            let name = match of.friendly_name {
                "" => base,
                name => name,
            };
            let written = key_files::pkcs12(
                &private()?,
                &certificates,
                name,
                of.password,
            )
            .map_err(|e| e.to_string())?;
            Ok(one(
                file(".p12", "application/x-pkcs12", written),
                &format!(
                    "Downloaded password-protected PKCS#12 (.p12) with {} \
                     certificate(s).",
                    certificates.len()
                ),
            ))
        }
        "pem" => {
            let block = if locked {
                der_to_pem(&sealed()?, "ENCRYPTED PRIVATE KEY")
            } else {
                format!("{}\n", of.private_pem.trim())
            };
            let mut text = format!("{block}\n{}\n", of.public_pem.trim());
            for certificate in of.certificates {
                text += &format!("\n{}\n", certificate.trim());
            }
            Ok(one(
                file(".pem", "application/x-pem-file", text.into_bytes()),
                if locked {
                    "Downloaded PEM (encrypted private key + public key)."
                } else {
                    "Downloaded PEM (private + public key)."
                },
            ))
        }
        "der" => {
            let secret = if locked { sealed()? } else { private()? };
            let public =
                pem_to_der(of.public_pem).map_err(|e| e.to_string())?;
            let status = if locked {
                "Downloaded DER (encrypted private + public), two files."
            } else {
                "Downloaded DER (private + public), two files."
            };
            Ok(Exported {
                files: vec![
                    file("-private.der", "application/pkcs8", secret),
                    file("-public.der", "application/octet-stream", public),
                ],
                status: status.into(),
            })
        }
        _ => {
            let set = json!({ "keys": jwks(of)? });
            let text = serde_json::to_string_pretty(&set)
                .map_err(|e| e.to_string())?;
            if !locked {
                return Ok(one(
                    file(
                        ".jwk.json",
                        "application/jwk+json",
                        text.into_bytes(),
                    ),
                    "Downloaded JWK set (public + private).",
                ));
            }
            let options = EncryptOptions {
                alg: Some("PBES2-HS256+A128KW"),
                enc: "A256GCM",
                // What a JWE is, and what is in it: not a JWT.
                typ: Some("JOSE"),
                cty: Some("jwk-set+json"),
                secret: Some(of.password.as_bytes()),
                ..EncryptOptions::default()
            };
            let written = encrypt_compact_derived(text.as_bytes(), &options)
                .map_err(|e| e.to_string())?;
            Ok(one(
                file(".jwe", "application/jose", written.into_bytes()),
                "Downloaded PBES2-encrypted JWK set (.jwe).",
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // tests

    use super::*;
    use crate::authority::catalog;

    fn pair(id: &str) -> (String, String) {
        catalog::key_alg(id).unwrap().generate().unwrap()
    }

    fn of<'a>(pair: &'a (String, String), format: &'a str) -> Export<'a> {
        Export {
            format,
            private_pem: &pair.0,
            public_pem: &pair.1,
            base_name: "a-pair",
            ..Export::default()
        }
    }

    #[test]
    fn every_kind_of_key_leaves_as_the_same_key() {
        for id in ["rsa-2048", "ec-p256", "ed25519", "ml-dsa-65"] {
            let pair = pair(id);
            let der = export(&of(&pair, "der")).unwrap();
            assert_eq!(der.files[0].data, pem_to_der(&pair.0).unwrap(), "{id}");
            assert_eq!(der.files[1].data, pem_to_der(&pair.1).unwrap(), "{id}");
            let set = export(&of(&pair, "jwk")).unwrap();
            assert_eq!(set.files[0].name, "a-pair.jwk.json");
            let set: Json = serde_json::from_slice(&set.files[0].data).unwrap();
            let [public, private] = [&set["keys"][0], &set["keys"][1]];
            for (name, value) in public.as_object().unwrap() {
                assert_eq!(&private[name.as_str()], value, "{id} {name}");
            }
            let secret = if id == "ml-dsa-65" { "priv" } else { "d" };
            assert!(private[secret].is_string(), "{id}");
            assert!(public.get(secret).is_none(), "{id}");
        }
        let pair = pair("ml-dsa-65");
        let set = export(&of(&pair, "jwk")).unwrap();
        let set: Json = serde_json::from_slice(&set.files[0].data).unwrap();
        for (jwk, private, pem) in [(0, false, &pair.1), (1, true, &pair.0)] {
            let read = akp_pem(&set["keys"][jwk], private).unwrap().unwrap();
            assert_eq!(pem_to_der(&read).unwrap(), pem_to_der(pem).unwrap());
        }
        let half = json!({ "kty": "AKP", "alg": "ML-DSA-65" });
        assert!(akp_pem(&half, true).is_err());
        assert_eq!(
            akp_private(&pem_to_der(&pair.0).unwrap(), "ML-DSA-65")
                .unwrap()
                .len(),
            32
        );
    }

    #[test]
    fn a_password_hides_the_private_half() {
        let pair = pair("ec-p256");
        let locked = |format| {
            let asked = Export {
                password: "long enough",
                ..of(&pair, format)
            };
            export(&asked).unwrap().files
        };
        let pem = String::from_utf8(locked("pem")[0].data.clone()).unwrap();
        assert!(pem.contains("BEGIN ENCRYPTED PRIVATE KEY"));
        assert!(!pem.contains("BEGIN PRIVATE KEY"));
        assert_ne!(locked("der")[0].data, pem_to_der(&pair.0).unwrap());
        let jwe = String::from_utf8(locked("jwk")[0].data.clone()).unwrap();
        assert_eq!(jwe.split('.').count(), 5);
    }

    #[test]
    fn what_cannot_be_written_is_refused_with_the_reason() {
        let pair = pair("ec-p256");
        assert!(export(&of(&pair, "jks")).unwrap_err().contains("jks"));
        let bare = export(&of(&pair, "pkcs12")).unwrap_err();
        assert!(bare.contains("requires a password"));
        let alone = Export {
            password: "long enough",
            ..of(&pair, "pkcs12")
        };
        assert!(export(&alone).unwrap_err().contains("certificate"));
        let none = (String::new(), String::new());
        assert!(export(&of(&none, "pem")).is_err());
    }
}
