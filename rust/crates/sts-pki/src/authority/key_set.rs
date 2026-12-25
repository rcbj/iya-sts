// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A realm's signing keys certified under its own Issuing CAs:
//! `common/pki.js`'s `certifyKeySetNow()`, `certifyKeySetWhenBranched()`,
//! `certifyPqKeys()` and `heldCertificateIsCurrent()`.
//!
//! The set is read as the store holds it, so a set Node made is certified
//! as one made here is. A certificate still current is KEPT, and its
//! fingerprint then lives as long as its key: a client that pinned it is
//! not broken by a restart.
//!
//! **What is not certified here**: the standby generations and the signer
//! groups. Nothing in this workspace makes either yet; a set that carries
//! them was made by Node, which certified them when it made them.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use openssl::sha::sha256;
use serde_json::Value as Json;
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_crypto::keys::JwsKey;
use sts_crypto::pq_x509;

use super::catalog::scope_id;
use super::hierarchy::{ms_of, thumbprint_of, Authority, CertifySpec, Refusal};

/// What one certification did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeySetCertified {
    /// Keys that hold a certificate now, the kept ones among them.
    pub certified: usize,
    /// Of those, the ones already current.
    pub unchanged: usize,
    /// `<use case>/<slot>: why`, for each key that got none. Such a key
    /// still signs; what it lacks is a certificate under this service's
    /// Root.
    pub failed: Vec<String>,
}

/// One key of a set, as its certificate describes it.
struct Certifiable {
    use_case: &'static str,
    slot: String,
    public_key_pem: Result<String, String>,
    alg: String,
    key_alg: String,
    kid: String,
    label: String,
    common_name: String,
    key_usage: Vec<String>,
}

/// `PQ_JOSE_IN_X509`: a post-quantum JOSE algorithm's X.509 name, and the
/// lengths of its ML-DSA public key and of one ECDSA coordinate, where the
/// key is a composite with an ECDSA half.
const PQ_JOSE_IN_X509: [(&str, &str, usize, usize); 12] = [
    ("ML-DSA-44", "ML-DSA-44", 0, 0),
    ("ML-DSA-65", "ML-DSA-65", 0, 0),
    ("ML-DSA-87", "ML-DSA-87", 0, 0),
    ("SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128s", 0, 0),
    ("SLH-DSA-SHAKE-128s", "SLH-DSA-SHAKE-128s", 0, 0),
    ("ML-DSA-44-ES256", "mldsa44-ecdsa-p256-sha256", 1312, 32),
    ("ML-DSA-65-ES256", "mldsa65-ecdsa-p256-sha512", 1952, 32),
    ("ML-DSA-65-ES384", "mldsa65-ecdsa-p384-sha512", 1952, 48),
    ("ML-DSA-87-ES384", "mldsa87-ecdsa-p384-sha512", 2592, 48),
    ("ML-DSA-44-Ed25519", "mldsa44-ed25519-sha512", 0, 0),
    ("ML-DSA-65-Ed25519", "mldsa65-ed25519-sha512", 0, 0),
    ("ML-DSA-87-Ed448", "mldsa87-ed448-shake256", 0, 0),
];

fn text<'a>(v: &'a Json, key: &str) -> &'a str {
    v.get(key).and_then(Json::as_str).unwrap_or("")
}

fn usages(list: &[&str]) -> Vec<String> {
    list.iter().map(|u| u.to_string()).collect()
}

/// `kidOf()`: `sts-` and twelve hex digits of the SHA-256 of the
/// certificate's base64.
fn kid_of(cert_b64: &str) -> String {
    let digest = crate::der::hex(&sha256(cert_b64.as_bytes()));
    format!("sts-{}", &digest[..12])
}

/// The SubjectPublicKeyInfo of a classical key, as PEM.
fn public_pem(key: Result<JwsKey, sts_crypto::CryptoError>) -> Made {
    let public = key
        .and_then(|k| k.public_key())
        .map_err(|e| e.to_string())?;
    let pem = public.public_key_to_pem().map_err(|e| e.to_string())?;
    String::from_utf8(pem).map_err(|e| e.to_string())
}

type Made = Result<String, String>;

/// `pqSubjectPublicKeyPem()`: the SubjectPublicKeyInfo of a post-quantum
/// JOSE key, from its public JWK. A composite's ECDSA half written as
/// `x || y` (draft -03) takes the `0x04` X.509 gives it; any other length
/// is refused rather than guessed at.
#[tracing::instrument(level = "debug", skip(jwk))]
pub fn pq_public_pem(alg: &str, jwk: &Json) -> Result<String, String> {
    let Some((_, id, ml, field)) =
        PQ_JOSE_IN_X509.iter().find(|(jose, ..)| *jose == alg)
    else {
        return Err(format!(
            "{} has no X.509 encoding this service knows, so it cannot be \
             certified.",
            alg
        ));
    };
    if text(jwk, "kty") != "AKP" || text(jwk, "alg") != alg {
        return Err(format!("the {} key is not an AKP JWK naming it", alg));
    }
    let mut public = URL_SAFE_NO_PAD
        .decode(text(jwk, "pub"))
        .map_err(|e| e.to_string())?;
    if *field > 0 {
        let half = public.get(*ml..).unwrap_or_default();
        let prefixed =
            half.len() == 1 + 2 * field && half.first() == Some(&0x04);
        if !prefixed {
            if half.len() != 2 * field {
                return Err(format!(
                    "the {} key's ECDSA half is {} bytes, which is no point \
                     on its curve",
                    alg,
                    half.len()
                ));
            }
            public.insert(*ml, 0x04);
        }
    }
    pq_x509::public_pem(id, &public).map_err(|e| e.to_string())
}

/// The name a post-quantum JOSE algorithm has in X.509, in lower case; empty
/// for one that has none.
#[tracing::instrument(level = "debug")]
pub fn pq_name_in_x509(alg: &str) -> String {
    PQ_JOSE_IN_X509
        .iter()
        .find(|(jose, ..)| *jose == alg)
        .map(|(_, id, ..)| id.to_lowercase())
        .unwrap_or_default()
}

/// Every key of the set that gets a certificate, in Node's order: the RSA
/// key under JOSE, the XML key, the curve keys, the post-quantum keys.
fn certifiable(set: &Json) -> Vec<Certifiable> {
    let mut out = Vec::new();
    let rsa = |use_case, private: &str, kid: String, cn: &str| Certifiable {
        use_case,
        slot: "RS256".into(),
        public_key_pem: public_pem(JwsKey::from_pem(private)),
        alg: "RS256".into(),
        key_alg: "rsa-2048".into(),
        kid,
        label: cn.into(),
        common_name: cn.into(),
        // THE KEY DECRYPTS TOO — a JWE sent to this service, an
        // `EncryptedID` — and a keyUsage forbidding what the key is used
        // for is refused by a strict validator.
        key_usage: usages(&[
            "digitalSignature",
            "nonRepudiation",
            "keyEncipherment",
        ]),
    };
    let own = text(set, "privateKeyPem");
    let own_kid = kid_of(text(set, "certB64"));
    out.push(rsa("jose", own, own_kid.clone(), "JOSE signing (RS256)"));
    // A set from before the XML key existed signs XML with the RSA key.
    let xml = set.get("xmlKey").unwrap_or(&Json::Null);
    let (xml_pem, xml_kid) = match text(xml, "privateKeyPem") {
        "" => (own, own_kid),
        pem => (pem, kid_of(text(xml, "certB64"))),
    };
    out.push(rsa("xml", xml_pem, xml_kid, "XML signing (RS256)"));
    let list =
        |key: &str| set.get(key).and_then(Json::as_array).into_iter().flatten();
    for one in list("extraKeys") {
        let jwk = one.get("publicJwk").unwrap_or(&Json::Null);
        let (alg, crv) = (text(one, "alg"), text(jwk, "crv"));
        let shown = if crv.is_empty() { alg } else { crv };
        out.push(Certifiable {
            use_case: "jose",
            slot: if crv.is_empty() {
                alg.to_string()
            } else {
                format!("{}:{}", alg, crv)
            },
            public_key_pem: public_pem(JwsKey::from_jwk(jwk)),
            alg: alg.into(),
            key_alg: crv.to_lowercase(),
            kid: text(jwk, "kid").into(),
            label: format!("{} signing key", shown),
            common_name: format!("JOSE signing ({})", shown),
            key_usage: usages(&["digitalSignature", "nonRepudiation"]),
        });
    }
    for one in list("pqKeys") {
        let jwk = one.get("publicJwk").unwrap_or(&Json::Null);
        let alg = text(one, "alg");
        out.push(Certifiable {
            use_case: "jose",
            slot: alg.into(),
            public_key_pem: pq_public_pem(alg, jwk),
            alg: alg.into(),
            key_alg: pq_name_in_x509(alg),
            kid: text(jwk, "kid").into(),
            label: format!("{} signing key", alg),
            common_name: format!("JOSE signing ({})", alg),
            key_usage: usages(&["digitalSignature", "nonRepudiation"]),
        });
    }
    out
}

impl Authority {
    /// `heldCertificateIsCurrent()`: the slot's certificate is over THIS
    /// key, signed by the Issuing CA the branch holds now, on a branch that
    /// still chains to the Root, not pinned, not expired and not revoked.
    ///
    /// **A CERTIFICATE REVOKED SO THAT ITS KEY ROTATES COUNTS AS CURRENT**
    /// (`revokedForRotation()`): a fresh one over the same key would call
    /// the key good again while its replacement is queued.
    fn holds_current(
        &self,
        id: &str,
        row: &Json,
        chains: bool,
        one: &Certifiable,
        public_key_pem: &str,
    ) -> bool {
        let record = |key: String| {
            row.pointer("/certs").and_then(|c| c.get(key)).filter(|r| {
                text(r, "kid") == one.kid
                    && r.get("pinned") != Some(&Json::Bool(true))
                    && !text(r, "serialHex").is_empty()
            })
        };
        let plain = format!("{}:{}", one.use_case, one.slot);
        // A promoted key's certificate may still be in the slot of its own
        // that it had as a standby (`adoptGenerationCertificate()`).
        let Some(held) = record(plain.clone())
            .or_else(|| record(format!("{}@{}", plain, one.kid)))
        else {
            return false;
        };
        let own = thumbprint_of(public_key_pem);
        if own.as_deref() != Some(text(held, "subjectKeyFingerprint")) {
            return false;
        }
        let revoked =
            self.is_revoked(id, one.use_case, text(held, "serialHex"));
        if let Some(entry) = revoked {
            return text(&entry, "rotates") == one.kid;
        }
        let issuing = row
            .get("issuing")
            .and_then(|i| i.get(one.use_case))
            .map(|ca| text(ca, "certificatePem"))
            .unwrap_or("");
        chains
            && !issuing.is_empty()
            && held.pointer("/chainPem/0").and_then(Json::as_str)
                == Some(issuing)
            && ms_of(text(held, "notAfter"))
                .is_some_and(|t| t > chrono::Utc::now().timestamp_millis())
    }

    /// `certifyKeySetWhenBranched()`: a certificate over every key of a
    /// realm's set that holds no current one. The realm's branch is built
    /// first where it is missing and this service builds branches
    /// (`pki.autoBuild`); with neither, the keys stay self-signed and the
    /// answer is `STS-PKI-0008`.
    ///
    /// Signs up to twenty certificates, so it belongs on a crypto thread.
    /// The caller asks once at a time per realm: two at once would each
    /// sign a certificate for a slot, and the second replace one already
    /// published.
    #[tracing::instrument(level = "debug", skip(self, set))]
    pub fn certify_key_set(
        &self,
        realm: &str,
        set: &Json,
    ) -> Result<KeySetCertified, Refusal> {
        let id = scope_id(realm);
        let branched = |row: &Option<Json>| {
            row.as_ref()
                .is_some_and(|r| r.get("issuing").is_some_and(Json::is_object))
        };
        let mut row = self.raw_row_for(&id);
        if !branched(&row) {
            if !self.config().auto_build {
                return Err(Refusal::new(
                    codes::STS_PKI_0008,
                    format!(
                        "The \"{}\" realm has no certificate authority branch.",
                        id
                    ),
                ));
            }
            self.ensure_scope(&id).map_err(|r| {
                tracing::warn!(
                    "{}pki: the \"{}\" realm's signing keys were made before \
                     its certificate authority branch, and the branch could \
                     not be had: {} They still SIGN — what they lack is a \
                     certificate chaining to this service's Root.",
                    tag(codes::STS_PKI_0226),
                    id,
                    r.sentence()
                );
                Refusal {
                    code: codes::STS_PKI_0226,
                    errors: r.errors,
                }
            })?;
            row = self.raw_row_for(&id);
        }
        let row = row.unwrap_or(Json::Null);
        let chains = self.scope_chains_to_root(&id);
        let mut done = KeySetCertified::default();
        for one in certifiable(set) {
            let place = format!("{}/{}", one.use_case, one.slot);
            let public_key_pem = match &one.public_key_pem {
                Ok(pem) => pem.clone(),
                Err(e) => {
                    done.failed.push(format!("{}: {}", place, e));
                    continue;
                }
            };
            if self.holds_current(&id, &row, chains, &one, &public_key_pem) {
                done.certified += 1;
                done.unchanged += 1;
                continue;
            }
            let spec = CertifySpec {
                slot: one.slot,
                label: Some(one.label),
                common_name: Some(one.common_name),
                public_key_pem,
                alg: one.alg,
                key_alg: one.key_alg,
                kid: Some(one.kid),
                key_usage: Some(one.key_usage),
                ..CertifySpec::default()
            };
            match self.certify(&id, one.use_case, &spec) {
                Ok(_) => done.certified += 1,
                Err(r) => {
                    done.failed.push(format!("{}: {}", place, r.sentence()))
                }
            }
        }
        if done.failed.is_empty() {
            tracing::info!(
                "pki: the \"{}\" realm's {} signing keys are certified under \
                 its own Intermediate CA; {} certificate(s) were already \
                 current and were kept.",
                id,
                done.certified,
                done.unchanged
            );
        } else {
            tracing::warn!(
                "{}pki: the \"{}\" realm has {} certified signing key(s) and \
                 {} that could not be certified: {}. Those keys still SIGN — \
                 what they lack is a certificate chaining to this service's \
                 Root.",
                tag(codes::STS_PKI_0031),
                id,
                done.certified,
                done.failed.len(),
                done.failed.join("; ")
            );
        }
        Ok(done)
    }
}

#[cfg(test)]
mod key_set_tests {
    #![allow(clippy::unwrap_used)] // tests

    use std::sync::Arc;

    use serde_json::json;

    use super::super::config::PkiConfig;
    use super::super::rows::MemoryRows;
    use super::*;

    /// A set as the store holds one: the RSA key, the XML key, a curve key
    /// and a post-quantum key, in Node's shape.
    fn a_set() -> Json {
        let rsa = |born: &str| {
            let key = openssl::rsa::Rsa::generate(2048).unwrap();
            let key = openssl::pkey::PKey::from_rsa(key).unwrap();
            let pem = key.private_key_to_pem_pkcs8().unwrap();
            json!({ "privateKeyPem": String::from_utf8(pem).unwrap(),
                    "certB64": born })
        };
        let ed = openssl::pkey::PKey::generate_ed25519().unwrap();
        let ed = ed.private_key_to_pem_pkcs8().unwrap();
        let ed = JwsKey::from_pem(std::str::from_utf8(&ed).unwrap()).unwrap();
        let mut ed = ed.public_jwk().unwrap().unwrap();
        ed["kid"] = json!("an-ed25519-key");
        let mut set = rsa("own");
        set["xmlKey"] = rsa("xml");
        set["extraKeys"] = json!([{ "alg": "EdDSA", "publicJwk": ed }]);
        // An ML-DSA-44 public key is 1312 bytes, any of them.
        let public = URL_SAFE_NO_PAD.encode(vec![7u8; 1312]);
        set["pqKeys"] = json!([{ "alg": "ML-DSA-44", "publicJwk": {
            "kty": "AKP", "alg": "ML-DSA-44", "kid": "an-ml-dsa-key",
            "pub": public } }]);
        set
    }

    fn authority(auto_build: bool) -> Arc<Authority> {
        let config = PkiConfig {
            auto_build,
            ..PkiConfig::development()
        };
        let pki = Authority::new(Arc::new(MemoryRows::new()), config);
        pki.start(&[]);
        pki
    }

    fn serials(pki: &Authority) -> Vec<String> {
        ["jose", "xml"]
            .iter()
            .flat_map(|uc| pki.certificates_for("", uc))
            .map(|c| format!("{} {}", text(&c, "slot"), text(&c, "serialHex")))
            .collect()
    }

    #[test]
    fn every_key_is_certified_once_and_kept() {
        let (pki, set) = (authority(true), a_set());
        let first = pki.certify_key_set("", &set).unwrap();
        assert_eq!((first.certified, first.unchanged), (4, 0), "{:?}", first);
        let held = serials(&pki);
        assert_eq!(held.len(), 4);
        let again = pki.certify_key_set("", &set).unwrap();
        assert_eq!((again.certified, again.unchanged), (4, 4), "{:?}", again);
        assert_eq!(serials(&pki), held);
    }

    #[test]
    fn a_rebuilt_branch_certifies_every_key_again() {
        let (pki, set) = (authority(true), a_set());
        pki.certify_key_set("", &set).unwrap();
        pki.build_scope("", &Default::default()).unwrap();
        let again = pki.certify_key_set("", &set).unwrap();
        assert_eq!((again.certified, again.unchanged), (4, 0), "{:?}", again);
    }

    /// A key revoked outright is certified again; one revoked so that it
    /// rotates is not.
    #[test]
    fn a_revocation_that_rotates_the_key_is_not_undone() {
        let (pki, set) = (authority(true), a_set());
        pki.certify_key_set("", &set).unwrap();
        let of = |slot: &str| {
            let all = pki.certificates_for("", "jose");
            let one = all.iter().find(|c| text(c, "slot") == slot).unwrap();
            text(one, "serialHex").to_string()
        };
        let revoke = |serial: &str| {
            pki.revoke("", "jose", serial, None, "", "").unwrap();
        };
        let (rsa, curve) = (of("RS256"), of("EdDSA:Ed25519"));
        revoke(&rsa);
        revoke(&curve);
        let normal = crate::authority::merge::normal_serial;
        let mut row = pki.raw_row_for("").unwrap();
        for entry in row["revoked"]["jose"].as_array_mut().unwrap() {
            // A list drops the leading zeros a serial may have.
            if normal(text(entry, "serialHex")) == normal(&curve) {
                entry["rotates"] = json!("an-ed25519-key");
            }
        }
        pki.save_row("", &row);
        let again = pki.certify_key_set("", &set).unwrap();
        assert_eq!((again.certified, again.unchanged), (4, 3), "{:?}", again);
        assert_ne!(of("RS256"), rsa);
        assert_eq!(of("EdDSA:Ed25519"), curve);
    }

    #[test]
    fn a_service_that_builds_no_branches_certifies_nothing() {
        let refused = authority(false).certify_key_set("", &a_set());
        assert_eq!(refused.unwrap_err().code, codes::STS_PKI_0008);
    }

    /// Two threads changing one row: neither change is lost.
    #[test]
    fn a_revocation_survives_a_certification_beside_it() {
        let (pki, set) = (authority(true), a_set());
        pki.certify_key_set("", &set).unwrap();
        let mut other = a_set();
        other["pqKeys"] = json!([]);
        std::thread::scope(|s| {
            s.spawn(|| pki.certify_key_set("", &other).unwrap());
            for n in 1..200 {
                let serial = format!("{:x}", 0x7000 + n);
                pki.revoke("", "jose", &serial, None, "", "").unwrap();
            }
        });
        assert_eq!(pki.list_for("", "jose").len(), 199);
        assert_eq!(serials(&pki).len(), 4);
    }
}
