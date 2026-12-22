// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What a row says of certificates and keys, behind PKINIT's ports: the
//! ephemeral keys and the signatures are the ones Node made, so a reply is
//! Node's to the byte. Both test binaries use it.

use std::sync::{Arc, Mutex};

use serde_json::{json, Value as Json};
use sts_crypto::signer::{
    CryptoThreads, SignatureFuture, SignatureScheme, SigningKey,
};
use sts_crypto::{CryptoError, CryptoResult};
use sts_kdc::kdc::ports::KdcFuture;
use sts_kdc::ports::Secret;
use sts_kdc::preauth::pkinit::ports::{
    Agreed, CertificatePerson, ClientCertificates, Encapsulated, Group,
    HardwareEvidence, IssuingAuthority, KdcCertificateAsk,
    KdcCertificateAuthority, KdcCredential, KeyAgreement, PathProblem,
    RevocationProblem,
};
use sts_kerberos::primitives::{from_hex, to_hex};

fn bytes(v: &Json) -> Vec<u8> {
    from_hex(v.as_str().unwrap()).unwrap()
}

fn all(v: &Json) -> Vec<Vec<u8>> {
    v.as_array().unwrap().iter().map(bytes).collect()
}

fn text(v: &Json) -> String {
    v.as_str().unwrap().to_string()
}

/// The realm Node calls by an empty id.
fn realm(v: &Json) -> String {
    match v.as_str().unwrap() {
        "" => "default".to_string(),
        other => other.to_string(),
    }
}

/// `pinned` is what the row's `pkinitSaid` or `pkinit` holds.
pub struct Cards<'a> {
    pinned: &'a Json,
    primes: &'a Json,
    asked: Mutex<Vec<Json>>,
}

impl<'a> Cards<'a> {
    pub fn of(pinned: &'a Json, primes: &'a Json) -> Self {
        Cards {
            pinned,
            primes,
            asked: Mutex::default(),
        }
    }

    pub fn seen(&self) -> Json {
        Json::Array(self.asked.lock().unwrap().clone())
    }

    fn card(&self, what: &str) -> Option<&Json> {
        Some(&self.pinned["card"][what]).filter(|v| !v.is_null())
    }
}

impl ClientCertificates for Cards<'_> {
    fn anchors(&self) -> Vec<Vec<u8>> {
        all(&self.pinned["anchors"])
    }
    fn identity_cas(&self) -> Vec<String> {
        ["tls-client", "acme", "est", "scep"]
            .map(String::from)
            .into()
    }
    fn path<'a>(
        &'a self,
        leaf: &'a [u8],
        _others: &'a [Vec<u8>],
        _now_ms: i64,
        _skew_ms: i64,
    ) -> KdcFuture<'a, Result<Vec<Vec<u8>>, PathProblem>> {
        Box::pin(async move {
            if let Some(why) = self.card("path") {
                return Err(PathProblem {
                    bad_signature: why["bad"] == true,
                    reason: text(&why["reason"]),
                });
            }
            let mut path = vec![leaf.to_vec()];
            path.extend(all(&self.pinned["chain"]));
            Ok(path)
        })
    }
    fn issuer(
        &self,
        _leaf: &[u8],
        _chain: &[Vec<u8>],
    ) -> Option<IssuingAuthority> {
        self.card("issuer").map(|by| IssuingAuthority {
            ca: text(&by["ca"]),
            realm_id: realm(&by["scope"]),
        })
    }
    fn revocation<'a>(
        &'a self,
        _leaf: &'a [u8],
        _chain: &'a [Vec<u8>],
    ) -> KdcFuture<'a, Result<(), RevocationProblem>> {
        Box::pin(async move {
            self.card("revocation").map_or(Ok(()), |one| {
                Err(RevocationProblem {
                    revoked: one["revoked"] == true,
                    why: text(&one["why"]),
                })
            })
        })
    }
    fn person(
        &self,
        _leaf: &[u8],
        _chain: &[Vec<u8>],
    ) -> Result<Option<CertificatePerson>, String> {
        let Some(one) = self.card("person") else {
            return Ok(None);
        };
        if one == "away" {
            return Err("the directory is away".to_string());
        }
        Ok(Some(CertificatePerson {
            username: text(&one["username"]),
            realm_id: realm(&one["realm"]),
            held: one["held"] == true,
            key_source: text(&one["keySource"]),
        }))
    }
    fn evidence(&self, _leaf: &[u8], username: &str) -> HardwareEvidence {
        self.asked
            .lock()
            .unwrap()
            .push(json!(["evidence", username]));
        let one = self.card("evidence").unwrap();
        HardwareEvidence {
            hardware: one["hardware"] == true,
            smart_card: one["smartCard"] == true,
            inference_allowed: one["inferenceAllowed"] == true,
            card_auth: text(&one["cardAuth"]),
        }
    }
}

impl KeyAgreement for Cards<'_> {
    fn prime(&self, bits: usize) -> Vec<u8> {
        bytes(&self.primes[bits.to_string()])
    }
    fn agree<'a>(
        &'a self,
        _group: Group,
        _peer: &'a [u8],
    ) -> KdcFuture<'a, CryptoResult<Option<Agreed>>> {
        let made = &self.pinned["agreed"];
        Box::pin(async move {
            Ok((!made.is_null()).then(|| Agreed {
                public: bytes(&made["public"]),
                secret: Secret(bytes(&made["secret"])),
            }))
        })
    }
    fn encapsulate<'a>(
        &'a self,
        _threads: &'a dyn CryptoThreads,
        _algorithm: &'static str,
        _key: &'a [u8],
    ) -> KdcFuture<'a, CryptoResult<Encapsulated>> {
        let made = &self.pinned["agreed"];
        Box::pin(async move {
            if made.is_null() {
                return Err(CryptoError::new("refused"));
            }
            Ok(Encapsulated {
                ciphertext: bytes(&made["ciphertext"]),
                secret: Secret(bytes(&made["secret"])),
            })
        })
    }
}

/// Node's signature, over what Node signed and nothing else.
#[derive(Debug)]
struct Replayed(Json);

impl SigningKey for Replayed {
    fn sign<'a>(
        &'a self,
        _scheme: SignatureScheme,
        octets: &'a [u8],
    ) -> SignatureFuture<'a> {
        Box::pin(async move {
            if self.0.is_null() {
                return Err(CryptoError::new("Node signed nothing"));
            }
            assert_eq!(to_hex(octets), self.0["over"], "what is signed");
            Ok(bytes(&self.0["signature"]))
        })
    }
}

impl KdcCertificateAuthority for Cards<'_> {
    fn issue<'a>(
        &'a self,
        ask: &'a KdcCertificateAsk,
    ) -> KdcFuture<'a, Result<KdcCredential, String>> {
        self.asked.lock().unwrap().push(json!([
            "issue",
            ask.key_algorithm,
            ask.common_name,
            to_hex(&ask.principal_name)
        ]));
        let made = &self.pinned["kdc"];
        Box::pin(async move {
            if made.is_null() {
                return Err("no CA".to_string());
            }
            Ok(KdcCredential {
                certificate: bytes(&made["certificate"]),
                chain: all(&made["chain"]),
                not_after_ms: made["notAfter"].as_i64().unwrap(),
                key: Arc::new(Replayed(self.pinned["signed"].clone())),
            })
        })
    }
}
