// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! AN ENCRYPTED ASSERTION, OPENED (`assertion_grant.js`'s
//! `unwrapAssertion()`; RFC 7523 section 3 claim 10, RFC 7519 section 5.2).
//!
//! Which key opens it depends on what the sender could have had: an
//! asymmetric `alg` is encrypted to a key this realm publishes, a symmetric
//! one under the client's own secret. Of the realm's keys the ones marked
//! `use: "enc"` come first, which is what RFC 7517 section 4.2 has a sender
//! use; the signing keys after them, because clients were encrypting to
//! those before the others were published.
//!
//! PBES2 IS OPENED ONLY FOR A CLIENT THAT REGISTERED IT. The sender chooses
//! how many iterations its key costs, and nobody has been authenticated
//! yet.
//!
//! Not here yet: a pinned XML key (#263) and a signer group's (#68).

use serde_json::Value as Json;
use sts_core::errors::{codes, ErrorCode};
use sts_crypto::jwe::{self, AlgKind, DecryptOptions, JwePolicy};
use sts_crypto::keys::{private_key_from_pem, PrivateKey};

use crate::client_auth::AuthRefusal;

/// What one is opened with.
#[derive(Clone, Debug, Default)]
pub struct Opening {
    /// The realm's key set, as it is stored.
    pub keys: Json,
    /// `keys.encryptionKemAlgs`: the KEMs the realm opted in to.
    pub kem_algs: Vec<String>,
    /// The client's secret.
    pub secret: String,
    /// The client's `request_object_encryption_alg`.
    pub registered_alg: String,
    pub now_ms: f64,
    pub policy: JwePolicy,
    pub pbes2_min_iterations: u64,
}

fn refusal(code: ErrorCode, description: String) -> AuthRefusal {
    AuthRefusal {
        code,
        description,
        error: String::new(),
        status: 0,
    }
}

fn text(value: Option<&Json>) -> &str {
    value.and_then(Json::as_str).unwrap_or_default()
}

fn rows<'a>(keys: &'a Json, at: &str) -> impl Iterator<Item = &'a Json> {
    keys.pointer(at)
        .and_then(Json::as_array)
        .into_iter()
        .flatten()
}

/// One key to try.
enum Candidate {
    Secret,
    Key(PrivateKey),
    Kem(Json),
}

impl Opening {
    // A row that is `next`, or retired and still in its grace.
    fn live(&self, one: &Json) -> bool {
        let until = one["retiredUntil"].as_f64().unwrap_or(0.0);
        one["role"] == "next" || until <= 0.0 || until > self.now_ms
    }

    /// `retiredEncryptionKeysFor(kind)`, the latest retired first.
    fn retired<'a>(&'a self, kind: &str) -> Vec<&'a Json> {
        let mut found: Vec<&Json> = rows(&self.keys, "/generations/retiredEnc")
            .filter(|one| one["kind"] == kind && self.live(one))
            .collect();
        found.sort_by(|a, b| {
            let at = |one: &Json| one["retiredAt"].as_f64().unwrap_or(0.0);
            at(b).total_cmp(&at(a))
        });
        found.into_iter().map(|one| &one["keys"]).collect()
    }

    /// The realm's keys that could open it, the likeliest first.
    fn candidates(&self, alg: &jwe::JweAlg, header: &Json) -> Vec<Candidate> {
        if alg.is_symmetric() {
            return vec![Candidate::Secret];
        }
        let kid = text(header.get("kid"));
        let named = |row: &Json| {
            kid.is_empty() || text(row.pointer("/publicJwk/kid")) == kid
        };
        if self.names_a_kem(alg) {
            let held = rows(&self.keys, "/kemEncKeys")
                .find(|one| one["alg"] == alg.name)
                .filter(|_| self.kem_algs.contains(&alg.name));
            let Some(held) = held else {
                return Vec::new();
            };
            return std::iter::once(held)
                .chain(
                    self.retired("kem")
                        .into_iter()
                        .filter(|one| one["alg"] == alg.name),
                )
                .filter(|one| named(one))
                .map(|one| Candidate::Kem(one["privateJwk"].clone()))
                .collect();
        }
        let curve = matches!(alg.kind, AlgKind::EcdhEs(_));
        let wanted = text(header.pointer("/epk/crv"));
        let of_the_curve = |row: &Json| {
            !curve
                || (row["publicJwk"]["kty"] == "EC"
                    && (wanted.is_empty() || row["publicJwk"]["crv"] == wanted))
        };
        let member = if curve { "ec" } else { "rsa" };
        let mut found: Vec<&Json> =
            vec![&self.keys["requestObjectEncKeys"][member]];
        found.extend(self.retired("ro").iter().map(|one| &one[member]));
        let mut out: Vec<&Json> = found
            .into_iter()
            .filter(|one| one["publicJwk"].is_object())
            .filter(|one| named(one) && of_the_curve(one))
            .collect();
        let standby = rows(&self.keys, "/generations/standby")
            .filter(|one| self.live(one));
        if curve {
            out.extend(
                rows(&self.keys, "/extraKeys")
                    .chain(standby.filter(|one| one["kind"] == "curve"))
                    .filter(|one| named(one) && of_the_curve(one)),
            );
        } else {
            // Whatever `kid` it names: a certificate has none, and a sender
            // may have read the key from one.
            out.push(&self.keys);
            out.push(&self.keys["xmlKey"]);
            out.extend(standby.filter(|one| one["kind"] == "rsa"));
        }
        out.into_iter()
            .map(|one| text(one.get("privateKeyPem")))
            .filter(|pem| !pem.is_empty())
            .filter_map(|pem| {
                private_key_from_pem(pem)
                    .inspect_err(|e| {
                        tracing::warn!(
                            "assertion: a key of this realm could not be \
                             read and is not tried: {e}"
                        );
                    })
                    .ok()
            })
            .map(Candidate::Key)
            .collect()
    }

    /// `ownRsaDecryptionKeys('xml')`: the private keys, as PEM, an XML
    /// element encrypted to this realm may open with.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn xml_keys(&self) -> Vec<String> {
        let standby = rows(&self.keys, "/generations/standby")
            .filter(|one| self.live(one) && one["kind"] == "rsa");
        [&self.keys["xmlKey"], &self.keys]
            .into_iter()
            .chain(standby)
            .map(|one| text(one.get("privateKeyPem")).to_string())
            .filter(|pem| !pem.is_empty())
            .collect()
    }

    // `describeJweKemAlg()`: ML-KEM or HPKE.
    fn names_a_kem(&self, alg: &jwe::JweAlg) -> bool {
        matches!(alg.kind, AlgKind::MlKem { .. } | AlgKind::Hpke { .. })
    }

    /// The signed JWT inside; one that is not encrypted as it came. It
    /// derives keys, so it runs on a crypto thread.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn open(&self, presented: &str) -> Result<String, AuthRefusal> {
        let compact = presented.trim();
        if compact.split('.').count() != 5 {
            return Ok(compact.to_string());
        }
        let header = crate::js::segment_json(compact, 0).map_err(|e| {
            refusal(
                codes::STS_OAUTH_0029,
                format!(
                    "this assertion has five parts, so it is an encrypted \
                     JWT (RFC 7523 section 3, claim 10) — and its protected \
                     header is not valid base64url JSON: {e}"
                ),
            )
        })?;
        let name = text(header.get("alg"));
        if name.starts_with("PBES2-") && self.registered_alg != name {
            return Err(refusal(
                codes::STS_KEYS_0273,
                format!(
                    "this assertion is encrypted \"{name}\", a \
                     password-based algorithm, and this authorization server \
                     opens one only for a client that registered \
                     request_object_encryption_alg \"{name}\"."
                ),
            ));
        }
        let candidates = jwe::alg(name)
            .map(|alg| self.candidates(&alg, &header))
            .unwrap_or_default();
        if candidates.is_empty() {
            let part = |at: &str, before: &str| {
                Some(text(header.pointer(at)))
                    .filter(|v| !v.is_empty())
                    .map(|v| format!(" {before} \"{v}\""))
                    .unwrap_or_default()
            };
            return Err(refusal(
                codes::STS_OAUTH_0030,
                format!(
                    "this assertion is encrypted \"{name}\" and this \
                     authorization server holds no key it could be encrypted \
                     to{}{}. Its keys are published at /oauth2/jwks.",
                    part("/epk/crv", "over the curve"),
                    part("/kid", "under kid")
                ),
            ));
        }
        let mut last = String::new();
        for candidate in &candidates {
            let mut options = DecryptOptions {
                pbes2_min_iterations: self.pbes2_min_iterations,
                policy: self.policy,
                ..DecryptOptions::default()
            };
            match candidate {
                Candidate::Secret => {
                    options.secret = Some(self.secret.as_bytes());
                }
                Candidate::Key(key) => options.private_key = Some(key),
                Candidate::Kem(jwk) => options.private_jwk = Some(jwk),
            }
            match jwe::decrypt_compact_derived(compact, &options) {
                Ok(opened) => return signed_inside(&opened),
                Err(e) => last = e.to_string(),
            }
        }
        Err(refusal(
            codes::STS_OAUTH_0031,
            format!(
                "this assertion is encrypted and could not be decrypted: \
                 {last}"
            ),
        ))
    }
}

// RFC 7523 section 3 claim 9: encryption says nothing about who wrote it.
fn signed_inside(opened: &jwe::Decrypted) -> Result<String, AuthRefusal> {
    let cty = text(opened.header.get("cty"));
    if !cty.is_empty() && !cty.eq_ignore_ascii_case("JWT") {
        return Err(refusal(
            codes::STS_OAUTH_0032,
            format!(
                "this assertion is an encrypted JWT whose protected header \
                 says cty=\"{cty}\". An assertion is a signed JWT inside the \
                 encryption (RFC 7519 section 5.2), so cty must be \"JWT\" \
                 or absent."
            ),
        ));
    }
    let inner = String::from_utf8_lossy(&opened.plaintext)
        .trim()
        .to_string();
    // Three parts are not enough: a claims object with two dotted values has
    // them too.
    let signed = inner.split('.').count() == 3
        && crate::js::segment_json(&inner, 0)
            .is_ok_and(|header| !text(header.get("alg")).is_empty());
    if !signed {
        return Err(refusal(
            codes::STS_OAUTH_0033,
            "this assertion decrypted to something that is not a signed JWT. \
             RFC 7523 section 3 claim 9 requires the assertion to be signed \
             or MACed, and encryption does not stand in for that: an \
             encrypted document says nothing about who wrote it."
                .to_string(),
        ));
    }
    if cty.is_empty() {
        tracing::warn!(
            "assertion_grant: an encrypted assertion arrived without \
             cty=\"JWT\" in its protected header (RFC 7519 section 5.2). It \
             decrypted to a JWS, so it is accepted."
        );
    }
    Ok(inner)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use serde_json::json;
    use sts_crypto::jwe::EncryptOptions;

    const INNER: &str = "eyJhbGciOiJSUzI1NiJ9.e30.c2ln";

    fn opening() -> Opening {
        Opening {
            keys: sts_store::key_sets::generate_key_set(0).unwrap(),
            secret: "a client secret of its own".into(),
            now_ms: 1000.0,
            pbes2_min_iterations: 1000,
            ..Opening::default()
        }
    }

    fn to(jwk: &Json, alg: &str, cty: Option<&str>, inside: &str) -> String {
        jwe::encrypt_compact(
            inside.as_bytes(),
            &EncryptOptions {
                alg: Some(alg),
                enc: "A256GCM",
                jwk: Some(jwk),
                cty,
                ..EncryptOptions::default()
            },
        )
        .unwrap()
    }

    #[test]
    fn it_opens_with_each_key_the_realm_publishes() {
        let o = opening();
        let ro = &o.keys["requestObjectEncKeys"];
        for (jwk, alg) in [
            (&ro["rsa"]["publicJwk"], "RSA-OAEP-256"),
            (&ro["ec"]["publicJwk"], "ECDH-ES+A256KW"),
            (&o.keys["extraKeys"][0]["publicJwk"], "ECDH-ES"),
        ] {
            let sent = to(jwk, alg, Some("JWT"), INNER);
            assert_eq!(o.open(&sent).unwrap(), INNER, "{alg}");
            assert_eq!(o.open(&to(jwk, alg, None, INNER)).unwrap(), INNER);
        }
        assert_eq!(o.open(INNER).unwrap(), INNER, "not encrypted");
    }

    #[test]
    fn a_retired_key_opens_until_its_overlap_ends() {
        let mut o = opening();
        let gone = o.keys["requestObjectEncKeys"].clone();
        let sent = to(
            &gone["rsa"]["publicJwk"],
            "RSA-OAEP-256",
            Some("JWT"),
            INNER,
        );
        let fresh = opening();
        o.keys["requestObjectEncKeys"] =
            fresh.keys["requestObjectEncKeys"].clone();
        assert_eq!(o.open(&sent).unwrap_err().code, codes::STS_OAUTH_0031);
        o.keys["generations"] = json!({ "retiredEnc": [
            { "kind": "ro", "retiredUntil": 5000, "keys": gone }] });
        assert_eq!(o.open(&sent).unwrap(), INNER);
        o.now_ms = 5000.0;
        assert_eq!(o.open(&sent).unwrap_err().code, codes::STS_OAUTH_0031);
    }

    #[test]
    fn what_is_not_a_signed_assertion_is_refused() {
        let o = opening();
        let jwk = &o.keys["requestObjectEncKeys"]["rsa"]["publicJwk"];
        let code = |sent: &str| o.open(sent).unwrap_err().code;
        let alg = "RSA-OAEP-256";
        let claims = r#"{"iss":"https://a.example.test"}"#;
        assert_eq!(
            code(&to(jwk, alg, Some("JWT"), claims)),
            codes::STS_OAUTH_0033
        );
        assert_eq!(
            code(&to(jwk, alg, Some("text/plain"), INNER)),
            codes::STS_OAUTH_0032
        );
        assert_eq!(code("e30x.a.b.c.d"), codes::STS_OAUTH_0029);
        let other = json!({ "alg": "ECDH-ES", "enc": "A256GCM",
                            "epk": { "crv": "P-521" }, "kid": "nobody" });
        let head = sts_crypto::b64::encode(other.to_string().as_bytes());
        assert_eq!(code(&format!("{head}..a.b.c")), codes::STS_OAUTH_0030);
    }

    #[test]
    fn a_password_based_one_is_opened_only_where_it_was_registered() {
        let mut o = opening();
        let alg = "PBES2-HS256+A128KW";
        let secret = o.secret.clone();
        let sent = jwe::encrypt_compact_derived(
            INNER.as_bytes(),
            &EncryptOptions {
                alg: Some(alg),
                enc: "A256GCM",
                secret: Some(secret.as_bytes()),
                cty: Some("JWT"),
                ..EncryptOptions::default()
            },
        )
        .unwrap();
        assert_eq!(o.open(&sent).unwrap_err().code, codes::STS_KEYS_0273);
        o.registered_alg = alg.into();
        assert_eq!(o.open(&sent).unwrap(), INNER);
        o.secret = "another".into();
        assert_eq!(o.open(&sent).unwrap_err().code, codes::STS_OAUTH_0031);
    }
}
