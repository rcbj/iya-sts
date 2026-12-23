// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT A PARTNER ENCRYPTED TO A RELATIONSHIP'S KEY
//! (`federation_encryption.ts`): an XML element or a JWE, opened with the
//! keys that may still decrypt, under the algorithms the relationship
//! publishes and no other.

use serde_json::Value as Json;
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_crypto::jwe;
use sts_crypto::keys;
use sts_crypto::xmlenc::{self, DecryptionKey};
use sts_registers::js;

use crate::record::Record;
use crate::rules::{self, EncryptionPolicy};
use crate::secrets::Vault;
use crate::surface::ALGORITHMS;

/// What the private keys are sealed under.
pub const SEAL_LABEL: &str = "federation-encryption-key";

/// The version of a key row this reads; one of another is not used.
pub(crate) const ROW_VERSION: f64 = 1.0;

/// The one sentence every failure to decrypt is answered with. Which step
/// failed is logged.
const NOT_DECRYPTED: &str =
    "what the partner encrypted could not be decrypted with this \
     relationship's key. The usual cause is a partner encrypting to a \
     certificate this relationship no longer holds — give it the one \
     published now. Which step failed is in this service's log and \
     deliberately not here.";

/// Why something was not opened.
pub type NotOpened = (ErrorCode, String);

/// `usableKeys(record, now)`: the current key first, and one it replaced
/// for as long as its grace lasts.
#[tracing::instrument(level = "debug", skip_all)]
pub fn usable_keys(record: &Record, now_ms: f64) -> Vec<Json> {
    let mut rows: Vec<Json> = rules::encryption_keys(record)
        .into_iter()
        .filter(|row| row["v"].as_f64() == Some(ROW_VERSION))
        .filter(|row| {
            row["state"] == "current"
                || (row["state"] == "previous"
                    && row["retiresAt"].as_f64().unwrap_or(0.0) > now_ms)
        })
        .collect();
    rows.sort_by_key(|row| row["state"] != "current");
    rows
}

/// A key that decrypts.
enum Opened {
    Pem(String),
    /// A post-quantum key, as its private JWK.
    Jwk(Json),
}

// `privateKeyOf(record, row)`.
fn opened(vault: &dyn Vault, record: &Record, row: &Json) -> Option<Opened> {
    let stored = js::or_empty(row.get("privateKey"));
    let kid = js::or_empty(row.get("kid"));
    let no = |why: &str| {
        tracing::warn!(
            "{}federation: {}'s encryption key {kid} {why}, so it decrypts \
             nothing. Rotate the key.",
            tag(codes::STS_FED_0137),
            record.id()
        );
    };
    let plain = if js::truthy(&row["sealed"]) {
        vault.open(&stored, SEAL_LABEL)
    } else {
        Some(stored)
    };
    let Some(plain) = plain.filter(|text| !text.is_empty()) else {
        no("is sealed under a key-encryption key this process does not hold");
        return None;
    };
    if !js::truthy(&row["kem"]) {
        return Some(Opened::Pem(plain));
    }
    match serde_json::from_str(&plain) {
        Ok(jwk) => Some(Opened::Jwk(jwk)),
        Err(_) => {
            no("does not parse");
            None
        }
    }
}

// The keys that can do the relationship's key management.
fn fitting(
    record: &Record,
    policy: &EncryptionPolicy,
    now_ms: f64,
) -> Vec<Json> {
    let fits = |row: &Json| {
        let of = js::or_empty(row.get("keyType"));
        ALGORITHMS.management_for(&of).contains(&policy.management)
    };
    usable_keys(record, now_ms)
        .into_iter()
        .filter(fits)
        .collect()
}

/// What this realm's mode lets an XML element be encrypted with.
#[derive(Debug, Clone, Copy, Default)]
pub struct Legacy {
    pub broken_algorithms: bool,
    pub legacy_hashes: bool,
}

/// `decryptXml(record, elementXml)`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn decrypt_xml(
    vault: &dyn Vault,
    record: &Record,
    element: &str,
    legacy: Legacy,
    now_ms: f64,
) -> Result<String, NotOpened> {
    let policy = rules::encryption_policy(record);
    let keys = fitting(record, &policy, now_ms);
    if keys.is_empty() {
        return Err((
            codes::STS_FED_0137,
            format!(
                "this relationship holds no {} encryption key to decrypt \
                 with. Rotate its encryption key, and give the partner the \
                 new certificate.",
                policy.key_type
            ),
        ));
    }
    let options = xmlenc::DecryptOptions {
        allowed_ciphers: Some(vec![policy.content.clone()]),
        allowed_key_management: Some(vec![policy.management.clone()]),
        allowed_oaep_digests: Some(vec!["sha256".to_string()]),
        broken_algorithms: legacy.broken_algorithms,
        allows_legacy_hashes: legacy.legacy_hashes,
        ..xmlenc::DecryptOptions::default()
    };
    let mut last = String::new();
    for row in &keys {
        let Some(Opened::Pem(pem)) = opened(vault, record, row) else {
            continue;
        };
        let key = DecryptionKey::from_pem(&pem);
        let out = xmlenc::decrypt_element(element, &key, &options);
        if out.ok {
            return Ok(out.xml);
        }
        if out.refused || out.code == Some(codes::STS_KEYS_0070) {
            let digest = if policy.management == "rsa-oaep" {
                " (SHA-256, MGF1-SHA-256)"
            } else {
                ""
            };
            return Err((
                codes::STS_FED_0139,
                format!(
                    "it is encrypted with an algorithm this relationship \
                     does not accept: {}. It accepts {} under {}{digest}, \
                     which is what its metadata publishes.",
                    out.why, policy.content, policy.management
                ),
            ));
        }
        last = out.why;
    }
    Err(not_decrypted(record, &last))
}

fn not_decrypted(record: &Record, last: &str) -> NotOpened {
    tracing::info!(
        "{}federation: {}: what a partner encrypted did not decrypt under \
         any usable key: {last}",
        tag(codes::STS_FED_0138),
        record.id()
    );
    (codes::STS_FED_0138, NOT_DECRYPTED.to_string())
}

/// `decryptJwe(record, compact)`: the signed token inside.
#[tracing::instrument(level = "debug", skip_all)]
pub fn decrypt_jwe(
    vault: &dyn Vault,
    record: &Record,
    compact: &str,
    now_ms: f64,
) -> Result<String, NotOpened> {
    let policy = rules::encryption_policy(record);
    let first = compact.trim().split('.').next().unwrap_or("");
    let header = sts_crypto::b64::decode_loose(first)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Json>(&bytes).ok())
        .filter(Json::is_object);
    let Some(header) = header else {
        return Err(not_decrypted(record, "its header is not base64url JSON"));
    };
    let said = |name: &str| js::or_empty(header.get(name));
    let (alg, enc, kid) = (said("alg"), said("enc"), said("kid"));
    if alg != policy.management || enc != policy.content {
        let none = |text: &str| match text {
            "" => "(none)".to_string(),
            text => text.to_string(),
        };
        return Err((
            codes::STS_FED_0139,
            format!(
                "it is encrypted with alg {} and enc {}, and this \
                 relationship accepts only alg {} with enc {} — what its \
                 JWKS and its registration name.",
                none(&alg),
                none(&enc),
                policy.management,
                policy.content
            ),
        ));
    }
    let mut rows = fitting(record, &policy, now_ms);
    if !kid.is_empty() {
        rows.retain(|row| row["kid"] == kid.as_str());
    }
    if rows.is_empty() {
        let why = if kid.is_empty() {
            format!(
                "this relationship holds no {} encryption key. Rotate its \
                 encryption key.",
                policy.key_type
            )
        } else {
            format!(
                "it is encrypted to the key \"{kid}\", which this \
                 relationship does not hold or no longer decrypts with. The \
                 partner should fetch the JWKS again."
            )
        };
        return Err((codes::STS_FED_0137, why));
    }
    let (algs, encs) =
        ([policy.management.as_str()], [policy.content.as_str()]);
    let mut last = String::new();
    for row in &rows {
        let done = match opened(vault, record, row) {
            None => continue,
            Some(Opened::Jwk(jwk)) => jwe::decrypt_compact(
                compact,
                &jwe::DecryptOptions {
                    private_jwk: Some(&jwk),
                    allowed_alg: Some(&algs),
                    allowed_enc: Some(&encs),
                    ..jwe::DecryptOptions::default()
                },
            ),
            Some(Opened::Pem(pem)) => keys::private_key_from_pem(&pem)
                .and_then(|key| {
                    jwe::decrypt_compact(
                        compact,
                        &jwe::DecryptOptions {
                            private_key: Some(&key),
                            allowed_alg: Some(&algs),
                            allowed_enc: Some(&encs),
                            ..jwe::DecryptOptions::default()
                        },
                    )
                }),
        };
        match done {
            Ok(out) => {
                let text = String::from_utf8_lossy(&out.plaintext);
                return Ok(text.trim().to_string());
            }
            Err(e) => last = e.to_string(),
        }
    }
    Err(not_decrypted(record, &last))
}
