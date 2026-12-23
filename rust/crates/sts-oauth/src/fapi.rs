// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT A FAPI PROFILE ASKS OF A CLIENT REGISTRATION
//! (`fapi.registrationRefusal()`), before anything is written.

use base64::Engine as _;
use serde_json::{json, Map, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::settings::Settings;
use sts_registers::applications::checks::oauth::registration::Unregistrable;
use sts_registers::applications::checks::validation::js_url;

use crate::js::string_of;

const METADATA: &str = "invalid_client_metadata";
const MIN_RSA_BITS: i64 = 2048;
const MIN_EC_BITS: i64 = 160;
const FAPI2_MIN_EC_BITS: i64 = 224;
const SIGNING_ALG_MEMBERS: [&str; 6] = [
    "id_token_signed_response_alg",
    "userinfo_signed_response_alg",
    "request_object_signing_alg",
    "token_endpoint_auth_signing_alg",
    "authorization_signed_response_alg",
    "introspection_signed_response_alg",
];
const ENCRYPTION_ALG_MEMBERS: [&str; 5] = [
    "id_token_encrypted_response_alg",
    "userinfo_encrypted_response_alg",
    "request_object_encryption_alg",
    "authorization_encrypted_response_alg",
    "introspection_encrypted_response_alg",
];

/// The size of a JWK's key, a modulus by its whole bytes: 0 for a curve nobody named, -1 for a key that is
/// neither RSA nor EC.
fn key_bits(key: &Json) -> i64 {
    match key["kty"].as_str() {
        Some("RSA") => {
            let Some(n) = key["n"].as_str() else {
                return -1;
            };
            let n = n.trim_end_matches('=');
            let url = base64::engine::general_purpose::URL_SAFE_NO_PAD;
            let bytes = url.decode(n).unwrap_or_default();
            let zeros = bytes.iter().take_while(|one| **one == 0).count();
            i64::try_from((bytes.len() - zeros) * 8).unwrap_or(0)
        }
        Some("EC") => match key["crv"].as_str() {
            Some("P-256" | "secp256k1") => 256,
            Some("P-384") => 384,
            Some("P-521") => 521,
            _ => 0,
        },
        _ => -1,
    }
}

struct Profile {
    id: String,
    advanced: bool,
    second: bool,
    attestation: bool,
}

impl Profile {
    fn refusal(
        &self,
        code: ErrorCode,
        error: &'static str,
        why: String,
    ) -> Unregistrable {
        let name = match self.id.as_str() {
            "1-advanced" => {
                "FAPI 1.0 Part 2: Advanced Security Profile (final)"
            }
            "2-security" => "FAPI 2.0 Security Profile (final)",
            "2-message-signing" => {
                "FAPI 2.0 Message Signing (final), over FAPI 2.0 Security \
                 Profile (final)"
            }
            _ => "FAPI 1.0 Part 1: Baseline Security Profile (final)",
        };
        Unregistrable {
            code,
            error,
            description: format!("{why} ({name}, oauth2.fapi={}).", self.id),
        }
    }

    fn methods(&self) -> Vec<&'static str> {
        let mut all = vec![
            "tls_client_auth",
            "self_signed_tls_client_auth",
            "private_key_jwt",
        ];
        if !self.advanced && !self.second {
            all.extend(["client_secret_jwt", "none"]);
        } else if self.second && self.attestation {
            all.extend([
                "attest_jwt_client_auth",
                "attest_jwt_client_auth_dpop",
            ]);
        }
        all
    }

    /// `advancedRegistrationProblem()`.
    fn algorithms(&self, meta: &Map<String, Json>) -> Option<Unregistrable> {
        let (types, types_from, algs, algs_from): (&[&str], _, &[&str], _) =
            if self.second {
                (
                    &["code"],
                    "FAPI 2.0 section 5.3.2.2 item 1",
                    &["PS256", "ES256", "EdDSA"],
                    "FAPI 2.0 section 5.4.1",
                )
            } else {
                (
                    &["code id_token", "code"],
                    "Part 2 section 5.2.2 item 2",
                    &["PS256", "ES256"],
                    "Part 2 section 8.6",
                )
            };
        let asked = meta.get("response_types").and_then(Json::as_array);
        let mut wrong: Vec<String> = asked
            .into_iter()
            .flatten()
            .map(|one| {
                let one = string_of(Some(one));
                let mut words: Vec<&str> = one.split_whitespace().collect();
                words.sort_unstable();
                words.join(" ")
            })
            .collect();
        wrong.retain(|one| !types.contains(&one.as_str()));
        if !wrong.is_empty() {
            let why = format!(
                "response_types {} is not one this profile allows; it allows \
                 {} ({types_from})",
                json!(wrong),
                types.join(" and ")
            );
            return Some(self.refusal(codes::STS_REG_0178, METADATA, why));
        }
        for name in SIGNING_ALG_MEMBERS {
            let alg = string_of(meta.get(name));
            if !alg.is_empty() && !algs.contains(&alg.as_str()) {
                let why = format!(
                    "{name} \"{alg}\" is not {} ({algs_from})",
                    algs.join(" or ")
                );
                return Some(self.refusal(codes::STS_REG_0177, METADATA, why));
            }
        }
        let name = ENCRYPTION_ALG_MEMBERS
            .iter()
            .find(|name| string_of(meta.get(**name)) == "RSA1_5")?;
        let why =
            format!("{name} \"RSA1_5\" may not be used (Part 2 section 8.6.1)");
        Some(self.refusal(codes::STS_REG_0177, METADATA, why))
    }

    fn allows(&self, uri: &str) -> bool {
        let loopback = ["localhost", "127.0.0.1", "[::1]"];
        js_url(uri).is_some_and(|url| {
            url.protocol == "https:"
                || (self.second
                    && url.protocol == "http:"
                    && loopback.contains(&url.hostname.as_str()))
        })
    }

    fn small_key(&self, meta: &Map<String, Json>) -> Option<Unregistrable> {
        let (min_ec, from) = if self.second {
            (FAPI2_MIN_EC_BITS, "FAPI 2.0 section 5.4.1 items 4-5")
        } else {
            (MIN_EC_BITS, "section 5.2.2 items 5-6")
        };
        let keys = meta.get("jwks")?.get("keys")?.as_array()?;
        keys.iter().find_map(|key| {
            let least = match key["kty"].as_str()? {
                "RSA" => MIN_RSA_BITS,
                "EC" => min_ec,
                _ => return None,
            };
            let bits = key_bits(key);
            if bits >= least {
                return None;
            }
            let kid = match string_of(key.get("kid")) {
                none if none.is_empty() => none,
                kid => format!("\"{kid}\" "),
            };
            let kty = string_of(key.get("kty"));
            let why = format!(
                "jwks key {kid}is {kty} of {bits} bits; RSA keys must be \
                 {MIN_RSA_BITS} bits or more and EC keys {min_ec} or more \
                 ({from})"
            );
            Some(self.refusal(codes::STS_REG_0175, METADATA, why))
        })
    }
}

/// `registrationRefusal()`: `None` where no profile is in force.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn registration_refusal(
    settings: &Settings,
    meta: &Map<String, Json>,
) -> Option<Unregistrable> {
    let id = crate::authorization_servers::fapi_profile(settings);
    if id.is_empty() {
        return None;
    }
    let attestation = settings.value_of("oauth2.fapiAllowClientAttestation");
    let profile = Profile {
        advanced: id == "1-advanced",
        second: id.starts_with("2-"),
        attestation: attestation.as_bool(),
        id,
    };
    let method = string_of(meta.get("token_endpoint_auth_method"));
    let methods = profile.methods();
    if !method.is_empty() && !methods.contains(&method.as_str()) {
        let from = match profile.advanced {
            true => "Part 2 section 5.2.2 items 14 and 16",
            false => "section 5.2.2 item 4",
        };
        let why = format!(
            "token_endpoint_auth_method \"{method}\" is not one a client of \
             this profile may use; it is one of {} ({from})",
            methods.join(", ")
        );
        return Some(profile.refusal(codes::STS_REG_0174, METADATA, why));
    }
    if string_of(meta.get("backchannel_token_delivery_mode")) == "push" {
        let why = "backchannel_token_delivery_mode \"push\" is not allowed \
                   under this profile; register poll or ping (FAPI-CIBA \
                   section 5.2.2 item 3)";
        let why = why.to_string();
        return Some(profile.refusal(codes::STS_REG_0198, METADATA, why));
    }
    if profile.advanced || profile.second {
        if let Some(problem) = profile.algorithms(meta) {
            return Some(problem);
        }
    }
    let uris = meta.get("redirect_uris").and_then(Json::as_array);
    let uris = uris.into_iter().flatten().map(|one| string_of(Some(one)));
    let plain: Vec<_> = uris.filter(|one| !profile.allows(one)).collect();
    if !plain.is_empty() {
        let why = format!(
            "every redirect URI must use the https scheme; {} does not \
             (section 5.2.2 item 20)",
            plain.join(", ")
        );
        let error = "invalid_redirect_uri";
        return Some(profile.refusal(codes::STS_REG_0176, error, why));
    }
    profile.small_key(meta)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_has_the_bytes_its_modulus_has() {
        let url = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let mut n = vec![0u8, 0xff];
        n.extend([1u8; 255]);
        let key = json!({ "kty": "RSA", "n": url.encode(&n) });
        assert_eq!(key_bits(&key), 2048);
        n.pop();
        let key = json!({ "kty": "RSA", "n": url.encode(&n) });
        assert_eq!(key_bits(&key), 2040);
        assert_eq!(key_bits(&json!({ "kty": "RSA" })), -1);
        assert_eq!(key_bits(&json!({ "kty": "EC", "crv": "P-192" })), 0);
        assert_eq!(key_bits(&json!({ "kty": "EC", "crv": "P-256" })), 256);
    }
}
