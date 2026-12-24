// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What a FAPI profile asks of a client's registration document, whichever
//! way the client registers: at `/oauth2/register`, or through an OpenID
//! Federation.

use serde_json::{Map, Value as Json};
use sts_core::errors::{codes, ErrorCode};

use super::{Fapi, Refusal};
use crate::js::string_of;
use crate::registration_rules::{sorted_words, strings, text};

type Meta = Map<String, Json>;

/// `MIN_RSA_BITS`, `MIN_EC_BITS` and `FAPI2_MIN_EC_BITS`.
const MIN_RSA_BITS: i64 = 2048;
const MIN_EC_BITS: i64 = 160;
const FAPI2_MIN_EC_BITS: i64 = 224;

const METADATA: &str = "invalid_client_metadata";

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

/// `keyBits(jwk)`: -1 for a key whose size says nothing here.
fn key_bits(jwk: &Json) -> i64 {
    match (jwk["kty"].as_str(), jwk["n"].as_str()) {
        (Some("RSA"), Some(n)) => {
            let bytes = crate::js::node_base64url(n);
            let zeros = bytes.iter().take_while(|b| **b == 0).count();
            i64::try_from((bytes.len() - zeros) * 8).unwrap_or(i64::MAX)
        }
        (Some("EC"), _) => match jwk["crv"].as_str() {
            Some("P-256" | "secp256k1") => 256,
            Some("P-384") => 384,
            Some("P-521") => 521,
            _ => 0,
        },
        _ => -1,
    }
}

impl Fapi<'_> {
    /// `registrationRefusal()`: `None` where no profile is in force.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn registration_refusal(&self, meta: &Meta) -> Option<Refusal> {
        if !self.enabled() {
            return None;
        }
        let method = text(meta, "token_endpoint_auth_method");
        let methods = self.methods();
        if !method.is_empty() && !methods.contains(&method.as_str()) {
            let section = if self.advanced() {
                "Part 2 section 5.2.2 items 14 and 16"
            } else {
                "section 5.2.2 item 4"
            };
            return self.refusal(
                codes::STS_REG_0174,
                METADATA,
                format!(
                    "token_endpoint_auth_method \"{method}\" is not one a \
                     client of this profile may use; it is one of {} \
                     ({section})",
                    methods.join(", ")
                ),
            );
        }
        if text(meta, "backchannel_token_delivery_mode") == "push" {
            return self.refusal(
                codes::STS_REG_0198,
                METADATA,
                "backchannel_token_delivery_mode \"push\" is not allowed \
                 under this profile; register poll or ping (FAPI-CIBA section \
                 5.2.2 item 3)"
                    .to_string(),
            );
        }
        if self.advanced() || self.second() {
            if let Some((code, why)) =
                Self::advanced_problem(meta, self.second())
            {
                return self.refusal(code, METADATA, why);
            }
        }
        let mut plain = strings(meta, "redirect_uris");
        plain.retain(|uri| !self.redirect_allowed(uri));
        if !plain.is_empty() {
            return self.refusal(
                codes::STS_REG_0176,
                "invalid_redirect_uri",
                format!(
                    "every redirect URI must use the https scheme; {} does \
                     not (section 5.2.2 item 20)",
                    plain.join(", ")
                ),
            );
        }
        self.small_key(meta)
    }

    fn small_key(&self, meta: &Meta) -> Option<Refusal> {
        let (least, section) = if self.second() {
            (FAPI2_MIN_EC_BITS, "FAPI 2.0 section 5.4.1 items 4-5")
        } else {
            (MIN_EC_BITS, "section 5.2.2 items 5-6")
        };
        let keys = meta.get("jwks")?.get("keys")?.as_array()?;
        keys.iter().find_map(|key| {
            let bits = key_bits(key);
            let small = (key["kty"] == "RSA" && bits < MIN_RSA_BITS)
                || (key["kty"] == "EC" && bits < least);
            if !small {
                return None;
            }
            let kid = match string_of(key.get("kid")) {
                kid if kid.is_empty() => kid,
                kid => format!("\"{kid}\" "),
            };
            self.refusal(
                codes::STS_REG_0175,
                METADATA,
                format!(
                    "jwks key {kid}is {} of {bits} bits; RSA keys must be \
                     {MIN_RSA_BITS} bits or more and EC keys {least} or more \
                     ({section})",
                    string_of(key.get("kty"))
                ),
            )
        })
    }

    // `advancedRegistrationProblem()`: FAPI 1.0 Advanced and FAPI 2.0.
    fn advanced_problem(
        meta: &Meta,
        second: bool,
    ) -> Option<(ErrorCode, String)> {
        let (types, algs): (&[&str], &[&str]) = if second {
            (&["code"], &["PS256", "ES256", "EdDSA"])
        } else {
            (&["code id_token", "code"], &["PS256", "ES256"])
        };
        let mut bad: Vec<String> = strings(meta, "response_types")
            .iter()
            .map(|one| sorted_words(one))
            .collect();
        bad.retain(|one| !types.contains(&one.as_str()));
        if !bad.is_empty() {
            return Some((
                codes::STS_REG_0178,
                format!(
                    "response_types {} is not one this profile allows; it \
                     allows {} ({})",
                    Json::from(bad),
                    types.join(" and "),
                    if second {
                        "FAPI 2.0 section 5.3.2.2 item 1"
                    } else {
                        "Part 2 section 5.2.2 item 2"
                    }
                ),
            ));
        }
        for member in SIGNING_ALG_MEMBERS {
            let value = text(meta, member);
            if !value.is_empty() && !algs.contains(&value.as_str()) {
                return Some((
                    codes::STS_REG_0177,
                    format!(
                        "{member} \"{value}\" is not {} ({})",
                        algs.join(" or "),
                        if second {
                            "FAPI 2.0 section 5.4.1"
                        } else {
                            "Part 2 section 8.6"
                        }
                    ),
                ));
            }
        }
        ENCRYPTION_ALG_MEMBERS
            .into_iter()
            .find(|member| text(meta, member) == "RSA1_5")
            .map(|member| {
                (
                    codes::STS_REG_0177,
                    format!(
                        "{member} \"RSA1_5\" may not be used (Part 2 section \
                         8.6.1)"
                    ),
                )
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_key_is_measured_without_its_leading_zeros() {
        let of = |bytes: &[u8]| {
            key_bits(&json!({ "kty": "RSA",
                              "n": sts_crypto::b64::encode(bytes) }))
        };
        assert_eq!(of(&[0, 1, 1]), 16);
        assert_eq!(of(&[]), 0);
        assert_eq!(key_bits(&json!({ "kty": "OKP" })), -1);
        assert_eq!(key_bits(&json!({ "kty": "EC", "crv": "P-192" })), 0);
    }
}
