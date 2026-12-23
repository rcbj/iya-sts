// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What a security profile refuses to REGISTER a client for, and the shape
//! of a registration document.
//!
//! `bcp.checkClientRegistration()` with the two stricter profiles it asks
//! (`oauth21.registrationRefusal()`, `fapi.registrationRefusal()`), the
//! model's member types (`registrationTypeProblem()`) and
//! `validation.checkDocument()`. A client registered for what the
//! authorization endpoint will refuse holds a permission nobody honours, so
//! it is told at once.

use serde_json::{Map, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_registers::applications::MetadataRefusal;

use crate::js::string_of;
use crate::reports::Reports;

/// `JSON_MAX_DEPTH` and `JSON_MAX_KEYS`.
const MAX_DEPTH: usize = 12;
const MAX_KEYS: usize = 4096;
const POLLUTING: [&str; 3] = ["__proto__", "constructor", "prototype"];

/// `MIN_RSA_BITS`, `MIN_EC_BITS` and `FAPI2_MIN_EC_BITS`.
const MIN_RSA_BITS: i64 = 2048;
const MIN_EC_BITS: i64 = 160;
const FAPI2_MIN_EC_BITS: i64 = 224;

const METADATA: &str = "invalid_client_metadata";
const REDIRECT: &str = "invalid_redirect_uri";

const BASELINE_METHODS: [&str; 5] = [
    "tls_client_auth",
    "self_signed_tls_client_auth",
    "private_key_jwt",
    "client_secret_jwt",
    "none",
];
const ADVANCED_METHODS: [&str; 3] = [
    "tls_client_auth",
    "self_signed_tls_client_auth",
    "private_key_jwt",
];
const ATTESTATION_METHODS: [&str; 2] =
    ["attest_jwt_client_auth", "attest_jwt_client_auth_dpop"];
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

type Meta = Map<String, Json>;

fn refused(
    code: ErrorCode,
    error: &'static str,
    description: String,
) -> Option<MetadataRefusal> {
    Some(MetadataRefusal {
        code,
        error,
        description,
    })
}

// A member's array as strings, and nothing where it is not an array.
fn strings(meta: &Meta, name: &str) -> Vec<String> {
    let held = meta.get(name).and_then(Json::as_array);
    held.into_iter()
        .flatten()
        .map(|one| string_of(Some(one)))
        .collect()
}

fn text(meta: &Meta, name: &str) -> String {
    string_of(meta.get(name))
}

fn has(list: &[String], one: &str) -> bool {
    list.iter().any(|held| held == one)
}

// A response type's words, sorted: the order they are written in means
// nothing.
fn sorted_words(value: &str) -> String {
    let mut words: Vec<&str> = value.split_whitespace().collect();
    words.sort_unstable();
    words.join(" ")
}

/// `validation.checkDocument(value, where)`: how deep and how large a
/// document may be, and the names it may not use.
#[tracing::instrument(level = "debug", skip(document))]
pub fn check_document(document: &Meta, what: &str) -> Result<(), String> {
    // The reader before this one bounds a document's depth too, so the
    // recursion is bounded twice over.
    fn members(
        map: &Meta,
        depth: usize,
        path: &str,
        keys: &mut usize,
        what: &str,
    ) -> Result<(), String> {
        for (name, value) in map {
            *keys += 1;
            if *keys > MAX_KEYS {
                return Err(format!(
                    "the {what} carries more than {MAX_KEYS} members."
                ));
            }
            if POLLUTING.contains(&name.as_str()) {
                let under = if path.is_empty() {
                    String::new()
                } else {
                    format!(" under \"{path}\"")
                };
                return Err(format!(
                    "the {what} carries a member named \"{name}\"{under}. It \
                     is a property of every object in javascript, and a \
                     document that sets it is not describing anything this \
                     service offers."
                ));
            }
            let deeper = if path.is_empty() {
                name.clone()
            } else {
                format!("{path}.{name}")
            };
            walk(value, depth + 1, &deeper, keys, what)?;
        }
        Ok(())
    }
    fn walk(
        node: &Json,
        depth: usize,
        path: &str,
        keys: &mut usize,
        what: &str,
    ) -> Result<(), String> {
        if depth > MAX_DEPTH {
            return Err(format!(
                "the {what} is nested more than {MAX_DEPTH} levels deep. \
                 Nothing this service accepts is, and what reads it next \
                 would recurse as far as the document says."
            ));
        }
        match node {
            Json::Array(items) => items
                .iter()
                .try_for_each(|one| walk(one, depth + 1, path, keys, what)),
            Json::Object(map) => members(map, depth, path, keys, what),
            _ => Ok(()),
        }
    }
    members(document, 0, "", &mut 0, what)
}

/// `OAuthModel.fits()`.
fn fits(value: &Json, types: &[&str]) -> bool {
    types.iter().any(|kind| match *kind {
        "any" => true,
        "array" => value.is_array(),
        "object" => value.is_object(),
        "string" => value.is_string(),
        "boolean" => value.is_boolean(),
        "number" => value.is_number(),
        "integer" => {
            value.as_i64().is_some()
                || value.as_u64().is_some()
                || value.as_f64().is_some_and(|n| n.fract() == 0.0)
        }
        _ => false,
    })
}

/// `OAuthModel.typeWords()`.
fn type_words(types: &[&str]) -> String {
    let words: Vec<String> = types
        .iter()
        .map(|kind| match kind.chars().next() {
            _ if *kind == "any" => "any value".to_string(),
            Some('a' | 'e' | 'i' | 'o' | 'u') => format!("an {kind}"),
            _ => format!("a {kind}"),
        })
        .collect();
    words.join(" or ")
}

fn names(member: &Json, list: &str) -> Vec<&'static str> {
    // The model is compiled in: what is read out of it lives as long.
    const KINDS: [&str; 7] = [
        "any", "array", "object", "string", "boolean", "number", "integer",
    ];
    let held = member[list].as_array();
    held.into_iter()
        .flatten()
        .filter_map(|one| KINDS.into_iter().find(|kind| one == kind))
        .collect()
}

/// `registrationTypeProblem()`: every member of the JSON type RFC 7591
/// section 2 gives it.
#[tracing::instrument(level = "debug", skip_all)]
pub fn type_problem(meta: &Meta) -> Option<MetadataRefusal> {
    let sets = crate::model::model()["members"].as_array();
    let set = sets
        .into_iter()
        .flatten()
        .find(|set| set["id"] == "registration-request");
    let Some(members) = set.and_then(|set| set["list"].as_array()) else {
        // A build without its model checks nothing, so it registers nobody.
        return refused(
            codes::STS_OAUTH_1007,
            METADATA,
            "RFC 7591 section 2: the document's members could not be checked."
                .to_string(),
        );
    };
    let mut problems = Vec::new();
    for member in members {
        let name = member["name"].as_str().unwrap_or_default();
        let Some(value) = meta.get(name) else {
            continue;
        };
        let types = names(member, "types");
        if !fits(value, &types) {
            problems.push(format!("{name} must be {}", type_words(&types)));
            continue;
        }
        let items = names(member, "items");
        let odd = |list: &Vec<Json>| list.iter().any(|one| !fits(one, &items));
        if !items.is_empty() && value.as_array().is_some_and(odd) {
            problems.push(format!(
                "every member of {name} must be {}",
                type_words(&items)
            ));
        }
    }
    if problems.is_empty() {
        return None;
    }
    refused(
        codes::STS_OAUTH_1007,
        METADATA,
        format!("RFC 7591 section 2: {}.", problems.join("; ")),
    )
}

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

fn is_loopback(host: &str) -> bool {
    ["127.0.0.1", "::1", "[::1]", "localhost"].contains(&host)
}

impl Reports<'_> {
    /// `bcp.checkClientRegistration(metadata)`: what the profile in force
    /// refuses to register, or `None`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn registration_refusal(&self, meta: &Meta) -> Option<MetadataRefusal> {
        if !self.bcp_enabled() {
            return None;
        }
        let grants = strings(meta, "grant_types");
        if has(&grants, "password") {
            return refused(
                codes::STS_OAUTH_0132,
                METADATA,
                "RFC 9700 section 2.4: the resource owner password \
                 credentials grant MUST NOT be used, so this server will not \
                 register a client for it. It hands the End-User's password \
                 to the client, it cannot carry a second factor — no \
                 WebAuthn, no step-up, nothing a browser does — and there is \
                 no way to make it safe. Register for authorization_code and \
                 use PKCE."
                    .to_string(),
            );
        }
        self.implicit_refusal(&grants, &strings(meta, "response_types"))
            .or_else(|| self.confidential_refusal(meta, &grants))
            .or_else(|| self.oauth21_refusal(meta, &grants))
            .or_else(|| self.fapi_refusal(meta))
            .or_else(|| Self::redirect_refusal(&strings(meta, "redirect_uris")))
    }

    // RFC 9700 section 2.1.2, and what a client may enable for itself.
    fn implicit_refusal(
        &self,
        grants: &[String],
        responses: &[String],
    ) -> Option<MetadataRefusal> {
        let holds =
            |one: &str, word: &str| one.split_whitespace().any(|w| w == word);
        let with_token: Vec<&String> =
            responses.iter().filter(|one| holds(one, "token")).collect();
        let waived = self.implicit_waived();
        let token_free = responses
            .iter()
            .any(|one| holds(one, "id_token") && !holds(one, "token"));
        if has(grants, "implicit")
            && !waived
            && (!token_free || !with_token.is_empty())
        {
            return refused(
                codes::STS_OAUTH_0133,
                METADATA,
                "RFC 9700 section 2.1.2: the implicit grant issues an access \
                 token from the authorization endpoint, where it travels \
                 through the browser and lands in history, logs and \
                 referrers. This server refuses those response types, so it \
                 registers the implicit grant only beside `id_token` or `code \
                 id_token`, which issue no access token there and are what \
                 RFC 7591 section 2.1 pairs it with. Register for \
                 authorization_code, or for one of those response types."
                    .to_string(),
            );
        }
        let quoted = |list: &[String]| format!("\"{}\"", list.join("\", \""));
        if with_token.is_empty() {
            return None;
        }
        if !waived {
            let named: Vec<String> = with_token.into_iter().cloned().collect();
            return refused(
                codes::STS_OAUTH_0134,
                METADATA,
                format!(
                    "RFC 9700 section 2.1.2: a response type that issues an \
                     access token from the authorization endpoint is refused \
                     there, so it is refused here — registering for {} would \
                     record a permission this server will never honour. \
                     `code` and `code id_token` issue no access token from \
                     that endpoint and are registrable.",
                    quoted(&named)
                ),
            );
        }
        let own = self.dynamic_types();
        let mut outside: Vec<String> = Vec::new();
        for one in with_token {
            let one = sorted_words(one);
            if !own.contains(&one) && !outside.contains(&one) {
                outside.push(one);
            }
        }
        if outside.is_empty() {
            return None;
        }
        let enabled = if own.is_empty() {
            "none of them".to_string()
        } else {
            quoted(&own)
        };
        refused(
            codes::STS_OAUTH_0999,
            METADATA,
            format!(
                "RFC 9700 section 2.1.2: this realm allows the response types \
                 that issue an access token from the authorization endpoint \
                 only to applications that have them enabled, and a client \
                 registering itself may enable only {enabled} \
                 (oauth2.dynamicRegistrationTokenResponseTypes). {} is not on \
                 that list; ask an administrator to enable it on the \
                 application, or register for `code`.",
                quoted(&outside)
            ),
        )
    }

    // RFC 6749 section 4.4 in product mode.
    fn confidential_refusal(
        &self,
        meta: &Meta,
        grants: &[String],
    ) -> Option<MetadataRefusal> {
        if !self.mode.requires_confidential_client_authentication()
            || text(meta, "token_endpoint_auth_method").trim() != "none"
            || !has(grants, "client_credentials")
        {
            return None;
        }
        refused(
            codes::STS_OAUTH_0552,
            METADATA,
            "RFC 6749 section 4.4: the client credentials grant is for a \
             client that HAS credentials, and this registration asks for it \
             with token_endpoint_auth_method=\"none\". In product mode a \
             public client may register for the authorization code and \
             refresh grants; declare a confidential \
             token_endpoint_auth_method to use the client credentials grant."
                .to_string(),
        )
    }

    // `oauth21.registrationRefusal()`.
    fn oauth21_refusal(
        &self,
        meta: &Meta,
        grants: &[String],
    ) -> Option<MetadataRefusal> {
        if !self.oauth21() {
            return None;
        }
        let said = |(code, description)| refused(code, METADATA, description);
        let method = text(meta, "token_endpoint_auth_method");
        if method == "saml2_bearer" {
            return said(crate::oauth21::saml_registration_refusal());
        }
        if has(grants, "client_credentials") && method == "none" {
            return said(crate::oauth21::public_client_credentials_refusal());
        }
        None
    }

    // `fapi.registrationRefusal()`.
    fn fapi_refusal(&self, meta: &Meta) -> Option<MetadataRefusal> {
        let profile = self.fapi();
        if profile.is_empty() {
            return None;
        }
        let advanced = profile == "1-advanced";
        let second = self.forbids_rotation();
        let name = match profile.as_str() {
            "1-advanced" => {
                "FAPI 1.0 Part 2: Advanced Security Profile (final)"
            }
            "2-message-signing" => {
                "FAPI 2.0 Message Signing (final), over FAPI 2.0 Security \
                 Profile (final)"
            }
            "2-security" => "FAPI 2.0 Security Profile (final)",
            _ => "FAPI 1.0 Part 1: Baseline Security Profile (final)",
        };
        let said = |code, error, why: String| {
            refused(
                code,
                error,
                format!("{why} ({name}, oauth2.fapi={profile})."),
            )
        };
        let method = text(meta, "token_endpoint_auth_method");
        let mut methods: Vec<&str> = if advanced || second {
            ADVANCED_METHODS.to_vec()
        } else {
            BASELINE_METHODS.to_vec()
        };
        if second && self.flag("oauth2.fapiAllowClientAttestation") {
            methods.extend(ATTESTATION_METHODS);
        }
        if !method.is_empty() && !methods.contains(&method.as_str()) {
            return said(
                codes::STS_REG_0174,
                METADATA,
                format!(
                    "token_endpoint_auth_method \"{method}\" is not one a \
                     client of this profile may use; it is one of {} ({})",
                    methods.join(", "),
                    if advanced {
                        "Part 2 section 5.2.2 items 14 and 16"
                    } else {
                        "section 5.2.2 item 4"
                    }
                ),
            );
        }
        if text(meta, "backchannel_token_delivery_mode") == "push" {
            return said(
                codes::STS_REG_0198,
                METADATA,
                "backchannel_token_delivery_mode \"push\" is not allowed \
                 under this profile; register poll or ping (FAPI-CIBA section \
                 5.2.2 item 3)"
                    .to_string(),
            );
        }
        if advanced || second {
            if let Some((code, why)) = Self::advanced_problem(meta, second) {
                return said(code, METADATA, why);
            }
        }
        let allowed = |uri: &String| {
            url::Url::parse(uri).is_ok_and(|url| {
                let loopback = ["localhost", "127.0.0.1", "[::1]"]
                    .contains(&url.host_str().unwrap_or_default());
                url.scheme() == "https"
                    || (second && url.scheme() == "http" && loopback)
            })
        };
        let mut plain = strings(meta, "redirect_uris");
        plain.retain(|uri| !allowed(uri));
        if !plain.is_empty() {
            return said(
                codes::STS_REG_0176,
                REDIRECT,
                format!(
                    "every redirect URI must use the https scheme; {} does \
                     not (section 5.2.2 item 20)",
                    plain.join(", ")
                ),
            );
        }
        let keys = meta.get("jwks").and_then(|set| set["keys"].as_array());
        let least = if second {
            FAPI2_MIN_EC_BITS
        } else {
            MIN_EC_BITS
        };
        for key in keys.into_iter().flatten() {
            let bits = key_bits(key);
            let small = (key["kty"] == "RSA" && bits < MIN_RSA_BITS)
                || (key["kty"] == "EC" && bits < least);
            if small {
                let kid = match string_of(key.get("kid")) {
                    kid if kid.is_empty() => kid,
                    kid => format!("\"{kid}\" "),
                };
                return said(
                    codes::STS_REG_0175,
                    METADATA,
                    format!(
                        "jwks key {kid}is {} of {bits} bits; RSA keys must be \
                         {MIN_RSA_BITS} bits or more and EC keys {least} or \
                         more ({})",
                        string_of(key.get("kty")),
                        if second {
                            "FAPI 2.0 section 5.4.1 items 4-5"
                        } else {
                            "section 5.2.2 items 5-6"
                        }
                    ),
                );
            }
        }
        None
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

    // RFC 9700 sections 2.1 and 2.6.
    fn redirect_refusal(uris: &[String]) -> Option<MetadataRefusal> {
        uris.iter().find_map(|uri| {
            let Ok(parsed) = url::Url::parse(uri) else {
                return refused(
                    codes::STS_OAUTH_0135,
                    REDIRECT,
                    format!(
                        "RFC 9700 section 2.1: a redirect URI must be an \
                         absolute URI. \"{uri}\" is not one."
                    ),
                );
            };
            if parsed.scheme() != "http"
                || is_loopback(parsed.host_str().unwrap_or_default())
            {
                return None;
            }
            refused(
                codes::STS_OAUTH_0136,
                REDIRECT,
                format!(
                    "RFC 9700 section 2.6: an authorization server must not \
                     allow a redirect URI using the http scheme, except for a \
                     native application redirecting to a loopback address. \
                     \"{uri}\" is neither, and registering it would record a \
                     URI the authorization endpoint would then refuse."
                ),
            )
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use serde_json::json;

    fn meta(value: Json) -> Meta {
        value.as_object().unwrap().clone()
    }

    #[test]
    fn a_document_is_bounded_and_sets_no_property_of_every_object() {
        let mut deep = json!("end");
        for _ in 0..14 {
            deep = json!([deep]);
        }
        let deep = check_document(&meta(json!({ "a": deep })), "registration");
        assert!(deep.unwrap_err().contains("more than 12 levels"));
        let named = meta(json!({ "jwks": { "__proto__": 1 } }));
        let why = check_document(&named, "registration").unwrap_err();
        assert!(why.contains("\"__proto__\" under \"jwks\""));
        assert!(check_document(&meta(json!({ "a": [1] })), "x").is_ok());
    }

    #[test]
    fn a_member_of_the_wrong_type_is_named() {
        let why = type_problem(&meta(json!({
            "redirect_uris": ["https://rp.example/cb", 7], "scope": ["a"],
            "a_member_nobody_defined": 5,
        })));
        let why = why.unwrap();
        assert_eq!(why.code, codes::STS_OAUTH_1007);
        assert_eq!(
            why.description,
            "RFC 7591 section 2: every member of redirect_uris must be a \
             string; scope must be a string."
        );
        assert!(type_problem(&meta(json!({ "scope": "a" }))).is_none());
    }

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

    #[test]
    fn http_is_registered_for_a_loopback_address_only() {
        let of = |uri: &str| {
            Reports::redirect_refusal(&[uri.to_string()]).map(|r| r.code)
        };
        assert_eq!(of("https://rp.example/cb"), None);
        assert_eq!(of("http://127.0.0.1:9/cb"), None);
        assert_eq!(of("http://[::1]/cb"), None);
        assert_eq!(of("http://rp.example/cb"), Some(codes::STS_OAUTH_0136));
        assert_eq!(of("/cb"), Some(codes::STS_OAUTH_0135));
    }
}
