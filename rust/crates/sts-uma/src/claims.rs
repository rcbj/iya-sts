// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The claims a pushed ID Token brings (`UmaClaims.claimsFrom()`): what it
//! says of the person, and nothing of the token itself.

use std::collections::BTreeMap;

use serde_json::Value as Json;

/// The claims that are the token's own machinery.
const MACHINERY: [&str; 20] = [
    "iss",
    "sub",
    "aud",
    "exp",
    "iat",
    "nbf",
    "jti",
    "nonce",
    "azp",
    "at_hash",
    "c_hash",
    "s_hash",
    "auth_time",
    "acr",
    "amr",
    "sid",
    "typ",
    "cnf",
    "client_id",
    "scope",
];
const MAX_NAME: usize = 64;

/// The gathered claims: each one's values, as text.
pub type Claims = BTreeMap<String, Vec<String>>;

/// `/^[A-Za-z0-9_.:-]{1,64}$/`: a claim a policy can name.
/// A hot path, a look at one name: no span.
pub fn is_claim_name(name: &str) -> bool {
    (1..=MAX_NAME).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b))
}

fn said(value: &Json) -> Option<String> {
    match value {
        Json::String(text) => Some(text.clone()),
        Json::Number(n) => Some(n.to_string()),
        Json::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn values(value: &Json) -> Vec<String> {
    match value {
        Json::Array(all) => all.iter().filter_map(said).collect(),
        one => said(one).into_iter().collect(),
    }
}

/// `claimsFrom()`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn claims_from(token: &Json) -> Claims {
    let all = token.as_object().into_iter().flatten();
    all.filter(|(name, _)| {
        !MACHINERY.contains(&name.as_str()) && is_claim_name(name)
    })
    .map(|(name, value)| (name.clone(), values(value)))
    .filter(|(_, values)| !values.is_empty())
    .collect()
}

/// Those a row holds. A hot path (every ticket assessed): no span.
pub fn of_row(row: Option<&Json>) -> Claims {
    let all = row.and_then(Json::as_object).into_iter().flatten();
    all.map(|(name, value)| (name.clone(), values(value)))
        .collect()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn only_what_is_said_of_the_person_is_gathered() {
        let got = claims_from(&json!({
            "iss": "x", "sub": "y", "acr": "z", "email": "a@b.example",
            "groups": ["one", 2, { "no": 1 }], "age": 7, "vip": false,
            "nested": { "a": 1 }, "bad name": "x", "empty": [],
        }));
        let of = |all: &[&str]| -> Vec<String> {
            all.iter().map(|s| s.to_string()).collect()
        };
        assert_eq!(got["groups"], of(&["one", "2"]));
        assert_eq!(got["vip"], of(&["false"]));
        assert_eq!(
            got.keys().collect::<Vec<_>>(),
            ["age", "email", "groups", "vip"]
        );
    }
}
