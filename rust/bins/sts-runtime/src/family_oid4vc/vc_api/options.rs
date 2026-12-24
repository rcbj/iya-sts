// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `optionsOf()`: what `options` may hold at each endpoint, and what each
//! must be. An option an endpoint does not read is refused: an ignored
//! `challenge` would leave a caller believing it was checked.

use serde_json::{Map, Value as Json};
use sts_oid4vc::js::{self, Zone};

pub const ISSUE: &[&str] = &[
    "credentialStatus",
    "mandatoryPointers",
    "created",
    "disclosurePaths",
];
pub const PROVE: &[&str] = &["challenge", "domain", "disclosurePaths"];
pub const DERIVE: &[&str] = &["selectivePointers"];
pub const VERIFY_CREDENTIAL: &[&str] = &["checks", "verificationMethod"];
pub const VERIFY_PRESENTATION: &[&str] =
    &["checks", "challenge", "domain", "verificationMethod"];

/// The members of a key no caller may send here.
const PRIVATE_MEMBERS: [&str; 11] = [
    "d",
    "p",
    "q",
    "dp",
    "dq",
    "qi",
    "k",
    "secretKeyJwk",
    "privateKeyJwk",
    "privateKeyMultibase",
    "secretKeyMultibase",
];

fn units(text: &str) -> usize {
    text.encode_utf16().count()
}

fn is_string_list(value: &Json) -> bool {
    value.as_array().is_some_and(|list| {
        list.len() <= 256
            && list
                .iter()
                .all(|one| one.as_str().is_some_and(|t| units(t) <= 1024))
    })
}

fn is_short_string(value: &Json) -> bool {
    value
        .as_str()
        .is_some_and(|text| (1..=2048).contains(&units(text)))
}

fn is_date_time(value: &Json) -> bool {
    value.as_str().is_some_and(|text| {
        !text.starts_with('-') && js::date_time(text, Zone::Required).is_some()
    })
}

fn is_status_option(value: &Json) -> bool {
    value.as_object().is_some_and(|map| {
        map.get("type")
            .is_some_and(|t| t == "BitstringStatusListEntry")
            && map
                .keys()
                .all(|name| name == "type" || name == "statusPurpose")
            && map
                .get("statusPurpose")
                .is_none_or(|p| p == "revocation" || p == "suspension")
    })
}

fn is_public(map: &Map<String, Json>) -> bool {
    PRIVATE_MEMBERS.iter().all(|name| !map.contains_key(*name))
}

fn is_public_method(value: &Json) -> bool {
    if let Some(text) = value.as_str() {
        return (text.starts_with("did:key:") || text.starts_with("did:jwk:"))
            && units(text) <= 4096;
    }
    value.as_object().is_some_and(|map| {
        is_public(map)
            && map
                .get("publicKeyJwk")
                .is_none_or(|jwk| jwk.as_object().is_some_and(is_public))
    })
}

/// `OPTION_SHAPES` and `OPTION_WORDS`: whether a value may stand, and what
/// it must be.
fn shape(name: &str, value: &Json) -> (bool, &'static str) {
    const POINTERS: &str = "an array of JSON pointers";
    match name {
        "credentialStatus" => (
            is_status_option(value),
            "{ \"type\": \"BitstringStatusListEntry\", \"statusPurpose\"?: \
             \"revocation\" | \"suspension\" }",
        ),
        "mandatoryPointers" | "selectivePointers" => {
            (is_string_list(value), POINTERS)
        }
        "disclosurePaths" => (is_string_list(value), "an array of claim paths"),
        "checks" => (is_string_list(value), "an array of check names"),
        "created" => (
            is_date_time(value),
            "an XML Schema dateTime with a time zone",
        ),
        "challenge" | "domain" => {
            (is_short_string(value), "a non-empty string")
        }
        "verificationMethod" => (
            is_public_method(value),
            "a did:key or did:jwk URL, or an object carrying a public \
             publicKeyJwk and no private member",
        ),
        _ => (false, "one this service reads"),
    }
}

/// The `options` of a request, or why they are refused.
#[tracing::instrument(level = "debug", skip(body))]
pub fn read(
    body: &Json,
    allowed: &[&str],
) -> Result<Map<String, Json>, String> {
    let Some(options) = body.get("options") else {
        return Ok(Map::new());
    };
    let Some(options) = options.as_object() else {
        return Err("options must be a JSON object".to_string());
    };
    for (name, value) in options {
        if !allowed.contains(&name.as_str()) {
            return Err(format!(
                "this endpoint does not understand the option {}; it reads {}",
                js::js_string(name),
                allowed.join(", ")
            ));
        }
        let (fits, words) = shape(name, value);
        if !fits {
            return Err(format!("options.{name} must be {words}"));
        }
    }
    Ok(options.clone())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn an_option_is_known_to_its_endpoint_and_of_its_shape() {
        let ask = |options: Json, allowed| {
            read(&json!({ "options": options }), allowed).map(|_| ())
        };
        assert_eq!(read(&json!({}), ISSUE), Ok(Map::new()));
        assert_eq!(ask(json!({ "challenge": "c" }), PROVE), Ok(()));
        let unknown = ask(json!({ "challenge": "c" }), ISSUE).unwrap_err();
        assert!(unknown.contains("the option \"challenge\"; it reads"));
        for (options, allowed) in [
            (json!([]), ISSUE),
            (json!(null), ISSUE),
            (json!({ "created": "yesterday" }), ISSUE),
            (json!({ "created": "2026-01-01T00:00:00" }), ISSUE),
            (json!({ "mandatoryPointers": [1] }), ISSUE),
            (json!({ "credentialStatus": { "type": "Other" } }), ISSUE),
            (json!({ "challenge": "" }), PROVE),
            (
                json!({ "verificationMethod": "did:web:x" }),
                VERIFY_CREDENTIAL,
            ),
            (
                json!({ "verificationMethod":
                         { "publicKeyJwk": { "d": "x" } } }),
                VERIFY_CREDENTIAL,
            ),
        ] {
            assert!(ask(options.clone(), allowed).is_err(), "{options}");
        }
    }
}
