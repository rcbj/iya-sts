// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A resource description (Federated Authorization section 3.1): what a
//! resource server says of a resource it registers.

use serde_json::{json, Map, Value as Json};
use sts_core::errors::codes;

use crate::js;
use crate::properties::{
    MAX_DESCRIPTION_LENGTH, MAX_ICON_URI_LENGTH, MAX_NAME_LENGTH,
    MAX_SCOPE_LENGTH, MAX_TYPE_LENGTH,
};
use crate::refusal::Refusal;

/// The members beside the scopes, and how long each may be.
const TEXTS: [(&str, usize); 4] = [
    ("name", MAX_NAME_LENGTH),
    ("type", MAX_TYPE_LENGTH),
    ("description", MAX_DESCRIPTION_LENGTH),
    ("icon_uri", MAX_ICON_URI_LENGTH),
];

fn refuse(code: sts_core::errors::ErrorCode, why: String) -> Refusal {
    Refusal::new(400, code, "invalid_request", why)
}

fn scopes_of(given: &Json, most: usize) -> Result<Vec<String>, Refusal> {
    let all = given["resource_scopes"].as_array();
    let Some(all) = all.filter(|all| !all.is_empty()) else {
        return Err(refuse(
            codes::STS_UMA_0111,
            "resource_scopes is required: a non-empty array of scope strings."
                .to_string(),
        ));
    };
    let mut unique: Vec<String> = Vec::new();
    for one in all {
        let scope = one.as_str().filter(|s| {
            js::length(s) <= MAX_SCOPE_LENGTH && js::is_printable(s)
        });
        let Some(scope) = scope else {
            return Err(refuse(
                codes::STS_UMA_0111,
                format!(
                    "Every member of resource_scopes is a printable string \
                     of at most {MAX_SCOPE_LENGTH} characters."
                ),
            ));
        };
        if !unique.iter().any(|held| held == scope) {
            unique.push(scope.to_string());
        }
    }
    if unique.len() > most {
        return Err(refuse(
            codes::STS_UMA_0112,
            format!(
                "resource_scopes carries {} scopes, and this realm takes at \
                 most {most} (uma.maxResourceScopes).",
                unique.len()
            ),
        ));
    }
    Ok(unique)
}

fn is_icon(text: &str) -> bool {
    url::Url::parse(text).is_ok_and(|url| {
        url.scheme() == "https"
            && url.username().is_empty()
            && url.password().is_none_or(str::is_empty)
    })
}

/// `readDescription()`: the members kept of what was sent, `None` for a body
/// that is no JSON.
#[tracing::instrument(level = "debug", skip_all)]
pub fn read(
    body: Option<&Json>,
    most_scopes: usize,
) -> Result<Map<String, Json>, Refusal> {
    let Some(given) = body.filter(|body| body.is_object()) else {
        return Err(refuse(
            codes::STS_UMA_0110,
            "A resource description is a JSON object.".to_string(),
        ));
    };
    let scopes = scopes_of(given, most_scopes)?;
    let mut out = Map::new();
    out.insert("resource_scopes".to_string(), json!(scopes));
    for (name, most) in TEXTS {
        let value = &given[name];
        if value.is_null() {
            continue;
        }
        let shown = |text: &str| text.replace(['\r', '\n', '\t'], " ");
        let text = value.as_str().filter(|text| {
            js::length(text) <= most
                && (text.is_empty() || js::is_printable(&shown(text)))
        });
        let Some(text) = text else {
            return Err(refuse(
                codes::STS_UMA_0113,
                format!(
                    "{name} is a printable string of at most {most} \
                     characters."
                ),
            ));
        };
        if text.is_empty() {
            continue;
        }
        if name == "icon_uri" && !is_icon(text) {
            return Err(refuse(
                codes::STS_UMA_0113,
                "icon_uri is an https URL with no user information."
                    .to_string(),
            ));
        }
        out.insert(name.to_string(), json!(text));
    }
    Ok(out)
}

/// `UmaSurface.describe()`: a registered resource as it is read back.
#[tracing::instrument(level = "debug", skip_all)]
pub fn describe(row: &Json) -> Json {
    let mut out = json!({
        "_id": row["_id"],
        "resource_scopes": row["resource_scopes"].as_array().cloned()
            .unwrap_or_default(),
    });
    for (name, _) in TEXTS {
        let text = js::member(row, name);
        if !text.is_empty() {
            out[name] = json!(text);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // tests

    use super::*;

    fn code(body: Json) -> &'static str {
        read(Some(&body), 3).unwrap_err().code.as_str()
    }

    #[test]
    fn a_description_is_an_object_with_scopes() {
        assert_eq!(read(None, 3).unwrap_err().code, codes::STS_UMA_0110);
        assert_eq!(code(json!([])), "STS-UMA-0110");
        assert_eq!(code(json!({})), "STS-UMA-0111");
        assert_eq!(code(json!({ "resource_scopes": [] })), "STS-UMA-0111");
        for bad in [json!(""), json!(7), json!("a\nb"), json!("x".repeat(257))]
        {
            let body = json!({ "resource_scopes": ["ok", bad] });
            assert_eq!(code(body), "STS-UMA-0111");
        }
        let many = json!({ "resource_scopes": ["a", "b", "c", "d"] });
        assert_eq!(code(many), "STS-UMA-0112");
    }

    #[test]
    fn a_scope_named_twice_is_one_scope() {
        let body = json!({ "resource_scopes": ["a", "b", "a", "b", "a"] });
        let kept = read(Some(&body), 2).unwrap();
        assert_eq!(kept["resource_scopes"], json!(["a", "b"]));
    }

    #[test]
    fn the_other_members_are_bounded_and_an_icon_is_a_plain_https_url() {
        let with = |name: &str, value: Json| {
            let mut body = json!({ "resource_scopes": ["a"] });
            body[name] = value;
            body
        };
        for bad in [
            with("name", json!(1)),
            with("name", json!("x".repeat(513))),
            with("type", json!("\u{1}")),
            with("icon_uri", json!("http://icons.example/a.png")),
            with("icon_uri", json!("https://u:p@icons.example/a.png")),
            with("icon_uri", json!("not an address")),
        ] {
            assert_eq!(code(bad), "STS-UMA-0113");
        }
        let body = with("description", json!("two\nlines"));
        let kept = read(Some(&body), 3).unwrap();
        assert_eq!(kept["description"], json!("two\nlines"));
        let empty = read(Some(&with("name", json!(""))), 3).unwrap();
        assert!(!empty.contains_key("name"));
    }
}
