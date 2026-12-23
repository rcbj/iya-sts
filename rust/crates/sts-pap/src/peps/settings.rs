// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `xacml/xacml_pep_settings.ts`: the settings of a remote enforcement point
//! this service may set, what each accepts, and what a point says it is
//! using. The tables are Node's own (`generated/peps.json`).

use serde_json::{json, Map, Value as Json};
use sts_core::errors::codes;
use sts_pdp::js::{self, Object};
use sts_pdp::store::Refused;
use url::Url;

use super::{control, iso_of, parsed, safe_integer, table};

/// `URL_MAX`.
pub const URL_MAX: usize = 2048;

/// What of the mode a setting asks.
#[derive(Debug, Clone, Copy, Default)]
pub struct Permits {
    /// `skipsOutboundTlsVerification()`.
    pub skips_verification: bool,
    /// `dialsPlainHttpOutbound()`.
    pub dials_plain_http: bool,
    /// Whether a plain-HTTP listener may serve the reverse proxy.
    pub plain_http_proxy: bool,
    /// `servesProxyBrowsersInTheClear()`.
    pub clear_origin: bool,
}

/// The rows of `SETTINGS`.
/// A hot path, so it carries no span (the logging rule's exemption).
pub fn rows() -> &'static [Json] {
    table("settings")
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
}

fn key_of(row: &Json) -> &str {
    row["key"].as_str().unwrap_or_default()
}

fn allows_insecure(row: &Json, permits: Permits) -> bool {
    if key_of(row) == "proxyRpAllowInsecure" {
        permits.dials_plain_http
    } else {
        permits.skips_verification
    }
}

/// `catalogue()`.
#[tracing::instrument(level = "debug")]
pub fn catalogue(permits: Permits) -> Json {
    let settings: Vec<Json> = rows()
        .iter()
        .map(|row| {
            let mut out = row.clone();
            let refused = js::truthy(row.get("refusedInProduct"));
            out["refusedInProduct"] =
                json!(refused && !allows_insecure(row, permits));
            out
        })
        .collect();
    json!({
        "settings": settings,
        "bootstrap": table("bootstrap"),
        "precedence": table("precedence"),
    })
}

fn one(
    row: &Json,
    given: Option<&Json>,
    permits: Permits,
) -> Result<Option<Json>, Refused> {
    let key = key_of(row);
    let given = match given {
        None | Some(Json::Null) => return Ok(None),
        Some(Json::String(s)) if s.is_empty() => return Ok(None),
        Some(given) => given,
    };
    let not = |what: &str| {
        Err(Refused::new(
            codes::STS_XACML_0237,
            format!("`{key}` must be {what}."),
        ))
    };
    let kind = row["type"].as_str().unwrap_or_default();
    match kind {
        "integer" => {
            let n = match given {
                Json::String(s)
                    if s.len() <= 16
                        && s.bytes().all(|b| b.is_ascii_digit()) =>
                {
                    s.parse::<i64>().ok().filter(|n| js_safe(*n))
                }
                other => safe_integer(Some(other)),
            };
            let Some(n) = n else {
                return not("an integer");
            };
            let bound = |name: &str| row[name].as_i64().unwrap_or(0);
            let (min, max) = (bound("min"), bound("max"));
            if n < min || n > max {
                return Err(Refused::new(
                    codes::STS_XACML_0238,
                    format!("`{key}` must be from {min} to {max}; it was {n}."),
                ));
            }
            return Ok(Some(json!(n)));
        }
        "boolean" => {
            let on = match given {
                Json::Bool(b) => *b,
                Json::String(s) if s == "true" => true,
                Json::String(s) if s == "false" => false,
                _ => return not("true or false"),
            };
            if on
                && js::truthy(row.get("refusedInProduct"))
                && !allows_insecure(row, permits)
            {
                let instead = if key == "proxyUpstreamInsecure" {
                    "PEP_PROXY_UPSTREAM_CA"
                } else {
                    "an https issuer"
                };
                return Err(Refused::new(
                    codes::STS_XACML_0240,
                    format!(
                        "`{key}` turns a certificate or scheme check off, \
                         which product mode refuses: name the anchor with \
                         {instead} instead."
                    ),
                ));
            }
            return Ok(Some(json!(on)));
        }
        _ => {}
    }
    let Some(text) = given.as_str() else {
        return not("a string");
    };
    let shape = |what: String| Err(Refused::new(codes::STS_XACML_0239, what));
    match kind {
        "enum" => {
            let values = js::strings(row.get("values"));
            if values.iter().any(|one| one == text) {
                return Ok(Some(json!(text)));
            }
            return not(&format!("one of {}", values.join(", ")));
        }
        "text" => {
            let most = row["maxLength"].as_u64().unwrap_or(0);
            if js::length(text) as u64 > most || control(text) {
                return shape(format!(
                    "`{key}` must be at most {most} characters with no \
                     control character."
                ));
            }
            return Ok(Some(json!(text)));
        }
        _ => {}
    }
    let url = Url::parse(text).ok().filter(|url| {
        url.scheme() == "https"
            && url.username().is_empty()
            && url.password().unwrap_or_default().is_empty()
            && url.fragment().unwrap_or_default().is_empty()
    });
    if kind == "url" {
        if url.is_none() || js::length(text) > URL_MAX || control(text) {
            return shape(format!(
                "`{key}` must be an absolute https URL with no user name, \
                 password or fragment: the nudge is sent over https only."
            ));
        }
        return Ok(Some(json!(text)));
    }
    let origin = text.trim_end_matches('/');
    let bare = url.is_some_and(|url| {
        url.query().unwrap_or_default().is_empty()
            && matches!(url.path(), "" | "/")
    });
    if !bare || text.contains(['?', '#']) || js::length(origin) > URL_MAX {
        return shape(format!(
            "`{key}` must be an https origin with no path, query or fragment."
        ));
    }
    Ok(Some(json!(origin)))
}

fn js_safe(n: i64) -> bool {
    n.unsigned_abs() <= 9_007_199_254_740_991
}

/// `validate()`: the settings of a request's body, under `settings` or among
/// its own members.
#[tracing::instrument(level = "debug", skip(body))]
pub fn validate(body: &Json, permits: Permits) -> Result<Object, Refused> {
    let malformed = |why: &str| Refused::new(codes::STS_XACML_0236, why);
    if !(body.is_object() || body.is_array()) {
        return Err(malformed("The settings must be an object."));
    }
    let text;
    let source = match body.get("settings") {
        None => body,
        Some(under) => {
            text = match under {
                Json::String(s) => parsed(s).unwrap_or(Json::Null),
                other => other.clone(),
            };
            let Some(given) = text.as_object() else {
                return Err(malformed(
                    "`settings` must be an object of the managed settings.",
                ));
            };
            let known = |key: &str| rows().iter().any(|r| key_of(r) == key);
            if let Some(stray) = given.keys().find(|key| !known(key)) {
                let all: Vec<&str> = rows().iter().map(key_of).collect();
                return Err(malformed(&format!(
                    "`{stray}` is not a setting this service manages. The \
                     managed settings are {}.",
                    all.join(", ")
                )));
            }
            &text
        }
    };
    let mut out = Map::new();
    for row in rows() {
        if let Some(value) = one(row, source.get(key_of(row)), permits)? {
            out.insert(key_of(row).to_string(), value);
        }
    }
    Ok(out)
}

/// `stored()`: what an entry's attribute holds, or why it cannot be used.
#[tracing::instrument(level = "debug", skip(text))]
pub fn stored(text: &str, permits: Permits) -> Result<Option<Object>, Refused> {
    if text.is_empty() {
        return Ok(None);
    }
    let held = parsed(text).unwrap_or(Json::Null);
    validate(&json!({ "settings": held }), permits).map(Some)
}

/// `inUseOf()`: a point's report of its settings, `at` where it has just
/// arrived and none where it was stored.
#[tracing::instrument(level = "debug", skip_all)]
pub fn in_use_of(raw: &Json, at: Option<&str>) -> Option<Json> {
    let said = match raw {
        Json::String(s) => parsed(s)?,
        other => other.clone(),
    };
    let said = said.as_object()?;
    let reported = said.get("values").unwrap_or(&Json::Null);
    let mut values = Map::new();
    for row in rows() {
        let key = key_of(row);
        let one = &reported[key];
        let source = one["source"].as_str().unwrap_or_default();
        let derives = key == "notifyUrl";
        let known = js::strings(Some(table("precedence")))
            .iter()
            .any(|s| s == source);
        if !known && !(derives && source == "derived") {
            continue;
        }
        let Some(value) = one.get("value") else {
            continue;
        };
        let kept = match row["type"].as_str().unwrap_or_default() {
            "integer" => safe_integer(Some(value))
                .filter(|n| *n >= 0)
                .map(Json::from),
            "boolean" => value.is_boolean().then(|| value.clone()),
            "enum" => row["values"]
                .as_array()
                .is_some_and(|all| all.contains(value))
                .then(|| value.clone()),
            _ => value
                .as_str()
                .filter(|s| js::length(s) <= URL_MAX && !control(s))
                .map(|s| json!(s)),
        };
        let Some(kept) = kept else {
            continue;
        };
        let mut told = json!({ "value": kept, "source": source });
        if derives && one["rejected"] == true {
            told["rejected"] = json!(true);
        }
        values.insert(key.to_string(), told);
    }
    let token = said
        .get("token")
        .and_then(Json::as_str)
        .filter(|t| {
            t.len() <= 128
                && t.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
        })
        .unwrap_or_default();
    let at = match at {
        Some(at) => at.to_string(),
        None => iso_of(said.get("at")).unwrap_or_default(),
    };
    Some(json!({ "at": at, "token": token, "values": values }))
}

/// `notifyUrlOf()`: where a point is nudged, the URL set here before the one
/// it registered.
#[tracing::instrument(level = "debug", skip_all)]
pub fn notify_url_of(
    settings: &str,
    registered: &str,
    permits: Permits,
) -> String {
    let set = stored(settings, permits)
        .ok()
        .flatten()
        .and_then(|held| held.get("notifyUrl")?.as_str().map(str::to_string));
    set.unwrap_or_else(|| registered.to_string())
}
