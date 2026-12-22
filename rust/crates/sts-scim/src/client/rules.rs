// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `scim/scim_client_rules.ts`, and `problemsOf()`.

use serde_json::Value;
use sts_ldap::filter::Filter;
use url::Url;

use super::{Client, What};
use crate::js;

const AUTH_METHODS: [&str; 3] = ["basic", "oauth2", "none"];
const OAUTH_CLIENT_AUTH: [&str; 2] =
    ["client_secret_basic", "client_secret_post"];
const TLS_SOURCES: [&str; 3] = ["none", "issued", "uploaded"];
const SCOPE_MODES: [&str; 3] = ["all", "groups", "filter"];
const GROUP_MODES: [&str; 4] = ["none", "selected", "member-groups", "all"];
const DEPROVISION: [&str; 2] = ["deactivate", "delete"];
const MOST_MINUTES: f64 = 525_600.0;
const MOST_A_SECOND: f64 = 100_000.0;

/// `urlProblem()`: why a URL may not be dialled. `base` is a base URI,
/// which has no query either.
#[tracing::instrument(level = "debug", skip(value))]
pub fn url_problem(
    value: &str,
    what: &str,
    http_allowed: bool,
    base: bool,
) -> Option<String> {
    let text = js::trim(value);
    if text.is_empty() {
        return Some(format!("No {what} is set."));
    }
    let parsed = match Url::parse(text) {
        Ok(parsed) => parsed,
        Err(e) => {
            tracing::debug!("Caught in url_problem(): {e}");
            return Some(format!(
                "The {what} \"{text}\" is not an absolute URL."
            ));
        }
    };
    let secure = parsed.scheme() == "https"
        || (parsed.scheme() == "http" && http_allowed);
    if !secure {
        return Some(format!(
            "The {what} must be https (RFC 7644 section 7.2 requires TLS); \
             plain http is admitted only in development mode with \
             scimClient.allowHttp on."
        ));
    }
    if !parsed.username().is_empty()
        || parsed.password().is_some_and(|p| !p.is_empty())
    {
        return Some(format!(
            "The {what} may not carry a user name or password (RFC 7644 \
             section 7.1): set the credential instead."
        ));
    }
    let some = |part: Option<&str>| part.is_some_and(|p| !p.is_empty());
    if some(parsed.fragment()) || (base && some(parsed.query())) {
        return Some(format!(
            "The {what} may not carry {}a fragment (RFC 7644 section 1.3).",
            if base { "a query or " } else { "" }
        ));
    }
    None
}

/// `eqFilter()`: a value quoted as JSON, so that nothing in it is syntax.
#[tracing::instrument(level = "debug", skip(value))]
pub fn eq_filter(attribute: &str, value: &str) -> String {
    format!("{attribute} eq {}", Value::from(value))
}

// A hot path: once per answer.
/// `retryable()`.
pub fn retryable(status: u16) -> bool {
    [429, 500, 502, 503, 504].contains(&status)
}

/// `errorOf()`: the status and the `scimType` an Error body gives, where
/// they are ones; 0 and nothing where not.
#[tracing::instrument(level = "debug", skip_all)]
pub fn error_of(json: Option<&Value>) -> (u16, String) {
    let member = |name: &str| json.and_then(|j| j.get(name));
    let status = match member("status") {
        Some(Value::String(s)) => js::to_number(js::trim(s)),
        other => number(other),
    };
    let plain = |t: &&str| {
        t.len() <= 40
            && t.starts_with(|c: char| c.is_ascii_alphabetic())
            && t.chars().all(|c| c.is_ascii_alphanumeric())
    };
    let scim_type = member("scimType").and_then(Value::as_str).filter(plain);
    let status = (status.fract() == 0.0 && (100.0..=599.0).contains(&status))
        .then_some(status as u16);
    (
        status.unwrap_or_default(),
        scim_type.unwrap_or_default().to_string(),
    )
}

// A hot path: a member of an answer, several times per answer.
/// `Number()` of a member that may not be there.
pub fn number(value: Option<&Value>) -> f64 {
    match value {
        None | Some(Value::Object(_)) => f64::NAN,
        Some(Value::Null) => 0.0,
        Some(Value::Bool(yes)) => f64::from(u8::from(*yes)),
        Some(Value::Number(n)) => n.as_f64().unwrap_or(f64::NAN),
        Some(other) => js::to_number(&js::string(other)),
    }
}

/// `missingRequired()`: what RFC 7643 requires and a resource lacks.
#[tracing::instrument(level = "debug", skip(body))]
pub fn missing_required(what: What, body: &Value) -> Option<&'static str> {
    let name = match what {
        What::Group => "displayName",
        What::User => "userName",
    };
    let there = body.get(name).and_then(Value::as_str);
    there.is_none_or(|t| js::trim(t).is_empty()).then_some(name)
}

fn digits(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit())
}

/// `problemsOf()`: everything that keeps a definition from being used.
#[tracing::instrument(level = "debug", skip_all, fields(id = c.identifier))]
pub fn problems(c: &Client, http_allowed: bool) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    out.extend(url_problem(&c.base_url, "base URI", http_allowed, true));
    let method = c.auth_method.as_str();
    if !AUTH_METHODS.contains(&method) {
        out.push(format!(
            "The authentication method \"{method}\" is not one of {}.",
            AUTH_METHODS.join(", ")
        ));
    }
    let mut need = |wrong: bool, say: &str| {
        if wrong {
            out.push(say.to_string());
        }
    };
    if method == "basic" {
        need(
            c.username.is_empty(),
            "Basic authentication needs a user name.",
        );
        need(!c.password_set, "Basic authentication needs a password.");
    }
    if method == "oauth2" {
        let token = url_problem(
            &c.token_endpoint,
            "token endpoint",
            http_allowed,
            false,
        );
        need(token.is_some(), &token.unwrap_or_default());
        need(c.oauth_client_id.is_empty(), "OAuth 2.0 needs a client_id.");
        need(
            !c.oauth_client_secret_set,
            "OAuth 2.0 needs a client secret.",
        );
        need(
            !OAUTH_CLIENT_AUTH.contains(&c.oauth_client_auth.as_str()),
            &format!(
                "\"{}\" is not one of {}.",
                c.oauth_client_auth,
                OAUTH_CLIENT_AUTH.join(", ")
            ),
        );
    }
    let source = c.tls_source.as_str();
    need(
        !TLS_SOURCES.contains(&source),
        &format!("\"{source}\" is not a certificate source."),
    );
    need(
        source != "none"
            && (c.tls_certificate.is_empty() || !c.tls_private_key_set),
        if source == "issued" {
            "No client certificate has been issued yet."
        } else {
            "A client certificate needs its certificate and its private key."
        },
    );
    need(
        method == "none" && source == "none",
        "A client must authenticate (RFC 7644 section 2): choose basic or \
         oauth2, or a TLS client certificate.",
    );
    need(
        !SCOPE_MODES.contains(&c.scope_mode.as_str()),
        &format!("\"{}\" is not a scope.", c.scope_mode),
    );
    need(
        c.scope_mode == "groups" && c.scope_groups.is_empty(),
        "The groups scope names no group.",
    );
    if c.scope_mode == "filter" {
        let filter = filter_problem(&c.scope_filter);
        need(filter.is_some(), &filter.unwrap_or_default());
    }
    need(
        !GROUP_MODES.contains(&c.group_mode.as_str()),
        &format!("\"{}\" is not a group mode.", c.group_mode),
    );
    need(
        c.group_mode == "selected" && c.groups.is_empty(),
        "Selected groups names no group.",
    );
    need(
        !DEPROVISION.contains(&c.deprovision.as_str()),
        &format!("\"{}\" is not deactivate or delete.", c.deprovision),
    );
    let minutes = c.reconcile_minutes.as_str();
    need(
        !digits(minutes) || js::to_number(minutes) > MOST_MINUTES,
        "The reconciliation interval is a whole number of minutes, 0 to \
         525600.",
    );
    let rate = c.max_requests_per_second.as_str();
    need(
        !rate.is_empty()
            && (!digits(rate) || js::to_number(rate) > MOST_A_SECOND),
        "The request rate is a whole number of requests a second, 0 (no \
         limit) to 100000.",
    );
    out
}

fn filter_problem(filter: &str) -> Option<String> {
    if js::trim(filter).is_empty() {
        return Some("The filter scope has no filter.".to_string());
    }
    let e = Filter::parse(filter).err()?;
    tracing::debug!("Caught in filter_problem(): {e}");
    Some(format!(
        "The scope filter is not an LDAP filter (RFC 4515): {e}"
    ))
}
