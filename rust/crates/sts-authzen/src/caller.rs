// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHO IS ASKING, AS THE RULES THAT NEED NO CONNECTION
//! (`authzen/authzen_caller.ts`): how a caller may authenticate, what its
//! authenticated name is, and the applications it may ask about. Reading a
//! certificate or a token is the service's.

use std::sync::LazyLock;

use regex::Regex;
use serde_json::Value;
use sts_core::errors::codes;
use sts_xacml::js::js_slice;

use crate::model::Refusal;

pub const AUTHZEN_ROLE: &str = "AUTHZEN_PEPS";
pub const AUTHZEN_SCOPE: &str = "authzen:evaluate";
pub const API_OBJECT: &str = "sts-authzen-api";

/// `authzen.callerAuthentication`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Door {
    Mtls,
    Bearer,
    MtlsAndBearer,
}

impl Door {
    /// Anything the setting's list does not name is mutual TLS.
    /// A hot path, so it carries no span (the logging rule's exemption).
    pub fn of(setting: &str) -> Door {
        match setting {
            "bearer" => Door::Bearer,
            "mtls+bearer" => Door::MtlsAndBearer,
            _ => Door::Mtls,
        }
    }

    /// A hot path, so it carries no span (the logging rule's exemption).
    pub const fn name(self) -> &'static str {
        match self {
            Door::Mtls => "mtls",
            Door::Bearer => "bearer",
            Door::MtlsAndBearer => "mtls+bearer",
        }
    }
}

/// Who authenticated.
#[derive(Debug, Clone, PartialEq)]
pub enum Who {
    /// The entry a certificate, or a remote PEP's token, resolved to.
    Entry { dn: String },
    /// A client on `client_credentials`, and its application's identifier.
    Application {
        client_id: String,
        identifier: String,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub struct Caller {
    pub who: Who,
    /// `mtls`, `bearer`, `mtls+bearer` or `pep-token`.
    pub door: &'static str,
    /// The issuer of the token presented, '' for a certificate.
    pub iss: String,
    /// The token's `act`, where it carries one.
    pub act: Option<Value>,
    /// The application an embedded PEP was enrolled for: the only one it
    /// may ask about, and what stands in for the role.
    pub embedded_in: Option<String>,
}

impl Caller {
    /// The name audited, and sent to the policy.
    /// A hot path, so it carries no span (the logging rule's exemption).
    pub fn name(&self) -> &str {
        match &self.who {
            Who::Entry { dn } => dn,
            Who::Application { client_id, .. } => client_id,
        }
    }

    /// `user` or `application`, as a role is looked up.
    /// A hot path, so it carries no span (the logging rule's exemption).
    pub const fn kind(&self) -> &'static str {
        match self.who {
            Who::Entry { .. } => "user",
            Who::Application { .. } => "application",
        }
    }
}

static PRESENTED: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"^((?i:Bearer|DPoP))\s+([A-Za-z0-9\-._~+/]+=*)\s*$").ok()
});

/// `presented()`: the scheme in lower case and the token.
#[tracing::instrument(level = "debug", skip_all)]
pub fn presented(authorization: &str) -> Option<(String, String)> {
    let found = PRESENTED.as_ref()?.captures(authorization)?;
    Some((found[1].to_ascii_lowercase(), found[2].to_string()))
}

/// `audienceOk()`: this realm's `/access/v1`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn audience_ok(aud: &Value, base: &str) -> bool {
    let exact = format!("{base}/access/v1");
    let is_ours = |one: &Value| {
        one.as_str()
            .is_some_and(|one| one.strip_suffix('/').unwrap_or(one) == exact)
    };
    match aud {
        Value::Array(all) => all.iter().any(is_ours),
        one => is_ours(one),
    }
}

/// `applicationOf()`: the application this request is about, out of those
/// the caller may ask about.
#[tracing::instrument(level = "debug", skip(scope))]
pub fn application_of(
    scope: &[String],
    asked: &str,
) -> Result<String, Refusal> {
    let forbidden = |code: &'static str, message: String| Refusal {
        status: 403,
        code,
        message,
    };
    if !asked.is_empty() {
        if scope.iter().any(|one| one == asked) {
            return Ok(asked.to_string());
        }
        return Err(forbidden(
            codes::STS_AUTHZEN_0025.as_str(),
            format!(
                "context.application \"{}\" is not one this caller may ask \
                 about.",
                js_slice(asked, 120)
            ),
        ));
    }
    match scope {
        [only] => Ok(only.clone()),
        [] => Err(forbidden(
            codes::STS_AUTHZEN_0026.as_str(),
            "This caller is scoped to no application. An administrator names \
             the applications a caller may ask about on its entry."
                .to_string(),
        )),
        many => Err(Refusal::bad(
            codes::STS_AUTHZEN_0027.as_str(),
            format!(
                "This caller may ask about {} applications, so the request \
                 must name one in context.application.",
                many.len()
            ),
        )),
    }
}

/// `Bearer realm="…"`, with an error where there is one.
#[tracing::instrument(level = "debug", skip_all)]
pub fn challenge(base: &str, error: &str) -> String {
    let realm = base.replace('"', "");
    match error {
        "" => format!("Bearer realm=\"{realm}\""),
        "insufficient_scope" => format!(
            "Bearer realm=\"{realm}\", error=\"insufficient_scope\", \
             scope=\"{AUTHZEN_SCOPE}\""
        ),
        error => format!("Bearer realm=\"{realm}\", error=\"{error}\""),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_caller_asks_only_about_its_own_applications() {
        let own = ["a".to_string()];
        let two = ["a".to_string(), "b".to_string()];
        assert_eq!(application_of(&own, "").as_deref(), Ok("a"));
        assert_eq!(application_of(&two, "b").as_deref(), Ok("b"));
        assert_eq!(application_of(&own, "b").unwrap_err().status, 403);
        assert_eq!(application_of(&[], "").unwrap_err().status, 403);
        assert_eq!(application_of(&two, "").unwrap_err().status, 400);
    }

    #[test]
    fn the_audience_is_exactly_this_realms_api() {
        let base = "https://sts/realm/a";
        let ours = json!("https://sts/realm/a/access/v1");
        assert!(audience_ok(&ours, base));
        assert!(audience_ok(
            &json!(["x", "https://sts/realm/a/access/v1/"]),
            base
        ));
        for other in [
            json!(null),
            json!("https://sts/access/v1"),
            json!("https://sts/realm/a/access/v1//"),
            json!([["https://sts/realm/a/access/v1"]]),
        ] {
            assert!(!audience_ok(&other, base), "{other}");
        }
    }

    #[test]
    fn a_credential_is_one_token_of_a_known_scheme() {
        let is = |text: &str| presented(text).map(|(scheme, _)| scheme);
        assert_eq!(is("bearer abc.def").as_deref(), Some("bearer"));
        assert_eq!(is("DPoP abc==  ").as_deref(), Some("dpop"));
        for other in ["", "Basic abc", "Bearer", "Bearer a b", "Bearer é"] {
            assert_eq!(is(other), None, "{other}");
        }
    }
}
