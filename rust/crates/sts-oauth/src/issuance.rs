// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! MAY THIS BE ISSUED: `oauth2.ts`'s `checkIssuance()` and
//! `issuanceKindsOf()`, and the authorization endpoint's own question.
//! Every grant mints through one function, which asks here first, once for
//! each kind of token it is about to make — so a client that declares no
//! OpenID Connect gets no ID Token in product, an application's required
//! roles are met, and a disabled account is given nothing.

use serde_json::Value as Json;
use sts_core::errors::{codes, ErrorCode};
pub use sts_pdp::ca::evaluate::Restrictions;
use sts_pdp::ca::service::{cap_lifetime, constrain_scopes, tighter};
pub use sts_pdp::issuance::kind;

use crate::authorize::IssuanceSubject;

/// What conditional access holds an issuance to (#1396), decided for its
/// subject, client and grant and stored nowhere.
pub type Caps = Option<Restrictions>;

/// `capLifetime()`, of a lifetime in whole seconds.
/// A hot path, so it carries no span (the logging rule's exemption).
pub fn capped(ttl: i64, caps: &Caps) -> i64 {
    match caps {
        Some(caps) => cap_lifetime(ttl as f64, Some(caps)) as i64,
        None => ttl,
    }
}

/// `constrainScopes()`, of a scope as a token carries it.
/// A hot path, so it carries no span (the logging rule's exemption).
pub fn constrained(scope: &str, caps: &Caps) -> String {
    if caps.is_none() {
        return scope.to_string();
    }
    let held: Vec<String> =
        scope.split_whitespace().map(String::from).collect();
    constrain_scopes(&held, caps.as_ref()).join(" ")
}

/// One question.
pub struct Question<'a> {
    pub kind: &'static str,
    pub application: &'a str,
    pub subject: &'a IssuanceSubject,
    /// What the request carries (#304).
    pub scope: &'a str,
    pub grant: &'a str,
    /// RFC 8693's `act`, `Null` for none.
    pub act: &'a Json,
    /// The sign-on session it rests on, `""` for none.
    pub session_id: &'a str,
    /// The registered device the request proved, as a fact; `Null` for
    /// none, and the session's sign-in then says which.
    pub device: &'a Json,
}

/// Why nothing is issued, and the code each endpoint records it under.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    pub token_code: ErrorCode,
    /// The token endpoint's `error`; the authorization endpoint says
    /// `access_denied` whatever the reason.
    pub token_error: &'static str,
    pub authorization_code: ErrorCode,
    pub why: String,
}

impl Refused {
    /// The account is disabled: the grant is no longer good.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn disabled(why: String) -> Refused {
        Refused {
            token_code: codes::STS_OAUTH_0551,
            token_error: "invalid_grant",
            authorization_code: codes::STS_OAUTH_0156,
            why,
        }
    }

    /// The realm is being removed.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn retiring(why: String) -> Refused {
        Refused {
            token_code: codes::STS_CORE_0121,
            token_error: "invalid_grant",
            authorization_code: codes::STS_CORE_0121,
            why,
        }
    }

    /// A dynamic role the person has to choose, on a grant that cannot ask
    /// (#1072).
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn role_to_choose(why: String) -> Refused {
        Refused {
            token_code: codes::STS_XACML_0332,
            token_error: "access_denied",
            authorization_code: codes::STS_OAUTH_0156,
            why,
        }
    }

    /// The issuance policy.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn policy(why: String) -> Refused {
        Refused {
            token_code: codes::STS_OAUTH_0191,
            token_error: "access_denied",
            authorization_code: codes::STS_OAUTH_0156,
            why,
        }
    }
}

/// `issuance_gate.check()` and `role_selection.noBrowserRefusal()`.
pub trait IssuanceGate: Send + Sync {
    /// Allowed, and held to what is answered.
    fn check(&self, question: &Question<'_>) -> Result<Caps, Refused>;
    /// Whether this person would have to choose a role for this
    /// application, which the grant named cannot ask.
    fn role_to_choose(
        &self,
        username: &str,
        application: &str,
        grant: &str,
    ) -> Result<(), Refused>;
    /// `authn.roleChoiceOwed(session, application)`: whether single sign-on
    /// has to send the person to sign in again first, the application
    /// requiring a dynamic role this session chose nothing for.
    fn role_choice_owed(&self, session: &Json, application: &str) -> bool;
}

/// `NO_ROLE_SELECTION_GRANTS`, without the two that have no person to
/// choose.
const ASKS_NOBODY: [&str; 7] = [
    "password",
    "token exchange",
    "native sso exchange",
    "urn:ietf:params:oauth:grant-type:jwt-bearer",
    "urn:ietf:params:oauth:grant-type:saml2-bearer",
    "device_code",
    "ciba",
];

/// `selectionSessionOf(opts)`: the session whose chosen dynamic roles a
/// grant's tokens may carry (#1072), or an empty one where the grant, or the
/// one a refresh descends from, has no browser in it: the session it names
/// is one a person approved on, or signed in to an EARLIER client with.
#[tracing::instrument(level = "debug")]
pub fn selection_session<'s>(
    grant: &str,
    origin_grant: &str,
    session_id: &'s str,
) -> &'s str {
    let origin = if grant == "refresh_token" {
        origin_grant
    } else {
        grant
    };
    let nobody = ["client_credentials", "pre-authorized code"];
    if ASKS_NOBODY.contains(&origin) || nobody.contains(&origin) {
        return "";
    }
    session_id
}

/// `checkIssuance()`: every kind of token about to be minted, and the role
/// nobody can be asked for. All of them are held to the tighter of every
/// answer's restrictions.
#[tracing::instrument(level = "debug", skip_all)]
pub fn check_tokens(
    gate: &dyn IssuanceGate,
    asked: &Question<'_>,
    with_refresh: bool,
) -> Result<Caps, Refused> {
    let openid = asked.scope.split_whitespace().any(|w| w == "openid");
    let kinds = [
        Some(kind::ACCESS_TOKEN),
        with_refresh.then_some(kind::REFRESH_TOKEN),
        openid.then_some(kind::ID_TOKEN),
    ];
    let mut caps = None;
    for kind in kinds.into_iter().flatten() {
        let more = gate.check(&Question { kind, ..*asked })?;
        caps = tighter(caps.as_ref(), more.as_ref());
    }
    if !asked.subject.application
        && !asked.subject.name.is_empty()
        && ASKS_NOBODY.contains(&asked.grant)
    {
        gate.role_to_choose(
            &asked.subject.name,
            asked.application,
            asked.grant,
        )?;
    }
    Ok(caps)
}

#[cfg(test)]
mod tests {
    use super::selection_session;

    #[test]
    fn a_grant_with_no_browser_carries_no_session_that_chose_a_role() {
        for grant in ["device_code", "ciba", "password", "client_credentials"] {
            assert_eq!(selection_session(grant, "", "s"), "");
            assert_eq!(selection_session("refresh_token", grant, "s"), "");
        }
        for grant in ["authorization_code", "implicit"] {
            assert_eq!(selection_session(grant, "", "s"), "s");
            assert_eq!(selection_session("refresh_token", grant, "s"), "s");
        }
    }
}
