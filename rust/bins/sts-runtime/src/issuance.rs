// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE ISSUANCE POLICY, ASKED BY THE AUTHORIZATION SERVER: `sts-oauth`'s
//! [`IssuanceGate`] over the one set of policies this process holds
//! (`family_kerberos::policy`), which the KDC asks too.
//!
//! The policy reads the risk of the session the tokens rest on, or the
//! person's standing, itself.
//!
//! WHAT IT DOES NOT KNOW. A sign-in that a NAMED authentication policy governs cannot be judged,
//! and is refused in product (`World::allowed_mechanisms`).

use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_core::realm;
use sts_oauth::issuance::{
    Caps, IssuanceGate, Question, Refused, Restrictions,
};
use sts_pdp::issuance::Kind;

use crate::family_kerberos::policy::Policies;

pub struct TokenIssuance {
    pub policies: Arc<Policies>,
    pub sessions: Arc<sts_authn::Sessions>,
}

impl IssuanceGate for TokenIssuance {
    fn check(&self, question: &Question<'_>) -> Result<Caps, Refused> {
        let Some(kind) = Kind::named(question.kind) else {
            return Err(Refused::policy(format!(
                "\"{}\" is nothing the issuance gate knows.",
                question.kind
            )));
        };
        let subject = question.subject;
        let mut asked = json!({
            "application": question.application,
            "subject": {
                "kind": if subject.application { "application" }
                        else { "user" },
                "name": subject.name,
                "authenticated": subject.authenticated,
            },
            "scopes": question.scope.split_whitespace().collect::<Vec<_>>(),
            "client": question.application,
            "grantType": question.grant,
            "claims": null,
            // A code goes back through the person's browser; a token is the
            // client's.
            "browser": kind == Kind::AuthorizationCode,
        });
        if !question.act.is_null() {
            asked["actor"] = question.act.clone();
        }
        if !question.device.is_null() {
            asked["device"] = question.device.clone();
        }
        // The session the tokens rest on: its factors and its device are
        // the policy's facts.
        if let Some(held) = (!question.session_id.is_empty())
            .then(|| self.sessions.session_by_id(question.session_id))
            .flatten()
        {
            asked["session"] = held;
        }
        let answer = self.policies.issuance(&realm::current_id(), kind, &asked);
        if answer.allowed {
            return Ok(answer.detail.get("conditionalAccess").and_then(
                |found| Restrictions::of_json(&found["restrictions"]),
            ));
        }
        let why = answer.why.text();
        let is = |name: &str| answer.detail.get(name) == Some(&json!(true));
        Err(if is("disabled") {
            Refused::disabled(why)
        } else if is("retiring") {
            Refused::retiring(why)
        } else {
            Refused::policy(why)
        })
    }

    fn role_to_choose(
        &self,
        username: &str,
        application: &str,
        grant: &str,
    ) -> Result<(), Refused> {
        let protocol = format!("OAuth 2.0 ({grant})");
        match self
            .policies
            .role_to_choose(username, application, &protocol)
        {
            Some(why) => Err(Refused::role_to_choose(why)),
            None => Ok(()),
        }
    }

    fn role_choice_owed(&self, session: &Json, application: &str) -> bool {
        self.policies.role_choice_owed(session, application)
    }
}

/// The same policy, asked before an application is issued a certificate
/// over ACME, EST or SCEP (`CertEnrollment.applicationRules()`): roles are
/// waived and the device deferred, so what decides is whether the
/// application declares the family.
pub struct CertificateIssuance {
    pub policies: Arc<Policies>,
}

impl sts_enroll::ports::IssuanceGate for CertificateIssuance {
    fn certificate_allowed(&self, application: &str, family: &str) -> bool {
        let asked = json!({
            "application": application,
            "protocolFamilies": [family],
            "rolesWaived": true,
            "deviceDeferred": true,
            "subject": {
                "kind": "application", "name": application,
                "authenticated": true,
            },
            "claims": null,
        });
        self.policies
            .issuance(&realm::current_id(), Kind::Certificate, &asked)
            .allowed
    }
}
