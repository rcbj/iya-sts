// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE ISSUANCE POLICY, ASKED BY THE AUTHORIZATION SERVER: `sts-oauth`'s
//! [`IssuanceGate`] over the one set of policies this process holds
//! (`family_kerberos::policy`), which the KDC asks too.
//!
//! WHAT IT DOES NOT KNOW. No risk is assessed in this runtime, so a rule
//! about it finds nothing;
//! a sign-in that a NAMED authentication policy governs cannot be judged,
//! and is refused in product (`World::allowed_mechanisms`).

use std::sync::{Arc, OnceLock};

use serde_json::json;
use sts_core::realm;
use sts_oauth::issuance::{IssuanceGate, Question, Refused};

use crate::family_kerberos::policy::Policies;

pub struct TokenIssuance {
    pub policies: Arc<Policies>,
    pub sessions: Arc<sts_authn::Sessions>,
}

impl IssuanceGate for TokenIssuance {
    fn check(&self, question: &Question<'_>) -> Result<(), Refused> {
        let subject = question.subject;
        let mut asked = json!({
            "application": question.application,
            "kind": question.kind,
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
        });
        if !question.act.is_null() {
            asked["actor"] = question.act.clone();
        }
        // The session the tokens rest on: its factors and its device are
        // the policy's facts.
        if let Some(held) = (!question.session_id.is_empty())
            .then(|| self.sessions.session_by_id(question.session_id))
            .flatten()
        {
            asked["session"] = held;
        }
        let answer = self.policies.issuance(&realm::current_id(), &asked);
        if answer.allowed {
            return Ok(());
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
            "kind": "issue-certificate",
            "protocolFamilies": [family],
            "rolesWaived": true,
            "deviceDeferred": true,
            "subject": {
                "kind": "application", "name": application,
                "authenticated": true,
            },
            "claims": null,
        });
        self.policies.issuance(&realm::current_id(), &asked).allowed
    }
}

/// The same policy, asked by the sign-in service whether a session may begin
/// on the device it knows. The service is built before the policies are, so
/// they are handed over once they exist; until then every sign-in is
/// refused.
#[derive(Default)]
pub struct SignInDevices {
    policies: OnceLock<Arc<Policies>>,
}

impl SignInDevices {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn decided_by(&self, policies: Arc<Policies>) {
        if self.policies.set(policies).is_err() {
            tracing::debug!("issuance: the sign-in has its policies already.");
        }
    }
}

impl sts_authn::ports::Gate for SignInDevices {
    fn check(&self, ask: &serde_json::Value) -> serde_json::Value {
        match self.policies.get() {
            Some(held) => held.issuance(&realm::current_id(), ask).to_json(),
            None => json!({
                "allowed": false, "why": "The service has not started.",
                "device": { "refusal": "unknown" },
            }),
        }
    }

    fn device_requirement(&self) -> Vec<String> {
        let Some(held) = self.policies.get() else {
            return vec!["compliant".into()];
        };
        let asked = held.gate().device_requirement(&realm::current_id());
        asked.into_iter().map(str::to_string).collect()
    }
}
