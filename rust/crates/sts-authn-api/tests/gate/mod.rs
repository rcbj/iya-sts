// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The issuance policy a test's sign-in asks: everybody is let in, or
//! nobody is, with the sentence the policy would say.

use serde_json::{json, Value as Json};

pub enum Gate {
    Everybody,
    // Not every file that shares this asks for a refusal.
    #[allow(dead_code)]
    Nobody,
}

pub const WHY: &str = "\"ledger\" requires AUDITORS.";

impl sts_authn::ports::Gate for Gate {
    fn check(&self, _: &Json) -> Json {
        match self {
            Gate::Everybody => json!({ "allowed": true, "why": "" }),
            Gate::Nobody => json!({ "allowed": false, "why": WHY }),
        }
    }
    fn device_requirement(&self) -> Vec<String> {
        Vec::new()
    }
    fn role_offer(
        &self,
        _: &sts_authn::ports::RoleQuestion<'_>,
    ) -> sts_authn::ports::RoleOffer {
        sts_authn::ports::RoleOffer::default()
    }
    fn role_application(&self, named: &str) -> String {
        named.to_string()
    }
}

impl sts_authn_api::ports::SignInGate for Gate {
    fn check_passkey(&self, question: &Json) -> Json {
        sts_pdp::passkey_rules::strict_reading(question).to_json()
    }
    fn console_roles_of(&self, _: &str) -> (bool, bool) {
        (false, false)
    }
    fn role_box_offered(&self, _: &str) -> bool {
        false
    }
    fn role_eligible(
        &self,
        _: &str,
        _: &sts_authn::ports::RoleQuestion<'_>,
    ) -> bool {
        false
    }
    fn bootstrap_name(&self) -> String {
        "admin".to_string()
    }
}
