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
}

impl sts_authn_api::ports::SignInGate for Gate {
    fn declared_mechanisms(&self, _: &str, _: &str) -> Vec<String> {
        Vec::new()
    }
    fn mfa_allowed(&self, _: &str, _: &str) -> Vec<String> {
        Vec::new()
    }
    fn console_roles_of(&self, _: &str) -> (bool, bool) {
        (false, false)
    }
    fn bootstrap_name(&self) -> String {
        "admin".to_string()
    }
}
