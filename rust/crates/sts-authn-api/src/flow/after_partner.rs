// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A SECOND FACTOR HERE, AFTER A FEDERATION PARTNER (#565, #1396):
//! `beginSecondFactorAfterFederation()` of `authn.ts`, and what of
//! `beginSecondFactorAfterWallet()` it comes to.
//!
//! The partner's verified answer is the first factor. What is asked for is a
//! factor the person holds HERE already: none is set up on the way, since
//! whoever the sign-in is doubted of would set up their own, and a password
//! is not one, for it says nothing of the partner's sign-in. The family that
//! asked starts the session, once the browser is back.

use serde_json::{json, Value as Json};

use super::{
    allows_step_factor, num, number, text, truthy, Call, SignIn, TOTP_PATH,
    WEBAUTHN_PATH,
};

/// What a first factor made at a partner says of itself.
const FEDERATED: &str = "federated";

/// A step-up after a partner.
#[derive(Debug, Clone, Copy)]
pub struct AfterPartner<'a> {
    /// The waiting sign-in that brings the browser back.
    pub pending: &'a str,
    pub username: &'a str,
    /// The sign-in's assessment, for the session; null for none.
    pub risk: &'a Json,
    /// The factor a decision on RISK named; '' for any other step-up.
    pub on_risk: &'a str,
}

/// Whether a step's first factor was made at a partner.
// A read of a row: a hot path.
pub(super) fn is_after_partner(step: &Json) -> bool {
    let first = SignIn::first_amr_of(step);
    first.iter().any(|one| one == FEDERATED)
}

impl SignIn {
    /// Where the browser goes to answer the step-up; `None` where this
    /// person holds nothing that answers it, or may not sign in.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn second_factor_after_partner(
        &self,
        call: &Call,
        asked: &AfterPartner<'_>,
    ) -> Option<String> {
        let username = asked.username;
        let record = self.pending_for(asked.pending)?;
        // It waits for this step and for nothing else.
        self.stores.pending.delete(asked.pending);
        let application = text(record.get("application"));
        let gate = self.facts.gate_session(&application, username, true);
        if gate.get("allowed") != Some(&json!(true)) {
            tracing::info!(
                "authn: the issuance policy refused \"{username}\" a step-up \
                 after a partner. {}",
                text(gate.get("why"))
            );
            return None;
        }
        let enrolled = self.mechanisms_for(username);
        let keys = number(enrolled.get("mfaKeys")) > 0.0;
        let codes = truthy(enrolled.get("oneTimeCode"));
        let allowed = self.facts.mfa_allowed_for(&application, username);
        let key_only = asked.on_risk == "security-key";
        let held = [("webauthn", keys), ("totp", codes && !key_only)];
        let Some(factor) = held
            .iter()
            .filter(|(_, held)| *held)
            .map(|(factor, _)| *factor)
            .find(|factor| allows_step_factor(&allowed, factor))
        else {
            tracing::info!(
                "authn: a step-up was asked of \"{username}\" after a \
                 partner, who holds no second factor here that answers it; \
                 refused."
            );
            return None;
        };
        let remaining = number(
            enrolled.get("backupCodes").and_then(|b| b.get("remaining")),
        );
        let alternate = match factor {
            "webauthn" if codes && !key_only => "totp",
            _ => "",
        };
        let mut step = json!({
            "authn": record, "username": username,
            "challenge": self.facts.random_id(32),
            "factor": factor, "alternate": alternate,
            "backup": !key_only && remaining > 0.0,
            "passwordless": false, "firstAmr": [FEDERATED],
            "passwordAlternate": false, "email": "",
            "riskKey": key_only, "mfaAllowed": allowed, "thenEnrol": false,
            "expires": num(self.now() + self.mfa_step_ttl_ms()),
        });
        if !asked.risk.is_null() {
            step["risk"] = asked.risk.clone();
        }
        if factor == "webauthn" {
            step["atSignIn"] = json!(true);
        }
        self.narrow_step(&mut step);
        let id = self.facts.random_id(24);
        self.stores.mfa.set(&id, step);
        tracing::info!(
            "authn: \"{username}\" signed in with a federation partner and a \
             second factor is needed; asking for {factor}."
        );
        let path = match factor {
            "webauthn" => WEBAUTHN_PATH,
            _ => TOTP_PATH,
        };
        let answer = self.step_answer(call, "mfa", factor, &id, path, "mfa");
        answer.body["location"].as_str().map(str::to_string)
    }
}
