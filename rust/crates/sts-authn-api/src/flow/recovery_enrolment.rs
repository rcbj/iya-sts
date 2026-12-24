// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT AN ACCOUNT RECOVERY LEADS TO, UNDER A PASSKEY POLICY THAT HOLDS IT
//! TO A PASSKEY (#724): `recoveryEnrolment()` of `authn/authn.ts`, and the
//! end of the registration it asks for.
//!
//! In place of the refusal of the session, the set-up step, offering only a
//! passkey. The key registered there starts no session: the browser goes
//! back to the application, whose request asks for a sign-in, and signing in
//! with a passkey is what completes the recovery.

use super::*;

impl SignIn {
    /// `closeSelfServiceRecovery(step)`: a passkey holder whose policy leaves
    /// recovery to an operator is offered no recovery code beside the factor.
    /// The session one leads to is refused anyway.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn close_self_service_recovery(&self, step: &mut Json) {
        if !truthy(step.get("backup")) {
            return;
        }
        let username = text(step.get("username"));
        if !self.credentials.holds_passkey(&username) {
            return;
        }
        let ask = json!({ "username": username, "door": "recovery-code",
                          "at": "door", "covered": true });
        if self.webauthn.recovery_refusal(&ask).is_some() {
            step["backup"] = json!(false);
        }
    }

    /// `enrolmentOfferedFor(allowed, step.recovery)`: a passkey that clears a
    /// recovery is a way back in and no second factor, so it is offered
    /// wherever a key may be enrolled at all.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn enrolment_offered_at(
        &self,
        step: &Json,
        allowed: &[String],
    ) -> (bool, bool) {
        if !truthy(step.get("recovery")) {
            return self.enrolment_offered_for(allowed);
        }
        let policy = self.facts.key_policy();
        let may_enrol = policy.get("enrolmentAllowed");
        let webauthn = truthy(policy.get("enabled"))
            && truthy(may_enrol.or(Some(&json!(true))));
        (false, webauthn)
    }

    /// `recoveryEnrolment(res, record, username, said)`. `None` where no
    /// passkey can be registered here, and the refusal is drawn instead.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn recovery_enrolment(
        &self,
        call: &Call,
        record: &Json,
        username: &str,
        said: &Map<String, Json>,
    ) -> Option<Answer> {
        let is_limited = truthy(said.get("recoveryLimited"));
        if !is_limited || !record.is_object() {
            return None;
        }
        let allowed = ["securityKey".to_string()];
        let mut setup = json!({
            "authn": record, "username": username,
            "challenge": self.facts.random_id(32),
            "factor": "enrol", "alternate": "", "backup": false,
            "passwordless": false, "requiredBy": "recovery",
            "proved": true, "recovery": true, "mfaAllowed": allowed,
            "expires": num(self.now() + self.mfa_step_ttl_ms()),
        });
        if !self.enrolment_offered_at(&setup, &allowed).1 {
            tracing::info!(
                "{}authn: a sign-in of \"{username}\" after an account \
                 recovery cannot register a passkey here (passkeys are off, \
                 or accepted for no use); refused.",
                sts_core::log::tag(codes::STS_AUTHN_0383)
            );
            return None;
        }
        for carried in ["risk", "riskDecision"] {
            if let Some(held) = said.get(carried).filter(|r| !r.is_null()) {
                setup[carried] = held.clone();
            }
        }
        let id = self.facts.random_id(24);
        self.stores.mfa.set(&id, setup);
        let kind = said.get("credential").and_then(|one| one.get("kind"));
        self.facts.audit(&json!({
            "action": "authn.recovery.limited", "outcome": "success",
            "errorCode": codes::STS_AUTHN_0381.as_str(),
            "actor": username, "target": username, "channel": "http",
            "protocol": record["protocol"],
            "summary": format!("a sign-in of {username} after an account \
                recovery was limited to registering a passkey"),
            "detail": { "credential": text(kind),
                        "application": text(record.get("application")) } }));
        tracing::info!(
            "authn: \"{username}\" signed in after an account recovery \
             without a passkey; asking them to register one before anything \
             is signed in."
        );
        let step =
            self.step_answer(call, "mfa", "enrol", &id, MFA_SETUP_PATH, "mfa");
        Some(step.marked(codes::STS_AUTHN_0381))
    }

    /// A passkey registered at that step: back to the application, with no
    /// session and the sign-in recorded as still refused.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn recovery_passkey_registered(
        &self,
        call: &Call,
        step: &Json,
    ) -> Answer {
        let username = text(step.get("username"));
        self.facts.audit(&json!({
            "action": "authn.mfa.enrolled", "outcome": "success",
            "actor": username, "target": username, "channel": "http",
            "protocol": step["authn"]["protocol"],
            "summary": format!("{username} registered a passkey after an \
                account recovery; nothing is signed in until it is used"),
            "detail": { "requiredBy": "recovery" } }));
        self.return_to_caller(call, &step["authn"], None, None)
            .marked(codes::STS_AUTHN_0381)
    }
}
