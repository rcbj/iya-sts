// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE SECOND FACTORS AN APPLICATION ALLOWS, AT THE STEP (#475):
//! `narrowSecondFactor()`, `allowedHeldFactor()` and `enrolAfterProof()` of
//! `authn/authn.ts`.
//!
//! A person who holds second factors, and none the application allows, is
//! asked to PROVE ONE and then sets up an allowed one. In that order:
//! whoever knows only the password could otherwise register a key of their
//! own and never meet the factor the account has.

use super::*;

/// A second factor somebody demanded: a step-up never enrols one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Demand {
    Nothing,
    /// Any factor, on risk.
    Any,
    /// A security key, by the relying party or on risk: nothing else
    /// answers it.
    Key,
}

/// What the step asks for, once the application's list is applied.
pub(super) struct Narrowed {
    pub factor: String,
    /// The factor is only a proof, and an allowed one is set up after it.
    pub then_enrol: bool,
}

impl SignIn {
    /// `allowedHeldFactor(allowed, enrolled)`: a factor the person holds
    /// that the list allows, a key before a code. The emailed factors are
    /// held by nobody in this runtime (`mechanisms_for()`).
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn allowed_held_factor(
        allowed: &[String],
        enrolled: &Json,
    ) -> String {
        let lists = |kind: &str| allowed.iter().any(|one| one == kind);
        let holds = |kind: &str| truthy(enrolled.get(kind)) && lists(kind);
        let factor =
            if number(enrolled.get("mfaKeys")) > 0.0 && lists("securityKey") {
                "webauthn"
            } else if truthy(enrolled.get("oneTimeCode"))
                && (holds("totp") || holds("hotp"))
            {
                "totp"
            } else {
                ""
            };
        factor.to_string()
    }

    /// `narrowSecondFactor(username, allowed, enrolled, factor, demand)`.
    /// `Err` is the refusal.
    #[tracing::instrument(level = "debug", skip(self, enrolled))]
    pub(super) fn narrow_second_factor(
        &self,
        username: &str,
        allowed: &[String],
        enrolled: &Json,
        factor: &str,
        demand: Demand,
    ) -> Result<Narrowed, (ErrorCode, Sentence)> {
        let asks = |factor: &str, then_enrol: bool| {
            Ok(Narrowed {
                factor: factor.to_string(),
                then_enrol,
            })
        };
        if allows_step_factor(allowed, factor) {
            return asks(factor, false);
        }
        if demand != Demand::Key {
            let held = Self::allowed_held_factor(allowed, enrolled);
            if !held.is_empty() {
                return asks(&held, false);
            }
        }
        if demand != Demand::Nothing {
            tracing::info!(
                "{}authn: a {} was demanded of \"{username}\", and the \
                 application allows only {}, none of which they hold to \
                 answer it; refused.",
                sts_core::log::tag(codes::STS_AUTHN_0307),
                match demand {
                    Demand::Key => "security key",
                    _ => "second factor",
                },
                allowed.join(", ")
            );
            return Err((
                codes::STS_AUTHN_0307,
                Sentence::say("refusals.authn.secondFactorDemandUnmet", &[]),
            ));
        }
        if !truthy(enrolled.get("mfaRequired")) {
            // They hold none: the requirement's own step offers what the
            // application allows.
            return asks("", false);
        }
        if self.enrolment_offered_for(allowed) == (false, false) {
            tracing::info!(
                "{}authn: \"{username}\" holds no second factor the \
                 application allows ({}), and none of those can be set up at \
                 sign-in; refused.",
                sts_core::log::tag(codes::STS_AUTHN_0306),
                allowed.join(", ")
            );
            return Err((
                codes::STS_AUTHN_0306,
                Sentence::say("refusals.authn.secondFactorNoneToEnrol", &[]),
            ));
        }
        asks(factor, true)
    }

    /// `enrolAfterProof(res, step, amr)`: every finisher's answer to a step
    /// minted `thenEnrol`, in place of a session. The set-up step carries
    /// what was proved as its first factors.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn enrol_after_proof(
        &self,
        call: &Call,
        step: &Json,
        amr: &[String],
    ) -> Answer {
        let username = text(step.get("username"));
        let allowed: Vec<String> = step["mfaAllowed"]
            .as_array()
            .map(|l| l.iter().map(|one| text(Some(one))).collect())
            .unwrap_or_default();
        if self.enrolment_offered_for(&allowed) == (false, false) {
            // Both were switched off since the step was minted.
            return SignIn::step_refused(
                Sentence::say("refusals.authn.secondFactorNoneToEnrol", &[]),
                400,
            )
            .marked(codes::STS_AUTHN_0306);
        }
        let mut first: Vec<&String> = Vec::new();
        for one in amr {
            if !first.contains(&one) {
                first.push(one);
            }
        }
        let mut setup = json!({
            "authn": step["authn"], "username": username,
            "challenge": self.facts.random_id(32),
            "factor": "enrol", "alternate": "", "backup": false,
            "passwordless": false, "requiredBy": "application",
            "proved": true, "mfaAllowed": allowed, "firstAmr": first,
            "expires": num(self.now() + self.mfa_step_ttl_ms()),
        });
        for carried in ["risk", "riskDecision"] {
            if let Some(held) = step.get(carried).filter(|r| !r.is_null()) {
                setup[carried] = held.clone();
            }
        }
        let id = self.facts.random_id(24);
        self.stores.mfa.set(&id, setup);
        let application = text(step["authn"].get("application"));
        self.facts.audit(&json!({
            "action": "authn.mfa.enrolment.required", "outcome": "success",
            "actor": username, "target": username, "channel": "http",
            "protocol": step["authn"]["protocol"],
            "summary": format!("{username} gave a second factor the \
                application does not allow; asked to set up one it does"),
            "detail": { "requiredBy": "application",
                        "application": application, "allowed": allowed } }));
        tracing::info!(
            "authn: \"{username}\" proved a second factor \"{application}\" \
             does not allow; asking them to set up one it does ({}).",
            allowed.join(", ")
        );
        self.step_answer(call, "mfa", "enrol", &id, MFA_SETUP_PATH, "mfa")
    }
}
