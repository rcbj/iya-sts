// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE SECOND FACTOR AFTER A FIRST ONE THAT IS NO PASSWORD, a wallet's or a
//! certificate's: `beginSecondFactorAfterWallet()` of `authn/authn.ts`. The
//! password is then one more factor there is to ask for.

use super::narrowing::Demand;
use super::*;

/// What was verified first.
pub(super) struct FirstFactor<'a> {
    pub username: &'a str,
    pub amr: &'a [String],
    pub acr: &'a str,
    /// What the log calls it: `a wallet`.
    pub called: &'static str,
}

/// Why the sign-in goes no further.
pub(super) struct FactorRefused {
    pub code: ErrorCode,
    pub why: Sentence,
    pub on_risk: bool,
}

impl SignIn {
    /// `None` where the first factor is enough. The step it answers takes
    /// the place of the pending sign-in.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn second_factor_after(
        &self,
        call: &Call,
        record: &Json,
        first: &FirstFactor<'_>,
        assessed: &mut OnRisk,
    ) -> Result<Option<Answer>, FactorRefused> {
        let username = first.username;
        let application = text(record.get("application"));
        let enrolled = self.mechanisms_for(username);
        let holds_key = number(enrolled.get("mfaKeys")) > 0.0;
        let ask = |facts: Option<&Json>| {
            self.facts.gate_session(&application, username, true, facts)
        };
        // The risk first: a factor the policy names on it is needed whatever
        // else is, and whoever holds none that answers it is refused rather
        // than offered one to enrol.
        if let Some(facts) = assessed.facts.clone() {
            let gate = ask(Some(&facts));
            assessed.decide(&gate, false);
            let key = assessed.factor == "security-key";
            if assessed.refused || (key && !holds_key) {
                let code = if assessed.refused {
                    codes::STS_RISK_0016
                } else {
                    codes::STS_RISK_0018
                };
                assessed.settle(self, &gate, code);
                return Err(FactorRefused {
                    code,
                    why: policy_refused("policyRefused", username),
                    on_risk: true,
                });
            }
        }
        let on_risk = !assessed.factor.is_empty();
        let key_on_risk = assessed.factor == "security-key";
        let requirement = self.credentials.mfa_requirement_for(username);
        let required = truthy(requirement.get("required"));
        let forced = truthy(record.get("forceMfa"));
        let needed = on_risk
            || (first.acr != "mfa"
                && (forced || required || truthy(enrolled.get("mfaRequired"))));
        if !needed {
            return Ok(None);
        }
        // The roles alone. The risk was asked about above, and said to be
        // nothing here: left out, the person's standing would be read.
        let gate = ask(Some(&Json::Null));
        if gate.get("allowed") != Some(&Json::Bool(true)) {
            return Err(FactorRefused {
                code: codes::STS_AUTHN_0009,
                why: gate_sentence(&gate),
                on_risk: false,
            });
        }
        let allowed = self.facts.mfa_allowed_for(&application, username);
        let password = self.facts.authn_allows("password", "second-factor")
            && allows_step_factor(&allowed, "password");
        let mut configured = match text(enrolled.get("secondFactor")) {
            _ if key_on_risk => "webauthn".to_string(),
            // An e-mail answers no risk.
            held if on_risk && held.starts_with("email-") => String::new(),
            held => held,
        };
        let mut then_enrol = false;
        // It keeps whoever holds a factor off the enrolment below: enrolling
        // for them unproved is the bypass.
        let mut narrowed_away = false;
        if !configured.is_empty() && !allows_step_factor(&allowed, &configured)
        {
            let demand = if key_on_risk {
                Demand::Key
            } else if on_risk {
                Demand::Any
            } else {
                Demand::Nothing
            };
            let held = if demand == Demand::Key {
                String::new()
            } else {
                Self::allowed_held_factor(&allowed, &enrolled)
            };
            if !held.is_empty() {
                configured = held;
            } else if password && demand != Demand::Key {
                configured = String::new();
                narrowed_away = true;
            } else {
                let narrowed = self
                    .narrow_second_factor(
                        username,
                        &allowed,
                        &enrolled,
                        &configured,
                        demand,
                    )
                    .map_err(|(code, why)| FactorRefused {
                        code,
                        why,
                        on_risk: false,
                    })?;
                configured = narrowed.factor;
                then_enrol = narrowed.then_enrol;
            }
        }
        let expires = num(self.now() + self.mfa_step_ttl_ms());
        if required && configured.is_empty() && !on_risk && !narrowed_away {
            let offered = self.enrolment_offered_for(&allowed);
            if offered.0 || offered.1 {
                self.stores.pending.delete(&text(record.get("id")));
                let by_user = truthy(requirement.get("byUser"));
                let id = self.facts.random_id(24);
                self.stores.mfa.set(
                    &id,
                    json!({ "authn": record, "username": username,
                        "challenge": self.facts.random_id(32),
                        "factor": "enrol", "alternate": "",
                        "backup": false, "passwordless": false,
                        "requiredBy": if by_user { "account" }
                                      else { "realm" },
                        "firstAmr": first.amr, "mfaAllowed": allowed,
                        "risk": assessed.assessment, "expires": expires }),
                );
                return Ok(Some(self.step_answer(
                    call,
                    "mfa",
                    "enrol",
                    &id,
                    MFA_SETUP_PATH,
                    "mfa",
                )));
            }
        }
        let factor = if configured.is_empty() && password {
            "password".to_string()
        } else {
            configured
        };
        if factor.is_empty() {
            tracing::info!(
                "{}authn: \"{username}\" needs a second factor and holds \
                 none this sign-in can ask for, and the authentication \
                 policy does not accept a password as one; refused.",
                sts_core::log::tag(codes::STS_AUTHN_0256)
            );
            return Err(FactorRefused {
                code: codes::STS_AUTHN_0256,
                why: Sentence::say(
                    "refusals.authn.secondFactorNoneAvailable",
                    &[],
                ),
                on_risk: false,
            });
        }
        self.stores.pending.delete(&text(record.get("id")));
        let holds_code = truthy(enrolled.get("oneTimeCode"));
        let alternate = if key_on_risk {
            ""
        } else if factor == "webauthn" && holds_code {
            "totp"
        } else if factor == "totp" && holds_key {
            "webauthn"
        } else {
            ""
        };
        let codes_left = enrolled
            .get("backupCodes")
            .map_or(0.0, |held| number(held.get("remaining")));
        let mut step = json!({ "authn": record, "username": username,
            "challenge": self.facts.random_id(32), "factor": factor,
            "alternate": alternate, "backup": !key_on_risk && codes_left > 0.0,
            "passwordless": false, "firstAmr": first.amr,
            "passwordAlternate": factor != "password" && password
                && !key_on_risk,
            // Held by nobody here yet (`mechanisms_for()`).
            "email": "",
            "risk": assessed.assessment, "riskKey": key_on_risk,
            "mfaAllowed": allowed, "thenEnrol": then_enrol,
            "expires": expires });
        self.narrow_step(&mut step);
        let path = match factor.as_str() {
            "webauthn" => {
                step["atSignIn"] = json!(true);
                WEBAUTHN_PATH
            }
            "totp" => TOTP_PATH,
            "email-code" => EMAIL_CODE_PATH,
            "email-link" => EMAIL_LINK_PATH,
            _ => PASSWORD_FACTOR_PATH,
        };
        let id = self.facts.random_id(24);
        self.stores.mfa.set(&id, step);
        tracing::info!(
            "authn: \"{username}\" signed in with {} and a second factor is \
             needed ({}); asking for {factor}.",
            first.called,
            if forced {
                "the request demands two"
            } else if required {
                "required of them"
            } else {
                "they hold one"
            }
        );
        Ok(Some(
            self.step_answer(call, "mfa", &factor, &id, path, "mfa"),
        ))
    }
}
