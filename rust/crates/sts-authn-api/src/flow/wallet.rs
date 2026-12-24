// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT FOLLOWS A WALLET'S ANSWER, from Node's `authn.ts` and
//! `vc_signin.ts`:
//!
//! | Here | Node |
//! |---|---|
//! | [`SignIn::finish_with_wallet`] | `finishWithWallet()` |
//! | [`SignIn::sign_in_with_wallet`] | `finish()` from `assessSignIn()` on |
//! | [`SignIn::second_factor_after_wallet`] | `beginSecondFactorAfterWallet()` |
//!
//! The caller verified the answer and used it up. Nothing here reads a
//! presentation or a token.

use serde_json::{json, Map, Value as Json};
use sts_authn::ports::Response;
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::sentence::Sentence;
use sts_credentials::evidence::Evidence;

use super::{
    num, number, text, truthy, Answer, Call, OnRisk, SignIn, EMAIL_CODE_PATH,
    EMAIL_LINK_PATH, MFA_SETUP_PATH, TOTP_PATH, WEBAUTHN_PATH,
};

/// The page a password is asked for on as the second factor.
const PASSWORD_FACTOR_PATH: &str = "/authn/password-factor";

/// Whom a wallet's answer named, and how good it was.
#[derive(Debug, Clone)]
pub struct WalletEvidence {
    pub username: String,
    pub amr: Vec<String>,
    pub acr: String,
    /// `VIA` or `VIA_SELF_ISSUED`: the door the session is recorded under.
    pub via: &'static str,
    /// The credential the session is recorded under.
    pub credential: Json,
    /// `protocol`, `method`, `note` and `summary` of the session's record.
    pub detail: Map<String, Json>,
}

/// Why a wallet that answered well signs nobody in.
#[derive(Debug, Clone)]
pub struct WalletRefused {
    pub code: ErrorCode,
    pub why: Sentence,
    /// The issuance policy refused it, rather than the sign-in's own rules.
    pub by_policy: bool,
}

fn refused(code: ErrorCode, key: &str) -> WalletRefused {
    WalletRefused {
        code,
        why: Sentence::say(key, &[]),
        by_policy: false,
    }
}

impl SignIn {
    /// A wallet's answer to a second-factor step.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn finish_with_wallet(
        &self,
        call: &Call,
        id: &str,
        wallet: &WalletEvidence,
    ) -> Result<Answer, WalletRefused> {
        let Some(mut step) = self.mfa_step_for(id, "") else {
            let key = "refusals.authn.walletStepExpired";
            return Err(refused(codes::STS_VC_0084, key));
        };
        let username = text(step.get("username"));
        // A WALLET IS NEVER WHAT FOLLOWS A PASSWORDLESS STEP: the session
        // would claim the password nobody typed. A decoy step signs nobody
        // in. Asked first, so the two are refused alike.
        let decoy = truthy(step.get("decoy"));
        if decoy || truthy(step.get("passwordless")) {
            tracing::info!(
                "{}authn: a wallet answered the passwordless step of \
                 \"{username}\"; refused.",
                tag(codes::STS_AUTHN_0640)
            );
            let note = if decoy {
                "no-passkey-held"
            } else {
                "passwordless"
            };
            let code = codes::STS_AUTHN_0640;
            self.note_refused(&step, &username, "wallet", code, note);
            return Err(refused(code, "refusals.authn.passkeyNotAccepted"));
        }
        let mut amr = SignIn::first_amr_of(&step);
        if amr.iter().any(|one| one == "pop") {
            let key = "refusals.authn.walletTwice";
            return Err(refused(codes::STS_VC_0084, key));
        }
        if wallet.username != username {
            let key = "refusals.authn.walletOtherPerson";
            return Err(refused(codes::STS_VC_0084, key));
        }
        // The set-up that follows a proof is not here yet, for a wallet as
        // for every other factor.
        if truthy(step.get("thenEnrol")) {
            let key = "refusals.authn.secondFactorNoneToEnrol";
            return Err(refused(codes::STS_AUTHN_0306, key));
        }
        self.stores.mfa.delete(id);
        for one in &wallet.amr {
            if !amr.contains(one) {
                amr.push(one.clone());
            }
        }
        let evidence = Evidence {
            amr,
            acr: "mfa".into(),
            credential: json!({ "kind": "wallet" }),
        };
        let record = step["authn"].take();
        let mut said = Map::new();
        said.insert(
            "application".into(),
            json!(text(record.get("application"))),
        );
        if let Some(risk) = step.get("risk").filter(|one| !one.is_null()) {
            said.insert("risk".into(), risk.clone());
        }
        let mut say = |name: &str, value: String| {
            said.insert(name.to_string(), json!(value));
        };
        say(
            "method",
            "a password and a wallet (a verifiable presentation, proof of \
             possession of the key its credential is bound to)"
                .into(),
        );
        say(
            "note",
            "Two factors: the password typed at the sign-in screen, then a \
             verified presentation of a credential this realm issued to the \
             same person."
                .into(),
        );
        say(
            "summary",
            format!("{username} completed the second factor with a wallet"),
        );
        let mut response = Response::default();
        let started = evidence.start_session(
            &self.sessions,
            &mut response,
            &username,
            &text(record.get("protocol")),
            &mut said,
            Some(&call.request),
        );
        if started.is_none() {
            let key = "refusals.authn.policyRefusedSession";
            return Err(refused(codes::STS_VC_0064, key));
        }
        let mut answer =
            self.return_to_caller(call, &record, None, Some(&response));
        answer.cookies = response.cookies;
        Ok(answer)
    }

    /// A wallet's answer to a pending sign-in: a second factor where one is
    /// needed, else the session.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn sign_in_with_wallet(
        &self,
        call: &Call,
        record: &Json,
        wallet: &WalletEvidence,
    ) -> Result<Answer, WalletRefused> {
        let username = &wallet.username;
        let mut said = wallet.detail.clone();
        said.insert(
            "application".into(),
            json!(text(record.get("application"))),
        );
        let mut about = said.clone();
        about.insert("credential".into(), wallet.credential.clone());
        // A key may answer next, and prove the device.
        about.insert("deviceAwaited".into(), json!(true));
        let assessment = self.sessions.assess_sign_in(
            &call.request,
            username,
            wallet.via,
            &about,
        );
        let mut on_risk =
            OnRisk::of(self, assessment, &wallet.amr, &wallet.acr);
        if let Some(step) =
            self.second_factor_after_wallet(call, record, wallet, &mut on_risk)?
        {
            return Ok(step);
        }
        if !on_risk.assessment.is_null() {
            said.insert("risk".into(), on_risk.assessment);
        }
        let evidence = Evidence {
            amr: wallet.amr.clone(),
            acr: wallet.acr.clone(),
            credential: wallet.credential.clone(),
        };
        let mut response = Response::default();
        let started = evidence.start_session(
            &self.sessions,
            &mut response,
            username,
            wallet.via,
            &mut said,
            Some(&call.request),
        );
        if started.is_none() {
            tracing::info!(
                "oid4vp-signin: the issuance policy refused a session for \
                 {username} after a verified presentation."
            );
            return Err(WalletRefused {
                by_policy: true,
                ..refused(
                    codes::STS_VC_0064,
                    "refusals.wallet.policyRefusedVerified",
                )
            });
        }
        self.stores.pending.delete(&text(record.get("id")));
        let mut answer =
            self.return_to_caller(call, record, None, Some(&response));
        answer.cookies = response.cookies;
        Ok(answer)
    }

    fn second_factor_after_wallet(
        &self,
        call: &Call,
        record: &Json,
        wallet: &WalletEvidence,
        assessed: &mut OnRisk,
    ) -> Result<Option<Answer>, WalletRefused> {
        let username = wallet.username.as_str();
        let application = text(record.get("application"));
        let enrolled = self.mechanisms_for(username);
        let holds_key = number(enrolled.get("mfaKeys")) > 0.0;
        let ask = |facts: Option<&Json>| {
            self.facts.gate_session(&application, username, true, facts)
        };
        // The risk first: a factor the policy names on it is needed whatever
        // else is, and whoever holds none that answers it is refused rather
        // than offered one to enrol.
        let on_risk = assessed.facts.as_ref().map(|facts| ask(Some(facts)));
        if let Some(gate) = &on_risk {
            assessed.decide(gate, false);
            let key = assessed.factor == "security-key";
            if assessed.refused || (key && !holds_key) {
                let code = if assessed.refused {
                    codes::STS_RISK_0016
                } else {
                    codes::STS_RISK_0018
                };
                assessed.settle(self, gate, code);
                let why = "refusals.wallet.authenticationFailed";
                return Err(refused(code, why));
            }
        }
        let risk_factor = assessed.factor.clone();
        let key_on_risk = risk_factor == "security-key";
        let requirement = self.credentials.mfa_requirement_for(username);
        let required = truthy(requirement.get("required"));
        let forced = truthy(record.get("forceMfa"));
        let needed = !risk_factor.is_empty()
            || (wallet.acr != "mfa"
                && (forced || required || truthy(enrolled.get("mfaRequired"))));
        if !needed {
            return Ok(None);
        }
        let gate = on_risk.unwrap_or_else(|| ask(None));
        // One that asks for a factor is answered by it, and asked again when
        // the session starts.
        if risk_factor.is_empty()
            && gate.get("allowed") != Some(&Json::Bool(true))
        {
            return Err(WalletRefused {
                code: codes::STS_VC_0064,
                why: super::gate_sentence(&gate),
                by_policy: true,
            });
        }
        let allowed = self.facts.mfa_allowed_for(&application, username);
        let may = |factor: &str| {
            let named = |kinds: &[&str]| {
                allowed.is_empty()
                    || allowed.iter().any(|a| kinds.contains(&a.as_str()))
            };
            match factor {
                "webauthn" => named(&["securityKey"]),
                "totp" => named(&["totp", "hotp", "yubico-otp"]),
                "email-code" => named(&["emailCode"]),
                "email-link" => named(&["emailLink"]),
                other => named(&[other]),
            }
        };
        let holds_code = truthy(enrolled.get("oneTimeCode"));
        let password = self.facts.authn_allows("password", "second-factor")
            && may("password");
        let configured = match text(enrolled.get("secondFactor")) {
            _ if key_on_risk => "webauthn".to_string(),
            // An e-mail answers no risk.
            held if !risk_factor.is_empty() && held.starts_with("email-") => {
                String::new()
            }
            held => held,
        };
        // Another factor they hold, where the application does not take the
        // one they are configured for; then the password. Where neither is
        // taken the one they hold would be proved and another enrolled,
        // which is not here yet: refused below.
        let mut factor = configured.clone();
        if !factor.is_empty() && !may(&factor) {
            factor = if holds_key && may("webauthn") {
                "webauthn".into()
            } else if holds_code && !key_on_risk && may("totp") {
                "totp".into()
            } else {
                String::new()
            };
            if factor.is_empty() && (key_on_risk || !password) {
                tracing::info!(
                    "{}authn: \"{username}\" holds no second factor \
                     \"{application}\" allows ({}); refused.",
                    tag(codes::STS_AUTHN_0306),
                    allowed.join(", ")
                );
                return Err(WalletRefused {
                    by_policy: true,
                    ..refused(
                        codes::STS_VC_0064,
                        "refusals.authn.secondFactorNoneToEnrol",
                    )
                });
            }
        }
        let challenge = self.facts.random_id(32);
        let expires = num(self.now() + self.mfa_step_ttl_ms());
        // Only for somebody who holds nothing: enrolling for a person whose
        // own factor was not asked for is the bypass.
        if required && configured.is_empty() && risk_factor.is_empty() {
            let offered = self.enrolment_offered_for(&allowed);
            if offered.0 || offered.1 {
                self.stores.pending.delete(&text(record.get("id")));
                let by_user = truthy(requirement.get("byUser"));
                let id = self.facts.random_id(24);
                self.stores.mfa.set(
                    &id,
                    json!({ "authn": record, "username": username,
                        "challenge": challenge, "factor": "enrol",
                        "alternate": "", "backup": false,
                        "passwordless": false,
                        "requiredBy": if by_user { "account" }
                                      else { "realm" },
                        "firstAmr": wallet.amr, "mfaAllowed": allowed,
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
        if factor.is_empty() && password {
            factor = "password".into();
        }
        if factor.is_empty() {
            tracing::info!(
                "{}authn: \"{username}\" needs a second factor and holds \
                 none this sign-in can ask for; refused.",
                tag(codes::STS_AUTHN_0256)
            );
            return Err(WalletRefused {
                by_policy: true,
                ..refused(
                    codes::STS_VC_0064,
                    "refusals.authn.secondFactorNoneAvailable",
                )
            });
        }
        self.stores.pending.delete(&text(record.get("id")));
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
            "challenge": challenge, "factor": factor,
            "alternate": alternate, "backup": !key_on_risk && codes_left > 0.0,
            "passwordless": false, "firstAmr": wallet.amr,
            "passwordAlternate": factor != "password" && password
                && !key_on_risk,
            // Held by nobody here yet (`mechanisms_for()`).
            "email": "",
            "risk": assessed.assessment, "riskKey": key_on_risk,
            "mfaAllowed": allowed, "thenEnrol": false,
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
            "authn: \"{username}\" signed in with a wallet and a second \
             factor is needed ({}); asking for {factor}.",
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
