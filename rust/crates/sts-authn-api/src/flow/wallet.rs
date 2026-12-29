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

use super::after_first::FirstFactor;
use super::{text, truthy, Answer, Call, OnRisk, SignIn};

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
            self.note_second_factor_refused(&step, "wallet");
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
        let first = FirstFactor {
            username: &wallet.username,
            amr: &wallet.amr,
            acr: &wallet.acr,
            called: "a wallet",
        };
        self.second_factor_after(call, record, &first, assessed)
            .map_err(|no| {
                if no.on_risk {
                    let why = "refusals.wallet.authenticationFailed";
                    return refused(no.code, why);
                }
                WalletRefused {
                    code: codes::STS_VC_0064,
                    why: no.why,
                    by_policy: true,
                }
            })
    }
}
