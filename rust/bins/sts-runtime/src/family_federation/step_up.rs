// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A STEP-UP AFTER A PARTNER (#565, #1396; `beginStepUp()` to
//! `endStepUpSession()` of `federation_sp.ts`). The partner's answer
//! verified, and a policy asks for more than the partner said: for a second
//! factor the person holds here.
//!
//! The answer is held under a handle that is used once, the browser bound
//! to it by a cookie, and nothing is written until the browser is back. Then
//! the whole sign-in is decided again, with the factor proved here beside
//! what the partner said: who it is, and every policy. It is asked for once.
//!
//! The factor is proved in a session of its own, which says how the browser
//! came by it. **Where the sign-in is then refused, that session is ended**:
//! it was half of a sign-in that did not happen. A session the person
//! already had is left.

use axum::response::Response;
use serde_json::{json, Value as Json};
use sts_authn_api::flow::{AfterPartner, Call};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::realm;
use sts_core::time::now_ms_f64;
use sts_core::unit;
use sts_crypto::{b64, random, secrets};
use sts_federation::record::Record;
use sts_federation::relying::flow::{self, Flow};
use sts_federation::relying::sign_in::{self, SignIn};
use sts_federation::relying::Refused;
use sts_federation::subject::Decision;
use sts_federation::surface;
use sts_oauth::signin::{Begin, SignInHandOff as _};

use super::finish::{said, told, LINK_COOKIE};
use super::stores::NotTaken;
use super::{answer, failed, Step, Turn};
use crate::family::FamilyDeps;

/// What a flow of this step calls itself.
const KIND: &str = "stepup";
/// How the second factor's session says it came to be.
const STEP_UP_VIA: &str = "Federation step-up";
const FAILED: &str = "refusals.federation.what.authenticationFailed";

/// What a policy asked for.
pub(super) struct Wanted {
    /// The factor a decision on risk named; '' for any other.
    pub on_risk: String,
    /// What the sign-in was assessed at; null for nothing.
    pub assessed: Json,
}

/// The session the step's second factor started.
struct Started {
    id: String,
    username: String,
}

fn text_of(value: &Json) -> &str {
    value.as_str().unwrap_or("")
}

fn latest(session: &Json) -> Option<&Json> {
    session["events"].as_array().and_then(|all| all.last())
}

fn is_of(session: &Json, who: &str) -> bool {
    text_of(&session["user"]["username"]).to_lowercase() == who.to_lowercase()
}

// Whether the session's latest event is this person proving a second factor
// here, for this step, since it was begun.
fn proved_here(session: &Json, who: &str, since: f64) -> bool {
    let Some(event) = latest(session) else {
        return false;
    };
    let authority = match &event["authority"]["kind"] {
        Json::Null => "local",
        kind => text_of(kind),
    };
    is_of(session, who)
        && event["via"] == STEP_UP_VIA
        && event["authenticated"] != json!(false)
        && event["acr"] == "mfa"
        && authority == "local"
        && event["at"].as_f64().unwrap_or(0.0) * 1000.0 >= since - 1000.0
}

fn end(deps: &FamilyDeps, started: &Started, status: u16) {
    let Started { id, username } = started;
    let via = format!(
        "a refused federated sign-in after its step-up (answered {status})"
    );
    if deps
        .sessions
        .end_session_by_id(id, &via, "policy")
        .is_some()
    {
        tracing::info!(
            "{}federation: the federated sign-in of \"{username}\" was \
             refused after its step-up, so the session its second factor \
             started was ended.",
            tag(codes::STS_FED_0192)
        );
    } else {
        tracing::error!(
            "{}federation: the session a refused step-up started for \
             \"{username}\" was not there to be ended.",
            tag(codes::STS_FED_0193)
        );
    }
}

impl Turn<'_> {
    /// `beginStepUp()`: the partner's answer waits, and the browser goes to
    /// the step that asks for the factor.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn begin_step_up(
        &mut self,
        record: &Record,
        result: SignIn,
        decision: &Decision,
        wanted: &Wanted,
    ) -> Step<Response> {
        let binding = b64::encode(&random::random_bytes(24).map_err(failed)?);
        let who = decision.username.clone();
        let held = Flow {
            kind: KIND.to_string(),
            id: record.id().to_string(),
            protocol: record.protocol().to_string(),
            username: who.clone(),
            step_started_at: now_ms_f64(),
            binding_hash: secrets::credential_digest(&binding)
                .map_err(failed)?,
            result: Some(SignIn {
                stepped_up: true,
                ..result
            }),
            ..Flow::default()
        };
        let started = held.start(false).map_err(failed)?;
        let begin = Begin {
            return_to: format!("{}/{}", surface::path(KIND), started.handle),
            protocol: STEP_UP_VIA.to_string(),
            locked_username: who.clone(),
            details: json!([{
                "label": "Signing in through",
                "value": record.label(),
                "note": format!(
                    "this sign-in needs a second factor you hold here ({})",
                    match wanted.on_risk.as_str() {
                        "" => "mfa",
                        factor => factor,
                    }
                ),
            }]),
            ..Begin::default()
        };
        let request = self.arrived.session_request();
        let to = self
            .fed
            .begin
            .begin_authentication(&begin, &request)
            .map_err(failed)?;
        let waiting = to.split_once("authn=").map_or("", |(_, id)| id);
        let call = Call {
            request: (*request).clone(),
            base: self.arrived.base.clone(),
            prefix: self.arrived.prefix.clone(),
            certificate: None,
        };
        let asked = AfterPartner {
            pending: waiting.split('&').next().unwrap_or(""),
            username: &who,
            risk: &wanted.assessed,
            on_risk: &wanted.on_risk,
        };
        let step = self
            .deps()
            .signin
            .second_factor_after_partner(&call, &asked);
        let Some(to) = step else {
            return Err(Refused::new(
                403,
                codes::STS_RISK_0018,
                "Authentication failed",
                "The assertion verified, and this sign-in needs a second \
                 factor held here, which this account does not have.",
            ));
        };
        self.fed.stores.put(&started).map_err(failed)?;
        let cookie = self.step_cookie(&binding);
        self.out.append_cookie(cookie);
        tracing::info!(
            "federation: {} signed in {who} and a policy asked for a \
             step-up; a second factor held here is asked for.",
            record.id()
        );
        Ok(self.sent_to(&to))
    }

    /// `GET /federation/stepup/{handle}` (`stepUpEndpoint()`): they are back
    /// from proving a second factor.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn step_up(&mut self) -> Step<Response> {
        self.surface = true;
        if !self.fed.enabled() {
            return Ok(self.not_here(json!({ "kind": "off" })));
        }
        let handle = self.arrived.last_segment();
        let none = || {
            Refused::new(
                400,
                codes::STS_FED_0100,
                said("refusals.federation.what.noSignInWaiting"),
                told(
                    "refusals.federation.noStepFederated",
                    &[("handle", &handle)],
                ),
            )
        };
        // One of another kind is not taken up here, and stays.
        let stores = &self.fed.stores;
        let waiting = flow::is_handle(&handle)
            && stores.held(&handle).is_some_and(|flow| flow.kind == KIND);
        if !waiting {
            return Err(none());
        }
        let held = match stores.take(self.rt, &handle) {
            Ok(flow) => flow,
            Err(NotTaken::Unknown) => return Err(none()),
            Err(NotTaken::Unasked) => return Err(answer::not_now()),
        };
        let started = self.started_by(&held);
        let done = self.stepped_up(&held);
        let status = match &done {
            Ok(response) => response.status().as_u16(),
            Err(no) => no.status,
        };
        if let Some(started) = started.filter(|_| status >= 400) {
            self.end_step_session(started, status);
        }
        done
    }

    // The checks, and the sign-in the step was asked for.
    fn stepped_up(&mut self, held: &Flow) -> Step<Response> {
        let who = held.username.as_str();
        let record = self.still_usable(
            &held.id,
            "refusals.federation.relationshipGonePartner",
        )?;
        let presented = self.arrived.cookie(LINK_COOKIE);
        self.drop_step_cookie();
        if !flow::same_browser(&presented, &held.binding_hash) {
            return Err(Refused::new(
                403,
                codes::STS_FED_0111,
                said(FAILED),
                said("refusals.federation.stepOtherBrowserFederated"),
            ));
        }
        let request = self.arrived.session_request();
        let session = self.deps().sessions.session_of(&request, false);
        let fresh = self.arrived.asked("authn_error").is_empty()
            && session
                .as_ref()
                .is_some_and(|s| proved_here(s, who, held.step_started_at));
        let proved = session.as_ref().filter(|_| fresh).and_then(latest);
        let Some(proved) = proved else {
            let has = match session {
                Some(_) => "different",
                None => "none",
            };
            return Err(Refused::new(
                403,
                codes::STS_FED_0178,
                said(FAILED),
                told(
                    "refusals.federation.stepUpNeedsFactor",
                    &[("username", who), ("held", has)],
                ),
            ));
        };
        let methods = proved["amr"].as_array().cloned().unwrap_or_default();
        let mut result = held.result.clone().unwrap_or_default();
        // What verified the answer is asked for again: it was held for as
        // long as the person took.
        let signer = self.held_signer(&result)?;
        self.still_accepted(&record, &signer)?;
        result.amr = sign_in::federated_amr(&methods);
        result.acr = "mfa".to_string();
        result.stepped_up = true;
        self.complete(&record, &Flow::default(), result)
    }

    // `holdStepUpSession()`: a session that began with this step.
    fn started_by(&self, held: &Flow) -> Option<Started> {
        let sessions = &self.deps().sessions;
        let request = self.arrived.session_request();
        let session = sessions.session_of(&request, false)?;
        let began = sessions.session_started_at(&session) as f64;
        let by_it = latest(&session)?["via"] == STEP_UP_VIA
            && session["eventsDropped"].as_f64().unwrap_or(0.0) == 0.0
            && is_of(&session, &held.username)
            && began >= held.step_started_at - 1000.0;
        by_it.then(|| Started {
            id: text_of(&session["id"]).to_string(),
            username: held.username.clone(),
        })
    }

    // `endStepUpSession()`. A refusal of the 500s takes back what its
    // request wrote, and this is to stay: it is then done for itself.
    fn end_step_session(&mut self, started: Started, status: u16) {
        let sessions = self.deps().sessions.clone();
        sessions.clear_session_cookie(&mut self.out, "");
        if status < 500 || !unit::inside() {
            end(self.deps(), &started, status);
            return;
        }
        let shared = self.fed.shared.clone();
        let one = realm::current();
        let _in = self.rt.enter();
        unit::background("a refused step-up's session is ended", async move {
            let pool = shared.deps.threads.blocking.clone();
            let done = pool.run(move || {
                realm::run_sync(one, || end(&shared.deps, &started, status));
            });
            if let Err(e) = done.await {
                tracing::error!(
                    "{}federation: the session a refused step-up started \
                     could not be ended: {e}",
                    tag(codes::STS_FED_0193)
                );
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_second_factor_proved_here_for_the_step_answers_it() {
        let session = |event: Json| json!({ "user": { "username": "Ann" }, "events": [event] });
        let good = json!({ "via": STEP_UP_VIA, "at": 100, "acr": "mfa" });
        let ok = |s: &Json| proved_here(s, "ann", 100_500.0);
        assert!(ok(&session(good.clone())));
        assert!(!proved_here(&session(good.clone()), "bob", 0.0));
        for (name, value) in [
            ("via", json!("OAuth")),
            ("at", json!(99)),
            ("acr", json!("1")),
            ("authenticated", json!(false)),
            ("authority", json!({ "kind": "federation" })),
        ] {
            let mut event = good.clone();
            event[name] = value;
            assert!(!ok(&session(event)), "{name}");
        }
        assert!(!ok(&json!({ "user": { "username": "ann" } })));
    }
}
