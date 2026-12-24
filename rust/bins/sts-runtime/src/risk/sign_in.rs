// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The engine as the sign-in service asks it, and what is written of a
//! refused password. The session core works on a thread that may wait, and
//! an assessment is waited for there ([`Risk::settle`]); one that cannot be
//! made is none, and the sign-in is decided without it.

use serde::Deserialize;
use serde_json::{json, Value as Json};
use sts_authn::ports::{Request, RiskAssessment};
use sts_core::errors;
use sts_credentials::js;
use sts_risk::engine::{
    Assessment, Context, Credential, DeviceFact, Family, Outcome, Risk as Held,
    SignIn, FEDERATED_SIGNUP_DOOR,
};

use super::Risk;
use sts_risk::failures::FailurePorts;

fn of(input: &Json, name: &str) -> String {
    js::string_or(input.get(name), "")
}

/// A door's question, as the engine is asked it.
fn sign_in(input: &Json) -> SignIn {
    let username = of(input, "username");
    let null = Json::Null;
    let device = input.get("registeredDevice").unwrap_or(&null);
    SignIn {
        subject: of(input, "subject"),
        session_id: of(input, "sessionId"),
        door: of(input, "door"),
        client_id: of(input, "clientId"),
        context: Context::read(input.get("context").unwrap_or(&null)),
        user_agent: of(input, "userAgent"),
        device: DeviceFact::read(device, &username),
        device_awaited: js::truthy_opt(input.get("deviceAwaited")),
        of_a_session: false,
        username,
    }
}

/// The assessment a step of the sign-in carried; none where there is none.
fn assessment(carried: &Json) -> Option<Assessment> {
    if !js::truthy(carried) {
        return None;
    }
    Assessment::deserialize(carried)
        .inspect_err(|e| tracing::warn!("risk: not an assessment: {e}"))
        .ok()
        .filter(|a| !a.row.id.is_empty())
}

fn json_of(assessment: &Assessment) -> Json {
    serde_json::to_value(assessment).unwrap_or_else(|e| {
        tracing::warn!("risk: an assessment that is no JSON: {e}");
        Json::Null
    })
}

impl Risk {
    /// `assessSignIn(null, name, door, { credential })`: a sign-in with no
    /// browser behind it, from the peer the audit log names. None for a name
    /// that is nobody's.
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn assess_named(
        &self,
        username: &str,
        door: &str,
        credential: &str,
    ) -> Option<Assessment> {
        let subject = self.service.subject_of(username);
        if subject.is_empty() {
            return None;
        }
        self.engine
            .assess(SignIn {
                subject,
                username: username.to_string(),
                door: door.to_string(),
                context: Context {
                    address: sts_audit::AuditLog::current_address(),
                    credential: Credential {
                        kind: credential.to_string(),
                        ..Credential::default()
                    },
                    ..Context::default()
                },
                ..SignIn::default()
            })
            .await
    }

    /// An account a partner's sign-in made, for the counts of a network's.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn signed_up(&self, username: &str) {
        self.failures.record(
            username,
            FEDERATED_SIGNUP_DOOR,
            Some(errors::codes::STS_RISK_0050),
            &sts_audit::AuditLog::current_address(),
        );
    }

    /// What a policy is told of an assessment; null for nothing.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn facts_about(
        &self,
        made: &Assessment,
        amr: &[String],
        acr: &str,
    ) -> Json {
        let held = Held::of(made);
        let facts = self.engine.facts_of(Some(&held), amr, acr, &[]);
        super::facts_json(facts.as_ref())
    }

    /// What a policy decided on it, where no session starts.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn decided(
        &self,
        made: &Assessment,
        decision: &str,
        policy: &str,
        code: Option<errors::ErrorCode>,
    ) {
        let outcome = Outcome {
            decision: decision.to_string(),
            policy: policy.to_string(),
            error_code: code.map(|c| c.to_string()).unwrap_or_default(),
            ..Outcome::default()
        };
        self.engine.settle(&made.row.id, outcome, Some(made));
    }
}

impl RiskAssessment for Risk {
    fn assess(
        &self,
        session: &Json,
        event: &Json,
        via: &Json,
        detail: &Json,
        request: Option<&Request>,
    ) {
        let user = &session["user"];
        if of(user, "sub").is_empty()
            || js::truthy_opt(detail.get("key"))
            || detail.get("authenticated") == Some(&json!(false))
            || detail.get("risk").is_some_and(|risk| !risk.is_null())
        {
            return;
        }
        let door = match js::string_or(Some(via), "") {
            none if none.is_empty() => of(event, "via"),
            door => door,
        };
        self.engine.assess_after(sign_in(&json!({
            "subject": user["sub"], "username": of(user, "username"),
            "sessionId": session["id"], "door": door,
            "clientId": of(detail, "application"),
            "context": event["context"],
            "registeredDevice": event["registeredDevice"],
            "userAgent": request.map_or("", |r| r.user_agent.as_str()),
        })));
    }

    fn assess_sign_in(&self, input: &Json) -> Option<Json> {
        // Boxed: what an assessment awaits is too large for a caller's
        // frame.
        let work = Box::pin(self.engine.assess(sign_in(input)));
        let made = self
            .settle(work)
            .inspect_err(|e| tracing::warn!("risk: not assessed: {e}"));
        made.ok().flatten().as_ref().map(json_of)
    }

    fn assess_moved(&self, input: &Json) {
        self.engine.assess_moved(SignIn {
            of_a_session: true,
            ..sign_in(input)
        });
    }

    fn amend(&self, carried: &Json, device: &Json, who: &str) -> Json {
        let Some(made) = assessment(carried) else {
            return Json::Null;
        };
        let device = DeviceFact::read(device, who);
        json_of(&self.engine.amend(made, device, who))
    }

    fn risk_of(&self, carried: &Json) -> Json {
        assessment(carried).map_or(Json::Null, |a| Held::of(&a).to_json())
    }

    fn facts_of(
        &self,
        risk: &Json,
        amr: &[String],
        acr: &str,
        kinds: &[String],
    ) -> Json {
        let held = Held::read(risk);
        let facts = self.engine.facts_of(held.as_ref(), amr, acr, kinds);
        super::facts_json(facts.as_ref())
    }

    fn settle(&self, carried: &Json, outcome: &Json) {
        let Some(made) = assessment(carried) else {
            return;
        };
        let outcome = Outcome {
            decision: of(outcome, "decision"),
            policy: of(outcome, "policy"),
            error_code: of(outcome, "errorCode"),
            session_id: of(outcome, "sessionId"),
            username: of(outcome, "username"),
        };
        self.engine.settle(&made.row.id, outcome, Some(&made));
    }

    // Hot path (every request with a session): no span, as the trait's.
    fn place(&self, context: &Json) -> [String; 3] {
        let (browser, stack, network) = Context::read(context).place();
        [browser, stack, network]
    }

    fn same_browser(&self, device: &Json, user_agent: &str) -> bool {
        let read = sts_risk::engine::browser_of(user_agent);
        Family::deserialize(device).is_ok_and(|held| {
            held.browser == read.browser && held.os == read.os
        })
    }

    fn refused(&self, username: &str, door: &str, code: &str) {
        let address = sts_audit::AuditLog::current_address();
        let code = errors::known(code);
        self.failures.record(username, door, code, &address);
    }
}
