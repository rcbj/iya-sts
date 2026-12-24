// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE RISK OF A SIGN-IN, AS A SESSION HOLDS IT (#62; `assessSignIn()`,
//! `settleRisk()`, `noticeRiskDrift()`, `adoptSessionRisk()`,
//! `sessionsForRisk()`).
//!
//! A door that authenticates a person asks for an assessment once the
//! credential has verified and before the session starts, and hands it to
//! [`Sessions::start_session`] as `detail.risk`. The issuance policy is
//! told of it and decides; nothing here does. A process that assesses no
//! risk tells the policy nothing.

use serde_json::{json, Value};

use super::{obj, Sessions};
use crate::js::{self, Object};
use crate::ports::Request;

/// What a session is about to be decided on.
#[derive(Default)]
pub(super) struct Assessed {
    /// The assessment the door handed in, with the device its ceremony
    /// proved; null where it handed none.
    pub assessment: Value,
    /// The risk the session carries; null where there is none.
    pub risk: Value,
    /// What the policy is told; `None` where the door assessed nothing, and
    /// the gate asks for the person's standing itself.
    pub facts: Option<Value>,
    pub decision: String,
}

impl Assessed {
    // A hot path (every sign-in): no span.
    pub(super) fn text(&self, name: &str) -> String {
        js::or_empty(self.risk.get(name))
    }

    /// The policy's answer, as it is written on the assessment.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn decided(&mut self, answer: &Value) {
        let risk = &answer["risk"];
        if js::truthy(Some(risk)) {
            let observed = js::truthy(risk.get("observed"));
            let action = js::or_empty(risk.get("action"));
            let before = if observed { "observe:" } else { "" };
            self.decision = format!("{before}{action}");
        }
    }
}

impl Sessions {
    /// `assessSignIn(req, username, via, detail)`: none for a caller with a
    /// key, for nobody, for a name with no subject, and where nothing could
    /// be assessed.
    #[tracing::instrument(level = "debug", skip_all, fields(username))]
    pub fn assess_sign_in(
        &self,
        request: &Request,
        username: &str,
        via: &str,
        detail: &Object,
    ) -> Option<Value> {
        let risk = self.deps.risk.as_ref()?;
        if js::truthy(detail.get("key"))
            || detail.get("authenticated") == Some(&Value::Bool(false))
        {
            return None;
        }
        let user = self.deps.people.user_for(username);
        let subject = match js::or_empty(user.get("sub")) {
            // Somebody a partner's sign-in is about to make: the door names
            // who, so what is known of the network counts for them too.
            none if none.is_empty() => {
                js::or_empty(detail.get("provisionalSubject"))
            }
            sub => sub,
        };
        if subject.is_empty() {
            return None;
        }
        let device = self.device_for(detail, Some(username), Some(request));
        risk.assess_sign_in(&json!({
            "subject": subject, "username": username, "sessionId": "",
            "door": via,
            "clientId": js::or_empty(detail.get("application")),
            "context": self.context_of(username, detail, Some(request)),
            "registeredDevice": device,
            "deviceAwaited": detail.get("deviceAwaited")
                == Some(&Value::Bool(true)),
            "userAgent": request.user_agent,
        }))
    }

    /// What a session is decided on. The device this authentication proved
    /// is put into an assessment that was made before its ceremony, once:
    /// the amended one is left on `detail`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn assessed(
        &self,
        detail: &mut Object,
        username: &str,
        (amr, acr): (&[String], &str),
        request: Option<&Request>,
    ) -> Assessed {
        let mut out = Assessed {
            decision: match js::or_empty(detail.get("riskDecision")) {
                none if none.is_empty() => "permit".into(),
                said => said,
            },
            ..Assessed::default()
        };
        let Some(risk) = &self.deps.risk else {
            return out;
        };
        let held = detail.get("risk").filter(|risk| !risk.is_null());
        let Some(held) = held.cloned() else {
            return out;
        };
        out.assessment = held;
        if js::truthy(out.assessment.get("deviceAwaited"))
            && !js::truthy(detail.get("key"))
        {
            let device = self.device_for(detail, Some(username), request);
            out.assessment = risk.amend(&out.assessment, &device, username);
            detail.insert("risk".into(), out.assessment.clone());
        }
        if js::truthy(Some(&out.assessment)) {
            out.risk = risk.risk_of(&out.assessment);
        }
        let kind = detail.get("credential").and_then(|c| c.get("kind"));
        let mut kinds = vec![js::or_empty(kind)];
        kinds.retain(|kind| !kind.is_empty());
        out.facts = Some(risk.facts_of(&out.risk, amr, acr, &kinds));
        out
    }

    /// `settleRisk()`: what was decided, written on the assessment.
    /// `outcome` is `{ decision, errorCode, policy, sessionId, username }`,
    /// each where there is one.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn settle_risk(&self, assessment: &Value, outcome: &Value) {
        if let Some(risk) = self
            .deps
            .risk
            .as_ref()
            .filter(|_| js::truthy(Some(assessment)))
        {
            risk.settle(assessment, outcome);
        }
    }

    /// `riskOf()` of an assessment; null where there is none.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn risk_of(&self, assessment: &Value) -> Value {
        let risk = self.deps.risk.as_ref();
        risk.filter(|_| js::truthy(Some(assessment)))
            .map_or(Value::Null, |risk| risk.risk_of(assessment))
    }

    /// `factsOf()` of a risk, for a door that asks the policy itself.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn risk_facts(&self, risk: &Value, amr: &[String], acr: &str) -> Value {
        let port = self.deps.risk.as_ref();
        port.map_or(Value::Null, |port| port.facts_of(risk, amr, acr, &[]))
    }

    /// `noticeRiskDrift(session, req)`: a session presented from another
    /// browser, TLS client or network than it was signed in from is assessed
    /// again there, once for each place, and nobody waits for it.
    // Hot path (every request with a session): no span.
    pub(super) fn notice_risk_drift(
        &self,
        id: &str,
        session: &Value,
        request: &Request,
    ) {
        let Some(risk) = &self.deps.risk else {
            return;
        };
        let held = &session["risk"];
        let events = session.get("events").and_then(Value::as_array);
        let last = events.and_then(|e| e.last()).map(|e| &e["context"]);
        let Some(last) = last.filter(|context| {
            js::truthy(Some(context))
                && js::truthy(Some(held))
                && !js::truthy(session.get("credentialKey"))
                && session.get("authenticated") != Some(&Value::Bool(false))
        }) else {
            return;
        };
        let user = &session["user"];
        let subject = js::or_empty(user.get("sub"));
        if subject.is_empty() {
            return;
        }
        let none = Object::new();
        let name = js::or_empty(user.get("username"));
        let now = self.context_of(&name, &none, Some(request));
        let (was, is) = (risk.place(last), risk.place(&now));
        let key = is.join("|");
        if is == was || js::or_empty(session.get("riskDriftKey")) == key {
            return;
        }
        let mut moved = Vec::new();
        // A browser that updated itself is the same one: its family is
        // compared, where the session knows it.
        if is[0] != was[0]
            && (!js::truthy(held.get("device"))
                || !risk.same_browser(&held["device"], &request.user_agent))
        {
            moved.push("device");
        }
        if is[1] != was[1] {
            moved.push("TLS client");
        }
        if is[2] != was[2] {
            moved.push("network");
        }
        // Only one of several requests from the new place assesses it.
        let mut mine = false;
        let there = self.note_session_changed(id, |row| {
            mine = js::or_empty(row.get("riskDriftKey")) != key;
            row.insert("riskDriftKey".into(), json!(key));
        });
        if moved.is_empty() || !mine || !there {
            return;
        }
        let username = js::or_empty(user.get("username"));
        let moved = moved.join(" and ");
        tracing::info!(
            "authn: session {id} of \"{username}\" was presented with its \
             {moved} changed; assessing it again."
        );
        // What THIS request proves of a device: a copied cookie proves none.
        let device = self.device_for(&none, Some(&username), Some(request));
        risk.assess_moved(&json!({
            "subject": subject, "username": username, "sessionId": id,
            "door": format!("a live session whose {moved} changed"),
            "clientId": "", "context": now, "registeredDevice": device,
            "userAgent": request.user_agent,
        }));
    }

    /// `adoptSessionRisk(id, risk)`: `false` where the session has ended.
    #[tracing::instrument(level = "debug", skip(self, risk))]
    pub fn adopt_risk(&self, id: &str, risk: &Value) -> bool {
        let live = self
            .session_by_id(id)
            .is_some_and(|s| self.session_ended(Some(&s), 0.0).is_empty());
        live && self.note_session_changed(id, |row| {
            row.insert("risk".into(), risk.clone());
        })
    }

    /// `sessionsForRisk()`: the ambient realm's live sessions of people that
    /// carry a risk, by id.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn sessions_for_risk(&self) -> Vec<(String, Value)> {
        let mut all = self.here().pick(|_, session| {
            js::truthy(session.get("risk"))
                && !js::truthy(session.get("credentialKey"))
                && session.get("authenticated") != Some(&Value::Bool(false))
        });
        all.retain(|(_, s)| self.session_ended(Some(s), 0.0).is_empty());
        all
    }

    /// `assessRisk()`: a session whose door assessed nothing before it began
    /// is assessed now, and nothing waits for that.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn assess_after(
        &self,
        session: &Value,
        event: &Value,
        via: &str,
        detail: &Object,
        request: Option<&Request>,
    ) {
        if let Some(risk) = &self.deps.risk {
            risk.assess(
                session,
                event,
                &json!(via),
                &Value::Object(detail.clone()),
                request,
            );
        }
    }

    /// The row of a session refused on risk.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn risk_refusal_detail(
        answer: &Value,
        assessed: &Assessed,
    ) -> Object {
        let said = |name: &str| {
            answer["risk"].get(name).cloned().unwrap_or(Value::Null)
        };
        obj(&json!({
            "action": said("action"), "factor": said("factor"),
            "level": assessed.text("level"),
            "assessment": assessed.text("assessmentId"),
            "policy": js::or_empty(answer.get("policy")),
        }))
    }
}
