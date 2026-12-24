// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What a change of risk and a received security event set off:
//! `xacml/xacml_risk_pep.ts` and `xacml/xacml_signal_pep.ts`. Each asks its
//! policy about every reaction there is, one request each, and the ones
//! permitted are taken by the caller.
//!
//! **A reaction nobody decided is not taken**: a policy that is disabled or
//! does not load, and a request that is not a Permit, set nothing off. The
//! first is a warning with a code, since a realm that stopped reacting
//! looks like one with nothing to react to.

use std::sync::Arc;

use serde_json::{json, Value};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_xacml::builder::AuthorizationRequest;
use sts_xacml::model::{category, types, Decision};
use sts_xacml::request::Request;

use crate::builtin::BuiltIn;
use crate::engine::{Engine, NotLoaded};
use crate::js::{self, get, strings, text};
use crate::ports::Asked;
use crate::vocabulary::{risk, risk_response, signal, signal_response};

/// The reactions a policy permits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reactions {
    pub reactions: Vec<&'static str>,
    pub policy: String,
    pub built_in: bool,
    /// Why nothing could be decided; '' where it was.
    pub why: String,
    /// What could not be read or evaluated, and why; '' where all of it
    /// was. A policy that is disabled is an answer, and permits nothing.
    pub undecided: String,
}

impl Reactions {
    /// Node's object, which names `builtIn` only where a policy decided.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn to_json(&self) -> Value {
        let mut out = json!({ "reactions": self.reactions,
                              "policy": self.policy, "why": self.why });
        if self.why.is_empty() {
            out["builtIn"] = json!(self.built_in);
        }
        out
    }
}

/// `risk` of the two: `{ username, level, previousLevel, score, signals }`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn risk_request(change: &Value, action: &str) -> Request {
    let named = |name: &str| {
        let said = text(get(change, name));
        (!said.is_empty()).then_some(said)
    };
    let mut req = AuthorizationRequest::new(false, false, false);
    req.principal(&text(get(change, "username")), None)
        .requested_action(action)
        .environment(risk::LEVEL, named("level"))
        .environment(risk::PREVIOUS_LEVEL, named("previousLevel"))
        .environment(risk::SIGNAL, strings(get(change, "signals")));
    if let Some(score) = js::finite(get(change, "score")) {
        let score = js::string(Some(&js::json_number(score)));
        let double = Some(types::DOUBLE);
        req.attribute(category::ENVIRONMENT, risk::SCORE, [score], double);
    }
    req.build()
}

/// A received event: `{ event, family, surface, level, kind }`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn signal_request(event: &Value, action: &str) -> Request {
    let mut req = AuthorizationRequest::new(false, false, false);
    req.requested_action(action);
    for (id, name) in [
        (signal::EVENT, "event"),
        (signal::FAMILY, "family"),
        (signal::SURFACE, "surface"),
        (signal::LEVEL, "level"),
        (signal::KIND, "kind"),
    ] {
        let said = text(get(event, name));
        req.environment(id, (!said.is_empty()).then_some(said));
    }
    req.build()
}

/// The two enforcement points.
pub struct ReactionPep {
    engine: Arc<Engine>,
}

impl ReactionPep {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(engine: Arc<Engine>) -> ReactionPep {
        ReactionPep { engine }
    }

    /// `XacmlRiskPep.decide(change)`.
    #[tracing::instrument(level = "debug", skip(self, change))]
    pub fn on_risk(&self, realm: &str, change: &Value) -> Asked<Reactions> {
        let build = |action: &str| risk_request(change, action);
        let kind = BuiltIn::RiskResponse;
        let all = &risk_response::ALL;
        let found = self.decide(realm, kind, all, &build)?;
        if !found.why.is_empty() {
            tracing::warn!(
                "{}risk: no reaction to {}'s change of risk ({} to {}) could \
                 be decided: {}.",
                tag(codes::STS_RISK_0020),
                js::text_or(get(change, "username"), "somebody"),
                js::text_or(get(change, "previousLevel"), "none"),
                js::string(get(change, "level")),
                found.why
            );
        }
        Ok(found)
    }

    /// `XacmlSignalPep.decide(signal)`.
    #[tracing::instrument(level = "debug", skip(self, event))]
    pub fn on_signal(&self, realm: &str, event: &Value) -> Asked<Reactions> {
        let build = |action: &str| signal_request(event, action);
        let kind = BuiltIn::SignalResponse;
        let all = &signal_response::ALL;
        let found = self.decide(realm, kind, all, &build)?;
        if !found.why.is_empty() {
            tracing::warn!(
                "{}ssf: no reaction to a {} received by the {} could be \
                 decided: {}.",
                tag(codes::STS_SSF_0110),
                js::string(get(event, "event")),
                js::string(get(event, "surface")),
                found.why
            );
        }
        Ok(found)
    }

    fn decide(
        &self,
        realm: &str,
        kind: BuiltIn,
        all: &[&'static str],
        build: &dyn Fn(&str) -> Request,
    ) -> Asked<Reactions> {
        // One snapshot for every reaction: they are one decision.
        let snapshot = self.engine.snapshot(realm)?;
        let in_force = self.engine.in_force(realm, kind, &snapshot);
        let mut found = Reactions {
            reactions: Vec::new(),
            policy: in_force.name.clone(),
            built_in: in_force.built_in,
            why: String::new(),
            undecided: String::new(),
        };
        let policy = match &in_force.policy {
            Ok(policy) => policy,
            Err(why) => {
                found.why = not_loaded(kind, &in_force.name, why);
                if !matches!(why, NotLoaded::Disabled) {
                    found.undecided.clone_from(&found.why);
                }
                return Ok(found);
            }
        };
        for action in all {
            let request = build(action);
            let answer =
                self.engine.evaluate(realm, policy, &request, &snapshot);
            match answer.decision {
                Decision::Permit => found.reactions.push(*action),
                // The last could not have been Permit either.
                Decision::Deny
                | Decision::NotApplicable
                | Decision::IndeterminateD => {}
                // Node permits nothing on it, and does not say so.
                _ => {
                    if !found.undecided.is_empty() {
                        found.undecided.push_str("; ");
                    }
                    found.undecided.push_str(&format!(
                        "the policy \"{}\" could not be evaluated for {action}",
                        in_force.name
                    ));
                }
            }
        }
        Ok(found)
    }
}

fn not_loaded(kind: BuiltIn, name: &str, why: &NotLoaded) -> String {
    match why {
        NotLoaded::Disabled => {
            let effect = if kind == BuiltIn::RiskResponse {
                "no reaction to a change of risk is taken"
            } else {
                "no received signal is acted on"
            };
            format!(
                "the policy \"{name}\" is DISABLED, so {effect} — and it does \
                 not fall back to the built-in one, because disabling it is \
                 a deliberate act"
            )
        }
        NotLoaded::Broken(why) => {
            format!("the policy \"{name}\" does not load: {why}")
        }
        NotLoaded::BuiltIn(why) => format!(
            "the built-in {} template would not build: {why}",
            kind.template()
        ),
    }
}
