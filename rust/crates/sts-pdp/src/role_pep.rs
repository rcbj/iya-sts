// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The issuance enforcement point: `xacml/xacml_role_pep.ts`. It turns an
//! issuance question into a request against the `role-issuance` policy, or
//! the realm's own in its place, and reads the refusal's reason out of the
//! obligation the Deny carries.
//!
//! **WHAT HAPPENS WHERE NOTHING IS DECIDED**, which is the half of an
//! enforcement point that matters:
//!
//!   * policies switched off (`xacml.enabled`): allowed, by the operator's
//!     own switch;
//!   * the policy in force disabled or unreadable: an application that
//!     requires only EVERYBODY is allowed, since everybody holds it, and one
//!     narrowed to a role is REFUSED;
//!   * NotApplicable or Indeterminate: refused, unless the caller waived the
//!     role question and the Deny was not about the authentication;
//!   * a register or the directory failing: an error, and the gate refuses.
//!
//! The question is Node's object ([`serde_json::Value`]), as its callers
//! build it.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use serde_json::{json, Value};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_xacml::builder::AuthorizationRequest;
use sts_xacml::model::{category, types, Decision};
use sts_xacml::request::{Request, Response};

use crate::answer::{status_json, Answer};
use crate::builtin::BuiltIn;
use crate::engine::{assigned, obligation, Engine, InForce, NotLoaded};
use crate::js::{self, get, is_true, strings, text, truthy};
use crate::ports::{Asked, Journal, SignInFacts};
use crate::say::{Sentence, Why};
use crate::store::Snapshot;
use crate::verdicts::{self, DecidedBy, Panel};
use crate::vocabulary::{
    authn, device, hardware_token as token, issuance, protocol, risk,
};

/// `roles.DEFAULT_REQUIRED_ROLE`.
pub const DEFAULT_REQUIRED_ROLE: &str = "EVERYBODY";

/// `ISSUANCE.SESSION`.
const START_SESSION: &str = "start-session";

/// The issuance enforcement point.
pub struct RolePep {
    engine: Arc<Engine>,
    facts: Arc<dyn SignInFacts>,
    journal: Arc<dyn Journal>,
    /// Whether the missing policy has been warned about: once a process.
    warned: AtomicBool,
}

/// The question and what was read for it, for one decision.
struct Case<'a> {
    realm: &'a str,
    asked: &'a Value,
    subject: &'a Value,
    /// A preview: nothing is audited or counted.
    dry_run: bool,
    policy: String,
    held: Vec<String>,
    required: Vec<String>,
}

static NOTHING: Value = Value::Null;

fn part<'a>(of: &'a Value, name: &str) -> &'a Value {
    get(of, name).unwrap_or(&NOTHING)
}

impl Case<'_> {
    fn application(&self) -> String {
        text(get(self.asked, "application"))
    }

    fn kind(&self) -> String {
        js::text_or(get(self.asked, "kind"), "an issuance")
    }

    fn name(&self) -> String {
        text(get(self.subject, "name"))
    }

    fn list(&self, member: &str) -> Vec<String> {
        strings(get(self.asked, member))
    }

    /// `REFUSED`, or what a preview says in its place.
    fn refused_word(&self) -> &'static str {
        if self.dry_run {
            "a dry run would have REFUSED "
        } else {
            "REFUSED "
        }
    }
}

/// What a Deny on risk asks for.
struct RiskDemand {
    step_up: bool,
    factor: String,
    unanswerable: bool,
}

impl RiskDemand {
    fn action(&self) -> &'static str {
        if self.step_up {
            "step-up"
        } else {
            "refuse"
        }
    }

    fn to_json(&self, observed: bool) -> Value {
        json!({ "action": self.action(), "factor": self.factor,
                "observed": observed })
    }
}

/// `riskObligationOf()`: an action that is not a step-up is a refusal.
fn risk_demand_of(answer: &Response) -> Option<RiskDemand> {
    let found = obligation(answer, risk::OBLIGATION)?;
    let said = assigned(found, risk::ACTION);
    let step_up = said == "step-up";
    let factor = match (step_up, assigned(found, risk::FACTOR)) {
        (false, _) => "",
        (true, "") => "second-factor",
        (true, factor) => factor,
    };
    Some(RiskDemand {
        step_up,
        factor: factor.to_string(),
        unanswerable: said == risk::REFUSE_UNANSWERABLE,
    })
}

/// `deviceObligationOf()`.
fn device_refusal_of(answer: &Response) -> Option<&'static str> {
    let found = obligation(answer, device::OBLIGATION)?;
    Some(match assigned(found, device::REFUSAL) {
        "compromised" => "compromised",
        "admin-not-compliant" => "admin-not-compliant",
        _ => "not-compliant",
    })
}

/// `authenticationRefusalOf()`: a word nobody knows is no reason.
fn authentication_refusal_of(answer: &Response) -> Option<&'static str> {
    let found = obligation(answer, authn::OBLIGATION)?;
    match assigned(found, authn::REFUSAL) {
        "phishing-resistant" => Some("phishing-resistant"),
        "hardware-protected" => Some("hardware-protected"),
        "device-bound-session" => Some("device-bound-session"),
        _ => None,
    }
}

/// The environment category, with the shapes its attributes come in.
struct Environment<'r>(&'r mut AuthorizationRequest);

impl Environment<'_> {
    fn put(&mut self, id: &str, values: Vec<String>) {
        self.0.environment(id, values);
    }

    fn text(&mut self, id: &str, value: String) {
        self.0.environment(id, [value]);
    }

    fn flag(&mut self, id: &str, on: bool) {
        self.0.environment(id, [on]);
    }

    /// Only where the member has something in it.
    fn named(&mut self, id: &str, value: Option<&Value>) {
        if truthy(value) {
            self.text(id, js::string(value));
        }
    }
}

impl RolePep {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(
        engine: Arc<Engine>,
        facts: Arc<dyn SignInFacts>,
        journal: Arc<dyn Journal>,
    ) -> RolePep {
        RolePep {
            engine,
            facts,
            journal,
            warned: AtomicBool::new(false),
        }
    }

    /// The evaluation this point shares with the others.
    /// A hot path, so it carries no span (the logging rule's exemption).
    pub fn engine(&self) -> &Engine {
        &self.engine
    }

    /// `decide(asked)`. An error is Node's throw: nothing was decided, and
    /// the gate's own rule for that applies.
    #[tracing::instrument(level = "debug", skip(self, asked))]
    pub fn decide(&self, realm: &str, asked: &Value) -> Asked<Answer> {
        let has = |member: &str| truthy(get(asked, member));
        if has("scopeQuestion") {
            return self.answer_scopes(realm, asked);
        }
        if has("exchangeQuestion") {
            return self.answer_exchange(realm, asked);
        }
        if has("transferQuestion") {
            return self.answer_transfer(realm, asked);
        }
        if has("passkeyQuestion") {
            return self.answer_passkey(realm, asked);
        }
        if has("gnapRightQuestion") {
            return self.answer_gnap_rights(realm, asked);
        }
        self.decide_issuance(realm, asked)
    }

    /// `preview(question)`: what would be decided, with nothing audited or
    /// counted.
    #[tracing::instrument(level = "debug", skip(self, question))]
    pub fn preview(&self, realm: &str, question: &Value) -> Asked<Answer> {
        let nobody = json!({ "kind": "user", "name": "",
                             "authenticated": false });
        let subject = get(question, "subject").filter(|s| truthy(Some(s)));
        let asked = json!({
            "application": text(get(question, "application")),
            "kind": js::text_or(get(question, "kind"), "issue-access-token"),
            "subject": subject.unwrap_or(&nobody),
            "claims": part(question, "claims"),
            "preview": true,
        });
        self.decide(realm, &asked)
    }

    fn value(&self, realm: &str, key: &str) -> Value {
        self.engine.environment().value(realm, key)
    }

    fn off(&self, realm: &str, key: &str) -> bool {
        js::is_false(Some(&self.value(realm, key)))
    }

    fn on(&self, realm: &str, key: &str) -> bool {
        is_true(Some(&self.value(realm, key)))
    }

    /// `deviceBoundRequiredOf()`.
    fn device_bound_required(&self, realm: &str, application: &str) -> bool {
        if application.is_empty()
            || !self.on(realm, "authn.deviceBoundSessions")
        {
            return false;
        }
        let read = self.facts.device_bound_required(realm, application);
        read.unwrap_or_else(|fault| {
            tracing::debug!("Caught in device_bound_required(): {fault}");
            false
        })
    }

    // ---- The request ------------------------------------------------------

    /// `buildRequest()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn build_request(
        &self,
        realm: &str,
        asked: &Value,
        held: &[String],
        from_token: &[String],
        required: &[String],
    ) -> Request {
        let subject = part(asked, "subject");
        let name = text(get(subject, "name"));
        let is_application =
            get(subject, "kind").and_then(Value::as_str) == Some("application");
        let kind = if is_application {
            "application"
        } else {
            "user"
        };
        let mut req = AuthorizationRequest::new(true, false, true);
        req.principal(&name, Some(kind))
            .roles(held.to_vec())
            .subject(issuance::TOKEN_ROLE, from_token.to_vec())
            .target(&js::string(get(asked, "application")), None)
            .resource(issuance::REQUIRED_ROLE, required.to_vec())
            .requested_action(&js::string(get(asked, "kind")));
        if let Some(Value::Array(_)) = get(asked, "scopes") {
            req.requested_scopes(strings(get(asked, "scopes")));
        }
        let client = text(get(asked, "client"));
        if !client.is_empty() {
            req.client(Some(&client));
        }
        // There whatever follows, as in Node: an empty element is not an
        // absent one to a policy that selects on it.
        req.category(category::ENVIRONMENT);
        let grant_type = text(get(asked, "grantType"));
        if !grant_type.is_empty() {
            req.grant_type(Some(&grant_type));
        }
        let said = text(get(asked, "protocol"));
        if !said.is_empty() {
            req.protocol(Some(&said));
        }
        self.risk_attributes(&mut req, realm, part(asked, "risk"), &name);
        let mut env = Environment(&mut req);
        authentication_attributes(&mut env, asked);
        hardware_token_attributes(&mut env, part(asked, "hardwareToken"));
        self.device_bound_attributes(&mut env, realm, asked);
        device_attributes(&mut env, asked, is_application, &name);
        let declared = strings(get(asked, "declaredProtocols"));
        let families = strings(get(asked, "protocolFamilies"));
        if !declared.is_empty() && !families.is_empty() {
            req.resource(protocol::DECLARED, declared);
            req.environment(protocol::FAMILY, families);
            let mode = text(get(asked, "mode"));
            if !mode.is_empty() {
                req.mode(Some(&mode));
            }
        }
        req.build()
    }

    /// `riskAttributes()`: nothing is sent where nothing was assessed.
    fn risk_attributes(
        &self,
        req: &mut AuthorizationRequest,
        realm: &str,
        facts: &Value,
        username: &str,
    ) {
        let level = text(get(facts, "level"));
        if level.is_empty() {
            return;
        }
        let held = if username.is_empty() {
            Vec::new()
        } else {
            let read = self.facts.held_factors(realm, username);
            read.unwrap_or_else(|fault| {
                tracing::debug!("Caught in risk_attributes(): {fault}");
                Vec::new()
            })
        };
        req.environment(risk::LEVEL, [level])
            .environment(risk::SIGNAL, strings(get(facts, "signals")))
            .environment(risk::SATISFIED, strings(get(facts, "satisfied")))
            .environment(risk::HELD, held);
        if let Some(score) = js::finite(get(facts, "score")) {
            let score = js::string(Some(&js::json_number(score)));
            let double = Some(types::DOUBLE);
            req.attribute(category::ENVIRONMENT, risk::SCORE, [score], double);
        }
        if is_true(get(facts, "tlsOnly")) {
            req.environment(risk::TLS_ONLY, ["true"]);
        }
        let refuse = self.on(realm, "risk.refuseProtectedHighWithoutStepUp");
        let policy = refuse.then_some("refuse-protected-high");
        req.environment(risk::POLICY, policy);
    }

    /// `deviceBoundAttributes()`.
    fn device_bound_attributes(
        &self,
        env: &mut Environment<'_>,
        realm: &str,
        asked: &Value,
    ) {
        if !self.on(realm, "authn.deviceBoundSessions") {
            return;
        }
        let fact = js::text_or(get(asked, "deviceBoundSession"), "none");
        env.text(authn::DEVICE_BOUND_SESSION, fact);
        let application = text(get(asked, "application"));
        if self.device_bound_required(realm, &application) {
            env.text(authn::DEVICE_BOUND_REQUIRED, "true".to_string());
        }
    }

    // ---- The decision -----------------------------------------------------

    /// `deviceBoundGate()`: an application that requires a device-bound
    /// session waits for one that is still being bound, and refuses one
    /// that was not.
    fn device_bound_gate(&self, case: &Case<'_>) -> Option<Answer> {
        if !self.on(case.realm, "authn.deviceBoundSessions") {
            return None;
        }
        let fact = js::text_or(get(case.asked, "deviceBoundSession"), "none");
        let unbound =
            matches!(fact.as_str(), "pending" | "skipped" | "timedout");
        let application = case.application();
        if !unbound || !self.device_bound_required(case.realm, &application) {
            return None;
        }
        if fact == "pending" {
            let why = Sentence::say("refusals.policy.deviceBoundPending");
            let mut answer = Answer::refused("Deny", why, None);
            answer.policy = Some(case.policy.clone());
            return Some(answer.with("deferred", json!(true)));
        }
        let why = Sentence::with(
            "refusals.policy.deviceBoundRefused",
            vec![("fact", fact.clone())],
        );
        let detail = format!(
            "{fact} for {} to \"{application}\": {}",
            case.kind(),
            why.text()
        );
        self.audit_refusal(case, codes::STS_AUTHN_0462, detail);
        let mut answer = self.refused(case, why.into(), Decision::Deny, None);
        answer.code = Some(codes::STS_AUTHN_0462);
        Some(answer)
    }

    /// `decideNow()`, past the questions that have verdicts.
    fn decide_issuance(&self, realm: &str, asked: &Value) -> Asked<Answer> {
        let mut case = Case {
            realm,
            asked,
            subject: part(asked, "subject"),
            dry_run: truthy(get(asked, "preview")),
            policy: self.engine.policy_name(realm, BuiltIn::Issuance),
            held: Vec::new(),
            required: Vec::new(),
        };
        if let Some(waiting) = self.device_bound_gate(&case) {
            return Ok(waiting);
        }
        if self.off(realm, "xacml.enabled") {
            let why = "xacml.enabled is off, so no policy is evaluated at all.";
            return Ok(self.allowed(&case, why, Decision::NotApplicable));
        }
        let registers = self.engine.registers();
        let application = case.application();
        let waived = truthy(get(asked, "rolesWaived"));
        if !waived {
            case.required = registers.required_roles_of(realm, &application)?;
        }
        let mut subject = case.subject.as_object().cloned().unwrap_or_default();
        subject.insert("application".to_string(), json!(application));
        let session = part(asked, "session");
        let session_id =
            js::text_or(get(session, "id"), &text(get(session, "sid")));
        subject.insert("sessionId".to_string(), json!(session_id));
        case.held = registers.roles_of(realm, &subject)?;
        let from_token =
            registers.roles_in_claims(realm, part(asked, "claims"));
        let narrowed =
            registers.requires_narrowed_roles(realm, &application)?;

        // ONE READ of the repository for the policy and all it references.
        let snapshot = self.engine.snapshot(realm)?;
        let in_force =
            self.engine.in_force(realm, BuiltIn::Issuance, &snapshot);
        let policy = match &in_force.policy {
            Ok(policy) => policy.clone(),
            Err(why) => {
                let why = not_loaded(&in_force.name, why);
                return Ok(self.without_policy(&case, narrowed, &why));
            }
        };
        let request = self.build_request(
            realm,
            asked,
            &case.held,
            &from_token,
            &case.required,
        );
        let answer = self.engine.evaluate(realm, &policy, &request, &snapshot);
        self.enforce(&case, waived, &answer)
    }

    /// What an answer of the policy's becomes. The order of the reasons is
    /// Node's: the device, the protocol, the mechanism, the second factor,
    /// the risk, and then the roles.
    fn enforce(
        &self,
        case: &Case<'_>,
        waived: bool,
        answer: &Response,
    ) -> Asked<Answer> {
        let denied = answer.decision == Decision::Deny;
        if denied {
            if let Some(refusal) = device_refusal_of(answer) {
                return Ok(self.refuse_device(case, refusal, answer));
            }
            let carries = |id: &str| obligation(answer, id).is_some();
            if carries(protocol::OBLIGATION) {
                return Ok(self.refuse_protocol(case, answer));
            }
            if carries(authn::MECHANISM_OBLIGATION) {
                return Ok(self.refuse_mechanism(case, answer));
            }
            if carries(authn::MFA_MECHANISM_OBLIGATION) {
                return Ok(self.refuse_second_factor(case, answer));
            }
            if let Some(demand) = risk_demand_of(answer) {
                let facts = part(case.asked, "risk");
                if truthy(get(facts, "enforced")) {
                    return Ok(self.refuse_risk(case, &demand, answer));
                }
                return self.observe_risk(case, &demand);
            }
        }
        if answer.decision == Decision::Permit {
            self.raise_alarm(case, answer);
            let why = "The issuance policy permitted it.";
            return Ok(self.allowed(case, why, answer.decision));
        }
        let about_authentication =
            denied && obligation(answer, authn::OBLIGATION).is_some();
        if waived && !about_authentication {
            let why = "The role question was waived and the issuance policy \
                       denied nothing on risk.";
            return Ok(self.allowed(case, why, answer.decision));
        }
        Ok(self.refuse_roles(case, answer))
    }

    /// No policy in force: see the module's comment.
    fn without_policy(
        &self,
        case: &Case<'_>,
        narrowed: bool,
        why: &str,
    ) -> Answer {
        if !narrowed {
            if !self.warned.swap(true, Ordering::Relaxed) {
                tracing::warn!(
                    "{}xacml: {why}. Issuance is NOT being gated: every \
                     application that has not been narrowed requires \
                     EVERYBODY, which everybody holds, so nothing is refused \
                     that would have been permitted. An application whose \
                     entry names a role WILL be refused until it is back — \
                     enable it, or delete it on /admin/xacml/policies and \
                     the BUILT-IN issuance policy answers again.",
                    tag(codes::STS_XACML_0043)
                );
            }
            let why = format!(
                "No issuance policy is loaded, and \"{}\" requires only \
                 {DEFAULT_REQUIRED_ROLE}, which everybody holds.",
                js::string(get(case.asked, "application"))
            );
            return self.allowed(case, &why, Decision::NotApplicable);
        }
        if !case.dry_run {
            let row = json!({
                "action": "xacml.issuance.refused",
                "errorCode": codes::STS_XACML_0042.to_string(),
                "protocol": "XACML", "channel": "internal",
                "actor": case.name(), "target": case.application(),
                "summary": format!("Refused {} for a narrowed application \
                                    because no issuance policy is loaded.",
                                   case.kind()),
                "outcome": "refused",
            });
            self.audit(case.realm, row);
        }
        let why = format!(
            "This application requires {}, and {why} — so the restriction \
             cannot be evaluated. It is refused rather than permitted \
             BECAUSE somebody asked for it: an application that requires \
             only {DEFAULT_REQUIRED_ROLE} would have been let through. \
             Enable or delete the policy on /admin/xacml/policies — deleting \
             it puts the BUILT-IN issuance policy back, which is what a \
             service that never had one uses — or clear appRequiredRole on \
             the application.",
            case.required.join(" or ")
        );
        self.refused(case, why.into(), Decision::NotApplicable, None)
    }

    fn refuse_device(
        &self,
        case: &Case<'_>,
        refusal: &str,
        answer: &Response,
    ) -> Answer {
        let fact = get(case.asked, "device").filter(|d| truthy(Some(d)));
        let of = |name: &str, or: &str| {
            js::text_or(fact.and_then(|f| get(f, name)), or)
        };
        let (code, sentence) = match refusal {
            "compromised" => (codes::STS_DEVICE_0038, "refusals.authn.failed"),
            "admin-not-compliant" => (
                codes::STS_DEVICE_0054,
                "refusals.policy.adminCompliantDeviceRequired",
            ),
            _ => (
                codes::STS_DEVICE_0037,
                "refusals.policy.compliantDeviceRequired",
            ),
        };
        let why = if refusal == "compromised" {
            format!(
                "The registered device {} this came from is marked \
                 compromised, and the realm refuses one.",
                of("id", "")
            )
        } else {
            let whose = if refusal == "admin-not-compliant" {
                "The realm requires of its administrators \
                 (devices.requireCompliantDeviceForAdmin, armed) a compliant \
                 registered device of the "
            } else {
                "The realm requires a compliant registered device of the "
            };
            let demanded = case.list("deviceRequirement");
            let attested = demanded.iter().any(|one| one == "attested");
            let came = if let Some(fact) = fact {
                format!(
                    "came from device {} ({}, {})",
                    js::string(get(fact, "id")),
                    of("compliance", "unknown"),
                    of("attestation", "")
                )
            } else {
                "came from no registered device".to_string()
            };
            format!(
                "{whose}subject's own{} and this {came}.",
                if attested { ", attested," } else { "" }
            )
        };
        let detail = format!(
            "Deny on the device for {} to \"{}\": {why}",
            case.kind(),
            case.application()
        );
        self.audit_refusal(case, code, detail);
        self.log_refusal(case, "", "on the device", &why);
        let why = Sentence::say(sentence).into();
        self.refused(case, why, answer.decision, Some(answer))
            .with("device", json!({ "refusal": refusal }))
    }

    fn refuse_protocol(&self, case: &Case<'_>, answer: &Response) -> Answer {
        let declared = case.list("declaredProtocols");
        let families = case.list("protocolFamilies");
        let why = format!(
            "The application \"{}\" is declared for {}, and this {} belongs \
             to {}.",
            case.application(),
            declared.join(", "),
            js::text_or(get(case.asked, "kind"), "issuance"),
            families.join(" or ")
        );
        let code = codes::STS_XACML_0084;
        let detail = format!("Deny on the protocol for {}: {why}", case.kind());
        self.audit_refusal(case, code, detail);
        self.log_refusal(case, &tag(code), "on the protocol", &why);
        let why = Sentence::say("refusals.policy.protocolNotConfigured");
        self.refused(case, why.into(), answer.decision, Some(answer))
            .with(
                "protocolRefused",
                json!({ "declared": declared, "families": families }),
            )
    }

    fn refuse_mechanism(&self, case: &Case<'_>, answer: &Response) -> Answer {
        let allowed = case.list("allowedAuthnMechanisms");
        let satisfied = case.list("authnMechanisms");
        let used = if satisfied.is_empty() {
            "none of the mechanisms an application can name".to_string()
        } else {
            satisfied.join(", ")
        };
        let why = format!(
            "The application \"{}\" allows sign-in with {}, and this \
             authentication used {used}.",
            case.application(),
            allowed.join(", ")
        );
        let code = codes::STS_XACML_0170;
        let detail =
            format!("Deny on the sign-in mechanism for {}: {why}", case.kind());
        self.audit_refusal(case, code, detail);
        self.log_refusal(case, &tag(code), "on the sign-in mechanism", &why);
        let why = Sentence::with(
            "refusals.policy.mechanismRequired",
            vec![("mechanisms", allowed.join(" or "))],
        );
        self.refused(case, why.into(), answer.decision, Some(answer))
            .with(
                "mechanism",
                json!({ "allowed": allowed, "satisfied": satisfied }),
            )
    }

    fn refuse_second_factor(
        &self,
        case: &Case<'_>,
        answer: &Response,
    ) -> Answer {
        let allowed = case.list("allowedMfaMechanisms");
        let gave = case.list("mfaMechanisms");
        let why = format!(
            "The application \"{}\" allows the second factors {}, and this \
             authentication gave {}.",
            case.application(),
            allowed.join(", "),
            gave.join(", ")
        );
        let code = codes::STS_XACML_0171;
        let detail =
            format!("Deny on the second factor for {}: {why}", case.kind());
        self.audit_refusal(case, code, detail);
        self.log_refusal(case, &tag(code), "on the second factor", &why);
        let why = Sentence::with(
            "refusals.policy.secondFactorRequired",
            vec![("factors", allowed.join(" or "))],
        );
        self.refused(case, why.into(), answer.decision, Some(answer))
            .with(
                "mechanism",
                json!({ "allowed": allowed, "satisfied": gave,
                        "secondFactor": true }),
            )
    }

    fn refuse_risk(
        &self,
        case: &Case<'_>,
        demand: &RiskDemand,
        answer: &Response,
    ) -> Answer {
        let facts = part(case.asked, "risk");
        let assessed = format!(
            "The risk of this authentication is {} ({})",
            js::string(get(facts, "level")),
            signals_of(facts)
        );
        let (code, why) = if demand.step_up {
            let factor = demand.factor.replacen('-', " ", 1);
            (
                codes::STS_RISK_0017,
                format!(
                    "{assessed}, and the issuance policy asks for a {factor} \
                     before anything is issued."
                ),
            )
        } else if demand.unanswerable {
            (
                codes::STS_RISK_0058,
                format!(
                    "{assessed}, \"{}\" is one risk may never lock out, and \
                     \"{}\" holds no second factor to step up with: REFUSED, \
                     because risk.refuseProtectedHighWithoutStepUp is on \
                     (where it is off, this is permitted with the alarm, \
                     {}). Enrol a second factor for them.",
                    case.application(),
                    case.name(),
                    codes::STS_RISK_0038
                ),
            )
        } else {
            (
                codes::STS_RISK_0016,
                format!("{assessed}, and the issuance policy refuses it."),
            )
        };
        let detail = format!(
            "Deny on risk for {} to \"{}\": {why}{}",
            case.kind(),
            case.application(),
            assessment_of(facts)
        );
        self.audit_refusal(case, code, detail);
        self.log_refusal(case, "", "on risk", &why);
        let said = Sentence::say(if demand.step_up {
            "refusals.policy.strongerAuthentication"
        } else {
            "refusals.authn.failed"
        });
        self.refused(case, said.into(), answer.decision, Some(answer))
            .with("risk", demand.to_json(false))
    }

    /// Risk that is observed and not enforced: what the policy would have
    /// done is logged, and the question is asked again without it.
    fn observe_risk(
        &self,
        case: &Case<'_>,
        demand: &RiskDemand,
    ) -> Asked<Answer> {
        if !case.dry_run {
            let level = get(part(case.asked, "risk"), "level");
            tracing::info!(
                "{}xacml: the issuance policy would have {}{} to \"{}\" on \
                 risk ({}); development observes, so the roles decide.",
                tag(codes::STS_RISK_0019),
                if demand.step_up {
                    format!("asked for a {} before issuing ", demand.factor)
                } else {
                    "REFUSED ".to_string()
                },
                case.kind(),
                nobody_or(&case.name()),
                js::text_or(level, "?")
            );
        }
        let mut without = case.asked.clone();
        if let Some(asked) = without.as_object_mut() {
            asked.insert("risk".to_string(), Value::Null);
        }
        let answer = self.decide_issuance(case.realm, &without)?;
        Ok(answer.with("risk", demand.to_json(true)))
    }

    fn refuse_roles(&self, case: &Case<'_>, answer: &Response) -> Answer {
        let why = reason_for(case, answer);
        let device_bound =
            authentication_refusal_of(answer) == Some("device-bound-session");
        let code = match answer.decision {
            _ if device_bound => codes::STS_AUTHN_0462,
            Decision::Deny => codes::STS_XACML_0039,
            Decision::NotApplicable => codes::STS_XACML_0040,
            _ => codes::STS_XACML_0041,
        };
        let application = js::string(get(case.asked, "application"));
        let detail = format!(
            "{} for {} to \"{application}\": {}",
            answer.decision.as_str(),
            case.kind(),
            why.text()
        );
        self.audit_refusal(case, code, detail);
        self.log_refusal(
            case,
            "",
            &format!("— {}", answer.decision.as_str()),
            &why.text(),
        );
        let mut refusal =
            self.refused(case, why.into(), answer.decision, Some(answer));
        if device_bound {
            refusal.code = Some(codes::STS_AUTHN_0462);
        }
        refusal
    }

    /// `raiseAlarm()`: a permitted sign-in at high risk to an application
    /// that may not be locked out, by someone with nothing to step up with.
    fn raise_alarm(&self, case: &Case<'_>, answer: &Response) {
        let facts = part(case.asked, "risk");
        let on_session = get(case.asked, "kind").and_then(Value::as_str)
            == Some(START_SESSION);
        if case.dry_run
            || !on_session
            || !truthy(get(facts, "enforced"))
            || obligation(answer, risk::ALARM_OBLIGATION).is_none()
        {
            return;
        }
        let who = case.name();
        let what = format!(
            "The risk of this authentication is {} ({}), \"{}\" may never be \
             locked out on risk, and \"{who}\" holds no second factor to \
             step up with: PERMITTED. Enrol a second factor for them.",
            js::string(get(facts, "level")),
            signals_of(facts),
            case.application()
        );
        let code = codes::STS_RISK_0038;
        self.audit(
            case.realm,
            json!({
                "action": "xacml.issuance.alarm",
                "errorCode": code.to_string(), "actor": who,
                "protocol": "XACML", "outcome": "success",
                "detail": format!("{what}{}", assessment_of(facts)),
            }),
        );
        tracing::warn!("{}xacml: {what}", tag(code));
    }

    // ---- The answers ------------------------------------------------------

    fn audit(&self, realm: &str, row: Value) {
        if let Value::Object(row) = row {
            self.journal.audit(realm, row);
        }
    }

    fn audit_refusal(&self, case: &Case<'_>, code: ErrorCode, detail: String) {
        if case.dry_run {
            return;
        }
        self.audit(
            case.realm,
            json!({
                "action": "xacml.issuance.refused",
                "errorCode": code.to_string(), "actor": case.name(),
                "protocol": "XACML", "detail": detail,
            }),
        );
    }

    fn log_refusal(&self, case: &Case<'_>, code: &str, on: &str, why: &str) {
        tracing::info!(
            "{code}xacml: {}{} for \"{}\" to \"{}\" {on}. {why}",
            case.refused_word(),
            case.kind(),
            case.application(),
            nobody_or(&case.name())
        );
    }

    fn allowed(
        &self,
        case: &Case<'_>,
        why: &str,
        decision: Decision,
    ) -> Answer {
        self.settled(case, true, why.into(), decision)
    }

    fn refused(
        &self,
        case: &Case<'_>,
        why: Why,
        decision: Decision,
        answer: Option<&Response>,
    ) -> Answer {
        let status = answer.map_or(Value::Null, status_json);
        self.settled(case, false, why, decision)
            .with("status", status)
    }

    fn settled(
        &self,
        case: &Case<'_>,
        allowed: bool,
        why: Why,
        decision: Decision,
    ) -> Answer {
        let decision = decision.as_str();
        if !case.dry_run {
            self.journal
                .record(case.realm, "issuance", decision, allowed);
        }
        Answer {
            allowed,
            decision: decision.to_string(),
            why,
            roles: case.held.clone(),
            required: case.required.clone(),
            policy: Some(case.policy.clone()),
            code: None,
            detail: js::Object::new(),
        }
    }

    // ---- The questions with verdicts --------------------------------------

    /// Asks a verdict question with the policy in force; `None` of it where
    /// policies are switched off or none is loaded, and the built-in policy
    /// answers then.
    fn with_panel<T>(
        &self,
        realm: &str,
        ask: impl FnOnce(&Panel<'_>) -> T,
    ) -> Asked<(T, Option<InForce>)> {
        let snapshot: Arc<Snapshot> = self.engine.snapshot(realm)?;
        let in_force = (!self.off(realm, "xacml.enabled"))
            .then(|| self.engine.in_force(realm, BuiltIn::Issuance, &snapshot));
        let name = self.engine.policy_name(realm, BuiltIn::Issuance);
        let found = ask(&Panel::InForce {
            engine: &self.engine,
            realm,
            policy: in_force.as_ref().filter(|p| p.policy.is_ok()),
            name: &name,
            snapshot: &snapshot,
        });
        Ok((found, in_force))
    }

    /// The verdicts on scopes, and the name of the policy that was in force.
    #[tracing::instrument(level = "debug", skip(self, question))]
    pub fn scopes(
        &self,
        realm: &str,
        question: &Value,
    ) -> Asked<(Vec<verdicts::ScopeVerdict>, String)> {
        let ask = |panel: &Panel<'_>| verdicts::scopes(panel, question);
        let (found, policy) = self.with_panel(realm, ask)?;
        Ok((found, loaded_name(policy.as_ref())))
    }

    /// The verdicts on GNAP access rights, and the name of the policy that
    /// was in force.
    #[tracing::instrument(level = "debug", skip(self, question))]
    pub fn gnap_rights(
        &self,
        realm: &str,
        question: &Value,
    ) -> Asked<(Vec<verdicts::GnapRightVerdict>, String)> {
        let ask = |panel: &Panel<'_>| verdicts::gnap_rights(panel, question);
        let (found, policy) = self.with_panel(realm, ask)?;
        Ok((found, loaded_name(policy.as_ref())))
    }

    /// The verdict on an exchange, and why in words.
    #[tracing::instrument(level = "debug", skip(self, question))]
    pub fn exchange(
        &self,
        realm: &str,
        question: &Value,
    ) -> Asked<(verdicts::ExchangeVerdict, Answer)> {
        let ask = |panel: &Panel<'_>| verdicts::exchange(panel, question);
        let (found, policy) = self.with_panel(realm, ask)?;
        let nothing = "nothing: no policy answered, so it is refused";
        let refusal = found.refusal();
        let why = format!(
            "The exchange verdict is {}{}, decided by {}.",
            if found.allowed() { "allow" } else { "refuse" },
            in_brackets(refusal),
            decided_by(found.decided_by(), policy.as_ref(), nothing)
        );
        let decision = if found.allowed() { "Permit" } else { "Deny" };
        let mut answer = verdict_answer(found.allowed(), why, policy.as_ref());
        answer.decision = decision.to_string();
        let answer = answer.with("exchange", found.to_json());
        Ok((found, answer))
    }

    /// The verdict on a transfer, and why in words.
    #[tracing::instrument(level = "debug", skip(self, question))]
    pub fn transfer(
        &self,
        realm: &str,
        question: &Value,
    ) -> Asked<(verdicts::TransferVerdict, Answer)> {
        let ask = |panel: &Panel<'_>| verdicts::transfer(panel, question);
        let (found, policy) = self.with_panel(realm, ask)?;
        let nothing = "the strict default, because no policy answered";
        let why = format!(
            "The transfer verdict is {}, decided by {}.",
            found.verdict,
            decided_by(found.decided_by, policy.as_ref(), nothing)
        );
        let answer = verdict_answer(found.allowed(), why, policy.as_ref())
            .with("transfer", found.to_json());
        Ok((found, answer))
    }

    /// The verdict on a passkey, and why in words.
    #[tracing::instrument(level = "debug", skip(self, question))]
    pub fn passkey(
        &self,
        realm: &str,
        question: &Value,
    ) -> Asked<(verdicts::PasskeyVerdict, Answer)> {
        let ask = |panel: &Panel<'_>| verdicts::passkey(panel, question);
        let (found, policy) = self.with_panel(realm, ask)?;
        let nothing = "the passkey rules read from the facts, because no \
                       policy answered";
        let why = format!(
            "The passkey verdict is {}{}, decided by {}.",
            found.verdict,
            in_brackets(&found.reason),
            decided_by(found.decided_by, policy.as_ref(), nothing)
        );
        let answer = verdict_answer(found.allowed(), why, policy.as_ref())
            .with("passkey", found.to_json());
        Ok((found, answer))
    }

    /// `decideScopes()`: the caller's subject, client, grant type and
    /// protocol go in with the question.
    fn answer_scopes(&self, realm: &str, asked: &Value) -> Asked<Answer> {
        let question = part(asked, "scopeQuestion");
        let mut with = question.as_object().cloned().unwrap_or_default();
        let subject = get(asked, "subject").filter(|s| truthy(Some(s)));
        with.insert(
            "subject".to_string(),
            subject.cloned().unwrap_or_else(|| json!({})),
        );
        for name in ["client", "grantType", "protocol"] {
            let said = text(get(asked, name));
            let said = if said.is_empty() {
                text(get(question, name))
            } else {
                said
            };
            with.insert(name.to_string(), json!(said));
        }
        let (found, policy) = self.scopes(realm, &Value::Object(with))?;
        let rows: Vec<Value> = found.iter().map(|one| one.to_json()).collect();
        let why = "One verdict per requested scope.".to_string();
        let mut answer = verdict_answer(true, why, None);
        answer.roles = strings(get(question, "held"));
        answer.policy = Some(policy);
        Ok(answer.with("scopes", json!(rows)))
    }

    /// `decideGnapRights()`.
    fn answer_gnap_rights(&self, realm: &str, asked: &Value) -> Asked<Answer> {
        let question = part(asked, "gnapRightQuestion");
        let (found, policy) = self.gnap_rights(realm, question)?;
        let rows: Vec<Value> = found.iter().map(|one| one.to_json()).collect();
        let why = "One verdict per GNAP access right.".to_string();
        let mut answer = verdict_answer(true, why, None);
        answer.policy = Some(policy);
        Ok(answer.with("gnapRights", json!(rows)))
    }

    fn answer_exchange(&self, realm: &str, asked: &Value) -> Asked<Answer> {
        let question = part(asked, "exchangeQuestion");
        self.exchange(realm, question).map(|(_, answer)| answer)
    }

    fn answer_transfer(&self, realm: &str, asked: &Value) -> Asked<Answer> {
        let question = part(asked, "transferQuestion");
        self.transfer(realm, question).map(|(_, answer)| answer)
    }

    fn answer_passkey(&self, realm: &str, asked: &Value) -> Asked<Answer> {
        let question = part(asked, "passkeyQuestion");
        self.passkey(realm, question).map(|(_, answer)| answer)
    }

    /// `issuancePolicyState()`: what `/admin/roles` says of the policy.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn policy_state(&self, realm: &str) -> Asked<Value> {
        policy_state_of(&self.engine, realm)
    }
}

/// [`RolePep::policy_state`], for a page that enforces nothing.
#[tracing::instrument(level = "debug", skip(engine))]
pub fn policy_state_of(engine: &Engine, realm: &str) -> Asked<Value> {
    let snapshot = engine.snapshot(realm)?;
    let in_force = engine.in_force(realm, BuiltIn::Issuance, &snapshot);
    let row = snapshot.read(&in_force.name);
    let why = match &in_force.policy {
        Ok(_) => String::new(),
        Err(why) => not_loaded(&in_force.name, why),
    };
    let reads_risk = in_force.policy.as_ref().is_ok_and(|policy| {
        sts_xacml::xml::write_policy(policy).contains(risk::LEVEL)
    });
    let ok = in_force.policy.is_ok();
    let mut effect = if !ok {
        format!("NOTHING IS BEING EVALUATED: {why}")
    } else if in_force.built_in {
        "The BUILT-IN document decides. It is what the `role-issuance` \
             template builds, called rather than seeded, so every realm has \
             it with nothing written down and nothing to delete."
            .to_string()
    } else {
        format!(
            "The repository entry \"{}\" decides. It overrides the \
                 built-in document.",
            in_force.name
        )
    };
    if ok && !reads_risk {
        effect.push_str(&format!(
            " IT READS NO RISK ATTRIBUTE ({}), so nothing is refused or \
                 stepped up on the risk of an authentication in this realm \
                 (#62): rebuild it from the `role-issuance` template, or add \
                 the risk rules, to decide on it.",
            risk::LEVEL
        ));
    }
    Ok(json!({
        "name": in_force.name, "ok": ok, "builtIn": in_force.built_in,
        "why": why, "setting": BuiltIn::Issuance.setting(),
        "template": BuiltIn::Issuance.template(),
        "entry": row.is_some(), "enabled": row.map(|r| r.enabled),
        "effect": effect, "readsRisk": reads_risk,
    }))
}

/// `(subject.name || 'nobody')`.
fn nobody_or(name: &str) -> &str {
    if name.is_empty() {
        "nobody"
    } else {
        name
    }
}

fn signals_of(facts: &Value) -> String {
    let signals = strings(get(facts, "signals")).join(", ");
    if signals.is_empty() {
        "the model".to_string()
    } else {
        signals
    }
}

fn assessment_of(facts: &Value) -> String {
    let id = text(get(facts, "assessmentId"));
    if id.is_empty() {
        String::new()
    } else {
        format!(" Assessment {id}.")
    }
}

/// ` (reason)`, or nothing.
fn in_brackets(reason: &str) -> String {
    if reason.is_empty() {
        String::new()
    } else {
        format!(" ({reason})")
    }
}

/// `(loaded && loaded.name) || ''`: a policy that did not load has no name.
fn loaded_name(policy: Option<&InForce>) -> String {
    let loaded = policy.filter(|p| p.policy.is_ok());
    loaded.map(|p| p.name.clone()).unwrap_or_default()
}

fn decided_by(
    by: DecidedBy,
    policy: Option<&InForce>,
    nothing: &str,
) -> String {
    match by {
        DecidedBy::Policy => {
            format!("the issuance policy \"{}\"", loaded_name(policy))
        }
        DecidedBy::BuiltIn => "the built-in issuance policy".to_string(),
        DecidedBy::Nothing => nothing.to_string(),
    }
}

/// An answer that carries a verdict: Permit is that the question was
/// answered, and `allowed` is what the verdict says.
fn verdict_answer(
    allowed: bool,
    why: String,
    policy: Option<&InForce>,
) -> Answer {
    let mut answer = Answer::unasked(why);
    answer.allowed = allowed;
    answer.decision = "Permit".to_string();
    answer.policy = Some(loaded_name(policy));
    answer
}

/// Why no issuance policy is in force, in Node's words.
fn not_loaded(name: &str, why: &NotLoaded) -> String {
    match why {
        NotLoaded::Disabled => format!(
            "the policy \"{name}\" is DISABLED, so it is not evaluated — and \
             this does NOT fall back to the built-in one, because disabling \
             it is a deliberate act and a button that quietly evaluated \
             something else instead would be a lie. Enable it, or delete it \
             and the built-in policy answers again"
        ),
        NotLoaded::Broken(why) => {
            format!("the policy \"{name}\" does not load: {why}")
        }
        NotLoaded::BuiltIn(why) => format!(
            "the built-in issuance policy could not be built from the \
             `role-issuance` template, which is a defect in this service \
             rather than a configuration: {why}"
        ),
    }
}

/// `reasonFor()`: what the person is told.
fn reason_for(case: &Case<'_>, answer: &Response) -> Sentence {
    let yes = |on: bool| if on { "yes" } else { "no" }.to_string();
    let who = case.name();
    let named = yes(!who.is_empty());
    let application = js::string(get(case.asked, "application"));
    let required = case.required.join(" or ");
    match authentication_refusal_of(answer) {
        Some("device-bound-session") => {
            let fact = text(get(case.asked, "deviceBoundSession"));
            return Sentence::with(
                "refusals.policy.deviceBoundRefused",
                vec![("fact", fact)],
            );
        }
        Some(lacked) => {
            return Sentence::with(
                "refusals.policy.phishingResistance",
                vec![
                    ("application", application),
                    ("lacked", lacked.to_string()),
                    ("named", named),
                    ("who", who),
                ],
            );
        }
        None => {}
    }
    let met = case.required.iter().any(|one| case.held.contains(one));
    match answer.decision {
        Decision::Deny if met => {
            let ids = answer.obligations.iter().map(|o| o.id.as_str());
            let carried: Vec<&str> = ids.filter(|id| !id.is_empty()).collect();
            Sentence::with(
                "refusals.policy.otherRuleDenied",
                vec![
                    ("application", application),
                    ("required", required),
                    ("named", named),
                    ("who", who),
                    ("carried", carried.join(", ")),
                    ("anyCarried", yes(!carried.is_empty())),
                ],
            )
        }
        Decision::Deny | Decision::NotApplicable => Sentence::with(
            "refusals.policy.roleRequired",
            vec![
                ("application", application),
                ("required", required),
                ("anyRequired", yes(!case.required.is_empty())),
                ("named", named),
                ("who", who),
                ("held", case.held.join(", ")),
                ("anyHeld", yes(!case.held.is_empty())),
            ],
        ),
        _ => {
            let status = answer.status.message.clone().unwrap_or_default();
            let any = yes(!status.is_empty());
            Sentence::with(
                "refusals.policy.indeterminate",
                vec![("status", status), ("anyStatus", any)],
            )
        }
    }
}

/// How the person signed in: `authenticationAttributes()` and the three
/// after it, in their order.
fn authentication_attributes(env: &mut Environment<'_>, asked: &Value) {
    let facts = part(asked, "authentication");
    if truthy(Some(facts)) {
        env.put(authn::AMR, strings(get(facts, "amr")));
        let kinds = get(facts, "kinds").and_then(Value::as_array);
        let kinds = kinds.into_iter().flatten();
        let kinds = kinds.filter(|k| truthy(Some(k)));
        let kinds = kinds.map(|k| js::string(Some(k))).collect();
        env.put(authn::CREDENTIAL_KIND, kinds);
        env.named(authn::ACR, get(facts, "acr"));
    }
    let facts = part(asked, "authority");
    if truthy(Some(facts)) {
        let category = js::text_or(get(facts, "category"), "enterprise");
        env.text(authn::CATEGORY, category);
        let verified = js::text_or(get(facts, "emailVerified"), "true");
        env.text(authn::EMAIL_VERIFIED, verified);
        env.named(authn::PROVIDER, get(facts, "provider"));
    }
    let allowed = strings(get(asked, "allowedAuthnMechanisms"));
    if !allowed.is_empty() {
        env.put(authn::ALLOWED_MECHANISM, allowed);
        env.put(authn::MECHANISM, strings(get(asked, "authnMechanisms")));
    }
    // A second factor is held to the list only where one was given.
    let allowed = strings(get(asked, "allowedMfaMechanisms"));
    let gave = strings(get(asked, "mfaMechanisms"));
    if !allowed.is_empty() && !gave.is_empty() {
        env.put(authn::ALLOWED_MFA_MECHANISM, allowed);
        env.put(authn::MFA_MECHANISM, gave);
    }
    let classes = strings(get(asked, "phishingResistance"));
    if !classes.is_empty() {
        env.put(authn::PHISHING_RESISTANCE, classes);
    }
}

/// `hardwareTokenAttributes()`.
fn hardware_token_attributes(env: &mut Environment<'_>, fact: &Value) {
    if !matches!(fact, Value::Object(_) | Value::Array(_)) {
        return;
    }
    let of = |name: &str| get(fact, name);
    env.flag(token::ATTESTED, is_true(of("attested")));
    if !truthy(of("key")) {
        return;
    }
    env.named(token::KEY, of("key"));
    env.text(token::STATUS, js::text_or(of("status"), "active"));
    env.flag(token::SMART_CARD, is_true(of("smartCard")));
    env.flag(token::HOLDER_MATCHES, is_true(of("holderMatches")));
    for (id, name) in [
        (token::VENDOR, "vendor"),
        (token::MODEL, "model"),
        (token::EVIDENCE, "source"),
        (token::PIN_POLICY, "pinPolicy"),
        (token::TOUCH_POLICY, "touchPolicy"),
        (token::FIRMWARE, "firmware"),
        (token::FORM_FACTOR, "formFactor"),
    ] {
        env.named(id, of(name));
    }
    if is_true(of("fips")) {
        env.flag(token::FIPS, true);
    }
}

/// `deviceAttributes()`.
fn device_attributes(
    env: &mut Environment<'_>,
    asked: &Value,
    is_application: bool,
    name: &str,
) {
    let Some(Value::Array(_)) = get(asked, "deviceRequirement") else {
        return;
    };
    let fact = get(asked, "device").filter(|d| truthy(Some(d)));
    env.put(
        device::REQUIREMENT,
        strings(get(asked, "deviceRequirement")),
    );
    env.flag(device::RECOGNIZED, fact.is_some());
    let admin = is_true(get(asked, "deviceAdminSurface"));
    env.flag(device::ADMIN_SURFACE, admin);
    let Some(fact) = fact else {
        return;
    };
    let of = |member: &str, or: &str| js::text_or(get(fact, member), or);
    let kind = if is_application {
        "application"
    } else {
        "person"
    };
    let owned = get(fact, "ownerKind").and_then(Value::as_str) == Some(kind)
        && !name.is_empty()
        && of("ownerName", "") == name;
    env.text(device::ID, of("id", ""));
    env.text(device::VIA, of("via", ""));
    env.flag(device::OWNER_MATCHES, owned);
    env.text(device::OWNER_KIND, of("ownerKind", ""));
    env.text(device::COMPLIANCE, of("compliance", "unknown"));
    env.text(device::ATTESTATION, of("attestation", "self-asserted"));
    env.text(device::STATUS, of("status", "active"));
    env.named(device::RISK_LEVEL, get(fact, "riskLevel"));
}
