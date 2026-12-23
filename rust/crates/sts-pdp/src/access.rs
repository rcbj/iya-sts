// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The access enforcement point and its gate: `xacml/xacml_access_pep.ts`
//! and `common/access_gate.ts`, what decides who reaches the console, the
//! management API, the portal, the reports and the machine surfaces.
//!
//! [`AccessPep`] asks the policy in force of a realm, with its registers.
//! A caller holding a document and the subject's roles already asks
//! [`decide`], which is the same request, evaluation and sentence.
//!
//! **THE GATE NEVER TURNS "NO ANSWER" INTO "YES" IN PRODUCT MODE**: no
//! decider, a question with no resource or action, and a decider that
//! failed are each a refusal there ([`AccessGate::check`]).

use std::sync::Arc;

use serde_json::{json, Value};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_xacml::builder::AuthorizationRequest;
use sts_xacml::model::{category, types, Decision};
use sts_xacml::pdp::{EvaluationOptions, Pdp};
use sts_xacml::policy::PolicyNode;
use sts_xacml::request::{Request, Response};

use crate::answer::Answer;
use crate::builtin::BuiltIn;
use crate::engine::{Engine, NotLoaded};
use crate::js::{self, get, is_false, is_true, strings, text, truthy};
use crate::ports::{Asked, Environment, Journal};
use crate::vocabulary::issuance as id;

/// `RESOURCE`: the surfaces a check names.
pub mod resource {
    pub const CONSOLE: &str = "admin-console";
    pub const MANAGEMENT_API: &str = "management-api";
    pub const PORTAL: &str = "user-portal";
    pub const SCIM: &str = "scim";
    pub const SPIRE_SERVER_API: &str = "spire-server-api";
    pub const XACML_PEP_API: &str = "xacml-pep-api";
    pub const XACML_API: &str = "xacml-api";
    pub const AUTHZEN_API: &str = "authzen-api";
    pub const DEBUGGER: &str = "protocol-debugger";
    pub const REPORT_API: &str = "report-api";
    pub const AUTHZEN_ACCESS_REQUEST: &str = "authzen-access-request";
    pub const PIV_KEY_ESCROW: &str = "piv-key-escrow";
    pub const SSH_USER_CA: &str = "ssh-user-ca";
}

/// `ACTION`.
pub mod action {
    pub const READ: &str = "read";
    pub const WRITE: &str = "write";
    pub const MANAGE_OWN: &str = "manage-own";
    pub const RUN: &str = "run";
    pub const APPROVE_ACCESS_REQUEST: &str = "approve-access-request";
    pub const REVOKE_ACCESS_REQUEST: &str = "revoke-access-request";
    pub const RECOVER_KEY: &str = "recover-key";
    pub const ISSUE_SSH_PRINCIPAL: &str = "issue-ssh-principal";
}

static NOTHING: Value = Value::Null;

const PERMITTED: &str = "The access policy permitted it.";

fn part<'a>(of: &'a Value, name: &str) -> &'a Value {
    get(of, name).unwrap_or(&NOTHING)
}

/// `[String(value || '')]`.
fn said(of: &Value, name: &str) -> [String; 1] {
    [text(get(of, name))]
}

/// `buildRequest(asked, held, required)`. An empty value is dropped from
/// this request, so an attribute nobody filled is there with no value.
#[tracing::instrument(level = "debug", skip_all)]
pub fn build_request(
    asked: &Value,
    held: &[String],
    required: &[String],
) -> Request {
    let subject = part(asked, "subject");
    let kind = get(subject, "kind").filter(|k| !k.is_null()).map(|kind| {
        if kind.as_str() == Some("application") {
            "application"
        } else {
            "user"
        }
    });
    let mut req = AuthorizationRequest::new(true, true, true);
    req.principal(&text(get(subject, "name")), kind)
        .roles(held.to_vec());
    let authenticated = !is_false(get(subject, "authenticated"));
    let boolean = Some(types::BOOLEAN);
    let who = category::ACCESS_SUBJECT;
    req.attribute(who, id::AUTHENTICATED, [authenticated], boolean)
        .target(&js::defined(get(asked, "resource")), None)
        .resource(id::REQUIRED_ROLE, required.to_vec())
        .resource(
            id::REQUIRED_ALL_ROLE,
            strings(get(asked, "requiredAllRoles")),
        )
        .resource(id::OWNER, said(asked, "owner"))
        .requested_action(&js::defined(get(asked, "action")));
    let owned = part(asked, "ownedObject");
    if truthy(get(owned, "kind")) && truthy(get(owned, "id")) {
        req.resource(id::OWNER_REQUIRED_ROLE, said(owned, "requiredRole"))
            .resource(id::OBJECT_KIND, said(owned, "kind"))
            .resource(id::OBJECT_ID, said(owned, "id"))
            .resource(id::OBJECT_ATTRIBUTE, strings(get(owned, "attributes")))
            .action(id::ADMIN_ACTION, said(owned, "action"))
            .subject(id::OWNER_SUBJECT, said(owned, "person"));
    }
    for (attribute, name) in [
        (id::SSH_PRINCIPAL, "sshPrincipal"),
        (id::SSH_PRINCIPAL_KIND, "sshPrincipalKind"),
    ] {
        if truthy(get(asked, name)) {
            req.resource(attribute, said(asked, name));
        }
    }
    let row = part(asked, "reportObject");
    if truthy(get(row, "kind")) {
        req.resource(id::REPORT_OBJECT_KIND, said(row, "kind"))
            .resource(id::REPORT_SHARED_GROUP, strings(get(row, "groups")))
            .subject(id::OWNER_SUBJECT, said(row, "person"));
        for (attribute, name) in [
            (id::REPORT_SOURCE, "sources"),
            (id::REPORT_ADMIN_SOURCE, "adminSources"),
        ] {
            let sources = strings(get(row, name));
            if !sources.is_empty() {
                req.resource(attribute, sources);
            }
        }
    }
    let ask = part(asked, "accessRequestObject");
    if truthy(get(ask, "id")) {
        access_request_attributes(&mut req, ask);
    }
    req.category(category::ENVIRONMENT);
    req.build()
}

/// The AuthZEN access request somebody is asked to approve or revoke.
fn access_request_attributes(req: &mut AuthorizationRequest, ask: &Value) {
    for (attribute, name) in [
        (id::ACCESS_REQUEST_ID, "id"),
        (id::ACCESS_REQUEST_REQUESTER, "requester"),
        (id::ACCESS_REQUEST_SUBJECT, "subject"),
        (id::ACCESS_REQUEST_SUBJECT_TYPE, "subjectType"),
        (id::ACCESS_REQUEST_ACTION, "action"),
        (id::ACCESS_REQUEST_RESOURCE, "resource"),
        (id::ACCESS_REQUEST_RESOURCE_TYPE, "resourceType"),
        (id::ACCESS_REQUEST_APPLICATION, "application"),
    ] {
        req.resource(attribute, said(ask, name));
    }
    let eligible = is_true(get(ask, "eligible"));
    let boolean = Some(types::BOOLEAN);
    let who = category::ACCESS_SUBJECT;
    req.attribute(who, id::APPROVER_ELIGIBLE, [eligible], boolean)
        .subject(id::APPROVER_IDENTITY, strings(get(ask, "approverIdentity")))
        .environment(id::APPROVER_DOOR, said(ask, "door"));
}

/// How the subject is named in a sentence: its label, or its name.
fn name_of(subject: &Value) -> String {
    let label = text(get(subject, "label"));
    if label.is_empty() {
        text(get(subject, "name"))
    } else {
        label
    }
}

/// What was asked, in the words of a refusal.
fn what_of(asked: &Value) -> String {
    let owner = text(get(asked, "owner"));
    format!(
        "{} on {}{}",
        js::string(get(asked, "action")),
        js::string(get(asked, "resource")),
        if owner.is_empty() {
            String::new()
        } else {
            format!(", owned by \"{owner}\"")
        }
    )
}

/// Why a decision other than Permit is a refusal, with its code.
fn refusal(
    asked: &Value,
    held: &[String],
    required: &[String],
    answer: &Response,
) -> (ErrorCode, String) {
    let subject = part(asked, "subject");
    let name = name_of(subject);
    let who = if name.is_empty() {
        "an unauthenticated caller".to_string()
    } else if is_false(get(subject, "authenticated")) {
        format!("\"{name}\" (who did not authenticate)")
    } else {
        format!("\"{name}\"")
    };
    let what = what_of(asked);
    let or = |list: String, nothing: &str| {
        if list.is_empty() {
            nothing.to_string()
        } else {
            list
        }
    };
    match answer.decision {
        Decision::Deny => (
            codes::STS_XACML_0044,
            format!(
                "The access policy denied {what} for {who}. They hold \
                 {}; it requires {}.",
                or(held.join(", "), "no role"),
                or(required.join(" or "), "nothing")
            ),
        ),
        Decision::NotApplicable => (
            codes::STS_XACML_0046,
            format!(
                "The access policy did not cover {what}, and its \
                 combining algorithm is deny-unless-permit — so a \
                 question it does not answer is a refusal rather than a \
                 permission."
            ),
        ),
        _ => {
            let status = answer.status.message.clone();
            (
                codes::STS_XACML_0045,
                format!(
                    "The access policy could not be evaluated for {what} \
                     ({}), which is a fault in the policy rather than a \
                     decision about {who}.",
                    or(status.unwrap_or_default(), "no reason given")
                ),
            )
        }
    }
}

/// The decision of a policy the caller loaded, for roles the caller read:
/// the request, the evaluation and the sentence [`AccessPep::decide`] uses.
/// `options` carry the PIP; `held` are every role of the subject.
#[tracing::instrument(level = "debug", skip_all)]
pub fn decide(
    policy: &PolicyNode,
    asked: &Value,
    held: &[String],
    required: &[String],
    options: &EvaluationOptions<'_>,
) -> Answer {
    let request = build_request(asked, held, required);
    let mut answered = Pdp::new().evaluate(policy, &request, options);
    answered.decision = answered.decision.external();
    let decision = answered.decision;
    if decision == Decision::Permit {
        let mut answer = Answer::unasked(PERMITTED);
        answer.decision = decision.as_str().to_string();
        return answer;
    }
    let (code, why) = refusal(asked, held, required, &answered);
    Answer::refused(decision.as_str(), why, Some(code))
}

/// The access enforcement point.
pub struct AccessPep {
    engine: Arc<Engine>,
    journal: Arc<dyn Journal>,
}

impl AccessPep {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(engine: Arc<Engine>, journal: Arc<dyn Journal>) -> AccessPep {
        AccessPep { engine, journal }
    }

    fn settled(
        &self,
        realm: &str,
        allowed: bool,
        decision: Decision,
        why: String,
    ) -> Answer {
        let decision = decision.as_str();
        self.journal.record(realm, "access", decision, allowed);
        let mut answer = Answer::unasked(why);
        answer.allowed = allowed;
        answer.decision = decision.to_string();
        answer
    }

    /// `decide(asked)`. An error is a register or the directory failing:
    /// nothing was decided, and the gate's rule for that applies.
    #[tracing::instrument(level = "debug", skip(self, asked))]
    pub fn decide(&self, realm: &str, asked: &Value) -> Asked<Answer> {
        let not_applicable = Decision::NotApplicable;
        let enabled = self.engine.environment().value(realm, "xacml.enabled");
        if is_false(Some(&enabled)) {
            let why = "xacml.enabled is off, so no policy is evaluated at all.";
            let why = why.to_string();
            return Ok(self.settled(realm, true, not_applicable, why));
        }
        let subject = part(asked, "subject");
        let held = self.roles_held(realm, subject)?;
        let mut required = strings(get(asked, "requiredRoles"));
        if required.is_empty() {
            let resource = js::string(get(asked, "resource"));
            let registers = self.engine.registers();
            required = registers.required_roles_of(realm, &resource)?;
        }
        let snapshot = self.engine.snapshot(realm)?;
        let in_force = self.engine.in_force(realm, BuiltIn::Access, &snapshot);
        let policy = match &in_force.policy {
            Ok(policy) => policy.clone(),
            Err(why) => {
                let (code, why) = not_loaded(&in_force.name, why);
                tracing::error!(
                    "{}xacml: {why}. Access is NOT being gated by policy; \
                     every surface behaves as it did before the policy \
                     existed. The roles the console and SCIM already enforce \
                     are unaffected — this is the POLICY layer above them.",
                    tag(code)
                );
                let why = format!("No access policy is loaded: {why}");
                return Ok(self.settled(realm, true, not_applicable, why));
            }
        };
        let request = build_request(asked, &held, &required);
        let answer = self.engine.evaluate(realm, &policy, &request, &snapshot);
        if answer.decision == Decision::Permit {
            let why = PERMITTED.to_string();
            return Ok(self.settled(realm, true, Decision::Permit, why));
        }
        let (code, why) = refusal(asked, &held, &required, &answer);
        let (name, what) = (name_of(subject), what_of(asked));
        let row = json!({
            "action": "xacml.access.refused",
            "errorCode": code.to_string(), "actor": name,
            "protocol": "XACML",
            "detail": format!("{} for {what}: {why}",
                              answer.decision.as_str()),
        });
        if let Value::Object(row) = row {
            self.journal.audit(realm, row);
        }
        Ok(self.settled(realm, false, answer.decision, why))
    }

    /// The roles the register holds for the subject, and those its session
    /// brought. An EFFECTIVE identity is looked up by no name: what it may
    /// do is what it brought.
    fn roles_held(&self, realm: &str, subject: &Value) -> Asked<Vec<String>> {
        let is_application =
            get(subject, "kind").and_then(Value::as_str) == Some("application");
        let effective = is_true(get(subject, "effective"));
        let name = if effective {
            String::new()
        } else {
            text(get(subject, "name"))
        };
        let asked = json!({
            "kind": if is_application { "application" } else { "user" },
            "name": name,
            "authenticated": !is_false(get(subject, "authenticated")),
            "groups": strings(get(subject, "groups")),
        });
        let asked = asked.as_object().cloned().unwrap_or_default();
        let mut held = self.engine.registers().roles_of(realm, &asked)?;
        for one in strings(get(subject, "roles")) {
            if !held.contains(&one) {
                held.push(one);
            }
        }
        Ok(held)
    }

    /// `accessPolicyState()`: what the console says of the policy.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn policy_state(&self, realm: &str) -> Asked<Value> {
        policy_state_of(&self.engine, realm)
    }
}

/// [`AccessPep::policy_state`], for a page that enforces nothing.
#[tracing::instrument(level = "debug", skip(engine))]
pub fn policy_state_of(engine: &Engine, realm: &str) -> Asked<Value> {
    let snapshot = engine.snapshot(realm)?;
    let in_force = engine.in_force(realm, BuiltIn::Access, &snapshot);
    let name = &in_force.name;
    let row = snapshot.read(name);
    let why = match &in_force.policy {
        Ok(_) => String::new(),
        Err(why) => not_loaded(name, why).1,
    };
    let effect = if in_force.policy.is_err() {
        format!(
            "NOTHING IS BEING EVALUATED, and every gated surface is \
                 ALLOWED — refusing would lock every operator out of the \
                 console that is the only place to fix it: {why}"
        )
    } else if in_force.built_in {
        "The BUILT-IN document decides. It is what the `access-control` \
             template builds, called rather than seeded, so every realm has \
             it with nothing written down and nothing to delete."
            .to_string()
    } else {
        format!(
            "The repository entry \"{name}\" decides. It overrides the \
                 built-in document."
        )
    };
    Ok(json!({
        "name": name, "ok": in_force.policy.is_ok(),
        "builtIn": in_force.built_in, "why": why,
        "setting": BuiltIn::Access.setting(),
        "template": BuiltIn::Access.template(),
        "entry": row.is_some(), "enabled": row.map(|r| r.enabled),
        "effect": effect,
    }))
}

/// Why no access policy is in force, with its code.
fn not_loaded(name: &str, why: &NotLoaded) -> (ErrorCode, String) {
    match why {
        NotLoaded::Disabled => (
            codes::STS_XACML_0047,
            format!(
                "the policy \"{name}\" is DISABLED, so it is not evaluated — \
                 and this does NOT fall back to the built-in one, because \
                 disabling it is a deliberate act and a button that quietly \
                 evaluated something else instead would be a lie. Enable it, \
                 or delete it and the built-in policy answers again"
            ),
        ),
        NotLoaded::Broken(why) => (
            codes::STS_XACML_0048,
            format!("the policy \"{name}\" does not load: {why}"),
        ),
        NotLoaded::BuiltIn(why) => (
            codes::STS_XACML_0049,
            format!(
                "the built-in access policy could not be built from the \
                 `access-control` template, which is a defect in this \
                 service rather than a configuration: {why}"
            ),
        ),
    }
}

/// What the gate asks: the enforcement point, or whatever stands for it.
pub trait AccessDecider: Send + Sync {
    /// `None` is a decider that answered nothing.
    fn decide(&self, realm: &str, asked: &Value) -> Asked<Option<Answer>>;
}

impl AccessDecider for AccessPep {
    fn decide(&self, realm: &str, asked: &Value) -> Asked<Option<Answer>> {
        AccessPep::decide(self, realm, asked).map(Some)
    }
}

/// `AccessGate`: the one door every surface asks through.
pub struct AccessGate {
    decider: Option<Arc<dyn AccessDecider>>,
    environment: Arc<dyn Environment>,
}

impl AccessGate {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(
        decider: Option<Arc<dyn AccessDecider>>,
        environment: Arc<dyn Environment>,
    ) -> AccessGate {
        AccessGate {
            decider,
            environment,
        }
    }

    /// No decision could be made: refused, except in development mode.
    fn fault(&self, realm: &str, code: ErrorCode, why: String) -> Answer {
        let open = self.environment.fails_open_on_policy_fault(realm);
        tracing::error!(
            "{}access_gate: {why}{}",
            tag(code),
            if open {
                " Access was ALLOWED, in development mode."
            } else {
                " Access was REFUSED."
            }
        );
        if open {
            return Answer::unasked(why);
        }
        let mut answer = Answer::refused("Indeterminate", why, None);
        answer.policy = Some(String::new());
        answer
    }

    /// `check(request)`.
    #[tracing::instrument(level = "debug", skip(self, asked))]
    pub fn check(&self, realm: &str, asked: &Value) -> Answer {
        let Some(decider) = &self.decider else {
            let why = "no decider is installed in this process, so no \
                       decision could be asked for.";
            return self.fault(realm, codes::STS_XACML_0181, why.to_string());
        };
        let enforce = self.environment.value(realm, "xacml.enforceAccess");
        if is_false(Some(&enforce)) {
            return Answer::unasked(
                "xacml.enforceAccess is off, so the decision was not asked \
                 for.",
            );
        }
        let has_resource = truthy(get(asked, "resource"));
        if !has_resource || !truthy(get(asked, "action")) {
            let why = format!(
                "a check named {}, which is a defect at the call site.",
                if has_resource {
                    "no action"
                } else {
                    "no resource"
                }
            );
            return self.fault(realm, codes::STS_XACML_0182, why);
        }
        match decider.decide(realm, asked) {
            Ok(Some(answer)) => answer,
            Ok(None) => {
                let why = "the embedded PEP answered nothing.".to_string();
                self.fault(realm, codes::STS_XACML_0181, why)
            }
            Err(fault) => {
                let why = format!(
                    "the decider threw, which is a defect in the embedded \
                     PEP rather than a decision: {fault}"
                );
                self.fault(realm, codes::STS_XACML_0051, why)
            }
        }
    }
}
