// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Who may be offered a dynamic selectable role
//! (`xacml/role_eligibility.ts`, #1072).
//!
//! Such a role is held by nobody. A person is offered it at sign-in, and
//! keeps it on a token, while the role's OWN policy permits them. That
//! policy is written for one question and is decided alone: never as the
//! realm's root, and with no other policy within its reach.
//!
//! **ONLY PERMIT IS ELIGIBLE.** Every other answer is not, each under its
//! own code: a policy that is missing, disabled, another role's or not to
//! be parsed, a register that failed, and a Permit with an obligation
//! nothing here discharges.
//!
//! Not here: a policy given as ALFA. Whoever calls [`RoleEligibility`]'s
//! `set_policy` has turned it into a document.

use std::sync::Arc;

use serde_json::{json, Value};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_xacml::builder::{vocabulary as fact, AuthorizationRequest};
use sts_xacml::model::{Decision, StatusCode};
use sts_xacml::policy::PolicyNode;
use sts_xacml::request::{Request, Response};

use crate::answer::status_json;
use crate::builtin::slug;
use crate::engine::Engine;
use crate::js::{self, Object};
use crate::ports::{Asked, Journal};
use crate::store::{PolicyRow, PolicyStore, WriteOptions};

/// `XacmlProperties.MAX_SLUG`.
const MAX_SLUG: usize = 80;
/// The one obligation an enforcement point here discharges.
const LOG_OBLIGATION: &str = "urn:sts:xacml:obligation:log";

/// When the question is asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Stage {
    /// A sign-in, before the person chooses.
    Offer,
    /// A token that carries the role.
    Issue,
    /// An administrator's dry run.
    #[default]
    Test,
}

impl Stage {
    pub const fn as_str(self) -> &'static str {
        match self {
            Stage::Offer => "offer",
            Stage::Issue => "issue",
            Stage::Test => "test",
        }
    }
}

/// A role as the register has it (`roles.read()`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RoleRow {
    pub name: String,
    pub local_name: String,
    pub display_name: String,
    pub description: String,
    pub application: String,
    /// `roles.isDynamic()`.
    pub is_dynamic: bool,
    pub eligibility_policy: String,
    pub is_required: bool,
    pub exclusive_group: String,
}

/// The registers, as eligibility asks them.
pub trait EligibleRoles: Send + Sync {
    fn role(&self, realm: &str, name: &str) -> Asked<Option<RoleRow>>;
    /// `roles.dynamicRoles()`, by name.
    fn dynamic_roles(&self, realm: &str) -> Asked<Vec<RoleRow>>;
    /// Names the role's policy on its entry; the inner error is the
    /// register's refusal.
    fn refer(
        &self,
        realm: &str,
        role: &str,
        policy: &str,
    ) -> Asked<Result<(), String>>;
    /// The application a sign-in named, by its identifier, a client id, an
    /// `AppliesTo` or a service principal; `None` where none is.
    fn application_of(&self, realm: &str, named: &str)
        -> Asked<Option<String>>;
    /// `roles.dynamicSelection` as the application has it.
    fn selection_on(&self, realm: &str, application: &str) -> Asked<bool>;
}

/// `EligibilityQuestion`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Question {
    pub role: String,
    pub username: String,
    pub application: String,
    pub client_id: String,
    pub stage: Stage,
    pub protocol: String,
    pub acr: String,
    pub amr: Vec<String>,
    /// Whose act it is, for the audit row; '' is the person's.
    pub actor: String,
}

/// `EligibilityAnswer`.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Eligibility {
    pub is_eligible: bool,
    pub code: Option<ErrorCode>,
    pub why: String,
    pub decision: String,
    pub status: Option<Value>,
    pub policy: String,
    pub policy_id: String,
    /// The policies that applied, where the stage asks for them.
    pub policies: Vec<String>,
}

impl Eligibility {
    fn not(code: ErrorCode, why: impl Into<String>) -> Eligibility {
        Eligibility {
            code: Some(code),
            why: why.into(),
            ..Default::default()
        }
    }
}

/// The dynamic roles a sign-in must take up (`requiredFor()`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Required {
    pub application: String,
    pub roles: Vec<String>,
}

/// What a write came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicySet {
    pub policy: String,
    pub is_created: bool,
    pub id: String,
}

/// A refusal, with Node's word for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub code: ErrorCode,
    pub failure: &'static str,
    pub why: String,
}

/// What an eligibility policy is written from.
#[derive(Debug, Clone, Default)]
pub struct PolicySource {
    /// XACML 3.0 XML; empty for no source.
    pub document: String,
    /// The entry's description, where the source has one.
    pub description: Option<String>,
    pub is_alfa: bool,
}

impl Refusal {
    /// A hot path, so it carries no span (the logging rule's exemption).
    pub fn new(code: ErrorCode, failure: &'static str, why: String) -> Refusal {
        Refusal { code, failure, why }
    }
}

/// A role and its policy, ready to be asked.
struct Resolved {
    role: RoleRow,
    row: PolicyRow,
    policy: Arc<PolicyNode>,
}

/// `enforce(answer, 'deny-biased')`.
fn enforce(answer: &Response) -> (bool, String) {
    if answer.decision != Decision::Permit {
        let why = format!(
            "The PDP said {}, and this PEP is deny-biased, so anything that \
             is not Permit is a refusal.",
            answer.decision.as_str()
        );
        return (false, why);
    }
    let all = answer.obligations.iter().map(|one| one.id.as_str());
    let left: Vec<&str> = all.filter(|id| *id != LOG_OBLIGATION).collect();
    if left.is_empty() {
        for one in &answer.obligations {
            tracing::info!(
                "xacml: discharging obligation {} with {} assignment(s).",
                one.id,
                one.assignments.len()
            );
        }
        return (true, "The PDP said Permit.".to_string());
    }
    let why = format!(
        "The PDP said Permit, but the decision carries {} this PEP cannot \
         discharge ({}). Section 7.2: a PEP that cannot fulfil an obligation \
         MUST NOT grant the access. Allowing it and dropping the obligation \
         would enforce half a policy and report success.",
        if left.len() == 1 {
            "an obligation"
        } else {
            "obligations"
        },
        left.join(", ")
    );
    (false, why)
}

/// `AuthorizationRequest.roleEligibility()`. A fact nobody knows is left
/// out rather than sent as ''.
#[tracing::instrument(level = "debug", skip_all)]
pub fn build_request(
    realm: &str,
    role: &RoleRow,
    application: &str,
    asked: &Question,
) -> Request {
    let one = |value: &str| (!value.is_empty()).then(|| value.to_string());
    let mut request = AuthorizationRequest::new(true, false, true);
    request.principal(js::trim(&asked.username), Some("user"));
    if !asked.client_id.is_empty() {
        request.client(Some(&asked.client_id));
    }
    request.requested_action("select-role");
    request.target(&role.name, None);
    request.resource(fact::ROLE_APPLICATION, one(&role.application));
    let protocol = one(&asked.protocol).unwrap_or_else(|| "authn".into());
    request.protocol(Some(&protocol));
    request.environment(fact::REALM, one(realm));
    request.environment(fact::ROLE_ELIGIBILITY_STAGE, [asked.stage.as_str()]);
    request.environment(fact::ROLE_ELIGIBILITY_APPLICATION, one(application));
    request.environment(fact::ACR, one(&asked.acr));
    let amr = asked.amr.iter().filter(|one| !one.is_empty()).cloned();
    request.environment(fact::AMR, amr);
    request.build()
}

/// The decider, and the lifecycle of the roles' own policies.
pub struct RoleEligibility {
    engine: Arc<Engine>,
    store: Arc<PolicyStore>,
    roles: Arc<dyn EligibleRoles>,
    journal: Arc<dyn Journal>,
}

impl RoleEligibility {
    /// `store` is the engine's own.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(
        engine: Arc<Engine>,
        store: Arc<PolicyStore>,
        roles: Arc<dyn EligibleRoles>,
        journal: Arc<dyn Journal>,
    ) -> RoleEligibility {
        RoleEligibility {
            engine,
            store,
            roles,
            journal,
        }
    }

    /// `applicationOf()`: what was named, where nothing has that name.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn application_of(&self, realm: &str, named: &str) -> String {
        let named = js::trim(named);
        if named.is_empty() {
            return String::new();
        }
        let found = self.roles.application_of(realm, named);
        let found = found.unwrap_or_else(|fault| {
            tracing::debug!("Caught in application_of(): {fault}");
            None
        });
        found.unwrap_or_else(|| named.to_string())
    }

    /// `selectionOn()`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn selection_on(&self, realm: &str, application: &str) -> bool {
        let application = self.application_of(realm, application);
        let on = self.roles.selection_on(realm, &application);
        on.unwrap_or_else(|fault| {
            tracing::debug!("Caught in selection_on(): {fault}");
            false
        })
    }

    /// The dynamic roles a sign-in to an application may see: its own, and
    /// the realm's.
    fn open_to(&self, realm: &str, application: &str) -> Asked<Vec<RoleRow>> {
        let mut roles = self.roles.dynamic_roles(realm)?;
        roles.retain(|role| {
            role.application.is_empty() || role.application == application
        });
        Ok(roles)
    }

    /// `requiredFor()`: the roles that must be chosen from.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn required_for(
        &self,
        realm: &str,
        asked: &Question,
    ) -> Asked<Required> {
        let application = self.application_of(realm, &asked.application);
        let mut out = Required {
            application,
            roles: Vec::new(),
        };
        if js::trim(&asked.username).is_empty()
            || !self.selection_on(realm, &out.application)
        {
            return Ok(out);
        }
        for role in self.open_to(realm, &out.application)? {
            if !role.is_required {
                continue;
            }
            let question = Question {
                role: role.name.clone(),
                application: out.application.clone(),
                stage: Stage::Offer,
                ..asked.clone()
            };
            if self.decide(realm, &question).is_eligible {
                out.roles.push(role.name);
            }
        }
        Ok(out)
    }

    /// `offer()`: the roles this person may choose at this sign-in, each
    /// question with its audit row.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn offer(&self, realm: &str, asked: &Question) -> Asked<Vec<RoleRow>> {
        let application = self.application_of(realm, &asked.application);
        let mut out = Vec::new();
        for role in self.open_to(realm, &application)? {
            let question = Question {
                role: role.name.clone(),
                application: application.clone(),
                stage: Stage::Offer,
                ..asked.clone()
            };
            let answer = self.decide(realm, &question);
            self.record(realm, &question, &answer);
            if answer.is_eligible {
                out.push(role);
            }
        }
        Ok(out)
    }

    /// `test()`: an administrator's dry run.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn test(&self, realm: &str, asked: &Question) -> Eligibility {
        let asked = Question {
            stage: Stage::Test,
            ..asked.clone()
        };
        let answer = self.decide(realm, &asked);
        self.record(realm, &asked, &answer);
        answer
    }

    /// `decide()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn decide(&self, realm: &str, asked: &Question) -> Eligibility {
        self.evaluate(realm, asked).unwrap_or_else(|fault| {
            let code = codes::STS_XACML_0318;
            tracing::error!(
                "{}role_eligibility: deciding the role \"{}\" threw: {fault}",
                tag(code),
                asked.role
            );
            let why = "The eligibility decision could not be made.";
            Eligibility::not(code, why)
        })
    }

    fn evaluate(&self, realm: &str, asked: &Question) -> Asked<Eligibility> {
        if js::trim(&asked.username).is_empty() {
            return Ok(Eligibility::not(
                codes::STS_XACML_0319,
                "No person was named, so nobody is eligible.",
            ));
        }
        let resolved = match self.resolve(realm, &asked.role)? {
            Ok(resolved) => resolved,
            Err((refused, entry)) => {
                return Ok(Eligibility {
                    policy: entry,
                    ..Eligibility::not(refused.code, refused.why)
                });
            }
        };
        let Resolved { role, row, policy } = resolved;
        let application = self.application_of(realm, &asked.application);
        if !role.application.is_empty() && role.application != application {
            let of = if application.is_empty() {
                "no application".to_string()
            } else {
                format!("\"{application}\"")
            };
            let why = format!(
                "The role \"{}\" belongs to the application \"{}\", and this \
                 sign-in is for {of}.",
                role.name, role.application
            );
            return Ok(Eligibility {
                policy: row.name,
                ..Eligibility::not(codes::STS_XACML_0320, why)
            });
        }
        let request = build_request(realm, &role, &application, asked);
        let answer = self.engine.evaluate_owned(realm, &policy, &request);
        let (allowed, enforced) = enforce(&answer);
        let failed = answer.decision == Decision::Indeterminate
            && matches!(
                answer.status.code,
                StatusCode::ProcessingError | StatusCode::SyntaxError
            );
        let of = format!("The eligibility policy of \"{}\"", role.name);
        let (code, why) = if failed {
            let code = codes::STS_XACML_0318;
            tracing::error!(
                "{}role_eligibility: the eligibility policy \"{}\" of the \
                 role \"{}\" could not be evaluated: {}",
                tag(code),
                row.name,
                role.name,
                answer.status.message.as_deref().unwrap_or_default()
            );
            (Some(code), format!("{of} could not be evaluated."))
        } else if !allowed {
            let why = format!("{of} does not permit this person ({enforced})");
            (Some(codes::STS_XACML_0319), why)
        } else {
            (None, format!("{of} permits this person."))
        };
        let policies = answer.policy_identifiers.iter();
        Ok(Eligibility {
            is_eligible: code.is_none(),
            code,
            why,
            decision: answer.decision.as_str().to_string(),
            status: Some(status_json(&answer)),
            policy: row.name,
            policy_id: row.id.unwrap_or_default(),
            policies: policies.map(|one| one.id.clone()).collect(),
        })
    }

    /// `resolve()`: the role and its policy, or the refusal and the policy
    /// entry it is about.
    fn resolve(
        &self,
        realm: &str,
        name: &str,
    ) -> Asked<Result<Resolved, (Refusal, String)>> {
        let refused = |code, failure, why: String| {
            Ok(Err((Refusal::new(code, failure, why), String::new())))
        };
        let Some(role) = self.roles.role(realm, name)? else {
            let why = format!("There is no role called \"{name}\".");
            return refused(codes::STS_XACML_0311, "unknown-role", why);
        };
        if !role.is_dynamic {
            let why = format!("\"{name}\" is not a dynamic selectable role.");
            return refused(codes::STS_XACML_0312, "static-role", why);
        }
        if role.eligibility_policy.is_empty() {
            let why = format!(
                "The dynamic role \"{name}\" has no eligibility policy, so \
                 nobody is eligible for it."
            );
            return refused(codes::STS_XACML_0313, "no-policy", why);
        }
        let snapshot = self.engine.snapshot(realm)?;
        let Some(row) = snapshot.read(&role.eligibility_policy) else {
            let why = format!(
                "The eligibility policy \"{}\" of the role \"{name}\" is not \
                 in ou=policies.",
                role.eligibility_policy
            );
            return refused(codes::STS_XACML_0314, "missing-policy", why);
        };
        let row = row.clone();
        let refused = |code, failure, why: String| {
            let refusal = Refusal::new(code, failure, why);
            Ok(Err((refusal, row.name.clone())))
        };
        if row.role.as_deref() != Some(name) {
            let whose = match &row.role {
                Some(role) => format!("\"{role}\""),
                None => "absent".to_string(),
            };
            let why = format!(
                "The policy \"{}\" that the role \"{name}\" names is not its \
                 own (xacmlRole is {whose}).",
                row.name
            );
            return refused(codes::STS_XACML_0315, "not-its-policy", why);
        }
        let of = format!(
            "The eligibility policy \"{}\" of the role \"{name}\"",
            row.name
        );
        if !row.enabled {
            let why = format!("{of} is disabled.");
            return refused(codes::STS_XACML_0316, "disabled-policy", why);
        }
        match self.store.parsed(&row.document) {
            Ok(policy) => Ok(Ok(Resolved { role, row, policy })),
            Err(why) => {
                let code = codes::STS_XACML_0317;
                tracing::warn!(
                    "{}role_eligibility: the eligibility policy \"{}\" of \
                     the role \"{name}\" does not parse: {why}",
                    tag(code),
                    row.name
                );
                let why = format!("{of} does not parse.");
                refused(code, "unparseable-policy", why)
            }
        }
    }

    /// `recordDecision()`: never the policy's text or what the person's
    /// entry holds.
    fn record(&self, realm: &str, asked: &Question, answer: &Eligibility) {
        let part = |on: &str, text: String| {
            if on.is_empty() {
                String::new()
            } else {
                text
            }
        };
        let detail = format!(
            "\"{}\" is {}eligible for the dynamic role \"{}\" ({}{}{}{})",
            asked.username,
            if answer.is_eligible { "" } else { "not " },
            asked.role,
            asked.stage.as_str(),
            part(
                &asked.application,
                format!(", for \"{}\"", asked.application)
            ),
            part(&answer.policy, format!("; policy \"{}\"", answer.policy)),
            part(&answer.decision, format!(", {}", answer.decision)),
        );
        let actor = if asked.actor.is_empty() {
            &asked.username
        } else {
            &asked.actor
        };
        let mut row = object(json!({
            "action": "roles.eligibility", "actor": actor,
            "target": asked.role, "protocol": "XACML", "detail": detail,
        }));
        if let Some(code) = answer.code {
            row.insert("errorCode".to_string(), json!(code.to_string()));
        }
        self.journal.audit(realm, row);
    }

    // ---- The policies' lifecycle ------------------------------------------

    /// `setPolicy()`: writes the role's own policy and names it on the
    /// role.
    #[tracing::instrument(level = "debug", skip(self, document))]
    pub fn set_policy(
        &self,
        realm: &str,
        name: &str,
        document: &str,
        actor: &str,
    ) -> Asked<Result<PolicySet, Refusal>> {
        let source = || {
            Ok(PolicySource {
                document: document.to_string(),
                ..PolicySource::default()
            })
        };
        self.set_policy_from(realm, name, &source, actor)
    }

    /// `setPolicy()` with a source that is read once the role is known to
    /// take a policy: ALFA is, by whoever has a reader of it.
    #[tracing::instrument(level = "debug", skip(self, source))]
    pub fn set_policy_from(
        &self,
        realm: &str,
        name: &str,
        source: &dyn Fn() -> Result<PolicySource, Refusal>,
        actor: &str,
    ) -> Asked<Result<PolicySet, Refusal>> {
        let Some(role) = self.roles.role(realm, name)? else {
            return Ok(Err(Refusal::new(
                codes::STS_XACML_0311,
                "unknown-role",
                format!("There is no role called \"{name}\"."),
            )));
        };
        if !role.is_dynamic {
            return Ok(Err(Refusal::new(
                codes::STS_XACML_0312,
                "static-role",
                format!(
                    "\"{name}\" is a static role, held by its members; only \
                     a dynamic selectable role has an eligibility policy. \
                     Make it dynamic first (set-membership-mode)."
                ),
            )));
        }
        let given = match source() {
            Ok(given) => given,
            Err(refused) => return Ok(Err(refused)),
        };
        if js::trim(&given.document).is_empty() {
            return Ok(Err(Refusal::new(
                codes::STS_XACML_0321,
                "no-source",
                "An eligibility policy is given as `document` (XACML 3.0 \
                 XML) or as `alfa` (ALFA), exactly one."
                    .to_string(),
            )));
        }
        let snapshot = self.engine.snapshot(realm)?;
        let own = snapshot.read(&role.eligibility_policy);
        let own = own.filter(|row| row.role.as_deref() == Some(name));
        let is_created = own.is_none();
        let entry = own.map_or_else(|| name_for(name), |row| row.name.clone());
        let options = WriteOptions {
            enabled: Some(true),
            description: given.description.unwrap_or_else(|| {
                format!(
                    "The eligibility policy of the dynamic role \"{name}\" \
                     (#1072)."
                )
            }),
            role: Some(name.to_string()),
            application: Some(String::new()),
            ..Default::default()
        };
        let written =
            self.store.write(realm, &entry, &given.document, &options)?;
        let id = match written {
            Ok(written) => written.id,
            Err(refused) => {
                return Ok(Err(Refusal::new(
                    refused.code,
                    "not-written",
                    refused.why,
                )));
            }
        };
        if role.eligibility_policy != entry {
            let referred = self.roles.refer(realm, name, &entry);
            if !matches!(referred, Ok(Ok(()))) && is_created {
                self.store.remove(realm, &entry)?;
            }
            if let Err(why) = referred? {
                let why = if why.is_empty() {
                    "The role would not take the reference to its \
                     eligibility policy."
                        .to_string()
                } else {
                    why
                };
                let code = codes::STS_XACML_0322;
                return Ok(Err(Refusal::new(code, "not-referenced", why)));
            }
        }
        let done = if is_created { "Created" } else { "Rewrote" };
        let detail = format!(
            "{done} \"{entry}\", the eligibility policy of the dynamic role \
             \"{name}\"{}",
            if given.is_alfa { ", from ALFA." } else { "." }
        );
        let row = json!({
            "action": "xacml.policy.write", "actor": actor,
            "protocol": "XACML", "target": name, "detail": detail,
        });
        self.journal.audit(realm, object(row));
        Ok(Ok(PolicySet {
            policy: entry,
            is_created,
            id,
        }))
    }

    /// `removePolicy()`: with its role, and never another's.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn remove_policy(
        &self,
        realm: &str,
        role: &str,
        policy: &str,
        actor: &str,
    ) -> Asked<bool> {
        let snapshot = self.engine.snapshot(realm)?;
        let row = snapshot.read(policy);
        let is_its = row.is_some_and(|row| row.role.as_deref() == Some(role));
        if !is_its || !self.store.remove(realm, policy)? {
            return Ok(false);
        }
        let detail = format!(
            "Removed \"{policy}\", the eligibility policy of the deleted \
             role \"{role}\"."
        );
        let row = json!({
            "action": "xacml.policy.delete", "actor": actor,
            "protocol": "XACML", "target": role, "detail": detail,
        });
        self.journal.audit(realm, object(row));
        Ok(true)
    }
}

fn object(row: Value) -> Object {
    match row {
        Value::Object(row) => row,
        _ => Object::new(),
    }
}

/// `nameFor()`: an entry name for a role's policy.
#[tracing::instrument(level = "debug")]
pub fn name_for(role: &str) -> String {
    let text: String = slug(role).chars().take(MAX_SLUG).collect();
    let text = text.trim_end_matches('-');
    let text = if text.is_empty() { "x" } else { text };
    let digest = crate::hashing::sha256_hex(role.as_bytes());
    format!("role-{text}-{}", digest.get(..12).unwrap_or_default())
}
