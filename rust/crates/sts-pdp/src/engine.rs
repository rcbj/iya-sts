// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! One evaluation, as every enforcement point here makes it: the policy in
//! force, the repository its references reach and the PIP, all from one
//! [`Snapshot`]; and what a point reads out of the answer.
//!
//! It runs once or more per decision: a hot path, so its functions carry no
//! span (the logging rule's exemption).

use std::sync::Arc;

use sts_xacml::model::{Decision, StatusCode};
use sts_xacml::pdp::{AttributeResolver, EvaluationOptions, Pdp, Repository};
use sts_xacml::policy::PolicyNode;
use sts_xacml::request::{Request, ResolvedObligation, Response, Status};

use crate::builtin::{BuiltIn, BuiltInPolicies};
use crate::pip::{Bounded, Resolver};
use crate::ports::{Asked, Environment, Information, Registers};
use crate::store::{PolicyStore, Snapshot};

/// The policy in force for one enforcement point.
#[derive(Clone)]
pub struct InForce {
    pub name: String,
    pub policy: Result<Arc<PolicyNode>, NotLoaded>,
    pub built_in: bool,
}

/// Why no policy is in force. **Neither of the first two falls back to the
/// built-in policy**: disabling a policy is a deliberate act, and evaluating
/// something else in its place would hide it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotLoaded {
    Disabled,
    Broken(String),
    /// The built-in document itself: a defect of this build.
    BuiltIn(String),
}

/// The evaluation every enforcement point shares.
pub struct Engine {
    pdp: Pdp,
    store: Arc<PolicyStore>,
    built_in: BuiltInPolicies,
    environment: Arc<dyn Environment>,
    registers: Arc<dyn Registers>,
    information: Arc<dyn Information>,
}

impl Engine {
    pub fn new(
        store: Arc<PolicyStore>,
        environment: Arc<dyn Environment>,
        registers: Arc<dyn Registers>,
        information: Arc<dyn Information>,
    ) -> Engine {
        Engine {
            pdp: Pdp::new(),
            store,
            built_in: BuiltInPolicies::new(),
            environment,
            registers,
            information,
        }
    }

    pub fn environment(&self) -> &dyn Environment {
        self.environment.as_ref()
    }

    pub fn registers(&self) -> &dyn Registers {
        self.registers.as_ref()
    }

    pub fn information(&self) -> &dyn Information {
        self.information.as_ref()
    }

    /// The repository this decision is made from.
    pub fn snapshot(&self, realm: &str) -> Asked<Arc<Snapshot>> {
        self.store.snapshot(realm)
    }

    /// A stored document, parsed and validated.
    pub fn parsed(&self, document: &str) -> Result<Arc<PolicyNode>, String> {
        self.store.parsed(document)
    }

    /// The name of the policy in force: the setting, or the template's.
    pub fn policy_name(&self, realm: &str, kind: BuiltIn) -> String {
        let set = self.environment.value(realm, kind.setting());
        crate::js::text_or(Some(&set), kind.template())
    }

    /// The realm's own policy of that name, or the built-in one where it
    /// stored none.
    pub fn in_force(
        &self,
        realm: &str,
        kind: BuiltIn,
        snapshot: &Snapshot,
    ) -> InForce {
        let name = self.policy_name(realm, kind);
        let Some(row) = snapshot.read(&name) else {
            let policy = self.built_in(kind, &name);
            return InForce {
                name,
                policy: policy.map_err(NotLoaded::BuiltIn),
                built_in: true,
            };
        };
        let policy = if row.enabled {
            self.store.parsed(&row.document).map_err(NotLoaded::Broken)
        } else {
            Err(NotLoaded::Disabled)
        };
        InForce {
            name,
            policy,
            built_in: false,
        }
    }

    /// The built-in policy under a name.
    pub fn built_in(
        &self,
        kind: BuiltIn,
        name: &str,
    ) -> Result<Arc<PolicyNode>, String> {
        self.built_in.policy(kind, name)
    }

    /// `pdp.evaluate()` with the repository and the PIP.
    pub fn evaluate(
        &self,
        realm: &str,
        policy: &PolicyNode,
        request: &Request,
        snapshot: &Snapshot,
    ) -> Response {
        let repository = self.store.repository(snapshot);
        self.evaluate_with(realm, policy, request, Some(&repository))
    }

    /// `decidePolicy(policy, request, { repository, resolve })`. Without
    /// `resolve` there is no PIP, for a question whose subject is nobody in
    /// the directory.
    pub(crate) fn evaluate_in(
        &self,
        realm: &str,
        policy: &PolicyNode,
        request: &Request,
        repository: &Repository,
        resolve: bool,
    ) -> Response {
        if resolve {
            return self.evaluate_with(
                realm,
                policy,
                request,
                Some(repository),
            );
        }
        let options = EvaluationOptions {
            repository: Some(repository),
            ..EvaluationOptions::default()
        };
        let mut answer = self.pdp.evaluate(policy, request, &options);
        answer.decision = answer.decision.external();
        answer
    }

    pub(crate) fn store(&self) -> &PolicyStore {
        &self.store
    }

    /// `decidePolicy(policy, request, { repository: null })`: a policy that
    /// is an owner's own, with the PIP and nothing else to refer to.
    pub fn evaluate_owned(
        &self,
        realm: &str,
        policy: &PolicyNode,
        request: &Request,
    ) -> Response {
        self.evaluate_with(realm, policy, request, None)
    }

    /// A policy a person wrote, which refers to no other and reads of the
    /// directory only the subject's attributes `allowed` names.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn evaluate_bounded(
        &self,
        realm: &str,
        policy: &PolicyNode,
        request: &Request,
        allowed: &[String],
    ) -> Response {
        let resolver = Bounded {
            inner: self.resolver(realm, request),
            allowed,
        };
        let answer = self.answer(policy, request, Some(&resolver), None);
        unless_faulted(answer, resolver.inner)
    }

    fn resolver<'a>(
        &'a self,
        realm: &'a str,
        request: &'a Request,
    ) -> Resolver<'a> {
        Resolver::new(
            self.information.as_ref(),
            self.registers.as_ref(),
            realm,
            request,
        )
    }

    fn answer(
        &self,
        policy: &PolicyNode,
        request: &Request,
        resolver: Option<&dyn AttributeResolver>,
        repository: Option<&Repository>,
    ) -> Response {
        let options = EvaluationOptions {
            resolver,
            repository,
            now: None,
        };
        let mut answer = self.pdp.evaluate(policy, request, &options);
        answer.decision = answer.decision.external();
        answer
    }

    fn evaluate_with(
        &self,
        realm: &str,
        policy: &PolicyNode,
        request: &Request,
        repository: Option<&Repository>,
    ) -> Response {
        let resolver = self.resolver(realm, request);
        let answer = self.answer(policy, request, Some(&resolver), repository);
        unless_faulted(answer, resolver)
    }

    /// `pdp.evaluate(policy, request, {})`: no repository and no PIP, for
    /// the verdicts asked with nothing but the built-in policy.
    pub fn evaluate_alone(
        &self,
        policy: &PolicyNode,
        request: &Request,
    ) -> Response {
        self.answer(policy, request, None, None)
    }
}

/// The answer, unless the directory could not be read: whatever the engine
/// made of it was then made without the entry.
fn unless_faulted(answer: Response, resolver: Resolver<'_>) -> Response {
    match resolver.fault() {
        None => answer,
        Some(fault) => Response {
            decision: Decision::Indeterminate,
            status: Status {
                code: StatusCode::ProcessingError,
                message: Some(fault.0),
                missing: None,
            },
            obligations: Vec::new(),
            advice: Vec::new(),
            policy_identifiers: Vec::new(),
        },
    }
}

/// The first obligation of an id.
pub fn obligation<'a>(
    answer: &'a Response,
    id: &str,
) -> Option<&'a ResolvedObligation> {
    answer.obligations.iter().find(|one| one.id == id)
}

/// The first value an obligation assigns an attribute; '' where it assigns
/// none.
pub fn assigned<'a>(from: &'a ResolvedObligation, attribute: &str) -> &'a str {
    from.assignments
        .iter()
        .find(|one| one.attribute_id == attribute)
        .map_or("", |one| one.lexical.as_str())
}

/// Every value every obligation of an id assigns an attribute.
pub fn all_assigned(
    answer: &Response,
    id: &str,
    attribute: &str,
) -> Vec<String> {
    answer
        .obligations
        .iter()
        .filter(|one| one.id == id)
        .flat_map(|one| &one.assignments)
        .filter(|one| one.attribute_id == attribute)
        .map(|one| one.lexical.clone())
        .collect()
}
