// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The realm's ROOT policy asked a question, and what an enforcement point
//! makes of the answer: `decide()`, `decidePolicy()` and `enforce()` of
//! `xacml/xacml.ts`. The gates of this service ask their own policies
//! ([`crate::role_pep`], [`crate::access`]); this is what `POST /xacml/pdp`
//! and the console's decision tester ask.

use serde_json::Value;
use sts_core::errors::{codes, ErrorCode};
use sts_xacml::model::{Decision, StatusCode};
use sts_xacml::policy::PolicyNode;
use sts_xacml::request::{Request, Response, Status};

use crate::builtin::BuiltIn;
use crate::engine::Engine;
use crate::ports::{Asked, Fault};

/// The obligations this service's own enforcement point can discharge.
pub const DISCHARGEABLE: [&str; 1] = ["urn:sts:xacml:obligation:log"];

/// A decision, with the code Node marks on a broken one: an operator's,
/// never part of what a client is sent.
pub struct Decided {
    pub answer: Response,
    pub code: Option<ErrorCode>,
}

fn decided(answer: Response) -> Decided {
    let is_broken = answer.decision == Decision::Indeterminate
        && matches!(
            answer.status.code,
            StatusCode::ProcessingError | StatusCode::SyntaxError
        );
    Decided {
        code: is_broken.then_some(codes::STS_XACML_0013),
        answer,
    }
}

impl Decided {
    /// No decision, because what it is made from could not be read.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn unread(why: &Fault) -> Decided {
        let (said, status) =
            (Some(why.to_string()), StatusCode::ProcessingError);
        Decided {
            answer: unevaluated(Decision::Indeterminate, status, said),
            code: Some(codes::STS_XACML_0351),
        }
    }
}

fn unevaluated(
    decision: Decision,
    code: StatusCode,
    message: Option<String>,
) -> Response {
    Response {
        decision,
        status: Status {
            code,
            message,
            missing: None,
        },
        obligations: Vec::new(),
        advice: Vec::new(),
        policy_identifiers: Vec::new(),
    }
}

impl Engine {
    /// `decide()`: NotApplicable where the realm has no root, Indeterminate
    /// where the root does not load.
    #[tracing::instrument(level = "debug", skip(self, request))]
    pub fn decide(&self, realm: &str, request: &mut Request) -> Asked<Decided> {
        self.decide_root(realm, request, true)
    }

    /// `decide(request, { resolve })`. Without `resolve` the PIP is not
    /// asked, so a subject whose name happens to be a person's is not read
    /// as that person.
    #[tracing::instrument(level = "debug", skip(self, request))]
    pub fn decide_root(
        &self,
        realm: &str,
        request: &mut Request,
        resolve: bool,
    ) -> Asked<Decided> {
        let snapshot = self.snapshot(realm)?;
        let Some(root) = snapshot.root() else {
            return Ok(Decided {
                answer: unevaluated(
                    Decision::NotApplicable,
                    StatusCode::Ok,
                    None,
                ),
                code: None,
            });
        };
        let policy = match self.parsed(&root.document) {
            Ok(policy) => policy,
            Err(why) => {
                let said = format!(
                    "The root policy \"{}\" does not load: {why}",
                    root.name
                );
                return Ok(Decided {
                    answer: unevaluated(
                        Decision::Indeterminate,
                        StatusCode::SyntaxError,
                        Some(said),
                    ),
                    code: Some(codes::STS_XACML_0012),
                });
            }
        };
        Ok(self.decide_with(realm, &policy, request, &snapshot, resolve))
    }

    /// `decidePolicy()` with the repository.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn decide_policy(
        &self,
        realm: &str,
        policy: &PolicyNode,
        request: &mut Request,
        snapshot: &crate::store::Snapshot,
    ) -> Decided {
        self.decide_with(realm, policy, request, snapshot, true)
    }

    /// `decidePolicy(policy, request, { resolve })` with the repository.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn decide_with(
        &self,
        realm: &str,
        policy: &PolicyNode,
        request: &mut Request,
        snapshot: &crate::store::Snapshot,
        resolve: bool,
    ) -> Decided {
        self.note_policy_ids(realm, request);
        let answer = if resolve {
            self.evaluate(realm, policy, request, snapshot)
        } else {
            let repository = self.store().repository(snapshot);
            self.evaluate_in(realm, policy, request, &repository, false)
        };
        decided(answer)
    }

    /// The same with the repository a remote PEP is given, which has none of
    /// the policies this service decides its own admissions with: an
    /// application's policy may refer to the realm's and not to those.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn decide_for_pep(
        &self,
        realm: &str,
        policy: &PolicyNode,
        request: &mut Request,
        snapshot: &crate::store::Snapshot,
        resolve: bool,
    ) -> Decided {
        self.note_policy_ids(realm, request);
        let withheld: Vec<String> = BuiltIn::ALL
            .into_iter()
            .map(|kind| self.policy_name(realm, kind).to_lowercase())
            .collect();
        let repository = self.store().repository_without(snapshot, &withheld);
        decided(self.evaluate_in(realm, policy, request, &repository, resolve))
    }

    /// `xacml.returnPolicyIdList`.
    /// A hot path, so it carries no span (the logging rule's exemption).
    pub(crate) fn note_policy_ids(&self, realm: &str, request: &mut Request) {
        let listed =
            self.environment().value(realm, "xacml.returnPolicyIdList");
        if listed == Value::Bool(true) {
            request.return_policy_id_list = true;
        }
    }
}

/// What a decision that is not Permit or Deny means to who enforces it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bias {
    Deny,
    Permit,
}

impl Bias {
    /// A hot path, so it carries no span (the logging rule's exemption).
    pub const fn name(self) -> &'static str {
        match self {
            Bias::Deny => "deny-biased",
            Bias::Permit => "permit-biased",
        }
    }
}

/// `enforce()`: what a decision comes to at this service's own point.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Enforcement {
    pub allowed: bool,
    pub bias: Bias,
    pub why: String,
    pub discharged: Vec<String>,
    pub undischargeable: Vec<String>,
}

/// `enforce()`. An obligation nobody here can discharge is a refusal
/// (section 7.2), whichever the bias.
#[tracing::instrument(level = "debug", skip(answer))]
pub fn enforce(answer: &Response, bias: Bias) -> Enforcement {
    let (discharged, undischargeable): (Vec<String>, Vec<String>) = answer
        .obligations
        .iter()
        .map(|one| one.id.clone())
        .partition(|id| DISCHARGEABLE.contains(&id.as_str()));
    let said = answer.decision;
    let (mut allowed, mut why) = match (bias, said) {
        (Bias::Deny, Decision::Permit) => {
            (true, "The PDP said Permit.".to_string())
        }
        (Bias::Deny, _) => (
            false,
            format!(
                "The PDP said {said}, and this PEP is deny-biased, so \
                 anything that is not Permit is a refusal."
            ),
        ),
        (Bias::Permit, Decision::Deny) => {
            (false, "The PDP said Deny.".to_string())
        }
        (Bias::Permit, _) => (
            true,
            format!(
                "The PDP said {said}, and this PEP is permit-biased, so \
                 anything that is not Deny is allowed."
            ),
        ),
    };
    if allowed && !undischargeable.is_empty() {
        allowed = false;
        let noun = if undischargeable.len() == 1 {
            "an obligation"
        } else {
            "obligations"
        };
        why = format!(
            "The PDP said {said}, but the decision carries {noun} this PEP \
             cannot discharge ({}). Section 7.2: a PEP that cannot fulfil an \
             obligation MUST NOT grant the access. Allowing it and dropping \
             the obligation would enforce half a policy and report success.",
            undischargeable.join(", ")
        );
    }
    Enforcement {
        allowed,
        bias,
        why,
        discharged,
        undischargeable,
    }
}
