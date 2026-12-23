// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What a policy's answer comes to for one permission (`UmaPep.read()`).
//!
//! **THE THREE LAYERS ARE NEVER ONE POLICY**: the realm's, the owner's and
//! the resource server's own are each asked, and each may only narrow. The
//! obligation that asks the owner first is honoured from the owner's layer
//! alone; from another it is one nobody here can discharge, which refuses.

use sts_core::errors::{codes, ErrorCode};
use sts_xacml::model::{category, Decision, StatusCode};
use sts_xacml::request::Response;

/// A share that asks its owner each time.
pub const APPROVAL_OBLIGATION: &str = "urn:sts:xacml:obligation:uma-approval";
const LOG_OBLIGATION: &str = "urn:sts:xacml:obligation:log";

/// Whose policy was asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Layer {
    Realm,
    Owner,
    /// The resource server's fine-grained policy.
    Fga,
    /// No policy: the ticket no longer describes what is registered.
    Protocol,
}

impl Layer {
    /// A plain table, so it carries no span.
    pub fn name(self) -> &'static str {
        match self {
            Layer::Realm => "realm",
            Layer::Owner => "owner",
            Layer::Fga => "fga",
            Layer::Protocol => "protocol",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Permit,
    Refuse,
    /// A claim about the requesting party would decide it.
    Need,
    /// It could not be decided.
    Fault,
}

impl Outcome {
    /// A plain table, so it carries no span.
    pub fn name(self) -> &'static str {
        match self {
            Outcome::Permit => "permit",
            Outcome::Refuse => "refuse",
            Outcome::Need => "need",
            Outcome::Fault => "fault",
        }
    }
}

/// One layer's answer about one scope of one resource.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verdict {
    pub outcome: Outcome,
    pub layer: Layer,
    pub code: Option<ErrorCode>,
    /// The owner is asked before it is issued.
    pub approval: bool,
    /// The attributes of the requesting party that would decide it.
    pub missing: Vec<String>,
    pub why: String,
    /// The policy asked and what it said, for the record.
    pub policy: String,
    pub decision: String,
}

impl Verdict {
    /// A plain constructor, so it carries no span.
    pub fn new(
        outcome: Outcome,
        layer: Layer,
        code: Option<ErrorCode>,
        why: String,
    ) -> Verdict {
        Verdict {
            outcome,
            layer,
            code,
            approval: false,
            missing: Vec::new(),
            why,
            policy: String::new(),
            decision: String::new(),
        }
    }

    /// It could not be decided. A plain constructor: no span.
    pub fn fault(layer: Layer, code: ErrorCode, why: String) -> Verdict {
        Verdict::new(Outcome::Fault, layer, Some(code), why)
    }
}

/// `UmaPep.read()`.
#[tracing::instrument(level = "debug", skip(answer))]
pub fn read(answer: &Response, layer: Layer) -> Verdict {
    let name = layer.name();
    let refused =
        |code, why| Verdict::new(Outcome::Refuse, layer, Some(code), why);
    if answer.decision.is_indeterminate() {
        let missing = answer.status.missing.as_deref();
        return match (answer.status.code, missing) {
            (StatusCode::MissingAttribute, Some(one))
                if one.category == category::ACCESS_SUBJECT =>
            {
                let mut need = Verdict::new(
                    Outcome::Need,
                    layer,
                    Some(codes::STS_UMA_0209),
                    format!(
                        "the {name} policy needs {} about the requesting \
                         party",
                        one.attribute_id
                    ),
                );
                need.missing = vec![one.attribute_id.clone()];
                need
            }
            (StatusCode::MissingAttribute, one) => refused(
                codes::STS_UMA_0212,
                format!(
                    "the {name} policy needs {}, which is not about the \
                     requesting party",
                    one.map_or("an attribute", |one| &one.attribute_id)
                ),
            ),
            _ => Verdict::fault(
                layer,
                codes::STS_UMA_0208,
                format!(
                    "the {name} policy could not be evaluated: {}",
                    answer.status.message.as_deref().unwrap_or("")
                ),
            ),
        };
    }
    if answer.decision != Decision::Permit {
        let said = answer.decision.external().as_str();
        return refused(
            codes::STS_UMA_0210,
            format!("the {name} policy said {said}"),
        );
    }
    let mut approval = false;
    let mut strange: Vec<&str> = Vec::new();
    for one in &answer.obligations {
        if one.id == APPROVAL_OBLIGATION && layer == Layer::Owner {
            approval = true;
        } else if one.id != LOG_OBLIGATION {
            strange.push(&one.id);
        }
    }
    if !strange.is_empty() {
        return refused(
            codes::STS_UMA_0214,
            format!(
                "the {name} policy permitted with an obligation this PEP \
                 cannot discharge ({})",
                strange.join(", ")
            ),
        );
    }
    let mut permit = Verdict::new(Outcome::Permit, layer, None, String::new());
    permit.approval = approval;
    permit
}

#[cfg(test)]
mod tests {
    use sts_xacml::model::MissingAttribute;
    use sts_xacml::request::{ResolvedObligation, Status};

    use super::*;

    fn answer(decision: Decision, code: StatusCode) -> Response {
        Response {
            decision,
            status: Status {
                code,
                message: None,
                missing: None,
            },
            obligations: Vec::new(),
            advice: Vec::new(),
            policy_identifiers: Vec::new(),
        }
    }

    fn needs(category: &str) -> Response {
        let mut out =
            answer(Decision::Indeterminate, StatusCode::MissingAttribute);
        out.status.missing = Some(Box::new(MissingAttribute {
            category: category.to_string(),
            attribute_id: "email".to_string(),
        }));
        out
    }

    fn obliged(id: &str) -> Response {
        let mut out = answer(Decision::Permit, StatusCode::Ok);
        out.obligations.push(ResolvedObligation {
            id: id.to_string(),
            assignments: Vec::new(),
        });
        out
    }

    #[test]
    fn only_a_missing_fact_of_the_requesting_party_is_asked_for() {
        let need = read(&needs(category::ACCESS_SUBJECT), Layer::Owner);
        assert_eq!(need.outcome, Outcome::Need);
        assert_eq!(need.missing, ["email"]);
        let other = read(&needs(category::RESOURCE), Layer::Owner);
        assert_eq!(other.outcome, Outcome::Refuse);
        assert_eq!(other.code, Some(codes::STS_UMA_0212));
        let unnamed =
            answer(Decision::Indeterminate, StatusCode::MissingAttribute);
        assert_eq!(read(&unnamed, Layer::Realm).outcome, Outcome::Refuse);
    }

    #[test]
    fn what_could_not_be_evaluated_is_a_fault_and_never_a_permit() {
        for code in [StatusCode::ProcessingError, StatusCode::SyntaxError] {
            let read = read(&answer(Decision::Indeterminate, code), Layer::Fga);
            assert_eq!(read.outcome, Outcome::Fault);
            assert_eq!(read.code, Some(codes::STS_UMA_0208));
        }
        for decision in [Decision::Deny, Decision::NotApplicable] {
            let read = read(&answer(decision, StatusCode::Ok), Layer::Realm);
            assert_eq!(read.outcome, Outcome::Refuse);
        }
    }

    #[test]
    fn the_owner_alone_asks_to_be_asked() {
        let owner = read(&obliged(APPROVAL_OBLIGATION), Layer::Owner);
        assert_eq!((owner.outcome, owner.approval), (Outcome::Permit, true));
        for layer in [Layer::Realm, Layer::Fga] {
            let other = read(&obliged(APPROVAL_OBLIGATION), layer);
            assert_eq!(other.code, Some(codes::STS_UMA_0214));
        }
        let logged = read(&obliged(LOG_OBLIGATION), Layer::Realm);
        assert_eq!(logged.outcome, Outcome::Permit);
        let strange = read(&obliged("urn:other"), Layer::Owner);
        assert_eq!(strange.outcome, Outcome::Refuse);
    }
}
