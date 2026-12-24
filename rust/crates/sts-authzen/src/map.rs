// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! AN AUTHZEN ACCESS EVALUATION, AS AN XACML REQUEST, AND ITS DECISION BACK
//! (`authzen/authzen_map.ts`, which argues every rule). PURE, as that file
//! is: no I/O, no route, no store.
//!
//! **ONE REQUEST IS MAPPED ONE WAY**, by the service and by the remote PEP
//! (#1179): the shape is the model's, a property reaches the policy only by
//! a declared catalogue row, and the request is built by `sts-xacml`'s
//! `AuthorizationRequest`. `xacml-pep/authzen_cases.json` is the one table
//! this file and Node's are held to.
//!
//! **THE RESULT IS FAIL-CLOSED** (decision 8 on #563): `true` only on a
//! Permit carrying nothing this PDP cannot discharge, whatever bias a PEP
//! is configured with, because the AuthZEN caller enforces the answer
//! itself. Deny, NotApplicable and an Indeterminate over a missing attribute
//! are an ordinary `false`; an Indeterminate over a processing or syntax
//! error, or a policy that would not load, is a FAULT — a 500, or a batch
//! item's `context.error` — never a denial.
//! `urn:sts:xacml:obligation:log` is the one obligation discharged. An
//! obligation of any other id is handed in `context.obligations` only when
//! the PEP declared, in `context.supported_obligations`, every type the
//! answer carries and the realm's obligations profile is on (#1177, #1205);
//! otherwise a Permit that carries one stays `false`.

use serde_json::{json, Map, Value};
use sts_core::errors::{codes, ErrorCode};
use sts_xacml::attribute_rows::{Kind, Walk, WalkRow, Walked};
use sts_xacml::builder::{
    AuthorizationRequest, AuthzenApproval, AuthzenAttribute, AuthzenFacts,
};
use sts_xacml::js::js_slice;
use sts_xacml::model::{Decision, StatusCode};
use sts_xacml::request::{Request, Response};

use crate::catalogue::{Row, RESERVED_CONTEXT};
use crate::model;
pub use crate::model::Refusal;

/// The longest a type, an id or a name may be.
pub const MAX_TEXT: usize = 1024;

/// `urn:sts:xacml:authzen:obligation:<type>` names a registered type.
const OBLIGATION_PREFIX: &str = "urn:sts:xacml:authzen:obligation:";

/// The one obligation this PDP discharges itself, as an audit row. It is
/// never handed.
const DISCHARGED_OBLIGATION: &str = "urn:sts:xacml:obligation:log";

/// The Obligations Profile's registered types, then `custom` (#1177):
/// what the metadata advertises while the profile is on. GENERATED from
/// the service's model with the rules below (`sts-model-pep`, #1205).
pub use sts_model_pep::authzen_obligations::SUPPORTED_OBLIGATION_TYPES;

/// Each registered type's required and array properties, generated from
/// `models/authzen/authzen_members.tsp` (#1390: the model is the source),
/// never copied here.
use sts_model_pep::authzen_obligations::OBLIGATION_RULES;

/// One evaluation, read and checked.
#[derive(Debug, Clone, PartialEq)]
pub struct Evaluation {
    pub subject_type: String,
    pub subject_id: String,
    pub action_name: String,
    pub resource_type: String,
    pub resource_id: String,
    pub application: String,
    /// `context.supported_obligations` when the request carried it (#1177).
    /// Not an attribute: the catalogue may not name it.
    pub supported_obligations: Option<Vec<String>>,
    /// `context.approval` when it was present and well-formed (#1180): what
    /// the CALLER says, to be verified against the task it names and never
    /// written into a request as it came.
    pub approval: Option<Value>,
    pub attributes: Vec<AuthzenAttribute>,
    pub supplied: Vec<String>,
}

/// What the adapter knows about the question, written as trusted facts.
#[derive(Debug, Clone, Default)]
pub struct Trusted<'a> {
    pub realm: &'a str,
    pub caller: &'a str,
    pub application: &'a str,
    /// The application's own fine-grained policy decides (#564, P4), which
    /// adds the two facts such a policy reads.
    pub fga: bool,
    /// An approval VERIFIED against its task (#1180).
    pub approval: Option<AuthzenApproval>,
}

/// What a PEP makes of a decision, whichever enforces it: the embedded one
/// or the remote one.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Enforced {
    pub allowed: bool,
    pub why: String,
    pub discharged: Vec<String>,
    pub undischargeable: Vec<String>,
}

/// A decision mapped back.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Outcome {
    pub fault: bool,
    pub decision: bool,
    pub xacml_decision: String,
    pub why: String,
    pub undischargeable: Vec<String>,
    pub discharged: Vec<String>,
    pub advice: Vec<Value>,
    /// Obligations handed to the PEP in `context.obligations` (#1177).
    pub obligations: Vec<Value>,
    /// Why a handed obligation could not be built. Any one of these means
    /// nothing is handed and a Permit stays false (`STS-AUTHZEN-0041`).
    pub obligation_problems: Vec<String>,
}

/// `VALUE_CODES`, and the code of a member no row declares.
fn code_of(kind: Kind) -> ErrorCode {
    match kind {
        Kind::Undeclared => codes::STS_AUTHZEN_0004,
        Kind::Null => codes::STS_AUTHZEN_0005,
        Kind::Type => codes::STS_AUTHZEN_0006,
        Kind::Array => codes::STS_AUTHZEN_0007,
        Kind::Object | Kind::Depth => codes::STS_AUTHZEN_0008,
    }
}

/// Reads one access evaluation request (section 5) against the realm's
/// catalogue rows, as `AuthzenMap.read()` does. The shape is the model's.
#[tracing::instrument(level = "debug", skip_all)]
pub fn read(body: &Value, rows: &[Row]) -> Result<Evaluation, Refusal> {
    model::read("evaluation", body)?;
    let member = |entity: &str, name: &str| -> String {
        body[entity][name].as_str().unwrap_or("").to_string()
    };
    let empty = Map::new();
    let context = body["context"].as_object().unwrap_or(&empty);
    let application = context
        .get("application")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let supported_obligations = context
        .get("supported_obligations")
        .and_then(Value::as_array)
        .map(|all| {
            all.iter()
                .filter_map(|one| one.as_str().map(str::to_string))
                .collect::<Vec<String>>()
        });
    let approval = context.get("approval").cloned();
    let mut supplied: Vec<String> = [
        "subject.type",
        "subject.id",
        "action.name",
        "resource.type",
        "resource.id",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    if !application.is_empty() {
        supplied.push("context.application".into());
    }
    if supported_obligations.is_some() {
        supplied.push("context.supported_obligations".into());
    }
    if approval.is_some() {
        supplied.push("context.approval".into());
    }
    let rest: Map<String, Value> = context
        .iter()
        .filter(|(key, _)| !RESERVED_CONTEXT.contains(&key.as_str()))
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect();
    let mut walked = Walked {
        attributes: Vec::new(),
        supplied,
    };
    for (object, members, shown) in [
        (
            "subject",
            properties(body, "subject"),
            "subject.properties.",
        ),
        ("action", properties(body, "action"), "action.properties."),
        (
            "resource",
            properties(body, "resource"),
            "resource.properties.",
        ),
        ("context", Some(&rest), "context."),
    ] {
        let own = walk_rows(rows, object);
        let walk = Walk {
            shown,
            rows: &own,
            skip: None,
        };
        let Some(members) = members else {
            continue;
        };
        walk.run(members, &mut walked).map_err(|problem| {
            let message = if problem.kind == Kind::Undeclared {
                format!(
                    "{} is not in this realm's AuthZEN attribute catalogue, \
                     and an undeclared property is refused in every mode. An \
                     administrator declares it on the sts-authzen-api \
                     application.",
                    problem.named
                )
            } else {
                problem.message
            };
            Refusal::bad(code_of(problem.kind), message)
        })?;
    }
    Ok(Evaluation {
        subject_type: member("subject", "type"),
        subject_id: member("subject", "id"),
        action_name: member("action", "name"),
        resource_type: member("resource", "type"),
        resource_id: member("resource", "id"),
        application,
        supported_obligations,
        approval,
        attributes: walked.attributes,
        supplied: walked.supplied,
    })
}

fn properties<'b>(
    body: &'b Value,
    entity: &str,
) -> Option<&'b Map<String, Value>> {
    body[entity]["properties"].as_object()
}

/// The catalogue's rows of one object, as the walk reads them.
fn walk_rows<'r>(rows: &'r [Row], object: &str) -> Vec<WalkRow<'r>> {
    rows.iter()
        .filter(|one| one.object == object)
        .map(|one| WalkRow {
            path: &one.property,
            attribute_id: &one.attribute_id,
            category: &one.category,
            data_type: &one.data_type,
            multiplicity: &one.multiplicity,
        })
        .collect()
}

/// Builds the XACML request for one evaluation, through the one builder.
#[tracing::instrument(level = "debug", skip_all)]
pub fn request(evaluation: &Evaluation, trusted: &Trusted) -> Request {
    let facts = AuthzenFacts {
        subject_type: evaluation.subject_type.clone(),
        subject_id: evaluation.subject_id.clone(),
        action_name: evaluation.action_name.clone(),
        resource_type: evaluation.resource_type.clone(),
        resource_id: evaluation.resource_id.clone(),
        realm: trusted.realm.to_string(),
        caller: trusted.caller.to_string(),
        application: trusted.application.to_string(),
        supplied: evaluation.supplied.clone(),
        attributes: evaluation.attributes.clone(),
        approval: trusted.approval.clone(),
    };
    let mut builder = AuthorizationRequest::default();
    builder.authzen(&facts);
    if trusted.fga {
        builder.fga_access(trusted.application);
    }
    builder.build()
}

/// Maps the engine's answer and its deny-biased enforcement to an AuthZEN
/// decision, fail-closed. `root_fault` is a policy that would not load —
/// the service's `STS-XACML-0012`. `supported` is the
/// PEP's `context.supported_obligations` while the realm's obligations
/// profile is on, or `None` to hand nothing (#1177, #1205).
#[tracing::instrument(level = "debug", skip_all)]
pub fn outcome(
    answer: &Response,
    enforcement: &Enforced,
    root_fault: bool,
    supported: Option<&[String]>,
) -> Outcome {
    let fault = root_fault
        || (answer.decision == Decision::Indeterminate
            && matches!(
                answer.status.code,
                StatusCode::ProcessingError | StatusCode::SyntaxError
            ));
    let mut why = if fault {
        let said = answer
            .status
            .message
            .clone()
            .unwrap_or_else(|| answer.status.code.uri().to_string());
        format!(
            "The PDP could not evaluate the request: {}",
            js_slice(&said, 300)
        )
    } else {
        enforcement.why.clone()
    };
    let advice = answer
        .advice
        .iter()
        .map(|one| {
            let attributes: Vec<Value> = one
                .assignments
                .iter()
                .map(|a| json!({ "id": a.attribute_id, "value": a.lexical }))
                .collect();
            json!({ "id": one.id, "attributes": attributes })
        })
        .collect();
    let mut decision = !fault && enforcement.allowed;
    let mut undischargeable = enforcement.undischargeable.clone();
    let mut obligations = Vec::new();
    let mut obligation_problems = Vec::new();
    // Handed ONLY when the PEP declared every type. Without that, a PEP
    // that never heard of the profile would read `decision: true` and
    // grant. With it, a Permit whose obligations all converted is true:
    // the PEP must carry them out. A denial's are handed beside false.
    if !fault {
        if let Some(supported) = supported {
            let (handed, problems) = obligations_of(answer);
            obligation_problems = problems;
            let declared = !handed.is_empty()
                && obligation_problems.is_empty()
                && handed.iter().all(|one| {
                    one.get("type")
                        .and_then(Value::as_str)
                        .is_some_and(|t| supported.iter().any(|name| name == t))
                });
            if declared {
                obligations = handed;
                undischargeable.clear();
                if answer.decision == Decision::Permit {
                    decision = true;
                    why = "The PDP said Permit, with obligations the PEP \
                           declared it carries out."
                        .to_string();
                }
            }
        }
    }
    Outcome {
        fault,
        decision,
        xacml_decision: answer.decision.as_str().to_string(),
        why,
        undischargeable,
        discharged: enforcement.discharged.clone(),
        advice,
        obligations,
        obligation_problems,
    }
}

/// The answer's obligations as the Obligations Profile's, or why one could
/// not be built. The log obligation is skipped. A problem means the caller
/// hands nothing.
fn obligations_of(answer: &Response) -> (Vec<Value>, Vec<String>) {
    let mut handed = Vec::new();
    let mut problems = Vec::new();
    for one in &answer.obligations {
        if one.id == DISCHARGED_OBLIGATION {
            continue;
        }
        let named = one.id.strip_prefix(OBLIGATION_PREFIX).unwrap_or("");
        let rule = OBLIGATION_RULES.iter().find(|rule| rule.name == named);
        let type_name = rule.map(|rule| rule.name).unwrap_or("custom");
        let required = rule.map(|rule| rule.required).unwrap_or(&[]);
        let arrays = rule.map(|rule| rule.arrays).unwrap_or(&[]);
        let mut properties = Map::new();
        if type_name == "custom" {
            properties.insert(
                "xacml_obligation".into(),
                Value::String(one.id.clone()),
            );
        }
        for assignment in &one.assignments {
            let name = assignment.attribute_id.rsplit(':').next().unwrap_or("");
            if name.is_empty() {
                continue;
            }
            let value = Value::String(assignment.lexical.clone());
            match properties.remove(name) {
                None => {
                    let stored = if arrays.contains(&name) {
                        Value::Array(vec![value])
                    } else {
                        value
                    };
                    properties.insert(name.to_string(), stored);
                }
                Some(Value::Array(mut items)) => {
                    items.push(value);
                    properties.insert(name.to_string(), Value::Array(items));
                }
                Some(held) => {
                    properties.insert(
                        name.to_string(),
                        Value::Array(vec![held, value]),
                    );
                }
            }
        }
        let missing: Vec<&str> = required
            .iter()
            .copied()
            .filter(|name| match properties.get(*name) {
                None => true,
                Some(Value::String(text)) => text.is_empty(),
                Some(_) => false,
            })
            .collect();
        if !missing.is_empty() {
            problems.push(format!(
                "{} is a {} obligation without {}",
                one.id,
                type_name,
                missing.join(", ")
            ));
            continue;
        }
        handed.push(json!({
            "id": format!("obligation-{}", handed.len() + 1),
            "type": type_name,
            "properties": properties
        }));
    }
    (handed, problems)
}

/// The `context` a decision carries when `authzen.returnReasons` is on:
/// explanatory, and kept apart from `decision`, which alone says whether to
/// allow (section 5.5).
#[tracing::instrument(level = "debug", skip_all)]
pub fn reasons(outcome: &Outcome) -> Value {
    let mut out = json!({
        "xacml_decision": outcome.xacml_decision,
        "reason_admin": { "en": outcome.why }
    });
    if let Some(map) = out.as_object_mut() {
        if !outcome.undischargeable.is_empty() {
            map.insert(
                "undischargeable_obligations".into(),
                json!(outcome.undischargeable),
            );
        }
        if !outcome.advice.is_empty() {
            map.insert("advice".into(), Value::Array(outcome.advice.clone()));
        }
    }
    out
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::catalogue::parse;
    use sts_xacml::model::{attribute, category, types};
    use sts_xacml::request::{ResolvedAssignment, ResolvedObligation, Status};

    /// The deny-biased rule of section 7.2, as both PEPs hold it.
    fn enforce(answer: &Response) -> Enforced {
        let ids = |ours: bool| -> Vec<String> {
            answer
                .obligations
                .iter()
                .map(|one| one.id.clone())
                .filter(|id| (id == DISCHARGED_OBLIGATION) == ours)
                .collect()
        };
        let undischargeable = ids(false);
        Enforced {
            allowed: answer.decision == Decision::Permit
                && undischargeable.is_empty(),
            why: format!("The policy said {}.", answer.decision),
            discharged: ids(true),
            undischargeable,
        }
    }

    /// `xacml-pep/authzen_cases.json`, the table this file and
    /// `authzen/authzen_map.ts` are both held to.
    pub(crate) fn shared_cases() -> Value {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../xacml-pep/authzen_cases.json"
        );
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    fn shared_rows(table: &Value) -> Vec<Row> {
        table["rows"]
            .as_array()
            .unwrap()
            .iter()
            .map(|value| parse(value).unwrap())
            .collect()
    }

    fn values_in(built: &Request, cat: &str, id: &str) -> Vec<String> {
        built
            .categories
            .iter()
            .filter(|c| c.category == cat)
            .flat_map(|c| &c.attributes)
            .filter(|a| a.attribute_id == id)
            .flat_map(|a| a.values.iter().map(|v| v.lexical.clone()))
            .collect()
    }

    /// Every request in the shared table, refused with the service's code
    /// or accepted, and — where the table says — supplied and mapped as the
    /// service maps it.
    #[test]
    fn agrees_with_the_shared_request_cases() {
        let table = shared_cases();
        let rows = shared_rows(&table);
        let cases = table["requests"].as_array().unwrap();
        assert!(cases.len() >= 30);
        for case in cases {
            let read = read(&case["body"], &rows);
            let code = match &read {
                Ok(_) => "",
                Err(refusal) => refusal.code.as_str(),
            };
            assert_eq!(
                code,
                case["code"].as_str().unwrap(),
                "{}",
                case["what"]
            );
            if let Err(refusal) = &read {
                assert_eq!(refusal.status, 400, "{}", case["what"]);
            }
            if let (Ok(evaluation), Some(expected)) =
                (&read, case.get("supplied"))
            {
                let expected: Vec<String> =
                    serde_json::from_value(expected.clone()).unwrap();
                assert_eq!(evaluation.supplied, expected, "{}", case["what"]);
            }
            if let (Ok(evaluation), Some(expected)) =
                (&read, case.get("attributes"))
            {
                let got: Vec<Value> = evaluation
                    .attributes
                    .iter()
                    .map(|a| {
                        json!({ "attributeId": a.attribute_id,
                                     "values": a.values })
                    })
                    .collect();
                assert_eq!(&Value::Array(got), expected, "{}", case["what"]);
            }
        }
    }

    /// B: the built request, through the port of the one builder.
    #[test]
    fn builds_the_request_the_service_builds() {
        let table = shared_cases();
        let rows = shared_rows(&table);
        let body = json!({
            "subject": { "type": "user", "id": "alice",
                         "properties": { "department": "eng",
                                         "clearance": 4 } },
            "action": { "name": "read" },
            "resource": { "type": "document", "id": "doc-1",
                          "properties": { "classification": "internal" } },
            "context": { "application": "portal",
                         "source_ip": "192.0.2.25" }
        });
        let evaluation = read(&body, &rows).unwrap();
        let built = request(
            &evaluation,
            &Trusted {
                realm: "acme",
                caller: "cn=pep-1,ou=users,dc=acme",
                application: "portal",
                ..Trusted::default()
            },
        );
        use sts_xacml::builder::vocabulary as v;
        let s = category::ACCESS_SUBJECT;
        let e = category::ENVIRONMENT;
        assert_eq!(values_in(&built, s, attribute::SUBJECT_ID), ["alice"]);
        assert_eq!(
            values_in(&built, category::ACTION, attribute::ACTION_ID),
            ["read"]
        );
        assert_eq!(
            values_in(&built, category::RESOURCE, attribute::RESOURCE_ID),
            ["doc-1"]
        );
        assert_eq!(values_in(&built, s, v::AUTHZEN_SUBJECT_TYPE), ["user"]);
        assert_eq!(
            values_in(&built, category::RESOURCE, v::AUTHZEN_RESOURCE_TYPE),
            ["document"]
        );
        assert_eq!(values_in(&built, e, v::PROTOCOL), ["authzen"]);
        assert_eq!(values_in(&built, e, v::REALM), ["acme"]);
        assert_eq!(
            values_in(&built, e, v::AUTHZEN_CALLER),
            ["cn=pep-1,ou=users,dc=acme"]
        );
        assert_eq!(values_in(&built, e, v::AUTHZEN_APPLICATION), ["portal"]);
        assert_eq!(values_in(&built, s, "urn:example:clearance"), ["4"]);
        assert_eq!(
            values_in(&built, e, "urn:example:source-ip"),
            ["192.0.2.25"]
        );
        let clearance = built
            .categories
            .iter()
            .flat_map(|c| &c.attributes)
            .find(|a| a.attribute_id == "urn:example:clearance")
            .unwrap();
        assert_eq!(clearance.values[0].type_uri, types::INTEGER);
        let supplied = values_in(&built, e, v::AUTHZEN_SUPPLIED);
        assert!(supplied.contains(&"context.application".to_string()));
        let department = "subject.properties.department".to_string();
        assert!(supplied.contains(&department));
        // An empty realm is left out rather than sent as "".
        let bare = request(
            &evaluation,
            &Trusted {
                caller: "c",
                ..Trusted::default()
            },
        );
        assert!(values_in(&bare, e, v::REALM).is_empty());
    }

    fn answer(
        decision: Decision,
        code: StatusCode,
        obligations: &[&str],
    ) -> Response {
        Response {
            decision,
            status: Status {
                code,
                message: None,
                missing: None,
            },
            obligations: obligations
                .iter()
                .map(|id| ResolvedObligation {
                    id: id.to_string(),
                    assignments: Vec::new(),
                })
                .collect(),
            advice: Vec::new(),
            policy_identifiers: Vec::new(),
        }
    }

    /// The shared table's `obligations` cases (#1205): the Obligations
    /// Profile's outcome — the profile switch, the PEP's declaration, the
    /// decision, the types handed and the problems — as the service's
    /// `AuthzenMap.outcome()` answers it (`tests/authzen_map.js` S4).
    #[test]
    fn agrees_with_the_shared_obligation_cases() {
        let table = shared_cases();
        let cases = table["obligations"].as_array().unwrap();
        assert!(cases.len() >= 8);
        for case in cases {
            let said = &case["answer"];
            let decision = match said["decision"].as_str().unwrap() {
                "Permit" => Decision::Permit,
                "Deny" => Decision::Deny,
                other => panic!("{}: no decision {}", case["what"], other),
            };
            let obligations = said["obligations"]
                .as_array()
                .unwrap()
                .iter()
                .map(|one| ResolvedObligation {
                    id: one["id"].as_str().unwrap().to_string(),
                    assignments: one["assignments"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|a| {
                            assigned(
                                a["attributeId"].as_str().unwrap(),
                                a["value"].as_str().unwrap(),
                            )
                        })
                        .collect(),
                })
                .collect();
            let response = Response {
                decision,
                status: Status::ok(),
                obligations,
                advice: Vec::new(),
                policy_identifiers: Vec::new(),
            };
            let enforced = enforce(&response);
            let supported: Option<Vec<String>> =
                serde_json::from_value(case["supported"].clone()).unwrap();
            let declared = if case["profile"].as_bool().unwrap() {
                supported.as_deref()
            } else {
                None
            };
            let got = outcome(&response, &enforced, false, declared);
            let expect = &case["expect"];
            assert_eq!(
                got.decision,
                expect["decision"].as_bool().unwrap(),
                "{}",
                case["what"]
            );
            let handed: Vec<&str> = got
                .obligations
                .iter()
                .filter_map(|one| one["type"].as_str())
                .collect();
            let want: Vec<&str> = expect["handed"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(Value::as_str)
                .collect();
            assert_eq!(handed, want, "{}", case["what"]);
            assert_eq!(
                got.obligation_problems.len() as u64,
                expect["problems"].as_u64().unwrap(),
                "{}",
                case["what"]
            );
        }
    }

    /// D: the decision, fail-closed — the service's D1 to D9.
    #[test]
    fn maps_the_decision_fail_closed() {
        let map = |a: &Response, root_fault: bool| {
            outcome(a, &enforce(a), root_fault, None)
        };
        let ok = StatusCode::Ok;
        let permit = map(&answer(Decision::Permit, ok, &[]), false);
        assert!(!permit.fault && permit.decision);
        let deny = map(&answer(Decision::Deny, ok, &[]), false);
        assert!(!deny.fault && !deny.decision);
        let none = map(&answer(Decision::NotApplicable, ok, &[]), false);
        assert!(!none.fault && !none.decision);
        let missing = map(
            &answer(Decision::Indeterminate, StatusCode::MissingAttribute, &[]),
            false,
        );
        assert!(!missing.fault && !missing.decision);
        let fault = map(
            &answer(Decision::Indeterminate, StatusCode::ProcessingError, &[]),
            false,
        );
        assert!(fault.fault && !fault.decision);
        let syntax = map(
            &answer(Decision::Indeterminate, StatusCode::SyntaxError, &[]),
            false,
        );
        assert!(syntax.fault);
        let marked = map(&answer(Decision::Indeterminate, ok, &[]), true);
        assert!(marked.fault, "a root policy that would not load");
        let obliged = map(
            &answer(Decision::Permit, ok, &["urn:example:obligation:notify"]),
            false,
        );
        assert!(!obliged.fault && !obliged.decision);
        assert_eq!(obliged.undischargeable, ["urn:example:obligation:notify"]);
        let logged = map(
            &answer(Decision::Permit, ok, &["urn:sts:xacml:obligation:log"]),
            false,
        );
        assert!(logged.decision);
        let why = reasons(&obliged);
        assert_eq!(why["xacml_decision"], "Permit");
        assert_eq!(
            why["undischargeable_obligations"].as_array().unwrap().len(),
            1
        );
        assert!(why["reason_admin"]["en"].is_string());
    }

    fn assigned(id: &str, lexical: &str) -> ResolvedAssignment {
        ResolvedAssignment {
            attribute_id: id.to_string(),
            category: None,
            issuer: None,
            type_uri: types::STRING.to_string(),
            value: sts_xacml::value::Value::String(lexical.to_string()),
            lexical: lexical.to_string(),
        }
    }

    /// A declared obligation is handed and a Permit becomes true. The same
    /// answer with no declaration, or a type the PEP did not name, or a
    /// required property missing, stays false and hands nothing.
    #[test]
    fn hands_a_declared_obligation() {
        let step_up = "urn:sts:xacml:authzen:obligation:step-up";
        let mut permit = answer(Decision::Permit, StatusCode::Ok, &[step_up]);
        permit.obligations[0].assignments = vec![
            assigned("urn:sts:xacml:authzen:acr_value", "urn:acr:loa2"),
            assigned("amr_values", "pwd"),
            assigned("amr_values", "otp"),
        ];
        let enforced = enforce(&permit);
        let none = outcome(&permit, &enforced, false, None);
        assert!(!none.decision && none.obligations.is_empty());
        assert_eq!(none.undischargeable, [step_up]);
        let declared =
            outcome(&permit, &enforced, false, Some(&["step-up".to_string()]));
        assert!(declared.decision);
        assert!(declared.undischargeable.is_empty());
        assert!(declared.obligation_problems.is_empty());
        assert_eq!(declared.obligations[0]["type"], "step-up");
        assert_eq!(
            declared.obligations[0]["properties"]["acr_value"],
            "urn:acr:loa2"
        );
        assert_eq!(
            declared.obligations[0]["properties"]["amr_values"],
            json!(["pwd", "otp"])
        );
        let other = outcome(
            &permit,
            &enforced,
            false,
            Some(&["notification".to_string()]),
        );
        assert!(!other.decision && other.obligations.is_empty());
        let bare = answer(Decision::Permit, StatusCode::Ok, &[step_up]);
        let bare_enforced = enforce(&bare);
        let broken = outcome(
            &bare,
            &bare_enforced,
            false,
            Some(&["step-up".to_string()]),
        );
        assert!(!broken.decision && broken.obligations.is_empty());
        assert!(!broken.obligation_problems.is_empty());
        let custom_id = "urn:example:obligation:notify";
        let custom = answer(Decision::Permit, StatusCode::Ok, &[custom_id]);
        let custom_enforced = enforce(&custom);
        let handed = outcome(
            &custom,
            &custom_enforced,
            false,
            Some(&["custom".to_string()]),
        );
        assert!(handed.decision);
        assert_eq!(
            handed.obligations[0]["properties"]["xacml_obligation"],
            custom_id
        );
        let mut deny = answer(Decision::Deny, StatusCode::Ok, &[step_up]);
        deny.obligations[0].assignments =
            vec![assigned("acr_value", "urn:acr:loa2")];
        let deny_enforced = enforce(&deny);
        let beside = outcome(
            &deny,
            &deny_enforced,
            false,
            Some(&["step-up".to_string()]),
        );
        assert!(!beside.decision);
        assert_eq!(beside.obligations[0]["type"], "step-up");
        let logged = answer(
            Decision::Permit,
            StatusCode::Ok,
            &["urn:sts:xacml:obligation:log", step_up],
        );
        let mut with_log = logged;
        with_log.obligations[1].assignments =
            vec![assigned("acr_value", "urn:acr:loa2")];
        let log_enforced = enforce(&with_log);
        let kept = outcome(
            &with_log,
            &log_enforced,
            false,
            Some(&["step-up".to_string()]),
        );
        assert!(kept.decision);
        assert_eq!(kept.obligations.len(), 1);
        assert_eq!(kept.obligations[0]["type"], "step-up");
    }

    /// An application's own policy is asked with the two facts it reads, and
    /// an approval is written only when the adapter verified one.
    #[test]
    fn the_trusted_facts_are_the_adapters() {
        use sts_xacml::builder::vocabulary as v;
        let body = json!({ "subject": { "type": "user", "id": "alice" },
            "action": { "name": "read" },
            "resource": { "type": "document", "id": "d" },
            "context": { "approval": { "id": "forged" } } });
        let evaluation = read(&body, &[]).unwrap();
        assert_eq!(evaluation.approval, Some(json!({ "id": "forged" })));
        let e = category::ENVIRONMENT;
        let plain = request(&evaluation, &Trusted::default());
        assert!(values_in(&plain, e, v::AUTHZEN_APPROVAL_ID).is_empty());
        assert!(values_in(&plain, e, v::FGA_STAGE).is_empty());
        let asked = Trusted {
            application: "portal",
            fga: true,
            approval: Some(AuthzenApproval {
                approval_id: "a-1".into(),
                ..AuthzenApproval::default()
            }),
            ..Trusted::default()
        };
        let built = request(&evaluation, &asked);
        assert_eq!(values_in(&built, e, v::AUTHZEN_APPROVAL_ID), ["a-1"]);
        assert_eq!(values_in(&built, e, v::FGA_STAGE), ["access"]);
        let r = category::RESOURCE;
        assert_eq!(values_in(&built, r, v::FGA_APPLICATION), ["portal"]);
    }
}
