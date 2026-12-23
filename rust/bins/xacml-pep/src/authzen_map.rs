// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! AN AUTHZEN ACCESS EVALUATION, AS AN XACML REQUEST, AND ITS DECISION BACK
//! — PORTED (#1179). A port of `authzen/authzen_map.ts`, which argues every
//! rule; PURE, as that file is: no I/O, no route, no store.
//!
//! **ONE REQUEST IS MAPPED ONE WAY IN BOTH PLACES.** The same members
//! refused, the same identifiers, the same value rules (the row's datatype
//! wins; `null` refused; an array only for a `bag` row; a nested object only
//! through declared dotted rows; an undeclared property refused in every
//! mode; absent and empty kept apart by the trusted `supplied` bag), the
//! same codes and statuses, and the request built by `sts-xacml`'s
//! `AuthorizationRequest::authzen()`, the port of `xacml_request.js`'s.
//! `xacml-pep/authzen_cases.json` is the one table both are held to.
//!
//! **THE RESULT IS FAIL-CLOSED** (decision 8 on #563): `true` only on a
//! Permit carrying nothing this PDP cannot discharge — `enforce.rs`
//! deny-biased, whatever `PEP_BIAS` says, because the bias is this PEP's
//! rule for `/protected` and the AuthZEN caller enforces the answer itself.
//! Deny, NotApplicable and an Indeterminate over a missing attribute are an
//! ordinary `false`; an Indeterminate over a processing or syntax error, or
//! a root policy this container would not load, is a FAULT — a 500, or a
//! batch item's `context.error` — never a denial.
//! `urn:sts:xacml:obligation:log` is the one obligation discharged. An
//! obligation of any other id is handed in `context.obligations` only when
//! the PEP declared, in `context.supported_obligations`, every type the
//! answer carries and the realm's obligations profile is on (#1177, #1205);
//! otherwise a Permit that carries one stays `false`.
//!
//! **WHAT IS NOT BYTE-FOR-BYTE THE SERVICE'S**: the sentence a refusal
//! carries when a STRING will not parse at the row's datatype quotes this
//! engine's error rather than the JavaScript one's, and `reason_admin` is
//! `enforce.rs`'s sentence rather than `xacml.ts`'s. Neither decides
//! anything; the code, the status and the decision are the contract.

use serde_json::{json, Map, Value};
use sts_core::errors::codes;
use sts_xacml::builder::{
    AuthorizationRequest, AuthzenAttribute, AuthzenFacts,
};
use sts_xacml::datatypes::DataTypes;
use sts_xacml::model::{types, Decision, StatusCode};
use sts_xacml::request::{Request, Response};
use sts_xacml::value::js_number_string;

use crate::authzen_catalogue::{
    js_keys, js_length, js_slice, Row, RESERVED_CONTEXT, TYPE_NAMES,
};
use crate::enforce::Outcome as Enforcement;

/// The longest a type, an id or a name may be.
pub const MAX_TEXT: usize = 1024;

/// The longest a string property's value may be.
const MAX_VALUE: usize = 8192;

/// The most values a bag may carry.
const MAX_BAG: usize = 256;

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

/// A request that cannot be evaluated.
#[derive(Debug, Clone, PartialEq)]
pub struct Refusal {
    pub status: u16,
    pub code: &'static str,
    pub message: String,
}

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
    /// `context.approval` was present and well-formed (#1180). The object
    /// itself is not kept: this edge does not verify an approval, and an
    /// unverified one is not written into the XACML request.
    pub approval_present: bool,
    pub attributes: Vec<AuthzenAttribute>,
    pub supplied: Vec<String>,
}

/// What the adapter knows about the caller, written as trusted facts.
pub struct Trusted<'a> {
    pub realm: &'a str,
    pub caller: &'a str,
    pub application: &'a str,
}

/// A decision mapped back.
#[derive(Debug, Clone, PartialEq)]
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

fn refused(code: &'static str, message: String) -> Refusal {
    Refusal {
        status: 400,
        code,
        message,
    }
}

/// Reads one access evaluation request (section 5) against the realm's
/// catalogue rows, as `AuthzenMap.read()` does.
pub fn read(body: &Value, rows: &[Row]) -> Result<Evaluation, Refusal> {
    let Some(given) = body.as_object() else {
        return Err(refused(
            codes::STS_AUTHZEN_0001.as_str(),
            "An access evaluation request is a JSON object with subject, \
             action, resource and optionally context."
                .into(),
        ));
    };
    // A MEMBER AUTHZEN 1.0 DOES NOT DEFINE IS IGNORED, at the top and in
    // each entity (section 10.1.1, "receivers MUST ignore unknown fields";
    // rcbj's decision on #936, 2026-11-13). Until then it was refused with
    // STS-AUTHZEN-0009, which is retired, as the service's model is.
    let shapes: [(&str, &[&str]); 3] = [
        ("subject", &["type", "id"]),
        ("action", &["name"]),
        ("resource", &["type", "id"]),
    ];
    let mut parts: Vec<Vec<String>> = Vec::new();
    for (name, required) in shapes {
        let Some(object) = given.get(name) else {
            let joined = required.join(&format!(" and {}.", name));
            return Err(refused(
                codes::STS_AUTHZEN_0002.as_str(),
                format!(
                    "The request has no {}, which AuthZEN requires ({}.{}).",
                    name, name, joined
                ),
            ));
        };
        let Some(object) = object.as_object() else {
            return Err(refused(
                codes::STS_AUTHZEN_0003.as_str(),
                format!("{} must be a JSON object.", name),
            ));
        };
        let mut values = Vec::new();
        for member in required {
            let value = object.get(*member);
            let missing = match value {
                None | Some(Value::Null) => true,
                Some(Value::String(s)) => s.is_empty(),
                _ => false,
            };
            if missing {
                return Err(refused(
                    codes::STS_AUTHZEN_0002.as_str(),
                    format!(
                        "{}.{} is required, and a non-empty string.",
                        name, member
                    ),
                ));
            }
            match value.and_then(Value::as_str) {
                Some(text) if js_length(text) <= MAX_TEXT => {
                    values.push(text.to_string())
                }
                _ => {
                    return Err(refused(
                        codes::STS_AUTHZEN_0003.as_str(),
                        format!(
                            "{}.{} must be a string of at most {} characters.",
                            name, member, MAX_TEXT
                        ),
                    ))
                }
            }
        }
        if let Some(properties) = object.get("properties") {
            if !properties.is_object() {
                return Err(refused(
                    codes::STS_AUTHZEN_0003.as_str(),
                    format!("{}.properties must be a JSON object.", name),
                ));
            }
        }
        parts.push(values);
    }
    let empty = Map::new();
    let context = match given.get("context") {
        None => &empty,
        Some(Value::Object(map)) => map,
        Some(_) => {
            return Err(refused(
                codes::STS_AUTHZEN_0003.as_str(),
                "context must be a JSON object.".into(),
            ))
        }
    };
    let mut application = String::new();
    if let Some(asked) = context.get("application") {
        match asked.as_str() {
            Some(text) if !text.is_empty() && js_length(text) <= MAX_TEXT => {
                application = text.to_string()
            }
            _ => {
                return Err(refused(
                    codes::STS_AUTHZEN_0003.as_str(),
                    "context.application must be a non-empty string naming \
                     one of the applications this caller is scoped to."
                        .into(),
                ))
            }
        }
    }
    // THE OBLIGATIONS PROFILE'S DECLARATION (#1177), the model's field: an
    // array of at most 32 type names, each a string of at most 64
    // characters. The field's own sentence, not the generic one.
    let supported_obligations = match context.get("supported_obligations") {
        None => None,
        Some(value) => Some(obligation_declaration(value)?),
    };
    // `context.approval` (#1180): its shape is the model's. Whether it is
    // an approval is the service's, against the store this edge does not
    // hold, so a well-formed one is noted and then not used.
    let approval_present = match context.get("approval") {
        None => false,
        Some(value) => {
            approval_shape(value)?;
            true
        }
    };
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
    if approval_present {
        supplied.push("context.approval".into());
    }
    let mut attributes = Vec::new();
    let properties_of = |name: &str| -> Map<String, Value> {
        given
            .get(name)
            .and_then(|o| o.get("properties"))
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default()
    };
    let mut context_rest = Map::new();
    for key in js_keys(context) {
        if !RESERVED_CONTEXT.contains(&key.as_str()) {
            if let Some(value) = context.get(key) {
                context_rest.insert(key.clone(), value.clone());
            }
        }
    }
    let walked = [
        ("subject", properties_of("subject"), "subject.properties."),
        ("action", properties_of("action"), "action.properties."),
        (
            "resource",
            properties_of("resource"),
            "resource.properties.",
        ),
        ("context", context_rest, "context."),
    ];
    for (object, members, shown) in &walked {
        walk(
            object,
            members,
            "",
            shown,
            rows,
            &mut attributes,
            &mut supplied,
            0,
        )?;
    }
    let mut parts = parts.into_iter();
    let subject = parts.next().unwrap_or_default();
    let action = parts.next().unwrap_or_default();
    let resource = parts.next().unwrap_or_default();
    let at = |list: &Vec<String>, i: usize| -> String {
        list.get(i).cloned().unwrap_or_default()
    };
    Ok(Evaluation {
        subject_type: at(&subject, 0),
        subject_id: at(&subject, 1),
        action_name: at(&action, 0),
        resource_type: at(&resource, 0),
        resource_id: at(&resource, 1),
        application,
        supported_obligations,
        approval_present,
        attributes,
        supplied,
    })
}

/// `context.supported_obligations` as the model reads it (#1177).
fn obligation_declaration(value: &Value) -> Result<Vec<String>, Refusal> {
    let sentence = "context.supported_obligations must be an array of at \
                    most 32 obligation type names.";
    let Some(list) = value.as_array() else {
        return Err(refused(codes::STS_AUTHZEN_0003.as_str(), sentence.into()));
    };
    if list.len() > 32 {
        return Err(refused(codes::STS_AUTHZEN_0003.as_str(), sentence.into()));
    }
    let mut names = Vec::with_capacity(list.len());
    for item in list {
        match item.as_str() {
            Some(text) if js_length(text) <= 64 => names.push(text.to_string()),
            _ => {
                return Err(refused(
                    codes::STS_AUTHZEN_0003.as_str(),
                    sentence.into(),
                ))
            }
        }
    }
    Ok(names)
}

/// `context.approval` as the model reads it (#1180): an object whose `id`
/// is a non-empty string of at most 1024 characters. Any other member is
/// ignored. A failure uses the field's sentence, including a missing id.
fn approval_shape(value: &Value) -> Result<(), Refusal> {
    let sentence = "context.approval must be the approval object a \
                    completed access request returned, with its id.";
    let Some(object) = value.as_object() else {
        return Err(refused(codes::STS_AUTHZEN_0003.as_str(), sentence.into()));
    };
    match object.get("id").and_then(Value::as_str) {
        Some(text) if !text.is_empty() && js_length(text) <= MAX_TEXT => Ok(()),
        _ => Err(refused(codes::STS_AUTHZEN_0003.as_str(), sentence.into())),
    }
}

/// Walks one object's members against the catalogue, mapping each declared
/// one and refusing the rest.
#[allow(clippy::too_many_arguments)]
fn walk(
    object: &str,
    value: &Map<String, Value>,
    prefix: &str,
    shown: &str,
    rows: &[Row],
    out: &mut Vec<AuthzenAttribute>,
    supplied: &mut Vec<String>,
    depth: usize,
) -> Result<(), Refusal> {
    for key in js_keys(value) {
        let path = if prefix.is_empty() {
            key.clone()
        } else {
            format!("{}.{}", prefix, key)
        };
        let named = format!("{}{}", shown, path);
        let member = value.get(key).unwrap_or(&Value::Null);
        let row = rows
            .iter()
            .find(|one| one.object == object && one.property == path);
        let branch = row.is_none()
            && rows.iter().any(|one| {
                one.object == object
                    && one.property.starts_with(&format!("{}.", path))
            });
        if row.is_none() && !(branch && member.is_object()) {
            return Err(refused(
                codes::STS_AUTHZEN_0004.as_str(),
                format!(
                    "{} is not in this realm's AuthZEN attribute catalogue, \
                     and an undeclared property is refused in every mode. An \
                     administrator declares it on the sts-authzen-api \
                     application.",
                    js_slice(&named, 200)
                ),
            ));
        }
        if member.is_null() {
            return Err(refused(
                codes::STS_AUTHZEN_0005.as_str(),
                format!(
                    "{} is null, which is neither an empty value nor an \
                     absent one. Leave the member out, or send a value.",
                    js_slice(&named, 200)
                ),
            ));
        }
        supplied.push(named.clone());
        let Some(row) = row else {
            if depth + 1 > 8 {
                return Err(refused(
                    codes::STS_AUTHZEN_0008.as_str(),
                    format!("{} is nested too deeply.", js_slice(&named, 200)),
                ));
            }
            let empty = Map::new();
            let deeper = member.as_object().unwrap_or(&empty);
            walk(object, deeper, &path, shown, rows, out, supplied, depth + 1)?;
            continue;
        };
        let lexical = values_of(row, member, &named)?;
        out.push(AuthzenAttribute {
            category: row.category.clone(),
            attribute_id: row.attribute_id.clone(),
            data_type: row.data_type.clone(),
            values: lexical,
        });
    }
    Ok(())
}

/// A JSON value's `typeof`, for a message.
fn type_of(value: &Value) -> &'static str {
    match value {
        Value::String(_) => "string",
        Value::Number(_) => "number",
        Value::Bool(_) => "boolean",
        _ => "object",
    }
}

/// Converts one member's JSON value to the lexical values its row sends.
fn values_of(
    row: &Row,
    member: &Value,
    named: &str,
) -> Result<Vec<String>, Refusal> {
    let shown = js_slice(named, 200);
    if member.is_object() {
        return Err(refused(
            codes::STS_AUTHZEN_0008.as_str(),
            format!(
                "{} is an object, and its row sends one {}. A nested object \
                 reaches a request only through rows for its own members \
                 ({}.<member>).",
                shown,
                if row.multiplicity == "bag" {
                    "bag of values"
                } else {
                    "value"
                },
                shown
            ),
        ));
    }
    if member.is_array() && row.multiplicity != "bag" {
        return Err(refused(
            codes::STS_AUTHZEN_0007.as_str(),
            format!(
                "{} is an array, and its row sends a single value. A row \
                 whose multiplicity is bag takes an array.",
                shown
            ),
        ));
    }
    let list: Vec<&Value> = match member {
        Value::Array(items) => items.iter().collect(),
        other => vec![other],
    };
    if list.len() > MAX_BAG {
        return Err(refused(
            codes::STS_AUTHZEN_0007.as_str(),
            format!("{} carries more than {} values.", shown, MAX_BAG),
        ));
    }
    let mut lexical = Vec::new();
    for one in list {
        if one.is_null() {
            return Err(refused(
                codes::STS_AUTHZEN_0005.as_str(),
                format!("{} holds a null, which is not a value.", shown),
            ));
        }
        if one.is_object() || one.is_array() {
            return Err(refused(
                codes::STS_AUTHZEN_0008.as_str(),
                format!(
                    "{} holds an object or an array; a bag is of scalars.",
                    shown
                ),
            ));
        }
        let Some(text) = lexical_of(&row.data_type, one) else {
            return Err(refused(
                codes::STS_AUTHZEN_0006.as_str(),
                format!(
                    "{} is a JSON {}, and its row sends {}. {}",
                    shown,
                    type_of(one),
                    type_name(&row.data_type),
                    type_advice(&row.data_type)
                ),
            ));
        };
        if let Err(error) = DataTypes::standard().parse(&row.data_type, &text) {
            return Err(refused(
                codes::STS_AUTHZEN_0006.as_str(),
                format!(
                    "{} is not a valid {}: {}",
                    shown,
                    type_name(&row.data_type),
                    js_slice(&error.message, 200)
                ),
            ));
        }
        lexical.push(text);
    }
    Ok(lexical)
}

/// The largest integer a JavaScript number holds exactly.
const MAX_SAFE_INTEGER: f64 = 9_007_199_254_740_991.0;

/// The lexical form of one JSON scalar at a datatype, or `None` when that
/// JSON type may not reach it. A string reaches every type (parsed after);
/// a boolean only a boolean; a number only an integer — and then only a
/// whole one — or a double. A number is read as JavaScript reads it, a
/// double, so `3.0` is the whole number 3 and an integer past 2^53 is not
/// one exactly.
fn lexical_of(type_uri: &str, value: &Value) -> Option<String> {
    match value {
        Value::String(text) => {
            if js_length(text) > MAX_VALUE {
                None
            } else {
                Some(text.clone())
            }
        }
        Value::Bool(b) => (type_uri == types::BOOLEAN).then(|| b.to_string()),
        Value::Number(number) => {
            let n = number.as_f64()?;
            if !n.is_finite() {
                return None;
            }
            if type_uri == types::INTEGER {
                let whole = n.fract() == 0.0 && n.abs() <= MAX_SAFE_INTEGER;
                return whole.then(|| js_number_string(n));
            }
            (type_uri == types::DOUBLE).then(|| js_number_string(n))
        }
        _ => None,
    }
}

/// A datatype's short name, for a message.
fn type_name(type_uri: &str) -> String {
    TYPE_NAMES
        .iter()
        .find(|(_, uri)| *uri == type_uri)
        .map(|(name, _)| name.to_string())
        .unwrap_or_else(|| type_uri.to_string())
}

/// What a caller should send for a datatype, for a message.
fn type_advice(type_uri: &str) -> &'static str {
    if type_uri == types::BOOLEAN {
        "Send true or false."
    } else if type_uri == types::INTEGER {
        "Send a whole number; a fraction is refused."
    } else if type_uri == types::DOUBLE {
        "Send a number."
    } else if type_uri == types::STRING {
        "Send a string; a number or a boolean is not quietly one."
    } else {
        "Send a string in its lexical form."
    }
}

/// Builds the XACML request for one evaluation, through the one builder.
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
        // An approved access request is the service's to carry (#1180):
        // this edge PDP keeps no approval store, so one that was presented
        // is recorded and never given to the policy.
        approval: None,
    };
    AuthorizationRequest::default().authzen(&facts).build()
}

/// Maps the engine's answer and its deny-biased enforcement to an AuthZEN
/// decision, fail-closed. `root_fault` is a root policy this container
/// would not load — the service's `STS-XACML-0012`. `supported` is the
/// PEP's `context.supported_obligations` while the realm's obligations
/// profile is on, or `None` to hand nothing (#1177, #1205).
pub fn outcome(
    answer: &Response,
    enforcement: &Enforcement,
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
    use crate::authzen_catalogue::parse;
    use crate::enforce::Enforcer;
    use crate::options::Bias;
    use sts_xacml::model::{attribute, category};
    use sts_xacml::request::{ResolvedAssignment, ResolvedObligation, Status};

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
                Err(refusal) => refusal.code,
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
                realm: "",
                caller: "c",
                application: "",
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
            let enforced = Enforcer::new(Bias::DenyBiased)
                .enforce(response.decision, &response.obligations);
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
        let enforcer = Enforcer::new(Bias::DenyBiased);
        let map = |a: &Response, root_fault: bool| {
            outcome(
                a,
                &enforcer.enforce(a.decision, &a.obligations),
                root_fault,
                None,
            )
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
        let enforcer = Enforcer::new(Bias::DenyBiased);
        let step_up = "urn:sts:xacml:authzen:obligation:step-up";
        let mut permit = answer(Decision::Permit, StatusCode::Ok, &[step_up]);
        permit.obligations[0].assignments = vec![
            assigned("urn:sts:xacml:authzen:acr_value", "urn:acr:loa2"),
            assigned("amr_values", "pwd"),
            assigned("amr_values", "otp"),
        ];
        let enforced = enforcer.enforce(permit.decision, &permit.obligations);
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
        let bare_enforced = enforcer.enforce(bare.decision, &bare.obligations);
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
        let custom_enforced =
            enforcer.enforce(custom.decision, &custom.obligations);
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
        let deny_enforced = enforcer.enforce(deny.decision, &deny.obligations);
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
        let log_enforced =
            enforcer.enforce(with_log.decision, &with_log.obligations);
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

    #[test]
    fn numbers_are_read_as_javascript_reads_them() {
        assert_eq!(lexical_of(types::INTEGER, &json!(3.0)).unwrap(), "3");
        assert!(lexical_of(types::INTEGER, &json!(1.5)).is_none());
        assert!(
            lexical_of(types::INTEGER, &json!(9007199254740993u64)).is_none()
        );
        assert_eq!(lexical_of(types::DOUBLE, &json!(2.5)).unwrap(), "2.5");
        assert_eq!(lexical_of(types::DOUBLE, &json!(1e21)).unwrap(), "1e+21");
        assert!(lexical_of(types::STRING, &json!(3)).is_none());
        assert!(lexical_of(types::STRING, &json!(true)).is_none());
        assert_eq!(lexical_of(types::BOOLEAN, &json!(true)).unwrap(), "true");
    }
}
