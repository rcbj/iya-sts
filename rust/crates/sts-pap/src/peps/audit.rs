// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT A POINT DECIDED, on the realm's audit log (`xacml/pep_audit.ts`).
//! A record is the point's word about itself: its texts are bounded by the
//! request, an error code is kept only where the service knows it, and one
//! that does not read is counted and left out.

use serde_json::{json, Value as Json};
use sts_core::errors::{self, codes, ErrorCode};
use sts_core::log::tag;
use sts_pdp::js::{self, Object};
use sts_pdp::ports::Asked;

use super::acts::PepAdmin;
use super::safe_integer;

/// The most records of one push.
pub const MAX_EVENTS: usize = 500;
const DECISIONS: [&str; 4] =
    ["Permit", "Deny", "NotApplicable", "Indeterminate"];

/// Why a push was not taken.
#[derive(Debug, Clone, PartialEq)]
pub struct NotTaken {
    pub status: u16,
    pub code: ErrorCode,
    pub body: Json,
}

fn text(value: Option<&Json>) -> String {
    match value {
        None | Some(Json::Null | Json::Array(_) | Json::Object(_)) => {
            String::new()
        }
        other => js::string(other),
    }
}

fn list(value: Option<&Json>) -> String {
    let all = value.and_then(Json::as_array).into_iter().flatten();
    let kept: Vec<String> = all
        .filter(|one| one.is_string() || one.is_number())
        .map(|one| js::string(Some(one)))
        .collect();
    kept.join(", ")
}

fn is_instance(value: &Json) -> bool {
    value.as_str().is_some_and(|text| {
        (1..=64).contains(&text.len())
            && text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

fn shape_problem(body: &Json) -> Option<String> {
    if !body.is_object() && js::truthy(Some(body)) {
        return Some(
            "The body is a JSON object, { \"instance\": \"<id>\", \
             \"events\": [ ... ] }."
                .into(),
        );
    }
    if !is_instance(&body["instance"]) {
        return Some(
            "`instance` names the PEP process the records came from: one to \
             64 letters, digits or hyphens."
                .into(),
        );
    }
    let events = body["events"].as_array().filter(|list| !list.is_empty());
    let Some(events) = events else {
        return Some(
            "`events` is a non-empty array of decision records.".into(),
        );
    };
    if events.len() > MAX_EVENTS {
        return Some(format!(
            "One push carries at most {MAX_EVENTS} records, and this one \
             carries {}. Send the rest in the next.",
            events.len()
        ));
    }
    if !events.iter().all(Json::is_object) {
        return Some(
            "Every member of `events` is a decision record, a JSON object."
                .into(),
        );
    }
    None
}

fn or(text: String, other: &str) -> String {
    if text.is_empty() {
        other.to_string()
    } else {
        text
    }
}

// `auditEventOf()`; none for a record that is not kept.
fn event_of(event: &Json, pep: &str, instance: &str) -> Option<Object> {
    let of = |name: &str| text(event.get(name));
    let kind = of("kind");
    let (action, protocol) = match kind.as_str() {
        "enforcement" => ("xacml.remote.enforcement", "XACML"),
        "authzen" => ("authzen.remote.decision", "AuthZEN"),
        "proxy" => ("xacml.remote.proxy", "XACML (reverse proxy)"),
        _ => return None,
    };
    let seq = safe_integer(event.get("seq")).filter(|seq| *seq >= 1)?;
    let decision =
        Some(of("decision")).filter(|d| DECISIONS.contains(&d.as_str()));
    let decision = decision.unwrap_or_default();
    let fault = event["fault"] == true;
    let allowed = event["allowed"] == true && !fault;
    let said = of("code");
    let code = if errors::is_known(&said) {
        said.clone()
    } else {
        String::new()
    };
    let undischargeable = list(event.get("undischargeable"));
    let status = safe_integer(event.get("status"));
    let what = match kind.as_str() {
        "proxy" => format!(
            "{} to {} {} on route \"{}\"{}",
            or(of("subject"), "an unauthenticated caller"),
            or(of("action"), "request"),
            or(of("resource"), "/"),
            of("route"),
            status.map_or_else(String::new, |s| format!(", answered {s}")),
        ),
        "authzen" => format!(
            "a {} to {} a {}, caller \"{}\", application \"{}\"",
            or(of("subjectType"), "subject"),
            or(of("action"), "act on"),
            or(of("resource"), "resource"),
            of("caller"),
            of("application"),
        ),
        _ => format!(
            "{} to {} {}",
            or(of("subject"), "an unnamed subject"),
            or(of("action"), "act on"),
            or(of("resource"), "the protected resource"),
        ),
    };
    let verdict = match (fault, allowed) {
        (true, _) => "nothing (a fault)".to_string(),
        (_, is) => {
            let word = if is { "allowed" } else { "refused" };
            if decision.is_empty() {
                word.to_string()
            } else {
                format!("{word} (XACML {decision})")
            }
        }
    };
    let refused_for = if undischargeable.is_empty() {
        String::new()
    } else {
        format!("; refused for the obligation {undischargeable}")
    };
    let actor = if kind == "authzen" {
        of("caller")
    } else {
        of("subject")
    };
    let outcome = match (fault, allowed) {
        (true, _) => "error",
        (_, true) => "success",
        _ => "refused",
    };
    let unknown = if code.is_empty() { said } else { String::new() };
    let mut row = json!({
        "action": action, "actor": actor, "target": of("resource"),
        "protocol": protocol, "channel": "http", "outcome": outcome,
        "summarised": true,
        "summary": format!(
            "Remote PEP \"{pep}\" {verdict} {what}{refused_for}."
        ),
        "detail": {
            "pep": pep, "instance": instance, "seq": seq,
            "decidedAt": of("at"), "decision": decision,
            "application": of("application"), "route": of("route"),
            "status": status.map_or_else(|| json!(""), |s| json!(s)),
            "policies": list(event.get("policies")),
            "undischargeable": undischargeable, "why": of("why"),
            "requestId": of("requestId"),
            "discharged": list(event.get("discharged")),
            "endpoint": of("endpoint"), "bias": of("bias"),
            "pepCode": unknown,
        },
    });
    if !code.is_empty() {
        row["errorCode"] = json!(code);
    }
    row.as_object().cloned()
}

impl PepAdmin {
    /// `record()`: the decisions of the point the caller is.
    #[tracing::instrument(level = "debug", skip(self, body))]
    pub fn report(
        &self,
        realm: &str,
        pep: &str,
        body: &Json,
    ) -> Asked<Result<Json, NotTaken>> {
        if let Some(problem) = shape_problem(body) {
            return Ok(Err(NotTaken {
                status: 400,
                code: codes::STS_XACML_0286,
                body: json!({ "error": "invalid_request",
                              "errors": [problem] }),
            }));
        }
        let is_registered =
            !pep.is_empty() && self.registry.read(realm, pep)?.is_some();
        if !is_registered {
            let who = or(pep.to_string(), "(nobody)");
            return Ok(Err(NotTaken {
                status: 404,
                code: codes::STS_XACML_0287,
                body: json!({ "error": "not_found", "errors": [format!(
                    "No Policy Enforcement Point is registered in the realm \
                     \"{realm}\" as \"{who}\", the subject of this access \
                     token. A PEP registers (POST /xacml/pep/register) \
                     under its certificate's common name, and its decision \
                     records are taken only once it has."
                )] }),
            }));
        }
        let instance = text(body.get("instance"));
        let events = body["events"].as_array().cloned().unwrap_or_default();
        let (mut acknowledged, mut recorded) = (0, 0_usize);
        for event in &events {
            acknowledged =
                acknowledged.max(safe_integer(event.get("seq")).unwrap_or(0));
            if let Some(row) = event_of(event, pep, &instance) {
                self.journal.audit(realm, row);
                recorded += 1;
            }
        }
        let ignored = events.len() - recorded;
        if ignored > 0 {
            tracing::info!(
                "{}pep-audit: {ignored} of {} record(s) from remote PEP \
                 \"{pep}\" (instance {instance}) had no positive integer \
                 seq or an unknown kind, and were not recorded.",
                tag(codes::STS_XACML_0288),
                events.len()
            );
        }
        Ok(Ok(
            json!({ "acknowledged": acknowledged, "recorded": recorded,
                      "ignored": ignored }),
        ))
    }
}
