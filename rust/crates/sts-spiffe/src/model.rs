// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE SPIFFE MODEL (`spiffe/spiffe_model.ts`, #1579):
//! `models/generated/spiffe.json`, the very file the Node service reads,
//! copied here by `tests/tools/regenerate-model-docs.sh`.
//!
//! * [`refusal`] — a per-item refusal's status, code and sentence;
//! * [`undeclared`] and [`hold_reply`] — an answer against its message;
//! * [`hold_status`] — a call's end against the statuses its method has;
//! * [`members`] and [`hold`] — a JSON document against its member set.
//!
//! What does not match is RECORDED (STS-SPIFFE-0154, 0155) and sent as it
//! was built: the model describes the wire and does not reshape it. A name
//! the model does not declare is a caller out of step with it; Node throws,
//! and here it is an `Err` naming it.

use std::collections::VecDeque;
use std::sync::{LazyLock, Mutex, PoisonError};

use serde_json::Value as Json;
use sts_core::errors::{self, codes, ErrorCode};
use sts_core::log::tag;

use crate::js;

static MODEL: LazyLock<Json> = LazyLock::new(|| {
    serde_json::from_str(include_str!("generated/spiffe.json"))
        .unwrap_or(Json::Null)
});

/// `SpiffeProperties.GAPS_KEPT`.
const GAPS_KEPT: usize = 100;
/// The gaps found, newest last. Shared by every task: held only to push or
/// copy, and bounded at the push.
static GAPS: Mutex<VecDeque<String>> = Mutex::new(VecDeque::new());

fn list(v: &'static Json) -> &'static [Json] {
    v.as_array().map(Vec::as_slice).unwrap_or(&[])
}

/// The SPIFFE ID's grammar.
#[tracing::instrument(level = "debug")]
pub fn grammar() -> &'static Json {
    &MODEL["grammar"]
}

/// X509-SVID section 4.3's rules of a leaf.
#[tracing::instrument(level = "debug")]
pub fn svid_rules() -> &'static [Json] {
    list(&MODEL["svid"]["leaf"])
}

/// `SpiffeModel.registry(id)`: a register's values.
#[tracing::instrument(level = "debug")]
pub fn registry(id: &str) -> Result<Vec<&'static str>, String> {
    let one = &MODEL["registries"][id];
    if one.is_null() {
        return Err(format!("The SPIFFE model has no registry {id}"));
    }
    Ok(list(&one["values"])
        .iter()
        .filter_map(Json::as_str)
        .collect())
}

/// A method, its service and the name a caller uses for it.
#[derive(Clone, Debug)]
pub struct Method {
    pub service: &'static Json,
    pub method: &'static Json,
    pub name: String,
}

fn methods() -> impl Iterator<Item = Method> {
    list(&MODEL["services"]).iter().flat_map(|service| {
        let label = service["name"]
            .as_str()
            .and_then(|n| n.rsplit('.').next())
            .unwrap_or("");
        list(&service["methods"]).iter().map(move |method| {
            let own = method["name"].as_str().unwrap_or("");
            let name = if service["surface"] == "server" {
                format!("{label}.{own}")
            } else {
                own.to_string()
            };
            Method {
                service,
                method,
                name,
            }
        })
    })
}

/// `SpiffeModel.methodOf(surface, name)`.
#[tracing::instrument(level = "debug")]
pub fn method_of(surface: &str, name: &str) -> Option<Method> {
    methods().find(|m| m.service["surface"] == surface && m.name == name)
}

/// `SpiffeModel.notImplemented()`: the SPIRE Server API methods this
/// service refuses, and why.
#[tracing::instrument(level = "debug")]
pub fn not_implemented() -> Vec<(String, &'static str)> {
    methods()
        .filter(|m| m.service["surface"] == "server")
        .filter_map(|m| Some((m.name, m.method["unimplemented"].as_str()?)))
        .collect()
}

/// `SpiffeModel.isEmpty(value)`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn is_empty(value: Option<&Json>) -> bool {
    match value {
        None | Some(Json::Null) => true,
        Some(Json::String(s)) => s.is_empty(),
        Some(Json::Array(a)) => a.is_empty(),
        _ => false,
    }
}

/// A refusal as the model declares it. `code` is recorded, never sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub status: u32,
    pub status_name: &'static str,
    pub code: ErrorCode,
    pub message: String,
    /// google.rpc.ErrorInfo, where SPIRE sends one.
    pub error_info: Option<&'static Json>,
}

/// `SpiffeModel.refusal(message, field, when, method, reason)`.
#[tracing::instrument(level = "debug")]
pub fn refusal(
    message: &str,
    field: &str,
    when: &str,
    method: Option<&str>,
    reason: &str,
) -> Result<Refusal, String> {
    let declared = list(&MODEL["messages"][message]["fields"])
        .iter()
        .find(|f| f["name"] == field)
        .map(|f| list(&f["refusals"]))
        .unwrap_or(&[]);
    let found = declared.iter().find(|r| {
        r["when"] == when
            && match (method, r["method"].as_str()) {
                (Some(asked), Some(own)) => asked == own,
                _ => true,
            }
    });
    let Some(found) = found else {
        let within = method.map(|m| format!(" in {m}")).unwrap_or_default();
        return Err(format!(
            "The SPIFFE model declares no {when} refusal of \
             {message}.{field}{within}"
        ));
    };
    let status_name = found["status"].as_str().unwrap_or("UNKNOWN");
    Ok(Refusal {
        status: status_number(status_name),
        status_name,
        code: found["code"]
            .as_str()
            .and_then(errors::known)
            .ok_or("The refusal's error code is not in the table")?,
        message: found["message"]
            .as_str()
            .unwrap_or("")
            .replace("{reason}", reason),
        error_info: Some(&found["errorInfo"]).filter(|i| js::truthy(i)),
    })
}

/// A gRPC status' number by its name; UNKNOWN for a name there is none of.
#[tracing::instrument(level = "debug")]
pub fn status_number(name: &str) -> u32 {
    MODEL["statuses"][name].as_u64().unwrap_or(2) as u32
}

fn whole_number_text(text: &str) -> bool {
    let digits = text.strip_prefix('-').unwrap_or(text);
    !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
}

/// `SpiffeModel.scalarFits()`. Bytes are base64 text here, which is what a
/// `Uint8Array` is once it is JSON.
fn scalar_fits(ty: &Json, value: &Json) -> bool {
    if ty["kind"] == "enum" {
        let name = ty["name"].as_str().unwrap_or("");
        let values = &MODEL["enums"][name]["values"];
        return value.as_str().is_some_and(|v| values.get(v).is_some())
            || js::is_integer(value);
    }
    match ty["scalar"].as_str().unwrap_or("") {
        "string" | "bytes" => value.is_string(),
        "bool" => value.is_boolean(),
        "float" | "double" => value.is_number(),
        "int32" | "uint32" => js::is_integer(value),
        _ => {
            js::is_integer(value)
                || value.as_str().is_some_and(whole_number_text)
                || value["low"].is_number()
        }
    }
}

/// `SpiffeModel.undeclared(name, value, where)`: what in a message object
/// is not the message's, for every message it holds.
#[tracing::instrument(level = "debug", skip(value))]
pub fn undeclared(name: &str, value: &Json, at: &str) -> Vec<String> {
    let declared = &MODEL["messages"][name];
    if declared.is_null() {
        return vec![format!(
            "{at} is {name}, which the model does not declare"
        )];
    }
    let Some(object) = value.as_object() else {
        return vec![format!("{at} is not a {name} message object")];
    };
    let mut out = Vec::new();
    for (key, one) in object {
        let path = format!("{at}.{key}");
        let field = list(&declared["fields"])
            .iter()
            .find(|f| f["name"] == key.as_str());
        let Some(field) = field else {
            out.push(format!(
                "{path} is no field of {name}, so it serialises to nothing"
            ));
            continue;
        };
        if one.is_null() {
            continue;
        }
        let ty = &field["type"];
        let mut check = |item: &Json, at: String| {
            if ty["kind"] == "message" {
                let inner = ty["name"].as_str().unwrap_or("");
                out.extend(undeclared(inner, item, &at));
            } else if !scalar_fits(ty, item) {
                let what = ty["scalar"].as_str().or(ty["name"].as_str());
                out.push(format!("{at} is not a {}", what.unwrap_or("")));
            }
        };
        if js::truthy(&field["repeated"]) {
            match one.as_array() {
                Some(items) => {
                    for (i, item) in items.iter().enumerate() {
                        check(item, format!("{path}[{i}]"));
                    }
                }
                None => {
                    out.push(format!("{path} is repeated and not a list"));
                }
            }
        } else if js::truthy(&field["map"]) {
            match one.as_object() {
                Some(entries) => {
                    for (k, item) in entries {
                        check(item, format!("{path}[{k}]"));
                    }
                }
                None => {
                    out.push(format!("{path} is a map and not an object"));
                }
            }
        } else {
            check(one, path);
        }
    }
    out
}

/// `SpiffeModel.holdReply(surface, name, reply)`: an answer against its
/// method's message, what does not match recorded.
#[tracing::instrument(level = "debug", skip(reply))]
pub fn hold_reply(surface: &str, name: &str, reply: &Json) -> Vec<String> {
    let problems = match method_of(surface, name) {
        None => {
            vec![format!("the {surface} method {name} is not in the model")]
        }
        Some(one) => {
            let response = one.method["response"].as_str().unwrap_or("");
            undeclared(response, reply, response)
        }
    };
    if !problems.is_empty() {
        let said = problems.join("; ");
        tracing::error!(
            "{}the {surface} {name} answer is not its model's: {said}",
            tag(codes::STS_SPIFFE_0154)
        );
        remember(format!("{surface} {name}: {said}"));
    }
    problems
}

/// `SpiffeModel.holdStatus(surface, name, code)`: whether a call ended with
/// a status the model does NOT declare for it, which is recorded.
#[tracing::instrument(level = "debug")]
pub fn hold_status(surface: &str, name: &str, code: u32) -> bool {
    let named = MODEL["statuses"]
        .as_object()
        .and_then(|all| all.iter().find(|(_, n)| **n == code))
        .map_or_else(|| code.to_string(), |(name, _)| name.clone());
    let declared = method_of(surface, name).is_some_and(|one| {
        named == "OK"
            || [&one.service["statuses"], &one.method["statuses"]]
                .into_iter()
                .any(|s| list(s).iter().any(|v| *v == named.as_str()))
    });
    if !declared {
        tracing::error!(
            "{}the {surface} {name} call ended {named}, which models/spiffe \
             does not declare for it.",
            tag(codes::STS_SPIFFE_0155)
        );
        remember(format!("{surface} {name}: the status {named}"));
    }
    !declared
}

fn fits(value: &Json, types: &[Json]) -> bool {
    types.iter().any(|ty| match ty.as_str().unwrap_or("") {
        "any" => true,
        "array" => value.is_array(),
        "object" => value.is_object(),
        "integer" => js::is_integer(value),
        "string" => value.is_string(),
        "number" => value.is_number(),
        "boolean" => value.is_boolean(),
        _ => false,
    })
}

/// `SpiffeModel.members(id, value, where)`: what in a JSON document is not
/// its member set's.
#[tracing::instrument(level = "debug", skip(value))]
pub fn members(
    id: &str,
    value: &Json,
    at: &str,
) -> Result<Vec<String>, String> {
    let set = list(&MODEL["members"])
        .iter()
        .find(|s| s["id"] == id)
        .ok_or_else(|| format!("The SPIFFE model has no member set {id}"))?;
    let Some(doc) = value.as_object() else {
        return Ok(vec![format!("{at} is not an object")]);
    };
    let mut out = Vec::new();
    for (key, one) in doc {
        let path = format!("{at}.{key}");
        let member = list(&set["list"])
            .iter()
            .find(|m| m["name"] == key.as_str());
        let Some(member) = member else {
            if set["members"] == "closed" {
                out.push(format!("{path} is not a member of {id}"));
            }
            continue;
        };
        let types = list(&member["types"]);
        if !fits(one, types) {
            out.push(format!("{path} is not {}", joined(types, " or ")));
            continue;
        }
        if let Some(values) = member["values"].as_array() {
            if !values.contains(one) {
                out.push(format!(
                    "{path} is not one of {}",
                    joined(values, ", ")
                ));
            }
        }
        if let (Some(inner), Some(items)) =
            (member["set"].as_str(), one.as_array())
        {
            for (i, item) in items.iter().enumerate() {
                out.extend(members(inner, item, &format!("{path}[{i}]"))?);
            }
        }
    }
    for member in list(&set["list"]) {
        let name = member["name"].as_str().unwrap_or("");
        if js::truthy(&member["required"]) && !doc.contains_key(name) {
            out.push(format!("{at}.{name} is required in {id}"));
        }
    }
    Ok(out)
}

fn joined(values: &[Json], between: &str) -> String {
    values
        .iter()
        .map(|v| js::string(Some(v)))
        .collect::<Vec<_>>()
        .join(between)
}

/// `SpiffeModel.hold(id, value, where)`: a document this service built
/// against its member set, what does not match recorded.
#[tracing::instrument(level = "debug", skip(value))]
pub fn hold(id: &str, value: &Json, what: &str) -> Vec<String> {
    let problems = members(id, value, id)
        .unwrap_or_else(|e| vec![format!("it could not be held to {id}: {e}")]);
    if !problems.is_empty() {
        let said = problems.join("; ");
        tracing::error!(
            "{}{what} is not its model's ({id}): {said}",
            tag(codes::STS_SPIFFE_0154)
        );
        remember(format!("{what}: {said}"));
    }
    problems
}

fn remember(gap: String) {
    let mut gaps = GAPS.lock().unwrap_or_else(PoisonError::into_inner);
    gaps.push_back(gap);
    while gaps.len() > GAPS_KEPT {
        gaps.pop_front();
    }
}

/// `SpiffeModel.gaps()`: what this process has recorded, newest last.
#[tracing::instrument(level = "debug")]
pub fn gaps() -> Vec<String> {
    GAPS.lock()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .cloned()
        .collect()
}
