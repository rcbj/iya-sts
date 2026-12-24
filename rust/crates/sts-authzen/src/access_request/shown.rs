// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT IS DRAWN FROM A TASK: the handle and the body its caller is
//! answered (`handleOf()`, `bodyOf()`), a bundle's, an administrator's row
//! (`viewOf()`), the denial that may be requested (`denialFrom()`), what a
//! second evaluation says (`reevaluation()`), the claims that are signed,
//! and the schema of what a submission may add.

use serde_json::{json, Map, Value};
use sts_xacml::builder::AuthzenApproval;

use super::{instant, said, text, whole, APPROVAL_TYPE, APPROVED};
use super::{CATALOGS_PATH, MAX_ID, MAX_TEXT, PENDING, REQUESTS_PATH};
use super::{DENIAL_TYPE, SCHEMA_PATH};
use crate::model::Refusal;

pub const ENTITLEMENT_POINTER: &str = "/requested_access/entitlement";
pub const SCOPE_POINTER: &str = "/requested_access/entitlement_scope";

/// The two parts of a handle that are not the task's: its words in the
/// reader's language, and the page about it.
#[derive(Debug, Clone, Default)]
pub struct Dress {
    pub display: Option<Value>,
    pub ticket: Option<String>,
}

fn list(value: &Value) -> Value {
    if value.is_array() {
        value.clone()
    } else {
        json!([])
    }
}

/// `handleOf()`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn handle_of(task: &Value, dress: Dress) -> Value {
    let id = text(&task["id"]);
    let endpoint = format!("{}{REQUESTS_PATH}/{id}", text(&task["base"]));
    let is_pending = task["status"] == PENDING;
    let until = if is_pending { "expiresAt" } else { "keepUntil" };
    let mut out = json!({ "id": id, "status": task["status"],
        "status_endpoint": endpoint,
        "expires_at": instant(whole(&task[until])) });
    let mut links = Map::new();
    if is_pending {
        links.insert("cancel".into(), json!(format!("{endpoint}/cancel")));
        // The members stay in the order Node writes them.
        out["links"] = Value::Null;
        out["progress"] = json!({ "current_step": 1, "total_steps": 1,
                                  "step_name": "approval" });
    }
    if let Some(display) = dress.display {
        out["display"] = display;
    }
    if let Some(ticket) = dress.ticket {
        links.insert("ticket".into(), json!(ticket));
    }
    if !links.is_empty() {
        out["links"] = Value::Object(links);
    }
    out
}

/// What an approved task answers besides its handle.
#[tracing::instrument(level = "debug", skip_all)]
pub fn result_of(task: &Value) -> Option<Value> {
    let approval = &task["approval"];
    if task["status"] != APPROVED || !approval.is_object() {
        return None;
    }
    let mut out = json!({ "id": approval["id"],
        "approved_at": instant(whole(&approval["approvedAt"])),
        "approved_until": instant(whole(&approval["approvedUntil"])) });
    let state = text(&approval["state"]);
    if !state.is_empty() {
        out["state"] = json!(state);
    }
    Some(json!({ "mode": "reevaluate", "approval": out }))
}

/// `bodyOf()`, not yet held to the model.
#[tracing::instrument(level = "debug", skip_all)]
pub fn body_of(task: &Value, dress: Dress) -> Value {
    let mut out = json!({ "task": handle_of(task, dress) });
    if let Some(result) = result_of(task) {
        out["result"] = result;
    }
    out
}

/// `aggregateOf()`: the one state of several. A task that is gone expired.
#[tracing::instrument(level = "debug", skip_all)]
pub fn aggregate_of(tasks: &[Option<Value>]) -> String {
    let statuses: Vec<String> = tasks.iter().map(status_of).collect();
    if statuses.iter().any(|one| one == PENDING) {
        return PENDING.to_string();
    }
    match statuses.first() {
        Some(first) if statuses.iter().all(|one| one == first) => first.clone(),
        _ => "partial".to_string(),
    }
}

fn status_of(task: &Option<Value>) -> String {
    let status = task.as_ref().map(|one| text(&one["status"]));
    status.unwrap_or_else(|| "expired".to_string())
}

/// `bundleBody()`, not yet held to the model. `row` is the bundle's own.
#[tracing::instrument(level = "debug", skip_all)]
pub fn bundle_body(
    row: &Value,
    tasks: &[Option<Value>],
    display: Option<Value>,
) -> Value {
    let status = aggregate_of(tasks);
    let items: Vec<Value> = tasks
        .iter()
        .map(|task| {
            let Some(one) = task else {
                return json!({ "resource": {}, "action": {},
                               "status": status_of(task) });
            };
            let mut item = json!({ "resource": one["resource"],
                "action": one["action"], "status": status_of(task) });
            if let Some(result) = result_of(one) {
                item["result"] = result;
            }
            item
        })
        .collect();
    let end = |one: &Value| {
        let is_pending = one["status"] == PENDING;
        whole(&one[if is_pending { "expiresAt" } else { "keepUntil" }])
    };
    let last = tasks.iter().flatten().map(end).max().unwrap_or(0);
    let id = text(&row["id"]);
    let endpoint = format!("{}{REQUESTS_PATH}/{id}", text(&row["base"]));
    let mut handle = json!({ "id": id, "status": status,
        "status_endpoint": endpoint, "expires_at": instant(last),
        "items": items });
    if status == PENDING {
        handle["links"] = json!({ "cancel": format!("{endpoint}/cancel") });
    }
    if let Some(display) = display {
        handle["display"] = display;
    }
    json!({ "task": handle })
}

/// `viewOf()`: an administrator's row, and an approver's.
#[tracing::instrument(level = "debug", skip_all)]
pub fn view_of(task: &Value) -> Value {
    let approval = &task["approval"];
    let terms = &task["terms"];
    let mut out = json!({
        "id": task["id"], "status": task["status"],
        "requester": task["requester"], "client": task["client"],
        "application": task["application"], "subject": task["subject"],
        "action": task["action"], "resource": task["resource"],
        "context": task["context"],
        "emergency": task["emergency"] == json!(true),
        "justification": text(&task["justification"]),
        "createdAt": whole(&task["createdAt"]),
        "expiresAt": whole(&task["expiresAt"]),
        "finishedAt": whole(&task["finishedAt"]),
        "decidedBy": text(&task["decidedBy"]),
        "approval": null,
        "approvers": {
            "roles": list(&terms["roles"]), "groups": list(&terms["groups"]),
            "owners": terms["owners"] == json!(true),
            "actorOwners": terms["actorOwners"] == json!(true)
        },
        "callbackDelivery": delivery_view(&task["callbackDelivery"]),
    });
    if approval.is_object() {
        out["approval"] = json!({ "id": approval["id"],
            "approvedAt": approval["approvedAt"],
            "approvedUntil": approval["approvedUntil"],
            "approver": approval["approver"],
            "revoked": whole(&approval["revokedAt"]) > 0 });
    }
    if task["origin"] == "form" {
        out["formSubmittedBy"] = json!(text(&task["formSubmittedBy"]));
    }
    for name in ["entitlement", "entitlementScope"] {
        let held = text(&task[name]);
        if !held.is_empty() {
            out[name] = json!(held);
        }
    }
    let actor = &task["actor"];
    if actor.is_object() {
        let chain = list(&actor["chain"]);
        out["actor"] = if actor["verifiedBy"] == "assertion" {
            let by = [&actor["issuer"], &chain[0]["issuer"]].map(text);
            let by = by.into_iter().find(|one| !one.is_empty());
            json!({ "chain": chain, "assertedBy": by.unwrap_or_default() })
        } else {
            json!({ "chain": chain, "verifiedBy": actor["verifiedBy"] })
        };
    }
    if task["source"].is_object() {
        out["source"] = task["source"].clone();
    }
    out
}

fn delivery_view(one: &Value) -> Value {
    if !one.is_object() {
        return Value::Null;
    }
    let attempts: Vec<Value> = one["attempts"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|a| {
            json!({ "at": whole(&a["at"]), "status": whole(&a["status"]),
                    "ok": a["ok"] == json!(true), "why": text(&a["why"]),
                    "code": text(&a["code"]) })
        })
        .collect();
    json!({ "state": text(&one["state"]), "bound": whole(&one["bound"]),
            "backoffS": whole(&one["backoffS"]),
            "nextAt": whole(&one["nextAt"]), "attempts": attempts })
}

/// A denial that may be requested, before anything of it is signed.
#[derive(Debug, Clone, Default)]
pub struct Denied {
    pub evaluation_id: String,
    pub jti: String,
    pub base: String,
    pub caller: String,
    pub application: String,
    /// The bound members of the question, `context` with them.
    pub subject: Value,
    pub resource: Value,
    pub action: Value,
    pub context: Value,
    pub hash: String,
    pub terms: Value,
    pub at: i64,
    pub until: i64,
}

impl Denied {
    /// The binding token's claims, but for those every signed document has.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn claims(&self) -> Value {
        json!({
            "aud": format!("{}{REQUESTS_PATH}", self.base),
            "sub": said(&self.subject["id"]),
            "jti": self.jti, "typ": DENIAL_TYPE,
            "denial_expires_at": instant(self.until),
            "evaluation_id": self.evaluation_id,
            "subject": self.subject, "resource": self.resource,
            "action": self.action, "context": self.context,
            "binding_context_members": list(&self.terms["contextMembers"]),
            "binding_hash": self.hash, "caller": self.caller,
            "application": self.application, "terms": self.terms
        })
    }

    /// The row a submission that names only the evaluation is read by.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn row(&self) -> Value {
        json!({
            "evaluationId": self.evaluation_id, "jti": self.jti,
            "subject": self.subject, "resource": self.resource,
            "action": self.action, "context": self.context,
            "bindingContextMembers": list(&self.terms["contextMembers"]),
            "bindingHash": self.hash, "caller": self.caller,
            "application": self.application, "terms": self.terms,
            "denialExpiresAt": instant(self.until), "base": self.base,
            "evaluatedAt": instant(self.at), "reason": self.reason(),
            "template": text(&self.terms["template"]), "exp": self.until,
            "keepUntil": self.until + super::SKEW_S + super::RETENTION_S
        })
    }

    fn reason(&self) -> String {
        let named = text(&self.terms["reason"]);
        if named.is_empty() {
            "approval_required".to_string()
        } else {
            named
        }
    }

    /// `denialFrom()`: the members it adds to the context of the answer.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn context(
        &self,
        token: &str,
        display: Option<Value>,
        form_url: Option<String>,
        has_catalog: bool,
    ) -> Map<String, Value> {
        let base = &self.base;
        let mut request = json!({ "expires_at": instant(self.until),
            "endpoint": format!("{base}{REQUESTS_PATH}"),
            "request_schema_url": format!("{base}{SCHEMA_PATH}"),
            "binding_token": token });
        let template = text(&self.terms["template"]);
        if !template.is_empty() {
            request["template"] = json!(template);
        }
        if let Some(display) = display {
            request["display"] = display;
        }
        if let Some(url) = form_url {
            request["form_url"] = json!(url);
        }
        if has_catalog {
            let id = &self.evaluation_id;
            let url = format!("{base}{CATALOGS_PATH}/{id}");
            request["request_catalogs_url"] = json!(url);
        }
        [
            ("evaluation_id", json!(self.evaluation_id)),
            ("evaluated_at", json!(instant(self.at))),
            ("reason", json!(self.reason())),
            ("access_request", request),
        ]
        .into_iter()
        .map(|(name, value)| (name.to_string(), value))
        .collect()
    }
}

/// The claims a recorded denial stands for, as its binding token has them.
#[tracing::instrument(level = "debug", skip_all)]
pub fn bound_of(row: &Value) -> Value {
    json!({
        "jti": row["jti"], "typ": DENIAL_TYPE,
        "denial_expires_at": row["denialExpiresAt"],
        "evaluation_id": row["evaluationId"], "subject": row["subject"],
        "resource": row["resource"], "action": row["action"],
        "context": row["context"],
        "binding_context_members": list(&row["bindingContextMembers"]),
        "binding_hash": row["bindingHash"], "caller": row["caller"],
        "application": row["application"], "terms": row["terms"],
        "exp": row["exp"]
    })
}

/// `approvalClaims()`: what an approval's signed state says.
#[tracing::instrument(level = "debug", skip_all)]
pub fn approval_claims(task: &Value, approval: &Value) -> Value {
    json!({
        "aud": task["base"], "typ": APPROVAL_TYPE, "id": approval["id"],
        "task_id": task["id"], "subject": task["subject"],
        "resource": task["resource"], "action": task["action"],
        "context": task["context"],
        "binding_context_members": list(&task["contextMembers"]),
        "approved_at": instant(whole(&approval["approvedAt"])),
        "approved_until": instant(whole(&approval["approvedUntil"])),
        "approver": approval["approver"], "caller": task["requester"],
        "application": task["application"]
    })
}

/// The claims whoever signs a document adds to it.
const SIGNED: [&str; 3] = ["iss", "iat", "exp"];

/// Whether a token of this realm is a document of that kind: signed as one,
/// and with the claims [`Denied::claims`] or [`approval_claims`] writes, all
/// of them and no other. Its `typ` claim alone says too little: what a
/// person's attributes are called may be a claim of a token about them.
#[tracing::instrument(level = "debug", skip_all)]
pub fn is_document(header_typ: &str, claims: &Value, kind: &str) -> bool {
    let written = match kind {
        DENIAL_TYPE => Denied::default().claims(),
        APPROVAL_TYPE => approval_claims(&Value::Null, &Value::Null),
        _ => return false,
    };
    let (Some(written), Some(has)) = (written.as_object(), claims.as_object())
    else {
        return false;
    };
    let mut named = written.keys().map(String::as_str).chain(SIGNED);
    header_typ == "JWT"
        && has.get("typ").is_some_and(|typ| typ == kind)
        && has.len() == written.len() + SIGNED.len()
        && named.all(|name| has.contains_key(name))
}

/// Why an approval a question presented is not used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unused {
    Unverifiable,
    Expired,
    OutOfScope,
}

impl Unused {
    // Hot path: no span.
    pub const fn reason(self) -> &'static str {
        match self {
            Unused::Unverifiable => "approval_unverifiable",
            Unused::Expired => "approval_expired",
            Unused::OutOfScope => "out_of_scope",
        }
    }
}

/// An approval a question presented and this realm verified.
#[derive(Debug, Clone)]
pub struct Verified {
    pub task_id: String,
    pub facts: AuthzenApproval,
}

impl Verified {
    /// `factsOf()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn of(task: &Value) -> Verified {
        let approval = &task["approval"];
        Verified {
            task_id: text(&task["id"]),
            facts: AuthzenApproval {
                approval_id: text(&approval["id"]),
                approved_until: instant(whole(&approval["approvedUntil"])),
                approver: text(&approval["approver"]),
                entitlement: text(&task["entitlement"]),
                entitlement_scope: text(&task["entitlementScope"]),
            },
        }
    }
}

/// `reevaluation()`: what the answer to a question that presented an
/// approval says of it. `is_requestable`: it is denied again, and may be
/// requested.
#[tracing::instrument(level = "debug", skip_all)]
pub fn reevaluation(
    verdict: &Result<Verified, Unused>,
    decision: bool,
    is_requestable: bool,
) -> Map<String, Value> {
    let out = match verdict {
        Ok(held) if decision => json!({ "approval": {
            "id": held.facts.approval_id,
            "approved_until": held.facts.approved_until } }),
        Ok(_) => json!({ "reason": "policy_denied", "next_action": "none" }),
        Err(why) => {
            let may_ask = is_requestable && *why != Unused::Unverifiable;
            let next = if may_ask { "request" } else { "none" };
            json!({ "reason": why.reason(), "next_action": next })
        }
    };
    out.as_object().cloned().unwrap_or_default()
}

/// The object the access-control policy decides an approval by.
#[tracing::instrument(level = "debug", skip_all)]
pub fn policy_object(
    task: &Value,
    is_eligible: bool,
    door: &str,
    identity: &[String],
) -> Value {
    let part = |of: &str, name: &str| said(&task[of][name]);
    json!({
        "id": task["id"],
        "requester": said(&task["requester"]).to_lowercase(),
        "subject": part("subject", "id").to_lowercase(),
        "subjectType": part("subject", "type"),
        "action": part("action", "name"),
        "resource": part("resource", "id"),
        "resourceType": part("resource", "type"),
        "application": text(&task["application"]),
        "eligible": is_eligible, "door": door, "approverIdentity": identity
    })
}

/// The body of a refusal: RFC 9457's, with the profile's type where it has
/// one.
#[tracing::instrument(level = "debug", skip(refusal))]
pub fn problem_of(refusal: &Refusal, named: &str) -> Value {
    let (uri, title) = match crate::model::problem_type(named) {
        Some((uri, title)) => (uri, title),
        None => {
            let title = match refusal.status {
                500.. => "Server error",
                415 => "Unsupported media type",
                404 => "Not found",
                403 => "Forbidden",
                _ => "Bad request",
            };
            ("about:blank".to_string(), title)
        }
    };
    json!({ "type": uri, "title": title, "status": refusal.status,
            "detail": refusal.message })
}

/// `submissionSchema()`: what this realm accepts added to a submission.
#[tracing::instrument(level = "debug")]
pub fn submission_schema(id: &str, catalogs: bool, scopes: bool) -> Value {
    let justification = json!({
        "type": "string", "minLength": 1, "maxLength": MAX_TEXT,
        "description": format!(
            "A business justification. It is trimmed, and at most \
             {MAX_TEXT} characters are kept. Required when \
             requested_access.emergency is true.")
    });
    let mut out = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": id,
        "title": "Access request augmentations",
        "description": "What this realm accepts added to an access request \
            submission. Other members of the submission are the profile's \
            and are not described here. None of these is required unless \
            requested_access.emergency is true.",
        "type": "object",
        "properties": {
            "context": {
                "type": "object",
                "properties": { "business_justification": justification }
            },
            "requested_access": {
                "type": "object",
                "properties": {
                    "requested_until": {
                        "type": "string", "format": "date-time",
                        "description": "An RFC 3339 instant in the future. \
                            It shortens the approval. Omitted, the approval \
                            holds for the policy's maximum."
                    },
                    "emergency": {
                        "type": "boolean",
                        "description": "True asks for emergency access. The \
                            denial's policy must allow it, which this \
                            document cannot say. False and omitted are an \
                            ordinary submission."
                    }
                }
            }
        },
        "allOf": [{
            "if": {
                "type": "object",
                "properties": {
                    "requested_access": {
                        "type": "object",
                        "properties": { "emergency": { "const": true } },
                        "required": ["emergency"]
                    }
                },
                "required": ["requested_access"]
            },
            "then": {
                "type": "object",
                "properties": {
                    "context": {
                        "type": "object",
                        "properties": {
                            "business_justification": justification
                        },
                        "required": ["business_justification"]
                    }
                },
                "required": ["context"]
            }
        }]
    });
    let asked = &mut out["properties"]["requested_access"]["properties"];
    if catalogs {
        asked["entitlement"] = json!({
            "type": "string", "minLength": 1, "maxLength": MAX_ID,
            "description": "Required when the denial names \
                request_catalogs_url: one of the values its Catalog Endpoint \
                lists, exactly as listed."
        });
    }
    if catalogs && scopes {
        asked["entitlement_scope"] = json!({
            "type": "string", "minLength": 1, "maxLength": MAX_ID,
            "description": format!(
                "Required when the Catalogs Document names {SCOPE_POINTER} \
                 and the entitlement chosen has items there: one of the \
                 values its Catalog Endpoint lists with entitlement=<the \
                 entitlement chosen>, exactly as listed.")
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bundle_is_pending_while_one_item_is() {
        let of = |status: &str| Some(json!({ "status": status }));
        let all = |list: &[Option<Value>]| aggregate_of(list);
        assert_eq!(all(&[of("approved"), of("pending")]), "pending");
        assert_eq!(all(&[of("approved"), of("approved")]), "approved");
        assert_eq!(all(&[of("expired"), None]), "expired");
        assert_eq!(all(&[of("approved"), None]), "partial");
    }

    #[test]
    fn a_document_has_the_claims_of_its_kind_and_no_other() {
        let signed = |mut claims: Value| {
            for name in SIGNED {
                claims[name] = json!(1);
            }
            claims
        };
        let denial = signed(Denied::default().claims());
        let approval = signed(approval_claims(&Value::Null, &Value::Null));
        for (claims, kind, other) in [
            (&denial, DENIAL_TYPE, APPROVAL_TYPE),
            (&approval, APPROVAL_TYPE, DENIAL_TYPE),
        ] {
            assert!(is_document("JWT", claims, kind));
            assert!(!is_document("JWT", claims, other));
            assert!(!is_document("at+jwt", claims, kind));
            assert!(!is_document("", claims, kind));
            let mut more = claims.clone();
            more["client_id"] = json!("a client");
            assert!(!is_document("JWT", &more, kind));
            for name in claims.as_object().unwrap().keys() {
                let mut less = claims.clone();
                less.as_object_mut().unwrap().remove(name);
                assert!(!is_document("JWT", &less, kind), "no {name}");
            }
        }
    }

    #[test]
    fn an_approval_that_does_not_verify_is_not_asked_for_again() {
        let next = |why: Unused| {
            let out = reevaluation(&Err(why), false, true);
            text(&out["next_action"])
        };
        assert_eq!(next(Unused::Unverifiable), "none");
        assert_eq!(next(Unused::Expired), "request");
        assert_eq!(next(Unused::OutOfScope), "request");
    }

    #[test]
    fn a_revoked_approval_is_shown_revoked() {
        let task = json!({ "id": "arq_1", "status": "approved",
            "approval": { "id": "apr_1", "revokedAt": 5 } });
        assert_eq!(view_of(&task)["approval"]["revoked"], true);
        assert_eq!(view_of(&task)["callbackDelivery"], Value::Null);
    }
}
