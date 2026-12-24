// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE TWO PAGES OF THE PORTAL. `/portal/access-request` is where a person
//! makes the request a denial about them allows, and follows it
//! (`formView()`, `submitByForm()`); `/portal/access-requests` is where an
//! approver decides somebody else's (`awaiting()`, `grantedBy()`). Who asks
//! is the token's subject and nothing else. That a denial or a request is
//! about somebody else, and that there is none, answer alike.

use serde_json::{json, Map, Value as Json};
use sts_authzen::access_request::asked::Asked;
use sts_authzen::access_request::shown::view_of;
use sts_authzen::access_request::{
    instant, second_of, text, whole, APPROVED, MAX_ID, SKEW_S,
};
use sts_core::errors::{codes, ErrorCode};
use sts_pdp::access::action;
use sts_xacml::js::{js_slice, js_trim};

use super::approvers::Decider;
use super::decide::{Act, Approver, Undecided};
use super::stores::By;
use super::submit::{Checked, Opener};
use super::Requests;
use crate::family_authzen::world::person_types;

/// `AuthzenProperties.MAX_MINE`: how many of a person's own are shown.
const MAX_MINE: usize = 50;
/// How many an approver is shown, of each kind.
const MAX_SHOWN: usize = 100;

/// Why the form does not do what was asked, and what to show instead.
#[derive(Debug, Clone)]
pub(crate) struct FormRefused {
    pub status: u16,
    pub code: ErrorCode,
    pub message: String,
    pub view: Json,
}

/// What a person sends from the form.
#[derive(Debug, Clone, Default)]
pub(crate) struct FormSent {
    pub evaluation: String,
    pub justification: String,
    pub duration_s: i64,
    pub is_emergency: bool,
    pub entitlement: String,
}

impl FormSent {
    /// As the PEP would have asked.
    fn augmented(&self, now: i64) -> Json {
        let mut asked = Map::new();
        if self.duration_s > 0 {
            let until = instant(now.saturating_add(self.duration_s));
            asked.insert("requested_until".into(), json!(until));
        }
        if self.is_emergency {
            asked.insert("emergency".into(), json!(true));
        }
        if !self.entitlement.is_empty() {
            asked.insert("entitlement".into(), json!(self.entitlement));
        }
        let mut context = Map::new();
        let why = js_trim(&self.justification);
        if !why.is_empty() {
            context.insert("business_justification".into(), json!(why));
        }
        json!({ "context": context, "requested_access": asked })
    }
}

/// A task as the person it is about sees it.
fn task_of(task: &Json) -> Json {
    let is_form = task["origin"] == "form";
    let part = |name: &str| match &task[name] {
        Json::Object(held) => json!(held),
        _ => json!({}),
    };
    let mut out = json!({
        "id": text(&task["id"]), "status": text(&task["status"]),
        "origin": if is_form { "form" } else { "pep" },
        "subject": part("subject"), "action": part("action"),
        "resource": part("resource"),
        "application": text(&task["application"]),
        "createdAt": whole(&task["createdAt"]),
        "expiresAt": whole(&task["expiresAt"])
    });
    let approval = &task["approval"];
    let is_live = whole(&approval["revokedAt"]) == 0;
    if task["status"] == APPROVED && approval.is_object() && is_live {
        out["approvedUntil"] = json!(whole(&approval["approvedUntil"]));
    }
    for name in ["entitlement", "entitlementScope"] {
        let chosen = text(&task[name]);
        if !chosen.is_empty() {
            out[name] = json!(chosen);
        }
    }
    out
}

impl Requests {
    fn refused(
        &self,
        status: u16,
        code: ErrorCode,
        message: &str,
    ) -> Box<FormRefused> {
        Box::new(FormRefused {
            status,
            code,
            message: message.into(),
            view: json!({ "enabled": self.on().form, "mode": "none" }),
        })
    }

    // `isSubject()`: whether a subject of AuthZEN is this person, by a type
    // the realm resolves to its people.
    fn is_subject(&self, names: &[String], subject: &Json) -> bool {
        let id = text(&subject["id"]).trim().to_lowercase();
        let kind = text(&subject["type"]);
        let types = person_types(&self.shared.deps.settings);
        !id.is_empty() && names.contains(&id) && types.contains(&kind)
    }

    // `formRequestOf()`: what may be asked for under a denial.
    fn request_of(&self, row: &Json) -> Json {
        let terms = &row["terms"];
        let on = self.on();
        let echoed = second_of(&text(&row["denialExpiresAt"])).unwrap_or(0);
        let most = self.number("authzen.accessRequestMaxApprovalS");
        let allowed = whole(&terms["maxSeconds"]);
        let listed = terms["entitlements"].as_array().filter(|_| on.catalogs);
        let listed: Vec<Json> = listed
            .into_iter()
            .flatten()
            .map(|one| {
                json!({ "value": text(&one["value"]),
                             "label": text(&one["label"]) })
            })
            .collect();
        let mut out = json!({
            "evaluationId": text(&row["evaluationId"]),
            "subject": row["subject"], "action": row["action"],
            "resource": row["resource"],
            "application": text(&row["application"]),
            "expiresAt": whole(&row["exp"]).min(echoed),
            "emergency": terms["emergency"] == json!(true),
            "entitlements": listed,
            "maxApprovalS": if allowed > 0 { allowed.min(most) } else { most }
        });
        let mut display = Map::new();
        for (name, from) in [
            ("title", "displayTitle"),
            ("description", "displayDescription"),
        ] {
            let said = text(&terms[from]);
            if on.display && !said.is_empty() {
                display.insert(name.into(), json!(said));
            }
        }
        if !display.is_empty() {
            out["display"] = json!(display);
        }
        out
    }

    // `rowsOf()`: the newest first.
    fn newest(&self, ids: Vec<String>) -> Vec<Json> {
        let rows = ids.iter().filter_map(|id| self.task(id));
        let mut rows: Vec<Json> = rows.collect();
        rows.sort_by_key(|row| std::cmp::Reverse(whole(&row["createdAt"])));
        rows
    }

    // `mineOf()`.
    fn mine(&self, names: &[String]) -> Vec<Json> {
        let stores = self.stores();
        let mut ids: Vec<String> =
            names.iter().flat_map(|name| stores.about(name)).collect();
        ids.sort();
        ids.dedup();
        let now = self.now();
        let rows = self.newest(ids).into_iter().filter(|task| {
            whole(&task["keepUntil"]) > now
                && self.is_subject(names, &task["subject"])
        });
        rows.take(MAX_MINE).map(|task| task_of(&task)).collect()
    }

    /// `formView()`: the form for a denial, a request as it is now, or the
    /// person's own requests.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn form_view(
        &self,
        username: &str,
        evaluation: &str,
        request: &str,
    ) -> Result<Json, Box<FormRefused>> {
        if !self.on().form {
            return Ok(json!({ "enabled": false, "mode": "none" }));
        }
        let names = self.decider(&Approver::by_portal(username)).names;
        let shown = |task: &Json| json!({ "enabled": true, "mode": "task", "task": task_of(task) });
        if !request.is_empty() {
            let task = self.task(&js_slice(request, MAX_ID)).filter(|task| {
                whole(&task["keepUntil"]) > self.now()
                    && self.is_subject(&names, &task["subject"])
            });
            let task = task.ok_or_else(|| {
                self.refused(
                    404,
                    codes::STS_AUTHZEN_0147,
                    "There is no access request about you with that id.",
                )
            })?;
            return Ok(shown(&task));
        }
        if evaluation.is_empty() {
            return Ok(json!({ "enabled": true, "mode": "mine",
                              "mine": self.mine(&names) }));
        }
        let row = self.denial(evaluation).ok_or_else(|| {
            self.refused(
                404,
                codes::STS_AUTHZEN_0146,
                "This link names no access request that can be made here. \
                 Ask the application again for a new one.",
            )
        })?;
        if !self.is_subject(&names, &row["subject"]) {
            return Err(self.refused(
                404,
                codes::STS_AUTHZEN_0147,
                "This access request is not about you, so you cannot make \
                 it.",
            ));
        }
        let jti = By::Denial.key(&text(&row["jti"]));
        let made = self.stores().filed(&jti, self.now());
        let made = made.and_then(|one| self.task(&text(&one["task"])));
        if let Some(task) = made {
            return Ok(shown(&task));
        }
        let asked = self.request_of(&row);
        let until = whole(&asked["expiresAt"]);
        if until <= 0 || self.now() > until + SKEW_S {
            return Err(self.refused(
                410,
                codes::STS_AUTHZEN_0148,
                "This access request can no longer be made: its link has \
                 expired. Ask the application again for a new one.",
            ));
        }
        Ok(json!({ "enabled": true, "mode": "denial", "request": asked }))
    }

    /// `submitByForm()`: the task the person made.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn submit_by_form(
        &self,
        username: &str,
        sent: &FormSent,
    ) -> Result<Json, Box<FormRefused>> {
        if !self.on().form {
            return Err(self.refused(
                403,
                codes::STS_AUTHZEN_0149,
                "Access requests cannot be made here: the hosted form is \
                 turned off.",
            ));
        }
        let gone = || {
            self.refused(
                404,
                codes::STS_AUTHZEN_0146,
                "This link names no access request that can be made here.",
            )
        };
        if sent.evaluation.is_empty() {
            return Err(gone());
        }
        let view = self.form_view(username, &sent.evaluation, "")?;
        let over = |status, code, message: String, view| {
            Box::new(FormRefused {
                status,
                code,
                message,
                view,
            })
        };
        if view["mode"] != "denial" {
            return Err(over(
                409,
                codes::STS_AUTHZEN_0076,
                "This access request was already made.".into(),
                view,
            ));
        }
        let row = self.denial(&sent.evaluation).ok_or_else(gone)?;
        let base = text(&row["base"]);
        let bound = self.bound_to(&sent.evaluation, &base).ok_or_else(gone)?;
        let now = self.now();
        let augmented = sent.augmented(now);
        let read =
            Asked::read(&augmented, &bound["terms"], &self.on(), true, now);
        let asked = match read {
            Ok(asked) => asked,
            Err(no) => return Err(over(400, no.code, no.message, view)),
        };
        let requester = text(&bound["caller"]);
        let checked = Checked {
            application: text(&bound["application"]),
            bound,
            asked,
        };
        let by = Opener {
            base: &base,
            requester: &requester,
            kind: "",
            by_form: Some(username),
        };
        self.open_by_form(by, &checked, &augmented).map_err(|no| {
            let no = no.refusal;
            // Made meanwhile, it is that one which is shown.
            let now = self.form_view(username, &sent.evaluation, "");
            over(no.status, no.code, no.message, now.unwrap_or(view))
        })
    }

    /// `/portal/access-requests`: what waits for this approver, and the live
    /// approvals they gave.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn approver_view(&self, username: &str) -> Json {
        let by = self.decider(&Approver::by_portal(username));
        let may = |task: &Json, what| self.may_decide(task, &by, what).is_ok();
        let stores = self.stores();
        let waiting: Vec<Json> = self
            .newest(stores.waiting())
            .into_iter()
            .filter(|task| {
                task["status"] == "pending"
                    && self.is_eligible(&by, task)
                    && may(task, action::APPROVE_ACCESS_REQUEST)
            })
            .take(MAX_SHOWN)
            .map(|task| view_of(&task))
            .collect();
        let granted: Vec<Json> = self
            .newest(stores.granted_by(username))
            .into_iter()
            .filter(|task| {
                let approval = &task["approval"];
                task["status"] == APPROVED
                    && approval.is_object()
                    && whole(&approval["revokedAt"]) == 0
                    && approval["approver"] == username
                    && self.may_revoke(task, &by)
            })
            .take(MAX_SHOWN)
            .map(|task| view_of(&task))
            .collect();
        json!({ "enabled": self.on().enabled, "rows": waiting,
                "granted": granted })
    }

    // `mayRevoke()`.
    fn may_revoke(&self, task: &Json, by: &Decider) -> bool {
        let may = |what| self.may_decide(task, by, what).is_ok();
        may(action::REVOKE_ACCESS_REQUEST)
            || (!self.policy_names_revoke()
                && may(action::APPROVE_ACCESS_REQUEST))
    }

    /// What an approver does on that page.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn decided_by(
        &self,
        username: &str,
        id: &str,
        act: Act,
    ) -> Result<Json, Undecided> {
        self.act(id, act, &Approver::by_portal(username))
    }
}
