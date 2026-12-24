// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE ACCESS REQUESTS TO AN ADMINISTRATOR: their section of the AuthZEN
//! tab's view, and the four acts on one (`accessRequestAct()`).

use serde_json::{json, Value as Json};
use sts_authzen::access_request::shown::view_of;
use sts_authzen::access_request::text;
use sts_core::errors::codes;
use sts_mgmt_api::families::Asked;
use sts_mgmt_api::setup::Answered;

use super::decide::{Act, Approver};
use super::Requests;

/// The name the admin API's families know this by.
pub(crate) const FAMILY: &str = "authzen-requests";
const MAX_CALLBACKS: usize = 8;

impl Requests {
    /// `list()`: the newest first.
    #[tracing::instrument(level = "debug", skip_all)]
    fn list(&self) -> Vec<Json> {
        let shown = self.stores().newest().into_iter();
        shown.filter_map(|id| self.task(&id)).collect()
    }

    /// The section of the tab's view.
    #[tracing::instrument(level = "debug", skip_all)]
    fn section(&self) -> Json {
        let rows: Vec<Json> = self.list().iter().map(view_of).collect();
        json!({ "enabled": self.on().enabled, "rows": rows,
                "maxCallbacks": MAX_CALLBACKS })
    }

    /// An operation of the admin API: the section where no act is named.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn administered(&self, asked: &Asked<'_>) -> Option<Answered> {
        if asked.action.is_empty() {
            return Some(Answered::ok(self.section()));
        }
        let act = asked.action.strip_suffix("-access-request");
        let act = act.and_then(Act::named)?;
        let id = text(&asked.body["request"]);
        let caller = asked.caller.filter(|one| !one.name.is_empty());
        let refused = |status: u16, code, why: String| Answered {
            status,
            body: json!({ "ok": false, "errors": [why] }),
            code: Some(code),
        };
        let (Some(caller), false) = (caller, id.trim().is_empty()) else {
            return Some(refused(
                400,
                codes::STS_AUTHZEN_0090,
                "An access request act names the request, and is made by a \
                 signed-in caller."
                    .into(),
            ));
        };
        let by = Approver {
            username: caller.name.clone(),
            door: "admin-api",
            roles: caller.roles.clone(),
        };
        Some(match self.act(id.trim(), act, &by) {
            Ok(task) => Answered::ok(json!({ "ok": true, "changed": true,
                                             "task": task })),
            Err(no) => {
                let is_fault = no.code == codes::STS_AUTHZEN_0161;
                refused(if is_fault { 503 } else { 400 }, no.code, no.message)
            }
        })
    }
}
