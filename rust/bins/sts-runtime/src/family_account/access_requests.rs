// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! AUTHZEN'S ACCESS REQUESTS ON THE PORTAL: the hosted form
//! (`portal/portal_access_request.ts`) and the approver's page
//! (`portal/portal_access_requests.ts`). What each may see and do is
//! [`Requests`]'s; the person is the token's.

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_mgmt_api::account::{refuse, AccountPorts as _, Asked, Out};

use super::Account;
use crate::family_authzen::{Act, FormRefused, FormSent, Requests};

fn no(refused: FormRefused) -> Out {
    let view = json!({ "view": refused.view });
    refuse(refused.status, refused.code, refused.message, view)
}

impl Account {
    /// `GET /account-api/access-request`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn access_request_form(&self, asked: &Asked<'_>) -> Out {
        let requests = Requests::over(&self.shared);
        let evaluation = asked.asked("evaluation_id");
        let request = asked.asked("request");
        match requests.form_view(asked.who(), &evaluation, &request) {
            Ok(view) => Out::ok(view),
            Err(refused) => no(*refused),
        }
    }

    /// `POST /account-api/access-request`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn submit_access_request(&self, asked: &Asked<'_>) -> Out {
        let who = asked.who();
        let sent = FormSent {
            evaluation: asked.said("evaluation_id"),
            justification: asked.said("business_justification"),
            duration_s: asked.said("duration").parse().unwrap_or(0),
            is_emergency: asked.said("emergency") == "true",
            entitlement: asked.said("entitlement"),
        };
        let requests = Requests::over(&self.shared);
        let task = match requests.submit_by_form(who, &sent) {
            Ok(task) => task,
            Err(refused) => return no(*refused),
        };
        let part = |name: &str| task[name].as_str().unwrap_or("");
        let said = [("status", part("status"))];
        Out::ok(json!({
            "ok": true,
            "message": self.text(who, "portalAccessRequest.submitted", &said),
            // A task's id is base64url behind `arq_`.
            "go": format!("/portal/access-request?request={}", part("id")),
        }))
    }

    /// `GET /account-api/access-requests`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn access_requests(&self, asked: &Asked<'_>) -> Out {
        let requests = Requests::over(&self.shared);
        Out::ok(requests.approver_view(asked.who()))
    }

    /// `POST /account-api/access-requests`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn decide_access_request(
        &self,
        asked: &Asked<'_>,
    ) -> Option<Out> {
        let who = asked.who();
        let requests = Requests::over(&self.shared);
        // The model allows these three and no other.
        let act = match asked.said("action").as_str() {
            "approve" => Act::Approve,
            "deny" => Act::Deny,
            "revoke" => Act::Revoke,
            _ => return None,
        };
        let task = match requests.decided_by(who, &asked.said("request"), act) {
            Ok(task) => task,
            // Nothing was decided, and the person may try again.
            Err(why) if why.code == codes::STS_AUTHZEN_0161 => {
                return Some(refuse(503, why.code, why.message, Json::Null));
            }
            Err(why) => {
                let view = json!({ "view": requests.approver_view(who) });
                return Some(refuse(400, why.code, why.message, view));
            }
        };
        let status = task["status"].as_str().unwrap_or("");
        let message = if act == Act::Revoke {
            self.text(who, "portalAccessRequests.revoked", &[])
        } else {
            let said = [("status", status)];
            self.text(who, "portalAccessRequests.done", &said)
        };
        Some(Out::ok(json!({ "ok": true, "message": message,
                             "go": "/portal/access-requests" })))
    }
}
