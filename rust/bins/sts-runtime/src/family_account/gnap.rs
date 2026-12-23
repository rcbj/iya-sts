// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `GET` and `POST /account-api/gnap` (`portal/portal_gnap.ts`): the GNAP
//! grants the person gave, and the end of one. The person is the token's,
//! and nothing else names them.

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_mgmt_api::account::{refuse, AccountPorts as _, Asked, Out};

use super::Account;

// A page's number; the first where none is said. A hot path: no span.
pub(super) fn page(value: Option<&Json>) -> i64 {
    let read = match value {
        Some(Json::String(text)) => text.trim().parse().ok(),
        Some(value) => value.as_i64(),
        None => None,
    };
    read.filter(|page| *page > 0).unwrap_or(1)
}

impl Account {
    /// `personGrantsView()`; `None` before the family has started.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn gnap_grants(&self, asked: &Asked<'_>) -> Option<Out> {
        let seam = &self.shared.deps.oauth.gnap;
        let at = page(asked.query.get("page"));
        Some(Out::ok(seam.person_view(asked.who(), at)?))
    }

    /// `revokeOwnGrant()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn revoke_gnap_grant(&self, asked: &Asked<'_>) -> Option<Out> {
        let seam = &self.shared.deps.oauth.gnap;
        let who = asked.who();
        let at = page(asked.body.get("page"));
        let Some(ended) = seam.revoke_own(who, &asked.said("grant")) else {
            return Some(refuse(
                400,
                codes::STS_PORTAL_0163,
                "There is no such grant of yours with anything left to \
                 revoke. It may already have ended."
                    .into(),
                json!({ "view": seam.person_view(who, at)? }),
            ));
        };
        let name = ended["clientName"].as_str().unwrap_or("");
        let said = [("name", name)];
        Some(Out::ok(json!({
            "ok": true, "go": format!("/portal/gnap?page={at}"),
            "message": self.text(who, "portalGnap.doneRevoked", &said),
        })))
    }
}
