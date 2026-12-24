// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `GET` and `POST /account-api/shared`, and `GET /account-api/
//! shared-with-me` (`portal/portal_shared.ts`): the resources registered in
//! the person's name, whom they share them with, and what waits for them.

use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_mgmt_api::account::{refuse, AccountPorts as _, Asked, Out};

use super::gnap::page;
use super::Account;

const UNREAD: &str = "Your sharing could not be read.";

fn unread(code: ErrorCode) -> Out {
    refuse(500, code, UNREAD.into(), json!({}))
}

fn status_of(code: ErrorCode) -> u16 {
    match code {
        codes::STS_UMA_0306 => 403,
        codes::STS_UMA_0309 | codes::STS_UMA_0310 => 500,
        // Another request has the owner's turn, or nobody can say.
        codes::STS_STORE_0217 | codes::STS_UMA_0001 => 503,
        _ => 400,
    }
}

impl Account {
    /// `getShared`; `None` before the family is there.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn shared_resources(&self, asked: &Asked<'_>) -> Option<Out> {
        let uma = self.shared.deps.oauth.uma.family()?;
        let at = page(asked.query.get("page"));
        Some(uma.sharing_of(asked.who(), at).map_or_else(unread, Out::ok))
    }

    /// `getSharedWithMe`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn shared_with_me(&self, asked: &Asked<'_>) -> Option<Out> {
        let uma = self.shared.deps.oauth.uma.family()?;
        let at = page(asked.query.get("page"));
        Some(Out::ok(uma.shared_with(asked.who(), at)))
    }

    /// `actShared`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn act_on_shared(&self, asked: &Asked<'_>) -> Option<Out> {
        let uma = self.shared.deps.oauth.uma.family()?;
        let (who, at) = (asked.who(), page(asked.body.get("page")));
        let Some(owner) = uma.owner_of(who) else {
            return Some(unread(codes::STS_UMA_0310));
        };
        let body = Json::Object(asked.body.clone());
        let view = || {
            uma.sharing_of(who, at).unwrap_or_else(|code| {
                tracing::debug!("account-api: a person's sharing: {code}");
                json!({ "ok": false })
            })
        };
        let done = match uma.act_on_sharing(who, &owner, &body) {
            Ok(done) => done,
            Err(no) => {
                let more = json!({ "view": view() });
                return Some(refuse(status_of(no.code), no.code, no.why, more));
            }
        };
        let revoked = done["revoked"].as_u64().unwrap_or(0).to_string();
        let counted = [("revoked", revoked.as_str())];
        let (key, with): (_, &[(&str, &str)]) = match body["action"].as_str() {
            Some("share") => ("portalShared.doneShared", &[]),
            Some("unshare") => ("portalShared.doneRemoved", &counted),
            Some("approve") => ("portalShared.doneApproved", &[]),
            Some("refuse") => ("portalShared.doneRefused", &[]),
            _ => ("portalShared.doneAlfa", &counted),
        };
        Some(Out::ok(json!({
            "ok": true, "message": self.text(who, key, with), "view": view(),
        })))
    }
}
