// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE PROVIDERS A PERSON SIGNS IN TO THEIR ACCOUNT WITH
//! (`portal/portal_connected_accounts.ts`, #565): which there are, one
//! connected and one taken away.
//!
//! **A CONNECTION IS A WAY INTO THE ACCOUNT**, so making one asks for a
//! sign-in of the last `federation.connectRecentAuthMinutes`, on a session
//! that risk scoring does not doubt. Taking one away is never held back,
//! but for the last way in somebody has.

use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_mgmt_api::account::{refuse, AccountPorts as _, Asked, Out};
use tokio::runtime::Handle;

use super::Account;
use crate::browser_sso::BrowserSso;
use crate::family_federation::connect::{Kept, Wanted};
use crate::family_federation::Federation;

/// How recently somebody signed in before they connect a provider, minutes.
pub(super) const RECENT: &str = "federation.connectRecentAuthMinutes";

// A session's or the token's session's own level, or ''.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn risk_of(session: &Json) -> &str {
    session["risk"]["level"].as_str().unwrap_or("")
}

/// `recentEnough(signOn)`: `at` is when they last authenticated, in seconds.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn recent_enough(at: i64, minutes: i64, now_ms: i64) -> bool {
    at > 0 && now_ms - at * 1000 <= minutes * 60_000
}

impl Account {
    // Federation, once its family is there.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn federation(&self) -> Option<Arc<Federation>> {
        self.shared.federation.get().and_then(|one| one.upgrade())
    }

    /// `view(username)`: the realm's providers, and which are theirs.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(super) fn connected_view(&self, username: &str) -> Json {
        let Some(federation) = self.federation() else {
            return json!({ "providers": [], "connected": 0 });
        };
        let mine = federation.links_held(username);
        let text = |one: &Json, name: &str| one[name].clone();
        let rows: Vec<Json> = self
            .shared
            .deps
            .signin
            .homes
            .offered()
            .iter()
            .filter(|one| {
                let protocol = one["protocol"].as_str().unwrap_or("");
                one["category"] == "consumer"
                    && matches!(protocol, "oidc" | "oauth2")
            })
            .map(|one| {
                let id = one["id"].as_str().unwrap_or("");
                json!({
                    "id": id, "name": text(one, "label"),
                    "provider": text(one, "provider"),
                    "providerLabel": text(one, "providerLabel"),
                    "connected": mine.iter().any(|(through, _)| through == id),
                })
            })
            .collect();
        let connected =
            rows.iter().filter(|row| row["connected"] == true).count();
        json!({ "providers": rows, "connected": connected })
    }

    /// `GET /account-api/connected-accounts`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn connected_accounts(&self, asked: &Asked<'_>) -> Out {
        let who = asked.who();
        self.shared.door.refresh();
        let mut view = self.connected_view(who);
        let done = asked.asked("done");
        if !done.is_empty() {
            let key = "portalConnectedAccounts.doneConnected";
            view["notice"] =
                json!(self.text(who, key, &[("provider", done.as_str())]));
        }
        let problem = asked.asked("problem");
        if !problem.is_empty() {
            view["problem"] = json!(problem);
        }
        Out::ok(view)
    }

    /// `POST /account-api/connected-accounts`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn change_connected(&self, asked: &Asked<'_>) -> Out {
        self.shared.door.refresh();
        if asked.said("action") == "disconnect" {
            self.disconnect_provider(asked)
        } else {
            self.connect_provider(asked)
        }
    }

    // A refusal of the page's, in the person's language, with the page.
    fn not_changed(
        &self,
        who: &str,
        status: u16,
        code: sts_core::errors::ErrorCode,
        key: &str,
    ) -> Out {
        let why = self.said(who, &format!("portalConnectedAccounts.{key}"));
        let view = json!({ "view": self.connected_view(who) });
        refuse(status, code, why, view)
    }

    fn disconnect_provider(&self, asked: &Asked<'_>) -> Out {
        let who = asked.who();
        // A password, or a passkey that signs in by itself: a second factor
        // alone is not a way in.
        let other = || {
            let held = self.held_by(who);
            held["password"] == true
                || held["primaryKeys"].as_i64().unwrap_or(0) > 0
        };
        let id = asked.said("id");
        let done = match self.federation() {
            Some(federation) => {
                federation.disconnect(&Handle::current(), who, &id, &other)
            }
            None => Err(Kept::NotConnected),
        };
        match done {
            Ok(()) => {
                let key = "portalConnectedAccounts.doneDisconnected";
                Out::ok(json!({ "ok": true, "message": self.said(who, key) }))
            }
            Err(Kept::NotConnected) => {
                let code = codes::STS_PORTAL_0613;
                self.not_changed(who, 400, code, "notConnected")
            }
            Err(Kept::OnlyWayIn) => {
                let code = codes::STS_PORTAL_0614;
                self.not_changed(who, 409, code, "onlyWayIn")
            }
            Err(Kept::Failed(code, why)) => {
                tracing::error!(
                    "{}account-api: a provider of {who} was not \
                     disconnected: {why}",
                    sts_core::log::tag(code)
                );
                let why = "That could not be done just now. Try again.";
                refuse(503, code, why.into(), json!({}))
            }
        }
    }

    fn connect_provider(&self, asked: &Asked<'_>) -> Out {
        let who = asked.who();
        let caller = asked.caller.filter(|one| !one.session_id.is_empty());
        let Some((caller, sign_on)) =
            caller.and_then(|one| Some((one, one.sign_on.as_ref()?)))
        else {
            let code = codes::STS_PORTAL_0610;
            return self.not_changed(who, 400, code, "noSession");
        };
        if matches!(risk_of(sign_on), "MEDIUM" | "HIGH") {
            let code = codes::STS_PORTAL_0611;
            return self.not_changed(who, 403, code, "riskRefused");
        }
        let minutes = self.shared.deps.settings.value_of(RECENT).as_int();
        let at = self.last_authenticated_at(Some(sign_on));
        let now = chrono::Utc::now().timestamp_millis();
        if !recent_enough(at, minutes, now) {
            return Out::ok(json!({ "ok": false, "stepUp": {
                "prompt": "login", "maxAge": minutes * 60 } }));
        }
        let wanted = Wanted {
            username: who,
            relationship: &asked.said("id"),
            session: &caller.session_id,
            base: asked.base,
            back: crate::family_federation::connect::PAGE,
            purpose: "",
        };
        let begun = self
            .federation()
            .and_then(|one| one.connect(&Handle::current(), &wanted));
        let Some(begun) = begun else {
            let code = codes::STS_FED_0184;
            return self.not_changed(who, 400, code, "notConnectable");
        };
        let mut body = json!({ "ok": true, "location": begun.location });
        let browser = BrowserSso::new(self.shared.clone());
        if browser.asks_before(asked.base, &begun.location) {
            body["leaving"] = json!(true);
        }
        let mut out = Out::ok(body);
        out.headers.push(("set-cookie", begun.cookie));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_sign_in_is_recent_to_the_minute_the_setting_names() {
        let now = 10_000_000_000;
        let at = |ago: i64| now / 1000 - ago;
        assert!(recent_enough(at(600), 10, now));
        assert!(!recent_enough(at(601), 10, now));
        assert!(recent_enough(at(601), 11, now));
        // A session that says nothing of when is not recent.
        assert!(!recent_enough(0, 1440, 1));
    }
}
