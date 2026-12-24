// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `GET` and `POST /account-api/signals` (`portal/account_overview.ts`):
//! the security events about the person's own account, and whether RISC
//! events of it are shared. There is no act on the list: a person cannot
//! erase what was said about their account.

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_mgmt_api::account::{refuse, AccountPorts as _, Asked, Out};

use super::Account;
use crate::account_events::Holder;

/// Events a page.
const PER_PAGE: usize = 20;

fn row(event: &Json) -> Json {
    let reactions = event["reactions"].as_array().into_iter().flatten();
    let reactions: Vec<Json> = reactions
        .map(|one| {
            let is = |name: &str| one[name].as_bool().unwrap_or(false);
            json!({
                "failed": is("failed"),
                "skipped": one["skipped"].as_str().unwrap_or(""),
                "observed": is("observed"),
                "ended": one["ended"].as_i64().unwrap_or(0),
            })
        })
        .collect();
    json!({
        "at": event["at"], "name": event["name"],
        "vocabulary": event["vocabulary"],
        "type": event["types"][0].as_str().unwrap_or(""),
        "payload": event["payload"], "verified": event["verified"],
        "verificationNote": event["verificationNote"].as_str().unwrap_or(""),
        "reactions": reactions,
    })
}

impl Account {
    /// `signalsView()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn security_activity(&self, asked: &Asked<'_>) -> Out {
        let signals = &self.shared.deps.signals;
        let caller = asked.caller;
        let mail = caller
            .and_then(|c| c.sign_on.as_ref())
            .and_then(|s| s["user"]["email"].as_str())
            .unwrap_or("");
        let person = Holder {
            username: asked.who(),
            sub: caller.map_or("", |c| c.sub.as_str()),
            mail,
        };
        let view = signals.inbox_about("user-portal", Some(&person));
        let none = Vec::new();
        let rows = view["received"].as_array().unwrap_or(&none);
        let pages = rows.len().div_ceil(PER_PAGE).max(1);
        let wanted = asked.asked("page").parse::<usize>().unwrap_or(1);
        let at = wanted.clamp(1, pages);
        let shown: Vec<Json> = rows
            .iter()
            .skip((at - 1) * PER_PAGE)
            .take(PER_PAGE)
            .map(row)
            .collect();
        let why = view["why"].as_array();
        Out::ok(json!({
            "incomplete": why.is_some_and(|why| !why.is_empty()),
            "rows": shown, "page": at, "pages": pages,
            "participation": signals.participation(asked.who()),
        }))
    }

    /// `moveParticipation()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn move_participation(&self, asked: &Asked<'_>) -> Out {
        let signals = &self.shared.deps.signals;
        let who = asked.who();
        let act = asked.said("move");
        let held = signals.participation(who);
        let allowed = held.as_ref().filter(|held| {
            held["moves"]
                .as_array()
                .is_some_and(|all| all.iter().any(|one| *one == json!(act)))
        });
        let Some(from) = allowed else {
            let why = match &held {
                Some(held) if held["applies"] == json!(false) => {
                    held["why"].as_str().unwrap_or("").to_string()
                }
                held => {
                    let state = held.as_ref().map(|held| &held["state"]);
                    format!(
                        "That is not a change your account can make now: it \
                         is {}.",
                        state
                            .and_then(Json::as_str)
                            .unwrap_or("not taking part")
                    )
                }
            };
            return refuse(409, codes::STS_PORTAL_0075, why, json!({}));
        };
        let before = from["state"].as_str().unwrap_or("");
        signals.move_participation(who, &act);
        let now = signals.participation(who).unwrap_or_default();
        let after = now["state"].as_str().unwrap_or("");
        if after == before {
            // Shared Signals is off here, so there is no register to move
            // and no receiver to tell.
            tracing::warn!("portal: {who}'s RISC {act} was not recorded.");
            return refuse(
                503,
                codes::STS_PORTAL_0076,
                "Your choice could not be recorded: this service is not \
                 sending security events at the moment."
                    .into(),
                json!({}),
            );
        }
        self.record(
            asked,
            json!({
                "category": "signals", "action": format!("portal.risc.{act}"),
                "summary": format!("{who} moved their RISC participation \
                                    from {before} to {after}"),
            }),
        );
        let key = match after {
            "opt-out-initiated" => "portal.done.riscStopping",
            "opt-in" => "portal.done.riscShared",
            _ => "portal.done.done",
        };
        Out::ok(json!({ "ok": true, "message": self.text(who, key, &[]) }))
    }
}
