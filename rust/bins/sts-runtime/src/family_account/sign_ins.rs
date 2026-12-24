// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A PERSON'S RECENT SIGN-INS (`portal/portal_sign_ins.ts`): their own, as
//! risk scoring saw them, and their word on whether each was them.
//!
//! The person is the token's. "It was not me" makes their standing HIGH, and
//! what the risk-response policy names for that is done by the engine once
//! the answer is sent, this session's end among it.

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_mgmt_api::account::{refuse, AccountPorts as _, Asked, Out};
use sts_risk::engine::Said;

use super::Account;

/// Sign-ins a page.
const PER_PAGE: i64 = 20;
const DAYS: &str = "audit.authenticationHistoryDays";

/// The sign-on session the token is of; null for none.
fn session_of<'a>(asked: &Asked<'a>) -> &'a Json {
    let session = asked.caller.and_then(|c| c.sign_on.as_ref());
    session.unwrap_or(&Json::Null)
}

fn text(of: &Json, name: &str) -> String {
    of[name].as_str().unwrap_or("").to_string()
}

fn paging(page: i64, pages: i64, total: i64) -> Json {
    json!({ "page": page, "pages": pages, "per": PER_PAGE, "total": total })
}

impl Account {
    fn history_days(&self) -> i64 {
        let settings = &self.shared.deps.settings;
        settings.value_of(DAYS).as_int().max(1)
    }

    /// `pageOf()`: a page of their sign-ins, and how many there are.
    fn sign_ins_at(&self, sub: &str, page: i64) -> (i64, Vec<Json>) {
        let risk = &self.shared.deps.risk;
        let from = (page - 1).saturating_mul(PER_PAGE);
        let days = self.history_days();
        let asked = risk.engine.sign_ins_of(sub, days, PER_PAGE, from);
        let found = risk
            .settle(asked)
            .and_then(|found| found.map_err(|no| no.why));
        let found = match found {
            Ok(found) => found,
            Err(why) => {
                tracing::warn!("portal: sign-ins could not be listed: {why}");
                return (0, Vec::new());
            }
        };
        let rows = found.rows.iter().map(|one| {
            json!({
                "id": one.id, "at": one.at, "city": one.city,
                "country": one.country, "asOrg": one.as_org,
                "addressPrefix": one.address_prefix,
                "uaFamily": one.ua_family, "uaOs": one.ua_os,
                "door": one.door, "application": one.client_id,
                "level": one.level, "feedback": one.feedback,
            })
        });
        (found.total, rows.collect())
    }

    /// `GET /account-api/sign-ins`. A page past the end is the last one.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn sign_ins(&self, asked: &Asked<'_>) -> Out {
        let sub = asked.caller.map_or("", |c| c.sub.as_str());
        let wanted = asked.asked("page").parse::<i64>().unwrap_or(1);
        let mut at = wanted.max(1);
        let (mut total, mut rows) = self.sign_ins_at(sub, at);
        let pages = (total.max(1) + PER_PAGE - 1) / PER_PAGE;
        if at > pages {
            at = pages;
            (total, rows) = self.sign_ins_at(sub, at);
        }
        Out::ok(json!({
            "days": self.history_days(),
            "thisSession": text(&session_of(asked)["risk"], "assessmentId"),
            "paging": paging(at, pages, total),
            "rows": rows,
        }))
    }

    /// `POST /account-api/sign-ins`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn answer_about_sign_in(&self, asked: &Asked<'_>) -> Out {
        let who = asked.who();
        let caller = asked.caller;
        let session = session_of(asked);
        let denied = asked.said("action") == "deny";
        let said = Said {
            subject: caller.map_or(String::new(), |c| c.sub.clone()),
            username: who.to_string(),
            assessment: asked.said("assessment"),
            denied,
            from_session: text(session, "id"),
            from_level: text(&session["risk"], "level"),
        };
        let risk = &self.shared.deps.risk;
        let heard = risk
            .settle(risk.engine.feedback(said))
            .and_then(|heard| heard.map_err(|no| no.why));
        let refused = |why: &str| {
            refuse(400, codes::STS_PORTAL_0084, why.into(), json!({}))
        };
        let heard = match heard {
            Ok(heard) if heard.ok => heard,
            Ok(heard) => return refused(heard.why),
            Err(why) => {
                tracing::warn!(
                    "portal: what {who} said of a sign-in was not kept: {why}"
                );
                return refused("That could not be recorded.");
            }
        };
        if denied {
            // What they held is being ended, this session with it, so the
            // page is told rather than asking again.
            let path = [("path", "/portal/password")];
            let message = self.text(who, "portalSignIns.doneDenied", &path);
            return Out::ok(json!({
                "ok": true, "ended": true, "message": message,
                "view": { "days": self.history_days(), "thisSession": "",
                          "rows": [], "paging": paging(1, 1, 0) },
            }));
        }
        let key = if heard.moved == "LOW" {
            "portalSignIns.doneConfirmedLow"
        } else {
            "portalSignIns.doneConfirmed"
        };
        Out::ok(json!({ "ok": true, "message": self.text(who, key, &[]) }))
    }
}
