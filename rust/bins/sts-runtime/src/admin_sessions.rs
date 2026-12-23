// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHO IS SIGNED IN, AND ENDING IT (#444): `admin_views.ts`'s
//! `sessionsView()` and `logoutJson()`, `admin_actions.ts`'s
//! `sessionsAction()` and the two ending acts of `logoutAction()`, over the
//! one model of a live session (`sts-logout`).
//!
//! **NOT HERE YET**: the counts of what a browser's account set did
//! (`accountChoices.counts`), which nothing in this runtime keeps, so they
//! are zero; the message to a person whose sessions an administrator ended,
//! since the runtime sends no mail; the back-channel deliveries, whose list
//! is empty; and `retry-backchannel`, `restore-token` and
//! `restore-kerberos`, which are not registered.

use std::sync::Arc;

use serde_json::{json, Map, Value as Json};
use sts_core::errors::codes;
use sts_core::mode::Mode;
use sts_core::settings::Settings;
use sts_logout::backchannel::Wanted;
use sts_logout::{live, Logout, TerminateOptions};
use sts_mgmt_api::families::Asked;
use sts_mgmt_api::paging::{Options, Paging};
use sts_mgmt_api::setup::Answered;
use sts_registers::js;

use super::views::{text_of, IdentityRegister};

/// The most of a delivery search that is read.
const DELIVERY_SEARCH: usize = 256;

/// The sessions page, the sign-out page and their operations.
pub struct ConsoleSessions {
    pub logout: Arc<Logout>,
    pub register: Arc<IdentityRegister>,
    pub settings: Arc<Settings>,
    pub mode: Arc<Mode>,
    pub audit: Arc<sts_audit::AuditLog>,
    /// The Logout Tokens on their way.
    pub back: Arc<sts_logout::backchannel::BackChannel>,
}

/// The rows could not be read: never answered as nobody signed in.
#[tracing::instrument(level = "debug")]
pub(super) fn unread(why: String) -> Answered {
    Answered {
        status: 500,
        code: Some(codes::STS_AUTHN_0338),
        body: json!({ "ok": false, "errors": [why] }),
    }
}

/// `chooserMatches(names, wanted)`.
fn mentions(row: &Json, wanted: &str) -> bool {
    let wanted = wanted.to_lowercase();
    [
        "username",
        "sub",
        "handle",
        "key",
        "kind",
        "protocol",
        "accountSet",
    ]
    .iter()
    .any(|k| js::or_empty(row.get(*k)).to_lowercase().contains(&wanted))
}

fn or_null(text: &str) -> Json {
    if text.is_empty() {
        Json::Null
    } else {
        json!(text)
    }
}

/// The words of every row an ending act reports, in its order.
fn said_by(result: &Json) -> String {
    let words: Vec<String> = ["terminated", "skipped"]
        .iter()
        .filter_map(|k| result[*k].as_array())
        .flatten()
        .map(|one| js::or_empty(one.get("message")))
        .collect();
    words.join(" ")
}

impl ConsoleSessions {
    /// `sessionsView(query)`'s answer.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn view(&self, asked: &Asked<'_>) -> Answered {
        let all = match self.logout.live_sessions() {
            Ok(rows) => rows,
            Err(why) => return unread(why),
        };
        let q = text_of(asked.query, "q").trim().to_string();
        let protocol = text_of(asked.query, "protocol").trim().to_string();
        let filtered: Vec<&Json> = all
            .iter()
            .filter(|row| protocol.is_empty() || row["protocol"] == protocol)
            .filter(|row| q.is_empty() || mentions(row, &q))
            .collect();
        let paged = |name, total| {
            let options = Options {
                name,
                noun: "sessions",
                ..Options::default()
            };
            Paging::of(asked.query, total, options)
        };
        let paging = paged("", filtered.len());
        let shown = paging.slice(&filtered);
        // Never filtered: a search left set must not hide one.
        let nobody: Vec<&Json> = all
            .iter()
            .filter(|row| row["authenticated"] == json!(false))
            .collect();
        let nobody_paging = paged("anonymous", nobody.len());
        let nobody_shown: Vec<Json> = nobody_paging
            .slice(&nobody)
            .into_iter()
            .map(unauthenticated_row)
            .collect();
        let on = |key: &str| self.settings.value_of(key).as_bool();
        let kinds = [
            "selected",
            "ambiguous",
            "selectFailed",
            "added",
            "forgotten",
            "expired",
            "switched",
        ];
        let counts: Map<String, Json> =
            kinds.iter().map(|k| (k.to_string(), json!(0))).collect();
        Answered::ok(json!({
            "installed": true, "held": all.len(), "matched": filtered.len(),
            "shown": shown.len(), "windowed": false,
            "heldByKind": live::by_kind(&all),
            "unauthenticatedHeld": nobody.len(),
            "unauthenticatedSessions": nobody_shown,
            "filter": { "q": or_null(&q), "protocol": or_null(&protocol) },
            "page": paging.page, "pages": paging.pages,
            "perPage": paging.per_page, "firstRow": paging.first_row,
            "lastRow": paging.last_row,
            "at": chrono::Utc::now().timestamp_millis(),
            "expiryRules": self.logout.session_expiry_rules(),
            "sessions": shown, "protocols": live::protocols_in(&all),
            "unauthenticatedKept": on("authn.unauthenticatedSessions"),
            "paging": paging.to_json(),
            "unauthenticatedPaging": nobody_paging.to_json(),
            "accountChoices": { "enabled": on("authn.multipleAccounts"),
                                "counts": counts }
        }))
    }

    fn end(
        &self,
        key: &str,
        selected: &[String],
        options: TerminateOptions,
    ) -> Result<Json, Answered> {
        self.logout
            .terminate(key, selected, &options)
            .map_err(unread)
    }

    /// `sessionsAction(body, { by })`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn act(&self, body: &Json) -> Answered {
        const BY: &str = "the management API at /admin-api/sessions";
        let text = |k: &str| js::or_empty(body.get(k));
        let refused = |code, why: String| Answered::refused(code, vec![why]);
        match text("action").as_str() {
            "end-all" => return self.end_all(BY),
            "revoke" => {}
            other => {
                return refused(
                    codes::STS_ADMIN_0500,
                    format!(
                        "Unknown action \"{other}\". There are two: revoke, \
                         end-all."
                    ),
                )
            }
        }
        let (key, select) = (text("key"), text("select"));
        let (key, select) = (js::trim(&key), js::trim(&select));
        if key.is_empty() || select.is_empty() {
            return refused(
                codes::STS_ADMIN_0510,
                "Both \"key\" (whose session it is) and \"select\" (the \
                 session id, in the form the sessions list gives it — \
                 \"session:…\", \"ldap:…\" or \"krb5:…@REALM\") are needed. \
                 GET /admin-api/sessions carries both on every row."
                    .into(),
            );
        }
        let options = TerminateOptions {
            initiating_entity: "admin".into(),
            by: BY.into(),
            channel: "http".into(),
            ..Default::default()
        };
        let result = match self.end(key, &[select.to_string()], options) {
            Ok(result) => result,
            Err(answer) => return answer,
        };
        let some =
            |k: &str| result[k].as_array().is_some_and(|l| !l.is_empty());
        let said = said_by(&result);
        if some("terminated") {
            let message = match said.as_str() {
                "" => "the session was ended",
                said => said,
            };
            return Answered::ok(json!({ "ok": true, "message": message,
                                        "result": result }));
        }
        let why = if !said.is_empty() {
            said
        } else if some("unknown") {
            format!(
                "Nothing here is called \"{select}\" any more. It had already \
                 ended, or the list this button came from was drawn before \
                 it did."
            )
        } else {
            "Nothing was ended.".to_string()
        };
        Answered {
            status: 400,
            code: Some(codes::STS_ADMIN_0511),
            body: json!({ "ok": false, "result": result, "errors": [why] }),
        }
    }

    fn end_all(&self, by: &str) -> Answered {
        let instant = chrono::Utc::now().timestamp_millis();
        let set = self
            .settings
            .set_override("authn.sessionsEndedBefore", json!(instant));
        if let Err(refusal) = set {
            return Answered::refused(refusal.code, vec![refusal.problem]);
        }
        self.audit.audit(&json!({
            "category": "session", "action": "session.end", "actor": by,
            "target": "every sign-on session", "outcome": "success",
            "summary": "ended every sign-on session in this realm",
            "detail": { "startedBefore": instant } }));
        Answered::ok(json!({ "ok": true, "message":
            "Every sign-on session in this realm has ended. Issued tokens \
             are not revoked by this: use Revoke all on the Tokens page as \
             well." }))
    }

    /// `logoutJson(req)`: what one person is still signed in to.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn logout_view(
        &self,
        asked: &Asked<'_>,
        settings: Json,
        can_write: bool,
    ) -> Answered {
        let user = text_of(asked.query, "user").trim().to_string();
        let state = text_of(asked.query, "deliveryState");
        let state = match state.as_str() {
            "pending" | "sent" | "dead" => state,
            _ => String::new(),
        };
        let q = text_of(asked.query, "deliveryq");
        let q = js::slice_utf16(js::trim(&q), DELIVERY_SEARCH);
        let deliveries = Options {
            name: "backchannelDeliveries",
            noun: "deliveries",
            ..Options::default()
        };
        let listed = self.back.list(&Wanted {
            listed: sts_deliveries::Listed {
                state: state.clone(),
                since: 0.0,
                search: q.to_string(),
            },
            sessions: None,
        });
        let paged = Paging::of(asked.query, listed.len(), deliveries);
        let mut out = Map::new();
        let mut put = |more: Json| {
            if let Json::Object(more) = more {
                out.extend(more);
            }
        };
        let block = json!({
            "backchannelDeliveries": paged.slice(&listed),
            "backchannelDeliveriesPaging": paged.to_json(),
            "backchannelCounts": self.back.queue.counts(),
            "deliveryState": state, "deliveryq": q, "settings": settings,
            "hasReader": true,
            "kerberosRealm":
                self.settings.value_of("krb5.realm").as_str(),
            "opensTestControls": self.mode.opens_test_controls() });
        if user.is_empty() {
            put(json!({ "user": "", "known": false,
                        "families": self.logout.described_families() }));
            put(block);
            return Answered::ok(Json::Object(out));
        }
        let key = self.register.identity_of(&user).0;
        let inventory = match self.logout.inventory_for(&key, "") {
            Ok(inventory) => inventory,
            Err(why) => return unread(why),
        };
        let family = text_of(asked.query, "family").trim().to_string();
        let mut rows = Vec::new();
        for one in inventory["families"].as_array().into_iter().flatten() {
            for row in one["rows"].as_array().into_iter().flatten() {
                if !family.is_empty() && row["family"] != family {
                    continue;
                }
                let mut shown = json!({ "user": user,
                                        "familyLabel": one["label"] });
                if let (Some(into), Json::Object(row)) =
                    (shown.as_object_mut(), row)
                {
                    into.extend(row.clone());
                }
                rows.push(shown);
            }
        }
        let options = Options {
            noun: "live items",
            ..Options::default()
        };
        let paging = Paging::of(asked.query, rows.len(), options);
        put(json!({ "user": user, "known": true, "canWrite": can_write }));
        put(inventory);
        put(
            json!({ "rows": paging.slice(&rows), "paging": paging.to_json(),
                    "family": family, "key": key }),
        );
        put(block);
        Answered::ok(Json::Object(out))
    }

    /// `restore-kerberos`: the tickets from before a sign-out, accepted
    /// again.
    fn restore_kerberos(&self, key: &str) -> Answered {
        let krb5 = &self.logout.deps.krb5;
        let realm = krb5.realm();
        let was = krb5.clear_sign_out(&[key.to_string()], &realm);
        let done = match was.as_str() {
            Some(at) => format!(
                " ({at}) is cleared, so tickets issued before it are \
                 accepted again."
            ),
            None => " was not set, so nothing changed.".into(),
        };
        Answered::ok(json!({ "ok": true, "message": format!(
            "NON-SPEC: the sign-out instant on {key}@{realm}{done} A real \
             KDC has no such operation, and this one refuses it in product \
             mode. A fresh AS-REQ gets a ticket newer than the instant but \
             does NOT clear it: tickets from before it stay refused."
        ) }))
    }

    /// `retry-backchannel`: a dead delivery, whoever's it was, so nobody is
    /// named.
    fn retry(&self, body: &Json, user: &str) -> Answered {
        let id = js::or_empty(body.get("delivery"));
        let id = js::trim(&id);
        if id.is_empty() {
            return Answered::refused(
                codes::STS_OAUTH_0550,
                vec!["Name the dead delivery to retry in `delivery`.".into()],
            );
        }
        match self.back.retry(id, user) {
            Ok(done) => Answered::ok(json!({
                "ok": true, "delivery": done["row"],
                "message": done["message"] })),
            Err(no) => Answered::refused(no.code, vec![no.message]),
        }
    }

    /// `logoutAction(body)`'s two acts that end what a person holds.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn logout_act(&self, body: &Json) -> Answered {
        let refused = |code, why: String| Answered::refused(code, vec![why]);
        let user = js::or_empty(body.get("user"));
        let user = js::trim(&user);
        let clears = body["action"] == "restore-kerberos";
        if clears && !self.mode.opens_test_controls() {
            return refused(
                codes::STS_ADMIN_0804,
                "restore-kerberos is a development-only test control and is \
                 refused in product mode. A sign-out instant stands until \
                 its horizon — the latest a ticket from before it could \
                 still be valid; authenticate again (a fresh AS-REQ) for a \
                 ticket newer than it."
                    .into(),
            );
        }
        if body["action"] == "retry-backchannel" {
            return self.retry(body, user);
        }
        if user.is_empty() {
            return refused(
                codes::STS_ADMIN_0512,
                "Name the identity to act on in `user`. This page always \
                 acts on somebody by name — it is the operator's door, and \
                 /logout is the one that defaults to whoever is signed in."
                    .into(),
            );
        }
        let key = self.register.identity_of(user).0;
        if clears {
            return self.restore_kerberos(&key);
        }
        let action = js::or_empty(body.get("action"));
        let selected: Vec<String> = match (action.as_str(), body.get("select"))
        {
            ("global", _) => Vec::new(),
            ("end", Some(Json::Array(list))) => list
                .iter()
                .filter(|one| js::truthy(one))
                .map(|one| js::unless_null(Some(one)))
                .collect(),
            ("end", one) => Some(js::or_empty(one))
                .filter(|one| !one.is_empty())
                .into_iter()
                .collect(),
            _ => {
                return refused(
                    codes::STS_ADMIN_0500,
                    format!(
                        "Unknown action \"{action}\". There are five: \
                         global, end, restore-token, restore-kerberos, \
                         retry-backchannel."
                    ),
                )
            }
        };
        if action == "end" && selected.is_empty() {
            return refused(
                codes::STS_ADMIN_0513,
                "Nothing was selected. Use the global logout button to end \
                 everything — this action ends only what it is given, so \
                 that an empty form cannot sign somebody out of everything \
                 by accident."
                    .into(),
            );
        }
        let options = TerminateOptions {
            actor: user.to_string(),
            channel: "console".into(),
            initiating_entity: "admin".into(),
            by: "the admin console at /admin/logout".into(),
            ..Default::default()
        };
        let result = match self.end(&key, &selected, options) {
            Ok(result) => result,
            Err(answer) => return answer,
        };
        let mut message = js::or_empty(result.get("message"));
        if action == "global" {
            message.push_str(
                " The FRONT-CHANNEL notifications cannot be sent from here: \
                 each is an iframe in the signed-out person's browser, and \
                 this console is not that browser — /logout is where those \
                 load. The BACK-CHANNEL Logout Tokens need no browser and \
                 are sent by this service; the list below this form shows \
                 where each got to.",
            );
        }
        Answered::ok(json!({ "ok": true, "result": result,
                             "message": message }))
    }
}

/// The members the unauthenticated section draws of a row.
fn unauthenticated_row(row: &Json) -> Json {
    let members = [
        "id",
        "family",
        "username",
        "sub",
        "protocol",
        "sessionId",
        "startedAt",
        "expiresAt",
        "carries",
        "key",
        "kind",
        "handle",
        "acr",
        "amr",
        "detail",
        "terminable",
        "why",
        "expiryRule",
    ];
    let kept = members.iter().map(|k| (k.to_string(), row[*k].clone()));
    Json::Object(kept.collect())
}
