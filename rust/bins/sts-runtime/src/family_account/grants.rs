// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE SIGN-INS THAT WAIT FOR THE PERSON HERE: a device showing a code
//! (RFC 8628, `portal/portal_device.ts`), and a client asking by CIBA
//! (`portal/portal_ciba.ts`).

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_mgmt_api::account::{refuse, Asked, Out};
use sts_oauth::answered::Unanswered;
use sts_oauth::device_authorization::DeviceCodes;
use sts_oauth::step_up::{assess_session, Requirement};
use tokio::runtime::Handle;

use super::Account;

/// `PortalProperties`: how many codes may match nothing, in how long, and
/// how many sessions are counted.
const WRONG_LIMIT: u32 = 5;
const WRONG_WINDOW_MS: i64 = 10 * 60 * 1000;
const WRONG_SESSIONS: usize = 10_000;

/// `ANSWER_RETRY_AFTER_S`: when to answer again, where the claim store could
/// not be asked.
const ANSWER_RETRY_AFTER_S: u32 = 5;

/// The most members of a request context the page shows, and of each.
const CONTEXT_MEMBERS: usize = 12;
const CONTEXT_CHARS: usize = 200;

/// The codes typed that matched nothing, by session: how many, since when.
/// This process's own, as Node's are.
#[derive(Default)]
pub(super) struct WrongCodes(Mutex<HashMap<String, (u32, i64)>>);

impl WrongCodes {
    /// Whether it waits. A window is over when it is read: nothing sweeps
    /// it.
    // A hot path, a map's reading: no span.
    pub(super) fn locked(&self, key: &str, now: i64) -> bool {
        let mut seen = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        match seen.get(key) {
            Some((_, since)) if now - since > WRONG_WINDOW_MS => {
                seen.remove(key);
                false
            }
            Some((count, _)) => *count >= WRONG_LIMIT,
            None => false,
        }
    }

    // A hot path, a map's writing: no span.
    pub(super) fn note(&self, key: &str, now: i64) {
        let mut seen = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((count, _)) = seen.get_mut(key) {
            *count += 1;
            return;
        }
        if seen.len() >= WRONG_SESSIONS {
            let oldest = seen.iter().min_by_key(|(_, (_, since))| *since);
            if let Some(oldest) = oldest.map(|(key, _)| key.clone()) {
                seen.remove(&oldest);
            }
        }
        seen.insert(key.to_string(), (1, now));
    }
}

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

fn text(value: &Json) -> &str {
    value.as_str().unwrap_or("")
}

fn list(value: &Json) -> Json {
    if value.is_array() {
        value.clone()
    } else {
        json!([])
    }
}

/// `PortalDevice.countKey()`: the session, or the person without one.
fn count_key(asked: &Asked<'_>) -> String {
    let session = asked.caller.map_or("", |c| c.session_id.as_str());
    if session.is_empty() {
        format!("person:{}", asked.who())
    } else {
        format!("session:{session}")
    }
}

impl Account {
    fn device_codes(&self) -> Option<&DeviceCodes> {
        let codes = self.shared.deps.oauth.tokens.devices.as_deref();
        codes.filter(|codes| codes.enabled())
    }

    fn device_view(&self, typed: &str, record: Option<&Json>) -> Json {
        let settings = &self.shared.deps.settings;
        let on = settings.value_of("oauth2.deviceAuthorization").as_bool();
        let record = record.map(|r| {
            json!({ "userCode": text(&r["userCode"]),
                    "clientId": text(&r["clientId"]),
                    "clientName": text(&r["clientName"]),
                    "scope": text(&r["scope"]),
                    "resources": list(&r["resources"]),
                    "expiresAt": r["expiresAt"] })
        });
        json!({ "enabled": on, "typed": typed, "record": record })
    }

    fn too_many_codes(&self, why: &str) -> Out {
        let view = json!({ "view": self.device_view("", None) });
        refuse(429, codes::STS_PORTAL_0096, why.into(), view)
    }

    /// `GET /account-api/device`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn device_request(&self, asked: &Asked<'_>) -> Out {
        let typed = asked.asked("user_code");
        if typed.is_empty() {
            return Out::ok(self.device_view("", None));
        }
        let key = count_key(asked);
        if self.wrong_codes.locked(&key, now_ms()) {
            return self.too_many_codes(
                "Too many codes that matched nothing. Wait ten minutes, \
                 then type the code again.",
            );
        }
        let record = self
            .device_codes()
            .and_then(|codes| codes.by_user_code(&typed));
        if record.is_none() {
            self.wrong_codes.note(&key, now_ms());
            return refuse(
                404,
                codes::STS_PORTAL_0095,
                "No device is waiting with that code. It may have expired: \
                 start again on the device."
                    .into(),
                json!({ "view": self.device_view(&typed, None) }),
            );
        }
        Out::ok(self.device_view(&typed, record.as_ref()))
    }

    /// `POST /account-api/device`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn answer_device(&self, asked: &Asked<'_>) -> Out {
        let key = count_key(asked);
        if self.wrong_codes.locked(&key, now_ms()) {
            return self.too_many_codes(
                "Too many codes that matched nothing. Wait ten minutes.",
            );
        }
        let approve = asked.said("action") == "approve";
        let who = asked.who();
        let none = Json::Null;
        let sign_on = asked
            .caller
            .and_then(|caller| caller.sign_on.as_ref())
            .unwrap_or(&none);
        // How the person signed in, which the device's tokens state.
        let approval = json!({
            "acr": text(&sign_on["acr"]), "amr": list(&sign_on["amr"]),
            "authTime": sign_on["authTime"], "sessionId": text(&sign_on["id"]),
        });
        let typed = asked.said("user_code");
        let answered = match self.device_codes() {
            Some(codes) => Handle::current()
                .block_on(codes.answer(&typed, who, approve, &approval)),
            None => Err(Unanswered::nothing(
                false,
                "signing in a device is turned off here",
            )),
        };
        let record = match answered {
            Ok(record) => record,
            Err(Unanswered {
                code,
                answered,
                why,
            }) => {
                // A code already answered, here or at another node, matched
                // a request: it is no wrong guess.
                if code.is_none() && !answered {
                    self.wrong_codes.note(&key, now_ms());
                }
                let view = json!({ "view": self.device_view("", None) });
                // The store could not be asked. Nothing was recorded, and
                // the same answer may be tried again.
                if code == Some(codes::STS_OAUTH_1033) {
                    let mut out = refuse(503, codes::STS_OAUTH_1033, why, view);
                    let wait = ANSWER_RETRY_AFTER_S.to_string();
                    out.headers.push(("retry-after", wait));
                    return out;
                }
                return refuse(400, codes::STS_PORTAL_0095, why, view);
            }
        };
        let (did, act, key) = if approve {
            ("approved", "approve", "portalDevice.done.approved")
        } else {
            ("denied", "deny", "portalDevice.done.denied")
        };
        let client = text(&record["clientId"]);
        self.record(
            asked,
            json!({
                "action": format!("portal.device.{act}"), "target": who,
                "summary": format!(
                    "{did} a device sign-in for {client} on /portal/device"
                ),
                "detail": { "client_id": client, "scope": record["scope"] },
            }),
        );
        tracing::info!(
            "portal: {who} {did} a device sign-in for \"{client}\"."
        );
        Out::ok(json!({ "ok": true, "message": self.said(who, key),
                        "go": "/portal/device" }))
    }

    /// `POST /account-api/ciba`: the person's user code, or their answer to
    /// a request, as strong as the request asks.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn answer_sign_in(&self, asked: &Asked<'_>) -> Out {
        let deps = &self.shared.deps;
        let who = asked.who();
        let action = asked.said("action");
        if matches!(action.as_str(), "gnap-approve" | "gnap-deny") {
            return self.answer_gnap(asked);
        }
        let Some(ciba) = deps.oauth.tokens.ciba.as_deref() else {
            return refuse(
                400,
                codes::STS_PORTAL_0089,
                "This service has no sign-in requests to answer.".into(),
                json!({}),
            );
        };
        if matches!(action.as_str(), "set-code" | "clear-code") {
            let code = match action.as_str() {
                "set-code" => asked.said("code"),
                _ => String::new(),
            };
            let crypto = &deps.threads.crypto;
            let set = ciba.set_user_code(crypto, who, &code);
            let key = match Handle::current().block_on(set) {
                Ok(true) => "portalCiba.done.codeSet",
                Ok(false) => "portalCiba.done.codeCleared",
                Err(no) => {
                    let code = codes::STS_PORTAL_0090;
                    return refuse(400, code, no.why, json!({}));
                }
            };
            return Out::ok(json!({ "ok": true,
                                   "message": self.said(who, key) }));
        }
        let approve = action == "approve";
        let id = asked.said("id");
        let none = Json::Null;
        let sign_on = asked
            .caller
            .and_then(|caller| caller.sign_on.as_ref())
            .unwrap_or(&none);
        let pending = ciba.pending_for(who);
        let wanted = pending.iter().find(|one| text(&one["key"]) == id);
        let levels: Vec<String> = wanted
            .and_then(|one| one["acrValues"].as_array())
            .into_iter()
            .flatten()
            .filter_map(|one| one.as_str().map(String::from))
            .collect();
        if approve && !levels.is_empty() {
            let need = Requirement {
                acr_values: levels.clone(),
                present: true,
                ..Requirement::default()
            };
            let now_s = (now_ms() / 1000) as f64;
            if !assess_session(&need, sign_on, false, 0, now_s).met {
                let levels = levels.join(" ");
                return refuse(
                    403,
                    codes::STS_PORTAL_0091,
                    format!(
                        "This request asks for sign-in level {levels}, more \
                         than this session proved. Sign in again with it, \
                         then approve."
                    ),
                    json!({ "stepUp": { "acrValues": levels,
                                        "prompt": "login" } }),
                );
            }
        }
        // The tokens are issued ON this session, so its end revokes them.
        let facts = json!({
            "acr": text(&sign_on["acr"]), "amr": list(&sign_on["amr"]),
            "authTime": sign_on["authTime"], "sessionId": text(&sign_on["id"]),
        });
        // Boxed: what the answer sends is too large for a request's stack.
        let answering = Box::pin(ciba.answer(&id, who, approve, &facts));
        let record = match Handle::current().block_on(answering) {
            Ok(record) => record,
            // The store could not be asked. Nothing was recorded, and the
            // same answer may be tried again.
            Err(no) if no.code == Some(codes::STS_OAUTH_1033) => {
                let code = codes::STS_OAUTH_1033;
                let mut out = refuse(503, code, no.why, json!({}));
                let wait = ANSWER_RETRY_AFTER_S.to_string();
                out.headers.push(("retry-after", wait));
                return out;
            }
            Err(no) => {
                let code = codes::STS_PORTAL_0089;
                return refuse(400, code, no.why, json!({}));
            }
        };
        let session = text(&sign_on["id"]);
        if approve && !session.is_empty() {
            deps.sessions.note_presented(
                session,
                "OpenID Connect CIBA",
                None,
                text(&record["clientId"]),
            );
        }
        let key = if approve {
            "portalCiba.done.approved"
        } else {
            "portalCiba.done.denied"
        };
        Out::ok(json!({ "ok": true, "message": self.said(who, key) }))
    }

    /// `GET /account-api/ciba`: who asks this person to sign them in.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn sign_in_requests(&self, asked: &Asked<'_>) -> Out {
        let who = asked.who();
        let ciba = self.shared.deps.oauth.tokens.ciba.as_deref();
        let pending = ciba.map(|c| c.pending_for(who)).unwrap_or_default();
        let wanted = asked.asked("stepup");
        let stepped = pending
            .iter()
            .find(|one| !wanted.is_empty() && text(&one["key"]) == wanted);
        if let Some(one) = stepped {
            let levels: Vec<&str> = one["acrValues"]
                .as_array()
                .into_iter()
                .flatten()
                .map(text)
                .collect();
            return Out::ok(json!({ "stepUp": {
                "acrValues": levels.join(" "), "prompt": "login" } }));
        }
        // The sign-in a waiting GNAP request needs, as `stepup` is.
        let wanted = asked.asked("gnapstepup");
        let ask = (!wanted.is_empty())
            .then(|| self.gnap_step_up(who, &wanted))
            .flatten();
        if let Some(ask) = ask {
            return Out::ok(json!({ "stepUp": ask }));
        }
        let requests: Vec<Json> = pending
            .iter()
            .map(|one| {
                let context = one["requestContext"].as_object().map(|held| {
                    held.iter()
                        .take(CONTEXT_MEMBERS)
                        .map(|(name, value)| {
                            let value = value.to_string();
                            let shown: String =
                                value.chars().take(CONTEXT_CHARS).collect();
                            json!({ "name": name, "value": shown })
                        })
                        .collect::<Vec<Json>>()
                });
                json!({ "id": text(&one["key"]),
                        "clientName": one["clientName"],
                        "bindingMessage": text(&one["bindingMessage"]),
                        "requestContext": context, "scope": one["scope"],
                        "acrValues": list(&one["acrValues"]),
                        "expiresAt": one["expiresAt"] })
            })
            .collect();
        let code = self.first(who, "stscibausercode");
        Out::ok(json!({
            "enabled": ciba.is_some_and(|ciba| ciba.enabled()),
            "requests": requests, "hasCode": !code.is_empty(),
            "gnap": self.gnap_waiting(who),
        }))
    }
}
