// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! CIBA's ping and push (CIBA Core sections 10.2 and 10.3; `ciba.ts`'s
//! `notifyAnswered()`, `queue()` and `audited()`): what an answered or
//! expired request sends to its client, on the shared outbound queue
//! ([`sts_deliveries`]) in Node's store `oauth2.cibaDeliveries`.
//!
//! **THE TOKENS OF A PUSH ARE MINTED ONCE AND BEFORE IT IS QUEUED**, in the
//! operation that records the answer: an operation that is undone queues
//! nothing, and a push sent again sends the same tokens. Until it has landed
//! the row holds them, and afterwards their digest.
//!
//! **WHERE THE REALM BINDS TOKENS TO A KEY, A PUSH FAILS.** Nobody proves
//! possession of one when tokens are pushed, so the settings that require a
//! DPoP proof or a client certificate of every token refuse these, and the
//! client is told `transaction_failed`.

use std::sync::{Arc, OnceLock};

use serde_json::{json, Value as Json};
use sts_cluster::schedule::BoxFuture;
use sts_core::errors::{codes, ErrorCode};
use sts_deliveries::{
    Codes, Deliveries, Hooks, Kind, Prepared, SettingKeys, SweepJob, Unprepared,
};
use sts_registers::applications::AppEffects;

use crate::ciba::{CibaNotices, CibaRequests};
use crate::clients::Clients;
use crate::token_endpoint::Awaited;

/// The store's handle, Node's.
pub const STORE: &str = "oauth2.cibaDeliveries";
/// What an operator's retry calls one.
pub const NOUN: &str = "CIBA notification";

pub const KIND: Kind = Kind {
    label: NOUN,
    attempt_scope: "oauth.ciba-notify",
    settings: SettingKeys {
        attempts: "oauth2.cibaNotifyAttempts",
        timeout_ms: "oauth2.cibaNotifyTimeoutMs",
        backoff_ms: "oauth2.cibaNotifyBackoffMs",
        lease_ms: None,
        retention_s: "oauth2.cibaNotifyRetentionS",
        max_rows: "oauth2.cibaNotifyMaxRows",
        concurrency: "oauth2.cibaNotifyConcurrency",
        summary_s: "oauth2.cibaNotifySummaryS",
    },
    codes: Codes {
        outbound_off: codes::STS_OAUTH_0708,
        url: codes::STS_OAUTH_0709,
        internal: codes::STS_OAUTH_0710,
        unresolved: codes::STS_OAUTH_0711,
        redirect: codes::STS_OAUTH_0712,
        build: codes::STS_OAUTH_0713,
        timeout: codes::STS_OAUTH_0714,
        network: codes::STS_OAUTH_0715,
        status_400: codes::STS_OAUTH_0716,
        status: codes::STS_OAUTH_0636,
        deferred: codes::STS_OAUTH_0717,
        stale: codes::STS_OAUTH_0718,
        summary: codes::STS_OAUTH_0719,
        sweep_failed: codes::STS_OAUTH_0752,
        retry: codes::STS_OAUTH_0753,
    },
    dead_letter_hint: "Dead letters are listed on /admin/deliveries and \
                       retried from there.",
};

/// `oauth2.ciba-sweep`: the queue's sweep and the requests' own.
pub const SWEEP: SweepJob = SweepJob {
    id: "oauth2.ciba-sweep",
    title: "CIBA sweep",
    describe: "Attempts every CIBA ping and push that is due, dead-letters \
               one still pending past oauth2.cibaNotifyRetentionS, expires \
               backchannel authentication requests nobody answered in time, \
               and drops what finished more than an hour ago.",
    owner: "oauth-oidc/ciba.ts",
    every: "oauth2.cibaSweepS",
};

fn text(row: &Json, member: &str) -> String {
    crate::js::string_of(row.get(member))
}

/// `cibaPushTokens(record)`: the token response an approved push carries, or
/// why there is none.
pub trait PushTokens: Send + Sync {
    fn push_tokens<'a>(
        &'a self,
        record: &'a Json,
    ) -> Awaited<'a, Result<Json, String>>;
}

/// What the queue asks of CIBA.
pub struct CibaHooks {
    pub clients: Arc<dyn Clients>,
    pub effects: Arc<dyn AppEffects>,
    pub requests: Arc<CibaRequests>,
}

impl Hooks for CibaHooks {
    fn prepare<'a>(
        &'a self,
        row: &'a Json,
    ) -> BoxFuture<'a, Result<Prepared, Unprepared>> {
        Box::pin(async move {
            Ok(Prepared {
                content_type: "application/json",
                body: row["body"].to_string().into_bytes(),
                headers: vec![(
                    "authorization",
                    format!("Bearer {}", text(row, "token")),
                )],
                patch: json!({}),
            })
        })
    }

    /// `audited(row, state, code, why)`: one row for a delivery that ended.
    fn finished(
        &self,
        row: &Json,
        state: &str,
        code: Option<ErrorCode>,
        why: &str,
    ) {
        let (mode, client) = (text(row, "mode"), text(row, "clientId"));
        let request = text(row, "authReqId");
        let sent = state == "sent";
        let summary = if sent {
            format!(
                "the CIBA {mode} for request {request} was accepted by \
                 {client} (HTTP {})",
                text(row, "status")
            )
        } else {
            format!(
                "the CIBA {mode} for request {request} was not delivered to \
                 {client} and is a dead letter: {why}"
            )
        };
        let told = json!({
            "action": "oauth2.ciba.notify",
            "outcome": if sent { "success" } else { "error" },
            "summarised": true,
            "actor": text(row, "username"),
            "protocol": "OAuth 2.0 / OIDC",
            "channel": "internal",
            "target": client,
            "summary": summary,
            "detail": { "delivery": row["id"], "authReqId": request,
                        "uri": row["uri"],
                        "attempts": text(row, "attempts"), "state": state },
        });
        match code.filter(|_| !sent) {
            Some(code) => self.effects.failure(code, &told),
            None => self.effects.audit(&told),
        }
    }

    fn on_retry(&self, row: &Json) -> Result<Json, String> {
        let client = text(row, "clientId");
        let endpoint = text(&self.clients.ciba_of(&client), "endpoint");
        if endpoint.is_empty() {
            return Err(format!(
                "{client} has no backchannel_client_notification_endpoint \
                 now, so a retry would fail the same way."
            ));
        }
        Ok(json!({ "uri": endpoint }))
    }

    fn view(&self, row: &Json) -> Json {
        json!({ "authReqId": row["authReqId"], "mode": row["mode"],
                "username": text(row, "username") })
    }

    fn search_text(&self, row: &Json) -> String {
        format!("{} {}", text(row, "authReqId"), text(row, "mode"))
    }

    fn sweep_realm(&self) -> Json {
        self.requests.sweep()
    }
}

/// The notices of [`CibaRequests`], on the queue.
pub struct QueuedNotices {
    pub queue: Arc<Deliveries>,
    /// The token endpoint, which is made after the requests it redeems.
    pub tokens: OnceLock<Arc<dyn PushTokens>>,
}

impl QueuedNotices {
    /// `queue(record, body)`. The row names the request by its digest: the
    /// `auth_req_id` is in the body alone, and leaves with it (#614).
    fn put(&self, record: &Json, body: Json) {
        let queued = self.queue.queue(&json!({
            "authReqId": record["key"], "clientId": record["clientId"],
            "mode": record["mode"], "uri": record["notificationEndpoint"],
            "token": record["notificationToken"],
            "username": text(record, "username"), "body": body,
        }));
        match queued {
            Ok(row) => self.queue.dispatch(&text(&row, "id")),
            Err(why) => tracing::error!(
                "{}ciba: a notification to \"{}\" could not be queued: {why}",
                sts_core::log::tag(codes::STS_OAUTH_0713),
                text(record, "clientId")
            ),
        }
    }

    async fn minted(&self, record: &Json) -> Result<Json, String> {
        match self.tokens.get() {
            Some(tokens) => tokens.push_tokens(record).await,
            None => Err("there is no token endpoint here".into()),
        }
    }
}

fn error(record: &Json, error: &str, description: &str) -> Json {
    json!({ "auth_req_id": record["authReqId"], "error": error,
            "error_description": description })
}

impl CibaNotices for QueuedNotices {
    fn answered<'a>(
        &'a self,
        requests: &'a CibaRequests,
        record: &'a Json,
    ) -> Awaited<'a, ()> {
        Box::pin(async move {
            let approved = record["state"] == "approved";
            if record["mode"] == "ping" {
                self.put(record, json!({ "auth_req_id": record["authReqId"] }));
            } else if !approved {
                self.put(
                    record,
                    error(
                        record,
                        "access_denied",
                        "The person denied the request.",
                    ),
                );
            } else {
                let body = match self.minted(record).await {
                    Ok(Json::Object(mut tokens)) => {
                        requests.pushed(record, true);
                        tokens.insert(
                            "auth_req_id".into(),
                            record["authReqId"].clone(),
                        );
                        Json::Object(tokens)
                    }
                    other => {
                        let why = match other {
                            Err(why) => why,
                            Ok(_) => "the answer was no token response".into(),
                        };
                        tracing::warn!(
                            "{}ciba: the tokens for an approved push to \
                             \"{}\" could not be minted: {why}",
                            sts_core::log::tag(codes::STS_OAUTH_0661),
                            text(record, "clientId")
                        );
                        requests.pushed(record, false);
                        error(
                            record,
                            "transaction_failed",
                            "The tokens could not be issued.",
                        )
                    }
                };
                self.put(record, body);
            }
            requests.forget_id(record);
        })
    }

    fn expired(&self, record: &Json) {
        self.put(
            record,
            error(
                record,
                "expired_token",
                "The person did not answer in time.",
            ),
        );
    }
}
