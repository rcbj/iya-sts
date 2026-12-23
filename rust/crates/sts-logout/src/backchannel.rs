// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! OpenID Connect Back-Channel Logout 1.0
//! (`oauth-oidc/backchannel_logout.ts`): a signed Logout Token posted to
//! each relying party of a session that ended, on the shared outbound queue
//! ([`sts_deliveries`]) in Node's store `oauth2.backchannelDeliveries`.
//!
//! 1. **It is triggered where a session ends** (`dropSession()` and
//!    `expireSession()` of `sts-authn`, through [`Backchannel`]), so every
//!    sign-out door sends it. Only a relying party forgotten on a session
//!    that stays is planned by the sign-out itself.
//! 2. **A delivery's id is derived** from the session, the client and when
//!    the client was first noted on it, so two processes that end one
//!    session write one row.
//! 3. **The deliveries are the unit's.** A sign-out that is undone tells
//!    nobody, and none leaves before the session's end is stored.
//! 4. **The token** is signed as the client's ID Token is and encrypted as
//!    it is, `iss` the issuer that ID Token named. One is made for each
//!    generation and sent again unchanged; signed again before a retry it
//!    would not outlive, it keeps its `jti`.

use std::sync::Arc;

use serde_json::{json, Map, Value};
use sts_audit::AuditLog;
use sts_authn::ports::Backchannel;
use sts_cluster::schedule::BoxFuture;
use sts_core::errors::{codes, ErrorCode};
use sts_core::settings::Settings;
use sts_deliveries::{
    Codes, Deliveries, Hooks, Kind, Listed, Prepared, RetryRefused,
    SettingKeys, SweepJob, Unprepared,
};
use sts_oauth::clients::Clients;
use sts_oauth::id_token::client_signature;
use sts_oauth::id_token_encryption::ClientEncryption;
use sts_oauth::token_endpoint::Signer;
use sts_registers::applications::checks::validation::backchannel_uri_problem;

use crate::document::note;
use crate::frontchannel::{esc, noted};
use crate::js::{number_or_zero, or_empty};
use crate::ports::BackchannelPort;

/// The store's handle, Node's.
pub const STORE: &str = "oauth2.backchannelDeliveries";
/// What an operator's retry calls one.
pub const NOUN: &str = "back-channel";

const EVENT: &str = "http://schemas.openid.net/event/backchannel-logout";
const TOKEN_TYPE: &str = "logout+jwt";
/// A token this close to its end is signed again (`EXPIRY_MARGIN_S`).
const MARGIN_S: i64 = 5;
const STATES: [&str; 3] = ["pending", "sent", "dead"];

pub const KIND: Kind = Kind {
    label: "back-channel logout",
    attempt_scope: "oauth2.backchannel-attempt",
    settings: SettingKeys {
        attempts: "oauth2.backchannelLogoutAttempts",
        timeout_ms: "oauth2.backchannelLogoutTimeoutMs",
        backoff_ms: "oauth2.backchannelLogoutBackoffMs",
        lease_ms: Some("oauth2.backchannelLogoutLeaseMs"),
        retention_s: "oauth2.backchannelLogoutRetentionS",
        max_rows: "oauth2.backchannelLogoutMaxRows",
        concurrency: "oauth2.backchannelLogoutConcurrency",
        summary_s: "oauth2.backchannelLogoutSummaryS",
    },
    codes: Codes {
        outbound_off: codes::STS_OAUTH_0532,
        url: codes::STS_OAUTH_0533,
        internal: codes::STS_OAUTH_0534,
        unresolved: codes::STS_OAUTH_0535,
        redirect: codes::STS_OAUTH_0540,
        build: codes::STS_OAUTH_0543,
        timeout: codes::STS_OAUTH_0538,
        network: codes::STS_OAUTH_0539,
        status_400: codes::STS_OAUTH_0536,
        status: codes::STS_OAUTH_0537,
        deferred: codes::STS_OAUTH_0547,
        stale: codes::STS_OAUTH_0548,
        summary: codes::STS_OAUTH_0545,
        sweep_failed: codes::STS_OAUTH_0549,
        retry: codes::STS_OAUTH_0550,
    },
    dead_letter_hint: "Dead letters are listed on /admin/logout and retried \
                       from there.",
};

pub const SWEEP: SweepJob = SweepJob {
    id: "oauth2.backchannel-logout-sweep",
    title: "Back-channel logout sweep",
    describe: "Sends every Logout Token delivery that is due — a retry \
               whose backoff has passed, a lease that lapsed, a row \
               restored after a restart — and dead-letters any still \
               pending past oauth2.backchannelLogoutRetentionS.",
    owner: "oauth-oidc/backchannel_logout.ts",
    every: "oauth2.backchannelLogoutSweepS",
};

/// What the queue asks of back-channel logout.
pub struct LogoutTokens {
    pub settings: Arc<Settings>,
    pub clients: Arc<dyn Clients>,
    pub signer: Arc<dyn Signer>,
    pub encryption: ClientEncryption,
    pub audit: Arc<AuditLog>,
    pub now_s: Arc<dyn Fn() -> i64 + Send + Sync>,
}

fn unprepared(code: ErrorCode, why: String) -> Unprepared {
    Unprepared {
        code: Some(code),
        why,
    }
}

impl LogoutTokens {
    /// `claimsFor(row)` (section 2.4).
    fn claims(&self, row: &Value) -> Result<Map<String, Value>, Unprepared> {
        let iat = (self.now_s)();
        let ttl = self
            .settings
            .value_of("oauth2.backchannelLogoutTokenTtlS")
            .as_int();
        let jti = match or_empty(row.get("jti")) {
            kept if !kept.is_empty() => kept,
            _ => sts_crypto::random::random_bytes(16)
                .map(|bytes| sts_crypto::b64::encode(&bytes))
                .map_err(|e| {
                    unprepared(codes::STS_OAUTH_0543, e.to_string())
                })?,
        };
        let mut claims = Map::new();
        for (name, value) in [
            ("iss", row["iss"].clone()),
            ("aud", row["clientId"].clone()),
            ("iat", json!(iat)),
            ("exp", json!(iat + ttl)),
            ("jti", json!(jti)),
            ("events", json!({ EVENT: {} })),
            ("sub", row["sub"].clone()),
            ("sid", row["sid"].clone()),
        ] {
            claims.insert(name.into(), value);
        }
        if or_empty(row.get("sub")).is_empty() {
            claims.shift_remove("sub");
        }
        Ok(claims)
    }

    /// `signedToken(row)`: what is written on the row before it is sent.
    async fn signed(&self, row: &Value) -> Result<Value, Unprepared> {
        let client = or_empty(row.get("clientId"));
        let registered = self.clients.client_config_of(&client);
        let alg = match or_empty(registered.get("id_token_signed_response_alg"))
        {
            alg if alg.is_empty() => "RS256".to_string(),
            alg => alg,
        };
        if alg == "none" {
            return Err(unprepared(
                codes::STS_OAUTH_0541,
                "this client registered id_token_signed_response_alg \
                 \"none\", and section 2.4 says a Logout Token MUST be signed"
                    .into(),
            ));
        }
        let claims = self.claims(row)?;
        let signed = client_signature(
            &self.settings,
            self.signer.as_ref(),
            &claims,
            TOKEN_TYPE,
            &alg,
            &registered,
        )
        .await
        .map_err(|why| {
            unprepared(
                codes::STS_OAUTH_0541,
                format!(
                    "the Logout Token could not be signed with {alg}: {why}"
                ),
            )
        })?;
        let made = self
            .encryption
            .protect(signed, &registered, TOKEN_TYPE)
            .await
            .map_err(|why| unprepared(codes::STS_OAUTH_0546, why))?;
        Ok(json!({ "token": made.token, "tokenExp": claims["exp"],
                   "jti": claims["jti"], "encrypted": made.encrypted }))
    }
}

fn form(token: &str) -> Vec<u8> {
    // A compact JWS or JWE is made of characters a form need not escape.
    format!("logout_token={token}").into_bytes()
}

impl Hooks for LogoutTokens {
    fn prepare<'a>(
        &'a self,
        row: &'a Value,
    ) -> BoxFuture<'a, Result<Prepared, Unprepared>> {
        Box::pin(async move {
            let held = or_empty(row.get("token"));
            let lasts = number_or_zero(row.get("tokenExp")) as i64 - MARGIN_S;
            let (token, patch) = if !held.is_empty() && lasts > (self.now_s)() {
                (held, json!({}))
            } else {
                let made = self.signed(row).await?;
                (or_empty(made.get("token")), made)
            };
            Ok(Prepared {
                content_type: "application/x-www-form-urlencoded",
                body: form(&token),
                headers: Vec::new(),
                patch,
            })
        })
    }

    /// `audited()`: one row for a delivery that ended.
    fn finished(
        &self,
        row: &Value,
        state: &str,
        code: Option<ErrorCode>,
        why: &str,
    ) {
        let said = |name: &str| or_empty(row.get(name));
        let (session, client) = (said("sessionId"), said("clientId"));
        let sent = state == "sent";
        let summary = if sent {
            format!(
                "a back-channel Logout Token for session {session} was \
                 accepted by {client} (HTTP {})",
                said("status")
            )
        } else {
            format!(
                "a back-channel Logout Token for session {session} was not \
                 delivered to {client} and is a dead letter: {why}"
            )
        };
        let encrypted = match said("encrypted") {
            none if none.is_empty() => "no".to_string(),
            by => by,
        };
        let told = json!({
            "action": "logout.backchannel",
            "outcome": if sent { "success" } else { "error" },
            "summarised": true,
            "actor": said("username"),
            "protocol": "OAuth 2.0 / OIDC",
            "channel": "internal",
            "target": client,
            "summary": summary,
            "detail": {
                "delivery": row["id"], "sessionId": session,
                "clientId": client, "uri": row["uri"],
                "attempts": said("attempts"),
                "generation": said("generation"),
                "status": said("status"), "state": state,
                "via": row["via"], "trigger": row["trigger"],
                "encrypted": encrypted,
            },
        });
        match code.filter(|_| !sent) {
            Some(code) => self.audit.failure(code.as_str(), &told),
            None => self.audit.audit(&told),
        };
    }

    /// `refreshForRetry()`: the client's address as it is now, since the
    /// usual reason to retry is having corrected it.
    fn on_retry(&self, row: &Value) -> Result<Value, String> {
        let client = or_empty(row.get("clientId"));
        let registered = self.clients.client_config_of(&client);
        let uri = or_empty(registered.get("backchannel_logout_uri"));
        let problem = if uri.is_empty() {
            Some("none is registered".to_string())
        } else {
            backchannel_uri_problem(&uri)
        };
        if let Some(problem) = problem {
            return Err(format!(
                "{client} has no usable backchannel_logout_uri now \
                 ({problem}), so a retry would fail the same way."
            ));
        }
        if or_empty(row.get("iss")).is_empty() {
            return Err(format!(
                "The session recorded no issuer for {client}, so no Logout \
                 Token can name the right iss; retrying cannot change that."
            ));
        }
        Ok(json!({
            "uri": uri,
            "sessionRequired":
                registered["backchannel_logout_session_required"] == true,
            "jti": "", "token": "", "tokenExp": 0, "encrypted": "",
        }))
    }

    fn view(&self, row: &Value) -> Value {
        let mut out = Map::new();
        for member in [
            "sessionId",
            "iss",
            "sub",
            "sid",
            "via",
            "trigger",
            "encrypted",
        ] {
            out.insert(member.into(), json!(or_empty(row.get(member))));
        }
        out.insert(
            "sessionRequired".into(),
            json!(row["sessionRequired"] == true),
        );
        Value::Object(out)
    }

    fn search_text(&self, row: &Value) -> String {
        format!(
            "{} {}",
            or_empty(row.get("sessionId")),
            or_empty(row.get("username"))
        )
    }
}

/// Which deliveries are listed.
#[derive(Debug, Clone, Default)]
pub struct Wanted {
    pub listed: Listed,
    /// `None` for every session's.
    pub sessions: Option<Vec<String>>,
}

/// The back channel.
pub struct BackChannel {
    pub settings: Arc<Settings>,
    pub clients: Arc<dyn Clients>,
    pub queue: Arc<Deliveries>,
    pub audit: Arc<AuditLog>,
    pub now_ms: Arc<dyn Fn() -> f64 + Send + Sync>,
}

impl BackChannel {
    fn on(&self, key: &str) -> bool {
        self.settings.value_of(key).as_bool()
    }

    /// `enabled()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn enabled(&self) -> bool {
        self.on("oauth2.backchannelLogout")
    }

    /// `deliveryIdFor()`.
    fn id_of(session: &str, client: &str, first: &Value) -> String {
        let first = number_or_zero(Some(first)) as i64;
        let of = format!("{session}\n{client}\n{first}");
        let digest = sts_crypto::jws_alg::Hash::Sha256.digest(of.as_bytes());
        let mut id = sts_crypto::b64::encode(&digest);
        id.truncate(22);
        id
    }

    /// `plan()` for one client of the session; `None` where it registered
    /// nowhere to be told.
    fn planned(
        &self,
        session: &Value,
        opts: &Value,
        client: &str,
        was: &Value,
    ) -> Option<Value> {
        let registered = self.clients.client_config_of(client);
        let uri = or_empty(registered.get("backchannel_logout_uri"));
        if uri.is_empty() {
            return None;
        }
        let sid = or_empty(session.get("id"));
        let id = Self::id_of(&sid, client, &was["first"]);
        if let Some(there) = self.queue.held(&id) {
            return Some(self.queue.view(&there));
        }
        let or = |value: Option<&Value>, other: &str| match or_empty(value) {
            none if none.is_empty() => other.to_string(),
            said => said,
        };
        let iss = or(was.get("iss"), &or_empty(opts.get("issuer")));
        let required = &registered["backchannel_logout_session_required"];
        let row = self.queue.queue_as(
            &id,
            &json!({
                "sessionId": sid, "clientId": client, "uri": uri,
                "sessionRequired": *required == true, "iss": iss,
                "sub": or_empty(session.pointer("/user/sub")), "sid": sid,
                "username": or_empty(session.pointer("/user/username")),
                "via": or(opts.get("via"), "a sign-out"),
                "trigger": or(opts.get("trigger"), "sign-out"),
                "jti": "", "token": "", "tokenExp": 0, "encrypted": "",
            }),
        );
        // Judged again when it is read, as the front channel's is.
        let row = if let Some(problem) = backchannel_uri_problem(&uri) {
            let code = codes::STS_OAUTH_0544;
            tracing::warn!(
                "{}back-channel logout: {client}'s stored \
                 backchannel_logout_uri is not sent a Logout Token, because \
                 it {problem}.",
                sts_core::log::tag(code)
            );
            self.queue.fail(
                row,
                code,
                &format!(
                    "the stored backchannel_logout_uri {problem}. Correct \
                     oauthBackchannelLogoutUri on its entry and retry."
                ),
            )
        } else if iss.is_empty() {
            self.queue.fail(
                row,
                codes::STS_OAUTH_0542,
                "the session did not record which issuer this client's ID \
                 Token came from, so a Logout Token naming the right iss \
                 cannot be built",
            )
        } else {
            row
        };
        Some(self.queue.view(&row))
    }

    /// `plan(session, options)`: a delivery for each relying party on the
    /// session that registered an address.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn plan(&self, session: &Value, opts: &Value) -> Vec<Value> {
        if !session.is_object() || !self.enabled() {
            return Vec::new();
        }
        let wanted = opts["clients"].as_array();
        noted(session)
            .iter()
            .filter(|(client, _)| {
                wanted.is_none_or(|all| {
                    all.iter().any(|one| one == client.as_str())
                })
            })
            .filter_map(|(client, was)| {
                self.planned(session, opts, client, was)
            })
            .collect()
    }

    /// `dispatch(rows)`: each still pending is sent after the commit.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn dispatch(&self, rows: &[Value]) {
        for row in rows.iter().filter(|row| row["state"] == "pending") {
            self.queue.dispatch(&or_empty(row.get("id")));
        }
    }

    /// `list(options)`: the latest first.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn list(&self, asked: &Wanted) -> Vec<Value> {
        self.queue
            .rows(&asked.listed)
            .iter()
            .filter(|row| {
                asked.sessions.as_ref().is_none_or(|ids| {
                    ids.contains(&or_empty(row.get("sessionId")))
                })
            })
            .map(|row| self.queue.view(row))
            .collect()
    }

    /// `deliveriesFor(ids, since)`: the oldest first.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn deliveries_for(&self, ids: &[String], since: &Value) -> Vec<Value> {
        let mut rows = self.list(&Wanted {
            listed: Listed {
                since: number_or_zero(Some(since)),
                ..Listed::default()
            },
            sessions: Some(ids.to_vec()),
        });
        rows.reverse();
        rows
    }

    /// `retry(id, actor)`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn retry(&self, id: &str, actor: &str) -> Result<Value, RetryRefused> {
        let row = self.queue.retry(id, actor, NOUN)?;
        let said = |name: &str| or_empty(row.get(name));
        let (session, client) = (said("sessionId"), said("clientId"));
        self.audit.audit(&json!({
            "action": "logout.backchannel.retry", "actor": actor,
            "protocol": "OAuth 2.0 / OIDC", "channel": "http",
            "target": client,
            "summary": format!(
                "a dead back-channel Logout Token delivery for session \
                 {session} to {client} was retried (generation {})",
                said("generation")
            ),
            "detail": { "delivery": row["id"], "sessionId": session,
                        "uri": row["uri"] },
        }));
        Ok(json!({
            "ok": true, "row": self.queue.view(&row),
            "message": format!(
                "The delivery to {client} was queued again with a new Logout \
                 Token; it is sent after this answer, and the list shows \
                 where it got to."
            ),
        }))
    }

    /// `render(rows)`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn render(&self, rows: &[Value]) -> String {
        if rows.is_empty() {
            return String::new();
        }
        let mut body = String::new();
        for row in rows {
            let said = |name: &str| or_empty(row.get(name));
            let mut state = esc(&said("state"));
            let tried = number_or_zero(row.get("attempts"));
            if tried > 0.0 {
                let status = match number_or_zero(row.get("status")) {
                    0.0 => String::new(),
                    status => format!(", HTTP {status}"),
                };
                state.push_str(&format!(
                    " <span class=\"sub\">({tried} attempt{}{status})</span>",
                    if tried == 1.0 { "" } else { "s" }
                ));
            }
            let why = esc(&said("why"));
            if !why.is_empty() {
                state
                    .push_str(&format!("<br><span class=\"sub\">{why}</span>"));
            }
            body.push_str(&format!(
                "<tr><td><code>{}</code></td><td><code>{}</code></td>\
                 <td>{state}</td></tr>",
                esc(&said("clientId")),
                esc(&said("uri"))
            ));
        }
        format!(
            "<h2>Back-channel Logout Tokens</h2>{}<table><thead><tr>\
             <th>Client</th><th>backchannel_logout_uri</th><th>State</th>\
             </tr></thead><tbody>{body}</tbody></table>",
            note(
                "OpenID Connect Back-Channel Logout 1.0. Each relying party \
                 below registered a backchannel_logout_uri and is POSTed a \
                 signed Logout Token by this service, not by this browser. \
                 They go out AFTER this page was answered, so \
                 <code>pending</code> is the honest state here; a relying \
                 party that is down is tried again with backoff — by any \
                 node, across restarts — and one that never accepts becomes \
                 a dead letter an administrator can retry from \
                 <code>/admin/logout</code>."
            )
        )
    }

    /// `summarize(rows)`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn summarize(&self, rows: &[Value]) -> String {
        if rows.is_empty() {
            return String::new();
        }
        let of = |state: &str| {
            rows.iter().filter(|row| row["state"] == state).count()
        };
        let parts: Vec<String> = STATES
            .iter()
            .map(|state| (state, of(state)))
            .filter(|(_, count)| *count > 0)
            .map(|(state, count)| format!("{count} {state}"))
            .collect();
        format!(
            "{} back-channel Logout Token{} ({}){}.",
            rows.len(),
            if rows.len() == 1 { "" } else { "s" },
            parts.join(", "),
            if of("pending") > 0 {
                "; a pending one is sent after this answer, and \
                 /admin/logout shows where it got to"
            } else {
                ""
            }
        )
    }
}

impl Backchannel for BackChannel {
    fn on_expiry(&self) -> bool {
        self.enabled() && self.on("oauth2.backchannelLogoutOnExpiry")
    }

    fn plan(&self, session: &Value, opts: &Value) -> Value {
        Value::Array(BackChannel::plan(self, session, opts))
    }

    fn dispatch(&self, planned: &Value) {
        if let Value::Array(rows) = planned {
            BackChannel::dispatch(self, rows);
        }
    }
}

impl BackchannelPort for BackChannel {
    fn mark(&self) -> Value {
        json!((self.now_ms)() as i64)
    }

    fn plan(&self, session: &Value, opts: &Value) -> Vec<Value> {
        BackChannel::plan(self, session, opts)
    }

    fn dispatch(&self, planned: &[Value]) {
        BackChannel::dispatch(self, planned);
    }

    fn deliveries_for(&self, ids: &[String], mark: &Value) -> Vec<Value> {
        BackChannel::deliveries_for(self, ids, mark)
    }

    fn summarize(&self, rows: &[Value]) -> String {
        BackChannel::summarize(self, rows)
    }

    fn render(&self, rows: &[Value]) -> String {
        BackChannel::render(self, rows)
    }
}
