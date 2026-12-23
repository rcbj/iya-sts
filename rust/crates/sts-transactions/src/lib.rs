// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! TRANSACTION REPLAY PROTECTION (`common/transactions.ts`, #2447): an
//! operation the model marks runs once for each identifier a caller was
//! given for it. `common/CLAUDE.md`, *Transaction replay protection*, is the
//! design; the rows and the one statement that decides are
//! [`sts_store::transactions`]'s.
//!
//! * A door gives an identifier out with [`Transactions::create`], says what
//!   became of one with [`Transactions::status`] and takes one back with
//!   [`Transactions::revoke`].
//! * A door asks [`Transactions::enforce`] before a marked operation, after
//!   every check that could still refuse the request: a refused request
//!   spends nothing. `Ok` is the only leave to run it.
//! * [`exchange::settled`], around the whole service, records what became of
//!   it.
//!
//! **A REDEMPTION STANDS WHEN THE ACT IS ROLLED BACK**, with units of work
//! and without: it is written by itself, before the act, and the row then
//! says FAILED. So does Node's. The caller asks for another identifier.
//!
//! **"Unavailable" means the registry could not be asked**, and an
//! identifier nobody issued is unknown (#2482). Both refuse.
//!
//! **Only hashes are kept**, and nothing here logs or records an identifier
//! or a status handle: an audit row's target is the hash.

#![forbid(unsafe_code)]

mod budget;
pub mod exchange;
pub mod jobs;
pub mod memory;

use std::sync::{Arc, Mutex, PoisonError};

use axum::http::HeaderMap;
use serde_json::{json, Value as Json};
use sts_audit::AuditLog;
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::realm;
use sts_core::settings::Settings;
use sts_core::unit;
use sts_core::windows::SharedWindows;
use sts_crypto::jws_alg::Hash;
use sts_store::transactions::{Bound, TransactionRow, TransactionRows};
use sts_store::{Driver, StoreError};

use crate::budget::Budget;
use crate::exchange::{Ending, Won};
use crate::memory::{Memory, Retention};

/// The header an identifier is presented in.
pub const TRANSACTION_HEADER: &str = "iya-transaction-id";

/// `ID_BYTES`: an identifier and a status handle, 256 bits each.
const ID_BYTES: usize = 32;
/// `REDEMPTION_BYTES`.
const REDEMPTION_BYTES: usize = 16;
/// An identifier's length, as 32 bytes are in base64url.
const ID_LENGTH: usize = 43;
/// `REDRAWS`.
const REDRAWS: usize = 3;
/// `CONCURRENT_MS`: a second presentation this soon was sent beside the
/// first.
const CONCURRENT_MS: i64 = 2000;
/// `UNAVAILABLE_WINDOW_MS`.
const QUIET: std::time::Duration = std::time::Duration::from_secs(60);
/// The shortest lifetime an identifier is given, in seconds.
const SHORTEST_S: i64 = 60;

/// `LIMITS`, in UTF-16 units as Node counts a string.
const REALM_LIMIT: usize = 64;
const CLIENT_LIMIT: usize = 128;
const SUBJECT_LIMIT: usize = 256;
const SESSION_LIMIT: usize = 128;
const OPERATION_LIMIT: usize = 256;
const RESOURCE_LIMIT: usize = 256;

const NOT_STARTED: &str = "That operation cannot be started.";
const UNREACHED: &str = "The transaction registry could not be reached.";
const UNREACHED_AGAIN: &str =
    "The transaction registry could not be reached. Try again.";
const UNREACHED_SAME: &str =
    "The transaction registry could not be reached. Try the same identifier \
     again.";
const USED: &str =
    "This transaction was already used. It cannot be used again.";

/// Who a door says is asking.
#[derive(Clone, Debug, Default)]
pub struct Caller {
    pub sub: String,
    /// The realm that issued the token, or the session's.
    pub realm: String,
    pub client_id: String,
    pub scopes: Vec<String>,
    /// The access token's id, from which its sign-on session is looked up.
    pub jti: String,
    /// The sign-on session itself, from a door that reads a cookie and no
    /// token. A door that takes a token leaves it empty.
    pub sid: String,
    /// An application, or a service account: a token with no session, which
    /// is bound by its own id instead (#2761).
    pub program: bool,
}

/// A marked operation about to run.
#[derive(Clone, Copy, Debug)]
pub struct Ask<'a> {
    /// The document the operation is one of: `management`, `account`,
    /// `authn`, `report`, `gnap`.
    pub document: &'a str,
    /// Its operation id.
    pub operation: &'a str,
    pub method: &'a str,
    pub headers: &'a HeaderMap,
    pub caller: Option<&'a Caller>,
}

/// A refusal of the registry's, in the words Node's has. The door sends it
/// in its own shape, marked with the code, which is never sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub status: u16,
    pub code: ErrorCode,
    /// The word a program reads (`transaction_replay`).
    pub error: &'static str,
    pub sentence: &'static str,
    pub www_authenticate: Option<String>,
    pub retry_after_s: Option<i64>,
}

impl Refusal {
    fn of(
        status: u16,
        code: ErrorCode,
        error: &'static str,
        sentence: &'static str,
    ) -> Refusal {
        Refusal {
            status,
            code,
            error,
            sentence,
            www_authenticate: None,
            retry_after_s: None,
        }
    }

    /// `{ ok, errors, error }`, which every door's body has in it.
    // Hot path (a value is built): no span.
    pub fn body(&self) -> Json {
        json!({ "ok": false, "errors": [self.sentence], "error": self.error })
    }

    /// The headers that go with it.
    // Hot path (a value is built): no span.
    pub fn headers(&self) -> Vec<(&'static str, String)> {
        let challenge = self.www_authenticate.clone();
        let wait = self.retry_after_s.map(|s| s.to_string());
        [("www-authenticate", challenge), ("retry-after", wait)]
            .into_iter()
            .filter_map(|(name, value)| Some((name, value?)))
            .collect()
    }
}

fn unauthenticated() -> Refusal {
    Refusal::of(
        401,
        codes::STS_TXN_0022,
        "transaction_unauthenticated",
        "Sign in is required.",
    )
}

fn not_started() -> Refusal {
    Refusal::of(
        403,
        codes::STS_TXN_0004,
        "transaction_forbidden",
        NOT_STARTED,
    )
}

fn unavailable(code: ErrorCode, sentence: &'static str) -> Refusal {
    Refusal::of(503, code, "transaction_unavailable", sentence)
}

/// How hard a realm enforces (`transactions.enforce`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Enforcement {
    On,
    Warn,
    Off,
}

/// What finds the sign-on session an access token was issued in.
pub trait TokenSessions: Send + Sync {
    /// `sessionIdOfJti()` in the realm that issued it; `''` for none.
    fn session_of(&self, realm: &str, jti: &str) -> String;
}

/// What the registry stands on.
pub struct Parts {
    /// The store, where the service has one.
    pub driver: Option<Arc<dyn Driver>>,
    pub settings: Arc<Settings>,
    pub windows: Arc<dyn SharedWindows>,
    pub sessions: Arc<dyn TokenSessions>,
    pub audit: Arc<AuditLog>,
    /// Milliseconds since the epoch, where this process's own clock is what
    /// counts: its own rows, and its own budgets. A test fixes it.
    pub now: Arc<dyn Fn() -> i64 + Send + Sync>,
}

/// No token register: nobody's token has a session.
struct NoSessions;

impl TokenSessions for NoSessions {
    fn session_of(&self, _realm: &str, _jti: &str) -> String {
        String::new()
    }
}

impl Parts {
    /// A process with no store and no token register: its rows are its own,
    /// and only a cookie's session or a program is given an identifier.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn alone(settings: Arc<Settings>) -> Parts {
        Parts {
            driver: None,
            settings: settings.clone(),
            windows: Arc::new(sts_core::windows::Unshared),
            sessions: Arc::new(NoSessions),
            audit: Arc::new(AuditLog::new(sts_audit::AuditPorts::local(
                settings,
            ))),
            now: Arc::new(now_ms),
        }
    }
}

/// Where the rows are.
enum Rows {
    Store(Arc<dyn Driver>),
    Here(Memory),
}

/// The registry's failures of the last minute: the first is said, the rest
/// are counted.
#[derive(Default)]
struct Quiet(Mutex<Option<u64>>);

/// The installation-wide transaction registry.
pub struct Transactions {
    rows: Rows,
    settings: Arc<Settings>,
    budget: Budget,
    sessions: Arc<dyn TokenSessions>,
    audit: Arc<AuditLog>,
    now: Arc<dyn Fn() -> i64 + Send + Sync>,
    quiet: Arc<Quiet>,
}

/// The process's clock.
// Hot path: no span.
pub fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

fn iso(at_ms: i64) -> String {
    chrono::DateTime::from_timestamp_millis(at_ms)
        .map(sts_core::time::iso)
        .unwrap_or_default()
}

/// `null` for a time that has not come.
fn time_or_null(at_ms: i64) -> Json {
    if at_ms > 0 {
        Json::from(iso(at_ms))
    } else {
        Json::Null
    }
}

fn hash(secret: &str) -> String {
    sts_crypto::b64::encode(&Hash::Sha256.digest(secret.as_bytes()))
}

fn draw(bytes: usize) -> Result<String, String> {
    sts_crypto::random::random_bytes(bytes)
        .map(|b| sts_crypto::b64::encode(&b))
        .map_err(|e| format!("no random bytes for an identifier: {}", e))
}

/// `ID_PATTERN`.
fn is_id(text: &str) -> bool {
    text.len() == ID_LENGTH
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// The identifier a request presents, `''` for none. Two of them are one
/// that is malformed, as Node joins them.
// Hot path: every marked operation; no span.
pub fn presented(headers: &HeaderMap) -> String {
    headers
        .get_all(TRANSACTION_HEADER)
        .iter()
        .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned())
        .collect::<Vec<_>>()
        .join(", ")
        .trim()
        .to_string()
}

fn text_of<'a>(body: &'a Json, name: &str) -> &'a str {
    body.get(name).and_then(Json::as_str).unwrap_or("")
}

/// The binding in an audit row: never the session, and nothing secret.
fn detail(bound: &Bound, redemption_id: &str) -> Json {
    let mut out = json!({
        "type": bound.kind, "realm": bound.realm,
        "clientId": bound.client_id, "operation": bound.operation,
    });
    if !redemption_id.is_empty() {
        out["redemptionId"] = json!(redemption_id);
    }
    out
}

fn owned(row: &TransactionRow, caller: &Caller) -> bool {
    row.redemption != "TOMBSTONE"
        && row.bound.realm == caller.realm
        && row.bound.client_id == caller.client_id
        && row.bound.subject == caller.sub
        && !caller.sub.is_empty()
}

/// `mismatch()`: the first of the binding that differs.
fn mismatch(row: &Bound, asked: &Bound) -> Option<&'static str> {
    [
        ("realm", row.realm == asked.realm),
        ("client", row.client_id == asked.client_id),
        ("subject", row.subject == asked.subject),
        ("session", row.session_id == asked.session_id),
        ("operation", row.operation == asked.operation),
        ("resource", row.resource == asked.resource),
    ]
    .into_iter()
    .find_map(|(field, same)| (!same).then_some(field))
}

impl Transactions {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(parts: Parts) -> Arc<Transactions> {
        // A database, and nothing else, is shared (`driver()`); an LDIF
        // store keeps no such row.
        let rows = match parts.driver.filter(|d| d.dialect().is_some()) {
            Some(driver) => Rows::Store(driver),
            None => {
                let settings = parts.settings.clone();
                Rows::Here(Memory::new(
                    parts.now.clone(),
                    Arc::new(move || {
                        let n = |key: &str| settings.value_of(key).as_int();
                        Retention {
                            body_ms: n("transactions.bodyRetentionS") * 1000,
                            tombstone_ms: n("transactions.tombstoneRetentionS")
                                * 1000,
                            tombstones: n("transactions.maxTombstones"),
                            pending_ms: n("transactions.pendingRetireS") * 1000,
                        }
                    }),
                ))
            }
        };
        Arc::new(Transactions {
            rows,
            settings: parts.settings,
            budget: Budget::new(parts.windows),
            sessions: parts.sessions,
            audit: parts.audit,
            now: parts.now,
            quiet: Arc::default(),
        })
    }

    fn rows(&self) -> Result<&dyn TransactionRows, StoreError> {
        match &self.rows {
            Rows::Here(memory) => Ok(memory),
            Rows::Store(driver) => driver.transactions().ok_or_else(|| {
                StoreError::new("the store has no transaction registry")
            }),
        }
    }

    /// Why the jobs have nothing to sweep here, or `''`.
    // Hot path: no span.
    pub(crate) fn why_no_sweep(&self) -> &'static str {
        match &self.rows {
            Rows::Store(_) => "",
            Rows::Here(_) => {
                "the transaction registry is not in a database here"
            }
        }
    }

    fn number(&self, key: &str) -> i64 {
        self.settings.value_of(key).as_int()
    }

    /// This realm's `transactions.enforce`. A value nobody chose is `on`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn enforcement(&self) -> Enforcement {
        match self.settings.value_of("transactions.enforce").as_str() {
            "warn" => Enforcement::Warn,
            "off" => Enforcement::Off,
            _ => Enforcement::On,
        }
    }

    // -----------------------------------------------------------------------
    // What a door asks for its caller.
    // -----------------------------------------------------------------------

    /// `create()`: one identifier for one operation of `document`. The
    /// caller must hold every one of `scopes`, which are what the operation
    /// itself takes. `Ok` is the answer's body, and the only time the
    /// identifier and its status handle are in clear.
    #[tracing::instrument(level = "debug", skip(self, caller, body))]
    pub async fn create(
        &self,
        document: &str,
        caller: Option<&Caller>,
        body: &Json,
        scopes: &[&str],
    ) -> Result<Json, Refusal> {
        let caller = caller.ok_or_else(unauthenticated)?;
        if caller.sub.is_empty() {
            return Err(not_started());
        }
        let operation = text_of(body, "operation");
        let kind = sts_core::transactions::declared(document, operation)
            .filter(|kind| *kind == text_of(body, "type"))
            .ok_or_else(not_started)?;
        if scopes.iter().any(|s| !caller.scopes.iter().any(|h| h == s)) {
            return Err(Refusal {
                www_authenticate: Some(format!(
                    "DPoP error=\"insufficient_scope\", scope=\"{}\"",
                    scopes.join(" ")
                )),
                ..Refusal::of(
                    403,
                    codes::STS_TXN_0004,
                    "insufficient_scope",
                    "The token does not allow that operation.",
                )
            });
        }
        // Refused rather than cut short: two subjects must never become one.
        let wide = [
            (caller.realm.as_str(), REALM_LIMIT),
            (&caller.client_id, CLIENT_LIMIT),
            (&caller.sub, SUBJECT_LIMIT),
            (operation, OPERATION_LIMIT),
            (text_of(body, "resource"), RESOURCE_LIMIT),
        ]
        .into_iter()
        .any(|(text, most)| text.encode_utf16().count() > most);
        let session_id = self.session_of(caller);
        if wide || session_id.is_empty() {
            return Err(not_started());
        }
        self.charge(caller).await?;
        let bound = Bound {
            kind: kind.to_string(),
            realm: self.realm_of(caller),
            client_id: caller.client_id.clone(),
            subject: caller.sub.clone(),
            session_id,
            operation: operation.to_string(),
            // No operation of the model binds a resource.
            resource: String::new(),
        };
        let down = |why: &dyn std::fmt::Display| {
            self.note_unavailable(&why.to_string());
            unavailable(codes::STS_TXN_0001, UNREACHED)
        };
        let rows = self.rows().map_err(|e| down(&e))?;
        // A CAPACITY, NOT A GUARD (#2482): two creates at the edge can both
        // pass. The budget above is what bounds a caller.
        let cap = self.number("transactions.maxLive");
        let live = rows
            .count_live(&bound.realm, cap)
            .await
            .map_err(|e| down(&e))?;
        if live >= cap {
            return Err(Refusal {
                retry_after_s: Some(60),
                ..unavailable(
                    codes::STS_TXN_0002,
                    "The transaction registry is full for this realm. Try \
                     again later.",
                )
            });
        }
        let ttl_ms = self.lifetime_s(body.get("ttlSeconds")) * 1000;
        for _ in 0..REDRAWS {
            let id = draw(ID_BYTES).map_err(|e| down(&e))?;
            let handle = draw(ID_BYTES).map_err(|e| down(&e))?;
            let id_hash = hash(&id);
            let inserted = rows
                .insert(&id_hash, &hash(&handle), &bound, ttl_ms)
                .await
                .map_err(|e| down(&e))?;
            if !inserted {
                continue;
            }
            let expires_at = rows
                .by_id(&id_hash)
                .await
                .map_err(|e| down(&e))?
                .map_or_else(|| (self.now)() + ttl_ms, |row| row.expires_at);
            self.record(json!({
                "action": "transaction.created", "outcome": "success",
                "channel": "http", "target": id_hash,
                "actor": bound.subject, "detail": detail(&bound, ""),
            }));
            return Ok(json!({
                "ok": true, "transactionId": id, "statusHandle": handle,
                "type": kind, "operation": operation,
                "expiresAt": iso(expires_at),
            }));
        }
        Err(unavailable(
            codes::STS_TXN_0006,
            "A transaction identifier could not be stored.",
        ))
    }

    /// `statusOf()`: what became of the identifier a status handle goes
    /// with. A handle that is somebody else's is one nobody was given.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn status(
        &self,
        caller: Option<&Caller>,
        body: &Json,
    ) -> Result<Json, Refusal> {
        let caller = caller.ok_or_else(unauthenticated)?;
        let unknown = || {
            Refusal::of(
                404,
                codes::STS_TXN_0017,
                "transaction_unknown",
                "No such transaction.",
            )
        };
        let handle = text_of(body, "statusHandle");
        if !is_id(handle) {
            return Err(unknown());
        }
        let row = self
            .row_of(&hash(handle))
            .await?
            .filter(|row| owned(row, caller))
            .ok_or_else(unknown)?;
        let or_null = |text: &str| {
            if text.is_empty() {
                Json::Null
            } else {
                Json::from(text)
            }
        };
        Ok(json!({
            "ok": true, "redemption": row.redemption,
            "outcome": or_null(&row.outcome), "type": row.bound.kind,
            "operation": row.bound.operation,
            "expiresAt": iso(row.expires_at),
            "redeemedAt": time_or_null(row.redeemed_at),
            "finishedAt": time_or_null(row.finished_at),
            "redemptionId": or_null(&row.redemption_id),
        }))
    }

    async fn row_of(
        &self,
        status_hash: &str,
    ) -> Result<Option<TransactionRow>, Refusal> {
        let read = match self.rows() {
            Ok(rows) => rows.by_status(status_hash).await,
            Err(e) => Err(e),
        };
        read.map_err(|e| {
            self.note_unavailable(&e.message);
            unavailable(codes::STS_TXN_0014, UNREACHED_AGAIN)
        })
    }

    /// `revoke()`: an identifier not used yet, taken back by the caller it
    /// was issued to. One that was used stays used.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn revoke(
        &self,
        caller: Option<&Caller>,
        body: &Json,
    ) -> Result<Json, Refusal> {
        let caller = caller.ok_or_else(unauthenticated)?;
        let refused = |status, error, sentence| {
            Refusal::of(status, codes::STS_TXN_0016, error, sentence)
        };
        let unknown =
            || refused(404, "transaction_unknown", "No such transaction.");
        let handle = text_of(body, "statusHandle");
        if !is_id(handle) {
            return Err(unknown());
        }
        let status_hash = hash(handle);
        let changed = match self.rows() {
            Ok(rows) => {
                rows.revoke(
                    &status_hash,
                    &caller.realm,
                    &caller.client_id,
                    &caller.sub,
                )
                .await
            }
            Err(e) => Err(e),
        };
        let changed = changed.map_err(|e| {
            self.note_unavailable(&e.message);
            unavailable(codes::STS_TXN_0014, UNREACHED_AGAIN)
        })?;
        if changed > 0 {
            // It is revoked, whether or not its row can be read back.
            let row = self.row_of(&status_hash).await.ok().flatten();
            let (target, said) = match &row {
                Some(row) => (&row.id_hash, detail(&row.bound, "")),
                None => (&status_hash, json!({ "realm": caller.realm })),
            };
            self.record(json!({
                "action": "transaction.revoked", "outcome": "success",
                "channel": "http", "target": target, "actor": caller.sub,
                "detail": said,
            }));
            return Ok(json!({ "ok": true }));
        }
        let row = self
            .row_of(&status_hash)
            .await?
            .filter(|row| owned(row, caller))
            .ok_or_else(unknown)?;
        Err(match row.redemption.as_str() {
            "REDEEMED" => {
                let mut said = detail(&row.bound, &row.redemption_id);
                if !row.outcome.is_empty() {
                    said["outcome"] = json!(row.outcome);
                }
                self.record(json!({
                    "action": "transaction.replay", "outcome": "refused",
                    "channel": "http", "target": row.id_hash,
                    "actor": row.bound.subject,
                    "errorCode": codes::STS_TXN_0016.as_str(),
                    "detail": said,
                }));
                refused(409, "transaction_replay", USED)
            }
            "EXPIRED" => refused(
                400,
                "transaction_expired",
                "This transaction has expired.",
            ),
            "REVOKED" => refused(
                400,
                "transaction_revoked",
                "This transaction was revoked.",
            ),
            _ => unavailable(codes::STS_TXN_0014, UNREACHED_AGAIN),
        })
    }

    // -----------------------------------------------------------------------
    // The check of a marked operation.
    // -----------------------------------------------------------------------

    /// `enforce()`: `Ok` and the operation may run, and nothing else lets it.
    /// Asked after everything that could still refuse the request, so that a
    /// refused one spends no identifier, and right before the act.
    #[tracing::instrument(
        level = "debug", skip_all,
        fields(document = ask.document, operation = ask.operation)
    )]
    pub async fn enforce(&self, ask: &Ask<'_>) -> Result<(), Refusal> {
        let declared =
            sts_core::transactions::declared(ask.document, ask.operation);
        let Some(kind) = declared else {
            return Ok(());
        };
        if ["GET", "HEAD", "OPTIONS"]
            .contains(&ask.method.to_ascii_uppercase().as_str())
        {
            return Err(Refusal::of(
                405,
                codes::STS_TXN_0015,
                "transaction_method",
                "This method cannot redeem a transaction.",
            ));
        }
        let id = presented(ask.headers);
        match self.enforcement() {
            Enforcement::Off => return Ok(()),
            Enforcement::Warn if id.is_empty() => {
                let who = ask.caller.map_or("", |c| c.sub.as_str());
                self.record(json!({
                    "action": "transaction.missing", "outcome": "success",
                    "channel": "http", "target": ask.operation,
                    "actor": who,
                    "errorCode": codes::STS_TXN_0027.as_str(),
                    "detail": { "operation": ask.operation,
                                "document": ask.document,
                                "enforce": "warn" },
                }));
                return Ok(());
            }
            Enforcement::Warn | Enforcement::On => {}
        }
        let caller = ask
            .caller
            .filter(|c| !c.sub.is_empty())
            .ok_or_else(unauthenticated)?;
        if id.is_empty() {
            return Err(Refusal::of(
                400,
                codes::STS_TXN_0007,
                "transaction_required",
                "This operation needs a transaction identifier.",
            ));
        }
        if !is_id(&id) {
            return Err(Refusal::of(
                400,
                codes::STS_TXN_0023,
                "transaction_malformed",
                "The transaction identifier is not valid.",
            ));
        }
        let asked = Bound {
            kind: kind.to_string(),
            realm: self.realm_of(caller),
            client_id: caller.client_id.clone(),
            subject: caller.sub.clone(),
            session_id: self.session_of(caller),
            operation: ask.operation.to_string(),
            resource: String::new(),
        };
        self.redeem(&hash(&id), &asked).await
    }

    async fn redeem(
        &self,
        id_hash: &str,
        asked: &Bound,
    ) -> Result<(), Refusal> {
        let down = |why: &str| {
            self.note_unavailable(why);
            self.refused("transaction.unavailable", id_hash, asked, &[]);
            unavailable(codes::STS_TXN_0014, UNREACHED_SAME)
        };
        // Nobody would say what became of it.
        if !exchange::is_open() {
            return Err(down("no exchange settles this request"));
        }
        let redemption_id = draw(REDEMPTION_BYTES).map_err(|e| down(&e))?;
        let redeemed = match self.rows() {
            Ok(rows) => rows.redeem(id_hash, asked, &redemption_id).await,
            Err(e) => Err(e),
        };
        if !redeemed.map_err(|e| down(&e.message))? {
            return Err(self.why_not(id_hash, asked).await);
        }
        self.record(json!({
            "action": "transaction.redeemed", "outcome": "success",
            "channel": "http", "target": id_hash, "actor": asked.subject,
            "detail": detail(asked, &redemption_id),
        }));
        exchange::note(Won {
            id_hash: id_hash.to_string(),
            redemption_id,
            realm: realm::current(),
            address: AuditLog::current_address(),
        });
        Ok(())
    }

    /// `classify()`: why an identifier did not redeem. The refusal is
    /// decided already; this names it.
    async fn why_not(&self, id_hash: &str, asked: &Bound) -> Refusal {
        let read = match self.rows() {
            Ok(rows) => rows.by_id(id_hash).await,
            Err(e) => Err(e),
        };
        let row = match read {
            Ok(row) => row,
            Err(e) => {
                self.note_unavailable(&e.message);
                return unavailable(codes::STS_TXN_0014, UNREACHED_SAME);
            }
        };
        let refuse = |action: &str, refusal: Refusal, more: &[(&str, Json)]| {
            self.refused_as(action, refusal.code, id_hash, asked, more);
            refusal
        };
        let context = |status, code, error, sentence, more: &[(&str, Json)]| {
            refuse(
                "transaction.context",
                Refusal::of(status, code, error, sentence),
                more,
            )
        };
        let replay = |concurrent: bool| {
            refuse(
                "transaction.replay",
                Refusal::of(
                    409,
                    codes::STS_TXN_0010,
                    "transaction_replay",
                    USED,
                ),
                &[("concurrent", json!(concurrent))],
            )
        };
        let Some(row) = row else {
            return refuse(
                "transaction.unknown",
                Refusal::of(
                    400,
                    codes::STS_TXN_0008,
                    "transaction_unknown",
                    "No such transaction.",
                ),
                &[],
            );
        };
        // A tombstone has no binding left to compare, and was used.
        if row.redemption == "TOMBSTONE" {
            return replay(false);
        }
        if row.bound.kind != asked.kind {
            return context(
                403,
                codes::STS_TXN_0013,
                "transaction_type",
                "This transaction is the wrong kind.",
                &[("field", json!("type"))],
            );
        }
        if let Some(field) = mismatch(&row.bound, asked) {
            return context(
                403,
                codes::STS_TXN_0012,
                "transaction_context",
                "This transaction is for a different operation.",
                &[("field", json!(field))],
            );
        }
        match row.redemption.as_str() {
            "REVOKED" => context(
                400,
                codes::STS_TXN_0011,
                "transaction_revoked",
                "This transaction was revoked.",
                &[],
            ),
            "REDEEMED" => replay(
                row.redeemed_at > 0
                    && (row.db_now - row.redeemed_at).abs() <= CONCURRENT_MS,
            ),
            "ISSUED" if row.expires_at > row.db_now => {
                self.note_unavailable("an issued row did not redeem");
                refuse(
                    "transaction.unavailable",
                    unavailable(codes::STS_TXN_0014, UNREACHED_SAME),
                    &[],
                )
            }
            "ISSUED" | "EXPIRED" => context(
                400,
                codes::STS_TXN_0009,
                "transaction_expired",
                "This transaction has expired.",
                &[],
            ),
            _ => refuse(
                "transaction.unavailable",
                unavailable(codes::STS_TXN_0014, UNREACHED_SAME),
                &[],
            ),
        }
    }

    // -----------------------------------------------------------------------
    // What became of it.
    // -----------------------------------------------------------------------

    /// Settles a redemption beside the answer, in the operation's realm. It
    /// is no part of the request, which has ended.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn settle_later(self: &Arc<Self>, won: Won, ending: Ending) {
        if tokio::runtime::Handle::try_current().is_err() {
            // The runtime is gone, and the retire job is what is left.
            tracing::error!(
                "{}the transaction outcome could not be written: the \
                 runtime has stopped.",
                tag(codes::STS_TXN_0018)
            );
            return;
        }
        let registry = self.clone();
        let (at, address) = (won.realm.clone(), won.address.clone());
        drop(unit::background(
            "what became of a transaction, once its answer has gone",
            realm::run(
                at,
                AuditLog::scope_source(address, async move {
                    registry.settle(&won, ending).await;
                }),
            ),
        ));
    }

    async fn settle(&self, won: &Won, ending: Ending) {
        let outcome = match ending {
            Ending::Answered { status, .. } if (200..300).contains(&status) => {
                "COMPLETED"
            }
            Ending::Answered { .. } => "FAILED",
            Ending::Closed => "UNKNOWN",
        };
        let written = match self.rows() {
            Ok(rows) => {
                rows.settle(&won.id_hash, &won.redemption_id, outcome).await
            }
            Err(e) => Err(e),
        };
        let mut said =
            json!({ "outcome": outcome, "redemptionId": won.redemption_id });
        match written {
            Err(e) => return self.settle_failed(won, said, &e.message),
            Ok(0) => return self.settled_before(won, said).await,
            Ok(_) => {}
        }
        // THE OPERATION'S OWN ROW CARRIES ITS CODE; this one says what
        // became of the identifier, and a refused act is not counted twice.
        let (action, how, code) = match ending {
            Ending::Closed => {
                said["reason"] =
                    json!("connection closed before the response finished");
                ("transaction.retired", "error", codes::STS_TXN_0026.as_str())
            }
            Ending::Answered { .. } if outcome == "COMPLETED" => {
                ("transaction.completed", "success", "")
            }
            Ending::Answered { status, code } => {
                said["status"] = json!(status);
                if let Some(code) = code {
                    said["operationErrorCode"] = json!(code.as_str());
                }
                let refused = (400..500).contains(&status);
                (
                    "transaction.failed",
                    if refused { "refused" } else { "error" },
                    "",
                )
            }
        };
        self.record(json!({
            "action": action, "outcome": how, "channel": "http",
            "target": won.id_hash, "errorCode": code, "detail": said,
        }));
    }

    /// Nothing was pending: somebody settled it (the retire job, for an
    /// answer that took that long), or nobody could.
    async fn settled_before(&self, won: &Won, said: Json) {
        let row = match self.rows() {
            Ok(rows) => rows.by_id(&won.id_hash).await,
            Err(e) => Err(e),
        };
        match row {
            Ok(Some(row))
                if row.redemption_id == won.redemption_id
                    && !["", "PENDING"].contains(&row.outcome.as_str()) => {}
            Ok(_) => self.settle_failed(
                won,
                said,
                "the outcome row was still pending",
            ),
            Err(e) => self.settle_failed(won, said, &e.message),
        }
    }

    fn settle_failed(&self, won: &Won, said: Json, why: &str) {
        tracing::error!(
            "{}the transaction outcome could not be written ({}): {}",
            tag(codes::STS_TXN_0018),
            text_of(&said, "outcome"),
            why
        );
        self.record(json!({
            "action": "transaction.failed", "outcome": "error",
            "channel": "http", "target": won.id_hash,
            "errorCode": codes::STS_TXN_0018.as_str(), "detail": said,
        }));
    }

    // -----------------------------------------------------------------------
    // The sweeps.
    // -----------------------------------------------------------------------

    fn swept(&self, done: Result<u64, StoreError>) -> Result<u64, String> {
        done.map_err(|e| {
            tracing::error!(
                "{}a transaction sweep failed: {}",
                tag(codes::STS_TXN_0019),
                e
            );
            e.message
        })
    }

    /// `expireNow()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn expire(&self) -> Result<u64, String> {
        let done = match self.rows() {
            Ok(rows) => rows.expire().await,
            Err(e) => Err(e),
        };
        let count = self.swept(done)?;
        if count > 0 {
            self.record(json!({
                "action": "transaction.expired", "outcome": "success",
                "channel": "internal", "target": "sts_transactions",
                "detail": { "count": count },
            }));
        }
        Ok(count)
    }

    /// `purgeBodiesNow()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn purge_bodies(&self) -> Result<u64, String> {
        let kept_ms = self.number("transactions.bodyRetentionS") * 1000;
        let done = match self.rows() {
            Ok(rows) => rows.purge_bodies(kept_ms).await,
            Err(e) => Err(e),
        };
        self.swept(done)
    }

    /// `purgeTombstonesNow()`: those past their time, then the oldest over
    /// the most that are kept.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn purge_tombstones(&self) -> Result<u64, String> {
        let kept_ms = self.number("transactions.tombstoneRetentionS") * 1000;
        let most = self.number("transactions.maxTombstones");
        let done = async {
            let rows = self.rows()?;
            let old = rows.purge_tombstones(kept_ms).await?;
            Ok(old + rows.trim_tombstones(most).await?)
        };
        self.swept(done.await)
    }

    /// `retirePending()`, after `transactions.pendingRetireS`: never less
    /// than two minutes nor more than a day.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn retire_pending(&self) -> Result<u64, String> {
        let older_s = self
            .number("transactions.pendingRetireS")
            .clamp(120, 86_400);
        let done = match self.rows() {
            Ok(rows) => rows.retire_pending(older_s * 1000).await,
            Err(e) => Err(e),
        };
        let count =
            done.map_err(|e| format!("{}{}", tag(codes::STS_TXN_0025), e))?;
        if count > 0 {
            self.record(json!({
                "action": "transaction.retired", "outcome": "success",
                "channel": "internal", "target": "sts_transactions",
                "detail": { "count": count, "olderThanSeconds": older_s },
            }));
        }
        Ok(count)
    }

    // -----------------------------------------------------------------------

    /// `sessionOf()`: what the identifier is held to. A cookie's session, a
    /// token's session, or a program's token itself; `''` is nobody's, and
    /// is given no identifier.
    fn session_of(&self, caller: &Caller) -> String {
        if !caller.sid.is_empty() {
            return caller.sid.clone();
        }
        if caller.jti.is_empty() {
            return String::new();
        }
        // IN THE REALM THAT ISSUED THE TOKEN, which for a service
        // administrator is not the realm the request is in.
        let sid = self
            .sessions
            .session_of(&self.realm_of(caller), &caller.jti);
        if !sid.is_empty() || !caller.program {
            return sid;
        }
        // The prefix keeps it from ever being a session's.
        let own = format!("token:{}", caller.jti);
        if own.encode_utf16().count() > SESSION_LIMIT {
            return String::new();
        }
        own
    }

    fn realm_of(&self, caller: &Caller) -> String {
        if caller.realm.is_empty() {
            realm::current_id()
        } else {
            caller.realm.clone()
        }
    }

    /// `ttlSeconds()`: what was asked, within what the settings allow.
    fn lifetime_s(&self, asked: Option<&Json>) -> i64 {
        asked
            .and_then(Json::as_f64)
            .filter(|n| n.is_finite())
            .map_or_else(
                || self.number("transactions.defaultTtlS"),
                |n| n.floor() as i64,
            )
            .max(SHORTEST_S)
            .min(self.number("transactions.maxTtlS"))
    }

    /// `chargeCreate()`. A cookie's caller is counted by its session: every
    /// browser nobody has signed in to shares one subject.
    async fn charge(&self, caller: &Caller) -> Result<(), Refusal> {
        let who = if caller.sid.is_empty() {
            caller.sub.clone()
        } else {
            format!("sid:{}", caller.sid)
        };
        let over = self
            .budget
            .over(
                &format!("{}|{}", caller.realm, who),
                self.number("transactions.createsPerSubject"),
                self.number("transactions.createWindowS"),
                (self.now)(),
            )
            .await;
        match over {
            None => Ok(()),
            Some(wait_s) => Err(Refusal {
                retry_after_s: Some(wait_s),
                ..Refusal::of(
                    429,
                    codes::STS_TXN_0005,
                    "transaction_rate",
                    "Too many transactions were created. Try again later.",
                )
            }),
        }
    }

    fn record(&self, event: Json) {
        if self.audit.audit(&event).is_none() {
            // The registry's answer stands.
            tracing::error!(
                "{}a transaction audit row could not be recorded.",
                tag(codes::STS_TXN_0019)
            );
        }
    }

    fn refused(
        &self,
        action: &str,
        id_hash: &str,
        asked: &Bound,
        more: &[(&str, Json)],
    ) {
        self.refused_as(action, codes::STS_TXN_0014, id_hash, asked, more);
    }

    fn refused_as(
        &self,
        action: &str,
        code: ErrorCode,
        id_hash: &str,
        asked: &Bound,
        more: &[(&str, Json)],
    ) {
        let mut said = detail(asked, "");
        for (name, value) in more {
            said[*name] = value.clone();
        }
        self.record(json!({
            "action": action, "outcome": "refused", "channel": "http",
            "target": id_hash, "actor": asked.subject,
            "errorCode": code.as_str(), "detail": said,
        }));
    }

    /// `noteUnavailable()`: a registry that cannot be asked refuses every
    /// marked operation, so the first refusal of a minute is said and the
    /// rest are counted, and said once.
    fn note_unavailable(&self, why: &str) {
        {
            let mut quiet =
                self.quiet.0.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(more) = quiet.as_mut() {
                *more += 1;
                return;
            }
            *quiet = Some(0);
        }
        tracing::error!(
            "{}the transaction registry could not be asked: {}. Further \
             refusals in the next minute are counted.",
            tag(codes::STS_TXN_0014),
            why
        );
        let said = |audit: &AuditLog, count: u64| {
            let row = audit.audit(&json!({
                "action": "transaction.unavailable", "outcome": "refused",
                "channel": "http", "target": "sts_transactions",
                "errorCode": codes::STS_TXN_0014.as_str(),
                "detail": { "count": count },
            }));
            if row.is_none() {
                tracing::error!(
                    "{}a transaction audit row could not be recorded.",
                    tag(codes::STS_TXN_0019)
                );
            }
        };
        said(&self.audit, 1);
        let (quiet, audit) = (self.quiet.clone(), self.audit.clone());
        drop(unit::background(
            "the count of a minute's refusals, said once at its end",
            realm::run(realm::current(), async move {
                tokio::time::sleep(QUIET).await;
                let more = quiet
                    .0
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .take()
                    .unwrap_or(0);
                if more > 0 {
                    tracing::error!(
                        "{}the transaction registry could not be asked: {} \
                         more refusal(s) in the last minute.",
                        tag(codes::STS_TXN_0014),
                        more
                    );
                    said(&audit, more);
                }
            }),
        ));
    }
}
