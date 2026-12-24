// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The queue of one kind: a row written, attempted, finished and listed.

use std::cmp::Ordering;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde_json::{json, Value as Json};
use sts_cluster::schedule::BoxFuture;
use sts_cluster::scheduler::{ClaimRefused, Claims, Realms};
use sts_core::errors::ErrorCode;
use sts_core::realm;
use sts_core::realm_lifecycle::ForgetsRealm;
use sts_core::realm_store::RealmMap;
use sts_core::settings::Settings;
use sts_core::unit;
use tokio::runtime::Handle;

use crate::row::{compare, forget_sent, fresh, num, number, text};

/// Why a delivery's outcome is no part of the operation that queued it.
const OF_ITSELF: &str = "what a delivery came to is true whatever becomes of \
                         the operation that queued it";

/// The settings a kind's numbers are read from, each at its use.
#[derive(Debug, Clone, Copy)]
pub struct SettingKeys {
    pub attempts: &'static str,
    pub timeout_ms: &'static str,
    pub backoff_ms: &'static str,
    /// `None`: twice the timeout.
    pub lease_ms: Option<&'static str>,
    pub retention_s: &'static str,
    pub max_rows: &'static str,
    pub concurrency: &'static str,
    pub summary_s: &'static str,
}

/// A kind's error codes, by what happened.
#[derive(Debug, Clone, Copy)]
pub struct Codes {
    pub outbound_off: ErrorCode,
    pub url: ErrorCode,
    pub internal: ErrorCode,
    pub unresolved: ErrorCode,
    pub redirect: ErrorCode,
    pub build: ErrorCode,
    pub timeout: ErrorCode,
    pub network: ErrorCode,
    pub status_400: ErrorCode,
    pub status: ErrorCode,
    pub deferred: ErrorCode,
    pub stale: ErrorCode,
    pub summary: ErrorCode,
    pub sweep_failed: ErrorCode,
    pub retry: ErrorCode,
}

/// What a kind is.
#[derive(Debug, Clone, Copy)]
pub struct Kind {
    /// For log lines: "CIBA notification".
    pub label: &'static str,
    pub attempt_scope: &'static str,
    pub settings: SettingKeys,
    pub codes: Codes,
    /// Where dead letters are listed, for the summary line.
    pub dead_letter_hint: &'static str,
}

/// A request ready to leave.
#[derive(Clone)]
pub struct Prepared {
    pub content_type: &'static str,
    pub body: Vec<u8>,
    pub headers: Vec<(&'static str, String)>,
    /// Fields written on the row before it is sent (a signed token).
    pub patch: Json,
}

/// Why a request could not be made: final, since making it again would
/// come to the same.
#[derive(Debug, Clone)]
pub struct Unprepared {
    /// The kind's `build` code where it has none of its own.
    pub code: Option<ErrorCode>,
    pub why: String,
}

/// How a request that got no answer failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum How {
    /// Outbound requests are turned off.
    Off,
    /// Not a URL this service dials, or nothing to verify it with.
    Url,
    /// The host may not be dialled.
    Host,
    Unresolved,
    Build,
    TimedOut,
    Network,
}

#[derive(Debug, Clone)]
pub struct Failed {
    pub how: How,
    pub why: String,
}

/// What came of a request: the status, or why there is none.
pub type Posted = Result<u16, Failed>;

/// The one door out, which judges the address, the certificate and the size.
pub trait Door: Send + Sync {
    fn post<'a>(
        &'a self,
        url: &'a str,
        request: &'a Prepared,
        timeout: Duration,
    ) -> BoxFuture<'a, Posted>;
}

/// `commitBeforeSending()`: until what this process has written is stored.
pub trait Commits: Send + Sync {
    fn stored(&self) -> BoxFuture<'_, Result<(), String>>;
}

/// What a kind does beside the queue. Only [`Hooks::prepare`] is owed.
pub trait Hooks: Send + Sync {
    fn prepare<'a>(
        &'a self,
        row: &'a Json,
    ) -> BoxFuture<'a, Result<Prepared, Unprepared>>;
    /// A delivery has ended, `sent` or `dead`: its audit row.
    fn finished(
        &self,
        row: &Json,
        state: &str,
        code: Option<ErrorCode>,
        why: &str,
    );
    /// Before an operator's retry: fields to refresh, or why it would fail
    /// the same way.
    fn on_retry(&self, row: &Json) -> Result<Json, String>;
    /// Members of the row the console is shown beside the queue's own.
    fn view(&self, row: &Json) -> Json;
    /// What a search looks at beside the queue's own.
    fn search_text(&self, row: &Json) -> String;
    /// The kind's own part of the sweep of the ambient realm.
    fn sweep_realm(&self) -> Json {
        json!({})
    }
}

/// What a queue stands on.
#[derive(Clone)]
pub struct Ports {
    pub settings: Arc<Settings>,
    pub claims: Arc<dyn Claims>,
    pub realms: Arc<dyn Realms>,
    pub door: Arc<dyn Door>,
    pub commits: Arc<dyn Commits>,
    pub now_ms: Arc<dyn Fn() -> f64 + Send + Sync>,
    /// An id nobody could guess, or why there is none.
    pub random_id: Arc<dyn Fn() -> Result<String, String> + Send + Sync>,
    /// This process's name on a row it is sending.
    pub holder: String,
}

/// What an attempt came to.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Attempted {
    /// Nothing pending under that id.
    Gone,
    /// It is not due before this instant.
    NotDue(f64),
    Elsewhere,
    /// The claim store could not be asked; the sweep tries again.
    Deferred,
    Sent,
    Dead,
    /// To be tried again at this instant.
    Retry(f64),
}

/// Why an operator's retry was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetryRefused {
    pub code: ErrorCode,
    pub message: String,
}

/// Which rows are listed.
#[derive(Debug, Clone, Default)]
pub struct Listed {
    /// '' for every state.
    pub state: String,
    pub since: f64,
    pub search: String,
}

/// What this process did in one realm since its last summary.
#[derive(Debug, Clone, Default)]
pub(crate) struct Tally {
    pub sent: u64,
    pub retried: u64,
    pub taken_over: u64,
    pub deferred: u64,
    pub dead: u64,
    pub by_code: std::collections::BTreeMap<&'static str, u64>,
}

/// One kind's queue.
pub struct Deliveries {
    pub(crate) kind: Kind,
    pub(crate) rows: RealmMap<Json>,
    pub(crate) hooks: Arc<dyn Hooks>,
    pub(crate) ports: Ports,
    // realm: forgotten with it (`ForgetsRealm`).
    pub(crate) tallies: Mutex<HashMap<String, Tally>>,
    // realm: forgotten with it (`ForgetsRealm`).
    pub(crate) summed_at: Mutex<HashMap<String, f64>>,
    /// For a thread that is none of the runtime's: a unit's effects run on
    /// whichever ends it, and an act of the management API on a crypto
    /// thread.
    runtime: Option<Handle>,
}

/// A judgement of a request's outcome (`classify()`).
struct Fault {
    code: ErrorCode,
    retry: bool,
    why: String,
}

// A retry delay inside one operation, and so not a job; the sweep takes up
// what a process that stops leaves.
async fn before_the_next_try(wait_ms: f64) {
    tokio::time::sleep(Duration::from_millis(wait_ms.max(0.0) as u64)).await;
}

fn put(row: &mut Json, fields: &Json) {
    if let (Some(row), Some(fields)) = (row.as_object_mut(), fields.as_object())
    {
        for (name, value) in fields {
            row.insert(name.clone(), value.clone());
        }
    }
}

/// What was counted in a realm that is removed is not said of one made
/// again under its name.
impl ForgetsRealm for Deliveries {
    #[tracing::instrument(level = "debug", skip(self))]
    fn forget_realm(&self, id: &str) {
        let mut tallies =
            self.tallies.lock().unwrap_or_else(PoisonError::into_inner);
        tallies.remove(id);
        drop(tallies);
        let mut summed = self
            .summed_at
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        summed.remove(id);
    }
}

impl Deliveries {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(
        kind: Kind,
        rows: RealmMap<Json>,
        hooks: Arc<dyn Hooks>,
        ports: Ports,
    ) -> Arc<Deliveries> {
        Arc::new(Deliveries {
            kind,
            rows,
            hooks,
            ports,
            tallies: Mutex::default(),
            summed_at: Mutex::default(),
            runtime: Handle::try_current().ok(),
        })
    }

    // Hot path (every read of a setting): no span.
    pub(crate) fn setting(&self, key: &str) -> f64 {
        self.ports.settings.value_of(key).as_int() as f64
    }

    // Hot path (every reading of the clock): no span.
    pub(crate) fn now(&self) -> f64 {
        (self.ports.now_ms)()
    }

    /// `leaseMs()`: always longer than the request it covers.
    fn lease_ms(&self) -> f64 {
        let timeout = self.setting(self.kind.settings.timeout_ms);
        self.kind
            .settings
            .lease_ms
            .map_or(2.0 * timeout, |key| self.setting(key))
            .max(timeout + 1000.0)
    }

    /// `writeRow(row)`: the row as written, or the newer one that stands.
    fn write(&self, mut row: Json) -> Json {
        let id = text(&row, "id").to_string();
        let now = self.now();
        let there = self.rows.update(&id, |held| {
            let at = now.max(num(held, "updatedAt") + 1.0);
            row["updatedAt"] = number(at);
            if compare(&row, held) != Ordering::Less {
                *held = row.clone();
            }
            held.clone()
        });
        there.unwrap_or_else(|| {
            row["updatedAt"] = number(now);
            self.rows.set(&id, row.clone());
            row
        })
    }

    /// `queue(fields)`: a delivery, pending and due now, in the ambient
    /// realm. It is attempted by [`Deliveries::dispatch`].
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn queue(&self, fields: &Json) -> Result<Json, String> {
        let mut row = fresh(self.now());
        put(&mut row, fields);
        row["id"] = json!((self.ports.random_id)()?);
        row["realm"] = json!(realm::current_id());
        Ok(self.write(row))
    }

    /// The delivery under this id, in the ambient realm.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn held(&self, id: &str) -> Option<Json> {
        self.rows.get(id)
    }

    /// A delivery under an id the kind derives from what it tells of, so
    /// that two processes telling of one thing write one row. The one that
    /// is there already stands.
    #[tracing::instrument(level = "debug", skip(self, fields))]
    pub fn queue_as(&self, id: &str, fields: &Json) -> Json {
        if let Some(there) = self.held(id) {
            return there;
        }
        let mut row = fresh(self.now());
        put(&mut row, fields);
        row["id"] = json!(id);
        row["realm"] = json!(realm::current_id());
        self.write(row)
    }

    /// A delivery that cannot be attempted at all is a dead letter at once.
    #[tracing::instrument(level = "debug", skip(self, row))]
    pub fn fail(&self, row: Json, code: ErrorCode, why: &str) -> Json {
        let id = text(&row, "id").to_string();
        self.finish(row.clone(), "dead", Some(code), why);
        self.held(&id).unwrap_or(row)
    }

    /// `dispatch(rows)`: attempts it, and again while it may be, after the
    /// commit of the operation around it and never without one.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn dispatch(self: &Arc<Self>, id: &str) {
        let (me, id) = (self.clone(), id.to_string());
        let here = Handle::try_current().ok();
        let Some(runtime) = here.or_else(|| self.runtime.clone()) else {
            tracing::debug!("deliveries: no runtime here; the sweep sends it.");
            return;
        };
        unit::after_commit(move || {
            let _in = runtime.enter();
            let task = realm::run(realm::current(), async move {
                me.until_it_ends(&id).await;
            });
            drop(unit::background(OF_ITSELF, task));
        });
    }

    async fn until_it_ends(&self, id: &str) {
        loop {
            match self.attempt(id).await {
                Attempted::Retry(at) | Attempted::NotDue(at) => {
                    // Never at once: a due time that has passed is an
                    // attempt somebody else has claimed.
                    before_the_next_try((at - self.now()).max(1.0)).await;
                }
                ended => {
                    tracing::debug!("deliveries: {id} came to {ended:?}.");
                    return;
                }
            }
        }
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn tally(
        &self,
        count: impl FnOnce(&mut Tally),
        code: Option<ErrorCode>,
    ) {
        let mut all =
            self.tallies.lock().unwrap_or_else(PoisonError::into_inner);
        let one = all.entry(realm::current_id()).or_default();
        count(one);
        if let Some(code) = code {
            *one.by_code.entry(code.as_str()).or_insert(0) += 1;
        }
    }

    /// `finish(row, state, code, why)`. What was sent goes with it (#614);
    /// a dead letter keeps it, for an operator's retry.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn finish(
        &self,
        mut row: Json,
        state: &str,
        code: Option<ErrorCode>,
        why: &str,
    ) {
        put(
            &mut row,
            &json!({ "state": state,
                     "errorCode": code.map_or("", ErrorCode::as_str),
                     "why": why, "finishedAt": number(self.now()),
                     "inFlight": 0, "nextAttemptAt": 0 }),
        );
        if state == "sent" {
            forget_sent(&mut row);
        }
        let written = self.write(row.clone());
        if written["state"] != row["state"]
            || written["fenceAt"] != row["fenceAt"]
            || written["generation"] != row["generation"]
        {
            tracing::debug!(
                "deliveries: a newer copy stands; its writer \
                             reports it."
            );
            return;
        }
        if state == "sent" {
            self.tally(|t| t.sent += 1, code);
        } else {
            self.tally(|t| t.dead += 1, code);
        }
        self.hooks.finished(&written, state, code, why);
    }

    /// `classify(result)`.
    fn fault(&self, posted: Posted) -> Option<Fault> {
        let codes = &self.kind.codes;
        let (code, retry, why) = match posted {
            Ok(status) => {
                let why = format!("it answered {status}");
                match status {
                    200..=299 => return None,
                    300..=399 => (
                        codes.redirect,
                        false,
                        format!(
                            "it answered {status}, a redirect, which is \
                                 not followed"
                        ),
                    ),
                    400 => (codes.status_400, false, why),
                    408 | 429 | 500.. => (codes.status, true, why),
                    _ => (codes.status, false, why),
                }
            }
            Err(Failed { how, why }) => match how {
                How::Off => (codes.outbound_off, false, why),
                How::Url => (codes.url, false, why),
                How::Host => (codes.internal, false, why),
                How::Unresolved => (codes.unresolved, false, why),
                How::Build => (codes.build, false, why),
                How::TimedOut => (codes.timeout, true, why),
                How::Network => (codes.network, true, why),
            },
        };
        Some(Fault { code, retry, why })
    }

    /// `attempt(realm, id)`, in the ambient realm: ONE attempt, by the one
    /// process that claims it.
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn attempt(&self, id: &str) -> Attempted {
        let Some(before) = self.pending(id) else {
            return Attempted::Gone;
        };
        let due = num(&before, "nextAttemptAt");
        if due > self.now() {
            return Attempted::NotDue(due);
        }
        let n = match num(&before, "inFlight") {
            0.0 => num(&before, "attempts") + 1.0,
            taken_up => taken_up,
        };
        let lease = self.lease_ms();
        let value = format!("{id}:{}:{n}", num(&before, "generation"));
        let claimed = self
            .ports
            .claims
            .claim(self.kind.attempt_scope, &value, &realm::current_id(), lease)
            .await;
        let fence = match claimed {
            Ok(claim) => number(claim.claimed_at),
            Err(ClaimRefused::Held) => return Attempted::Elsewhere,
            Err(ClaimRefused::Store(why)) => {
                tracing::debug!("deliveries: the claim store: {why}");
                self.tally(|t| t.deferred += 1, Some(self.kind.codes.deferred));
                return Attempted::Deferred;
            }
        };
        // Read again after the wait: somebody may have ended or retried it.
        let Some(mut row) = self
            .pending(id)
            .filter(|now| now["generation"] == before["generation"])
        else {
            return Attempted::Gone;
        };
        if num(&row, "inFlight") == n && num(&row, "fenceAt") > 0.0 {
            self.tally(|t| t.taken_over += 1, None);
        }
        let started = self.now();
        put(
            &mut row,
            &json!({ "inFlight": number(n), "fenceAt": fence,
                     "holder": self.ports.holder,
                     "lastAttemptAt": number(started),
                     "nextAttemptAt": number(started + lease) }),
        );
        let mut row = self.write(row);
        if row["fenceAt"] != fence || num(&row, "inFlight") != n {
            return Attempted::Elsewhere;
        }
        let prepared = match self.hooks.prepare(&row).await {
            Ok(prepared) => prepared,
            Err(no) => {
                if let Some(mut now) = self.still(id, &row) {
                    now["attempts"] = number(n);
                    let code = no.code.unwrap_or(self.kind.codes.build);
                    self.finish(now, "dead", Some(code), &no.why);
                }
                return Attempted::Dead;
            }
        };
        if prepared.patch.as_object().is_some_and(|p| !p.is_empty()) {
            put(&mut row, &prepared.patch);
            row = self.write(row);
        }
        let posted = match self.ports.commits.stored().await {
            Ok(()) => {
                let url = text(&row, "uri").to_string();
                let timeout = self.setting(self.kind.settings.timeout_ms);
                let timeout = Duration::from_millis(timeout.max(1.0) as u64);
                self.ports.door.post(&url, &prepared, timeout).await
            }
            // Nothing left: what it tells of may not be there tomorrow.
            Err(why) => Err(Failed {
                how: How::Network,
                why: format!("what was written before it is not stored: {why}"),
            }),
        };
        self.settle(id, &row, n, posted)
    }

    fn pending(&self, id: &str) -> Option<Json> {
        self.rows
            .get(id)
            .filter(|row| text(row, "state") == "pending")
    }

    /// The row as it is now, while the fence this process took stands.
    fn still(&self, id: &str, mine: &Json) -> Option<Json> {
        self.rows.get(id).filter(|now| {
            now["fenceAt"] == mine["fenceAt"]
                && now["generation"] == mine["generation"]
        })
    }

    fn settle(&self, id: &str, mine: &Json, n: f64, came: Posted) -> Attempted {
        let Some(mut row) = self.still(id, mine) else {
            tracing::debug!(
                "deliveries: {id} was taken over while it was \
                             sent; that process records it."
            );
            return Attempted::Elsewhere;
        };
        row["attempts"] = number(n);
        row["inFlight"] = json!(0);
        row["status"] = json!(*came.as_ref().unwrap_or(&0));
        let Some(fault) = self.fault(came) else {
            self.finish(row, "sent", None, "");
            return Attempted::Sent;
        };
        let most = self.setting(self.kind.settings.attempts).max(1.0);
        if !fault.retry || n >= most {
            let tried = if n > 1.0 {
                format!(" (after {n} attempts)")
            } else {
                String::new()
            };
            let why = format!("{}{tried}", fault.why);
            self.finish(row, "dead", Some(fault.code), &why);
            return Attempted::Dead;
        }
        let wait = self.setting(self.kind.settings.backoff_ms).max(0.0)
            * 2f64.powf(n - 1.0);
        put(
            &mut row,
            &json!({ "errorCode": fault.code.as_str(),
                     "why": format!("{} (attempt {n}; trying again)",
                                    fault.why),
                     "nextAttemptAt": number(self.now() + wait) }),
        );
        let written = self.write(row);
        self.tally(|t| t.retried += 1, None);
        Attempted::Retry(num(&written, "nextAttemptAt"))
    }

    /// `retry(id, actor, noun)`: a dead letter sent again, as a new
    /// generation of it.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn retry(
        self: &Arc<Self>,
        id: &str,
        actor: &str,
        noun: &str,
    ) -> Result<Json, RetryRefused> {
        let refused = |message: String| RetryRefused {
            code: self.kind.codes.retry,
            message,
        };
        let Some(mut row) = self.rows.get(id) else {
            return Err(refused(format!(
                "There is no {noun} delivery \"{id}\" in this realm; it may \
                 have been removed by retention."
            )));
        };
        if row["state"] != "dead" {
            return Err(refused(format!(
                "The delivery to {} is {}, not a dead letter; only a dead \
                 letter is retried by hand.",
                text(&row, "clientId"),
                text(&row, "state")
            )));
        }
        let patch = self.hooks.on_retry(&row).map_err(refused)?;
        put(&mut row, &patch);
        let by = if actor.is_empty() {
            "an administrator"
        } else {
            actor
        };
        let generation = num(&row, "generation") + 1.0;
        put(
            &mut row,
            &json!({ "state": "pending", "generation": number(generation),
                     "attempts": 0, "inFlight": 0, "fenceAt": 0,
                     "holder": "", "status": 0, "errorCode": "",
                     "why": format!("retried by {by}"),
                     "nextAttemptAt": number(self.now()),
                     "finishedAt": 0 }),
        );
        let written = self.write(row);
        self.dispatch(id);
        Ok(written)
    }

    /// `view(row)`: never a token or a body.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn view(&self, row: &Json) -> Json {
        let iso = |member: &str| match num(row, member) {
            0.0 => String::new(),
            ms => chrono::DateTime::from_timestamp_millis(ms as i64)
                .map(sts_core::time::iso)
                .unwrap_or_default(),
        };
        let mut out = json!({
            "id": row["id"], "realm": row["realm"],
            "clientId": row["clientId"], "uri": row["uri"],
            "state": row["state"], "generation": row["generation"],
            "attempts": row["attempts"],
            "inFlight": num(row, "inFlight") != 0.0,
            "holder": text(row, "holder"), "status": row["status"],
            "errorCode": row["errorCode"], "why": row["why"],
            "queuedAt": iso("queuedAt"),
            "nextAttemptAt": iso("nextAttemptAt"),
            "lastAttemptAt": iso("lastAttemptAt"),
            "finishedAt": iso("finishedAt")
        });
        put(&mut out, &self.hooks.view(row));
        out
    }

    /// `rows(options)`: this realm's, the latest first.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn rows(&self, asked: &Listed) -> Vec<Json> {
        let search = asked.search.to_lowercase();
        let mut out: Vec<Json> = self
            .rows
            .entries()
            .into_iter()
            .map(|(_, row)| row)
            .filter(|row| {
                (asked.state.is_empty() || row["state"] == asked.state)
                    && num(row, "queuedAt") >= asked.since
                    && (search.is_empty()
                        || [
                            text(row, "clientId"),
                            text(row, "uri"),
                            text(row, "errorCode"),
                            text(row, "id"),
                            &self.hooks.search_text(row),
                        ]
                        .join(" ")
                        .to_lowercase()
                        .contains(&search))
            })
            .collect();
        out.sort_by(|a, b| {
            num(b, "queuedAt")
                .total_cmp(&num(a, "queuedAt"))
                .then_with(|| text(a, "id").cmp(text(b, "id")))
        });
        out
    }

    /// `counts()`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn counts(&self) -> Json {
        let mut out = json!({ "pending": 0, "sent": 0, "dead": 0 });
        for (_, row) in self.rows.entries() {
            if let Some(n) = out.get(text(&row, "state")).and_then(Json::as_i64)
            {
                out[text(&row, "state")] = json!(n + 1);
            }
        }
        out
    }
}
