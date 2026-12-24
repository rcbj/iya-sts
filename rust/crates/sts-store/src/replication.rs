// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Several processes coordinated through one change log
//! (`persistence/persistence_replication.js`): STATE, not sockets.
//!
//! * **The log is the contract.** Every committed write leaves rows naming
//!   what changed (`directory` realm+key, `realms`, `appconfig`); every
//!   other process pulls the rows after the last it saw and re-reads what
//!   they name. The NOTIFY a commit sends only makes the pull prompt;
//!   losing it costs latency, never a change.
//! * **A sequence number can be invisible for a while** — taken by a
//!   transaction that has not committed yet — so a gap in a page is a HOLE,
//!   asked for again on every pull until it appears or ten minutes pass (a
//!   rolled-back transaction leaves one for ever, `STS-STORE-0049`). The
//!   watermark only moves past the oldest hole.
//! * **A process skips its own rows**, and a page names each (kind, realm,
//!   key) once: re-reading the store twice for one key in one page is the
//!   same answer twice.
//! * **One failed row does not stop the page** (`STS-STORE-0042`); a failed
//!   pull leaves this process serving its own copy, BEHIND until the next
//!   one succeeds (`STS-STORE-0038`).
//! * **A read barrier is a pull that STARTED after it was asked**
//!   (`syncNow()`): every row committed before the call is visible to that
//!   pull's snapshots, so when it finishes the reader is caught up; a pull
//!   already in flight is waited out and a new one run. Within
//!   SYNC_DEADLINE_MS, or the caller is told it did NOT catch up
//!   (STS-STORE-0039) — never answered as if it had (develop's 057998e08) —
//!   with where the latest pull's time went: reading pages, each kind's
//!   rows, each kind's prepare, the turns this runtime was yielded for, the
//!   remainder nothing timed, and the hole re-check.

use std::collections::{BTreeMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::{Duration, Instant};

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::order::{holding, Placed, Rank};

use crate::driver::{ChangeRow, Driver, StoreError, StoreResult};

/// Rows per page.
const PAGE: i64 = 500;
/// A hole older than this is a rolled-back transaction.
const HOLE_EXPIRE: Duration = Duration::from_secs(600);
const MAX_HOLES: usize = 10_000;
/// How long a read barrier waits for a pull that started after it
/// (`SYNC_DEADLINE_MS`).
const SYNC_DEADLINE: Duration = Duration::from_millis(4600);
/// How long one question of the log, or one row of it, may take before the
/// pull is given up and the next one begins where it began: a connection
/// nobody answers on would otherwise keep every later pull waiting.
const STALLED: Duration = Duration::from_secs(30);
/// Between two pulls that failed.
const PULL_AGAIN: Duration = Duration::from_millis(100);
/// How many pulls in a row may fail before a start gives up, and how long it
/// waits between two.
const FAILURES: usize = 3;
const FAILED_WAIT: Duration = Duration::from_millis(500);
/// Rows applied between two yields of the runtime (`APPLY_YIELD_EVERY`), and
/// the most that are applied in one run: a flush of this process waits for
/// one run.
const APPLY_YIELD_EVERY: usize = 25;

/// Where one pull's time went (`pullCost`): the parts add up to its
/// applying time, and what nothing timed is named as such.
#[derive(Clone, Debug)]
struct PullCost {
    started_at: Instant,
    query_ms: u64,
    apply_ms: u64,
    rows: u64,
    kinds: BTreeMap<String, u64>,
    kind_ms: BTreeMap<String, u64>,
    applying_since: Option<Instant>,
    current: Option<(String, String, Instant)>,
    prepare_ms: BTreeMap<String, u64>,
    preparing: Option<(String, Instant)>,
    turns: u64,
    turn_ms: u64,
    turn_max_ms: u64,
    turning: Option<Instant>,
    holes_ms: u64,
    holing: Option<Instant>,
}

fn ms_since(at: Instant) -> u64 {
    at.elapsed().as_millis() as u64
}

impl PullCost {
    fn new() -> PullCost {
        PullCost {
            started_at: Instant::now(),
            query_ms: 0,
            apply_ms: 0,
            rows: 0,
            kinds: BTreeMap::new(),
            kind_ms: BTreeMap::new(),
            applying_since: None,
            current: None,
            prepare_ms: BTreeMap::new(),
            preparing: None,
            turns: 0,
            turn_ms: 0,
            turn_max_ms: 0,
            turning: None,
            holes_ms: 0,
            holing: None,
        }
    }

    /// `pullCostText()`, after the 2026-11-14 split.
    fn text(&self, in_flight: bool) -> String {
        let mut rows_ms = 0;
        let kinds: Vec<String> = self
            .kinds
            .iter()
            .map(|(kind, n)| {
                let ms = self.kind_ms.get(kind).copied().unwrap_or(0)
                    + self
                        .current
                        .as_ref()
                        .filter(|c| &c.0 == kind)
                        .map_or(0, |c| ms_since(c.2));
                rows_ms += ms;
                format!("{}={}/{}ms", kind, n, ms)
            })
            .collect();
        let mut prepared_ms = 0;
        let mut names: Vec<String> = self.prepare_ms.keys().cloned().collect();
        if let Some((k, _)) = &self.preparing {
            if !self.prepare_ms.contains_key(k) {
                names.push(k.clone());
            }
        }
        let prepared: Vec<String> = names
            .iter()
            .map(|kind| {
                let ms = self.prepare_ms.get(kind).copied().unwrap_or(0)
                    + self
                        .preparing
                        .as_ref()
                        .filter(|p| &p.0 == kind)
                        .map_or(0, |p| ms_since(p.1));
                prepared_ms += ms;
                format!("{}={}ms", kind, ms)
            })
            .collect();
        let turning = self.turning.map_or(0, ms_since);
        let turn_ms = self.turn_ms + turning;
        let turn_max = self.turn_max_ms.max(turning);
        let apply_ms = self.apply_ms + self.applying_since.map_or(0, ms_since);
        let other = apply_ms.saturating_sub(rows_ms + prepared_ms + turn_ms);
        let holes = self.holes_ms + self.holing.map_or(0, ms_since);
        let mut out = format!(
            " The {} began {} ms ago: {} ms reading pages, {} ms applying {} row(s)",
            if in_flight { "pull in flight" } else { "latest pull" },
            ms_since(self.started_at),
            self.query_ms,
            apply_ms,
            self.rows
        );
        if !kinds.is_empty() {
            out.push_str(&format!(" (rows/time by kind: {})", kinds.join(",")));
        }
        out.push_str(&format!(
            "; of the applying, {} ms in the rows, {} ms preparing",
            rows_ms, prepared_ms
        ));
        if !prepared.is_empty() {
            out.push_str(&format!(" ({})", prepared.join(",")));
        }
        out.push_str(&format!(
            ", {} ms waiting for {} turn(s) of this thread's event loop (the longest {} ms: time other work on \
             this thread held it), {} ms otherwise",
            turn_ms, self.turns, turn_max, other
        ));
        if holes > 0 {
            out.push_str(&format!("; {} ms re-reading holes", holes));
        }
        if let Some((kind, key, since)) = &self.current {
            out.push_str(&format!(
                "; applying a \"{}\" row ({}) for {} ms",
                kind,
                key.chars().take(40).collect::<String>(),
                ms_since(*since)
            ));
        }
        if let Some((kind, since)) = &self.preparing {
            out.push_str(&format!(
                "; preparing \"{}\" rows for {} ms",
                kind,
                ms_since(*since)
            ));
        }
        if self.turning.is_some() {
            out.push_str(&format!(
                "; waiting for a turn of the event loop for {} ms",
                turning
            ));
        }
        out.push('.');
        out
    }
}

/// What a read barrier answers (`syncNow()`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Synced {
    pub caught_up: bool,
    pub applied: i64,
    pub target: i64,
    /// False where the store has no change log (nothing to coordinate).
    pub coordinating: bool,
}

/// Why what other processes committed is not here in time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Behind {
    /// The store could not be asked.
    Failed(String),
    /// It answers, and was still being read.
    Reading,
}

impl std::fmt::Display for Behind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Behind::Failed(why) => {
                write!(f, "what other nodes committed could not be read: {why}")
            }
            Behind::Reading => f.write_str(
                "what other nodes committed was still being read when the \
                 time was up",
            ),
        }
    }
}

/// What applies another process's change here.
pub trait Applier: Send + Sync {
    fn apply<'a>(
        &'a self,
        row: &'a ChangeRow,
    ) -> crate::driver::StoreFuture<'a, ()>;

    /// Reads ahead what a page of changes names, before any is applied.
    fn prefetch<'a>(
        &'a self,
        _rows: &'a [&'a ChangeRow],
    ) -> crate::driver::StoreFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }

    /// The rows of this kind are given to [`Applier::apply_run`] together
    /// with others of the same answer, as many as follow one another; `None`
    /// for a kind that is applied one row at a time.
    fn run_of(&self, _kind: &str) -> Option<&'static str> {
        None
    }

    /// Applies rows that follow one another: an answer for each, in their
    /// order. `Err` where NONE of them was applied: each is then given to
    /// [`Applier::apply`], so no row fails for another's sake.
    fn apply_run<'a>(
        &'a self,
        rows: &'a [&'a ChangeRow],
    ) -> crate::driver::StoreFuture<'a, Vec<StoreResult<()>>> {
        Box::pin(async move {
            let mut answers = Vec::with_capacity(rows.len());
            for row in rows {
                answers.push(self.apply(row).await);
            }
            Ok(answers)
        })
    }

    /// Forgets what [`Applier::prefetch`] read.
    fn end_prefetch(&self) {}
}

/// `asked`, where it is answered within [`STALLED`].
async fn in_time<T>(
    what: &str,
    asked: impl std::future::Future<Output = T>,
) -> Result<T, String> {
    let late = |_| format!("{what} did not answer in {} s", STALLED.as_secs());
    tokio::time::timeout(STALLED, asked).await.map_err(late)
}

/// Waits before the next pull; false where `deadline` comes first.
async fn rests(deadline: tokio::time::Instant) -> bool {
    let next = tokio::time::Instant::now() + PULL_AGAIN;
    tokio::time::sleep_until(next.min(deadline)).await;
    next < deadline
}

#[derive(Default)]
struct State {
    highest: i64,
    applied: i64,
    holes: BTreeMap<i64, Instant>,
    holes_abandoned: u64,
    pulls: u64,
    failures: u64,
    rows_applied: u64,
    last_error: String,
    /// Pulls begun, and the start number of the newest that finished.
    pulls_started: u64,
    last_completed_start_no: u64,
    in_flight: bool,
    cost: Option<PullCost>,
}

/// The change-log puller of one process.
pub struct Replication {
    driver: Arc<dyn Driver>,
    applier: Weak<dyn Applier>,
    state: Mutex<State>,
    running: tokio::sync::Mutex<()>,
}

impl Replication {
    /// A puller from `from`, the last sequence number this process has
    /// already seen (taken before its store was read).
    pub fn new(
        driver: Arc<dyn Driver>,
        applier: Weak<dyn Applier>,
        from: i64,
    ) -> Arc<Replication> {
        Arc::new(Replication {
            driver,
            applier,
            state: Mutex::new(State {
                highest: from,
                applied: from,
                ..State::default()
            }),
            running: tokio::sync::Mutex::new(()),
        })
    }

    fn state(&self) -> Placed<std::sync::MutexGuard<'_, State>> {
        let order = holding(Rank::Replication);
        let held = self.state.lock();
        Placed::new(held.unwrap_or_else(PoisonError::into_inner), order)
    }

    /// The last sequence number every row up to which is applied.
    pub fn applied(&self) -> i64 {
        self.state().applied
    }

    fn highest(&self) -> i64 {
        self.state().highest
    }

    /// Pulls and applies everything after the last row seen. One pull at a
    /// time: a pull asked for while one runs waits for it, then runs.
    pub async fn pull(&self) -> Result<i64, String> {
        let turn = self.running.lock().await;
        self.pull_in(turn).await
    }

    /// The same, unless one that began after pull number `need` has finished
    /// by the time it is this caller's turn: readers that wait together
    /// share one.
    async fn pull_past(&self, need: u64) -> Result<(), String> {
        let turn = self.running.lock().await;
        if self.state().last_completed_start_no > need {
            return Ok(());
        }
        self.pull_in(turn).await.map(|_| ())
    }

    async fn pull_in(
        &self,
        _turn: tokio::sync::MutexGuard<'_, ()>,
    ) -> Result<i64, String> {
        let Some(log) = self.driver.change_log() else {
            return Ok(0);
        };
        let start_no = {
            let mut st = self.state();
            st.pulls_started += 1;
            st.in_flight = true;
            st.cost = Some(PullCost::new());
            st.pulls_started
        };
        let result = async {
            loop {
                let highest = self.state().highest;
                let asked = Instant::now();
                let rows = in_time("the log", log.changes_since(highest, PAGE))
                    .await?
                    .map_err(|e| e.to_string())?;
                self.cost(|c| c.query_ms += ms_since(asked));
                if rows.is_empty() {
                    break;
                }
                {
                    let now = Instant::now();
                    let mut st = self.state();
                    let mut expect = highest + 1;
                    for row in &rows {
                        while expect < row.seq {
                            st.holes.entry(expect).or_insert(now);
                            expect += 1;
                        }
                        expect = row.seq + 1;
                    }
                }
                self.cost(|c| {
                    for row in &rows {
                        *c.kinds.entry(row.kind.clone()).or_default() += 1;
                    }
                    c.rows += rows.len() as u64;
                    c.applying_since = Some(Instant::now());
                });
                let applied = self.apply_rows(&rows, &log.origin()).await;
                self.cost(|c| {
                    if let Some(at) = c.applying_since.take() {
                        c.apply_ms += ms_since(at);
                    }
                });
                applied?;
                let full = rows.len() as i64 == PAGE;
                {
                    let mut st = self.state();
                    st.highest = rows.last().map_or(highest, |r| r.seq);
                    st.rows_applied += rows.len() as u64;
                }
                if !full {
                    break;
                }
            }
            self.cost(|c| c.holing = Some(Instant::now()));
            let holes = self.recheck_holes(log).await;
            self.cost(|c| {
                if let Some(at) = c.holing.take() {
                    c.holes_ms += ms_since(at);
                }
            });
            holes
        }
        .await;
        let mut st = self.state();
        st.in_flight = false;
        match result {
            Ok(()) => {
                st.pulls += 1;
                st.last_completed_start_no =
                    st.last_completed_start_no.max(start_no);
                st.last_error.clear();
                Ok(st.applied)
            }
            Err(e) => {
                st.failures += 1;
                st.last_error = e.clone();
                tracing::error!(
                    "{}persistence: could not apply another process's changes: {}. This process is serving its own \
                     copy and will retry; it is BEHIND until it succeeds.",
                    tag(codes::STS_STORE_0038),
                    e
                );
                Err(e)
            }
        }
    }

    async fn recheck_holes(
        &self,
        log: &dyn crate::driver::ChangeLog,
    ) -> Result<(), String> {
        let asked: Vec<i64> = self.state().holes.keys().copied().collect();
        if !asked.is_empty() {
            let found = in_time("the log", log.changes_at(asked))
                .await?
                .map_err(|e| e.to_string())?;
            self.apply_rows(&found, &log.origin()).await?;
            let mut st = self.state();
            for row in &found {
                st.holes.remove(&row.seq);
            }
            st.rows_applied += found.len() as u64;
        }
        let mut st = self.state();
        let now = Instant::now();
        let mut gone: Vec<i64> = st
            .holes
            .iter()
            .filter(|(_, at)| now - **at >= HOLE_EXPIRE)
            .map(|(s, _)| *s)
            .collect();
        let excess = st
            .holes
            .len()
            .saturating_sub(gone.len())
            .saturating_sub(MAX_HOLES);
        gone.extend(
            st.holes
                .keys()
                .filter(|s| !gone.contains(s))
                .take(excess)
                .copied()
                .collect::<Vec<_>>(),
        );
        if !gone.is_empty() {
            for s in &gone {
                st.holes.remove(s);
            }
            st.holes_abandoned += gone.len() as u64;
            tracing::warn!(
                "{}persistence: {} change-log sequence number(s) never became visible (the oldest was {}) and are no \
                 longer asked for; they were transactions that rolled back. {} hole(s) are still being asked for.",
                tag(codes::STS_STORE_0049),
                gone.len(),
                gone.iter().min().copied().unwrap_or(0),
                st.holes.len()
            );
        }
        st.applied = match st.holes.keys().next() {
            Some(oldest) => st.applied.max(oldest - 1),
            None => st.highest,
        };
        Ok(())
    }

    /// Applies a page: this process's own rows skipped, each (kind, realm,
    /// key) once, one failure not stopping the rest. `Err` where one never
    /// ended: the page is then read again, for none of it may be passed over.
    async fn apply_rows(
        &self,
        rows: &[ChangeRow],
        origin: &str,
    ) -> Result<(), String> {
        let Some(applier) = self.applier.upgrade() else {
            return Ok(());
        };
        let mut seen = HashSet::new();
        let mut wanted: Vec<&ChangeRow> = Vec::new();
        for row in rows.iter().rev() {
            if row.origin == origin {
                continue;
            }
            if seen.insert((
                row.kind.as_str(),
                row.realm.as_str(),
                row.key.as_str(),
            )) {
                wanted.push(row);
            }
        }
        wanted.reverse();
        // EACH KIND'S PREPARE, timed (`prepareMs`): Node prepares a page by
        // kind, so the time is said by kind here too.
        let mut kinds: Vec<&str> = Vec::new();
        for row in &wanted {
            if !kinds.contains(&row.kind.as_str()) {
                kinds.push(row.kind.as_str());
            }
        }
        for kind in kinds {
            let of_kind: Vec<&ChangeRow> =
                wanted.iter().copied().filter(|r| r.kind == kind).collect();
            let began = Instant::now();
            self.cost(|c| c.preparing = Some((kind.to_string(), began)));
            let read = in_time("reading ahead", applier.prefetch(&of_kind));
            let read = read.await.and_then(|r| r.map_err(|e| e.to_string()));
            if let Err(e) = read {
                tracing::warn!(
                    "{}replication: preparing {} \"{}\" row(s) failed ({}); they are applied one at a time.",
                    tag(codes::STS_STORE_0041),
                    of_kind.len(),
                    kind,
                    e
                );
            }
            self.cost(|c| {
                *c.prepare_ms.entry(kind.to_string()).or_default() +=
                    ms_since(began);
                c.preparing = None;
            });
        }
        let mut rest = wanted.as_slice();
        let mut since_turn = 0;
        while let Some(row) = rest.first().copied() {
            // A ROW APPLIED BY ITSELF waits for a flush of this process and
            // asks the store: on a node that writes all the while, a page of
            // hundreds took ten seconds and more, and every reader waited
            // for it.
            let together = match applier.run_of(&row.kind) {
                Some(run) => rest
                    .iter()
                    .take(APPLY_YIELD_EVERY)
                    .take_while(|r| applier.run_of(&r.kind) == Some(run))
                    .count(),
                None => 1,
            };
            let (run, after) = rest.split_at(together);
            rest = after;
            // A TURN OF THE RUNTIME every APPLY_YIELD_EVERY rows, as Node
            // yields its event loop, and timed: what other work held this
            // thread meanwhile is the turn's time.
            if since_turn + run.len() > APPLY_YIELD_EVERY {
                since_turn = 0;
                let at = Instant::now();
                self.cost(|c| c.turning = Some(at));
                tokio::task::yield_now().await;
                self.cost(|c| {
                    let ms = ms_since(at);
                    c.turns += 1;
                    c.turn_ms += ms;
                    c.turn_max_ms = c.turn_max_ms.max(ms);
                    c.turning = None;
                });
            }
            since_turn += run.len();
            let since = Instant::now();
            self.cost(|c| {
                c.current = Some((row.kind.clone(), row.key.clone(), since))
            });
            let applied = in_time(&row.kind, applier.apply_run(run)).await;
            self.cost(|c| {
                // A run's time is each kind's by how many rows it had.
                let spent = ms_since(since);
                let of = run.len() as u64;
                for (n, row) in (0u64..).zip(run) {
                    *c.kind_ms.entry(row.kind.clone()).or_default() +=
                        spent * (n + 1) / of - spent * n / of;
                }
                c.current = None;
            });
            let applied = match applied {
                Ok(applied) => applied,
                Err(late) => {
                    applier.end_prefetch();
                    return Err(late);
                }
            };
            let mut answers = match applied {
                Ok(answers) => answers,
                Err(e) if run.len() == 1 => vec![Err(e)],
                Err(e) => {
                    tracing::warn!(
                        "persistence: {} \"{}\" changes could not be read in \
                         one round trip ({}); each is applied on its own.",
                        run.len(),
                        row.kind,
                        e
                    );
                    let mut answers = Vec::with_capacity(run.len());
                    for row in run {
                        // Each in a time of its own, as it always had.
                        match in_time(&row.kind, applier.apply(row)).await {
                            Ok(applied) => answers.push(applied),
                            Err(late) => {
                                applier.end_prefetch();
                                return Err(late);
                            }
                        }
                    }
                    answers
                }
            };
            answers.resize_with(run.len(), || {
                Err(StoreError::new("nothing was said of it"))
            });
            for (row, applied) in run.iter().zip(answers) {
                let Err(e) = applied else {
                    continue;
                };
                tracing::error!(
                    "{}persistence: a \"{}\" change for \"{}\" in realm \"{}\" could not be applied: {}. The rest of \
                     the page is unaffected.",
                    tag(codes::STS_STORE_0042),
                    row.kind,
                    row.key,
                    if row.realm.is_empty() { "default" } else { &row.realm },
                    e
                );
            }
        }
        applier.end_prefetch();
        Ok(())
    }

    fn cost(&self, f: impl FnOnce(&mut PullCost)) {
        if let Some(c) = self.state().cost.as_mut() {
            f(c);
        }
    }

    /// `pullCostText()`: where the latest pull's time went, '' before any.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn cost_text(&self) -> String {
        let st = self.state();
        st.cost
            .as_ref()
            .map_or_else(String::new, |c| c.text(st.in_flight))
    }

    /// `syncNow()`: caught up when a pull that STARTED after this call has
    /// finished; otherwise, at SYNC_DEADLINE, told it did not catch up
    /// (STS-STORE-0039), with where the pull's time went. A pull in flight
    /// is waited out and a new one run; a run of failing pulls is bounded
    /// by the deadline, not a count. Who has more time than that waits with
    /// [`Replication::caught_up`].
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn sync_now(self: &Arc<Self>) -> Synced {
        if self.driver.change_log().is_none() {
            return Synced {
                caught_up: false,
                applied: self.applied(),
                target: self.state().highest,
                coordinating: false,
            };
        }
        let caught_up = self.caught_up(SYNC_DEADLINE).await.is_ok();
        let st = self.state();
        Synced {
            caught_up,
            applied: st.applied,
            target: st.highest,
            coordinating: true,
        }
    }

    /// Waits, for `limit` at the most, until everything committed before
    /// this call is here: until a pull that STARTED after it has finished.
    ///
    /// **The pull is nobody's**: it runs in a task of its own, so a reader
    /// whose time is up, or whose client went away, leaves it running, and
    /// what it has read is kept for the next one. As a part of its reader it
    /// was dropped with it, and a page that took longer to apply than one
    /// reader waits was begun again by each and finished by none.
    // Hot path (every operation whose standing is asked again): no span.
    pub async fn caught_up(
        self: &Arc<Self>,
        limit: Duration,
    ) -> Result<(), Behind> {
        if self.driver.change_log().is_none() {
            return Ok(());
        }
        let need = self.state().pulls_started;
        let began = tokio::time::Instant::now();
        let deadline = began + limit;
        let mut why = Behind::Reading;
        loop {
            if self.state().last_completed_start_no > need {
                return Ok(());
            }
            let me = self.clone();
            let pull = tokio::spawn(async move { me.pull_past(need).await });
            match self.waited_for(pull, began, deadline).await {
                Some(Ok(Ok(()))) => continue,
                Some(Ok(Err(e))) => why = Behind::Failed(e),
                Some(Err(e)) => why = Behind::Failed(e.to_string()),
                None => break,
            }
            if !rests(deadline).await {
                break;
            }
        }
        // Read before the line is written: a macro keeps the lock of one of
        // its arguments while it works out the next.
        let highest = self.highest();
        tracing::warn!(
            "{}persistence: a read barrier gave up at {} after {} ms: no change pull started after it completed, and \
             its caller is told it did not catch up (a request pool barrier asks again, and refuses once \
             workers.readBarrierTimeoutMs has passed). {}.{}",
            tag(codes::STS_STORE_0039),
            highest,
            limit.as_millis(),
            why,
            self.cost_text()
        );
        Err(why)
    }

    /// The pull's end, or `None` at `deadline`. Whoever waits long hears every
    /// SYNC_DEADLINE how far the pull is, and goes on waiting.
    async fn waited_for<T>(
        &self,
        mut pull: tokio::task::JoinHandle<T>,
        began: tokio::time::Instant,
        deadline: tokio::time::Instant,
    ) -> Option<Result<T, tokio::task::JoinError>> {
        loop {
            let look = tokio::time::Instant::now() + SYNC_DEADLINE;
            let until = look.min(deadline);
            if let Ok(end) = tokio::time::timeout_at(until, &mut pull).await {
                return Some(end);
            }
            if until == deadline {
                return None;
            }
            let highest = self.highest();
            tracing::warn!(
                "persistence: a read barrier has waited {} ms and waits on, \
                 at {highest}: no change pull started after it has completed \
                 yet.{}",
                began.elapsed().as_millis(),
                self.cost_text()
            );
        }
    }

    /// Caught up before this process serves anything, however long that
    /// takes a database that answers slowly: a read barrier's deadline is a
    /// request's, and a pull that needs longer would be begun again at each
    /// one and never end. False after [`FAILURES`] pulls in a row that
    /// failed and applied nothing.
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn catch_up(&self) -> bool {
        if self.driver.change_log().is_none() {
            return true;
        }
        let need = self.state().pulls_started;
        let mut failed = 0;
        while self.state().last_completed_start_no <= need {
            let had = self.state().rows_applied;
            let pull = self.pull_past(need);
            tokio::pin!(pull);
            let ended = loop {
                match tokio::time::timeout(SYNC_DEADLINE, &mut pull).await {
                    Ok(ended) => break ended,
                    Err(_) => {
                        let highest = self.highest();
                        tracing::info!(
                            "persistence: catching up with what other \
                             processes stored, at {highest}.{}",
                            self.cost_text()
                        );
                    }
                }
            };
            let Err(why) = ended else {
                continue;
            };
            tracing::debug!("a pull before the start failed: {why}");
            failed = match self.state().rows_applied > had {
                true => 0,
                false => failed + 1,
            };
            if failed == FAILURES {
                return false;
            }
            crate::commit::pause(FAILED_WAIT).await;
        }
        true
    }

    /// What `/admin/database` reports of the coordination.
    pub fn status(&self) -> Json {
        let st = self.state();
        json!({ "applied": st.applied, "highest": st.highest, "holes": st.holes.len(),
                "holesAbandoned": st.holes_abandoned, "pulls": st.pulls, "failures": st.failures,
                "rowsApplied": st.rows_applied, "lastError": st.last_error })
    }
}
