// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What both engines' one transaction shares: the number each has in the
//! change log, what a COMMIT whose answer was lost came to (#1590 P5), the
//! pause before a transaction the engine undid is run again, and the queue
//! key rows wait in for a transaction to carry them (P4a part 2 (b)).

use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use sts_core::errors::codes;
use sts_core::log::tag;
use tokio::sync::oneshot;

use crate::batch::{KeyAnswer, KeyRow};
use crate::carried::may_wait;
use crate::driver::{Fault, KeyMerge, StoreError, StoreResult};

/// `TXN_EPOCHS` and `TXN_EPOCH_SIZE`: a random epoch in the high bits and a
/// count from it, below 2^53 together.
const TXN_EPOCHS: u64 = 1_048_576;
const TXN_EPOCH_SIZE: u64 = 4_294_967_296;
/// `COMMIT_RESOLVE_TRIES` and `COMMIT_RESOLVE_PAUSE_MS`.
const RESOLVE_TRIES: u32 = 5;
const RESOLVE_PAUSE: Duration = Duration::from_millis(200);
/// `DEADLOCK_RETRIES`: how often a transaction the engine undid is run
/// again.
pub(crate) const CONFLICT_RETRIES: u32 = 3;

/// The number each transaction writes in `sts_changes.txn`. Drawn at random
/// at each start, never from the clock: a stable origin is taken back after
/// a restart, and a number an earlier run left in the log would settle a
/// lost COMMIT on that run's row (the review of #2906).
pub(crate) struct TxnNumbers(AtomicU64);

impl TxnNumbers {
    #[tracing::instrument(level = "debug")]
    pub(crate) fn new() -> StoreResult<TxnNumbers> {
        let epoch = sts_crypto::random::random_int(0, TXN_EPOCHS)
            .map_err(|e| StoreError::new(e.to_string()))?;
        Ok(TxnNumbers(AtomicU64::new(epoch * TXN_EPOCH_SIZE)))
    }

    // Hot path (every transaction): no span.
    pub(crate) fn next(&self) -> i64 {
        (self.0.fetch_add(1, Ordering::Relaxed) + 1) as i64
    }
}

/// The rows one transaction records in the change log, written together at
/// its end: `(kind, realm, key)`.
#[derive(Default)]
pub(crate) struct Changes(pub Vec<(&'static str, String, String)>);

impl Changes {
    // Hot path (every row a flush writes): no span.
    pub(crate) fn add(&mut self, kind: &'static str, realm: &str, key: &str) {
        self.0.push((kind, realm.to_string(), key.to_string()));
    }
}

/// The questions asked about a lost COMMIT, and their three answers
/// (`commitOutcomes()`).
#[derive(Default)]
pub(crate) struct CommitCounts {
    asked: AtomicU64,
    committed: AtomicU64,
    rolled_back: AtomicU64,
    in_doubt: AtomicU64,
}

/// [`CommitCounts`] as read.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CommitOutcomes {
    pub asked: u64,
    pub committed: u64,
    pub rolled_back: u64,
    pub in_doubt: u64,
}

impl CommitCounts {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn read(&self) -> CommitOutcomes {
        CommitOutcomes {
            asked: self.asked.load(Ordering::Relaxed),
            committed: self.committed.load(Ordering::Relaxed),
            rolled_back: self.rolled_back.load(Ordering::Relaxed),
            in_doubt: self.in_doubt.load(Ordering::Relaxed),
        }
    }
}

/// One transaction whose COMMIT's answer was lost.
pub(crate) struct Lost<'a> {
    pub origin: &'a str,
    pub txn: i64,
    /// The server process that ran it, where a change row was written: one
    /// that recorded nothing has nothing to be found by.
    pub backend: Option<i64>,
    pub error: StoreError,
}

/// One wait between two tries of ONE operation: at most
/// [`CONFLICT_RETRIES`] of them for a transaction, [`RESOLVE_TRIES`]
/// for a lost COMMIT, and three for a data key another process made
/// (`sealed_settings.rs`). Nothing periodic, so no scheduler job (root
/// `CLAUDE.md`, *What does NOT count*). `sts-guards` does not read it as
/// repeating because it is a function of its own; a caller whose tries are
/// not bounded may not use it.
#[tracing::instrument(level = "debug")]
pub(crate) async fn pause(d: Duration) {
    tokio::time::sleep(d).await;
}

/// The pause before a transaction the engine undid is run again, short and
/// different each time so that the two that met do not meet again. The
/// clock's own nanoseconds are different enough, and cannot fail: this is
/// also asked from the loop that flushes the store.
#[tracing::instrument(level = "debug")]
pub(crate) async fn conflict_pause(attempt: u32) {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    let jitter = u64::from(nanos / 1000 % 40);
    pause(Duration::from_millis(10 + jitter * u64::from(attempt + 1))).await;
}

/// `commitOutcome()`: whether a transaction whose COMMIT's answer was lost
/// committed, READ BACK from the store. `alive` asks whether the server
/// process that ran it is still there, `found` whether its change row is.
/// Two statements, in that order and each in a snapshot of its own: once the
/// process is seen gone its COMMIT has finished either way, so a row read
/// after that and missing was never committed. `Ok` when it committed; the
/// error it failed with when it rolled back; the same error IN DOUBT when it
/// could not be told.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) async fn resolve<A, B>(
    counts: &CommitCounts,
    lost: Lost<'_>,
    alive: impl Fn(i64) -> A,
    found: impl Fn() -> B,
) -> StoreResult<()>
where
    A: Future<Output = StoreResult<bool>>,
    B: Future<Output = StoreResult<bool>>,
{
    counts.asked.fetch_add(1, Ordering::Relaxed);
    let mut problem = "it recorded no change row to read back".to_string();
    let backend = lost.backend;
    let tries = if backend.is_some() { RESOLVE_TRIES } else { 0 };
    for attempt in 0..tries {
        if attempt > 0 {
            pause(RESOLVE_PAUSE).await;
        }
        let read = async {
            let living = alive(backend.unwrap_or(-1)).await?;
            Ok::<_, StoreError>((living, found().await?))
        };
        match read.await {
            Err(e) => {
                problem = format!("the store could not be read ({})", e);
            }
            Ok((_, true)) => {
                counts.committed.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(
                    "{}persistence: a COMMIT's answer was lost ({}), and \
                     transaction {} of origin {} is in the store: it \
                     committed, and is settled as committed.",
                    tag(codes::STS_STORE_0207),
                    lost.error,
                    lost.txn,
                    lost.origin
                );
                return Ok(());
            }
            Ok((false, false)) => {
                counts.rolled_back.fetch_add(1, Ordering::Relaxed);
                return Err(lost.error);
            }
            Ok((true, false)) => {
                problem =
                    "the server process that ran it is still there".into();
            }
        }
    }
    counts.in_doubt.fetch_add(1, Ordering::Relaxed);
    tracing::warn!(
        "{}persistence: a COMMIT's answer was lost ({}) and whether \
         transaction {} committed cannot be told: {}. It is IN DOUBT; its \
         writes stay in memory and are written again, as after any failed \
         flush.",
        tag(codes::STS_STORE_0206),
        lost.error,
        lost.txn,
        problem
    );
    Err(StoreError::of(Fault::InDoubt, lost.error.message))
}

/// A key row that waits, and who waits for it.
pub(crate) struct WaitingKey {
    pub row: KeyRow,
    reply: oneshot::Sender<KeyAnswer>,
}

impl WaitingKey {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn answer(self, answer: KeyAnswer) {
        // A caller that went away meanwhile hears nothing; its row is
        // written all the same.
        let _heard = self.reply.send(answer).is_ok();
    }
}

/// ONE QUEUE OF KEY ROWS PER PROCESS, ONE TRANSACTION AT A TIME
/// (`queueKeyRow()`). What waits when a transaction starts goes in it, in
/// realm order. A flush that starts takes what is waiting into its own.
///
/// **A row is given back by dropping it.** Its caller then writes it alone,
/// in a transaction of its own, so a caller is never left waiting: not by a
/// flush that failed, and not by a request that was dropped while it wrote
/// the others' rows.
#[derive(Default)]
pub struct KeyQueue {
    waiting: Mutex<Vec<WaitingKey>>,
    turn: tokio::sync::Mutex<()>,
}

impl KeyQueue {
    #[cfg(test)]
    pub(crate) fn turn_is_free(&self) -> bool {
        self.turn.try_lock().is_ok()
    }

    /// How many wait.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.waiting
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// Everything that waits, in realm order.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn take(&self) -> Vec<WaitingKey> {
        let mut out = std::mem::take(
            &mut *self.waiting.lock().unwrap_or_else(PoisonError::into_inner),
        );
        out.retain(|w| !w.reply.is_closed());
        out.sort_by(|a, b| a.row.realm.cmp(&b.row.realm));
        out
    }

    /// One key row written: by a flush that takes it, by the group of
    /// whoever has the turn, or alone. `write` stores rows in one
    /// transaction and answers each.
    #[tracing::instrument(level = "debug", skip(self, merge, write))]
    pub(crate) async fn write<W>(
        &self,
        realm: &str,
        merge: KeyMerge,
        write: impl Fn(Vec<KeyRow>) -> W,
    ) -> StoreResult<Option<String>>
    where
        W: Future<Output = StoreResult<Vec<KeyAnswer>>>,
    {
        let row = KeyRow {
            realm: realm.to_string(),
            merge,
            whole: false,
        };
        may_wait("the key rows' turn");
        let (reply, mut heard) = oneshot::channel();
        self.waiting
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(WaitingKey {
                row: row.clone(),
                reply,
            });
        let answered = tokio::select! {
            biased;
            answer = &mut heard => answer.ok(),
            _turn = self.turn.lock() => {
                self.write_waiting(&write).await;
                heard.await.ok()
            }
        };
        match answered {
            Some(answer) => answer.map_err(StoreError::new),
            // Given back: alone.
            None => match write(vec![row]).await?.pop() {
                Some(answer) => answer.map_err(StoreError::new),
                None => Err(StoreError::new("a key row had no answer")),
            },
        }
    }

    /// The group, and each row alone where the group failed: a statement
    /// that fails undoes a whole transaction, and the fault is one row's.
    async fn write_waiting<W>(&self, write: &impl Fn(Vec<KeyRow>) -> W)
    where
        W: Future<Output = StoreResult<Vec<KeyAnswer>>>,
    {
        let taken = self.take();
        if taken.len() > 1 {
            let rows = taken.iter().map(|w| w.row.clone()).collect();
            match write(rows).await {
                Ok(answers) => {
                    for (one, answer) in taken.into_iter().zip(answers) {
                        one.answer(answer);
                    }
                    return;
                }
                Err(e) => tracing::debug!(
                    "persistence: {} key rows in one transaction failed ({}); \
                     each is written on its own.",
                    taken.len(),
                    e
                ),
            }
        }
        for one in taken {
            let answer = match write(vec![one.row.clone()]).await {
                Ok(mut answers) => answers
                    .pop()
                    .unwrap_or_else(|| Err("a key row had no answer".into())),
                Err(e) => Err(e.message),
            };
            one.answer(answer);
        }
    }
}
