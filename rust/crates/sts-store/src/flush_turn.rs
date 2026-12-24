// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! ONE FLUSH QUEUED BEHIND THE RUNNING ONE, SHARED BY EVERY CALLER
//! (`persistence.js`'s `flush()`, 2026-09-13).
//!
//! A caller that arrives while a flush runs needs a flush that STARTS after
//! it, and one such flush serves every caller that arrived before it
//! starts, because it takes the whole journal at that moment. With a plain
//! lock each caller ran a flush of its own: under a steady writer every one
//! of them found something new, so the queue grew with the writes, and
//! whatever else waits for the same lock — a change-log pull applying
//! another node's row — waited behind all of them.

use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::PoisonError;
use std::time::Duration;

use sts_core::errors::codes;
use sts_core::log::tag;
use tokio::sync::{Mutex, MutexGuard};
use tokio::time::Instant;

use crate::carried::may_wait;

/// How long one flush, or one commit of units, may take before it is said to
/// stand still. A store that answers slowly takes seconds; whatever takes
/// this long keeps every write of this process waiting behind it.
const STANDS_STILL: Duration = Duration::from_secs(60);

/// And how long until the health answer says it. A large import may take
/// minutes, and whoever is told that this process is ill may stop it in the
/// middle; the database ends a statement of an ordinary caller after as long
/// (`persistence.statementTimeoutMs`), so after this nothing is to be
/// expected any more.
const IS_ILL: Duration = Duration::from_secs(300);

/// What has the turn, since when, and what it waits for.
struct Under {
    since: Instant,
    at: &'static str,
}

/// Something that has had the turn for longer than it may.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StandsStill {
    pub since: Duration,
    pub waits_for: &'static str,
}

/// The number of the last flush that finished, and what it answered.
type Last = (u64, Result<bool, String>);

pub(crate) struct FlushTurn {
    started: AtomicU64,
    last: Mutex<Last>,
    under: std::sync::Mutex<Option<Under>>,
}

/// Forgets what had the turn, however it ended.
struct Ended<'a>(&'a FlushTurn);

impl Drop for Ended<'_> {
    fn drop(&mut self) {
        *self.0.under() = None;
    }
}

impl FlushTurn {
    #[tracing::instrument(level = "debug")]
    pub(crate) fn new() -> FlushTurn {
        FlushTurn {
            started: AtomicU64::new(0),
            last: Mutex::new((0, Ok(false))),
            under: std::sync::Mutex::new(None),
        }
    }

    fn under(&self) -> std::sync::MutexGuard<'_, Option<Under>> {
        self.under.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// What the holder of the turn waits for from here on.
    // Hot path (every flush): no span.
    pub(crate) fn at(&self, what: &'static str) {
        if let Some(under) = self.under().as_mut() {
            under.at = what;
        }
    }

    /// What has had the turn for longer than it may.
    // Hot path (every health answer): no span.
    pub(crate) fn stands_still(&self) -> Option<StandsStill> {
        let under = self.under();
        let one = under.as_ref()?;
        let since = one.since.elapsed();
        (since >= IS_ILL).then_some(StandsStill {
            since,
            waits_for: one.at,
        })
    }

    /// The work of whoever has the turn, SEEN WHERE IT STANDS STILL: a
    /// service that stores nothing any more goes on answering, and its
    /// heartbeats go on, so nothing else would say it. It is waited for all
    /// the same: whether it was stored can only be told by itself.
    // Hot path (every flush): no span.
    pub(crate) async fn watched<T>(&self, work: impl Future<Output = T>) -> T {
        *self.under() = Some(Under {
            since: Instant::now(),
            at: "what is to be written",
        });
        let _ended = Ended(self);
        tokio::pin!(work);
        let in_time = tokio::time::timeout(STANDS_STILL, &mut work).await;
        if let Ok(out) = in_time {
            return out;
        }
        let at = self.under().as_ref().map_or("", |one| one.at);
        tracing::error!(
            "{}persistence: a flush has not ended after {} s: it waits for \
             {}. Nothing this process writes is stored until it ends, and \
             its health answer says so \
             after {} s.",
            tag(codes::STS_STORE_0222),
            STANDS_STILL.as_secs(),
            at,
            IS_ILL.as_secs()
        );
        let out = work.await;
        tracing::warn!("persistence: the flush that stood still has ended.");
        out
    }

    /// Runs `work`, or answers what a flush that started after this call
    /// answered. The caller marks its writes before it calls.
    // Hot path (every write that is waited for): no span.
    pub(crate) async fn run<F>(
        &self,
        work: impl FnOnce() -> F,
    ) -> Result<bool, String>
    where
        F: Future<Output = Result<bool, String>>,
    {
        may_wait("a flush's turn");
        let asked = self.started.load(Ordering::SeqCst);
        let mut last = self.last.lock().await;
        if last.0 > asked {
            return last.1.clone();
        }
        let number = self.started.fetch_add(1, Ordering::SeqCst) + 1;
        let answer = self.watched(work()).await;
        *last = (number, answer.clone());
        answer
    }

    /// Holds every flush off while another's row is read and applied.
    // Hot path (every pull of the change log): no span.
    pub(crate) async fn hold(&self) -> MutexGuard<'_, impl Sized> {
        may_wait("a flush's turn");
        self.last.lock().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::time::Duration;

    /// One that never ends is said to stand still, with what it waits for,
    /// and one that ended is not.
    #[tokio::test(start_paused = true)]
    async fn a_flush_that_does_not_end_is_seen() {
        let turn = Arc::new(FlushTurn::new());
        assert!(turn.run(|| async { Ok(true) }).await.is_ok());
        let (go_on, gone_on) = tokio::sync::oneshot::channel::<()>();
        let stuck = tokio::spawn({
            let turn = turn.clone();
            async move {
                let work = || async {
                    turn.at("a key's owner");
                    gone_on.await.map_err(|e| e.to_string())?;
                    Ok(true)
                };
                turn.run(work).await
            }
        });
        tokio::time::sleep(IS_ILL - Duration::from_secs(1)).await;
        assert_eq!(turn.stands_still(), None);
        tokio::time::sleep(Duration::from_secs(2)).await;
        let seen = turn.stands_still().map(|one| one.waits_for);
        assert_eq!(seen, Some("a key's owner"));
        assert_eq!(go_on.send(()), Ok(()));
        assert_eq!(stuck.await.expect("joined"), Ok(true));
        assert_eq!(turn.stands_still(), None);
    }

    #[tokio::test]
    async fn callers_waiting_on_one_flush_share_the_next() {
        let turn = Arc::new(FlushTurn::new());
        let runs = Arc::new(AtomicU64::new(0));
        let call = || {
            let (turn, runs) = (turn.clone(), runs.clone());
            tokio::spawn(async move {
                turn.run(|| async {
                    let n = runs.fetch_add(1, Ordering::SeqCst) + 1;
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    if n == 2 {
                        return Err("the store is out".to_string());
                    }
                    Ok(true)
                })
                .await
            })
        };
        let first = call();
        tokio::time::sleep(Duration::from_millis(5)).await;
        let rest: Vec<_> = (0..50).map(|_| call()).collect();
        assert_eq!(first.await.expect("joined"), Ok(true));
        for one in rest {
            // And a failure is every waiter's, not the first one's alone.
            assert!(one.await.expect("joined").is_err());
        }
        assert_eq!(runs.load(Ordering::SeqCst), 2);
        assert_eq!(call().await.expect("joined"), Ok(true));
    }
}
