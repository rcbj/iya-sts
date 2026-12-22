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

use tokio::sync::{Mutex, MutexGuard};

/// The number of the last flush that finished, and what it answered.
type Last = (u64, Result<bool, String>);

pub(crate) struct FlushTurn {
    started: AtomicU64,
    last: Mutex<Last>,
}

impl FlushTurn {
    // Not a hot path, but it only builds the lock [`Self::run`] takes: no span.
    pub(crate) fn new() -> FlushTurn {
        FlushTurn {
            started: AtomicU64::new(0),
            last: Mutex::new((0, Ok(false))),
        }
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
        let asked = self.started.load(Ordering::SeqCst);
        let mut last = self.last.lock().await;
        if last.0 > asked {
            return last.1.clone();
        }
        let number = self.started.fetch_add(1, Ordering::SeqCst) + 1;
        let answer = work().await;
        *last = (number, answer.clone());
        answer
    }

    /// Holds every flush off while another's row is read and applied.
    // Hot path (every pull of the change log): no span.
    pub(crate) async fn hold(&self) -> MutexGuard<'_, impl Sized> {
        self.last.lock().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::time::Duration;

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
