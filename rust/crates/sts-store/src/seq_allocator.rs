// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A SEQUENCE NUMBER UNIQUE ACROSS EVERY NODE OF ONE SERVICE
//! (`common/seq_allocator.ts`, #465): what an audit row and a delegation are
//! numbered with.
//!
//! **UNIQUE ACROSS NODES, AND RISING WITHIN EACH ONE.** A node leases a
//! block of [`BLOCK`] numbers from one counter in the store and hands them
//! out itself; block k is `((k - 1) * BLOCK, k * BLOCK]`, and the counter
//! gives no k twice. A reader goes by time, with the number as the tie-break
//! and as the row's name.
//!
//! **IT NEVER WAITS**: two blocks are leased at the start, and the next in
//! the background once the current one is half spent. Where the store is out
//! of reach until both are spent, the numbers come from a range of this
//! run's own, far above every block, and stay there until the restart, so
//! they go on rising.
//!
//! The counters are Node's own rows of `sts_cluster_windows`, so a node of
//! either runtime leases from the same ones.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};

use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::unit;
use sts_core::windows::SharedWindows;
use tokio::runtime::Handle;

/// How many numbers one lease holds.
pub const BLOCK: i64 = 1000;
/// Where the ranges of the runs that lost the store begin (2^52).
pub const FALLBACK_BASE: i64 = 1 << 52;
const ORIGIN_SPAN: i64 = 1 << 31;
const ORIGIN_SLOTS: i64 = 1 << 20;
/// A window that never ends: a thousand years.
const FOREVER_MS: i64 = 1000 * 365 * 24 * 60 * 60 * 1000;
const BLOCK_SCOPE: &str = "seq.block";
const ORIGIN_SCOPE: &str = "seq.origin";
/// What is numbered, leased at the start.
pub const STREAMS: [&str; 2] = ["audit", "delegation"];

#[derive(Clone, Copy)]
struct Range {
    next: i64,
    end: i64,
}

#[derive(Default)]
struct Stream {
    current: Option<Range>,
    spare: Option<Range>,
    is_leasing: bool,
    /// How many numbers its own range has given, once it is on it.
    fallen_back: Option<i64>,
}

/// What `start()` found: this run's index and the runtime it leases on.
struct Started {
    origin_index: i64,
    runtime: Handle,
}

/// The numbers of one process.
pub struct SeqAllocator {
    windows: Arc<dyn SharedWindows>,
    started: OnceLock<Started>,
    streams: Mutex<HashMap<&'static str, Stream>>,
}

fn name_of(name: &str) -> Option<&'static str> {
    STREAMS.into_iter().find(|one| *one == name)
}

impl SeqAllocator {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(windows: Arc<dyn SharedWindows>) -> Arc<SeqAllocator> {
        Arc::new(SeqAllocator {
            windows,
            started: OnceLock::new(),
            streams: Mutex::default(),
        })
    }

    fn streams(&self) -> MutexGuard<'_, HashMap<&'static str, Stream>> {
        self.streams.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Leases this run's index and two blocks of every stream. Called once,
    /// when the store is open and before anything is served. Without a
    /// shared store there is one writer, whose own counter does.
    ///
    /// A store that is shared and does not answer is an error: a number
    /// counted here would name another node's row as well.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn start(&self) -> Result<(), String> {
        if !self.windows.shares() || self.started.get().is_some() {
            return Ok(());
        }
        let counted = self
            .windows
            .count(ORIGIN_SCOPE, "index", FOREVER_MS)
            .await?;
        for name in STREAMS {
            for _ in 0..2 {
                let range = self.lease(name).await?;
                self.place(name, range);
            }
        }
        let started = Started {
            origin_index: counted.count,
            runtime: Handle::current(),
        };
        if self.started.set(started).is_err() {
            tracing::debug!("the numbers were leased already.");
        }
        tracing::debug!(
            "numbers are leased from the store in blocks of {BLOCK} (origin \
             index {}).",
            counted.count
        );
        Ok(())
    }

    async fn lease(&self, name: &str) -> Result<Range, String> {
        let counted = self.windows.count(BLOCK_SCOPE, name, FOREVER_MS).await?;
        let k = counted.count;
        if k < 1 {
            return Err(format!("the counter answered {k}"));
        }
        Ok(Range {
            next: (k - 1) * BLOCK + 1,
            end: k * BLOCK,
        })
    }

    fn place(&self, name: &'static str, range: Range) {
        let mut streams = self.streams();
        let stream = streams.entry(name).or_default();
        stream.is_leasing = false;
        match stream.current {
            None => stream.current = Some(range),
            Some(_) => stream.spare = Some(range),
        }
    }

    /// `next(name)`: the next number, or none where this process is the one
    /// writer and counts for itself. It never waits.
    // A hot path (every row): no span.
    pub fn next(self: &Arc<Self>, name: &str) -> Option<i64> {
        let started = self.started.get()?;
        let name = name_of(name)?;
        let mut streams = self.streams();
        let stream = streams.entry(name).or_default();
        if stream.fallen_back.is_none() {
            if stream.current.is_none_or(|held| held.next > held.end) {
                stream.current = stream.spare.take();
            }
            if let Some(held) = &mut stream.current {
                let value = held.next;
                held.next += 1;
                let left = held.end - held.next + 1;
                if left < BLOCK / 2
                    && stream.spare.is_none()
                    && !stream.is_leasing
                {
                    stream.is_leasing = true;
                    self.fetch(started, name);
                }
                return Some(value);
            }
            tracing::warn!(
                "{}the \"{name}\" stream spent its leased numbers and no \
                 lease arrived from the store; it numbers from this \
                 process's own range (origin index {}) until restart.",
                tag(codes::STS_STORE_0076),
                started.origin_index
            );
        }
        let given = stream.fallen_back.unwrap_or(0);
        stream.fallen_back = Some(given + 1);
        let own = (started.origin_index % ORIGIN_SLOTS) * ORIGIN_SPAN;
        Some(FALLBACK_BASE + own + given % ORIGIN_SPAN)
    }

    // The next block, in the background: nobody's part, and whoever is
    // numbering a row has a lock.
    fn fetch(self: &Arc<Self>, started: &Started, name: &'static str) {
        let me = self.clone();
        let _in = started.runtime.enter();
        let why = "the next numbers are leased for every row to come";
        drop(unit::background(why, async move {
            match me.lease(name).await {
                Ok(range) => me.place(name, range),
                Err(why) => {
                    tracing::warn!(
                        "{}a block of \"{name}\" numbers could not be \
                         leased: {why}.",
                        tag(codes::STS_STORE_0077)
                    );
                    let mut streams = me.streams();
                    streams.entry(name).or_default().is_leasing = false;
                }
            }
        }));
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // tests
    use std::collections::HashSet;
    use std::sync::atomic::{AtomicBool, Ordering};

    use sts_core::windows::{WindowCount, WindowFuture};

    use super::*;

    /// One counter two processes share.
    #[derive(Default)]
    struct Shared {
        counts: Mutex<HashMap<String, i64>>,
        is_down: AtomicBool,
    }
    impl SharedWindows for Shared {
        fn shares(&self) -> bool {
            true
        }
        fn count<'a>(
            &'a self,
            scope: &'a str,
            key: &'a str,
            _: i64,
        ) -> WindowFuture<'a, Result<WindowCount, String>> {
            Box::pin(async move {
                if self.is_down.load(Ordering::SeqCst) {
                    return Err("down".into());
                }
                let mut counts = self.counts.lock().unwrap();
                let held = counts.entry(format!("{scope} {key}")).or_default();
                *held += 1;
                Ok(WindowCount {
                    count: *held,
                    remaining_ms: 1,
                })
            })
        }
        fn peek<'a>(
            &'a self,
            _: &'a str,
            _: &'a str,
        ) -> WindowFuture<'a, Result<WindowCount, String>> {
            Box::pin(async { Err("not asked".into()) })
        }
        fn clear<'a>(
            &'a self,
            _: &'a str,
            _: &'a str,
        ) -> WindowFuture<'a, Result<bool, String>> {
            Box::pin(async { Err("not asked".into()) })
        }
    }

    #[tokio::test]
    async fn two_nodes_never_give_one_number_and_each_ones_rise() {
        let shared = Arc::new(Shared::default());
        let nodes = [0, 1].map(|_| SeqAllocator::new(shared.clone()));
        let mut all = HashSet::new();
        for node in &nodes {
            assert_eq!(node.next("audit"), None, "it has not started");
            node.start().await.unwrap();
        }
        let mut last = [0; 2];
        for _ in 0..3500 {
            for (node, last) in nodes.iter().zip(&mut last) {
                let n = node.next("audit").unwrap();
                assert!(n > *last && n < FALLBACK_BASE);
                assert!(all.insert(n), "{n} was given twice");
                *last = n;
            }
            tokio::task::yield_now().await;
        }
    }

    #[tokio::test]
    async fn a_store_out_of_reach_leaves_numbers_of_its_own() {
        let shared = Arc::new(Shared::default());
        let nodes = [0, 1].map(|_| SeqAllocator::new(shared.clone()));
        for node in &nodes {
            node.start().await.unwrap();
        }
        shared.is_down.store(true, Ordering::SeqCst);
        let mut all = HashSet::new();
        for node in &nodes {
            let mut last = 0;
            for _ in 0..2 * BLOCK + 10 {
                let n = node.next("audit").unwrap();
                assert!(n > last && all.insert(n));
                last = n;
                tokio::task::yield_now().await;
            }
            assert!(last > FALLBACK_BASE);
        }
        let late = SeqAllocator::new(shared);
        assert!(late.start().await.is_err(), "it does not count for itself");
    }
}
