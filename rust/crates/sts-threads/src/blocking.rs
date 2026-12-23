// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE BLOCKING THREADS (`threads.blocking`): tokio's own pool, sized when
//! the runtime is built, for work that waits rather than computes.
//!
//! tokio counts neither these threads nor their queue outside its unstable
//! interface, so what this service gives them is given through
//! [`BlockingThreads::run`] and counted here. WHAT IS NOT COUNTED is what a
//! library gives them itself: a name lookup, `tokio::fs`.

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

#[derive(Debug, Default)]
struct Counts {
    waiting: AtomicUsize,
    busy: AtomicUsize,
    finished: AtomicU64,
    /// (all the waits together, the longest)
    waits: Mutex<(Duration, Duration)>,
}

/// What this service has given the blocking threads.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct BlockingStats {
    /// The most there can be; tokio starts them as they are needed.
    pub threads: usize,
    pub busy: usize,
    pub waiting: usize,
    pub finished: u64,
    pub waited: Duration,
    pub longest_wait: Duration,
}

/// The door to them.
#[derive(Clone, Debug)]
pub struct BlockingThreads {
    threads: usize,
    counts: Arc<Counts>,
}

/// One off a gauge, however the work ends.
struct Gauge(Arc<Counts>, fn(&Counts) -> &AtomicUsize);

impl Gauge {
    fn up(counts: &Arc<Counts>, of: fn(&Counts) -> &AtomicUsize) -> Gauge {
        of(counts).fetch_add(1, Ordering::Relaxed);
        Gauge(counts.clone(), of)
    }
}

impl Drop for Gauge {
    fn drop(&mut self) {
        (self.1)(&self.0).fetch_sub(1, Ordering::Relaxed);
    }
}

impl BlockingThreads {
    /// `threads` is what the runtime was built with.
    #[tracing::instrument(level = "debug")]
    pub fn new(threads: usize) -> BlockingThreads {
        BlockingThreads {
            threads,
            counts: Arc::default(),
        }
    }

    /// `tokio::task::spawn_blocking()`, counted. Computation belongs on
    /// [`crate::crypto::CryptoPool`].
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn run<T, F>(&self, work: F) -> tokio::task::JoinHandle<T>
    where
        T: Send + 'static,
        F: FnOnce() -> T + Send + 'static,
    {
        self.start(Box::new(work))
    }

    // Of one type for every work: each type of closure is a copy of the
    // whole of tokio's task, and there are a hundred of them.
    fn start<T: Send + 'static>(
        &self,
        work: Box<dyn FnOnce() -> T + Send>,
    ) -> tokio::task::JoinHandle<T> {
        let counts = self.counts.clone();
        let waiting = Gauge::up(&counts, |c| &c.waiting);
        let asked = Instant::now();
        tokio::task::spawn_blocking(move || {
            let waited = asked.elapsed();
            drop(waiting);
            let _busy = Gauge::up(&counts, |c| &c.busy);
            {
                let mut w =
                    counts.waits.lock().unwrap_or_else(PoisonError::into_inner);
                w.0 += waited;
                w.1 = w.1.max(waited);
            }
            let out = work();
            counts.finished.fetch_add(1, Ordering::Relaxed);
            out
        })
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub fn stats(&self) -> BlockingStats {
        let (waited, longest_wait) = *self
            .counts
            .waits
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        BlockingStats {
            threads: self.threads,
            busy: self.counts.busy.load(Ordering::Relaxed),
            waiting: self.counts.waiting.load(Ordering::Relaxed),
            finished: self.counts.finished.load(Ordering::Relaxed),
            waited,
            longest_wait,
        }
    }
}
