// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE REQUEST THREADS, MEASURED: how late they run what is ready, and what
//! they were doing when they were late.
//!
//! **LATENESS IS THE EVENT-LOOP DELAY'S MEANING, KEPT.** Node measured how
//! late one thread's timers ran (`persistence/persistence.js`,
//! `startLagMonitor()`). Here a task that is ready runs on whichever request
//! thread is free, so it is late only when ALL of them were busy, and that
//! is what a request feels too. A sample is how long after its time a
//! scheduler loop woke ([`RequestThreads::note`]) or a probe task ran
//! ([`RequestThreads::probe`]).
//!
//! `scheduler.niceLagMs` and `persistence.blockReportMs` read it, by the
//! names and with the meanings they have (rust/DESIGN.md 4.6.1).

use std::collections::{BTreeMap, VecDeque};
use std::pin::pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use tokio::sync::Notify;

/// Node's window (`LAG_REPORT_MS`).
pub const WINDOW: Duration = Duration::from_secs(10);

/// The most samples one window keeps; a loop that wakes more often than
/// this in ten seconds loses the oldest.
const SAMPLES: usize = 1024;

/// How many activities a late report names, longest first.
const NAMED: usize = 10;

/// The lateness of the last [`WINDOW`], in milliseconds.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Lateness {
    pub samples: usize,
    pub mean_ms: f64,
    pub p99_ms: f64,
    pub max_ms: f64,
    /// The worst since the process started.
    pub worst_ms: f64,
}

#[derive(Default)]
struct Kept {
    window: VecDeque<(Instant, f64)>,
    worst_ms: f64,
    next: u64,
    running: BTreeMap<u64, (Instant, String)>,
    /// The longest that ended since the last report.
    ended: Option<(Duration, String)>,
}

/// What the request threads are doing.
#[derive(Default)]
pub struct RequestThreads {
    kept: Mutex<Kept>,
    /// Told whenever the last activity ends.
    idle: Notify,
}

/// One activity; dropping it ends it.
pub struct Activity {
    of: Arc<RequestThreads>,
    id: u64,
}

impl Drop for Activity {
    fn drop(&mut self) {
        let mut kept = self.of.lock();
        if let Some((began, what)) = kept.running.remove(&self.id) {
            let took = began.elapsed();
            if kept.ended.as_ref().is_none_or(|(d, _)| took > *d) {
                kept.ended = Some((took, what));
            }
        }
        if kept.running.is_empty() {
            self.of.idle.notify_waiters();
        }
    }
}

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}

impl RequestThreads {
    #[tracing::instrument(level = "debug")]
    pub fn new() -> Arc<RequestThreads> {
        Arc::default()
    }

    fn lock(&self) -> MutexGuard<'_, Kept> {
        self.kept.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A request begins. `what` is its method and path, NEVER its query: it
    /// is written to the log.
    // A hot path (every request): no span.
    pub fn begin(self: &Arc<Self>, what: String) -> Activity {
        let mut kept = self.lock();
        let id = kept.next;
        kept.next += 1;
        kept.running.insert(id, (Instant::now(), what));
        Activity {
            of: self.clone(),
            id,
        }
    }

    /// Something ran `late_ms` after it was due.
    // A hot path (every wake of the scheduler): no span.
    pub fn note(&self, late_ms: f64) {
        let late_ms = late_ms.max(0.0);
        let mut kept = self.lock();
        kept.worst_ms = kept.worst_ms.max(late_ms);
        if kept.window.len() == SAMPLES {
            kept.window.pop_front();
        }
        kept.window.push_back((Instant::now(), late_ms));
    }

    /// Measures it now: how long a task that is ready waits for a thread.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn probe(&self) {
        let asked = Instant::now();
        match tokio::spawn(async move { asked.elapsed() }).await {
            Ok(waited) => self.note(ms(waited)),
            Err(e) => tracing::debug!("threads: the probe did not run: {}", e),
        }
    }

    /// The last window; `None` with no sample in it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn lateness(&self) -> Option<Lateness> {
        let mut kept = self.lock();
        while kept
            .window
            .front()
            .is_some_and(|(at, _)| at.elapsed() > WINDOW)
        {
            kept.window.pop_front();
        }
        let mut all: Vec<f64> = kept.window.iter().map(|(_, l)| *l).collect();
        let worst_ms = kept.worst_ms;
        drop(kept);
        all.sort_by(f64::total_cmp);
        let max_ms = *all.last()?;
        // The nearest-rank percentile: of fewer than 100 samples, the worst.
        let rank = (all.len() * 99).div_ceil(100).max(1);
        Some(Lateness {
            samples: all.len(),
            mean_ms: all.iter().sum::<f64>() / all.len() as f64,
            p99_ms: all[rank - 1],
            max_ms,
            worst_ms,
        })
    }

    /// How many activities are running.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn running(&self) -> usize {
        self.lock().running.len()
    }

    /// Returns when nothing is running: what a stop waits for.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn idle(&self) {
        loop {
            // Listening before looking, so the last one cannot end between.
            let mut told = pin!(self.idle.notified());
            told.as_mut().enable();
            if self.running() == 0 {
                return;
            }
            told.await;
        }
    }

    /// WHAT THE THREADS HAD IN FLIGHT, for the report of a late window
    /// (`thread_activity.describe()`), and the longest that ended since the
    /// last time this was asked.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn describe(&self) -> String {
        let mut kept = self.lock();
        let ended = kept.ended.take();
        // The oldest are the longest running, and the numbers rise.
        let named: Vec<String> = kept
            .running
            .values()
            .take(NAMED)
            .map(|(began, what)| {
                format!("{} ({:.0} ms)", what, ms(began.elapsed()))
            })
            .collect();
        let more = kept.running.len() - named.len();
        drop(kept);
        let mut out = if named.is_empty() {
            "no request in flight".to_string()
        } else {
            format!("in flight: {}", named.join(", "))
        };
        if more > 0 {
            out.push_str(&format!(" and {more} more"));
        }
        match ended {
            Some((took, what)) => out.push_str(&format!(
                "; the longest that finished was {what} ({:.0} ms).",
                ms(took)
            )),
            None => out.push_str("; none finished."),
        }
        out
    }
}
