// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE BATCH LANE (`common/request_pool.js`, `admitBatch()`): SCIM and
//! signal deliveries (`workers.batch`) may use a share of the request
//! threads, and wait for the rest.
//!
//! Node's lane was some of its workers, and the cap a number of requests in
//! flight per worker of the lane. The threads here are not divided, so the
//! lane is the cap alone: the threads' share (`workers.batchWorkerShare`)
//! times `workers.batchConcurrency`. A bulk load cannot take every thread
//! while other requests wait, which is what the two settings are for.
//! `workers.batchConcurrency` 0 removes the cap, as it does there.
//!
//! What waits is first come, first served, bounded
//! (`workers.batchQueueLimit`) and timed (`workers.batchQueueTimeoutS`). A
//! client that goes away drops its request, which leaves the queue. The
//! body is not read while it waits.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use sts_core::errors::{codes, ErrorCode};
use sts_core::settings::{keys, Settings};
use tokio::sync::oneshot;

/// The settings, as one request reads them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// The most in flight; `None` for no cap.
    pub cap: Option<usize>,
    pub queue: usize,
    pub wait: Duration,
}

/// `laneSize()`: how many of `count` threads batch traffic may use. At
/// least one, and one fewer than all unless there is one or the share is
/// 100.
#[tracing::instrument(level = "debug")]
pub fn lane_size(count: usize, share: usize) -> usize {
    if count <= 1 {
        return count;
    }
    (count * share.clamp(1, 100) / 100).max(1)
}

impl Limits {
    #[tracing::instrument(level = "debug", skip(settings))]
    pub fn from_settings(settings: &Settings, threads: usize) -> Limits {
        let read = |key| {
            usize::try_from(settings.value(key).as_int()).unwrap_or_default()
        };
        let per = read(keys::WORKERS_BATCH_CONCURRENCY);
        let share = read(keys::WORKERS_BATCH_WORKER_SHARE);
        Limits {
            cap: (per > 0).then(|| lane_size(threads, share).max(1) * per),
            queue: read(keys::WORKERS_BATCH_QUEUE_LIMIT).max(1),
            wait: Duration::from_secs(
                read(keys::WORKERS_BATCH_QUEUE_TIMEOUT_S).max(1) as u64,
            ),
        }
    }
}

/// `isBatch()`: whether `path`, its realm removed, is under a prefix of
/// `workers.batch`, at a segment boundary.
// A hot path (every request): no span.
pub fn is_batch(settings: &Settings, path: &str) -> bool {
    settings
        .value(keys::WORKERS_BATCH)
        .as_str()
        .split(',')
        .map(str::trim)
        .filter(|p| p.starts_with('/'))
        .any(|p| {
            let p = p.trim_end_matches('/');
            path.strip_prefix(p)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        })
}

/// Why a batch request was refused: a 503 with `Retry-After`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BatchRefusal {
    /// This many were already waiting.
    Full(usize),
    /// It waited this long.
    TimedOut(Duration),
}

impl BatchRefusal {
    #[tracing::instrument(level = "debug")]
    pub fn code(self) -> ErrorCode {
        match self {
            BatchRefusal::Full(_) => codes::STS_WORKER_0040,
            BatchRefusal::TimedOut(_) => codes::STS_WORKER_0041,
        }
    }

    /// `refuseBatch()`'s body.
    #[tracing::instrument(level = "debug")]
    pub fn text(self) -> String {
        let why = match self {
            BatchRefusal::Full(n) => {
                format!("{n} batch requests are already waiting")
            }
            BatchRefusal::TimedOut(d) => format!("it waited {}s", d.as_secs()),
        };
        format!(
            "This service is busy with batch traffic ({why}). Try again \
             after the Retry-After interval.\n"
        )
    }
}

#[derive(Default)]
struct State {
    in_flight: usize,
    next: u64,
    waiting: BTreeMap<u64, oneshot::Sender<Permit>>,
    cap: Option<usize>,
    queued: u64,
    refused: u64,
    timed_out: u64,
}

impl State {
    fn has_room(&self) -> bool {
        self.cap.is_none_or(|cap| self.in_flight < cap)
    }
}

/// `batchStats()`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BatchStats {
    pub in_flight: usize,
    pub waiting: usize,
    pub cap: Option<usize>,
    pub queued: u64,
    pub refused: u64,
    pub timed_out: u64,
}

/// The lane.
#[derive(Default)]
pub struct BatchLane {
    state: Mutex<State>,
}

/// One batch request's place; dropping it lets the next in.
pub struct Permit(Option<Arc<BatchLane>>);

impl Drop for Permit {
    fn drop(&mut self) {
        if let Some(lane) = self.0.take() {
            lane.lock().in_flight -= 1;
            lane.drain();
        }
    }
}

/// A place in the queue, given up when its request is dropped.
struct Place<'a> {
    lane: &'a BatchLane,
    id: u64,
}

impl Drop for Place<'_> {
    fn drop(&mut self) {
        // One that was let in is no longer there.
        let gone = self.lane.lock().waiting.remove(&self.id);
        drop(gone);
    }
}

impl BatchLane {
    #[tracing::instrument(level = "debug")]
    pub fn new() -> Arc<BatchLane> {
        Arc::default()
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Waits for a place (`admitBatch()`).
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn admit(
        self: &Arc<Self>,
        limits: Limits,
    ) -> Result<Permit, BatchRefusal> {
        let (place, mut told) = {
            let mut state = self.lock();
            // Read where used: a raised cap lets waiting ones in below.
            state.cap = limits.cap;
            if state.has_room() && state.waiting.is_empty() {
                state.in_flight += 1;
                return Ok(Permit(Some(self.clone())));
            }
            if state.waiting.len() >= limits.queue {
                state.refused += 1;
                return Err(BatchRefusal::Full(state.waiting.len()));
            }
            let (tell, told) = oneshot::channel();
            let id = state.next;
            state.next += 1;
            state.queued += 1;
            state.waiting.insert(id, tell);
            (Place { lane: self, id }, told)
        };
        self.drain();
        let waited = tokio::time::timeout(limits.wait, &mut told).await;
        drop(place);
        match waited {
            Ok(Ok(permit)) => Ok(permit),
            _ => {
                // Let in at the very moment it ran out: it is in.
                if let Ok(permit) = told.try_recv() {
                    return Ok(permit);
                }
                self.lock().timed_out += 1;
                Err(BatchRefusal::TimedOut(limits.wait))
            }
        }
    }

    /// Lets in whom there is room for (`drainBatch()`).
    fn drain(self: &Arc<Self>) {
        loop {
            let next = {
                let mut state = self.lock();
                if !state.has_room() {
                    return;
                }
                let Some((_, tell)) = state.waiting.pop_first() else {
                    return;
                };
                state.in_flight += 1;
                tell
            };
            // Outside the lock, which a permit takes when it is dropped. One
            // sent and never received is dropped with the channel, and so
            // gives its place up; one that could not be sent gives it up
            // here and not in its `drop()`, which would call this again.
            if let Err(mut unsent) = next.send(Permit(Some(self.clone()))) {
                unsent.0 = None;
                self.lock().in_flight -= 1;
            }
        }
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub fn stats(&self) -> BatchStats {
        let state = self.lock();
        BatchStats {
            in_flight: state.in_flight,
            waiting: state.waiting.len(),
            cap: state.cap,
            queued: state.queued,
            refused: state.refused,
            timed_out: state.timed_out,
        }
    }
}
