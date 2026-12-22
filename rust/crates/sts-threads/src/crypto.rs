// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE CRYPTO THREADS (rust/DESIGN.md 4.6.1, D22): password hashing,
//! signing and key generation, off the request threads.
//!
//! In Node these ran on libuv's thread pool (`crypto.scrypt`'s asynchronous
//! form, `common/pq_native.js`), four threads and a queue without a bound.
//! Here:
//!
//! * **A fixed number of threads** (`threads.crypto`), each doing one piece
//!   of work at a time. One scrypt at the default cost holds 32 MiB, so the
//!   number of threads is the number of those held at once. It is why
//!   tokio's blocking pool is not used: that one grows to 512.
//! * **A bounded queue** (`threads.cryptoQueueLimit`). What is held is never
//!   more than the threads and the limit together, decided under the one
//!   lock that also hands work out, so no race admits one more. Past it
//!   [`PoolError::Full`], which the request answers as a 503.
//! * **First come, first served**, as libuv's was.
//! * **A future dropped while its work waits takes the work with it**: a
//!   client that gave up leaves the queue at once, and its place is free.
//!   Work already running finishes and its result is dropped.
//! * **A panic is that work's alone.** The thread goes on.
//! * **Stopping finishes what was taken.** [`CryptoPool::stop`] takes no
//!   more, runs everything already accepted, and returns when the last
//!   thread has ended.
//!
//! **WHAT THE WORK SEES OF ITS CALLER.** The ambient realm and the tokio
//! runtime go with it, so a verification that reads the realm's directory
//! or marks a write (whose flush is a spawned task) does here what it does
//! on a request thread. ANYTHING ELSE THAT IS TASK-LOCAL is taken by a
//! [`Carrier`], which the composition root gives [`CryptoPool::carry`]: the
//! request's call-log state and audit address today, and a unit of work
//! (`rust/UNITS_OF_WORK.md`) when units exist. Without one, work that writes
//! inside a unit writes as nobody's.
//!
//! **Never wait on this pool from one of its own threads**: with every
//! thread waiting there is none left to do the work waited for. The work is
//! a plain closure and cannot `await`, which is most of that rule.

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::pin::Pin;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, RwLock};
use std::task::{Context, Poll};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::realm;
use sts_crypto::signer::{CryptoThreads, SignatureFuture, SigningWork};
use sts_crypto::{CryptoError, CryptoResult};
use tokio::sync::{oneshot, watch};

use crate::shed;

/// Why work was not done.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PoolError {
    /// `threads.cryptoQueueLimit` pieces of work were already waiting.
    Full,
    /// The service is stopping.
    Stopping,
    /// The work itself panicked.
    Panicked,
}

impl PoolError {
    #[tracing::instrument(level = "debug")]
    pub fn code(self) -> ErrorCode {
        match self {
            PoolError::Full => codes::STS_WORKER_0061,
            PoolError::Stopping => codes::STS_WORKER_0063,
            PoolError::Panicked => codes::STS_WORKER_0062,
        }
    }

    /// Whether the same request may be answered a moment later: the 503s.
    #[tracing::instrument(level = "debug")]
    pub fn is_refusal(self) -> bool {
        self != PoolError::Panicked
    }
}

impl fmt::Display for PoolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            PoolError::Full => "this service is busy; try again shortly",
            PoolError::Stopping => "this service is stopping",
            PoolError::Panicked => "a cryptographic operation failed",
        })
    }
}

impl std::error::Error for PoolError {}

impl From<PoolError> for CryptoError {
    fn from(e: PoolError) -> CryptoError {
        CryptoError::coded(e.to_string(), e.code())
    }
}

/// Runs something with a caller's context around it, once.
pub type Around = Box<dyn FnOnce(&mut dyn FnMut()) + Send>;

/// Takes one piece of the calling task's context, to be put around its work
/// on the crypto thread; `None` where there is none to take. The [`Around`]
/// must call what it is given.
pub type Carrier = Box<dyn Fn() -> Option<Around> + Send + Sync>;

/// `work`, inside every one of `arounds`.
fn within(mut arounds: Vec<Around>, work: &mut dyn FnMut()) {
    match arounds.pop() {
        None => work(),
        Some(around) => {
            around(&mut || within(std::mem::take(&mut arounds), work));
        }
    }
}

/// Hands the result to whoever waits; made on the crypto thread once the
/// work has ended, and called after the thread is counted free again.
struct Done {
    deliver: Box<dyn FnOnce() + Send>,
    panicked: bool,
}

struct Job {
    queued: Instant,
    work: Box<dyn FnOnce() -> Done + Send>,
}

/// What the pool counted since it started.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
struct Counts {
    finished: u64,
    refused: u64,
    cancelled: u64,
    panicked: u64,
    /// Work a thread took, whose waits `waited` and `longest` are over.
    started: u64,
    waited: Duration,
    longest: Duration,
    ran: Duration,
}

#[derive(Default)]
struct State {
    /// By number, so the first is the oldest and any can be taken out.
    waiting: BTreeMap<u64, Job>,
    next: u64,
    busy: usize,
    stopping: bool,
    counts: Counts,
    /// When `Full` was last logged: one line a burst, not one a request.
    said_full: Option<Instant>,
}

#[doc(hidden)]
pub struct Shared {
    threads: usize,
    limit: usize,
    state: Mutex<State>,
    work: Condvar,
}

/// How long a full pool stays quiet after saying so.
const SAY_FULL_EVERY: Duration = Duration::from_secs(10);

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        // No work runs under this lock, so nothing can poison it half-way
        // through a change.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Takes the work, or says why not.
    fn accept(
        &self,
        work: Box<dyn FnOnce() -> Done + Send>,
    ) -> Result<u64, PoolError> {
        let mut state = self.lock();
        if state.stopping {
            state.counts.refused += 1;
            return Err(PoolError::Stopping);
        }
        // Work an idle thread is about to take is in `waiting` for a moment
        // and has not had to wait, so it is the total held that is bounded.
        let held = state.busy + state.waiting.len();
        if held >= self.threads + self.limit {
            state.counts.refused += 1;
            let refused = state.counts.refused;
            let quiet = state
                .said_full
                .is_some_and(|at| at.elapsed() < SAY_FULL_EVERY);
            if !quiet {
                state.said_full = Some(Instant::now());
            }
            drop(state);
            if !quiet {
                tracing::warn!(
                    "{}threads: {} pieces of work are waiting for {} crypto \
                     threads (threads.cryptoQueueLimit), so a request that \
                     needed one was refused; {} refused since the start.",
                    tag(codes::STS_WORKER_0061),
                    self.limit,
                    self.threads,
                    refused
                );
            }
            return Err(PoolError::Full);
        }
        let id = state.next;
        state.next += 1;
        state.waiting.insert(
            id,
            Job {
                queued: Instant::now(),
                work,
            },
        );
        drop(state);
        self.work.notify_one();
        Ok(id)
    }

    /// Takes waiting work out: whoever asked for it has gone.
    fn cancel(&self, id: u64) {
        let gone = {
            let mut state = self.lock();
            let gone = state.waiting.remove(&id);
            if gone.is_some() {
                state.counts.cancelled += 1;
            }
            gone
        };
        // Dropped here, outside the lock: it owns what the caller gave it.
        drop(gone);
    }

    /// One thread's life: the oldest work, until there is none and there
    /// will be no more.
    fn serve(&self) {
        let mut state = self.lock();
        loop {
            let Some((_, job)) = state.waiting.pop_first() else {
                if state.stopping {
                    return;
                }
                state = self
                    .work
                    .wait(state)
                    .unwrap_or_else(PoisonError::into_inner);
                continue;
            };
            let started = Instant::now();
            let waited = started.saturating_duration_since(job.queued);
            state.busy += 1;
            state.counts.started += 1;
            state.counts.waited += waited;
            state.counts.longest = state.counts.longest.max(waited);
            drop(state);
            let done = (job.work)();
            state = self.lock();
            state.busy -= 1;
            state.counts.finished += 1;
            state.counts.panicked += u64::from(done.panicked);
            state.counts.ran += started.elapsed();
            drop(state);
            (done.deliver)();
            state = self.lock();
        }
    }
}

/// What the pool is doing and has done, for Thread pools.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct CryptoStats {
    pub threads: usize,
    pub queue_limit: usize,
    pub busy: usize,
    pub waiting: usize,
    /// How long the oldest waiting work has waited so far.
    pub oldest_waiting: Duration,
    pub finished: u64,
    pub refused: u64,
    /// Work whose request had gone before a thread took it.
    pub cancelled: u64,
    pub panicked: u64,
    /// Work a thread took; `waited` and `longest_wait` are over these.
    pub started: u64,
    pub waited: Duration,
    pub longest_wait: Duration,
    pub ran: Duration,
}

/// The pool. Dropping it lets its threads finish what they hold and end;
/// [`stop`](CryptoPool::stop) is what waits for them.
pub struct CryptoPool {
    shared: Arc<Shared>,
    threads: Mutex<Vec<JoinHandle<()>>>,
    carriers: RwLock<Vec<Carrier>>,
    /// How many threads are still running.
    alive: watch::Receiver<usize>,
}

impl fmt::Debug for CryptoPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CryptoPool")
            .field("threads", &self.shared.threads)
            .field("limit", &self.shared.limit)
            .finish_non_exhaustive()
    }
}

/// Counts a thread out however it ends.
struct Alive(Arc<watch::Sender<usize>>);

impl Drop for Alive {
    fn drop(&mut self) {
        self.0.send_modify(|n| *n -= 1);
    }
}

impl CryptoPool {
    /// Starts the threads: `threads` of them, at least one, and room for
    /// `limit` pieces of work to wait.
    #[tracing::instrument(level = "debug")]
    pub fn start(
        threads: usize,
        limit: usize,
    ) -> std::io::Result<Arc<CryptoPool>> {
        let threads = threads.max(1);
        let shared = Arc::new(Shared {
            threads,
            limit,
            state: Mutex::default(),
            work: Condvar::new(),
        });
        let (sender, alive) = watch::channel(0);
        let sender = Arc::new(sender);
        let pool = CryptoPool {
            shared: shared.clone(),
            threads: Mutex::new(Vec::with_capacity(threads)),
            carriers: RwLock::default(),
            alive,
        };
        for n in 0..threads {
            sender.send_modify(|n| *n += 1);
            let alive = Alive(sender.clone());
            let shared = shared.clone();
            // An error drops `pool`, which ends the threads already made.
            let thread = std::thread::Builder::new()
                .name(format!("crypto-{n}"))
                .spawn(move || {
                    let _alive = alive;
                    shared.serve();
                })?;
            pool.handles().push(thread);
        }
        Ok(Arc::new(pool))
    }

    fn handles(&self) -> MutexGuard<'_, Vec<JoinHandle<()>>> {
        self.threads.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Has `carrier` go with everything [`run`](CryptoPool::run) is given
    /// from now on.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn carry(&self, carrier: Carrier) {
        self.carriers
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .push(carrier);
    }

    /// Gives `work` to a crypto thread. It is queued NOW, not when the
    /// future is first polled, and dropping the future takes it back.
    // A hot path (every signature): no span.
    pub fn run<T, F>(&self, work: F) -> Working<T>
    where
        T: Send + 'static,
        F: FnOnce() -> T + Send + 'static,
    {
        let (sender, answer) = oneshot::channel();
        let realm = realm::current();
        let runtime = tokio::runtime::Handle::try_current().ok();
        let arounds: Vec<Around> = self
            .carriers
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter_map(|take| take())
            .collect();
        let job = move || {
            let out = {
                let _entered = runtime.as_ref().map(|r| r.enter());
                catch_unwind(AssertUnwindSafe(|| {
                    let mut work = Some(work);
                    let mut out = None;
                    realm::run_sync(realm, || {
                        within(arounds, &mut || {
                            out = work.take().map(|work| work());
                        });
                    });
                    out
                }))
                // An `Around` that never called its work is at fault as a
                // panic is.
                .unwrap_or(None)
            };
            let panicked = out.is_none();
            if panicked {
                // The panic's own message is on stderr with its place. It is
                // not repeated here: it may quote what was being hashed.
                tracing::error!(
                    "{}threads: work on a crypto thread panicked; only the \
                     request that asked for it failed.",
                    tag(codes::STS_WORKER_0062)
                );
            }
            Done {
                panicked,
                deliver: Box::new(move || {
                    let out = out.ok_or(PoolError::Panicked);
                    if sender.send(out).is_err() {
                        tracing::trace!("threads: nobody waits for this.");
                    }
                }),
            }
        };
        match self.shared.accept(Box::new(job)) {
            Ok(id) => Working::Taken {
                shared: self.shared.clone(),
                id,
                answer,
            },
            Err(why) => {
                shed::note(why);
                Working::Refused(why)
            }
        }
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub fn stats(&self) -> CryptoStats {
        let state = self.shared.lock();
        let c = state.counts;
        CryptoStats {
            threads: self.shared.threads,
            queue_limit: self.shared.limit,
            busy: state.busy,
            waiting: state.waiting.len(),
            oldest_waiting: state
                .waiting
                .first_key_value()
                .map_or(Duration::ZERO, |(_, job)| job.queued.elapsed()),
            finished: c.finished,
            refused: c.refused,
            cancelled: c.cancelled,
            panicked: c.panicked,
            started: c.started,
            waited: c.waited,
            longest_wait: c.longest,
            ran: c.ran,
        }
    }

    fn close(&self) {
        self.shared.lock().stopping = true;
        self.shared.work.notify_all();
    }

    /// Takes no more work, and returns when everything already taken has
    /// been done and its result handed over.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn stop(&self) {
        self.close();
        let mut alive = self.alive.clone();
        if alive.wait_for(|n| *n == 0).await.is_err() {
            // The sender is the threads': gone with the last of them.
            tracing::trace!("threads: the crypto threads had ended.");
        }
        // Each has left `serve()`, so none of these waits.
        let ended = std::mem::take(&mut *self.handles());
        for thread in ended {
            if thread.join().is_err() {
                tracing::error!(
                    "{}threads: a crypto thread ended in a panic.",
                    tag(codes::STS_WORKER_0062)
                );
            }
        }
    }
}

/// Work given to the pool: its result, or why there is none.
#[must_use = "dropping it takes the work back"]
pub enum Working<T> {
    #[doc(hidden)]
    Taken {
        shared: Arc<Shared>,
        id: u64,
        answer: oneshot::Receiver<Result<T, PoolError>>,
    },
    #[doc(hidden)]
    Refused(PoolError),
}

impl<T> Future for Working<T> {
    type Output = Result<T, PoolError>;

    // A hot path (every signature): no span.
    fn poll(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Self::Output> {
        match &mut *self {
            Working::Refused(why) => Poll::Ready(Err(*why)),
            Working::Taken { answer, .. } => {
                Pin::new(answer).poll(context).map(|out| {
                    // The sender goes only with work never run, which is
                    // work this future took back; or with a second poll.
                    out.unwrap_or(Err(PoolError::Stopping))
                })
            }
        }
    }
}

impl<T> Drop for Working<T> {
    fn drop(&mut self) {
        // Work that was taken is no longer waiting, and this finds nothing.
        if let Working::Taken { shared, id, .. } = self {
            shared.cancel(*id);
        }
    }
}

impl Drop for CryptoPool {
    fn drop(&mut self) {
        self.close();
    }
}

/// THE SIGNER'S DOOR: `SoftwareKey` hands its work here.
impl CryptoThreads for CryptoPool {
    // A hot path (every signature): no span.
    fn run(&self, work: SigningWork) -> SignatureFuture<'static> {
        let working = CryptoPool::run(self, work);
        Box::pin(async move { flatten(working.await) })
    }
}

/// The pool's refusal and the work's own error as one.
fn flatten<T>(out: Result<CryptoResult<T>, PoolError>) -> CryptoResult<T> {
    out.unwrap_or_else(|why| Err(why.into()))
}
