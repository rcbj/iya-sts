// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THIS PROCESS'S THREADS (rust/DESIGN.md 4.6.1, D22): the pools of
//! `sts-threads` as the composition root builds them, what a request passes
//! on its way in, and the job that says when the request threads were late.

use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use axum::extract::Request;
use axum::http::{header, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use sts_cluster::schedule::{JobSpec, Kind, Schedule};
use sts_cluster::scheduler::{Loads, RuntimeLoad, WorkerLoad};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::realm::RealmRegistry;
use sts_core::settings::Settings;
use sts_threads::batch::{is_batch, BatchLane, BatchRefusal, Limits, Permit};
use sts_threads::blocking::BlockingThreads;
use sts_threads::container::Container;
use sts_threads::crypto::CryptoPool;
use sts_threads::request::{RequestThreads, WINDOW};
use sts_threads::shed;
use sts_threads::sizes::ThreadSizes;

/// How often a probe asks the request threads how late they are.
const PROBE_MS: f64 = 1000.0;

/// `PersistenceProperties.LAG_WARN_MS`: Node's constant, and its reason —
/// a diagnosis of a process in trouble, not something to tune.
const LATE_WARN_MS: f64 = 5000.0;

/// How long a stop waits for the requests it finds in flight, and for the
/// runs of the scheduler.
pub(crate) const DRAIN: Duration = Duration::from_secs(5);

/// The pools, and what measures them.
#[derive(Clone)]
pub struct Threads {
    pub sizes: ThreadSizes,
    pub crypto: Arc<CryptoPool>,
    pub blocking: BlockingThreads,
    pub request: Arc<RequestThreads>,
    pub batch: Arc<BatchLane>,
}

impl Threads {
    /// The crypto threads, started, at the sizes the settings and the
    /// container give; the request and blocking threads are the runtime's,
    /// which [`ThreadSizes::runtime`] builds from the same sizes.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn start(settings: &Settings) -> Result<Threads, String> {
        let sizes = ThreadSizes::from_settings(settings, &Container::here());
        let crypto = CryptoPool::start(sizes.crypto, sizes.crypto_queue)
            .map_err(|e| {
                format!(
                    "{}runtime: the crypto threads could not start: {}",
                    tag(codes::STS_CORE_0093),
                    e
                )
            })?;
        // What it writes is its caller's operation's (`UNITS_OF_WORK.md`),
        // and the operation ends after it.
        crypto.carry(Box::new(sts_core::unit::carried));
        // A ROW WRITTEN BY WORK DONE THERE IS STILL THE REQUEST'S: its call
        // log, and the address an audit row carries.
        crypto.carry(Box::new(sts_http::call_log::carried));
        crypto.carry(Box::new(|| {
            let address = sts_audit::AuditLog::current_address();
            if address.is_empty() {
                return None;
            }
            Some(Box::new(move |work| {
                // It keeps the address on this THREAD and does not clear it
                // when the work panics: the next request's rows would
                // carry it. So a panic is held until it has.
                let ended = sts_audit::AuditLog::with_source(&address, || {
                    catch_unwind(AssertUnwindSafe(work))
                });
                if let Err(panicked) = ended {
                    resume_unwind(panicked);
                }
            }))
        }));
        tracing::info!(
            "threads: {} request, {} crypto (at most {} waiting) and up to {} \
             blocking.",
            sizes.request,
            sizes.crypto,
            sizes.crypto_queue,
            sizes.blocking
        );
        Ok(Threads {
            sizes,
            crypto,
            blocking: BlockingThreads::new(sizes.blocking),
            request: RequestThreads::new(),
            batch: BatchLane::new(),
        })
    }

    /// What the scheduler reads for `scheduler.niceLagMs`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn loads(&self, load: Arc<RuntimeLoad>) -> Arc<dyn Loads> {
        Arc::new(MeasuredLoad {
            load,
            request: self.request.clone(),
        })
    }

    /// `persistence.event-loop-lag` (`startLagMonitor()`), under Node's id:
    /// it probes every second, and every ten says when the window was late.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn lateness_job(
        &self,
        settings: Arc<Settings>,
        node_name: &str,
    ) -> JobSpec {
        let mut job = JobSpec::new(
            "persistence.event-loop-lag",
            "Request-thread lateness report",
            "Measures, in this process, how late its request threads run \
             work that is ready, and warns when that was more than 5 s — the \
             cause a late lease or claim renewal otherwise leaves unsaid.",
            "rust/bins/sts-runtime/src/threads.rs",
            Schedule::Every(Arc::new(|| PROBE_MS)),
        );
        job.kind = Kind::PerProcess;
        job.quiet = true;
        let request = self.request.clone();
        let node_name = node_name.to_string();
        let reported = Arc::new(Mutex::new(Instant::now()));
        job.run = Some(Arc::new(move |_ctx| {
            let request = request.clone();
            let settings = settings.clone();
            let node_name = node_name.clone();
            let reported = reported.clone();
            Box::pin(async move {
                request.probe().await;
                let due = {
                    let mut at =
                        reported.lock().unwrap_or_else(PoisonError::into_inner);
                    let due = at.elapsed() >= WINDOW;
                    if due {
                        *at = Instant::now();
                    }
                    due
                };
                if due {
                    for line in late_lines(&request, &settings, &node_name) {
                        tracing::warn!("{}", line);
                    }
                }
                Ok(serde_json::Value::Null)
            })
        }));
        job
    }

    /// WAITS FOR WHAT IS IN FLIGHT, then for the crypto threads to finish
    /// what they took. Before the store closes: both may still write.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn stop(&self) {
        if tokio::time::timeout(DRAIN, self.request.idle())
            .await
            .is_err()
        {
            tracing::warn!(
                "threads: {} request(s) had not been answered after {} s and \
                 are not waited for any longer.",
                self.request.running(),
                DRAIN.as_secs()
            );
        }
        if tokio::time::timeout(DRAIN, self.crypto.stop())
            .await
            .is_err()
        {
            tracing::warn!(
                "threads: the crypto threads had not finished what they had \
                 taken after {} s and are not waited for any longer.",
                DRAIN.as_secs()
            );
        }
    }

    /// The batch lane's place for a request of that lane; nothing to hold
    /// for any other. `path` still opens with its realm.
    // A hot path (every request): no span of its own.
    pub async fn admit(
        &self,
        settings: &Settings,
        registry: &RealmRegistry,
        path: &str,
    ) -> Result<Option<Permit>, Box<Response>> {
        let within = registry.match_path(path);
        let path = within.as_ref().map_or(path, |m| m.rest.as_str());
        if !is_batch(settings, path) {
            return Ok(None);
        }
        let limits = Limits::from_settings(settings, self.sizes.request);
        match self.batch.admit(limits).await {
            Ok(permit) => Ok(Some(permit)),
            Err(why) => Err(Box::new(refuse_batch(why))),
        }
    }
}

/// `refuseBatch()`.
fn refuse_batch(why: BatchRefusal) -> Response {
    sts_http::mark(
        (
            StatusCode::SERVICE_UNAVAILABLE,
            [
                (header::RETRY_AFTER, "5"),
                (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
            ],
            why.text(),
        )
            .into_response(),
        why.code(),
    )
}

/// `reportLag()`: what a late window says, one line for the lateness and
/// one for what the threads were doing.
fn late_lines(
    request: &RequestThreads,
    settings: &Settings,
    node_name: &str,
) -> Vec<String> {
    // Asked every time, so the longest that finished is this window's.
    let doing = request.describe();
    let Some(late) = request.lateness() else {
        return Vec::new();
    };
    let mut lines = Vec::new();
    if late.max_ms > LATE_WARN_MS {
        lines.push(format!(
            "{}persistence: this process's request threads (node {}) were up \
             to {:.0} ms late running what was ready in the last {} s (p99 \
             {:.0} ms). Timers — the origin-claim renewal, the cluster \
             heartbeat — ran that late too.",
            tag(codes::STS_STORE_0068),
            node_name,
            late.max_ms,
            WINDOW.as_secs(),
            late.p99_ms
        ));
    }
    // Read where used; 0 is legal and turns the report off.
    let report_ms = settings.value_of("persistence.blockReportMs").as_int();
    if report_ms > 0 && late.max_ms > report_ms as f64 {
        lines.push(format!(
            "{}persistence: while the request threads of node {} were up to \
             {:.0} ms late, {} A time counts waiting as well as computing. \
             The threads are late only when every one of them was busy.",
            tag(codes::STS_STORE_0192),
            node_name,
            late.max_ms,
            doing
        ));
    }
    lines
}

/// The scheduler's view of how busy the request threads are: requests in
/// flight, and the last window's lateness (its 99th percentile, so one late
/// wake among many does not hold every job back).
struct MeasuredLoad {
    load: Arc<RuntimeLoad>,
    request: Arc<RequestThreads>,
}

impl Loads for MeasuredLoad {
    fn workers(&self) -> Vec<WorkerLoad> {
        let lag_ms = self.request.lateness().map(|l| l.p99_ms);
        self.load
            .workers()
            .into_iter()
            .map(|w| WorkerLoad { lag_ms, ..w })
            .collect()
    }

    fn note_lag(&self, ms: f64) {
        self.request.note(ms);
    }
}

/// THE ANSWER TO A REQUEST THE CRYPTO THREADS REFUSED (`shed.rs`): a 503
/// with `Retry-After` in place of whatever failure its handler made of it.
/// Inside the HTTP layer, so the call log records the 503.
// A hot path (every request): no span of its own.
pub async fn answer_the_refused(request: Request, next: Next) -> Response {
    let (response, refused) = shed::watch(next.run(request)).await;
    match refused {
        Some(why)
            if why.is_refusal()
                && (response.status().is_client_error()
                    || response.status().is_server_error()) =>
        {
            // error-code: none — the code is the pool's own refusal's.
            crate::stack::unavailable(why.code())
        }
        _ => response,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // tests

    use std::collections::HashMap;

    use serde_json::json;

    use super::*;

    #[tokio::test]
    async fn a_stop_does_not_wait_for_a_stuck_thread_for_ever() {
        let settings = Settings::new(json!({}), HashMap::new());
        let threads = Threads::start(&settings).unwrap();
        let (go_on, stuck) = std::sync::mpsc::channel::<()>();
        let (begun, at_work) = tokio::sync::oneshot::channel();
        let work = threads.crypto.run(move || {
            begun.send(()).unwrap();
            stuck.recv().is_err()
        });
        at_work.await.unwrap();
        let stopped = tokio::time::timeout(3 * DRAIN, threads.stop()).await;
        assert!(stopped.is_ok(), "it waited for the thread for ever");
        drop(go_on);
        assert!(work.await.unwrap());
    }

    #[test]
    fn a_late_window_says_so_and_what_was_running() {
        let settings = Settings::new(json!({}), HashMap::new());
        let request = RequestThreads::new();
        assert!(late_lines(&request, &settings, "n1").is_empty());
        request.note(40.0);
        assert!(late_lines(&request, &settings, "n1").is_empty());
        let _one = request.begin("POST /oauth2/token".into());
        request.note(6000.0);
        let lines = late_lines(&request, &settings, "n1");
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains("STS-STORE-0068"));
        assert!(lines[0].contains("6000 ms late"));
        assert!(lines[1].contains("STS-STORE-0192"));
        assert!(lines[1].contains("POST /oauth2/token ("), "{}", lines[1]);
        let off = Settings::new(
            json!({ "persistence": { "blockReportMs": 0 } }),
            HashMap::new(),
        );
        assert_eq!(late_lines(&request, &off, "n1").len(), 1);
    }
}
