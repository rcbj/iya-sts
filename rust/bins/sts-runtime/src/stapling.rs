// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! OCSP STAPLING ON THIS SERVICE'S OWN LISTENERS (`tls/ocsp_stapling.ts`,
//! #2254, ASVS 5.0.0 12.1.4): the main port, LDAPS and every custom listener
//! answer RFC 6066's `status_request` with the response this service's own
//! responder gives for the certificate they present
//! (`Authority::staple_for()`), made in process and without the network.
//!
//! **One response per context, for every leaf it presents.** OpenSSL picks a
//! leaf per client; the response carries one SingleResponse for each, and
//! the client finds its own by CertID.
//!
//! **Made before the handshake, never in the callback.** OpenSSL's status
//! callback is synchronous and runs on a runtime thread, where a signature
//! (or a hardware module) may not be waited for. The listener puts the
//! response on the connection first and the callback only hands it over.
//!
//! **Kept until something changes it**: a new certificate is a new key here;
//! a serial revoked or released in this process empties its response at once
//! (`on_status_change`), and again when the act is stored; a change at
//! another node arrives with the job's next run
//! (`tls.ocsp-staple-refresh`, per process, a quarter of
//! `pki.crlLifetimeMinutes`).
//!
//! **A staple never fails a handshake.** With the setting off, a
//! certificate from an outside authority, a responder that refuses or a
//! signature slower than [`WAIT`], the handshake goes on without one. A
//! failure is logged when it starts (STS-TLS-0079), a certificate that says
//! REVOKED when it starts saying so (STS-TLS-0080).

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use openssl::error::ErrorStack;
use openssl::ssl::{Ssl, SslContextBuilder};
use sts_cluster::schedule::{JobSpec, Kind, Schedule};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::mode::Mode;
use sts_core::settings::Settings;
use sts_pki::authority::ocsp::Stapled;
use sts_pki::authority::Authority;
use sts_pki::x509::read::Certificate;
use sts_threads::blocking::BlockingThreads;

/// How long a handshake waits for a response being made, at most.
const WAIT: Duration = Duration::from_secs(3);
/// A failed making is not tried again by a handshake sooner than this.
const RETRY: Duration = Duration::from_secs(60);
/// A response no listener served for this long is dropped.
const IDLE: Duration = Duration::from_secs(24 * 3600);
/// At most this many are kept.
const MOST: usize = 64;

/// The certificates a context presents under one issuer, as DER.
#[derive(Debug, Clone)]
pub struct Presented {
    leaves: Vec<Vec<u8>>,
    issuer: Vec<u8>,
    key: String,
}

impl Presented {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(leaves: Vec<Vec<u8>>, issuer: Vec<u8>) -> Presented {
        let digest = |der: &Vec<u8>| -> String {
            sts_crypto::jws_alg::Hash::Sha256
                .digest(der)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect()
        };
        let key = std::iter::once(&issuer)
            .chain(&leaves)
            .map(digest)
            .collect::<Vec<String>>()
            .join("|");
        Presented {
            leaves,
            issuer,
            key,
        }
    }
}

type Response = Arc<Vec<u8>>;

/// Answers `status_request` with what [`put_on`] left on the connection.
#[tracing::instrument(level = "debug", skip_all)]
pub fn answer_status_requests(
    context: &mut SslContextBuilder,
) -> Result<(), ErrorStack> {
    context.set_status_callback(|ssl| Ok(ssl.ocsp_status().is_some()))
}

/// Puts a response on a connection whose handshake has not begun, where
/// OpenSSL keeps it until a client asks. Never an error: a handshake without
/// a staple is a handshake.
// A hot path: at every connection that asks, so no span of its own.
pub fn put_on(ssl: &mut Ssl, der: Response) {
    if let Err(e) = ssl.set_ocsp_status(&der) {
        tracing::debug!("tls: an OCSP response could not be stapled: {e}");
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum State {
    New,
    Current,
    Failing,
    /// Issued by an authority that is not this service's.
    Outside,
}

struct Staple {
    presents: Presented,
    serials: Vec<String>,
    listeners: BTreeSet<String>,
    held: Option<(Response, DateTime<Utc>)>,
    state: State,
    revoked: bool,
    /// Raised by every change of status, so a response asked for before a
    /// change is not kept after it.
    change: u64,
    served: Instant,
    tried: Option<Instant>,
    /// Held by the one that is making it.
    turn: Arc<tokio::sync::Mutex<()>>,
}

impl Staple {
    // A hot path, as `current_for()`: no span.
    fn current(&self) -> Option<Response> {
        let (der, until) = self.held.as_ref()?;
        (Utc::now() < *until).then(|| der.clone())
    }

    fn names(&self) -> String {
        let all: Vec<&str> =
            self.listeners.iter().map(String::as_str).collect();
        all.join(", ")
    }
}

/// What a run of the job did.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Refreshed {
    pub made: usize,
    pub failing: usize,
    pub revoked: usize,
    pub dropped: usize,
}

/// The OCSP responses this process staples.
pub struct Staples {
    authority: Arc<Authority>,
    settings: Arc<Settings>,
    mode: Mode,
    threads: BlockingThreads,
    // realm: by listener certificate, which is the process's; one that is
    // no longer presented goes after `IDLE`.
    rows: Mutex<HashMap<String, Staple>>,
}

impl Staples {
    /// Over this service's certificate authority, told by it of every
    /// serial whose status changes here.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(
        authority: Arc<Authority>,
        settings: Arc<Settings>,
        threads: BlockingThreads,
    ) -> Arc<Staples> {
        let all = Arc::new(Staples {
            authority: authority.clone(),
            mode: Mode::new(settings.clone()),
            settings,
            threads,
            rows: Mutex::new(HashMap::new()),
        });
        let told = Arc::downgrade(&all);
        authority.on_status_change(Box::new(move |serial| {
            let Some(all) = told.upgrade() else {
                return;
            };
            // At once, and again when the act is stored: a handshake
            // between the two would keep the answer from before it.
            all.status_changed(serial);
            let (told, serial) = (told.clone(), serial.to_string());
            sts_core::unit::after_commit(move || {
                if let Some(all) = told.upgrade() {
                    all.status_changed(&serial);
                }
            });
        }));
        all
    }

    fn rows(&self) -> MutexGuard<'_, HashMap<String, Staple>> {
        self.rows.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `enabled()`: `tls.ocspStapling`, `auto` being the mode's answer.
    // A hot path: at every connection that asks, so no span of its own.
    pub fn enabled(&self) -> bool {
        match self.settings.value_of("tls.ocspStapling").as_str() {
            "on" => true,
            "off" => false,
            _ => self.mode.staples_ocsp(),
        }
    }

    /// The response for what a context presents, made now where there is
    /// none, within [`WAIT`].
    // A hot path: at every connection that asks, so no span of its own.
    pub async fn current_for(
        self: &Arc<Self>,
        presents: &Presented,
        listener: &str,
    ) -> Option<Response> {
        if !self.enabled() {
            return None;
        }
        let turn = {
            let mut rows = self.rows();
            if !rows.contains_key(&presents.key) {
                make_room(&mut rows);
                rows.insert(presents.key.clone(), staple_of(presents));
            }
            let one = rows.get_mut(&presents.key)?;
            one.served = Instant::now();
            if !one.listeners.contains(listener) {
                one.listeners.insert(listener.to_string());
            }
            if let Some(der) = one.current() {
                return Some(der);
            }
            let waits = one.state == State::Failing
                && one.tried.is_some_and(|at| at.elapsed() < RETRY);
            if waits || one.state == State::Outside {
                return None;
            }
            one.turn.clone()
        };
        let made = async {
            // Those that came meanwhile find it made.
            let _turn = turn.lock().await;
            if let Some(der) = self.held(&presents.key) {
                return Some(der);
            }
            self.make(&presents.key).await;
            self.held(&presents.key)
        };
        tokio::time::timeout(WAIT, made).await.unwrap_or_else(|_| {
            tracing::debug!("tls: {listener} goes on without a staple");
            None
        })
    }

    fn held(&self, key: &str) -> Option<Response> {
        self.rows().get(key)?.current()
    }

    /// Makes one response, on a thread that may block. What it answers is
    /// kept by the work itself, so a handshake that stopped waiting leaves
    /// it for the next.
    async fn make(self: &Arc<Self>, key: &str) {
        let (all, key) = (self.clone(), key.to_string());
        let work = move || {
            let asked = {
                let mut rows = all.rows();
                let Some(one) = rows.get_mut(&key) else {
                    return;
                };
                one.tried = Some(Instant::now());
                (one.presents.clone(), one.change)
            };
            let (presents, change) = asked;
            let made = all
                .authority
                .staple_for(&presents.leaves, &presents.issuer)
                .map_err(|e| e.to_string());
            if let Some(one) = all.rows().get_mut(&key) {
                if one.change == change {
                    take(one, made);
                }
            }
        };
        if let Err(e) = self.threads.run(work).await {
            tracing::debug!("tls: making a staple ended early: {e}");
        }
    }

    /// `statusChanged()`: not served meanwhile, since it says the status
    /// from before the change; the next handshake has it made.
    fn status_changed(&self, serial: &str) {
        for one in self.rows().values_mut() {
            if one.serials.iter().any(|s| s == serial) {
                one.held = None;
                one.change += 1;
                one.tried = None;
            }
        }
    }

    /// `refresh()`: every response served in the last day made again, and
    /// the rest dropped. The one held is served until its successor is
    /// there.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn refresh(self: &Arc<Self>) -> Refreshed {
        let mut done = Refreshed::default();
        let due: Vec<(String, Arc<tokio::sync::Mutex<()>>)> = {
            let mut rows = self.rows();
            let before = rows.len();
            rows.retain(|_, one| one.served.elapsed() <= IDLE);
            done.dropped = before - rows.len();
            rows.iter()
                .filter(|(_, one)| one.state != State::Outside)
                .map(|(key, one)| (key.clone(), one.turn.clone()))
                .collect()
        };
        for (key, turn) in due {
            let _turn = turn.lock().await;
            self.make(&key).await;
            if let Some(one) = self.rows().get(&key) {
                done.made += 1;
                done.failing += usize::from(one.state == State::Failing);
                done.revoked += usize::from(one.revoked);
            }
        }
        done
    }

    /// `everyMs()`: a quarter of what every response lives, between thirty
    /// seconds and fifteen minutes.
    fn every_ms(&self) -> f64 {
        let minutes = self.settings.value_of("pki.crlLifetimeMinutes").as_int();
        let quarter = minutes.max(1).saturating_mul(15_000);
        #[allow(clippy::cast_precision_loss)] // at most 900000
        let ms = quarter.clamp(30_000, 900_000) as f64;
        ms
    }

    /// `offReason()`.
    fn off_reason(&self) -> String {
        if !self.enabled() {
            "tls.ocspStapling is off (auto is off in development mode)"
                .to_string()
        } else if self.rows().is_empty() {
            "no listener of this process has been asked for a staple yet"
                .to_string()
        } else {
            String::new()
        }
    }

    /// The `tls.ocsp-staple-refresh` job, in every process that holds a
    /// listener.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn job(self: &Arc<Self>) -> JobSpec {
        let every = Arc::downgrade(self);
        let mut job = JobSpec::new(
            "tls.ocsp-staple-refresh",
            "OCSP staple refresh",
            "Re-makes the OCSP response each listener of this process \
             staples (the main port, LDAPS, the debugger and the custom \
             listeners), from this service's own responder, every quarter \
             of pki.crlLifetimeMinutes, so a staple is always well before \
             its nextUpdate and a revocation made elsewhere reaches it. \
             Runs in every node's front process.",
            "tls/ocsp_stapling.ts",
            Schedule::Every(Arc::new(move || {
                every.upgrade().map_or(900_000.0, |all| all.every_ms())
            })),
        );
        job.kind = Kind::PerProcess;
        job.quiet = true;
        let asked = Arc::downgrade(self);
        job.off = Some(Arc::new(move |_realm: &str| {
            Ok(asked
                .upgrade()
                .map_or_else(String::new, |all| all.off_reason()))
        }));
        let owner = Arc::downgrade(self);
        job.run = Some(Arc::new(move |_ctx| {
            let owner = owner.clone();
            Box::pin(async move {
                let done = match owner.upgrade() {
                    Some(all) => all.refresh().await,
                    None => Refreshed::default(),
                };
                Ok(serde_json::json!({ "summary": format!(
                    "{} made, {} failing, {} revoked",
                    done.made, done.failing, done.revoked
                ) }))
            })
        }));
        job
    }
}

/// A bound at the insert, since a cap cannot wait for the job: the one
/// served longest ago goes.
fn make_room(rows: &mut HashMap<String, Staple>) {
    while rows.len() >= MOST {
        let oldest = rows.iter().min_by_key(|(_, one)| one.served);
        let Some(key) = oldest.map(|(key, _)| key.clone()) else {
            return;
        };
        rows.remove(&key);
    }
}

fn staple_of(presents: &Presented) -> Staple {
    let serial = |der: &Vec<u8>| {
        let read = Certificate::from_der(der).ok()?;
        let hex: String =
            read.serial.iter().map(|b| format!("{b:02x}")).collect();
        Some(sts_pki::authority::merge::normal_serial(&hex))
    };
    Staple {
        serials: presents.leaves.iter().filter_map(serial).collect(),
        presents: presents.clone(),
        listeners: BTreeSet::new(),
        held: None,
        state: State::New,
        revoked: false,
        change: 0,
        served: Instant::now(),
        tried: None,
        turn: Arc::default(),
    }
}

/// `took()`: what the responder answered.
fn take(one: &mut Staple, made: Result<Option<Stapled>, String>) {
    let answer = match made {
        Err(why) => return failed(one, &why),
        Ok(None) => {
            if one.state != State::Outside {
                tracing::info!(
                    "tls: the certificate presented on {} was issued by an \
                     authority that is not this service's, so it is not \
                     stapled; a client asks the responder the certificate \
                     names (#2254).",
                    one.names()
                );
            }
            one.state = State::Outside;
            one.held = None;
            return;
        }
        Ok(Some(stapled)) => stapled.answer,
    };
    let until = DateTime::parse_from_rfc3339(&answer.next_update);
    let (true, Ok(until)) = (answer.status == "successful", until) else {
        return failed(
            one,
            &format!("the responder answered {}", answer.status),
        );
    };
    let says = |status: &str| {
        answer
            .answers
            .iter()
            .any(|a| a.get("status").and_then(|s| s.as_str()) == Some(status))
    };
    let revoked = says("revoked");
    if revoked && !one.revoked {
        tracing::warn!(
            "{}tls: the OCSP response stapled on {} says the certificate it \
             presents is REVOKED (serial(s) {}). Every client that asks is \
             told so; replace the certificate.",
            tag(codes::STS_TLS_0080),
            one.names(),
            one.serials.join(", ")
        );
    }
    if one.state == State::Failing {
        tracing::info!(
            "tls: the OCSP staple for {} is current again.",
            one.names()
        );
    }
    one.held = Some((Arc::new(answer.der), until.with_timezone(&Utc)));
    one.revoked = revoked;
    one.state = State::Current;
}

/// `failed()`: the previous response is served while it is current.
fn failed(one: &mut Staple, why: &str) {
    if one.state != State::Failing {
        let goes_on = match (&one.held, one.current()) {
            (Some((_, until)), Some(_)) => format!(
                "with the previous staple until its nextUpdate, {}",
                until.to_rfc3339()
            ),
            _ => "without a staple".to_string(),
        };
        tracing::warn!(
            "{}tls: no OCSP response could be made for the certificate \
             presented on {}: {why}. Handshakes go on {goes_on}; none is \
             failed. tls.ocsp-staple-refresh tries again.",
            tag(codes::STS_TLS_0079),
            one.names()
        );
    }
    one.state = State::Failing;
}

#[cfg(test)]
#[path = "stapling_tests.rs"]
mod stapling_tests;
