// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The repository's revision: the second half of `xacml/xacml_store.ts`.
//!
//! A realm's policies have ONE number, which goes up whenever any of them
//! changes through any door, and every policy carries the number of its last
//! change with a digest of what was numbered. The container records the
//! number and a digest of all of it. So a change nobody has numbered yet, an
//! entry put back from a backup and a number somebody wrote by hand each
//! show as a difference, and the shared counter says what the highest number
//! ever was, which is what a container put back whole is held against.
//!
//! **NUMBERING IS ONE PROCESS'S AT A TIME**, by a claim on what is being
//! numbered, and one attempt per realm in a process, which everybody who
//! asks meanwhile waits for. A policy written while it is being numbered has
//! another digest than the one stamped, so it is still to be numbered.
//!
//! **AN ANSWER THAT IS NOT SETTLED SAYS SO** ([`Settled::is_settled`]); what
//! a caller does with one is its own to decide.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use serde_json::json;
use sts_core::errors::codes;
use sts_core::log::tag;
use tokio::sync::watch;

use crate::ports::{Asked, Fault};
use crate::store::{PolicyRow, PolicyStore};

/// How long one process may take over a change.
pub const CLAIM: Duration = Duration::from_millis(30_000);
/// How long another's change is waited for.
const WAIT: Duration = Duration::from_millis(35_000);
/// How often an attempt starts over for changes made during it.
const ROUNDS: usize = 3;
/// How long an answer waits for the numbering.
pub const REQUEST_WAIT: Duration = Duration::from_millis(3_000);
const HIGHEST_TIMEOUT: Duration = Duration::from_millis(1_000);
/// How long a counter that did not answer is left alone.
const OUTAGE_RETRY: Duration = Duration::from_millis(5_000);

/// The claims' and the counter's scope, and the counter's key.
pub const SCOPE: &str = "xacml.policy-revision";
pub const COUNTER: &str = "repository";

/// What `ou=policies` itself records.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Recorded {
    pub revision: Option<u64>,
    pub digest: String,
}

/// The stamps on `ou=policies` and its entries. Each write changes the two
/// attributes it names and no other: a policy may be saved meanwhile.
#[async_trait]
pub trait Stamps: Send + Sync {
    /// `policyRepository()`: `None` where the realm has no container. It
    /// waits for nothing.
    fn recorded(&self, realm: &str) -> Asked<Option<Recorded>>;
    /// `stampPolicy()`: `xacmlRevision` and `xacmlRevisionDigest`.
    async fn stamp(
        &self,
        realm: &str,
        name: &str,
        revision: u64,
        digest: &str,
    ) -> Asked<bool>;
    /// `stampPolicyRepository()`: `xacmlRepositoryRevision` and
    /// `xacmlRepositoryDigest`.
    async fn record(&self, realm: &str, to: &Recorded) -> Asked<bool>;
}

/// A claim taken, or another's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Claimed {
    /// With what gives it back.
    Taken(String),
    Held,
}

/// The cluster's counters and claims, under [`SCOPE`].
#[async_trait]
pub trait Numbers: Send + Sync {
    /// `cluster_counters.highest()`.
    async fn highest(&self, realm: &str) -> Asked<u64>;
    /// `cluster_counters.next()`: a number above the floor and above every
    /// number given.
    async fn next(&self, realm: &str, floor: u64) -> Asked<u64>;
    /// `cluster_claims.claim()`, for [`CLAIM`].
    async fn claim(&self, realm: &str, value: &str) -> Asked<Claimed>;
    async fn release(&self, handle: &str);
    /// Returns once a claim another holds may have gone, or after a moment
    /// (Node's is 100 ms). A store that is told of a release need not wait
    /// it out.
    async fn wait(&self, realm: &str, value: &str);
}

/// `RevisionState`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RevisionState {
    pub revision: u64,
    pub digest: String,
    pub fingerprint: String,
    /// Whether something is still to be numbered.
    pub is_pending: bool,
    /// The container is older than the highest number given.
    pub is_rollback: bool,
    /// Entries with a number nobody gave.
    pub forged: Vec<String>,
    /// What it was made of; `None` where the directory keeps no generation.
    key: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Settled {
    pub revision: u64,
    pub is_settled: bool,
}

/// `contentDigestOf()`: everything about a policy that a decision depends
/// on.
#[tracing::instrument(level = "debug", skip_all)]
pub fn content_digest(row: &PolicyRow) -> String {
    let of = json!([
        row.name,
        row.document,
        row.enabled,
        row.is_root,
        row.application,
        row.pep_route,
        row.role
    ]);
    crate::hashing::sha256_hex(of.to_string().as_bytes())
}

/// What is known of a realm between questions.
#[derive(Default)]
struct Memory {
    /// The highest number known to be given.
    mark: u64,
    /// The state the counter was last asked for.
    checked: Option<String>,
    /// Until when the counter is left alone.
    outage: Option<Instant>,
    held: Option<(u64, RevisionState)>,
}

type Flight = watch::Receiver<Option<Settled>>;

pub struct Revisions {
    store: Arc<PolicyStore>,
    stamps: Arc<dyn Stamps>,
    numbers: Arc<dyn Numbers>,
    // realm: forgotten with it.
    memory: Mutex<HashMap<String, Memory>>,
    // realm: only while one request runs.
    flights: Mutex<HashMap<String, Flight>>,
}

/// A lock whatever a panicking holder did: nothing here is half written.
fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Revisions {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(
        store: Arc<PolicyStore>,
        stamps: Arc<dyn Stamps>,
        numbers: Arc<dyn Numbers>,
    ) -> Revisions {
        Revisions {
            store,
            stamps,
            numbers,
            memory: Mutex::default(),
            flights: Mutex::default(),
        }
    }

    fn remembering<T>(
        &self,
        realm: &str,
        with: impl FnOnce(&mut Memory) -> T,
    ) -> T {
        let mut memory = locked(&self.memory);
        with(memory.entry(realm.to_string()).or_default())
    }

    /// Lets go of what is known of a realm that is gone.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn forget(&self, realm: &str) {
        locked(&self.memory).remove(realm);
    }

    /// `revisionState()`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn state(&self, realm: &str) -> Asked<RevisionState> {
        // BEFORE the rows, as a snapshot is kept: rows newer than the
        // record leave a change to number, and none is ever missed.
        let recorded = self.stamps.recorded(realm)?;
        let snapshot = self.store.snapshot(realm)?;
        let key = snapshot.generation().map(|generation| {
            let of = recorded.clone().unwrap_or_default();
            let revision = of.revision.map(|n| n.to_string());
            format!(
                "{generation}|{}|{}|{}",
                revision.unwrap_or_default(),
                of.digest,
                if recorded.is_some() { "c" } else { "-" }
            )
        });
        let (mark, held) = self
            .remembering(realm, |memory| (memory.mark, memory.held.clone()));
        if let Some((_, state)) = held.filter(|(at, held)| {
            key.is_some() && *at == mark && held.key == key
        }) {
            return Ok(state);
        }
        let mut state = RevisionState {
            key,
            ..Default::default()
        };
        let mut highest = 0;
        let mut parts = Vec::new();
        for row in &snapshot.rows {
            let digest = content_digest(row);
            let revision = row.revision.unwrap_or(0);
            if revision == 0 || row.revision_digest != digest {
                state.is_pending = true;
            } else {
                if mark > 0 && revision > mark {
                    state.forged.push(row.name.clone());
                    state.is_pending = true;
                }
                highest = highest.max(revision);
            }
            parts.push(format!("{} {digest}", row.name));
        }
        parts.sort();
        let all = parts.join("\n");
        state.fingerprint = crate::hashing::sha256_hex(all.as_bytes());
        state.revision = highest;
        if let Some(recorded) = recorded {
            state.revision = recorded.revision.unwrap_or(0);
            state.is_rollback = mark > 0 && state.revision < mark;
            state.is_pending = state.is_pending
                || state.is_rollback
                || recorded.digest != state.fingerprint
                || state.revision < highest;
            state.digest = recorded.digest;
        }
        self.remembering(realm, |memory| {
            memory.held = Some((mark, state.clone()));
        });
        Ok(state)
    }

    /// `settle()`: numbers what is to be numbered. With a wait, the answer
    /// is what is recorded when the time is up, and the numbering goes on.
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn settle(
        self: &Arc<Self>,
        realm: &str,
        wait: Option<Duration>,
    ) -> Asked<Settled> {
        let mut flight = match self.flying(realm) {
            Some(flight) => flight,
            None => {
                let state = self.state(realm)?;
                let is_checked = state.key.is_none()
                    || self.remembering(realm, |m| m.checked == state.key);
                if !state.is_pending && is_checked {
                    return Ok(Settled {
                        revision: state.revision,
                        is_settled: true,
                    });
                }
                self.start(realm)
            }
        };
        let landed = async {
            let landed = flight.wait_for(Option::is_some).await;
            landed.ok().and_then(|settled| *settled)
        };
        let landed = match wait {
            None => landed.await,
            Some(wait) => {
                let landed = tokio::time::timeout(wait, landed).await;
                landed.unwrap_or_else(|_| {
                    tracing::debug!("settle(): not settled in time.");
                    None
                })
            }
        };
        match landed {
            Some(settled) => Ok(settled),
            None => Ok(Settled {
                revision: self.state(realm)?.revision,
                is_settled: false,
            }),
        }
    }

    /// `settleForAnswer()`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn settle_for_answer(
        self: &Arc<Self>,
        realm: &str,
    ) -> Asked<Settled> {
        self.settle(realm, Some(REQUEST_WAIT)).await
    }

    /// The numbering under way. One whose task is gone is not one.
    fn flying(&self, realm: &str) -> Option<Flight> {
        let flight = locked(&self.flights).get(realm).cloned();
        flight.filter(|flight| flight.has_changed().is_ok())
    }

    /// `startFlight()`, where nobody has started one meanwhile.
    fn start(self: &Arc<Self>, realm: &str) -> Flight {
        let mut flights = locked(&self.flights);
        let flying = flights.get(realm);
        if let Some(flight) = flying.filter(|f| f.has_changed().is_ok()) {
            return flight.clone();
        }
        let (landing, flight) = watch::channel(None);
        flights.insert(realm.to_string(), flight.clone());
        drop(flights);
        let (this, realm) = (self.clone(), realm.to_string());
        tokio::spawn(async move {
            let settled = this.fly(&realm).await;
            locked(&this.flights).remove(&realm);
            // Every receiver may have stopped waiting, which is not a fault.
            landing.send_replace(Some(settled));
        });
        flight
    }

    async fn fly(&self, realm: &str) -> Settled {
        let mut is_done = Ok(false);
        for _ in 0..ROUNDS {
            is_done = self.reconcile(realm).await;
            let again = self.state(realm).is_ok_and(|now| now.is_pending);
            if !matches!(is_done, Ok(true)) || !again {
                break;
            }
        }
        let now = is_done.and_then(|done| Ok((done, self.state(realm)?)));
        match now {
            Ok((is_done, now)) => Settled {
                revision: now.revision,
                is_settled: is_done && !now.is_pending,
            },
            Err(fault) => {
                tracing::warn!(
                    "{}xacml: the policy repository's revisions could not \
                     be reconciled: {fault}",
                    tag(codes::STS_XACML_0349)
                );
                Settled {
                    revision: self.state(realm).map_or(0, |s| s.revision),
                    is_settled: false,
                }
            }
        }
    }

    /// `checkHighWater()`: whether the state may be answered from: the
    /// counter was asked for it, or could not be asked and an earlier state
    /// was checked with nothing changed since.
    async fn check_high_water(&self, realm: &str) -> Asked<bool> {
        let state = self.state(realm)?;
        let (checked, outage) = self.remembering(realm, |memory| {
            (memory.checked.clone(), memory.outage)
        });
        if state.key.is_none() || checked == state.key {
            return Ok(true);
        }
        let servable = !state.is_pending && checked.is_some();
        if servable && outage.is_some_and(|until| until > Instant::now()) {
            return Ok(true);
        }
        let read = self.numbers.highest(realm);
        let read = tokio::time::timeout(HIGHEST_TIMEOUT, read).await;
        let read = read.unwrap_or_else(|_| {
            let most = HIGHEST_TIMEOUT.as_millis();
            Err(Fault(format!("no answer in {most} ms")))
        });
        match read {
            Ok(highest) => {
                self.remembering(realm, |memory| {
                    memory.outage = None;
                    memory.mark = memory.mark.max(highest);
                    memory.checked = state.key;
                });
                Ok(true)
            }
            Err(fault) => {
                let until = Instant::now() + OUTAGE_RETRY;
                self.remembering(realm, |m| m.outage = Some(until));
                tracing::warn!(
                    "{}xacml: the policy revision counter could not be read \
                     ({fault}); {}",
                    tag(codes::STS_XACML_0349),
                    if servable {
                        "no policy change is pending, so the revision \
                         recorded is served, and the counter is asked again \
                         in 5000 ms."
                    } else {
                        "a rollback of ou=policies could not be ruled out, \
                         so the answer is unsettled."
                    }
                );
                Ok(servable)
            }
        }
    }

    /// `reconcileNow()`: whether what there was to number is numbered.
    async fn reconcile(&self, realm: &str) -> Asked<bool> {
        let deadline = Instant::now() + WAIT;
        loop {
            if !self.check_high_water(realm).await? {
                return Ok(false);
            }
            let before = self.state(realm)?;
            if !before.is_pending {
                return Ok(true);
            }
            let (print, at) = (&before.fingerprint, before.revision);
            let value = format!("{realm}\n{print}\n{at}");
            match self.numbers.claim(realm, &value).await {
                Ok(Claimed::Taken(handle)) => {
                    return self.number(realm, &before, &handle).await;
                }
                Ok(Claimed::Held) if Instant::now() >= deadline => {
                    tracing::warn!(
                        "{}xacml: another process held this policy change \
                         for 35000 ms without its revision reaching this \
                         one; the answer is unsettled.",
                        tag(codes::STS_XACML_0352)
                    );
                    return Ok(false);
                }
                Ok(Claimed::Held) => {
                    self.numbers.wait(realm, &value).await;
                }
                Err(fault) => {
                    tracing::warn!(
                        "{}xacml: a policy revision could not be claimed: \
                         {fault}",
                        tag(codes::STS_XACML_0349)
                    );
                    return Ok(false);
                }
            }
        }
    }

    /// Takes the next number and stamps it. The claim is kept where that
    /// went well: whoever saw the same change finds it numbered.
    async fn number(
        &self,
        realm: &str,
        before: &RevisionState,
        handle: &str,
    ) -> Asked<bool> {
        let mark = self.remembering(realm, |memory| memory.mark);
        let floor = before.revision.max(mark);
        let revision = match self.numbers.next(realm, floor).await {
            Ok(revision) => revision,
            Err(fault) => {
                tracing::warn!(
                    "{}xacml: no policy revision could be taken from the \
                     counter ({fault}); the change stands and is numbered \
                     at the next reconcile.",
                    tag(codes::STS_XACML_0349)
                );
                self.numbers.release(handle).await;
                return Ok(false);
            }
        };
        self.remembering(realm, |m| m.mark = m.mark.max(revision));
        let stamped = self.stamp(realm, revision, before.is_rollback).await;
        let is_stamped = matches!(stamped, Ok(0));
        if !is_stamped {
            self.numbers.release(handle).await;
        }
        stamped?;
        let key = self.state(realm)?.key;
        self.remembering(realm, |memory| memory.checked = key);
        Ok(is_stamped)
    }

    /// `stampRevision()`: how many stamps the directory refused. After a
    /// rollback every policy is numbered again.
    async fn stamp(
        &self,
        realm: &str,
        revision: u64,
        everything: bool,
    ) -> Asked<usize> {
        let mark = self.remembering(realm, |memory| memory.mark);
        let mut refused = 0;
        for row in &self.store.snapshot(realm)?.rows {
            let digest = content_digest(row);
            let is_numbered = row
                .revision
                .is_some_and(|n| n > 0 && (mark == 0 || n <= mark));
            if !everything && is_numbered && row.revision_digest == digest {
                continue;
            }
            let done = self
                .stamps
                .stamp(realm, &row.name, revision, &digest)
                .await?;
            refused += usize::from(!done);
        }
        let to = Recorded {
            revision: Some(revision),
            digest: self.state(realm)?.fingerprint,
        };
        if self.stamps.recorded(realm)?.is_none() {
            tracing::debug!("stamp(): no ou=policies; the realm is gone.");
        } else if !self.stamps.record(realm, &to).await? {
            refused += 1;
        }
        if refused > 0 {
            tracing::warn!(
                "{}xacml: the directory refused {refused} revision stamp(s) \
                 for revision {revision}; the next reconcile numbers them \
                 again.",
                tag(codes::STS_XACML_0350)
            );
        }
        Ok(refused)
    }
}
