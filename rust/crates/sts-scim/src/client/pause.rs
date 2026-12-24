// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A service provider that is failing: its queue is held for a time that
//! grows, and then ONE delivery tries it before the others do.
//!
//! The pause is one row for a client, which every sender on every node
//! changes. Each change here is a compare-and-set, worked out again when
//! somebody else's came first, so a success is not undone by a failure
//! counted on a copy from before it.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};

use serde_json::Value;
use sts_core::errors::codes;
use sts_core::log::tag;

use super::{Client, ClientStore, Host, Queue, Row, Settings};
use crate::js;

// How often a change is worked out again. Every round lost is one another
// sender won, so this is far more senders than there are.
const ATTEMPTS: usize = 1024;

/// `scimClient.state`'s pause.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Pause {
    /// Failures in a row.
    pub failures: i64,
    pub paused_until: i64,
    /// The delivery that tries the service provider for the others.
    pub probe: String,
    pub probe_at: i64,
    /// Which run of failures this is: a success ends one and begins the
    /// next.
    pub run: i64,
}

/// The last reconciliation, which is kept beside the pause.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct State {
    pub pause: Pause,
    pub last_reconcile_at: i64,
    pub last_reconcile: Value,
}

/// `mergePause()`: two nodes' copies as one, the same whichever is first.
#[tracing::instrument(level = "debug", skip_all)]
pub fn merge(mine: &State, theirs: &State) -> State {
    let run = mine.pause.run.max(theirs.pause.run);
    let mut pause = Pause {
        run,
        ..Pause::default()
    };
    for one in [&mine.pause, &theirs.pause] {
        if one.run != run {
            continue;
        }
        pause.failures = pause.failures.max(one.failures);
        pause.paused_until = pause.paused_until.max(one.paused_until);
        if (one.probe_at, &one.probe) > (pause.probe_at, &pause.probe) {
            pause.probe = one.probe.clone();
            pause.probe_at = one.probe_at;
        }
    }
    let of = |s: &State| (s.last_reconcile_at, s.last_reconcile.to_string());
    let later = if of(mine) >= of(theirs) { mine } else { theirs };
    State {
        pause,
        last_reconcile_at: later.last_reconcile_at,
        last_reconcile: later.last_reconcile.clone(),
    }
}

/// `backoffMs()`: how long after the `n`-th failure in a row.
#[tracing::instrument(level = "debug", skip(settings, host))]
pub fn backoff_ms(n: i64, settings: &Settings, host: &dyn Host) -> i64 {
    let base = settings.backoff_ms.max(1000) as f64;
    let cap = (settings.max_backoff_ms as f64).max(base);
    let doublings = i32::try_from((n - 1).max(0)).unwrap_or(i32::MAX);
    let ceiling = cap.min(base * 2f64.powi(doublings));
    let wait = ceiling / 2.0 + host.random() * ceiling / 2.0;
    ((wait + 0.5).floor() as i64).max(1000)
}

/// The pause of every client of a realm.
pub struct Pauses<'a> {
    pub store: &'a dyn ClientStore,
    pub queue: &'a dyn Queue,
    pub host: &'a dyn Host,
    pub settings: &'a Settings,
}

impl Pauses<'_> {
    /// `retryDelay()`: how long until the `n`-th attempt.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn retry_delay(&self, n: i64, retry_after_ms: i64) -> i64 {
        backoff_ms(n, self.settings, self.host).max(retry_after_ms)
    }

    /// `holdUntil()`: when a delivery may be tried, or nothing where it may
    /// be now. While the service provider is failing one delivery is the
    /// probe, and which one it is is decided once.
    #[tracing::instrument(level = "debug", skip_all, fields(row = row.id()))]
    pub fn hold_until(&self, row: &Row, at: i64) -> Option<i64> {
        let me = row.id();
        let later = || at + backoff_ms(1, self.settings, self.host);
        for _ in 0..ATTEMPTS {
            let read = self.store.pause(&row.client);
            if read.failures == 0 {
                return None;
            }
            if read.paused_until > at {
                return Some(read.paused_until);
            }
            if read.probe == me {
                return None;
            }
            if !read.probe.is_empty() && self.queue.is_pending(&read.probe) {
                return Some(later());
            }
            let next = Pause {
                probe: me.clone(),
                probe_at: at,
                ..read.clone()
            };
            if self.store.swap_pause(&row.client, &read, &next) {
                return None;
            }
        }
        Some(later())
    }

    /// `notePause()` after a delivery that was made: the run of failures is
    /// over where this delivery may say so.
    #[tracing::instrument(level = "debug", skip_all, fields(row = row.id()))]
    pub fn succeeded(&self, row: &Row) {
        let me = row.id();
        self.change(row, |read| {
            let ends = read.failures == 0
                || read.probe == me
                || read.paused_until <= self.host.now_ms();
            let paused = read.failures != 0 || read.paused_until != 0;
            (ends && paused).then(|| Pause {
                run: read.run + 1,
                ..Pause::default()
            })
        });
    }

    /// `notePause()` after one the service provider was too busy or too
    /// broken to take.
    #[tracing::instrument(level = "debug", skip_all, fields(row = row.id()))]
    pub fn struggled(&self, row: &Row, retry_after_ms: i64) {
        let written = self.change(row, |read| {
            let failures = read.failures + 1;
            let now = self.host.now_ms();
            let wait = self.retry_delay(failures, retry_after_ms);
            Some(Pause {
                failures,
                paused_until: now + wait,
                probe: row.id(),
                probe_at: now,
                run: read.run,
            })
        });
        if let Some(next) = written {
            tracing::warn!(
                "{}scim client \"{}\": the service provider is failing ({} \
                 in a row); its queue is paused.",
                tag(codes::STS_SCIMC_0008),
                row.client,
                next.failures
            );
        }
    }

    fn change(
        &self,
        row: &Row,
        work: impl Fn(&Pause) -> Option<Pause>,
    ) -> Option<Pause> {
        for _ in 0..ATTEMPTS {
            let read = self.store.pause(&row.client);
            let next = work(&read)?;
            if self.store.swap_pause(&row.client, &read, &next) {
                return Some(next);
            }
        }
        tracing::warn!(
            "{}scim client \"{}\": its pause could not be written.",
            tag(codes::STS_SCIMC_0008),
            row.client
        );
        None
    }
}

/// `throttle()`: a client's requests, spaced out to its rate. One for a
/// process, shared by every channel.
#[derive(Debug, Default)]
pub struct Pace {
    // realm: every row runs out by itself.
    next: Mutex<HashMap<String, f64>>,
}

impl Pace {
    /// Takes the next place, and says how many milliseconds away it is.
    ///
    /// Two callers never get the same place: it is read and moved under one
    /// lock, which is not held while anybody waits.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn take(&self, realm: &str, client: &Client, now_ms: i64) -> f64 {
        let rate = js::to_number(&client.max_requests_per_second);
        // Not a number is no rate either.
        if rate.is_nan() || rate <= 0.0 {
            return 0.0;
        }
        let key = format!("{realm}|{}", client.identifier);
        let now = now_ms as f64;
        let mut next = self.next.lock().unwrap_or_else(PoisonError::into_inner);
        let place = next.get(&key).copied().unwrap_or(0.0).max(now);
        next.insert(key, place + 1000.0 / rate.ceil().max(1.0));
        place - now
    }
}
