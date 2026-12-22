// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A VALUE THAT ONLY RISES, AGREED BY EVERY NODE: the port onto
//! `cluster/cluster_counters.js`'s `advance()` (`sts_cluster_counters`),
//! which is how a one-time code is spent once whoever accepted it.
//!
//! Here, and not beside the store that answers it, for [`crate::windows`]'s
//! reason: a crate that spends a code needs no store to depend on. The
//! store's half is `sts_store::counters::StoreCounters`; [`LocalCounters`]
//! is a service of one process with no shared store.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Mutex, PoisonError};

/// What `advanceCounter()` answers: whether the value rose to what was
/// asked, and the highest value held afterwards.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Raised {
    pub advanced: bool,
    pub highest: i64,
}

/// `advance()`'s verdict. Only [`Advance::Ok`] accepts a credential.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Advance {
    /// The value rose to what was asked, and only this caller raised it.
    Ok,
    /// Not above the highest value already accepted, which is this.
    Behind(i64),
    /// It could not be asked, so nothing is proved: the credential is
    /// refused.
    Unproved(String),
}

impl Advance {
    /// `verdictOf(wanted, answer)`: 0 where 0 is held is a counter that is
    /// always zero (a WebAuthn rule), and stands.
    // Hot path (every code spent): no span.
    pub fn of(wanted: i64, raised: Raised) -> Advance {
        if raised.advanced || (wanted == 0 && raised.highest == 0) {
            Advance::Ok
        } else {
            Advance::Behind(raised.highest)
        }
    }
}

/// A future of the counters' store.
pub type CounterFuture<'a> = Pin<Box<dyn Future<Output = Advance> + Send + 'a>>;

/// The counters. `key` is given in clear and is never stored so: an
/// implementation over a shared store digests it.
pub trait Counters: Send + Sync {
    /// `advance({ scope, key, value, realm })`: raises the counter to
    /// `value` where it is below it, in ONE step no other caller can come
    /// between.
    fn advance<'a>(
        &'a self,
        scope: &'a str,
        key: &'a str,
        value: i64,
        realm: &'a str,
    ) -> CounterFuture<'a>;
}

/// The counters of one process, for a service with no shared store.
#[derive(Default)]
pub struct LocalCounters(Mutex<HashMap<[String; 3], i64>>);

impl LocalCounters {
    /// The step itself: the read and the write under one lock.
    // Hot path (every code spent): no span.
    pub fn raise(
        &self,
        scope: &str,
        key: &str,
        value: i64,
        realm: &str,
    ) -> Raised {
        let slot = [scope, realm, key].map(str::to_string);
        let mut held = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        match held.get_mut(&slot) {
            Some(highest) if *highest >= value => Raised {
                advanced: false,
                highest: *highest,
            },
            Some(highest) => {
                *highest = value;
                Raised {
                    advanced: true,
                    highest: value,
                }
            }
            None => {
                held.insert(slot, value);
                Raised {
                    advanced: true,
                    highest: value,
                }
            }
        }
    }
}

impl Counters for LocalCounters {
    fn advance<'a>(
        &'a self,
        scope: &'a str,
        key: &'a str,
        value: i64,
        realm: &'a str,
    ) -> CounterFuture<'a> {
        let verdict = Advance::of(value, self.raise(scope, key, value, realm));
        Box::pin(async move { verdict })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_value_rises_once() {
        let c = LocalCounters::default();
        assert_eq!(c.advance("s", "k", 5, "r").await, Advance::Ok);
        assert_eq!(c.advance("s", "k", 5, "r").await, Advance::Behind(5));
        assert_eq!(c.advance("s", "k", 4, "r").await, Advance::Behind(5));
        assert_eq!(c.advance("s", "k", 6, "r").await, Advance::Ok);
        // Another realm, scope or key is another counter.
        assert_eq!(c.advance("s", "k", 1, "q").await, Advance::Ok);
        assert_eq!(c.advance("t", "k", 1, "r").await, Advance::Ok);
        assert_eq!(c.advance("s", "l", 0, "r").await, Advance::Ok);
        assert_eq!(c.advance("s", "l", 0, "r").await, Advance::Ok);
    }
}
