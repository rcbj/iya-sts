// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! ONE THING DONE ONCE, AND WHOLE. A unit of work compares what it wrote
//! with this process's copy of the store, so two PROCESSES that take one
//! SET at the same time would each act on it. A claim in the shared store
//! lets one of them ([`Here::claim_set`]). And the items of a job are units
//! of their own ([`Here::item`]): a job itself is none.

use std::collections::HashSet;
use std::pin::pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use serde_json::json;
use sts_cluster::scheduler::{release_unless_committed, Claim, ClaimRefused};
use sts_core::realm;
use sts_core::realm_store::RealmMap;
use sts_core::unit::{self, Ended};
use tokio::runtime::Handle;
use tokio::sync::Notify;

use super::here::Here;
use super::Json;

/// How long a SET's claim stands: longer than taking one lasts and than its
/// row needs to reach every node, which is what answers a later copy of it.
const CLAIMED_MS: f64 = 10.0 * 60.0 * 1000.0;
/// How long a second copy waits to learn what became of the first.
const WAITS: Duration = Duration::from_secs(5);

/// The SETs this process is taking.
#[derive(Default)]
pub(super) struct Taking {
    // realm: only while one request runs.
    keys: Mutex<HashSet<String>>,
    ended: Notify,
}

impl Taking {
    // A hot path, so it carries no span.
    fn keys(&self) -> MutexGuard<'_, HashSet<String>> {
        self.keys.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// A SET is this operation's to take until this is dropped.
pub(super) struct Mine {
    of: Arc<Taking>,
    key: String,
}

impl Drop for Mine {
    fn drop(&mut self) {
        self.of.keys().remove(&self.key);
        self.of.ended.notify_waiters();
    }
}

/// The right to take one SET.
pub(super) struct Turn {
    claim: Claim,
    mine: Mine,
}

impl Here {
    /// This process's turn at something, by its name; `None` where another
    /// has it for longer than `waits`.
    #[tracing::instrument(level = "debug", skip(self, rt))]
    pub fn mine(
        &self,
        rt: &Handle,
        named: String,
        waits: Duration,
    ) -> Option<Mine> {
        let of = &self.taking;
        let turn = async {
            loop {
                // Told from here on, so an end just after the look counts.
                let mut ended = pin!(of.ended.notified());
                ended.as_mut().enable();
                if of.keys().insert(named.clone()) {
                    return Mine {
                        of: of.clone(),
                        key: named.clone(),
                    };
                }
                ended.await;
            }
        };
        // The one that has it may want the turn this one has.
        let waited =
            unit::waiting(async { tokio::time::timeout(waits, turn).await });
        rt.block_on(waited).ok()
    }

    /// The right to take one SET, `key` its row in `arrivals`: a claim, or
    /// `None` where it was taken already. `Err` where another node is at it,
    /// or nobody can say; the SET is to be sent again. A copy that is being
    /// taken in this process is waited for.
    ///
    /// The claim is given back if the operation is not kept.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn claim_set(
        &self,
        rt: &Handle,
        scope: &str,
        arrivals: &RealmMap<Json>,
        key: &str,
    ) -> Result<Option<Turn>, String> {
        let here = realm::current_id();
        let mine = self
            .mine(rt, format!("{here} {scope} {key}"), WAITS)
            .ok_or("another copy of it is being taken")?;
        let taken = arrivals
            .get(key)
            .is_some_and(|row| row["verified"] == json!(true));
        if taken {
            return Ok(None);
        }
        let claims = &self.shared.deps.claims;
        match rt.block_on(claims.claim(scope, key, &here, CLAIMED_MS)) {
            Ok(claim) => {
                release_unless_committed(claims, &claim);
                Ok(Some(Turn { claim, mine }))
            }
            Err(ClaimRefused::Held) => {
                Err("another node is taking it, or just did".to_string())
            }
            Err(ClaimRefused::Store(why)) => {
                Err(format!("it could not be claimed: {why}"))
            }
        }
    }

    /// The turn is over: the SET was taken if `took`, and may otherwise come
    /// again. The next copy goes on once the operation has ended, when it
    /// can see what this one wrote.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn turn_over(&self, rt: &Handle, turn: Option<Turn>, took: bool) {
        let Some(Turn { claim, mine }) = turn else {
            return;
        };
        if !took {
            rt.block_on(self.shared.deps.claims.release(&claim.handle));
        }
        unit::hold(mine);
    }

    /// One item of a job, in a unit of its own: everything it writes is
    /// kept, or nothing is. `keep` says it of what the item answered.
    #[tracing::instrument(level = "debug", skip(self, rt, keep, work))]
    pub fn item<T: Send + 'static>(
        &self,
        rt: &Handle,
        name: &str,
        keep: fn(&T) -> bool,
        work: impl FnOnce(&Here, &Handle) -> T + Send + 'static,
    ) -> Result<T, String> {
        let units = &self.shared.deps.units;
        if !units.on() || unit::inside() {
            return Ok(work(self, rt));
        }
        let me = self.clone();
        let ended = rt.block_on(units.run(
            name,
            self.apart(move |rt| work(&me, rt)),
            |out| out.as_ref().is_some_and(keep),
        ));
        match ended {
            Ended::Committed(out) | Ended::RolledBack(out) => {
                out.ok_or_else(|| format!("\"{name}\" stopped"))
            }
            Ended::Refused(_, no) => Err(no.to_string()),
        }
    }
}
