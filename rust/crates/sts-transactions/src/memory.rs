// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The registry's rows where the service has no database: a map of this
//! process (`common/transactions.ts`'s `rows`, `byStatus`, `liveByRealm`).
//!
//! **It is not a declared store**, though it is state: a write to one is
//! part of the operation's unit of work and is put back when the operation
//! fails, and a redemption stands (`sts_store::transactions`). So each
//! method here is one step under one lock, which no `await` is inside.
//!
//! **It sweeps itself.** Node's four jobs are off without a database, and
//! its map then keeps every finished row until the process ends. Here an
//! insert past a mark, which doubles with what is left, runs the same
//! sweeps first. What a caller is told is the same: an expired row is
//! refused as expired whether or not a sweep has been by.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use sts_store::transactions::{Bound, TransactionRow, TransactionRows};
use sts_store::StoreFuture;

/// How long a finished row and a tombstone are kept, and how many of them.
#[derive(Clone, Copy, Debug)]
pub struct Retention {
    pub body_ms: i64,
    pub tombstone_ms: i64,
    pub tombstones: i64,
}

/// The rows of one process.
pub struct Memory {
    held: Mutex<Held>,
    now: Arc<dyn Fn() -> i64 + Send + Sync>,
    retention: Arc<dyn Fn() -> Retention + Send + Sync>,
}

/// The fewest rows worth sweeping.
const SWEEP_FROM: usize = 4096;

#[derive(Default)]
struct Held {
    rows: HashMap<String, TransactionRow>,
    by_status: HashMap<String, String>,
    /// The rows of a realm that may be live (#2482), so a count reads no
    /// other realm's and no finished one twice.
    live: HashMap<String, HashSet<String>>,
    sweep_at: usize,
}

fn is_live(row: &TransactionRow, now: i64) -> bool {
    match row.redemption.as_str() {
        "ISSUED" => row.expires_at > now,
        "REDEEMED" => row.outcome == "PENDING",
        _ => false,
    }
}

impl Held {
    fn expire(&mut self, now: i64) -> u64 {
        let mut moved = 0;
        for row in self.rows.values_mut() {
            if row.redemption == "ISSUED" && row.expires_at <= now {
                row.redemption = "EXPIRED".into();
                moved += 1;
            }
        }
        moved
    }

    fn purge_bodies(&mut self, now: i64, retention_ms: i64) -> u64 {
        let cutoff = now - retention_ms;
        let past = |at: i64| at > 0 && at <= cutoff;
        let mut moved = 0;
        for row in self.rows.values_mut() {
            let finished = match row.redemption.as_str() {
                "EXPIRED" => past(row.expires_at),
                "REVOKED" => past(row.revoked_at),
                "REDEEMED" => {
                    ["COMPLETED", "FAILED", "UNKNOWN"]
                        .contains(&row.outcome.as_str())
                        && past(row.finished_at)
                }
                _ => false,
            };
            if !finished {
                continue;
            }
            self.by_status.remove(&row.status_hash);
            if let Some(ids) = self.live.get_mut(&row.bound.realm) {
                ids.remove(&row.id_hash);
            }
            row.status_hash = format!("tombstone:{}", row.id_hash);
            row.bound = Bound::default();
            row.redemption = "TOMBSTONE".into();
            row.outcome = String::new();
            row.redemption_id = String::new();
            row.tombstoned_at = now;
            moved += 1;
        }
        moved
    }

    fn drop_stones(&mut self, gone: impl Fn(&TransactionRow) -> bool) -> u64 {
        let before = self.rows.len();
        self.rows
            .retain(|_, r| !(r.redemption == "TOMBSTONE" && gone(r)));
        (before - self.rows.len()) as u64
    }

    fn purge_tombstones(&mut self, now: i64, retention_ms: i64) -> u64 {
        let cutoff = now - retention_ms;
        self.drop_stones(|r| r.tombstoned_at > 0 && r.tombstoned_at <= cutoff)
    }

    fn trim(&mut self, keep: i64) -> u64 {
        let keep = usize::try_from(keep.max(1)).unwrap_or(usize::MAX);
        let mut at: Vec<i64> = self
            .rows
            .values()
            .filter(|r| r.redemption == "TOMBSTONE")
            .map(|r| r.tombstoned_at)
            .collect();
        at.sort_unstable_by_key(|t| std::cmp::Reverse(*t));
        match at.get(keep) {
            Some(edge) => self.drop_stones(|r| r.tombstoned_at < *edge),
            None => 0,
        }
    }
}

impl Memory {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(
        now: Arc<dyn Fn() -> i64 + Send + Sync>,
        retention: Arc<dyn Fn() -> Retention + Send + Sync>,
    ) -> Memory {
        Memory {
            held: Mutex::new(Held {
                sweep_at: SWEEP_FROM,
                ..Held::default()
            }),
            now,
            retention,
        }
    }

    fn held(&self) -> MutexGuard<'_, Held> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// One step: the lock is taken and given back before the future is even
    /// polled, so a caller that goes away leaves nothing half done.
    fn step<T: Send + 'static>(
        &self,
        work: impl FnOnce(&mut Held, i64) -> T,
    ) -> StoreFuture<'_, T> {
        let now = (self.now)();
        let out = work(&mut self.held(), now);
        Box::pin(std::future::ready(Ok(out)))
    }
}

impl TransactionRows for Memory {
    fn shared(&self) -> bool {
        false
    }

    fn insert<'a>(
        &'a self,
        id_hash: &'a str,
        status_hash: &'a str,
        bound: &'a Bound,
        ttl_ms: i64,
    ) -> StoreFuture<'a, bool> {
        let retention = (self.retention)();
        self.step(|held, now| {
            if held.rows.len() >= held.sweep_at {
                held.expire(now);
                held.purge_bodies(now, retention.body_ms);
                held.purge_tombstones(now, retention.tombstone_ms);
                held.trim(retention.tombstones);
                held.live.retain(|_, ids| !ids.is_empty());
                held.sweep_at = (held.rows.len() * 2).max(SWEEP_FROM);
            }
            if held.rows.contains_key(id_hash)
                || held.by_status.contains_key(status_hash)
            {
                return false;
            }
            held.by_status
                .insert(status_hash.to_string(), id_hash.to_string());
            held.live
                .entry(bound.realm.clone())
                .or_default()
                .insert(id_hash.to_string());
            held.rows.insert(
                id_hash.to_string(),
                TransactionRow {
                    id_hash: id_hash.to_string(),
                    status_hash: status_hash.to_string(),
                    bound: bound.clone(),
                    redemption: "ISSUED".into(),
                    created_at: now,
                    expires_at: now + ttl_ms,
                    ..TransactionRow::default()
                },
            );
            true
        })
    }

    fn redeem<'a>(
        &'a self,
        id_hash: &'a str,
        bound: &'a Bound,
        redemption_id: &'a str,
    ) -> StoreFuture<'a, bool> {
        self.step(|held, now| {
            let Some(row) = held.rows.get_mut(id_hash) else {
                return false;
            };
            if row.redemption != "ISSUED"
                || row.bound != *bound
                || row.expires_at <= now
            {
                return false;
            }
            row.redemption = "REDEEMED".into();
            row.outcome = "PENDING".into();
            row.redemption_id = redemption_id.to_string();
            row.redeemed_at = now;
            true
        })
    }

    fn settle<'a>(
        &'a self,
        id_hash: &'a str,
        redemption_id: &'a str,
        outcome: &'a str,
    ) -> StoreFuture<'a, u64> {
        self.step(|held, now| match held.rows.get_mut(id_hash) {
            Some(row)
                if row.redemption == "REDEEMED"
                    && row.outcome == "PENDING"
                    && row.redemption_id == redemption_id =>
            {
                row.outcome = outcome.to_string();
                row.finished_at = now;
                1
            }
            _ => 0,
        })
    }

    fn revoke<'a>(
        &'a self,
        status_hash: &'a str,
        realm: &'a str,
        client_id: &'a str,
        subject: &'a str,
    ) -> StoreFuture<'a, u64> {
        self.step(|held, now| {
            let id = held.by_status.get(status_hash).cloned();
            match id.and_then(|id| held.rows.get_mut(&id)) {
                Some(row)
                    if row.redemption == "ISSUED"
                        && row.bound.realm == realm
                        && row.bound.client_id == client_id
                        && row.bound.subject == subject =>
                {
                    row.redemption = "REVOKED".into();
                    row.revoked_at = now;
                    1
                }
                _ => 0,
            }
        })
    }

    fn by_id<'a>(
        &'a self,
        id_hash: &'a str,
    ) -> StoreFuture<'a, Option<TransactionRow>> {
        self.step(|held, now| {
            held.rows.get(id_hash).map(|r| TransactionRow {
                db_now: now,
                ..r.clone()
            })
        })
    }

    fn by_status<'a>(
        &'a self,
        status_hash: &'a str,
    ) -> StoreFuture<'a, Option<TransactionRow>> {
        self.step(|held, now| {
            let row = held.rows.get(held.by_status.get(status_hash)?)?;
            Some(TransactionRow {
                db_now: now,
                ..row.clone()
            })
        })
    }

    fn count_live<'a>(
        &'a self,
        realm: &'a str,
        most: i64,
    ) -> StoreFuture<'a, i64> {
        self.step(|held, now| {
            let Held { rows, live, .. } = held;
            let Some(ids) = live.get_mut(realm) else {
                return 0;
            };
            // One found dead is not looked at again.
            ids.retain(|id| rows.get(id).is_some_and(|r| is_live(r, now)));
            i64::try_from(ids.len()).unwrap_or(i64::MAX).min(most)
        })
    }

    fn expire(&self) -> StoreFuture<'_, u64> {
        self.step(Held::expire)
    }

    fn purge_bodies(&self, retention_ms: i64) -> StoreFuture<'_, u64> {
        self.step(|held, now| held.purge_bodies(now, retention_ms))
    }

    fn purge_tombstones(&self, retention_ms: i64) -> StoreFuture<'_, u64> {
        self.step(|held, now| held.purge_tombstones(now, retention_ms))
    }

    fn trim_tombstones(&self, keep: i64) -> StoreFuture<'_, u64> {
        self.step(|held, _| held.trim(keep))
    }

    fn retire_pending(&self, older_than_ms: i64) -> StoreFuture<'_, u64> {
        self.step(|held, now| {
            let cutoff = now - older_than_ms;
            let mut moved = 0;
            for row in held.rows.values_mut() {
                if row.redemption == "REDEEMED"
                    && row.outcome == "PENDING"
                    && row.redeemed_at > 0
                    && row.redeemed_at <= cutoff
                {
                    row.outcome = "UNKNOWN".into();
                    row.finished_at = now;
                    moved += 1;
                }
            }
            moved
        })
    }
}
