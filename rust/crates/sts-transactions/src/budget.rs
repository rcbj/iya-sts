// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! How many identifiers one caller may be given in a while
//! (`websecurity.subjectActShared('transaction-create', …)`): counted by
//! the caller alone and never by address, in the window every node shares,
//! under the key Node counts under, so a node of either kind counts in the
//! same row.
//!
//! A store that cannot be asked leaves this process's own count
//! (`STS-CLUSTER-0023`), as at every limit: the budget is then each node's,
//! which is not a reason to refuse everybody.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::windows::{SharedWindows, RATE_LIMIT_SCOPE};

const DOOR: &str = "transaction-create";
/// `MAX_BUCKETS`.
const MAX_BUCKETS: usize = 20_000;

#[derive(Clone, Copy)]
struct Bucket {
    count: i64,
    until: i64,
}

pub(crate) struct Budget {
    windows: Arc<dyn SharedWindows>,
    // realm: every row runs out by itself.
    held: Mutex<HashMap<String, Bucket>>,
}

impl Budget {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn new(windows: Arc<dyn SharedWindows>) -> Budget {
        Budget {
            windows,
            held: Mutex::default(),
        }
    }

    /// Counts one, and answers the seconds to wait where it is one too many.
    /// `most` of nothing is no budget.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn over(
        &self,
        who: &str,
        most: i64,
        window_s: i64,
        now_ms: i64,
    ) -> Option<i64> {
        if most <= 0 {
            return None;
        }
        let key = format!("{}|id|{}", DOOR, who.to_lowercase());
        let window_ms = window_s.max(1) * 1000;
        let mut counted = None;
        if self.windows.shares() {
            match self.windows.count(RATE_LIMIT_SCOPE, &key, window_ms).await {
                Ok(w) => counted = Some((w.count, w.remaining_ms)),
                Err(why) => tracing::warn!(
                    "{}transactions: a create could not be counted in the \
                     shared store; it is counted in this process, so for now \
                     the budget is per node: {}.",
                    tag(codes::STS_CLUSTER_0023),
                    why
                ),
            }
        }
        let (count, left_ms) =
            counted.unwrap_or_else(|| self.here(&key, window_ms, now_ms));
        (count > most).then(|| ((left_ms.max(0) + 999) / 1000).max(1))
    }

    fn here(&self, key: &str, window_ms: i64, now: i64) -> (i64, i64) {
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        if held.len() >= MAX_BUCKETS && !held.contains_key(key) {
            held.retain(|_, b| b.until > now);
            // Room is made at the insert: the one nearest its end is the one
            // whose loss forgives least.
            if held.len() >= MAX_BUCKETS {
                let soonest = held
                    .iter()
                    .min_by_key(|(_, b)| b.until)
                    .map(|(k, _)| k.clone());
                if let Some(k) = soonest {
                    held.remove(&k);
                }
            }
        }
        let bucket = held
            .entry(key.to_string())
            .or_insert(Bucket { count: 0, until: 0 });
        if bucket.until <= now {
            *bucket = Bucket {
                count: 0,
                until: now + window_ms,
            };
        }
        bucket.count += 1;
        (bucket.count, bucket.until - now)
    }
}
