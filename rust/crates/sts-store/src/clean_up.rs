// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE TWO SWEEPS OF WHAT EVERY NODE SHARES, as jobs of the scheduler
//! (#49 P5): the single-use claims (`cluster_claims.js`'s
//! `ensurePurgeJob()`) and the rate-limit windows (`cluster_counters.js`'s
//! `ensureWindowPurgeJob()`).
//!
//! Each is a CLUSTER job, since a table every process shares needs one sweep
//! for all of them. They are housekeeping only: an expired claim or a passed
//! window is ignored where it is read, whenever the sweep last ran. Both are
//! registered whatever the store is, so every process lists the same jobs,
//! and `off` says why one does not run.

use std::sync::Arc;

use serde_json::json;
use sts_cluster::schedule::{JobSpec, Schedule};
use sts_core::errors::codes;
use sts_core::log::tag;

use crate::driver::Driver;

pub const CLAIMS_JOB: &str = "cluster.claims-purge";
pub const WINDOWS_JOB: &str = "cluster.rate-window-purge";
/// `PURGE_INTERVAL_MS` and `WINDOW_PURGE_INTERVAL_MS` (`cluster/
/// properties.ts`).
const EVERY_MS: f64 = 60_000.0;

/// The two jobs over a store, or over none (memory).
#[tracing::instrument(level = "debug", skip_all)]
pub fn jobs(driver: Option<Arc<dyn Driver>>) -> [JobSpec; 2] {
    [claims_job(driver.clone()), windows_job(driver)]
}

fn claims_job(driver: Option<Arc<dyn Driver>>) -> JobSpec {
    let store = driver.filter(|d| d.shares_claims());
    let mut job = JobSpec::new(
        CLAIMS_JOB,
        "Expired claims sweep",
        "Deletes the single-use claims whose lifetime has passed from the \
         table every node shares.",
        "cluster/cluster_claims.js",
        Schedule::Every(Arc::new(|| EVERY_MS)),
    );
    let held = store.is_some();
    job.off = Some(Arc::new(move |_realm: &str| {
        Ok(off(held, "no shared claims table in this process"))
    }));
    job.run = Some(Arc::new(move |_ctx| {
        let store = store.clone();
        Box::pin(async move {
            let Some(store) = store else {
                return Ok(json!({ "removed": 0 }));
            };
            match store.purge_claims().await {
                Ok(removed) => Ok(json!({ "removed": removed })),
                Err(e) => {
                    tracing::warn!(
                        "{}cluster claims: sweeping expired claims failed: \
                         {}.",
                        tag(codes::STS_CLUSTER_0015),
                        e.message.trim_end_matches('.')
                    );
                    Err(e.message)
                }
            }
        })
    }));
    job
}

fn windows_job(driver: Option<Arc<dyn Driver>>) -> JobSpec {
    let store = driver.filter(|d| d.shares_windows());
    let mut job = JobSpec::new(
        WINDOWS_JOB,
        "Finished rate-limit windows sweep",
        "Deletes the rate-limit windows that have passed from the table \
         every node shares.",
        "cluster/cluster_counters.js",
        Schedule::Every(Arc::new(|| EVERY_MS)),
    );
    let held = store.is_some();
    job.off = Some(Arc::new(move |_realm: &str| {
        Ok(off(held, "no shared rate-limit windows in this process"))
    }));
    job.run = Some(Arc::new(move |_ctx| {
        let store = store.clone();
        Box::pin(async move {
            let Some(store) = store else {
                return Ok(json!({ "removed": 0 }));
            };
            match store.purge_windows().await {
                Ok(removed) => Ok(json!({ "removed": removed })),
                Err(e) => {
                    tracing::warn!(
                        "{}cluster counters: sweeping finished rate-limit \
                         windows failed: {}.",
                        tag(codes::STS_CLUSTER_0024),
                        e.message.trim_end_matches('.')
                    );
                    Err(e.message)
                }
            }
        })
    }));
    job
}

/// `''` where the job runs, else why it does not.
fn off(held: bool, why: &str) -> String {
    if held {
        String::new()
    } else {
        why.to_string()
    }
}
