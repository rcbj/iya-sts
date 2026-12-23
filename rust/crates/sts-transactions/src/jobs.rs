// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The registry's four sweeps, as jobs of the scheduler
//! (`Transactions.registerJobs()`). Each runs once for the cluster and is
//! off where the rows are this process's own ([`crate::memory`]). They are
//! housekeeping: an identifier past its lifetime is refused whenever the
//! sweep last ran.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_cluster::schedule::{JobSpec, Schedule};

use crate::Transactions;

pub const EXPIRE_JOB: &str = "transactions.expire";
pub const PURGE_BODY_JOB: &str = "transactions.purge-body";
pub const PURGE_TOMBSTONE_JOB: &str = "transactions.purge-tombstone";
pub const RETIRE_JOB: &str = "transactions.retire-pending";

type Swept = Pin<Box<dyn Future<Output = Result<Json, String>> + Send>>;

/// What one of them does, and how often.
struct Sweep {
    id: &'static str,
    title: &'static str,
    describe: &'static str,
    every_ms: f64,
    run: fn(Arc<Transactions>) -> Swept,
}

const SWEEPS: [Sweep; 4] = [
    Sweep {
        id: EXPIRE_JOB,
        title: "Expire transactions",
        describe: "Marks issued transaction identifiers whose lifetime has \
                   passed as expired, on the one registry the installation \
                   shares.",
        every_ms: 60_000.0,
        run: |t| {
            Box::pin(async move { Ok(json!({ "expired": t.expire().await? })) })
        },
    },
    Sweep {
        id: PURGE_BODY_JOB,
        title: "Purge transaction bodies",
        describe: "Replaces terminal transaction rows past their body \
                   retention with a hash tombstone. A pending redemption is \
                   never selected.",
        every_ms: 600_000.0,
        run: |t| {
            Box::pin(async move {
                Ok(json!({ "tombstoned": t.purge_bodies().await? }))
            })
        },
    },
    Sweep {
        id: PURGE_TOMBSTONE_JOB,
        title: "Purge transaction tombstones",
        describe: "Deletes transaction tombstones past their retention, and \
                   the oldest beyond transactions.maxTombstones, so the \
                   registry never refuses a new identifier for want of room. \
                   A live identifier is never deleted.",
        every_ms: 86_400_000.0,
        run: |t| {
            Box::pin(async move {
                Ok(json!({ "removed": t.purge_tombstones().await? }))
            })
        },
    },
    Sweep {
        id: RETIRE_JOB,
        title: "Retire abandoned transaction redemptions",
        describe: "Records the outcome of a redeemed transaction as unknown \
                   once it has been pending longer than \
                   transactions.pendingRetireS, because its response never \
                   settled. The identifier stays used.",
        every_ms: 300_000.0,
        run: |t| {
            Box::pin(async move {
                Ok(json!({ "retired": t.retire_pending().await? }))
            })
        },
    },
];

/// The four jobs over a registry.
#[tracing::instrument(level = "debug", skip_all)]
pub fn jobs(registry: &Arc<Transactions>) -> Vec<JobSpec> {
    SWEEPS
        .iter()
        .map(|sweep| {
            let every_ms = sweep.every_ms;
            let mut job = JobSpec::new(
                sweep.id,
                sweep.title,
                sweep.describe,
                "common/transactions.ts",
                Schedule::Every(Arc::new(move || every_ms)),
            );
            let why = registry.why_no_sweep();
            job.off = Some(Arc::new(move |_realm: &str| Ok(why.to_string())));
            let (registry, run) = (registry.clone(), sweep.run);
            job.run = Some(Arc::new(move |_ctx| run(registry.clone())));
            job
        })
        .collect()
}
