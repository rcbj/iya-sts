// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE REPORTS' PERIODIC WORK (`reportRegister()` of `report/jobs.ts`), and
//! the node that does it.
//!
//! In a cluster a node started with `STS_REPORT_NODE=true` may hold the
//! lease `ops.reporting`. While one does, the reports run there, by the
//! `.here` jobs of that process, and the cluster's own runs of them do
//! nothing: it says so in the store every time it works (`reporter`), and
//! a stamp older than a minute is a node that stopped.
//!
//! **THE LEASE DECIDES WHERE THE WORK IS DONE, NOT HOW OFTEN.** In the
//! moment both kinds run, each job and each occurrence still has one claim
//! in the store.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_cluster::schedule::{JobSpec, Kind, RunContext, Schedule, Scope, Unit};
use sts_cluster::scheduler::{Cluster, LeaseHandler};
use sts_report::jobs::Reports;
use sts_report::runs::Pass;
use sts_report::staging::CLEANUP_JOB;
use tokio::runtime::Handle;

use super::ReportFamily;

const LEASE: &str = "ops.reporting";
const OWNER: &str = "report/jobs.ts";
const ON_FRONT: &str =
    "The fence is a set in this process; a worker does not share it.";

/// Whether this node is the one that runs the reports.
pub(super) struct Reporter {
    cluster: Arc<dyn Cluster>,
    held: Arc<Held>,
}

#[derive(Default)]
struct Held(AtomicBool);

impl LeaseHandler for Held {
    fn on_gain(&self, token: u64) {
        tracing::info!("report: this node runs the reports now ({token}).");
        self.0.store(true, Ordering::SeqCst);
    }
    fn on_lose(&self) {
        tracing::info!("report: this node runs the reports no longer.");
        self.0.store(false, Ordering::SeqCst);
    }
}

impl Reporter {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn new(cluster: Arc<dyn Cluster>) -> Reporter {
        Reporter {
            cluster,
            held: Arc::default(),
        }
    }

    /// `reportOfferLease()`: once the node has joined.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn offer(&self) {
        let asked = std::env::var("STS_REPORT_NODE");
        if self.cluster.enabled() && asked.is_ok_and(|said| said == "true") {
            self.cluster.lead(LEASE, self.held.clone());
        }
    }

    fn holds(&self) -> bool {
        self.held.0.load(Ordering::SeqCst)
    }

    /// `reportClusterRuns()`.
    fn cluster_runs(&self, reports: &Reports) -> bool {
        let node = self.cluster.node_id();
        !self.cluster.enabled()
            || !(self.holds() || reports.reports_elsewhere(&node))
    }

    /// `reportHereRuns()`, and the stamp that says so. A node that has lost
    /// the lease takes its stamp back here, in a run of its own.
    fn here_runs(&self, reports: &Reports) -> bool {
        let node = self.cluster.node_id();
        if self.holds() {
            reports.stamp_reporter(&node);
            return true;
        }
        if self.cluster.enabled() {
            reports.clear_reporter(&node);
        }
        false
    }
}

type Work = fn(&Reports, &Pass<'_>) -> Json;

/// One of the three works, and the two jobs it is done by.
struct Task {
    id: &'static str,
    title: &'static str,
    describe: &'static str,
    every_ms: f64,
    nice: f64,
    work: Work,
}

const TASKS: [Task; 3] = [
    Task {
        id: "report.drain",
        title: "Report jobs",
        describe: "Claims queued report jobs for this realm, up to the \
                   concurrency caps, and writes each artifact.",
        every_ms: 2_000.0,
        nice: 10.0,
        work: Reports::drain,
    },
    Task {
        id: "report.retention",
        title: "Report retention",
        describe: "Deletes report artifacts past their retention, drops \
                   finished job rows past theirs, and fails a running job \
                   whose fence is gone.",
        every_ms: 60_000.0,
        nice: 12.0,
        work: Reports::retain,
    },
    Task {
        id: "report.schedule",
        title: "Report schedules",
        describe: "Enqueues a job for each due report definition, as its \
                   owner, while that owner can still run the query. Stored \
                   parameter defaults are used. A missing one keeps the slot.",
        every_ms: 60_000.0,
        nice: 8.0,
        work: Reports::schedule,
    },
];

/// Every job of the family.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn every(family: &Arc<ReportFamily>) -> Vec<JobSpec> {
    let mut out = Vec::new();
    for task in &TASKS {
        out.push(clustered(family, task));
        out.push(on_this_node(family, task));
    }
    out.push(clean_up(family));
    out
}

fn clustered(family: &Arc<ReportFamily>, task: &'static Task) -> JobSpec {
    let every = task.every_ms;
    let mut job = JobSpec::new(
        task.id,
        task.title,
        task.describe,
        OWNER,
        Schedule::Every(Arc::new(move || every)),
    );
    job.scope = Scope::Realm;
    job.nice = Some(task.nice);
    job.on_front = Some(ON_FRONT.to_string());
    run_by(job, family, task, Reporter::cluster_runs)
}

fn on_this_node(family: &Arc<ReportFamily>, task: &'static Task) -> JobSpec {
    let every = task.every_ms;
    let mut job = JobSpec::new(
        &format!("{}.here", task.id),
        &format!("{} on this node", task.title),
        &format!(
            "The reporting node's copy of {}. It does nothing unless this \
             process holds ops.reporting.",
            task.id
        ),
        OWNER,
        Schedule::Every(Arc::new(move || every)),
    );
    job.kind = Kind::PerProcess;
    job.scope = Scope::Realm;
    job.quiet = true;
    job.nice = Some(task.nice);
    run_by(job, family, task, Reporter::here_runs)
}

fn run_by(
    mut job: JobSpec,
    family: &Arc<ReportFamily>,
    task: &'static Task,
    is_ours: fn(&Reporter, &Reports) -> bool,
) -> JobSpec {
    let family = family.clone();
    job.run = Some(Arc::new(move |ctx: RunContext| {
        let family = family.clone();
        Box::pin(async move {
            let shared = family.shared.clone();
            let rt = Handle::current();
            let work = move || {
                let reports = &family.reports;
                if !is_ours(&family.reporter, reports) {
                    return json!({ "skipped": true });
                }
                let pass = Pass {
                    rt: &rt,
                    now: (ctx.now_ms)() as i64,
                    still_owner: &*ctx.still_owner,
                };
                (task.work)(reports, &pass)
            };
            shared.waiting(String::new(), work).await
        })
    }));
    job
}

/// `ReportStaging.registerJobs()`: the files a process that stopped left
/// behind. The directory may be this machine's alone, so each process cleans.
fn clean_up(family: &Arc<ReportFamily>) -> JobSpec {
    let mut job = JobSpec::new(
        CLEANUP_JOB,
        "Report build clean-up",
        "In every process: keeps the report files this process is building \
         fresh, and deletes from risk.uploadDirectory a report build no live \
         process has touched for report.asyncMaxMs and fifteen minutes — \
         what a process that stopped mid-build left behind.",
        "report/staging.ts",
        Schedule::EverySetting {
            key: "risk.uploadSweepS".into(),
            unit: Unit::S,
        },
    );
    job.kind = Kind::PerProcess;
    job.quiet = true;
    job.manual = true;
    let family = family.clone();
    job.run = Some(Arc::new(move |_ctx: RunContext| {
        let family = family.clone();
        Box::pin(async move {
            let shared = family.shared.clone();
            let work = move || {
                let parts = family.reports.parts();
                let swept = parts.staging.sweep(parts.limits.async_max_ms());
                json!({ "held": swept.held, "removed": swept.removed })
            };
            shared.waiting(String::new(), work).await
        })
    }));
    job
}
