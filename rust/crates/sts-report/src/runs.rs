// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT THE SCHEDULER DOES WITH THE JOBS AND THE SCHEDULES (the drain, the
//! retention and the schedule of `report/sources.ts`).
//!
//! **A JOB RUNS ONCE.** Whoever runs one holds the store's claim of it for
//! as long as the run may take, and writes its end only while it still does.
//! A run whose process stopped is found by its claim having lapsed, and is
//! FAILED, not run again: its owner may have been answered from part of it.
//! An occurrence of a schedule is claimed the same way, so a leader that was
//! replaced and the one that replaced it do not both queue it.
//!
//! **NOTHING IS SEEN HALF DONE.** A result is stored whole before its job
//! says `completed`, and is removed only after its job says it is gone.
//!
//! **THE OWNER'S RIGHTS ARE ASKED WHEN THE JOB RUNS**, not only when it was
//! queued: somebody whose
//! role was taken away meanwhile is not read a report they could no longer
//! ask for.
//!
//! Every function here waits for the store, so it is for a thread of the
//! blocking pool.

use std::collections::HashMap;
use std::sync::{Arc, PoisonError};
use std::time::{Duration, Instant};

use serde_json::{json, Value as Json};
use sts_cluster::schedule::cron_prev;
use sts_cluster::scheduler::ClaimRefused;
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::realm;
use sts_core::unit::{self, Ended};
use tokio::runtime::Handle;

use crate::catalog::Catalog;
use crate::executor;
use crate::formats::{media_of, Meta};
use crate::jobs::{
    detail, has_result, now, number, parameter_names, text, Reports, Submit,
    HOLDINGS,
};
use crate::query::Plan;
use crate::refusal::Refusal;
use crate::rows::{Row, Rows};
use crate::staging::Built;

const RUN_CLAIM: &str = "report.run";
const SLOT_CLAIM: &str = "report.slot";
/// How long past its reading time a run may take to store what it made.
const STORE_MS: i64 = 120_000;
/// How long before its claim lapses a run writes no more.
const MARGIN_MS: i64 = 5_000;
/// How long an occurrence is one leader's.
const SLOT_MS: f64 = 600_000.0;
/// How often a job's change is worked out before it is given up.
const TRIES: usize = 4;
/// The failures a schedule remembers.
const FAILURES: usize = 8;

/// Why a read did not finish.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Halt {
    /// Its owner, or an administrator, stopped it.
    Cancelled,
    /// The run is no longer this process's to finish.
    Lost,
    Refused(Refusal),
}

impl From<Refusal> for Halt {
    fn from(why: Refusal) -> Halt {
        Halt::Refused(why)
    }
}

/// Whom a job's report is read as (#1176). A query answered in its own
/// request is read as nobody.
#[derive(Debug, Clone, Copy, Default)]
pub struct Owner<'a> {
    pub username: &'a str,
    /// The realm they live in, where it is another.
    pub realm: &'a str,
    /// `user`, `application`, or '' where the row does not say.
    pub kind: &'a str,
}

impl Owner<'_> {
    /// Whether an AuthZEN search may be asked as this owner: the policy is
    /// asked about a person of the realm `here`, by name.
    ///
    /// # Errors
    /// There is no owner, they live in another realm, or the job does not
    /// record them as a person.
    #[tracing::instrument(level = "debug")]
    pub fn person_of(&self, here: &str) -> Result<(), Refusal> {
        let who = if self.username.is_empty() {
            "unknown"
        } else if !self.realm.is_empty() && self.realm != here {
            "of another realm"
        } else if self.kind != "user" {
            "not a person"
        } else {
            return Ok(());
        };
        let said = format!(
            "An AuthZEN search runs as the report's owner, who has to be a \
             person of this realm; this report's owner is {who}."
        );
        Err(Refusal::new(codes::STS_REPORT_0055, "forbidden", said).logged())
    }
}

/// What a read is bounded by, and in whose name it is made.
pub struct Control<'a> {
    started: Instant,
    budget: Duration,
    sync: bool,
    pub owner: Owner<'a>,
    /// What else ends it.
    stop: &'a (dyn Fn() -> Option<Halt> + Send + Sync),
}

impl<'a> Control<'a> {
    #[tracing::instrument(level = "debug", skip(plan, limits, stop))]
    pub fn new(
        plan: &Plan,
        limits: &crate::limits::Limits,
        owner: Owner<'a>,
        stop: &'a (dyn Fn() -> Option<Halt> + Send + Sync),
    ) -> Control<'a> {
        let most = if plan.sync {
            limits.sync_max_ms()
        } else {
            limits.async_max_ms()
        };
        Control {
            started: Instant::now(),
            budget: Duration::from_millis(most.unsigned_abs()),
            sync: plan.sync,
            owner,
            stop,
        }
    }

    /// Whether to go on. A source asks between pages.
    ///
    /// # Errors
    /// The time is up, or the run was stopped.
    // Hot path (every page of a source): no span.
    pub fn check(&self) -> Result<(), Halt> {
        if self.started.elapsed() > self.budget {
            let (code, said) = if self.sync {
                (
                    codes::STS_REPORT_0005,
                    "The query took too long to run synchronously.",
                )
            } else {
                (
                    codes::STS_REPORT_0034,
                    "The report job took too long and was stopped. Nothing \
                     was returned in part.",
                )
            };
            let no = Refusal::new(code, "result_too_large", said);
            return Err(Halt::Refused(no.logged()));
        }
        match (self.stop)() {
            Some(why) => Err(why),
            None => Ok(()),
        }
    }
}

/// Somebody a notice goes to.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Group {
    pub dn: String,
    pub name: String,
    /// Its own `mail`, or ''.
    pub mail: String,
}

/// What a notice came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Sent {
    Yes,
    /// Mail is not set up here, which is no failure of this notice.
    NotSetUp,
    No(String),
}

/// What the runs are done with.
pub trait Ports: Send + Sync {
    /// `audit.record()`, in the ambient realm.
    fn record(&self, row: &Json);
    /// Reads the plan's source, offering each row, and asks `control`
    /// between pages. A source nothing is behind is refused.
    ///
    /// # Errors
    /// The source could not be read, or not to its end.
    fn read(
        &self,
        plan: &Plan,
        rows: &mut Rows<'_>,
        control: &Control<'_>,
    ) -> Result<(), Halt>;
    /// The ambient realm's name, as a report is headed.
    fn realm_name(&self) -> String;
    /// The ambient realm's prefix on a path.
    fn prefix(&self) -> String;
    /// Whether a person's account is disabled or locked in a realm.
    fn owner_disabled(&self, realm: &str, username: &str) -> bool;
    /// The groups of the ambient realm with these DNs.
    fn groups(&self, dns: &[String]) -> Vec<Group>;
    /// `mail.send()` in a realm.
    fn send(&self, realm: &str, request: &Json) -> Sent;
}

/// `reportReadWork()`: the rows a plan answers.
///
/// # Errors
/// The source refused, or the read was stopped.
#[tracing::instrument(level = "debug", skip_all)]
pub fn read(
    plan: &Plan,
    catalog: &Catalog,
    ports: &dyn Ports,
    control: &Control<'_>,
) -> Result<Vec<Row>, Halt> {
    let mut rows = Rows::new(plan, catalog);
    ports.read(plan, &mut rows, control)?;
    // However it ended: a read past its time answers nothing in part.
    control.check()?;
    Ok(rows.finish())
}

/// What a pass was given by the scheduler.
pub struct Pass<'a> {
    pub rt: &'a Handle,
    /// The scheduler's instant.
    pub now: i64,
    pub still_owner: &'a (dyn Fn() -> bool + Send + Sync),
}

/// A job this process holds.
///
/// **ITS CLAIM IS NOT GIVEN BACK** when it has ended: another node may not
/// have heard of that yet, and would find the job still waiting and nobody
/// holding it. The claim lapses by itself.
struct Run<'a> {
    reports: &'a Reports,
    /// What the job's row names this run by.
    runner: String,
    until: Instant,
}

impl Run<'_> {
    fn lapsed(&self) -> bool {
        Instant::now() >= self.until
    }
}

impl Drop for Run<'_> {
    fn drop(&mut self) {
        self.reports
            .running
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.runner);
    }
}

impl Reports {
    // `reportProcessToken()`, told apart by the start of the process too: a
    // container's process is number 1 every time.
    fn process(&self) -> String {
        format!("{}:{}", self.parts.node, self.parts.staging.process())
    }

    /// Changes a job in a unit of its own, and with it the tallies that
    /// follow from what it is now; `None` where `change` found it was not
    /// to be changed. Done again where somebody changed one of the rows
    /// first.
    fn turn<R: Send>(
        &self,
        rt: &Handle,
        id: &str,
        change: impl Fn(&mut Json) -> Option<R>,
    ) -> Option<R> {
        for _ in 0..TRIES {
            let write = async {
                let done = self.jobs.update(id, |row| {
                    change(row).map(|out| (out, row.clone()))
                });
                let (out, row) = done.flatten()?;
                self.settle(&row);
                Some(out)
            };
            let units = &self.parts.units;
            let done = units.run("report.job", write, Option::is_some);
            match rt.block_on(done) {
                Ended::Committed(out) | Ended::RolledBack(out) => return out,
                Ended::Refused(_, why) => {
                    tracing::warn!(
                        "report: job {id} was not changed: {}",
                        why.why
                    );
                    if !why.is_of_the_work() {
                        return None;
                    }
                }
            }
        }
        None
    }

    // The two tallies, as a job's row now says.
    fn settle(&self, job: &Json) {
        let id = text(job, "id");
        let live = matches!(text(job, "status"), "queued" | "running");
        if !live && self.waiting.has(id) {
            self.waiting.delete(id);
        }
        let bytes = has_result(job).then(|| number(job, "byteSize"));
        self.holds(text(job, "owner"), id, bytes);
    }

    /// Takes a waiting job, or `None` where somebody else has it or it was
    /// stopped.
    fn take<'a>(&'a self, rt: &Handle, id: &str) -> Option<Run<'a>> {
        let most = self.parts.limits.async_max_ms() + STORE_MS;
        let until = Instant::now()
            + Duration::from_millis((most - MARGIN_MS).unsigned_abs());
        let here = realm::current_id();
        let asked = self.parts.claims.claim(RUN_CLAIM, id, &here, most as f64);
        match rt.block_on(asked) {
            Ok(_) => {}
            Err(ClaimRefused::Held) => return None,
            Err(ClaimRefused::Store(why)) => {
                tracing::warn!("report: job {id} was not claimed: {why}");
                return None;
            }
        }
        let runner = format!("{}/{id}", self.process());
        self.running
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(runner.clone());
        // This process's from here until it is dropped.
        let run = Run {
            reports: self,
            runner,
            until,
        };
        self.turn(rt, id, |row| {
            (text(row, "status") == "queued").then(|| {
                row["status"] = json!("running");
                row["startedAt"] = json!(now());
                row["runner"] = json!(run.runner);
            })
        })?;
        Some(run)
    }

    /// Whether a running job's runner is gone.
    fn abandoned(&self, rt: &Handle, job: &Json) -> bool {
        let runner = text(job, "runner");
        let running =
            self.running.lock().unwrap_or_else(PoisonError::into_inner);
        if running.contains(runner) {
            return false;
        }
        drop(running);
        if runner.starts_with(&format!("{}/", self.process())) {
            // This process's, and it is not running it.
            return true;
        }
        let here = realm::current_id();
        let id = text(job, "id");
        let asked = self.parts.claims.is_claimed(RUN_CLAIM, id, &here);
        match rt.block_on(asked) {
            Ok(held) => !held,
            Err(why) => {
                // Not known is not gone.
                tracing::warn!("report: job {id} was not looked up: {why}");
                false
            }
        }
    }

    /// `reportDrainWork()`: runs the jobs that wait, oldest first.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn drain(&self, pass: &Pass<'_>) -> Json {
        self.retain(pass);
        let limits = &self.parts.limits;
        let listed = Reports::here(&self.waiting).keys();
        let mut waiting: Vec<Json> = listed
            .iter()
            .filter_map(|id| self.job(id))
            .filter(|job| matches!(text(job, "status"), "queued" | "running"))
            .collect();
        let mut held: HashMap<String, i64> = HashMap::new();
        let mut room = limits.max_concurrent_per_realm();
        waiting.retain(|job| {
            let runs = text(job, "status") == "running";
            if runs {
                room -= 1;
                *held.entry(text(job, "owner").into()).or_default() += 1;
            }
            !runs
        });
        waiting.sort_by_key(|job| number(job, "submittedAt"));
        let mut started = 0;
        for job in &waiting {
            if started >= room || !(pass.still_owner)() {
                break;
            }
            let have = held.entry(text(job, "owner").into()).or_default();
            if *have >= limits.max_concurrent_per_subject() {
                continue;
            }
            if let Some(run) = self.take(pass.rt, text(job, "id")) {
                *have += 1;
                started += 1;
                self.run_one(pass, &run, text(job, "id"));
            }
        }
        json!({ "started": started })
    }

    /// `reportRunOne()`: one job this process holds, to its end.
    fn run_one(&self, pass: &Pass<'_>, run: &Run<'_>, id: &str) {
        let Some(job) = self.job(id) else {
            return;
        };
        self.audit(
            "report.job.start",
            &self.actor(&job),
            &format!("report job {id} started"),
            detail(&job),
        );
        match self.made(pass, run, &job) {
            Ok((built, plan)) => self.finish(pass, run, &job, &built, &plan),
            Err(halt) => self.stopped(pass, run, &job, halt),
        }
    }

    // What the job makes: its rows read as its owner and written to a file.
    fn made(
        &self,
        pass: &Pass<'_>,
        run: &Run<'_>,
        job: &Json,
    ) -> Result<(Built, Plan), Halt> {
        let parts = &self.parts;
        let (id, owner) = (text(job, "id"), text(job, "owner"));
        let refused = |code: ErrorCode, said: &str| {
            Halt::Refused(Refusal::new(code, "forbidden", said))
        };
        let username = self.actor(job);
        // A job queued before its owner was disabled does not run after
        // (#1042).
        let lives = parts.rights.owner_realm(text(job, "ownerRealm"));
        if job["ownerKind"] != "application"
            && parts.ports.owner_disabled(&lives, &username)
        {
            let said = "The owner's account is disabled.";
            return Err(refused(codes::STS_REPORT_0048, said));
        }
        // The job is its owner's own object, so this asks what they hold.
        parts.rights.owner_may_run(job).map_err(|why| Refusal {
            error: "forbidden".to_string(),
            ..why
        })?;
        self.has_room(owner, 0, 0)?;
        let plan =
            self.validate(&job["document"], job["parameters"].as_object())?;
        let stop = || {
            if run.lapsed() || !(pass.still_owner)() {
                return Some(Halt::Lost);
            }
            match self.job(id) {
                Some(now) if now["cancelRequested"] == true => {
                    Some(Halt::Cancelled)
                }
                Some(now) if text(&now, "runner") == run.runner => None,
                _ => Some(Halt::Lost),
            }
        };
        let control = Control::new(
            &plan,
            &parts.limits,
            Owner {
                username: &username,
                realm: text(job, "ownerRealm"),
                kind: text(job, "ownerKind"),
            },
            &stop,
        );
        let rows = read(&plan, &parts.catalog, &*parts.ports, &control)?;
        let meta = Meta {
            realm: parts.ports.realm_name(),
            when: sts_core::time::iso_now(),
        };
        let cap = parts.limits.async_max_bytes().unsigned_abs();
        let mut staged = parts.staging.open(cap)?;
        for piece in executor::pieces(&plan, &rows, &parts.limits, meta)? {
            staged.write(&piece)?;
        }
        let built = staged.finish()?;
        self.has_room(
            owner,
            0,
            i64::try_from(built.bytes).unwrap_or(i64::MAX),
        )?;
        if let Some(halt) = stop() {
            return Err(halt);
        }
        Ok((built, plan))
    }

    // Stores what was made, and only then says that it is there.
    fn finish(
        &self,
        pass: &Pass<'_>,
        run: &Run<'_>,
        job: &Json,
        built: &Built,
        plan: &Plan,
    ) {
        let (id, here) = (text(job, "id"), realm::current_id());
        let artifacts = &self.parts.artifacts;
        let media = media_of(&plan.format);
        let put = artifacts.put(&here, id, built, media);
        if let Err(why) = pass.rt.block_on(put) {
            self.stopped(pass, run, job, Halt::Refused(why));
            return;
        }
        let done = self.turn(pass.rt, id, |row| {
            let ours = text(row, "status") == "running"
                && text(row, "runner") == run.runner
                && !run.lapsed();
            ours.then(|| {
                row["status"] = json!("completed");
                row["error"] = Json::Null;
                row["completedAt"] = json!(now());
                row["byteSize"] = json!(built.bytes);
                row["sha256"] = json!(built.sha256);
                row["mediaType"] = json!(media);
                row.clone()
            })
        });
        let Some(row) = done else {
            // It ended another way meanwhile: nobody is to find this.
            self.discard(pass.rt, id);
            self.stopped(pass, run, job, Halt::Lost);
            return;
        };
        self.audit(
            "report.job.complete",
            &self.actor(&row),
            &format!("report job {id} completed"),
            detail(&row),
        );
        self.notify(&row);
    }

    fn discard(&self, rt: &Handle, id: &str) {
        let here = realm::current_id();
        if let Err(why) = rt.block_on(self.parts.artifacts.remove(&here, id)) {
            // Removed with its job, when that goes.
            tracing::warn!("report: job {id}'s result was not removed: {why}");
        }
    }

    // `reportFailJob()` and `reportCancelJob()`.
    fn stopped(&self, pass: &Pass<'_>, run: &Run<'_>, job: &Json, halt: Halt) {
        let id = text(job, "id");
        let (status, error, code) = match &halt {
            Halt::Cancelled => {
                ("cancelled", Json::Null, codes::STS_REPORT_0032)
            }
            Halt::Lost => {
                ("failed", json!("unavailable"), codes::STS_REPORT_0025)
            }
            Halt::Refused(why) => ("failed", json!(why.error), why.code),
        };
        let ended = self.turn(pass.rt, id, |row| {
            let ours = text(row, "status") == "running"
                && text(row, "runner") == run.runner;
            ours.then(|| {
                row["status"] = json!(status);
                row["error"] = error.clone();
                row["completedAt"] = json!(now());
                row.clone()
            })
        });
        // Ended by somebody else, who said so.
        let Some(row) = ended else {
            return;
        };
        let cancelled = status == "cancelled";
        tracing::warn!("{}report: job {id} was {status}.", tag(code));
        self.record(json!({
            "action": if cancelled { "report.job.cancel" }
                      else { "report.job.fail" },
            "outcome": if cancelled { "success" } else { "error" },
            "errorCode": code.as_str(),
            "actor": self.actor(&row),
            "summary": format!(
                "report job {id} {}",
                if cancelled { "was cancelled" } else { "failed" }
            ),
            "detail": detail(&row),
        }));
        self.notify(&row);
    }

    /// `reportRetainWork()`: the runs whose process is gone are failed,
    /// results past their retention removed, and jobs past theirs with them.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn retain(&self, pass: &Pass<'_>) -> Json {
        let limits = &self.parts.limits;
        let artifact_ms = limits.artifact_retention_s() * 1000;
        let job_ms = limits.job_retention_s() * 1000;
        let ended_at = |job: &Json| match number(job, "completedAt") {
            0 => number(job, "submittedAt"),
            at => at,
        };
        let expired = |job: &Json| {
            text(job, "status") == "completed"
                && pass.now - number(job, "completedAt") > artifact_ms
        };
        let over = |job: &Json| {
            !matches!(text(job, "status"), "queued" | "running")
                && pass.now - ended_at(job) > job_ms
        };
        let due = self.jobs(|job| {
            text(job, "status") == "running" || expired(job) || over(job)
        });
        let (mut gone, mut failed, mut removed) = (0, 0, 0);
        for job in &due {
            if !(pass.still_owner)() {
                break;
            }
            let id = text(job, "id");
            if text(job, "status") == "running" {
                if self.abandoned(pass.rt, job) && self.lost(pass, job) {
                    failed += 1;
                }
                continue;
            }
            if expired(job) {
                // Said before it is so: nobody is shown a result whose
                // pieces are being taken away.
                let said = self.turn(pass.rt, id, |row| {
                    expired(row).then(|| {
                        row["status"] = json!("expired");
                        row["byteSize"] = Json::Null;
                    })
                });
                if said.is_none() {
                    continue;
                }
                self.discard(pass.rt, id);
                gone += 1;
            }
            if over(job) {
                let here = realm::current_id();
                let left = self.parts.artifacts.remove(&here, id);
                if let Err(why) = pass.rt.block_on(left) {
                    // Its row is what the next pass finds it by.
                    tracing::warn!("report: job {id} was kept: {why}");
                    continue;
                }
                let write = async {
                    self.jobs.delete(id);
                    self.holds(text(job, "owner"), id, None);
                };
                let done = self.parts.units.run("report.job", write, |()| true);
                if matches!(pass.rt.block_on(done), Ended::Committed(_)) {
                    removed += 1;
                }
            }
        }
        self.reconcile(pass);
        json!({ "expired": gone, "failed": failed, "removed": removed })
    }

    /// `ReportHoldings.rewriteFromJobs()`, and the same for the jobs that
    /// wait: what a process that stopped between two writes left. Each row
    /// that differs is put right in a unit of its own, from the jobs as they
    /// are then.
    fn reconcile(&self, pass: &Pass<'_>) {
        let mut truth: HashMap<String, Vec<String>> = HashMap::new();
        let mut live: Vec<String> = Vec::new();
        Reports::here(&self.jobs).pick(|id, job| {
            if has_result(job) {
                let owner = text(job, "owner").to_string();
                truth.entry(owner).or_default().push(id.to_string());
            }
            if matches!(text(job, "status"), "queued" | "running") {
                live.push(id.to_string());
            }
            false
        });
        let tallied = Reports::here(&self.control)
            .pick(|key, _| key.starts_with(HOLDINGS));
        for (key, row) in &tallied {
            let owner = key.strip_prefix(HOLDINGS).unwrap_or_default();
            let ids = truth.entry(owner.to_string()).or_default();
            let jobs = row["jobs"].as_object().into_iter().flatten();
            ids.extend(jobs.map(|(id, _)| id.clone()));
        }
        live.extend(Reports::here(&self.waiting).keys());
        let mut doubtful: Vec<String> = truth.into_values().flatten().collect();
        doubtful.append(&mut live);
        doubtful.sort_unstable();
        doubtful.dedup();
        doubtful.retain(|id| !self.agrees(id));
        for id in &doubtful {
            if !(pass.still_owner)() {
                return;
            }
            let write = async {
                match self.job(id) {
                    Some(job) => {
                        self.settle(&job);
                        self.lists(id, &job);
                    }
                    None => self.forget(id),
                }
            };
            let done = self.parts.units.run("report.tally", write, |()| true);
            if let Ended::Refused(_, why) = pass.rt.block_on(done) {
                // The next pass finds it again.
                tracing::debug!("report: a tally waits: {}", why.why);
            }
        }
    }

    // Whether the tallies say of a job what its row does.
    fn agrees(&self, id: &str) -> bool {
        let listed = self.waiting.get(id);
        let Some(job) = self.job(id) else {
            // Its result may still be in somebody's tally.
            return false;
        };
        let live = matches!(text(&job, "status"), "queued" | "running");
        let key = format!("{HOLDINGS}{}", text(&job, "owner"));
        let held = self.control.get(&key);
        let held = held.as_ref().map_or(&Json::Null, |row| &row["jobs"][id]);
        let bytes = if has_result(&job) {
            json!(number(&job, "byteSize"))
        } else {
            Json::Null
        };
        live == listed.is_some() && *held == bytes
    }

    // A live job is in the list.
    fn lists(&self, id: &str, job: &Json) {
        let live = matches!(text(job, "status"), "queued" | "running");
        if live && !self.waiting.has(id) {
            self.waiting.set(
                id,
                json!({ "owner": job["owner"],
                        "definition": job["definitionId"] }),
            );
        }
    }

    // A job that is gone is nobody's.
    fn forget(&self, id: &str) {
        if self.waiting.has(id) {
            self.waiting.delete(id);
        }
        let holding = Reports::here(&self.control).pick(|key, row| {
            key.starts_with(HOLDINGS) && !row["jobs"][id].is_null()
        });
        for (key, _) in holding {
            let owner = key.strip_prefix(HOLDINGS).unwrap_or_default();
            self.holds(owner, id, None);
        }
    }

    // A running job whose runner is gone.
    fn lost(&self, pass: &Pass<'_>, job: &Json) -> bool {
        let (id, runner) = (text(job, "id"), text(job, "runner"));
        let ended = self.turn(pass.rt, id, |row| {
            let same = text(row, "status") == "running"
                && text(row, "runner") == runner;
            same.then(|| {
                row["status"] = json!("failed");
                row["error"] = json!("unavailable");
                row["completedAt"] = json!(pass.now);
            })
        });
        if ended.is_none() {
            return false;
        }
        // What it stored before it stopped, if it got so far.
        self.discard(pass.rt, id);
        tracing::warn!(
            "{}report: a running job lost its fence and was marked failed.",
            tag(codes::STS_REPORT_0025)
        );
        self.record(json!({
            "action": "report.job.fail", "outcome": "error",
            "errorCode": codes::STS_REPORT_0025.as_str(),
            "actor": self.actor(job),
            "summary": format!("report job {id} lost its fence"),
            "detail": detail(job),
        }));
        true
    }

    /// `reportScheduleWork()`: queues a job for each occurrence that is due.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn schedule(&self, pass: &Pass<'_>) -> Json {
        let slot_of = |row: &Json| {
            let when = text(row, "schedule");
            if row["scheduleEnabled"] != true || when.is_empty() {
                return None;
            }
            let slot = cron_prev(when, pass.now)?;
            // A leader whose clock is behind does not go back to one that
            // was run.
            (row["lastSlot"].is_null() || number(row, "lastSlot") < slot)
                .then_some(slot)
        };
        let due = self.definitions(|row| slot_of(row).is_some());
        let mut enqueued = 0;
        for one in &due {
            if !(pass.still_owner)() {
                break;
            }
            let Some(slot) = slot_of(one) else {
                continue;
            };
            let id = text(one, "id");
            let here = realm::current_id();
            let lane = format!("{id}|{slot}");
            let asked =
                self.parts.claims.claim(SLOT_CLAIM, &lane, &here, SLOT_MS);
            let claim = match pass.rt.block_on(asked) {
                Ok(claim) => claim,
                Err(ClaimRefused::Held) => continue,
                Err(ClaimRefused::Store(why)) => {
                    tracing::warn!("report: a schedule waits: {why}");
                    break;
                }
            };
            let work = async {
                // Before it is read: an edit under way is waited for, and
                // one that comes waits for this.
                let one = self.defining.clone().lock_owned().await;
                let _one = unit::hold_once(
                    Arc::as_ptr(&self.defining) as usize,
                    || one,
                );
                let row = self.definition(id)?;
                (slot_of(&row) == Some(slot)).then(|| self.due(&row, slot))
            };
            let done =
                self.parts
                    .units
                    .run("report.schedule", work, Option::is_some);
            let spent = match pass.rt.block_on(done) {
                Ended::Committed(Some((queued, spent))) => {
                    enqueued += i32::from(queued);
                    spent
                }
                Ended::Committed(None) | Ended::RolledBack(_) => false,
                Ended::Refused(_, why) => {
                    tracing::warn!(
                        "report: a schedule is asked again: {}",
                        why.why
                    );
                    false
                }
            };
            if !spent {
                let back = self.parts.claims.release(&claim.handle);
                pass.rt.block_on(back);
            }
        }
        json!({ "enqueued": enqueued })
    }

    // One occurrence: whether it was queued, and whether it is spent.
    fn due(&self, row: &Json, slot: i64) -> (bool, bool) {
        let id = text(row, "id");
        let spend = |failure: Option<&str>, spent: bool| {
            self.definitions.update(id, |row| {
                if spent {
                    row["lastSlot"] = json!(slot);
                }
                if let Some(said) = failure {
                    note(row, said);
                }
            });
            (false, spent)
        };
        // A run that already waits is this occurrence's.
        let busy = !Reports::here(&self.waiting)
            .pick(|_, job| text(job, "definition") == id)
            .is_empty();
        if busy {
            return spend(None, true);
        }
        let skipped = |code: ErrorCode, why: &str| {
            tracing::warn!(
                "{}report: a schedule was skipped: {why}",
                tag(code)
            );
        };
        let username = match self.parts.rights.owner_may_run(row) {
            Ok(username) => username,
            Err(why) => {
                skipped(why.code, &why.description);
                return spend(Some(&why.description), true);
            }
        };
        let lives = self.parts.rights.owner_realm(text(row, "ownerRealm"));
        if row["ownerKind"] != "application"
            && self.parts.ports.owner_disabled(&lives, &username)
        {
            let said = "The owner's account is disabled.";
            skipped(codes::STS_REPORT_0048, said);
            return spend(Some(said), true);
        }
        let names = parameter_names(&row["document"]);
        let bag = row["parameters"].as_object();
        let given =
            |name: &String| bag.is_some_and(|bag| bag.contains_key(name));
        if !names.iter().all(given) {
            // The occurrence is kept: the next pass runs it once there is a
            // value.
            let said = "A saved parameter was not given.";
            skipped(codes::STS_REPORT_0035, said);
            return spend(Some(said), false);
        }
        let bag = bag.filter(|_| !names.is_empty());
        let plan = match self.validate(&row["document"], bag) {
            Ok(plan) => plan,
            Err(why) => {
                skipped(codes::STS_REPORT_0028, &why.description);
                return spend(Some(&why.description), true);
            }
        };
        let queued = self.submit(&Submit {
            owner: text(row, "owner"),
            owner_kind: text(row, "ownerKind"),
            owner_realm: text(row, "ownerRealm"),
            document: &row["document"],
            parameters: bag,
            definition: Some((id, text(row, "name"))),
            notify: row["notify"] == true,
            because: "schedule",
            plan: &plan,
        });
        match queued {
            Ok(_) => {
                spend(None, true);
                (true, true)
            }
            Err(why) => spend(Some(&why.description), false),
        }
    }

    /// `reportNotify()`: the groups the definition is shared with, and its
    /// owner, are told that a job ended.
    fn notify(&self, job: &Json) {
        let definition = text(job, "definitionId");
        if job["notify"] != true || definition.is_empty() {
            return;
        }
        let id = text(job, "id");
        let named = match text(job, "definitionName") {
            "" => definition,
            name => name,
        };
        let here = realm::current_id();
        let actor = self.actor(job);
        let request = |to: &str, key: &str, value: &str, link: &str| {
            json!({
                to: value,
                "template": "report-ready",
                "values": { "username": key, "definition": named,
                            "status": job["status"] },
                "links": { "report": link },
                "actor": actor,
            })
        };
        let link = format!("/report/jobs/{id}");
        let shared = self.definition(definition);
        let groups: Vec<String> = shared
            .iter()
            .flat_map(|row| row["groups"].as_array())
            .flatten()
            .filter_map(|dn| dn.as_str().map(str::to_string))
            .filter(|dn| !dn.trim().is_empty())
            .collect();
        for group in self.parts.ports.groups(&groups) {
            if group.mail.is_empty() {
                self.no_address(job, &group);
                continue;
            }
            let mut ask = request("groupDn", &group.name, &group.dn, &link);
            ask["dedupKey"] = json!(format!("report-ready:{id}:{}", group.dn));
            self.told(job, &self.parts.ports.send(&here, &ask));
        }
        if actor.is_empty() || actor == text(job, "owner") {
            return;
        }
        // An owner of another realm is told from THEIRS, where their address
        // is, with a link to this one (#1038).
        let lives = self.parts.rights.owner_realm(text(job, "ownerRealm"));
        let link = if lives == here {
            link
        } else {
            format!("{}{link}", self.parts.ports.prefix())
        };
        let mut ask = request("username", &actor, &actor, &link);
        ask["dedupKey"] = json!(format!("report-ready:{id}"));
        self.told(job, &self.parts.ports.send(&lives, &ask));
    }

    fn no_address(&self, job: &Json, group: &Group) {
        let id = text(job, "id");
        tracing::error!(
            "{}report: job {id} finished with Notify on, and the group {} \
             it is shared with has no mail attribute, so that group was not \
             sent the notice.",
            tag(codes::STS_REPORT_0037),
            group.dn
        );
        let mut about = detail(job);
        about["group"] = json!(group.dn);
        self.record(json!({
            "action": "report.notify", "outcome": "error",
            "errorCode": codes::STS_REPORT_0037.as_str(),
            "actor": self.actor(job),
            "summary": format!("report job {id}: the group {} has no mail \
                                attribute", group.dn),
            "detail": about,
        }));
    }

    // `reportNotifyAudit()`.
    fn told(&self, job: &Json, sent: &Sent) {
        let id = text(job, "id");
        let why = match sent {
            Sent::NotSetUp => return,
            Sent::Yes => {
                self.audit(
                    "report.notify",
                    &self.actor(job),
                    &format!("report job {id} notice was sent"),
                    detail(job),
                );
                return;
            }
            Sent::No(why) => why,
        };
        tracing::warn!(
            "{}report: the job finished and the notice was not sent: {why}",
            tag(codes::STS_REPORT_0027)
        );
        self.record(json!({
            "action": "report.notify", "outcome": "error",
            "errorCode": codes::STS_REPORT_0027.as_str(),
            "actor": self.actor(job),
            "summary": format!("report job {id} notice was not sent"),
            "detail": detail(job),
        }));
    }
}

// `reportNoteFailure()`: the newest last.
fn note(row: &mut Json, said: &str) {
    let mut kept = row["failures"].as_array().cloned().unwrap_or_default();
    kept.push(json!({ "at": now(), "description": said }));
    let over = kept.len().saturating_sub(FAILURES);
    kept.drain(..over);
    row["failures"] = json!(kept);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_search_is_asked_only_as_a_person_of_the_realm() {
        let ann = Owner {
            username: "ann",
            realm: "",
            kind: "user",
        };
        assert_eq!(ann.person_of("here"), Ok(()));
        let named = Owner {
            realm: "here",
            ..ann
        };
        assert_eq!(named.person_of("here"), Ok(()));
        let elsewhere = Owner {
            realm: "there",
            ..ann
        };
        let kind = |kind| Owner { kind, ..ann };
        for (owner, who) in [
            // What a query answered in its own request is read as.
            (Owner::default(), "unknown"),
            (elsewhere, "of another realm"),
            (kind("application"), "not a person"),
            (kind(""), "not a person"),
        ] {
            let no = owner.person_of("here").unwrap_err();
            assert_eq!(no.code, codes::STS_REPORT_0055);
            assert_eq!(no.error, "forbidden");
            let ends = format!("this report's owner is {who}.");
            assert!(no.description.ends_with(&ends), "{}", no.description);
        }
    }
}
