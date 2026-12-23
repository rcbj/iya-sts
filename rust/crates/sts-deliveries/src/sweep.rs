// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The sweep of one kind (`sweep()`, `sweepRealm()`, `summarise()`), a job
//! of the scheduler's: what is due attempted, what nobody could send in time
//! made a dead letter, what ended long ago dropped, and one line that says
//! what this process did.
//!
//! One line, and not one for each failure: a relying party that is down for
//! an hour would otherwise write thousands.

use std::collections::VecDeque;
use std::panic::AssertUnwindSafe;
use std::sync::{Arc, Mutex, PoisonError};

use futures_util::future::join_all;
use futures_util::FutureExt;
use serde_json::{json, Value as Json};
use sts_cluster::schedule::{JobSpec, RunContext, Schedule, Unit};
use sts_core::log::tag;
use sts_core::realm;

use crate::queue::Deliveries;
use crate::row::{num, number, text};

/// What the scheduler is told of a kind's sweep.
#[derive(Debug, Clone, Copy)]
pub struct SweepJob {
    pub id: &'static str,
    pub title: &'static str,
    pub describe: &'static str,
    pub owner: &'static str,
    /// The interval's setting, in seconds.
    pub every: &'static str,
}

fn add(total: &mut Json, one: &Json) {
    for (name, n) in one.as_object().into_iter().flatten() {
        let sum = num(total, name) + n.as_f64().unwrap_or(0.0);
        total[name.as_str()] = number(sum);
    }
}

impl Deliveries {
    /// `scheduleSweep()`: the job, for the scheduler.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn sweep_job(self: &Arc<Self>, job: SweepJob) -> JobSpec {
        let me = self.clone();
        JobSpec {
            run: Some(Arc::new(move |run: RunContext| {
                let me = me.clone();
                Box::pin(async move { Ok(me.sweep(&run).await) })
            })),
            ..JobSpec::new(
                job.id,
                job.title,
                job.describe,
                job.owner,
                Schedule::EverySetting {
                    key: job.every.to_string(),
                    unit: Unit::S,
                },
            )
        }
    }

    /// `sweep()`: every realm, one after another. A realm that fails does
    /// not keep the others from theirs.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn sweep(self: &Arc<Self>, run: &RunContext) -> Json {
        let mut total = json!({ "attempted": 0, "removed": 0, "dead": 0 });
        for id in self.ports.realms.ids() {
            if !(run.still_owner)() {
                break;
            }
            let Some(one) = self.ports.realms.get(&id) else {
                continue;
            };
            // A panic is this realm's, and the others are swept.
            let swept = realm::run(one, self.sweep_realm(run));
            match AssertUnwindSafe(swept).catch_unwind().await {
                Ok(counts) => add(&mut total, &counts),
                Err(_) => tracing::error!(
                    "{}{}: the delivery sweep failed in the \"{id}\" realm.",
                    tag(self.kind.codes.sweep_failed),
                    self.kind.label
                ),
            }
        }
        total
    }

    async fn sweep_realm(self: &Arc<Self>, run: &RunContext) -> Json {
        let keys = &self.kind.settings;
        let at = self.now();
        let kept_s = self.setting(keys.retention_s).max(1.0);
        let old = |row: &Json| at - num(row, "queuedAt") > kept_s * 1000.0;
        let (mut due, mut ended, mut stale) =
            (VecDeque::new(), Vec::new(), Vec::new());
        let all = self.rows.entries();
        let held = all.len();
        for (id, row) in all {
            if text(&row, "state") != "pending" {
                ended.push((num(&row, "queuedAt"), id, old(&row)));
            } else if old(&row) {
                stale.push(row);
            } else if num(&row, "nextAttemptAt") <= at {
                due.push_back(id);
            }
        }
        let dead = stale.len();
        for row in stale {
            self.finish(
                row,
                "dead",
                Some(self.kind.codes.stale),
                &format!(
                    "still unsent {kept_s} seconds after it was queued ({})",
                    keys.retention_s
                ),
            );
        }
        ended.sort_by(|a, b| a.0.total_cmp(&b.0));
        let most = self.setting(keys.max_rows).max(1.0) as usize;
        let over = held.saturating_sub(most);
        let mut removed = 0;
        for (i, (_, id, old)) in ended.iter().enumerate() {
            if (*old || i < over) && self.rows.delete(id) {
                removed += 1;
            }
        }
        let attempted = self.attempt_all(due, run).await;
        let mut out = json!({ "attempted": attempted, "removed": removed,
                              "dead": dead });
        add(&mut out, &self.hooks.sweep_realm());
        self.summarise(false);
        out
    }

    /// Everything due, so many at once. Each is one attempt: a retry's delay
    /// is the next sweep's to end, so that a job is never as long as a
    /// partner's trouble.
    async fn attempt_all(
        self: &Arc<Self>,
        due: VecDeque<String>,
        run: &RunContext,
    ) -> usize {
        let lanes = self.setting(self.kind.settings.concurrency).max(1.0);
        let lanes = (lanes as usize).min(due.len());
        let due = Mutex::new(due);
        // The lanes are this task's own: an attempt waits for an answer and
        // computes little.
        let lane = |_| async {
            let mut made = 0;
            while (run.still_owner)() {
                let next = due
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .pop_front();
                let Some(id) = next else {
                    break;
                };
                let one = AssertUnwindSafe(self.attempt(&id)).catch_unwind();
                match one.await {
                    Ok(came) => {
                        tracing::debug!("deliveries: {id} came to {came:?}.");
                        made += 1;
                    }
                    Err(_) => tracing::error!(
                        "{}{}: the attempt of delivery {id} failed.",
                        tag(self.kind.codes.sweep_failed),
                        self.kind.label
                    ),
                }
            }
            made
        };
        join_all((0..lanes).map(lane)).await.into_iter().sum()
    }

    /// `summarise(realm, force)`: what this process did in the ambient realm
    /// since it last said so, at most once in the kind's `summary_s`. '' for
    /// nothing to say.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn summarise(&self, now_please: bool) -> String {
        let id = realm::current_id();
        let every = self.setting(self.kind.settings.summary_s).max(1.0) * 1e3;
        let at = self.now();
        let mut said = self
            .summed_at
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let last = said.get(&id).copied().unwrap_or(0.0);
        if !now_please && at - last < every {
            return String::new();
        }
        let Some(t) = self
            .tallies
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&id)
        else {
            return String::new();
        };
        said.insert(id.clone(), at);
        drop(said);
        let by_code: Vec<String> =
            t.by_code.iter().map(|(c, n)| format!("{c} {n}")).collect();
        let by_code = if by_code.is_empty() {
            String::new()
        } else {
            format!(" ({})", by_code.join(", "))
        };
        let line = format!(
            "{} in the \"{id}\" realm since the last summary: {} sent, {} \
             retried, {} taken over from a lapsed lease, {} deferred (claim \
             store unavailable), {} dead-lettered{by_code}.",
            self.kind.label,
            t.sent,
            t.retried,
            t.taken_over,
            t.deferred,
            t.dead
        );
        if t.dead > 0 || t.deferred > 0 {
            tracing::warn!(
                "{}{line} {}",
                tag(self.kind.codes.summary),
                self.kind.dead_letter_hint
            );
        } else {
            tracing::info!("{line}");
        }
        line
    }
}
