// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE JOB OF THE ACCESS REQUESTS (`sweep()`): it ends what is past its
//! time or has nobody who could decide it, sends again what was not
//! delivered, and takes out what is over. A read applies a task's time
//! itself, so nothing is decided by when the job runs.

use std::sync::{Arc, Weak};

use serde_json::{json, Value as Json};
use sts_authzen::access_request::deliveries::Sending;
use sts_authzen::access_request::{text, whole, PENDING, RETENTION_S};
use sts_cluster::schedule::{JobSpec, RunContext, Schedule, Scope};
use sts_core::errors::codes;
use sts_core::{realm, unit};

use super::decide::End;
use super::deliver::{is_unsaid, SIGNAL_WINDOW_S};
use super::{Requests, SERVICE};
use crate::family::Shared;

const JOB: &str = "authzen.access-requests";
const EVERY_MS: f64 = 60_000.0;
const TIMEOUT_S: f64 = 300.0;
/// How many endpoints are waited for at once.
const TOGETHER: usize = 8;
const WHY: &str = "a callback that was begun is settled whatever becomes of \
                   the run of the job";

/// Whether the run is still this process's.
type Owner = dyn Fn() -> bool + Send + Sync;

/// What is told after the rows were read.
enum Due {
    Signal(String),
    Task(String),
    Bundle(String),
}

#[derive(Default)]
struct Swept {
    expired: usize,
    failed: usize,
    removed: usize,
    held: usize,
    dropped: usize,
    due: Vec<Due>,
}

impl Swept {
    fn summary(&self) -> String {
        let retried = self.due.iter();
        let retried =
            retried.filter(|one| !matches!(one, Due::Signal(_))).count();
        let mut out = Vec::new();
        if self.expired + self.removed > 0 {
            out.push(format!(
                "{} access request(s) expired, {} removed.",
                self.expired, self.removed
            ));
        }
        for (n, what) in [
            (self.failed, "access request(s) failed."),
            (retried, "callback(s) retried."),
            (
                self.held,
                "finished access request(s) kept for a callback still \
                 being tried.",
            ),
            (self.dropped, "denial record(s) removed."),
        ] {
            if n > 0 {
                out.push(format!("{n} {what}"));
            }
        }
        out.join(" ")
    }
}

impl Requests {
    #[tracing::instrument(level = "debug", skip_all)]
    fn sweep(&self, still_owner: &Owner) -> Swept {
        let (stores, now) = (self.stores().clone(), self.now());
        let mut out = Swept::default();
        for id in stores.tasks.keys() {
            if !still_owner() {
                return out;
            }
            if let Some(row) = stores.tasks.get(&id) {
                stores.note(&row);
                self.sweep_one(&id, &row, now, &mut out);
            }
        }
        stores.repair_pending(now + 30 * RETENTION_S);
        out.dropped = stores.drop_stale(now);
        out
    }

    fn sweep_one(&self, id: &str, row: &Json, now: i64, out: &mut Swept) {
        if row["status"] == PENDING {
            if whole(&row["expiresAt"]) <= now {
                let ended = self.task(id);
                let is_over =
                    ended.is_some_and(|one| one["status"] == "expired");
                out.expired += usize::from(is_over);
                return;
            }
            let walk = self.approvers(row);
            if walk.certain && walk.names.is_empty() {
                let end = End {
                    code: Some(codes::STS_AUTHZEN_0143),
                    ..End::of(
                        "failed",
                        SERVICE,
                        "the approvers its advice names resolve to nobody \
                         who may decide it",
                    )
                };
                let ended = self.finish(id, &end, |_| {});
                out.failed += usize::from(ended.is_some());
            }
            return;
        }
        let age = now - whole(&row["finishedAt"]);
        if self.on().signals && is_unsaid(row) && age < SIGNAL_WINDOW_S {
            out.due.push(Due::Signal(id.to_string()));
        }
        let owed = self.owed(row);
        if whole(&row["keepUntil"]) <= now {
            if !owed.iter().any(|one| self.is_held(row, one, now)) {
                return self.take_out(id, row, &owed, now, out);
            }
            out.held += 1;
        }
        for one in owed.iter().filter(|one| one.is_due(row, now)) {
            out.due.push(if one.bundle {
                Due::Bundle(text(&row["bundleCallback"]["bundle"]))
            } else {
                Due::Task(id.to_string())
            });
        }
    }

    // What a task's end is told by: its own callback, and its bundle's.
    fn owed(&self, row: &Json) -> Vec<Sending> {
        let mut out = Vec::new();
        if row["callback"].is_object() {
            out.push(Sending::of_task(row));
        }
        if row["bundleCallback"].is_object() {
            out.push(self.of_bundle(row));
        }
        out
    }

    // Whether a task past its time is kept for one of them.
    fn is_held(&self, row: &Json, one: &Sending, now: i64) -> bool {
        // The others of its bundle are waited for.
        if one.bundle && one.event == PENDING {
            return true;
        }
        let from = if one.bundle {
            let since = one.record(row).map(|r| whole(&r["since"]));
            since.filter(|at| *at > 0).unwrap_or(now)
        } else {
            whole(&row["keepUntil"])
        };
        one.is_outstanding(row) && now < from + one.horizon_s(row, self.tries())
    }

    fn take_out(
        &self,
        id: &str,
        row: &Json,
        owed: &[Sending],
        now: i64,
        out: &mut Swept,
    ) {
        let tries = self.tries();
        for one in owed.iter().filter(|one| one.is_outstanding(row)) {
            let given_up =
                self.stores().change(id, |row| one.give_up(row, tries, now));
            if let Some(count) = given_up {
                let why = if one.bundle {
                    "was not delivered before the item carrying it was \
                     removed"
                } else {
                    "was not delivered before the task was removed"
                };
                self.say_given_up(row, one, count, why);
            }
        }
        self.stores().remove(row);
        out.removed += 1;
    }

    // Each on a task of its own, so that a run that is stopped leaves none
    // half sent.
    async fn tell_due(&self, due: Vec<Due>, still_owner: &Owner) {
        let mut due = due.into_iter().peekable();
        while due.peek().is_some() && still_owner() {
            let begun: Vec<_> = due
                .by_ref()
                .take(TOGETHER)
                .map(|one| {
                    let me = self.clone();
                    let telling = async move {
                        match one {
                            Due::Signal(id) => me.signal(&id).await,
                            Due::Task(id) => {
                                me.told_of_task(&id).await;
                            }
                            Due::Bundle(id) => {
                                me.told_of_bundle(&id).await;
                            }
                        }
                    };
                    let here = realm::current();
                    unit::background(WHY, realm::run(here, telling))
                })
                .collect();
            for one in begun {
                if let Err(why) = one.await {
                    tracing::warn!("authzen: a callback's task ended: {why}");
                }
            }
        }
    }

    async fn run(&self, context: &RunContext) -> Result<Json, String> {
        let (me, still_owner) = (self.clone(), context.still_owner.clone());
        let asked = still_owner.clone();
        let swept = self
            .shared
            .waiting(String::new(), move || me.sweep(&*asked))
            .await
            .inspect_err(|why| {
                tracing::error!(
                    "{}authzen: the access request sweep failed: {why}",
                    sts_core::log::tag(codes::STS_AUTHZEN_0092)
                );
            })?;
        let summary = swept.summary();
        self.tell_due(swept.due, &*still_owner).await;
        Ok(json!({ "summary": summary }))
    }
}

/// `registerJobs()`.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn job(shared: &Arc<Shared>) -> JobSpec {
    let mut job = JobSpec::new(
        JOB,
        "AuthZEN access request expiry",
        "Moves every pending AuthZEN access request (#1180) past its \
         expires_at to expired \u{2014} writing its audit row and sending \
         its callback \u{2014} removes a finished one a day after it \
         finished, or once its approval ran out if that is later, removes a \
         requestable denial a day after its window, and retries a callback \
         delivery that failed with a network error or an HTTP 5xx, up to \
         the attempt bound, each wait twice the last (#1202). A finished one \
         is kept while its callback is still being tried, and a pending one \
         whose approvers resolve to nobody is moved to failed. A read \
         applies the deadline itself, so this is the record and the \
         clean-up, never what decides.",
        "authzen/authzen_access_request.ts",
        Schedule::Every(Arc::new(|| EVERY_MS)),
    );
    job.scope = Scope::Realm;
    job.timeout_s = Some(Arc::new(|| TIMEOUT_S));
    let of: Weak<Shared> = Arc::downgrade(shared);
    let asked = of.clone();
    job.off = Some(Arc::new(move |id: &str| {
        let Some(shared) = asked.upgrade() else {
            return Ok("the service is stopping".to_string());
        };
        let registry = &shared.deps.registry;
        let one = registry.get(id).unwrap_or_else(realm::current);
        let is_on =
            realm::run_sync(one, || Requests::over(&shared).on().enabled);
        let off = "authzen.accessRequests is off in this realm.";
        Ok(if is_on { "" } else { off }.to_string())
    }));
    job.run = Some(Arc::new(move |context| {
        let of = of.clone();
        Box::pin(async move {
            let shared = of.upgrade().ok_or("the service is stopping")?;
            Requests::over(&shared).run(&context).await
        })
    }));
    job
}
