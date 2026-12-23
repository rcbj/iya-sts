// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! MONITORING, SCHEDULER on `/admin-api` (`admin-ui/scheduler_admin.ts`):
//! the report of every job with its last run and its next, one run by its
//! id, a run asked for now, and the leader asked to stand down.
//!
//! **Read from the store**, so every node answers the same: a finished
//! interval run is in no process's memory. What waits for the store gives
//! the registers' turn up meanwhile.
//!
//! A REALM'S OWN TOKEN sees that realm's rows and the service's jobs read
//! only, and starts nothing that is not its realm's. The gate refuses that
//! first ([`refused_to_a_realm`]); it is said again here.

use std::ops::Range;
use std::sync::{Arc, Weak};

use serde_json::{json, Value as Json};
use sts_cluster::schedule::Scope;
use sts_cluster::scheduler::{By, Listed, ReportAsked, Scheduler};
use sts_core::errors::{codes, ErrorCode};
use sts_core::realm::{self, DEFAULT_ID};
use sts_core::unit;
use sts_mgmt_api::families::Asked;
use sts_mgmt_api::gate::ConsoleOperation;
use sts_mgmt_api::paging::{Options, Paging};
use sts_mgmt_api::setup::Answered;

use super::views::text_of;
use crate::admin_families::finish;

/// The page, whose settings are drawn on it.
const PAGE: &str = "/admin/scheduler";

const VIA: &str = "the management API at /admin-api/scheduler";

/// The scheduler's page and its two acts. The scheduler has jobs that have
/// the management API, so this does not keep it.
pub struct ConsoleScheduler(pub Weak<Scheduler>);

/// One request of it.
struct Page {
    jobs: Arc<Scheduler>,
}

fn refused(status: u16, code: ErrorCode, why: String) -> Answered {
    Answered {
        status,
        body: json!({ "ok": false, "errors": [why] }),
        code: Some(code),
    }
}

fn accepted(body: Json) -> Answered {
    Answered {
        status: 202,
        body,
        code: None,
    }
}

fn member(body: &Json, name: &str) -> String {
    let value = body.get(name).and_then(Json::as_str);
    value.unwrap_or_default().trim().to_string()
}

/// The realm the caller administers, where it is not the whole service.
fn confined_to(asked: &Asked<'_>) -> Option<String> {
    let of = asked.caller.map(|caller| caller.realm.clone());
    of.filter(|id| !id.is_empty() && id != DEFAULT_ID)
}

fn or_null(text: &str) -> Json {
    match text {
        "" => Json::Null,
        text => json!(text),
    }
}

/// Why a realm's own administrator may not start this job: it runs for the
/// whole service. The rest of the page's rule is `admin_scope`'s, which
/// does not know the jobs.
#[tracing::instrument(level = "debug", skip_all)]
pub fn refused_to_a_realm(
    scheduler: &Scheduler,
    operation: &ConsoleOperation,
    body: Option<&Json>,
) -> Option<String> {
    if operation.path != PAGE || operation.action != "run" {
        return None;
    }
    let id = member(body?, "job");
    let of_the_service = scheduler.job(&id)?.scope == Scope::Service;
    of_the_service
        .then(|| format!("{id} runs for the whole service, not for one realm."))
}

impl ConsoleScheduler {
    /// One of the three operations, or an action nobody defined; `None` for
    /// any other operation.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn answer(&self, asked: &Asked<'_>) -> Option<Answered> {
        let page = || self.0.upgrade().map(|jobs| Page { jobs });
        match (asked.operation_id, asked.family) {
            ("getScheduler", _) => Some(page()?.view(asked)),
            ("runSchedulerJob", _) => Some(page()?.run(asked)),
            ("stepDownScheduler", _) => Some(page()?.step_down(asked)),
            ("", "scheduler") => Some(refused(
                400,
                codes::STS_ADMIN_0012,
                format!(
                    "Unknown action \"{}\". The actions here are: run, \
                     step-down.",
                    asked.action
                ),
            )),
            _ => None,
        }
    }
}

impl Page {
    fn view(&self, asked: &Asked<'_>) -> Answered {
        let of = |name| text_of(asked.query, name).trim().to_string();
        let (job, outcome, run) = (of("job"), of("outcome"), of("run"));
        let confined = confined_to(asked);
        let realm = confined.as_deref();
        fn given(text: &str) -> Option<&str> {
            (!text.is_empty()).then_some(text)
        }
        let paged = |list: Listed, total: usize| {
            let options = match list {
                Listed::Jobs => Options {
                    noun: "jobs",
                    name: "jobs",
                    ..Options::default()
                },
                Listed::Runs => Options {
                    noun: "runs",
                    ..Options::default()
                },
            };
            Paging::of(asked.query, total, options)
        };
        // One run is asked for: neither list is made.
        let page = |list: Listed, total: usize| -> Range<usize> {
            if !run.is_empty() {
                return 0..0;
            }
            let page = paged(list, total);
            let from = usize::try_from(page.offset).unwrap_or(0);
            from..from + usize::try_from(page.per_page).unwrap_or(0)
        };
        let wanted = ReportAsked {
            realm,
            job: given(&job),
            outcome: given(&outcome),
        };
        let (mut report, sizes, found) = finish(unit::waiting(async {
            let (report, sizes) = self.jobs.report(wanted, page).await;
            let found = match given(&run) {
                Some(id) => self.jobs.find_run(id).await,
                None => None,
            };
            (report, sizes, found)
        }));
        let ok = |body| Answered {
            status: 200,
            body,
            code: None,
        };
        if !run.is_empty() {
            let visible = found.filter(|one| {
                realm.is_none_or(|realm| {
                    one["realm"] == realm || one["realm"] == DEFAULT_ID
                })
            });
            return ok(json!({
                "generatedAt": report["generatedAt"], "run": run,
                "found": visible.is_some(), "detail": visible,
                "leader": report["leader"],
            }));
        }
        report["confinedToRealm"] = json!(realm);
        report["filters"] =
            json!({ "job": or_null(&job), "outcome": or_null(&outcome) });
        report["runsPaging"] = paged(Listed::Runs, sizes.runs).to_json();
        report["jobsPaging"] = paged(Listed::Jobs, sizes.jobs).to_json();
        // Every job's, not the page's: the filter's menu is made of them.
        report["jobIds"] = json!(sizes.job_ids);
        if let (None, Some(setup)) = (realm, asked.setup) {
            report["settings"] = setup.page_settings(PAGE);
        }
        ok(report)
    }

    fn by<'a>(asked: &'a Asked<'_>) -> By<'a> {
        By {
            actor: asked.caller.map_or("", |caller| &caller.name),
            via: VIA,
            channel: "http",
        }
    }

    fn step_down(&self, asked: &Asked<'_>) -> Answered {
        if confined_to(asked).is_some() {
            return refused(
                400,
                codes::STS_SCHED_0007,
                "Handing the scheduler to another node is a service \
                 administrator's act."
                    .into(),
            );
        }
        match self.jobs.request_step_down(&Self::by(asked)) {
            // Node's answer has its status in no refusal of this one.
            Err(no) => refused(400, no.error_code, no.why),
            Ok(done) => accepted(json!({
                "ok": true, "accepted": true, "command": done["command"],
                "leaderAtRequest": done["leaderAtRequest"],
                "message": "The scheduler's leader was asked to stand down. \
                            It does so at its next tick, and another node \
                            takes the lead at its next heartbeat.",
            })),
        }
    }

    fn run(&self, asked: &Asked<'_>) -> Answered {
        let id = member(asked.body, "job");
        let wanted = match member(asked.body, "realm") {
            none if none.is_empty() => realm::current_id(),
            named => named,
        };
        let job = self.jobs.job(&id);
        if let (Some(realm), Some(job)) = (confined_to(asked), job) {
            let of_the_service = job.scope == Scope::Service;
            if of_the_service || wanted != realm {
                let why = if of_the_service {
                    format!(
                        "{id} runs for the whole service, which a realm \
                         administrator of \"{realm}\" does not administer."
                    )
                } else {
                    format!(
                        "That run names the \"{wanted}\" realm, and a realm \
                         administrator of \"{realm}\" may run jobs in that \
                         realm only."
                    )
                };
                return refused(400, codes::STS_SCHED_0007, why);
            }
        }
        let params = match asked.body.get("params") {
            Some(Json::String(text)) if !text.trim().is_empty() => {
                match serde_json::from_str(text) {
                    Ok(params) => params,
                    Err(e) => {
                        return refused(
                            400,
                            codes::STS_ADMIN_0012,
                            format!("params is not JSON: {e}"),
                        )
                    }
                }
            }
            Some(params) => params.clone(),
            None => Json::Null,
        };
        let by = Self::by(asked);
        let done = match self.jobs.request_run(&id, Some(&wanted), params, &by)
        {
            Ok(done) => done,
            Err(no) => return refused(no.status, no.error_code, no.why),
        };
        let again = if done.already_queued {
            " (one already was; this is it)"
        } else {
            ""
        };
        accepted(json!({
            "ok": true, "accepted": true, "runId": done.run_id,
            "alreadyQueued": done.already_queued, "run": done.run,
            // A run's id needs no escaping: it is base64url.
            "href": format!("{PAGE}?run={}", done.run_id),
            "message": format!(
                "A run of {id} is queued{again}. The scheduler's leader \
                 starts it at its next tick."
            ),
        }))
    }
}

#[cfg(test)]
#[path = "admin_scheduler_tests.rs"]
mod tests;
