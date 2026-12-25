// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE SAVED DEFINITIONS AND THE JOBS (`report/jobs.ts`, `report/stores.ts`,
//! `report/holdings.ts`), as a caller changes them. What runs them is
//! [`crate::runs`].
//!
//! **WHO MAY DO IT WAS ASKED BEFORE**, by whoever calls: nothing here
//! decides a right.
//!
//! **NOTHING A REQUEST COUNTS IS COUNTED BY WALKING THE JOBS**, which are
//! kept for a week. What a person holds is their own tally row, as in Node;
//! what waits or runs is a store of its own with a row for each such job,
//! never more than the realm may queue, where Node walks them all. Both are
//! written with the job, and the retention pass puts right what a process
//! that stopped between two writes left.

use std::collections::HashSet;
use std::sync::{Arc, Mutex, PoisonError};

use serde_json::{json, Map, Value as Json};
use sts_cluster::schedule::{cron_next, parse_cron};
use sts_cluster::scheduler::Claims;
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::realm;
use sts_core::realm_lifecycle::RealmLifecycle;
use sts_core::realm_store::{RealmMap, RealmView, StoreHandles, StoreSpec};
use sts_core::time::now_ms_f64;
use sts_core::unit::{self, Units};

use crate::artifacts::Artifacts;
use crate::catalog::Catalog;
use crate::js;
use crate::limits::Limits;
use crate::properties::STAMP_MS;
use crate::query::{Plan, Query};
use crate::refusal::Refusal;
use crate::rights::Rights;
use crate::runs::Ports;
use crate::staging::Staging;

/// What the reports are made of.
pub struct Parts {
    pub limits: Limits,
    pub catalog: Catalog,
    pub rights: Rights,
    pub ports: Arc<dyn Ports>,
    pub artifacts: Artifacts,
    pub staging: Staging,
    pub units: Arc<Units>,
    pub claims: Arc<dyn Claims>,
    /// This node's name, as a job's `runner` begins.
    pub node: String,
}

/// The definitions, the jobs, and what runs them.
pub struct Reports {
    pub(crate) definitions: RealmMap<Json>,
    pub(crate) jobs: RealmMap<Json>,
    /// `holdings:<owner>`, as `{ jobs: { <id>: <bytes> } }`, and in the
    /// default realm `reporter`.
    pub(crate) control: RealmMap<Json>,
    /// The jobs that wait or run, by id: `{ owner, definition }`.
    pub(crate) waiting: RealmMap<Json>,
    pub(crate) parts: Parts,
    /// The jobs this process is running, by their `runner`.
    // realm: a run whose realm goes stops at its next question, and takes its
    // own name out as it ends.
    pub(crate) running: Mutex<HashSet<String>>,
    /// One submission is counted and written at a time here.
    queueing: Mutex<()>,
    /// Who changes a definition, until that is stored: a person who edits
    /// one waits for the schedule's own write of it, and is not refused.
    pub(crate) defining: Arc<tokio::sync::Mutex<()>>,
}

/// A job asked for.
pub struct Submit<'a> {
    pub owner: &'a str,
    /// `user` or `application`; anything else is recorded as ''.
    pub owner_kind: &'a str,
    pub owner_realm: &'a str,
    pub document: &'a Json,
    pub parameters: Option<&'a Map<String, Json>>,
    /// The definition's id and name, where it runs one.
    pub definition: Option<(&'a str, &'a str)>,
    pub notify: bool,
    /// Why it is a job (`queuedBecause`).
    pub because: &'a str,
    pub plan: &'a Plan,
}

/// The values a definition is saved with.
#[derive(Clone, Copy)]
pub enum Given<'a> {
    /// Not named: what is stored stays.
    Kept,
    Cleared,
    Values(&'a Map<String, Json>),
    /// Not names and values; what there is of them still says what the
    /// query is checked with, which is refused first.
    Unusable(Option<&'a Map<String, Json>>),
}

/// A definition posted.
pub struct Save<'a> {
    /// The one it replaces.
    pub id: Option<&'a str>,
    pub name: &'a str,
    pub owner: &'a str,
    pub application: bool,
    pub owner_realm: &'a str,
    pub document: &'a Json,
    pub parameters: Given<'a>,
    pub schedule: &'a str,
    pub schedule_enabled: bool,
    pub notify: bool,
}

/// A string member, or ''.
// Hot path (every row of a list): no span.
pub(crate) fn text<'a>(row: &'a Json, name: &str) -> &'a str {
    row[name].as_str().unwrap_or("")
}

/// A number member; 0 for none.
// Hot path (every row of a list): no span.
pub(crate) fn number(row: &Json, name: &str) -> i64 {
    row[name].as_f64().unwrap_or(0.0) as i64
}

// Hot path: no span.
pub(crate) fn now() -> i64 {
    now_ms_f64() as i64
}

/// How far on a job is. A later state stands over an earlier one, whoever
/// wrote it: a job that was stopped is not running again because its runner
/// had not heard.
fn rank(row: &Json) -> usize {
    const ORDER: [&str; 6] = [
        "queued",
        "running",
        "completed",
        "expired",
        "failed",
        "cancelled",
    ];
    let status = text(row, "status");
    ORDER.iter().position(|s| *s == status).unwrap_or(0)
}

/// Two copies of one job, and the same answer whichever is whose.
fn merged(mine: &Json, theirs: &Json) -> Json {
    let key = |row: &Json| (rank(row), number(row, "completedAt"));
    let mine_stands = match key(mine).cmp(&key(theirs)) {
        std::cmp::Ordering::Equal => {
            let (mine, theirs) = (mine.to_string(), theirs.to_string());
            mine >= theirs
        }
        order => order.is_gt(),
    };
    let mut out = if mine_stands { mine } else { theirs }.clone();
    if [mine, theirs].iter().any(|r| r["cancelRequested"] == true) {
        out["cancelRequested"] = json!(true);
    }
    out
}

fn gone(what: &str) -> Refusal {
    let code = if what == "job" {
        codes::STS_REPORT_0020
    } else {
        codes::STS_REPORT_0019
    };
    let error = if what == "job" {
        "job_not_found"
    } else {
        "not_found"
    };
    Refusal::new(code, error, format!("No such {what}.")).logged()
}

// The parameters a filter names, with the field each is compared to.
fn parameters_in(node: &Json, into: &mut Vec<(String, String)>) {
    match node["op"].as_str() {
        Some("and" | "or") => {
            for one in node["args"].as_array().into_iter().flatten() {
                parameters_in(one, into);
            }
        }
        Some("not") => parameters_in(&node["arg"], into),
        _ => {
            if let Some(name) = node.get("param") {
                into.push((js::text(name), text(node, "field").into()));
            }
        }
    }
}

/// `parameterNames()`: each name once, in the filter's order.
#[tracing::instrument(level = "debug", skip_all)]
pub fn parameter_names(document: &Json) -> Vec<String> {
    let mut found = Vec::new();
    parameters_in(&document["where"], &mut found);
    let mut names: Vec<String> = Vec::new();
    for (name, _) in found {
        if !names.contains(&name) {
            names.push(name);
        }
    }
    names
}

impl Reports {
    /// Declares the stores, before the store opens.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn declare(
        lifecycle: &Arc<RealmLifecycle>,
        handles: &Arc<StoreHandles>,
        parts: Parts,
    ) -> Arc<Reports> {
        // Node declares none of its three `onDemand`, and files no key for
        // them (`indexBy`): each is held whole.
        //
        // An id is drawn once and never used again, so a deleted row stays
        // deleted. A definition two people edit at once is refused to the
        // later one.
        let ended = |handle: &str| StoreSpec {
            tombstone: true,
            ..StoreSpec::persisted(handle)
        };
        let jobs = StoreSpec {
            merge_row: Some(Arc::new(merged)),
            ..ended("report.jobs")
        };
        // An entry is written once. Whoever stops a job and whoever ends it
        // both take it out, and neither is refused for the other.
        let waiting = StoreSpec {
            merge_row: Some(Arc::new(|mine, _| mine.clone())),
            ..ended("report.waiting")
        };
        Arc::new(Reports {
            definitions: RealmMap::new(
                lifecycle,
                handles,
                ended("report.definitions"),
            ),
            jobs: RealmMap::new(lifecycle, handles, jobs),
            control: RealmMap::new(
                lifecycle,
                handles,
                StoreSpec::persisted("report.control"),
            ),
            waiting: RealmMap::new(lifecycle, handles, waiting),
            parts,
            running: Mutex::default(),
            queueing: Mutex::default(),
            defining: Arc::default(),
        })
    }

    /// Says that `node` runs the reports now (`reportStampReporter()`). Each
    /// realm's jobs say it, so it is written again only when it has aged.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn stamp_reporter(&self, node: &str) {
        self.of_service(|| {
            let is_fresh = self.control.get("reporter").is_some_and(|stamp| {
                stamp["node"] == node
                    && now() - number(&stamp, "at") < STAMP_MS / 4
            });
            if !is_fresh {
                let row = json!({ "node": node, "at": now() });
                self.control.set("reporter", row);
            }
        });
    }

    /// Takes the stamp back, where it is still this node's.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn clear_reporter(&self, node: &str) {
        self.of_service(|| {
            if self
                .control
                .get("reporter")
                .is_some_and(|s| s["node"] == node)
            {
                self.control.delete("reporter");
            }
        });
    }

    /// `reportReporterLive()`: whether another node said lately that it runs
    /// them.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn reports_elsewhere(&self, node: &str) -> bool {
        let stamp = self.of_service(|| self.control.get("reporter"));
        stamp.is_some_and(|stamp| {
            now() - number(&stamp, "at") <= STAMP_MS && stamp["node"] != node
        })
    }

    // In the default realm, whose row is the whole service's.
    fn of_service<T>(&self, work: impl FnOnce() -> T) -> T {
        realm::run_sync(Arc::new(realm::Realm::default_realm()), work)
    }

    /// A hot path, a field: no span.
    pub fn parts(&self) -> &Parts {
        &self.parts
    }

    // A hot path, a store's view: no span.
    pub(crate) fn here(map: &RealmMap<Json>) -> RealmView<Json> {
        map.in_realm(&realm::current_id())
    }

    /// A definition of the ambient realm.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn definition(&self, id: &str) -> Option<Json> {
        self.definitions.get(id)
    }

    /// A job of the ambient realm.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn job(&self, id: &str) -> Option<Json> {
        self.jobs.get(id)
    }

    /// The definitions `wanted` picks; only they are copied.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn definitions(&self, wanted: impl Fn(&Json) -> bool) -> Vec<Json> {
        picked(&self.definitions, wanted)
    }

    /// The jobs `wanted` picks; only they are copied.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn jobs(&self, wanted: impl Fn(&Json) -> bool) -> Vec<Json> {
        picked(&self.jobs, wanted)
    }

    /// Every job of the realm, as little of each as a list is made of: its
    /// id, its owner, the definition it ran and when it was submitted.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn listed(&self) -> Vec<Json> {
        let rows = std::cell::RefCell::new(Vec::new());
        Reports::here(&self.jobs).pick(|_, row| {
            rows.borrow_mut().push(json!({
                "id": row["id"], "owner": row["owner"],
                "definitionId": row["definitionId"],
                "submittedAt": row["submittedAt"],
            }));
            false
        });
        rows.into_inner()
    }

    /// `reportQuery().validate()`.
    ///
    /// # Errors
    /// The document is not a query this service answers.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn validate(
        &self,
        document: &Json,
        parameters: Option<&Map<String, Json>>,
    ) -> Result<Plan, Refusal> {
        let query = Query {
            catalog: &self.parts.catalog,
            limits: &self.parts.limits,
        };
        query.validate(document, parameters)
    }

    /// The results somebody holds: how many, and their bytes.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn held_by(&self, owner: &str) -> (i64, i64) {
        let row = self.control.get(&holdings(owner));
        let jobs = row.as_ref().and_then(|row| row["jobs"].as_object());
        jobs.map_or((0, 0), |jobs| {
            let sizes = jobs.values().map(|n| n.as_f64().unwrap_or(0.0) as i64);
            (jobs.len() as i64, sizes.map(|n| n.max(0)).sum())
        })
    }

    /// `ReportHoldings.add()` and `.remove()`: the size of one job's result,
    /// or that it has none. Said twice it counts once.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn holds(&self, owner: &str, id: &str, bytes: Option<i64>) {
        let key = holdings(owner);
        let mut row = self.control.get(&key).unwrap_or(json!({ "jobs": {} }));
        let Some(jobs) = row["jobs"].as_object_mut() else {
            return;
        };
        let was = jobs.get(id).cloned();
        if was == bytes.map(|n| json!(n)) {
            return;
        }
        match bytes {
            Some(n) => jobs.insert(id.to_string(), json!(n)),
            None => jobs.remove(id),
        };
        if jobs.is_empty() {
            self.control.delete(&key);
        } else {
            self.control.set(&key, row);
        }
    }

    /// `ReportHoldings.refusal()` (ASVS 5.0.0 5.2.4, #2321): one more result
    /// of `adding` bytes, 0 before it is built.
    ///
    /// # Errors
    /// They hold as many, or as much, as one person may.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn has_room(
        &self,
        owner: &str,
        pending: i64,
        adding: i64,
    ) -> Result<(), Refusal> {
        let (count, bytes) = self.held_by(owner);
        let most = self.parts.limits.artifacts_per_person();
        let most_bytes = self.parts.limits.artifact_bytes_per_person();
        let too_many = count + pending + 1 > most;
        let too_big = if adding > 0 {
            bytes + adding > most_bytes
        } else {
            bytes >= most_bytes
        };
        if !too_many && !too_big {
            return Ok(());
        }
        let said = if too_many {
            let waiting = if pending > 0 {
                format!(" and has {pending} more queued or running")
            } else {
                String::new()
            };
            format!(
                "This account already holds {count} report results{waiting}, \
                 and may hold at most {most} (report.artifactsPerPerson). A \
                 result is released when it expires \
                 (report.artifactRetentionS)."
            )
        } else {
            let new = if adding > 0 {
                format!(" and this one is {adding}")
            } else {
                String::new()
            };
            format!(
                "This account's report results already hold {bytes} \
                 bytes{new}, and they may hold at most {most_bytes} \
                 (report.artifactBytesPerPerson). A result is released when \
                 it expires (report.artifactRetentionS)."
            )
        };
        Err(Refusal::new(codes::STS_REPORT_0063, "quota_exceeded", said)
            .logged())
    }

    // The jobs waiting or running: the owner's, and the realm's.
    fn active(waiting: &RealmView<Json>, owner: &str) -> (i64, i64) {
        let mut found = (0, 0);
        waiting.pick(|_, job| {
            found.1 += 1;
            found.0 += i64::from(text(job, "owner") == owner);
            false
        });
        found
    }

    /// `reportSubmit()`: queues a job.
    ///
    /// **THE CEILINGS HOLD WHEN IT IS COMMITTED**, not only when they were
    /// read: of two submissions that both saw the last place, one is
    /// refused.
    ///
    /// # Errors
    /// The realm or the account has as many as it may queue or hold.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn submit(&self, ask: &Submit<'_>) -> Result<Json, Refusal> {
        let _one = self.queueing.lock().unwrap_or_else(PoisonError::into_inner);
        let limits = &self.parts.limits;
        let own = (limits.max_concurrent_per_subject() * 4).max(8);
        let most = (limits.max_concurrent_per_realm() * 8).max(32);
        let waiting = Self::here(&self.waiting);
        let (subject, realm) = Self::active(&waiting, ask.owner);
        let full = |who: &str| {
            Refusal::new(
                codes::STS_REPORT_0023,
                "too_many_jobs",
                format!(
                    "This {who} already has as many report jobs as it may \
                     queue."
                ),
            )
            .logged()
        };
        if realm >= most {
            return Err(full("realm"));
        }
        if subject >= own {
            return Err(full("account"));
        }
        self.has_room(ask.owner, subject, 0)?;
        let row = json!({
            "id": new_id(),
            "owner": ask.owner,
            "ownerKind": known_kind(ask.owner_kind),
            "ownerRealm": ask.owner_realm,
            "document": ask.document,
            "parameters": ask.parameters,
            "definitionId": ask.definition.map(|d| d.0),
            "definitionName": ask.definition.map(|d| d.1),
            "notify": ask.notify,
            "source": ask.plan.source,
            "fields": ask.plan.fields,
            "format": ask.plan.format,
            "queuedBecause": ask.because,
            "status": "queued",
            "submittedAt": now(),
            "startedAt": null,
            "completedAt": null,
            "byteSize": null,
            "sha256": null,
            "mediaType": null,
            "error": null,
            "cancelRequested": false,
            "runner": null,
        });
        let id = text(&row, "id");
        self.jobs.set(id, row.clone());
        let definition = row["definitionId"].clone();
        let entry = json!({ "owner": ask.owner, "definition": definition });
        waiting.set(id, entry);
        if unit::inside() {
            // What this submission writes is not counted there.
            let (all, owner) = (self.waiting.clone(), ask.owner.to_string());
            let here = realm::current_id();
            let place = (std::ptr::from_ref(self) as usize, owner.clone());
            unit::provided(place, "report.queue", move || {
                let committed = all.in_realm(&here);
                let (subject, realm) = Self::active(&committed, &owner);
                realm < most && subject < own
            });
        }
        self.audit(
            "report.job.submit",
            &self.name_of(ask.owner),
            &format!("report job {id} queued for {}", ask.plan.source),
            detail(&row),
        );
        Ok(row)
    }

    /// Nobody else at this node changes a definition until the operation has
    /// ended. It may wait, so it is for a thread that may.
    fn alone(&self) -> Option<tokio::sync::OwnedMutexGuard<()>> {
        let one = &self.defining;
        unit::hold_once(Arc::as_ptr(one) as usize, || {
            one.clone().blocking_lock_owned()
        })
    }

    /// `reportSave()`: a definition made or replaced.
    ///
    /// # Errors
    /// Its schedule, its query or its values are not usable, or it is gone.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn save(&self, ask: &Save<'_>) -> Result<Json, Refusal> {
        let refused = |said: &str| {
            Refusal::new(codes::STS_REPORT_0030, "invalid_query", said).logged()
        };
        if !ask.schedule.is_empty()
            && (parse_cron(ask.schedule).is_err()
                || cron_next(ask.schedule, now()).is_none())
        {
            return Err(refused("The schedule is not a UTC cron expression."));
        }
        let given = match ask.parameters {
            Given::Values(values) => Some(values),
            Given::Unusable(values) => values,
            Given::Kept | Given::Cleared => None,
        };
        let stand_ins = self.stand_ins(ask.document, given);
        let plan =
            self.validate(ask.document, stand_ins.as_ref())
                .map_err(|why| Refusal {
                    code: codes::STS_REPORT_0030,
                    ..why
                })?;
        if matches!(ask.parameters, Given::Unusable(_)) {
            return Err(refused("Parameters are names and values."));
        }
        let at = now();
        let _one = ask.id.and_then(|_| self.alone());
        let write = |row: &mut Json| {
            row["name"] = json!(ask.name.trim());
            row["document"] = ask.document.clone();
            match ask.parameters {
                Given::Values(values) => row["parameters"] = json!(values),
                Given::Cleared => row["parameters"] = Json::Null,
                Given::Kept | Given::Unusable(_) => {}
            }
            row["schedule"] = json!(ask.schedule);
            row["scheduleEnabled"] = json!(ask.schedule_enabled);
            row["notify"] = json!(ask.notify);
            row["modifiedAt"] = json!(at);
            row.clone()
        };
        let (row, action) = match ask.id {
            Some(id) => (
                self.definitions
                    .update(id, write)
                    .ok_or_else(|| gone("definition"))?,
                "report.definition.update",
            ),
            None => {
                let mut row = json!({
                    "id": new_id(), "name": "", "owner": ask.owner,
                    "ownerKind": kind(ask.application),
                    "ownerRealm": ask.owner_realm,
                    "document": null, "parameters": null,
                    "schedule": "", "scheduleEnabled": false,
                    "notify": false, "groups": [], "lastSlot": null,
                    "failures": [], "createdAt": at, "modifiedAt": at,
                });
                write(&mut row);
                self.definitions.set(text(&row, "id"), row.clone());
                (row, "report.definition.create")
            }
        };
        self.audit(
            action,
            &self.name_of(text(&row, "owner")),
            &format!("report definition {}", text(&row, "name")),
            json!({ "source": plan.source, "fields": plan.fields,
                    "definition": row["id"] }),
        );
        Ok(row)
    }

    // `reportBag()`: a value for each parameter, so that a document can be
    // checked before anybody gave one. None is stored.
    fn stand_ins(
        &self,
        document: &Json,
        given: Option<&Map<String, Json>>,
    ) -> Option<Map<String, Json>> {
        let mut found = Vec::new();
        parameters_in(&document["where"], &mut found);
        if found.is_empty() {
            return None;
        }
        let mut bag = given.cloned().unwrap_or_default();
        let source = js::text(&document["source"]);
        for (name, field) in found {
            let kind = self.parts.catalog.type_of(&source, &field);
            bag.entry(name).or_insert_with(|| match kind {
                "number" | "timestamp" => json!(0),
                "boolean" => json!(true),
                _ => json!("x"),
            });
        }
        Some(bag)
    }

    /// `reportShare()`: the groups whose members may run it and read what
    /// it answers.
    ///
    /// # Errors
    /// It is gone, or one of them is no group of this realm.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn share(
        &self,
        id: &str,
        groups: &[String],
        actor: &str,
    ) -> Result<Json, Refusal> {
        if !self.definitions.has(id) {
            return Err(gone("definition"));
        }
        let groups: Vec<&str> = groups.iter().map(|dn| dn.trim()).collect();
        let rights = &self.parts.rights;
        if groups
            .iter()
            .any(|dn| dn.is_empty() || !rights.group_exists(dn))
        {
            return Err(Refusal::new(
                codes::STS_REPORT_0031,
                "invalid_query",
                "A share names a group this realm does not have.",
            )
            .logged());
        }
        let _one = self.alone();
        let shared = self.definitions.update(id, |row| {
            row["groups"] = json!(groups);
            row["modifiedAt"] = json!(now());
            row.clone()
        });
        let row = shared.ok_or_else(|| gone("definition"))?;
        self.audit(
            "report.definition.share",
            &self.name_of(actor),
            &format!("report definition {} shared", text(&row, "name")),
            definition_detail(&row),
        );
        Ok(row)
    }

    /// `reportRemove()`.
    ///
    /// # Errors
    /// It is gone already.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn remove(&self, id: &str, actor: &str) -> Result<(), Refusal> {
        let _one = self.alone();
        let row = self.definition(id).ok_or_else(|| gone("definition"))?;
        self.definitions.delete(id);
        self.audit(
            "report.definition.delete",
            &self.name_of(actor),
            &format!("report definition {} deleted", text(&row, "name")),
            definition_detail(&row),
        );
        Ok(())
    }

    /// `reportCancel()`: a waiting job is stopped now, a running one when
    /// its runner next looks, and one that has ended stays as it is.
    ///
    /// # Errors
    /// There is no such job.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn cancel(&self, id: &str, actor: &str) -> Result<Json, Refusal> {
        let done = self.jobs.update(id, |row| {
            let was = rank(row);
            if was < 2 {
                row["cancelRequested"] = json!(true);
            }
            if was == 0 {
                row["status"] = json!("cancelled");
                row["completedAt"] = json!(now());
            }
            (was == 0, row.clone())
        });
        let (stopped, row) = done.ok_or_else(|| gone("job"))?;
        if stopped {
            self.waiting.delete(id);
            tracing::warn!(
                "{}report: a queued job was cancelled.",
                tag(codes::STS_REPORT_0032)
            );
            self.record(json!({
                "action": "report.job.cancel", "outcome": "success",
                "errorCode": codes::STS_REPORT_0032.as_str(),
                "actor": self.name_of(actor),
                "summary": format!("report job {id} was cancelled"),
                "detail": detail(&row),
            }));
        }
        Ok(row)
    }

    /// `reportJobView()`; `full` with the query it answers.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn job_view(job: &Json, full: bool) -> Json {
        let or_null = |name: &str| match text(job, name) {
            "" => Json::Null,
            said => json!(said),
        };
        let mut view = json!({
            "id": job["id"],
            "status": job["status"],
            "format": job["format"],
            "submittedAt": stamp(&job["submittedAt"]),
            "completedAt": stamp(&job["completedAt"]),
            "byteSize": job["byteSize"],
            "error": or_null("error"),
            "definitionId": or_null("definitionId"),
            "definitionName": or_null("definitionName"),
            "source": job["source"],
            "fields": job["fields"],
            "queuedBecause": or_null("queuedBecause"),
        });
        if full {
            view["query"] = job["document"].clone();
        }
        view
    }

    /// `reportScheduleTimes()`: the last occurrence and the next.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn schedule_times(definition: &Json, at: i64) -> (Json, Json) {
        let last = stamp(&definition["lastSlot"]);
        let when = text(definition, "schedule");
        if definition["scheduleEnabled"] != true || when.is_empty() {
            return (last, Json::Null);
        }
        let next = cron_next(when, at).map(|at| at as f64);
        (last, js::iso_or_null(next))
    }

    /// The name a subject of this realm is audited by.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn name_of(&self, subject: &str) -> String {
        let name = self.parts.rights.username(subject);
        if name.is_empty() {
            subject.to_string()
        } else {
            name
        }
    }

    /// `reportActor()`: an owner, named in the realm they live in (#1038).
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn actor(&self, row: &Json) -> String {
        let (owner, lives) = (text(row, "owner"), text(row, "ownerRealm"));
        let name = self.parts.rights.name_in(lives, owner);
        if name.is_empty() {
            owner.to_string()
        } else {
            name
        }
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn audit(
        &self,
        action: &str,
        actor: &str,
        summary: &str,
        detail: Json,
    ) {
        self.record(json!({
            "action": action, "outcome": "success", "actor": actor,
            "summary": summary, "detail": detail,
        }));
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn record(&self, mut row: Json) {
        row["category"] = json!("admin");
        self.parts.ports.record(&row);
    }
}

fn picked(map: &RealmMap<Json>, wanted: impl Fn(&Json) -> bool) -> Vec<Json> {
    let rows = Reports::here(map).pick(|_, row| wanted(row));
    rows.into_iter().map(|(_, row)| row).collect()
}

/// A kind nobody gave is not a person's: an AuthZEN search asks the policy
/// about a person.
fn known_kind(said: &str) -> &'static str {
    match said {
        "user" => "user",
        "application" => "application",
        _ => "",
    }
}

pub(crate) const fn kind(application: bool) -> &'static str {
    if application {
        "application"
    } else {
        "user"
    }
}

// `helpers.randomId(18)`: no counter anybody could guess from.
fn new_id() -> String {
    sts_crypto::b64::encode(&sts_crypto::random::or_stop(
        sts_crypto::random::random_bytes(18),
    ))
}

// A hot path, a member's reading: no span.
/// Whether a job has a result its owner holds.
pub(crate) fn has_result(job: &Json) -> bool {
    text(job, "status") == "completed" && !job["byteSize"].is_null()
}

pub(crate) const HOLDINGS: &str = "holdings:";

fn holdings(owner: &str) -> String {
    format!("{HOLDINGS}{owner}")
}

/// `reportIso()`: null for no instant.
fn stamp(ms: &Json) -> Json {
    js::iso_or_null(ms.as_f64())
}

// A hot path, a record's making: no span.
/// `reportDetail()`.
pub(crate) fn detail(job: &Json) -> Json {
    json!({ "source": job["source"], "fields": job["fields"],
            "job": job["id"] })
}

fn definition_detail(row: &Json) -> Json {
    let document = &row["document"];
    let fields = document.get("select").cloned().unwrap_or(json!([]));
    json!({ "definition": row["id"], "source": document["source"],
            "fields": fields })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_copies_of_a_job_make_one_whichever_is_whose() {
        let job = |status: &str, cancel: bool, ended: i64| {
            json!({ "status": status, "cancelRequested": cancel,
                    "completedAt": ended })
        };
        let all = [
            job("queued", false, 0),
            job("running", false, 0),
            job("running", true, 0),
            job("completed", false, 5),
            job("completed", false, 6),
            job("expired", false, 5),
            job("failed", false, 5),
            job("cancelled", true, 5),
        ];
        for a in &all {
            for b in &all {
                assert_eq!(merged(a, b), merged(b, a));
                assert_eq!(merged(a, a), *a);
            }
        }
        // Stopped before its runner took it: it stays stopped.
        let both = merged(&all[1], &all[7]);
        assert_eq!(both["status"], "cancelled");
        // Asked to stop while it was running: its runner reads that.
        let both = merged(&all[1], &all[2]);
        assert_eq!(both["cancelRequested"], true);
        // Finished before it heard.
        assert_eq!(merged(&all[3], &all[2])["status"], "completed");
    }
}
