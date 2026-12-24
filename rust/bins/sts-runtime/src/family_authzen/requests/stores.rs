// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT THE ACCESS REQUESTS KEEP: the tasks, the index a task is found by,
//! and the denials that may be requested. The handles, the keys and the rows
//! are Node's, so the two services read one store. A key made from what
//! somebody presents is its digest, and no token this service signs is a
//! row but an approval's state, which grants nothing without its task.
//!
//! A TASK IS WRITTEN BY SEVERAL (the PEP that cancels, the approver, the
//! sender of its callback, the job), so every change is made on the row
//! that is held, in [`Stores::change`], and two copies are made one by
//! `merge_tasks()`: between two units of this process and between two nodes.

use std::collections::{BTreeSet, HashSet};
use std::sync::{Arc, Mutex, PoisonError};

use serde_json::{json, Map, Value as Json};
use sts_authzen::access_request::merge::merge_tasks;
use sts_authzen::access_request::{canonical, text, texts, whole, PENDING};
use sts_core::realm;
use sts_core::realm_store::{expiry_field, ExpiresAt, RealmMap, StoreSpec};
use sts_core::unit;

use crate::family::FamilyDeps;

const PENDING_KEY: &str = "pending:tasks";
/// The newest tasks, for the administrator's list: each as when it was made
/// and its id, so that the row's order is theirs. Node passes it over.
const NEWEST_KEY: &str = "newest:tasks";
/// How many of them are listed.
pub(super) const NEWEST: usize = 200;
/// How long after a finished task's own end the store lets go of it: the job
/// ends what is still owed first.
const LATE_S: i64 = 3600;

/// What an index row finds a task by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum By {
    /// A requester's Idempotency-Key.
    Key,
    /// The denial that was requested.
    Denial,
    Approval,
    Bundle,
    /// Every task about a subject.
    Subject,
    /// Every approval somebody gave.
    Approver,
}

impl By {
    // Hot path: no span.
    pub(super) fn key(self, value: &str) -> String {
        let kind = match self {
            By::Key => "idem",
            By::Denial => "jti",
            By::Approval => "approval",
            By::Bundle => "bundle",
            By::Subject => "subject",
            By::Approver => "approver",
        };
        format!("{kind}:{}", sts_gnap::store::digest(value))
    }

    // A name is one whatever its case.
    fn of_name(self, name: &str) -> String {
        self.key(&name.trim().to_lowercase())
    }
}

fn is_list(row: &Json) -> bool {
    row["tasks"].is_array() && row.get("id").is_none()
}

/// Two copies of an index row: every task either lists, and of two rows that
/// name one thing the one that names it longer.
fn merge_index(mine: &Json, theirs: &Json) -> Json {
    if is_list(mine) && is_list(theirs) {
        let ids: BTreeSet<String> = [mine, theirs]
            .map(|r| texts(&r["tasks"]))
            .concat()
            .into_iter()
            .collect();
        let until = whole(&mine["until"]).max(whole(&theirs["until"]));
        return json!({ "tasks": ids, "until": until });
    }
    let rank = |row: &Json| (whole(&row["until"]), canonical(row));
    if rank(theirs) > rank(mine) {
        theirs.clone()
    } else {
        mine.clone()
    }
}

fn dated(task: &Json) -> String {
    let made = whole(&task["createdAt"]).max(0);
    format!("{made:012} {}", text(&task["id"]))
}

/// The three stores.
///
/// NO REQUEST READS THEM BY A WALK. A task, a denial and an index row are
/// asked for by their keys; the tasks that wait, the newest, those about a
/// subject and those of an approver are each one row of the index. Only the
/// job reads every task. Node declares none of the three `onDemand`, and
/// none with an `indexBy`.
pub(crate) struct Stores {
    pub(super) tasks: RealmMap<Json>,
    index: RealmMap<Json>,
    pub(super) denials: RealmMap<Json>,
    // One writer at a time of the rows that list tasks, in this process.
    listing: Arc<Mutex<()>>,
    /// The realms whose store of denials was found full, each said once.
    // realm: its name may stay; one made again under it takes it out at its
    // first denial, whose store has room.
    pub(super) full: Mutex<HashSet<String>>,
}

impl Stores {
    /// Declares them, before the persistence store opens.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn declare(deps: &FamilyDeps) -> Stores {
        let map = |spec| RealmMap::new(&deps.lifecycle, &deps.handles, spec);
        let kept = |late: i64| -> ExpiresAt {
            Arc::new(move |row: &Json, _: &str| {
                let until = whole(&row["keepUntil"]);
                (until > 0).then(|| (until + late) as f64 * 1000.0)
            })
        };
        Stores {
            tasks: map(StoreSpec {
                merge_row: Some(Arc::new(merge_tasks)),
                expires_at: Some(kept(LATE_S)),
                ..StoreSpec::persisted("authzen.accessRequests")
            }),
            index: map(StoreSpec {
                merge_row: Some(Arc::new(merge_index)),
                expires_at: Some(expiry_field(Some("until"), 1000.0)),
                ..StoreSpec::persisted("authzen.accessRequestIndex")
            }),
            denials: map(StoreSpec {
                expires_at: Some(kept(0)),
                ..StoreSpec::persisted("authzen.accessRequestDenials")
            }),
            listing: Arc::default(),
            full: Mutex::default(),
        }
    }

    /// Edits a task where it is held. `None` where there is none.
    // Hot path: no span.
    pub(super) fn change<R>(
        &self,
        id: &str,
        edit: impl FnOnce(&mut Json) -> R,
    ) -> Option<R> {
        self.tasks.update(id, edit)
    }

    /// `remember()`: files something under what finds it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn file(&self, key: &str, row: Json) {
        self.index.set(key, row);
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn unfile(&self, key: &str) {
        self.index.delete(key);
    }

    /// `recalled()`: what is filed there, while it is good.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn filed(&self, key: &str, now: i64) -> Option<Json> {
        let row = self.index.get(key);
        row.filter(|row| whole(&row["until"]) > now)
    }

    /// The tasks about a subject.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn about(&self, subject: &str) -> Vec<String> {
        self.under(&By::Subject.of_name(subject))
    }

    /// The tasks whose approval somebody gave.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn granted_by(&self, approver: &str) -> Vec<String> {
        self.under(&By::Approver.of_name(approver))
    }

    fn under(&self, key: &str) -> Vec<String> {
        let row = self.index.get(key);
        row.map(|row| texts(&row["tasks"])).unwrap_or_default()
    }

    // The rows that list a task: about its subject, by its approver, and of
    // those that wait. Each with how long it is kept, or that it is not.
    fn listed_under(task: &Json) -> Vec<(String, Option<i64>)> {
        let kept = whole(&task["keepUntil"]);
        let is_pending = task["status"] == PENDING;
        let waits = whole(&task["expiresAt"])
            + sts_authzen::access_request::RETENTION_S;
        let mut out =
            vec![(PENDING_KEY.to_string(), is_pending.then_some(waits))];
        for (by, name) in [
            (By::Subject, &task["subject"]["id"]),
            (By::Approver, &task["approval"]["approver"]),
        ] {
            let name = text(name);
            if !name.trim().is_empty() {
                out.push((by.of_name(&name), Some(kept)));
            }
        }
        out
    }

    fn list(&self, key: &str, id: &str, until: Option<i64>) {
        let row = self.index.get(key).unwrap_or(Json::Null);
        let mut ids = texts(&row["tasks"]);
        let held = whole(&row["until"]);
        let is_in = ids.iter().any(|one| one == id);
        let Some(until) = until else {
            ids.retain(|one| one != id);
            match (is_in, ids.is_empty()) {
                (true, true) => self.unfile(key),
                (true, false) => {
                    self.file(key, json!({ "tasks": ids, "until": held }));
                }
                (false, _) => {}
            }
            return;
        };
        if is_in && held >= until {
            return;
        }
        if !is_in {
            ids.push(id.to_string());
        }
        let row = json!({ "tasks": ids, "until": held.max(until) });
        self.file(key, row);
    }

    /// `noteSubject()`, `notePending()`, `noteApprover()`: once the operation
    /// is kept, and nobody's then. Two operations write one such row, and
    /// neither means anything by the other's part of it; the job writes
    /// again what a process that stopped here did not.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn note(self: &Arc<Self>, task: &Json) {
        let (me, id) = (self.clone(), text(&task["id"]));
        let task = task.clone();
        let under = Stores::listed_under(&task);
        unit::after_commit(move || {
            let _one =
                me.listing.lock().unwrap_or_else(PoisonError::into_inner);
            for (key, until) in under {
                me.list(&key, &id, until);
            }
            me.list_newest(&task, true);
        });
    }

    // Among the newest or, where `is_kept` is false, not. A task older than
    // the last of a full row is not written, so the job may ask of each.
    fn list_newest(&self, task: &Json, is_kept: bool) {
        let row = self.index.get(NEWEST_KEY).unwrap_or(Json::Null);
        let was = texts(&row["tasks"]);
        let mut all: BTreeSet<String> = was.iter().cloned().collect();
        if is_kept {
            all.insert(dated(task));
        } else {
            all.remove(&dated(task));
        }
        while all.len() > NEWEST {
            all.pop_first();
        }
        let held = whole(&row["until"]);
        let until = held.max(whole(&task["keepUntil"]));
        if all.is_empty() {
            if !was.is_empty() {
                self.unfile(NEWEST_KEY);
            }
        } else if !all.iter().eq(was.iter()) || until > held {
            let row = json!({ "tasks": all, "until": until });
            self.file(NEWEST_KEY, row);
        }
    }

    /// The newest tasks, the last made first.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn newest(&self) -> Vec<String> {
        let listed = self.under(NEWEST_KEY);
        let ids = listed.iter().rev().filter_map(|one| {
            one.split_once(' ').map(|(_, id)| id.to_string())
        });
        ids.take(NEWEST).collect()
    }

    /// Takes a task out, with all it was found by.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn remove(&self, task: &Json) {
        let id = text(&task["id"]);
        self.tasks.delete(&id);
        let approval = text(&task["approval"]["id"]);
        if !approval.is_empty() {
            self.unfile(&By::Approval.key(&approval));
        }
        let key = text(&task["idempotency"]["key"]);
        if !key.is_empty() {
            self.unfile(&key);
        }
        let _one = self.listing.lock().unwrap_or_else(PoisonError::into_inner);
        for (key, _) in Stores::listed_under(task) {
            self.list(&key, &id, None);
        }
        self.list_newest(task, false);
    }

    /// The row of those that wait, made again from the tasks themselves.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn repair_pending(&self, until: i64) {
        let _one = self.listing.lock().unwrap_or_else(PoisonError::into_inner);
        let ids = self.walk_pending();
        let held = self.index.get(PENDING_KEY);
        match (ids.is_empty(), held) {
            (true, None) => {}
            (true, Some(_)) => self.unfile(PENDING_KEY),
            (false, held) => {
                let was = held.map(|row| texts(&row["tasks"]));
                let same = |was: &Vec<String>| {
                    let set = |all: &[String]| {
                        all.iter().cloned().collect::<BTreeSet<_>>()
                    };
                    set(was) == set(&ids)
                };
                if !was.as_ref().is_some_and(same) {
                    let row = json!({ "tasks": ids, "until": until });
                    self.file(PENDING_KEY, row);
                }
            }
        }
    }

    /// The tasks that are listed as waiting. One that ended at another node
    /// may be among them until the job has run.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(super) fn waiting(&self) -> Vec<String> {
        self.under(PENDING_KEY)
    }

    /// Whether so many more may wait beside those that do. The tasks are
    /// read only where the list alone says that they may not.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(super) fn is_room(&self, more: usize, most: usize) -> bool {
        let listed = self.waiting();
        if listed.len().saturating_add(more) <= most {
            return true;
        }
        let waits = |id: &&String| {
            self.tasks
                .get(id)
                .is_some_and(|row| row["status"] == PENDING)
        };
        let held = listed.iter().filter(waits).count();
        held.saturating_add(more) <= most
    }

    // The tasks that wait, of all there are: the job's. No row is copied.
    fn walk_pending(&self) -> Vec<String> {
        let mut ids = Vec::new();
        let none = self.tasks.in_realm(&realm::current_id()).pick(|id, row| {
            if row["status"] == PENDING {
                ids.push(id.to_string());
            }
            false
        });
        drop(none);
        ids
    }

    /// Takes out the index rows and the denials past their time, and answers
    /// how many denials went.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(super) fn drop_stale(&self, now: i64) -> usize {
        let here = realm::current_id();
        self.index
            .in_realm(&here)
            .retain(|_, row| whole(&row["until"]) > now);
        self.denials
            .in_realm(&here)
            .retain(|_, row| whole(&row["keepUntil"]) > now)
    }
}

/// A row with members put over its own.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn with(row: &Json, more: &[(&str, Json)]) -> Json {
    let mut out: Map<String, Json> =
        row.as_object().cloned().unwrap_or_default();
    for (name, value) in more {
        out.insert((*name).to_string(), value.clone());
    }
    Json::Object(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_lists_are_both_and_two_findings_the_longer() {
        let list =
            |ids: &[&str], until: i64| json!({ "tasks": ids, "until": until });
        let (a, b) = (list(&["x", "y"], 5), list(&["z", "x"], 9));
        assert_eq!(merge_index(&a, &b), list(&["x", "y", "z"], 9));
        assert_eq!(merge_index(&a, &b), merge_index(&b, &a));
        let (one, two) = (
            json!({ "task": "arq_1", "until": 5 }),
            json!({ "task": "arq_1", "until": 8 }),
        );
        assert_eq!(merge_index(&one, &two), two);
        assert_eq!(merge_index(&two, &one), two);
    }

    #[test]
    fn a_bundle_is_not_a_list() {
        let bundle = json!({ "id": "arb_1", "tasks": ["a"], "until": 5 });
        assert_eq!(merge_index(&bundle, &bundle), bundle);
    }

    #[test]
    fn the_newest_are_in_the_order_they_were_made() {
        let of =
            |at: i64, id: &str| dated(&json!({ "createdAt": at, "id": id }));
        let mut all = [of(100, "arq_b"), of(99, "arq_z"), of(1000, "arq_a")];
        all.sort();
        assert_eq!(all, [of(99, "arq_z"), of(100, "arq_b"), of(1000, "arq_a")]);
    }
}
