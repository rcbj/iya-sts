// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! HOW LONG THE EVIDENCE OF AN IDENTITY VERIFICATION IS KEPT
//! (`common/ida_evidence_retention.ts`): the index of when each person's
//! oldest evidence was verified, and the daily job that takes evidence off
//! once it is older than the realm keeps it. What stays is the verification
//! without `evidence`, which is what a released claim stands on.
//!
//! The index is a store of a row per person, under Node's handle and in
//! Node's form: a row is filed under a day and a shard of it, with a row
//! naming each month and each day that has any, so that Node, which holds
//! few of the rows, finds the ones that are due. This runtime holds them
//! all and reads them where they are.
//!
//! IT IS KEPT RIGHT BY THE WRITES OF THE ENTRIES ([`Follower`]): whichever
//! door wrote a person, their row is filed again in the same unit of work,
//! so the two stand or fall together. Who recorded a verification before the
//! index existed is filed by the job's first run in the realm.
//!
//! **A ROW IS FILED FROM THE ENTRY AS IT IS, AND THE ENTRY IS LOOKED AT
//! AGAIN** ([`Due::file_now`]): somebody may write a person between the two,
//! and a row older than its entry is one no run looks at. Whoever writes the
//! entry later files it later, so of any number at once the last to file saw
//! the entry that stands. The job files outside anybody's write, so it asks
//! again once what the other nodes committed is here
//! ([`Verifications::settled`]), and marks nothing as done before.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use chrono::DateTime;
use serde_json::{json, Value as Json};
use sts_cluster::schedule::{JobSpec, RunContext, Schedule, Scope};
use sts_core::cells::Reason;
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::realm;
use sts_core::realm_store::{OnConflict, RealmMap, RealmView, StoreSpec};
use sts_core::settings::Settings;
use sts_core::unit::{self, Ended};
use sts_directory::directory::Directory;
use sts_directory::entries::Field;
use sts_directory::{EntryExt, LiveIndex};
use sts_mgmt_api::identity_verifications as ida;
use sts_oauth::identity_assurance::ATTRIBUTE;
use sts_store::live_directory::EntryWrite;
use sts_store::model::StoredEntry;

use super::Verifications;
use crate::account_events::Follower;
use crate::family::FamilyDeps;
use crate::family_oid4vc::person_dids::Turn;

/// The store's handle, which is Node's.
pub(crate) const HANDLE: &str = "identity_assurance.evidenceDue";
/// The job's id.
pub(super) const JOB: &str = "identity-assurance.evidence-retention";
const SETTING: &str = "oauth2.idaEvidenceRetentionDays";
const EXPIRED: &str = "identity-assurance.evidence-expired";
/// The earliest day any row is filed under.
const FLOOR_DAY: &str = "2026-01-01";
const DAY_MS: i64 = 24 * 60 * 60 * 1000;
/// `CommonProperties.SHARDS`: how many shards a day's rows are split into.
const SHARDS: u64 = 32;
/// `CommonProperties.PEOPLE_PER_RUN`: the rest wait for the next run.
const PEOPLE_PER_RUN: usize = 2000;
const TIMEOUT_S: f64 = 900.0;
/// How often a person is filed again who is written meanwhile.
const TRIES: usize = 8;
const BACKFILL_KEY: &str = "$backfill$";
const CURSOR_KEY: &str = "$cursor$";

/// The index.
pub(crate) struct Due {
    rows: RealmMap<Json>,
    people: Arc<LiveIndex>,
    settings: Arc<Settings>,
    /// Says that an entry, by its key, is still to be stored.
    owed: Arc<dyn Fn(&str) + Send + Sync>,
}

fn text<'a>(row: &'a Json, name: &str) -> &'a str {
    row[name].as_str().unwrap_or("")
}

fn is_day(day: &str) -> bool {
    day.len() == 10
        && day.bytes().enumerate().all(|(at, b)| match at {
            4 | 7 => b == b'-',
            _ => b.is_ascii_digit(),
        })
}

fn day_of(ms: i64) -> String {
    DateTime::from_timestamp_millis(ms.max(0))
        .map_or_else(String::new, |at| at.format("%Y-%m-%d").to_string())
}

fn not_before(day: String, floor: &str) -> String {
    if day.as_str() < floor {
        floor.to_string()
    } else {
        day
    }
}

/// `shardOf()`.
fn shard_of(subject: &str) -> u64 {
    let hex = sts_crypto::content_hash::sha256_hex(subject.as_bytes());
    u64::from_str_radix(&hex[..4], 16).unwrap_or(0) % SHARDS
}

/// The store's `indexBy`: the keys Node looks a row up by.
// A hot path (every row a flush writes), so it carries no span.
pub(crate) fn filed_under(row: &Json, key: &str) -> Vec<String> {
    if key.starts_with("$dm$") {
        return vec!["h:m".to_string()];
    }
    if let Some(day) = key.strip_prefix("$dd$") {
        return vec![format!("hd:{}", day.get(..7).unwrap_or(day))];
    }
    let day = text(row, "day");
    if key.starts_with('$') || !is_day(day) {
        return Vec::new();
    }
    let shard = row["shard"].as_u64().unwrap_or(0).min(SHARDS - 1);
    vec![format!("v:{day}:{shard:02}")]
}

/// What a person's entry says of their row.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Holder {
    username: String,
    /// When the oldest evidence was verified; `None` where there is none.
    oldest: Option<i64>,
}

// A hot path (every write of the directory), so it carries no span.
fn subject_of(entry: &StoredEntry) -> Option<String> {
    let uuid = entry.entry_uuid();
    let bare = uuid.strip_prefix("urn:uuid:").unwrap_or(&uuid);
    (!bare.is_empty()).then(|| format!("urn:uuid:{bare}"))
}

// Hot path (every write of a person who holds one): no span.
fn holder(entry: &StoredEntry) -> Holder {
    let username = entry
        .first("uid")
        .map_or_else(|| Directory::username_of_dn(&entry.dn), str::to_string);
    let raw = entry.first(&ATTRIBUTE.to_lowercase()).unwrap_or("");
    let records = ida::records_of(raw, &username);
    Holder {
        oldest: ida::oldest_evidence(&records),
        username,
    }
}

/// Whose row a write may have moved: a write that leaves the verifications
/// and the name as they were files nothing, so it does not put the row it
/// saw over one that another unit of work filed since.
// A hot path (every write of the directory), so it carries no span.
fn moved(write: &EntryWrite) -> [Option<String>; 2] {
    let (before, after) = (write.before.as_deref(), write.after.as_deref());
    let ida = ATTRIBUTE.to_lowercase();
    let holds = |one: &StoredEntry| one.first(&ida).is_some();
    if !before.is_some_and(holds) && !after.is_some_and(holds) {
        return [None, None];
    }
    if let (Some(was), Some(is)) = (before, after) {
        let same = ["entryuuid", "uid", ida.as_str()]
            .iter()
            .all(|name| was.values(name) == is.values(name));
        if same && was.dn == is.dn {
            return [None, None];
        }
    }
    [before.and_then(subject_of), after.and_then(subject_of)]
}

impl Follower for Due {
    // A hot path (every write of the directory), so it carries no span.
    fn wrote(&self, realm: &str, writes: &[EntryWrite]) {
        // Each once: a rename is an entry gone and the same one under
        // another name.
        let mut who = BTreeSet::new();
        for write in writes {
            let moved = moved(write);
            // NO ROW IS STORED BEFORE ITS ENTRY. Outside a unit each is
            // stored by whichever flush comes next, and a job at another
            // node that had the row and not the entry would file the person
            // from the entry it has, over this row, and not look again.
            if moved.iter().any(Option::is_some) {
                (self.owed)(&write.key);
            }
            who.extend(moved.into_iter().flatten());
        }
        for subject in who {
            let now = chrono::Utc::now().timestamp_millis();
            if !self.file_now(realm, &subject, now).1 {
                tracing::warn!(
                    "evidence retention: an entry never held still, so its \
                     row may be older than it is."
                );
            }
        }
    }
}

impl Due {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn declare(deps: &FamilyDeps) -> Arc<Due> {
        let spec = StoreSpec {
            on_conflict: OnConflict::LaterStands(Reason::new(
                "a row says when the entry's oldest evidence was verified, \
                 and the entry's own unit decides which write stands",
            )),
            ..StoreSpec::persisted(HANDLE)
        };
        let persistence = deps.persistence.clone();
        Arc::new(Due {
            rows: RealmMap::new(&deps.lifecycle, &deps.handles, spec),
            people: LiveIndex::new(deps.live.clone()),
            settings: deps.settings.clone(),
            owed: Arc::new(move |key| {
                persistence.directory_changed(Some(key));
            }),
        })
    }

    /// What the entry of a person says now, whatever it is named; nothing
    /// where there is none.
    // Hot path (every write of a person who holds one): no span.
    fn holder_now(&self, realm: &str, subject: &str) -> Holder {
        let bare = subject.strip_prefix("urn:uuid:").unwrap_or(subject);
        let written = format!("urn:uuid:{bare}");
        let filed = |uuid: &str| {
            let mut held = self.people.holding(realm, Field::Uuid, uuid);
            held.pop().map(|(_, entry)| holder(&entry))
        };
        filed(bare).or_else(|| filed(&written)).unwrap_or_default()
    }

    /// Files a person from their entry as it is now, until it is still what
    /// was filed. What was filed, and whether the entry held still.
    // Hot path (every write of a person who holds one): no span.
    fn file_now(&self, realm: &str, subject: &str, now: i64) -> (Holder, bool) {
        let rows = self.rows.in_realm(realm);
        let mut held = self.holder_now(realm, subject);
        for _ in 0..TRIES {
            self.file(&rows, subject, &held, now);
            let is = self.holder_now(realm, subject);
            if is == held {
                return (held, true);
            }
            held = is;
        }
        (held, false)
    }

    /// `retentionDays()` of the ambient realm; 0 keeps evidence.
    // A hot path, a setting: no span.
    pub(super) fn days(&self) -> i64 {
        self.settings.value_of(SETTING).as_int().max(0)
    }

    fn cursor(rows: &RealmView<Json>) -> String {
        rows.get(CURSOR_KEY)
            .map(|mark| text(&mark, "day").to_string())
            .filter(|day| is_day(day))
            .unwrap_or_else(|| FLOOR_DAY.to_string())
    }

    /// `writeFloor()`: the day no row may be filed before, because the runs
    /// have passed it.
    fn floor(&self, rows: &RealmView<Json>, now: i64) -> String {
        let floor = not_before(Due::cursor(rows), FLOOR_DAY);
        match self.days() {
            0 => floor,
            days => not_before(day_of(now - days * DAY_MS), &floor),
        }
    }

    /// `file()`: one person's row, from what their entry holds.
    // A hot path (every write of a person who holds one): no span.
    fn file(
        &self,
        rows: &RealmView<Json>,
        subject: &str,
        held: &Holder,
        now: i64,
    ) {
        let Some(oldest) = held.oldest else {
            if rows.has(subject) {
                rows.delete(subject);
            }
            return;
        };
        let username = &held.username;
        let verified_day = not_before(day_of(oldest), FLOOR_DAY);
        let floor = self.floor(rows, now);
        let shard = shard_of(subject);
        let is_filed = rows.get(subject).is_some_and(|held| {
            let day = text(&held, "day");
            held["verified"] == oldest
                && text(&held, "username") == username.as_str()
                && held["shard"] == shard
                && day >= floor.as_str()
                && day >= verified_day.as_str()
        });
        if is_filed {
            return;
        }
        let day = not_before(verified_day, &floor);
        rows.set(
            subject,
            json!({ "subject": subject, "username": username,
                    "verified": oldest, "day": day, "shard": shard }),
        );
        hint(rows, &day);
    }

    /// `dueRows()`: the rows from the cursor's day (or the cutoff, when that
    /// is earlier) to the cutoff's, oldest first; and the first day not
    /// finished, which is the cursor to keep.
    fn due(&self, rows: &RealmView<Json>, cutoff: &str) -> Found {
        let from = Due::cursor(rows).min(cutoff.to_string());
        let from = not_before(from, FLOOR_DAY);
        let mut found: Vec<(String, Json)> = rows
            .entries()
            .into_iter()
            .filter(|(key, row)| {
                let day = text(row, "day");
                !key.starts_with('$')
                    && is_day(day)
                    && day >= from.as_str()
                    && day <= cutoff
            })
            .collect();
        found.sort_by_cached_key(|(key, row)| {
            let shard = row["shard"].as_u64().unwrap_or(0);
            (text(row, "day").to_string(), shard, key.clone())
        });
        let next = found.get(PEOPLE_PER_RUN);
        let stopped = next.map(|(_, row)| text(row, "day").to_string());
        let is_complete = stopped.is_none();
        let stopped = stopped.unwrap_or_else(|| cutoff.to_string());
        found.truncate(PEOPLE_PER_RUN);
        Found {
            rows: found,
            stopped: not_before(stopped, FLOOR_DAY),
            is_complete,
        }
    }
}

struct Found {
    rows: Vec<(String, Json)>,
    stopped: String,
    is_complete: bool,
}

// `hint()`: the month and the day have rows.
fn hint(rows: &RealmView<Json>, day: &str) {
    let month = day.get(..7).unwrap_or(day);
    let (of_month, of_day) = (format!("$dm${month}"), format!("$dd${day}"));
    if !rows.has(&of_month) {
        rows.set(&of_month, json!({ "month": month }));
    }
    if !rows.has(&of_day) {
        rows.set(&of_day, json!({ "day": day }));
    }
}

/// Whom a run filed, and from what.
type Filed = BTreeMap<String, Holder>;

/// What a run made of one person.
struct Expired {
    username: String,
    removed: Vec<String>,
    filed: Holder,
}

impl Verifications {
    /// Files these from their entries as they are, on a thread that may
    /// wait: many of them are read.
    async fn file_all(
        &self,
        subjects: Vec<String>,
        now: i64,
    ) -> Result<Filed, String> {
        let (due, realm) = (self.due.clone(), realm::current_id());
        let work = move || {
            let file = |subject: String| {
                let filed = due.file_now(&realm, &subject, now).0;
                (subject, filed)
            };
            subjects.into_iter().map(file).collect::<Filed>()
        };
        self.shared.waiting(String::new(), work).await
    }

    /// THE ROWS THIS RUN FILED STAND OVER THE ENTRIES AS EVERY NODE HAS
    /// THEM. A node that wrote a person before these rows were stored is
    /// here once this process has caught up, and the person is filed again;
    /// one that writes them later files them later.
    async fn settled(&self, mut filed: Filed, now: i64) -> Result<(), String> {
        let persistence = &self.shared.deps.persistence;
        for _ in 0..TRIES {
            if filed.is_empty() {
                return Ok(());
            }
            persistence.settle_writes().await?;
            let read = persistence.caught_up(unit::time()).await;
            read.map_err(|why| {
                format!("what other nodes wrote was not read: {why:?}")
            })?;
            let (due, realm) = (self.due.clone(), realm::current_id());
            let look = move || {
                filed.retain(|subject, was| {
                    due.holder_now(&realm, subject) != *was
                });
                let rows = due.rows.in_realm(&realm);
                for (subject, was) in &mut filed {
                    // Written whatever this process has: what is stored may
                    // be the row it filed before.
                    rows.delete(subject);
                    *was = due.file_now(&realm, subject, now).0;
                }
                filed
            };
            filed = self.shared.waiting(String::new(), look).await?;
        }
        match filed.len() {
            0 => Ok(()),
            n => Err(format!("{n} entries never held still")),
        }
    }

    /// `backfill()`: whoever holds a verification, filed once in a realm.
    /// How many were read.
    async fn file_the_holders(
        &self,
        rows: &RealmView<Json>,
        now: i64,
    ) -> Result<usize, String> {
        let is_done = rows
            .get(BACKFILL_KEY)
            .is_some_and(|mark| mark["done"] == true);
        if is_done {
            return Ok(0);
        }
        let shared = self.shared.clone();
        let read = move || {
            shared.door.read(|tree, r| {
                let ida = ATTRIBUTE.to_lowercase();
                tree.realms()[r]
                    .entries
                    .values()
                    .filter(|entry| entry.first(&ida).is_some())
                    .filter_map(subject_of)
                    .collect::<Vec<String>>()
            })
        };
        // Not read is not nobody: the next run asks again.
        let Some(who) = self.shared.waiting(String::new(), read).await? else {
            tracing::warn!(
                "evidence retention: the directory could not be read, so \
                 who holds a verification is filed by a later run."
            );
            return Ok(0);
        };
        let count = who.len();
        let filed = self.file_all(who, now).await?;
        self.settled(filed, now).await?;
        rows.set(BACKFILL_KEY, json!({ "cursor": "", "done": true }));
        Ok(count)
    }

    /// One person's evidence, off every record of theirs that is due, and
    /// their row from what is left, whether or not the entry moved.
    fn expire(
        &self,
        subject: &str,
        cutoff: i64,
        now: i64,
    ) -> Result<Expired, String> {
        let _turn = self.shared.door.turn();
        let here = realm::current_id();
        // By whatever name they have by now.
        let username = self.due.holder_now(&here, subject).username;
        let held = |tree: &Directory, r| super::held(tree, r, &username);
        self.shared.door.refresh();
        let records = self.shared.door.read(held).flatten();
        let records = records.unwrap_or_default();
        let mut removed = Vec::new();
        if !ida::without_evidence(&records, cutoff, now).0.is_empty() {
            let done = self.act(Turn::Held, &username, |held| {
                Ok(ida::without_evidence(held, cutoff, now))
            });
            let written;
            (removed, written) = done?;
            self.announce(&username, &written);
        }
        Ok(Expired {
            filed: self.due.file_now(&here, subject, now).0,
            username,
            removed,
        })
    }

    /// [`Verifications::expire`] in a unit of work of its own, and again
    /// over what somebody else wrote to the person meanwhile.
    async fn expired(
        self: &Arc<Self>,
        subject: &str,
        cutoff: i64,
        now: i64,
    ) -> Result<Expired, String> {
        let mut why = String::new();
        for _ in 0..TRIES {
            let (me, subject) = (self.clone(), subject.to_string());
            let work = self.shared.waiting(String::new(), move || {
                me.expire(&subject, cutoff, now)
            });
            let work = async { work.await.and_then(|done| done) };
            let units = &self.shared.deps.units;
            match units.run(JOB, work, Result::is_ok).await {
                Ended::Committed(out) | Ended::RolledBack(out) => return out,
                Ended::Refused(_, refusal) => {
                    why = refusal.to_string();
                    if !refusal.is_of_the_work() {
                        break;
                    }
                }
            }
        }
        Err(why)
    }

    /// `expireAsync()` in the ambient realm.
    async fn retain(
        self: &Arc<Self>,
        ctx: &RunContext,
    ) -> Result<Json, String> {
        let rows = self.due.rows.in_realm(&realm::current_id());
        let now = chrono::Utc::now().timestamp_millis();
        let filed = self.file_the_holders(&rows, now).await?;
        let days = self.due.days();
        if days == 0 {
            return Ok(json!({ "ok": true, "skipped": "kept",
                              "backfilled": filed, "removed": 0 }));
        }
        let cutoff = now - days * DAY_MS;
        let cutoff_day = day_of(cutoff);
        let found = self.due.due(&rows, &cutoff_day);
        let (mut people, mut removed, mut failed) = (0, 0, 0);
        let mut done = Filed::new();
        for (subject, row) in &found.rows {
            // Another node has the run now, and the cursor with it.
            if !(ctx.still_owner)() {
                return Ok(json!({ "ok": false, "removed": removed,
                    "error": "the run is another node's now" }));
            }
            match self.expired(subject, cutoff, now).await {
                Ok(one) => {
                    done.insert(subject.clone(), one.filed);
                    if one.removed.is_empty() {
                        continue;
                    }
                    people += 1;
                    removed += one.removed.len();
                    self.say_expired(&one.username, days, Ok(&one.removed));
                }
                Err(why) => {
                    failed += 1;
                    self.say_expired(text(row, "username"), days, Err(&why));
                    // Behind the cursor it would never be read.
                    if text(row, "day") < cutoff_day.as_str() {
                        let mut row = row.clone();
                        row["day"] = json!(cutoff_day);
                        rows.set(subject, row);
                        hint(&rows, &cutoff_day);
                    }
                }
            }
        }
        // The cursor passes nobody whose row is not known to stand.
        self.settled(done, now).await?;
        rows.set(CURSOR_KEY, json!({ "day": found.stopped }));
        let held = usize::from(!found.is_complete);
        self.say_run(days, (people, removed, failed), held, &found);
        let cutoff = DateTime::from_timestamp_millis(cutoff)
            .map(|at| at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true));
        Ok(json!({
            "ok": true, "days": days, "cutoff": cutoff,
            "backfilled": filed, "backfillDone": rows.has(BACKFILL_KEY),
            "due": found.rows.len(), "people": people, "removed": removed,
            "failed": failed, "held": held, "read": found.rows.len(),
            "cursor": found.stopped,
        }))
    }

    fn keep_row(&self, mut row: Json) {
        row["category"] = json!("directory");
        row["actor"] = json!(format!("scheduler: {JOB}"));
        row["channel"] = json!("internal");
        if self.shared.deps.audit.audit(&row).is_none() {
            tracing::debug!("evidence retention: an audit row was not kept.");
        }
    }

    // Which records, how many and the rule: no value of the evidence.
    fn say_expired(&self, who: &str, days: i64, done: Result<&[String], &str>) {
        let gone = match done {
            Ok(gone) => gone,
            Err(why) => {
                tracing::error!(
                    "{}evidence retention: the evidence of {who} could not \
                     be removed: {why}",
                    tag(codes::STS_RETAIN_0003)
                );
                return self.keep_row(json!({
                    "action": EXPIRED, "target": who, "outcome": "failure",
                    "errorCode": codes::STS_RETAIN_0003.to_string(),
                    "summary": format!(
                        "the identity-verification evidence of {who} older \
                         than {days} days could not be removed"
                    ),
                    "detail": { "username": who, "retentionDays": days },
                }));
            }
        };
        let count = gone.len();
        self.keep_row(json!({
            "action": EXPIRED, "target": who, "outcome": "success",
            "summary": format!(
                "the identity-verification evidence of {who} was removed \
                 from {count} record(s) verified more than {days} days ago"
            ),
            "detail": { "username": who, "records": gone, "count": count,
                        "retentionDays": days },
        }));
    }

    fn say_run(
        &self,
        days: i64,
        (people, removed, failed): (usize, usize, usize),
        held: usize,
        found: &Found,
    ) {
        let mut summary = format!(
            "identity-verification evidence older than {days} days removed \
             from {removed} record(s) of {people} person(s)"
        );
        if failed > 0 {
            summary += &format!(", {failed} failed");
        }
        if held > 0 {
            summary += &format!(", {held} left for the next run");
        }
        let code = match failed {
            0 => String::new(),
            _ => codes::STS_RETAIN_0003.to_string(),
        };
        self.keep_row(json!({
            "action": JOB, "target": realm::current_id(),
            "outcome": if failed > 0 { "failure" } else { "success" },
            "errorCode": code, "summary": summary,
            "detail": { "retentionDays": days, "people": people,
                        "records": removed, "failed": failed, "held": held,
                        "due": found.rows.len() },
        }));
    }
}

/// The job.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn job(family: &Arc<Verifications>) -> JobSpec {
    let mut job = JobSpec::new(
        JOB,
        "Identity-verification evidence retention",
        "Removes the evidence (document numbers, issuers, serials, the \
         details of a record or a voucher) from each identity verification \
         older than oauth2.idaEvidenceRetentionDays, keeping its trust \
         framework, assurance level, time, process and the verified claims, \
         and audits each person. Reads only the evidence index's rows due, \
         never the directory, except for the verifications' holders at the \
         first run, which files those recorded before the index existed.",
        "common/ida_evidence_retention.ts",
        Schedule::Every(Arc::new(|| DAY_MS as f64)),
    );
    job.scope = Scope::Realm;
    job.timeout_s = Some(Arc::new(|| TIMEOUT_S));
    let asked = family.clone();
    job.off = Some(Arc::new(move |id: &str| {
        let registry = &asked.shared.deps.registry;
        let one = registry.get(id).unwrap_or_else(realm::current);
        let is_off = realm::run_sync(one, || asked.due.days() == 0);
        Ok(if is_off {
            format!("{SETTING} is 0 in this realm, so evidence is kept.")
        } else {
            String::new()
        })
    }));
    let family = family.clone();
    job.run = Some(Arc::new(move |ctx: RunContext| {
        let family = family.clone();
        Box::pin(async move {
            family.shared.deps.oauth.reload_directory();
            family.retain(&ctx).await.inspect_err(|why| {
                tracing::error!(
                    "{}evidence retention: the run in the \"{}\" realm \
                     failed: {why}",
                    tag(codes::STS_RETAIN_0002),
                    realm::current_id()
                );
            })
        })
    }));
    job
}

#[cfg(test)]
#[path = "retention_tests.rs"]
mod tests;
