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

use std::collections::BTreeMap;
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
use sts_directory::directory::Directory;
use sts_directory::EntryExt;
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
const BACKFILL_KEY: &str = "$backfill$";
const CURSOR_KEY: &str = "$cursor$";

/// The index.
pub(crate) struct Due {
    rows: RealmMap<Json>,
    settings: Arc<Settings>,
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

/// Who a person's entry is, and their verifications.
struct Holder {
    subject: String,
    username: String,
    records: Vec<Json>,
}

impl Holder {
    /// `None` for an entry that holds none, or that is nobody's.
    fn of(dn: &str, first: impl Fn(&str) -> Option<String>) -> Option<Holder> {
        let raw = first(&ATTRIBUTE.to_lowercase())?;
        let uuid = first("entryuuid").filter(|uuid| !uuid.is_empty())?;
        let bare = uuid.strip_prefix("urn:uuid:").unwrap_or(&uuid);
        let username =
            first("uid").unwrap_or_else(|| Directory::username_of_dn(dn));
        Some(Holder {
            subject: format!("urn:uuid:{bare}"),
            records: ida::records_of(&raw, &username),
            username,
        })
    }

    fn stored(entry: &StoredEntry) -> Option<Holder> {
        Holder::of(&entry.dn, |name| {
            let held = entry
                .attributes
                .iter()
                .find(|(held, _)| held.eq_ignore_ascii_case(name));
            held.and_then(|(_, values)| values.first().cloned())
        })
    }
}

impl Follower for Due {
    // A hot path (every write of the directory), so it carries no span.
    fn wrote(&self, realm: &str, writes: &[EntryWrite]) {
        // Gone first: a rename is an entry gone and the same one under
        // another name.
        let mut rows: BTreeMap<String, Option<Holder>> = BTreeMap::new();
        for write in writes {
            let before = write.before.as_deref().and_then(Holder::stored);
            if let Some(one) = before {
                rows.entry(one.subject).or_insert(None);
            }
            let after = write.after.as_deref().and_then(Holder::stored);
            if let Some(one) = after {
                rows.insert(one.subject.clone(), Some(one));
            }
        }
        if rows.is_empty() {
            return;
        }
        let now = chrono::Utc::now().timestamp_millis();
        let view = self.rows.in_realm(realm);
        for (subject, holder) in rows {
            let (username, records) = holder
                .map_or_else(Default::default, |h| (h.username, h.records));
            self.file(&view, &subject, &username, &records, now);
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
        Arc::new(Due {
            rows: RealmMap::new(&deps.lifecycle, &deps.handles, spec),
            settings: deps.settings.clone(),
        })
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
    pub(super) fn file(
        &self,
        rows: &RealmView<Json>,
        subject: &str,
        username: &str,
        records: &[Json],
        now: i64,
    ) {
        let Some(oldest) = ida::oldest_evidence(records) else {
            if rows.has(subject) {
                rows.delete(subject);
            }
            return;
        };
        let verified_day = not_before(day_of(oldest), FLOOR_DAY);
        let floor = self.floor(rows, now);
        let shard = shard_of(subject);
        let is_filed = rows.get(subject).is_some_and(|held| {
            let day = text(&held, "day");
            held["verified"] == oldest
                && text(&held, "username") == username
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

impl Verifications {
    /// `backfill()`: whoever holds a verification, filed once in a realm.
    /// How many were read.
    fn file_the_holders(&self, rows: &RealmView<Json>, now: i64) -> usize {
        let is_done = rows
            .get(BACKFILL_KEY)
            .is_some_and(|mark| mark["done"] == true);
        if is_done {
            return 0;
        }
        let holders = self.shared.door.read(|tree, r| {
            tree.realms()[r]
                .entries
                .values()
                .filter_map(|entry| {
                    Holder::of(&entry.dn, |name| {
                        entry.first(name).map(str::to_string)
                    })
                })
                .collect::<Vec<Holder>>()
        });
        // Not read is not nobody: the next run asks again.
        let Some(holders) = holders else {
            tracing::warn!(
                "evidence retention: the directory could not be read, so \
                 who holds a verification is filed by a later run."
            );
            return 0;
        };
        for one in &holders {
            let who = (&one.subject, &one.username);
            self.due.file(rows, who.0, who.1, &one.records, now);
        }
        rows.set(BACKFILL_KEY, json!({ "cursor": "", "done": true }));
        holders.len()
    }

    /// One person's evidence, off every record of theirs that is due.
    fn expire(
        &self,
        who: &str,
        cutoff: i64,
        now: i64,
    ) -> Result<Vec<String>, String> {
        let held = |tree: &Directory, r: usize| super::held(tree, r, who);
        let records = self.shared.door.read(held).flatten();
        let records = records.unwrap_or_default();
        if ida::without_evidence(&records, cutoff, now).0.is_empty() {
            return Ok(Vec::new());
        }
        let done = self.act(Turn::Held, who, |held| {
            Ok(ida::without_evidence(held, cutoff, now))
        });
        let (removed, written) = done?;
        self.announce(who, &written);
        Ok(removed)
    }

    /// `expireAsync()` in the ambient realm.
    fn retain(&self, ctx: &RunContext) -> Json {
        let rows = self.due.rows.in_realm(&realm::current_id());
        let now = chrono::Utc::now().timestamp_millis();
        let filed = self.file_the_holders(&rows, now);
        let days = self.due.days();
        if days == 0 {
            return json!({ "ok": true, "skipped": "kept",
                           "backfilled": filed, "removed": 0 });
        }
        let cutoff = now - days * DAY_MS;
        let cutoff_day = day_of(cutoff);
        let found = self.due.due(&rows, &cutoff_day);
        let (mut people, mut removed, mut failed) = (0, 0, 0);
        for (subject, row) in &found.rows {
            // Another node has the run now, and the cursor with it.
            if !(ctx.still_owner)() {
                return json!({ "ok": false, "removed": removed,
                               "error": "the run is another node's now" });
            }
            let who = text(row, "username");
            match self.expire(who, cutoff, now) {
                Ok(gone) => {
                    // From what is left, whether or not the entry moved.
                    let held = self
                        .shared
                        .door
                        .read(|tree, r| super::held(tree, r, who));
                    let held = held.flatten().unwrap_or_default();
                    self.due.file(&rows, subject, who, &held, now);
                    if gone.is_empty() {
                        continue;
                    }
                    people += 1;
                    removed += gone.len();
                    self.say_expired(who, days, Ok(&gone));
                }
                Err(why) => {
                    failed += 1;
                    self.say_expired(who, days, Err(&why));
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
        rows.set(CURSOR_KEY, json!({ "day": found.stopped }));
        let held = usize::from(!found.is_complete);
        self.say_run(days, (people, removed, failed), held, &found);
        let cutoff = DateTime::from_timestamp_millis(cutoff)
            .map(|at| at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true));
        json!({
            "ok": true, "days": days, "cutoff": cutoff,
            "backfilled": filed, "backfillDone": rows.has(BACKFILL_KEY),
            "due": found.rows.len(), "people": people, "removed": removed,
            "failed": failed, "held": held, "read": found.rows.len(),
            "cursor": found.stopped,
        })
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
            let shared = family.shared.clone();
            let work = move || family.retain(&ctx);
            shared
                .waiting(String::new(), work)
                .await
                .inspect_err(|why| {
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
