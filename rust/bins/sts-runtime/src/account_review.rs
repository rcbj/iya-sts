// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! DORMANT AND DISABLED ACCOUNTS ARE LISTED, NOT DELETED
//! (`common/account_review.ts`; ASVS 5.0.0 14.2.7): when each person of a
//! realm was last active and when their account was disabled, the two lists
//! an administrator reads a page at a time.
//!
//! **NOBODY IS DELETED HERE.** `account.deleteDormantAfterDays` and
//! `account.deleteIncludes` are shown, and said not to be in this runtime
//! yet.
//!
//! **Node's rows.** One per person, keyed by the subject, filed under the
//! DAY it is listed from and one of [`SHARDS`] shards; two kinds of hint row
//! say which months and which days hold anything. A page is Node's page,
//! cursor and count of lookups included, so either runtime continues what
//! the other began.
//!
//! **THE INDEX IS KEPT BESIDE THE ROWS**, for this process holds them all.
//! It may name a row that has moved on, which is read again before it is
//! answered; it may never lack one. So a row is filed once what wrote it has
//! been committed, and a name is dropped only a minute after it was filed.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use serde_json::{json, Map, Value as Json};
use sts_cluster::schedule::{JobSpec, Schedule, Scope};
use sts_core::realm::{self, RealmRegistry};
use sts_core::realm_store::{RealmMap, Reconcile, StoreSpec};
use sts_core::settings::Settings;
use sts_directory::{Field, LiveIndex};
use sts_store::live_directory::{EntryWrite, WriteObserver};
use sts_store::model::StoredEntry;
use sts_store::persistence::MemoryDirectory;
use sts_store::side::IndexHooks;

/// The store, under Node's name.
pub const HANDLE: &str = "account_review.activity";
const BACKFILL_JOB: &str = "account.review-backfill";
const DAY_MS: i64 = 24 * 60 * 60 * 1000;
/// The earliest day a row is filed under.
const FLOOR_DAY: &str = "2026-01-01";
const SHARDS: u32 = 32;
/// The days a time nothing states is spread over.
const SPREAD_DAYS: i64 = 28;
/// The most index lookups one page asks.
const LOOKUPS_PER_PAGE: usize = 400;
const PER_DEFAULT: usize = 50;
const PER_MAX: usize = 500;
/// The most people one run of the backfill files.
const BACKFILL_PER_RUN: usize = 5000;
const BACKFILL_KEY: &str = "$backfill$";
const BASES: [&str; 4] = ["sign-in", "mfa", "created", "backfill"];
const STAMPED: [&str; 3] = ["username", "disabledAt", "service"];
/// The most people the memo of today's activity holds.
const MEMO_MAX: usize = 20_000;
/// How long the index keeps naming a row that is filed elsewhere now.
const SETTLED: Duration = Duration::from_secs(60);

/// What is said of a setting that nothing here applies.
const NOT_HERE: &str = "NOT IN THIS RUNTIME YET: nobody is deleted, whatever \
                        this says. ";

/// The settings the page shows, with those of the delete said to do nothing.
#[tracing::instrument(level = "debug", skip_all)]
pub fn say_what_is_not_here(shown: &mut Json) {
    match shown {
        Json::Array(all) => all.iter_mut().for_each(say_what_is_not_here),
        Json::Object(row) => {
            let key = row.get("key").and_then(Json::as_str);
            if key.is_some_and(|key| key.starts_with("account.delete")) {
                let told = row.get("description").and_then(Json::as_str);
                let told = format!("{NOT_HERE}{}", told.unwrap_or(""));
                row.insert("description".into(), json!(told));
            } else {
                row.values_mut().for_each(say_what_is_not_here);
            }
        }
        _ => {}
    }
}

fn num(row: &Json, member: &str) -> i64 {
    row[member]
        .as_i64()
        .or_else(|| row[member].as_f64().map(|n| n as i64))
        .unwrap_or(0)
}

fn text<'a>(row: &'a Json, member: &str) -> &'a str {
    row[member].as_str().unwrap_or("")
}

fn iso(ms: i64) -> String {
    chrono::DateTime::from_timestamp_millis(ms)
        .map(|at| at.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string())
        .unwrap_or_default()
}

fn day_of(ms: i64) -> String {
    iso(ms).chars().take(10).collect()
}

/// `shardOf(subject)`.
fn shard_of(subject: &str) -> u32 {
    let hex = sts_crypto::content_hash::sha256_hex(subject.as_bytes());
    let head: String = hex.chars().take(4).collect();
    u32::from_str_radix(&head, 16).unwrap_or(0) % SHARDS
}

/// `fromGeneralizedTime()`: an LDAP time as milliseconds, or 0.
fn from_generalized_time(value: &str) -> i64 {
    let Some(digits) = value.trim().strip_suffix('Z') else {
        return 0;
    };
    let whole = digits.split(['.', ',']).next().unwrap_or("");
    if ![12, 14].contains(&whole.len())
        || !digits
            .chars()
            .all(|c| c.is_ascii_digit() || ".,".contains(c))
    {
        return 0;
    }
    let whole = format!("{whole:0<14}");
    chrono::NaiveDateTime::parse_from_str(&whole, "%Y%m%d%H%M%S")
        .map(|at| at.and_utc().timestamp_millis().max(0))
        .unwrap_or(0)
}

/// `filedOn(row)`: the day a row is filed under, or ''.
fn filed_on(row: &Json) -> String {
    let at = match num(row, "disabledAt") {
        disabled if disabled > 0 => disabled,
        _ => num(row, "last"),
    };
    if at <= 0 {
        return String::new();
    }
    day_of(at).max(FLOOR_DAY.to_string())
}

/// `indexBy(row, key)`: what a row is filed under.
// Hot path (every row written), so it carries no span.
fn filed_under(row: &Json, key: &str) -> Option<String> {
    let month = |key: &str| key.get(4..11).unwrap_or("").to_string();
    match key.get(..4) {
        Some("$am$") => return Some("h:a".into()),
        Some("$xm$") => return Some("h:x".into()),
        Some("$ad$") => return Some(format!("hd:a:{}", month(key))),
        Some("$xd$") => return Some(format!("hd:x:{}", month(key))),
        _ => {}
    }
    if key.starts_with('$') || text(row, "subject").is_empty() {
        return None;
    }
    let day = filed_on(row);
    if day.is_empty() {
        return None;
    }
    let shard = num(row, "shard").clamp(0, i64::from(SHARDS) - 1);
    let list = list_of(row);
    Some(format!("{list}:{day}:{shard:02}"))
}

fn list_of(row: &Json) -> &'static str {
    if num(row, "disabledAt") > 0 {
        "x"
    } else {
        "a"
    }
}

/// `mergeActivity()` (#1590): the later `last` with its basis, the earlier
/// `tracked`, and each field an act sets from the copy that counted it more.
// Hot path (every row applied), so it carries no span.
fn merge_activity(mine: &Json, theirs: &Json) -> Json {
    if text(mine, "subject").is_empty() || text(theirs, "subject").is_empty() {
        return theirs.clone();
    }
    let mut out = mine.as_object().cloned().unwrap_or_default();
    out.extend(theirs.as_object().cloned().unwrap_or_default());
    let (ours, other) = (num(mine, "last"), num(theirs, "last"));
    let said = |row: &Json, field: &str| row[field].to_string();
    let later = ours > other
        || (ours == other && said(mine, "basis") > said(theirs, "basis"));
    let from = if later { mine } else { theirs };
    out.insert("last".into(), from["last"].clone());
    out.insert("basis".into(), from["basis"].clone());
    let tracked = [num(mine, "tracked"), num(theirs, "tracked")]
        .into_iter()
        .filter(|at| *at > 0)
        .min();
    out.insert("tracked".into(), json!(tracked.unwrap_or(0)));
    let mut at = Map::new();
    for field in STAMPED {
        let (a, b) = (num(&mine["at"], field), num(&theirs["at"], field));
        // Two nodes that counted from one copy: the unlocked side stands,
        // as the delete asks the entry; the others by their text.
        let tie = if field == "disabledAt" {
            num(mine, field) < num(theirs, field)
        } else {
            said(mine, field) > said(theirs, field)
        };
        let from = if a > b || (a == b && tie) {
            mine
        } else {
            theirs
        };
        out.insert(field.into(), from[field].clone());
        if a > 0 || b > 0 {
            at.insert(field.into(), json!(a.max(b)));
        }
    }
    out.insert("at".into(), Json::Object(at));
    Json::Object(out)
}

/// What the minted flush files the rows under, for a Node process of the
/// same store.
#[tracing::instrument(level = "debug")]
pub fn index_hooks() -> IndexHooks {
    IndexHooks {
        lookups_of: Some(Arc::new(|row, key| {
            filed_under(row, key).map(Json::from).into_iter().collect()
        })),
        ..IndexHooks::default()
    }
}

/// The keys filed under a value, and since when: by realm and value.
// realm: a removed realm's go in `on_remove` ([`AccountReview::declare`]).
type Filed = BTreeMap<(String, String), HashMap<String, Instant>>;

#[derive(Default)]
struct Index(Mutex<Filed>);

impl Index {
    fn held(&self) -> std::sync::MutexGuard<'_, Filed> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn file(&self, realm: &str, key: &str, row: &Json) {
        if let Some(under) = filed_under(row, key) {
            self.held()
                .entry((realm.to_string(), under))
                .or_default()
                .insert(key.to_string(), Instant::now());
        }
    }
}

/// Files what another process wrote, or a start read back.
impl Reconcile<Json> for Index {
    fn restore(
        &self,
        key: &str,
        incoming: Json,
        held: Option<&Json>,
        realm: &str,
    ) -> Result<Option<Json>, String> {
        let row = match held {
            Some(held) => merge_activity(held, &incoming),
            None => incoming,
        };
        self.file(realm, key, &row);
        Ok(Some(row))
    }
}

/// What changed about one person (`file()`'s `change`).
#[derive(Clone, Debug, Default)]
struct Filing {
    username: String,
    last: i64,
    basis: &'static str,
    fallback_last: i64,
    fallback_basis: &'static str,
    tracked: i64,
    disabled_at: Option<i64>,
    service: Option<bool>,
}

/// The review of one process.
pub struct AccountReview {
    rows: RealmMap<Json>,
    index: Arc<Index>,
    settings: Arc<Settings>,
    registry: Arc<RealmRegistry>,
    directory: Arc<MemoryDirectory>,
    people: Arc<LiveIndex>,
    // realm: the key begins with it, and it holds a day's names only.
    memo: Mutex<HashMap<String, String>>,
}

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

fn first<'a>(entry: &'a StoredEntry, attribute: &str) -> &'a str {
    entry
        .attributes
        .get(&attribute.to_lowercase())
        .and_then(|values| values.first())
        .map_or("", String::as_str)
}

fn subject_of(entry: &StoredEntry) -> String {
    let uuid = first(entry, "entryUUID").trim().to_lowercase();
    let uuid = uuid.strip_prefix("urn:uuid:").unwrap_or(&uuid);
    if uuid.is_empty() {
        String::new()
    } else {
        format!("urn:uuid:{uuid}")
    }
}

fn is_service(entry: &StoredEntry) -> bool {
    first(entry, "stsServiceAccount")
        .trim()
        .eq_ignore_ascii_case("true")
}

fn is_locked(entry: &StoredEntry) -> bool {
    !first(entry, "pwdAccountLockedTime").is_empty()
}

impl AccountReview {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn declare(
        lifecycle: &Arc<sts_core::realm_lifecycle::RealmLifecycle>,
        handles: &Arc<sts_core::realm_store::StoreHandles>,
        settings: Arc<Settings>,
        registry: Arc<RealmRegistry>,
        directory: Arc<MemoryDirectory>,
        people: Arc<LiveIndex>,
    ) -> Arc<AccountReview> {
        let index = Arc::new(Index::default());
        let spec = StoreSpec {
            merge_row: Some(Arc::new(merge_activity)),
            ..StoreSpec::persisted(HANDLE)
        };
        let rows = RealmMap::with_reconcile(
            lifecycle,
            handles,
            spec,
            Some(index.clone()),
        );
        let gone = Arc::downgrade(&index);
        lifecycle.on_remove(Arc::new(move |id: &str| {
            if let Some(index) = gone.upgrade() {
                index.held().retain(|(realm, _), _| realm != id);
            }
        }));
        Arc::new(AccountReview {
            rows,
            index,
            settings,
            registry,
            directory,
            people,
            memo: Mutex::default(),
        })
    }

    fn days_of(&self, key: &str) -> i64 {
        self.settings.value_of(key).as_int().max(0)
    }

    fn includes(&self) -> Vec<String> {
        let named = self.settings.value_of("account.deleteIncludes");
        let named = named.as_list();
        ["administrators", "scim", "federated"]
            .into_iter()
            .filter(|kind| named.iter().any(|one| one.trim() == *kind))
            .map(str::to_string)
            .collect()
    }

    // ---- the rows ----------------------------------------------------------

    /// `file(subject, change)`, in the ambient realm.
    fn file(&self, subject: &str, change: &Filing) {
        if subject.is_empty() || subject.starts_with('$') {
            return;
        }
        let now = now_ms();
        let rows = self.rows.in_realm(&realm::current_id());
        let written = rows.update(subject, |row| {
            let next = filed(row, subject, change, now);
            if next == *row {
                return None;
            }
            row.clone_from(&next);
            Some(next)
        });
        let row = match written {
            Some(None) => return,
            Some(Some(row)) => row,
            None => {
                let row = filed(&Json::Null, subject, change, now);
                rows.set(subject, row.clone());
                row
            }
        };
        self.found_again(subject, row.clone());
        let (list, day) = (list_of(&row), filed_on(&row));
        if day.is_empty() {
            return;
        }
        let month = &day[..7];
        for (key, hint) in [
            (format!("${list}m${month}"), json!({ "month": month })),
            (format!("${list}d${day}"), json!({ "day": day })),
        ] {
            if !rows.has(&key) {
                rows.set(&key, hint.clone());
            }
            self.found_again(&key, hint);
        }
    }

    // Files a row once it is committed. One that is put back is filed under
    // a day it is not on, which a lookup sees.
    fn found_again(&self, key: &str, row: Json) {
        let (index, at) = (self.index.clone(), realm::current_id());
        let key = key.to_string();
        sts_core::unit::after_commit(move || index.file(&at, &key, &row));
    }

    fn forget(&self, subject: &str) {
        if !subject.is_empty() && !subject.starts_with('$') {
            self.rows.in_realm(&realm::current_id()).delete(subject);
        }
    }

    /// The rows filed under a value, as they are now, in the order of their
    /// keys.
    fn lookup(&self, at: &str, under: &str) -> Vec<(String, Json)> {
        // Never the row's lock inside the index's: a row that arrives from
        // another process is filed the other way round.
        let place = (at.to_string(), under.to_string());
        let named: Vec<(String, Instant)> = {
            let index = self.index.held();
            let keys = index.get(&place).into_iter().flatten();
            keys.map(|(key, since)| (key.clone(), *since)).collect()
        };
        let rows = self.rows.in_realm(at);
        let (mut found, mut moved) = (Vec::new(), Vec::new());
        for (key, since) in named {
            match rows.get(&key) {
                Some(row)
                    if filed_under(&row, &key).as_deref() == Some(under) =>
                {
                    found.push((key, row))
                }
                _ if since.elapsed() >= SETTLED => moved.push((key, since)),
                _ => {}
            }
        }
        if !moved.is_empty() {
            let mut index = self.index.held();
            if let Some(keys) = index.get_mut(&place) {
                for (key, since) in moved {
                    // One filed again meanwhile stays.
                    if keys.get(&key) == Some(&since) {
                        keys.remove(&key);
                    }
                }
                if keys.is_empty() {
                    index.remove(&place);
                }
            }
        }
        found.sort_by(|a, b| a.0.cmp(&b.0));
        found
    }

    // ---- who was active ----------------------------------------------------

    /// `noteActivity(username, known)`: a credential accepted, a session
    /// honoured again, a refresh grant redeemed. At most one write a person
    /// a day; the memo answers the rest.
    // Hot path (every honoured session), so it carries no span.
    pub fn note_activity(self: &Arc<Self>, username: &str, known: &str) {
        let subject = if known.to_lowercase().starts_with("urn:uuid:") {
            known.to_lowercase()
        } else {
            String::new()
        };
        let who = if subject.is_empty() {
            username
        } else {
            &subject
        };
        if who.is_empty() {
            return;
        }
        let today = day_of(now_ms());
        let at = realm::current_id();
        let name = format!("{at}|{who}");
        if self.memoed().get(&name) == Some(&today) {
            return;
        }
        let Some((subject, username)) = self.person(&at, who, username) else {
            // An application, a workload, a name nobody holds.
            return;
        };
        let now = now_ms();
        let held = self.rows.in_realm(&at).get(&subject);
        let noted = held.is_some_and(|row| {
            text(&row, "basis") == "sign-in"
                && text(&row, "username") == username
                && day_of(num(&row, "last")) == day_of(now)
        });
        if !noted {
            let change = Filing {
                username,
                last: now,
                basis: "sign-in",
                tracked: now,
                ..Filing::default()
            };
            self.file(&subject, &change);
        }
        // Remembered once it is committed: what is put back is said again
        // by the next request.
        let me = self.clone();
        sts_core::unit::after_commit(move || {
            let mut memo = me.memoed();
            if memo.len() >= MEMO_MAX {
                memo.clear();
            }
            memo.insert(name, today);
        });
    }

    fn memoed(&self) -> std::sync::MutexGuard<'_, HashMap<String, String>> {
        self.memo.lock().unwrap_or_else(PoisonError::into_inner)
    }

    // The subject and the name of whoever has a subject or a name.
    fn person(
        &self,
        at: &str,
        who: &str,
        username: &str,
    ) -> Option<(String, String)> {
        let entry = if who.starts_with("urn:uuid:") {
            self.person_entry(at, who)?
        } else {
            let users = self.users_of(at)?;
            let name = username.to_lowercase();
            let mut named = self.people.holding(at, Field::Name, &name);
            named.retain(|(key, _)| key.ends_with(&users));
            named.into_iter().next()?.1
        };
        let name = match first(&entry, "uid") {
            "" => username,
            uid => uid,
        };
        Some((subject_of(&entry), name.to_string()))
            .filter(|(subject, _)| !subject.is_empty())
    }

    /// `entryChanged()`: what one step of the directory wrote. A person's
    /// row follows their entry, whichever door wrote it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn wrote(&self, at: &str, writes: &[EntryWrite]) {
        let Some(there) = self.registry.get(at) else {
            return;
        };
        let Some(users) = self.users_of(at) else {
            return;
        };
        realm::run_sync(there, || {
            for one in writes {
                if one.key.ends_with(&users) {
                    self.entry_changed(one);
                }
            }
        });
    }

    fn entry_changed(&self, one: &EntryWrite) {
        let (before, after) = (one.before.as_deref(), one.after.as_deref());
        let Some(after) = after else {
            // A rename is the entry gone and the same one elsewhere: the row
            // is the subject's, and the other write files it again.
            let gone = before.map(subject_of).unwrap_or_default();
            self.forget(&gone);
            return;
        };
        let told = |entry: Option<&StoredEntry>| {
            entry.map(|e| {
                (
                    subject_of(e),
                    first(e, "uid").to_string(),
                    first(e, "pwdAccountLockedTime").to_string(),
                    is_service(e),
                )
            })
        };
        if told(before) == told(Some(after)) {
            return;
        }
        let now = now_ms();
        let created = from_generalized_time(first(after, "createTimestamp"));
        let known = if created > 0 { created } else { now };
        let mut change = Filing {
            username: first(after, "uid").to_string(),
            fallback_last: known,
            fallback_basis: if created > 0 { "created" } else { "backfill" },
            tracked: now,
            service: Some(is_service(after)),
            ..Filing::default()
        };
        let locked = is_locked(after);
        if before.is_none() {
            change.last = known;
            change.basis = "created";
        }
        if before.is_none_or(|e| is_locked(e) != locked) || locked {
            change.disabled_at = Some(if locked { now } else { 0 });
        }
        self.file(&subject_of(after), &change);
    }

    // ---- the lists ---------------------------------------------------------

    /// `page(ask)`: one page of a list in the ambient realm.
    fn page(&self, ask: &Page) -> Result<Json, &'static str> {
        if !["dormant", "disabled"].contains(&ask.list.as_str()) {
            return Err("`list` is dormant or disabled.");
        }
        let (from_day, from_shard, from_key) = cursor(&ask.after)
            .ok_or("`after` is a cursor a page handed back.")?;
        let dormant = ask.list == "dormant";
        let days = ask.older.unwrap_or_else(|| {
            self.days_of(if dormant {
                "account.dormantAfterDays"
            } else {
                "account.disabledReviewAfterDays"
            })
        });
        let now = now_ms();
        let cutoff = now - days * DAY_MS;
        let last_day = day_of(cutoff);
        let list = if dormant { "a" } else { "x" };
        let at = realm::current_id();
        let mut out = Walk {
            lookups: 1,
            ..Walk::default()
        };
        let mut months: Vec<String> = self
            .lookup(&at, &format!("h:{list}"))
            .iter()
            .map(|(_, row)| text(row, "month").to_string())
            .filter(|m| {
                m.len() == 7
                    && m.as_str() >= &from_day[..7]
                    && last_day.get(..7).is_some_and(|last| m.as_str() <= last)
            })
            .collect();
        months.sort();
        months.dedup();
        'walk: for month in months {
            if out.lookups >= LOOKUPS_PER_PAGE {
                out.next = format!("{month}-01|00|");
                break;
            }
            out.lookups += 1;
            let mut held: Vec<String> = self
                .lookup(&at, &format!("hd:{list}:{month}"))
                .iter()
                .map(|(_, row)| text(row, "day").to_string())
                .filter(|day| {
                    day.len() == 10 && *day >= from_day && *day <= last_day
                })
                .collect();
            held.sort();
            held.dedup();
            for day in held {
                let begin = if day == from_day { from_shard } else { 0 };
                for shard in begin..SHARDS {
                    if out.lookups >= LOOKUPS_PER_PAGE {
                        out.next = format!("{day}|{shard:02}|");
                        break 'walk;
                    }
                    out.lookups += 1;
                    let resumed = day == from_day && shard == from_shard;
                    let found =
                        self.lookup(&at, &format!("{list}:{day}:{shard:02}"));
                    for (key, row) in found {
                        let since = num(
                            &row,
                            if dormant { "last" } else { "disabledAt" },
                        );
                        if since > cutoff
                            || (resumed && key.as_str() <= from_key.as_str())
                        {
                            continue;
                        }
                        if out.rows.len() >= ask.per {
                            out.next.clone_from(&out.last);
                            break 'walk;
                        }
                        out.last = format!("{day}|{shard:02}|{key}");
                        out.rows.push(row_out(&row, &day, now));
                    }
                }
            }
        }
        Ok(json!({
            "list": ask.list, "days": days, "cutoff": iso(cutoff),
            "per": ask.per, "rows": out.rows, "next": out.next,
            "complete": out.next.is_empty(), "lookups": out.lookups,
        }))
    }

    /// `view(ask)`: what `GET /admin-api/account-review` answers, without
    /// its settings.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn view(
        &self,
        list: &str,
        per: &str,
        after: &str,
    ) -> Result<Json, &'static str> {
        let per = per.trim().parse::<f64>().unwrap_or(0.0).floor();
        let mut out = self.page(&Page {
            list: if list.is_empty() { "dormant" } else { list }.to_string(),
            per: if per == 0.0 {
                PER_DEFAULT
            } else {
                per.clamp(1.0, PER_MAX as f64) as usize
            },
            after: after.to_string(),
            older: None,
        })?;
        let further = self.days_of("account.deleteDormantAfterDays");
        out["dormantAfterDays"] =
            json!(self.days_of("account.dormantAfterDays"));
        out["disabledReviewAfterDays"] =
            json!(self.days_of("account.disabledReviewAfterDays"));
        out["deleteDormantAfterDays"] = json!(further);
        out["deleteIncludes"] = json!(self.includes());
        // No job of this runtime deletes anybody.
        out["deleting"] = json!(false);
        Ok(out)
    }

    // ---- the jobs ----------------------------------------------------------

    /// `backfill()`: one slice of the people who were here before the index,
    /// after the cursor in the order of their DNs.
    fn backfill(&self) -> Json {
        let at = realm::current_id();
        let rows = self.rows.in_realm(&at);
        let mark = rows.get(BACKFILL_KEY).unwrap_or(Json::Null);
        if mark["done"] == true {
            return json!({ "read": 0, "filed": 0, "done": true });
        }
        let started = match num(&mark, "started") {
            0 => now_ms(),
            begun => begun,
        };
        let after = text(&mark, "cursor").to_string();
        let users = self.users_of(&at).unwrap_or_default();
        let mut people: Vec<(String, Arc<StoredEntry>)> = self
            .directory
            .rows_of(&at)
            .into_iter()
            .filter(|(key, _)| key.ends_with(&users) && *key > after)
            .collect();
        people.sort_by(|a, b| a.0.cmp(&b.0));
        let done = people.len() <= BACKFILL_PER_RUN;
        people.truncate(BACKFILL_PER_RUN);
        let mut filed = 0;
        for (_, entry) in &people {
            let subject = subject_of(entry);
            let locked = is_locked(entry);
            let held = rows.get(&subject).unwrap_or(Json::Null);
            if subject.is_empty()
                || (num(&held, "last") > 0
                    && (!locked || num(&held, "disabledAt") > 0))
            {
                continue;
            }
            // A time nothing states is spread forward, so that one day does
            // not hold everybody.
            let spread =
                started + i64::from(shard_of(&subject)) % SPREAD_DAYS * DAY_MS;
            let created =
                from_generalized_time(first(entry, "createTimestamp"));
            let mfa = from_generalized_time(first(entry, "mfaLastAuthTime"));
            let change = Filing {
                username: first(entry, "uid").to_string(),
                last: created.max(mfa),
                basis: if mfa > created { "mfa" } else { "created" },
                fallback_last: spread,
                fallback_basis: "backfill",
                tracked: started,
                disabled_at: locked.then_some(spread),
                service: Some(is_service(entry)),
            };
            self.file(&subject, &change);
            filed += 1;
        }
        let cursor = people.last().map_or(after, |(key, _)| key.clone());
        rows.set(
            BACKFILL_KEY,
            json!({ "cursor": cursor, "started": started, "done": done }),
        );
        json!({ "read": people.len(), "filed": filed, "done": done })
    }

    fn person_entry(&self, at: &str, subject: &str) -> Option<StoredEntry> {
        let uuid = subject.strip_prefix("urn:uuid:")?;
        let users = self.users_of(at)?;
        let held = self.people.holding(at, Field::Uuid, uuid);
        held.into_iter()
            .find(|(key, _)| key.ends_with(&users))
            .map(|(_, entry)| entry)
    }

    /// The end of every person's key in a realm.
    fn users_of(&self, at: &str) -> Option<String> {
        let there = self.registry.get(at)?;
        let base = self.registry.base_dn_of(&there);
        Some(format!(",ou=users,{base}").to_lowercase())
    }

    /// The backfill, run in every realm.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn job(
        self: &Arc<Self>,
        units: &Arc<sts_core::unit::Units>,
    ) -> JobSpec {
        let mut backfill = JobSpec::new(
            BACKFILL_JOB,
            "Account review: people before 1.2.0",
            "Files the people who existed before the account review index \
             did, a slice a run in key order, at their last multi-factor \
             sign-in or their creation, so the dormant and disabled lists \
             can name them. Does nothing more once every person has been \
             read.",
            "common/account_review.ts",
            Schedule::Every(Arc::new(|| 60.0 * 60.0 * 1000.0)),
        );
        backfill.scope = Scope::Realm;
        backfill.timeout_s = Some(Arc::new(|| 900.0));
        let (me, one) = (self.clone(), units.clone());
        backfill.run = Some(Arc::new(move |_ctx| {
            let (me, units) = (me.clone(), one.clone());
            Box::pin(async move {
                let work = async { me.backfill() };
                match units.run("the account backfill", work, |_| true).await {
                    sts_core::unit::Ended::Refused(_, why) => Err(why.why),
                    sts_core::unit::Ended::Committed(done)
                    | sts_core::unit::Ended::RolledBack(done) => Ok(done),
                }
            })
        }));
        backfill
    }
}

/// Who hears the directory's writes: this review, and everybody told of an
/// account ([`crate::account_events`]).
pub struct Observers {
    pub review: Arc<AccountReview>,
    pub signals: crate::account_events::Signals,
}

impl WriteObserver for Observers {
    fn wrote(&self, realm: &str, writes: Vec<EntryWrite>) {
        self.review.wrote(realm, &writes);
        self.signals.wrote(realm, writes);
    }
}

/// What one page is asked for.
struct Page {
    list: String,
    per: usize,
    after: String,
    older: Option<i64>,
}

#[derive(Default)]
struct Walk {
    rows: Vec<Json>,
    lookups: usize,
    /// Where the row taken last stands.
    last: String,
    next: String,
}

/// `day|shard|subject`, or the beginning; `None` for what no page gave.
fn cursor(after: &str) -> Option<(String, u32, String)> {
    if after.is_empty() {
        return Some((FLOOR_DAY.to_string(), 0, String::new()));
    }
    let mut parts = after.splitn(3, '|');
    let (day, shard, key) = (parts.next()?, parts.next()?, parts.next()?);
    let shaped = day.len() == 10
        && day.bytes().enumerate().all(|(i, c)| {
            if i == 4 || i == 7 {
                c == b'-'
            } else {
                c.is_ascii_digit()
            }
        })
        && shard.len() == 2
        && shard.bytes().all(|c| c.is_ascii_digit());
    let shard = shard.parse().ok()?;
    shaped.then(|| (day.to_string(), shard, key.to_string()))
}

/// `rowOut()`.
fn row_out(row: &Json, day: &str, now: i64) -> Json {
    let (last, disabled) = (num(row, "last"), num(row, "disabledAt"));
    let tracked = num(row, "tracked");
    let since = if disabled > 0 { disabled } else { last };
    let when = |ms: i64| (ms > 0).then(|| iso(ms));
    let basis = text(row, "basis");
    json!({
        "username": text(row, "username"),
        "subject": text(row, "subject"),
        "day": day,
        "lastSignIn": when(last),
        "basis": if BASES.contains(&basis) { basis } else { "created" },
        "tracked": when(tracked),
        "disabledAt": when(disabled),
        "idleDays": ((now - since) / DAY_MS).max(0),
        "service": row["service"] == true,
    })
}

/// `file()`'s own work: the row a change makes of the one held.
fn filed(held: &Json, subject: &str, change: &Filing, now: i64) -> Json {
    let fresh = held.is_null();
    let mut row = if fresh {
        json!({ "subject": subject, "username": "", "last": 0,
                "basis": "created", "tracked": now, "disabledAt": 0,
                "service": false, "shard": 0 })
    } else {
        held.clone()
    };
    row["shard"] = json!(shard_of(subject));
    let mut carried = Vec::new();
    if !change.username.is_empty() {
        row["username"] = json!(change.username);
        carried.push("username");
    }
    if change.last > num(&row, "last") {
        row["last"] = json!(change.last);
        row["basis"] = json!(change.basis);
    }
    if num(&row, "last") <= 0 && change.fallback_last > 0 {
        row["last"] = json!(change.fallback_last);
        row["basis"] = json!(change.fallback_basis);
    }
    if change.tracked > 0 && (fresh || num(held, "tracked") <= 0) {
        row["tracked"] = json!(change.tracked);
    }
    if let Some(at) = change.disabled_at {
        // A lock keeps the instant it was first seen.
        let before = num(&row, "disabledAt");
        let kept = if at > 0 && before > 0 {
            before
        } else {
            at.max(0)
        };
        row["disabledAt"] = json!(kept);
        carried.push("disabledAt");
    }
    if let Some(service) = change.service {
        row["service"] = json!(service);
        carried.push("service");
    }
    // Each field this carries, counted (#1590), its value moved or not: a
    // lift must stand against a lock this copy has not heard of.
    let mut at = row["at"].as_object().cloned().unwrap_or_default();
    for field in carried {
        let counted = at.get(field).and_then(Json::as_i64).unwrap_or(0) + 1;
        at.insert(field.to_string(), json!(counted));
    }
    row["at"] = Json::Object(at);
    row
}

#[cfg(test)]
#[path = "account_review_tests.rs"]
pub(crate) mod tests;
