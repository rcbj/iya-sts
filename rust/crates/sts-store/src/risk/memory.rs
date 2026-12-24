// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The risk tables held in this process (`RiskStore` with no driver): for a
//! store that has none, and for the history of a service that cannot seal
//! an address. Gone at the next restart, which Node's are too.
//!
//! What a sign-in adds is bounded here as well as by the retention job: the
//! failures and assessments of a realm are the newest
//! [`KEPT_FAILURES`] and [`KEPT_ASSESSMENTS`].

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::{Mutex, MutexGuard, PoisonError};

use serde_json::json;

use super::budgets::{BudgetTables, InProcess, Spend, Spent};
use super::*;
use crate::driver::StoreResult;

/// `MAX_MEMORY_FAILURES` and `MAX_MEMORY_ASSESSMENTS`, of a realm.
pub const KEPT_FAILURES: usize = 50_000;
pub const KEPT_ASSESSMENTS: usize = 50_000;

/// The rows of one version. An address list's belong to a realm.
type Of = (RowKind, String, String, String);

#[derive(Default)]
struct Datasets {
    datasets: BTreeMap<(String, String), DatasetRow>,
    versions: HashMap<(String, String, String), VersionRow>,
    /// By first address, so that the range an address may be in is the last
    /// that begins at it or below it.
    ranges: HashMap<Of, BTreeMap<IpAddr, RangeRow>>,
    fido: HashMap<Of, HashMap<(String, String), FidoRow>>,
    acceptances: Vec<Acceptance>,
}

#[derive(Clone, Copy)]
struct Counted {
    count: i64,
    last_at: i64,
}

struct Standing {
    row: StandingRow,
    /// The column of that name: the assessment each reaction was last
    /// claimed for, and what is owed.
    actions: Json,
}

/// One realm's history.
#[derive(Default)]
struct Realm {
    failures: VecDeque<FailureRow>,
    counts: HashMap<String, BTreeMap<(String, String), Counted>>,
    assessments: VecDeque<AssessmentRow>,
    standings: HashMap<String, Standing>,
    sessions: HashMap<String, SessionContext>,
}

#[derive(Default)]
struct Histories {
    failure_ids: u64,
    realms: HashMap<String, Realm>,
}

/// One process's rows.
#[derive(Default)]
pub struct MemoryRisk {
    datasets: Mutex<Datasets>,
    history: Mutex<Histories>,
    budgets: Mutex<InProcess>,
}

fn at_once<'a, T: Send + 'a>(value: StoreResult<T>) -> StoreFuture<'a, T> {
    Box::pin(std::future::ready(value))
}

fn name_of(of: &VersionName) -> (String, String, String) {
    (of.realm.clone(), of.dataset.clone(), of.version.clone())
}

fn rows_of(kind: RowKind, of: &VersionName) -> Of {
    let realm = match kind {
        RowKind::IpList => of.realm.clone(),
        RowKind::Geo | RowKind::Asn | RowKind::Fido => String::new(),
    };
    (kind, realm, of.dataset.clone(), of.version.clone())
}

fn page<T: Clone>(all: Vec<T>, limit: i64, offset: i64) -> Page<T> {
    let limit = usize::try_from(limit).ok().filter(|n| *n > 0);
    let offset = usize::try_from(offset).unwrap_or(0);
    Page {
        total: i64::try_from(all.len()).unwrap_or(i64::MAX),
        rows: all
            .into_iter()
            .skip(offset)
            .take(limit.unwrap_or(50))
            .collect(),
    }
}

/// Whether a filter's text, empty for no question, is the row's.
fn is(asked: &str, held: &str) -> bool {
    asked.is_empty() || asked == held
}

impl MemoryRisk {
    fn datasets(&self) -> MutexGuard<'_, Datasets> {
        self.datasets.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn history(&self) -> MutexGuard<'_, Histories> {
        self.history.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `forgetRealm()`: the history of a realm that is gone.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn forget_realm(&self, realm: &str) {
        self.history().realms.remove(realm);
    }
}

impl Datasets {
    fn supersede(&mut self, of: &VersionName, now: i64, keep: &str) {
        for row in self.versions.values_mut() {
            if row.realm == of.realm
                && row.dataset == of.dataset
                && row.state == "active"
                && row.version != keep
            {
                row.state = "superseded".into();
                row.superseded_at = now;
            }
        }
    }

    fn activate(
        &mut self,
        of: &VersionName,
        kind: &str,
        now: i64,
        newer: bool,
    ) -> Activated {
        let state = self
            .versions
            .get(&name_of(of))
            .map(|row| row.state.clone())
            .unwrap_or_default();
        if !["ready", "superseded", "active"].contains(&state.as_str()) {
            return Activated {
                state,
                ..Activated::default()
            };
        }
        let key = (of.realm.clone(), of.dataset.clone());
        let previous = self
            .datasets
            .get(&key)
            .map(|row| row.active_version.clone())
            .unwrap_or_default();
        let unchanged = previous == of.version;
        let serial = |version: &str| {
            let name = VersionName {
                version: version.to_string(),
                ..of.clone()
            };
            let row = self.versions.get(&name_of(&name));
            row.map_or(0, |row| serial_of(&row.parameters))
        };
        if newer
            && !unchanged
            && !previous.is_empty()
            && serial(&previous) >= serial(&of.version)
        {
            return Activated {
                state: OLDER.into(),
                previous,
                ..Activated::default()
            };
        }
        if !unchanged {
            self.supersede(of, now, &of.version);
            if let Some(row) = self.versions.get_mut(&name_of(of)) {
                row.state = "active".into();
                row.activated_at = now;
                row.superseded_at = 0;
            }
            let row = DatasetRow {
                realm: of.realm.clone(),
                dataset: of.dataset.clone(),
                kind: kind.to_string(),
                active_version: of.version.clone(),
                previous_version: previous.clone(),
                state: "active".into(),
                updated_at: now,
            };
            self.datasets.insert(key, row);
        }
        Activated {
            activated: true,
            previous,
            unchanged,
            state: String::new(),
        }
    }
}

impl DatasetTables for MemoryRisk {
    fn list_datasets(&self) -> StoreFuture<'_, Vec<DatasetRow>> {
        at_once(Ok(self.datasets().datasets.values().cloned().collect()))
    }

    fn list_versions<'a>(
        &'a self,
        realm: &'a str,
        dataset: &'a str,
    ) -> StoreFuture<'a, Vec<VersionRow>> {
        let mut out: Vec<VersionRow> = self
            .datasets()
            .versions
            .values()
            .filter(|row| row.realm == realm && is(dataset, &row.dataset))
            .cloned()
            .collect();
        out.sort_by(|a, b| {
            (b.fetched_at, &b.version).cmp(&(a.fetched_at, &a.version))
        });
        at_once(Ok(out))
    }

    fn begin_version<'a>(
        &'a self,
        version: &'a VersionRow,
        reload_deleted: bool,
    ) -> StoreFuture<'a, bool> {
        let key = (
            version.realm.clone(),
            version.dataset.clone(),
            version.version.clone(),
        );
        let mut held = self.datasets();
        let taken = held
            .versions
            .get(&key)
            .is_some_and(|row| !(reload_deleted && row.state == "deleted"));
        if !taken {
            let row = VersionRow {
                state: "loading".into(),
                row_count: 0,
                loaded_at: 0,
                activated_at: 0,
                superseded_at: 0,
                rows_deleted_at: 0,
                refusal: String::new(),
                error_code: String::new(),
                ..version.clone()
            };
            held.versions.insert(key, row);
        }
        at_once(Ok(!taken))
    }

    fn insert_rows<'a>(
        &'a self,
        of: &'a VersionName,
        rows: &'a Rows,
    ) -> StoreFuture<'a, u64> {
        let mut held = self.datasets();
        let key = rows_of(rows.kind(), of);
        if let Rows::Fido(rows) = rows {
            let models = held.fido.entry(key).or_default();
            let before = models.len();
            for row in rows {
                let name = (row.key_kind.clone(), row.key.to_lowercase());
                models.entry(name).or_insert_with(|| row.clone());
            }
            return at_once(Ok((models.len() - before) as u64));
        }
        let ranges = held.ranges.entry(key).or_default();
        let before = ranges.len();
        // The first row at an address stays, as the tables' key keeps it.
        let mut put = |start: IpAddr, end: IpAddr, row: RangeRow| {
            if start <= end {
                ranges.entry(start).or_insert(row);
            }
        };
        match rows {
            Rows::Geo(rows) => rows
                .iter()
                .for_each(|r| put(r.start, r.end, RangeRow::Geo(r.clone()))),
            Rows::Asn(rows) => rows
                .iter()
                .for_each(|r| put(r.start, r.end, RangeRow::Asn(r.clone()))),
            Rows::IpList(rows) => rows
                .iter()
                .for_each(|r| put(r.start, r.end, RangeRow::IpList(r.clone()))),
            Rows::Fido(_) => {}
        }
        at_once(Ok((ranges.len() - before) as u64))
    }

    fn finish_version<'a>(
        &'a self,
        of: &'a VersionName,
        end: &'a Finished,
    ) -> StoreFuture<'a, bool> {
        let mut held = self.datasets();
        let row = held
            .versions
            .get_mut(&name_of(of))
            .filter(|row| row.state == "loading");
        let Some(row) = row else {
            return at_once(Ok(false));
        };
        row.state = end.state.into();
        row.row_count = end.row_count;
        row.loaded_at = end.loaded_at;
        row.refusal.clone_from(&end.refusal);
        row.error_code.clone_from(&end.error_code);
        merge(&mut row.parameters, &end.parameters);
        at_once(Ok(true))
    }

    fn touch_version<'a>(
        &'a self,
        of: &'a VersionName,
        at: i64,
        rows: i64,
    ) -> StoreFuture<'a, bool> {
        let mut held = self.datasets();
        let row = held
            .versions
            .get_mut(&name_of(of))
            .filter(|row| row.state == "loading");
        let Some(row) = row else {
            return at_once(Ok(false));
        };
        merge(&mut row.parameters, &progress(at, rows));
        at_once(Ok(true))
    }

    fn abandon_stalled<'a>(
        &'a self,
        before: i64,
        at: i64,
        why: &'a str,
        code: &'a str,
    ) -> StoreFuture<'a, Vec<VersionName>> {
        let mut out = Vec::new();
        for row in self.datasets().versions.values_mut() {
            if row.state == "loading" && row.last_moved_at() < before {
                row.state = "refused".into();
                row.loaded_at = at;
                row.refusal = why.to_string();
                row.error_code = code.to_string();
                out.push(VersionName {
                    realm: row.realm.clone(),
                    dataset: row.dataset.clone(),
                    version: row.version.clone(),
                });
            }
        }
        at_once(Ok(out))
    }

    fn activate<'a>(
        &'a self,
        of: &'a VersionName,
        kind: &'a str,
        now: i64,
        newer: bool,
    ) -> StoreFuture<'a, Activated> {
        at_once(Ok(self.datasets().activate(of, kind, now, newer)))
    }

    fn deactivate<'a>(
        &'a self,
        of: &'a VersionName,
        now: i64,
    ) -> StoreFuture<'a, bool> {
        let mut held = self.datasets();
        let key = (of.realm.clone(), of.dataset.clone());
        let row = held.datasets.get_mut(&key).filter(|row| {
            !of.version.is_empty() && row.active_version == of.version
        });
        let Some(row) = row else {
            return at_once(Ok(false));
        };
        row.active_version = String::new();
        row.state = "empty".into();
        row.updated_at = now;
        held.supersede(of, now, "");
        at_once(Ok(true))
    }

    fn delete_rows<'a>(
        &'a self,
        kind: RowKind,
        of: &'a VersionName,
        _limit: i64,
    ) -> StoreFuture<'a, u64> {
        let mut held = self.datasets();
        let state = held.versions.get(&name_of(of)).map(|v| v.state.as_str());
        if !matches!(state, Some("deleted" | "refused")) {
            return at_once(Ok(0));
        }
        let key = rows_of(kind, of);
        let models = held.fido.remove(&key).map_or(0, |rows| rows.len());
        let ranges = held.ranges.remove(&key).map_or(0, |rows| rows.len());
        at_once(Ok((models + ranges) as u64))
    }

    fn mark_rows_deleted<'a>(
        &'a self,
        of: &'a VersionName,
        now: i64,
    ) -> StoreFuture<'a, bool> {
        let mut held = self.datasets();
        let row = held
            .versions
            .get_mut(&name_of(of))
            .filter(|row| row.state != "active");
        let Some(row) = row else {
            return at_once(Ok(false));
        };
        row.state = "deleted".into();
        row.rows_deleted_at = now;
        at_once(Ok(true))
    }

    fn lookup_fido<'a>(
        &'a self,
        dataset: &'a str,
        version: &'a str,
        key_kind: &'a str,
        key: &'a str,
    ) -> StoreFuture<'a, Option<FidoRow>> {
        let of = (
            RowKind::Fido,
            String::new(),
            dataset.to_string(),
            version.to_string(),
        );
        let name = (key_kind.to_string(), key.to_lowercase());
        let held = self.datasets();
        at_once(Ok(held.fido.get(&of).and_then(|m| m.get(&name)).cloned()))
    }

    fn lookup_range<'a>(
        &'a self,
        kind: RowKind,
        of: &'a VersionName,
        address: IpAddr,
    ) -> StoreFuture<'a, Option<RangeRow>> {
        let address = address::plain(address);
        let held = self.datasets();
        let found = held
            .ranges
            .get(&rows_of(kind, of))
            .and_then(|rows| rows.range(..=address).next_back())
            .map(|(_, row)| row)
            .filter(|row| row.end() >= address)
            .cloned();
        at_once(Ok(found))
    }

    fn record_acceptance<'a>(
        &'a self,
        acceptance: &'a Acceptance,
    ) -> StoreFuture<'a, String> {
        let mut held = self.datasets();
        let id = (held.acceptances.len() + 1).to_string();
        held.acceptances.push(Acceptance {
            id: id.clone(),
            ..acceptance.clone()
        });
        at_once(Ok(id))
    }

    fn list_acceptances(&self) -> StoreFuture<'_, Vec<Acceptance>> {
        let held = self.datasets();
        at_once(Ok(held.acceptances.iter().rev().cloned().collect()))
    }
}

impl RangeRow {
    // Hot path: no span.
    fn end(&self) -> IpAddr {
        match self {
            RangeRow::Geo(r) => r.end,
            RangeRow::Asn(r) => r.end,
            RangeRow::IpList(r) => r.end,
        }
    }
}

/// `parameters || patch`: the patch's members over the held ones.
// Hot path (every heartbeat of a load): no span.
pub(super) fn merge(held: &mut Json, patch: &Json) {
    if !held.is_object() {
        *held = json!({});
    }
    if let (Some(held), Some(patch)) = (held.as_object_mut(), patch.as_object())
    {
        for (name, value) in patch {
            held.insert(name.clone(), value.clone());
        }
    }
}

// Hot path: no span.
pub(super) fn progress(at: i64, rows: i64) -> Json {
    json!({ "progressAt": at, "progressRows": rows })
}

fn newest<T>(held: &mut VecDeque<T>, row: T, most: usize) {
    held.push_back(row);
    while held.len() > most {
        held.pop_front();
    }
}

impl Histories {
    fn of(&mut self, realm: &str) -> &mut Realm {
        self.realms.entry(realm.to_string()).or_default()
    }

    fn assessment(
        &mut self,
        realm: &str,
        wanted: impl Fn(&AssessmentRow) -> bool,
    ) -> Option<&mut AssessmentRow> {
        self.realms
            .get_mut(realm)?
            .assessments
            .iter_mut()
            .rev()
            .find(|row| wanted(row))
    }
}

impl MemoryRisk {
    fn budgets(&self) -> MutexGuard<'_, InProcess> {
        self.budgets.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl BudgetTables for MemoryRisk {
    fn spend<'a>(&'a self, all: &'a [Spend]) -> StoreFuture<'a, Spent> {
        at_once(Ok(self.budgets().spend(all)))
    }

    fn refund<'a>(&'a self, all: &'a [Spend]) -> StoreFuture<'a, u64> {
        at_once(Ok(self.budgets().refund(all)))
    }

    fn purge_budgets<'a>(
        &'a self,
        scope: &'a str,
        realm: &'a str,
    ) -> StoreFuture<'a, u64> {
        let now = sts_core::time::now_ms_f64() as i64;
        at_once(Ok(self.budgets().purge(scope, realm, now)))
    }
}

impl HistoryTables for MemoryRisk {
    fn record_failure<'a>(
        &'a self,
        row: &'a FailureRow,
    ) -> StoreFuture<'a, String> {
        let mut held = self.history();
        held.failure_ids += 1;
        let id = held.failure_ids.to_string();
        let row = FailureRow {
            id: id.clone(),
            ..row.clone()
        };
        let realm = row.realm.clone();
        newest(&mut held.of(&realm).failures, row, KEPT_FAILURES);
        at_once(Ok(id))
    }

    fn list_failures<'a>(
        &'a self,
        realm: &'a str,
        f: &'a FailureFilter,
    ) -> StoreFuture<'a, Page<FailureRow>> {
        let held = self.history();
        let wanted = |row: &&FailureRow| {
            row.at >= f.since
                && is(&f.subject, &row.subject)
                && is(&f.name_hmac, &row.name_hmac)
                && is(&f.prefix, &row.address_prefix)
                && is(&f.door, &row.door)
                && !f.exclude_doors.contains(&row.door)
        };
        let all: Vec<FailureRow> = held
            .realms
            .get(realm)
            .map(|r| r.failures.iter().rev().filter(wanted).cloned().collect())
            .unwrap_or_default();
        at_once(Ok(page(all, f.limit, f.offset)))
    }

    fn feature_counts<'a>(
        &'a self,
        realm: &'a str,
        subject: &'a str,
        asked: &'a [FeatureValue],
    ) -> StoreFuture<'a, Vec<(FeatureValue, i64)>> {
        let held = self.history();
        let counts = held.realms.get(realm).and_then(|r| r.counts.get(subject));
        let found = |one: &FeatureValue| {
            let key = (one.feature.clone(), one.value.clone());
            Some((one.clone(), counts?.get(&key)?.count))
        };
        at_once(Ok(asked.iter().filter_map(found).collect()))
    }

    fn distinct_values<'a>(
        &'a self,
        realm: &'a str,
        subject: &'a str,
        asked: &'a [FeatureValue],
    ) -> StoreFuture<'a, Vec<i64>> {
        let held = self.history();
        let counts = held.realms.get(realm).and_then(|r| r.counts.get(subject));
        let of = |one: &FeatureValue| {
            let first = (one.feature.clone(), one.value.clone());
            counts.map_or(0, |counts| {
                let n = counts
                    .range(first..)
                    .take_while(|((feature, value), _)| {
                        *feature == one.feature && value.starts_with(&one.value)
                    })
                    .count();
                i64::try_from(n).unwrap_or(i64::MAX)
            })
        };
        at_once(Ok(asked.iter().map(of).collect()))
    }

    fn increment_counts<'a>(
        &'a self,
        realm: &'a str,
        moves: &'a [Move],
        at: i64,
    ) -> StoreFuture<'a, ()> {
        let mut held = self.history();
        let counts = &mut held.of(realm).counts;
        for one in moves {
            let row = counts
                .entry(one.subject.clone())
                .or_default()
                .entry((one.feature.clone(), one.value.clone()))
                .or_insert(Counted {
                    count: 0,
                    last_at: at,
                });
            row.count += 1;
            row.last_at = at;
        }
        at_once(Ok(()))
    }

    fn record_assessment<'a>(
        &'a self,
        row: &'a AssessmentRow,
    ) -> StoreFuture<'a, bool> {
        let mut held = self.history();
        let of = held.of(&row.realm);
        newest(&mut of.assessments, row.clone(), KEPT_ASSESSMENTS);
        at_once(Ok(true))
    }

    fn list_assessments<'a>(
        &'a self,
        realm: &'a str,
        f: &'a AssessmentFilter,
    ) -> StoreFuture<'a, Page<AssessmentRow>> {
        let held = self.history();
        let wanted = |row: &&AssessmentRow| {
            row.at >= f.since
                && is(&f.subject, &row.subject)
                && is(&f.level, &row.level)
        };
        // The sealed address is no reader's.
        let read = |row: &AssessmentRow| AssessmentRow {
            address_sealed: String::new(),
            ..row.clone()
        };
        let all: Vec<AssessmentRow> = held
            .realms
            .get(realm)
            .map(|r| {
                r.assessments
                    .iter()
                    .rev()
                    .filter(wanted)
                    .map(read)
                    .collect()
            })
            .unwrap_or_default();
        at_once(Ok(page(all, f.limit, f.offset)))
    }

    fn set_feedback<'a>(
        &'a self,
        realm: &'a str,
        id: &'a str,
        subject: &'a str,
        feedback: &'a str,
        at: i64,
    ) -> StoreFuture<'a, bool> {
        let mut held = self.history();
        let row = held.assessment(realm, |row| {
            row.id == id && row.subject == subject && row.feedback.is_empty()
        });
        let given = row.map(|row| {
            row.feedback = feedback.to_string();
            row.feedback_at = at;
        });
        at_once(Ok(given.is_some()))
    }

    fn settle_assessment<'a>(
        &'a self,
        settled: &'a Settled,
    ) -> StoreFuture<'a, bool> {
        let mut held = self.history();
        let row = held.assessment(&settled.realm, |row| row.id == settled.id);
        let done = row.map(|row| {
            row.decision.clone_from(&settled.decision);
            row.policy_id.clone_from(&settled.policy_id);
            row.error_code.clone_from(&settled.error_code);
            if !settled.session_id.is_empty() {
                row.session_id.clone_from(&settled.session_id);
            }
        });
        at_once(Ok(done.is_some()))
    }

    fn amend_assessment<'a>(
        &'a self,
        with: &'a AssessmentRow,
    ) -> StoreFuture<'a, bool> {
        let mut held = self.history();
        let row = held.assessment(&with.realm, |row| row.id == with.id);
        let done = row.map(|row| {
            row.signals.clone_from(&with.signals);
            row.score = with.score;
            row.level.clone_from(&with.level);
        });
        at_once(Ok(done.is_some()))
    }

    fn owed_step<'a>(
        &'a self,
        realm: &'a str,
        subject: &'a str,
        (level, claim): (&'a str, &'a str),
        step: OwedStep<'a>,
    ) -> StoreFuture<'a, bool> {
        let mut held = self.history();
        let of = held
            .realms
            .get_mut(realm)
            .and_then(|r| r.standings.get_mut(subject));
        at_once(Ok(of.is_some_and(|held| {
            owed::step(&mut held.actions, level, claim, step)
        })))
    }

    fn owed_after<'a>(
        &'a self,
        after: (&'a str, &'a str),
        limit: i64,
    ) -> StoreFuture<'a, Vec<OwedTo>> {
        let held = self.history();
        let mut out = Vec::new();
        for (realm, of) in &held.realms {
            for (subject, one) in &of.standings {
                let changes = owed::all(&one.actions);
                if (realm.as_str(), subject.as_str()) > after
                    && !changes.is_empty()
                {
                    out.push(OwedTo {
                        realm: realm.clone(),
                        subject: subject.clone(),
                        changes,
                    });
                }
            }
        }
        out.sort_by(|a, b| (&a.realm, &a.subject).cmp(&(&b.realm, &b.subject)));
        out.truncate(usize::try_from(limit).unwrap_or(0));
        at_once(Ok(out))
    }

    fn standing<'a>(
        &'a self,
        realm: &'a str,
        subject: &'a str,
    ) -> StoreFuture<'a, Option<StandingRow>> {
        let held = self.history();
        let row = held
            .realms
            .get(realm)
            .and_then(|r| r.standings.get(subject));
        at_once(Ok(row.map(|held| held.row.clone())))
    }

    fn put_standing<'a>(
        &'a self,
        realm: &'a str,
        row: &'a StandingRow,
        owed: Option<&'a Owed>,
    ) -> StoreFuture<'a, Stood> {
        let mut held = self.history();
        let standings = &mut held.of(realm).standings;
        let before = standings.remove(&row.subject);
        let (level, crossed_at, mut actions) = match before {
            Some(b) => (b.row.level, b.row.crossed_at, b.actions),
            None => (String::new(), row.updated_at, json!({})),
        };
        let moved = level != row.level;
        let stood = Stood {
            before: level.clone(),
            earlier: owed::all(&actions),
        };
        if let Some(owed) = row.owes(&level, owed) {
            owed::owe(&mut actions, owed);
        }
        let row = StandingRow {
            crossed_at: if moved { row.updated_at } else { crossed_at },
            previous_level: level,
            ..row.clone()
        };
        standings.insert(row.subject.clone(), Standing { row, actions });
        at_once(Ok(stood))
    }

    fn list_standings<'a>(
        &'a self,
        realm: &'a str,
        limit: i64,
        offset: i64,
    ) -> StoreFuture<'a, Page<StandingRow>> {
        let held = self.history();
        let mut all: Vec<StandingRow> = held
            .realms
            .get(realm)
            .map(|r| r.standings.values().map(|s| s.row.clone()).collect())
            .unwrap_or_default();
        all.sort_by(|a, b| {
            b.score
                .total_cmp(&a.score)
                .then(b.updated_at.cmp(&a.updated_at))
                .then(a.subject.cmp(&b.subject))
        });
        at_once(Ok(page(all, limit, offset)))
    }

    fn standing_levels<'a>(
        &'a self,
        realm: &'a str,
    ) -> StoreFuture<'a, BTreeMap<String, i64>> {
        let mut out = BTreeMap::new();
        if let Some(held) = self.history().realms.get(realm) {
            for one in held.standings.values() {
                *out.entry(level_name(&one.row.level)).or_insert(0) += 1;
            }
        }
        at_once(Ok(out))
    }

    fn metrics<'a>(
        &'a self,
        realm: &'a str,
        since: i64,
        bucket_ms: i64,
        quantiles: &'a [f64],
    ) -> StoreFuture<'a, Metrics> {
        let held = self.history();
        let mut counted = Counting::default();
        if let Some(held) = held.realms.get(realm) {
            for row in held.assessments.iter().filter(|row| row.at >= since) {
                counted.add(row, bucket_ms);
            }
        }
        at_once(Ok(counted.done(quantiles)))
    }

    fn geography<'a>(
        &'a self,
        realm: &'a str,
        ask: &'a GeographyAsk,
    ) -> StoreFuture<'a, Vec<Place>> {
        let held = self.history();
        let mut rows: Vec<&AssessmentRow> = held
            .realms
            .get(realm)
            .map(|r| {
                r.assessments
                    .iter()
                    .filter(|a| a.at >= ask.since && !a.subject.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        if let Some(sessions) = &ask.sessions {
            let wanted: HashSet<&str> =
                sessions.iter().map(String::as_str).collect();
            let mut newest: HashMap<&str, &AssessmentRow> = HashMap::new();
            for row in rows {
                let session = row.session_id.as_str();
                let later =
                    newest.get(session).is_none_or(|held| row.at >= held.at);
                if wanted.contains(session) && later {
                    newest.insert(session, row);
                }
            }
            rows = newest.into_values().collect();
        }
        at_once(Ok(places(&rows, &ask.continents)))
    }

    fn put_session_context<'a>(
        &'a self,
        row: &'a SessionContext,
    ) -> StoreFuture<'a, ()> {
        let mut held = self.history();
        held.of(&row.realm)
            .sessions
            .insert(row.session_id.clone(), row.clone());
        at_once(Ok(()))
    }

    fn purge_history(
        &self,
        of: History,
        before: i64,
        _limit: i64,
    ) -> StoreFuture<'_, u64> {
        let mut gone = 0;
        for held in self.history().realms.values_mut() {
            let kept = |held: &Realm| match of {
                History::Assessments => held.assessments.len(),
                History::Failures => held.failures.len(),
                History::Sessions => held.sessions.len(),
                History::Counts => {
                    held.counts.values().map(BTreeMap::len).sum()
                }
            };
            let had = kept(held);
            match of {
                History::Assessments => {
                    held.assessments.retain(|row| row.at >= before);
                }
                History::Failures => {
                    held.failures.retain(|row| row.at >= before);
                }
                History::Sessions => {
                    held.sessions.retain(|_, row| row.updated_at >= before);
                }
                History::Counts => held.counts.retain(|_, counts| {
                    counts.retain(|_, row| row.last_at >= before);
                    !counts.is_empty()
                }),
            }
            gone += had - kept(held);
        }
        at_once(Ok(gone as u64))
    }
}

// Hot path: no span.
pub(super) fn level_name(level: &str) -> String {
    if level.is_empty() { "UNSCORED" } else { level }.to_string()
}

/// The assessments of a window, as they are counted.
#[derive(Default)]
struct Counting {
    totals: Totals,
    sum: f64,
    subjects: HashSet<String>,
    scores: Vec<f64>,
    groups: BTreeMap<(&'static str, String), i64>,
    series: BTreeMap<(i64, String), i64>,
}

impl Counting {
    fn add(&mut self, row: &AssessmentRow, bucket_ms: i64) {
        self.totals.total += 1;
        self.totals.bots += i64::from(row.bot);
        self.totals.max_score = self.totals.max_score.max(row.score);
        self.sum += row.score;
        self.subjects.insert(row.subject.clone());
        self.scores.push(row.score);
        let answered = !row.feedback.is_empty();
        let mut count = |k: &'static str, v: String| {
            *self.groups.entry((k, v)).or_insert(0) += 1;
        };
        count("level", row.level.clone());
        count("door", row.door.clone());
        count("decision", row.decision.clone());
        count("phase", row.phase.clone());
        count("country", row.country.clone());
        count("band", band_of(row.score).to_string());
        if answered {
            count("feedback", row.feedback.clone());
        }
        for one in row.signals.as_array().into_iter().flatten() {
            let id = one["signal"].as_str().unwrap_or_default();
            count("signal", id.to_string());
            count("signal-level", format!("{id}\u{1}{}", row.level));
            if answered {
                count("signal-feedback", format!("{id}\u{1}{}", row.feedback));
            }
        }
        let bucket = row.at.div_euclid(bucket_ms.max(1)) * bucket_ms.max(1);
        *self.series.entry((bucket, row.level.clone())).or_insert(0) += 1;
    }

    fn done(mut self, quantiles: &[f64]) -> Metrics {
        self.scores.sort_by(f64::total_cmp);
        let n = self.scores.len();
        self.totals.subjects = self.subjects.len() as i64;
        if n > 0 {
            self.totals.mean_score = self.sum / n as f64;
        }
        // `percentile_disc()`: the first score at or past the fraction.
        let at = |fraction: &f64| {
            let place = (fraction * n as f64).ceil() as usize;
            self.scores.get(place.max(1) - 1).copied()
        };
        Metrics {
            quantiles: quantiles.iter().map(at).collect(),
            totals: self.totals,
            groups: self
                .groups
                .into_iter()
                .map(|((k, v), n)| Grouped { k: k.into(), v, n })
                .collect(),
            series: self
                .series
                .into_iter()
                .map(|((bucket, level), n)| Bucket { bucket, level, n })
                .collect(),
        }
    }
}

/// The assessments by city, country, continent, and all of them.
fn places(
    rows: &[&AssessmentRow],
    continents: &[(String, String)],
) -> Vec<Place> {
    #[derive(Default)]
    struct Counted<'a> {
        people: HashSet<&'a str>,
        place: Place,
        latitudes: f64,
        longitudes: f64,
        located: i64,
    }
    let continents: HashMap<&str, &str> = continents
        .iter()
        .map(|(country, of)| (country.as_str(), of.as_str()))
        .collect();
    let mut groups: BTreeMap<(usize, [&str; 4]), Counted> = BTreeMap::new();
    // The whole world is a row though nobody signed in.
    groups.entry((0, [""; 4])).or_default();
    for row in rows {
        let country = row.country.as_str();
        let continent = continents.get(country).copied().unwrap_or_default();
        for depth in [0, 1, 2, 4] {
            let mut key =
                [continent, country, row.subdivision.as_str(), &row.city];
            key[depth..].fill("");
            let one = groups.entry((depth, key)).or_default();
            one.people.insert(&row.subject);
            one.place.assessments += 1;
            one.place.sign_ins += i64::from(row.phase == "user");
            one.place.last_at = one.place.last_at.max(row.at);
            if let (Some(at), Some(on)) = (row.latitude, row.longitude) {
                one.latitudes += at;
                one.longitudes += on;
                one.located += 1;
            }
        }
    }
    let of = |((depth, key), one): ((usize, [&str; 4]), Counted)| {
        let mean =
            |sum: f64| (one.located > 0).then(|| sum / one.located as f64);
        Place {
            level: match depth {
                0 => "world",
                1 => "continent",
                2 => "country",
                _ => "city",
            }
            .into(),
            continent: key[0].into(),
            country: key[1].into(),
            subdivision: key[2].into(),
            city: key[3].into(),
            people: one.people.len() as i64,
            latitude: mean(one.latitudes),
            longitude: mean(one.longitudes),
            ..one.place
        }
    };
    groups.into_iter().map(of).collect()
}
