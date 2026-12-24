// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE RISK TABLES (`risk/risk_store.ts`, the `risk…` operations of
//! `persistence_postgres.js` and `persistence/risk_portable.js`): the
//! datasets by version, and the history a sign-in is scored against.
//!
//! **A VERSION IS WRITTEN BESIDE THE ONE IN USE.** Its rows go in under its
//! own name while it is `loading`, and one transaction makes it the active
//! one and the last one superseded. A reader names the version it reads, so
//! no lookup ever sees half of a dataset.
//!
//! **NO STATEMENT HERE IS PART OF A UNIT OF WORK.** Each stands when it
//! returns, as Node's do on the pool: an import takes minutes, and a refused
//! sign-in is counted though the sign-in's own writes are undone.
//!
//! The rows are Node's, name for name, because both services read one store.
//! [`memory::MemoryRisk`] keeps the same rows in the process, for a store
//! with no such tables.

pub mod address;
pub mod budgets;
mod engines;
pub mod memory;
mod owed;
mod sql;

use std::collections::BTreeMap;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value as Json};

use crate::driver::StoreFuture;

pub use owed::{Owed, OwedStep, OwedTo, Stood};

/// The change-log rows this family writes: a dataset's active version
/// moved, and a person's standing moved to another level.
pub const DATASET_CHANGE: &str = "risk-dataset";
pub const STANDING_CHANGE: &str = "risk-standing";

/// Who is told of what another node changed.
pub trait RiskChanges: Send + Sync {
    /// Another version of a dataset is in use, or none is.
    fn dataset_moved(&self, realm: &str, dataset: &str);
    /// A person's standing is at another level.
    fn standing_moved(&self, realm: &str, subject: &str);
}

/// Which table holds a dataset's rows (`rowKind`).
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize,
)]
#[serde(rename_all = "lowercase")]
pub enum RowKind {
    Geo,
    Asn,
    IpList,
    Fido,
}

/// A row of `sts_risk_datasets`.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DatasetRow {
    pub realm: String,
    pub dataset: String,
    pub kind: String,
    pub active_version: String,
    pub previous_version: String,
    /// `active` or `empty`.
    pub state: String,
    pub updated_at: i64,
}

/// A row of `sts_risk_dataset_versions`: what was loaded, from where, under
/// which licence, and what became of it.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VersionRow {
    pub realm: String,
    pub dataset: String,
    pub version: String,
    pub format: String,
    pub provider: String,
    pub licence: String,
    pub attribution: String,
    pub source: String,
    pub source_uri: String,
    pub sha256: String,
    pub byte_count: i64,
    pub row_count: i64,
    pub parameters: Json,
    pub verification: String,
    pub published_at: i64,
    pub next_update_at: i64,
    pub fetched_at: i64,
    pub loaded_at: i64,
    pub activated_at: i64,
    pub superseded_at: i64,
    pub rows_deleted_at: i64,
    /// `loading`, `ready`, `active`, `superseded`, `refused` or `deleted`.
    pub state: String,
    pub refusal: String,
    pub error_code: String,
    pub origin: String,
}

impl Default for VersionRow {
    fn default() -> VersionRow {
        VersionRow {
            realm: String::new(),
            dataset: String::new(),
            version: String::new(),
            format: String::new(),
            provider: String::new(),
            licence: String::new(),
            attribution: String::new(),
            source: String::new(),
            source_uri: String::new(),
            sha256: String::new(),
            byte_count: 0,
            row_count: 0,
            parameters: json!({}),
            verification: String::new(),
            published_at: 0,
            next_update_at: 0,
            fetched_at: 0,
            loaded_at: 0,
            activated_at: 0,
            superseded_at: 0,
            rows_deleted_at: 0,
            state: String::new(),
            refusal: String::new(),
            error_code: String::new(),
            origin: String::new(),
        }
    }
}

impl VersionRow {
    /// When it last moved: an import that says nothing for long enough has
    /// died with its process.
    // Hot path: no span.
    pub fn last_moved_at(&self) -> i64 {
        let progress = self.parameters["progressAt"].as_i64().unwrap_or(0);
        self.fetched_at.max(progress)
    }
}

/// A version, named.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct VersionName {
    pub realm: String,
    pub dataset: String,
    pub version: String,
}

/// How a load ended.
#[derive(Clone, Debug)]
pub struct Finished {
    pub state: &'static str,
    pub row_count: i64,
    pub loaded_at: i64,
    pub refusal: String,
    pub error_code: String,
    /// Merged into the parameters the version began with.
    pub parameters: Json,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GeoRow {
    pub start: IpAddr,
    pub end: IpAddr,
    pub location_id: i64,
    pub continent: String,
    pub country: String,
    pub subdivision: String,
    pub city: String,
    pub registered_country: String,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
    pub accuracy_km: i64,
    pub anonymous_proxy: bool,
    pub satellite: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AsnRow {
    pub start: IpAddr,
    pub end: IpAddr,
    pub asn: i64,
    pub as_org: String,
    pub as_domain: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ListRow {
    pub start: IpAddr,
    pub end: IpAddr,
    pub category: String,
    pub note: String,
}

/// An authenticator model of the FIDO Metadata Service, or a serial of
/// Google's Android attestation status list.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct FidoRow {
    /// `aaguid`, `aaid`, `acki` or `android-serial`.
    pub key_kind: String,
    pub key: String,
    pub description: String,
    pub protocol_family: String,
    pub certification_level: String,
    pub latest_status: String,
    pub latest_status_at: i64,
    pub compromised: bool,
    pub status_reports: Json,
    pub metadata_statement: Json,
}

impl Default for FidoRow {
    fn default() -> FidoRow {
        FidoRow {
            key_kind: String::new(),
            key: String::new(),
            description: String::new(),
            protocol_family: String::new(),
            certification_level: String::new(),
            latest_status: String::new(),
            latest_status_at: 0,
            compromised: false,
            status_reports: json!([]),
            metadata_statement: json!({}),
        }
    }
}

/// A batch of a dataset's rows, all of one kind.
#[derive(Clone, Debug)]
pub enum Rows {
    Geo(Vec<GeoRow>),
    Asn(Vec<AsnRow>),
    IpList(Vec<ListRow>),
    Fido(Vec<FidoRow>),
}

impl Rows {
    // Hot path (every batch): no span.
    pub fn kind(&self) -> RowKind {
        match self {
            Rows::Geo(_) => RowKind::Geo,
            Rows::Asn(_) => RowKind::Asn,
            Rows::IpList(_) => RowKind::IpList,
            Rows::Fido(_) => RowKind::Fido,
        }
    }

    // Hot path: no span.
    pub fn len(&self) -> usize {
        match self {
            Rows::Geo(r) => r.len(),
            Rows::Asn(r) => r.len(),
            Rows::IpList(r) => r.len(),
            Rows::Fido(r) => r.len(),
        }
    }

    // Hot path: no span.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// What an address is in one dataset.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(untagged)]
pub enum RangeRow {
    Geo(GeoRow),
    Asn(AsnRow),
    IpList(ListRow),
}

/// [`Activated::state`] of a version older than the one in use.
pub const OLDER: &str = "older";

/// The serial number a publisher gave a version (`mdsNo`); 0 for none.
// Hot path: no span.
pub fn serial_of(parameters: &Json) -> i64 {
    parameters["mdsNo"].as_i64().unwrap_or(0)
}

/// What an activation came to.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Activated {
    pub activated: bool,
    /// The version in use before.
    pub previous: String,
    /// It was the active one already.
    pub unchanged: bool,
    /// The state that could not be activated; empty for no such version.
    pub state: String,
}

/// The datasets by version.
pub trait DatasetTables: Send + Sync {
    fn list_datasets(&self) -> StoreFuture<'_, Vec<DatasetRow>>;
    /// A realm's versions, the newest first; every dataset's for an empty
    /// name.
    fn list_versions<'a>(
        &'a self,
        realm: &'a str,
        dataset: &'a str,
    ) -> StoreFuture<'a, Vec<VersionRow>>;
    /// Takes a version's name for a load. `false`: it is taken, and with
    /// `reload_deleted` one whose rows were deleted is not.
    fn begin_version<'a>(
        &'a self,
        version: &'a VersionRow,
        reload_deleted: bool,
    ) -> StoreFuture<'a, bool>;
    fn insert_rows<'a>(
        &'a self,
        of: &'a VersionName,
        rows: &'a Rows,
    ) -> StoreFuture<'a, u64>;
    /// `false`: it is loading no longer, and is left as it is.
    fn finish_version<'a>(
        &'a self,
        of: &'a VersionName,
        end: &'a Finished,
    ) -> StoreFuture<'a, bool>;
    /// Says a load is alive. `false`: it is loading no longer.
    fn touch_version<'a>(
        &'a self,
        of: &'a VersionName,
        at: i64,
        rows: i64,
    ) -> StoreFuture<'a, bool>;
    /// Every load that has not moved since `before`, refused.
    fn abandon_stalled<'a>(
        &'a self,
        before: i64,
        at: i64,
        why: &'a str,
        code: &'a str,
    ) -> StoreFuture<'a, Vec<VersionName>>;
    /// Makes a loaded version the one in use. With `newer`, not where the
    /// one in use has the same serial number or a later one ([`OLDER`]).
    fn activate<'a>(
        &'a self,
        of: &'a VersionName,
        kind: &'a str,
        now: i64,
        newer: bool,
    ) -> StoreFuture<'a, Activated>;
    /// Leaves a dataset with no active version, if this is the active one.
    fn deactivate<'a>(
        &'a self,
        of: &'a VersionName,
        now: i64,
    ) -> StoreFuture<'a, bool>;
    /// The rows of a version marked deleted, or refused: of no other, so a
    /// version being activated never loses them.
    fn delete_rows<'a>(
        &'a self,
        kind: RowKind,
        of: &'a VersionName,
        limit: i64,
    ) -> StoreFuture<'a, u64>;
    /// Never the active version's.
    fn mark_rows_deleted<'a>(
        &'a self,
        of: &'a VersionName,
        now: i64,
    ) -> StoreFuture<'a, bool>;
    fn lookup_fido<'a>(
        &'a self,
        dataset: &'a str,
        version: &'a str,
        key_kind: &'a str,
        key: &'a str,
    ) -> StoreFuture<'a, Option<FidoRow>>;
    fn lookup_range<'a>(
        &'a self,
        kind: RowKind,
        of: &'a VersionName,
        address: IpAddr,
    ) -> StoreFuture<'a, Option<RangeRow>>;
    /// One acceptance of a provider's terms, kept for ever. Answers its id.
    fn record_acceptance<'a>(
        &'a self,
        acceptance: &'a Acceptance,
    ) -> StoreFuture<'a, String>;
    fn list_acceptances(&self) -> StoreFuture<'_, Vec<Acceptance>>;
}

/// A row of `sts_risk_terms_acceptances`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Acceptance {
    pub id: String,
    pub provider: String,
    pub terms_digest: String,
    pub terms_text: String,
    pub accepted_by: String,
    pub accepted_via: String,
    pub deployment: String,
    pub page_digest: String,
    pub accepted_at: i64,
}

/// A row of `sts_risk_failures`: the address sealed, and beside it the
/// network it is of.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FailureRow {
    pub id: String,
    pub realm: String,
    pub at: i64,
    pub door: String,
    pub subject: String,
    pub name_hmac: String,
    pub address_sealed: String,
    pub address_prefix: String,
    pub asn: i64,
    pub error_code: String,
    pub origin: String,
}

/// Which failures: an empty text asks nothing.
#[derive(Clone, Debug, Default)]
pub struct FailureFilter {
    pub since: i64,
    pub subject: String,
    pub name_hmac: String,
    pub prefix: String,
    pub door: String,
    pub exclude_doors: Vec<String>,
    pub limit: i64,
    pub offset: i64,
}

/// A page of rows, and how many there are.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Page<T> {
    pub rows: Vec<T>,
    pub total: i64,
}

/// A feature and one of its values.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FeatureValue {
    pub feature: String,
    pub value: String,
}

/// A count to add one to.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Move {
    pub subject: String,
    pub feature: String,
    pub value: String,
}

/// A row of `sts_risk_assessments`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AssessmentRow {
    pub realm: String,
    pub id: String,
    pub at: i64,
    pub phase: String,
    pub door: String,
    pub subject: String,
    pub session_id: String,
    pub client_id: String,
    pub address_sealed: String,
    pub address_prefix: String,
    pub asn: i64,
    pub as_org: String,
    pub country: String,
    pub subdivision: String,
    pub city: String,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
    pub accuracy_km: i64,
    pub ip_lists: Vec<String>,
    pub ua_hash: String,
    pub ua_family: String,
    pub ua_os: String,
    pub ua_platform: String,
    pub bot: bool,
    pub ja4: String,
    pub credential_kind: String,
    pub credential_hash: String,
    pub aaguid: String,
    pub authenticator_cert: String,
    pub backup_eligible: Option<bool>,
    pub backup_state: Option<bool>,
    pub jkt: String,
    pub cert_fingerprint: String,
    pub datasets: Json,
    pub signals: Json,
    pub score: f64,
    pub level: String,
    pub decision: String,
    pub policy_id: String,
    pub error_code: String,
    pub feedback: String,
    pub feedback_at: i64,
}

impl Default for AssessmentRow {
    fn default() -> AssessmentRow {
        AssessmentRow {
            realm: String::new(),
            id: String::new(),
            at: 0,
            phase: String::new(),
            door: String::new(),
            subject: String::new(),
            session_id: String::new(),
            client_id: String::new(),
            address_sealed: String::new(),
            address_prefix: String::new(),
            asn: 0,
            as_org: String::new(),
            country: String::new(),
            subdivision: String::new(),
            city: String::new(),
            latitude: None,
            longitude: None,
            accuracy_km: 0,
            ip_lists: Vec::new(),
            ua_hash: String::new(),
            ua_family: String::new(),
            ua_os: String::new(),
            ua_platform: String::new(),
            bot: false,
            ja4: String::new(),
            credential_kind: String::new(),
            credential_hash: String::new(),
            aaguid: String::new(),
            authenticator_cert: String::new(),
            backup_eligible: None,
            backup_state: None,
            jkt: String::new(),
            cert_fingerprint: String::new(),
            datasets: json!({}),
            signals: json!([]),
            score: 0.0,
            level: String::new(),
            decision: String::new(),
            policy_id: String::new(),
            error_code: String::new(),
            feedback: String::new(),
            feedback_at: 0,
        }
    }
}

/// Which assessments: an empty text asks nothing.
#[derive(Clone, Debug, Default)]
pub struct AssessmentFilter {
    pub since: i64,
    pub subject: String,
    pub level: String,
    pub limit: i64,
    pub offset: i64,
}

/// What a policy decided about an assessed sign-in.
#[derive(Clone, Debug, Default)]
pub struct Settled {
    pub realm: String,
    pub id: String,
    pub decision: String,
    pub policy_id: String,
    pub error_code: String,
    /// Empty: the session the row names stays.
    pub session_id: String,
}

/// A row of `sts_risk_subjects`: a person's standing.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StandingRow {
    pub subject: String,
    pub score: f64,
    pub level: String,
    pub previous_level: String,
    pub reason: String,
    pub last_assessment: String,
    /// When the level last moved.
    pub crossed_at: i64,
    pub updated_at: i64,
}

impl StandingRow {
    /// `owed`, as this row makes it: `None` where the level did not move, or
    /// says nothing of a risk.
    fn owes(&self, before: &str, owed: Option<&Owed>) -> Option<Owed> {
        if self.level == before || ["", "UNSCORED"].contains(&&*self.level) {
            return None;
        }
        let previous = if before == "UNSCORED" { "" } else { before };
        owed.map(|owed| Owed {
            at: self.updated_at,
            level: self.level.clone(),
            previous: previous.to_string(),
            ..owed.clone()
        })
    }
}

/// A row of `sts_risk_session_context`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SessionContext {
    pub realm: String,
    pub session_id: String,
    pub subject: String,
    pub address_prefix: String,
    pub asn: i64,
    pub country: String,
    pub ua_hash: String,
    pub ja4: String,
    pub jkt: String,
    pub score: f64,
    pub level: String,
    pub updated_at: i64,
}

/// A count of the assessments that share a value (`groups`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Grouped {
    /// `level`, `door`, `decision`, `phase`, `country`, `band`, `feedback`,
    /// `signal`, `signal-level` or `signal-feedback`.
    pub k: String,
    /// The value; the last two hold a signal and the other, U+0001 between.
    pub v: String,
    pub n: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Bucket {
    pub bucket: i64,
    pub level: String,
    pub n: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Totals {
    pub total: i64,
    pub subjects: i64,
    pub bots: i64,
    pub mean_score: f64,
    pub max_score: f64,
}

/// The assessments of a window, counted.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Metrics {
    pub totals: Totals,
    pub groups: Vec<Grouped>,
    pub series: Vec<Bucket>,
    /// The score at each fraction asked, none where there is no assessment.
    pub quantiles: Vec<Option<f64>>,
}

/// What to count by place.
#[derive(Clone, Debug, Default)]
pub struct GeographyAsk {
    pub since: i64,
    /// The newest assessment of each of these sessions, and no other.
    pub sessions: Option<Vec<String>>,
    /// Each country's continent.
    pub continents: Vec<(String, String)>,
}

/// The assessments of one place.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Place {
    /// `world`, `continent`, `country` or `city`.
    pub level: String,
    pub continent: String,
    pub country: String,
    pub subdivision: String,
    pub city: String,
    pub people: i64,
    pub sign_ins: i64,
    pub assessments: i64,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
    pub last_at: i64,
}

/// Which history a purge is of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum History {
    Assessments,
    Counts,
    Sessions,
    Failures,
}

/// What a sign-in is scored against, and what was made of it.
pub trait HistoryTables: Send + Sync {
    /// Answers the row's id.
    fn record_failure<'a>(
        &'a self,
        row: &'a FailureRow,
    ) -> StoreFuture<'a, String>;
    fn list_failures<'a>(
        &'a self,
        realm: &'a str,
        filter: &'a FailureFilter,
    ) -> StoreFuture<'a, Page<FailureRow>>;
    /// The count of each asked value a person has; one never seen is not
    /// answered.
    fn feature_counts<'a>(
        &'a self,
        realm: &'a str,
        subject: &'a str,
        asked: &'a [FeatureValue],
    ) -> StoreFuture<'a, Vec<(FeatureValue, i64)>>;
    /// For each feature, how many values of it begin with the text (every
    /// value, for an empty one).
    fn distinct_values<'a>(
        &'a self,
        realm: &'a str,
        subject: &'a str,
        asked: &'a [FeatureValue],
    ) -> StoreFuture<'a, Vec<i64>>;
    fn increment_counts<'a>(
        &'a self,
        realm: &'a str,
        moves: &'a [Move],
        at: i64,
    ) -> StoreFuture<'a, ()>;
    /// `false`: a row of that id is there.
    fn record_assessment<'a>(
        &'a self,
        row: &'a AssessmentRow,
    ) -> StoreFuture<'a, bool>;
    fn list_assessments<'a>(
        &'a self,
        realm: &'a str,
        filter: &'a AssessmentFilter,
    ) -> StoreFuture<'a, Page<AssessmentRow>>;
    /// A person's own word on one of their assessments, given once.
    fn set_feedback<'a>(
        &'a self,
        realm: &'a str,
        id: &'a str,
        subject: &'a str,
        feedback: &'a str,
        at: i64,
    ) -> StoreFuture<'a, bool>;
    fn settle_assessment<'a>(
        &'a self,
        settled: &'a Settled,
    ) -> StoreFuture<'a, bool>;
    /// The signals, score and level of an assessment that learned more.
    fn amend_assessment<'a>(
        &'a self,
        row: &'a AssessmentRow,
    ) -> StoreFuture<'a, bool>;
    /// A step with a change of level that is owed (`claim_action` of the
    /// Node store, where only a reaction is claimed). `false` where another
    /// caller made it, or the change is no longer owed.
    fn owed_step<'a>(
        &'a self,
        realm: &'a str,
        subject: &'a str,
        change: (&'a str, &'a str),
        step: OwedStep<'a>,
    ) -> StoreFuture<'a, bool>;
    /// The people something is owed to, of every realm, by realm and
    /// subject, after the one named. It looks at every standing there is:
    /// the scheduler asks it, and no request.
    fn owed_after<'a>(
        &'a self,
        after: (&'a str, &'a str),
        limit: i64,
    ) -> StoreFuture<'a, Vec<OwedTo>>;
    fn standing<'a>(
        &'a self,
        realm: &'a str,
        subject: &'a str,
    ) -> StoreFuture<'a, Option<StandingRow>>;
    /// `previous_level` and `crossed_at` are the store's to work out. Of two
    /// writers one alone sees the level move. Where it does, `owed` is
    /// written with it, its level, previous level and time those of the row.
    fn put_standing<'a>(
        &'a self,
        realm: &'a str,
        row: &'a StandingRow,
        owed: Option<&'a Owed>,
    ) -> StoreFuture<'a, Stood>;
    /// The highest score first.
    fn list_standings<'a>(
        &'a self,
        realm: &'a str,
        limit: i64,
        offset: i64,
    ) -> StoreFuture<'a, Page<StandingRow>>;
    fn standing_levels<'a>(
        &'a self,
        realm: &'a str,
    ) -> StoreFuture<'a, BTreeMap<String, i64>>;
    fn metrics<'a>(
        &'a self,
        realm: &'a str,
        since: i64,
        bucket_ms: i64,
        quantiles: &'a [f64],
    ) -> StoreFuture<'a, Metrics>;
    fn geography<'a>(
        &'a self,
        realm: &'a str,
        ask: &'a GeographyAsk,
    ) -> StoreFuture<'a, Vec<Place>>;
    fn put_session_context<'a>(
        &'a self,
        row: &'a SessionContext,
    ) -> StoreFuture<'a, ()>;
    /// At most `limit` rows last written before `before`.
    fn purge_history(
        &self,
        of: History,
        before: i64,
        limit: i64,
    ) -> StoreFuture<'_, u64>;
}

/// Both halves, as a store that has the tables gives them.
pub trait RiskTables:
    DatasetTables + HistoryTables + budgets::BudgetTables
{
}

impl<T> RiskTables for T where
    T: DatasetTables + HistoryTables + budgets::BudgetTables
{
}

/// The band a score is counted in (`bandOf()`).
// Hot path (every assessment counted): no span.
pub fn band_of(score: f64) -> &'static str {
    const BANDS: [(f64, &str); 5] = [
        (0.01, "< 0.01"),
        (0.1, "0.01 – 0.1"),
        (1.0, "0.1 – 1"),
        (10.0, "1 – 10"),
        (100.0, "10 – 100"),
    ];
    BANDS
        .iter()
        .find(|(below, _)| score < *below)
        .map_or("≥ 100", |(_, name)| name)
}
