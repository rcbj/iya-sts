// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The risk tables' statements, for both engines. A statement is written
//! once, with `?` for each value; where the two differ in more than how a
//! value is bound, both texts stand beside each other here.
//!
//! What must not come apart — an activation, a load's end, a standing — is
//! a [`Locked`] step: one transaction, run again from its beginning when
//! the engine undid it for a deadlock.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;

use serde_json::Value as Json;
use sts_core::errors::codes;
use sts_core::log::tag;

use super::budgets::{self, BudgetTables, Spend, Spent};
use super::memory::{level_name, merge, progress};
use super::*;
use crate::commit::Changes;
use crate::driver::{Fault, StoreError, StoreResult};

/// `WIDTH`: how many characters MariaDB's key columns hold.
const REALM: usize = 64;
const DATASET: usize = 128;
const VERSION: usize = 128;
const PROVIDER: usize = 128;
const KEY_KIND: usize = 32;
const FEATURE: usize = 64;
const PREFIX: usize = 50;
const WIDE: usize = 255;

/// A value of a statement.
#[derive(Clone, Debug)]
pub(super) enum Arg<'a> {
    Text(Cow<'a, str>),
    Int(i64),
    Real(Option<f64>),
    Bool(Option<bool>),
    Json(String),
    /// A network, `192.0.2.0/24`.
    Net(&'a str),
    Address(IpAddr),
    Texts(&'a [String]),
}

// A hot path (every value of every row): no span.
pub(super) fn t(text: &str) -> Arg<'_> {
    Arg::Text(Cow::Borrowed(text))
}

// A hot path (every value of every row): no span.
pub(super) fn n(number: i64) -> Arg<'static> {
    Arg::Int(number)
}

fn j(value: &Json) -> Arg<'static> {
    Arg::Json(value.to_string())
}

/// A score, as the column's four bytes hold it: one too small for them is
/// nothing, one too large the largest.
fn score(value: f64) -> Arg<'static> {
    let held = (value as f32).clamp(-f32::MAX, f32::MAX);
    Arg::Real(Some(f64::from(held)))
}

/// `real()`: the shortest number that names the same four bytes, which is
/// what the other service reads.
// Hot path (every score read): no span.
pub(super) fn real(value: f64) -> f64 {
    (value as f32).to_string().parse().unwrap_or(value)
}

/// A value of a row.
#[derive(Clone, Debug, PartialEq)]
pub(super) enum Cell {
    Null,
    Text(String),
    Int(i64),
    Real(f64),
    Bool(bool),
    Json(Json),
    Address(IpAddr),
    Texts(Vec<String>),
}

/// A row by column name. A column that is not what is asked of it reads as
/// nothing.
#[derive(Debug, Default)]
pub(super) struct Cells(pub HashMap<String, Cell>);

impl Cells {
    fn text(&self, name: &str) -> String {
        match self.0.get(name) {
            Some(Cell::Text(text)) => text.clone(),
            Some(Cell::Int(number)) => number.to_string(),
            _ => String::new(),
        }
    }

    // A hot path (every value of every row): no span.
    pub(super) fn int(&self, name: &str) -> i64 {
        match self.0.get(name) {
            Some(Cell::Int(number)) => *number,
            Some(Cell::Real(number)) => *number as i64,
            Some(Cell::Text(text)) => text.trim().parse().unwrap_or(0),
            _ => 0,
        }
    }

    fn real(&self, name: &str) -> Option<f64> {
        match self.0.get(name)? {
            Cell::Real(number) => Some(*number),
            Cell::Int(number) => Some(*number as f64),
            Cell::Text(text) => text.trim().parse().ok(),
            _ => None,
        }
    }

    fn flag(&self, name: &str) -> Option<bool> {
        match self.0.get(name)? {
            Cell::Bool(yes) => Some(*yes),
            Cell::Int(number) => Some(*number == 1),
            _ => None,
        }
    }

    fn json(&self, name: &str, empty: Json) -> Json {
        match self.0.get(name) {
            Some(Cell::Json(value)) => value.clone(),
            Some(Cell::Text(text)) => {
                serde_json::from_str(text).unwrap_or(empty)
            }
            _ => empty,
        }
    }

    fn address(&self, name: &str) -> Option<IpAddr> {
        match self.0.get(name)? {
            Cell::Address(at) => Some(address::plain(*at)),
            Cell::Text(text) => address::address(text),
            _ => None,
        }
    }

    fn texts(&self, name: &str) -> Vec<String> {
        match self.0.get(name) {
            Some(Cell::Texts(all)) => all.clone(),
            Some(Cell::Text(text)) => {
                serde_json::from_str(text).unwrap_or_default()
            }
            _ => Vec::new(),
        }
    }
}

/// What the statements below ask of an engine.
pub(super) trait Engine: Send + Sync {
    /// PostgreSQL, whose statements differ from MariaDB's in places.
    const POSTGRES: bool;
    /// This process's name in the change log.
    fn process(&self) -> String;
    /// Counts the rows a statement changed.
    fn run<'a>(
        &'a self,
        sql: String,
        args: Vec<Arg<'a>>,
    ) -> StoreFuture<'a, u64>;
    fn read<'a>(
        &'a self,
        sql: String,
        args: Vec<Arg<'a>>,
    ) -> StoreFuture<'a, Vec<Cells>>;
    /// An `INSERT`, and the number the store gave the row.
    fn numbered<'a>(
        &'a self,
        sql: String,
        args: Vec<Arg<'a>>,
    ) -> StoreFuture<'a, String>;
    /// A batch, a row whose key is there left as it is.
    fn put_rows<'a>(
        &'a self,
        of: &'a VersionName,
        rows: &'a Rows,
    ) -> StoreFuture<'a, u64>;
    /// One step in one transaction, its change rows with it.
    fn locked<'a>(&'a self, step: Locked<'a>) -> StoreFuture<'a, Done>;
}

/// A transaction's connection.
pub(super) trait Held: Send {
    const POSTGRES: bool;
    fn run<'t>(
        &'t mut self,
        sql: String,
        args: Vec<Arg<'t>>,
    ) -> StoreFuture<'t, u64>;
    fn read<'t>(
        &'t mut self,
        sql: String,
        args: Vec<Arg<'t>>,
    ) -> StoreFuture<'t, Vec<Cells>>;
}

/// What needs a transaction.
#[derive(Clone, Copy)]
pub(super) enum Locked<'a> {
    Activate {
        of: &'a VersionName,
        kind: &'a str,
        now: i64,
        newer: bool,
    },
    Deactivate {
        of: &'a VersionName,
        now: i64,
    },
    Finish {
        of: &'a VersionName,
        end: &'a Finished,
    },
    Abandon {
        before: i64,
        at: i64,
        why: &'a str,
        code: &'a str,
    },
    Standing {
        realm: &'a str,
        row: &'a StandingRow,
        owed: Option<&'a Owed>,
    },
    Owed {
        realm: &'a str,
        subject: &'a str,
        change: (&'a str, &'a str),
        step: OwedStep<'a>,
    },
    Spend {
        process: &'a str,
        all: &'a [Spend],
    },
}

impl Locked<'_> {
    /// Whether it writes what another node of the service acts on, so that
    /// a process whose name another took may not.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn fenced(&self) -> bool {
        matches!(self, Locked::Activate { .. } | Locked::Deactivate { .. })
    }
}

/// What a step came to.
#[derive(Debug, Default)]
pub(super) struct Done {
    changed: bool,
    activated: Activated,
    abandoned: Vec<VersionName>,
    /// What a standing replaced.
    stood: Stood,
    spent: Spent,
}

impl Done {
    fn changed(changed: bool) -> Done {
        Done {
            changed,
            ..Done::default()
        }
    }
}

/// `bounded()`: MariaDB refuses a value its column would cut.
// Hot path (every value written): no span.
pub(super) fn fits<'a>(
    postgres: bool,
    what: &str,
    value: &'a str,
    width: usize,
) -> StoreResult<&'a str> {
    let long = value.chars().count();
    if postgres || long <= width {
        return Ok(value);
    }
    Err(StoreError::of(
        Fault::Permanent,
        format!(
            "{}persistence: a value of {long} characters is longer than \
             {what} ({width}) on MariaDB, and is refused rather than \
             truncated.",
            tag(codes::STS_STORE_0100)
        ),
    ))
}

/// The key of a batch of rows, checked.
// Hot path (every batch): no span.
pub(super) fn named(postgres: bool, of: &VersionName) -> StoreResult<()> {
    fits(postgres, "a risk dataset's realm", &of.realm, REALM)?;
    fits(postgres, "a risk dataset's name", &of.dataset, DATASET)?;
    fits(postgres, "a risk dataset's version", &of.version, VERSION)?;
    Ok(())
}

/// The key of an authenticator's row, checked.
// Hot path (every row): no span.
pub(super) fn keyed(postgres: bool, row: &FidoRow) -> StoreResult<()> {
    let table = "sts_risk_fido_authenticators";
    fits(postgres, table, &row.key_kind, KEY_KIND)?;
    fits(postgres, table, &row.key, WIDE)?;
    Ok(())
}

fn table_of(kind: RowKind) -> &'static str {
    match kind {
        RowKind::Geo => "sts_risk_geo_ranges",
        RowKind::Asn => "sts_risk_asn_ranges",
        RowKind::IpList => "sts_risk_ip_lists",
        RowKind::Fido => "sts_risk_fido_authenticators",
    }
}

const VERSIONS: &str = "sts_risk_dataset_versions";
const OF: &str = "realm = ? AND dataset = ? AND version = ?";

fn of_args(of: &VersionName) -> Vec<Arg<'_>> {
    vec![t(&of.realm), t(&of.dataset), t(&of.version)]
}

/// The columns a version begins with, in [`beginning`]'s order.
macro_rules! version_begins {
    ($engine:ident) => {
        crate::written!(
            $engine,
            "sts_risk_dataset_versions",
            realm,
            dataset,
            version,
            format,
            provider,
            licence,
            attribution,
            source,
            source_uri,
            sha256,
            byte_count,
            parameters,
            verification,
            published_at,
            next_update_at,
            fetched_at,
            origin,
            state
        )
    };
}

macro_rules! version_reads {
    ($engine:ident) => {
        crate::columns!(
            $engine,
            "sts_risk_dataset_versions",
            realm,
            dataset,
            version,
            format,
            provider,
            licence,
            attribution,
            source,
            source_uri,
            sha256,
            byte_count,
            row_count,
            parameters,
            verification,
            published_at,
            next_update_at,
            fetched_at,
            loaded_at,
            activated_at,
            superseded_at,
            rows_deleted_at,
            state,
            refusal,
            error_code,
            origin
        )
    };
}

macro_rules! assessment_writes {
    ($engine:ident) => {
        crate::written!(
            $engine,
            "sts_risk_assessments",
            realm,
            id,
            at,
            phase,
            door,
            subject,
            session_id,
            client_id,
            address_sealed,
            address_prefix,
            asn,
            as_org,
            country,
            subdivision,
            city,
            latitude,
            longitude,
            accuracy_km,
            ip_lists,
            ua_hash,
            ua_family,
            ua_os,
            ua_platform,
            bot,
            ja4,
            credential_kind,
            credential_hash,
            aaguid,
            authenticator_cert,
            backup_eligible,
            backup_state,
            jkt,
            cert_fingerprint,
            datasets,
            signals,
            score,
            level,
            decision,
            policy_id,
            error_code,
            origin
        )
    };
}

/// Without the prefix, which the engines write differently, and the sealed
/// address, which no reader is given.
macro_rules! assessment_reads {
    ($engine:ident) => {
        crate::columns!(
            $engine,
            "sts_risk_assessments",
            id,
            at,
            phase,
            door,
            subject,
            session_id,
            client_id,
            asn,
            as_org,
            country,
            subdivision,
            city,
            ip_lists,
            ua_family,
            ua_os,
            ua_platform,
            bot,
            ja4,
            credential_kind,
            aaguid,
            backup_eligible,
            backup_state,
            datasets,
            signals,
            score,
            level,
            decision,
            feedback,
            feedback_at
        )
    };
}

macro_rules! standing_reads {
    ($engine:ident) => {
        crate::columns!(
            $engine,
            "sts_risk_subjects",
            subject,
            score,
            level,
            previous_level,
            reason,
            last_assessment,
            crossed_at,
            updated_at
        )
    };
}

/// One text of the two.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn either(
    postgres: bool,
    one: &'static str,
    other: &'static str,
) -> &'static str {
    if postgres {
        one
    } else {
        other
    }
}

fn marks(count: usize) -> String {
    vec!["?"; count].join(", ")
}

/// A network, as the text it was written as.
fn prefix_read(postgres: bool) -> &'static str {
    either(
        postgres,
        "host(address_prefix) || '/' || masklen(address_prefix) AS \
         address_prefix",
        "address_prefix",
    )
}

/// `DELETE` of at most so many rows.
fn delete_some(postgres: bool, table: &str, when: &str) -> String {
    if postgres {
        format!(
            "DELETE FROM {table} WHERE ctid IN (SELECT ctid FROM {table} \
             WHERE {when} LIMIT ?)"
        )
    } else {
        format!("DELETE FROM {table} WHERE {when} LIMIT ?")
    }
}

/// What a row is replaced with where its key is taken, for the columns
/// named.
fn replacing(postgres: bool, key: &str, columns: &[&str]) -> String {
    let set: Vec<String> = columns
        .iter()
        .map(|c| match postgres {
            true => format!("{c} = EXCLUDED.{c}"),
            false => format!("{c} = VALUES({c})"),
        })
        .collect();
    let set = set.join(", ");
    match postgres {
        true => format!("ON CONFLICT ({key}) DO UPDATE SET {set}"),
        false => format!("ON DUPLICATE KEY UPDATE {set}"),
    }
}

fn dataset_from(r: &Cells) -> DatasetRow {
    DatasetRow {
        realm: r.text("realm"),
        dataset: r.text("dataset"),
        kind: r.text("kind"),
        active_version: r.text("active_version"),
        previous_version: r.text("previous_version"),
        state: r.text("state"),
        updated_at: r.int("updated_at"),
    }
}

fn version_from(r: &Cells) -> VersionRow {
    VersionRow {
        realm: r.text("realm"),
        dataset: r.text("dataset"),
        version: r.text("version"),
        format: r.text("format"),
        provider: r.text("provider"),
        licence: r.text("licence"),
        attribution: r.text("attribution"),
        source: r.text("source"),
        source_uri: r.text("source_uri"),
        sha256: r.text("sha256"),
        byte_count: r.int("byte_count"),
        row_count: r.int("row_count"),
        parameters: r.json("parameters", json!({})),
        verification: r.text("verification"),
        published_at: r.int("published_at"),
        next_update_at: r.int("next_update_at"),
        fetched_at: r.int("fetched_at"),
        loaded_at: r.int("loaded_at"),
        activated_at: r.int("activated_at"),
        superseded_at: r.int("superseded_at"),
        rows_deleted_at: r.int("rows_deleted_at"),
        state: r.text("state"),
        refusal: r.text("refusal"),
        error_code: r.text("error_code"),
        origin: r.text("origin"),
    }
}

fn range_from(kind: RowKind, r: &Cells) -> Option<RangeRow> {
    let start = r.address("range_start")?;
    let end = r.address("range_end")?;
    Some(match kind {
        RowKind::Geo => RangeRow::Geo(GeoRow {
            start,
            end,
            location_id: r.int("location_id"),
            continent: r.text("continent"),
            country: r.text("country"),
            subdivision: r.text("subdivision"),
            city: r.text("city"),
            registered_country: r.text("registered_country"),
            latitude: r.real("latitude"),
            longitude: r.real("longitude"),
            accuracy_km: r.int("accuracy_km"),
            anonymous_proxy: r.flag("anonymous_proxy") == Some(true),
            satellite: r.flag("satellite") == Some(true),
        }),
        RowKind::Asn => RangeRow::Asn(AsnRow {
            start,
            end,
            asn: r.int("asn"),
            as_org: r.text("as_org"),
            as_domain: r.text("as_domain"),
        }),
        RowKind::IpList => RangeRow::IpList(ListRow {
            start,
            end,
            category: r.text("category"),
            note: r.text("note"),
        }),
        RowKind::Fido => return None,
    })
}

fn failure_from(r: &Cells) -> FailureRow {
    FailureRow {
        id: r.text("id"),
        realm: r.text("realm"),
        at: r.int("at"),
        door: r.text("door"),
        subject: r.text("subject"),
        name_hmac: r.text("name_hmac"),
        address_sealed: r.text("address_sealed"),
        address_prefix: r.text("address_prefix"),
        asn: r.int("asn"),
        error_code: r.text("error_code"),
        origin: r.text("origin"),
    }
}

fn assessment_from(realm: &str, r: &Cells) -> AssessmentRow {
    AssessmentRow {
        realm: realm.to_string(),
        id: r.text("id"),
        at: r.int("at"),
        phase: r.text("phase"),
        door: r.text("door"),
        subject: r.text("subject"),
        session_id: r.text("session_id"),
        client_id: r.text("client_id"),
        address_prefix: r.text("address_prefix"),
        asn: r.int("asn"),
        as_org: r.text("as_org"),
        country: r.text("country"),
        subdivision: r.text("subdivision"),
        city: r.text("city"),
        ip_lists: r.texts("ip_lists"),
        ua_family: r.text("ua_family"),
        ua_os: r.text("ua_os"),
        ua_platform: r.text("ua_platform"),
        bot: r.flag("bot") == Some(true),
        ja4: r.text("ja4"),
        credential_kind: r.text("credential_kind"),
        aaguid: r.text("aaguid"),
        backup_eligible: r.flag("backup_eligible"),
        backup_state: r.flag("backup_state"),
        datasets: r.json("datasets", json!({})),
        signals: r.json("signals", json!([])),
        score: real(r.real("score").unwrap_or(0.0)),
        level: r.text("level"),
        decision: r.text("decision"),
        feedback: r.text("feedback"),
        feedback_at: r.int("feedback_at"),
        ..AssessmentRow::default()
    }
}

fn standing_from(r: &Cells) -> StandingRow {
    StandingRow {
        subject: r.text("subject"),
        score: real(r.real("score").unwrap_or(0.0)),
        level: r.text("level"),
        previous_level: r.text("previous_level"),
        reason: r.text("reason"),
        last_assessment: r.text("last_assessment"),
        crossed_at: r.int("crossed_at"),
        updated_at: r.int("updated_at"),
    }
}

/// The values a version begins with. `now` is not among them: the caller's
/// clock is on the row.
fn beginning<'a>(v: &'a VersionRow, process: String) -> Vec<Arg<'a>> {
    vec![
        t(&v.realm),
        t(&v.dataset),
        t(&v.version),
        t(&v.format),
        t(&v.provider),
        t(&v.licence),
        t(&v.attribution),
        t(&v.source),
        t(&v.source_uri),
        t(&v.sha256),
        n(v.byte_count),
        j(&v.parameters),
        t(&v.verification),
        n(v.published_at),
        n(v.next_update_at),
        n(v.fetched_at),
        Arg::Text(process.into()),
        t("loading"),
    ]
}

fn page_of(limit: i64, offset: i64) -> [Arg<'static>; 2] {
    let limit = if limit > 0 { limit } else { 50 };
    [n(limit), n(offset.max(0))]
}

fn total(rows: &[Cells]) -> i64 {
    rows.first().map_or(0, |r| r.int("total"))
}

impl<E: Engine> DatasetTables for E {
    fn list_datasets(&self) -> StoreFuture<'_, Vec<DatasetRow>> {
        let columns = crate::columns!(
            POSTGRES,
            "sts_risk_datasets",
            realm,
            dataset,
            kind,
            active_version,
            previous_version,
            state,
            updated_at
        );
        Box::pin(async move {
            let sql = format!(
                "SELECT {columns} FROM sts_risk_datasets ORDER BY realm, \
                 dataset"
            );
            let rows = self.read(sql, Vec::new()).await?;
            Ok(rows.iter().map(dataset_from).collect())
        })
    }

    fn list_versions<'a>(
        &'a self,
        realm: &'a str,
        dataset: &'a str,
    ) -> StoreFuture<'a, Vec<VersionRow>> {
        Box::pin(async move {
            let mut args = vec![t(realm)];
            let mut one = "";
            if !dataset.is_empty() {
                one = "AND dataset = ? ";
                args.push(t(dataset));
            }
            let sql = format!(
                "SELECT {} FROM {VERSIONS} WHERE realm = ? {one}ORDER BY \
                 fetched_at DESC, version DESC",
                either(
                    E::POSTGRES,
                    version_reads!(POSTGRES),
                    version_reads!(MARIADB)
                )
            );
            let rows = self.read(sql, args).await?;
            Ok(rows.iter().map(version_from).collect())
        })
    }

    fn begin_version<'a>(
        &'a self,
        version: &'a VersionRow,
        reload_deleted: bool,
    ) -> StoreFuture<'a, bool> {
        Box::pin(async move {
            named(
                E::POSTGRES,
                &VersionName {
                    realm: version.realm.clone(),
                    dataset: version.dataset.clone(),
                    version: version.version.clone(),
                },
            )?;
            let args = beginning(version, self.process());
            if reload_deleted {
                // One statement: of two that reload it, one finds it
                // deleted.
                let sql = format!(
                    "UPDATE {VERSIONS} SET format = ?, provider = ?, licence \
                     = ?, attribution = ?, source = ?, source_uri = ?, sha256 \
                     = ?, byte_count = ?, parameters = ?, verification = ?, \
                     published_at = ?, next_update_at = ?, fetched_at = ?, \
                     origin = ?, state = ?, row_count = 0, loaded_at = 0, \
                     activated_at = 0, superseded_at = 0, rows_deleted_at = \
                     0, refusal = '', error_code = '' WHERE {OF} AND state = \
                     'deleted'"
                );
                let mut set = args[3..].to_vec();
                set.extend_from_slice(&args[..3]);
                if self.run(sql, set).await? > 0 {
                    return Ok(true);
                }
            }
            let sql = format!(
                "{} INTO {VERSIONS} ({}) VALUES ({}) {}",
                either(E::POSTGRES, "INSERT", "INSERT IGNORE"),
                either(
                    E::POSTGRES,
                    version_begins!(POSTGRES),
                    version_begins!(MARIADB)
                ),
                marks(args.len()),
                either(E::POSTGRES, "ON CONFLICT DO NOTHING", "")
            );
            Ok(self.run(sql, args).await? > 0)
        })
    }

    fn insert_rows<'a>(
        &'a self,
        of: &'a VersionName,
        rows: &'a Rows,
    ) -> StoreFuture<'a, u64> {
        self.put_rows(of, rows)
    }

    fn finish_version<'a>(
        &'a self,
        of: &'a VersionName,
        end: &'a Finished,
    ) -> StoreFuture<'a, bool> {
        Box::pin(async move {
            Ok(self.locked(Locked::Finish { of, end }).await?.changed)
        })
    }

    fn touch_version<'a>(
        &'a self,
        of: &'a VersionName,
        at: i64,
        rows: i64,
    ) -> StoreFuture<'a, bool> {
        let (set, mut args) = if E::POSTGRES {
            ("parameters || ?", vec![j(&progress(at, rows))])
        } else {
            (
                "JSON_SET(parameters, '$.progressAt', ?, '$.progressRows', ?)",
                vec![n(at), n(rows)],
            )
        };
        args.extend(of_args(of));
        let sql = format!(
            "UPDATE {VERSIONS} SET parameters = {set} WHERE {OF} AND state = \
             'loading'"
        );
        Box::pin(async move { Ok(self.run(sql, args).await? > 0) })
    }

    fn abandon_stalled<'a>(
        &'a self,
        before: i64,
        at: i64,
        why: &'a str,
        code: &'a str,
    ) -> StoreFuture<'a, Vec<VersionName>> {
        Box::pin(async move {
            let step = Locked::Abandon {
                before,
                at,
                why,
                code,
            };
            Ok(self.locked(step).await?.abandoned)
        })
    }

    fn activate<'a>(
        &'a self,
        of: &'a VersionName,
        kind: &'a str,
        now: i64,
        newer: bool,
    ) -> StoreFuture<'a, Activated> {
        Box::pin(async move {
            named(E::POSTGRES, of)?;
            let step = Locked::Activate {
                of,
                kind,
                now,
                newer,
            };
            Ok(self.locked(step).await?.activated)
        })
    }

    fn deactivate<'a>(
        &'a self,
        of: &'a VersionName,
        now: i64,
    ) -> StoreFuture<'a, bool> {
        Box::pin(async move {
            Ok(self.locked(Locked::Deactivate { of, now }).await?.changed)
        })
    }

    fn delete_rows<'a>(
        &'a self,
        kind: RowKind,
        of: &'a VersionName,
        limit: i64,
    ) -> StoreFuture<'a, u64> {
        let mut when = "dataset = ? AND version = ?".to_string();
        let mut args = vec![t(&of.dataset), t(&of.version)];
        if kind == RowKind::IpList {
            when.push_str(" AND realm = ?");
            args.push(t(&of.realm));
        }
        // Only a version nobody can activate: its record says so first.
        when.push_str(&format!(
            " AND EXISTS (SELECT 1 FROM {VERSIONS} v WHERE v.realm = ? AND \
             v.dataset = ? AND v.version = ? AND v.state IN ('deleted', \
             'refused'))"
        ));
        args.extend(of_args(of));
        args.push(n(limit.max(1)));
        self.run(delete_some(E::POSTGRES, table_of(kind), &when), args)
    }

    fn mark_rows_deleted<'a>(
        &'a self,
        of: &'a VersionName,
        now: i64,
    ) -> StoreFuture<'a, bool> {
        let mut args = vec![n(now)];
        args.extend(of_args(of));
        let sql = format!(
            "UPDATE {VERSIONS} SET state = 'deleted', rows_deleted_at = ? \
             WHERE {OF} AND state <> 'active'"
        );
        Box::pin(async move { Ok(self.run(sql, args).await? > 0) })
    }

    fn lookup_fido<'a>(
        &'a self,
        dataset: &'a str,
        version: &'a str,
        key_kind: &'a str,
        key: &'a str,
    ) -> StoreFuture<'a, Option<FidoRow>> {
        let columns = crate::columns!(
            POSTGRES,
            "sts_risk_fido_authenticators",
            key_kind,
            authenticator_key,
            description,
            protocol_family,
            certification_level,
            latest_status,
            latest_status_at,
            compromised,
            status_reports,
            metadata_statement
        );
        Box::pin(async move {
            let sql = format!(
                "SELECT {columns} FROM sts_risk_fido_authenticators WHERE \
                 dataset = ? AND version = ? AND key_kind = ? AND \
                 authenticator_key = ?"
            );
            let key = Arg::Text(key.to_lowercase().into());
            let args = vec![t(dataset), t(version), t(key_kind), key];
            let rows = self.read(sql, args).await?;
            Ok(rows.first().map(|r| FidoRow {
                key_kind: r.text("key_kind"),
                key: r.text("authenticator_key"),
                description: r.text("description"),
                protocol_family: r.text("protocol_family"),
                certification_level: r.text("certification_level"),
                latest_status: r.text("latest_status"),
                latest_status_at: r.int("latest_status_at"),
                compromised: r.flag("compromised") == Some(true),
                status_reports: r.json("status_reports", json!([])),
                metadata_statement: r.json("metadata_statement", json!({})),
            }))
        })
    }

    // The last range that begins at the address or below it, if it reaches
    // the address. MariaDB keeps an IPv4 address among the IPv6 ones, so a
    // probe there is held to its own family's addresses.
    fn lookup_range<'a>(
        &'a self,
        kind: RowKind,
        of: &'a VersionName,
        address: IpAddr,
    ) -> StoreFuture<'a, Option<RangeRow>> {
        Box::pin(async move {
            if kind == RowKind::Fido {
                return Ok(None);
            }
            let address = address::plain(address);
            let mut args = vec![t(&of.dataset), t(&of.version)];
            let mut when = String::from("dataset = ? AND version = ?");
            if kind == RowKind::IpList {
                when.push_str(" AND realm = ?");
                args.push(t(&of.realm));
            }
            when.push_str(" AND range_start <= ?");
            args.push(Arg::Address(address));
            if !E::POSTGRES {
                when.push_str(match address {
                    IpAddr::V4(_) => {
                        " AND range_start >= CAST('::ffff:0.0.0.0' AS INET6)"
                    }
                    IpAddr::V6(_) => {
                        " AND (range_start < CAST('::ffff:0.0.0.0' AS INET6) \
                         OR range_start > CAST('::ffff:255.255.255.255' AS \
                         INET6))"
                    }
                });
            }
            args.push(Arg::Address(address));
            let sql = format!(
                "SELECT * FROM (SELECT * FROM {} WHERE {when} ORDER BY \
                 range_start DESC LIMIT 1) s WHERE s.range_end >= ?",
                table_of(kind)
            );
            let rows = self.read(sql, args).await?;
            Ok(rows.first().and_then(|r| range_from(kind, r)))
        })
    }

    fn record_acceptance<'a>(
        &'a self,
        a: &'a Acceptance,
    ) -> StoreFuture<'a, String> {
        let columns = crate::written!(
            POSTGRES,
            "sts_risk_terms_acceptances",
            provider,
            terms_digest,
            terms_text,
            accepted_by,
            accepted_via,
            deployment,
            page_digest,
            accepted_at,
            origin
        );
        Box::pin(async move {
            let table = "sts_risk_terms_acceptances.provider";
            fits(E::POSTGRES, table, &a.provider, PROVIDER)?;
            let args = vec![
                t(&a.provider),
                t(&a.terms_digest),
                t(&a.terms_text),
                t(&a.accepted_by),
                t(&a.accepted_via),
                t(&a.deployment),
                t(&a.page_digest),
                n(a.accepted_at),
                Arg::Text(self.process().into()),
            ];
            let sql = format!(
                "INSERT INTO sts_risk_terms_acceptances ({columns}) VALUES \
                 ({})",
                marks(args.len())
            );
            self.numbered(sql, args).await
        })
    }

    fn list_acceptances(&self) -> StoreFuture<'_, Vec<Acceptance>> {
        let columns = crate::columns!(
            POSTGRES,
            "sts_risk_terms_acceptances",
            id,
            provider,
            terms_digest,
            terms_text,
            accepted_by,
            accepted_via,
            deployment,
            page_digest,
            accepted_at
        );
        Box::pin(async move {
            let sql = format!(
                "SELECT {columns} FROM sts_risk_terms_acceptances ORDER BY \
                 accepted_at DESC, id DESC"
            );
            let rows = self.read(sql, Vec::new()).await?;
            let of = |r: &Cells| Acceptance {
                id: r.text("id"),
                provider: r.text("provider"),
                terms_digest: r.text("terms_digest"),
                terms_text: r.text("terms_text"),
                accepted_by: r.text("accepted_by"),
                accepted_via: r.text("accepted_via"),
                deployment: r.text("deployment"),
                page_digest: r.text("page_digest"),
                accepted_at: r.int("accepted_at"),
            };
            Ok(rows.iter().map(of).collect())
        })
    }
}

/// Runs a [`Locked`] step on a transaction, and answers the change rows to
/// write with it. An engine that undid the transaction runs it again.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) async fn step<H: Held>(
    held: &mut H,
    step: Locked<'_>,
) -> StoreResult<(Done, Changes)> {
    let mut changes = Changes::default();
    let done = match step {
        Locked::Activate {
            of,
            kind,
            now,
            newer,
        } => {
            let activated = activate(held, of, kind, now, newer).await?;
            if activated.activated && !activated.unchanged {
                changes.add(DATASET_CHANGE, &of.realm, &of.dataset);
            }
            Done {
                activated,
                ..Done::default()
            }
        }
        Locked::Deactivate { of, now } => {
            let gone = deactivate(held, of, now).await?;
            if gone {
                changes.add(DATASET_CHANGE, &of.realm, &of.dataset);
            }
            Done::changed(gone)
        }
        Locked::Finish { of, end } => {
            Done::changed(finish(held, of, end).await?)
        }
        Locked::Abandon {
            before,
            at,
            why,
            code,
        } => Done {
            abandoned: abandon(held, before, [t(why), t(code)], at).await?,
            ..Done::default()
        },
        Locked::Standing { realm, row, owed } => {
            let stood = put_standing(held, realm, row, owed).await?;
            if !stood.before.is_empty() && stood.before != row.level {
                changes.add(STANDING_CHANGE, realm, &row.subject);
            }
            Done {
                stood,
                ..Done::changed(true)
            }
        }
        Locked::Owed {
            realm,
            subject,
            change,
            step,
        } => Done::changed(
            owed_step(held, [realm, subject], change, step).await?,
        ),
        Locked::Spend { process, all } => Done {
            spent: budgets::spend(held, process, all).await?,
            ..Done::default()
        },
    };
    Ok((done, changes))
}

/// The dataset's row, locked: the version it has active, or empty.
async fn active_version<H: Held>(
    held: &mut H,
    of: &VersionName,
) -> StoreResult<String> {
    let sql = "SELECT active_version FROM sts_risk_datasets WHERE realm = ? \
               AND dataset = ? FOR UPDATE";
    let args = vec![t(&of.realm), t(&of.dataset)];
    let rows = held.read(sql.into(), args).await?;
    Ok(rows
        .first()
        .map(|r| r.text("active_version"))
        .unwrap_or_default())
}

/// A version's state and serial, the row locked.
async fn state_of<H: Held>(
    held: &mut H,
    of: &VersionName,
) -> StoreResult<(String, i64)> {
    let sql = format!(
        "SELECT state, parameters FROM {VERSIONS} WHERE {OF} FOR UPDATE"
    );
    let rows = held.read(sql, of_args(of)).await?;
    Ok(rows.first().map_or_else(Default::default, |row| {
        (
            row.text("state"),
            serial_of(&row.json("parameters", json!({}))),
        )
    }))
}

async fn activate<H: Held>(
    held: &mut H,
    of: &VersionName,
    kind: &str,
    now: i64,
    newer: bool,
) -> StoreResult<Activated> {
    let (state, serial) = state_of(held, of).await?;
    if !["ready", "superseded", "active"].contains(&state.as_str()) {
        return Ok(Activated {
            state,
            ..Activated::default()
        });
    }
    // The row exists before it is locked: two first activations that each
    // found none would both write one, and the older version could be last.
    let columns = crate::written!(
        POSTGRES,
        "sts_risk_datasets",
        realm,
        dataset,
        kind,
        state,
        updated_at
    );
    let sql = format!(
        "{} INTO sts_risk_datasets ({columns}) VALUES (?, ?, ?, 'empty', ?) {}",
        either(H::POSTGRES, "INSERT", "INSERT IGNORE"),
        either(H::POSTGRES, "ON CONFLICT DO NOTHING", "")
    );
    let args = vec![t(&of.realm), t(&of.dataset), t(kind), n(now)];
    held.run(sql, args).await?;
    let previous = active_version(held, of).await?;
    if previous == of.version {
        return Ok(Activated {
            activated: true,
            previous,
            unchanged: true,
            state: String::new(),
        });
    }
    if newer && !previous.is_empty() {
        let active = VersionName {
            version: previous.clone(),
            ..of.clone()
        };
        let (_, held_serial) = state_of(held, &active).await?;
        if held_serial >= serial {
            return Ok(Activated {
                state: OLDER.into(),
                previous,
                ..Activated::default()
            });
        }
    }
    let columns = crate::written!(
        POSTGRES,
        "sts_risk_datasets",
        realm,
        dataset,
        kind,
        active_version,
        previous_version,
        state,
        updated_at
    );
    let sql = format!(
        "INSERT INTO sts_risk_datasets ({columns}) VALUES (?, ?, ?, ?, ?, \
         'active', ?) {}",
        replacing(
            H::POSTGRES,
            "realm, dataset",
            &[
                "active_version",
                "previous_version",
                "kind",
                "state",
                "updated_at"
            ]
        )
    );
    let args = vec![
        t(&of.realm),
        t(&of.dataset),
        t(kind),
        t(&of.version),
        t(&previous),
        n(now),
    ];
    held.run(sql, args).await?;
    let sql = format!(
        "UPDATE {VERSIONS} SET state = 'superseded', superseded_at = ? WHERE \
         realm = ? AND dataset = ? AND version <> ? AND state = 'active'"
    );
    let mut args = vec![n(now)];
    args.extend(of_args(of));
    held.run(sql, args.clone()).await?;
    let sql = format!(
        "UPDATE {VERSIONS} SET state = 'active', activated_at = ?, \
         superseded_at = 0 WHERE {OF}"
    );
    held.run(sql, args).await?;
    Ok(Activated {
        activated: true,
        previous: previous.clone(),
        unchanged: false,
        state: String::new(),
    })
}

async fn deactivate<H: Held>(
    held: &mut H,
    of: &VersionName,
    now: i64,
) -> StoreResult<bool> {
    let active = active_version(held, of).await?;
    if active.is_empty() || active != of.version {
        return Ok(false);
    }
    let sql = "UPDATE sts_risk_datasets SET active_version = '', state = \
               'empty', updated_at = ? WHERE realm = ? AND dataset = ?";
    let args = vec![n(now), t(&of.realm), t(&of.dataset)];
    held.run(sql.into(), args).await?;
    let sql = format!(
        "UPDATE {VERSIONS} SET state = 'superseded', superseded_at = ? WHERE \
         {OF} AND state = 'active'"
    );
    let mut args = vec![n(now)];
    args.extend(of_args(of));
    held.run(sql, args).await?;
    Ok(true)
}

async fn finish<H: Held>(
    held: &mut H,
    of: &VersionName,
    end: &Finished,
) -> StoreResult<bool> {
    let sql =
        format!("SELECT parameters FROM {VERSIONS} WHERE {OF} FOR UPDATE");
    let rows = held.read(sql, of_args(of)).await?;
    let Some(row) = rows.first() else {
        return Ok(false);
    };
    let mut parameters = row.json("parameters", json!({}));
    merge(&mut parameters, &end.parameters);
    let sql = format!(
        "UPDATE {VERSIONS} SET state = ?, row_count = ?, loaded_at = ?, \
         refusal = ?, error_code = ?, parameters = ? WHERE {OF} AND state = \
         'loading'"
    );
    let mut args = vec![
        t(end.state),
        n(end.row_count),
        n(end.loaded_at),
        t(&end.refusal),
        t(&end.error_code),
        j(&parameters),
    ];
    args.extend(of_args(of));
    Ok(held.run(sql, args).await? > 0)
}

async fn abandon<H: Held>(
    held: &mut H,
    before: i64,
    [why, code]: [Arg<'_>; 2],
    at: i64,
) -> StoreResult<Vec<VersionName>> {
    let progress = either(
        H::POSTGRES,
        "(parameters->>'progressAt')::bigint",
        "CAST(JSON_VALUE(parameters, '$.progressAt') AS SIGNED)",
    );
    let sql = format!(
        "SELECT realm, dataset, version FROM {VERSIONS} WHERE state = \
         'loading' AND GREATEST(fetched_at, COALESCE({progress}, 0)) < ? \
         ORDER BY realm, dataset, version FOR UPDATE"
    );
    let rows = held.read(sql, vec![n(before)]).await?;
    let mut out = Vec::new();
    for row in &rows {
        let of = VersionName {
            realm: row.text("realm"),
            dataset: row.text("dataset"),
            version: row.text("version"),
        };
        let sql = format!(
            "UPDATE {VERSIONS} SET state = 'refused', loaded_at = ?, refusal \
             = ?, error_code = ? WHERE {OF}"
        );
        let mut args = vec![n(at), why.clone(), code.clone()];
        args.extend(of_args(&of));
        held.run(sql, args).await?;
        out.push(of);
    }
    Ok(out)
}

/// A step with what is owed to a person, on the locked row.
async fn owed_step<H: Held>(
    held: &mut H,
    [realm, subject]: [&str; 2],
    (level, claim): (&str, &str),
    step: OwedStep<'_>,
) -> StoreResult<bool> {
    let sql = "SELECT actions FROM sts_risk_subjects WHERE realm = ? AND \
               subject = ? FOR UPDATE";
    let rows = held.read(sql.into(), vec![t(realm), t(subject)]).await?;
    let Some(row) = rows.first() else {
        return Ok(false);
    };
    let mut actions = row.json("actions", json!({}));
    if !owed::step(&mut actions, level, claim, step) {
        return Ok(false);
    }
    let sql = "UPDATE sts_risk_subjects SET actions = ? WHERE realm = ? AND \
               subject = ?";
    let args = vec![j(&actions), t(realm), t(subject)];
    held.run(sql.into(), args).await?;
    Ok(true)
}

/// The standing's row, made or replaced, and what it replaced.
async fn put_standing<H: Held>(
    held: &mut H,
    realm: &str,
    row: &StandingRow,
    owed: Option<&Owed>,
) -> StoreResult<Stood> {
    fits(H::POSTGRES, "sts_risk_subjects.realm", realm, REALM)?;
    fits(H::POSTGRES, "sts_risk_subjects.subject", &row.subject, WIDE)?;
    // The row exists before it is locked, so that two nodes that each see a
    // person for the first time wait for each other rather than collide.
    let columns = crate::written!(
        POSTGRES,
        "sts_risk_subjects",
        realm,
        subject,
        score,
        level,
        reason,
        last_assessment,
        crossed_at,
        updated_at,
        actions
    );
    let sql = format!(
        "{} INTO sts_risk_subjects ({columns}) VALUES (?, ?, ?, ?, ?, ?, ?, \
         ?, ?) {}",
        either(H::POSTGRES, "INSERT", "INSERT IGNORE"),
        either(H::POSTGRES, "ON CONFLICT DO NOTHING", "")
    );
    let mut first = json!({});
    if let Some(owed) = row.owes("", owed) {
        owed::owe(&mut first, owed);
    }
    let args = vec![
        t(realm),
        t(&row.subject),
        score(row.score),
        t(&row.level),
        t(&row.reason),
        t(&row.last_assessment),
        n(row.updated_at),
        n(row.updated_at),
        j(&first),
    ];
    if held.run(sql, args).await? > 0 {
        return Ok(Stood::default());
    }
    let sql = "SELECT level, crossed_at, actions FROM sts_risk_subjects WHERE \
               realm = ? AND subject = ? FOR UPDATE";
    let rows = held
        .read(sql.into(), vec![t(realm), t(&row.subject)])
        .await?;
    let (before, crossed, mut actions) = rows
        .first()
        .map(|r| {
            let actions = r.json("actions", json!({}));
            (r.text("level"), r.int("crossed_at"), actions)
        })
        .unwrap_or_default();
    let earlier = owed::all(&actions);
    if let Some(owed) = row.owes(&before, owed) {
        owed::owe(&mut actions, owed);
    }
    let crossed = if before == row.level {
        crossed
    } else {
        row.updated_at
    };
    let sql = "UPDATE sts_risk_subjects SET score = ?, level = ?, \
               previous_level = ?, reason = ?, last_assessment = ?, \
               crossed_at = ?, updated_at = ?, actions = ? WHERE realm = ? \
               AND subject = ?";
    let args = vec![
        score(row.score),
        t(&row.level),
        t(&before),
        t(&row.reason),
        t(&row.last_assessment),
        n(crossed),
        n(row.updated_at),
        j(&actions),
        t(realm),
        t(&row.subject),
    ];
    held.run(sql.into(), args).await?;
    Ok(Stood { before, earlier })
}

/// The rows a filter's texts keep: each that is given is asked.
struct Where<'a> {
    sql: String,
    args: Vec<Arg<'a>>,
}

impl<'a> Where<'a> {
    fn since(realm: &'a str, since: i64) -> Where<'a> {
        Where {
            sql: "WHERE realm = ? AND at >= ?".into(),
            args: vec![t(realm), n(since)],
        }
    }

    fn and(mut self, column: &str, value: &'a str) -> Where<'a> {
        if !value.is_empty() {
            self.sql.push_str(&format!(" AND {column} = ?"));
            self.args.push(match column {
                "address_prefix" => Arg::Net(value),
                _ => t(value),
            });
        }
        self
    }

    fn page(&self, limit: i64, offset: i64) -> (String, Vec<Arg<'a>>) {
        let mut args = self.args.clone();
        args.extend(page_of(limit, offset));
        let sql =
            format!("{} ORDER BY at DESC, id DESC LIMIT ? OFFSET ?", self.sql);
        (sql, args)
    }
}

impl<E: Engine> BudgetTables for E {
    fn spend<'a>(&'a self, all: &'a [Spend]) -> StoreFuture<'a, Spent> {
        Box::pin(async move {
            let process = self.process();
            let step = Locked::Spend {
                process: &process,
                all,
            };
            Ok(self.locked(step).await?.spent)
        })
    }

    fn refund<'a>(&'a self, all: &'a [Spend]) -> StoreFuture<'a, u64> {
        Box::pin(async move {
            let mut done = 0;
            for one in all {
                let args = vec![
                    n(one.amount),
                    n(one.count),
                    t(one.scope),
                    t(&one.realm),
                    t(&one.key),
                    n(one.period),
                    n(one.amount),
                    n(one.count),
                ];
                done +=
                    self.run(budgets::refund_sql(E::POSTGRES), args).await?;
            }
            Ok(done)
        })
    }

    fn purge_budgets<'a>(
        &'a self,
        scope: &'a str,
        realm: &'a str,
    ) -> StoreFuture<'a, u64> {
        let sql = budgets::purge_sql(E::POSTGRES);
        self.run(sql, vec![t(scope), t(realm)])
    }
}

impl<E: Engine> HistoryTables for E {
    fn record_failure<'a>(
        &'a self,
        row: &'a FailureRow,
    ) -> StoreFuture<'a, String> {
        let columns = crate::written!(
            POSTGRES,
            "sts_risk_failures",
            realm,
            at,
            door,
            subject,
            name_hmac,
            address_sealed,
            address_prefix,
            asn,
            error_code,
            origin
        );
        Box::pin(async move {
            let fit = |what: &str, value: &'a str, width| {
                fits(
                    E::POSTGRES,
                    &format!("sts_risk_failures.{what}"),
                    value,
                    width,
                )
                .map(t)
            };
            let args = vec![
                fit("realm", &row.realm, REALM)?,
                n(row.at),
                t(&row.door),
                fit("subject", &row.subject, WIDE)?,
                fit("name_hmac", &row.name_hmac, WIDE)?,
                t(&row.address_sealed),
                Arg::Net(&row.address_prefix),
                n(row.asn),
                t(&row.error_code),
                Arg::Text(self.process().into()),
            ];
            let sql = format!(
                "INSERT INTO sts_risk_failures ({columns}) VALUES ({})",
                marks(args.len())
            );
            self.numbered(sql, args).await
        })
    }

    fn list_failures<'a>(
        &'a self,
        realm: &'a str,
        f: &'a FailureFilter,
    ) -> StoreFuture<'a, Page<FailureRow>> {
        let columns = crate::columns!(
            POSTGRES,
            "sts_risk_failures",
            id,
            realm,
            at,
            door,
            subject,
            name_hmac,
            address_sealed,
            asn,
            error_code,
            origin
        );
        Box::pin(async move {
            let mut asked = Where::since(realm, f.since)
                .and("subject", &f.subject)
                .and("name_hmac", &f.name_hmac)
                .and("address_prefix", &f.prefix)
                .and("door", &f.door);
            if !f.exclude_doors.is_empty() {
                let none = marks(f.exclude_doors.len());
                asked.sql.push_str(&format!(" AND door NOT IN ({none})"));
                asked.args.extend(f.exclude_doors.iter().map(|d| t(d)));
            }
            let (page, args) = asked.page(f.limit, f.offset);
            let sql = format!(
                "SELECT {columns}, {} FROM sts_risk_failures {page}",
                prefix_read(E::POSTGRES)
            );
            let rows = self.read(sql, args).await?;
            let sql = format!(
                "SELECT count(*) AS total FROM sts_risk_failures {}",
                asked.sql
            );
            Ok(Page {
                rows: rows.iter().map(failure_from).collect(),
                total: total(&self.read(sql, asked.args).await?),
            })
        })
    }

    fn feature_counts<'a>(
        &'a self,
        realm: &'a str,
        subject: &'a str,
        asked: &'a [FeatureValue],
    ) -> StoreFuture<'a, Vec<(FeatureValue, i64)>> {
        Box::pin(async move {
            if asked.is_empty() {
                return Ok(Vec::new());
            }
            let mut args = vec![t(realm), t(subject)];
            for one in asked {
                args.push(t(&one.feature));
                args.push(t(&one.value));
            }
            let sql = format!(
                "SELECT feature, value, count FROM sts_risk_feature_counts \
                 WHERE realm = ? AND subject = ? AND (feature, value) IN ({})",
                vec!["(?, ?)"; asked.len()].join(", ")
            );
            let of = |r: &Cells| {
                let one = FeatureValue {
                    feature: r.text("feature"),
                    value: r.text("value"),
                };
                (one, r.int("count"))
            };
            Ok(self.read(sql, args).await?.iter().map(of).collect())
        })
    }

    fn distinct_values<'a>(
        &'a self,
        realm: &'a str,
        subject: &'a str,
        asked: &'a [FeatureValue],
    ) -> StoreFuture<'a, Vec<i64>> {
        Box::pin(async move {
            if asked.is_empty() {
                return Ok(Vec::new());
            }
            let mut args = Vec::new();
            let mut counts = Vec::new();
            for (i, one) in asked.iter().enumerate() {
                args.extend([t(realm), t(subject), t(&one.feature)]);
                let mut begins = "";
                if !one.value.is_empty() {
                    begins = " AND value LIKE ? ESCAPE '!'";
                    args.push(Arg::Text(beginning_with(&one.value).into()));
                }
                counts.push(format!(
                    "(SELECT count(*) FROM sts_risk_feature_counts WHERE \
                     realm = ? AND subject = ? AND feature = ?{begins}) AS n{i}"
                ));
            }
            let sql = format!("SELECT {}", counts.join(", "));
            let rows = self.read(sql, args).await?;
            let of = |i| rows.first().map_or(0, |r| r.int(&format!("n{i}")));
            Ok((0..asked.len()).map(of).collect())
        })
    }

    fn increment_counts<'a>(
        &'a self,
        realm: &'a str,
        moves: &'a [Move],
        at: i64,
    ) -> StoreFuture<'a, ()> {
        let columns = crate::written!(
            POSTGRES,
            "sts_risk_feature_counts",
            realm,
            subject,
            feature,
            value,
            count,
            first_at,
            last_at
        );
        Box::pin(async move {
            // In one order on every node, so that two sign-ins that count
            // the same values wait for each other and never both ways.
            let mut moves: Vec<&Move> = moves.iter().collect();
            moves.sort();
            moves.dedup();
            if moves.is_empty() {
                return Ok(());
            }
            let table = "sts_risk_feature_counts";
            fits(E::POSTGRES, table, realm, REALM)?;
            let mut args = Vec::with_capacity(moves.len() * 6);
            for one in &moves {
                fits(E::POSTGRES, table, &one.subject, WIDE)?;
                fits(E::POSTGRES, table, &one.feature, FEATURE)?;
                fits(E::POSTGRES, table, &one.value, WIDE)?;
                args.extend([
                    t(realm),
                    t(&one.subject),
                    t(&one.feature),
                    t(&one.value),
                    n(at),
                    n(at),
                ]);
            }
            let sql = format!(
                "INSERT INTO {table} ({columns}) VALUES {} {}",
                vec!["(?, ?, ?, ?, 1, ?, ?)"; moves.len()].join(", "),
                either(
                    E::POSTGRES,
                    "ON CONFLICT (realm, subject, feature, value) DO UPDATE \
                     SET count = sts_risk_feature_counts.count + 1, last_at = \
                     EXCLUDED.last_at",
                    "ON DUPLICATE KEY UPDATE count = \
                     sts_risk_feature_counts.count + 1, last_at = \
                     VALUES(last_at)"
                )
            );
            self.run(sql, args).await.map(|_| ())
        })
    }

    fn record_assessment<'a>(
        &'a self,
        a: &'a AssessmentRow,
    ) -> StoreFuture<'a, bool> {
        Box::pin(async move {
            let fit = |what: &str, value: &'a str, width| {
                let what = format!("sts_risk_assessments.{what}");
                fits(E::POSTGRES, &what, value, width).map(t)
            };
            fits(
                E::POSTGRES,
                "sts_risk_assessments.address_prefix",
                &a.address_prefix,
                PREFIX,
            )?;
            let args = vec![
                fit("realm", &a.realm, REALM)?,
                fit("id", &a.id, WIDE)?,
                n(a.at),
                t(&a.phase),
                t(&a.door),
                fit("subject", &a.subject, WIDE)?,
                fit("session_id", &a.session_id, WIDE)?,
                t(&a.client_id),
                t(&a.address_sealed),
                Arg::Net(&a.address_prefix),
                n(a.asn),
                t(&a.as_org),
                t(&a.country),
                t(&a.subdivision),
                t(&a.city),
                Arg::Real(a.latitude),
                Arg::Real(a.longitude),
                n(a.accuracy_km),
                Arg::Texts(&a.ip_lists),
                t(&a.ua_hash),
                t(&a.ua_family),
                t(&a.ua_os),
                t(&a.ua_platform),
                Arg::Bool(Some(a.bot)),
                t(&a.ja4),
                t(&a.credential_kind),
                t(&a.credential_hash),
                t(&a.aaguid),
                t(&a.authenticator_cert),
                Arg::Bool(a.backup_eligible),
                Arg::Bool(a.backup_state),
                t(&a.jkt),
                t(&a.cert_fingerprint),
                j(&a.datasets),
                j(&a.signals),
                score(a.score),
                t(&a.level),
                t(&a.decision),
                t(&a.policy_id),
                t(&a.error_code),
                Arg::Text(self.process().into()),
            ];
            let sql = format!(
                "{} INTO sts_risk_assessments ({}) VALUES ({}) {}",
                either(E::POSTGRES, "INSERT", "INSERT IGNORE"),
                either(
                    E::POSTGRES,
                    assessment_writes!(POSTGRES),
                    assessment_writes!(MARIADB)
                ),
                marks(args.len()),
                either(E::POSTGRES, "ON CONFLICT DO NOTHING", "")
            );
            Ok(self.run(sql, args).await? > 0)
        })
    }

    fn list_assessments<'a>(
        &'a self,
        realm: &'a str,
        f: &'a AssessmentFilter,
    ) -> StoreFuture<'a, Page<AssessmentRow>> {
        Box::pin(async move {
            let asked = Where::since(realm, f.since)
                .and("subject", &f.subject)
                .and("level", &f.level);
            let (page, args) = asked.page(f.limit, f.offset);
            let sql = format!(
                "SELECT {}, {} FROM sts_risk_assessments {page}",
                either(
                    E::POSTGRES,
                    assessment_reads!(POSTGRES),
                    assessment_reads!(MARIADB)
                ),
                prefix_read(E::POSTGRES)
            );
            let rows = self.read(sql, args).await?;
            let sql = format!(
                "SELECT count(*) AS total FROM sts_risk_assessments {}",
                asked.sql
            );
            Ok(Page {
                rows: rows.iter().map(|r| assessment_from(realm, r)).collect(),
                total: total(&self.read(sql, asked.args).await?),
            })
        })
    }

    fn set_feedback<'a>(
        &'a self,
        realm: &'a str,
        id: &'a str,
        subject: &'a str,
        feedback: &'a str,
        at: i64,
    ) -> StoreFuture<'a, bool> {
        let sql = "UPDATE sts_risk_assessments SET feedback = ?, feedback_at \
                   = ? WHERE realm = ? AND id = ? AND subject = ? AND \
                   feedback = ''";
        let args = vec![t(feedback), n(at), t(realm), t(id), t(subject)];
        Box::pin(async move { Ok(self.run(sql.into(), args).await? > 0) })
    }

    fn settle_assessment<'a>(
        &'a self,
        s: &'a Settled,
    ) -> StoreFuture<'a, bool> {
        Box::pin(async move {
            let mut args =
                vec![t(&s.decision), t(&s.policy_id), t(&s.error_code)];
            let mut session = "";
            if !s.session_id.is_empty() {
                let what = "sts_risk_assessments.session_id";
                session = ", session_id = ?";
                args.push(t(fits(E::POSTGRES, what, &s.session_id, WIDE)?));
            }
            args.extend([t(&s.realm), t(&s.id)]);
            let sql = format!(
                "UPDATE sts_risk_assessments SET decision = ?, policy_id = ?, \
                 error_code = ?{session} WHERE realm = ? AND id = ?"
            );
            Ok(self.run(sql, args).await? > 0)
        })
    }

    fn amend_assessment<'a>(
        &'a self,
        a: &'a AssessmentRow,
    ) -> StoreFuture<'a, bool> {
        let sql = "UPDATE sts_risk_assessments SET signals = ?, score = ?, \
                   level = ? WHERE realm = ? AND id = ?";
        let args = vec![
            j(&a.signals),
            score(a.score),
            t(&a.level),
            t(&a.realm),
            t(&a.id),
        ];
        Box::pin(async move { Ok(self.run(sql.into(), args).await? > 0) })
    }

    // One statement decides: of any number of nodes, one changes the row.
    fn owed_step<'a>(
        &'a self,
        realm: &'a str,
        subject: &'a str,
        change: (&'a str, &'a str),
        step: OwedStep<'a>,
    ) -> StoreFuture<'a, bool> {
        Box::pin(async move {
            let step = Locked::Owed {
                realm,
                subject,
                change,
                step,
            };
            Ok(self.locked(step).await?.changed)
        })
    }

    fn owed_after<'a>(
        &'a self,
        (realm, subject): (&'a str, &'a str),
        limit: i64,
    ) -> StoreFuture<'a, Vec<OwedTo>> {
        let owes = either(
            E::POSTGRES,
            "actions->'owed' IS NOT NULL",
            "JSON_EXISTS(actions, '$.owed')",
        );
        let sql = format!(
            "SELECT realm, subject, actions FROM sts_risk_subjects WHERE \
             (realm > ? OR (realm = ? AND subject > ?)) AND {owes} ORDER BY \
             realm, subject LIMIT ?"
        );
        Box::pin(async move {
            let args = vec![t(realm), t(realm), t(subject), n(limit)];
            let rows = self.read(sql, args).await?;
            let of = |r: &Cells| OwedTo {
                realm: r.text("realm"),
                subject: r.text("subject"),
                changes: owed::all(&r.json("actions", json!({}))),
            };
            Ok(rows.iter().map(of).collect())
        })
    }

    fn standing<'a>(
        &'a self,
        realm: &'a str,
        subject: &'a str,
    ) -> StoreFuture<'a, Option<StandingRow>> {
        Box::pin(async move {
            let sql = format!(
                "SELECT {} FROM sts_risk_subjects WHERE realm = ? AND subject \
                 = ?",
                standing_reads!(POSTGRES)
            );
            let rows = self.read(sql, vec![t(realm), t(subject)]).await?;
            Ok(rows.first().map(standing_from))
        })
    }

    fn put_standing<'a>(
        &'a self,
        realm: &'a str,
        row: &'a StandingRow,
        owed: Option<&'a Owed>,
    ) -> StoreFuture<'a, Stood> {
        Box::pin(async move {
            let step = Locked::Standing { realm, row, owed };
            Ok(self.locked(step).await?.stood)
        })
    }

    fn list_standings<'a>(
        &'a self,
        realm: &'a str,
        limit: i64,
        offset: i64,
    ) -> StoreFuture<'a, Page<StandingRow>> {
        Box::pin(async move {
            let sql = format!(
                "SELECT {} FROM sts_risk_subjects WHERE realm = ? ORDER BY \
                 score DESC, updated_at DESC, subject LIMIT ? OFFSET ?",
                standing_reads!(POSTGRES)
            );
            let mut args = vec![t(realm)];
            args.extend(page_of(limit, offset));
            let rows = self.read(sql, args).await?;
            let sql = "SELECT count(*) AS total FROM sts_risk_subjects WHERE \
                       realm = ?";
            Ok(Page {
                rows: rows.iter().map(standing_from).collect(),
                total: total(&self.read(sql.into(), vec![t(realm)]).await?),
            })
        })
    }

    fn standing_levels<'a>(
        &'a self,
        realm: &'a str,
    ) -> StoreFuture<'a, BTreeMap<String, i64>> {
        let sql = "SELECT level, count(*) AS n FROM sts_risk_subjects WHERE \
                   realm = ? GROUP BY level";
        Box::pin(async move {
            let rows = self.read(sql.into(), vec![t(realm)]).await?;
            let of = |r: &Cells| (level_name(&r.text("level")), r.int("n"));
            Ok(rows.iter().map(of).collect())
        })
    }

    fn metrics<'a>(
        &'a self,
        realm: &'a str,
        since: i64,
        bucket_ms: i64,
        quantiles: &'a [f64],
    ) -> StoreFuture<'a, Metrics> {
        Box::pin(async move {
            const FROM: &str =
                "FROM sts_risk_assessments WHERE realm = ? AND at >= ?";
            let window = || vec![t(realm), n(since)];
            let sql = format!(
                "SELECT count(*) AS total, count(DISTINCT subject) AS \
                 subjects, count(CASE WHEN bot THEN 1 END) AS bots, \
                 avg(score) AS mean_score, max(score) AS max_score {FROM}"
            );
            let rows = self.read(sql, window()).await?;
            let totals =
                rows.first().map_or_else(Totals::default, |r| Totals {
                    total: r.int("total"),
                    subjects: r.int("subjects"),
                    bots: r.int("bots"),
                    mean_score: r.real("mean_score").unwrap_or(0.0),
                    max_score: real(r.real("max_score").unwrap_or(0.0)),
                });
            let rows = self.read(groups_sql(E::POSTGRES), {
                (0..GROUPS).flat_map(|_| window()).collect()
            });
            let of = |r: &Cells| Grouped {
                k: r.text("k"),
                v: r.text("v"),
                n: r.int("n"),
            };
            let groups = rows.await?.iter().map(of).collect();
            let bucket_ms = bucket_ms.max(1);
            let sql = format!(
                "SELECT ({}) * ? AS bucket, level, count(*) AS n {FROM} GROUP \
                 BY 1, 2 ORDER BY 1, 2",
                either(E::POSTGRES, "at / ?", "at DIV ?")
            );
            let mut args = vec![n(bucket_ms), n(bucket_ms)];
            args.extend(window());
            let of = |r: &Cells| Bucket {
                bucket: r.int("bucket"),
                level: r.text("level"),
                n: r.int("n"),
            };
            let series = self.read(sql, args).await?.iter().map(of).collect();
            Ok(Metrics {
                totals,
                groups,
                series,
                quantiles: scores_at(self, realm, since, quantiles).await?,
            })
        })
    }

    fn geography<'a>(
        &'a self,
        realm: &'a str,
        ask: &'a GeographyAsk,
    ) -> StoreFuture<'a, Vec<Place>> {
        Box::pin(async move { places(self, realm, ask).await })
    }

    fn put_session_context<'a>(
        &'a self,
        row: &'a SessionContext,
    ) -> StoreFuture<'a, ()> {
        let columns = crate::written!(
            POSTGRES,
            "sts_risk_session_context",
            realm,
            session_id,
            subject,
            address_prefix,
            asn,
            country,
            ua_hash,
            ja4,
            jkt,
            score,
            level,
            updated_at
        );
        Box::pin(async move {
            let table = "sts_risk_session_context";
            fits(E::POSTGRES, table, &row.realm, REALM)?;
            fits(E::POSTGRES, table, &row.session_id, WIDE)?;
            let args = vec![
                t(&row.realm),
                t(&row.session_id),
                t(&row.subject),
                Arg::Net(&row.address_prefix),
                n(row.asn),
                t(&row.country),
                t(&row.ua_hash),
                t(&row.ja4),
                t(&row.jkt),
                score(row.score),
                t(&row.level),
                n(row.updated_at),
            ];
            let replaced = replacing(
                E::POSTGRES,
                "realm, session_id",
                &[
                    "subject",
                    "address_prefix",
                    "asn",
                    "country",
                    "ua_hash",
                    "ja4",
                    "jkt",
                    "score",
                    "level",
                    "updated_at",
                ],
            );
            let sql = format!(
                "INSERT INTO {table} ({columns}) VALUES ({}) {replaced}",
                marks(args.len())
            );
            self.run(sql, args).await.map(|_| ())
        })
    }

    fn purge_history(
        &self,
        of: History,
        before: i64,
        limit: i64,
    ) -> StoreFuture<'_, u64> {
        let (table, when) = match of {
            History::Assessments => ("sts_risk_assessments", "at < ?"),
            History::Counts => ("sts_risk_feature_counts", "last_at < ?"),
            History::Sessions => ("sts_risk_session_context", "updated_at < ?"),
            History::Failures => ("sts_risk_failures", "at < ?"),
        };
        self.run(
            delete_some(E::POSTGRES, table, when),
            vec![n(before), n(limit.max(1))],
        )
    }
}

/// A `LIKE` pattern for what begins with a text, `!` its escape.
fn beginning_with(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 1);
    for c in text.chars() {
        if matches!(c, '!' | '%' | '_') {
            out.push('!');
        }
        out.push(c);
    }
    out.push('%');
    out
}

/// How many selects [`groups_sql`] joins, each with the window's two
/// values.
const GROUPS: usize = 10;

/// Every count of the metrics page, in one statement.
fn groups_sql(postgres: bool) -> String {
    const WINDOW: &str = "WHERE realm = ? AND at >= ?";
    let band = "CASE WHEN score < 0.01 THEN '< 0.01' WHEN score < 0.1 THEN \
                '0.01 – 0.1' WHEN score < 1 THEN '0.1 – 1' WHEN score < 10 \
                THEN '1 – 10' WHEN score < 100 THEN '10 – 100' ELSE '≥ 100' \
                END";
    let plain = |k: &str, value: &str, more: &str| {
        format!(
            "SELECT '{k}' AS k, {value} AS v FROM sts_risk_assessments \
             {WINDOW}{more}"
        )
    };
    let (signals, id) = either_pair(
        postgres,
        ("jsonb_array_elements(signals) AS s", "s->>'signal'"),
        (
            "JSON_TABLE(signals, '$[*]' COLUMNS (sig LONGTEXT PATH \
             '$.signal')) AS s",
            "s.sig",
        ),
    );
    let with = |column: &str| match postgres {
        true => format!("({id}) || chr(1) || {column}"),
        false => format!("CONCAT({id}, CHAR(1 USING utf8mb4), {column})"),
    };
    let of_signals = |k: &str, value: &str, more: &str| {
        format!(
            "SELECT '{k}' AS k, {value} AS v FROM sts_risk_assessments, \
             {signals} {WINDOW}{more}"
        )
    };
    const ANSWERED: &str = " AND feedback <> ''";
    let parts: [String; GROUPS] = [
        plain("level", "level", ""),
        plain("door", "door", ""),
        plain("decision", "decision", ""),
        plain("phase", "phase", ""),
        plain("country", "country", ""),
        plain("band", band, ""),
        plain("feedback", "feedback", ANSWERED),
        of_signals("signal", id, ""),
        of_signals("signal-level", &with("level"), ""),
        of_signals("signal-feedback", &with("feedback"), ANSWERED),
    ];
    format!(
        "SELECT k, v, count(*) AS n FROM ({}) AS grouped GROUP BY k, v",
        parts.join(" UNION ALL ")
    )
}

fn either_pair<T>(postgres: bool, one: T, other: T) -> T {
    if postgres {
        one
    } else {
        other
    }
}

/// The score at each fraction, none of them where there is no assessment.
async fn scores_at<E: Engine>(
    engine: &E,
    realm: &str,
    since: i64,
    fractions: &[f64],
) -> StoreResult<Vec<Option<f64>>> {
    if fractions.is_empty() {
        return Ok(Vec::new());
    }
    let over = either(E::POSTGRES, "", " OVER ()");
    let by = either(E::POSTGRES, "score", "CAST(score AS DOUBLE)");
    // A number written out, not an argument: MariaDB takes no parameter here.
    let asked: Vec<String> = fractions
        .iter()
        .enumerate()
        .map(|(i, f)| {
            let f = if f.is_finite() {
                f.clamp(0.0, 1.0)
            } else {
                0.0
            };
            format!(
                "percentile_disc({f:.6}) WITHIN GROUP (ORDER BY {by}){over} \
                 AS q{i}"
            )
        })
        .collect();
    let args = vec![t(realm), n(since)];
    let sql = format!(
        "SELECT {} FROM sts_risk_assessments WHERE realm = ? AND at >= ? \
         LIMIT 1",
        asked.join(", ")
    );
    let rows = engine.read(sql, args).await?;
    let at = |i| rows.first()?.real(&format!("q{i}")).map(real);
    Ok((0..fractions.len()).map(at).collect())
}

async fn places<E: Engine>(
    engine: &E,
    realm: &str,
    ask: &GeographyAsk,
) -> StoreResult<Vec<Place>> {
    // The values stand in the order the statement names them: each
    // country's continent, then the window, then the sessions.
    let mut args = Vec::new();
    let mut continent = String::from("''");
    if !ask.continents.is_empty() {
        for (country, of) in &ask.continents {
            args.extend([t(country), t(of)]);
        }
        continent = format!(
            "coalesce(CASE country {} END, '')",
            vec!["WHEN ? THEN ?"; ask.continents.len()].join(" ")
        );
    }
    args.extend([t(realm), n(ask.since)]);
    let mut from = String::from(
        "SELECT * FROM sts_risk_assessments WHERE realm = ? AND at >= ? AND \
         subject <> ''",
    );
    if let Some(sessions) = &ask.sessions {
        // No session is no assessment, and no list to write.
        let none = ["".to_string()];
        let sessions = if sessions.is_empty() {
            &none[..]
        } else {
            &sessions[..]
        };
        from = format!(
            "SELECT * FROM (SELECT a.*, ROW_NUMBER() OVER (PARTITION BY \
             session_id ORDER BY at DESC, id DESC) AS newest FROM ({from}) AS \
             a WHERE session_id <> '' AND session_id IN ({})) AS ranked WHERE \
             newest = 1",
            marks(sessions.len())
        );
        args.extend(
            sessions
                .iter()
                .map(|one| Arg::Text(Cow::Owned(one.clone()))),
        );
    }
    let (group, last) = either_pair(
        E::POSTGRES,
        (
            "GROUP BY GROUPING SETS ((), (continent), (continent, country), \
             (continent, country, subdivision, city))",
            ", GROUPING(continent, country, subdivision, city) AS g",
        ),
        (
            "GROUP BY continent, country, subdivision, city WITH ROLLUP",
            "",
        ),
    );
    let sql = format!(
        "SELECT continent, country, subdivision, city, count(DISTINCT \
         subject) AS people, count(CASE WHEN phase = 'user' THEN 1 END) AS \
         sign_ins, count(*) AS assessments, avg(latitude) AS latitude, \
         avg(longitude) AS longitude, max(at) AS last_at{last} FROM (SELECT \
         subject, phase, country, subdivision, city, latitude, longitude, at, \
         {continent} AS continent FROM ({from}) AS s) AS a {group}"
    );
    let rows = engine.read(sql, args).await?;
    let mut out: Vec<Place> =
        rows.iter().filter_map(|r| place(E::POSTGRES, r)).collect();
    if out.is_empty() {
        out.push(Place {
            level: "world".into(),
            ..Place::default()
        });
    }
    Ok(out)
}

/// A place, and how much of it a row is of: a column that was grouped away
/// is NULL. MariaDB's rollup counts subdivisions too, which nobody asked.
fn place(postgres: bool, r: &Cells) -> Option<Place> {
    let gone = |name: &str| matches!(r.0.get(name), None | Some(Cell::Null));
    // Of no assessment there is only the whole, whose columns MariaDB does
    // not always leave NULL.
    if r.int("assessments") == 0 {
        return Some(Place {
            level: "world".into(),
            ..Place::default()
        });
    }
    let level = if postgres {
        match r.int("g") {
            15 => "world",
            7 => "continent",
            3 => "country",
            _ => "city",
        }
    } else if gone("continent") {
        "world"
    } else if gone("country") {
        "continent"
    } else if gone("subdivision") {
        "country"
    } else if gone("city") {
        return None;
    } else {
        "city"
    };
    Some(Place {
        level: level.into(),
        continent: r.text("continent"),
        country: r.text("country"),
        subdivision: r.text("subdivision"),
        city: r.text("city"),
        people: r.int("people"),
        sign_ins: r.int("sign_ins"),
        assessments: r.int("assessments"),
        latitude: r.real("latitude"),
        longitude: r.real("longitude"),
        last_at: r.int("last_at"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_score_reads_as_the_number_that_was_written() {
        for held in [0.1, 0.37, 1e-30, 12.5, 100.0] {
            let Arg::Real(Some(stored)) = score(held) else {
                panic!("a number");
            };
            assert_eq!(real(stored), held);
        }
        let Arg::Real(Some(most)) = score(1e300) else {
            panic!("a number");
        };
        assert_eq!(most, f64::from(f32::MAX));
        let Arg::Real(Some(least)) = score(1e-300) else {
            panic!("a number");
        };
        assert_eq!(least, 0.0);
    }

    #[test]
    fn a_pattern_is_the_text_and_what_follows() {
        assert_eq!(beginning_with("50%_a!"), "50!%!_a!!%");
    }

    #[test]
    fn mariadb_refuses_what_its_column_would_cut() {
        assert!(fits(false, "a.b", &"é".repeat(64), REALM).is_ok());
        let wide = "é".repeat(65);
        let why = fits(false, "a.b", &wide, REALM).unwrap_err();
        assert_eq!(why.fault, Fault::Permanent);
        assert!(why.message.contains("65 characters"), "{}", why.message);
        assert!(fits(true, "a.b", &wide, REALM).is_ok());
    }
}
