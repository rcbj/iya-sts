// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT THE STORE HOLDS UNDER EACH DATA KEY, AND THE SAME SEALED UNDER A NEW
//! ONE (`countSealed()`, `countAllSealed()`, `indexSealed()` and
//! `resealSealed()` of `persistence/persistence_postgres.js`, #391, #623).
//!
//! A data key is destroyed on a count of zero, so a count is never a guess:
//! a table that cannot be read, or an entry whose keys are not known yet
//! (STS-STORE-0080), is an error.
//!
//! **A new column that holds sealed values gets its row in [`COLUMNS`] in
//! the same change.** One that is on no list is one whose data key counts as
//! unused, and is destroyed with the value still in it.
//!
//! * Every value is compared with what was read as it is replaced, so a
//!   writer that came in between wins and nothing of it is lost. What was
//!   replaced and its rows of the change log are one transaction of a page,
//!   never a part of a request's.
//! * **Only an entry's new values are noted in the change log.** A process
//!   holds the values inside an entry as they are stored; everything else it
//!   holds opened, so what another node sealed anew is no news to it. (Node
//!   notes a minted row and a setting as well, and reads them again.)
//! * Nothing is kept of where a run was: what is done names the old key no
//!   more, so a run that stopped goes on by being asked again.
//! * The audit log is counted and never sealed again, because its role may
//!   not change a row of it: a key one of its rows names is kept until
//!   retention has taken the row. The realms' key sets are counted here and
//!   sealed again by the keystore, which holds them.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use serde_json::Value as Json;
use sts_core::errors::codes;
use sts_core::log::tag;

use crate::codec::{sealed_value_ids, with_sealed_values, EntryCodec};
use crate::driver::{Driver, Fault, StoreError, StoreFuture, StoreResult};

/// How many rows one statement reads, and one transaction replaces.
const PAGE: usize = 100;
/// `MAINTENANCE_CONNECT_RETRIES`: a pass that meets a full pool waits.
const TRIES: u32 = 4;

/// One sealed value in, the same sealed anew out; `None` leaves it as it is.
pub type Reseal = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;
pub type Counts = BTreeMap<String, u64>;

/// A column that holds sealed values.
#[derive(Debug)]
pub struct SealedColumn {
    pub table: &'static str,
    /// The primary key.
    pub keys: &'static [&'static str],
    pub column: &'static str,
    /// The column is JSON.
    pub json: bool,
    /// The rows meant, where not all are.
    pub only: Option<&'static str>,
    /// Counted, and left as it is.
    pub count_only: bool,
}

const fn column(
    table: &'static str,
    keys: &'static [&'static str],
    column: &'static str,
) -> SealedColumn {
    SealedColumn {
        table,
        keys,
        column,
        json: false,
        only: None,
        count_only: false,
    }
}

const MINTED: &[&str] = &["handle", "realm", "key"];
const USED: &[&str] = &["realm", "key"];

/// Every one outside the directory (`EXTRA_SEALED`, and the four before it).
pub const COLUMNS: &[SealedColumn] = &[
    // The data keys' own rows name keys, and are sealed under none.
    SealedColumn {
        only: Some("realm NOT LIKE 'dek:%'"),
        count_only: true,
        ..column("sts_keys", &["realm"], "material")
    },
    column("sts_minted", MINTED, "body"),
    column("sts_minted", MINTED, "key_sealed"),
    column("sts_cluster_secrets", &["name"], "material"),
    SealedColumn {
        json: true,
        ..column("sts_appconfig", &["key"], "value")
    },
    SealedColumn {
        json: true,
        ..column("sts_realms", &["id"], "overrides")
    },
    column("sts_used_assertions", USED, "issuer"),
    column("sts_used_assertions", USED, "identifier"),
    column("sts_used_assertions", USED, "client_id"),
    column("sts_used_assertions", USED, "subject"),
    column("sts_changes", &["seq"], "key"),
    SealedColumn {
        count_only: true,
        ..column("sts_audit", &["realm", "origin", "seq"], "body")
    },
];

/// A value of a [`SealedColumn`], and its row's key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Held {
    pub at: Vec<String>,
    pub text: String,
}

/// A value to replace, for as long as it is what was read.
#[derive(Clone, Debug)]
pub struct Swap {
    pub held: Held,
    pub next: String,
}

/// An entry as stored.
#[derive(Clone, Debug)]
pub struct EntryRow {
    pub realm: String,
    pub key: String,
    pub dn: String,
    pub attrs: Json,
}

/// An entry to replace, for as long as it is what was read; where `next` is
/// `None`, only the keys it is under are written.
#[derive(Clone, Debug)]
pub struct EntrySwap {
    pub row: EntryRow,
    pub next: Option<Json>,
    pub dek_keys: Json,
}

/// The statements, which each database has its own of. A place is the key
/// of the last row read; rows come in the order of their key.
pub trait SealedEngine: Send + Sync {
    /// The rows of a column under one of these data keys, or under any.
    fn held<'a>(
        &'a self,
        column: &'a SealedColumn,
        ids: Option<&'a [String]>,
        after: Option<&'a [String]>,
        limit: usize,
    ) -> StoreFuture<'a, Vec<Held>>;
    /// In one transaction: how many were as they were read.
    fn swap<'a>(
        &'a self,
        column: &'a SealedColumn,
        swaps: &'a [Swap],
    ) -> StoreFuture<'a, u64>;
    /// The values each data key seals outside the directory.
    fn values(&self) -> StoreFuture<'_, Counts> {
        Box::pin(count_by_reading(self))
    }
    /// The directory's own counts, of these keys or of all.
    fn entry_counts<'a>(
        &'a self,
        ids: Option<&'a [String]>,
    ) -> StoreFuture<'a, Counts>;
    /// The entries that hold something under one of these data keys.
    fn entries<'a>(
        &'a self,
        ids: &'a [String],
        after: Option<&'a (String, String)>,
        limit: usize,
    ) -> StoreFuture<'a, Vec<EntryRow>>;
    /// In one transaction, with the counts: how many were as they were read.
    fn swap_entries<'a>(
        &'a self,
        swaps: &'a [EntrySwap],
    ) -> StoreFuture<'a, u64>;
    /// The entries written before their data keys were noted beside them.
    /// Every engine says it itself: nothing is destroyed while there is one.
    fn unindexed<'a>(
        &'a self,
        after: Option<&'a (String, String)>,
        limit: usize,
    ) -> StoreFuture<'a, Vec<EntryRow>>;
    /// Refused where the store's keys are gone.
    fn sealed_codec(&self) -> StoreResult<EntryCodec>;
}

async fn count_by_reading<E: SealedEngine + ?Sized>(
    engine: &E,
) -> StoreResult<Counts> {
    let mut out = Counts::new();
    for column in COLUMNS {
        let mut after: Option<Vec<String>> = None;
        loop {
            let from = after.as_deref();
            let rows = engine.held(column, None, from, PAGE).await?;
            for row in &rows {
                for id in sealed_value_ids(&row.text) {
                    *out.entry(id).or_default() += 1;
                }
            }
            let full = rows.len() >= PAGE;
            after = rows.into_iter().last().map(|r| r.at);
            if !full {
                break;
            }
        }
    }
    Ok(out)
}

/// What a run of [`SealedRows::reseal_sealed`] did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Resealed {
    pub minted: u64,
    pub entries: u64,
    pub secrets: u64,
    pub other: u64,
    /// Left under their key: they do not open here.
    pub skipped: u64,
    /// Values outside the directory that somebody else wrote in between.
    pub lost: u64,
    /// And entries: these are in `changed` as well, since what is stored is
    /// not what it was.
    pub entries_lost: u64,
    /// The entries whose stored values are others now, as `(realm, dn)`.
    pub changed: Vec<(String, String)>,
    /// The run ended at its limit and not at the end.
    pub more: bool,
}

/// What a run of [`SealedRows::index_sealed`] did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IndexedSealed {
    pub indexed: u64,
    pub remaining: bool,
}

/// What the store holds under its data keys (see the module comment).
pub trait SealedRows: Send + Sync {
    /// How many values each of these data keys seals, one that seals none
    /// with 0. A key is destroyed on 0, so an error is never one.
    fn count_sealed<'a>(&'a self, ids: &'a [String])
        -> StoreFuture<'a, Counts>;
    /// The same of every data key that seals anything.
    fn count_all_sealed(&self) -> StoreFuture<'_, Counts>;
    /// Notes beside the entries of an older schema which data keys they are
    /// under; until none remains, [`SealedRows::count_sealed`] is refused.
    fn index_sealed(&self, budget: Duration) -> StoreFuture<'_, IndexedSealed>;
    /// Seals anew at most `limit` rows of what these data keys seal.
    fn reseal_sealed<'a>(
        &'a self,
        ids: &'a [String],
        reseal: Reseal,
        limit: usize,
    ) -> StoreFuture<'a, Resealed>;
}

// A pass that meets a pool with no connection to give, or a server that is
// not there for a moment, tries again: whatever it does is a comparison with
// what it read, so doing it twice does it once.
async fn patiently<'a, T>(
    step: impl Fn() -> StoreFuture<'a, T>,
) -> StoreResult<T> {
    let mut tried = 0;
    loop {
        let e = match step().await {
            Ok(done) => return Ok(done),
            Err(e) => e,
        };
        if tried >= TRIES || e.fault == Fault::Permanent {
            return Err(e);
        }
        tried += 1;
        tracing::info!(
            "persistence: the data keys' pass was not answered by the \
             database ({e}); trying again in {tried} s."
        );
        crate::commit::pause(Duration::from_secs(tried.into())).await;
    }
}

/// The entries sealed anew that this process's copy may not show yet, as
/// `(realm, dn)`.
pub type Owed = Mutex<BTreeSet<(String, String)>>;

/// [`SealedRows`] over a database.
pub struct StoredSeals {
    driver: Arc<dyn Driver>,
    /// Told of an entry before it is written: a run may be let go of at any
    /// moment, and its entries are in the store all the same.
    owed: Arc<Owed>,
}

impl StoredSeals {
    /// Over a driver that is a database; `None` over one that is not.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn over(
        driver: Arc<dyn Driver>,
        owed: Arc<Owed>,
    ) -> Option<StoredSeals> {
        driver.sealed_engine()?;
        Some(StoredSeals { driver, owed })
    }

    fn engine(&self) -> StoreResult<&dyn SealedEngine> {
        let engine = self.driver.sealed_engine();
        engine.ok_or_else(|| StoreError::new("the store is no database"))
    }

    // `directoryDekCounts()`: refused while the keys of any entry are not
    // known.
    async fn entry_counts(
        &self,
        ids: Option<&[String]>,
    ) -> StoreResult<Counts> {
        let engine = self.engine()?;
        let remain = patiently(|| engine.unindexed(None, 1)).await?;
        if !remain.is_empty() {
            return Err(StoreError::new(format!(
                "{}the directory holds entries whose data keys are not yet \
                 known (written before schema version 17); they are being \
                 indexed, and until they are, what is sealed under a data \
                 key is not counted.",
                tag(codes::STS_STORE_0080)
            )));
        }
        patiently(|| engine.entry_counts(ids)).await
    }

    async fn reseal_column(
        &self,
        column: &'static SealedColumn,
        ids: &[String],
        reseal: &Reseal,
        budget: &mut usize,
        out: &mut Resealed,
    ) -> StoreResult<()> {
        let engine = self.engine()?;
        let codec = engine.sealed_codec()?;
        let mut after: Option<Vec<String>> = None;
        while *budget > 0 {
            let size = PAGE.min(*budget);
            let from = after.as_deref();
            let rows = patiently(|| engine.held(column, Some(ids), from, size))
                .await?;
            let full = rows.len() >= size;
            after = rows.last().map(|r| r.at.clone());
            let read = rows.len();
            let swaps: Vec<Swap> = rows
                .into_iter()
                .filter_map(|held| {
                    let next = resealed(&held.text, ids, reseal)?;
                    Some(Swap { held, next })
                })
                .collect();
            out.skipped += (read - swaps.len()) as u64;
            if !swaps.is_empty() {
                // The key a value is under is stored before the value is.
                let settled = codec.keys().settle().await;
                settled.map_err(StoreError::new)?;
                let done = patiently(|| engine.swap(column, &swaps)).await?;
                out.lost += (swaps.len() as u64).saturating_sub(done);
                *match column.table {
                    "sts_minted" => &mut out.minted,
                    "sts_cluster_secrets" => &mut out.secrets,
                    _ => &mut out.other,
                } += done;
                *budget -= swaps.len();
            }
            if !full {
                break;
            }
            // Sealing a page is work of this thread's: whoever waits goes
            // first.
            tokio::task::yield_now().await;
        }
        Ok(())
    }

    async fn reseal_entries(
        &self,
        ids: &[String],
        reseal: &Reseal,
        budget: &mut usize,
        out: &mut Resealed,
    ) -> StoreResult<()> {
        let engine = self.engine()?;
        let codec = engine.sealed_codec()?;
        let mut after: Option<(String, String)> = None;
        while *budget > 0 {
            let size = PAGE.min(*budget);
            let from = after.as_ref();
            let rows = patiently(|| engine.entries(ids, from, size)).await?;
            let full = rows.len() >= size;
            after = rows.last().map(|r| (r.realm.clone(), r.key.clone()));
            let read = rows.len();
            let mut realms: Vec<String> =
                rows.iter().map(|r| r.realm.clone()).collect();
            realms.dedup();
            codec.prepare_keys(&realms);
            let mut swaps = Vec::new();
            for row in rows {
                if let Some(swap) = entry_resealed(&codec, row, ids, reseal)? {
                    swaps.push(swap);
                }
            }
            out.skipped += (read - swaps.len()) as u64;
            if !swaps.is_empty() {
                let settled = codec.keys().settle().await;
                settled.map_err(StoreError::new)?;
                let at =
                    |s: &EntrySwap| (s.row.realm.clone(), s.row.dn.clone());
                self.owed
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .extend(swaps.iter().map(at));
                let done = patiently(|| engine.swap_entries(&swaps)).await?;
                out.entries += done;
                out.entries_lost += (swaps.len() as u64).saturating_sub(done);
                *budget -= swaps.len();
                out.changed.extend(swaps.iter().map(at));
            }
            if !full {
                break;
            }
            tokio::task::yield_now().await;
        }
        Ok(())
    }
}

/// `resealText()`: a text with every value in it that is under one of these
/// keys sealed anew; `None` where that changes nothing.
fn resealed(text: &str, ids: &[String], reseal: &Reseal) -> Option<String> {
    with_sealed_values(text, |id, value| {
        ids.iter().any(|one| one == id).then(|| reseal(value))?
    })
}

/// An entry with what these keys seal sealed anew, the values inside it and
/// itself; `None` where nothing of it can be. An entry that is under a new
/// key already, and holds a value nobody can open, is not written over and
/// over for it.
fn entry_resealed(
    codec: &EntryCodec,
    row: EntryRow,
    ids: &[String],
    reseal: &Reseal,
) -> StoreResult<Option<EntrySwap>> {
    let Some(mut attributes) = codec.open_attributes(&row.key, &row.attrs)
    else {
        return Ok(None);
    };
    let blob = row.attrs.as_str().and_then(sts_crypto::secrets::dek_id_of);
    let mut any = blob.is_some_and(|id| ids.iter().any(|one| *one == id));
    for value in attributes.values_mut().flatten() {
        if let Some(next) = resealed(value, ids, reseal) {
            *value = next;
            any = true;
        }
    }
    if !any {
        return Ok(None);
    }
    let next = codec.seal_attributes(&row.realm, &row.key, &attributes)?;
    let dek_keys = EntryCodec::dek_keys_of(&attributes, &next);
    Ok(Some(EntrySwap {
        row,
        next: Some(next),
        dek_keys,
    }))
}

impl SealedRows for StoredSeals {
    fn count_sealed<'a>(
        &'a self,
        ids: &'a [String],
    ) -> StoreFuture<'a, Counts> {
        Box::pin(async move {
            let engine = self.engine()?;
            // THE DIRECTORY LAST, and a value is nowhere else: nothing moves
            // from it into a table that was read already.
            let outside = patiently(|| engine.values()).await?;
            let inside = self.entry_counts(Some(ids)).await?;
            let of = |id: &String| {
                let one = |counts: &Counts| counts.get(id).copied();
                one(&outside).unwrap_or(0) + one(&inside).unwrap_or(0)
            };
            Ok(ids.iter().map(|id| (id.clone(), of(id))).collect())
        })
    }

    fn count_all_sealed(&self) -> StoreFuture<'_, Counts> {
        Box::pin(async move {
            let engine = self.engine()?;
            let mut out = patiently(|| engine.values()).await?;
            for (id, n) in self.entry_counts(None).await? {
                *out.entry(id).or_default() += n;
            }
            Ok(out)
        })
    }

    fn index_sealed(&self, budget: Duration) -> StoreFuture<'_, IndexedSealed> {
        Box::pin(async move {
            let started = Instant::now();
            let engine = self.engine()?;
            let codec = engine.sealed_codec()?;
            let mut out = IndexedSealed::default();
            let mut after: Option<(String, String)> = None;
            let mut read_again = false;
            while started.elapsed() < budget {
                let from = after.as_ref();
                let rows = patiently(|| engine.unindexed(from, PAGE)).await?;
                let full = rows.len() >= PAGE;
                after = rows.last().map(|r| (r.realm.clone(), r.key.clone()));
                let open = || -> Vec<_> {
                    let one =
                        |r: &EntryRow| codec.open_attributes(&r.key, &r.attrs);
                    rows.iter().map(one).collect()
                };
                let mut opened = open();
                if !read_again && opened.contains(&None) {
                    // Sealed under a key another process has made since.
                    read_again = true;
                    codec.keys().reload().await;
                    opened = open();
                }
                // One that does not open counts for its own key: it is
                // under that, and what is in it cannot be known here.
                let swaps: Vec<EntrySwap> = rows
                    .into_iter()
                    .zip(opened)
                    .map(|(row, held)| EntrySwap {
                        dek_keys: EntryCodec::dek_keys_of(
                            &held.unwrap_or_default(),
                            &row.attrs,
                        ),
                        row,
                        next: None,
                    })
                    .collect();
                if !swaps.is_empty() {
                    out.indexed +=
                        patiently(|| engine.swap_entries(&swaps)).await?;
                }
                if !full {
                    break;
                }
                tokio::task::yield_now().await;
            }
            let left = patiently(|| engine.unindexed(None, 1)).await?;
            out.remaining = !left.is_empty();
            if out.indexed > 0 {
                tracing::info!(
                    "persistence: the directory's data-key index caught up \
                     {} entries written before it existed (#623){}",
                    out.indexed,
                    match out.remaining {
                        true => "; more remain for the next pass.",
                        false => "; it is complete.",
                    }
                );
            }
            Ok(out)
        })
    }

    fn reseal_sealed<'a>(
        &'a self,
        ids: &'a [String],
        reseal: Reseal,
        limit: usize,
    ) -> StoreFuture<'a, Resealed> {
        Box::pin(async move {
            let engine = self.engine()?;
            let mut out = Resealed::default();
            let mut budget = limit.max(1);
            // A RETIRED KEY MOSTLY SEALS NOTHING, and looking for it reads a
            // whole table: only one that seals something is looked for.
            let held = patiently(|| engine.values()).await?;
            let holding: Vec<String> = ids
                .iter()
                .filter(|id| held.contains_key(*id))
                .cloned()
                .collect();
            if !holding.is_empty() {
                for column in COLUMNS.iter().filter(|c| !c.count_only) {
                    self.reseal_column(
                        column,
                        &holding,
                        &reseal,
                        &mut budget,
                        &mut out,
                    )
                    .await?;
                }
            }
            if !ids.is_empty() {
                self.reseal_entries(ids, &reseal, &mut budget, &mut out)
                    .await
                    .map_err(|e| {
                        tracing::error!(
                            "{}persistence: the directory could not be read \
                             to re-seal it: {e}",
                            tag(codes::STS_STORE_0073)
                        );
                        e
                    })?;
            }
            out.more = budget == 0;
            Ok(out)
        })
    }
}
