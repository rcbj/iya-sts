// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What this process MINTS, written down (`persistence/persistence_minted.js`):
//! sessions, tokens, codes, artifacts, the replay caches — every store
//! declared with a handle (`StoreSpec::persisted`).
//!
//! * **A write is journalled, not written**: a declared store reports each
//!   key it changed, and a flush reads the store for each — present is an
//!   upsert, absent a delete — so the store is the truth and the journal
//!   only says where to look.
//! * **Every body is SEALED** under the keystore, and so is every NAME
//!   (#222): the `key` column is a keyed digest of handle, realm and name,
//!   and `key_sealed` the name sealed for the restore, which has no name to
//!   start from. A session id is the cookie; a dump must not hold it.
//! * **Two kinds of row the store declares**: a tombstoned store's delete
//!   ENDS the key, so a node holding an old copy cannot bring a session back;
//!   a merging store's row is merged with the stored one under its lock.
//! * **Only what is still worth having is restored** (#333): rows of realms
//!   that exist, not past their own expiry, a short-lived store's row not
//!   older than `persistence.mintedRetention`.
//!
//! * **A `merge: own` store's row another process wrote** (a counter, the
//!   audit ring) is never put into this process's store: it goes to the
//!   fan-in (`fan_in.rs`), which the reporting code sums.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::order::{holding, Placed, Rank};
use sts_core::realm::{self, RealmRegistry};
use sts_core::realm_store::{
    DeclaredHandle, Merge, MergeRow, Retain, StoreHandles,
};
use sts_core::settings::Settings;

use crate::batch::FlushBatch;
use crate::committer::{Committer, Fate, Poison};
use crate::driver::{
    ChangeRow, Driver, MergedRow, MintedDecided, MintedFilter, MintedMerge,
    MintedRow, MintedWrite, PurgeKind,
};
use crate::fan_in::FanIn;
use crate::keystore::DataKeys;
use crate::side::{IndexHooks, SESSIONS_HANDLE};

/// What a flush answers when a value it held can never be stored.
pub const DROPPED: &str = "a value the store can never hold was not stored";
/// What a row's NAME is sealed and digested under.
const NAME_LABEL: &str = "minted-key";
/// What a row's BODY is sealed under.
const BODY_LABEL: &str = "minted-rows";
const EXPIRY_PURGE_BATCH: i64 = 5000;
const EXPIRY_PURGE_MAX_BATCHES: usize = 20;
/// A realm another node is creating may have its minted rows stored before
/// its registry row (a Node process of an older build, a realm marked after
/// the journal was taken); an hour is far longer than the gap.
const ORPHAN_GRACE_MS: i64 = 60 * 60 * 1000;

/// A page read ahead: `(handle, realm, key)` to the row, or `None` for
/// one that is gone.
type Rows = HashMap<Reference, Option<MintedRow>>;

/// Which stored row: `(handle, realm, key)`, the key as its column has it.
type Reference = (String, String, String);

fn reference_of(row: &MintedRow) -> Reference {
    (row.handle.clone(), row.realm.clone(), row.key.clone())
}

/// What one change of the log names here.
struct Named {
    h: Arc<DeclaredHandle>,
    key: String,
    origin: String,
    /// Another process's own row.
    foreign: bool,
    reference: Reference,
}

struct Page {
    /// How often this process had written the store when the page was read:
    /// a row of a page older than that may be one it has replaced since.
    writes: u64,
    rows: Rows,
}

type Journal = BTreeMap<String, BTreeMap<String, BTreeSet<String>>>;

thread_local! {
    // `restoring` for one synchronous step, ON THIS THREAD ONLY. As a flag
    // of the process it silenced every other thread's write while one row
    // was applied, so a session made at that moment was never stored; and
    // two threads that applied at once could each put back what the other
    // had set, which left it on, and nothing journalled, for good.
    static RESTORING: Cell<bool> = const { Cell::new(false) };
}

/// Runs one step whose writes are what the store already holds.
fn restoring<R>(f: impl FnOnce() -> R) -> R {
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            RESTORING.set(self.0);
        }
    }
    let _restore = Restore(RESTORING.replace(true));
    f()
}

/// The journal taken for one flush, and what it comes to.
pub(crate) struct TakenMinted {
    journal: Journal,
    at: u64,
    written: u64,
    deleted: u64,
    unsealable: u64,
    pub(crate) upserts: Vec<MintedWrite>,
    pub(crate) deletes: Vec<MintedWrite>,
}

/// What one key comes to for the store.
pub(crate) enum RowOf {
    Upsert(Box<MintedWrite>),
    Delete(Box<MintedWrite>),
    /// Its name holds a character PostgreSQL cannot store.
    Nul,
    Unsealed,
}

/// The row a merging store writes where another node changed the stored one.
fn merge_of(
    merge_row: MergeRow,
    h: &DeclaredHandle,
    keys: &Arc<DataKeys>,
    hooks: &IndexHooks,
    mine: Json,
    realm: &str,
    key: &str,
) -> MintedMerge {
    let keys = keys.clone();
    let hook = h.spec.expires_at.clone();
    let hooks = hooks.clone();
    let (handle, realm, key) =
        (h.handle.clone(), realm.to_string(), key.to_string());
    Arc::new(move |stored: &str| {
        let Some(text) = keys.open(stored, BODY_LABEL) else {
            tracing::warn!(
                "{}persistence: the \"{}\" row another node wrote will not open here, so this \
                 process's copy is written as it is.",
                tag(codes::STS_STORE_0056),
                handle
            );
            return None;
        };
        let theirs: Json = serde_json::from_str(&text).ok()?;
        let merged = merge_row(&mine, &theirs);
        // THE MERGED RECORD'S EXPIRY IS WHAT IS WRITTEN: the other node may
        // have extended it.
        let expires = hook
            .as_ref()
            .and_then(|f| f(&merged, &key))
            .filter(|n| n.is_finite() && *n > 0.0)
            .map(|n| n.floor() as i64);
        // ...and so are its side-table columns.
        Some(MergedRow {
            body: keys.seal(&merged.to_string(), BODY_LABEL, &realm)?,
            expires_at: expires,
            session_index: hooks
                .index_of
                .as_ref()
                .and_then(|f| f(&keys, &merged)),
            lookups: hooks.lookups(&keys, &handle, &realm, &key, &merged),
            sort_at: hooks.sort_at(&merged, &key),
        })
    })
}

#[derive(Default)]
struct State {
    journal: Journal,
    stopped: bool,
    asked: bool,
    generation: u64,
    committed: u64,
    writes: u64,
    rows_written: u64,
    rows_deleted: u64,
    failures: u64,
    restored: u64,
    dropped_unreadable: u64,
    dropped_unknown: u64,
    foreign_own: u64,
    prefetch_hits: u64,
    last_error: String,
    warned: HashSet<String>,
}

/// Minted persistence for one process.
pub struct Minted {
    handles: Arc<StoreHandles>,
    settings: Arc<Settings>,
    registry: Arc<RealmRegistry>,
    driver: Arc<dyn Driver>,
    /// Whether the mode is product, read when asked.
    product: Arc<dyn Fn() -> bool + Send + Sync>,
    /// Whether several processes coordinate through the store.
    coordinated: bool,
    origin: String,
    state: Mutex<State>,
    flushing: crate::flush_turn::FlushTurn,
    fan_in: Arc<FanIn>,
    prefetched: Mutex<Option<Page>>,
    scheduler: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    /// What each declared store files beside its rows (Node's `indexOf`,
    /// `lookupsOf` and `sortOf`, declared with the store), by handle.
    // realm: holds nothing of a realm.
    index_hooks: std::sync::RwLock<HashMap<String, IndexHooks>>,
    /// The stores declared `restoreExpiring: false` (#883).
    null_expiry: std::sync::RwLock<Vec<String>>,
}

fn b64(text: &str) -> String {
    URL_SAFE_NO_PAD.encode(text.as_bytes())
}

fn unb64(text: &str) -> Option<String> {
    String::from_utf8(URL_SAFE_NO_PAD.decode(text).ok()?).ok()
}

/// `storedKey()`: an `own` store's key carries its origin, both halves
/// base64url and joined with '.', which is not in that alphabet.
fn stored_key(h: &DeclaredHandle, key: &str, origin: &str) -> String {
    if h.spec.merge == Merge::Own {
        format!("{}.{}", b64(key), b64(origin))
    } else {
        key.to_string()
    }
}

/// `splitKey()`: the inverse, `(key, origin)`; a name not in that shape is
/// somebody's real data, restored unqualified.
fn split_key(h: &DeclaredHandle, name: &str) -> (String, String) {
    if h.spec.merge != Merge::Own {
        return (name.to_string(), String::new());
    }
    match name.rfind('.') {
        Some(at) => match (unb64(&name[..at]), unb64(&name[at + 1..])) {
            (Some(k), Some(o)) => (k, o),
            _ => (name.to_string(), String::new()),
        },
        None => (name.to_string(), String::new()),
    }
}

impl Minted {
    pub fn new(
        handles: Arc<StoreHandles>,
        settings: Arc<Settings>,
        registry: Arc<RealmRegistry>,
        driver: Arc<dyn Driver>,
        product: Arc<dyn Fn() -> bool + Send + Sync>,
        coordinated: bool,
        origin: String,
    ) -> Arc<Minted> {
        Arc::new(Minted {
            handles,
            settings,
            registry,
            driver,
            product,
            coordinated,
            origin,
            state: Mutex::new(State::default()),
            flushing: crate::flush_turn::FlushTurn::new(),
            fan_in: Arc::new(FanIn::default()),
            prefetched: Mutex::new(None),
            scheduler: Mutex::new(None),
            // The sign-on session store files its session index (#350)
            // whoever declares it: what `sts_sessions` holds is a property
            // of the store's format, which a Node process reads.
            index_hooks: std::sync::RwLock::new(HashMap::from([(
                SESSIONS_HANDLE.to_string(),
                IndexHooks::sessions(),
            )])),
            null_expiry: std::sync::RwLock::new(Vec::new()),
        })
    }

    /// Declares what a store files beside its rows (`realms.map()`'s
    /// `indexOf`, `lookupsOf`, `sortOf`): its session index, its on-demand
    /// index digests and its sort value.
    #[tracing::instrument(level = "debug", skip(self, hooks))]
    pub fn set_index_hooks(&self, handle: &str, hooks: IndexHooks) {
        self.index_hooks
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(handle.to_string(), hooks);
    }

    fn hooks_for(&self, handle: &str) -> IndexHooks {
        self.index_hooks
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(handle)
            .cloned()
            .unwrap_or_default()
    }

    fn state(&self) -> Placed<MutexGuard<'_, State>> {
        let order = holding(Rank::Minted);
        let held = self.state.lock();
        Placed::new(held.unwrap_or_else(PoisonError::into_inner), order)
    }

    /// Installs what a journalled write calls to ask for a flush.
    pub fn set_scheduler(&self, f: Arc<dyn Fn() + Send + Sync>) {
        *self
            .scheduler
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(f);
    }

    /// `enabled()`: `persistence.minted`, a store that holds minted rows,
    /// and either product mode or several processes that must agree.
    pub fn enabled(&self, keys: &DataKeys) -> bool {
        !self.state().stopped
            && self.driver.mints()
            && self.settings.value_of("persistence.minted").as_bool()
            && ((self.product)() || (self.coordinated && keys.sealed()))
    }

    /// `note()`: one write a declared store reported. `key` is `None` for a
    /// whole-store write, journalled as the empty key.
    pub fn note(&self, handle: &str, realm: &str, key: Option<&str>) {
        let ask = {
            if RESTORING.get() {
                return;
            }
            let mut st = self.state();
            if st.stopped {
                return;
            }
            st.journal
                .entry(handle.to_string())
                .or_default()
                .entry(realm.to_string())
                .or_default()
                .insert(key.unwrap_or("").to_string());
            st.generation += 1;
            let ask = !st.asked;
            st.asked = true;
            ask
        };
        if ask {
            let scheduler = self
                .scheduler
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone();
            match scheduler {
                Some(f) => f(),
                None => self.state().asked = false,
            }
        }
    }

    /// Whether anything is journalled and not yet written.
    pub fn dirty(&self) -> bool {
        !self.state().journal.is_empty()
    }

    /// The journal's generation: it moves with every noted write.
    // Hot path (twice per request): no span.
    pub fn generation(&self) -> u64 {
        self.state().generation
    }

    /// Whether a write noted so far is not yet committed: journalled, or
    /// taken by a flush still running.
    // Hot path (once per answered request): no span.
    pub fn pending(&self) -> bool {
        let st = self.state();
        !st.journal.is_empty() || st.committed < st.generation
    }

    /// `keyColumnOf()`: the keyed digest a name is filed under, or the name
    /// where no digest key is held.
    fn key_column_of(
        keys: &DataKeys,
        handle: &str,
        realm: &str,
        name: &str,
    ) -> String {
        keys.keyed_digest(
            NAME_LABEL,
            &format!("{}\n{}\n{}", handle, realm, name),
        )
        .unwrap_or_else(|| name.to_string())
    }

    /// `columnsFor()`: `(key, key_sealed)`.
    fn columns_for(
        keys: &DataKeys,
        handle: &str,
        realm: &str,
        name: &str,
    ) -> (String, String) {
        let digest = Minted::key_column_of(keys, handle, realm, name);
        if digest == name {
            return (name.to_string(), String::new());
        }
        match keys.seal(name, NAME_LABEL, realm) {
            Some(sealed) => (digest, sealed),
            None => (name.to_string(), String::new()),
        }
    }

    /// `nameOfRow()`: the sealed name opened, or the key where there is
    /// none; `None` when it will not open.
    fn name_of_row(keys: &DataKeys, row: &MintedRow) -> Option<String> {
        if row.key_sealed.is_empty() {
            Some(row.key.clone())
        } else {
            keys.open(&row.key_sealed, NAME_LABEL)
        }
    }

    /// `expiryOf()`: the store's own answer, run in the row's realm.
    fn expiry_of(
        &self,
        h: &DeclaredHandle,
        value: &Json,
        key: &str,
        realm: &str,
    ) -> Option<i64> {
        let hook = h.spec.expires_at.clone()?;
        let in_realm = self
            .registry
            .get(if realm.is_empty() {
                realm::DEFAULT_ID
            } else {
                realm
            })
            .unwrap_or_else(|| Arc::new(realm::Realm::default_realm()));
        let at = realm::run_sync(in_realm, || hook(value, key))?;
        (at.is_finite() && at > 0.0).then_some(at.floor() as i64)
    }

    /// `flush()` of the minted rows alone, one at a time: what a stop
    /// writes last. A flush of the process takes them with the other parts
    /// (`Persistence::flush()`), in one transaction.
    pub async fn flush(&self, keys: &Arc<DataKeys>) -> Result<bool, String> {
        self.flushing.run(|| self.flush_now(keys)).await
    }

    // Hot path (every health answer): no span.
    pub(crate) fn stands_still(
        &self,
    ) -> Option<crate::flush_turn::StandsStill> {
        self.flushing.stands_still()
    }

    /// This process's turn to take the journal, held until what was taken is
    /// settled or given back.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn turn(&self) -> tokio::sync::MutexGuard<'_, impl Sized> {
        self.flushing.hold().await
    }

    async fn flush_now(&self, keys: &Arc<DataKeys>) -> Result<bool, String> {
        let Some(mut taken) = self.take(keys)? else {
            return Ok(false);
        };
        // The data keys first: nothing is stored before the keys it was
        // sealed under.
        if let Err(why) = keys.settle().await {
            self.give_back(taken, &why);
            return Err(why);
        }
        let batch = FlushBatch {
            upserts: std::mem::take(&mut taken.upserts),
            deletes: std::mem::take(&mut taken.deletes),
            ..FlushBatch::default()
        };
        let committer = Committer::new(self.driver.clone());
        match committer.commit(batch, Poison::Drop).await {
            Fate::Stored(answer) => {
                self.settled(keys, taken, answer.minted, 0);
                Ok(true)
            }
            Fate::Partly(answer, dropped) => {
                self.settled(keys, taken, answer.minted, dropped.len() as u64);
                Err(DROPPED.to_string())
            }
            Fate::Refused(e) | Fate::NotStored(e) | Fate::InDoubt(e) => {
                self.give_back(taken, &e.message);
                Err(e.message)
            }
        }
    }

    /// Every journalled key taken, and the row each comes to, sealed or
    /// deleted; `None` when there is nothing to write. Holds
    /// [`Minted::turn`].
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn take(
        &self,
        keys: &Arc<DataKeys>,
    ) -> Result<Option<TakenMinted>, String> {
        if !self.enabled(keys) {
            let mut st = self.state();
            st.journal.clear();
            st.asked = false;
            st.committed = st.generation;
            return Ok(None);
        }
        if !keys.sealed() {
            let mut st = self.state();
            st.journal.clear();
            st.asked = false;
            st.committed = st.generation;
            st.last_error =
                "no key-encryption key is available, so nothing minted can be sealed".to_string();
            tracing::error!(
                "{}persistence: {}. Minted state is not being written down.",
                tag(codes::STS_STORE_0018),
                st.last_error
            );
            return Err(st.last_error.clone());
        }
        let (journal, at) = {
            let mut st = self.state();
            st.asked = false;
            (std::mem::take(&mut st.journal), st.generation)
        };
        let mut upserts: Vec<MintedWrite> = Vec::new();
        let mut deletes: Vec<MintedWrite> = Vec::new();
        let mut unsealable = 0;
        for (handle, by_realm) in &journal {
            let Some(h) = self.handles.handle_for(handle) else {
                tracing::error!(
                    "{}persistence: \"{}\" reported a write and is not a declared store. Its rows cannot be \
                     written.",
                    tag(codes::STS_STORE_0019),
                    handle
                );
                continue;
            };
            for (realm, journalled) in by_realm {
                for key in journalled {
                    let value = h.access.read(realm, key);
                    match self.row_of(keys, &h, realm, key, value) {
                        RowOf::Upsert(row) => upserts.push(*row),
                        RowOf::Delete(row) => deletes.push(*row),
                        RowOf::Nul => {}
                        RowOf::Unsealed => unsealable += 1,
                    }
                }
            }
        }
        if upserts.is_empty() && deletes.is_empty() {
            let mut st = self.state();
            st.committed = st.committed.max(at);
            return Ok(None);
        }
        Ok(Some(TakenMinted {
            journal,
            at,
            written: upserts.len() as u64,
            deleted: deletes.len() as u64,
            unsealable,
            upserts,
            deletes,
        }))
    }

    /// What one key of a declared store comes to as a row, sealed, or a
    /// delete where it holds nothing (`value` is `None`).
    // Hot path (every row a flush or a unit writes): no span.
    pub(crate) fn row_of(
        &self,
        keys: &Arc<DataKeys>,
        h: &DeclaredHandle,
        realm: &str,
        key: &str,
        value: Option<Json>,
    ) -> RowOf {
        let handle = &h.handle;
        if key.contains('\0') || realm.contains('\0') {
            if self.state().warned.insert(format!("nul:{}", handle)) {
                tracing::error!(
                    "{}persistence: \"{}\" journalled a key holding a NUL character; PostgreSQL cannot \
                     store it, so that row is kept in memory only. Said once per store.",
                    tag(codes::STS_STORE_0063),
                    handle
                );
            }
            return RowOf::Nul;
        }
        let name = stored_key(h, key, &self.origin);
        let (column, sealed_name) =
            Minted::columns_for(keys, handle, realm, &name);
        let hooks = self.hooks_for(handle);
        let Some(value) = value else {
            return RowOf::Delete(Box::new(MintedWrite {
                handle: handle.clone(),
                realm: realm.to_string(),
                key: column,
                key_sealed: sealed_name,
                journal_key: key.to_string(),
                body: String::new(),
                expires_at: None,
                own: h.spec.merge == Merge::Own,
                tombstone: h.spec.tombstone,
                merge: None,
                session_index: None,
                lookups: None,
                sort_at: None,
                indexed: hooks.indexed(),
            }));
        };
        // Of the plaintext about to be sealed, not of the ciphertext
        // (`indexColumns()`, `indexKeysFor()`).
        let session_index =
            hooks.index_of.as_ref().and_then(|f| f(keys, &value));
        let lookups = hooks.lookups(keys, handle, realm, key, &value);
        let sort_at = hooks.sort_at(&value, key);
        let Some(body) = keys.seal(&value.to_string(), BODY_LABEL, realm)
        else {
            return RowOf::Unsealed;
        };
        let expires_at = self.expiry_of(h, &value, key, realm);
        let merge = h.spec.merge_row.clone().map(|merge_row| {
            merge_of(merge_row, h, keys, &hooks, value, realm, key)
        });
        RowOf::Upsert(Box::new(MintedWrite {
            handle: handle.clone(),
            realm: realm.to_string(),
            key: column,
            key_sealed: sealed_name,
            journal_key: key.to_string(),
            body,
            expires_at,
            own: h.spec.merge == Merge::Own,
            tombstone: h.spec.tombstone,
            merge,
            session_index,
            lookups,
            sort_at,
            indexed: hooks.indexed(),
        }))
    }

    /// Whether rows are written at all here and can be sealed: a unit's go
    /// with its transaction only then.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn seals(&self, keys: &DataKeys) -> bool {
        self.enabled(keys) && keys.sealed()
    }

    /// The store of a handle.
    // Hot path (every part of a unit): no span.
    pub(crate) fn declared(&self, handle: &str) -> Option<Arc<DeclaredHandle>> {
        self.handles.handle_for(handle)
    }

    /// A stored body, opened.
    // Hot path (a row the store merged): no span.
    pub(crate) fn opened(&self, keys: &DataKeys, body: &str) -> Option<Json> {
        serde_json::from_str(&keys.open(body, BODY_LABEL)?).ok()
    }

    /// Counts what a unit's transaction stored.
    // Hot path (every unit): no span.
    pub(crate) fn count_stored(&self, written: usize, deleted: usize) {
        if written + deleted == 0 {
            return;
        }
        let mut st = self.state();
        st.writes += 1;
        st.rows_written += written as u64;
        st.rows_deleted += deleted as u64;
    }

    /// What was taken is stored, but for `dropped` rows the store can never
    /// hold, which are not journalled again: they would fail again.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn settled(
        &self,
        keys: &DataKeys,
        taken: TakenMinted,
        decided: MintedDecided,
        dropped: u64,
    ) {
        {
            let mut st = self.state();
            st.committed = st.committed.max(taken.at);
            st.writes += 1;
            st.rows_written += taken.written.saturating_sub(dropped);
            st.rows_deleted += taken.deleted;
            st.last_error.clear();
        }
        self.settle_decided(keys, decided);
        if taken.unsealable > 0 {
            tracing::warn!(
                "persistence: {} minted row(s) could not be sealed and were not written.",
                taken.unsealable
            );
        }
    }

    /// What was taken was not stored: every key is journalled again.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn give_back(&self, taken: TakenMinted, why: &str) {
        let mut st = self.state();
        for (handle, by_realm) in taken.journal {
            for (realm, journalled) in by_realm {
                st.journal
                    .entry(handle.clone())
                    .or_default()
                    .entry(realm)
                    .or_default()
                    .extend(journalled);
            }
        }
        st.generation += 1;
        st.failures += 1;
        st.last_error = why.to_string();
        tracing::error!(
            "{}persistence: minted state could not be written: {}. It is retried at the next flush.",
            tag(codes::STS_STORE_0021),
            why
        );
    }

    /// `settleDecided()`: a row a tombstone refused is ended here too; a
    /// merged row is applied unless this process changed it again since.
    fn settle_decided(&self, keys: &DataKeys, decided: MintedDecided) {
        for (handle, realm, key) in decided.refused {
            let Some(h) = self.handles.handle_for(&handle) else {
                continue;
            };
            tracing::info!(
                "{}persistence: a \"{}\" row was not written back: another node ended it. Dropped here too.",
                tag(codes::STS_STORE_0054),
                handle
            );
            if let Some(set) = self
                .state()
                .journal
                .get_mut(&handle)
                .and_then(|r| r.get_mut(&realm))
            {
                set.remove(&key);
            }
            self.apply_locally(&h, &realm, &key, None);
        }
        for (handle, realm, key, body) in decided.merged {
            let Some(h) = self.handles.handle_for(&handle) else {
                continue;
            };
            let Some(value) = self.opened(keys, &body) else {
                continue;
            };
            restoring(|| {
                h.access.decide(&realm, &key, &mut |held| {
                    // What is held already is not written again: a row is
                    // compared by identity, and an operation that is under
                    // way with it would be refused for nothing.
                    let as_it_is = held == Some(&value)
                        || self.journalled(&handle, &realm, &key);
                    (!as_it_is).then(|| Some(value.clone()))
                })
            });
        }
    }

    /// Another node's row, or its removal, over what is held here.
    ///
    /// A WRITE MADE HERE AND NOT STORED YET IS NOT UNDONE BY IT. The row was
    /// read a moment ago, so whether the key is journalled is asked under
    /// the lock its writes are made and journalled under. What is kept is
    /// what the store will come to when that write reaches it: a store that
    /// merges merges here too, a row a tombstone ended stays ended, and
    /// otherwise the write made here is the later one.
    fn take_in(
        &self,
        h: &DeclaredHandle,
        realm: &str,
        key: &str,
        theirs: Option<Json>,
    ) {
        restoring(|| {
            h.access.decide(realm, key, &mut |held| {
                if !self.journalled(&h.handle, realm, key) {
                    return Some(theirs.clone());
                }
                match (&theirs, held, &h.spec.merge_row) {
                    (None, _, _) if h.spec.tombstone => Some(None),
                    (Some(theirs), Some(mine), Some(merge)) => {
                        Some(Some(merge(mine, theirs)))
                    }
                    _ => None,
                }
            })
        });
    }

    /// Writes into a store without journalling it.
    fn apply_locally(
        &self,
        h: &DeclaredHandle,
        realm: &str,
        key: &str,
        value: Option<Json>,
    ) {
        restoring(|| match value {
            Some(v) => h.access.restore(realm, key, v),
            None => h.access.remove(realm, key),
        });
    }

    /// `restoreFilter()`.
    fn restore_filter(&self, now_ms: i64) -> MintedFilter {
        let mut realms: Vec<String> =
            vec![String::new(), realm::DEFAULT_ID.to_string()];
        for one in self.registry.list() {
            if !realms.contains(&one.id) {
                realms.push(one.id.clone());
            }
        }
        let retention = self
            .settings
            .value_of("persistence.mintedRetention")
            .as_int()
            .max(0);
        MintedFilter {
            realms,
            now_ms,
            stale_before: if retention > 0 { now_ms - retention } else { 0 },
            age_handles: self
                .handles
                .handles()
                .iter()
                .filter(|h| h.spec.retain == Retain::Age)
                .map(|h| h.handle.clone())
                .collect(),
            null_expiry_handles: self.null_expiry_only(),
        }
    }

    /// Declares a store `restoreExpiring: false` (#883, `realms.map()`): a
    /// start reads its rows whose `expires_at` is NULL — the operational
    /// ones, a leader, a queued or running run — and leaves its expiring
    /// rows, finished history, in the table until the expiry purge, never
    /// opened into this process. `scheduler.runs` is the store that says so.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn set_restore_expiring(&self, handle: &str, restore: bool) {
        let mut held = self
            .null_expiry
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        held.retain(|h| h != handle);
        if !restore {
            held.push(handle.to_string());
        }
    }

    /// `journalled()`: whether a store's key waits to be written — asked
    /// before a held copy is dropped (`realms.map()`'s `dropHeld()`), since
    /// that absence would be written as a delete.
    // Hot path (every finished run the scheduler releases): no span.
    pub fn journalled(&self, handle: &str, realm: &str, key: &str) -> bool {
        self.state()
            .journal
            .get(handle)
            .and_then(|by_realm| by_realm.get(realm))
            .is_some_and(|keys| keys.contains(key))
    }

    /// `onDemandReadMany()`: the rows of `names` in one realm of one store,
    /// read in one round trip and opened, by name. A name with no row (or a
    /// tombstone, which is not a row) is absent from the answer, and so is a
    /// row that will not open — what Node's `openedBody()` leaves out. A
    /// store nothing declares is "no batched read", as Node rejects.
    #[tracing::instrument(level = "debug", skip(self, keys, names))]
    pub async fn read_many(
        &self,
        keys: &DataKeys,
        handle: &str,
        realm: &str,
        names: &[String],
    ) -> Result<HashMap<String, Json>, String> {
        let Some(h) = self.handles.handle_for(handle) else {
            return Err("no batched read".to_string());
        };
        let realm = sts_core::realm_store::partition_id(realm);
        let mut by_column: HashMap<String, String> = HashMap::new();
        let refs: Vec<(String, String, String)> = names
            .iter()
            .map(|name| {
                let column = Minted::key_column_of(
                    keys,
                    handle,
                    realm,
                    &stored_key(&h, name, &self.origin),
                );
                by_column.insert(column.clone(), name.clone());
                (handle.to_string(), realm.to_string(), column)
            })
            .collect();
        if refs.is_empty() {
            return Ok(HashMap::new());
        }
        let rows = self
            .driver
            .read_minted_many(refs)
            .await
            .map_err(|e| e.to_string())?;
        let mut out = HashMap::new();
        for row in rows {
            let Some(name) = by_column.get(&row.key) else {
                continue;
            };
            let Some(text) = keys.open(&row.body, BODY_LABEL) else {
                continue;
            };
            if let Ok(value) = serde_json::from_str::<Json>(&text) {
                out.insert(name.clone(), value);
            }
        }
        Ok(out)
    }

    /// `onDemandNewestAsync()` (#820): the newest live rows of a store in
    /// one realm, highest sort value first, as `(key, value)` — the name
    /// opened and split as `openedRows(handle, rows, true)` splits it, the
    /// body opened; a row whose name or body will not open is passed over.
    /// A store that declares no sort value has no sort rows, so its empty
    /// answer would read as a store with no rows: it is refused instead,
    /// and the caller says the list was not read.
    #[tracing::instrument(level = "debug", skip(self, keys))]
    pub async fn newest(
        &self,
        keys: &DataKeys,
        handle: &str,
        realm: &str,
        limit: i64,
    ) -> Result<Vec<(String, Json)>, String> {
        if self.hooks_for(handle).sort_of.is_none() {
            return Err(format!(
                "persistence: \"{}\" declares no sortBy, so its newest rows \
                 cannot be asked for",
                handle
            ));
        }
        let Some(h) = self.handles.handle_for(handle) else {
            return Err(format!("persistence: \"{}\" is not declared", handle));
        };
        let realm = sts_core::realm_store::partition_id(realm);
        let rows = self
            .driver
            .read_minted_newest(
                handle,
                realm,
                sts_core::time::now_ms_f64() as i64,
                limit,
            )
            .await
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for row in rows {
            let Some(name) = Minted::name_of_row(keys, &row) else {
                continue;
            };
            let Some(text) = keys.open(&row.body, BODY_LABEL) else {
                continue;
            };
            let Ok(value) = serde_json::from_str::<Json>(&text) else {
                continue;
            };
            out.push((split_key(&h, &name).0, value));
        }
        Ok(out)
    }

    /// `nullExpiryOnly()`.
    fn null_expiry_only(&self) -> Vec<String> {
        self.null_expiry
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// `restore()`: the stored rows put back into the stores, once, at the
    /// start. A key generated for this run cannot open an earlier run's
    /// rows, so those are cleared instead.
    pub async fn restore(&self, keys: &Arc<DataKeys>) -> Result<u64, String> {
        if !self.enabled(keys) {
            return Ok(0);
        }
        if !keys.sealed() {
            return Err(format!(
                "{}minted state is persisted (persistence.minted) but no key-encryption key is available to open \
                 it. The stored sessions, tokens, codes and artifacts cannot be read.",
                tag(codes::STS_STORE_0022)
            ));
        }
        let now = sts_core::time::now_ms_f64() as i64;
        if !keys.stores_deks() {
            let removed = match self.driver.purge_minted(now).await {
                Ok(n) => n,
                Err(e) => {
                    tracing::warn!(
                        "{}persistence: an earlier run's minted rows could not be cleared: {}. They are unreadable \
                         and will be swept by persistence.mintedRetention.",
                        tag(codes::STS_STORE_0023),
                        e
                    );
                    0
                }
            };
            tracing::info!(
                "persistence: {} minted row(s) from an earlier run were cleared. This run seals under a key of its \
                 own, so nothing it finds here is readable and nothing is restored.",
                removed
            );
            return Ok(0);
        }
        let filter = self.restore_filter(now);
        // An expiring row of a store that asked not to restore one (#883),
        // dropped here as well as in the query: a driver that does not know
        // the clause still cannot admit it. A row with no expiry is kept.
        let null_expiry: HashSet<String> =
            filter.null_expiry_handles.iter().cloned().collect();
        let partitions = filter.realms.len();
        let rows = self.driver.load_minted(filter).await.map_err(|e| {
            format!(
                "{}the minted state in the store could not be read: {}",
                tag(codes::STS_STORE_0026),
                e
            )
        })?;
        let (mut restored, mut unreadable, mut unknown, mut foreign) =
            (0u64, 0u64, 0u64, 0u64);
        let mut stale: BTreeSet<String> = BTreeSet::new();
        for row in rows {
            if null_expiry.contains(&row.handle) && row.expires_at.is_some() {
                continue;
            }
            let Some(h) = self.handles.handle_for(&row.handle) else {
                unknown += 1;
                stale.insert(row.handle);
                continue;
            };
            let value = keys
                .open(&row.body, BODY_LABEL)
                .and_then(|t| serde_json::from_str::<Json>(&t).ok());
            let (Some(value), Some(name)) =
                (value, Minted::name_of_row(keys, &row))
            else {
                unreadable += 1;
                continue;
            };
            let (key, origin) = split_key(&h, &name);
            if h.spec.merge == Merge::Own
                && !origin.is_empty()
                && origin != self.origin
            {
                self.fan_in.contribute(
                    &row.handle,
                    &row.realm,
                    &key,
                    &origin,
                    Some(value),
                );
                foreign += 1;
                continue;
            }
            restoring(|| h.access.restore(&row.realm, &key, value));
            restored += 1;
        }
        {
            let mut st = self.state();
            st.restored = restored;
            st.dropped_unreadable = unreadable;
            st.dropped_unknown = unknown;
            st.foreign_own = foreign;
        }
        if !stale.is_empty() {
            tracing::info!(
                "persistence: {} minted row(s) belong to handle(s) nothing in this build declares ({}). They were \
                 left alone rather than deleted: a row this build does not understand is usually an older or newer \
                 build's.",
                unknown,
                stale.into_iter().collect::<Vec<_>>().join(", ")
            );
        }
        tracing::info!(
            "persistence: {} minted row(s) restored across {} declared store(s) and {} realm partition(s){}.",
            restored,
            self.handles.handles().len(),
            partitions,
            if unreadable > 0 {
                format!(
                    ", {} unreadable (written under a different key-encryption key?)",
                    unreadable
                )
            } else {
                String::new()
            }
        );
        if self.dirty() {
            if let Some(f) = self
                .scheduler
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
            {
                f();
            }
        }
        Ok(restored)
    }

    /// `applyChange()`: one minted row another process committed, read and
    /// put into its store — or removed, when it is gone (a delete).
    /// A change-log key's `(handle, name)`: base64url of the handle, '.',
    /// and the name sealed (it holds '$', which base64url does not) or in
    /// base64url.
    fn parse_change(keys: &DataKeys, key: &str) -> Option<(String, String)> {
        let at = key.find('.')?;
        let half = &key[at + 1..];
        let name = if half.contains('$') {
            keys.open(half, NAME_LABEL)?
        } else {
            unb64(half)?
        };
        Some((unb64(&key[..at])?, name))
    }

    /// `prefetch()`: every minted row a page of changes names, read in ONE
    /// round trip before any is applied — minted changes are most of the
    /// log, and one query each made a catch-up seconds long. The page's
    /// working set, never a cache: [`Minted::end_prefetch`] clears it, since
    /// a row held past its page is one this process believes without being
    /// told it is still there. A failed read leaves the applier reading per
    /// row, as it would without this.
    pub async fn prefetch(
        &self,
        keys: &DataKeys,
        changes: &[&ChangeRow],
    ) -> usize {
        let mut refs: Vec<Reference> = Vec::new();
        for change in changes {
            if change.kind != "minted" && change.kind != "minted-own" {
                continue;
            }
            let Some((handle, name)) = Minted::parse_change(keys, &change.key)
            else {
                continue;
            };
            let column =
                Minted::key_column_of(keys, &handle, &change.realm, &name);
            let reference = (handle, change.realm.clone(), column);
            if !refs.contains(&reference) {
                refs.push(reference);
            }
        }
        if refs.is_empty() {
            return 0;
        }
        let asked = refs.len();
        let writes = self.state().writes;
        match self.driver.read_minted_many(refs.clone()).await {
            Ok(rows) => {
                // Every reference asked is answered: found, or gone (a
                // delete), which the applier must not read again for.
                let mut page: Rows =
                    refs.into_iter().map(|r| (r, None)).collect();
                for row in rows {
                    page.insert(reference_of(&row), Some(row));
                }
                *self
                    .prefetched
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) =
                    Some(Page { writes, rows: page });
                asked
            }
            Err(e) => {
                tracing::warn!(
                    "persistence: a page of minted changes could not be read in one round trip ({}); each is read \
                     on its own.",
                    e
                );
                0
            }
        }
    }

    /// Clears the page [`Minted::prefetch`] read.
    pub fn end_prefetch(&self) {
        *self
            .prefetched
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
    }

    /// Applies what other processes changed: an answer for each change, in
    /// their order. ONE TURN AND AT THE MOST ONE QUESTION OF THE STORE FOR
    /// ALL OF THEM, so the caller bounds how many it gives.
    // Hot path (every run of a page of the log): no span.
    pub async fn apply_changes(
        &self,
        keys: &DataKeys,
        changes: &[&ChangeRow],
    ) -> Vec<Result<bool, String>> {
        let named: Vec<Option<Named>> =
            changes.iter().map(|c| self.named(keys, c)).collect();
        if named.iter().all(Option::is_none) {
            return vec![Ok(false); changes.len()];
        }
        // NO FLUSH OF THIS PROCESS FROM THE READ TO THE WRITE: one that
        // stored a newer row in between had its journal emptied, and the
        // older row read before it would be put over it.
        let _turn = self.turn().await;
        let rows = self.rows_of(named.iter().flatten()).await;
        let mut answers = Vec::with_capacity(named.len());
        for one in &named {
            answers.push(match one {
                None => Ok(false),
                Some(one) => match rows.get(&one.reference) {
                    Some(Ok(row)) => Ok(self.take_change(keys, one, row)),
                    Some(Err(e)) => Err(e.clone()),
                    None => Err("the row was not asked for".to_string()),
                },
            });
        }
        answers
    }

    /// The rows as they are stored now, under the turn: of the page read
    /// ahead, where this process has written nothing since, and otherwise
    /// asked for again, all at once. A question that fails is asked again
    /// for each by itself, so no row fails for another's sake.
    async fn rows_of<'n>(
        &self,
        named: impl Iterator<Item = &'n Named>,
    ) -> HashMap<Reference, Result<Option<MintedRow>, String>> {
        let writes = self.state().writes;
        let mut rows = HashMap::new();
        let mut ask: Vec<Reference> = Vec::new();
        let mut hits = 0;
        {
            let page = self
                .prefetched
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let page = page.as_ref().filter(|page| page.writes == writes);
            for one in named {
                let held = page.and_then(|page| page.rows.get(&one.reference));
                if let Some(row) = held {
                    hits += 1;
                    rows.insert(one.reference.clone(), Ok(row.clone()));
                } else if !ask.contains(&one.reference) {
                    ask.push(one.reference.clone());
                }
            }
        }
        self.state().prefetch_hits += hits;
        if ask.is_empty() {
            return rows;
        }
        match self.driver.read_minted_many(ask.clone()).await {
            Ok(found) => {
                rows.extend(ask.into_iter().map(|r| (r, Ok(None))));
                for row in found {
                    rows.insert(reference_of(&row), Ok(Some(row)));
                }
            }
            Err(e) if ask.len() == 1 => {
                let failed = |r| (r, Err(e.to_string()));
                rows.extend(ask.into_iter().map(failed));
            }
            Err(e) => {
                tracing::warn!(
                    "persistence: {} minted changes could not be read in one \
                     round trip ({}); each is read on its own.",
                    ask.len(),
                    e
                );
                for one in ask {
                    let read =
                        self.driver.read_minted_many(vec![one.clone()]).await;
                    let read = read
                        .map(|found| found.into_iter().next())
                        .map_err(|e| e.to_string());
                    rows.insert(one, read);
                }
            }
        }
        rows
    }

    /// What a change names here; `None` for one that is skipped.
    fn named(&self, keys: &DataKeys, change: &ChangeRow) -> Option<Named> {
        if !change.key.contains('.') {
            tracing::error!(
                "{}persistence: a minted change names \"{}\", which carries no handle. Skipped.",
                tag(codes::STS_STORE_0014),
                change.key
            );
            return None;
        }
        let Some((handle, name)) = Minted::parse_change(keys, &change.key)
        else {
            tracing::error!(
                "{}persistence: a minted change names \"{}\", which is not the shape the change log is written \
                 in. Skipped.",
                tag(codes::STS_STORE_0014),
                change.key
            );
            return None;
        };
        let h = self.handles.handle_for(&handle)?;
        let (key, origin) = split_key(&h, &name);
        // Another process's own row goes to the fan-in, never the store.
        let foreign = h.spec.merge == Merge::Own
            && !origin.is_empty()
            && origin != self.origin;
        let column = Minted::key_column_of(keys, &handle, &change.realm, &name);
        Some(Named {
            h,
            key,
            origin,
            foreign,
            reference: (handle, change.realm.clone(), column),
        })
    }

    /// One change taken in as the store holds it, `None` where it is gone.
    /// Under the turn its row was read in. Whether it was taken.
    fn take_change(
        &self,
        keys: &DataKeys,
        one: &Named,
        row: &Option<MintedRow>,
    ) -> bool {
        let (handle, realm, _) = &one.reference;
        let value = match row {
            None => None,
            Some(row) => {
                let Some(text) = keys.open(&row.body, BODY_LABEL) else {
                    tracing::warn!(
                        "{}persistence: another process's \"{}\" row will not open under this key-encryption key. Skipped.",
                        tag(codes::STS_STORE_0016),
                        handle
                    );
                    return false;
                };
                let Ok(value) = serde_json::from_str::<Json>(&text) else {
                    tracing::warn!(
                        "{}persistence: another process's \"{}\" row opened and is not JSON. Skipped.",
                        tag(codes::STS_STORE_0017),
                        handle
                    );
                    return false;
                };
                Some(value)
            }
        };
        if one.foreign {
            self.fan_in
                .contribute(handle, realm, &one.key, &one.origin, value);
        } else {
            self.take_in(&one.h, realm, &one.key, value);
        }
        true
    }

    /// What every other process contributed to the `merge: own` stores.
    pub fn fan_in(&self) -> &Arc<FanIn> {
        &self.fan_in
    }

    fn retention_ms(&self) -> i64 {
        self.settings
            .value_of("persistence.mintedRetention")
            .as_int()
            .max(0)
    }

    /// Whether the tombstone sweep has anything to do here, or why not.
    pub fn tombstone_sweep_off(&self) -> String {
        if !self.driver.mints() {
            "this store keeps no tombstones".to_string()
        } else if self.retention_ms() == 0 {
            "the minted-row retention is 0".to_string()
        } else {
            String::new()
        }
    }

    /// `persistence.tombstone-purge`: the tombstones of ended rows older than
    /// `persistence.mintedRetention`.
    pub async fn sweep_tombstones(&self, now_ms: i64) -> Result<u64, String> {
        let removed = self
            .driver
            .purge_tombstones(now_ms - self.retention_ms())
            .await
            .map_err(|e| {
                tracing::warn!(
                    "{}persistence: sweeping expired tombstones failed: {}.",
                    tag(codes::STS_STORE_0055),
                    e
                );
                e.to_string()
            })?;
        if removed > 0 {
            tracing::info!(
                "persistence: {} expired tombstone(s) of ended minted rows swept.",
                removed
            );
        }
        Ok(removed)
    }

    /// One kind, batch after batch until one comes back short or the bound
    /// is reached: `(removed, more)`.
    async fn purge_kind(&self, kind: PurgeKind) -> Result<(u64, bool), String> {
        let mut removed = 0;
        for _ in 0..EXPIRY_PURGE_MAX_BATCHES {
            let n = self
                .driver
                .purge_expired_minted(kind.clone(), EXPIRY_PURGE_BATCH)
                .await
                .map_err(|e| e.to_string())?;
            removed += n;
            if (n as i64) < EXPIRY_PURGE_BATCH {
                return Ok((removed, false));
            }
        }
        Ok((removed, true))
    }

    /// `persistence.minted-expiry-purge` (#333): the rows no restore will
    /// read again — expired, of a realm no longer defined (written over an
    /// hour ago), a short-lived store's stale row — in bounded batches.
    pub async fn purge_expired(&self, now_ms: i64) -> Result<Json, String> {
        let run = async {
            let (expired, m1) =
                self.purge_kind(PurgeKind::Expired { now_ms }).await?;
            let (orphaned, m2) = self
                .purge_kind(PurgeKind::Orphan {
                    default_realm: realm::DEFAULT_ID.to_string(),
                    before_ms: now_ms - ORPHAN_GRACE_MS,
                })
                .await?;
            let retention = self.retention_ms();
            let (stale, m3) = if retention > 0 {
                self.purge_kind(PurgeKind::Stale {
                    handles: self.restore_filter(now_ms).age_handles,
                    before_ms: now_ms - retention,
                })
                .await?
            } else {
                (0, false)
            };
            Ok::<_, String>((expired, orphaned, stale, m1 || m2 || m3))
        };
        let (expired, orphaned, stale, more) = run.await.map_err(|e| {
            tracing::warn!(
                "{}persistence: purging expired minted rows failed: {}. A start skips them anyway; the next run \
                 tries again.",
                tag(codes::STS_STORE_0065),
                e
            );
            e
        })?;
        let total = expired + orphaned + stale;
        if total > 0 {
            tracing::info!(
                "persistence: {} minted row(s) purged from the store — {} expired, {} of realms no longer defined, \
                 {} short-lived and older than persistence.mintedRetention{}.",
                total,
                expired,
                orphaned,
                stale,
                if more { "; more remain for the next run" } else { "" }
            );
        }
        Ok(
            json!({ "expired": expired, "orphaned": orphaned, "stale": stale, "more": more }),
        )
    }

    /// Writes what is journalled and stops journalling.
    pub async fn stop(&self, keys: &Arc<DataKeys>) -> Result<bool, String> {
        let out = self.flush(keys).await;
        self.state().stopped = true;
        out
    }

    /// What `/admin/database` reports of minted state.
    pub fn status(&self) -> Json {
        let st = self.state();
        json!({ "pending": st.journal.values().flat_map(|r| r.values()).map(BTreeSet::len).sum::<usize>(),
                "generation": st.generation, "committed": st.committed, "writes": st.writes,
                "rowsWritten": st.rows_written, "rowsDeleted": st.rows_deleted, "failures": st.failures,
                "restored": st.restored, "droppedUnreadable": st.dropped_unreadable,
                "droppedUnknown": st.dropped_unknown, "contributedOnRestore": st.foreign_own, "prefetchHits": st.prefetch_hits,
                "otherProcesses": self.fan_in.origins().len(),
                "lastError": st.last_error })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // tests

    use sts_core::mode::Mode;
    use sts_core::realm::SettingsEnvironment;
    use sts_core::realm_lifecycle::RealmLifecycle;
    use sts_core::realm_store::{RealmMap, StoreSpec};

    use super::*;

    /// A row another process wrote is put into a store without being
    /// journalled, and what another thread writes at that moment is
    /// journalled all the same. The suppression was a flag of the process:
    /// that write was lost, and two threads that applied at once could leave
    /// the flag on for good.
    #[test]
    fn applying_a_row_silences_no_other_thread() {
        let settings = Arc::new(Settings::new(json!({}), HashMap::new()));
        let registry = Arc::new(RealmRegistry::new(Arc::new(
            SettingsEnvironment::new(settings.clone(), Vec::new()),
        )));
        let lifecycle = RealmLifecycle::new(
            registry.clone(),
            settings.clone(),
            Arc::new(Mode::new(settings.clone())),
        );
        let handles = StoreHandles::new();
        let map: RealmMap<Json> =
            RealmMap::new(&lifecycle, &handles, StoreSpec::persisted("t.m"));
        let minted = Minted::new(
            handles.clone(),
            settings,
            registry,
            Arc::new(crate::memory::MemoryDriver),
            Arc::new(|| true),
            true,
            "here".to_string(),
        );
        let noting = minted.clone();
        handles.set_persist_observer(Arc::new(move |h, r, k| {
            noting.note(h, r, k);
        }));
        let h = handles.handle_for("t.m").unwrap();
        std::thread::scope(|s| {
            for t in 0..3 {
                let (minted, h) = (&minted, &h);
                s.spawn(move || {
                    for i in 0..20_000 {
                        let key = format!("theirs-{t}-{i}");
                        minted.apply_locally(
                            h,
                            "default",
                            &key,
                            Some(json!(i)),
                        );
                    }
                });
            }
            let map = &map;
            s.spawn(move || {
                for i in 0..20_000 {
                    map.set(&format!("mine-{i}"), json!(i));
                }
            });
        });
        map.set("last", json!(1));
        let st = minted.state();
        let held = &st.journal["t.m"]["default"];
        assert!(held.contains("last"), "journalling is on again");
        assert_eq!(held.len(), 20_001, "every write made here, and no other");
    }
}
