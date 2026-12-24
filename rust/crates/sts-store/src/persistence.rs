// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The one place the runtime writes anything down (`persistence.js`): what
//! is dirty, when it is flushed, what a flush sends, what happens when it
//! fails, and what is read back at start.
//!
//! * **Writers mark, a flush writes.** The directory, the realm registry and
//!   the runtime overrides each have a dirty bit; the directory also keeps
//!   the keys a writer named, so a flush looks only at those rather than
//!   snapshotting everything ([`crate::shadow::Walk::Keys`]). A realm change
//!   dirties the whole directory, because only a full walk sees a realm
//!   that is gone.
//! * **A flush sends deltas against the shadow** and advances the shadow
//!   only from what it sent, once the write succeeded.
//! * **A failed flush loses nothing**: the dirty bits and keys go back, the
//!   waiters are told, and one retry is armed with a backoff of one second
//!   doubling to thirty. Every writer since is in the next flush anyway.
//! * **A write can be waited for** ([`Persistence::directory_through`]): a
//!   generation counter moves on every mark, and a waiter is answered once
//!   a flush that took that generation committed — or failed.
//! * **At start**, in order: the runtime overrides, the realm registry (each
//!   realm created as RESTORED, so the rules between settings are not asked
//!   again), the directory (a realm not defined is not loaded, and the next
//!   write removes its rows, `STS-STORE-0009`), then the shadow primed from
//!   what was read and a first flush that writes the seeded directory. A
//!   store that cannot be read is FATAL (`STS-STORE-0006`): a process
//!   configured to persist and persisting nothing is the state this exists
//!   to prevent.
//!
//! Postgres, the minted stores, the merge outcomes another node's write
//! decided, and cells are later pieces; this is the memory and ldif half.

use std::cell::Cell;
use std::collections::{HashSet, VecDeque};
use std::future::Future;
use std::sync::{Arc, Mutex, OnceLock, PoisonError, Weak};

use indexmap::{IndexMap, IndexSet};
use serde_json::{json, Map, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::order::{holding, Placed, Rank};
use sts_core::realm::DEFAULT_ID;
use sts_core::realm_lifecycle::RealmLifecycle;
use sts_core::settings::Settings;
use sts_core::unit::Time;
use tokio::sync::oneshot;
use tokio::time::{Duration, Instant};

use crate::batch::{Atom, Dropped, FlushBatch, OverridesPart, RealmsPart};
use crate::committer::{Committer, Fate, Poison};
use crate::driver::{Driver, StoreError, StoreFuture, StoreResult};
use crate::model::{DirectoryChange, StoredEntry};
use crate::realm_rows::RealmRow;
use crate::sealed_settings::SealedSettings;
use crate::shadow::{EntryLookup, Looked, Shadow, Snapshot, Walk};

pub use crate::live_directory::{MemoryDirectory, WriteOver, WrittenOver};

const RETRY_FIRST_MS: u64 = 1000;
const RETRY_MAX_MS: u64 = 30_000;
/// How long each of the last writes may take when the service stops, and how
/// long what follows them may.
const LAST_WRITE: Duration = Duration::from_secs(20);
const LEAVING: Duration = Duration::from_secs(5);
/// How often another node's entry is merged with a copy of the one held here
/// before it is merged under the directory's lock.
const MERGES_ON_A_COPY: usize = 3;
/// A request asks within seconds of its commit; a flood of values that
/// cannot be stored is not kept whole.
const LOSS_KEPT: Duration = Duration::from_secs(120);
const LOSSES_KEPT: usize = 256;

/// The embedded directory, as persistence reads and restores it. Keys are
/// normalised DNs; normalising is the directory's job, not this module's.
pub trait LiveDirectory: EntryLookup + Send + Sync {
    /// Every entry of one realm, keyed by normalised DN, in its order.
    fn realm_entries(&self, realm: &str) -> IndexMap<String, StoredEntry>;
    /// Replaces a realm's whole directory with what the store held, and
    /// answers what it put there, keyed: read again later it could hold what
    /// another thread wrote since.
    fn replace_realm(
        &self,
        realm: &str,
        entries: Vec<StoredEntry>,
    ) -> IndexMap<String, StoredEntry>;
    /// Puts what the store decided into the live directory, without
    /// journalling it: an entry another node's write left there, or `None`
    /// for one it deleted.
    fn apply_entry(&self, realm: &str, key: &str, entry: Option<StoredEntry>);
    /// Decides an entry under the one lock every write takes: `f` is handed
    /// the entry held and answers what to hold instead, or `None` to leave
    /// it. Every reader and writer waits while `f` runs, and it may not ask
    /// this directory anything.
    fn update_entry(
        &self,
        realm: &str,
        key: &str,
        f: &mut dyn FnMut(Option<&StoredEntry>) -> Option<Option<StoredEntry>>,
    );
    /// The same, where the entry is settled with what ANOTHER NODE wrote: no
    /// door of this process wrote it, so nobody is told that one did.
    fn settle_entry(
        &self,
        realm: &str,
        key: &str,
        f: &mut dyn FnMut(Option<&StoredEntry>) -> Option<Option<StoredEntry>>,
    ) {
        self.update_entry(realm, key, f);
    }
    /// [`LiveDirectory::apply_entry`] only while the entry is still `was`;
    /// whether it was. What another node changed is merged with a copy, and
    /// a write made here since that copy was read must not be undone by the
    /// result.
    fn swap_entry(
        &self,
        realm: &str,
        key: &str,
        was: Option<&StoredEntry>,
        entry: Option<StoredEntry>,
    ) -> bool {
        let mut entry = Some(entry);
        let mut swapped = false;
        self.settle_entry(realm, key, &mut |held| {
            if held != was {
                return None;
            }
            swapped = true;
            entry.take()
        });
        swapped
    }
}

/// `persistence.mode`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreMode {
    Memory,
    Ldif,
    Postgres,
    /// The same store on MariaDB (#677), a second engine.
    Mariadb,
}

impl StoreMode {
    pub fn as_str(self) -> &'static str {
        match self {
            StoreMode::Memory => "memory",
            StoreMode::Ldif => "ldif",
            StoreMode::Postgres => "postgres",
            StoreMode::Mariadb => "mariadb",
        }
    }

    /// `storeModes.isDatabase()`: postgres or mariadb.
    // Hot path (every flush asks): no span.
    pub fn is_database(self) -> bool {
        matches!(self, StoreMode::Postgres | StoreMode::Mariadb)
    }
}

/// A step the composition root runs at a fixed point of the store's life.
pub type StoreStep = Arc<
    dyn Fn() -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<(), String>> + Send>,
        > + Send
        + Sync,
>;

/// What configures minted persistence before it restores.
pub type MintedSetup = Arc<dyn Fn(&crate::minted::Minted) + Send + Sync>;

/// What the composition root runs at the points of [`Persistence::start`]
/// and [`Persistence::stop`] that only it can fill, because what runs there
/// is not the store's (`openStore()`'s and `stop()`'s chains in Node, which
/// call `adoptStableOrigin()`, `cluster.leave()` and `releaseOrigin()` in
/// line).
#[derive(Clone, Default)]
pub struct StoreHooks {
    /// The moment the store is open and before anything is read from it or
    /// written to it: Node's `adoptStableOrigin()` — every row a start
    /// writes (a first data key, the shadow's flush) is stamped with the
    /// origin, and the minted restore reads it. An `Err` is fatal, as
    /// `openStore()`'s chain rejects.
    pub after_open: Option<StoreStep>,
    /// The origin adopted and nothing yet read back: Node's `cluster.gate()`
    /// (#46) — a node joins here, and in active-passive mode a standby
    /// WAITS here for the service lease, before the keystore has a store
    /// and before a single row is read. An `Err` is fatal.
    pub cluster_gate: Option<StoreStep>,
    /// Minted persistence built and not yet restored: what each declared
    /// store files beside its rows and which rows a start reads
    /// (`set_index_hooks()`, `set_restore_expiring()`), which a store's
    /// declaration says in Node and the composition root says here.
    pub configure_minted: Option<MintedSetup>,
    /// Every write this process owed made, and the store not yet closed:
    /// `cluster.leave()` and `releaseOrigin()`, each a statement. A failure
    /// is logged; the store is closed anyway.
    pub before_close: Option<StoreStep>,
}

thread_local! {
    // `restoring` for one synchronous step: what the applier puts into the
    // realms, the settings and the directory is what the store already
    // holds, and is not marked to be written again. ON THIS THREAD ONLY.
    // Node's is a flag of the process, which is the same thing on one
    // thread; here a flag of the process would leave unmarked, and so never
    // written, a change another request made while a row was applied.
    static QUIET: Cell<bool> = const { Cell::new(false) };
}

/// What became of another process's change to a realm held here.
enum Replicated {
    /// With the overrides the realm took, a value left out not among them.
    Applied(Map<String, Json>),
    /// The registry refused it: this process keeps the realm as it was.
    Refused,
}

/// `realmInstance()`: which realm of an id a stored row is, against the one
/// held here. `createdAt` names the instance: a realm removed and defined
/// again under the same id has another one. It is the creating node's
/// clock, so the two are compared for equality and never for order.
#[derive(Debug, PartialEq, Eq)]
enum Instance {
    Same,
    /// Removed and defined again by another node, before this process saw
    /// the id missing.
    Recreated,
    /// This process has none: the stored one is taken.
    Adopt,
}

impl Instance {
    fn of(stored: &Json, live: Option<&Json>) -> Instance {
        let at = |row: Option<&Json>| {
            row.and_then(|r| r.get("createdAt"))
                .and_then(Json::as_i64)
                .filter(|n| *n > 0)
        };
        match (at(Some(stored)), at(live)) {
            (Some(s), Some(l)) if s != l => Instance::Recreated,
            (Some(_), None) => Instance::Adopt,
            _ => Instance::Same,
        }
    }
}

/// What a start read back.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Restored {
    pub entries: usize,
    pub realms: usize,
    pub overrides: usize,
}

/// What [`Persistence::directory_through`] answers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Through {
    /// Already written, or nothing is persisted.
    Nothing,
    /// A flush that took the change committed.
    Written,
    /// It failed; the change stays in memory until a retry lands.
    Failed(String),
}

#[derive(Default)]
struct State {
    enabled: bool,
    restoring: bool,
    stopped: bool,
    directory_dirty: bool,
    dirty_keys: IndexSet<String>,
    dirty_everything: bool,
    realms_dirty: bool,
    config_dirty: bool,
    generation: u64,
    committed_at: u64,
    failed_at: u64,
    waiters: Vec<(u64, oneshot::Sender<Through>)>,
    removed_here: HashSet<String>,
    timer: bool,
    retry_armed: bool,
    retry_failures: u32,
    writes: u64,
    failures: u64,
    last_error: String,
    restored: Restored,
    /// The change-log position read before the store was, when this store
    /// coordinates.
    change_from: Option<i64>,
}

/// The marks one flush took, and what they come to.
#[derive(Default)]
struct Marks {
    /// The generation taken: what COMMIT makes written.
    at: u64,
    any: bool,
    directory: bool,
    realms: bool,
    config: bool,
    /// The entries marked; `None` for the whole directory.
    wanted: Option<Vec<String>>,
    removals: Vec<String>,
    diff: Option<crate::shadow::Diff>,
    realm_rows: Vec<Json>,
    realm_delta: Option<crate::shadow::RealmsDelta>,
    config_live: Map<String, Json>,
    config_delta: Option<crate::shadow::AppconfigDelta>,
    /// Left out before the store was asked: it can never hold them.
    known: Vec<Dropped>,
}

/// The persistence of one process.
pub struct Persistence {
    mode: StoreMode,
    driver: Option<Arc<dyn Driver>>,
    settings: Arc<Settings>,
    lifecycle: Arc<RealmLifecycle>,
    directory: Arc<dyn LiveDirectory>,
    state: Mutex<State>,
    shadow: Mutex<Shadow>,
    /// The values the store can never hold, and which value each was.
    unstorable: Mutex<Vec<(Dropped, String)>>,
    /// The entries sealed anew in the store and not read again yet.
    resealed: Arc<crate::sealed_rows::Owed>,
    /// Where the writes were ([`Persistence::write_position`]) when a flush
    /// was taken that left something out, and when that was.
    losses: Mutex<VecDeque<(u64, Instant)>>,
    flush_lock: crate::flush_turn::FlushTurn,
    replication: Mutex<Option<Arc<crate::replication::Replication>>>,
    /// The keystore's data keys, started when the store opens and before
    /// anything sealed is restored; none until then.
    data_keys: Mutex<Arc<crate::keystore::DataKeys>>,
    /// The realms' signing key sets: in memory, made per start, until the
    /// store opens with keys that persist.
    key_sets: Mutex<Option<Arc<crate::key_sets::KeySets>>>,
    /// The declared stores whose writes are minted state, once attached.
    handles: Mutex<Option<Arc<sts_core::realm_store::StoreHandles>>>,
    /// Minted persistence, built when the store opens and it applies.
    minted: Mutex<Option<Arc<crate::minted::Minted>>>,
    /// The composition root's steps, set before [`Persistence::start`].
    hooks: Mutex<StoreHooks>,
    /// The secrets every node agrees on (`cluster/cluster_secrets.ts`),
    /// shared through this store once [`Persistence::share_secrets`] ran.
    cluster_secrets: Arc<crate::cluster_secrets::ClusterSecrets>,
    /// Who is told of a risk row another node wrote.
    risk_changes: OnceLock<Arc<dyn crate::risk::RiskChanges>>,
    me: Weak<Persistence>,
}

/// What the store holds under its data keys, and this process's own copy of
/// it. The change log tells the other processes and never the one that
/// wrote; an entry left as it was here would name the old key at its next
/// write, and nobody could open that value once the key is destroyed.
struct HeldSeals {
    me: Arc<Persistence>,
    stored: crate::sealed_rows::StoredSeals,
}

impl HeldSeals {
    // Reads again what was sealed anew. A run that was let go of, or whose
    // reading failed, owes it to the next: no count is given before.
    async fn read_again(&self) -> StoreResult<()> {
        let owed = || {
            let owed = self.me.resealed.lock();
            owed.unwrap_or_else(PoisonError::into_inner)
        };
        let Some(driver) = self.me.driver.clone() else {
            return Ok(());
        };
        loop {
            let next = owed().first().cloned();
            let Some(next) = next else {
                return Ok(());
            };
            let one = std::slice::from_ref(&next);
            let read = self.me.apply_directory_changes(&*driver, one);
            for read in read.await {
                read?;
            }
            owed().remove(&next);
        }
    }
}

impl crate::sealed_rows::SealedRows for HeldSeals {
    fn count_sealed<'a>(
        &'a self,
        ids: &'a [String],
    ) -> StoreFuture<'a, crate::sealed_rows::Counts> {
        Box::pin(async move {
            self.read_again().await?;
            self.stored.count_sealed(ids).await
        })
    }

    fn count_all_sealed(&self) -> StoreFuture<'_, crate::sealed_rows::Counts> {
        self.stored.count_all_sealed()
    }

    fn index_sealed(
        &self,
        budget: Duration,
    ) -> StoreFuture<'_, crate::sealed_rows::IndexedSealed> {
        self.stored.index_sealed(budget)
    }

    fn reseal_sealed<'a>(
        &'a self,
        ids: &'a [String],
        reseal: crate::sealed_rows::Reseal,
        limit: usize,
    ) -> StoreFuture<'a, crate::sealed_rows::Resealed> {
        Box::pin(async move {
            self.read_again().await?;
            let done = self.stored.reseal_sealed(ids, reseal, limit).await;
            self.read_again().await?;
            done
        })
    }
}

// What a stop waits for, by name and no longer than `limit`.
async fn in_time<T>(
    what: &str,
    limit: Duration,
    work: impl Future<Output = T>,
) -> Result<T, String> {
    let done = tokio::time::timeout(limit, work).await;
    done.map_err(|_| {
        format!("{what} had not ended after {} s", limit.as_secs())
    })
}

impl Persistence {
    /// Persistence over `driver` (`None` for memory), subscribed to the
    /// realm registry's changes.
    pub fn new(
        mode: StoreMode,
        driver: Option<Arc<dyn Driver>>,
        settings: Arc<Settings>,
        lifecycle: Arc<RealmLifecycle>,
        directory: Arc<dyn LiveDirectory>,
    ) -> Arc<Persistence> {
        let me = Arc::new_cyclic(|me: &Weak<Persistence>| Persistence {
            mode: if driver.is_some() {
                mode
            } else {
                StoreMode::Memory
            },
            driver,
            settings,
            lifecycle: lifecycle.clone(),
            directory,
            state: Mutex::new(State::default()),
            shadow: Mutex::new(Shadow::new()),
            unstorable: Mutex::new(Vec::new()),
            resealed: Arc::default(),
            losses: Mutex::new(VecDeque::new()),
            flush_lock: crate::flush_turn::FlushTurn::new(),
            replication: Mutex::new(None),
            data_keys: Mutex::new(crate::keystore::DataKeys::none()),
            key_sets: Mutex::new(Some(crate::key_sets::KeySets::ephemeral())),
            handles: Mutex::new(None),
            minted: Mutex::new(None),
            risk_changes: OnceLock::new(),
            hooks: Mutex::new(StoreHooks::default()),
            cluster_secrets: Arc::new(
                crate::cluster_secrets::ClusterSecrets::default(),
            ),
            me: me.clone(),
        });
        if let Some(driver) = &me.driver {
            let weak = Arc::downgrade(&me);
            driver.follow_realms(Arc::new(move |id: &str| {
                weak.upgrade()
                    .map_or(RealmRow::Unasked, |me| me.realm_row(id))
            }));
        }
        let weak = Arc::downgrade(&me);
        lifecycle.owed_by(Arc::new(move |id: &str| {
            weak.upgrade().is_some_and(|me| me.owes_removal(id))
        }));
        let weak = Arc::downgrade(&me);
        lifecycle.on_change(Arc::new(move |event| {
            let Some(me) = weak.upgrade() else {
                return;
            };
            {
                let mut st = me.state();
                let quiet = st.restoring || QUIET.get();
                if event.what == "remove" && st.enabled && !quiet {
                    st.removed_here.insert(event.id.clone());
                } else if event.what == "create" {
                    st.removed_here.remove(&event.id);
                }
            }
            me.realms_changed();
            me.directory_changed(None);
        }));
        me
    }

    /// What the store is asked about a realm before a row of it is stored.
    // Hot path (every transaction): no span.
    fn realm_row(&self, id: &str) -> RealmRow {
        if id == DEFAULT_ID {
            return RealmRow::Unasked;
        }
        match self.lifecycle.registry().get(id) {
            Some(realm) => match realm.created_at {
                Some(at) if self.shadow().realm(id).is_some() => {
                    RealmRow::Made(at)
                }
                _ => RealmRow::Unasked,
            },
            None if self.lifecycle.accepts_rows(id) => RealmRow::Unasked,
            None => RealmRow::Gone,
        }
    }

    /// Whether this process removed the realm and the store still has it: a
    /// realm defined under its id then would be stored over it.
    fn owes_removal(&self, id: &str) -> bool {
        let st = self.state();
        st.enabled && !st.stopped && st.removed_here.contains(id)
    }

    fn state(&self) -> Placed<std::sync::MutexGuard<'_, State>> {
        let order = holding(Rank::Persistence);
        let held = self.state.lock();
        Placed::new(held.unwrap_or_else(PoisonError::into_inner), order)
    }

    // What a unit's commit (`unit_commit.rs`) reads and does here; each is
    // on the hot path of every commit and carries no span.

    /// A flush, or a commit, that has not ended for longer than it may: this
    /// process stores nothing meanwhile.
    // Hot path (every health answer): no span.
    pub fn stands_still(&self) -> Option<crate::flush_turn::StandsStill> {
        let minted = || self.minted()?.stands_still();
        self.flush_lock.stands_still().or_else(minted)
    }

    /// The commit of whoever holds the flushes off ([`FlushTurn::watched`]).
    ///
    /// [`FlushTurn::watched`]: crate::flush_turn::FlushTurn
    // Hot path: no span.
    pub(crate) async fn watched<T>(
        &self,
        work: impl std::future::Future<Output = T>,
    ) -> T {
        self.flush_lock.watched(work).await
    }

    /// What it waits for from here on.
    // Hot path: no span.
    pub(crate) fn flush_waits_for(&self, what: &'static str) {
        self.flush_lock.at(what);
    }

    // Hot path: no span.
    pub(crate) async fn hold_flushes(&self) -> impl Sized + '_ {
        self.flush_lock.hold().await
    }

    /// The driver, while anything is written down at all.
    // Hot path: no span.
    pub(crate) fn driver_writing(&self) -> Option<Arc<dyn Driver>> {
        self.driver.clone().filter(|_| self.enabled())
    }

    /// Whether the driver rewrites a file whole.
    // Hot path: no span.
    pub(crate) fn writes_files(&self) -> bool {
        self.driver.as_ref().is_some_and(|d| d.name() == "ldif")
    }

    /// Whether the realm registry changed and is not stored.
    // Hot path: no span.
    pub(crate) fn realms_owed(&self) -> bool {
        self.state().realms_dirty
    }

    /// One flush, by the holder of [`Persistence::hold_flushes`].
    // Hot path: no span.
    pub(crate) async fn flush_held(&self) -> Result<bool, String> {
        self.flush_all().await
    }

    // Hot path: no span.
    pub(crate) fn lifecycle(&self) -> &Arc<RealmLifecycle> {
        &self.lifecycle
    }

    // Hot path: no span.
    pub(crate) fn directory(&self) -> &Arc<dyn LiveDirectory> {
        &self.directory
    }

    // Hot path: no span.
    pub(crate) fn settings(&self) -> &Arc<Settings> {
        &self.settings
    }

    // Hot path: no span.
    pub(crate) fn count_write(&self) {
        self.state().writes += 1;
    }

    // Hot path: no span.
    pub(crate) fn shadow(&self) -> Placed<std::sync::MutexGuard<'_, Shadow>> {
        let order = holding(Rank::Shadow);
        let held = self.shadow.lock();
        Placed::new(held.unwrap_or_else(PoisonError::into_inner), order)
    }

    pub fn mode(&self) -> StoreMode {
        self.mode
    }

    /// Whether anything is being written down at all.
    pub fn enabled(&self) -> bool {
        let st = self.state();
        st.enabled && !st.stopped
    }

    fn flag(&self, key: &str) -> bool {
        self.settings.value_of(key).as_bool()
    }

    fn persists_realms(&self) -> bool {
        self.flag("persistence.realms")
    }

    // Hot path: no span.
    pub(crate) fn persists_appconfig(&self) -> bool {
        self.flag("persistence.appconfig")
    }

    // -----------------------------------------------------------------
    // Marking.
    // -----------------------------------------------------------------

    /// A directory entry changed (its normalised DN), or `None` for the
    /// whole directory.
    ///
    /// INSIDE A UNIT an entry is in the unit's write set, which its commit
    /// stores; marked here as well, a flush would look for it and find the
    /// entry the unit has not published.
    pub fn directory_changed(&self, key: Option<&str>) {
        if key.is_some() && sts_core::unit::inside() {
            return;
        }
        {
            let mut st = self.state();
            if !st.enabled || st.stopped || st.restoring || QUIET.get() {
                return;
            }
            st.directory_dirty = true;
            st.generation += 1;
            match key.filter(|k| !k.is_empty()) {
                None => st.dirty_everything = true,
                Some(k) if !st.dirty_everything => {
                    st.dirty_keys.insert(k.to_string());
                }
                Some(_) => {}
            }
        }
        self.schedule();
    }

    /// The realm registry changed.
    pub fn realms_changed(&self) {
        if !self.persists_realms() {
            return;
        }
        {
            let mut st = self.state();
            if !st.enabled || st.stopped || st.restoring || QUIET.get() {
                return;
            }
            st.realms_dirty = true;
            st.generation += 1;
        }
        self.schedule();
    }

    /// A runtime override changed: on a realm (written on its row) or on
    /// the process.
    pub fn config_changed(&self, realm: Option<&str>) {
        if realm.is_some_and(|r| !r.is_empty()) {
            self.realms_changed();
            return;
        }
        // Staged, as an entry is.
        if !self.persists_appconfig() || sts_core::unit::inside() {
            return;
        }
        {
            let mut st = self.state();
            if !st.enabled || st.stopped || st.restoring || QUIET.get() {
                return;
            }
            st.config_dirty = true;
            st.generation += 1;
        }
        self.schedule();
    }

    /// The generation a waiter waits for: everything marked so far.
    pub fn generation(&self) -> u64 {
        self.state().generation
    }

    /// WHERE THIS PROCESS'S WRITES ARE, ALL OF THEM: the directory's
    /// generation plus the minted journal's. It moves with every write of
    /// either, which is all a commit gate asks of it — a request whose
    /// handling left it where it was wrote nothing. The minted half is what
    /// the gate once missed: a code redeemed or a token revoked is a minted
    /// row, not a directory write, and its answer left before its commit.
    // Hot path (twice per request): no span.
    pub fn write_position(&self) -> u64 {
        let minted = self.minted().map_or(0, |m| m.generation());
        self.generation().wrapping_add(minted)
    }

    /// A flush taken at `at` left out what the store can never hold.
    fn note_loss(&self, at: u64) {
        let mut held =
            self.losses.lock().unwrap_or_else(PoisonError::into_inner);
        held.retain(|(_, when)| when.elapsed() < LOSS_KEPT);
        while held.len() >= LOSSES_KEPT {
            held.pop_front();
        }
        held.push_back((at, Instant::now()));
    }

    /// Whether a flush taken after `since` left something out. WHICH request
    /// wrote it is not known without a unit, so every one that was writing
    /// is told, as everybody whose writes are in such a flush is.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn lost_since(&self, since: u64) -> bool {
        let held = self.losses.lock().unwrap_or_else(PoisonError::into_inner);
        held.iter().any(|(at, _)| *at > since)
    }

    fn write_delay_ms(&self) -> u64 {
        // 0 for a database, `writeDelay` for a file.
        if self.mode.is_database() {
            0
        } else {
            self.settings
                .value_of("persistence.writeDelay")
                .as_int()
                .max(0) as u64
        }
    }

    /// One flush, after the write delay: a burst of writes is one write.
    fn schedule(&self) {
        {
            let mut st = self.state();
            if st.timer || st.stopped {
                return;
            }
            st.timer = true;
        }
        let delay = self.write_delay_ms();
        let Some(me) = self.me.upgrade() else {
            return;
        };
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
            me.state().timer = false;
            if let Err(e) = me.flush().await {
                tracing::error!(
                    "{}persistence: a scheduled flush failed: {}",
                    tag(codes::STS_STORE_0001),
                    e
                );
            }
        });
    }

    /// The one retry of a failed write, backing off from a second to thirty.
    fn retry_after_failure(&self) {
        let delay = {
            let mut st = self.state();
            if st.retry_armed || st.stopped || !st.enabled {
                return;
            }
            st.retry_armed = true;
            let d =
                (RETRY_FIRST_MS << st.retry_failures.min(5)).min(RETRY_MAX_MS);
            st.retry_failures += 1;
            d
        };
        let Some(me) = self.me.upgrade() else {
            return;
        };
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
            me.state().retry_armed = false;
            if let Err(e) = me.flush().await {
                tracing::error!(
                    "{}persistence: a retried flush failed: {}",
                    tag(codes::STS_STORE_0001),
                    e
                );
            }
        });
    }

    /// Answers whoever waits: written, or failed when `error` is given and
    /// what is waited for is no later than `upto`.
    fn settle_waiters(&self, error: Option<&str>, upto: u64) {
        let mut st = self.state();
        let committed = st.committed_at;
        let waiters = std::mem::take(&mut st.waiters);
        for (gen, tx) in waiters {
            if committed >= gen {
                let _sent = tx.send(Through::Written).is_ok();
            } else if let Some(e) = error.filter(|_| gen <= upto) {
                let _sent = tx.send(Through::Failed(e.to_string())).is_ok();
            } else {
                st.waiters.push((gen, tx));
            }
        }
    }

    /// Waits until everything marked up to `target` is written down.
    pub async fn directory_through(&self, target: u64) -> Through {
        let rx = {
            let mut st = self.state();
            if st.committed_at >= target || !st.enabled || st.stopped {
                return Through::Nothing;
            }
            let (tx, rx) = oneshot::channel();
            st.waiters.push((target, tx));
            rx
        };
        if let Some(me) = self.me.upgrade() {
            tokio::spawn(async move {
                if let Err(e) = me.flush().await {
                    tracing::debug!(
                        "persistence: the flush a waiter asked for failed: {}",
                        e
                    );
                }
            });
        }
        rx.await
            .unwrap_or(Through::Failed("the flush was abandoned".to_string()))
    }

    /// Whether a refused write is still waiting for its retry.
    pub fn commit_backlog(&self) -> bool {
        let st = self.state();
        st.enabled && !st.restoring && st.failed_at > st.committed_at
    }

    // -----------------------------------------------------------------
    // The flush.
    // -----------------------------------------------------------------

    fn live_snapshot(&self) -> Snapshot {
        let mut out = Snapshot::new();
        for realm in self.lifecycle.registry().list() {
            out.insert(
                realm.id.clone(),
                self.directory.realm_entries(&realm.id),
            );
        }
        out
    }

    /// Writes what is dirty. Serialised: a flush asked for while one runs
    /// runs after it, once for every caller waiting (`flush_turn.rs`).
    ///
    /// IN A TASK OF ITS OWN, because the caller may be a request, and a
    /// request whose client went away is DROPPED where it stands. A flush
    /// takes the journal before it writes and puts it back only when the
    /// write answers, so one dropped in between lost those marks: the
    /// session or the entry stayed in memory and was never written. Node
    /// has no such case; nothing there ends a promise from outside.
    pub async fn flush(&self) -> Result<bool, String> {
        let Some(me) = self.me.upgrade() else {
            return self.flush_now().await;
        };
        tokio::spawn(async move { me.flush_now().await })
            .await
            .map_err(|e| e.to_string())?
    }

    async fn flush_now(&self) -> Result<bool, String> {
        self.flush_lock.run(|| self.flush_all()).await
    }

    /// WRITE BEFORE ANSWER: everything this process has marked or
    /// journalled so far, committed — the directory's, the realms', the
    /// overrides' and the minted rows — or `Ok` at once when nothing is
    /// pending. The HTTP layer awaits it before a response leaves, so a
    /// row another process reads the moment it holds the answer (a code
    /// redeemed, a token revoked, a consent given) is in the store, as it
    /// is in Node's own memory for Node's next request. A flush another
    /// task began is waited for, not skipped: its writes are not committed
    /// until it ends.
    // Hot path (every answered request): no span.
    pub async fn settle_writes(&self) -> Result<(), String> {
        let directory = {
            let st = self.state();
            st.enabled
                && !st.restoring
                && !st.stopped
                && (st.directory_dirty
                    || st.realms_dirty
                    || st.config_dirty
                    || st.committed_at < st.generation)
        };
        let minted = self.minted().is_some_and(|m| m.pending());
        if !directory && !minted {
            return Ok(());
        }
        self.flush().await.map(|_| ())
    }

    /// ONE FLUSH, ONE TRANSACTION (`saveTogether()`, #1590 P4a and P4b):
    /// the realms, the settings, the key rows, the directory and the minted
    /// rows are stored together or not at all, so a process that dies while
    /// it writes cannot leave a session of a realm that is not stored, or a
    /// realm without its people. Nothing in memory says it was stored (the
    /// shadow, the journal, a caller waiting) until COMMIT answered.
    ///
    /// Taken in the reverse of the order it is written: what refers to
    /// something else first, so a realm made while this runs is in the flush
    /// that takes its directory, or neither is.
    async fn flush_all(&self) -> Result<bool, String> {
        let Some(driver) = self.driver.clone() else {
            return Ok(false);
        };
        let minted = self.minted();
        self.flush_waits_for("the turn of the minted rows");
        let _turn = match minted.as_ref() {
            Some(m) => Some(m.turn().await),
            None => None,
        };
        let keys = self.data_keys();
        // Minted rows that cannot be sealed do not hold up the rest.
        let (mut journal, unsealed) =
            match minted.as_ref().map(|m| m.take(&keys)) {
                Some(Ok(taken)) => (taken, None),
                Some(Err(why)) => (None, Some(why)),
                None => (None, None),
            };
        let mut marks = self.take_marks();
        let taken_at = self.write_position();
        let mut batch = FlushBatch::default();
        if let Some(taken) = journal.as_mut() {
            batch.upserts = std::mem::take(&mut taken.upserts);
            batch.deletes = std::mem::take(&mut taken.deletes);
        }
        if let Some(marks) = marks.as_mut() {
            self.fill(driver.as_ref(), marks, &mut batch);
            self.leave_out_known(marks, &mut batch);
        }
        if batch.is_empty() {
            // Everything marked was as the store holds it.
            if let Some(marks) = marks {
                self.settle_store(&marks, Vec::new(), &[], false);
                return unsealed.map_or(Ok(marks.any), Err);
            }
            return unsealed.map_or(Ok(false), Err);
        }
        // NOTHING IS STORED BEFORE THE KEYS IT WAS SEALED UNDER
        // (`settleDeks()`, which Node's flush begins with): the minted rows,
        // and an entry too, which holds what its writer sealed. After the
        // whole flush was read, since another thread may have made a key and
        // sealed an entry with it meanwhile.
        self.flush_waits_for("the data keys to be stored");
        let sealed = match keys.settle().await {
            Ok(()) => self.seal_settings(&mut batch).await,
            Err(why) => Err(why),
        };
        self.flush_waits_for("the store to take the transaction");
        let fate = match sealed {
            Ok(()) => Committer::new(driver).commit(batch, Poison::Drop).await,
            Err(why) => Fate::NotStored(StoreError::new(why)),
        };
        let (answer, dropped) = match fate {
            Fate::Stored(answer) => (answer, Vec::new()),
            Fate::Partly(answer, dropped) => (answer, dropped),
            Fate::Refused(e) | Fate::NotStored(e) | Fate::InDoubt(e) => {
                // EVERY MARK IS KEPT, and stored by the next flush.
                if let (Some(m), Some(taken)) = (minted.as_ref(), journal) {
                    m.give_back(taken, &e.message);
                }
                if let Some(marks) = marks {
                    self.keep_marks(marks, &e.message);
                }
                self.retry_after_failure();
                return Err(e.message);
            }
        };
        if let Some(marks) = marks.as_ref() {
            self.remember_dropped(marks, &dropped);
            self.settle_store(
                marks,
                answer.outcomes,
                &dropped,
                !dropped.is_empty(),
            );
        }
        if let (Some(m), Some(taken)) = (minted.as_ref(), journal) {
            let lost = dropped
                .iter()
                .filter(|d| matches!(d, Dropped::Minted { .. }))
                .count();
            m.settled(&keys, taken, answer.minted, lost as u64);
        }
        self.state().retry_failures = 0;
        if !dropped.is_empty() {
            self.note_loss(taken_at);
            // Said once to everybody whose writes were in this flush: which
            // of them owned the value is not known here.
            return Err(crate::minted::DROPPED.to_string());
        }
        unsealed.map_or(Ok(true), Err)
    }

    /// The batch's secret settings sealed, and the data keys they were
    /// sealed under stored. The marks keep the plaintext, which is what the
    /// shadow compares.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn seal_settings(
        &self,
        batch: &mut FlushBatch,
    ) -> Result<(), String> {
        if batch.realms.is_none() && batch.overrides.is_none() {
            return Ok(());
        }
        let keys = self.data_keys();
        SealedSettings::new(keys.clone()).seal_batch(batch)?;
        keys.settle().await
    }

    /// The marks of the directory, the realms and the settings, taken for
    /// one flush, and what each comes to against the shadow.
    fn take_marks(&self) -> Option<Marks> {
        let mut marks = {
            let mut st = self.state();
            if !st.enabled || st.restoring {
                return None;
            }
            let everything = st.dirty_everything || st.dirty_keys.is_empty();
            let marks = Marks {
                at: st.generation,
                directory: st.directory_dirty,
                wanted: (st.directory_dirty && !everything)
                    .then(|| st.dirty_keys.iter().cloned().collect()),
                removals: st.removed_here.iter().cloned().collect(),
                ..Marks::default()
            };
            if marks.directory {
                st.directory_dirty = false;
                st.dirty_keys.clear();
                st.dirty_everything = false;
            }
            marks
        };
        if marks.directory {
            let realms: Vec<String> = self
                .lifecycle
                .registry()
                .list()
                .iter()
                .map(|r| r.id.clone())
                .collect();
            // THE ENTRIES BEFORE THE SHADOW'S LOCK. A write tells the
            // journal under the directory's, so whoever asked the directory
            // with the shadow locked took the two in the other order. The
            // flush's turn is held: nobody changes the shadow in between.
            marks.diff = Some(match &marks.wanted {
                None => {
                    let live = self.live_snapshot();
                    self.shadow().diff(&Walk::Full(&live), &marks.removals)
                }
                Some(wanted) => {
                    let mut lookup = Looked::default();
                    for realm in &realms {
                        for key in wanted {
                            let entry = self.directory.entry_at(realm, key);
                            lookup.note(realm, key, entry);
                        }
                    }
                    let keys = Walk::Keys {
                        realms: &realms,
                        wanted,
                        lookup: &lookup,
                    };
                    self.shadow().diff(&keys, &marks.removals)
                }
            });
        }
        // AFTER THE DIRECTORY IS READ, so a realm whose entries are in this
        // flush has its row in it too.
        {
            let mut st = self.state();
            marks.realms = std::mem::take(&mut st.realms_dirty);
            marks.config = std::mem::take(&mut st.config_dirty);
        }
        if marks.realms {
            marks.realm_rows = self.lifecycle.rows();
            marks.realm_delta = Some(
                self.shadow()
                    .realms_delta(&marks.realm_rows, &marks.removals),
            );
        }
        if marks.config {
            marks.config_live = self.settings.runtime_overrides();
            marks.config_delta =
                Some(self.shadow().appconfig_delta(&marks.config_live));
        }
        marks.any = marks.directory || marks.realms || marks.config;
        Some(marks)
    }

    /// The marks' parts, put into the batch.
    fn fill(&self, driver: &dyn Driver, marks: &Marks, batch: &mut FlushBatch) {
        if let Some(delta) = marks.realm_delta.as_ref().filter(|d| {
            // A file is written whole, and so is written when marked.
            !d.upserts.is_empty()
                || !d.removed.is_empty()
                || driver.name() == "ldif"
        }) {
            let mut rows = marks.realm_rows.clone();
            if driver.name() == "ldif" {
                // Written whole: what was refused of a realm is in it too.
                let shadow = self.shadow();
                for row in &mut rows {
                    let id = row["id"].as_str().unwrap_or("").to_string();
                    if let Some(live) = row["overrides"].as_object() {
                        row["overrides"] =
                            Json::Object(shadow.with_refused(&id, live));
                    }
                }
            }
            batch.realms = Some(RealmsPart {
                rows,
                delta: delta.clone(),
                whole: false,
            });
        }
        if let Some(delta) = marks
            .config_delta
            .as_ref()
            .filter(|d| !d.is_empty() || driver.name() == "ldif")
        {
            batch.overrides = Some(OverridesPart {
                // Read by the store that writes its file whole, alone.
                live: self.shadow().with_refused("", &marks.config_live),
                delta: delta.clone(),
            });
        }
        let Some(d) = marks
            .diff
            .as_ref()
            .filter(|d| !d.is_empty() || !d.removed_realms.is_empty())
        else {
            return;
        };
        let mut change = DirectoryChange {
            touched: d.touched.clone(),
            removed_realms: d.removed_realms.clone(),
            ..DirectoryChange::default()
        };
        change.upserts = d
            .upserts
            .iter()
            .map(|u| crate::model::DirectoryUpsert {
                realm: u.realm.clone(),
                key: u.key.clone(),
                entry: u.entry.clone(),
                base: u.base.clone(),
            })
            .collect();
        change.deletes = d
            .deletes
            .iter()
            .map(|x| crate::model::DirectoryDelete {
                realm: x.realm.clone(),
                key: x.key.clone(),
            })
            .collect();
        // A snapshot driver rewrites a file per realm touched, so it is
        // handed those realms whole. Only that driver: a row store
        // writes the upserts alone, and copying every touched realm
        // on each flush made every write cost the directory's size
        // (#444, the `apis5` slice).
        let whole = driver.name() == "ldif";
        for realm in d.touched.iter().filter(|_| whole) {
            if self.lifecycle.registry().get(realm).is_some()
                || realm == DEFAULT_ID
            {
                change.all.insert(
                    realm.clone(),
                    self.directory.realm_entries(realm).into_values().collect(),
                );
            }
        }
        batch.directory = Some(change);
    }

    /// What a dropped value was, so the same value is known when a full walk
    /// or a settings delta finds it again: it is not in the shadow, so every
    /// one of those does.
    fn dropped_value(marks: &Marks, what: &Dropped) -> Option<String> {
        match what {
            Dropped::Entry { realm, key } => marks
                .diff
                .as_ref()?
                .upserts
                .iter()
                .find(|u| u.realm == *realm && u.key == *key)
                .map(|u| u.json.clone()),
            Dropped::Setting { key } => marks
                .config_delta
                .as_ref()?
                .set
                .get(key)
                .map(Json::to_string),
            Dropped::Realm { id, setting } => {
                let row =
                    marks.realm_delta.as_ref()?.upserts.iter().find(|r| {
                        r.row.get("id").and_then(Json::as_str) == Some(id)
                    })?;
                match setting {
                    Some(key) => row.set.get(key).map(Json::to_string),
                    None => Some(
                        json!([
                            row.row.get("name"),
                            row.row.get("description")
                        ])
                        .to_string(),
                    ),
                }
            }
            Dropped::Minted { .. } => None,
        }
    }

    fn remember_dropped(&self, marks: &Marks, dropped: &[Dropped]) {
        let mut held = self
            .unstorable
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        for what in dropped {
            if let Some(value) = Persistence::dropped_value(marks, what) {
                held.retain(|(w, _)| w != what);
                held.push((what.clone(), value));
            }
        }
    }

    /// A VALUE ALREADY FOUND THAT THE STORE CAN NEVER HOLD is left out
    /// before the store is asked, while it is the same value: it would fail
    /// this flush, and the caller of every other write in it.
    fn leave_out_known(&self, marks: &mut Marks, batch: &mut FlushBatch) {
        let mut held = self
            .unstorable
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if held.is_empty() {
            return;
        }
        // One that is in this flush with another value is asked again.
        held.retain(|(what, value)| {
            Persistence::dropped_value(marks, what)
                .is_none_or(|now| now == *value)
        });
        let mut out: Vec<Dropped> = Vec::new();
        let atoms: Vec<Atom> = batch
            .atoms()
            .into_iter()
            .filter(|atom| {
                let Some(what) = batch.dropped(*atom) else {
                    return true;
                };
                if !held.iter().any(|(w, _)| *w == what) {
                    return true;
                }
                out.push(what);
                false
            })
            .collect();
        if out.is_empty() {
            return;
        }
        // The settings of a realm whose row is left out go with it.
        let gone: Vec<usize> = atoms
            .iter()
            .filter_map(|a| match a {
                Atom::RealmSetting(i, _)
                    if batch.realm_is_new(*i)
                        && !atoms.contains(&Atom::Realm(*i)) =>
                {
                    Some(*i)
                }
                _ => None,
            })
            .collect();
        let atoms: Vec<Atom> = atoms
            .into_iter()
            .filter(
                |a| !matches!(a, Atom::RealmSetting(i, _) if gone.contains(i)),
            )
            .collect();
        *batch = batch.pick(&atoms);
        marks.known = out;
    }

    /// The store holds what was marked, but for `dropped` and what was left
    /// out before: the shadow says so, and whoever waited is told.
    fn settle_store(
        &self,
        marks: &Marks,
        outcomes: Vec<crate::model::DirectoryOutcome>,
        dropped: &[Dropped],
        lost: bool,
    ) {
        let mut out: Vec<Dropped> = marks.known.clone();
        out.extend(dropped.iter().cloned());
        let diff = marks.diff.as_ref().map(|d| {
            let mut d = d.clone();
            d.upserts.retain(|u| {
                !out.iter().any(|w| {
                    matches!(w, Dropped::Entry { realm, key }
                        if *realm == u.realm && *key == u.key)
                })
            });
            d
        });
        {
            let mut shadow = self.shadow();
            if let Some(d) = &diff {
                shadow.advance(d);
            }
            if let Some(d) = &marks.realm_delta {
                shadow.advance_realms(&d.without(&out));
            }
            if let Some(d) = &marks.config_delta {
                let mut d = d.clone();
                for what in &out {
                    if let Dropped::Setting { key } = what {
                        d.set.shift_remove(key);
                    }
                }
                shadow.advance_appconfig(&d);
            }
        }
        if let Some(d) = &diff {
            self.apply_outcomes(d, outcomes);
        }
        if lost {
            self.settle_waiters(Some(crate::minted::DROPPED), marks.at);
        }
        {
            let mut st = self.state();
            st.committed_at = st.committed_at.max(marks.at);
            if marks.directory && marks.wanted.is_none() {
                // Only a full walk removes a realm's directory, so the
                // removal is owed until one was stored.
                for id in &marks.removals {
                    if self.lifecycle.registry().get(id).is_none() {
                        st.removed_here.remove(id);
                    }
                }
            }
            if marks.any {
                st.writes += 1;
                st.last_error.clear();
            }
        }
        self.settle_waiters(None, 0);
    }

    /// Nothing was stored: every mark is put back.
    fn keep_marks(&self, marks: Marks, why: &str) {
        {
            let mut st = self.state();
            st.directory_dirty |= marks.directory;
            st.realms_dirty |= marks.realms;
            st.config_dirty |= marks.config;
            if marks.directory {
                match marks.wanted {
                    Some(keys) if !st.dirty_everything => {
                        st.dirty_keys.extend(keys);
                    }
                    Some(_) => {}
                    None => st.dirty_everything = true,
                }
            }
            if !marks.any {
                return;
            }
            st.failures += 1;
            st.last_error = why.to_string();
            st.failed_at = st.failed_at.max(marks.at);
        }
        self.settle_waiters(Some(why), u64::MAX);
        tracing::error!(
            "{}persistence: could not write to the {} store: {}. It is retried shortly, and the change \
             stays in memory until it lands.",
            tag(codes::STS_STORE_0002),
            self.mode.as_str(),
            why
        );
    }

    /// What the store decided, applied here (`applyDirectoryOutcomes()`):
    /// the live directory takes the stored entry and the shadow is set to
    /// it, so the next diff compares against the truth (`STS-STORE-0052`
    /// and `0053` are the store's verdicts).
    ///
    /// AN ENTRY CHANGED HERE WHILE THE FLUSH WAS OUT IS MERGED WITH WHAT IS
    /// STORED, against what was sent, and written by the next flush. Left as
    /// it was beside a shadow of the stored one, all that another node wrote
    /// would read as taken out here, and be taken out of the store.
    fn apply_outcomes(
        &self,
        diff: &crate::shadow::Diff,
        outcomes: Vec<crate::model::DirectoryOutcome>,
    ) {
        for one in outcomes {
            let sent = diff
                .upserts
                .iter()
                .find(|u| u.realm == one.realm && u.key == one.key);
            match &one.entry {
                Some(entry) => self.shadow().set_entry(
                    &one.realm,
                    &one.key,
                    crate::merge::entry_json(entry).to_string(),
                ),
                None => self.shadow().forget_entry(&one.realm, &one.key),
            }
            let stored = &one.entry;
            let held = self.directory.entry_at(&one.realm, &one.key);
            let as_sent = |live: &StoredEntry| {
                sent.is_some_and(|sent| {
                    let live = crate::merge::entry_json(live).to_string();
                    live == sent.json
                })
            };
            if held.as_ref().is_some_and(as_sent)
                && self.directory.swap_entry(
                    &one.realm,
                    &one.key,
                    held.as_ref(),
                    stored.clone(),
                )
            {
                continue;
            }
            let was = sent.map(|sent| &sent.entry);
            self.directory
                .settle_entry(&one.realm, &one.key, &mut |live| {
                    // Deleted here since is changed here too: putting the
                    // stored entry back would lose the deletion.
                    let live = Some(live?);
                    let stored = stored.as_ref();
                    // Another node's deletion wins, unless what is here is
                    // an entry made anew.
                    Some(crate::merge::merge_entry(was, live, stored).entry)
                });
            self.directory_changed(Some(&one.key));
        }
    }

    // -----------------------------------------------------------------
    // Starting and stopping.
    // -----------------------------------------------------------------

    /// Hands over the declared stores: every write one of them reports is
    /// journalled for minted persistence once the store is open (before
    /// that, and where minted state is not persisted, it is passed over).
    pub fn attach_minted(
        &self,
        handles: Arc<sts_core::realm_store::StoreHandles>,
    ) {
        let weak = self.me.clone();
        handles.set_persist_observer(Arc::new(
            move |handle: &str, realm: &str, key: Option<&str>| {
                if let Some(minted) = weak.upgrade().and_then(|p| p.minted()) {
                    minted.note(handle, realm, key);
                }
            },
        ));
        *self.handles.lock().unwrap_or_else(PoisonError::into_inner) =
            Some(handles);
    }

    /// Minted persistence, where it is on.
    pub fn minted(&self) -> Option<Arc<crate::minted::Minted>> {
        self.minted
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Builds minted persistence over the open store and restores what it
    /// holds — fatal when it cannot be read.
    async fn start_minted(
        &self,
        driver: &Arc<dyn Driver>,
    ) -> Result<u64, String> {
        let Some(handles) = self
            .handles
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
        else {
            return Ok(0);
        };
        if !driver.mints() {
            if self.lifecycle.mode().current() == "product" {
                tracing::warn!(
                    "persistence: the {} store cannot hold minted state, so sessions, tokens and codes are held in                      memory only and a restart ends them.",
                    self.mode.as_str()
                );
            }
            return Ok(0);
        }
        let origin = driver
            .change_log()
            .map(|log| log.origin())
            .unwrap_or_else(|| format!("process-{}", std::process::id()));
        let mode = self.lifecycle.mode().clone();
        let minted = crate::minted::Minted::new(
            handles,
            self.settings.clone(),
            self.lifecycle.registry().clone(),
            driver.clone(),
            Arc::new(move || mode.current() == "product"),
            self.coordinates(),
            origin,
        );
        let weak = self.me.clone();
        self.lifecycle.forgotten_by(minted.fan_in());
        minted.set_scheduler(Arc::new(move || {
            if let Some(p) = weak.upgrade() {
                p.schedule();
            }
        }));
        if let Some(configure) = self.hooks().configure_minted {
            configure(&minted);
        }
        let keys = self.data_keys();
        let restored = minted.restore(&keys).await?;
        *self.minted.lock().unwrap_or_else(PoisonError::into_inner) =
            Some(minted);
        Ok(restored)
    }

    /// The realms' key sets: stored where keys persist, in memory where they
    /// do not.
    pub fn key_sets(&self) -> Option<Arc<crate::key_sets::KeySets>> {
        self.key_sets
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The store's driver, for the cluster's shared tables a caller asks
    /// directly (the rate windows); `None` in memory.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn driver(&self) -> Option<Arc<dyn Driver>> {
        self.driver.clone()
    }

    /// What the database ends an ordinary statement after, from now on
    /// (`boundStatements()`); `0` for nothing.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn bound_statements(&self, ms: u64) -> Result<(), String> {
        let Some(login) = self.driver.as_ref().and_then(|d| d.login()) else {
            return Ok(());
        };
        login.bound_statements(ms).map_err(|e| e.to_string())?;
        tracing::info!(
            "persistence: ordinary statements run under {} statement timeout \
             (persistence.statementTimeoutMs).",
            match ms {
                0 => "no".to_string(),
                ms => format!("a {ms} ms"),
            }
        );
        Ok(())
    }

    /// What the store holds under each data key (`sealed_rows.rs`), with
    /// this process's own copy of an entry read again once its values are
    /// sealed anew; `None` where the store is no database.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn sealed_rows(
        &self,
    ) -> Option<Arc<dyn crate::sealed_rows::SealedRows>> {
        let (driver, me) = (self.driver.clone()?, self.me.upgrade()?);
        let owed = self.resealed.clone();
        let stored = crate::sealed_rows::StoredSeals::over(driver, owed)?;
        Some(Arc::new(HeldSeals { me, stored }))
    }

    /// The secrets every node agrees on: per process until
    /// [`Persistence::share_secrets`], the store's after.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn cluster_secrets(
        &self,
    ) -> Arc<crate::cluster_secrets::ClusterSecrets> {
        self.cluster_secrets.clone()
    }

    /// `clusterSecrets.start(keystore)`, which Node's `service_state.ts`
    /// calls once the keystore is open: every declared secret read from
    /// (or first offered to) the store, sealed under this process's data
    /// keys. After [`Persistence::start`]; fatal on any failure.
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn share_secrets(
        &self,
        active_active: bool,
    ) -> Result<Json, String> {
        let keys = self.data_keys();
        self.cluster_secrets
            .start(self.driver.as_ref(), &keys, active_active)
            .await
    }

    /// The keystore's data keys: none before [`Persistence::start`].
    pub fn data_keys(&self) -> Arc<crate::keystore::DataKeys> {
        self.data_keys
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// `digestOf()` of `cluster_counters.js` and `cluster_claims.js`: the
    /// name a value every node must agree on has in the store, keyed under
    /// `label` where this process holds the digest key and plain where not.
    // Hot path (a password attempt, a one-time value): no span.
    pub fn shared_digest(
        &self,
        label: &str,
        scope: &str,
        value: &str,
    ) -> String {
        self.data_keys()
            .keyed_digest(label, &format!("{}\n{}", scope, value))
            .unwrap_or_else(|| {
                sts_cluster::membership::claim_digest(scope, value)
            })
    }

    /// Who hears of a dataset activated, and of a person's standing moved,
    /// on another node. `false`: somebody hears already.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn hear_risk_changes(
        &self,
        by: Arc<dyn crate::risk::RiskChanges>,
    ) -> bool {
        self.risk_changes.set(by).is_ok()
    }

    /// Installs the composition root's steps; before [`Persistence::start`].
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn set_hooks(&self, hooks: StoreHooks) {
        *self.hooks.lock().unwrap_or_else(PoisonError::into_inner) = hooks;
    }

    fn hooks(&self) -> StoreHooks {
        self.hooks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// [`Replication::catch_up`]: before the start, without a request's
    /// deadline. True where this process does not coordinate.
    ///
    /// [`Replication::catch_up`]: crate::replication::Replication::catch_up
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn catch_up(&self) -> bool {
        let replication = self
            .replication
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        match replication {
            Some(r) => r.catch_up().await,
            None => true,
        }
    }

    /// `syncNow()`: a read barrier's pull, one that STARTED after this call
    /// (`replication.rs`); `None` where this process does not coordinate.
    // Hot path (every request's read barrier): no span.
    pub async fn sync_now(&self) -> Option<crate::replication::Synced> {
        let replication = self
            .replication
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        match replication {
            Some(r) => Some(r.sync_now().await),
            None => None,
        }
    }

    /// WHOEVER WOULD REFUSE WITHOUT WHAT THE OTHER NODES COMMITTED WAITS HERE:
    /// until it has all been read, for as long as its operation still may
    /// (`time`, of `workers.readBarrierTimeoutMs`).
    /// A store that is only busy costs time and not a refusal. `Ok` at once
    /// where this process does not coordinate.
    // Hot path (every operation whose standing is asked again): no span.
    pub async fn caught_up(
        &self,
        time: Time,
    ) -> Result<(), crate::replication::Behind> {
        let replication = self
            .replication
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let Some(replication) = replication else {
            return Ok(());
        };
        replication.caught_up(self.may_wait(time)).await
    }

    /// What is left of the time an operation may wait for the store or for
    /// another node, `workers.readBarrierTimeoutMs` in all.
    // Hot path (every operation whose standing is asked again): no span.
    pub fn may_wait(&self, time: Time) -> Duration {
        let whole = self.settings.value_of("workers.readBarrierTimeoutMs");
        let whole = Duration::from_millis(whole.as_int().max(1).unsigned_abs());
        time.left(whole)
    }

    /// Opens the store and reads back what it holds: the keystore's data
    /// keys, the overrides, the realms, the directory. Fatal when the store
    /// cannot be read.
    pub async fn start(&self) -> Result<Restored, String> {
        let Some(driver) = self.driver.clone() else {
            tracing::info!(
                "persistence: off (persistence.mode=memory). Everything this service holds is in memory and goes \
                 when the process does."
            );
            return Ok(Restored::default());
        };
        {
            let mut st = self.state();
            st.enabled = true;
            st.restoring = true;
        }
        match self.restore(driver.as_ref()).await {
            Ok(restored) => {
                {
                    let mut st = self.state();
                    st.restoring = false;
                    st.restored = restored.clone();
                    st.directory_dirty = true;
                    st.dirty_everything = true;
                    st.generation += 1;
                    st.realms_dirty = self.persists_realms();
                    st.config_dirty = false;
                }
                let from = self.state().change_from;
                if let (Some(from), Some(me)) = (from, self.me.upgrade()) {
                    let applier: Arc<dyn crate::replication::Applier> = me;
                    *self
                        .replication
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner) =
                        Some(crate::replication::Replication::new(
                            driver.clone(),
                            Arc::downgrade(&applier),
                            from,
                        ));
                    tracing::info!(
                        "persistence: coordinating with other processes against this store, from change {}. The \
                         change log is the contract; it is pulled by the persistence.change-log-pull job.",
                        from
                    );
                }
                tracing::info!(
                    "persistence: {} store open; restored {} directory entry/entries, {} defined realm(s) and {} \
                     appconfig override(s).",
                    self.mode.as_str(),
                    restored.entries,
                    restored.realms,
                    restored.overrides
                );
                if let Err(e) = self.start_minted(&driver).await {
                    self.state().enabled = false;
                    return Err(e);
                }
                self.schedule();
                Ok(restored)
            }
            Err(e) => {
                {
                    let mut st = self.state();
                    st.restoring = false;
                    st.enabled = false;
                    st.last_error = e.clone();
                }
                Err(format!(
                    "{}persistence.mode is \"{}\" and the store could not be read: {}. Nothing in the store was \
                     changed.",
                    tag(codes::STS_STORE_0006),
                    self.mode.as_str(),
                    e
                ))
            }
        }
    }

    async fn restore(&self, driver: &dyn Driver) -> Result<Restored, String> {
        let mut restored = Restored::default();
        driver.open().await.map_err(|e| e.to_string())?;
        // THIS PROCESS'S ORIGIN, BEFORE ANYTHING READS IT (Node's
        // `adoptStableOrigin()`, 2026-09-18): the composition root's step.
        if let Some(step) = self.hooks().after_open {
            step().await?;
        }
        // THE CLUSTER GATE, BEFORE ANYTHING IS ARMED OR RESTORED (Node's
        // `cluster.gate()`, 2026-09-14, #46): the join, and a standby's
        // wait for the service lease.
        if let Some(step) = self.hooks().cluster_gate {
            step().await?;
        }
        // The change log's position BEFORE anything is read: a change
        // committed while this start reads is in the log after it.
        if let Some(log) = driver
            .change_log()
            .filter(|_| self.flag("persistence.coordinate"))
        {
            let from =
                log.latest_change_seq().await.map_err(|e| e.to_string())?;
            self.state().change_from = Some(from);
        }
        // THE KEYSTORE STARTS THE MOMENT THE STORE IS OPEN (#222), before
        // anything sealed is restored; a data key of ours that will not
        // unwrap stops the start here.
        let keys = crate::keystore::DataKeys::start(
            self.settings.clone(),
            &self.lifecycle,
            self.driver.clone(),
        )
        .await?;
        // The driver seals what it writes under these keys (#391) and opens
        // what it reads, the directory below included.
        if let Some(driver) = self.driver.as_ref() {
            driver.adopt_data_keys(&keys);
        }
        // EVERY STORED KEY SET IS CHECKED HERE, before anything binds: the
        // wrong key-encryption key stops the start rather than the first
        // signature (STS-KEYS-0029).
        if keys.stores_deks() {
            if let Some(driver) = self.driver.clone() {
                let sets = crate::key_sets::KeySets::new(driver, keys.clone());
                let read = sets.load().await?;
                tracing::info!(
                    "keystore: {} realm key set(s) read from the store and checked; they are held sealed.",
                    read
                );
                *self.key_sets.lock().unwrap_or_else(PoisonError::into_inner) =
                    Some(sets);
            }
        }
        *self
            .data_keys
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = keys;
        let saved = if self.persists_appconfig() {
            driver.load_overrides().await.map_err(|e| e.to_string())?
        } else {
            None
        };
        let sealed = SealedSettings::new(self.data_keys());
        let saved = sealed.open_overrides(saved.unwrap_or_default()).await;
        // One refused stays in the store, and out of the shadow.
        let refused =
            self.settings.apply_persisted_overrides(&saved, &Map::new());
        restored.overrides = saved.len() - refused.len();
        self.shadow().set_appconfig(saved, &refused);
        let rows = if self.persists_realms() {
            driver.load_realms().await.map_err(|e| e.to_string())?
        } else {
            None
        };
        for row in sealed.open_realms(rows.unwrap_or_default()).await {
            if self.restore_realm(&row) {
                restored.realms += 1;
            }
            let id = row.get("id").and_then(Json::as_str).unwrap_or("");
            if self.lifecycle.registry().get(id).is_some() {
                let taken = self.lifecycle.overrides(id).unwrap_or_default();
                let held = Persistence::held_shadow_row(&row, &taken, &[]);
                let mut shadow = self.shadow();
                shadow.set_realm(id, held);
                shadow.leave(id, Persistence::not_taken(&row, &taken));
            }
        }
        if let Some(by_realm) =
            driver.load_directory().await.map_err(|e| e.to_string())?
        {
            for (realm, entries) in by_realm {
                if entries.is_empty() {
                    continue;
                }
                if realm != DEFAULT_ID
                    && self.lifecycle.registry().get(&realm).is_none()
                {
                    tracing::warn!(
                        "{}persistence: the store holds {} entry/ies for the realm \"{}\", which is not defined. \
                         They are not loaded, and the next write will remove them. Turn persistence.realms on to \
                         restore realm definitions too.",
                        tag(codes::STS_STORE_0009),
                        entries.len(),
                        realm
                    );
                    continue;
                }
                restored.entries += entries.len();
                // The shadow is what the store holds: what was read back,
                // and nothing for a realm that was not.
                let put = self.directory.replace_realm(&realm, entries);
                let mut shadow = self.shadow();
                for (key, entry) in &put {
                    shadow.set_entry(
                        &realm,
                        key,
                        crate::merge::entry_json(entry).to_string(),
                    );
                }
            }
        }
        Ok(restored)
    }

    fn restore_realm(&self, row: &Json) -> bool {
        let text = |k: &str| {
            row.get(k).and_then(Json::as_str).unwrap_or("").to_string()
        };
        let id = text("id");
        if self.lifecycle.registry().get(&id).is_some() {
            tracing::warn!("persistence: the realm \"{}\" is already defined; the stored row was left alone.", id);
            return false;
        }
        let overrides = row
            .get("overrides")
            .and_then(Json::as_object)
            .cloned()
            .unwrap_or_default();
        match self.lifecycle.create(
            &id,
            &text("name"),
            &text("description"),
            &text("domain"),
            &overrides,
            true,
        ) {
            Err(e) => {
                tracing::error!(
                    "{}persistence: the stored realm \"{}\" could not be restored: {}",
                    tag(codes::STS_STORE_0007),
                    id,
                    e.sentences.join(" ")
                );
                false
            }
            Ok(_) => {
                if let Some(at) = row.get("createdAt").and_then(Json::as_i64) {
                    self.lifecycle.set_created_at(&id, at);
                }
                if let Some(since) = row
                    .get("retiringSince")
                    .and_then(Json::as_f64)
                    .filter(|n| *n > 0.0)
                {
                    if let Err(e) = self.lifecycle.update(
                        &id,
                        None,
                        None,
                        None,
                        None,
                        true,
                        Some(since),
                    ) {
                        tracing::warn!("persistence: \"{}\"'s retiring mark was not restored: {:?}", id, e.sentences);
                    }
                    if let Some(state) = self
                        .lifecycle
                        .retiring_state(&id)
                        .filter(|s| !s.in_progress)
                    {
                        tracing::warn!(
                            "{}persistence: the realm \"{}\" was restored half removed: {} {}",
                            tag(codes::STS_CORE_0123),
                            id,
                            state.why,
                            state.finish
                        );
                    }
                }
                true
            }
        }
    }

    /// Whether this process coordinates through a change log.
    pub fn coordinates(&self) -> bool {
        self.replication
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some()
    }

    /// Pulls and applies what other processes committed since the last
    /// pull: the `persistence.change-log-pull` job's work.
    pub async fn pull_changes(&self) -> Result<i64, String> {
        let replication = self
            .replication
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        match replication {
            Some(r) => r.pull().await,
            None => Ok(0),
        }
    }

    fn quietly<R>(&self, f: impl FnOnce() -> R) -> R {
        struct Restore(bool);
        impl Drop for Restore {
            fn drop(&mut self) {
                QUIET.set(self.0);
            }
        }
        let _restore = Restore(QUIET.replace(true));
        f()
    }

    /// Other processes' changes to the entries at some `(realm, key)`, an
    /// answer for each in their order: ONE TURN AGAINST THE FLUSHES AND ONE QUESTION OF THE STORE for
    /// all of them. A question that fails is asked again for each by itself.
    async fn apply_directory_changes(
        &self,
        driver: &dyn Driver,
        rows: &[(String, String)],
    ) -> Vec<StoreResult<()>> {
        let Some(log) = driver.change_log() else {
            return vec![Ok(()); rows.len()];
        };
        let mut owed: Vec<String> = Vec::new();
        let mut answers = Vec::with_capacity(rows.len());
        {
            let _flush = self.flush_lock.hold().await;
            let read = log.read_entries(rows.to_vec()).await;
            let mut found = match read {
                Ok(found) => found,
                Err(e) if rows.len() == 1 => return vec![Err(e)],
                Err(e) => {
                    tracing::warn!(
                        "persistence: {} changed entries could not be read \
                         in one round trip ({}); each is read on its own.",
                        rows.len(),
                        e
                    );
                    let mut found = crate::driver::EntriesRead::new();
                    for row in rows {
                        match log.read_entry(&row.0, &row.1).await {
                            Ok(None) => {}
                            Ok(Some(entry)) => {
                                found.insert(row.clone(), Ok(entry));
                            }
                            Err(e) => {
                                found.insert(row.clone(), Err(e));
                            }
                        }
                    }
                    found
                }
            };
            for row in rows {
                answers.push(match found.remove(row).transpose() {
                    Err(e) => Err(e),
                    Ok(theirs) => {
                        if self.take_entry(&row.0, &row.1, theirs) {
                            owed.push(row.1.clone());
                        }
                        Ok(())
                    }
                });
            }
        }
        for key in owed {
            self.directory_changed(Some(&key));
        }
        answers
    }

    /// Another process's change to one entry: the stored entry (`theirs`,
    /// read under the flush lock the caller still holds), unless this
    /// process holds a change of its own to it not yet written, which is
    /// merged with it. Whether the next flush owes the store that merge.
    fn take_entry(
        &self,
        realm: &str,
        key: &str,
        theirs: Option<StoredEntry>,
    ) -> bool {
        let base = self.shadow().entry(realm, key).map(str::to_string);
        // THE ENTRY REPLACED IS THE ENTRY MERGED. Another thread may write it
        // between the two, and its write is then merged too: on a copy at
        // first, so nobody waits for a merge, and after a few turns under the
        // directory's own lock, so a writer busy with this entry cannot hold
        // another node's change off, and every flush behind it.
        let decide = |live: Option<&StoredEntry>| {
            let keep = Persistence::kept_of_mine(
                base.as_deref(),
                live,
                theirs.as_ref(),
            );
            let next = match &keep {
                // Deleted here, and the store not told yet: it stands.
                Some(None) => None,
                Some(Some(mine)) => Some(Some(mine.clone())),
                None => Some(theirs.clone()),
            };
            (keep, next)
        };
        let mut settled = None;
        for _ in 0..MERGES_ON_A_COPY {
            let live = self.directory.entry_at(realm, key);
            let (keep, next) = decide(live.as_ref());
            let put = next.is_none_or(|next| {
                self.directory.swap_entry(realm, key, live.as_ref(), next)
            });
            if put {
                settled = Some(keep);
                break;
            }
        }
        let keep = settled.unwrap_or_else(|| {
            let mut kept = None;
            self.directory.settle_entry(realm, key, &mut |live| {
                let (keep, next) = decide(live);
                kept = keep;
                next
            });
            kept
        });
        {
            // WHAT THE STORE HOLDS, never the live entry read again: that
            // could be another thread's write, which would then be in both
            // and never be stored.
            let mut shadow = self.shadow();
            match (&theirs, &keep) {
                (None, _) => shadow.forget_entry(realm, key),
                (Some(entry), Some(_)) => shadow.set_entry(
                    realm,
                    key,
                    crate::merge::canonical_json(entry),
                ),
                (Some(entry), None) => shadow.set_entry(
                    realm,
                    key,
                    crate::merge::entry_json(entry).to_string(),
                ),
            }
        }
        matches!(keep, Some(Some(_)))
    }

    /// What stands of this process's own change to an entry another node
    /// changed: `None` when there is none, or the store's wins; otherwise
    /// the entry to hold, `None` for one deleted here.
    fn kept_of_mine(
        base: Option<&str>,
        live: Option<&StoredEntry>,
        theirs: Option<&StoredEntry>,
    ) -> Option<Option<StoredEntry>> {
        let now = live.map(|e| crate::merge::entry_json(e).to_string());
        if now.as_deref() == base {
            return None;
        }
        let base = base
            .and_then(|b| serde_json::from_str::<Json>(b).ok())
            .and_then(|b| crate::merge::entry_of_json(&b));
        let verdict = crate::merge::merge_entry(base.as_ref(), live, theirs);
        match (live, verdict.outcome) {
            // A local delete not yet written: it stands.
            (None, _) => Some(None),
            (
                _,
                crate::merge::Outcome::Mine | crate::merge::Outcome::Merged,
            ) => Some(verdict.entry),
            _ => None,
        }
    }

    /// The stored overrides of a realm row that the realm did not take.
    fn not_taken(row: &Json, taken: &Map<String, Json>) -> Map<String, Json> {
        row.get("overrides")
            .and_then(Json::as_object)
            .into_iter()
            .flatten()
            .filter(|(k, _)| !taken.contains_key(*k))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }

    /// `heldShadowRowOf()` (4d8af71d5): THE SHADOW OF A ROW THIS PROCESS HAS
    /// JUST TAKEN, LESS WHAT IT LEFT OUT. The shadow is what a flush diffs
    /// the live realm against, so a stored override the live realm does not
    /// hold reads as one CLEARED HERE, and the next flush deletes it from the
    /// store for every process. So a stored override is kept in the shadow
    /// only where the realm holds it, or where this process cleared it and
    /// has not written that yet (`cleared`). `taken` is what the realm TOOK
    /// from the row, never the realm read again: a setting another thread
    /// cleared since would then be missing from both sides, and its clear
    /// never written.
    fn held_shadow_row(
        row: &Json,
        taken: &Map<String, Json>,
        cleared: &[String],
    ) -> Json {
        let overrides: Map<String, Json> = row
            .get("overrides")
            .and_then(Json::as_object)
            .map(|stored| {
                stored
                    .iter()
                    .filter(|(k, _)| {
                        taken.contains_key(*k) || cleared.contains(k)
                    })
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect()
            })
            .unwrap_or_default();
        let retiring = row
            .get("retiringSince")
            .filter(|v| v.as_f64().is_some_and(|n| n > 0.0));
        json!({
            "name": row.get("name"),
            "description": row.get("description"),
            "overrides": overrides,
            "retiringSince": retiring,
        })
    }

    /// A stored realm row with this process's unwritten change on top.
    fn with_mine(row: &Json, mine: &crate::shadow::RealmChange) -> Json {
        let mut merged = row.clone();
        let mut overrides = row
            .get("overrides")
            .and_then(Json::as_object)
            .cloned()
            .unwrap_or_default();
        for k in &mine.cleared {
            overrides.shift_remove(k);
        }
        for (k, v) in &mine.set {
            overrides.insert(k.clone(), v.clone());
        }
        merged["overrides"] = Json::Object(overrides);
        if mine.name {
            merged["name"] = mine.row["name"].clone();
        }
        if mine.description {
            merged["description"] = mine.row["description"].clone();
        }
        let marked = row
            .get("retiringSince")
            .and_then(Json::as_f64)
            .is_some_and(|n| n > 0.0);
        if mine.retiring && !marked {
            merged["retiringSince"] = mine.row["retiringSince"].clone();
        }
        merged
    }

    /// Another process changed the realm registry: the stored rows, with
    /// this process's unwritten changes on top; a realm another node
    /// removed is removed here.
    ///
    /// The flush lock is held throughout, so no flush of this process can
    /// commit a realm row or move the shadow while the list is being read:
    /// Node, which has no such lock, counts the shadow's moves and reads the
    /// list again (`STS-STORE-0182`).
    async fn apply_realms_change(
        &self,
        driver: &dyn Driver,
    ) -> StoreResult<()> {
        if !self.persists_realms() {
            return Ok(());
        }
        let _flush = self.flush_lock.hold().await;
        let stored = SealedSettings::new(self.data_keys())
            .open_realms(driver.load_realms().await?.unwrap_or_default())
            .await;
        let id_of = |row: &Json| {
            row.get("id")
                .and_then(Json::as_str)
                .unwrap_or("")
                .to_string()
        };
        // A REALM REMOVED AND DEFINED AGAIN ELSEWHERE takes its directory
        // from the store whole: its entries may have been applied already,
        // into the predecessor's tree, and what that tree holds is not the
        // new realm's. Read before the realm is replaced, so nobody is
        // served a realm with nobody in it; a second read of a rare event.
        let recreated: HashSet<String> = stored
            .iter()
            .filter(|row| {
                let live = self.lifecycle.row(&id_of(row));
                Instance::of(row, live.as_ref()) == Instance::Recreated
            })
            .map(id_of)
            .collect();
        let mut trees = if recreated.is_empty() {
            crate::driver::Directory::new()
        } else {
            driver.load_directory().await?.unwrap_or_default()
        };
        let removed: Vec<String> =
            self.state().removed_here.iter().cloned().collect();
        let known = self.shadow().realm_ids();
        let stored_ids: HashSet<String> = stored.iter().map(id_of).collect();
        let gone: Vec<String> = known
            .iter()
            .filter(|id| {
                !stored_ids.contains(*id)
                    && self.lifecycle.registry().get(id).is_some()
            })
            .cloned()
            .collect();
        // A realm new here came with data keys that were read while the id
        // was gone, or was its predecessor's.
        let arrived = stored
            .iter()
            .any(|row| self.lifecycle.registry().get(&id_of(row)).is_none());
        let rekeyed = arrived || !recreated.is_empty();
        let mut pending = false;
        self.quietly(|| {
            for row in &stored {
                let id = id_of(row);
                if removed.contains(&id) {
                    let held =
                        Persistence::held_shadow_row(row, &Map::new(), &[]);
                    self.shadow().set_realm(&id, held);
                    continue;
                }
                if recreated.contains(&id) {
                    let tree = trees.remove(&id).unwrap_or_default();
                    self.replace_recreated(&id, row, tree);
                    continue;
                }
                pending |= self.apply_realm_row(&id, row);
            }
            for id in &gone {
                tracing::info!("persistence: the \"{}\" realm was removed by another node; removing it here.", id);
                if let Err(e) = self.lifecycle.remove(id) {
                    tracing::warn!("persistence: \"{}\" could not be removed here: {:?}", id, e.sentences);
                }
                self.shadow().forget_realm(id);
            }
        });
        if rekeyed {
            self.data_keys()
                .load(false)
                .await
                .map_err(crate::driver::StoreError::new)?;
        }
        // A realm defined here and not stored yet is owed too.
        pending |= !self
            .shadow()
            .realms_delta(&self.lifecycle.rows(), &removed)
            .upserts
            .is_empty();
        if pending {
            drop(_flush);
            self.realms_changed();
        }
        Ok(())
    }

    /// One stored realm row put into the registry, and the shadow set to
    /// what this process then holds of it. Whether this process still owes
    /// the store a change of its own to the realm.
    fn apply_realm_row(&self, id: &str, row: &Json) -> bool {
        let live = self.lifecycle.row(id);
        let was = self.shadow().realm(id).cloned();
        // What this process changed here and has not written rides on
        // top of the stored row: only of a realm the store was known
        // to hold.
        let mine = match (&live, &was) {
            (Some(l), Some(w)) => crate::shadow::realm_change_of(l, Some(w)),
            _ => None,
        };
        let merged = match &mine {
            Some(mine) => Persistence::with_mine(row, mine),
            None => row.clone(),
        };
        let outcome = match &live {
            None => {
                self.restore_realm(row);
                Replicated::Applied(
                    self.lifecycle.overrides(id).unwrap_or_default(),
                )
            }
            Some(live) => self.restore_realm_replicated(id, &merged, live),
        };
        match outcome {
            // A REFUSED REALM KEEPS ITS SHADOW: its live copy is the old
            // one, and a shadow advanced to the stored row made the
            // next flush write that old copy back over the store.
            Replicated::Refused => {}
            Replicated::Applied(taken) => {
                let cleared = mine
                    .as_ref()
                    .map(|m| m.cleared.clone())
                    .unwrap_or_default();
                let held = Persistence::held_shadow_row(row, &taken, &cleared);
                self.shadow().set_realm(id, held);
            }
        }
        mine.is_some()
    }

    /// A realm another node removed and defined again: the one held here is
    /// removed with everything it held, and the new one made from the
    /// stored row and the stored directory. An update would have kept the
    /// predecessor's sessions, tokens and people as the new realm's.
    fn replace_recreated(&self, id: &str, row: &Json, tree: Vec<StoredEntry>) {
        tracing::info!(
            "persistence: the \"{}\" realm was removed and defined again by \
             another node; the realm held here is replaced.",
            id
        );
        if let Err(e) = self.lifecycle.remove(id) {
            tracing::warn!(
                "persistence: \"{}\" could not be removed here: {:?}",
                id,
                e.sentences
            );
        }
        // ITS PEOPLE FIRST, then the realm: nobody is served it empty, and
        // nothing written into it here can be replaced by the tree.
        let put = self.directory.replace_realm(id, tree);
        {
            let mut shadow = self.shadow();
            shadow.forget_realm(id);
            for (key, entry) in &put {
                shadow.set_entry(
                    id,
                    key,
                    crate::merge::entry_json(entry).to_string(),
                );
            }
        }
        if !self.restore_realm(row) {
            self.directory.replace_realm(id, Vec::new());
            self.shadow().forget_realm(id);
            return;
        }
        let taken = self.lifecycle.overrides(id).unwrap_or_default();
        let held = Persistence::held_shadow_row(row, &taken, &[]);
        self.shadow().set_realm(id, held);
    }

    /// Another process's row for a realm held here, `live` being the row it
    /// was merged against.
    fn restore_realm_replicated(
        &self,
        id: &str,
        row: &Json,
        live: &Json,
    ) -> Replicated {
        let instance = Instance::of(row, Some(live));
        let text = |k: &str| {
            row.get(k).and_then(Json::as_str).unwrap_or("").to_string()
        };
        let map = |r: &Json| {
            r.get("overrides")
                .and_then(Json::as_object)
                .cloned()
                .unwrap_or_default()
        };
        // AN UNCHANGED ROW IS NOT AN UPDATE (Node, 2026-11-18): every stored
        // realm arrives here whenever ANY realm row changes, and a round of
        // the registry's watchers for each made one change cost the square
        // of the realm count.
        if instance == Instance::Same
            && crate::shadow::realm_change_of(row, Some(live)).is_none()
        {
            return Replicated::Applied(map(live));
        }
        let retiring = row
            .get("retiringSince")
            .and_then(Json::as_f64)
            .filter(|n| *n > 0.0);
        let was = |k: &str| {
            live.get(k).and_then(Json::as_str).unwrap_or("").to_string()
        };
        let base = sts_core::realm_lifecycle::ReplicaBase {
            name: was("name"),
            description: was("description"),
            overrides: map(live),
        };
        match self.lifecycle.update_replicated(
            id,
            &text("name"),
            &text("description"),
            &map(row),
            retiring,
            &base,
        ) {
            Ok(taken) => {
                if instance == Instance::Adopt {
                    if let Some(at) =
                        row.get("createdAt").and_then(Json::as_i64)
                    {
                        self.lifecycle.set_created_at(id, at);
                    }
                }
                Replicated::Applied(taken)
            }
            // Removed here by another thread meanwhile: nothing to keep.
            Err(_) if self.lifecycle.row(id).is_none() => {
                Replicated::Applied(Map::new())
            }
            Err(e) => {
                tracing::error!(
                    "{}persistence: the \"{}\" realm another process changed \
                     could not be applied here: {} This process keeps the \
                     realm as it was and does not write it back.",
                    tag(codes::STS_STORE_0174),
                    id,
                    e.sentences.join(" ")
                );
                Replicated::Refused
            }
        }
    }

    /// Another process changed the runtime overrides: the stored ones, with
    /// this process's unwritten changes on top.
    async fn apply_appconfig_change(
        &self,
        driver: &dyn Driver,
    ) -> StoreResult<()> {
        if !self.persists_appconfig() {
            return Ok(());
        }
        let _flush = self.flush_lock.hold().await;
        let saved = SealedSettings::new(self.data_keys())
            .open_overrides(driver.load_overrides().await?.unwrap_or_default())
            .await;
        let base = self.shadow().appconfig();
        let refused = self.settings.apply_persisted_overrides(&saved, &base);
        self.shadow().set_appconfig(saved, &refused);
        // What was set or reset here and is not stored yet is owed.
        let pending = self
            .shadow()
            .appconfig_delta(&self.settings.runtime_overrides());
        if !pending.is_empty() {
            drop(_flush);
            self.config_changed(None);
        }
        Ok(())
    }

    /// Writes what is pending and closes the store, for a clean shutdown.
    /// NO STEP OF IT WAITS FOR EVER: a database that does not answer, or a
    /// connection that nobody gives back, would keep the process until it is
    /// killed, and nobody would learn at which.
    pub async fn stop(&self) -> Result<(), String> {
        let last = in_time("the last write", LAST_WRITE, self.flush());
        let flushed = last.await.and_then(|flushed| flushed);
        if let Some(minted) = self.minted() {
            let keys = self.data_keys();
            let last = in_time(
                "the last write of what was issued",
                LAST_WRITE,
                minted.stop(&keys),
            );
            if let Err(e) = last.await.and_then(|done| done) {
                tracing::error!(
                    "persistence: the last minted flush failed: {}",
                    e
                );
            }
        }
        // Leaving the cluster and giving the origin back, after the last
        // write made under them and before the pool closes (Node's
        // `stop()`): the composition root's step.
        if let Some(step) = self.hooks().before_close {
            let step = in_time("leaving the cluster", LEAVING, step());
            if let Err(e) = step.await.and_then(|done| done) {
                tracing::warn!(
                    "persistence: what was owed before the store closes did not finish: {}",
                    e
                );
            }
        }
        self.state().stopped = true;
        if let Some(driver) = &self.driver {
            let closed = in_time(
                "closing the connections to the store",
                LEAVING,
                driver.close(),
            );
            closed.await?.map_err(|e| e.to_string())?;
        }
        flushed.map(|_| ())
    }

    /// What `/admin/database` and the API report.
    pub fn status(&self) -> Json {
        let st = self.state();
        json!({
            "mode": self.mode.as_str(),
            "enabled": st.enabled && !st.stopped,
            "restoring": st.restoring,
            "writes": st.writes,
            "failures": st.failures,
            "lastError": st.last_error,
            "pending": st.directory_dirty || st.realms_dirty || st.config_dirty,
            "restored": { "entries": st.restored.entries, "realms": st.restored.realms,
                          "overrides": st.restored.overrides },
            "shadowEntries": self.shadow().entry_count(),
            "minted": self.minted().map(|m| m.status()).unwrap_or(Json::Null),
        })
    }
}

impl crate::replication::Applier for Persistence {
    fn prefetch<'a>(
        &'a self,
        rows: &'a [&'a crate::driver::ChangeRow],
    ) -> crate::driver::StoreFuture<'a, ()> {
        Box::pin(async move {
            let Some(minted) = self.minted() else {
                return Ok(());
            };
            // A DATA KEY MADE IN THIS PAGE is adopted first: the minted rows
            // after it are sealed under it, names included, and a read ahead
            // that cannot open their names reads none of them.
            let keys = self.data_keys();
            if rows.iter().any(|r| {
                r.kind == "keys"
                    && r.realm.starts_with(crate::keystore::DEK_ROW_PREFIX)
            }) {
                keys.load(false)
                    .await
                    .map_err(crate::driver::StoreError::new)?;
            }
            minted.prefetch(&keys, rows).await;
            Ok(())
        })
    }

    fn run_of(&self, kind: &str) -> Option<&'static str> {
        match kind {
            "directory" => Some("directory"),
            "minted" | "minted-own" => Some("minted"),
            _ => None,
        }
    }

    fn apply_run<'a>(
        &'a self,
        rows: &'a [&'a crate::driver::ChangeRow],
    ) -> crate::driver::StoreFuture<'a, Vec<StoreResult<()>>> {
        Box::pin(async move {
            let run = rows.first().and_then(|row| self.run_of(&row.kind));
            match (run, &self.driver, self.minted()) {
                (Some("directory"), Some(driver), _) => {
                    let at: Vec<(String, String)> = rows
                        .iter()
                        .map(|row| (row.realm.clone(), row.key.clone()))
                        .collect();
                    let driver = driver.as_ref();
                    Ok(self.apply_directory_changes(driver, &at).await)
                }
                (Some("minted"), _, Some(minted)) => {
                    let keys = self.data_keys();
                    let applied = minted.apply_changes(&keys, rows).await;
                    let answer = |one: Result<bool, String>| {
                        one.map(|_| ()).map_err(crate::driver::StoreError::new)
                    };
                    Ok(applied.into_iter().map(answer).collect())
                }
                // No store, or none of what is minted: nothing to take in.
                (Some(_), _, _) => Ok(vec![Ok(()); rows.len()]),
                // Any other kind comes a row at a time.
                (None, _, _) => {
                    let mut answers = Vec::with_capacity(rows.len());
                    for row in rows {
                        answers.push(self.apply(row).await);
                    }
                    Ok(answers)
                }
            }
        })
    }

    fn end_prefetch(&self) {
        if let Some(minted) = self.minted() {
            minted.end_prefetch();
        }
    }

    fn apply<'a>(
        &'a self,
        row: &'a crate::driver::ChangeRow,
    ) -> crate::driver::StoreFuture<'a, ()> {
        Box::pin(async move {
            let Some(driver) = self.driver.clone() else {
                return Ok(());
            };
            match row.kind.as_str() {
                "realms" => self.apply_realms_change(driver.as_ref()).await,
                "appconfig" => {
                    self.apply_appconfig_change(driver.as_ref()).await
                }
                "directory" | "minted" | "minted-own" => {
                    let mut one = self.apply_run(&[row]).await?;
                    one.pop().unwrap_or(Ok(()))
                }
                // Another process made or destroyed a data key: read the
                // rows again, so what it sealed opens here.
                "keys"
                    if row
                        .realm
                        .starts_with(crate::keystore::DEK_ROW_PREFIX) =>
                {
                    self.data_keys()
                        .load(false)
                        .await
                        .map(|_| ())
                        .map_err(crate::driver::StoreError::new)
                }
                // A KEY SET OR A CERTIFICATE AUTHORITY another process
                // wrote: the store's current row is adopted
                // (`applyStoredChange()`).
                "keys" => match self.key_sets() {
                    Some(sets) => sets
                        .adopt(&row.realm)
                        .await
                        .map(|_| ())
                        .map_err(crate::driver::StoreError::new),
                    None => Ok(()),
                },
                crate::risk::DATASET_CHANGE => {
                    if let Some(by) = self.risk_changes.get() {
                        by.dataset_moved(&row.realm, &row.key);
                    }
                    Ok(())
                }
                crate::risk::STANDING_CHANGE => {
                    if let Some(by) = self.risk_changes.get() {
                        by.standing_moved(&row.realm, &row.key);
                    }
                    Ok(())
                }
                // Minted rows and the rest arrive with their stores.
                _ => Ok(()),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // tests

    use std::collections::HashMap;

    use sts_core::mode::Mode;
    use sts_core::realm::{RealmRegistry, SettingsEnvironment};

    use super::*;
    use crate::merge::{entry_json, merge_entry, Outcome};
    use crate::model::DirectoryOutcome;
    use crate::shadow::{Diff, Upsert};

    /// A step that never ends does not keep the process, and is named.
    #[tokio::test(start_paused = true)]
    async fn a_stop_ends_though_what_it_waits_for_does_not() {
        let settings = Arc::new(Settings::new(json!({}), HashMap::new()));
        let registry = Arc::new(RealmRegistry::new(Arc::new(
            SettingsEnvironment::new(settings.clone(), Vec::new()),
        )));
        let mode = Arc::new(Mode::new(settings.clone()));
        let lifecycle = RealmLifecycle::new(registry, settings.clone(), mode);
        let me = Persistence::new(
            StoreMode::Memory,
            None,
            settings,
            lifecycle,
            Arc::new(MemoryDirectory::default()),
        );
        me.set_hooks(StoreHooks {
            before_close: Some(Arc::new(|| Box::pin(std::future::pending()))),
            ..StoreHooks::default()
        });
        let stopped = tokio::time::timeout(4 * LEAVING, me.stop()).await;
        assert_eq!(stopped, Ok(Ok(())), "it waited for a step for ever");
        let never = std::future::pending::<()>();
        let said = in_time("a step", LEAVING, never).await;
        assert_eq!(said, Err("a step had not ended after 5 s".into()));
    }

    fn in_memory() -> (Arc<Persistence>, Arc<MemoryDirectory>) {
        let settings = Arc::new(Settings::new(json!({}), HashMap::new()));
        let registry = Arc::new(RealmRegistry::new(Arc::new(
            SettingsEnvironment::new(settings.clone(), Vec::new()),
        )));
        let lifecycle = RealmLifecycle::new(
            registry,
            settings.clone(),
            Arc::new(Mode::new(settings.clone())),
        );
        let directory = Arc::new(MemoryDirectory::default());
        let me = Persistence::new(
            StoreMode::Memory,
            None,
            settings,
            lifecycle,
            directory.clone(),
        );
        (me, directory)
    }

    /// An entry deleted here while the flush that wrote it was out: the
    /// store's verdict does not put it back, and the deletion is owed.
    #[test]
    fn a_verdict_does_not_undo_a_deletion_made_meanwhile() {
        let (me, directory) = in_memory();
        let sent = StoredEntry {
            dn: "uid=a".to_string(),
            ..StoredEntry::default()
        };
        let mut merged = sent.clone();
        merged
            .attributes
            .insert("cn".to_string(), vec!["theirs".to_string()]);
        let diff = Diff {
            upserts: vec![Upsert {
                realm: "default".to_string(),
                key: "uid=a".to_string(),
                json: entry_json(&sent).to_string(),
                entry: sent.clone(),
                base: None,
            }],
            ..Diff::default()
        };
        let verdict = || {
            vec![DirectoryOutcome {
                realm: "default".to_string(),
                key: "uid=a".to_string(),
                outcome: Outcome::Merged,
                entry: Some(merged.clone()),
            }]
        };
        me.apply_outcomes(&diff, verdict());
        assert_eq!(directory.entry_at("default", "uid=a"), None);
        // Still as it was sent: the verdict is taken.
        directory.put("default", sent);
        me.apply_outcomes(&diff, verdict());
        assert_eq!(directory.entry_at("default", "uid=a"), Some(merged));
    }

    fn entry(attributes: &[(&str, &str)]) -> StoredEntry {
        let mut e = StoredEntry {
            dn: "uid=a".to_string(),
            ..StoredEntry::default()
        };
        for (name, value) in attributes {
            e.attributes
                .insert(name.to_string(), vec![value.to_string()]);
        }
        e
    }

    /// An entry changed here while the flush that wrote it was out keeps the
    /// change and undoes nothing that another node wrote: not here, and not
    /// in the store at the next flush.
    #[test]
    fn a_change_made_meanwhile_undoes_nothing_another_node_wrote() {
        const ONE: (&str, &str) = ("entryuuid", "one");
        const TWO: (&str, &str) = ("entryuuid", "two");
        const MINE: (&str, &str) = ("title", "changed here");
        const WAS: (&str, &str) = ("cn", "as it was");
        const NOW: (&str, &str) = ("cn", "changed there");
        let texts = |e: Option<StoredEntry>| e.map(|e| e.attributes);
        let mut wrong = Vec::new();
        for (what, sent, live, stored, wanted) in [
            (
                "both changes are kept",
                entry(&[ONE]),
                entry(&[ONE, MINE]),
                Some(entry(&[ONE, NOW])),
                Some(entry(&[ONE, MINE, NOW])),
            ),
            (
                "what the other node changed is not set back",
                entry(&[ONE, WAS]),
                entry(&[ONE, WAS, MINE]),
                Some(entry(&[ONE, NOW])),
                Some(entry(&[ONE, NOW, MINE])),
            ),
            (
                "what the other node removed stays removed",
                entry(&[ONE, WAS]),
                entry(&[ONE, WAS, MINE]),
                Some(entry(&[ONE])),
                Some(entry(&[ONE, MINE])),
            ),
            (
                "of two entries made at once the one stored first stands",
                entry(&[TWO, WAS]),
                entry(&[TWO, WAS, MINE]),
                Some(entry(&[ONE, NOW])),
                Some(entry(&[ONE, NOW])),
            ),
            (
                "an entry the other node deleted stays deleted",
                entry(&[ONE, WAS]),
                entry(&[ONE, WAS, MINE]),
                None,
                None,
            ),
            (
                "one made anew here is another entry",
                entry(&[ONE, WAS]),
                entry(&[TWO, MINE]),
                None,
                Some(entry(&[TWO, MINE])),
            ),
        ] {
            let (me, directory) = in_memory();
            let diff = Diff {
                upserts: vec![Upsert {
                    realm: "default".to_string(),
                    key: "uid=a".to_string(),
                    json: entry_json(&sent).to_string(),
                    entry: sent,
                    base: None,
                }],
                ..Diff::default()
            };
            directory.put("default", live);
            let outcome = match stored {
                Some(_) => Outcome::Merged,
                None => Outcome::Deleted,
            };
            let verdict = DirectoryOutcome {
                realm: "default".to_string(),
                key: "uid=a".to_string(),
                outcome,
                entry: stored.clone(),
            };
            me.apply_outcomes(&diff, vec![verdict]);
            let held = directory.entry_at("default", "uid=a");
            if held != wanted {
                wrong.push(format!("{what}, here: {:?}", texts(held.clone())));
            }
            // The next flush meets the row, against what the shadow says.
            let shadow = me.shadow().entry("default", "uid=a").map(|was| {
                let was = serde_json::from_str(was).unwrap();
                crate::merge::entry_of_json(&was).unwrap()
            });
            let in_store = |e: &Option<StoredEntry>| {
                e.as_ref().map(|e| entry_json(e).to_string())
            };
            assert_eq!(in_store(&shadow), in_store(&stored), "{what}");
            let next = match held {
                Some(held) => {
                    let (was, there) = (shadow.as_ref(), stored.as_ref());
                    merge_entry(was, Some(&held), there).entry
                }
                None => stored,
            };
            let next = texts(next);
            if next != texts(wanted) {
                wrong.push(format!("{what}, stored: {next:?}"));
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }
}
