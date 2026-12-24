// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A store becomes per realm at its DECLARATION and nowhere else
//! (`common/realms.js`'s `map()`, `sharedMap()` and the handle registry;
//! root CLAUDE.md, trust realms rule 2).
//!
//! * [`RealmMap`] is a map per trust realm. Every read and write lands in
//!   the AMBIENT realm's partition; [`RealmMap::in_realm`] names one,
//!   and a write through it belongs to that realm however the ambient one
//!   is set (a sweep walks every realm from outside all of them).
//! * **An id this process has not heard of is its own partition**, not the
//!   default realm's: a replicated row often arrives before its realm does,
//!   and it waits where the realm will look. The empty id IS the default
//!   realm.
//! * **A removed realm takes no rows** until it is defined again: a row
//!   arriving after the purge would rebuild the partition the purge
//!   emptied.
//! * **A store declared with a handle is persisted**: every write is
//!   reported to the persistence observer (handle, realm, key) — a delete
//!   whether or not the key was held, a clear key by key before it clears —
//!   and `restore` and `remove` write WITHOUT reporting, because what a
//!   restore just read must not be written straight back. A handle declared
//!   twice is refused (`STS-CORE-0022`) and that store is not persisted.
//! * [`SharedMap`] is one map for the whole process, reported under the
//!   realm `''`.
//!
//! * **Inside a unit of work a write is private** (`unit.rs`): it goes into
//!   the unit's write set, a read of the same unit sees it, and the shared
//!   copy, the journal and everybody else learn of it when the unit is
//!   committed. What happens when two units wrote one key is DECLARED
//!   ([`OnConflict`], `tombstone`, `merge_row`), and the default refuses the
//!   later one.
//! * **An INDEPENDENT store is outside every unit** ([`StoreSpec::independent`]):
//!   a replay cache, a rate limit, a revocation, a counter. Its write stands
//!   whatever becomes of the operation, for the reason it is declared with.
//!   The array and object shapes ([`RealmVec`], [`RealmObj`]) hold rings and
//!   counters only and are always independent; the test over the register of
//!   stores holds that each declaration says so.

use std::collections::HashMap;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, PoisonError, RwLock, Weak};

use indexmap::IndexMap;
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::Value as Json;

pub use crate::cells::Reason;
use crate::cells::{
    Cells, Files, Kind, Opening, Place, Row, Settle, Settled, Staged,
};
use crate::errors::codes;
use crate::log::tag;
use crate::realm::{self, DEFAULT_ID};
use crate::realm_lifecycle::RealmLifecycle;
use crate::unit;

/// How two processes' copies of a store combine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Merge {
    /// A write is an ASSIGNMENT: the later one wins.
    Replace,
    /// A write is an INCREMENT (a counter, a ring): each process writes only
    /// its own row and the fan-in is where the value is reported.
    Own,
}

/// How long a row is kept in the store.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Retain {
    /// Until the store deletes it.
    Keep,
    /// Short-lived by nature: dropped at the next start past
    /// `persistence.mintedRetention`.
    Age,
}

/// What happens to the later of two units that wrote one key, where neither
/// `tombstone` nor `merge_row` settles it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum OnConflict {
    /// It is refused, and the client sends it again.
    #[default]
    Checked,
    /// Its value stands.
    LaterStands(Reason),
}

pub type MergeRow = Arc<dyn Fn(&Json, &Json) -> Json + Send + Sync>;
pub type ExpiresAt = Arc<dyn Fn(&Json, &str) -> Option<f64> + Send + Sync>;

/// What a store says about its rows when it is declared.
#[derive(Clone)]
pub struct StoreSpec {
    /// The handle its rows are written under; `None` for a store that is
    /// not persisted (the embedded directory is one).
    pub persist: Option<String>,
    pub merge: Merge,
    /// A deleted key is ENDED: a later write of it is refused, so a node
    /// holding an old copy cannot bring it back.
    pub tombstone: bool,
    /// The row is edited in place by several nodes; the flush writes what
    /// this answers. Pure, and convergent.
    pub merge_row: Option<MergeRow>,
    pub on_conflict: OnConflict,
    /// A write is made at once and stands whatever becomes of the operation
    /// that made it (Node's `independent:`).
    pub independent: Option<Reason>,
    /// A row is taken out by who WON the claim of this scope for it, and by
    /// nobody before: the value is spent once by its claim, across nodes. A
    /// unit that deletes a row without one is refused at its end. A loser
    /// that deleted first would be committed first, and the winner refused
    /// for it.
    pub spent_by: Option<&'static str>,
    /// A write is a tally of what a request did, not a thing it did.
    pub observation: bool,
    pub retain: Retain,
    /// The instant a row stops being worth anything, never earlier.
    pub expires_at: Option<ExpiresAt>,
}

impl StoreSpec {
    /// A store not persisted.
    pub fn memory() -> StoreSpec {
        StoreSpec {
            persist: None,
            merge: Merge::Replace,
            tombstone: false,
            merge_row: None,
            on_conflict: OnConflict::Checked,
            independent: None,
            spent_by: None,
            observation: false,
            retain: Retain::Keep,
            expires_at: None,
        }
    }

    /// A store persisted under `handle`.
    pub fn persisted(handle: &str) -> StoreSpec {
        StoreSpec {
            persist: Some(handle.to_string()),
            ..StoreSpec::memory()
        }
    }
}

fn name_of(spec: &StoreSpec) -> String {
    spec.persist
        .clone()
        .unwrap_or_else(|| "(undeclared)".to_string())
}

/// A store's declaration, put to a key whose base moved. The same function
/// settles two nodes that wrote one row (`merge_row`), so a conflict inside
/// a process and one between nodes have one answer.
struct ByDeclaration {
    name: String,
    spec: StoreSpec,
}

impl ByDeclaration {
    fn of(spec: &StoreSpec) -> ByDeclaration {
        ByDeclaration {
            name: name_of(spec),
            spec: spec.clone(),
        }
    }

    /// Two values of a store that merges its rows.
    fn merged<V>(&self, merge: &MergeRow, mine: &V, theirs: &V) -> Settled<V>
    where
        V: Serialize + DeserializeOwned,
    {
        let sent = serde_json::to_value(mine)
            .and_then(|m| serde_json::to_value(theirs).map(|t| (m, t)))
            .and_then(|(m, t)| serde_json::from_value::<V>(merge(&m, &t)));
        match sent {
            Ok(v) => Settled::Row(Some(Arc::new(v))),
            Err(e) => {
                tracing::error!(
                    "{}realms: \"{}\" could not merge a row two operations \
                     wrote, so the later one is refused: {}",
                    tag(codes::STS_CORE_0042),
                    self.name,
                    e
                );
                Settled::Refused
            }
        }
    }
}

impl<V> Settle<V> for ByDeclaration
where
    V: Serialize + DeserializeOwned,
{
    fn settle(
        &self,
        _key: &str,
        _base: Option<&V>,
        mine: Option<&V>,
        theirs: Option<&V>,
    ) -> Settled<V> {
        let merge = self.spec.merge_row.as_ref();
        match (mine, theirs, merge) {
            (Some(m), Some(t), Some(f)) => return self.merged(f, m, t),
            // Ended is ended, whichever of the two ended it.
            (None, Some(_), _) if self.spec.tombstone => return Settled::Mine,
            (Some(_), None, _) if self.spec.tombstone => {
                return Settled::Theirs
            }
            // Both took the row out. Where a row merges it is an edited
            // record and it is gone, as each of them meant. Anywhere else a
            // delete may be how a single-use value is SPENT, and it is
            // spent once.
            (None, None, Some(_)) => return Settled::Theirs,
            _ => {}
        }
        match self.spec.on_conflict {
            OnConflict::Checked => Settled::Refused,
            OnConflict::LaterStands(_) => Settled::Mine,
        }
    }
}

/// `expiryField()`: a row's own expiry is one field of it, or the value
/// itself when it is a number, in milliseconds (`scale` 1) or seconds
/// (`scale` 1000); anything not a positive number does not expire.
pub fn expiry_field(field: Option<&'static str>, scale: f64) -> ExpiresAt {
    let factor = if scale > 0.0 { scale } else { 1.0 };
    Arc::new(move |value: &Json, _key: &str| {
        let raw = match field {
            None => Some(value),
            Some(f) => value.get(f),
        };
        let n = match raw {
            Some(Json::Number(n)) => n.as_f64(),
            Some(Json::String(s)) => match s.trim().parse::<f64>() {
                Ok(n) => Some(n),
                Err(_) => chrono::DateTime::parse_from_rfc3339(s)
                    .ok()
                    .map(|t| t.timestamp_millis() as f64 / factor),
            },
            _ => None,
        }?;
        (n.is_finite() && n > 0.0).then_some(n * factor)
    })
}

/// What persistence reaches a declared store through.
pub trait StoreAccess: Send + Sync {
    /// Every row of one realm's partition.
    fn dump(&self, realm: &str) -> Vec<(String, Json)>;
    fn read(&self, realm: &str, key: &str) -> Option<Json>;
    /// Writes a stored row WITHOUT reporting it.
    fn restore(&self, realm: &str, key: &str, value: Json);
    /// Removes a row another process deleted, without reporting it.
    fn remove(&self, realm: &str, key: &str);
    /// Writes or deletes a row AS A CALLER OF THE STORE DOES, into its unit
    /// of work and reported: how a test that knows a store only by its
    /// handle holds it to its declaration. `Err` for a store whose rows are
    /// not written one key at a time, and for a value that is not a row.
    fn write(
        &self,
        _realm: &str,
        _key: &str,
        _value: Option<Json>,
    ) -> Result<(), String> {
        Err("its rows are not written by key".to_string())
    }
    /// Decides a row under the lock every write of it takes, without
    /// reporting it: `f` is handed the row held and answers what to hold
    /// (`Some(None)`: nothing), or `None` to leave it. The compare-and-set
    /// another node's row is applied with: a write made here since the row
    /// was read is not undone by it. `f` may not ask any store anything.
    ///
    /// What is here serves the array and object shapes: their rows are
    /// this process's own (`Merge::Own`), so no other node's row is ever
    /// applied over one, and there is nothing to compare with.
    fn decide(&self, realm: &str, key: &str, f: Decide<'_>) {
        match f(self.read(realm, key).as_ref()) {
            Some(Some(value)) => self.restore(realm, key, value),
            Some(None) => self.remove(realm, key),
            None => {}
        }
    }
}

/// What [`StoreAccess::decide`] asks.
pub type Decide<'a> = &'a mut dyn FnMut(Option<&Json>) -> Option<Option<Json>>;

/// One declared store.
pub struct DeclaredHandle {
    pub handle: String,
    /// `map` or `shared-map`.
    pub shape: &'static str,
    /// `realm` or `shared`.
    pub scope: &'static str,
    pub spec: StoreSpec,
    pub access: Arc<dyn StoreAccess>,
}

type Observer = Arc<dyn Fn(&str, &str, Option<&str>) + Send + Sync>;

/// Every handle declared, in declaration order, and the observer each write
/// is reported to.
#[derive(Default)]
pub struct StoreHandles {
    declared: RwLock<Vec<Arc<DeclaredHandle>>>,
    observer: RwLock<Option<Observer>>,
}

impl StoreHandles {
    pub fn new() -> Arc<StoreHandles> {
        Arc::new(StoreHandles::default())
    }

    /// Declares a handle, or refuses a second store under one handle: two
    /// stores sharing a name would each overwrite the other's rows, and the
    /// damage would show one restart later. Refused rather than fatal: at
    /// worst that store is not persisted.
    fn declare(
        &self,
        spec: &StoreSpec,
        shape: &'static str,
        scope: &'static str,
        access: Arc<dyn StoreAccess>,
    ) -> Option<String> {
        let handle = spec.persist.clone()?;
        let mut declared = self
            .declared
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(already) = declared.iter().find(|h| h.handle == handle) {
            tracing::error!(
                "{}realms: the handle \"{}\" is declared TWICE ({} and {}). The second declaration will not be \
                 persisted: two stores under one handle would each overwrite the other's rows, and the damage would \
                 only be visible one restart later.",
                tag(codes::STS_CORE_0022),
                handle,
                already.shape,
                shape
            );
            return None;
        }
        declared.push(Arc::new(DeclaredHandle {
            handle: handle.clone(),
            shape,
            scope,
            spec: spec.clone(),
            access,
        }));
        Some(handle)
    }

    /// Installs the observer every write is reported to. Consulted per write,
    /// so stores declared before it are reached too.
    pub fn set_persist_observer(&self, f: Observer) {
        *self
            .observer
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Some(f);
    }

    fn observing(&self) -> bool {
        self.observer
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some()
    }

    /// Reports one write; a store that cannot report must not fail the
    /// request that wrote (`STS-CORE-0023`).
    fn note(&self, handle: &str, realm: &str, key: Option<&str>) {
        let observer = self
            .observer
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(f) = observer {
            if catch_unwind(AssertUnwindSafe(|| f(handle, realm, key))).is_err()
            {
                tracing::error!(
                    "{}realms: \"{}\" could not report a write.",
                    tag(codes::STS_CORE_0023),
                    handle
                );
            }
        }
    }

    pub fn handles(&self) -> Vec<Arc<DeclaredHandle>> {
        self.declared
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// One handle by name: a stored handle nothing declares is an older
    /// build's row, which a restore reports and passes over.
    pub fn handle_for(&self, name: &str) -> Option<Arc<DeclaredHandle>> {
        self.declared
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .find(|h| h.handle == name)
            .cloned()
    }
}

/// The partition a realm id names: the empty id is the default realm, and
/// an id not yet heard of is its own.
pub fn partition_id(realm: &str) -> &str {
    if realm.is_empty() {
        DEFAULT_ID
    } else {
        realm
    }
}

/// A store's own rule for rows other processes send: the value to hold
/// (`None`: hold nothing new), and whether a removal is allowed. A rule that
/// fails applies nothing (`STS-CORE-0042`).
pub trait Reconcile<V>: Send + Sync {
    fn restore(
        &self,
        key: &str,
        incoming: V,
        held: Option<&V>,
        realm: &str,
    ) -> Result<Option<V>, String>;
    fn remove(
        &self,
        _key: &str,
        _held: Option<&V>,
        _realm: &str,
    ) -> Result<bool, String> {
        Ok(true)
    }
}

type Partition<V> = Arc<Cells<V>>;

struct Inner<V> {
    // realm: forgotten with it (`on_remove`).
    partitions: RwLock<HashMap<String, Partition<V>>>,
    handle: RwLock<Option<String>>,
    name: String,
    handles: Arc<StoreHandles>,
    lifecycle: Weak<RealmLifecycle>,
    reconcile: Option<Arc<dyn Reconcile<V>>>,
    /// A shared store reports every write under the realm `''`.
    shared: bool,
    independent: bool,
    spent_by: Option<&'static str>,
    settle: Arc<ByDeclaration>,
    files: Option<Files<V>>,
}

impl<V> Inner<V> {
    fn partition(&self, realm: &str) -> Partition<V> {
        let id = partition_id(realm);
        // WORK THAT OUTLIVED ITS REALM keeps what it writes to itself: a
        // realm made again under the id finds nothing of the old one.
        if !self.serves(id) {
            return Partition::default();
        }
        if let Some(p) = self
            .partitions
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(id)
        {
            return p.clone();
        }
        self.partitions
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(id.to_string())
            .or_insert_with(|| Arc::new(Cells::filed(self.files.clone())))
            .clone()
    }

    fn note(&self, realm: &str, key: &str) {
        if let Some(handle) = self
            .handle
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .as_deref()
        {
            let realm = if self.shared { "" } else { partition_id(realm) };
            self.handles.note(handle, realm, Some(key));
        }
    }

    fn journals(&self) -> bool {
        self.handle
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some()
            && self.handles.observing()
    }

    fn serves(&self, id: &str) -> bool {
        self.lifecycle.upgrade().is_none_or(|l| l.serves(id))
    }

    fn accepts(&self, realm: &str) -> bool {
        self.lifecycle
            .upgrade()
            .is_none_or(|l| l.accepts_rows(partition_id(realm)))
    }

    /// Whether `part` is still this realm's partition: a realm removed took
    /// its rows with it, and one defined again has others.
    fn holds(&self, realm: &str, part: &Partition<V>) -> bool {
        self.partitions
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(partition_id(realm))
            .is_some_and(|p| Arc::ptr_eq(p, part))
    }
}

impl<V: DeserializeOwned> Inner<V> {
    /// The row to hold for one another process sent, by this store's rule.
    fn incoming(
        &self,
        realm: &str,
        key: &str,
        value: Json,
        held: Option<&V>,
    ) -> Option<Row<V>> {
        if !self.accepts(realm) {
            return None;
        }
        let value: V = match serde_json::from_value(value) {
            Ok(v) => v,
            Err(e) => {
                tracing::error!(
                    "{}realms: \"{}\" could not read a stored row under \"{}\", so it was NOT applied: {}",
                    tag(codes::STS_CORE_0042),
                    self.name,
                    key,
                    e
                );
                return None;
            }
        };
        let Some(rule) = &self.reconcile else {
            return Some(Some(Arc::new(value)));
        };
        match rule.restore(key, value, held, partition_id(realm)) {
            Ok(v) => v.map(|v| Some(Arc::new(v))),
            Err(e) => {
                tracing::error!(
                    "{}realms: \"{}\" could not reconcile a stored row under \"{}\", so it was NOT applied and what \
                     this process held is unchanged: {}",
                    tag(codes::STS_CORE_0042),
                    self.name,
                    key,
                    e
                );
                None
            }
        }
    }

    /// Whether a row another process removed goes, by this store's rule.
    fn outgoing(
        &self,
        realm: &str,
        key: &str,
        held: Option<&V>,
    ) -> Option<Row<V>> {
        let Some(rule) = &self.reconcile else {
            return Some(None);
        };
        match rule.remove(key, held, partition_id(realm)) {
            Ok(allowed) => allowed.then_some(None),
            Err(e) => {
                tracing::error!(
                    "{}realms: \"{}\" could not reconcile a stored removal of \"{}\", so it was NOT applied and \
                     what this process held is unchanged: {}",
                    tag(codes::STS_CORE_0042),
                    self.name,
                    key,
                    e
                );
                None
            }
        }
    }
}

/// A map per trust realm.
pub struct RealmMap<V> {
    inner: Arc<Inner<V>>,
}

impl<V> Clone for RealmMap<V> {
    fn clone(&self) -> Self {
        RealmMap {
            inner: self.inner.clone(),
        }
    }
}

struct MapAccess<V>(Weak<Inner<V>>);

impl<V> StoreAccess for MapAccess<V>
where
    V: Clone + Serialize + DeserializeOwned + Send + Sync + 'static,
{
    fn dump(&self, realm: &str) -> Vec<(String, Json)> {
        let Some(inner) = self.0.upgrade() else {
            return Vec::new();
        };
        inner
            .partition(realm)
            .entries()
            .into_iter()
            .filter_map(|(k, v)| {
                serde_json::to_value(v.as_ref()).ok().map(|j| (k, j))
            })
            .collect()
    }

    fn read(&self, realm: &str, key: &str) -> Option<Json> {
        let inner = self.0.upgrade()?;
        let row = inner.partition(realm).get(key)?;
        serde_json::to_value(row.as_ref()).ok()
    }

    fn restore(&self, realm: &str, key: &str, value: Json) {
        self.decide(realm, key, &mut |_| Some(Some(value.clone())));
    }

    fn remove(&self, realm: &str, key: &str) {
        self.decide(realm, key, &mut |_| Some(None));
    }

    fn write(
        &self,
        realm: &str,
        key: &str,
        value: Option<Json>,
    ) -> Result<(), String> {
        let inner = self.0.upgrade().ok_or("the store is gone")?;
        let view = RealmMap { inner }.in_realm(realm);
        match value {
            Some(v) => view.set(
                key,
                serde_json::from_value(v).map_err(|e| e.to_string())?,
            ),
            None => {
                view.delete(key);
            }
        }
        Ok(())
    }

    fn decide(&self, realm: &str, key: &str, f: Decide<'_>) {
        let Some(inner) = self.0.upgrade() else {
            return;
        };
        let decided = |held: Option<&V>| {
            let held_json = held.and_then(|v| serde_json::to_value(v).ok());
            match f(held_json.as_ref())? {
                Some(value) => inner.incoming(realm, key, value, held),
                None => inner.outgoing(realm, key, held),
            }
        };
        inner.partition(realm).decide(key, decided, || {});
    }
}

/// One realm's partition of a [`RealmMap`], journalling under that realm.
pub struct RealmView<V> {
    inner: Arc<Inner<V>>,
    realm: String,
    part: Partition<V>,
}

impl<V> RealmMap<V>
where
    V: Clone + Serialize + DeserializeOwned + Send + Sync + 'static,
{
    /// Declares a per-realm map, purged when a realm is removed.
    pub fn new(
        lifecycle: &Arc<RealmLifecycle>,
        handles: &Arc<StoreHandles>,
        spec: StoreSpec,
    ) -> RealmMap<V> {
        RealmMap::with_reconcile(lifecycle, handles, spec, None)
    }

    /// The same, with the store's rule for rows other processes send.
    pub fn with_reconcile(
        lifecycle: &Arc<RealmLifecycle>,
        handles: &Arc<StoreHandles>,
        spec: StoreSpec,
        reconcile: Option<Arc<dyn Reconcile<V>>>,
    ) -> RealmMap<V> {
        RealmMap::declared(lifecycle, handles, spec, reconcile, None)
    }

    /// [`RealmMap::new`] with the values each row is found under besides
    /// its key ([`RealmView::under`]): Node's `indexBy`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn filed(
        lifecycle: &Arc<RealmLifecycle>,
        handles: &Arc<StoreHandles>,
        spec: StoreSpec,
        files: Files<V>,
    ) -> RealmMap<V> {
        RealmMap::declared(lifecycle, handles, spec, None, Some(files))
    }

    fn declared(
        lifecycle: &Arc<RealmLifecycle>,
        handles: &Arc<StoreHandles>,
        spec: StoreSpec,
        reconcile: Option<Arc<dyn Reconcile<V>>>,
        files: Option<Files<V>>,
    ) -> RealmMap<V> {
        let inner = Arc::new(Inner {
            partitions: RwLock::new(HashMap::new()),
            handle: RwLock::new(None),
            name: name_of(&spec),
            handles: handles.clone(),
            lifecycle: Arc::downgrade(lifecycle),
            reconcile,
            shared: false,
            independent: spec.independent.is_some(),
            spent_by: spec.spent_by,
            settle: Arc::new(ByDeclaration::of(&spec)),
            files,
        });
        let handle = handles.declare(
            &spec,
            "map",
            "realm",
            Arc::new(MapAccess(Arc::downgrade(&inner))),
        );
        *inner.handle.write().unwrap_or_else(PoisonError::into_inner) = handle;
        let weak = Arc::downgrade(&inner);
        lifecycle.on_remove(Arc::new(move |id: &str| {
            if let Some(inner) = weak.upgrade() {
                inner
                    .partitions
                    .write()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(id);
            }
        }));
        RealmMap { inner }
    }

    fn current(&self) -> RealmView<V> {
        self.in_realm(&realm::current_id())
    }

    /// One realm's partition by name.
    pub fn in_realm(&self, realm: &str) -> RealmView<V> {
        let realm = partition_id(realm).to_string();
        RealmView {
            part: self.inner.partition(&realm),
            inner: self.inner.clone(),
            realm,
        }
    }

    /// Every partition held, by realm id.
    pub fn realm_ids(&self) -> Vec<String> {
        self.inner
            .partitions
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .keys()
            .cloned()
            .collect()
    }

    pub fn handle(&self) -> Option<String> {
        self.inner
            .handle
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub fn get(&self, key: &str) -> Option<V> {
        self.current().get(key)
    }
    pub fn set(&self, key: &str, value: V) {
        self.current().set(key, value)
    }
    pub fn has(&self, key: &str) -> bool {
        self.current().has(key)
    }
    pub fn delete(&self, key: &str) -> bool {
        self.current().delete(key)
    }
    pub fn clear(&self) {
        self.current().clear()
    }
    pub fn len(&self) -> usize {
        self.current().len()
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    pub fn keys(&self) -> Vec<String> {
        self.current().keys()
    }
    /// [`RealmView::under`] of the ambient realm.
    // Hot path (a store's own operations): no span.
    pub fn under(&self, value: &str) -> Vec<(String, V)> {
        self.current().under(value)
    }

    pub fn entries(&self) -> Vec<(String, V)> {
        self.current().entries()
    }
    /// [`RealmView::overwrite`].
    // Hot path (a store's own operations): no span.
    pub fn overwrite(&self, key: &str, value: V, why: Reason) {
        self.current().overwrite(key, value, why)
    }
    /// [`RealmView::rely_on`].
    // Hot path (a store's own operations): no span.
    pub fn rely_on(&self, key: &str) {
        self.current().rely_on(key)
    }
    /// [`RealmView::evict`].
    // Hot path (a store's own operations): no span.
    pub fn evict(&self, key: &str) -> bool {
        self.current().evict(key)
    }
    /// Edits a row in place, and reports it.
    pub fn update<R>(
        &self,
        key: &str,
        f: impl FnOnce(&mut V) -> R,
    ) -> Option<R> {
        self.current().update(key, f)
    }
}

impl<V> RealmView<V>
where
    V: Clone + Serialize + DeserializeOwned + Send + Sync + 'static,
{
    pub fn realm(&self) -> &str {
        &self.realm
    }

    /// The current unit's writes over this partition; `None` outside every
    /// unit and in an independent store, whose writes are nobody's.
    fn staged(&self) -> Option<Arc<Staged<V>>> {
        if self.inner.independent {
            return None;
        }
        unit::staged(Arc::as_ptr(&self.part) as usize, || self.opening())
    }

    fn opening(&self) -> Opening<V> {
        let noted = (Arc::downgrade(&self.inner), self.realm.clone());
        let there = (
            Arc::downgrade(&self.inner),
            self.realm.clone(),
            self.part.clone(),
        );
        Opening {
            place: Place {
                kind: Kind::Store,
                store: self.inner.name.clone(),
                realm: self.realm.clone(),
            },
            cells: self.part.clone(),
            settle: self.inner.settle.clone(),
            published: Arc::new(|_| {}),
            journal: Arc::new(move |key: &str| {
                if let Some(inner) = noted.0.upgrade() {
                    inner.note(&noted.1, key);
                }
            }),
            there: Arc::new(move || {
                there
                    .0
                    .upgrade()
                    .is_some_and(|inner| inner.holds(&there.1, &there.2))
            }),
        }
    }

    pub fn get(&self, key: &str) -> Option<V> {
        let row = match self.staged() {
            Some(mine) => mine.get(key),
            None => self.part.get(key),
        };
        row.map(|v| V::clone(&v))
    }

    /// The row as it is committed, whatever the current unit wrote.
    // Hot path (a store's own operations): no span.
    pub fn committed(&self, key: &str) -> Option<V> {
        self.part.get(key).map(|v| V::clone(&v))
    }

    /// The rows the current unit wrote, as it sees them: none outside one.
    // Hot path (a store's own operations): no span.
    pub fn written(&self) -> Vec<(String, V)> {
        let changes = self.staged().map(|mine| mine.changes());
        let held = changes.unwrap_or_default().into_iter();
        held.filter_map(|(key, row)| row.map(|v| (key, V::clone(&v))))
            .collect()
    }

    pub fn set(&self, key: &str, value: V) {
        let row = Some(Arc::new(value));
        match self.staged() {
            Some(mine) => {
                mine.put(key, row);
            }
            None => {
                self.part
                    .put(key, row, || self.inner.note(&self.realm, key));
            }
        }
    }

    /// Replaces whatever the key holds when the unit is committed, for the
    /// reason given: [`RealmView::set`] is refused when another unit wrote
    /// the key first.
    // Hot path (a store's own operations): no span.
    pub fn overwrite(&self, key: &str, value: V, _why: Reason) {
        match self.staged() {
            Some(mine) => mine.overwrite(key, Some(Arc::new(value))),
            None => self.set(key, value),
        }
    }

    /// The operation's answer rests on this row being what it is now, though
    /// it does not write it: moved when the unit ends, the unit is refused.
    // Hot path (a store's own operations): no span.
    pub fn rely_on(&self, key: &str) {
        if let Some(mine) = self.staged() {
            mine.rely_on(key);
        }
    }

    /// The operation may act only while the row passes `test` (`None` for no
    /// row), which it does as it is committed now: [`unit::provided`]. Not
    /// [`RealmView::rely_on`]: the row may change in every other way.
    // Hot path (every request on a session): no span.
    pub fn provided(
        &self,
        key: &str,
        test: impl Fn(Option<&V>) -> bool + Send + Sync + 'static,
    ) {
        if !unit::inside() || !test(self.part.get(key).as_deref()) {
            return;
        }
        let (part, named) = (self.part.clone(), key.to_string());
        let of = (Arc::as_ptr(&part) as usize, named.clone());
        unit::provided(of, "", move || test(part.get(&named).as_deref()));
    }

    pub fn has(&self, key: &str) -> bool {
        match self.staged() {
            Some(mine) => mine.get(key).is_some(),
            None => self.part.has(key),
        }
    }

    /// Reported whether or not the key was held: a row restored and swept
    /// before anything read it still has a stored row to delete.
    pub fn delete(&self, key: &str) -> bool {
        match self.staged() {
            Some(mine) => {
                if let Some(scope) = self.inner.spent_by {
                    unit::needs_won(scope, &self.inner.name);
                }
                mine.put(key, None).is_some()
            }
            None => {
                let was = self
                    .part
                    .put(key, None, || self.inner.note(&self.realm, key));
                was.is_some()
            }
        }
    }

    /// Deletes a row for what it holds, and only while it holds that: whether
    /// it went. One written since it was looked at is looked at again.
    // Hot path (a store's own operations): no span.
    pub fn delete_where(&self, key: &str, test: impl Fn(&V) -> bool) -> bool {
        if let Some(mine) = self.staged() {
            // Somebody else's write of it meanwhile refuses the unit.
            return mine.get(key).is_some_and(|row| test(&row))
                && self.delete(key);
        }
        while let Some(row) = self.part.get(key) {
            if !test(&row) {
                return false;
            }
            let note = || self.inner.note(&self.realm, key);
            if self.part.swap(key, &Some(row), None, note) {
                return true;
            }
        }
        false
    }

    /// Every key reported BEFORE the clear: afterwards there is nothing
    /// left to name.
    pub fn clear(&self) {
        if let Some(mine) = self.staged() {
            for key in mine.keys() {
                mine.put(&key, None);
            }
            return;
        }
        let keys: Vec<String> = if self.inner.journals() {
            self.keys()
        } else {
            Vec::new()
        };
        for k in &keys {
            self.inner.note(&self.realm, k);
        }
        self.part.clear();
    }

    pub fn len(&self) -> usize {
        match self.staged() {
            Some(mine) => mine.keys().len(),
            None => self.part.len(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn keys(&self) -> Vec<String> {
        match self.staged() {
            Some(mine) => mine.keys(),
            None => self.part.keys(),
        }
    }

    pub fn entries(&self) -> Vec<(String, V)> {
        let rows = match self.staged() {
            Some(mine) => mine.entries(),
            None => self.part.entries(),
        };
        rows.into_iter().map(|(k, v)| (k, V::clone(&v))).collect()
    }

    /// The rows filed under a value, in the store's order and a unit's own
    /// last. Only a store declared with [`RealmMap::filed`] has any.
    // Hot path (a store's own operations): no span.
    pub fn under(&self, value: &str) -> Vec<(String, V)> {
        let rows = match self.staged() {
            Some(mine) => mine.under(value),
            None => self.part.under(value),
        };
        rows.into_iter().map(|(k, v)| (k, V::clone(&v))).collect()
    }

    /// The rows `wanted` names, in the store's order, and no other one
    /// copied. [`RealmView::entries`] copies every row there is.
    // Hot path (a store's own operations): no span.
    pub fn pick(
        &self,
        mut wanted: impl FnMut(&str, &V) -> bool,
    ) -> Vec<(String, V)> {
        let rows = match self.staged() {
            Some(mine) => mine.entries(),
            None => self.part.entries(),
        };
        rows.into_iter()
            .filter(|(key, row)| wanted(key, row))
            .map(|(key, row)| (key, V::clone(&row)))
            .collect()
    }

    pub fn update<R>(
        &self,
        key: &str,
        f: impl FnOnce(&mut V) -> R,
    ) -> Option<R> {
        if let Some(mine) = self.staged() {
            return mine.update(key, f);
        }
        self.part
            .update(key, f, || self.inner.note(&self.realm, key))
    }

    /// Takes out every row for which `keep` answers false, reporting each:
    /// HOUSEKEEPING, for rows past their life. It is no unit's, whoever asks
    /// for it: two requests that sweep one expired row would otherwise
    /// conflict on a row neither of them means anything by, and a sweep
    /// undone leaves only what the next one takes out. A row the unit wrote
    /// itself is left alone.
    pub fn retain(&self, mut keep: impl FnMut(&str, &V) -> bool) -> usize {
        let mine = self.staged();
        let mut gone = 0;
        for (key, row) in self.part.entries() {
            if keep(&key, &row) || mine.as_ref().is_some_and(|m| m.wrote(&key))
            {
                continue;
            }
            // Only the row that was asked about: one written since is new.
            let note = || self.inner.note(&self.realm, &key);
            if self.part.swap(&key, &Some(row), None, note) {
                gone += 1;
            }
        }
        gone
    }

    /// Takes out one row to make room, by the same rule as
    /// [`RealmView::retain`]: whether a row went.
    // Hot path (a store's own operations): no span.
    pub fn evict(&self, key: &str) -> bool {
        if self.staged().is_some_and(|m| m.wrote(key)) {
            return false;
        }
        self.part
            .put(key, None, || self.inner.note(&self.realm, key))
            .is_some()
    }
}

/// One map for the whole process, reported under the realm `''`: a shared
/// store has one row set, and filing its writes under whichever realm was
/// ambient would scatter them.
pub struct SharedMap<V> {
    inner: Arc<Inner<V>>,
}

impl<V> SharedMap<V>
where
    V: Clone + Serialize + DeserializeOwned + Send + Sync + 'static,
{
    pub fn new(handles: &Arc<StoreHandles>, spec: StoreSpec) -> SharedMap<V> {
        let inner = Arc::new(Inner {
            partitions: RwLock::new(HashMap::new()),
            handle: RwLock::new(None),
            name: name_of(&spec),
            handles: handles.clone(),
            lifecycle: Weak::new(),
            reconcile: None,
            shared: true,
            independent: spec.independent.is_some(),
            spent_by: spec.spent_by,
            settle: Arc::new(ByDeclaration::of(&spec)),
            files: None,
        });
        let handle = handles.declare(
            &spec,
            "shared-map",
            "shared",
            Arc::new(SharedAccess(Arc::downgrade(&inner))),
        );
        *inner.handle.write().unwrap_or_else(PoisonError::into_inner) = handle;
        SharedMap { inner }
    }

    fn view(&self) -> RealmView<V> {
        RealmView {
            part: self.inner.partition(DEFAULT_ID),
            inner: self.inner.clone(),
            realm: String::new(),
        }
    }

    pub fn get(&self, key: &str) -> Option<V> {
        self.view().get(key)
    }
    pub fn set(&self, key: &str, value: V) {
        self.view().set(key, value)
    }
    pub fn has(&self, key: &str) -> bool {
        self.view().has(key)
    }
    pub fn delete(&self, key: &str) -> bool {
        self.view().delete(key)
    }
    pub fn clear(&self) {
        self.view().clear()
    }
    pub fn len(&self) -> usize {
        self.view().len()
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    pub fn entries(&self) -> Vec<(String, V)> {
        self.view().entries()
    }
}

struct SharedAccess<V>(Weak<Inner<V>>);

impl<V> StoreAccess for SharedAccess<V>
where
    V: Clone + Serialize + DeserializeOwned + Send + Sync + 'static,
{
    fn dump(&self, _realm: &str) -> Vec<(String, Json)> {
        MapAccess(self.0.clone()).dump(DEFAULT_ID)
    }
    fn read(&self, _realm: &str, key: &str) -> Option<Json> {
        MapAccess(self.0.clone()).read(DEFAULT_ID, key)
    }
    fn restore(&self, _realm: &str, key: &str, value: Json) {
        MapAccess(self.0.clone()).restore(DEFAULT_ID, key, value)
    }
    fn remove(&self, _realm: &str, key: &str) {
        MapAccess(self.0.clone()).remove(DEFAULT_ID, key)
    }
    fn write(
        &self,
        _realm: &str,
        key: &str,
        value: Option<Json>,
    ) -> Result<(), String> {
        MapAccess(self.0.clone()).write(DEFAULT_ID, key, value)
    }
    fn decide(&self, _realm: &str, key: &str, f: Decide<'_>) {
        MapAccess(self.0.clone()).decide(DEFAULT_ID, key, f)
    }
}

// ---------------------------------------------------------------------------
// The array and object shapes (`realms.arr()`, its segmented form, and
// `realms.obj()`).
// ---------------------------------------------------------------------------

/// A value per realm, built on first use, purged with the realm.
struct Parts<T> {
    // realm: forgotten with it (`on_remove`).
    parts: RwLock<HashMap<String, Arc<RwLock<T>>>>,
    factory: Arc<dyn Fn(&str) -> T + Send + Sync>,
    lifecycle: Weak<RealmLifecycle>,
}

impl<T: Send + Sync + 'static> Parts<T> {
    fn new(
        lifecycle: &Arc<RealmLifecycle>,
        factory: Arc<dyn Fn(&str) -> T + Send + Sync>,
    ) -> Arc<Parts<T>> {
        let parts = Arc::new(Parts {
            parts: RwLock::new(HashMap::new()),
            factory,
            lifecycle: Arc::downgrade(lifecycle),
        });
        let weak = Arc::downgrade(&parts);
        lifecycle.on_remove(Arc::new(move |id: &str| {
            if let Some(p) = weak.upgrade() {
                p.parts
                    .write()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(id);
            }
        }));
        parts
    }

    fn of(&self, realm: &str) -> Arc<RwLock<T>> {
        let id = partition_id(realm);
        // As `Inner::partition()`: nothing kept of a realm that is gone.
        if self.lifecycle.upgrade().is_some_and(|l| !l.serves(id)) {
            return Arc::new(RwLock::new((self.factory)(id)));
        }
        if let Some(p) = self
            .parts
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(id)
        {
            return p.clone();
        }
        self.parts
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(id.to_string())
            .or_insert_with(|| Arc::new(RwLock::new((self.factory)(id))))
            .clone()
    }

    fn accepts(&self, realm: &str) -> bool {
        self.lifecycle
            .upgrade()
            .is_none_or(|l| l.accepts_rows(partition_id(realm)))
    }
}

/// A persisted array is one row (key `''`), or with `segment` N, one row per
/// N consecutive entries — so an append journals one segment rather than
/// the whole history (the audit log's case).
struct VecState<V> {
    rows: std::collections::VecDeque<V>,
    /// The absolute index of `rows[0]`, for a segmented array.
    base: u64,
    /// Segments read back, by key: `(start, rows)`.
    restored: IndexMap<String, (u64, Vec<V>)>,
}

impl<V> Default for VecState<V> {
    fn default() -> Self {
        VecState {
            rows: Default::default(),
            base: 0,
            restored: IndexMap::new(),
        }
    }
}

/// An array per trust realm.
pub struct RealmVec<V> {
    parts: Arc<Parts<VecState<V>>>,
    handle: Option<String>,
    handles: Arc<StoreHandles>,
    segment: u64,
}

impl<V> Clone for RealmVec<V> {
    fn clone(&self) -> Self {
        RealmVec {
            parts: self.parts.clone(),
            handle: self.handle.clone(),
            handles: self.handles.clone(),
            segment: self.segment,
        }
    }
}

/// The segment keys covering absolute indices `[from, to)`.
fn keys_over(from: u64, to: u64, size: u64) -> Vec<String> {
    if to <= from || size == 0 {
        return Vec::new();
    }
    (from / size..=(to - 1) / size)
        .map(|k| k.to_string())
        .collect()
}

struct VecAccess<V> {
    parts: Weak<Parts<VecState<V>>>,
    segment: u64,
}

impl<V> VecAccess<V>
where
    V: Clone + Serialize + DeserializeOwned + Send + Sync + 'static,
{
    fn segment_of(state: &VecState<V>, key: &str, size: u64) -> Option<Json> {
        let k: u64 = key
            .parse()
            .ok()
            .filter(|_| key.bytes().all(|c| c.is_ascii_digit()))?;
        let start = k * size;
        let lo = start.max(state.base);
        let hi = (start + size).min(state.base + state.rows.len() as u64);
        if lo >= hi {
            return None;
        }
        let rows: Vec<&V> = state
            .rows
            .iter()
            .skip((lo - state.base) as usize)
            .take((hi - lo) as usize)
            .collect();
        Some(
            serde_json::json!({ "start": lo, "rows": serde_json::to_value(rows).ok()? }),
        )
    }

    fn rebuild(state: &mut VecState<V>) {
        let mut ordered: Vec<&(u64, Vec<V>)> =
            state.restored.values().collect();
        ordered.sort_by_key(|(start, _)| *start);
        state.base = ordered.first().map_or(0, |(s, _)| *s);
        state.rows = ordered
            .iter()
            .flat_map(|(_, rows)| rows.iter().cloned())
            .collect();
    }
}

impl<V> StoreAccess for VecAccess<V>
where
    V: Clone + Serialize + DeserializeOwned + Send + Sync + 'static,
{
    fn dump(&self, realm: &str) -> Vec<(String, Json)> {
        let Some(parts) = self.parts.upgrade() else {
            return Vec::new();
        };
        let p = parts.of(realm);
        let state = p.read().unwrap_or_else(PoisonError::into_inner);
        if self.segment == 0 {
            let rows: Vec<&V> = state.rows.iter().collect();
            return vec![(
                String::new(),
                serde_json::to_value(rows).unwrap_or(Json::Array(Vec::new())),
            )];
        }
        keys_over(
            state.base,
            state.base + state.rows.len() as u64,
            self.segment,
        )
        .into_iter()
        .filter_map(|k| {
            VecAccess::segment_of(&state, &k, self.segment).map(|v| (k, v))
        })
        .collect()
    }

    fn read(&self, realm: &str, key: &str) -> Option<Json> {
        let parts = self.parts.upgrade()?;
        let p = parts.of(realm);
        let state = p.read().unwrap_or_else(PoisonError::into_inner);
        if self.segment == 0 {
            let rows: Vec<&V> = state.rows.iter().collect();
            return serde_json::to_value(rows).ok();
        }
        VecAccess::segment_of(&state, key, self.segment)
    }

    fn restore(&self, realm: &str, key: &str, value: Json) {
        let Some(parts) = self.parts.upgrade() else {
            return;
        };
        if !parts.accepts(realm) {
            return;
        }
        let rows_of = |v: &Json| -> Vec<V> {
            v.as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|r| serde_json::from_value(r.clone()).ok())
                        .collect()
                })
                .unwrap_or_default()
        };
        let p = parts.of(realm);
        let mut state = p.write().unwrap_or_else(PoisonError::into_inner);
        if self.segment == 0 {
            state.rows = rows_of(&value).into();
            return;
        }
        match &value {
            Json::Array(_) => {
                state.restored.insert(key.to_string(), (0, rows_of(&value)));
            }
            Json::Object(o) if o.get("rows").is_some_and(Json::is_array) => {
                let start = o
                    .get("start")
                    .and_then(Json::as_f64)
                    .unwrap_or(0.0)
                    .max(0.0) as u64;
                state
                    .restored
                    .insert(key.to_string(), (start, rows_of(&o["rows"])));
            }
            _ => {
                state.restored.shift_remove(key);
            }
        }
        VecAccess::rebuild(&mut state);
    }

    fn remove(&self, realm: &str, key: &str) {
        let Some(parts) = self.parts.upgrade() else {
            return;
        };
        let p = parts.of(realm);
        let mut state = p.write().unwrap_or_else(PoisonError::into_inner);
        if self.segment > 0 && !key.is_empty() && !state.restored.is_empty() {
            state.restored.shift_remove(key);
            VecAccess::rebuild(&mut state);
        } else {
            state.rows.clear();
            state.base = 0;
        }
    }
}

impl<V> RealmVec<V>
where
    V: Clone + Serialize + DeserializeOwned + Send + Sync + 'static,
{
    /// An array per realm; `segment` > 0 persists it in segments of that
    /// many entries.
    pub fn new(
        lifecycle: &Arc<RealmLifecycle>,
        handles: &Arc<StoreHandles>,
        spec: StoreSpec,
        segment: u64,
    ) -> RealmVec<V> {
        let segment = if spec.persist.is_some() { segment } else { 0 };
        let parts =
            Parts::new(lifecycle, Arc::new(|_: &str| VecState::default()));
        let handle = handles.declare(
            &spec,
            "arr",
            "realm",
            Arc::new(VecAccess {
                parts: Arc::downgrade(&parts),
                segment,
            }),
        );
        RealmVec {
            parts,
            handle,
            handles: handles.clone(),
            segment,
        }
    }

    fn realm(&self, realm: Option<&str>) -> String {
        realm.map_or_else(realm::current_id, |r| partition_id(r).to_string())
    }

    fn note(&self, realm: &str, keys: Vec<String>) {
        let Some(handle) = self.handle.as_deref() else {
            return;
        };
        if self.segment == 0 {
            self.handles.note(handle, realm, None);
        } else {
            for k in keys {
                self.handles.note(handle, realm, Some(&k));
            }
        }
    }

    /// Changes the array in place and journals the segments it touched:
    /// every segment over the old and new extent.
    fn mutate<R>(
        &self,
        realm: Option<&str>,
        f: impl FnOnce(&mut std::collections::VecDeque<V>) -> R,
    ) -> R {
        let realm = self.realm(realm);
        let p = self.parts.of(&realm);
        let (out, keys) = {
            let mut state = p.write().unwrap_or_else(PoisonError::into_inner);
            let before = state.rows.len() as u64;
            let out = f(&mut state.rows);
            let span = before.max(state.rows.len() as u64);
            (out, keys_over(state.base, state.base + span, self.segment))
        };
        self.note(&realm, keys);
        out
    }

    pub fn push(&self, value: V) {
        self.push_in(None, value)
    }

    /// Appends in a named realm; journals only the segments the new entry
    /// is in.
    pub fn push_in(&self, realm: Option<&str>, value: V) {
        let realm = self.realm(realm);
        let p = self.parts.of(&realm);
        let keys = {
            let mut state = p.write().unwrap_or_else(PoisonError::into_inner);
            let before = state.rows.len() as u64;
            state.rows.push_back(value);
            keys_over(
                state.base + before,
                state.base + state.rows.len() as u64,
                self.segment,
            )
        };
        self.note(&realm, keys);
    }

    /// Removes the oldest entry. In segments, journals the segment it
    /// emptied, once the base crosses a boundary.
    pub fn shift(&self) -> Option<V> {
        self.shift_in(None)
    }

    pub fn shift_in(&self, realm: Option<&str>) -> Option<V> {
        let realm = self.realm(realm);
        let p = self.parts.of(&realm);
        let (out, keys) = {
            let mut state = p.write().unwrap_or_else(PoisonError::into_inner);
            let out = state.rows.pop_front();
            let mut keys = Vec::new();
            if out.is_some() && self.segment > 0 {
                state.base += 1;
                if state.base % self.segment == 0 {
                    keys.push((state.base / self.segment - 1).to_string());
                }
            }
            (out, keys)
        };
        if out.is_some() || self.segment == 0 {
            self.note(&realm, keys);
        }
        out
    }

    /// Removes the newest entry, journalling its segment.
    pub fn pop(&self) -> Option<V> {
        let realm = self.realm(None);
        let p = self.parts.of(&realm);
        let (out, keys) = {
            let mut state = p.write().unwrap_or_else(PoisonError::into_inner);
            let before = state.rows.len() as u64;
            let out = state.rows.pop_back();
            let keys = if before > 0 {
                keys_over(
                    state.base + before - 1,
                    state.base + before,
                    self.segment,
                )
            } else {
                Vec::new()
            };
            (out, keys)
        };
        self.note(&realm, keys);
        out
    }

    pub fn clear(&self) {
        self.mutate(None, |rows| rows.clear())
    }

    /// Keeps the entries `keep` answers true for.
    pub fn retain(&self, keep: impl FnMut(&V) -> bool) {
        self.mutate(None, |rows| rows.retain(keep))
    }

    /// Any other change, journalled over the whole extent.
    pub fn with_mut<R>(
        &self,
        f: impl FnOnce(&mut std::collections::VecDeque<V>) -> R,
    ) -> R {
        self.mutate(None, f)
    }

    pub fn len(&self) -> usize {
        self.len_in(None)
    }

    pub fn len_in(&self, realm: Option<&str>) -> usize {
        self.parts
            .of(&self.realm(realm))
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .rows
            .len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn to_vec(&self) -> Vec<V> {
        self.to_vec_in(None)
    }

    pub fn to_vec_in(&self, realm: Option<&str>) -> Vec<V> {
        self.parts
            .of(&self.realm(realm))
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .rows
            .iter()
            .cloned()
            .collect()
    }

    pub fn handle(&self) -> Option<String> {
        self.handle.clone()
    }
}

/// An object per trust realm: a counter set, a small record. Persisted as
/// one row (key `''`), every change journalling the whole of it.
pub struct RealmObj<V> {
    parts: Arc<Parts<V>>,
    handle: Option<String>,
    handles: Arc<StoreHandles>,
}

impl<V> Clone for RealmObj<V> {
    fn clone(&self) -> Self {
        RealmObj {
            parts: self.parts.clone(),
            handle: self.handle.clone(),
            handles: self.handles.clone(),
        }
    }
}

struct ObjAccess<V>(Weak<Parts<V>>);

impl<V> StoreAccess for ObjAccess<V>
where
    V: Clone + Serialize + DeserializeOwned + Send + Sync + 'static,
{
    fn dump(&self, realm: &str) -> Vec<(String, Json)> {
        self.read(realm, "")
            .map(|v| vec![(String::new(), v)])
            .unwrap_or_default()
    }

    fn read(&self, realm: &str, _key: &str) -> Option<Json> {
        let parts = self.0.upgrade()?;
        let p = parts.of(realm);
        let held = p.read().unwrap_or_else(PoisonError::into_inner);
        serde_json::to_value(&*held).ok()
    }

    /// `Object.assign(held, value)`: the stored fields over what is held.
    fn restore(&self, realm: &str, _key: &str, value: Json) {
        let Some(parts) = self.0.upgrade() else {
            return;
        };
        if !parts.accepts(realm) {
            return;
        }
        let p = parts.of(realm);
        let mut held = p.write().unwrap_or_else(PoisonError::into_inner);
        let Ok(Json::Object(mut current)) = serde_json::to_value(&*held) else {
            return;
        };
        if let Json::Object(incoming) = value {
            for (k, v) in incoming {
                current.insert(k, v);
            }
        }
        match serde_json::from_value(Json::Object(current)) {
            Ok(next) => *held = next,
            Err(e) => tracing::error!(
                "{}realms: a stored object row could not be read, so it was NOT applied: {}",
                tag(codes::STS_CORE_0042),
                e
            ),
        }
    }

    fn remove(&self, realm: &str, _key: &str) {
        if let Some(parts) = self.0.upgrade() {
            let p = parts.of(realm);
            let fresh = (parts.factory)(partition_id(realm));
            *p.write().unwrap_or_else(PoisonError::into_inner) = fresh;
        }
    }
}

impl<V> RealmObj<V>
where
    V: Clone + Serialize + DeserializeOwned + Send + Sync + 'static,
{
    /// An object per realm, each built by `factory` from the realm's id.
    pub fn new(
        lifecycle: &Arc<RealmLifecycle>,
        handles: &Arc<StoreHandles>,
        spec: StoreSpec,
        factory: Arc<dyn Fn(&str) -> V + Send + Sync>,
    ) -> RealmObj<V> {
        let parts = Parts::new(lifecycle, factory);
        let handle = handles.declare(
            &spec,
            "obj",
            "realm",
            Arc::new(ObjAccess(Arc::downgrade(&parts))),
        );
        RealmObj {
            parts,
            handle,
            handles: handles.clone(),
        }
    }

    /// The ambient realm's object, as it is now.
    pub fn get(&self) -> V {
        self.parts
            .of(&realm::current_id())
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub fn get_in(&self, realm: &str) -> V {
        self.parts
            .of(realm)
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Changes the ambient realm's object, and reports it.
    pub fn update<R>(&self, f: impl FnOnce(&mut V) -> R) -> R {
        let id = realm::current_id();
        let out = f(&mut self
            .parts
            .of(&id)
            .write()
            .unwrap_or_else(PoisonError::into_inner));
        if let Some(handle) = self.handle.as_deref() {
            self.handles.note(handle, &id, None);
        }
        out
    }

    pub fn handle(&self) -> Option<String> {
        self.handle.clone()
    }
}
