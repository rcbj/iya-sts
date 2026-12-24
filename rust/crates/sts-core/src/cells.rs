// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The shared copy of one keyed store, a unit's write set over it, and the
//! two steps that end a unit in memory: [`check`] and [`publish`]
//! (`rust/UNITS_OF_WORK.md`, 5.1 to 5.3).
//!
//! * [`Cells`] is what every request reads: the rows of one partition.
//! * [`Staged`] is what ONE unit wrote over them, private until the unit is
//!   published. For each key it keeps the BASE, the row the unit first saw.
//! * [`check`] asks whether each base is still what the shared copy holds,
//!   and settles a base that moved as the store declared ([`Settle`]).
//! * [`publish`] puts every settled row into the shared copy under one lock.
//!
//! * **A row the unit wrote is not all it sees of it** where the store says
//!   so ([`Settle::shows_others`]): what another unit has committed of the
//!   same row since is in what it reads, settled as its commit would.
//!
//! **A base is compared by IDENTITY, not by value.** A row is an `Arc`, a
//! write makes a new one, and a held base keeps its allocation, so a row put
//! back to an equal value is still seen as moved, and the values need no
//! `PartialEq`. An edit in place goes through `Arc::make_mut`, which copies
//! whenever a unit holds the row.
//!
//! **The locks come from `crate::sync`** and the file knows nothing of tokio,
//! so `sts-store/tests/unit_model.rs` compiles THIS source under `loom` and
//! runs it through every order of its threads. Keep it that way: a model of
//! a copy of the code proves the copy.
//!
//! **The order of the locks**: the publication, then a write set, then the
//! rows. Two things of a caller run under the last: the closure of
//! [`Cells::update`], and the NOTE of a write to its journal. A note made
//! after the lock was let go left a moment in which the row was newer than
//! the store and nothing said so, and another node's row put there then
//! undid the write. Neither may ask a store anything.
//!
//! Every function here is on the hot path (a request reads tens of rows) and
//! carries no span.

use std::any::Any;
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, PoisonError};

use indexmap::IndexMap;
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::Value as Json;

use crate::ordered::Ordered;
use crate::sync::{holding, Mutex, MutexGuard, Placed, Rank, RwLock};

/// A row as it is held, or its absence.
pub type Row<V> = Option<Arc<V>>;

fn same<V>(a: &Row<V>, b: &Row<V>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(a), Some(b)) => Arc::ptr_eq(a, b),
        _ => false,
    }
}

/// The values a row is found under besides its key: Node's `indexBy`. Asked
/// under the lock of the rows, it answers from the row alone.
pub type Files<V> = Arc<dyn Fn(&V) -> Vec<String> + Send + Sync>;

/// The rows, and which of them are filed under each value. Every write of a
/// row goes through [`Rows::insert`], [`Rows::remove`] or [`Rows::edit`],
/// so the two are never apart.
struct Rows<V> {
    rows: Ordered<Arc<V>>,
    files: Option<Files<V>>,
    /// Value, then the row's place, which is the order they answer in.
    filed: HashMap<String, BTreeMap<u64, String>>,
}

impl<V> Rows<V> {
    fn none(files: Option<Files<V>>) -> Rows<V> {
        Rows {
            rows: Ordered::default(),
            files,
            filed: HashMap::new(),
        }
    }

    fn values(&self, row: &V) -> Vec<String> {
        self.files.as_ref().map_or_else(Vec::new, |of| of(row))
    }

    fn file(&mut self, key: &str, values: Vec<String>) {
        let Some(at) = self.rows.place(key).filter(|_| !values.is_empty())
        else {
            return;
        };
        for value in values {
            let held = self.filed.entry(value).or_default();
            held.insert(at, key.to_string());
        }
    }

    fn unfile(&mut self, at: u64, values: &[String]) {
        for value in values {
            let Some(held) = self.filed.get_mut(value) else {
                continue;
            };
            held.remove(&at);
            if held.is_empty() {
                self.filed.remove(value);
            }
        }
    }

    fn insert(&mut self, key: &str, row: Arc<V>) -> Row<V> {
        if self.files.is_none() {
            return self.rows.insert(key, row);
        }
        let values = self.values(&row);
        let at = self.rows.place(key);
        let was = self.rows.insert(key, row);
        if let (Some(at), Some(was)) = (at, &was) {
            let old = self.values(was);
            self.unfile(at, &old);
        }
        self.file(key, values);
        was
    }

    fn remove(&mut self, key: &str) -> Row<V> {
        let at = self.rows.place(key)?;
        let was = self.rows.remove(key)?;
        let old = self.values(&was);
        self.unfile(at, &old);
        Some(was)
    }

    fn under(&self, value: &str) -> Vec<(String, Arc<V>)> {
        let Some(held) = self.filed.get(value) else {
            return Vec::new();
        };
        held.values()
            .filter_map(|key| {
                self.rows.get(key).map(|row| (key.clone(), row.clone()))
            })
            .collect()
    }

    /// Files every row again, where somebody wrote past the three.
    fn file_all(&mut self) {
        if self.files.is_none() {
            return;
        }
        self.filed.clear();
        let all: Vec<(String, Vec<String>)> = self
            .rows
            .iter()
            .map(|(key, row)| (key.to_string(), self.values(row)))
            .collect();
        for (key, values) in all {
            self.file(&key, values);
        }
    }
}

impl<V: Clone> Rows<V> {
    fn edit<R>(&mut self, key: &str, f: impl FnOnce(&mut V) -> R) -> Option<R> {
        if self.files.is_none() {
            return self.rows.get_mut(key).map(|v| f(Arc::make_mut(v)));
        }
        let at = self.rows.place(key)?;
        let old = self.values(self.rows.get(key)?);
        let answer = f(Arc::make_mut(self.rows.get_mut(key)?));
        let new = self.values(self.rows.get(key)?);
        if old != new {
            self.unfile(at, &old);
            self.file(key, new);
        }
        Some(answer)
    }
}

/// The shared copy of one partition's rows, in the order they were put.
pub struct Cells<V> {
    rows: RwLock<Rows<V>>,
    /// Where its lock stands among those held together.
    rank: Rank,
}

impl<V> Default for Cells<V> {
    fn default() -> Self {
        Cells::placed(Rank::Rows)
    }
}

impl<V> Cells<V> {
    /// Empty rows whose lock has a place of its own.
    pub fn placed(rank: Rank) -> Cells<V> {
        Cells {
            rows: RwLock::new(Rows::none(None)),
            rank,
        }
    }

    /// Rows that are also found under what `files` answers for each.
    pub fn filed(files: Option<Files<V>>) -> Cells<V> {
        Cells {
            rows: RwLock::new(Rows::none(files)),
            rank: Rank::Rows,
        }
    }

    /// The rows filed under a value, in their order; none is looked at that
    /// is not.
    pub fn under(&self, value: &str) -> Vec<(String, Arc<V>)> {
        let _order = holding(self.rank);
        let rows = self.rows.read().unwrap_or_else(PoisonError::into_inner);
        rows.under(value)
    }

    /// What a row is filed under.
    pub fn files(&self, row: &V) -> Vec<String> {
        // The function is taken out first: it is not this lock's to hold.
        let of = {
            let _order = holding(self.rank);
            let rows = self.rows.read().unwrap_or_else(PoisonError::into_inner);
            rows.files.clone()
        };
        of.map_or_else(Vec::new, |of| of(row))
    }
}

impl<V> Cells<V> {
    pub fn get(&self, key: &str) -> Row<V> {
        let _order = holding(self.rank);
        let rows = self.rows.read().unwrap_or_else(PoisonError::into_inner);
        rows.rows.get(key).cloned()
    }

    pub fn has(&self, key: &str) -> bool {
        let _order = holding(self.rank);
        let rows = self.rows.read().unwrap_or_else(PoisonError::into_inner);
        rows.rows.contains_key(key)
    }

    pub fn len(&self) -> usize {
        let _order = holding(self.rank);
        self.rows
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .rows
            .len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn keys(&self) -> Vec<String> {
        let _order = holding(self.rank);
        let rows = self.rows.read().unwrap_or_else(PoisonError::into_inner);
        rows.rows.keys().map(str::to_string).collect()
    }

    pub fn entries(&self) -> Vec<(String, Arc<V>)> {
        let _order = holding(self.rank);
        let rows = self.rows.read().unwrap_or_else(PoisonError::into_inner);
        rows.rows
            .iter()
            .map(|(k, v)| (k.to_string(), v.clone()))
            .collect()
    }

    /// Puts a row, or takes it out, and answers the one it replaced. The
    /// write of an independent store, of work no unit holds, and of a row
    /// another node sent. A unit's rows go through [`publish`].
    pub fn put(&self, key: &str, row: Row<V>, note: impl FnOnce()) -> Row<V> {
        let _order = holding(self.rank);
        let mut rows =
            self.rows.write().unwrap_or_else(PoisonError::into_inner);
        let was = match row {
            Some(v) => rows.insert(key, v),
            None => rows.remove(key),
        };
        note();
        was
    }

    /// Puts a row only where `was` is still held: whether it did.
    pub fn swap(
        &self,
        key: &str,
        was: &Row<V>,
        row: Row<V>,
        note: impl FnOnce(),
    ) -> bool {
        let _order = holding(self.rank);
        let mut rows =
            self.rows.write().unwrap_or_else(PoisonError::into_inner);
        if !same(&rows.rows.get(key).cloned(), was) {
            return false;
        }
        match row {
            Some(v) => rows.insert(key, v),
            None => rows.remove(key),
        };
        note();
        true
    }

    /// Decides a row under the lock every write of it takes: `f` is handed
    /// the row held and answers what to hold instead, or `None` to leave it.
    pub fn decide(
        &self,
        key: &str,
        f: impl FnOnce(Option<&V>) -> Option<Row<V>>,
        note: impl FnOnce(),
    ) {
        let _order = holding(self.rank);
        let mut rows =
            self.rows.write().unwrap_or_else(PoisonError::into_inner);
        let Some(next) = f(rows.rows.get(key).map(|v| v.as_ref())) else {
            return;
        };
        match next {
            Some(v) => {
                rows.insert(key, v);
            }
            None => {
                rows.remove(key);
            }
        }
        note();
    }

    /// Several rows looked at and written as one step, under the lock every
    /// write of one takes: for work no unit holds, as [`Cells::put`] is.
    pub fn together<R>(&self, f: impl FnOnce(&mut Ordered<Arc<V>>) -> R) -> R {
        let _order = holding(self.rank);
        let mut rows =
            self.rows.write().unwrap_or_else(PoisonError::into_inner);
        let answer = f(&mut rows.rows);
        rows.file_all();
        answer
    }

    /// Replaces every row at once. The new rows are put together, and the
    /// old ones let go, while nobody waits for the lock.
    pub fn replace(&self, with: IndexMap<String, Arc<V>>, note: impl FnOnce()) {
        let files = {
            let _order = holding(self.rank);
            let rows = self.rows.read().unwrap_or_else(PoisonError::into_inner);
            rows.files.clone()
        };
        let mut with = Rows {
            rows: with.into_iter().collect(),
            ..Rows::none(files)
        };
        with.file_all();
        {
            let _order = holding(self.rank);
            let mut rows =
                self.rows.write().unwrap_or_else(PoisonError::into_inner);
            std::mem::swap(&mut *rows, &mut with);
            note();
        }
        drop(with);
    }

    pub fn clear(&self) {
        let _order = holding(self.rank);
        let mut rows =
            self.rows.write().unwrap_or_else(PoisonError::into_inner);
        rows.rows.clear();
        rows.filed.clear();
    }
}

impl<V: Clone> Cells<V> {
    /// Edits a row where it is; a copy of it is made first when a unit
    /// holds it as its base.
    pub fn update<R>(
        &self,
        key: &str,
        f: impl FnOnce(&mut V) -> R,
        note: impl FnOnce(),
    ) -> Option<R> {
        let _order = holding(self.rank);
        let mut rows =
            self.rows.write().unwrap_or_else(PoisonError::into_inner);
        let answer = rows.edit(key, f)?;
        note();
        Some(answer)
    }
}

/// How one key whose base moved is settled.
pub enum Settled<V> {
    /// The later unit is refused.
    Refused,
    /// The unit's own row stands.
    Mine,
    /// What the shared copy holds stands, and the unit's write of this key
    /// is dropped.
    Theirs,
    /// This row stands.
    Row(Row<V>),
}

/// A store's declaration, asked only of a key whose base moved.
pub trait Settle<V>: Send + Sync {
    fn settle(
        &self,
        key: &str,
        base: Option<&V>,
        mine: Option<&V>,
        theirs: Option<&V>,
    ) -> Settled<V>;

    /// Whether a unit reading a row it wrote sees what others have committed
    /// of it since, settled with its own. For a store whose rows are several
    /// facts, of which a unit writes one and asks another: a person's entry
    /// has the time of their sign-in and whether they may sign in at all.
    fn shows_others(&self) -> bool {
        false
    }
}

/// The default of every store: the later unit is refused.
pub struct Checked;

impl<V> Settle<V> for Checked {
    fn settle(
        &self,
        _key: &str,
        _base: Option<&V>,
        _mine: Option<&V>,
        _theirs: Option<&V>,
    ) -> Settled<V> {
        Settled::Refused
    }
}

/// Why a store departs from the default, written where it is declared. It
/// cannot be empty: a constant that is does not compile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reason(&'static str);

impl Reason {
    // A const fn: no span.
    pub const fn new(why: &'static str) -> Reason {
        assert!(!why.is_empty(), "a reason says something");
        Reason(why)
    }

    // A const fn: no span.
    pub const fn why(self) -> &'static str {
        self.0
    }
}

/// The later unit's row stands, for the reason given.
pub struct LaterStands(pub Reason);

impl<V> Settle<V> for LaterStands {
    fn settle(
        &self,
        _key: &str,
        _base: Option<&V>,
        _mine: Option<&V>,
        _theirs: Option<&V>,
    ) -> Settled<V> {
        Settled::Mine
    }
}

/// Which partition a write set is over. The order is the order a commit
/// writes its parts in (5.2, step 2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Kind {
    /// The runtime overrides of the process.
    Setting,
    /// The entries of one realm's directory.
    Directory,
    /// A declared store's rows.
    Store,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Place {
    pub kind: Kind,
    /// The store's handle, or the name it is known by.
    pub store: String,
    pub realm: String,
}

/// Why a unit could not be committed: the first key found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Conflict {
    pub place: Place,
    pub key: String,
    /// The two writers were parts of ONE unit running at once.
    pub within: bool,
}

/// A unit's write set over one partition, whatever its rows are.
pub trait Part: Any + Send + Sync {
    fn place(&self) -> &Place;
    /// The rows it is over, by their address: two units' parts over one
    /// partition answer the same.
    fn over(&self) -> usize;
    /// The keys written, in the order they first were.
    fn written(&self) -> Vec<String>;
    /// The keys written or relied on: what [`Part::check`] asks about.
    fn touched(&self) -> Vec<String>;
    /// Step 1 of a commit, for this partition: every written key and every
    /// key relied on is still at its base, or is settled.
    fn check(&self) -> Result<(), Conflict>;
    /// What [`Part::check`] settled for one written key: the row, `None` for
    /// a delete. Answers `Err` for a key the check left alone.
    fn settled(&self, key: &str) -> Result<Option<Json>, NotWritten>;
    /// What the STORE decided for a key instead (another node's row merged
    /// in): published in place of the unit's.
    fn decided(&self, key: &str, row: Option<Json>) -> Result<(), String>;
    /// Step 3, for this partition. Only [`publish`] calls it. Answers the
    /// keys a writer outside every unit changed since the check.
    fn put_all(&self) -> Vec<String>;
    /// Tells the store's journal that a key must be written again.
    fn journal(&self, key: &str);
    /// A savepoint's end: its writes go into the write set below it.
    fn merge_down(&self);
    fn as_any(self: Arc<Self>) -> Arc<dyn Any + Send + Sync>;
}

/// The key asked for is not one this commit writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NotWritten;

enum Held<V> {
    /// Only read.
    Read,
    Put(Arc<V>),
    Gone,
}

struct Slot<V> {
    /// The row the unit first saw, for a savepoint the one below it.
    base: Row<V>,
    held: Held<V>,
    /// The unit's answer rests on the row though it did not write it, or
    /// whatever its store says about a move.
    relied: bool,
    /// It means to replace whatever is there.
    overwrites: bool,
    /// What the check saw in the shared copy, and what it settled on;
    /// `None` until then, and for a key it leaves alone.
    checked: Option<(Row<V>, Row<V>)>,
}

impl<V> Slot<V> {
    fn seen(base: Row<V>) -> Slot<V> {
        Slot {
            base,
            held: Held::Read,
            relied: false,
            overwrites: false,
            checked: None,
        }
    }

    fn row(&self) -> Option<Row<V>> {
        match &self.held {
            Held::Read => None,
            Held::Put(v) => Some(Some(v.clone())),
            Held::Gone => Some(None),
        }
    }
}

struct Slots<V> {
    rows: IndexMap<String, Slot<V>>,
    /// Two parts of this unit, running at once, changed one key and one of
    /// them did not see the other's change.
    torn: Option<String>,
}

type Journal = Arc<dyn Fn(&str) + Send + Sync>;
type Published = Arc<dyn Fn(&str) + Send + Sync>;
type StillThere = Arc<dyn Fn() -> bool + Send + Sync>;

/// One unit's (or savepoint's) writes over one [`Cells`].
pub struct Staged<V> {
    place: Place,
    cells: Arc<Cells<V>>,
    settle: Arc<dyn Settle<V>>,
    under: Option<Arc<Staged<V>>>,
    slots: Mutex<Slots<V>>,
    published: Published,
    journal: Journal,
    /// Whether the store still has this partition: a realm removed while
    /// the unit ran takes its rows with it, and the unit is refused rather
    /// than published into rows nobody reads.
    there: StillThere,
}

/// What a store says about one partition when a unit first touches it.
pub struct Opening<V> {
    pub place: Place,
    pub cells: Arc<Cells<V>>,
    pub settle: Arc<dyn Settle<V>>,
    /// Told each key as it is published, under the lock of the rows.
    pub published: Published,
    pub journal: Journal,
    pub there: StillThere,
}

impl<V> Staged<V> {
    pub fn new(
        opening: Opening<V>,
        under: Option<Arc<Staged<V>>>,
    ) -> Staged<V> {
        Staged {
            place: opening.place,
            cells: opening.cells,
            settle: opening.settle,
            under,
            slots: Mutex::new(Slots {
                rows: IndexMap::new(),
                torn: None,
            }),
            published: opening.published,
            journal: opening.journal,
            there: opening.there,
        }
    }

    fn slots(&self) -> Placed<MutexGuard<'_, Slots<V>>> {
        let order = holding(Rank::WriteSet);
        let slots = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
        Placed::new(slots, order)
    }

    /// What this level's reader sees beneath its own writes.
    fn below(&self, key: &str) -> Row<V> {
        match &self.under {
            Some(under) => under.peek(key),
            None => self.cells.get(key),
        }
    }

    /// The row the unit sees, recording nothing: for a value read hundreds
    /// of times a request, whose store refuses nobody over it.
    pub fn peek(&self, key: &str) -> Row<V> {
        let own = self.own(&mut self.slots(), key);
        own.unwrap_or_else(|| self.below(key))
    }

    /// The unit's own row for a key, `None` where it wrote none, with what
    /// others have committed since in it where the store shows that. The
    /// base moves with it: what the unit decides next, it decides on this.
    fn own(&self, slots: &mut Slots<V>, key: &str) -> Option<Row<V>> {
        let slot = slots.rows.get_mut(key)?;
        let mine = slot.row()?;
        // A unit that relied on the row, or replaces it, is told at its end.
        if !self.settle.shows_others() || slot.relied || slot.overwrites {
            return Some(mine);
        }
        let now = match &self.under {
            None => self.cells.get(key),
            Some(under) => {
                // Changed by another part of the unit, and not by another
                // unit: that is the end's to find.
                let part =
                    under.raw(key).is_some_and(|r| !same(&r, &slot.base));
                if part {
                    return Some(mine);
                }
                under.peek(key)
            }
        };
        if same(&slot.base, &now) {
            return Some(mine);
        }
        let (base, theirs) = (slot.base.as_deref(), now.as_deref());
        match self.settle.settle(key, base, mine.as_deref(), theirs) {
            // Refused at its end, whatever it reads meanwhile.
            Settled::Refused => Some(mine),
            // The slot stays as it is: a later write is still over the row
            // that has gone.
            Settled::Theirs => Some(now),
            Settled::Mine => {
                slot.base = now;
                Some(mine)
            }
            Settled::Row(row) => {
                slot.base = now;
                slot.held = row.clone().map_or(Held::Gone, Held::Put);
                Some(row)
            }
        }
    }

    // The row this level wrote, as it wrote it.
    fn raw(&self, key: &str) -> Option<Row<V>> {
        self.slots().rows.get(key).and_then(Slot::row)
    }

    /// The row the unit sees: its own write, else the shared copy as it is
    /// NOW. The base stays the first one seen, so a unit that decided on an
    /// older row and then writes the key is still refused.
    pub fn get(&self, key: &str) -> Row<V> {
        let mut slots = self.slots();
        if let Some(row) = self.own(&mut slots, key) {
            return row;
        }
        let row = self.below(key);
        slots
            .rows
            .entry(key.to_string())
            .or_insert_with(|| Slot::seen(row.clone()));
        row
    }

    /// Answers the row the unit saw, and whether it was its own.
    fn write(
        &self,
        key: &str,
        held: Held<V>,
        overwrites: bool,
    ) -> (Row<V>, bool) {
        let mut slots = self.slots();
        let below = self.below(key);
        let slot = slots
            .rows
            .entry(key.to_string())
            .or_insert_with(|| Slot::seen(below.clone()));
        let (was, own) = match slot.row() {
            Some(row) => (row, true),
            None => (below, false),
        };
        slot.held = held;
        // A key overwritten and then written plainly was decided on what
        // the unit itself put there: it still replaces whatever is shared.
        slot.overwrites = slot.overwrites || overwrites;
        (was, own)
    }

    /// Stages a row, or a delete, and answers what the unit saw before.
    pub fn put(&self, key: &str, row: Row<V>) -> Row<V> {
        self.write(key, row.map_or(Held::Gone, Held::Put), false).0
    }

    /// Stages a row that replaces whatever is there at the end.
    pub fn overwrite(&self, key: &str, row: Row<V>) {
        self.write(key, row.map_or(Held::Gone, Held::Put), true);
    }

    /// The unit's answer rests on this row being what it is now.
    pub fn rely_on(&self, key: &str) {
        let mut slots = self.slots();
        let below = self.below(key);
        slots
            .rows
            .entry(key.to_string())
            .or_insert_with(|| Slot::seen(below))
            .relied = true;
    }

    /// Whether this unit wrote the key, at this level or below it.
    pub fn wrote(&self, key: &str) -> bool {
        self.slots()
            .rows
            .get(key)
            .is_some_and(|s| !matches!(s.held, Held::Read))
            || self.under.as_ref().is_some_and(|u| u.wrote(key))
    }

    /// The keys this unit sees: the shared ones, with its own over them.
    pub fn keys(&self) -> Vec<String> {
        let mut keys = match &self.under {
            Some(under) => under.keys(),
            None => self.cells.keys(),
        };
        let slots = self.slots();
        if slots.rows.values().all(|s| matches!(s.held, Held::Read)) {
            return keys;
        }
        keys.retain(|k| {
            !slots
                .rows
                .get(k)
                .is_some_and(|s| matches!(s.held, Held::Gone))
        });
        let held: std::collections::HashSet<String> =
            keys.iter().cloned().collect();
        keys.extend(
            slots
                .rows
                .iter()
                .filter(|(k, s)| {
                    matches!(s.held, Held::Put(_)) && !held.contains(*k)
                })
                .map(|(k, _)| k.clone()),
        );
        keys
    }

    /// The rows this unit wrote or took out, at this level and below it,
    /// as it sees them, and none recorded as read: what a reader of the
    /// SHARED rows lays over them.
    pub fn changes(&self) -> Vec<(String, Row<V>)> {
        let mut keys = indexmap::IndexSet::new();
        let mut level = Some(self);
        while let Some(one) = level {
            for (key, slot) in one.slots().rows.iter() {
                if !matches!(slot.held, Held::Read) {
                    keys.insert(key.clone());
                }
            }
            level = one.under.as_deref();
        }
        let row = |key: String| (key.clone(), self.peek(&key));
        keys.into_iter().map(row).collect()
    }

    /// The rows this unit sees filed under a value: the shared ones, with
    /// its own writes over them, and none recorded as read.
    pub fn under(&self, value: &str) -> Vec<(String, Arc<V>)> {
        let own: IndexMap<String, Row<V>> =
            self.changes().into_iter().collect();
        let mut out = self.cells.under(value);
        out.retain(|(key, _)| !own.contains_key(key));
        for (key, row) in own {
            let Some(row) = row else {
                continue;
            };
            if self.cells.files(&row).iter().any(|one| one == value) {
                out.push((key, row));
            }
        }
        out
    }

    /// The rows this unit sees, each recorded as read.
    pub fn entries(&self) -> Vec<(String, Arc<V>)> {
        // The ordinary unit has written nothing here: one look at the
        // shared rows, not one for each.
        if self.under.is_none() {
            let mut slots = self.slots();
            if slots.rows.values().all(|s| matches!(s.held, Held::Read)) {
                let rows = self.cells.entries();
                for (key, row) in &rows {
                    if !slots.rows.contains_key(key) {
                        slots
                            .rows
                            .insert(key.clone(), Slot::seen(Some(row.clone())));
                    }
                }
                return rows;
            }
        }
        self.keys()
            .into_iter()
            .filter_map(|k| self.get(&k).map(|v| (k, v)))
            .collect()
    }
}

impl<V> Staged<V> {
    /// [`Cells::decide`] over the row the unit sees, as a write of the unit.
    /// `f` runs under no lock; when another part of this unit changed the
    /// row meanwhile, one of the two changes would be lost, so the unit is
    /// torn and refused.
    pub fn decide(
        &self,
        key: &str,
        f: impl FnOnce(Option<&V>) -> Option<Row<V>>,
    ) {
        self.decide_row(key, |seen| f(seen.as_deref()));
    }

    /// [`Staged::decide`] with the row itself. `f` works on what it is
    /// GIVEN and does not ask again: another unit may commit in between,
    /// which a second look would take into the unit's own row, and the
    /// unit would be refused for a change nobody lost.
    pub fn decide_row(
        &self,
        key: &str,
        f: impl FnOnce(&Row<V>) -> Option<Row<V>>,
    ) {
        let seen = self.get(key);
        let Some(next) = f(&seen) else {
            return;
        };
        let held = next.map_or(Held::Gone, Held::Put);
        let (was, own) = self.write(key, held, false);
        // Another UNIT's publication since is the check's to find: the base
        // did not move with it.
        if own && !same(&was, &seen) {
            self.slots().torn = Some(key.to_string());
        }
    }

    /// What [`Part::check`] settled for a written key, as it is held.
    pub fn settled_row(&self, key: &str) -> Result<Row<V>, NotWritten> {
        self.slots()
            .rows
            .get(key)
            .and_then(|s| s.checked.as_ref())
            .map(|(_, row)| row.clone())
            .ok_or(NotWritten)
    }

    /// [`Part::decided`] with the row itself.
    pub fn decided_row(&self, key: &str, row: Row<V>) {
        let mut slots = self.slots();
        let slot = slots.rows.get_mut(key);
        if let Some(checked) = slot.and_then(|s| s.checked.as_mut()) {
            checked.1 = row;
        }
    }
}

impl<V: Clone> Staged<V> {
    /// Edits the row the unit sees; [`Staged::decide`] of a row there is.
    pub fn update<R>(
        &self,
        key: &str,
        f: impl FnOnce(&mut V) -> R,
    ) -> Option<R> {
        let mut answer = None;
        self.decide(key, |held| {
            let mut row = held?.clone();
            answer = Some(f(&mut row));
            Some(Some(Arc::new(row)))
        });
        answer
    }
}

impl<V> Staged<V> {
    fn conflict(&self, key: &str, within: bool) -> Conflict {
        Conflict {
            place: self.place.clone(),
            key: key.to_string(),
            within,
        }
    }

    /// What stands for one key, against the row held in the shared copy:
    /// `Ok(None)` leaves the shared copy alone.
    fn stands(&self, key: &str, slot: &Slot<V>, now: &Row<V>) -> Verdict<V> {
        let moved = !same(&slot.base, now);
        if moved && slot.relied {
            return Verdict::Refused;
        }
        let Some(mine) = slot.row() else {
            return Verdict::Leave;
        };
        if !moved || slot.overwrites {
            return Verdict::Row(mine);
        }
        match self.settle.settle(
            key,
            slot.base.as_deref(),
            mine.as_deref(),
            now.as_deref(),
        ) {
            Settled::Refused => Verdict::Refused,
            Settled::Mine => Verdict::Row(mine),
            Settled::Theirs => Verdict::Leave,
            Settled::Row(row) => Verdict::Row(row),
        }
    }
}

enum Verdict<V> {
    Refused,
    Leave,
    Row(Row<V>),
}

impl<V> Part for Staged<V>
where
    V: Clone + Serialize + DeserializeOwned + Send + Sync + 'static,
{
    fn place(&self) -> &Place {
        &self.place
    }

    fn over(&self) -> usize {
        Arc::as_ptr(&self.cells) as usize
    }

    fn touched(&self) -> Vec<String> {
        self.slots()
            .rows
            .iter()
            .filter(|(_, s)| s.relied || !matches!(s.held, Held::Read))
            .map(|(k, _)| k.clone())
            .collect()
    }

    fn written(&self) -> Vec<String> {
        self.slots()
            .rows
            .iter()
            .filter(|(_, s)| !matches!(s.held, Held::Read))
            .map(|(k, _)| k.clone())
            .collect()
    }

    fn check(&self) -> Result<(), Conflict> {
        let mut slots = self.slots();
        if let Some(key) = &slots.torn {
            return Err(self.conflict(key, true));
        }
        let touched = slots
            .rows
            .iter()
            .find(|(_, s)| s.relied || !matches!(s.held, Held::Read))
            .map(|(k, _)| k.clone());
        if let Some(key) = touched.filter(|_| !(self.there)()) {
            return Err(self.conflict(&key, false));
        }
        for (key, slot) in &mut slots.rows {
            let now = self.cells.get(key);
            slot.checked = match self.stands(key, slot, &now) {
                Verdict::Refused => return Err(self.conflict(key, false)),
                Verdict::Leave => None,
                Verdict::Row(row) => Some((now, row)),
            };
        }
        Ok(())
    }

    fn settled(&self, key: &str) -> Result<Option<Json>, NotWritten> {
        let row = self.settled_row(key)?;
        // A row that does not serialise is not a row: `null`, which the
        // committer refuses as a value the store cannot hold.
        Ok(row
            .as_ref()
            .map(|v| serde_json::to_value(v.as_ref()).unwrap_or(Json::Null)))
    }

    fn decided(&self, key: &str, row: Option<Json>) -> Result<(), String> {
        let row = match row {
            None => None,
            Some(j) => Some(Arc::new(
                serde_json::from_value::<V>(j).map_err(|e| e.to_string())?,
            )),
        };
        self.decided_row(key, row);
        Ok(())
    }

    fn put_all(&self) -> Vec<String> {
        let mut slots = self.slots();
        let mut overtaken = Vec::new();
        for (key, slot) in &mut slots.rows {
            let Some((at, row)) = slot.checked.take() else {
                continue;
            };
            let mut late = false;
            self.cells.decide(
                key,
                |now| {
                    late = !std::ptr::eq(
                        now.map_or(std::ptr::null(), std::ptr::from_ref),
                        at.as_deref()
                            .map_or(std::ptr::null(), std::ptr::from_ref),
                    );
                    if !late {
                        return Some(row);
                    }
                    // Written since the check by a writer that is no unit's (a
                    // job). The store already holds the unit's row and the unit
                    // cannot be refused any more, so the declaration settles
                    // the two, and where it would refuse, the unit's stands.
                    match self.settle.settle(
                        key,
                        at.as_deref(),
                        row.as_deref(),
                        now,
                    ) {
                        Settled::Refused | Settled::Mine => Some(row),
                        Settled::Theirs => None,
                        Settled::Row(merged) => Some(merged),
                    }
                },
                || (self.published)(key),
            );
            if late {
                overtaken.push(key.clone());
            }
        }
        overtaken
    }

    fn journal(&self, key: &str) {
        (self.journal)(key)
    }

    fn merge_down(&self) {
        let Some(under) = &self.under else {
            return;
        };
        let mut mine = self.slots();
        let rows = std::mem::take(&mut mine.rows);
        let mut below = under.slots();
        if below.torn.is_none() {
            below.torn = mine.torn.take();
        }
        for (key, slot) in rows {
            let Some(lower) = below.rows.get_mut(&key) else {
                below.rows.insert(key, slot);
                continue;
            };
            lower.relied = lower.relied || slot.relied;
            lower.overwrites = lower.overwrites || slot.overwrites;
            if matches!(slot.held, Held::Read) {
                continue;
            }
            // What the savepoint was written over is no longer what the
            // unit holds: another part of the unit wrote the key meanwhile.
            // Where the unit had only READ it, its base is the older one and
            // stays: whatever another unit published since is the check's.
            if lower.row().is_some_and(|over| !same(&over, &slot.base)) {
                below.torn = Some(key);
                continue;
            }
            lower.held = slot.held;
        }
    }

    fn as_any(self: Arc<Self>) -> Arc<dyn Any + Send + Sync> {
        self
    }
}

/// Step 1 of a commit: every part, or the first conflict.
pub fn check(parts: &[Arc<dyn Part>]) -> Result<(), Conflict> {
    for part in parts {
        part.check()?;
    }
    Ok(())
}

/// The lock a publication takes whole, and [`Publication::view`] shares.
pub struct Publication {
    lock: RwLock<()>,
}

thread_local! {
    static VIEWING: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

impl Default for Publication {
    fn default() -> Self {
        Publication {
            lock: RwLock::new(()),
        }
    }
}

impl Publication {
    /// Runs `f` while nothing is published, so several keys read in it are
    /// of one moment.
    // Hot path (every refill of a copy): no span.
    pub fn view<R>(&self, f: impl FnOnce() -> R) -> R {
        // A view inside a view does not take the lock again: with a
        // publisher waiting between the two, both would wait for ever.
        if VIEWING.replace(true) {
            return f();
        }
        struct Out;
        impl Drop for Out {
            fn drop(&mut self) {
                VIEWING.set(false);
            }
        }
        let _out = Out;
        let _order = holding(Rank::Publication);
        let _whole = self.lock.read().unwrap_or_else(PoisonError::into_inner);
        f()
    }
}

/// A key a writer outside every unit changed between a unit's check and its
/// publication, by the index of its part.
pub type Overtaken = (usize, String);

/// Step 3 of a commit: every settled row into the shared copy at once.
/// ONLY A COMMITTER CALLS IT (`sts-guards`, `unit_rules.rs`), holding what
/// keeps every other committer out from the check to here.
pub fn publish(
    publication: &Publication,
    parts: &[Arc<dyn Part>],
) -> Vec<Overtaken> {
    let _order = holding(Rank::Publication);
    let _alone = publication
        .lock
        .write()
        .unwrap_or_else(PoisonError::into_inner);
    let mut overtaken = Vec::new();
    for (i, part) in parts.iter().enumerate() {
        overtaken.extend(part.put_all().into_iter().map(|k| (i, k)));
    }
    overtaken
}
