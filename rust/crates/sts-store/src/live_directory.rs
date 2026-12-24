// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The embedded directory's entries as this process holds them: one set of
//! rows per realm, each read and written by every door, and a short log of
//! what was written for a reader that keeps a copy.
//!
//! * **Inside a unit of work a write is the unit's** (`sts-core`'s
//!   `unit.rs`): it goes into the unit's write set, the unit reads it back,
//!   and nobody else sees it until the unit is committed
//!   (`unit_commit.rs`).
//! * **A writer worked on a copy it read earlier**, and somebody may have
//!   written the entry since. [`MemoryDirectory::write_over`] is told what
//!   the copy was, and merges the two changes attribute by attribute, by the
//!   function that settles two nodes (`merge.rs`). An entry put back whole
//!   undid the other's change.
//! * **Two units that wrote one entry are merged the same way**
//!   ([`EntryRule`]), except where the two are two different entries: one
//!   DN that both created, or one deleted and made again. Then the later one
//!   is refused, because it was told its own entry was written.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, RwLock, Weak};

use indexmap::IndexMap;
use sts_core::cells::{
    Cells, Kind, Opening, Place, Publication, Row, Settle, Settled, Staged,
};
use sts_core::order::{holding, Rank};
use sts_core::realm_lifecycle::RealmLifecycle;
use sts_core::unit;

use crate::merge::{merge_entry, uuid_of, Outcome};
use crate::model::StoredEntry;
use crate::persistence::LiveDirectory;
use crate::shadow::EntryLookup;

/// The name the directory's part of a unit is known by.
pub const STORE: &str = "directory";

/// How many writes [`MemoryDirectory::changed_since`] remembers.
const CHANGE_LOG: usize = 4096;

/// What two writers of one entry come to.
pub struct EntryRule;

/// Whether these are two entries, not two versions of one.
fn two_entries(mine: &StoredEntry, theirs: &StoredEntry) -> bool {
    uuid_of(mine) != uuid_of(theirs)
}

impl Settle<StoredEntry> for EntryRule {
    fn settle(
        &self,
        _key: &str,
        base: Option<&StoredEntry>,
        mine: Option<&StoredEntry>,
        theirs: Option<&StoredEntry>,
    ) -> Settled<StoredEntry> {
        match (mine, theirs) {
            (Some(m), Some(t)) if base.is_none() || two_entries(m, t) => {
                return Settled::Refused;
            }
            // A deletion stands over a change of what it deletes.
            (None, _) => return Settled::Mine,
            _ => {}
        }
        let merged = merge_entry(base, mine, theirs);
        match merged.outcome {
            Outcome::Mine => Settled::Mine,
            Outcome::Merged => Settled::Row(merged.entry.map(Arc::new)),
            Outcome::Theirs | Outcome::Deleted => Settled::Theirs,
        }
    }

    // An operation that signed somebody in has written to their entry, and
    // asks whether they may act. A lock set meanwhile is in the answer.
    fn shows_others(&self) -> bool {
        true
    }
}

/// The writes, as a reader that keeps a copy asks for them.
#[derive(Default)]
struct Log {
    /// How many writes there were, so such a reader can tell whether its
    /// copy is still current without comparing every entry.
    changes: AtomicU64,
    /// The newest writes, `(change, realm, key)`, so it can bring its copy
    /// up to date entry by entry; a realm replaced whole is logged with an
    /// empty key. Bounded: a reader further behind copies again.
    newest: Mutex<VecDeque<(u64, String, String)>>,
    /// Told after each write, for the one task that follows the log.
    written: Arc<tokio::sync::Notify>,
}

impl Log {
    /// A WRITE IS LOGGED UNDER THE LOCK IT IS MADE UNDER: a reader that saw
    /// it logged before it was made would copy the entry it replaced and
    /// believe its copy current from then on.
    fn wrote(&self, realm: &str, key: &str) {
        let _order = holding(Rank::ChangeList);
        let mut log =
            self.newest.lock().unwrap_or_else(PoisonError::into_inner);
        let n = self.changes.fetch_add(1, Ordering::SeqCst) + 1;
        log.push_back((n, realm.to_string(), key.to_string()));
        while log.len() > CHANGE_LOG {
            log.pop_front();
        }
        self.written.notify_one();
    }
}

type Entries = Arc<Cells<StoredEntry>>;

/// An entry a caller made of one it had read as `was`; `None` for one that
/// was not there, and for one it removed.
#[derive(Clone, Debug)]
pub struct WriteOver {
    pub key: String,
    pub was: Row<StoredEntry>,
    pub mine: Option<StoredEntry>,
}

/// What a [`WriteOver`] came to.
#[derive(Clone, Debug, PartialEq)]
pub struct WrittenOver {
    /// What is held now, shared with the directory.
    pub held: Row<StoredEntry>,
    /// Whether anything was written.
    pub wrote: bool,
}

impl WriteOver {
    // The write over what is held now: merged with what somebody else wrote
    // since it was read.
    fn over(self, held: Row<StoredEntry>) -> WrittenOver {
        let written = |held| WrittenOver { held, wrote: true };
        let Some(mine) = self.mine else {
            return written(None);
        };
        if held == self.was {
            return written(Some(Arc::new(mine)));
        }
        let merged =
            merge_entry(self.was.as_deref(), Some(&mine), held.as_deref());
        match merged.outcome {
            Outcome::Mine | Outcome::Merged => {
                written(merged.entry.map(Arc::new))
            }
            Outcome::Theirs | Outcome::Deleted => {
                WrittenOver { held, wrote: false }
            }
        }
    }
}

/// One entry before and after a write; `None` where there was none, or is
/// none any more.
#[derive(Clone, Debug)]
pub struct EntryWrite {
    pub key: String,
    pub before: Row<StoredEntry>,
    pub after: Row<StoredEntry>,
}

/// Who is told of every entry a door of THIS process wrote
/// (`noteAccountChange()`), so that no door can forget to say it. What
/// another node wrote was told there, and what the store held at the start
/// was told when it was written: neither is told here.
pub trait WriteObserver: Send + Sync {
    /// The writes of one step, in one realm: a rename is an entry gone and
    /// the same one under another name. Called with no lock of the
    /// directory's held, but perhaps one of the writer's, and inside the
    /// writer's unit, which may still be put back.
    fn wrote(&self, realm: &str, writes: Vec<EntryWrite>);
}

/// The entries of every realm, in memory.
#[derive(Default)]
pub struct MemoryDirectory {
    // realm: forgotten with it.
    realms: Mutex<IndexMap<String, Entries>>,
    log: Arc<Log>,
    lifecycle: OnceLock<Weak<RealmLifecycle>>,
    /// What units of work are published through, where there are any.
    publication: OnceLock<Arc<Publication>>,
    observers: RwLock<Vec<Arc<dyn WriteObserver>>>,
}

impl MemoryDirectory {
    /// Has [`MemoryDirectory::view`] see whole units of work. Once.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn published_through(&self, publication: Arc<Publication>) {
        if self.publication.set(publication).is_err() {
            tracing::debug!("the directory's units are known already.");
        }
    }

    /// Reads several entries, or the log and entries, as of one moment: no
    /// unit is half in what `f` sees. It may not wait for anything.
    // Hot path (every refill of a copy): no span.
    pub fn view<R>(&self, f: impl FnOnce() -> R) -> R {
        match self.publication.get() {
            Some(publication) => publication.view(f),
            None => f(),
        }
    }

    /// Adds an observer, at start. Each is told of every write, in the order
    /// they were added.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn observed_by(&self, observer: Arc<dyn WriteObserver>) {
        self.observers
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .push(observer);
    }

    fn tell(&self, realm: &str, writes: Vec<EntryWrite>) {
        if writes.is_empty() {
            return;
        }
        // Told with the list let go of: an observer may write.
        let all = self
            .observers
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        for observer in all {
            observer.wrote(realm, writes.clone());
        }
    }

    /// Told of every write, this process's and those that came from another
    /// node's, once it can be read. It wakes ONE waiter. A hot path (an
    /// accessor), so it carries no span.
    pub fn written(&self) -> Arc<tokio::sync::Notify> {
        self.log.written.clone()
    }

    /// The writes taken so far. A hot path (asked before every request a
    /// copy is kept for), so it carries no span.
    pub fn changes(&self) -> u64 {
        self.log.changes.load(Ordering::SeqCst)
    }

    /// The entries written since change `seen`, `(realm, key)` in the
    /// order written, or None where the log no longer reaches back that
    /// far or a realm was replaced whole since. A hot path (asked before
    /// every request a copy is kept for), so it carries no span.
    pub fn changed_since(&self, seen: u64) -> Option<Vec<(String, String)>> {
        let _order = holding(Rank::ChangeList);
        let log = self
            .log
            .newest
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let now = self.changes();
        if now == seen {
            return Some(Vec::new());
        }
        let first = log.front().map_or(u64::MAX, |(n, _, _)| *n);
        if first > seen + 1 {
            return None;
        }
        let mut out = Vec::new();
        for (n, realm, key) in log.iter() {
            if *n <= seen {
                continue;
            }
            if key.is_empty() {
                return None;
            }
            out.push((realm.clone(), key.clone()));
        }
        Some(out)
    }

    /// The directory of a removed realm goes with it, and work that
    /// outlived the realm keeps its writes to itself.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn follow(self: &Arc<Self>, lifecycle: &Arc<RealmLifecycle>) {
        if self.lifecycle.set(Arc::downgrade(lifecycle)).is_err() {
            tracing::warn!("The directory already follows the realms.");
            return;
        }
        let me = Arc::downgrade(self);
        lifecycle.on_remove(Arc::new(move |id: &str| {
            if let Some(me) = me.upgrade() {
                me.forget_realm(id);
            }
        }));
    }

    fn forget_realm(&self, id: &str) {
        self.realms
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .shift_remove(id);
        self.log.wrote(id, "");
    }

    fn rows(&self, realm: &str) -> Entries {
        let lifecycle = self.lifecycle.get().and_then(Weak::upgrade);
        if lifecycle.is_some_and(|l| !l.serves(realm)) {
            return Entries::default();
        }
        self.kept(realm)
    }

    fn kept(&self, realm: &str) -> Entries {
        self.realms
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(realm.to_string())
            .or_default()
            .clone()
    }

    /// The current unit's writes over one realm's entries.
    fn staged(
        &self,
        realm: &str,
        rows: &Entries,
    ) -> Option<Arc<Staged<StoredEntry>>> {
        unit::staged(Arc::as_ptr(rows) as usize, || {
            let (log, at) = (self.log.clone(), realm.to_string());
            Opening {
                place: Place {
                    kind: Kind::Directory,
                    store: STORE.to_string(),
                    realm: realm.to_string(),
                },
                cells: rows.clone(),
                settle: Arc::new(EntryRule),
                published: Arc::new(move |key: &str| log.wrote(&at, key)),
                // The committer marks a key to be written again: this
                // module does not know the store.
                journal: Arc::new(|_| {}),
                there: {
                    let of = self.lifecycle.get().cloned();
                    let at = realm.to_string();
                    Arc::new(move || {
                        let live = of.as_ref().and_then(Weak::upgrade);
                        live.is_none_or(|l| {
                            l.registry().get(&at).is_some() && l.serves(&at)
                        })
                    })
                },
            }
        })
    }

    /// One entry as it is held, shared with the store's own copy: what a
    /// writer that works on a copy keeps to say what the copy was.
    // Hot path (every entry a request reads): no span.
    pub fn row(&self, realm: &str, key: &str) -> Row<StoredEntry> {
        let rows = self.rows(realm);
        match self.staged(realm, &rows) {
            Some(mine) => mine.get(key),
            None => rows.get(key),
        }
    }

    /// Every entry of a realm as it is held, in its order.
    // Hot path (a copy of the directory is made from it): no span.
    pub fn rows_of(&self, realm: &str) -> Vec<(String, Arc<StoredEntry>)> {
        let rows = self.rows(realm);
        match self.staged(realm, &rows) {
            Some(mine) => mine.entries(),
            None => rows.entries(),
        }
    }

    /// One entry as it is COMMITTED, whatever the caller's unit wrote: for
    /// what every request shares, an index or a copy. It would otherwise
    /// show one request's writes to the others, and keep those of a request
    /// that failed.
    // Hot path (every entry an index files): no span.
    pub fn committed_row(&self, realm: &str, key: &str) -> Row<StoredEntry> {
        self.rows(realm).get(key)
    }

    /// WHETHER SOMEBODY MAY ACT, by a test of one entry (`None` for one that
    /// is not there) that says what would stop them. A refusal that is
    /// committed is always in the answer, whatever the unit wrote to the
    /// entry; and where the answer is that nothing stops them, the unit is
    /// refused if by its end something does ([`unit::provided`]).
    // Hot path (every question about an account): no span.
    pub fn stops(
        &self,
        realm: &str,
        key: &str,
        what: &str,
        test: impl Fn(Option<&StoredEntry>) -> bool + Send + Sync + 'static,
    ) -> bool {
        if test(self.row(realm, key).as_deref()) {
            return true;
        }
        if unit::inside() {
            let rows = self.rows(realm);
            // Stopped already, and lifted by this unit itself.
            if !test(rows.get(key).as_deref()) {
                let at = (Arc::as_ptr(&rows) as usize, key.to_string());
                let named = key.to_string();
                unit::provided(at, what, move || {
                    !test(rows.get(&named).as_deref())
                });
            }
        }
        false
    }

    /// A VALUE THAT IS SPENT, OR REPLACED BY WHOEVER HAD READ IT, MOVES ONCE.
    /// Two units that change one attribute are merged, and the later value
    /// stands: right for a title, and not for a code, a link or a password
    /// written over the one that was seen. So the unit that writes over
    /// `seen` is refused if by its end the committed entry holds another.
    /// Asked before the write, and once: what the unit itself made of the
    /// value is its own. Between two nodes a claim says it at once; this
    /// says it as soon as the other's commit is read.
    // Hot path (every spent code): no span.
    pub fn over_the_seen(
        &self,
        realm: &str,
        key: &str,
        attribute: &str,
        seen: &str,
    ) {
        if !unit::inside() {
            return;
        }
        let rows = self.rows(realm);
        let (named, attribute) = (key.to_string(), attribute.to_lowercase());
        let seen = seen.to_string();
        let what = format!("over {attribute}");
        let holds = move || {
            let row = rows.get(&named);
            let held =
                row.as_ref().and_then(|row| row.attributes.get(&attribute));
            held.and_then(|values| values.first())
                .map_or("", String::as_str)
                == seen
        };
        if holds() {
            let at = (Arc::as_ptr(&self.rows(realm)) as usize, key.to_string());
            unit::provided(at, &what, holds);
        }
    }

    /// Every entry of a realm as it is committed ([`Self::committed_row`]).
    // Hot path (an index is made from it): no span.
    pub fn committed_rows(
        &self,
        realm: &str,
    ) -> Vec<(String, Arc<StoredEntry>)> {
        self.rows(realm).entries()
    }

    /// What the caller's unit made of a realm's entries, `None` for one it
    /// removed: what is laid over an index of the committed ones. Empty
    /// outside a unit.
    // Hot path (every lookup by a value): no span.
    pub fn own_changes(&self, realm: &str) -> Vec<(String, Row<StoredEntry>)> {
        let rows = self.rows(realm);
        unit::written_over::<StoredEntry>(Arc::as_ptr(&rows) as usize)
            .map_or_else(Vec::new, |mine| mine.changes())
    }

    /// The first entry of a realm a test holds, in its order, without
    /// copying the others (as `realm_entries()` would).
    #[tracing::instrument(level = "debug", skip(self, test))]
    pub fn find_in(
        &self,
        realm: &str,
        test: &dyn Fn(&str, &StoredEntry) -> bool,
    ) -> Option<(String, StoredEntry)> {
        self.rows_of(realm)
            .into_iter()
            .find(|(k, e)| test(k, e))
            .map(|(k, e)| (k, StoredEntry::clone(&e)))
    }

    /// Puts an entry under its DN, lower-cased as its key.
    #[tracing::instrument(level = "debug", skip(self, entry))]
    pub fn put(&self, realm: &str, entry: StoredEntry) {
        let key = entry.dn.to_lowercase();
        self.apply_entry(realm, &key, Some(entry));
    }

    /// Writes what a caller made of an entry it had read as `was`: merged
    /// with what somebody else wrote since, under the lock every write
    /// takes. Answers what is held now, which for an entry two callers
    /// created at once is the first one's, with what the second adds to it.
    #[tracing::instrument(level = "debug", skip(self, was, mine))]
    pub fn write_over(
        &self,
        realm: &str,
        key: &str,
        was: Row<StoredEntry>,
        mine: Option<StoredEntry>,
    ) -> WrittenOver {
        let key = key.to_string();
        let one = WriteOver { key, was, mine };
        self.write_all_over(realm, None, vec![one])
            .and_then(|mut all| all.pop())
            .unwrap_or(WrittenOver {
                held: None,
                wrote: false,
            })
    }

    /// Several such writes in one realm as ONE STEP: nobody's write lands
    /// between two of them. With `as_of`, the change count the caller looked
    /// at the directory at, they are made only while nobody has written to
    /// the realm since, so what it decided from any entry still holds;
    /// `None`, with nothing written, where somebody has.
    ///
    /// Inside a unit they are the unit's, whose commit is the step.
    #[tracing::instrument(level = "debug", skip(self, writes))]
    pub fn write_all_over(
        &self,
        realm: &str,
        as_of: Option<u64>,
        writes: Vec<WriteOver>,
    ) -> Option<Vec<WrittenOver>> {
        let rows = self.rows(realm);
        let moved = || {
            as_of.is_some_and(|seen| {
                self.changed_since(seen)
                    .is_none_or(|all| all.iter().any(|(id, _)| id == realm))
            })
        };
        if let Some(mine) = self.staged(realm, &rows) {
            if moved() {
                return None;
            }
            let mut told = Vec::new();
            let one = |w: WriteOver| {
                let (key, was) = (w.key.clone(), w.was.clone());
                let mut w = Some(w);
                let mut before = None;
                let mut over = WrittenOver {
                    held: was,
                    wrote: false,
                };
                mine.decide_row(&key, |held| {
                    #[cfg(test)]
                    tests::looked();
                    before = held.clone();
                    over = w.take()?.over(before.clone());
                    over.wrote.then(|| over.held.clone())
                });
                if over.wrote {
                    let after = over.held.clone();
                    told.push(EntryWrite { key, before, after });
                }
                over
            };
            let all = writes.into_iter().map(one).collect();
            self.tell(realm, told);
            return Some(all);
        }
        let mut told = Vec::new();
        let all = rows.together(|rows| {
            if moved() {
                return None;
            }
            let one = |w: WriteOver| {
                let key = w.key.clone();
                let before = rows.get(&key).cloned();
                let over = w.over(before.clone());
                if over.wrote {
                    match &over.held {
                        Some(e) => rows.insert(&key, e.clone()),
                        None => rows.remove(&key),
                    };
                    self.log.wrote(realm, &key);
                    let after = over.held.clone();
                    told.push(EntryWrite { key, before, after });
                }
                over
            };
            Some(writes.into_iter().map(one).collect())
        });
        self.tell(realm, told);
        all
    }

    // One entry decided under its lock; what it was and is, where `f`
    // wrote.
    fn decided(
        &self,
        realm: &str,
        key: &str,
        f: &mut dyn FnMut(Option<&StoredEntry>) -> Option<Option<StoredEntry>>,
    ) -> Option<EntryWrite> {
        let rows = self.rows(realm);
        let mut told = None;
        let mut next = |before: Row<StoredEntry>| {
            let after = f(before.as_deref())?.map(Arc::new);
            let key = key.to_string();
            told = Some(EntryWrite {
                key,
                before,
                after: after.clone(),
            });
            Some(after)
        };
        match self.staged(realm, &rows) {
            Some(mine) => mine.decide_row(key, |held| {
                #[cfg(test)]
                tests::looked();
                next(held.clone())
            }),
            None => rows.together(|rows| {
                let Some(after) = next(rows.get(key).cloned()) else {
                    return;
                };
                match after {
                    Some(e) => rows.insert(key, e),
                    None => rows.remove(key),
                };
                self.log.wrote(realm, key);
            }),
        }
        told
    }
}

impl EntryLookup for MemoryDirectory {
    fn entry_at(&self, realm: &str, key: &str) -> Option<StoredEntry> {
        self.row(realm, key).map(|e| StoredEntry::clone(&e))
    }
}

impl LiveDirectory for MemoryDirectory {
    fn realm_entries(&self, realm: &str) -> IndexMap<String, StoredEntry> {
        self.rows_of(realm)
            .into_iter()
            .map(|(k, e)| (k, StoredEntry::clone(&e)))
            .collect()
    }

    fn replace_realm(
        &self,
        realm: &str,
        entries: Vec<StoredEntry>,
    ) -> IndexMap<String, StoredEntry> {
        let rows: IndexMap<String, StoredEntry> = entries
            .into_iter()
            .map(|e| (e.dn.to_lowercase(), e))
            .collect();
        let held = rows
            .iter()
            .map(|(k, e)| (k.clone(), Arc::new(e.clone())))
            .collect();
        // The store's own copy, of a realm about to be defined again too.
        self.kept(realm).replace(held, || self.log.wrote(realm, ""));
        rows
    }

    fn apply_entry(&self, realm: &str, key: &str, entry: Option<StoredEntry>) {
        let rows = self.rows(realm);
        let entry = entry.map(Arc::new);
        match self.staged(realm, &rows) {
            Some(mine) => {
                mine.put(key, entry);
            }
            None => {
                rows.put(key, entry, || self.log.wrote(realm, key));
            }
        }
    }

    fn update_entry(
        &self,
        realm: &str,
        key: &str,
        f: &mut dyn FnMut(Option<&StoredEntry>) -> Option<Option<StoredEntry>>,
    ) {
        if let Some(told) = self.decided(realm, key, f) {
            self.tell(realm, vec![told]);
        }
    }

    fn settle_entry(
        &self,
        realm: &str,
        key: &str,
        f: &mut dyn FnMut(Option<&StoredEntry>) -> Option<Option<StoredEntry>>,
    ) {
        self.decided(realm, key, f);
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // tests

    use super::*;

    fn entry(uuid: &str, attributes: &[(&str, &str)]) -> StoredEntry {
        let mut e = StoredEntry {
            dn: "uid=a".to_string(),
            ..StoredEntry::default()
        };
        e.attributes
            .insert("entryuuid".into(), vec![uuid.to_string()]);
        for (k, v) in attributes {
            e.attributes.insert(k.to_string(), vec![v.to_string()]);
        }
        e
    }

    fn value(e: &StoredEntry, name: &str) -> Option<String> {
        e.attributes.get(name)?.first().cloned()
    }

    #[test]
    fn a_write_over_a_copy_keeps_what_another_wrote_since() {
        let dir = MemoryDirectory::default();
        let was = entry("1", &[("mail", "old"), ("cn", "old")]);
        dir.put("default", was.clone());
        // Another request changes the address while this one works.
        dir.put("default", entry("1", &[("mail", "new"), ("cn", "old")]));
        let seen = dir.changes();
        let mine = entry("1", &[("mail", "old"), ("cn", "mine")]);
        let now = dir
            .write_over("default", "uid=a", Some(Arc::new(was)), Some(mine))
            .held
            .unwrap();
        assert_eq!(value(&now, "mail").as_deref(), Some("new"));
        assert_eq!(value(&now, "cn").as_deref(), Some("mine"));
        assert_eq!(dir.row("default", "uid=a"), Some(now));
        assert_eq!(dir.changes(), seen + 1);
    }

    #[test]
    fn of_two_that_create_one_entry_the_first_stands() {
        let dir = MemoryDirectory::default();
        let first = entry("1", &[("cn", "first")]);
        let made = |e: &StoredEntry| {
            dir.write_over("default", "uid=a", None, Some(e.clone()))
                .held
        };
        assert_eq!(made(&first).as_deref(), Some(&first));
        let second = entry("2", &[("cn", "second")]);
        assert_eq!(made(&second).as_deref(), Some(&first));
        assert_eq!(dir.entry_at("default", "uid=a"), Some(first));
    }

    #[test]
    fn writes_as_of_a_look_are_all_made_or_none() {
        let dir = MemoryDirectory::default();
        let one = |key: &str, cn: &str| WriteOver {
            key: key.to_string(),
            was: dir.row("a", key),
            mine: Some(entry(key, &[("cn", cn)])),
        };
        let seen = dir.changes();
        // Another realm's write is not this one's.
        dir.put("b", entry("9", &[]));
        let made = dir.write_all_over(
            "a",
            Some(seen),
            vec![one("x", "1"), one("y", "1")],
        );
        assert!(made.unwrap().iter().all(|w| w.wrote));
        // The look is older than what was just written.
        let late = vec![one("x", "2"), one("z", "2")];
        assert!(dir.write_all_over("a", Some(seen), late).is_none());
        assert_eq!(
            value(&dir.row("a", "x").unwrap(), "cn").as_deref(),
            Some("1")
        );
        assert!(dir.row("a", "z").is_none());
        let now = Some(dir.changes());
        assert!(dir.write_all_over("a", now, vec![one("z", "2")]).is_some());
    }

    #[test]
    fn units_merge_one_entry_and_never_two() {
        let was = entry("1", &[("mail", "old"), ("cn", "old")]);
        let mine = entry("1", &[("mail", "old"), ("cn", "mine")]);
        let theirs = entry("1", &[("mail", "new"), ("cn", "old")]);
        let settle = |b, m, t| EntryRule.settle("uid=a", b, m, t);
        let Settled::Row(Some(both)) =
            settle(Some(&was), Some(&mine), Some(&theirs))
        else {
            panic!("the two changes were not merged");
        };
        assert_eq!(value(&both, "mail").as_deref(), Some("new"));
        assert_eq!(value(&both, "cn").as_deref(), Some("mine"));
        let other = entry("2", &[("cn", "other")]);
        assert!(matches!(
            settle(Some(&was), Some(&mine), Some(&other)),
            Settled::Refused
        ));
        assert!(matches!(
            settle(None, Some(&mine), Some(&other)),
            Settled::Refused
        ));
    }

    type Between = Box<dyn FnOnce()>;

    thread_local! {
        static BETWEEN: std::cell::RefCell<Option<Between>> =
            const { std::cell::RefCell::new(None) };
    }

    /// A unit has looked at an entry it is about to write: what a test has
    /// happen at that moment happens, once.
    pub(super) fn looked() {
        let next = BETWEEN.with(|b| b.borrow_mut().take());
        if let Some(next) = next {
            next();
        }
    }

    struct Units {
        units: Arc<sts_core::unit::Units>,
        dir: Arc<MemoryDirectory>,
    }

    /// The ways to write an entry.
    #[derive(Clone, Copy, Debug)]
    enum Way {
        /// Decided on the entry as it is.
        Decided,
        /// Of a copy that was read before.
        Copied,
    }

    fn one_more(held: &StoredEntry, name: &str) -> StoredEntry {
        let mut next = held.clone();
        let n: u64 = value(held, name).unwrap().parse().unwrap();
        next.attributes
            .insert(name.into(), vec![(n + 1).to_string()]);
        next
    }

    impl MemoryDirectory {
        fn adds(&self, way: Way, name: &str) {
            if let Way::Decided = way {
                return self.update_entry("default", "uid=a", &mut |held| {
                    Some(Some(one_more(held.unwrap(), name)))
                });
            }
            let was = self.row("default", "uid=a");
            let mine = was.as_deref().map(|e| one_more(e, name));
            self.write_over("default", "uid=a", was, mine);
        }

        /// The same by somebody else, who commits it at once.
        fn another_adds(self: &Arc<Self>, name: &'static str) {
            self.another(move |dir| dir.adds(Way::Decided, name));
        }

        fn another(
            self: &Arc<Self>,
            work: impl FnOnce(&MemoryDirectory) + Send + 'static,
        ) {
            let dir = self.clone();
            std::thread::spawn(move || work(&dir)).join().unwrap();
        }

        fn numbers(&self) -> (String, String) {
            let held = self.row("default", "uid=a").unwrap();
            (value(&held, "sn").unwrap(), value(&held, "cn").unwrap())
        }
    }

    impl Units {
        fn new() -> Units {
            let on =
                serde_json::json!({ "persistence": { "atomicUnits": true } });
            let settings =
                sts_core::settings::Settings::new(on, Default::default());
            let units = sts_core::unit::Units::new(Arc::new(settings));
            let dir = Arc::new(MemoryDirectory::default());
            dir.published_through(units.publication());
            dir.put("default", entry("1", &[("sn", "0"), ("cn", "0")]));
            Units { units, dir }
        }

        /// A unit that writes `sn`, for the second time where it is said,
        /// while `between` happens after it looked at the entry, and `after`
        /// before its end: why it was refused.
        async fn writes(
            &self,
            way: Way,
            again: bool,
            between: impl FnOnce() + 'static,
            after: impl FnOnce(),
        ) -> Option<sts_core::unit::Refusal> {
            let work = async {
                if again {
                    self.dir.adds(way, "sn");
                }
                BETWEEN.with(|b| *b.borrow_mut() = Some(Box::new(between)));
                self.dir.adds(way, "sn");
                assert!(BETWEEN.with(|b| b.borrow().is_none()), "no look");
                after();
            };
            match self.units.run("a write", work, |_| true).await {
                sts_core::unit::Ended::Refused((), why) => Some(why),
                _ => None,
            }
        }
    }

    const WAYS: [(Way, bool); 4] = [
        (Way::Decided, false),
        (Way::Decided, true),
        (Way::Copied, false),
        (Way::Copied, true),
    ];

    /// ANOTHER COMMITS BETWEEN A UNIT'S LOOK AT AN ENTRY AND ITS WRITE, and
    /// once more before it ends. The two change different attributes, so
    /// the unit is not refused and both of the other's changes are there. A
    /// unit that looked twice for one write took the first of them for its
    /// own: it was refused over it, or its end put it over the second.
    #[tokio::test]
    async fn a_commit_after_the_look_is_nobodys_loss() {
        for (way, again) in WAYS {
            let on = Units::new();
            let (first, second) = (on.dir.clone(), on.dir.clone());
            let refused = on
                .writes(
                    way,
                    again,
                    move || first.another_adds("cn"),
                    || second.another_adds("cn"),
                )
                .await;
            let what = format!("{way:?}, again {again}");
            assert!(refused.is_none(), "{what}: {refused:?}");
            let sn = if again { "2" } else { "1" };
            assert_eq!(on.dir.numbers(), (sn.into(), "2".into()), "{what}");
        }
    }

    /// AND WHAT IS A CONFLICT AT THAT MOMENT IS REFUSED, with nothing of the
    /// unit kept: the entry replaced by another of the same name, a lock on
    /// a person the unit had been let in as, and another part of the same
    /// unit that wrote the entry.
    #[tokio::test]
    async fn a_conflict_after_the_look_is_refused() {
        for (way, again) in WAYS {
            let what = format!("{way:?}, again {again}");
            let on = Units::new();
            let dir = on.dir.clone();
            let replaced = move || {
                dir.another(|dir| {
                    dir.apply_entry("default", "uid=a", None);
                    let other = [("sn", "7"), ("cn", "7")];
                    dir.put("default", entry("2", &other));
                });
            };
            let why = on.writes(way, again, replaced, || ()).await;
            let why = why.unwrap_or_else(|| panic!("{what}: not refused"));
            assert!(why.conflict_in().is_some(), "{what}: {why}");
            assert_eq!(on.dir.numbers(), ("7".into(), "7".into()));

            let on = Units::new();
            let (dir, asked) = (on.dir.clone(), on.dir.clone());
            let locked = move || {
                let stop = |e: Option<&StoredEntry>| {
                    e.is_none_or(|e| e.attributes.contains_key("lock"))
                };
                assert!(!asked.stops("default", "uid=a", "a lock", stop));
                dir.another(|dir| {
                    let mut e = dir.entry_at("default", "uid=a").unwrap();
                    e.attributes.insert("lock".into(), vec!["1".into()]);
                    dir.put("default", e);
                });
            };
            let why = on.writes(way, again, locked, || ()).await;
            assert!(why.is_some(), "{what}: a lock was passed over");
            assert_eq!(on.dir.numbers(), ("0".into(), "0".into()));

            let on = Units::new();
            let dir = on.dir.clone();
            let part = move || dir.adds(Way::Decided, "cn");
            let why = on.writes(way, true, part, || ()).await;
            assert!(why.is_some(), "{what}: a part's change was lost");
            assert_eq!(on.dir.numbers(), ("0".into(), "0".into()));
        }
    }

    /// Keeps what it is told: the key, and whether there was and is an
    /// entry.
    #[derive(Default)]
    struct Heard(Mutex<Vec<(String, bool, bool)>>);

    impl WriteObserver for Heard {
        fn wrote(&self, realm: &str, writes: Vec<EntryWrite>) {
            assert_eq!(realm, "default");
            let mut all = self.0.lock().unwrap();
            for one in writes {
                all.push((
                    one.key.clone(),
                    one.before.is_some(),
                    one.after.is_some(),
                ));
            }
        }
    }

    #[test]
    fn a_write_made_here_is_told_and_another_nodes_is_not() {
        let dir = MemoryDirectory::default();
        let heard = Arc::new(Heard::default());
        dir.observed_by(heard.clone());
        let told = || std::mem::take(&mut *heard.0.lock().unwrap());
        let one = |key: &str, before, after| (key.to_string(), before, after);
        // What another node wrote.
        dir.apply_entry("default", "uid=a", Some(entry("1", &[])));
        dir.replace_realm("default", vec![entry("1", &[])]);
        let held = dir.entry_at("default", "uid=a");
        let next = Some(entry("1", &[("cn", "A")]));
        assert!(dir.swap_entry("default", "uid=a", held.as_ref(), next));
        assert!(told().is_empty());
        // What a door here did, and what it left as it was.
        dir.update_entry("default", "uid=a", &mut |_| None);
        assert!(told().is_empty());
        dir.update_entry("default", "uid=a", &mut |held| Some(held.cloned()));
        assert_eq!(told(), [one("uid=a", true, true)]);
        let was = dir.row("default", "uid=a");
        let writes = vec![
            WriteOver {
                key: "uid=a".into(),
                was,
                mine: None,
            },
            WriteOver {
                key: "uid=b".into(),
                was: None,
                mine: Some(entry("1", &[])),
            },
        ];
        // The realm has moved since: nothing is written, or told.
        let writes_again = writes.clone();
        assert!(dir.write_all_over("default", Some(0), writes).is_none());
        assert!(told().is_empty());
        assert!(dir.write_all_over("default", None, writes_again).is_some());
        assert_eq!(
            told(),
            [one("uid=a", true, false), one("uid=b", false, true)]
        );
    }
}
