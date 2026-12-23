// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A [`Directory`] kept as a COPY of the live one, for a surface that asks
//! it the directory's own questions: the management API's registers and the
//! authorization server's. Each surface refills its copy before a request
//! reads it, and this is what that costs: the entries written since, never
//! the directory's size.
//!
//! It was the management API's own until #444's phase 2b, and the
//! authorization server copied every entry of every realm before each
//! request instead.
//!
//! **IT IS MADE OF WHAT IS COMMITTED** (`rust/UNITS_OF_WORK.md`), being more
//! than one request's: what a request's unit wrote into the live directory
//! comes by the change log once it is stored, as another's does.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use sts_core::realm::{self, RealmRegistry};
use sts_core::settings::Settings;
use sts_directory::ports::{
    DirectoryJournal, DirectoryNotice, DirectoryObserver,
};
use sts_directory::Directory;
use sts_store::model::StoredEntry;
use sts_store::persistence::MemoryDirectory;

/// The journal of a copy's own writes: `(realm, key)` of every entry the
/// directory's handlers touched (`touchDirectory()`).
#[derive(Default)]
pub struct Touched(Mutex<Vec<(String, String)>>);

impl Touched {
    /// Adds writes to it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn add(&self, more: Vec<(String, String)>) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend(more);
    }

    // A hot path (asked by every refill), so it carries no span.
    /// The writes so far, taken.
    pub fn take(&self) -> Vec<(String, String)> {
        std::mem::take(
            &mut *self.0.lock().unwrap_or_else(PoisonError::into_inner),
        )
    }
}

impl Touched {
    // A hot path, so it carries no span.
    /// Whether a test holds of any of the writes so far.
    pub fn any(&self, test: &impl Fn(&str, &str) -> bool) -> bool {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .any(|(id, key)| test(id, key))
    }
}

impl DirectoryJournal for Touched {
    fn touched(&self, realm: &str, key: &str) {
        let mut held = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let one = (realm.to_string(), key.to_string());
        if !held.contains(&one) {
            held.push(one);
        }
    }
}

/// The people an act deletes, by realm and name, while one listens. Filled
/// and taken under the directory's own lock, so an act hears of its own.
#[derive(Default)]
pub struct Departures(Mutex<Option<Vec<(String, String)>>>);

impl Departures {
    /// Does the work, and answers who it deleted too: everybody whose entry
    /// left `ou=users`, by the name the entry had.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn during<R>(
        &self,
        tree: &mut Directory,
        work: impl FnOnce(&mut Directory) -> R,
    ) -> (R, Vec<(String, String)>) {
        let held = || self.0.lock().unwrap_or_else(PoisonError::into_inner);
        *held() = Some(Vec::new());
        let out = work(tree);
        let gone = held().take().unwrap_or_default();
        let person = |(id, dn): (String, String)| {
            let r = tree.realms().iter().position(|t| t.id == id)?;
            tree.is_person_dn(r, &dn)
                .then(|| (id, Directory::username_of_dn(&dn)))
        };
        (out, gone.into_iter().filter_map(person).collect())
    }
}

impl DirectoryObserver for Departures {
    // A hot path (every write of the directory), so it carries no span.
    fn notice(&self, notice: DirectoryNotice) {
        if let DirectoryNotice::Removed { realm, entry } = notice {
            let mut held =
                self.0.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(gone) = held.as_mut() {
                gone.push((realm, entry.dn));
            }
        }
    }
}

/// What a copy was made of: the live directory's change count, and the
/// realms with their bases.
type MadeAt = (u64, Vec<(String, String)>);

/// Every entry as it was read into a copy, by realm and key. The rows are
/// the live directory's own, shared.
type Bases = HashMap<(String, String), Arc<StoredEntry>>;

/// The copy.
pub struct LiveCopy {
    pub settings: Arc<Settings>,
    pub registry: Arc<RealmRegistry>,
    pub live: Arc<MemoryDirectory>,
    pub tree: Arc<Mutex<Directory>>,
    pub touched: Arc<Touched>,
    /// Who an act deletes.
    pub departures: Arc<Departures>,
    made_at: Mutex<Option<MadeAt>>,
    /// What a write of an entry is merged against when somebody else wrote
    /// it since; `None` for a copy nothing is written back from.
    bases: Option<Mutex<Bases>>,
    /// What an operation wrote into the copy before it was rolled back: put
    /// back at the next refill. Apart from `touched`, which the request
    /// then running would take for its own writes.
    undone: Arc<Touched>,
    /// What the copy shows of an operation that is not committed yet, until
    /// a refill has put it back as it is.
    uncommitted: Mutex<HashSet<(String, String)>>,
}

impl LiveCopy {
    /// Over a tree the caller shares with its registers; empty until the
    /// first [`LiveCopy::reload`].
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(
        settings: Arc<Settings>,
        registry: Arc<RealmRegistry>,
        live: Arc<MemoryDirectory>,
        tree: Arc<Mutex<Directory>>,
    ) -> LiveCopy {
        LiveCopy {
            settings,
            registry,
            live,
            tree,
            touched: Arc::new(Touched::default()),
            departures: Arc::default(),
            made_at: Mutex::new(None),
            bases: None,
            undone: Arc::new(Touched::default()),
            uncommitted: Mutex::default(),
        }
    }

    /// The same copy, keeping what each entry was when it was read.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn written_back(self) -> LiveCopy {
        LiveCopy {
            bases: Some(Mutex::default()),
            ..self
        }
    }

    fn bases(&self) -> Option<MutexGuard<'_, Bases>> {
        let bases = self.bases.as_ref()?;
        Some(bases.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// The entry as it was read into the copy.
    // A hot path (every write), so it carries no span.
    pub fn base(&self, realm: &str, key: &str) -> Option<Arc<StoredEntry>> {
        let at = (realm.to_string(), key.to_string());
        self.bases()?.get(&at).cloned()
    }

    /// The entry is this one in the copy from now on.
    // A hot path (every write), so it carries no span.
    pub fn set_base(
        &self,
        realm: &str,
        key: &str,
        entry: Option<Arc<StoredEntry>>,
    ) {
        if let Some(mut bases) = self.bases() {
            let at = (realm.to_string(), key.to_string());
            match entry {
                Some(e) => bases.insert(at, e),
                None => bases.remove(&at),
            };
        }
    }

    fn uncommitted(&self) -> MutexGuard<'_, HashSet<(String, String)>> {
        self.uncommitted
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    // A hot path (every access decision), so it carries no span.
    /// Whether any entry a test holds of, by realm and key, is not as it is
    /// committed: written here and not yet taken back, or by an operation
    /// that has not ended.
    pub fn differs(&self, test: impl Fn(&str, &str) -> bool) -> bool {
        self.touched.any(&test)
            || self.uncommitted().iter().any(|(id, key)| test(id, key))
    }

    // A hot path (every access decision), so it carries no span.
    /// The live directory's change count this copy is current to.
    pub fn seen(&self) -> u64 {
        self.made_at
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map_or(0, |at| at.0)
    }

    fn realms(&self) -> Vec<(String, String)> {
        self.registry
            .list()
            .iter()
            .map(|r| {
                let base = if r.id == realm::DEFAULT_ID {
                    let domain = self.settings.value_of("global.domain");
                    realm::base_dn_of_domain(domain.as_str())
                } else {
                    self.registry.base_dn_of(r)
                };
                (r.id.clone(), base)
            })
            .collect()
    }

    fn fresh(&self, realms: &[(String, String)]) -> Directory {
        let domain = self.settings.value_of("global.domain");
        let mut fresh =
            Directory::new(&realm::base_dn_of_domain(domain.as_str()))
                .with_settings(self.settings.clone())
                .telling_registers()
                .with_observer(self.departures.clone())
                .with_journal(self.touched.clone());
        if let Some(mut bases) = self.bases() {
            bases.clear();
        }
        for (id, base) in realms {
            if id != realm::DEFAULT_ID {
                fresh.add_realm(id, base);
            }
            let rows = self.live.committed_rows(id);
            let entries =
                rows.iter().map(|(_, e)| StoredEntry::clone(e)).collect();
            fresh.restore(id, entries);
            if let Some(mut bases) = self.bases() {
                bases.extend(
                    rows.into_iter().map(|(k, e)| ((id.clone(), k), e)),
                );
            }
        }
        fresh
    }

    /// Brings the copy up to date with the live directory, before a request
    /// reads it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn reload(&self) {
        let realms = self.realms();
        let mut at =
            self.made_at.lock().unwrap_or_else(PoisonError::into_inner);
        let now = self.live.changes();
        let changed = at
            .as_ref()
            .filter(|(_, r)| *r == realms)
            .and_then(|(seen, _)| self.live.changed_since(*seen));
        let mut own = self.touched.take();
        own.append(&mut self.undone.take());
        match changed {
            // What others wrote since — a password set, a sign-in's entry —
            // entry by entry, and what this copy wrote and nobody took back
            // to the live directory put back as the live directory has it.
            Some(changed) => {
                let mut tree =
                    self.tree.lock().unwrap_or_else(PoisonError::into_inner);
                for (id, key) in changed.iter().chain(&own) {
                    let held = self.live.committed_row(id, key);
                    match &held {
                        Some(e) => {
                            tree.restore(id, vec![StoredEntry::clone(e)])
                        }
                        None => tree.forget(id, key),
                    }
                    self.set_base(id, key, held);
                }
                let mut shown = self.uncommitted();
                if !shown.is_empty() {
                    for one in changed.iter().chain(&own) {
                        shown.remove(one);
                    }
                }
            }
            // The first copy, a realm made, removed or replaced whole, or a
            // log that no longer reaches back.
            None => {
                let fresh = self.fresh(&realms);
                *self.tree.lock().unwrap_or_else(PoisonError::into_inner) =
                    fresh;
                self.uncommitted().clear();
            }
        }
        if self.bases.is_some() {
            self.lay_over(&realms);
        }
        *at = Some((now, realms));
    }

    /// What the caller's unit wrote into the live directory so far, shown by
    /// a copy that one request at a time works on: a realm made in it is
    /// given its first entries through the copy, over those it was made
    /// with. Taken out again where the unit is rolled back.
    fn lay_over(&self, realms: &[(String, String)]) {
        let mut shown = Vec::new();
        for (id, _) in realms {
            for (key, entry) in self.live.own_changes(id) {
                if self.shows(id, &key, entry.as_ref()) {
                    continue;
                }
                let mut tree =
                    self.tree.lock().unwrap_or_else(PoisonError::into_inner);
                match &entry {
                    Some(e) => tree.restore(id, vec![StoredEntry::clone(e)]),
                    None => tree.forget(id, &key),
                }
                drop(tree);
                self.set_base(id, &key, entry);
                shown.push((id.clone(), key));
            }
        }
        self.undone_unless_committed(shown);
    }

    // Whether the copy was given this row already.
    fn shows(
        &self,
        realm: &str,
        key: &str,
        entry: Option<&Arc<StoredEntry>>,
    ) -> bool {
        match (self.base(realm, key), entry) {
            (Some(base), Some(entry)) => Arc::ptr_eq(&base, entry),
            (None, None) => true,
            _ => false,
        }
    }

    /// Has the next refill put these back as they are committed, where the
    /// caller's unit is rolled back.
    // A hot path (every write), so it carries no span.
    pub fn undone_unless_committed(&self, shown: Vec<(String, String)>) {
        if shown.is_empty() {
            return;
        }
        self.uncommitted().extend(shown.iter().cloned());
        let undone = self.undone.clone();
        sts_core::unit::compensate(move || async move {
            undone.add(shown);
            Ok(())
        });
    }

    /// The copy's own writes are in the live directory now, `applied` of
    /// them since the count was `before`: the copy stays current through
    /// them, unless somebody else wrote while they went back.
    // A hot path (every write), so it carries no span.
    pub fn wrote(&self, before: u64, applied: u64) {
        if self.live.changes() != before + applied {
            return;
        }
        let mut at =
            self.made_at.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(at) = at.as_mut().filter(|at| at.0 == before) {
            at.0 = before + applied;
        }
    }
}
