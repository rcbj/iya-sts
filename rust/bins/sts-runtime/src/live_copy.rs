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
//! comes by the change log once it is stored, as another's does. What the
//! request wrote into the copy before that, it alone sees
//! ([`crate::own_rows`]).

use std::collections::HashSet;
use std::sync::{Arc, Mutex, PoisonError};

use sts_core::order::{holding, Rank};
use sts_core::realm::{self, RealmRegistry};
use sts_core::settings::Settings;
use sts_directory::ports::DirectoryJournal;
use sts_directory::shared::SharedDirectory;
use sts_directory::Directory;
use sts_store::model::StoredEntry;
use sts_store::persistence::MemoryDirectory;

use crate::own_rows::{place, At, OwnRows};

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

    // A hot path (asked by every refresh), so it carries no span.
    /// The writes so far.
    pub fn all(&self) -> Vec<(String, String)> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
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

/// What a copy was made of: the live directory's change count, and the
/// realms with their bases.
type MadeAt = (u64, Vec<(String, String)>);

/// The copy.
pub struct LiveCopy {
    pub settings: Arc<Settings>,
    pub registry: Arc<RealmRegistry>,
    pub live: Arc<MemoryDirectory>,
    pub tree: Arc<SharedDirectory>,
    pub touched: Arc<Touched>,
    /// Taken after the tree's lock, by everybody who takes both.
    made_at: Mutex<Option<MadeAt>>,
    /// Changed by others while somebody had a write there that was not
    /// taken back yet ([`LiveCopy::refresh`]): brought up to date by the
    /// next refill that finds it so no more.
    passed_over: Mutex<HashSet<At>>,
    own: Arc<OwnRows>,
}

impl LiveCopy {
    /// Over a tree the caller shares with its registers; empty until the
    /// first [`LiveCopy::reload`].
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(
        settings: Arc<Settings>,
        registry: Arc<RealmRegistry>,
        live: Arc<MemoryDirectory>,
        tree: Arc<SharedDirectory>,
    ) -> LiveCopy {
        LiveCopy::over(settings, registry, live, tree, false)
    }

    /// The same, keeping what each entry was when it was read, for a copy
    /// that is written back from.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn written_back(
        settings: Arc<Settings>,
        registry: Arc<RealmRegistry>,
        live: Arc<MemoryDirectory>,
        tree: Arc<SharedDirectory>,
    ) -> LiveCopy {
        LiveCopy::over(settings, registry, live, tree, true)
    }

    fn over(
        settings: Arc<Settings>,
        registry: Arc<RealmRegistry>,
        live: Arc<MemoryDirectory>,
        tree: Arc<SharedDirectory>,
        back: bool,
    ) -> LiveCopy {
        let touched = Arc::new(Touched::default());
        let own = OwnRows::new(touched.clone(), back);
        let own = Arc::new(own);
        tree.layered(own.clone());
        LiveCopy {
            settings,
            registry,
            live,
            tree,
            touched,
            made_at: Mutex::new(None),
            passed_over: Mutex::default(),
            own,
        }
    }

    /// The caller's own rows in it.
    // A hot path (every write), so it carries no span.
    pub fn own(&self) -> &OwnRows {
        &self.own
    }

    // A hot path (every access decision), so it carries no span.
    /// The live directory's change count this copy is current to.
    pub fn seen(&self) -> u64 {
        let _order = holding(Rank::CopyMadeAt);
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
                .with_journal(self.touched.clone());
        self.own.emptied();
        for (id, base) in realms {
            if id != realm::DEFAULT_ID {
                fresh.add_realm(id, base);
            }
            let rows = self.live.committed_rows(id);
            let entries =
                rows.iter().map(|(_, e)| StoredEntry::clone(e)).collect();
            fresh.restore(id, entries);
            for (key, e) in rows {
                self.own.set_base(&(id.clone(), key), Some(e));
            }
        }
        fresh
    }

    /// Brings the copy up to date with the live directory, before a request
    /// that HAS THE TURN at writing it reads it: what is written in it and
    /// not taken back was left by somebody who gave up, and goes.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn reload(&self) {
        // All of a unit of work or nothing of it.
        self.live.view(|| self.refill(false));
    }

    /// The same for whoever has no turn. Somebody else may be in the middle
    /// of a request, with writes in the copy that it has not taken back:
    /// those stay. Outside a unit of work nothing else tells whose they are,
    /// and a sweep's refill took an administrator's change away between the
    /// change and its writing back, with 200 for an answer.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn refresh(&self) {
        self.live.view(|| self.refill(true));
    }

    fn refill(&self, beside: bool) {
        let realms = self.realms();
        // The tree first: who writes back has it when it comes for the count
        // ([`LiveCopy::wrote`]).
        let mut tree = self.tree.lock().unwrap_or_else(PoisonError::into_inner);
        let _order = holding(Rank::CopyMadeAt);
        let mut at =
            self.made_at.lock().unwrap_or_else(PoisonError::into_inner);
        let _then = holding(Rank::CopyPassedOver);
        let mut passed = self
            .passed_over
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let kept = if beside {
            self.own.unwritten()
        } else {
            HashSet::new()
        };
        let now = self.live.changes();
        let changed = at
            .as_ref()
            .filter(|(_, r)| *r == realms)
            .and_then(|(seen, _)| self.live.changed_since(*seen));
        let mut own = self.own.to_refill(beside);
        own.extend(std::mem::take(&mut *passed));
        match changed {
            // What others wrote since — a password set, a sign-in's entry —
            // entry by entry, and what the caller wrote and never took back
            // to the live directory put back as the live directory has it.
            Some(changed) => {
                let all = || changed.iter().chain(&own);
                for one in all().filter(|at| !kept.contains(at)) {
                    let held = self.live.committed_row(&one.0, &one.1);
                    place(&mut tree, one, held.as_deref().cloned());
                    self.own.set_base(one, held);
                }
                self.own.refilled(all().filter(|at| !kept.contains(at)));
                passed.extend(all().filter(|at| kept.contains(at)).cloned());
            }
            // The first copy, a realm made, removed or replaced whole, or a
            // log that no longer reaches back.
            None => {
                let rows = kept.iter().map(|at| {
                    let r = tree.realms().iter().position(|t| t.id == at.0);
                    let entry = r.and_then(|r| tree.get(r, &at.1).cloned());
                    (at.clone(), entry, self.own.base(at))
                });
                let rows: Vec<_> = rows.collect();
                // The copy before this one says what a write is held to.
                *tree = self.fresh(&realms).with_rules(tree.rules_held());
                // Not in a realm that is no more.
                let held = |at: &At| realms.iter().any(|(id, _)| *id == at.0);
                for (at, entry, base) in rows {
                    if held(&at) {
                        place(&mut tree, &at, entry);
                        self.own.set_base(&at, base);
                        passed.insert(at);
                    }
                }
            }
        }
        if self.own.written_back() {
            self.lay_over(&mut tree, &realms);
        }
        *at = Some((now, realms));
    }

    /// What the caller's unit wrote into the live directory so far, shown to
    /// it by a copy it works in: a realm made in it is given its first
    /// entries through the copy, over those it was made with.
    fn lay_over(&self, tree: &mut Directory, realms: &[(String, String)]) {
        let mut shown = Vec::new();
        for (id, _) in realms {
            for (key, entry) in self.live.own_changes(id) {
                let at = (id.clone(), key);
                if self.shows(&at, entry.as_ref()) {
                    continue;
                }
                self.own.cover(&at);
                place(tree, &at, entry.as_deref().cloned());
                self.own.set_base(&at, entry);
                shown.push(at);
            }
        }
        if !shown.is_empty() {
            self.own.undone_unless_committed(shown);
        }
    }

    // Whether the copy was given this row already.
    fn shows(&self, at: &At, entry: Option<&Arc<StoredEntry>>) -> bool {
        match (self.own.base(at), entry) {
            (Some(base), Some(entry)) => Arc::ptr_eq(&base, entry),
            (None, None) => true,
            _ => false,
        }
    }

    /// Whether somebody else has committed one of the entries the caller's
    /// unit wrote and has not committed, since the live directory's change
    /// count was `since`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn overtaken(&self, since: u64) -> Option<At> {
        let changed = self.live.changed_since(since);
        self.realms().into_iter().find_map(|(id, _)| {
            let mut mine = self.live.own_changes(&id).into_iter();
            mine.find_map(|(key, _)| {
                let at = (id.clone(), key);
                // A log that no longer reaches back may have held it.
                let new = changed.as_ref().is_none_or(|c| c.contains(&at));
                new.then_some(at)
            })
        })
    }

    /// The copy's own writes are in the live directory now, `applied` of
    /// them since the count was `before`: the copy stays current through
    /// them, unless somebody else wrote while they went back.
    // A hot path (every write), so it carries no span.
    pub fn wrote(&self, before: u64, applied: u64) {
        if self.live.changes() != before + applied {
            return;
        }
        let _order = holding(Rank::CopyMadeAt);
        let mut at =
            self.made_at.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(at) = at.as_mut().filter(|at| at.0 == before) {
            at.0 = before + applied;
        }
    }
}
