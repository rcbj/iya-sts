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

use std::sync::{Arc, Mutex, PoisonError};

use sts_core::realm::{self, RealmRegistry};
use sts_core::settings::Settings;
use sts_directory::ports::DirectoryJournal;
use sts_directory::Directory;
use sts_store::persistence::{LiveDirectory, MemoryDirectory};
use sts_store::shadow::EntryLookup;

/// The journal of a copy's own writes: `(realm, key)` of every entry the
/// directory's handlers touched (`touchDirectory()`).
#[derive(Default)]
pub struct Touched(Mutex<Vec<(String, String)>>);

impl Touched {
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
    /// Whether the copy holds no write of its own.
    pub fn is_empty(&self) -> bool {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty()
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
    pub tree: Arc<Mutex<Directory>>,
    pub touched: Arc<Touched>,
    made_at: Mutex<Option<MadeAt>>,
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
            made_at: Mutex::new(None),
        }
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
                .with_journal(self.touched.clone());
        for (id, base) in realms {
            if id != realm::DEFAULT_ID {
                fresh.add_realm(id, base);
            }
            let entries: Vec<_> =
                self.live.realm_entries(id).into_values().collect();
            fresh.restore(id, entries);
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
        let own = self.touched.take();
        match changed {
            // What others wrote since — a password set, a sign-in's entry —
            // entry by entry, and what this copy wrote and nobody took back
            // to the live directory put back as the live directory has it.
            Some(changed) => {
                let mut tree =
                    self.tree.lock().unwrap_or_else(PoisonError::into_inner);
                for (id, key) in changed.iter().chain(&own) {
                    match self.live.entry_at(id, key) {
                        Some(e) => tree.restore(id, vec![e]),
                        None => tree.forget(id, key),
                    }
                }
            }
            // The first copy, a realm made, removed or replaced whole, or a
            // log that no longer reaches back.
            None => {
                let fresh = self.fresh(&realms);
                *self.tree.lock().unwrap_or_else(PoisonError::into_inner) =
                    fresh;
            }
        }
        *at = Some((now, realms));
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
