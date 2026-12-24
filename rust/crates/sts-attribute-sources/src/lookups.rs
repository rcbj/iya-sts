// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE BURST CACHE: what one lookup found for one person's key, for half a
//! minute, in this process. Several sign-ins in a moment are one query. Only
//! a sign-in is answered from it; whoever asks what a source holds NOW asks
//! the source.
//!
//! A row is good for the definition it was read under and for no other: a
//! change empties this process's rows, and every other process holds its
//! own.

use std::sync::{Mutex, MutexGuard, PoisonError};

use sts_cache::{clip_key, Descriptor, Row as Shown, Scope};

use crate::pool::Row;

const CACHE_MS: i64 = 30_000;
const CACHE_MAX: usize = 2000;

struct Held {
    definition: String,
    at: i64,
    row: Option<Row>,
}

type Key = (String, String, String);

pub struct Lookups {
    held: Mutex<indexmap::IndexMap<Key, Held>>,
    /// Told to sweep with the rows: the connections kept beside them.
    also: Box<dyn Fn() + Send + Sync>,
}

impl Lookups {
    // Hot path: a constructor.
    pub fn new(also: Box<dyn Fn() + Send + Sync>) -> Lookups {
        Lookups {
            held: Mutex::new(indexmap::IndexMap::new()),
            also,
        }
    }

    fn lock(&self) -> MutexGuard<'_, indexmap::IndexMap<Key, Held>> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The row held for a key under a definition; the outer `None` where
    /// none is.
    // Hot path (each sign-in): no span.
    pub fn get(
        &self,
        realm: &str,
        id: &str,
        key: &str,
        definition: &str,
        now: i64,
    ) -> Option<Option<Row>> {
        let at = (realm.to_string(), id.to_string(), key.to_string());
        let held = self.lock();
        let one = held.get(&at)?;
        (one.definition == definition && now - one.at <= CACHE_MS)
            .then(|| one.row.clone())
    }

    /// Holds a row, the oldest dropped for it where there is no room.
    // Hot path (each lookup): no span.
    pub fn put(
        &self,
        realm: &str,
        id: &str,
        key: &str,
        definition: String,
        row: Option<Row>,
        now: i64,
    ) {
        let at = (realm.to_string(), id.to_string(), key.to_string());
        let mut held = self.lock();
        held.shift_remove(&at);
        while held.len() >= CACHE_MAX {
            held.shift_remove_index(0);
        }
        held.insert(
            at,
            Held {
                definition,
                at: now,
                row,
            },
        );
    }

    /// Drops every row of a source.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn forget(&self, realm: &str, id: &str) {
        self.lock().retain(|(r, i, _), _| r != realm || i != id);
    }
}

impl Descriptor for Lookups {
    fn name(&self) -> &str {
        "attribute-sources.lookups"
    }
    fn title(&self) -> &str {
        "Attribute source lookups"
    }
    fn description(&self) -> &str {
        "The row an attribute source returned for one person's key, held \
         briefly so a burst of sign-ins is one query (#94)."
    }
    fn owner(&self) -> &str {
        "attribute-sources/attribute_sources.ts"
    }
    fn scope(&self) -> Scope {
        Scope::Process
    }
    fn max_entries(&self) -> usize {
        CACHE_MAX
    }
    fn bound(&self) -> String {
        format!("Enforced: {CACHE_MAX} rows per process, the oldest dropped.")
    }
    fn lifetime(&self) -> String {
        format!(
            "{} s after the lookup; a change to the source drops its rows.",
            CACHE_MS / 1000
        )
    }
    fn hit_meaning(&self) -> String {
        "a sign-in answered from a lookup made seconds before".into()
    }
    /// The source and the person's key, and never the row.
    fn entries(&self, now: i64) -> Result<Vec<Shown>, String> {
        Ok(self
            .lock()
            .iter()
            .map(|((realm, id, key), held)| {
                Shown::timed(
                    Some(realm.clone()),
                    clip_key(&format!("{id} {key}"), 0),
                    Some(held.at + CACHE_MS),
                    now,
                )
            })
            .collect())
    }
    fn ejects(&self) -> bool {
        true
    }
    fn eject(&self, now: i64) -> Result<usize, String> {
        (self.also)();
        let mut held = self.lock();
        let before = held.len();
        held.retain(|_, one| now - one.at <= CACHE_MS);
        Ok(before - held.len())
    }
}
