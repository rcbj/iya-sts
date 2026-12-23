// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHICH DEVICE HOLDS A KEY, A SECRET OR A CREDENTIAL
//! (`deviceEntryByIndex()`). It is asked by every sign-in and every token
//! request that shows a key, and most keys are no device's, so it may not
//! cost the size of the register.
//!
//! It FOLLOWS THE DIRECTORY'S CHANGE LOG, as `sts_directory::LiveIndex`
//! does and for its reasons: a lookup files what was written since the last
//! one, here or on another node, and reads the realm whole only the first
//! time or where the log no longer reaches back. It files what is
//! committed; what the caller's own unit of work wrote is laid over it. A
//! value names entries that MAY hold it, and the entry decides.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError};

use sts_directory::{Entry, EntryExt as _};
use sts_store::persistence::MemoryDirectory;

use crate::register::{Field, Find};

type Filed = (Field, String);

#[derive(Default)]
struct Realm {
    by: HashMap<Filed, Vec<String>>,
    held: HashMap<String, Vec<Filed>>,
}

// What an entry is filed under; nothing for what is no device.
fn filed(entry: &Entry) -> Vec<Filed> {
    Field::ALL
        .into_iter()
        .flat_map(|field| {
            entry
                .values(field.attribute())
                .iter()
                .map(move |value| (field, value.clone()))
        })
        .collect()
}

impl Realm {
    fn set(&mut self, key: &str, entry: Option<&Entry>) {
        for one in self.held.remove(key).unwrap_or_default() {
            if let Some(keys) = self.by.get_mut(&one) {
                keys.retain(|k| k != key);
                if keys.is_empty() {
                    self.by.remove(&one);
                }
            }
        }
        let new = entry.map(filed).unwrap_or_default();
        if new.is_empty() {
            return;
        }
        for one in &new {
            self.by.entry(one.clone()).or_default().push(key.into());
        }
        self.held.insert(key.to_string(), new);
    }
}

#[derive(Default)]
struct Kept {
    seen: u64,
    realms: HashMap<String, Realm>,
}

/// One for the process, over its live directory.
pub struct DeviceIndex {
    live: Arc<MemoryDirectory>,
    kept: Mutex<Kept>,
}

impl DeviceIndex {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(live: Arc<MemoryDirectory>) -> Arc<DeviceIndex> {
        Arc::new(DeviceIndex {
            live,
            kept: Mutex::default(),
        })
    }

    /// The index as one realm asks it.
    // A hot path, an accessor: no span.
    pub fn of<'a>(&'a self, realm: &'a str) -> InRealm<'a> {
        InRealm { index: self, realm }
    }

    // A hot path: asked by every recognition, so no span.
    fn keys(&self, realm: &str, field: Field, value: &str) -> Vec<String> {
        let at = (field, value.to_string());
        let mut kept = self.kept.lock().unwrap_or_else(PoisonError::into_inner);
        // Read before the changes are, so a write that lands meanwhile is
        // filed again by the next lookup rather than missed.
        let now = self.live.changes();
        if kept.seen != now {
            match self.live.changed_since(kept.seen) {
                Some(changed) => {
                    for (one, key) in changed {
                        if let Some(rows) = kept.realms.get_mut(&one) {
                            let entry = self.live.committed_row(&one, &key);
                            rows.set(&key, entry.as_deref());
                        }
                    }
                }
                None => kept.realms.clear(),
            }
            kept.seen = now;
        }
        let rows = kept.realms.entry(realm.to_string()).or_insert_with(|| {
            let mut rows = Realm::default();
            for (key, entry) in self.live.committed_rows(realm) {
                rows.set(&key, Some(&entry));
            }
            rows
        });
        rows.by.get(&at).cloned().unwrap_or_default()
    }
}

/// [`DeviceIndex::of`].
pub struct InRealm<'a> {
    index: &'a DeviceIndex,
    realm: &'a str,
}

impl Find for InRealm<'_> {
    // A hot path: asked by every recognition, so no span.
    fn holding(&self, field: Field, value: &str) -> Vec<String> {
        let mut keys = self.index.keys(self.realm, field, value);
        let own = self.index.live.own_changes(self.realm);
        if !own.is_empty() {
            let changed: HashSet<&str> =
                own.iter().map(|(key, _)| key.as_str()).collect();
            keys.retain(|key| !changed.contains(key.as_str()));
            let wanted = (field, value.to_string());
            keys.extend(own.iter().filter_map(|(key, entry)| {
                let holds = filed(entry.as_deref()?).contains(&wanted);
                holds.then(|| key.clone())
            }));
        }
        keys
    }
}
