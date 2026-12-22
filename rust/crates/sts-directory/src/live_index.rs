// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The index of [`crate::entries`], kept over the runtime's live directory
//! (`sts_store`'s `MemoryDirectory`), for the readers that ask it directly
//! rather than through a [`crate::Directory`]: the session's and the
//! credentials' lookups of a person, the identity funnel's, a passkey's
//! user handle.
//!
//! It FOLLOWS THE DIRECTORY'S CHANGE LOG: a lookup first files what was
//! written since the last one, and reads a realm whole only the first time
//! it is asked about, after a realm is replaced, or where the log no longer
//! reaches back. An index proposes and the entry decides, so a caller
//! checks what it was handed against the rule it is applying.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use sts_store::persistence::{LiveDirectory, MemoryDirectory};
use sts_store::shadow::EntryLookup;

use crate::entries::{Field, Index};
use crate::entry::Entry;

#[derive(Default)]
struct Kept {
    /// The change the indexes are current to.
    seen: u64,
    realms: HashMap<String, Index>,
}

/// The live directory's index, one per process.
pub struct LiveIndex {
    live: Arc<MemoryDirectory>,
    kept: Mutex<Kept>,
}

impl LiveIndex {
    /// Over a directory; nothing is read until the first lookup.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(live: Arc<MemoryDirectory>) -> Arc<LiveIndex> {
        Arc::new(LiveIndex {
            live,
            kept: Mutex::new(Kept::default()),
        })
    }

    // HOT PATHS, the three below: a session read asks them on every
    // request, so none carries a span.

    fn with<R>(&self, realm: &str, read: impl FnOnce(&Index) -> R) -> R {
        let mut kept = self.kept.lock().unwrap_or_else(PoisonError::into_inner);
        // Read BEFORE the changes are, so a write that lands meanwhile is
        // filed again by the next lookup rather than missed.
        let now = self.live.changes();
        if kept.seen != now {
            match self.live.changed_since(kept.seen) {
                Some(changed) => {
                    for (one, key) in changed {
                        if let Some(index) = kept.realms.get_mut(&one) {
                            let entry = self.live.entry_at(&one, &key);
                            index.set(&key, entry.as_ref());
                        }
                    }
                }
                None => kept.realms.clear(),
            }
            kept.seen = now;
        }
        let index = kept.realms.entry(realm.to_string()).or_insert_with(|| {
            let mut index = Index::default();
            for (key, entry) in self.live.realm_entries(realm) {
                index.set(&key, Some(&entry));
            }
            index
        });
        read(index)
    }

    /// The entries filed under a value, with their keys, in the order they
    /// were filed.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn holding(
        &self,
        realm: &str,
        field: Field,
        value: &str,
    ) -> Vec<(String, Entry)> {
        let keys = self.with(realm, |i| i.keys(field, value).to_vec());
        keys.iter()
            .filter_map(|k| {
                let entry = self.live.entry_at(realm, k)?;
                Some((k.to_string(), entry))
            })
            .collect()
    }

    /// How many entries a realm holds.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn count(&self, realm: &str) -> usize {
        self.with(realm, Index::len)
    }
}
