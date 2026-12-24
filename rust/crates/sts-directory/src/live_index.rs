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
//!
//! It files what is COMMITTED, being every request's; what the caller's own
//! unit of work wrote (`rust/UNITS_OF_WORK.md`) is laid over the answer.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError};

use sts_core::order::{holding, Rank};
use sts_store::persistence::MemoryDirectory;
use sts_store::shadow::EntryLookup;

use sts_ldap::service_dn::{is_under, normalize_dn};

use crate::directory::GROUP_CLASSES;
use crate::entries::{Field, Index};
use crate::entry::{Entry, EntryExt};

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
        let _order = holding(Rank::LiveIndex);
        let mut kept = self.kept.lock().unwrap_or_else(PoisonError::into_inner);
        // Read BEFORE the changes are, so a write that lands meanwhile is
        // filed again by the next lookup rather than missed.
        let now = self.live.changes();
        if kept.seen != now {
            match self.live.changed_since(kept.seen) {
                Some(changed) => {
                    for (one, key) in changed {
                        if let Some(index) = kept.realms.get_mut(&one) {
                            let entry = self.live.committed_row(&one, &key);
                            index.set(&key, entry.as_deref());
                        }
                    }
                }
                None => kept.realms.clear(),
            }
            kept.seen = now;
        }
        let index = kept.realms.entry(realm.to_string()).or_insert_with(|| {
            let mut index = Index::default();
            for (key, entry) in self.live.committed_rows(realm) {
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
        let mut keys = self.with(realm, |i| i.keys(field, value).to_vec());
        let own = self.live.own_changes(realm);
        if !own.is_empty() {
            let mut mine = Index::default();
            for (key, entry) in &own {
                mine.set(key, entry.as_deref());
            }
            let changed: HashSet<&str> =
                own.iter().map(|(k, _)| k.as_str()).collect();
            keys.retain(|k| !changed.contains(&**k));
            keys.extend(mine.keys(field, value).iter().cloned());
        }
        keys.iter()
            .filter_map(|k| {
                let entry = self.live.entry_at(realm, k)?;
                Some((k.to_string(), entry))
            })
            .collect()
    }

    /// Every value something is filed under, in order, for a field of few
    /// values: as they are committed, without the caller's own writes.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn values(&self, realm: &str, field: Field) -> Vec<String> {
        let mut all: Vec<String> = self.with(realm, |i| {
            i.values(field).map(|(one, _)| one.to_string()).collect()
        });
        all.sort();
        all
    }

    /// The groups LISTING the person at `person_dn`, by normalised DN
    /// (`groupsOfUser(key).groups`, [`crate::Directory::groups_of_person`]):
    /// a `memberUid` names a person of the users container, and only a
    /// PROJECTION's own `memberOf` counts. `base_dn` is the realm's.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn groups_listing(
        &self,
        realm: &str,
        person_dn: &str,
        base_dn: &str,
    ) -> Vec<Entry> {
        let key = normalize_dn(Some(person_dn));
        let groups = format!("ou=groups,{base_dn}");
        let is_group = |e: &Entry| {
            (is_under(Some(&e.dn), Some(&groups))
                && normalize_dn(Some(&e.dn)) != normalize_dn(Some(&groups)))
                || e.values("objectclass")
                    .iter()
                    .any(|c| GROUP_CLASSES.contains(&c.to_lowercase().as_str()))
        };
        let mut found = self.holding(realm, Field::Member, &key);
        let users =
            format!(",{}", normalize_dn(Some(&format!("ou=users,{base_dn}"))));
        if let Some(rdn) = key.strip_suffix(&users) {
            found.extend(self.holding(realm, Field::MemberUid, rdn));
        }
        if let Some(person) = self.live.entry_at(realm, &key) {
            if person
                .origin
                .as_deref()
                .unwrap_or("")
                .starts_with("projection")
            {
                for dn in person.values("memberof") {
                    let key = normalize_dn(Some(dn));
                    if let Some(group) = self.live.entry_at(realm, &key) {
                        found.push((key, group));
                    }
                }
            }
        }
        found.retain(|(_, e)| is_group(e));
        found.sort_by(|a, b| a.0.cmp(&b.0));
        found.dedup_by(|a, b| a.0 == b.0);
        found.into_iter().map(|(_, e)| e).collect()
    }

    /// How many entries a realm holds.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn count(&self, realm: &str) -> usize {
        let mut count = self.with(realm, Index::len);
        for (key, entry) in self.live.own_changes(realm) {
            let held = self.live.committed_row(realm, &key).is_some();
            match (held, entry.is_some()) {
                (false, true) => count += 1,
                (true, false) => count = count.saturating_sub(1),
                _ => {}
            }
        }
        count
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use sts_store::persistence::LiveDirectory as _;

    use super::*;

    /// The languages of people's claims follow every write, another node's
    /// included, and one that nobody stores any more is gone.
    #[test]
    fn a_language_is_there_while_somebody_stores_it() {
        let live = Arc::new(MemoryDirectory::default());
        let index = LiveIndex::new(live.clone());
        let holds = |who: &str, document: &str| {
            let mut entry = Entry {
                dn: format!("uid={who},ou=users,dc=a"),
                ..Entry::default()
            };
            entry
                .attributes
                .insert("stslocalizedclaims".into(), vec![document.into()]);
            live.apply_entry("a", &entry.dn.clone(), Some(entry));
        };
        let there = || index.values("a", Field::ClaimLanguage);
        assert!(there().is_empty());
        holds(
            "dora",
            r#"{"name":{"fr":"x","ja":"y"},"address":{"fr":{}}}"#,
        );
        holds("hank", r#"{"name":{"fr":"z"}}"#);
        holds("gina", "not a document");
        assert_eq!(there(), ["fr", "ja"]);
        live.apply_entry("a", "uid=dora,ou=users,dc=a", None);
        assert_eq!(there(), ["fr"]);
        assert!(index.values("b", Field::ClaimLanguage).is_empty());
    }
}
