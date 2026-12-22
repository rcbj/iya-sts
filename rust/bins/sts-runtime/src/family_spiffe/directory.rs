// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE REGISTRY'S ENTRIES IN THE EMBEDDED DIRECTORY: what
//! `ldap/ldap_server.js` fills `spiffe_registry.js`'s slot with. A
//! registration entry is `cn=<id>,ou=entries,ou=spiffe,<base>` and an agent
//! `cn=agent-<digest>,ou=agents,ou=spiffe,<base>`, each found by the
//! identifier it holds rather than by its DN, because an administrator may
//! have renamed it.
//!
//! The registry reads an entry, decides and writes it back. In Node nothing
//! runs in between; here [`SpiffeDirectory::alone`] is what its callers hold
//! around a change, and [`SpiffeDirectory::turn`] what an operation that
//! makes, changes or removes an entry holds until it is committed. An SVID
//! noted on its entry takes no turn: two notes, or a note and a change, are
//! merged attribute by attribute (`sts-store`'s `EntryRule`).

use std::cell::RefCell;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use serde_json::{json, Map, Value as Json};
use sts_audit::AuditLog;
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::realm::{self, RealmRegistry};
use sts_core::settings::Settings;
use sts_directory::{Directory, LiveIndex};
use sts_spiffe::registry::{agent_cn_for, HeldEntry, RegistryStore};
use sts_store::model::StoredEntry;
use sts_store::persistence::{LiveDirectory, MemoryDirectory, Persistence};

use crate::live_copy::Touched;

/// How often a group another writer changed meanwhile is read again.
const GROUP_TRIES: usize = 8;

/// The two containers.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Container {
    Entries,
    Agents,
}

impl Container {
    // A hot path, a constant: no span.
    fn ou(self) -> &'static str {
        match self {
            Container::Entries => "entries",
            Container::Agents => "agents",
        }
    }
    // A hot path, a constant: no span.
    fn attribute(self) -> &'static str {
        match self {
            Container::Entries => "spiffeentryid",
            Container::Agents => "spiffeagentid",
        }
    }
    // A hot path, a constant: no span.
    fn origin(self) -> &'static str {
        match self {
            Container::Entries => "spiffe-entry",
            Container::Agents => "spiffe-agent",
        }
    }
}

/// The ambient realm's registry entries.
pub struct SpiffeDirectory {
    pub live: Arc<MemoryDirectory>,
    pub index: Arc<LiveIndex>,
    pub persistence: Arc<Persistence>,
    pub registry: Arc<RealmRegistry>,
    pub settings: Arc<Settings>,
    pub audit: Arc<AuditLog>,
    pub changing: Mutex<()>,
    /// Whose turn it is to change the registry: held to the END of the
    /// operation, because a unit of work shows nobody what it wrote before
    /// it is committed, and two that looked at once would each make the
    /// entry only one may ([`super::Spiffe::change`]).
    pub turn: Arc<tokio::sync::Mutex<()>>,
}

fn now() -> String {
    chrono::Utc::now().format("%Y%m%d%H%M%SZ").to_string()
}

fn held_entry(stored: &StoredEntry) -> HeldEntry {
    let attributes = stored
        .attributes
        .iter()
        .map(|(name, values)| (name.to_lowercase(), json!(values)))
        .collect();
    HeldEntry {
        dn: stored.dn.clone(),
        attributes,
        created_at: stored.created_at.clone().unwrap_or_default(),
        modified_at: stored.modified_at.clone().unwrap_or_default(),
    }
}

/// `normalizeDn(value)`.
fn normalized(dn: &str) -> String {
    let parts: Vec<String> =
        dn.split(',').map(|p| p.trim().to_lowercase()).collect();
    parts.join(",")
}

/// `valuesOf(value)`: what an attribute is given, as the strings it holds.
fn values_of(value: &Json) -> Vec<String> {
    let text = |v: &Json| match v {
        Json::String(s) => s.clone(),
        other => other.to_string(),
    };
    match value {
        Json::Null => Vec::new(),
        Json::Array(list) => list.iter().map(text).collect(),
        one => vec![text(one)],
    }
}

impl SpiffeDirectory {
    /// Held around a read, a decision and a write, and never across an
    /// await.
    // A hot path, a lock: no span.
    pub fn alone(&self) -> MutexGuard<'_, ()> {
        self.changing.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn realm(&self) -> (String, String) {
        let current = realm::current();
        (current.id.clone(), self.registry.base_dn_of(&current))
    }

    fn container_dn(&self, which: Container, base: &str) -> String {
        format!("ou={},ou=spiffe,{base}", which.ou())
    }

    /// Everything beneath a container, read under the directory's lock and
    /// copied only where it is wanted.
    fn children<T>(
        &self,
        which: Container,
        keep: impl Fn(&StoredEntry) -> Option<T>,
    ) -> Vec<T> {
        let (id, base) = self.realm();
        let suffix =
            format!(",{}", self.container_dn(which, &base)).to_lowercase();
        let out = RefCell::new(Vec::new());
        let ended = self.live.find_in(&id, &|key, entry| {
            if key.ends_with(&suffix) {
                if let Some(one) = keep(entry) {
                    out.borrow_mut().push(one);
                }
            }
            false
        });
        debug_assert!(ended.is_none());
        out.into_inner()
    }

    /// `spiffeStored()`.
    fn stored(&self, which: Container, id: &str) -> Option<StoredEntry> {
        let (realm_id, base) = self.realm();
        let suffix =
            format!(",{}", self.container_dn(which, &base)).to_lowercase();
        self.live
            .find_in(&realm_id, &|key, entry| {
                key.ends_with(&suffix)
                    && entry
                        .attributes
                        .get(which.attribute())
                        .and_then(|values| values.first())
                        .is_some_and(|value| value == id)
            })
            .map(|(_, entry)| entry)
    }

    /// A directory of this realm alone, for the one entry being written.
    fn scratch(&self, realm_id: &str, base: &str) -> (Directory, usize) {
        let mut tree = Directory::new(&realm::base_dn_of_domain(
            self.settings.value_of("global.domain").as_str(),
        ));
        if realm_id == realm::DEFAULT_ID {
            return (tree, 0);
        }
        tree.add_realm(realm_id, base);
        let at = tree.realms().iter().position(|t| t.id == realm_id);
        (tree, at.unwrap_or(0))
    }

    /// `spiffeWrite()`: REPLACES what the entry held, so a value taken away
    /// is gone, and keeps when it was made. A full directory is warned of
    /// and the operation goes on, as in Node.
    fn write(
        &self,
        which: Container,
        id: &str,
        attributes: Map<String, Json>,
    ) -> Result<HeldEntry, String> {
        let (realm_id, base) = self.realm();
        let existing = self.stored(which, id);
        let dn = match &existing {
            Some(stored) => stored.dn.clone(),
            None => {
                let cn = match which {
                    Container::Entries => id.to_string(),
                    Container::Agents => agent_cn_for(id)?,
                };
                format!(
                    "cn={},{}",
                    sts_ldap::service_dn::escape_dn_value(Some(&cn)),
                    self.container_dn(which, &base)
                )
            }
        };
        let values: Vec<(String, Vec<String>)> = attributes
            .iter()
            .map(|(name, value)| (name.to_lowercase(), values_of(value)))
            .collect();
        let max = self.settings.value_of("ldap.maxEntries").as_int();
        if existing.is_none() {
            let all = self.registry.list();
            let total: usize =
                all.iter().map(|r| self.index.count(&r.id)).sum();
            if i64::try_from(total).unwrap_or(i64::MAX) >= max {
                tracing::warn!(
                    "{}ldap: not creating {dn}; the directory holds its \
                     maximum of {max} entries.",
                    tag(codes::STS_LDAP_0007)
                );
                return Ok(HeldEntry {
                    dn,
                    attributes: values
                        .into_iter()
                        .map(|(name, values)| (name, json!(values)))
                        .collect(),
                    created_at: now(),
                    modified_at: now(),
                });
            }
        }
        let (mut tree, r) = self.scratch(&realm_id, &base);
        let origin = existing.as_ref().and_then(|e| e.origin.clone());
        let created = existing.as_ref().and_then(|e| e.created_at.clone());
        let is_new = existing.is_none();
        if let Some(stored) = existing {
            // Its `entryUUID` is carried from the entry at the DN.
            tree.restore(&realm_id, vec![stored]);
        }
        let origin = origin.unwrap_or_else(|| which.origin().to_string());
        let key = tree
            .put_entry(r, &dn, &values, Some(&origin), None)
            .map_err(|e| {
                tracing::warn!(
                    "{}ldap: refused to store {dn}: {}",
                    tag(e.code.unwrap_or(codes::STS_LDAP_0008)),
                    e.message
                );
                e.message
            })?;
        let mut entry = tree
            .get(r, &key)
            .cloned()
            .ok_or_else(|| format!("{dn} was not stored"))?;
        // `stampWritten()`: `createTimestamp` belongs to the entry.
        let stamp = now();
        let created = created.unwrap_or_else(|| stamp.clone());
        let modified = if is_new { created.clone() } else { stamp };
        entry.created_at = Some(created.clone());
        entry
            .attributes
            .insert("createtimestamp".into(), vec![created]);
        entry
            .attributes
            .insert("modifytimestamp".into(), vec![modified]);
        self.live.apply_entry(&realm_id, &key, Some(entry.clone()));
        self.persistence.directory_changed(Some(&key));
        let names = values.iter().map(|(name, _)| name.clone()).collect();
        self.record(if is_new { "create" } else { "update" }, &dn, names);
        Ok(held_entry(&entry))
    }

    /// `spiffeDelete()`: the entry, and its place in every group: an id is
    /// the last RDN of its DN and a caller may choose it, so one made again
    /// must not inherit them.
    fn delete(&self, which: Container, id: &str) -> Result<(), String> {
        let (realm_id, base) = self.realm();
        let Some(stored) = self.stored(which, id) else {
            return Ok(());
        };
        let key = stored.dn.to_lowercase();
        self.live.apply_entry(&realm_id, &key, None);
        self.persistence.directory_changed(Some(&key));
        let names = stored.attributes.keys().cloned().collect();
        self.record("delete", &stored.dn, names);
        self.leave_groups(&realm_id, &base, &stored)
    }

    /// `forgetGroupMemberships()`, by the directory's own rule over a copy
    /// of the groups that name the entry. A group somebody else changed
    /// meanwhile is read again.
    fn leave_groups(
        &self,
        realm_id: &str,
        base: &str,
        gone: &StoredEntry,
    ) -> Result<(), String> {
        let key = normalized(&gone.dn);
        let names = |entry: &StoredEntry| {
            entry
                .attributes
                .values()
                .flatten()
                .any(|value| normalized(value) == key)
        };
        for _ in 0..GROUP_TRIES {
            let groups = RefCell::new(Vec::new());
            let ended = self.live.find_in(realm_id, &|_, entry| {
                if names(entry) {
                    groups.borrow_mut().push(entry.clone());
                }
                false
            });
            debug_assert!(ended.is_none());
            let groups = groups.into_inner();
            if groups.is_empty() {
                return Ok(());
            }
            let touched = Arc::new(Touched::default());
            let (tree, r) = self.scratch(realm_id, base);
            let mut tree = tree.with_journal(touched.clone());
            let mut all = groups.clone();
            all.push(gone.clone());
            tree.restore(realm_id, all);
            tree.remove_entry(r, &gone.dn, "a SPIFFE registry delete");
            let mut raced = false;
            for (_, changed) in touched.take() {
                let Some(next) = tree.get(r, &changed).cloned() else {
                    continue;
                };
                let was =
                    groups.iter().find(|g| g.dn.to_lowercase() == changed);
                let mut wrote = false;
                self.live.update_entry(realm_id, &changed, &mut |now| {
                    if now != was {
                        return None;
                    }
                    wrote = true;
                    Some(Some(next.clone()))
                });
                if wrote {
                    self.persistence.directory_changed(Some(&changed));
                } else {
                    raced = true;
                }
            }
            if !raced {
                return Ok(());
            }
        }
        Err(format!(
            "{} is deleted, and a group that names it went on changing, so \
             its membership was left",
            gone.dn
        ))
    }

    /// `spiffeAuditDirectory()`: the directory's own row, naming attributes
    /// and no values.
    fn record(&self, what: &str, dn: &str, mut names: Vec<String>) {
        names.sort();
        let done = match what {
            "create" => "created",
            "delete" => "deleted",
            _ => "updated",
        };
        self.audit.audit(&json!({
            "action": format!("entry.{what}"),
            "actor": "",
            "protocol": "LDAP",
            "channel": "internal",
            "target": dn,
            "summary": format!("The SPIFFE entry {dn} was {done}"),
            "detail": { "attributes": names.join(", ") },
        }));
    }
}

impl RegistryStore for SpiffeDirectory {
    fn all_entries(&self) -> Result<Vec<HeldEntry>, String> {
        Ok(self.children(Container::Entries, |e| Some(held_entry(e))))
    }
    fn read_entry(&self, id: &str) -> Result<Option<HeldEntry>, String> {
        let found = self.stored(Container::Entries, id);
        Ok(found.as_ref().map(held_entry))
    }
    fn write_entry(
        &self,
        id: &str,
        attributes: Map<String, Json>,
    ) -> Result<HeldEntry, String> {
        self.write(Container::Entries, id, attributes)
    }
    fn delete_entry(&self, id: &str) -> Result<(), String> {
        self.delete(Container::Entries, id)
    }
    fn count_entries(&self) -> Result<usize, String> {
        Ok(self.children(Container::Entries, |_| Some(())).len())
    }
    fn all_agents(&self) -> Result<Vec<HeldEntry>, String> {
        Ok(self.children(Container::Agents, |e| Some(held_entry(e))))
    }
    fn read_agent(&self, id: &str) -> Result<Option<HeldEntry>, String> {
        let found = self.stored(Container::Agents, id);
        Ok(found.as_ref().map(held_entry))
    }
    fn write_agent(
        &self,
        id: &str,
        attributes: Map<String, Json>,
    ) -> Result<HeldEntry, String> {
        self.write(Container::Agents, id, attributes)
    }
    fn delete_agent(&self, id: &str) -> Result<(), String> {
        self.delete(Container::Agents, id)
    }
    fn count_agents(&self) -> Result<usize, String> {
        Ok(self.children(Container::Agents, |_| Some(())).len())
    }
}
