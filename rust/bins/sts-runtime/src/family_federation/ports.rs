// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `sts-federation`'s ports over the runtime: the realm's settings and mode,
//! what a secret is sealed with, and the people a decision is made about.

use std::sync::Arc;

use serde_json::Value as Json;
use sts_directory::{Directory, Entry, EntryExt};
use sts_federation::links;
use sts_federation::record::Record;
use sts_federation::rules::Facts;
use sts_federation::secrets::Vault;
use sts_federation::subject::{Block, People, Person};
use sts_registers::applications::env::CoreEnv;
use sts_registers::applications::AppEnv;
use sts_registers::roles::Who;

use crate::admin_api::LiveDir;
use crate::family::{FamilyDeps, Shared};

/// What the decision answers where who somebody is cannot be read: it is
/// refused as an administrator's would be.
const UNREAD: &str = "a role this service cannot read just now";

/// The settings and the mode, in the ambient realm.
pub(super) struct Rules<'a>(pub &'a FamilyDeps);

impl Facts for Rules<'_> {
    fn setting(&self, key: &str) -> Json {
        self.core().setting(key)
    }
    fn mode(&self, predicate: &str) -> bool {
        self.core().mode(predicate)
    }
}

impl Rules<'_> {
    fn core(&self) -> CoreEnv {
        CoreEnv {
            settings: self.0.settings.clone(),
            mode: self.0.mode.clone(),
        }
    }
}

/// The data keys, in the ambient realm.
pub(crate) struct Keys<'a>(pub &'a FamilyDeps);

impl Vault for Keys<'_> {
    fn persists(&self) -> bool {
        sts_store::keystore::DataKeys::persists(&self.0.settings, &self.0.mode)
    }
    fn sealed(&self) -> bool {
        self.0.persistence.data_keys().sealed()
    }
    // This runtime makes no key-encryption key for one process's life.
    fn ephemeral(&self) -> bool {
        false
    }
    fn seal(&self, text: &str, label: &str) -> Option<String> {
        let here = sts_core::realm::current_id();
        self.0.persistence.data_keys().seal(text, label, &here)
    }
    fn open(&self, sealed: &str, label: &str) -> Option<String> {
        self.0.persistence.data_keys().open(sealed, label)
    }
}

/// The relationships of the ambient realm, as entries.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn relationships(shared: &Shared) -> Arc<Vec<Entry>> {
    relationships_in(shared.door.dir())
}

/// The same, of a copy of the directory.
// A hot path: no span.
pub(super) fn relationships_in(dir: &LiveDir) -> Arc<Vec<Entry>> {
    let here = sts_core::realm::current_id();
    let found = dir.container(&here, "federations");
    found.map(|(_, all)| all).unwrap_or_default()
}

/// A relationship, off its entry.
// A hot path: no span.
pub(crate) fn record_of(entry: &Entry) -> Record {
    Record::from_attributes(
        entry
            .attributes
            .iter()
            .map(|(name, values)| (name.as_str(), values.clone())),
    )
}

/// One of them.
#[tracing::instrument(level = "debug", skip(shared))]
pub(super) fn relationship(shared: &Shared, id: &str) -> Option<Record> {
    entry_of(&relationships(shared), id).map(record_of)
}

/// Its entry, among them.
// A hot path: no span.
pub(super) fn entry_of<'a>(all: &'a [Entry], id: &str) -> Option<&'a Entry> {
    all.iter()
        .find(|entry| !id.is_empty() && entry.first("cn") == Some(id))
}

/// Every person of a realm. `Directory::in_container()` lists nobody, by
/// its own rule; this reads the whole tree, for a cap and for the sweep.
#[tracing::instrument(level = "debug", skip(tree))]
pub(super) fn people(
    tree: &Directory,
    r: usize,
) -> impl Iterator<Item = &Entry> {
    let all = tree.realms()[r].entries.values();
    all.filter(move |one| tree.is_person_dn(r, &one.dn))
}

/// The people of the ambient realm.
pub(super) struct Persons<'a>(pub &'a Shared);

fn is_person(tree: &Directory, r: usize, entry: &Entry) -> bool {
    tree.is_person_dn(r, &entry.dn)
}

impl People for Persons<'_> {
    fn person(&self, name: &str) -> Option<Person> {
        let found = self.0.door.read(|tree, r| {
            let entry = tree.locate(r, name)?;
            if !is_person(tree, r, entry) {
                return None;
            }
            let username = Directory::person_name_of(entry);
            let groups = tree.groups_of_person(r, &username).groups;
            Some(Person {
                dn: entry.dn.clone(),
                mail: entry.values("mail").to_vec(),
                groups: groups.into_iter().map(|g| (g.cn, g.dn)).collect(),
                username,
            })
        });
        found.flatten()
    }

    fn linked_by(&self, link: &str) -> Vec<String> {
        if link.is_empty() {
            return Vec::new();
        }
        let found = self.0.door.read(|tree, r| {
            let all = tree.people_linked(r, link);
            all.into_iter().map(Directory::person_name_of).collect()
        });
        found.unwrap_or_default()
    }

    fn planned_dn(&self, name: &str) -> String {
        let found = self.0.door.read(|tree, r| {
            let held = tree
                .locate(r, name)
                .filter(|entry| is_person(tree, r, entry))
                .map(|entry| entry.dn.clone());
            held.unwrap_or_else(|| format!("uid={name},{}", tree.users_dn(r)))
        });
        found.unwrap_or_default()
    }

    fn provisioned(&self, id: &str) -> usize {
        let through = |entry: &&Entry| {
            let links = entry.values("federationlink").iter();
            let mut ids = links.filter_map(|one| links::parse(one));
            ids.any(|link| link.relationship == id)
        };
        let count = self
            .0
            .door
            .read(|tree, r| people(tree, r).filter(through).count());
        // A realm that cannot be read has no room for one more.
        count.unwrap_or(usize::MAX)
    }

    fn block(&self, id: &str, username: &str) -> Option<Block> {
        let Some(blocks) = self.0.partner_blocks.get() else {
            // Whether there is one cannot be read, so there is.
            return Some(Block {
                username: username.to_string(),
                event: "unread".to_string(),
                at_ms: 0,
            });
        };
        let key = format!("{id}|{}", username.to_lowercase());
        let row = blocks.get(&key)?;
        let of = |name: &str| row[name].as_str().unwrap_or("").to_string();
        Some(Block {
            username: of("username"),
            event: of("event"),
            at_ms: row["at"].as_f64().unwrap_or(0.0) as i64,
        })
    }

    fn administrator_role(&self, username: &str) -> String {
        let registers = &self.0.registers;
        let here = sts_core::realm::current_id();
        let roster = registers.roster.rbac(&here).roles_of(username);
        if roster["available"] != true {
            return UNREAD.to_string();
        }
        let held: Vec<&str> = roster["groups"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|group| group["role"].as_str())
            .collect();
        if !held.is_empty() {
            let held = held.join(", ");
            return format!("a place on the console roster ({held})");
        }
        let who = Who {
            name: username.to_string(),
            authenticated: true,
            ..Who::default()
        };
        let roles = registers.roles.roles_of(&who);
        if roles.iter().any(|role| role == "REMOTE_PEPS") {
            return "the REMOTE_PEPS role".to_string();
        }
        String::new()
    }
}
