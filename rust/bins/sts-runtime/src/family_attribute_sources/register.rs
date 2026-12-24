// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE SOURCES AND THE PEOPLE, as the realm's directory has them: Node's
//! hooks of `ldap/ldap_server.js` (`listAttributeSourceEntries()`,
//! `writeAttributeSourceEntry()`, `attributeSourcePeoplePage()`,
//! `applySourcedAttributes()`).

use std::collections::BinaryHeap;

use sts_attribute_sources::definition::DATA;
use sts_attribute_sources::pool::Row;
use sts_attribute_sources::{person, Source, Unread};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::{realm, time};
use sts_directory::{Attributes, Directory, DirectoryModel, Entry, EntryExt};
use sts_ldap::service_dn::normalize_dn;

use super::AttributeSources;
use crate::admin_api::LiveDir;
use crate::family::Door;

/// The container, `ou=attributesources`.
const SOURCES: &str = "attributesources";

/// Whether a write takes the registers' turn, or its request has it.
#[derive(Clone, Copy)]
pub(super) enum Turns {
    Taken,
    Held,
}

/// One person's row of one source, to be written.
pub(super) struct Reading {
    pub username: String,
    pub source: Source,
    /// What the person was asked for by.
    pub key: String,
    pub row: Row,
}

fn source_of(entry: &Entry) -> Option<Source> {
    let data = entry.first(&DATA.to_lowercase()).unwrap_or("");
    Source::read(entry.first("cn").unwrap_or(""), data)
}

fn sorted(entries: impl Iterator<Item = Option<Source>>) -> Vec<Source> {
    let mut all: Vec<Source> = entries.flatten().collect();
    all.sort_by(|a, b| a.id().cmp(b.id()));
    all
}

/// The ambient realm's sources, as a copy of the directory has them.
// Hot path (every sign-in): no span.
pub(crate) fn sources_of(dir: &LiveDir) -> Vec<Source> {
    dir.container(&realm::current_id(), SOURCES)
        .map(|(_, rows)| sorted(rows.iter().map(source_of)))
        .unwrap_or_default()
}

/// The realm's sources, for an act that has the tree.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn sources_in(tree: &Directory, r: usize) -> Vec<Source> {
    sorted(tree.in_container(r, SOURCES).into_iter().map(source_of))
}

fn person_in<'a>(
    tree: &'a Directory,
    r: usize,
    username: &str,
) -> Option<&'a Entry> {
    tree.locate(r, username)
        .filter(|one| tree.is_person_dn(r, &one.dn))
}

fn dn_of(tree: &Directory, r: usize, id: &str) -> String {
    // An id is letters, digits and -, which a DN takes as they are; one an
    // LDAP client gave is found by its entry instead.
    let held = tree.in_container(r, SOURCES);
    let own = held.iter().find(|e| e.first("cn") == Some(id));
    own.map_or_else(
        || format!("cn={id},ou={SOURCES},{}", tree.realms()[r].base),
        |e| e.dn.clone(),
    )
}

/// `writeAttributeSourceEntry()`: false where the directory would not.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn write_source(
    tree: &mut Directory,
    r: usize,
    source: &Source,
) -> bool {
    let dn = dn_of(tree, r, source.id());
    let was = tree.get(r, &dn).cloned();
    if let (None, Some(most)) = (&was, tree.full()) {
        tracing::warn!(
            "{}ldap: not creating {dn}; the directory holds its maximum of \
             {most} entries.",
            tag(codes::STS_LDAP_0007)
        );
        return false;
    }
    let attributes = [
        (
            "objectClass".to_string(),
            vec!["top".to_string(), "stsAttributeSource".to_string()],
        ),
        ("cn".to_string(), vec![source.id().to_string()]),
        (DATA.to_string(), vec![source.stored()]),
    ];
    let origin = was
        .as_ref()
        .map_or(Some(SOURCES), |entry| entry.origin.as_deref());
    if let Err(e) = tree.put_entry(r, &dn, &attributes, origin, None) {
        tracing::warn!("attribute sources: {dn}: {}", e.message);
        return false;
    }
    if let Some(at) = was.and_then(|entry| entry.created_at) {
        tree.restamp_created(r, &dn, &at);
    }
    true
}

/// `deleteAttributeSourceEntry()`.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn delete_source(tree: &mut Directory, r: usize, id: &str) -> bool {
    let dn = dn_of(tree, r, id);
    tree.remove_entry(r, &dn, "attribute-sources").is_some()
}

// A reading whose source and key are what they were when it was asked for;
// `Err` where they are not, `Ok(false)` where there is nobody to write to or
// nothing that reads them any more.
fn stands(
    sources: &[Source],
    held: Option<&Entry>,
    one: &Reading,
) -> Result<bool, Unread> {
    let id = one.source.id();
    let now = sources.iter().find(|source| source.id() == id);
    let (Some(now), Some(entry)) = (now, held) else {
        return Ok(false);
    };
    if *now != one.source || person::key_of(&entry.attributes, now) != one.key {
        return Err(Unread::failed(format!(
            "attribute source {id} or the person's key in it was changed \
             while it was read; nothing it answered was written"
        )));
    }
    Ok(true)
}

fn applied(
    entry: &mut Attributes,
    one: &Reading,
    now: &str,
) -> person::Applied {
    person::apply(entry, &one.source, &one.row, now)
}

// One reading onto the tree: the attributes it changed, as the directory
// spells them.
fn write_one(
    tree: &mut Directory,
    r: usize,
    sources: &[Source],
    one: &Reading,
    now: &str,
) -> Result<Vec<String>, Unread> {
    let held = person_in(tree, r, &one.username).cloned();
    if !stands(sources, held.as_ref(), one)? {
        return Ok(Vec::new());
    }
    let Some(mut entry) = held else {
        return Ok(Vec::new());
    };
    let done = applied(&mut entry.attributes, one, now);
    if done.touched {
        let all: Vec<_> = entry.attributes.into_iter().collect();
        let origin = entry.origin.as_deref();
        tree.put_entry(r, &entry.dn, &all, origin, None)
            .map_err(|e| Unread::failed(e.message))?;
        if let Some(at) = entry.created_at.as_deref() {
            tree.restamp_created(r, &entry.dn, at);
        }
    }
    let model = DirectoryModel::get();
    let spelt = done.changed.iter().map(|a| model.canonical_name(a));
    Ok(spelt.collect())
}

/// `applySourcedAttributes()` for each reading, in one act: what each
/// changed, or why it was not written. An entry that says already what its
/// sources do is no write, and takes nobody's turn.
///
/// `None`, and nothing written, where `mine` says that the act is no longer
/// the caller's: asked once the directory is its own, however long that was
/// waited for, and nothing is waited for after it.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn write(
    door: &Door,
    turns: Turns,
    readings: &[Reading],
    mine: &dyn Fn() -> bool,
) -> Option<Vec<Result<Vec<String>, Unread>>> {
    let now = time::iso_now();
    let sources = sources_of(door.dir());
    let steady = door.read(|tree, r| {
        readings.iter().all(|one| {
            let held = person_in(tree, r, &one.username);
            let Some(entry) = held else {
                return true;
            };
            matches!(stands(&sources, held, one), Ok(true))
                && !applied(&mut entry.attributes.clone(), one, &now).touched
        })
    });
    if steady.unwrap_or(true) {
        return Some(readings.iter().map(|_| Ok(Vec::new())).collect());
    }
    let work = |dir: &std::sync::Arc<LiveDir>| {
        if !mine() {
            return Ok(None);
        }
        let mut tree = dir.tree();
        let here = LiveDir::realm_index(&tree, &realm::current_id());
        let Some(r) = here else {
            return Err("the realm has no directory");
        };
        let sources = sources_in(&tree, r);
        Ok(Some(
            readings
                .iter()
                .map(|one| write_one(&mut tree, r, &sources, one, &now))
                .collect(),
        ))
    };
    let contended = || "the directory never held still";
    let done = match turns {
        Turns::Taken => door.act(work, contended),
        Turns::Held => door.act_in_turn(work, contended),
    };
    done.unwrap_or_else(|why| {
        Some(readings.iter().map(|_| Err(Unread::failed(why))).collect())
    })
}

impl AttributeSources {
    /// `list()`: the ambient realm's sources, by id. The listing is kept
    /// until something in the container changes.
    // Hot path (every sign-in): no span.
    pub(super) fn sources(&self) -> Vec<Source> {
        sources_of(self.shared.door.dir())
    }

    /// `personAttributes()`, and what `ask` makes of them; `None` for
    /// nobody.
    // Hot path (every sign-in): no span.
    pub(super) fn of_person<T>(
        &self,
        username: &str,
        ask: impl FnOnce(&Attributes) -> T,
    ) -> Option<T> {
        self.shared.door.read(|tree, r| {
            person_in(tree, r, username).map(|one| ask(&one.attributes))
        })?
    }

    /// `attributeSourcePeoplePage()`: the next people after a place, by the
    /// normalised DN they are filed under, and where the page after them
    /// starts, if there is one.
    ///
    /// A WALK OVER THE REALM'S ENTRIES, once a page and never for a request:
    /// what is kept of it is the page. Nothing is sorted whole.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(super) fn page(
        &self,
        after: &str,
        most: usize,
    ) -> (Vec<String>, Option<String>) {
        let found = self.shared.door.read(|tree, r| {
            let users = normalize_dn(Some(&tree.users_dn(r)));
            let under = format!(",{users}");
            let mut first: BinaryHeap<&str> = BinaryHeap::new();
            for (key, _) in &tree.realms()[r].entries {
                if key <= after || !key.ends_with(&under) {
                    continue;
                }
                // One more than the page, which says that there is more.
                if first.len() <= most {
                    first.push(key);
                } else if first.peek().is_some_and(|last| key < *last) {
                    first.pop();
                    first.push(key);
                }
            }
            let mut keys = first.into_sorted_vec();
            let more = keys.len() > most;
            keys.truncate(most);
            let next = keys.last().filter(|_| more).map(|k| k.to_string());
            let names = keys
                .into_iter()
                .filter_map(|key| tree.get(r, key))
                .filter(|entry| tree.is_person_dn(r, &entry.dn))
                .map(Directory::person_name_of)
                .filter(|name| !name.is_empty())
                .collect();
            (names, next)
        });
        found.unwrap_or_default()
    }
}

#[cfg(test)]
#[path = "register_tests.rs"]
mod register_tests;
