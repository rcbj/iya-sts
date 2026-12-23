// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `ldap/back_links.ts` (#1622): a member's stored back-links. `memberOf`
//! holds the DN of every group that lists an entry, `stsMemberOfRole` the DN
//! of every role that names it, both direct only. Both are the directory's
//! and never a client's: a write naming one is refused, and `put_entry()`
//! carries an overwritten entry's own whatever the caller handed it.
//!
//! Each write of a group or a role edits its members' links in the same
//! call, so they are in the same unit of work as the membership.
//!
//! `repair()` is [`Directory::repair_links`], which the scheduler job
//! `ldap.back-link-repair` walks a realm with, a page of entries at a time:
//! it sets each entry's links to what the groups and roles say, and drops
//! the self-written `memberOf` values of a directory older than #1622. No
//! lookup reads a link as a membership ([`Directory::groups_of_person`]).

use std::collections::HashSet;

use sts_ldap::service_dn::{
    escape_dn_value, is_under, normalize_dn, rdn_pairs, split_rdns,
    unescape_dn_value,
};

use super::{Directory, MEMBER_ATTRIBUTES};
use crate::entries::Field;
use crate::entry::{Attributes, Entry, EntryExt};

/// The DN of every group listing an entry.
pub const GROUP_LINK: &str = "memberof";
/// The DN of every role naming an entry.
pub const ROLE_LINK: &str = "stsmemberofrole";
/// On a realm's base entry: the back-link scheme it was brought to.
pub const VERSION_ATTRIBUTE: &str = "stsbacklinkversion";
/// The scheme this service writes.
const VERSION: &str = "1";
/// What no client writes and an overwrite carries.
pub const MAINTAINED: [&str; 3] = [GROUP_LINK, ROLE_LINK, VERSION_ATTRIBUTE];

fn norm(dn: &str) -> String {
    normalize_dn(Some(dn))
}

fn projected(stored: &Entry) -> bool {
    stored
        .origin
        .as_deref()
        .is_some_and(|o| o.starts_with("projection"))
}

// An attribute's values, trimmed, the empty ones gone.
fn trimmed<'a>(
    attributes: &'a Attributes,
    name: &str,
) -> impl Iterator<Item = &'a str> {
    attributes
        .get(name)
        .into_iter()
        .flatten()
        .map(|v| v.trim())
        .filter(|v| !v.is_empty())
}

// `list` with each DN of `add` it does not already hold appended.
fn union(list: Vec<String>, add: &[String]) -> Vec<String> {
    let mut keys: HashSet<String> = list.iter().map(|v| norm(v)).collect();
    let mut out = list;
    for dn in add {
        if keys.insert(norm(dn)) {
            out.push(dn.clone());
        }
    }
    out
}

fn first_lower(attributes: &Attributes, name: &str) -> String {
    attributes
        .get(name)
        .and_then(|v| v.first())
        .map(|v| v.trim().to_lowercase())
        .unwrap_or_default()
}

/// `backLinkNamesMoved()`: whether a write moved a name a role holds an
/// entry by.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn names_moved(before: &Attributes, after: &Attributes) -> bool {
    ["uid", "stspseudonym", "appidentifier", "cn"]
        .iter()
        .any(|name| {
            let lower = |map: &Attributes| {
                let mut out: Vec<String> = map
                    .get(*name)
                    .into_iter()
                    .flatten()
                    .map(|v| v.trim().to_lowercase())
                    .collect();
                out.sort();
                out
            };
            lower(before) != lower(after)
        })
}

/// What one page of a realm's repair did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LinksRepaired {
    /// Entries whose links were not what the groups and roles say.
    pub changed: usize,
    /// On the upgrade, each `memberOf` value no group's list backed: the
    /// entry and the group it named.
    pub dropped: Vec<(String, String)>,
    /// Where the next page starts; `None` once the realm is walked.
    pub next: Option<u64>,
}

impl Directory {
    /// Whether a realm's directory is still to be brought to this scheme:
    /// its first repair, which records what it drops. `None` for a realm
    /// this directory does not hold.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn links_to_upgrade(&self, realm: &str) -> Option<bool> {
        let base = &self.tree(realm)?.base;
        let r = self.realms.iter().position(|t| t.id == realm)?;
        let at = self.get(r, base).and_then(|e| e.first(VERSION_ATTRIBUTE));
        Some(at != Some(VERSION))
    }

    /// `repair()`, for up to `count` entries after a place: each set to
    /// exactly the links its groups and roles give it. A page at a time,
    /// because the directory is locked while one is worked on.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn repair_links(
        &mut self,
        realm: &str,
        after: Option<u64>,
        count: usize,
        upgrade: bool,
    ) -> LinksRepaired {
        let mut done = LinksRepaired::default();
        let Some(r) = self.realms.iter().position(|t| t.id == realm) else {
            return done;
        };
        let (keys, next) = self.realms[r].entries.page(after, count);
        done.next = next;
        for key in keys {
            let links = |d: &Directory| -> Option<(String, [Vec<String>; 2])> {
                let e = d.realms[r].entries.get(&key)?;
                let held = [GROUP_LINK, ROLE_LINK];
                Some((e.dn.clone(), held.map(|a| e.values(a).to_vec())))
            };
            let before = links(self);
            self.refresh_links(r, &key);
            let after = links(self);
            if before == after {
                continue;
            }
            done.changed += 1;
            let (Some((dn, was)), Some((_, now)), true) =
                (before, after, upgrade)
            else {
                continue;
            };
            let backed: HashSet<String> =
                now[0].iter().map(|v| norm(v)).collect();
            done.dropped.extend(
                was[0]
                    .iter()
                    .filter(|v| !backed.contains(&norm(v)))
                    .map(|v| (dn.clone(), v.clone())),
            );
        }
        done
    }

    /// The realm is at this scheme: its first repair is over.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn links_upgraded(&mut self, realm: &str) {
        let Some(r) = self.realms.iter().position(|t| t.id == realm) else {
            return;
        };
        let key = norm(&self.realms[r].base);
        self.write_link(r, &key, VERSION_ATTRIBUTE, vec![VERSION.to_string()]);
    }

    /// A write of `key` told to the journal.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn touched(&mut self, r: usize, key: &str) {
        self.journal.touched(&self.realms[r].id, key);
    }

    /// `place()`: an entry's links as it is about to be stored. An
    /// overwrite keeps the entry's own; a create starts with the roles that
    /// already name it and the groups that already list it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn place_links(
        &mut self,
        r: usize,
        stored: &mut Entry,
        previous: Option<&Entry>,
    ) {
        if let Some(previous) = previous {
            for name in MAINTAINED {
                match previous.attributes.get(name) {
                    Some(kept) if !kept.is_empty() => {
                        stored
                            .attributes
                            .insert(name.to_string(), kept.clone());
                    }
                    _ => {
                        stored.attributes.shift_remove(name);
                    }
                }
            }
            return;
        }
        if projected(stored) {
            return;
        }
        let roles = self.roles_naming(r, stored);
        if !roles.is_empty() {
            let held = stored.values(ROLE_LINK).to_vec();
            stored
                .attributes
                .insert(ROLE_LINK.to_string(), union(held, &roles));
        }
        // A group that listed this DN before it existed (an older store's
        // dangling member, #1612). Node asks only an index that happens to
        // be current; this one always is.
        let key = norm(&stored.dn);
        let groups: Vec<String> = self
            .member_rows(r, &key)
            .into_iter()
            .filter(|(group, _, _)| *group != key)
            .map(|(_, group, _)| group.dn.clone())
            .collect();
        if !groups.is_empty() {
            let held = stored.values(GROUP_LINK).to_vec();
            stored
                .attributes
                .insert(GROUP_LINK.to_string(), union(held, &groups));
        }
    }

    /// The links a write of one entry moves: a group's onto its members, a
    /// role's onto its holders, and any other entry's own when a name a
    /// role holds it by moved. `before` is `None` for a create.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn follow_write(
        &mut self,
        r: usize,
        dn: &str,
        before: Option<&Attributes>,
        after: &Attributes,
    ) {
        let none = Attributes::new();
        let was = before.unwrap_or(&none);
        let is_group = !self.group_rule(r, dn, after).is_empty();
        let is_role = self.is_role_dn(r, dn);
        if is_group
            || before.is_some() && !self.group_rule(r, dn, was).is_empty()
        {
            let now = if is_group { after } else { &none };
            self.group_written(r, dn, dn, was, now);
        }
        if is_role {
            self.role_written(r, dn, dn, was, after);
        }
        if before.is_some() && !is_group && !is_role && names_moved(was, after)
        {
            self.refresh_links(r, dn);
        }
    }

    /// `groupWritten()`: a group's write followed onto its members, and a
    /// group that was made, renamed or given another `cn` onto its own role
    /// links. No attributes before is a create, none after a delete.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn group_written(
        &mut self,
        r: usize,
        old_dn: &str,
        new_dn: &str,
        before: &Attributes,
        after: &Attributes,
    ) {
        let (old_key, new_key) = (norm(old_dn), norm(new_dn));
        let renamed = old_key != new_key;
        let was = self.member_keys(r, before);
        let now = self.member_keys(r, after);
        let held: HashSet<&String> = was.iter().collect();
        let holds: HashSet<&String> = now.iter().collect();
        let new_value = [new_dn.to_string()];
        for key in &was {
            let stays = holds.contains(key);
            if *key == old_key || *key == new_key || (stays && !renamed) {
                continue;
            }
            let add: &[String] = if stays { &new_value } else { &[] };
            self.edit_link(r, key, GROUP_LINK, Some(&old_key), add);
        }
        for key in &now {
            if *key == new_key || held.contains(key) {
                continue;
            }
            let gone = renamed.then_some(old_key.as_str());
            self.edit_link(r, key, GROUP_LINK, gone, &new_value);
        }
        if !after.is_empty()
            && (renamed
                || first_lower(before, "cn") != first_lower(after, "cn"))
        {
            if let Some(stored) = self.get(r, new_dn).cloned() {
                let roles = self.roles_naming(r, &stored);
                self.set_links(r, &new_key, ROLE_LINK, &roles);
            }
        }
    }

    /// `roleWritten()`: a role's write followed onto its holders.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn role_written(
        &mut self,
        r: usize,
        old_dn: &str,
        new_dn: &str,
        before: &Attributes,
        after: &Attributes,
    ) {
        let old_key = norm(old_dn);
        let renamed = old_key != norm(new_dn);
        let was = self.role_holders(r, before);
        let now = self.role_holders(r, after);
        let new_value = [new_dn.to_string()];
        for key in &was {
            let stays = now.contains(key);
            if stays && !renamed {
                continue;
            }
            let add: &[String] = if stays { &new_value } else { &[] };
            self.edit_link(r, key, ROLE_LINK, Some(&old_key), add);
        }
        for key in now.iter().filter(|k| !was.contains(k)) {
            let gone = renamed.then_some(old_key.as_str());
            self.edit_link(r, key, ROLE_LINK, gone, &new_value);
        }
    }

    /// `refresh()`: one entry's links worked out afresh.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn refresh_links(&mut self, r: usize, dn: &str) {
        let Some(stored) = self.get(r, dn).cloned() else {
            return;
        };
        if projected(&stored) {
            return;
        }
        let key = norm(dn);
        let groups: Vec<String> = self
            .groups_listing(r, &key)
            .into_iter()
            .filter(|group| *group != key)
            .filter_map(|group| {
                self.realms[r].entries.get(&group).map(|e| e.dn.clone())
            })
            .collect();
        let roles = self.roles_naming(r, &stored);
        self.set_links(r, &key, GROUP_LINK, &groups);
        self.set_links(r, &key, ROLE_LINK, &roles);
    }

    // `memberKeysOf()`: the entries a group's attributes list, by
    // normalised DN, each once.
    fn member_keys(&self, r: usize, attributes: &Attributes) -> Vec<String> {
        let users = self.users_dn(r);
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for (name, uid) in MEMBER_ATTRIBUTES {
            for value in attributes.get(*name).into_iter().flatten() {
                let key = if *uid {
                    norm(&format!("uid={value},{users}"))
                } else {
                    norm(value)
                };
                if seen.insert(key.clone()) {
                    out.push(key);
                }
            }
        }
        out
    }

    // `holdersOf()`: the entries a role's attributes name.
    fn role_holders(&self, r: usize, attributes: &Attributes) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        let mut add = |key: String| {
            if !out.contains(&key) {
                out.push(key);
            }
        };
        for name in trimmed(attributes, "rolememberuser") {
            if let Some(e) = self.locate(r, name).filter(|e| !projected(e)) {
                add(norm(&e.dn));
            }
        }
        let applications = self.applications_dn(r);
        for id in trimmed(attributes, "rolememberapplication") {
            // `applicationEntry()`: at the DN the register gives it, then by
            // the identifier on the entry (a renamed one, or one whose
            // identifier is longer than an RDN).
            let dn = format!("cn={},{applications}", escape_dn_value(Some(id)));
            let entries = &self.realms[r].entries;
            let named = Some(norm(&dn))
                .filter(|key| entries.contains_key(key))
                .or_else(|| {
                    let named = entries.holding(Field::Application, id);
                    let held = named.into_iter().find(|(_, e)| {
                        e.first("appidentifier") == Some(id)
                            && is_under(Some(&e.dn), Some(&applications))
                    });
                    held.map(|(key, _)| key.to_string())
                });
            if let Some(key) = named {
                add(key);
            }
        }
        let groups: HashSet<String> = trimmed(attributes, "rolemembergroup")
            .map(str::to_lowercase)
            .collect();
        let entries = &self.realms[r].entries;
        let mut found: Vec<(&str, &Entry)> = groups
            .iter()
            .flat_map(|cn| entries.holding(Field::CommonName, cn))
            .filter(|(_, e)| {
                !self.group_rule(r, &e.dn, &e.attributes).is_empty()
            })
            .collect();
        found.sort_by_key(|(key, _)| entries.place(key));
        for (key, _) in found {
            add(key.to_string());
        }
        out
    }

    // The `cn` the group index files a group under, else its DN's,
    // lower-cased. A hot path (the index asks it of every group written),
    // so it carries no span.
    pub(crate) fn group_name(e: &Entry) -> String {
        let cn = match e.first("cn").filter(|v| !v.is_empty()) {
            Some(cn) => cn.to_string(),
            None => split_rdns(Some(&e.dn))
                .iter()
                .flat_map(|rdn| rdn_pairs(Some(rdn)))
                .find(|p| p.attribute == "cn")
                .map(|p| unescape_dn_value(Some(&p.value)))
                .unwrap_or_default(),
        };
        cn.trim().to_lowercase()
    }

    // `rolesNaming()`: the roles that name an entry, by its names.
    fn roles_naming(&self, r: usize, stored: &Entry) -> Vec<String> {
        let mut keys: Vec<String> = Vec::new();
        if self.is_person_dn(r, &stored.dn) {
            let own = Self::username_of_dn(&stored.dn);
            for name in stored
                .values("uid")
                .iter()
                .chain(stored.values("stspseudonym"))
                .chain([&own])
            {
                keys.push(format!("u:{}", name.trim().to_lowercase()));
            }
        }
        let applications = self.applications_dn(r);
        if is_under(Some(&stored.dn), Some(&applications))
            && norm(&stored.dn) != norm(&applications)
        {
            let id = stored.first("appidentifier").unwrap_or("");
            keys.push(format!("a:{}", id.to_lowercase()));
        }
        if !self
            .group_rule(r, &stored.dn, &stored.attributes)
            .is_empty()
        {
            for cn in stored.values("cn") {
                keys.push(format!("g:{}", cn.trim().to_lowercase()));
            }
        }
        // `roleIndex()`, kept by the writes themselves, so a create asks
        // one map rather than walking the directory.
        let mut seen = HashSet::new();
        keys.iter()
            .flat_map(|key| {
                self.realms[r].entries.holding(Field::RoleMember, key)
            })
            .filter(|(_, e)| self.is_role_dn(r, &e.dn))
            .filter(|(key, _)| seen.insert(key.to_string()))
            .map(|(_, e)| e.dn.clone())
            .collect()
    }

    // `edit()`: one link attribute minus `remove`, plus `add`. A member not
    // held here is skipped.
    fn edit_link(
        &mut self,
        r: usize,
        key: &str,
        attribute: &str,
        remove: Option<&str>,
        add: &[String],
    ) {
        let Some(stored) = self.realms[r].entries.get(key) else {
            return;
        };
        let kept: Vec<String> = stored
            .values(attribute)
            .iter()
            .filter(|v| Some(norm(v).as_str()) != remove)
            .cloned()
            .collect();
        self.write_link(r, key, attribute, union(kept, add));
    }

    // `setLinks()`: one link attribute set to exactly `wanted`, the values
    // already held kept in their order and spelling.
    fn set_links(
        &mut self,
        r: usize,
        key: &str,
        attribute: &str,
        wanted: &[String],
    ) {
        let Some(stored) = self.realms[r].entries.get(key) else {
            return;
        };
        let want: HashSet<String> = wanted.iter().map(|v| norm(v)).collect();
        let mut seen = HashSet::new();
        let kept: Vec<String> = stored
            .values(attribute)
            .iter()
            .filter(|v| {
                let key = norm(v);
                want.contains(&key) && seen.insert(key)
            })
            .cloned()
            .collect();
        self.write_link(r, key, attribute, union(kept, wanted));
    }

    // `write()`: stored and journalled only when it differs; an empty list
    // removes the attribute. Another cell's projection is never written.
    fn write_link(
        &mut self,
        r: usize,
        key: &str,
        attribute: &str,
        next: Vec<String>,
    ) {
        let Some(stored) = self.realms[r].entries.get(key) else {
            return;
        };
        if projected(stored) || stored.values(attribute) == next {
            return;
        }
        self.realms[r].entries.edit(key, |stored| {
            if next.is_empty() {
                stored.attributes.shift_remove(attribute);
            } else {
                stored.attributes.insert(attribute.to_string(), next);
            }
        });
        self.touched(r, key);
    }
}
