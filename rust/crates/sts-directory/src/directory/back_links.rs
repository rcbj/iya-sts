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
//! NOT PORTED: `repair()` and its scheduler job (`ldap.back-link-repair`),
//! which also drops the self-written `memberOf` values of a directory older
//! than #1622; and `place()`'s look at the group index for a member that
//! was listed before it existed, which Node asks only when that index
//! happens to be current and which a group cannot list since #1612.

use std::collections::{HashMap, HashSet};

use sts_ldap::service_dn::{
    escape_dn_value, is_under, normalize_dn, rdn_pairs, split_rdns,
    unescape_dn_value,
};

use super::{Directory, MEMBER_ATTRIBUTES};
use crate::entry::{Attributes, Entry, EntryExt};

/// The DN of every group listing an entry.
pub const GROUP_LINK: &str = "memberof";
/// The DN of every role naming an entry.
pub const ROLE_LINK: &str = "stsmemberofrole";
/// On a realm's base entry: the back-link scheme it was brought to.
pub const VERSION_ATTRIBUTE: &str = "stsbacklinkversion";
/// What no client writes and an overwrite carries.
pub const MAINTAINED: [&str; 3] = [GROUP_LINK, ROLE_LINK, VERSION_ATTRIBUTE];

/// The names each role of a realm lists (`u:`, `a:` and `g:` keys,
/// lower-cased) to the DNs of the roles, kept until `ou=roles` changes.
pub(super) type RoleNames = HashMap<String, Vec<String>>;

const ROLE_MEMBERS: [(&str, &str); 3] = [
    ("rolememberuser", "u:"),
    ("rolememberapplication", "a:"),
    ("rolemembergroup", "g:"),
];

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

impl Directory {
    /// A write of `key` told to the journal, and the realm's role names
    /// dropped when it was under `ou=roles`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn touched(&mut self, r: usize, key: &str) {
        let roles = self.roles_dn(r);
        let id = self.realms[r].id.clone();
        if is_under(Some(key), Some(&roles)) {
            self.role_names.remove(&id);
        }
        self.journal.touched(&id, key);
    }

    /// `place()`: an entry's links as it is about to be stored. An
    /// overwrite keeps the entry's own; a create starts with the roles that
    /// already name it.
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
                    let held = entries.iter().find(|(_, e)| {
                        e.first("appidentifier") == Some(id)
                            && is_under(Some(&e.dn), Some(&applications))
                    });
                    held.map(|(key, _)| key.clone())
                });
            if let Some(key) = named {
                add(key);
            }
        }
        let groups: HashSet<String> = trimmed(attributes, "rolemembergroup")
            .map(str::to_lowercase)
            .collect();
        if !groups.is_empty() {
            for (key, e) in &self.realms[r].entries {
                if !self.group_rule(r, &e.dn, &e.attributes).is_empty()
                    && groups.contains(&Self::group_name(e))
                {
                    add(key.clone());
                }
            }
        }
        out
    }

    // The `cn` the group index files a group under, else its DN's,
    // lower-cased.
    fn group_name(e: &Entry) -> String {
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
    fn roles_naming(&mut self, r: usize, stored: &Entry) -> Vec<String> {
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
        if keys.is_empty() {
            return Vec::new();
        }
        let names = self.role_index(r);
        let mut seen = HashSet::new();
        keys.iter()
            .filter_map(|key| names.get(key))
            .flatten()
            .filter(|dn| seen.insert(norm(dn)))
            .cloned()
            .collect()
    }

    // `roleIndex()`: rebuilt when `ou=roles` moved, so a create asks one
    // map rather than walking the roles.
    fn role_index(&mut self, r: usize) -> &RoleNames {
        let id = self.realms[r].id.clone();
        if !self.role_names.contains_key(&id) {
            let mut names = RoleNames::new();
            for e in self.realms[r].entries.values() {
                if !self.is_role_dn(r, &e.dn) {
                    continue;
                }
                for (attribute, prefix) in ROLE_MEMBERS {
                    for name in trimmed(&e.attributes, attribute) {
                        names
                            .entry(format!("{prefix}{}", name.to_lowercase()))
                            .or_default()
                            .push(e.dn.clone());
                    }
                }
            }
            self.role_names.insert(id.clone(), names);
        }
        self.role_names.entry(id).or_default()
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
        let Some(stored) = self.realms[r].entries.get_mut(key) else {
            return;
        };
        if projected(stored) || stored.values(attribute) == next {
            return;
        }
        if next.is_empty() {
            stored.attributes.shift_remove(attribute);
        } else {
            stored.attributes.insert(attribute.to_string(), next);
        }
        self.touched(r, key);
    }
}
