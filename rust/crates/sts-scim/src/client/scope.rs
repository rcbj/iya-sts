// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Who a client is sent, and who it never is.
//!
//! **THE ROSTER DECIDES LAST, AND NOTHING OVERRULES IT.** Somebody who
//! administers the realm, and a group that confers one of this service's
//! roles, are kept out of every client whatever its scope says: an account
//! at a service provider that stands for an administrator here is a way to
//! that administrator. Where the roster cannot be read the answer is
//! [`Kept::NotKnown`], which sends nothing.

use sts_directory::{matching, Attributes, Entry};
use sts_ldap::filter::Filter;

use sts_core::errors::codes;
use sts_core::log::tag;

use super::{Client, Kept, Remote, Roster, Row, What};
use crate::store::{Directory, GroupEntry};

// What a scope filter may not ask about: the answer would tell an
// administrator of the client something of a secret.
const NOT_MATCHED: [&str; 9] = [
    "password",
    "secret",
    "privatekey",
    "credential",
    "backupcodes",
    "totp",
    "history",
    "apppassword",
    "activationtoken",
];

/// The questions, over one realm's directory and roster.
#[derive(Clone, Copy)]
pub struct Scope<'a> {
    pub directory: &'a dyn Directory,
    pub roster: &'a dyn Roster,
}

// A hot path: once per entry of a reconciliation.
/// `uuidOf()`: an entry's id, where it is a UUID.
pub fn uuid_of(entry: &Entry) -> String {
    let value = entry
        .attributes
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("entryuuid"))
        .and_then(|(_, values)| values.first())
        .map_or(String::new(), |v| v.to_lowercase());
    if is_uuid(&value) {
        value
    } else {
        String::new()
    }
}

// A hot path: once per entry of a reconciliation.
/// Whether a text is a UUID in lower case.
pub fn is_uuid(text: &str) -> bool {
    text.len() == 36
        && text.bytes().enumerate().all(|(at, b)| match at {
            8 | 13 | 18 | 23 => b == b'-',
            _ => matches!(b, b'0'..=b'9' | b'a'..=b'f'),
        })
}

// A hot path: once per group of a reconciliation.
/// `groupNameOf()`.
pub fn group_name(group: &GroupEntry) -> String {
    let named =
        |(name, _): &(&String, &Vec<String>)| name.eq_ignore_ascii_case("cn");
    let held = group.entry.attributes.iter().find(named);
    let first = held.and_then(|(_, values)| values.first());
    first.cloned().unwrap_or_default()
}

fn matchable(entry: &Entry) -> Attributes {
    let mut out = Attributes::new();
    for (name, values) in &entry.attributes {
        let lower = name.to_lowercase();
        if !NOT_MATCHED.iter().any(|word| lower.contains(word)) {
            out.insert(lower, values.clone());
        }
    }
    out.insert("entrydn".to_string(), vec![entry.dn.clone()]);
    out
}

impl Scope<'_> {
    fn names_group(&self, list: &[String], dn: &str, cn: &str) -> bool {
        list.iter().map(|one| one.trim()).any(|one| {
            if one.contains('=') {
                self.directory.same_dn(one, dn)
            } else {
                one.to_lowercase() == cn.to_lowercase()
            }
        })
    }

    /// `inScope()`: whether the definition's own scope takes a person. A
    /// filter that cannot be evaluated takes nobody.
    #[tracing::instrument(level = "debug", skip_all, fields(id = c.identifier))]
    pub fn takes(&self, c: &Client, person: &Entry) -> bool {
        match c.scope_mode.as_str() {
            "groups" => self
                .directory
                .groups_of(&person.dn)
                .iter()
                .any(|(dn, cn)| self.names_group(&c.scope_groups, dn, cn)),
            "filter" => {
                let matched = Filter::parse(&c.scope_filter)
                    .map_err(|e| e.to_string())
                    .and_then(|filter| {
                        matching::matches(&filter, &matchable(person))
                            .map_err(|e| e.to_string())
                    });
                matched.unwrap_or_else(|e| {
                    tracing::debug!("Caught in takes(): {e}");
                    tracing::warn!(
                        "{}scim client \"{}\": its scope filter cannot be \
                         evaluated, so nobody is in its scope.",
                        tag(codes::STS_SCIMC_0022),
                        c.identifier
                    );
                    false
                })
            }
            _ => true,
        }
    }

    /// `administratorOf()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn administrator(&self, person: &Entry) -> Option<Kept> {
        let name = self.directory.user_name_of(person);
        let name = if name.is_empty() { &person.dn } else { &name };
        let held = match self.roster.administers(name) {
            Ok(held) => held,
            Err(e) => {
                tracing::debug!("Caught in administrator(): {e}");
                return Some(Kept::NotKnown);
            }
        };
        if held.is_empty() {
            return None;
        }
        let bootstrap = held.iter().any(|r| r == "bootstrap");
        let mut roles: Vec<String> =
            held.into_iter().filter(|r| r != "bootstrap").collect();
        roles.sort();
        Some(if bootstrap {
            Kept::Bootstrap(roles)
        } else {
            Kept::ConsoleRole(roles)
        })
    }

    /// `pushable()`: whether a person is sent, or why not. `Ok(false)` is
    /// that the definition does not take them.
    #[tracing::instrument(level = "debug", skip_all, fields(id = c.identifier))]
    pub fn sends(&self, c: &Client, person: &Entry) -> Result<bool, Kept> {
        if !self.takes(c, person) {
            return Ok(false);
        }
        self.administrator(person).map_or(Ok(true), Err)
    }

    fn role_named_by(&self, names: [&str; 2]) -> Option<Kept> {
        for name in names {
            match self.roster.role_group_of(name) {
                Ok(None) => {}
                Ok(Some(role)) => return Some(Kept::RoleGroup(role)),
                Err(e) => {
                    tracing::debug!("Caught in role_named_by(): {e}");
                    return Some(Kept::NotKnown);
                }
            }
        }
        None
    }

    /// `roleGroupOf()`: the role a group confers.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn role_of(&self, group: &GroupEntry) -> Option<Kept> {
        self.role_named_by([&group_name(group), &group.entry.dn])
    }

    /// `roleOfGroupRow()`: the same for a group that may be gone, by what is
    /// remembered of it.
    #[tracing::instrument(level = "debug", skip_all, fields(uuid = uuid))]
    pub fn role_of_row(
        &self,
        uuid: &str,
        name: &str,
        link: Option<&Remote>,
    ) -> Option<Kept> {
        if let Some(group) = self.directory.group(uuid) {
            return self.role_of(&group);
        }
        let known = link.map_or("", |l| l.name.as_str());
        let name = if known.is_empty() { name } else { known };
        self.role_named_by([name, link.map_or("", |l| l.dn.as_str())])
    }

    /// `membersInScope()`: a group's people who are sent, and whether it is
    /// not known of one.
    #[tracing::instrument(level = "debug", skip_all, fields(id = c.identifier))]
    pub fn members(
        &self,
        c: &Client,
        group: &GroupEntry,
    ) -> (Vec<Entry>, bool) {
        let mut out: Vec<Entry> = Vec::new();
        let mut doubt = false;
        for member in &group.members {
            let Some(person) = self.directory.person(&member.dn) else {
                continue;
            };
            if out.iter().any(|seen| seen.dn == person.dn) {
                continue;
            }
            match self.sends(c, &person) {
                Ok(true) => out.push(person),
                Ok(false) => {}
                Err(kept) => doubt |= kept == Kept::NotKnown,
            }
        }
        (out, doubt)
    }

    /// `groupInScope()`: whether a group is sent, and whether that is not
    /// known.
    #[tracing::instrument(level = "debug", skip_all, fields(id = c.identifier))]
    pub fn sends_group(&self, c: &Client, group: &GroupEntry) -> (bool, bool) {
        if c.group_mode == "none" {
            return (false, false);
        }
        if let Some(kept) = self.role_of(group) {
            return (false, kept == Kept::NotKnown);
        }
        match c.group_mode.as_str() {
            "all" => (true, false),
            "selected" => {
                let name = group_name(group);
                let dn = &group.entry.dn;
                (self.names_group(&c.groups, dn, &name), false)
            }
            _ => {
                let (members, doubt) = self.members(c, group);
                (!members.is_empty(), doubt)
            }
        }
    }

    /// `groupWouldGo()`: whether the definition takes a group, whatever it
    /// confers.
    #[tracing::instrument(level = "debug", skip_all, fields(id = c.identifier))]
    pub fn takes_group(&self, c: &Client, group: &GroupEntry) -> bool {
        match c.group_mode.as_str() {
            "all" => true,
            "selected" => {
                let name = group_name(group);
                self.names_group(&c.groups, &group.entry.dn, &name)
            }
            "member-groups" => group.members.iter().any(|member| {
                self.directory
                    .person(&member.dn)
                    .is_some_and(|person| self.takes(c, &person))
            }),
            _ => false,
        }
    }

    /// `keptOutOf()`: why what a delivery is of is not sent, where the
    /// definition takes it.
    #[tracing::instrument(level = "debug", skip_all, fields(row = row.id()))]
    pub fn kept_out(&self, c: &Client, row: &Row) -> Option<Kept> {
        match row.what {
            What::User => self
                .directory
                .person(&row.uuid)
                .filter(|person| self.takes(c, person))
                .and_then(|person| self.administrator(&person)),
            What::Group if c.group_mode == "none" => None,
            What::Group => self
                .directory
                .group(&row.uuid)
                .and_then(|group| Some((self.role_of(&group)?, group)))
                .filter(|(_, group)| self.takes_group(c, group))
                .map(|(kept, _)| kept),
        }
    }
}
