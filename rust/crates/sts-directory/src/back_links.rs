// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE BACK LINKS (`ldap/back_links.ts`, #1622): a member's `memberOf`,
//! derived from the groups and from nothing else. A group's `member`,
//! `uniqueMember` or `memberUid` is the membership; `memberOf` is where a
//! client looks for it on the person, written here in the same change that
//! writes the group, and refused from every client in every mode
//! (`STS-LDAP-0076`).
//!
//! An entry overwritten whole keeps the links it had, whatever the caller
//! handed in: a register that writes an entry back is not saying who is in
//! a group. A PROJECTION's links are its home cell's and are not touched.
//!
//! **NOT HERE**: the role links (`stsMemberOfRole`) are carried and not
//! maintained, and the repair (`ldap.back-link-repair`), whose first run in
//! a realm drops the values no group backs, is Node's still. Neither
//! decides anything: no lookup reads a link as a membership
//! ([`Directory::groups_of_person`]).

use std::collections::HashSet;

use sts_ldap::service_dn::normalize_dn;

use crate::directory::Directory;
use crate::entry::{Entry, EntryExt};

const GROUP_LINK: &str = "memberof";

/// `BackLinks.MAINTAINED`: what this service writes and a client may not.
pub const MAINTAINED: [&str; 3] =
    [GROUP_LINK, "stsmemberofrole", "stsbacklinkversion"];

fn projected(entry: &Entry) -> bool {
    entry
        .origin
        .as_deref()
        .unwrap_or("")
        .starts_with("projection")
}

// `union()`: the values with the new ones added, a DN once.
fn with_added(have: &[String], add: &[String]) -> Vec<String> {
    let mut out = have.to_vec();
    let mut seen: HashSet<String> =
        have.iter().map(|v| normalize_dn(Some(v))).collect();
    for value in add {
        if seen.insert(normalize_dn(Some(value))) {
            out.push(value.clone());
        }
    }
    out
}

impl Directory {
    /// `place()`: the links of an entry about to be stored whole. A
    /// hot path (every entry of a seed): no span of its own.
    pub(crate) fn place_back_links(
        &self,
        r: usize,
        stored: &mut Entry,
        previous: Option<&Entry>,
    ) {
        if let Some(previous) = previous {
            for name in MAINTAINED {
                let kept = previous.values(name).to_vec();
                if kept.is_empty() {
                    stored.attributes.shift_remove(name);
                } else {
                    stored.attributes.insert(name.to_string(), kept);
                }
            }
            return;
        }
        if projected(stored) {
            return;
        }
        let key = normalize_dn(Some(&stored.dn));
        let listing: Vec<String> = self
            .member_rows(r, &key)
            .into_iter()
            .filter(|(group, _, _)| *group != key)
            .map(|(_, group, _)| group.dn.clone())
            .collect();
        if !listing.is_empty() {
            let links = with_added(stored.values(GROUP_LINK), &listing);
            stored.attributes.insert(GROUP_LINK.to_string(), links);
        }
    }

    // `memberKeysOf()`, of an entry that is a group.
    fn members_listed(&self, r: usize, entry: Option<&Entry>) -> Vec<String> {
        let Some(e) = entry
            .filter(|e| !self.group_rule(r, &e.dn, &e.attributes).is_empty())
        else {
            return Vec::new();
        };
        let users = self.users_dn(r);
        let mut seen = HashSet::new();
        ["member", "uniquemember"]
            .into_iter()
            .flat_map(|a| e.values(a))
            .map(|v| normalize_dn(Some(v)))
            .chain(
                e.values("memberuid")
                    .iter()
                    .map(|v| normalize_dn(Some(&format!("uid={v},{users}")))),
            )
            .filter(|k| seen.insert(k.clone()))
            .collect()
    }

    /// `groupWritten()`: a group's write followed onto its members — one it
    /// no longer lists loses the group, a new one gains it, and on a rename
    /// each one's value moves to the new DN. An entry that is no group
    /// before or after changes nothing.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn follow_group(
        &mut self,
        r: usize,
        before: Option<&Entry>,
        after: Option<&Entry>,
    ) {
        let was = self.members_listed(r, before);
        let now = self.members_listed(r, after);
        if was.is_empty() && now.is_empty() {
            return;
        }
        let key_of = |e: Option<&Entry>| e.map(|e| normalize_dn(Some(&e.dn)));
        let old_key = key_of(before).or_else(|| key_of(after));
        let new_key = key_of(after).or_else(|| key_of(before));
        let renamed = old_key != new_key;
        let listed_before: HashSet<&String> = was.iter().collect();
        let listed_now: HashSet<&String> = now.iter().collect();
        for key in was.iter().chain(&now) {
            let stays = listed_before.contains(key) && listed_now.contains(key);
            if (stays && !renamed)
                || Some(key) == old_key.as_ref()
                || Some(key) == new_key.as_ref()
            {
                continue;
            }
            let add = after
                .filter(|_| listed_now.contains(key))
                .map(|e| e.dn.as_str());
            self.relink(r, key, old_key.as_deref(), add);
        }
    }

    // `edit()`: one member's `memberOf`, a group taken off and one put on.
    fn relink(
        &mut self,
        r: usize,
        member: &str,
        remove: Option<&str>,
        add: Option<&str>,
    ) {
        let Some(stored) = self.get(r, member).filter(|e| !projected(e)) else {
            return;
        };
        let have = stored.values(GROUP_LINK);
        let kept: Vec<String> = have
            .iter()
            .filter(|v| {
                let key = normalize_dn(Some(v));
                Some(key.as_str()) != remove
                    || add.is_some_and(|a| normalize_dn(Some(a)) == key)
            })
            .cloned()
            .collect();
        let add: Vec<String> = add.into_iter().map(str::to_string).collect();
        let next = with_added(&kept, &add);
        if next == have {
            return;
        }
        self.write_link(r, member, GROUP_LINK, next);
    }
}
