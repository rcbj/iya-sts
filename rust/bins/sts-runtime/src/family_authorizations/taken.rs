// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT A WRITE OF THE DIRECTORY TOOK FROM WHOM
//! (`noteMembershipNarrowed()`, `noteRoleNarrowed()`, `notePolicyWrite()`
//! and `notePersonAttributesWrite()`). Read off the entry as it was and as
//! it is and off nothing else: this is asked where the entry is written, and
//! the writer holds the directory.
//!
//! An entry renamed is one gone and one new, so its members lose the old
//! name, as in Node. An entry that is new takes nothing from anybody.

use std::collections::HashSet;

use sts_ldap::service_dn::normalize_dn;
use sts_oauth::token_index::role_key;
use sts_store::live_directory::EntryWrite;
use sts_store::model::StoredEntry;

use super::units::{Carried, Holds, Unit};

/// One change, as its writer leaves it to be worked on.
#[derive(Clone, Debug, Default, PartialEq)]
pub(super) struct Taken {
    pub change: &'static str,
    pub target: String,
    pub why: String,
    pub units: Vec<Unit>,
    /// The groups whose roles go with them.
    pub through: Vec<String>,
    /// Every token of the realm is decided again.
    pub everybody: bool,
    /// The names of a person's attributes that changed.
    pub attributes: Vec<String>,
}

/// `POLICY_DECIDING_ATTRIBUTES`.
const DECIDING: [&str; 5] = [
    "xacmlpolicydocument",
    "xacmlenabled",
    "xacmlisroot",
    "xacmlapplication",
    "xacmlrole",
];

fn values<'a>(entry: Option<&'a StoredEntry>, name: &str) -> Vec<&'a str> {
    let held = entry.and_then(|e| {
        let mut all = e.attributes.iter();
        all.find(|(held, _)| held.eq_ignore_ascii_case(name))
    });
    let held = held
        .map(|(_, values)| values.as_slice())
        .unwrap_or_default();
    held.iter()
        .map(|one| one.trim())
        .filter(|v| !v.is_empty())
        .collect()
}

fn lowered(list: &[&str]) -> HashSet<String> {
    list.iter().map(|one| one.to_lowercase()).collect()
}

/// The members a group entry names, as DNs.
// A hot path (every write of the directory): no span.
pub(super) fn members(entry: Option<&StoredEntry>, users: &str) -> Vec<String> {
    let mut out: Vec<String> = ["member", "uniquemember"]
        .iter()
        .flat_map(|name| values(entry, name))
        .map(|dn| normalize_dn(Some(dn)))
        .collect();
    let named = values(entry, "memberuid").into_iter();
    out.extend(named.map(|uid| {
        normalize_dn(Some(&format!("uid={},{users}", uid.to_lowercase())))
    }));
    out
}

/// The changes of one step, in a realm whose base DN this is.
// A hot path (every write of the directory): no span.
pub(super) fn taken(
    writes: &[EntryWrite],
    base: &str,
    access_policy: &str,
) -> Vec<Taken> {
    let base = base.to_lowercase();
    let under =
        |ou: &str, key: &str| key.ends_with(&format!(",ou={ou},{base}"));
    let mut out = Vec::new();
    for one in writes {
        let (was, now) = (one.before.as_deref(), one.after.as_deref());
        if under("policies", &one.key) {
            out.extend(policy(&one.key, was, now, access_policy));
            continue;
        }
        // New: it takes nothing.
        let Some(before) = was else {
            continue;
        };
        if under("roles", &one.key) {
            out.extend(role(before, now));
        } else if under("users", &one.key) {
            out.extend(now.and_then(|now| person(before, now)));
        } else {
            out.extend(group(before, now, &format!("ou=users,{base}")));
        }
    }
    out
}

/// `noteMembershipNarrowed()`: who left a group loses its name, its DN and
/// the roles that name it.
fn group(
    was: &StoredEntry,
    now: Option<&StoredEntry>,
    users: &str,
) -> Option<Taken> {
    let had = members(Some(was), users);
    if had.is_empty() {
        return None;
    }
    let has: HashSet<String> = members(now, users).into_iter().collect();
    let names = |of| values(of, "cn");
    let mut groups: Vec<String> = names(Some(was))
        .iter()
        .chain([&was.dn.as_str()])
        .map(|one| one.to_lowercase())
        .collect();
    groups.push(normalize_dn(Some(&was.dn)));
    groups.dedup();
    let carried = Carried {
        groups,
        ..Carried::default()
    };
    let units: Vec<Unit> = had
        .iter()
        .filter(|dn| !has.contains(*dn))
        .map(|dn| Unit::person_at(dn, &carried))
        .collect();
    let through = names(Some(was)).into_iter().chain(names(now));
    (!units.is_empty()).then(|| Taken {
        change: "group",
        target: was.dn.clone(),
        why: format!("{} member(s) left the group {}", units.len(), was.dn),
        through: through.map(str::to_string).collect(),
        units,
        ..Taken::default()
    })
}

/// `noteRoleNarrowed()`: a role deleted or renamed takes its name and its
/// permissions from every holder, a permission taken off it takes that
/// alone, and otherwise whoever was taken off it loses the role.
fn role(was: &StoredEntry, now: Option<&StoredEntry>) -> Option<Taken> {
    let name = |of| values(of, "cn").first().copied().unwrap_or("");
    let (old, new) = (name(Some(was)), name(now));
    let is_gone = now.is_none() || old.to_lowercase() != new.to_lowercase();
    let had = values(Some(was), "rolepermission");
    let kept = lowered(&values(now, "rolepermission"));
    let withdrawn: Vec<String> = had
        .iter()
        .filter(|one| !is_gone && !kept.contains(&one.to_lowercase()))
        .map(|one| one.to_string())
        .collect();
    let is_wide = is_gone || !withdrawn.is_empty();
    let lost = |attribute: &str| -> Vec<String> {
        let after = values(now, attribute);
        let to = lowered(&after);
        let mut all = values(Some(was), attribute);
        if is_wide {
            all.extend(after);
        }
        let mut seen = HashSet::new();
        all.into_iter()
            .filter(|one| {
                let key = one.to_lowercase();
                (is_wide || !to.contains(&key)) && seen.insert(key)
            })
            .map(str::to_string)
            .collect()
    };
    let role = [old, new, &was.dn].into_iter().find(|one| !one.is_empty());
    let role = role.unwrap_or_default().to_string();
    let carried = if withdrawn.is_empty() {
        Carried {
            roles: vec![role.clone()],
            scopes: had.iter().map(|one| one.to_string()).collect(),
            ..Carried::default()
        }
    } else {
        Carried {
            scopes: withdrawn.clone(),
            ..Carried::default()
        }
    };
    let mut units = Vec::new();
    for person in lost("rolememberuser") {
        units.push(Unit {
            person: person.clone(),
            // Found as the role names it, which may be a DN.
            dn: person,
            carried: carried.clone(),
            ..Unit::default()
        });
    }
    for group in lost("rolemembergroup") {
        units.push(Unit {
            group,
            carried: carried.clone(),
            ..Unit::default()
        });
    }
    for (attribute, holder) in [
        ("rolememberapplication", Holds::Own),
        ("roleconferredby", Holds::People),
    ] {
        let clients = lost(attribute).into_iter();
        units
            .extend(clients.map(|one| Unit::of_client(&one, holder, &carried)));
    }
    let what = if is_gone {
        "was deleted or renamed"
    } else if withdrawn.is_empty() {
        "lost members"
    } else {
        "lost a permission"
    };
    (!units.is_empty()).then(|| Taken {
        change: "role",
        why: format!("the role \"{role}\" {what}"),
        target: role,
        units,
        ..Taken::default()
    })
}

/// `notePolicyWrite()` and `policyChanged()`: the tokens a policy governs
/// are decided again. A role's policy governs the tokens that carry the
/// role, an application's those with a detail of a type it declares, and one
/// of the realm all of them.
fn policy(
    key: &str,
    was: Option<&StoredEntry>,
    now: Option<&StoredEntry>,
    access_policy: &str,
) -> Option<Taken> {
    let moved = DECIDING
        .iter()
        .any(|name| values(was, name) != values(now, name));
    let first = |name: &str| {
        let mut all = values(now, name);
        all.extend(values(was, name));
        all.first().map(|one| one.to_string()).unwrap_or_default()
    };
    let name = match first("cn") {
        cn if cn.is_empty() => key.to_string(),
        cn => cn,
    };
    // A route's policy and the one of who may administer decide no token.
    if !moved || !first("xacmlpeproute").is_empty() || name == access_policy {
        return None;
    }
    let (role, application) = (first("xacmlrole"), first("xacmlapplication"));
    let of = if !role.is_empty() {
        Some(Unit::filed(vec![role_key(&role)]))
    } else if !application.is_empty() {
        Some(Unit {
            declares: application,
            redecide: true,
            ..Unit::default()
        })
    } else {
        None
    };
    Some(Taken {
        change: "policy-changed",
        why: match of {
            Some(_) => format!("the policy \"{name}\" changed"),
            None => format!("the realm policy \"{name}\" changed"),
        },
        target: name,
        everybody: of.is_none(),
        units: of.into_iter().collect(),
        ..Taken::default()
    })
}

/// `personAttributesChanged()`, before it is asked whether any policy reads
/// what changed.
fn person(was: &StoredEntry, now: &StoredEntry) -> Option<Taken> {
    let of = |entry: &StoredEntry, name: &str| {
        let mut all: Vec<String> = values(Some(entry), name)
            .into_iter()
            .map(str::to_string)
            .collect();
        all.sort();
        all
    };
    let names: HashSet<String> = was
        .attributes
        .keys()
        .chain(now.attributes.keys())
        .map(|name| name.to_lowercase())
        .collect();
    let mut attributes: Vec<String> = names
        .into_iter()
        .filter(|name| of(was, name) != of(now, name))
        .collect();
    attributes.sort();
    let unit = Unit {
        redecide: true,
        ..Unit::person_at(&now.dn, &Carried::default())
    };
    (!attributes.is_empty()).then(|| Taken {
        change: "attribute-changed",
        target: unit.person.clone(),
        units: vec![unit],
        attributes,
        ..Taken::default()
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::sync::Arc;

    use super::*;

    const BASE: &str = "dc=a,dc=example";

    fn entry(dn: &str, held: &[(&str, &[&str])]) -> Option<StoredEntry> {
        Some(StoredEntry {
            dn: format!("{dn},{BASE}"),
            attributes: held
                .iter()
                .map(|(name, values)| {
                    let values = values.iter().map(|v| v.to_string());
                    (name.to_string(), values.collect())
                })
                .collect(),
            origin: None,
            created_at: None,
            modified_at: None,
        })
    }

    fn step(was: Option<StoredEntry>, now: Option<StoredEntry>) -> Vec<Taken> {
        let of = was.as_ref().or(now.as_ref()).unwrap();
        let write = EntryWrite {
            key: normalize_dn(Some(&of.dn)),
            before: was.map(Arc::new),
            after: now.map(Arc::new),
        };
        taken(&[write], BASE, "access-control")
    }

    fn people(taken: &Taken) -> Vec<&str> {
        taken
            .units
            .iter()
            .map(|unit| unit.person.as_str())
            .collect()
    }

    #[test]
    fn who_left_a_group_loses_its_name_and_nobody_else_does() {
        let of = |all: &[&str]| {
            let held = [("cn", &["Readers"][..]), ("member", all)];
            entry("cn=Readers,ou=groups", &held)
        };
        let dora = "uid=dora,ou=users,dc=a,dc=example";
        let hank = "uid=hank,ou=users,dc=a,dc=example";
        assert!(step(None, of(&[dora])).is_empty(), "a new group");
        assert!(step(of(&[dora]), of(&[dora, hank])).is_empty());
        let one = step(of(&[dora, hank]), of(&[hank])).remove(0);
        assert_eq!(people(&one), ["dora"]);
        let dn = "cn=readers,ou=groups,dc=a,dc=example";
        assert_eq!(one.units[0].carried.groups, ["readers", dn]);
        assert!(one.through.contains(&"Readers".to_string()));
        assert_eq!(people(&step(of(&[dora, hank]), None)[0]).len(), 2);
    }

    #[test]
    fn a_role_takes_what_it_lost() {
        let of = |name: &str, users: &[&str], permissions: &[&str]| {
            let held = [
                ("cn", &[name][..]),
                ("roleMemberUser", users),
                ("roleConferredBy", &["till"][..]),
                ("rolePermission", permissions),
            ];
            entry("cn=staff,ou=roles", &held)
        };
        let was = of("Staff", &["dora", "hank"], &["a", "b"]);
        let one = step(was.clone(), of("Staff", &["hank"], &["a", "b"]));
        assert_eq!(people(&one[0]), ["dora"]);
        assert_eq!(one[0].units[0].carried.roles, ["Staff"]);
        assert_eq!(one[0].units[0].carried.scopes, ["a", "b"]);
        // A permission: from everybody, and no more than it.
        let one = step(was.clone(), of("Staff", &["dora", "hank"], &["b"]));
        assert_eq!(people(&one[0]), ["dora", "hank", ""]);
        assert_eq!(one[0].units[2].client, "till");
        assert!(one[0].units[0].carried.roles.is_empty());
        assert_eq!(one[0].units[0].carried.scopes, ["a"]);
        // Another name.
        let one = step(was.clone(), of("Crew", &["dora", "hank"], &["a"]));
        assert_eq!(one[0].units.len(), 3);
        assert_eq!(one[0].units[0].carried.roles, ["Staff"]);
        assert!(step(was.clone(), was).is_empty());
    }

    #[test]
    fn a_policy_governs_the_tokens_it_decides() {
        let of = |more: &[(&str, &[&str])], document: &str| {
            let mut held = vec![("cn", &["p"][..])];
            held.extend(more);
            let document = [document];
            held.push(("xacmlPolicyDocument", &document));
            entry("cn=p,ou=policies", &held)
        };
        let changed = |more: &[(&str, &[&str])]| {
            step(of(more, "one"), of(more, "two")).pop()
        };
        assert!(step(of(&[], "one"), of(&[], "one")).is_empty());
        assert!(changed(&[("xacmlPepRoute", &["/x"])]).is_none());
        assert!(changed(&[]).unwrap().everybody);
        let role = changed(&[("xacmlRole", &["Staff"])]).unwrap();
        assert_eq!(role.units[0].index, ["r:staff"]);
        assert!(role.units[0].redecide && !role.everybody);
        let of_an_application = changed(&[("xacmlApplication", &["till"])]);
        assert_eq!(of_an_application.unwrap().units[0].declares, "till");
    }

    #[test]
    fn a_person_is_told_of_by_what_changed() {
        let of = |mail: &str| {
            entry(
                "uid=dora,ou=users",
                &[("uid", &["dora"]), ("mail", &[mail])],
            )
        };
        let one = step(of("a@a.example"), of("b@a.example")).remove(0);
        assert_eq!(one.attributes, ["mail"]);
        assert_eq!(people(&one), ["dora"]);
        assert!(step(of("a@a.example"), of("a@a.example")).is_empty());
        assert!(step(of("a@a.example"), None).is_empty(), "deleted");
    }
}
