// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A GROUP'S LIST IS THE MEMBERSHIP (#1622): an entry's own `memberOf`
//! grants no group, whatever wrote it; and the index every such lookup
//! uses answers what a walk of the entries answers, through every kind of
//! write.

#![allow(clippy::unwrap_used, clippy::expect_used)] // a test file

use sts_directory::{Directory, Entry, EntryExt, PersonGroups};
use sts_ldap::service_dn::normalize_dn;

const BASE: &str = "dc=example,dc=com";

fn entry(dn: &str, origin: &str, pairs: &[(&str, &[&str])]) -> Entry {
    let mut e = Entry {
        dn: dn.into(),
        origin: Some(origin.into()),
        ..Entry::default()
    };
    for (k, v) in pairs {
        e.attributes
            .insert(k.to_string(), v.iter().map(|s| s.to_string()).collect());
    }
    e
}

fn cns(p: &PersonGroups) -> Vec<(String, Vec<&'static str>)> {
    p.groups
        .iter()
        .map(|g| (g.cn.clone(), g.via.clone()))
        .collect()
}

fn directory() -> Directory {
    let mut d = Directory::new(BASE);
    let dora = format!("uid=dora,ou=users,{BASE}");
    let group = |cn: &str, pairs: &[(&str, &[&str])]| {
        entry(&format!("cn={cn},ou=groups,{BASE}"), "seed", pairs)
    };
    d.restore(
        "default",
        vec![
            entry(
                &dora,
                "import",
                &[
                    ("uid", &["dora"]),
                    ("stspseudonym", &["Dee"]),
                    ("memberof", &["cn=ADMINS,ou=groups,dc=example,dc=com"]),
                ],
            ),
            group("ADMINS", &[("cn", &["ADMINS"])]),
            group("staff", &[("cn", &["staff"]), ("member", &[&dora])]),
            group(
                "both",
                &[
                    (
                        "uniquemember",
                        &["UID=Dora, ou=users, dc=example,dc=com"],
                    ),
                    ("memberuid", &["dora"]),
                ],
            ),
            // Not a group, whatever it lists.
            entry(
                &format!("cn=thing,ou=applications,{BASE}"),
                "seed",
                &[("member", &[&dora])],
            ),
        ],
    );
    d
}

#[test]
fn a_member_of_no_group_backs_grants_nothing() {
    let d = directory();
    for key in ["dora", "DORA", "dee"] {
        assert_eq!(
            cns(&d.groups_of_person(0, key)),
            vec![
                ("both".into(), vec!["uniquemember", "memberuid"]),
                ("staff".into(), vec!["member"]),
            ],
            "{key}"
        );
    }
    // The person's subject and DN are the person.
    let sub = d.subject_for_name("default", "dora");
    assert_eq!(d.groups_of_person(0, &sub).groups.len(), 2);
    // Nobody stored, and still listed: the DN a name would have.
    let nobody = d.groups_of_person(0, "nobody");
    assert!(!nobody.entry_found && nobody.groups.is_empty());
    assert_eq!(nobody.dn, format!("uid=nobody,ou=users,{BASE}"));
}

#[test]
fn a_projections_member_of_is_its_home_cells_word() {
    let mut d = directory();
    d.restore(
        "default",
        vec![entry(
            &format!("uid=away,ou=users,{BASE}"),
            "projection of cell two",
            &[
                ("uid", &["away"]),
                ("memberof", &["cn=ADMINS,ou=groups,dc=example,dc=com"]),
            ],
        )],
    );
    assert_eq!(
        cns(&d.groups_of_person(0, "away")),
        vec![("ADMINS".into(), vec!["memberof"])]
    );
}

// What `existing_user_entry()` was: a walk of every entry.
fn walked(d: &Directory, name: &str) -> Option<String> {
    let wanted = name.trim().to_lowercase();
    let users = normalize_dn(Some(&d.users_dn(0)));
    d.realms()[0]
        .entries
        .iter()
        .find(|(k, e)| {
            k.split_once(',').is_some_and(|(_, p)| p == users)
                && (e
                    .values("uid")
                    .iter()
                    .chain(e.values("stspseudonym"))
                    .any(|v| v.trim().to_lowercase() == wanted)
                    || Directory::username_of_dn(&e.dn).to_lowercase()
                        == wanted)
        })
        .map(|(_, e)| e.dn.clone())
}

#[test]
fn the_index_follows_every_write() {
    let mut d = Directory::new(BASE);
    let dn = |n: usize| format!("uid=p{n},ou=users,{BASE}");
    let ask = |d: &Directory| {
        for n in 0..8 {
            for name in [format!("p{n}"), format!("alias{n}")] {
                assert_eq!(
                    d.existing_user_entry(0, &name).map(|e| e.dn.clone()),
                    walked(d, &name),
                    "{name}"
                );
            }
        }
    };
    for n in 0..6 {
        // Two people answer to `alias1`: the first in the store's order.
        let alias = format!("ALIAS{}", if n == 4 { 1 } else { n });
        d.put_entry(
            0,
            &dn(n),
            &[
                ("uid".into(), vec![format!("p{n}")]),
                ("stsPseudonym".into(), vec![alias]),
            ],
            Some("test"),
            None,
        )
        .unwrap();
        ask(&d);
    }
    assert_eq!(d.existing_user_entry(0, "alias1").unwrap().dn, dn(1));
    // A value taken off, an entry removed, the next holder answers.
    d.put_entry(0, &dn(3), &[("uid".into(), vec!["p3".into()])], None, None)
        .unwrap();
    assert!(d.existing_user_entry(0, "alias3").is_none());
    d.remove_entry(0, &dn(1), "test").unwrap();
    assert_eq!(d.existing_user_entry(0, "alias1").unwrap().dn, dn(4));
    ask(&d);
    // The subject survives an overwrite and dies with the entry.
    let sub = d.subject_for_name("default", "p3");
    assert_eq!(d.name_for_subject("default", &sub), "p3");
    d.remove_entry(0, &dn(3), "test").unwrap();
    assert_eq!(d.name_for_subject("default", &sub), "");
}

// A person's own memberOf, as stored.
fn links(d: &Directory, uid: &str) -> Vec<String> {
    d.get(0, &format!("uid={uid},ou=users,{BASE}"))
        .map(|e| e.values("memberof").to_vec())
        .unwrap_or_default()
}

#[test]
fn a_back_link_is_written_by_the_group_and_by_nobody_else() {
    let mut d = Directory::new(BASE);
    let user = |n: &str| format!("uid={n},ou=users,{BASE}");
    let staff = format!("cn=staff,ou=groups,{BASE}");
    let put = |d: &mut Directory, dn: &str, pairs: &[(&str, &[&str])]| {
        let pairs: Vec<(String, Vec<String>)> = pairs
            .iter()
            .map(|(k, v)| {
                (k.to_string(), v.iter().map(|s| s.to_string()).collect())
            })
            .collect();
        d.put_entry(0, dn, &pairs, Some("test"), None).unwrap();
    };
    put(&mut d, &user("a"), &[("uid", &["a"])]);
    put(
        &mut d,
        &staff,
        &[
            ("cn", &["staff"]),
            ("member", &[&user("a"), &user("late")]),
            ("memberUid", &["b"]),
        ],
    );
    assert_eq!(links(&d, "a"), vec![staff.clone()]);
    // Somebody the group listed before they existed.
    put(&mut d, &user("late"), &[("uid", &["late"])]);
    put(&mut d, &user("b"), &[("uid", &["b"])]);
    assert_eq!(links(&d, "late"), vec![staff.clone()]);
    assert_eq!(links(&d, "b"), vec![staff.clone()]);
    // An entry written back whole cannot say who is in a group.
    put(
        &mut d,
        &user("a"),
        &[("uid", &["a"]), ("memberOf", &["cn=ADMINS,ou=groups,x=y"])],
    );
    assert_eq!(links(&d, "a"), vec![staff.clone()]);
    // Off the list, and the group gone.
    put(
        &mut d,
        &staff,
        &[("cn", &["staff"]), ("member", &[&user("late")])],
    );
    assert!(links(&d, "a").is_empty() && links(&d, "b").is_empty());
    d.remove_entry(0, &staff, "test").unwrap();
    assert!(links(&d, "late").is_empty());
}

/// The repair sets each entry to what the groups and roles say, a page at a
/// time, and on a realm's first run names each `memberOf` value an entry
/// wrote for itself.
#[test]
fn a_repair_makes_the_links_what_the_groups_and_roles_say() {
    let mut d = directory();
    let dora = format!("uid=dora,ou=users,{BASE}");
    let links = |d: &Directory, name: &str| -> Vec<String> {
        d.get(0, &dora).unwrap().values(name).to_vec()
    };
    d.restore(
        "default",
        vec![
            entry(BASE, "seed", &[("dc", &["example"])]),
            entry(
                &format!("cn=reader,ou=roles,{BASE}"),
                "seed",
                &[("cn", &["reader"]), ("rolememberuser", &["dora"])],
            ),
        ],
    );
    assert_eq!(d.links_to_upgrade("default"), Some(true));
    assert_eq!(d.links_to_upgrade("nowhere"), None);
    let walk = |d: &mut Directory, upgrade: bool| {
        let (mut after, mut changed, mut dropped) = (None, 0, Vec::new());
        loop {
            let one = d.repair_links("default", after, 2, upgrade);
            changed += one.changed;
            dropped.extend(one.dropped);
            after = one.next;
            if after.is_none() {
                return (changed, dropped);
            }
        }
    };
    let admins = format!("cn=ADMINS,ou=groups,{BASE}");
    assert_eq!(walk(&mut d, true), (1, vec![(dora.clone(), admins)]));
    d.links_upgraded("default");
    assert_eq!(d.links_to_upgrade("default"), Some(false));
    let staff = format!("cn=staff,ou=groups,{BASE}");
    let both = format!("cn=both,ou=groups,{BASE}");
    assert_eq!(links(&d, "memberof"), [staff, both]);
    assert_eq!(
        links(&d, "stsmemberofrole"),
        [format!("cn=reader,ou=roles,{BASE}")]
    );
    assert_eq!(walk(&mut d, false), (0, Vec::new()));
}
