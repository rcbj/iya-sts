// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT A WRITE COSTS DOES NOT GROW WITH THE NUMBER OF PEOPLE (#444): a
//! create, a membership written, an owner moved, a partner's link asked
//! for and a delete, each timed over a small directory and one twenty
//! times its size. And the indexes behind that answer what a walk of the
//! entries answers, through every kind of write.

#![allow(clippy::unwrap_used)] // tests

use std::hint::black_box;
use std::sync::Arc;
use std::time::Instant;

use sts_directory::entries::{web_origin_of, Field};
use sts_directory::ports::{DirectoryAuthority, Roles};
use sts_directory::{Directory, Entry, EntryExt, Operation, Request};
use sts_ldap::service_dn::{is_under, normalize_dn};

const BASE: &str = "dc=example,dc=com";
const SMALL: usize = 1_000;
const LARGE: usize = 20_000;
const TIMED: usize = 40;

/// Whoever is bound holds every console role.
struct Everyone;

impl DirectoryAuthority for Everyone {
    fn roles_of(&self, _key: &str, _realm: &str) -> Roles {
        Roles {
            read: true,
            write: true,
            security: true,
            ..Roles::default()
        }
    }
}

fn person(name: &str) -> String {
    format!("uid={name},ou=users,{BASE}")
}

fn pairs(list: &[(&str, &[&str])]) -> Vec<(String, Vec<String>)> {
    list.iter()
        .map(|(k, v)| {
            (k.to_string(), v.iter().map(|s| s.to_string()).collect())
        })
        .collect()
}

fn stored(dn: String, list: &[(&str, &[&str])]) -> Entry {
    Entry {
        dn,
        attributes: pairs(list).into_iter().collect(),
        ..Entry::default()
    }
}

/// `people` people, each linked to a partner and one in ten in a group of
/// ten, and a few roles.
fn directory(people: usize) -> Directory {
    let mut d = Directory::new(BASE).with_authority(Arc::new(Everyone));
    let mut rows = vec![
        stored(BASE.into(), &[("dc", &["example"])]),
        stored(format!("ou=users,{BASE}"), &[("ou", &["users"])]),
        stored(format!("ou=groups,{BASE}"), &[("ou", &["groups"])]),
        stored(format!("ou=roles,{BASE}"), &[("ou", &["roles"])]),
    ];
    for n in 0..people {
        let name = format!("p{n}");
        rows.push(stored(
            person(&name),
            &[
                ("objectclass", &["top", "person", "inetOrgPerson"]),
                ("uid", &[&name]),
                ("cn", &[&name]),
                ("sn", &[&name]),
                ("federationlink", &[&format!("partner {name}")]),
            ],
        ));
    }
    for n in 0..people / 100 {
        let members: Vec<String> = (0..10)
            .map(|m| person(&format!("p{}", n * 10 + m)))
            .collect();
        let held: Vec<&str> = members.iter().map(String::as_str).collect();
        let cn = format!("g{n}");
        rows.push(stored(
            format!("cn={cn},ou=groups,{BASE}"),
            &[
                ("objectclass", &["top", "groupOfNames"]),
                ("cn", &[&cn]),
                ("member", &held),
                ("owner", &[&person(&cn.replace('g', "p"))]),
            ],
        ));
    }
    for n in 0..5 {
        let cn = format!("role{n}");
        rows.push(stored(
            format!("cn={cn},ou=roles,{BASE}"),
            &[("cn", &[&cn]), ("rolememberuser", &["p1"])],
        ));
    }
    d.restore("default", rows);
    d
}

/// The median time of one step, in nanoseconds.
fn median(mut step: impl FnMut(usize)) -> u128 {
    let mut took: Vec<u128> = (0..TIMED)
        .map(|n| {
            let at = Instant::now();
            step(n);
            at.elapsed().as_nanos()
        })
        .collect();
    took.sort_unstable();
    took[TIMED / 2]
}

fn costs(people: usize) -> Vec<(&'static str, u128)> {
    let mut d = directory(people);
    let new = |n: usize| format!("new{n}");
    let mut out = Vec::new();
    out.push((
        "a create",
        median(|n| {
            let name = new(n);
            assert!(d.existing_user_entry(0, &name).is_none());
            d.put_entry(
                0,
                &person(&name),
                &pairs(&[
                    ("uid", &[&name]),
                    ("cn", &[&name]),
                    ("sn", &[&name]),
                    ("mail", &[&format!("{name}@example.com")]),
                    ("federationLink", &[&format!("partner {name}")]),
                ]),
                Some("test"),
                None,
            )
            .unwrap();
        }),
    ));
    out.push((
        "a membership write",
        median(|n| {
            d.put_entry(
                0,
                &format!("cn=g{},ou=groups,{BASE}", n % 10),
                &pairs(&[
                    ("cn", &[&format!("g{}", n % 10)]),
                    ("member", &[&person(&new(n)), &person("p3")]),
                    ("owner", &[&person("p5")]),
                ]),
                Some("test"),
                None,
            )
            .unwrap();
        }),
    ));
    out.push((
        "a person's groups",
        median(|n| {
            black_box(d.groups_of_person(0, &new(n)));
        }),
    ));
    out.push((
        "a partner's link",
        median(|n| {
            let held = d.people_linked(0, &format!("partner p{n}"));
            assert_eq!(held.len(), 1);
        }),
    ));
    out.push((
        "an owner moved",
        median(|n| {
            let (from, to) = (n % 2, (n + 1) % 2);
            black_box(d.rewrite_owner_references(
                0,
                &person(&format!("p{}", 5 + from)),
                &person(&format!("p{}", 5 + to)),
                "a test",
            ));
        }),
    ));
    out.push((
        "a delete",
        median(|n| {
            // Near the front of the directory's order, with nine tenths of
            // it behind, and past the people in a group: how many those
            // are differs between the two sizes.
            let name = person(&format!("p{}", people / 10 + n));
            assert!(!d.has_children(0, &name));
            let done = d.perform(&Request {
                dn: name,
                bound_dn: person("p1"),
                encrypted: true,
                operation: Operation::Delete,
            });
            assert_eq!(done.error, None);
        }),
    ));
    out
}

#[test]
fn a_write_costs_the_same_however_many_people_there_are() {
    // A machine under load slows one run and not the other, so the best of
    // three is compared.
    let mut worst = Vec::new();
    for _ in 0..3 {
        let (small, large) = (costs(SMALL), costs(LARGE));
        worst = small
            .iter()
            .zip(&large)
            .filter(|((_, s), (_, l))| *l > s.max(&20_000) * 4)
            .map(|((what, s), (_, l))| format!("{what}: {s} ns, {l} ns"))
            .collect();
        println!("{small:?}\n{large:?}");
        if worst.is_empty() {
            return;
        }
    }
    panic!("{LARGE} people cost more than {SMALL}: {worst:?}");
}

/// Every question an index answers, asked of the entries.
fn holds_what_a_walk_holds(d: &Directory) {
    let all = || d.realms()[0].entries.values();
    for e in all() {
        let children =
            all().any(|o| o.dn != e.dn && is_under(Some(&o.dn), Some(&e.dn)));
        assert_eq!(d.has_children(0, &e.dn), children, "{}", e.dn);
    }
    for link in ["one", "two", "ONE"] {
        let walked: Vec<&str> = all()
            .filter(|e| {
                d.is_person_dn(0, &e.dn)
                    && e.values("federationlink").iter().any(|v| v == link)
            })
            .map(|e| e.dn.as_str())
            .collect();
        let asked: Vec<&str> = d
            .people_linked(0, link)
            .iter()
            .map(|e| e.dn.as_str())
            .collect();
        assert_eq!(asked, walked, "{link}");
    }
    let roles = format!("ou=roles,{BASE}");
    let walked: Vec<&str> = all()
        .filter(|e| {
            normalize_dn(Some(&e.dn)) != roles
                && is_under(Some(&e.dn), Some(&roles))
        })
        .map(|e| e.dn.as_str())
        .collect();
    let asked: Vec<&str> = d
        .in_container(0, "roles")
        .iter()
        .map(|e| e.dn.as_str())
        .collect();
    assert_eq!(asked, walked);
}

#[test]
fn the_indexes_follow_every_write() {
    let mut d = Directory::new(BASE).with_authority(Arc::new(Everyone));
    holds_what_a_walk_holds(&d);
    let put = |d: &mut Directory, dn: &str, list: &[(&str, &[&str])]| {
        d.put_entry(0, dn, &pairs(list), Some("test"), None)
            .unwrap();
        holds_what_a_walk_holds(d);
    };
    // A child before the container it is in, and the container after.
    let role = |n: &str| format!("cn={n},ou=roles,{BASE}");
    put(&mut d, &role("reader"), &[("cn", &["reader"])]);
    put(&mut d, &format!("OU=Roles, {BASE}"), &[("ou", &["roles"])]);
    put(&mut d, &role("writer"), &[("cn", &["writer"])]);
    put(
        &mut d,
        &format!("cn=in,{}", role("reader")),
        &[("cn", &["in"])],
    );
    for (who, link) in [("a", "one"), ("b", "two"), ("c", "one")] {
        put(
            &mut d,
            &person(who),
            &[("uid", &[who]), ("federationLink", &[link])],
        );
    }
    // Not a person, whatever it is linked to.
    put(&mut d, &role("linked"), &[("federationLink", &["one"])]);
    // Moved, taken off, and gone.
    put(
        &mut d,
        &person("a"),
        &[("uid", &["a"]), ("federationLink", &["two"])],
    );
    put(&mut d, &person("b"), &[("uid", &["b"])]);
    for dn in [person("c"), format!("cn=in,{}", role("reader"))] {
        d.remove_entry(0, &dn, "test").unwrap();
        holds_what_a_walk_holds(&d);
    }
    d.forget("default", &normalize_dn(Some(&role("writer"))));
    holds_what_a_walk_holds(&d);
    // Renamed: the old name holds nothing.
    let done = d.perform(&Request {
        dn: person("a"),
        bound_dn: person("a"),
        encrypted: true,
        operation: Operation::ModifyDn {
            new_rdn: "uid=z".into(),
            new_superior: String::new(),
            delete_old_rdn: true,
        },
    });
    assert_eq!(done.error, None);
    holds_what_a_walk_holds(&d);
    assert_eq!(d.people_linked(0, "two")[0].dn, person("z"));
}

/// The web origins of the applications' redirect URIs, from the index and
/// from every entry.
fn origins(d: &Directory) -> Vec<String> {
    let mut walked: Vec<String> = d
        .in_container(0, "applications")
        .into_iter()
        .flat_map(|e| e.values("oauthredirecturi"))
        .map(|uri| web_origin_of(uri))
        .filter(|origin| !origin.is_empty())
        .collect();
    walked.sort();
    walked.dedup();
    let filed = d.application_values(0, Field::RedirectOrigin);
    assert_eq!(filed, walked);
    filed
}

/// The OP iframe asks for them at every load, whatever the number of
/// applications.
#[test]
fn the_origins_of_the_redirect_uris_follow_every_write() {
    let mut d = Directory::new(BASE).with_authority(Arc::new(Everyone));
    assert!(origins(&d).is_empty());
    let app = |n: &str| format!("cn={n},ou=applications,{BASE}");
    let put = |d: &mut Directory, dn: &str, uris: &[&str]| {
        let list = [("cn", &["x"][..]), ("oauthRedirectUri", uris)];
        d.put_entry(0, dn, &pairs(&list), Some("test"), None)
            .unwrap();
        origins(d)
    };
    let one = ["https://a.example/cb", "https://a.example:443/other"];
    assert_eq!(put(&mut d, &app("one"), &one), ["https://a.example"]);
    // Neither has a web origin.
    let none = ["com.example.app:/cb", "no address"];
    assert_eq!(put(&mut d, &app("two"), &none), ["https://a.example"]);
    let two = ["http://localhost:3000/cb", "https://a.example/cb"];
    let both = ["http://localhost:3000", "https://a.example"];
    assert_eq!(put(&mut d, &app("two"), &two), both);
    // Not an application, whatever it lists.
    let role = format!("cn=x,ou=roles,{BASE}");
    assert_eq!(put(&mut d, &role, &["https://role.example/cb"]), both);
    d.remove_entry(0, &app("one"), "test").unwrap();
    assert_eq!(origins(&d), both);
    let left = put(&mut d, &app("two"), &["http://localhost:3000/cb"]);
    assert_eq!(left, ["http://localhost:3000"]);
    d.remove_entry(0, &app("two"), "test").unwrap();
    assert!(origins(&d).is_empty());
}
