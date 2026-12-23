// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE LAST SECURITY ADMINISTRATOR OF A REALM IS NEVER REMOVED (#3072),
//! whichever door writes the group or deletes the person, and a removal
//! that leaves one is made inside a claim on the roster it was decided on.
//! And the member values a group write adds that name nothing.

#![allow(clippy::unwrap_used)] // tests

use std::collections::HashMap;
use std::sync::Arc;

use serde_json::json;
use sts_core::errors::codes;
use sts_core::settings::Settings;
use sts_directory::ports::{DirectoryAuthority, Roles};
use sts_directory::{
    Change, Directory, Entry, LdapError, Operation, Request, RosterClaim,
};

const BASE: &str = "dc=example,dc=com";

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

fn roster() -> String {
    format!("cn=keepers,ou=groups,{BASE}")
}

/// The realm's group is `keepers`; `dora` and `emil` are in it, one by DN
/// and one by `memberUid`, with somebody who is not here.
fn directory() -> Directory {
    let settings = Settings::new(
        json!({ "admin": { "securityGroup": "keepers" } }),
        HashMap::new(),
    );
    let mut d = Directory::new(BASE)
        .with_settings(Arc::new(settings))
        .with_authority(Arc::new(Everyone));
    let mut rows = vec![
        (BASE.to_string(), pairs(&[("dc", &["example"])])),
        (format!("ou=users,{BASE}"), pairs(&[("ou", &["users"])])),
        (format!("ou=groups,{BASE}"), pairs(&[("ou", &["groups"])])),
        (
            roster(),
            pairs(&[
                ("cn", &["keepers"]),
                ("member", &[&person("dora"), &person("gone")]),
                ("memberuid", &["emil"]),
            ]),
        ),
    ];
    for who in ["dora", "emil", "opal"] {
        rows.push((
            person(who),
            pairs(&[("uid", &[who]), ("cn", &[who]), ("sn", &[who])]),
        ));
    }
    d.restore(
        "default",
        rows.into_iter()
            .map(|(dn, list)| Entry {
                dn,
                attributes: list.into_iter().collect(),
                ..Entry::default()
            })
            .collect(),
    );
    d
}

fn put(d: &mut Directory, list: &[(&str, &[&str])]) -> Result<(), LdapError> {
    d.put_entry(0, &roster(), &pairs(list), None, None)
        .map(|_| ())
}

fn ask(d: &mut Directory, dn: &str, operation: Operation) -> Option<LdapError> {
    d.perform(&Request {
        dn: dn.into(),
        bound_dn: person("opal"),
        encrypted: true,
        operation,
    })
    .error
}

#[test]
fn the_last_holder_stays_at_every_door() {
    let mut d = directory();
    let was = d.get(0, &roster()).cloned();
    // Emptied, and left to somebody who is not here.
    for list in [
        &[("cn", &["keepers"] as &[&str])] as &[(&str, &[&str])],
        &[("cn", &["keepers"]), ("member", &[&person("gone")])],
    ] {
        let refused = put(&mut d, list).unwrap_err();
        assert_eq!(refused.code, Some(codes::STS_ADMIN_1135));
        assert_eq!(refused.name, "ConstraintViolationError");
    }
    let clear = |attribute: &str| Change {
        operation: "delete".into(),
        attribute: attribute.into(),
        values: Vec::new(),
    };
    let refused = ask(
        &mut d,
        &roster(),
        Operation::Modify {
            changes: vec![clear("member"), clear("memberUid")],
        },
    );
    assert_eq!(refused.unwrap().code, Some(codes::STS_ADMIN_1135));
    let refused = ask(&mut d, &roster(), Operation::Delete);
    assert_eq!(refused.unwrap().code, Some(codes::STS_ADMIN_1135));
    assert_eq!(d.get(0, &roster()).cloned(), was);

    // Two hold it, so one may go; then the other may not.
    assert_eq!(d.roster_person_refusal(0, &person("dora")), None);
    assert_eq!(ask(&mut d, &person("dora"), Operation::Delete), None);
    let refused = ask(&mut d, &person("emil"), Operation::Delete);
    assert_eq!(refused.unwrap().code, Some(codes::STS_ADMIN_1135));
    assert!(d.get(0, &person("emil")).is_some());
    // Somebody else, and another group, are nobody's business.
    assert_eq!(ask(&mut d, &person("opal"), Operation::Delete), None);
}

#[test]
fn a_removal_that_leaves_one_is_made_inside_the_claim() {
    let mut d = directory();
    let only_dora: &[(&str, &[&str])] =
        &[("cn", &["keepers"]), ("member", &[&person("dora")])];
    let refused = put(&mut d, only_dora).unwrap_err();
    assert_eq!(refused.code, Some(codes::STS_ADMIN_1136));
    let stored = d.get(0, &roster()).unwrap().attributes.clone();
    let after = pairs(only_dora).into_iter().collect();
    let asked = d.roster_refusal(0, &roster(), &stored, &after).unwrap();
    assert_eq!(asked.reason(), "security-roster-claim");
    let key = asked.claim_key.unwrap();
    // Node's state key: the realm, then each holder's DN, sorted.
    assert_eq!(
        key,
        format!("default\n{}\n{}", person("dora"), person("emil"))
    );
    {
        let _claim = RosterClaim::hold("default\nanother roster");
        assert!(put(&mut d, only_dora).is_err());
    }
    // Another thread's claim is not this one's.
    let held = key.clone();
    std::thread::spawn(move || drop(RosterClaim::hold(&held)))
        .join()
        .unwrap();
    assert!(put(&mut d, only_dora).is_err());
    let claim = RosterClaim::hold(&key);
    put(&mut d, only_dora).unwrap();
    // The claim is on the state it named, and lets go of nothing more.
    let refused = put(&mut d, &[("cn", &["keepers"])]).unwrap_err();
    assert_eq!(refused.code, Some(codes::STS_ADMIN_1135));
    drop(claim);
    // One more is not a removal.
    let both = [person("dora"), person("opal")];
    put(
        &mut d,
        &[("cn", &["keepers"]), ("member", &[&both[0], &both[1]])],
    )
    .unwrap();
}

#[test]
fn the_values_a_write_adds_that_name_nothing_are_listed() {
    let d = directory();
    let stored = &d.get(0, &roster()).unwrap().attributes;
    let after = pairs(&[
        (
            "member",
            &[&person("gone"), &person("opal"), "uid=x,ou=users"],
        ),
        ("memberUid", &["emil", " nobody "]),
    ]);
    // `gone` was listed before the write and is not this write's.
    assert_eq!(
        d.members_naming_nothing(0, Some(stored), &after),
        ["uid=x,ou=users", "nobody"]
    );
    assert_eq!(
        d.members_naming_nothing(0, None, &after),
        [person("gone").as_str(), "uid=x,ou=users", "nobody"]
    );
}
