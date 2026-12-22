// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A CHANGE TO A PROTECTED FIELD NEEDS ADMIN WRITE (#2971): who may change
//! a group's members or a person's name at a door that states its
//! principal, and what is no change at all. The LDAP half is held to Node
//! by `node_vectors.rs`.

#![allow(clippy::unwrap_used)] // tests

use sts_core::errors::codes;
use sts_directory::{Directory, Grant, ProtectedFields, WritePrincipal};

const BASE: &str = "dc=example,dc=com";

fn pairs(list: &[(&str, &[&str])]) -> Vec<(String, Vec<String>)> {
    list.iter()
        .map(|(k, v)| {
            (k.to_string(), v.iter().map(|s| s.to_string()).collect())
        })
        .collect()
}

fn dn(name: &str) -> String {
    format!("uid={name},ou=users,{BASE}")
}

fn group() -> String {
    format!("cn=staff,ou=groups,{BASE}")
}

/// Two people and a group of one, written with no principal: the service's
/// own writes.
fn directory() -> Directory {
    let mut d = Directory::new(BASE);
    for ou in ["users", "groups"] {
        d.put_entry(
            0,
            &format!("ou={ou},{BASE}"),
            &pairs(&[("ou", &[ou])]),
            None,
            None,
        )
        .unwrap();
    }
    for who in ["dora", "emil"] {
        d.put_entry(
            0,
            &dn(who),
            &pairs(&[("uid", &[who]), ("cn", &[who]), ("sn", &[who])]),
            None,
            None,
        )
        .unwrap();
    }
    members(&mut d, &["dora"]).unwrap();
    d
}

fn members(
    d: &mut Directory,
    who: &[&str],
) -> Result<String, sts_directory::LdapError> {
    let held: Vec<String> = who.iter().map(|w| dn(w)).collect();
    d.put_entry(
        0,
        &group(),
        &[
            ("cn".into(), vec!["staff".into()]),
            ("member".into(), held),
            ("description".into(), vec![format!("{}", who.len())]),
        ],
        None,
        None,
    )
}

fn joe(grants: Vec<Grant>) -> WritePrincipal {
    WritePrincipal {
        who: "joe".into(),
        admin_write: false,
        grants,
    }
}

#[test]
fn a_member_is_added_only_with_admin_write() {
    let mut d = directory();
    let writing = ProtectedFields::enter(joe(Vec::new()));
    let refused = members(&mut d, &["dora", "emil"]).unwrap_err();
    assert_eq!(refused.code, Some(codes::STS_LDAP_0308));
    assert_eq!(
        refused.message,
        format!(
            "\"joe\" may not change member on {}: it is a protected field, \
             which only a principal holding ADMIN_WRITE in this realm (or a \
             token carrying admin:write) may update. Creating an entry is \
             not this rule.",
            group()
        )
    );
    assert_eq!(writing.refused().unwrap().fields, ["member"]);
    drop(writing);
    let key = sts_ldap::service_dn::normalize_dn(Some(&group()));
    let held =
        |d: &Directory| d.get(0, &key).unwrap().attributes["member"].len();
    assert_eq!(held(&d), 1, "nothing was stored");

    let _writing = ProtectedFields::enter(WritePrincipal {
        who: "ada".into(),
        admin_write: true,
        grants: Vec::new(),
    });
    members(&mut d, &["dora", "emil"]).unwrap();
    assert_eq!(held(&d), 2);
}

#[test]
fn what_is_not_a_change_is_not_refused() {
    let mut d = directory();
    let writing = ProtectedFields::enter(joe(Vec::new()));
    // The member written back in another case, with a space after a comma.
    d.put_entry(
        0,
        &group(),
        &pairs(&[
            ("cn", &["Staff"]),
            ("member", &["UID=dora, ou=users, dc=example, dc=com"]),
            ("description", &["new"]),
        ]),
        None,
        None,
    )
    .unwrap();
    // A create is the door's own rule.
    d.put_entry(0, &dn("fay"), &pairs(&[("uid", &["fay"])]), None, None)
        .unwrap();
    assert_eq!(writing.refused(), None);
    // A deleted person leaves their groups as the directory's own act.
    d.remove_entry(0, &dn("dora"), "a test").unwrap();
    let key = sts_ldap::service_dn::normalize_dn(Some(&group()));
    let member = d.get(0, &key).unwrap().attributes.get("member").cloned();
    assert!(member.unwrap_or_default().is_empty());
}

#[test]
fn a_grant_covers_its_entry_and_its_fields_only() {
    let mut d = directory();
    let _writing = ProtectedFields::enter(joe(vec![Grant::new(
        &group().to_uppercase(),
        &["member"],
    )]));
    members(&mut d, &["emil"]).unwrap();
    // The same entry, another protected field.
    let renamed = d.put_entry(
        0,
        &group(),
        &pairs(&[("cn", &["other"]), ("member", &[&dn("emil")])]),
        None,
        None,
    );
    assert_eq!(renamed.unwrap_err().code, Some(codes::STS_LDAP_0308));
    // Another entry.
    let named = d.put_entry(
        0,
        &dn("dora"),
        &pairs(&[("uid", &["dora"]), ("cn", &["D"]), ("sn", &["dora"])]),
        None,
        None,
    );
    assert_eq!(named.unwrap_err().code, Some(codes::STS_LDAP_0308));
}

#[test]
fn a_name_may_hold_an_escaped_comma() {
    let of = |dn: &str| ProtectedFields::names_for(dn);
    assert!(of("cn=a\\,b,ou=groups,dc=x").contains(&"member".to_string()));
    assert!(of("uid=a,ou=users,dc=x").contains(&"sn".to_string()));
    assert!(!of("uid=a,ou=users,dc=x").contains(&"member".to_string()));
}

/// The name the door's own code made is not the caller's change; a value
/// replaced, and any other field, still is.
#[test]
fn a_field_the_door_fills_first_is_nobodys_change() {
    let mut d = directory();
    let write = |d: &mut Directory, cn: &str, sn: &str| {
        d.put_entry(
            0,
            &dn("dora"),
            &pairs(&[("uid", &["dora"]), ("cn", &[cn]), ("sn", &[sn])]),
            None,
            None,
        )
    };
    d.put_entry(
        0,
        &dn("dora"),
        &pairs(&[("uid", &["dora"]), ("sn", &["Doe"])]),
        None,
        None,
    )
    .unwrap();
    let _joe = ProtectedFields::enter(joe(Vec::new()));
    let refused = write(&mut d, "Dora Doe", "Doe").unwrap_err();
    assert_eq!(refused.code, Some(codes::STS_LDAP_0308));
    {
        let _filled = ProtectedFields::filling(&["CN"]);
        // Another field changed in the same write is still asked.
        assert!(write(&mut d, "Dora Doe", "Roe").is_err());
        write(&mut d, "Dora Doe", "Doe").unwrap();
        // It holds a value now, so a second one is a change.
        assert!(write(&mut d, "Dora Roe", "Doe").is_err());
    }
    assert!(write(&mut d, "Dora Roe", "Doe").is_err());
}
