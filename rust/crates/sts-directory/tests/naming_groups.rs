// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The index a partner's group name is looked up by: who names a group that
//! is given something for being it, and what has a name of its own that is
//! not its first.

#![allow(clippy::unwrap_used)] // a test file

use sts_directory::entries::Field;
use sts_directory::{Directory, Entry};

const BASE: &str = "dc=example,dc=com";

fn entry(dn: &str, pairs: &[(&str, &[&str])]) -> Entry {
    let mut one = Entry {
        dn: dn.into(),
        origin: Some("seed".into()),
        ..Entry::default()
    };
    for (name, values) in pairs {
        let values = values.iter().map(|v| v.to_string()).collect();
        one.attributes.insert(name.to_string(), values);
    }
    one
}

fn found(tree: &Directory, field: Field, value: &str) -> Vec<String> {
    let entries = &tree.realms()[0].entries;
    let all = entries.holding(field, value).into_iter();
    all.map(|(_, one)| one.dn.clone()).collect()
}

#[test]
fn whoever_names_a_group_is_found_by_its_name_or_dn() {
    let mut tree = Directory::new(BASE);
    let account = format!("uid=batch,ou=users,{BASE}");
    let owned = format!("cn=owned,ou=groups,{BASE}");
    let two = format!("cn=first,ou=groups,{BASE}");
    let person = [("uid", &["batch"][..]), ("description", &["ops"][..])];
    let mut service = person.to_vec();
    service.push(("stsserviceaccountowner", &[" Ops "]));
    tree.restore(
        "default",
        vec![
            entry(&account, &service),
            entry(
                &owned,
                &[
                    ("cn", &["owned"]),
                    ("owner", &["CN=Admins, OU=Groups, DC=Example, DC=Com"]),
                ],
            ),
            entry(&two, &[("cn", &["first", "Second"])]),
        ],
    );
    let admins = format!("cn=admins,ou=groups,{BASE}");
    let by = Field::GrantingGroup;
    assert_eq!(found(&tree, by, "ops"), [account.as_str()]);
    assert_eq!(found(&tree, by, &admins), [owned]);
    assert!(found(&tree, by, "owned").is_empty());
    assert_eq!(found(&tree, Field::CommonName, "first"), [two.as_str()]);
    assert_eq!(found(&tree, Field::OtherCommonName, "second"), [two]);
    assert!(found(&tree, Field::OtherCommonName, "first").is_empty());

    // An owner who is let go is not found any more.
    tree.restore("default", vec![entry(&account, &person)]);
    assert!(found(&tree, by, "ops").is_empty());
}
