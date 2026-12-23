// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE INVENTED PERSON AND THE TYPED-ATTRIBUTE CHECK, HELD TO NODE (#444,
//! phase 5, the `apis5` slice).
//!
//! `tests/tools/people-vectors.js` records `vcClaims.personaFor(name)` for
//! names of every shape and `personEditor.checkCreateValues(name, values)`
//! for the values a create may carry (`people-node.json`); each is answered
//! here by `sts_registers::persona` and must be Node's, member for member.
//!
//! With `STS_WRITE_VECTORS=1` the test writes `people-rust.json` — Rust's
//! personas for names of its OWN choosing and its checks — which
//! `tests/rust_crypto_vectors.js` holds to Node (`checkRust()`).
//!
//! The directory is `STS_CRYPTO_VECTORS`, never committed; unset, the test
//! says so and passes.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use serde_json::{json, Value};
use sts_registers::persona::{
    check_create_values, plain_identity_key, Persona,
};

fn vectors() -> Option<(std::path::PathBuf, Value)> {
    let dir = std::env::var("STS_CRYPTO_VECTORS").ok()?;
    let path = std::path::Path::new(&dir).join("people-node.json");
    let text = std::fs::read_to_string(&path).ok()?;
    Some((
        std::path::PathBuf::from(dir),
        serde_json::from_str(&text).ok()?,
    ))
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array()
        .map(|l| {
            l.iter()
                .map(|x| x.as_str().unwrap_or("").to_string())
                .collect()
        })
        .unwrap_or_default()
}

#[test]
fn a_persona_is_drawn_as_node_draws_it() {
    // Seeded by the name, so one name is one person: the same twice.
    assert_eq!(Persona::for_name("alice"), Persona::for_name("alice"));
    assert_ne!(Persona::for_name("alice"), Persona::for_name("bob"));
    assert_eq!(Persona::for_name("")["username"], json!("somebody"));
    assert_eq!(plain_identity_key(" ann@EXAMPLE.COM "), "ann");
    assert_eq!(plain_identity_key("uid=a,ou=users"), "uid=a,ou=users");
}

#[test]
fn the_funnel_draws_the_same_five_facts() {
    for name in ["alice", "bob", "e2e.ann", "MiXeD.Case", "ünïcode", ""] {
        let whole = Persona::for_name(&plain_identity_key(name));
        let five = sts_directory::funnel::persona_for(name, &|_| None);
        assert_eq!(whole["given"], json!(five.given), "{name}");
        assert_eq!(whole["family"], json!(five.family), "{name}");
        assert_eq!(whole["display"], json!(five.display), "{name}");
        assert_eq!(whole["email"], json!(five.email), "{name}");
    }
}

/// A date of the right number of bytes that is no text of digits is refused
/// as any other, and never cut inside a character.
#[test]
fn a_date_of_other_characters_is_refused() {
    for value in ["199\u{e9}0101", "\u{20ac}\u{20ac}01", "199\u{e9}-1-01"] {
        let checked =
            check_create_values("schacDateOfBirth", &[value.to_string()], &[]);
        let checked = checked.unwrap();
        assert_eq!(checked["reason"]["key"], "format.date", "{value}");
    }
}

#[test]
fn people_match_node() {
    let Some((dir, v)) = vectors() else {
        eprintln!("STS_CRYPTO_VECTORS is not set: people-node.json skipped");
        return;
    };
    let mut bad = Vec::new();
    for one in v["personas"].as_array().unwrap() {
        let name = one["name"].as_str().unwrap();
        let rust = Persona::for_name(&plain_identity_key(name));
        if rust != one["persona"] {
            bad.push(format!(
                "persona for {name:?}: Rust {rust}, Node {}",
                one["persona"]
            ));
        }
    }
    for one in v["checks"].as_array().unwrap() {
        let name = one["name"].as_str().unwrap();
        let values = strings(&one["values"]);
        let rust =
            check_create_values(name, &values, &[]).unwrap_or(Value::Null);
        if rust != one["checked"] {
            bad.push(format!(
                "check of {name} {values:?}: Rust {rust}, Node {}",
                one["checked"]
            ));
        }
    }
    assert!(
        bad.is_empty(),
        "{} difference(s):\n{}",
        bad.len(),
        bad.join("\n")
    );
    if std::env::var("STS_WRITE_VECTORS").is_ok_and(|w| w == "1") {
        // Names Node's builder did not ask, so Node checks Rust's draw and
        // not its own echo.
        let names = [
            "dave",
            "erin",
            "frank.smith",
            "grace-7",
            "HEIDI",
            "ivan.ivanov.42",
            "judy",
            "mallory",
            "oscar",
            "peggy",
        ];
        let personas: Vec<Value> = names
            .iter()
            .map(|n| json!({ "name": n,
                             "persona": Persona::for_name(&plain_identity_key(n)) }))
            .collect();
        let checks: Vec<Value> = [
            ("c", vec!["DK"]),
            ("c", vec!["dk"]),
            ("schacDateOfBirth", vec!["2000-02-29"]),
            ("schacDateOfBirth", vec!["1900-02-29"]),
            ("mail", vec!["x@y.z"]),
            ("givenName", vec!["A", "B"]),
            ("labeledURI", vec!["http://example.org/ x"]),
        ]
        .iter()
        .map(|(name, values)| {
            let values: Vec<String> =
                values.iter().map(|s| s.to_string()).collect();
            json!({ "name": name, "values": values,
                    "checked": check_create_values(name, &values, &[]) })
        })
        .collect();
        std::fs::write(
            dir.join("people-rust.json"),
            serde_json::to_string_pretty(
                &json!({ "personas": personas, "checks": checks }),
            )
            .unwrap(),
        )
        .unwrap();
    }
}

/// A realm's own attribute (#396) is held to its syntax and its number of
/// values, and one this service defines keeps its own row whatever a realm
/// says of it.
#[test]
fn a_realms_own_attributes_are_held_to_their_syntax() {
    use sts_registers::persona::{person_attributes_from, EditableRow};
    let base = "dc=example,dc=com";
    let mut tree = sts_directory::Directory::new(base);
    let own = [
        ("badgeNo", "integer", "TRUE"),
        ("locker", "string", "FALSE"),
        ("lives", "", ""),
        ("c", "string", "FALSE"),
    ];
    for (name, syntax, single) in own {
        let mut pairs = vec![("cn".to_string(), vec![name.to_string()])];
        for (k, v) in [
            ("stsAttributeSyntax", syntax),
            ("stsAttributeSingleValued", single),
        ] {
            if !v.is_empty() {
                pairs.push((k.to_string(), vec![v.to_string()]));
            }
        }
        let dn = format!("cn={name},ou=attributeDefinitions,{base}");
        tree.put_entry(0, &dn, &pairs, None, None).unwrap();
    }
    let rows = EditableRow::of_realm(&tree, 0);
    let ask = |name: &str, values: &[&str]| {
        let values: Vec<String> =
            values.iter().map(|v| v.to_string()).collect();
        check_create_values(name, &values, &rows).unwrap()
    };
    assert_eq!(
        ask("BADGENO", &["42"]),
        json!({"name": "badgeNo", "values": ["42"]})
    );
    assert_eq!(
        ask("badgeNo", &["forty"])["error"],
        "The value for badgeNo is not a whole number, such as 42 or -7."
    );
    assert_eq!(
        ask("badgeNo", &["1", "2"])["error"],
        "badgeNo holds one value, and 2 were given."
    );
    assert_eq!(ask("locker", &["a", "A", "b"])["values"], json!(["a", "b"]));
    assert_eq!(ask("lives", &["x", "y"])["reason"]["key"], "several");
    assert_eq!(ask("c", &["dk"])["values"], json!(["DK"]));
    assert!(check_create_values("badgeNo", &["42".into()], &[]).is_none());
    let given = json!({ "badgeNo": "7", "locker": ["l1", "l2"] });
    assert_eq!(
        person_attributes_from(&given, &rows).unwrap(),
        [
            ("badgeNo".to_string(), vec!["7".to_string()]),
            ("locker".to_string(), vec!["l1".into(), "l2".into()]),
        ]
    );
    assert!(person_attributes_from(&given, &[]).is_err());
}
