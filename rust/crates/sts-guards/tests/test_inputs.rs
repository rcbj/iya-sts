// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! GUARD. A TEST WITHOUT WHAT IT COMPARES WITH DOES NOT PASS UNSEEN.
//!
//! A test that needs a database asks `sts_guards::databases` where it is:
//! one that reads the variable itself passes in a run that was to prove the
//! store and had no address, as every one of them did until it was noticed.
//!
//! And a test against Node's answers needs the file they are in, which is
//! never committed. With `STS_TEST_REQUIRE_VECTORS=1` this fails where one
//! that any test names is not in `STS_CRYPTO_VECTORS`: here, once, and not
//! in each of the fifty tests that pass without theirs. So a run that is to
//! compare has this crate in it.

#![allow(clippy::unwrap_used)] // a test file

use std::collections::BTreeSet;
use std::path::Path;

use regex::Regex;
use sts_guards::Workspace;

const THE_ONE: &str = "crates/sts-guards/src/databases.rs";
const THIS: &str = "crates/sts-guards/tests/test_inputs.rs";

#[test]
fn no_test_reads_the_address_of_a_database_itself() {
    let here = Workspace::here();
    let mut found = Vec::new();
    let mut read = 0;
    for rel in here.files().unwrap() {
        if !rel.ends_with(".rs") || rel == THE_ONE || rel == THIS {
            continue;
        }
        read += 1;
        let text = std::fs::read_to_string(here.root().join(&rel)).unwrap();
        for (n, line) in text.lines().enumerate() {
            let quoted = line.contains("\"STS_TEST_");
            if quoted && !line.trim_start().starts_with("//") {
                found.push(format!("{rel}:{}: {}", n + 1, line.trim()));
            }
        }
    }
    assert!(read > 300, "the scan reads the tests too: {read}");
    assert!(
        found.is_empty(),
        "ask sts_guards::databases::Database for its address():\n{}",
        found.join("\n")
    );
}

/// The crates' tests share one database of each engine, and a data key one of
/// them leaves there stops every later start that has another key-encryption
/// key. So there is one, spelled as text, as bytes, or taken from `support`.
#[test]
fn a_test_on_a_shared_database_has_the_one_key_encryption_key() {
    let keyed = Regex::new(r"KEK_FILE|kekFile|DataKeys::durable").unwrap();
    let the_one = Regex::new(
        r#""ab"\.repeat\(32\)|"(ab){32}"|0xab_u8; 32|kek_file\(\)|interop-kek"#,
    )
    .unwrap();
    let another = Regex::new(r#"repeat\(32\)|random_bytes\(32\)"#).unwrap();
    let here = Workspace::here();
    let (mut found, mut read) = (Vec::new(), 0);
    for rel in here.files().unwrap() {
        let test = rel.starts_with("crates/") && rel.contains("/tests/");
        if !test || !rel.ends_with(".rs") || rel == THIS {
            continue;
        }
        let text = std::fs::read_to_string(here.root().join(&rel)).unwrap();
        if !text.contains("Database::") || !keyed.is_match(&text) {
            continue;
        }
        read += 1;
        if !the_one.is_match(&text) {
            found.push(format!("{rel}: names no key-encryption key we know"));
        }
        for (n, line) in text.lines().enumerate() {
            if another.is_match(line) && !the_one.is_match(line) {
                found.push(format!("{rel}:{}: {}", n + 1, line.trim()));
            }
        }
    }
    assert!(read >= 5, "the scan finds them: {read}");
    assert!(
        found.is_empty(),
        "one key-encryption key for a shared database, \"ab\" 32 times:\n{}",
        found.join("\n")
    );
}

#[test]
fn every_file_of_nodes_answers_is_there() {
    let named = Regex::new(r#""([\w.-]+-node\.json)""#).unwrap();
    let here = Workspace::here();
    let mut wanted = BTreeSet::new();
    for rel in here.files().unwrap() {
        if !rel.ends_with(".rs") {
            continue;
        }
        let text = std::fs::read_to_string(here.root().join(&rel)).unwrap();
        if text.contains("STS_CRYPTO_VECTORS") {
            let names = named.captures_iter(&text);
            wanted.extend(names.map(|one| (one[1].to_string(), rel.clone())));
        }
    }
    assert!(wanted.len() > 50, "the scan finds them: {}", wanted.len());
    if std::env::var("STS_TEST_REQUIRE_VECTORS").as_deref() != Ok("1") {
        eprintln!("STS_TEST_REQUIRE_VECTORS is not 1: not checked");
        return;
    }
    let dir = std::env::var("STS_CRYPTO_VECTORS").unwrap_or_default();
    assert!(!dir.is_empty(), "STS_CRYPTO_VECTORS is not set");
    let missing: Vec<String> = wanted
        .iter()
        .filter(|(name, _)| !Path::new(&dir).join(name).is_file())
        .map(|(name, by)| format!("{name}, for {by}"))
        .collect();
    assert!(missing.is_empty(), "not in {dir}:\n{}", missing.join("\n"));
}
