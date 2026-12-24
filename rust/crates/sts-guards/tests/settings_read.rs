// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! GUARD 10. A SETTING SOMEBODY CAN SET IS READ, OR IS SAID NOT TO BE. The
//! console shows every row of the catalogue, stores what is entered and
//! answers it back; one that nothing reads looks the same and changes
//! nothing, and where it is a limit or a refusal, the service is weaker than
//! its administrator was told.
//!
//! Service code reads a setting by its name (`"oauth2.par"`) or by the
//! constant made of it (`keys::OAUTH2_PAR`, `sts-core/build.rs`). Whatever is
//! named in neither way is on `allow/settings_unread.txt`, whose head says
//! what its kinds mean. A name that is put together is on it too, with the
//! file that does it, and the file is asked whether it still does.
//!
//! **A question of the mode's is one too**: a predicate of `sts-core`'s
//! `mode.rs` that nobody asks is a difference between development and
//! product that is not there. It stands on the list as `mode.<predicate>`.
//! One that a setting's row names is asked wherever that setting is.
//!
//! The reading ends at the name: a setting that is read and then ignored
//! passes.

#![allow(clippy::unwrap_used)] // tests

use std::collections::{BTreeMap, BTreeSet};

use regex::Regex;
use serde_json::Value as Json;
use sts_guards::{is_service_code, listed, ratchet, SourceFile, Workspace};

const LIST: &str = "crates/sts-guards/allow/settings_unread.txt";
const MODE: &str = "crates/sts-core/src/mode.rs";
const KINDS: [&str; 6] = [
    "unchecked",
    "strict",
    "fixed",
    "feature",
    "replaced",
    "shown",
];

/// The constant `sts-core/build.rs` makes of a key.
fn constant(key: &str) -> String {
    let mut out = String::new();
    let mut lower = false;
    for c in key.chars() {
        if c.is_ascii_uppercase() && lower {
            out.push('_');
        }
        out.push(if c.is_ascii_alphanumeric() {
            c.to_ascii_uppercase()
        } else {
            '_'
        });
        lower = c.is_ascii_lowercase() || c.is_ascii_digit();
    }
    out
}

/// Whether the service itself runs a file: not the remote enforcement
/// point, which has settings of its own, nor a module of tests.
fn read_here(file: &SourceFile) -> bool {
    is_service_code(&file.rel)
        && !file.rel.starts_with("bins/xacml-pep/")
        && !file.rel.ends_with("tests.rs")
}

/// The keys of the catalogue that none of the files names.
fn unread(keys: &[String], files: &[SourceFile]) -> Vec<String> {
    let word = Regex::new(r"\b[A-Z][A-Z0-9_]+\b").unwrap();
    let mut named: BTreeSet<&str> = BTreeSet::new();
    for file in files.iter().filter(|f| read_here(f)) {
        named.extend(file.literals.iter().map(|l| l.text.as_str()));
        named.extend(word.find_iter(&file.code).map(|m| m.as_str()));
    }
    let read = |key: &String| {
        named.contains(key.as_str()) || named.contains(&*constant(key))
    };
    keys.iter().filter(|k| !read(k)).cloned().collect()
}

/// The predicates of the mode, `asks_this = "asksThis"`, that neither
/// another file nor a row of the catalogue names.
fn unasked(files: &[SourceFile], rows: &str) -> Vec<String> {
    let told =
        Regex::new(r#"\b([a-z0-9_]+)\s*=\s*"([a-z][A-Za-z0-9]+)",\s*(?:development|product)"#)
            .unwrap();
    let word = Regex::new(r"\b[a-z][a-z0-9_]+\b").unwrap();
    let mut named: BTreeSet<&str> = BTreeSet::new();
    let mut mode = "";
    for file in files.iter().filter(|f| read_here(f)) {
        if file.rel == MODE {
            mode = &file.raw;
            continue;
        }
        named.extend(file.literals.iter().map(|l| l.text.as_str()));
        named.extend(word.find_iter(&file.code).map(|m| m.as_str()));
    }
    told.captures_iter(mode)
        .map(|c| (c.get(1).unwrap().as_str(), c.get(2).unwrap().as_str()))
        .filter(|(function, name)| {
            !named.contains(function)
                && !named.contains(name)
                && !rows.contains(&format!("\"{name}\""))
        })
        .map(|(_, name)| format!("mode.{name}"))
        .collect()
}

/// `*` stands for any part of a name.
fn pattern(text: &str) -> Regex {
    let any = regex::escape(text).replace(r"\*", ".*");
    Regex::new(&format!("^{any}$")).unwrap()
}

#[derive(Default)]
struct List {
    /// Setting by setting, with the section it stands in.
    said: Vec<(String, String)>,
    /// A pattern, the file that puts the name together, and what it holds.
    composed: Vec<(String, String, String)>,
    wrong: Vec<String>,
}

fn parse(text: &str) -> List {
    let mut list = List::default();
    let mut section: Option<(String, Vec<String>)> = None;
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((kind, rest)) =
            line.strip_prefix('[').and_then(|l| l.split_once(']'))
        {
            let parts: Vec<String> =
                rest.split(" | ").map(|p| p.trim().to_string()).collect();
            let wanted = match kind {
                "composed" => 3,
                kind if KINDS.contains(&kind) => 2,
                _ => 0,
            };
            if parts.len() != wanted || parts.iter().any(String::is_empty) {
                list.wrong.push(line.to_string());
            }
            section = Some((kind.to_string(), parts));
            continue;
        }
        match &section {
            Some((kind, parts)) if kind == "composed" && parts.len() == 3 => {
                let (file, holds) = (parts[0].clone(), parts[1].clone());
                list.composed.push((line.to_string(), file, holds));
            }
            Some((kind, _)) if !line.contains('*') => {
                list.said.push((line.to_string(), kind.clone()));
            }
            // A pattern anywhere else would take in a setting nobody read.
            _ => list.wrong.push(line.to_string()),
        }
    }
    list
}

fn catalogue(workspace: &Workspace) -> Vec<String> {
    ["settings.json", "settings_rust.json"]
        .iter()
        .flat_map(|name| {
            let path = format!("crates/sts-core/tables/{name}");
            let text = std::fs::read_to_string(workspace.root().join(path));
            let table: Json = serde_json::from_str(&text.unwrap()).unwrap();
            let rows = table["settings"].as_array().unwrap().clone();
            rows.into_iter()
                .map(|row| row["key"].as_str().unwrap().to_string())
        })
        .collect()
}

#[test]
fn every_setting_is_read_or_said_not_to_be() {
    let workspace = Workspace::here();
    let keys = catalogue(&workspace);
    assert!(keys.len() > 1000, "the catalogue was not read");
    let files = workspace.sources().unwrap();
    let mut unread = unread(&keys, &files);
    let rows = workspace
        .root()
        .join("crates/sts-core/tables/settings.json");
    let rows = std::fs::read_to_string(rows).unwrap();
    unread.extend(unasked(&files, &rows));
    assert!(unread.len() < keys.len() / 2, "the sources were not read");

    let at = |rel: &str| std::fs::read_to_string(workspace.root().join(rel));
    let list = parse(&at(LIST).unwrap());
    let mut stale = Vec::new();
    for (named, file, holds) in &list.composed {
        let one = pattern(named);
        let before = unread.len();
        unread.retain(|key| !one.is_match(key));
        if unread.len() == before {
            stale.push(format!("{named}: no such setting is left"));
        }
        if !at(file).is_ok_and(|text| text.contains(holds.as_str())) {
            stale.push(format!("{named}: {file} no longer holds {holds}"));
        }
    }
    // One that a page names only to show it is not among the unread.
    let (shown, said): (Vec<_>, Vec<_>) =
        list.said.iter().partition(|(_, kind)| kind == "shown");
    for (key, _) in shown {
        if unread.contains(key) || !keys.contains(key) {
            stale.push(format!("{key}: nothing shows it"));
        }
    }
    let said = said.into_iter().map(|(key, _)| key.as_str());
    let (new, gone) = ratchet(unread, said);
    stale.extend(gone);

    let mut kinds: BTreeMap<&str, usize> = BTreeMap::new();
    for (_, kind) in &list.said {
        *kinds.entry(kind).or_default() += 1;
    }
    println!("settings no service code names: {kinds:?}");
    assert!(
        new.is_empty() && stale.is_empty() && list.wrong.is_empty(),
        "Settings that nothing reads and {LIST} does not have, \
         {}\nLines whose setting is read by now, or is no setting: take them \
         off, {}\nLines that are no section and no setting, {}",
        listed(&new),
        listed(&stale),
        listed(&list.wrong)
    );
}

#[test]
fn what_is_a_reading() {
    let keys: Vec<String> = ["a.one", "a.twoS", "a.three", "a.four", "a.five"]
        .map(str::to_string)
        .to_vec();
    let file = |rel: &str, raw: &str| SourceFile::new(rel.into(), raw.into());
    let files = [
        file(
            "crates/x/src/lib.rs",
            "// \"a.three\"\nfn f() { v(\"a.one\"); v(keys::A_TWO_S); \
             v(\"see a.four\"); }\n\
             #[cfg(test)]\nmod t { fn g() { v(\"a.five\"); } }\n",
        ),
        file("crates/x/tests/t.rs", "fn f() { v(\"a.three\"); }"),
        file("crates/x/src/y_tests.rs", "fn f() { v(\"a.three\"); }"),
        file("bins/xacml-pep/src/lib.rs", "fn f() { v(\"a.three\"); }"),
    ];
    assert_eq!(unread(&keys, &files), ["a.three", "a.four", "a.five"]);
}

#[test]
fn what_is_a_question() {
    let file = |rel: &str, raw: &str| SourceFile::new(rel.into(), raw.into());
    let files = [
        file(
            MODE,
            "a_b = \"aB\", product;\nc_d =\n  \"cD\", development;\n\
             e_f = \"eF\", product_unless(X);\n\
             g_h = \"gH\", product;\ni_j = \"iJ\", product;",
        ),
        file("crates/x/src/lib.rs", "fn f() { m.a_b(); may(\"cD\"); }"),
        file("crates/x/src/tests.rs", "fn f() { m.g_h(); m.e_f(); }"),
    ];
    let asked = unasked(&files, "{ \"onlyWhile\": \"gH\" }");
    assert_eq!(asked, ["mode.eF", "mode.iJ"]);
}

#[test]
fn what_the_list_may_say() {
    let list = parse(
        "# a word\n[feature] somebody | later\na.one\n\
         [composed] f.rs | \"a.{}\" | one each\na.*\n",
    );
    assert!(list.wrong.is_empty());
    assert_eq!(list.said, [("a.one".to_string(), "feature".to_string())]);
    assert_eq!(list.composed.len(), 1);
    for wrong in [
        "a.one",
        "[feature] somebody\na.one",
        "[unknown] somebody | later\na.one",
        "[feature] somebody | later\na.*",
        "[composed] f.rs | one each\na.*",
    ] {
        assert!(!parse(wrong).wrong.is_empty(), "{wrong}");
    }
}
