// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! GUARD 10. WHAT A PROCESS HOLDS OF A REALM GOES WITH THE REALM. A realm
//! made again under a removed one's id is another realm, and a map that
//! still holds the old one's keys, policies or counts gives them to it.
//!
//! So a shared collection a string is the key of says, in the comment above
//! it, what a removal means for it: `// realm: …`. One that says it is
//! `forgotten` is in a file that forgets (`ForgetsRealm`, `on_remove`, or a
//! `forget…` of its own); any other says why nothing of a realm is left in
//! it. A `RealmMap` is purged by its declaration and needs no such line.

#![allow(clippy::unwrap_used)] // tests

use regex::Regex;
use sts_guards::{is_service_code, Workspace};

/// What is wrong in a file, a line for each.
fn unsaid(raw: &str) -> Vec<String> {
    let field = Regex::new(
        r"^\s*(?:pub(?:\([\w:]+\))? )?(\w+): [^=;]*\b(?:Mutex|RwLock)<\(?(?:\w+::)*(?:Hash|BTree|Index)(?:Map|Set)<\(?String\b",
    )
    .unwrap();
    let forgets =
        Regex::new(r"fn forget\w*\(|\.on_remove\(|fn remove\(").unwrap();
    let mut out = Vec::new();
    let mut said: Option<String> = None;
    for (at, line) in raw.lines().enumerate() {
        let trimmed = line.trim_start();
        if line.starts_with("mod tests {") {
            break;
        }
        if let Some(why) = trimmed.strip_prefix("// realm: ") {
            said = Some(why.trim().to_string());
            continue;
        }
        if trimmed.starts_with("//") || trimmed.starts_with("#[") {
            continue;
        }
        if let Some(found) = field.captures(line) {
            let name = &found[1];
            match said.as_deref() {
                None | Some("") => {
                    out.push(format!("{} {name}: nothing is said", at + 1));
                }
                Some(why)
                    if why.starts_with("forgotten")
                        && !forgets.is_match(raw) =>
                {
                    out.push(format!("{} {name}: nothing forgets", at + 1));
                }
                Some(_) => {}
            }
        }
        said = None;
    }
    out
}

#[test]
fn a_shared_collection_says_what_a_realms_removal_means_for_it() {
    let mut found = Vec::new();
    let mut held = 0;
    for f in Workspace::here().sources().unwrap() {
        // The remote PEP is a client of realms and holds none.
        if !is_service_code(&f.rel)
            || f.rel.ends_with("_tests.rs")
            || f.rel.starts_with("bins/xacml-pep/")
        {
            continue;
        }
        held += f.raw.matches("// realm: ").count();
        found.extend(
            unsaid(&f.raw).iter().map(|one| format!("{}:{one}", f.rel)),
        );
    }
    assert!(held > 40, "the scan sees next to nothing: {held}");
    assert!(
        found.is_empty(),
        "say above each, as `// realm: …`, what the removal of a realm means \
         for it:\n  {}",
        found.join("\n  ")
    );
}

#[test]
fn what_is_refused_and_what_is_not() {
    let of = |said: &str, more: &str| {
        unsaid(&format!(
            "struct A {{\n{said}    held: Mutex<HashMap<String, u8>>,\n}}\n{more}"
        ))
        .len()
    };
    assert_eq!(of("", ""), 1);
    assert_eq!(of("    /// By realm.\n", ""), 1);
    assert_eq!(of("    // realm: forgotten with it.\n", ""), 1);
    let forgets = "fn forget_realm(&self) {}\n";
    assert_eq!(of("    // realm: forgotten with it.\n", forgets), 0);
    assert_eq!(of("    // realm: only while one request runs.\n", ""), 0);
    // A line said of the field before is not said of this one.
    let before = "    // realm: x.\n    a: u8,\n";
    assert_eq!(of(before, ""), 1);
    assert_eq!(
        unsaid("struct A { }\n    n: Mutex<HashMap<u64, u8>>,\n").len(),
        0
    );
}
