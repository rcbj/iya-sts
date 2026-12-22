// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What the vector tests share: the file, its rows, and a count of what
//! disagreed so one run names every difference.

#![allow(clippy::unwrap_used, dead_code)] // a test file; not all use it all

use serde_json::Value as Json;

pub mod world;

pub fn vectors() -> Option<Json> {
    let Some(dir) = std::env::var_os("STS_CRYPTO_VECTORS") else {
        eprintln!("STS_CRYPTO_VECTORS is not set; no SPIFFE vectors");
        return None;
    };
    let file = std::path::Path::new(&dir).join("spiffe-node.json");
    if !file.exists() {
        eprintln!("{} is missing; no SPIFFE vectors", file.display());
        return None;
    }
    Some(serde_json::from_str(&std::fs::read_to_string(file).unwrap()).unwrap())
}

pub fn rows(v: &Json) -> &[Json] {
    v.as_array().unwrap()
}

pub fn s(v: &Json) -> &str {
    v.as_str().unwrap()
}

pub fn strings(v: &Json) -> Vec<&str> {
    rows(v).iter().map(s).collect()
}

pub struct Tally {
    what: &'static str,
    checked: usize,
    wrong: Vec<String>,
}

impl Tally {
    pub fn new(what: &'static str) -> Tally {
        Tally {
            what,
            checked: 0,
            wrong: Vec::new(),
        }
    }

    pub fn same(&mut self, name: &str, rust: &Json, node: &Json) {
        self.checked += 1;
        if rust != node {
            self.wrong
                .push(format!("{name}\n  Rust {rust}\n  Node {node}"));
        }
    }

    pub fn finish(self, at_least: usize) {
        eprintln!(
            "{}: {} checks, {} disagree",
            self.what,
            self.checked,
            self.wrong.len()
        );
        let first = &self.wrong[..self.wrong.len().min(12)];
        assert!(self.wrong.is_empty(), "{}", first.join("\n"));
        assert!(self.checked >= at_least, "only {}", self.checked);
    }
}
