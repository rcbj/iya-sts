// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The vectors, and the repository they were recorded over.

#![allow(dead_code)] // each test file uses a part of it

use std::sync::Mutex;

use serde_json::{json, Map, Value as Json};
use sts_pap::admin::Applications;
use sts_pdp::ports::{
    Asked, Environment, Information, Journal, OwnedObject, PolicyDirectory,
    Registers, StoredPolicy,
};

pub const REALM: &str = "default";

type Object = Map<String, Json>;

pub fn vectors() -> Option<Json> {
    let Ok(dir) = std::env::var("STS_CRYPTO_VECTORS") else {
        eprintln!("STS_CRYPTO_VECTORS is unset; nothing compared");
        return None;
    };
    let path = std::path::Path::new(&dir).join("xacml-admin-node.json");
    let text = std::fs::read(&path)
        .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    Some(serde_json::from_slice(&text).unwrap())
}

pub fn list(of: &Json) -> &[Json] {
    of.as_array().unwrap()
}

/// A string, or what JavaScript makes one of.
pub fn s(of: &Json) -> String {
    match of {
        Json::String(text) => text.clone(),
        Json::Null => String::new(),
        other => other.to_string(),
    }
}

/// Differences are gathered, so one run shows them all.
#[derive(Default)]
pub struct Differences {
    found: Vec<String>,
    compared: usize,
}

impl Differences {
    pub fn check(&mut self, what: &str, ours: &Json, nodes: &Json) {
        self.compared += 1;
        if same(ours, nodes) {
            return;
        }
        let what: String = what.chars().take(400).collect();
        let (at, a, b) = first_difference("", ours, nodes);
        self.found
            .push(format!("{what}\n  at {at}\n  ours {a}\n  node {b}"));
    }

    pub fn done(self, least: usize) {
        let first: Vec<_> = self.found.iter().take(15).cloned().collect();
        assert!(
            self.found.is_empty(),
            "{} of {} differ:\n{}",
            self.found.len(),
            self.compared,
            first.join("\n")
        );
        assert!(self.compared >= least, "only {} compared", self.compared);
        println!("{} compared", self.compared);
    }
}

// The XML parser's own words, which are not Node's: that a document does not
// load is compared, and why it does not is left out.
fn is_parser_talk(ours: &str, nodes: &str) -> bool {
    ours.contains("The document is not well-formed XML")
        && nodes.contains("unclosed xml tag")
}

fn same(a: &Json, b: &Json) -> bool {
    match (a, b) {
        (Json::String(x), Json::String(y)) => x == y || is_parser_talk(x, y),
        (Json::Array(x), Json::Array(y)) => {
            x.len() == y.len() && x.iter().zip(y).all(|(x, y)| same(x, y))
        }
        (Json::Object(x), Json::Object(y)) => {
            x.len() == y.len()
                && x.iter()
                    .all(|(k, v)| y.get(k).is_some_and(|other| same(v, other)))
        }
        (Json::Number(x), Json::Number(y)) => x.as_f64() == y.as_f64(),
        _ => a == b,
    }
}

fn first_difference(at: &str, a: &Json, b: &Json) -> (String, String, String) {
    let none = json!("(absent)");
    match (a, b) {
        (Json::Object(x), Json::Object(y)) => {
            for key in x.keys().chain(y.keys()) {
                let l = x.get(key).unwrap_or(&none);
                let r = y.get(key).unwrap_or(&none);
                if !same(l, r) {
                    return first_difference(&format!("{at}.{key}"), l, r);
                }
            }
        }
        (Json::Array(x), Json::Array(y)) if x.len() == y.len() => {
            for (i, (l, r)) in x.iter().zip(y).enumerate() {
                if !same(l, r) {
                    return first_difference(&format!("{at}[{i}]"), l, r);
                }
            }
        }
        _ => {}
    }
    let (a, b) = (s(a), s(b));
    // Long documents differ in one place.
    let from = a
        .chars()
        .zip(b.chars())
        .take_while(|(x, y)| x == y)
        .count()
        .saturating_sub(60);
    let cut = |of: &str| of.chars().skip(from).take(260).collect::<String>();
    (format!("{at} +{from}"), cut(&a), cut(&b))
}

/// `ou=policies` in a list, and nothing else of a realm.
pub struct World {
    entries: Mutex<Vec<StoredPolicy>>,
    is_full: bool,
    states: Json,
    audits: Mutex<Vec<Json>>,
}

fn stored(name: &str, attributes: &Object) -> StoredPolicy {
    StoredPolicy {
        name: name.to_string(),
        dn: format!("cn={name},ou=policies"),
        attributes: attributes
            .iter()
            .map(|(key, value)| {
                let value = match value {
                    Json::Array(_) => value.clone(),
                    other => json!([s(other)]),
                };
                (key.to_lowercase(), value)
            })
            .collect(),
    }
}

impl World {
    pub fn new(case: &Json, states: &Json) -> World {
        let entries = list(&case["start"]).iter().map(|row| {
            stored(&s(&row["name"]), row["attributes"].as_object().unwrap())
        });
        World {
            entries: Mutex::new(entries.collect()),
            is_full: case["isFull"] == true,
            states: states.clone(),
            audits: Mutex::default(),
        }
    }

    pub fn rows(&self) -> Json {
        let entries = self.entries.lock().unwrap();
        entries
            .iter()
            .map(|one| {
                json!({ "name": one.name, "dn": one.dn,
                        "attributes": one.attributes })
            })
            .collect()
    }

    pub fn take_audits(&self) -> Json {
        json!(std::mem::take(&mut *self.audits.lock().unwrap()))
    }
}

impl PolicyDirectory for World {
    fn all(&self, _: &str) -> Asked<Vec<StoredPolicy>> {
        Ok(self.entries.lock().unwrap().clone())
    }

    fn generation(&self, _: &str) -> Asked<Option<String>> {
        Ok(None)
    }

    fn write(&self, _: &str, name: &str, of: &Object) -> Asked<bool> {
        let mut entries = self.entries.lock().unwrap();
        let entry = stored(name, of);
        match entries.iter_mut().find(|one| one.name == name) {
            Some(held) => *held = entry,
            None if self.is_full => return Ok(false),
            None => entries.push(entry),
        }
        Ok(true)
    }

    fn delete(&self, _: &str, name: &str) -> Asked<bool> {
        let mut entries = self.entries.lock().unwrap();
        let before = entries.len();
        entries.retain(|one| one.name != name);
        Ok(entries.len() < before)
    }
}

impl Applications for World {
    fn fga_state_of(&self, _: &str, application: &str) -> Asked<Json> {
        let none = json!({ "known": false, "enforced": false, "policy": "" });
        Ok(self.states.get(application).cloned().unwrap_or(none))
    }
}

impl Journal for World {
    fn audit(&self, _: &str, row: Object) {
        self.audits.lock().unwrap().push(Json::Object(row));
    }

    fn record(&self, _: &str, asker: &str, _: &str, _: bool) {
        panic!("{asker}: a page counted a decision");
    }
}

impl Environment for World {
    fn value(&self, _: &str, _: &str) -> Json {
        Json::Null
    }

    fn mode(&self, _: &str) -> String {
        "development".to_string()
    }

    fn fails_open_on_policy_fault(&self, _: &str) -> bool {
        false
    }

    fn issues_through_undeclared_protocols(&self, _: &str) -> bool {
        false
    }
}

impl Registers for World {
    fn required_roles_of(&self, _: &str, _: &str) -> Asked<Vec<String>> {
        Ok(Vec::new())
    }

    fn requires_narrowed_roles(&self, _: &str, _: &str) -> Asked<bool> {
        Ok(false)
    }

    fn roles_of(&self, _: &str, _: &Object) -> Asked<Vec<String>> {
        Ok(Vec::new())
    }

    fn roles_in_claims(&self, _: &str, _: &Json) -> Vec<String> {
        Vec::new()
    }

    fn configured_roles_of(&self, _: &str, _: &Object) -> Asked<Vec<String>> {
        Ok(Vec::new())
    }
}

impl Information for World {
    fn entry_of(&self, _: &str, _: &str) -> Asked<Option<Object>> {
        Ok(None)
    }

    fn object_of(
        &self,
        _: &str,
        _: &str,
        _: &str,
    ) -> Asked<Option<OwnedObject>> {
        Ok(None)
    }

    fn owner_identity_of(&self, _: &str, _: &str) -> Asked<Vec<String>> {
        Ok(Vec::new())
    }
}
