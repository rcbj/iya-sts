// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
#![allow(clippy::unwrap_used)] // a test file

//! The life of a dynamic role's own policy: written, named on the role,
//! asked, and removed with it. What a decision answers is held to Node's in
//! `tests/pdp_vectors.rs`.

mod worlds;

use std::sync::{Arc, Mutex};

use serde_json::{json, Value};
use sts_core::errors::codes;
use sts_pdp::eligibility::{Question, RoleEligibility};
use sts_pdp::engine::Engine;
use sts_pdp::js::Object;
use sts_pdp::ports::{Asked, PolicyDirectory, StoredPolicy};
use sts_pdp::store::PolicyStore;

use worlds::{World, REALM};

#[derive(Default)]
struct Shelf(Mutex<Vec<StoredPolicy>>);

impl PolicyDirectory for Shelf {
    fn all(&self, _: &str) -> Asked<Vec<StoredPolicy>> {
        Ok(self.0.lock().unwrap().clone())
    }

    fn generation(&self, _: &str) -> Asked<Option<String>> {
        Ok(None)
    }

    fn write(&self, _: &str, name: &str, with: &Object) -> Asked<bool> {
        let mut rows = self.0.lock().unwrap();
        rows.retain(|row| row.name != name);
        rows.push(StoredPolicy {
            name: name.to_string(),
            dn: format!("cn={name},ou=policies"),
            attributes: with.clone(),
        });
        Ok(true)
    }

    fn delete(&self, _: &str, name: &str) -> Asked<bool> {
        let mut rows = self.0.lock().unwrap();
        let before = rows.len();
        rows.retain(|row| row.name != name);
        Ok(rows.len() < before)
    }
}

const PERMITS: &str = "<Policy \
     xmlns=\"urn:oasis:names:tc:xacml:3.0:core:schema:wd-17\" \
     PolicyId=\"urn:test:own\" Version=\"1.0\" \
     RuleCombiningAlgId=\"urn:oasis:names:tc:xacml:3.0:rule-combining-\
     algorithm:deny-overrides\"><Target/><Rule RuleId=\"r\" \
     Effect=\"Permit\"/></Policy>";

/// The register has one dynamic role, whose policy is `policy`, and one
/// static role.
fn setting(
    policy: &str,
    change: Value,
) -> (Arc<Shelf>, Arc<World>, RoleEligibility) {
    let mut of = json!({ "mode": "product", "faults": [], "roles": {
        "VIP": { "name": "VIP", "membershipMode": "dynamic-selectable",
                 "eligibilityPolicy": policy },
        "STAFF": { "name": "STAFF" },
    } });
    for (name, value) in change.as_object().unwrap() {
        of[name] = value.clone();
    }
    let world = Arc::new(World::new(&Value::Null, &of));
    let shelf = Arc::new(Shelf::default());
    let store = Arc::new(PolicyStore::new(shelf.clone(), None, None));
    let engine =
        Engine::new(store.clone(), world.clone(), world.clone(), world.clone());
    let decider = RoleEligibility::new(
        Arc::new(engine),
        store,
        world.clone(),
        world.clone(),
    );
    (shelf, world, decider)
}

fn question() -> Question {
    Question {
        role: "VIP".to_string(),
        username: "ada".to_string(),
        ..Default::default()
    }
}

#[test]
fn a_policy_is_written_and_named_on_its_role() {
    let (shelf, world, decider) = setting("", json!({}));
    let done = decider.set_policy(REALM, "VIP", PERMITS, "root");
    let done = done.unwrap().unwrap();
    assert!(done.is_created && done.policy.starts_with("role-vip-"));
    assert_eq!(done.id, "urn:test:own");
    let row = shelf.0.lock().unwrap()[0].clone();
    assert_eq!(row.attributes["xacmlRole"], json!("VIP"));
    let seen = world.seen();
    let referred = json!({ "referred": "VIP", "policy": done.policy });
    assert_eq!(seen[0], referred);
    assert_eq!(seen[1]["audit"]["action"], "xacml.policy.write");
}

#[test]
fn a_policy_rewritten_keeps_its_entry() {
    let (shelf, _, first) = setting("", json!({}));
    let done = first.set_policy(REALM, "VIP", PERMITS, "root");
    let entry = done.unwrap().unwrap().policy;
    let held = shelf.0.lock().unwrap().clone();
    let (shelf, world, decider) = setting(&entry, json!({}));
    *shelf.0.lock().unwrap() = held;
    assert!(decider.decide(REALM, &question()).is_eligible);
    let denies = PERMITS.replace("Permit", "Deny");
    let done = decider.set_policy(REALM, "VIP", &denies, "root");
    let done = done.unwrap().unwrap();
    assert!(!done.is_created && done.policy == entry);
    assert!(!decider.decide(REALM, &question()).is_eligible);
    // Named already, so the role is not written again.
    assert!(world.seen()[0]["audit"].is_object());
    // Another role's is not removed, and its own is.
    let remove = |role: &str| {
        decider.remove_policy(REALM, role, &entry, "root").unwrap()
    };
    assert!(!remove("STAFF"));
    assert!(remove("VIP"));
    assert!(!remove("VIP"));
}

#[test]
fn what_cannot_be_written_leaves_nothing() {
    let (shelf, _, decider) = setting("", json!({ "refuses": "No." }));
    let refused = |role: &str, document: &str| {
        let done = decider.set_policy(REALM, role, document, "root");
        done.unwrap().unwrap_err().code
    };
    assert_eq!(refused("NOBODY", PERMITS), codes::STS_XACML_0311);
    assert_eq!(refused("STAFF", PERMITS), codes::STS_XACML_0312);
    assert_eq!(refused("VIP", " "), codes::STS_XACML_0321);
    assert_eq!(refused("VIP", "<Policy"), codes::STS_XACML_0028);
    // Written, refused by the register, and taken away again.
    assert_eq!(refused("VIP", PERMITS), codes::STS_XACML_0322);
    assert!(shelf.0.lock().unwrap().is_empty());
    let (shelf, _, decider) = setting("", json!({ "faults": ["refer"] }));
    let done = decider.set_policy(REALM, "VIP", PERMITS, "root");
    assert!(done.is_err());
    assert!(shelf.0.lock().unwrap().is_empty());
}
