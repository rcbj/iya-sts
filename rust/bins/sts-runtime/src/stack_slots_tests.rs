// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT THE ASSEMBLED RUNTIME LEFT EMPTY. A slot does nothing until its
//! family fills it, so a filling that is forgotten shows nowhere but here:
//! a deleted person's approvals would live on in silence (#444).

#![allow(clippy::unwrap_used)] // tests

use serde_json::json;
use sts_directory::protected::ProtectedFields;
use sts_directory::{Operation, Request};

use crate::admin_api::first_start::tests::{product, started, Scratch};
use crate::stack::{Stack, NO_TOKEN_REGISTER};

/// THE SLOTS THIS RUNTIME HAS NO FAMILY FOR YET. Take a line out with the
/// change that fills it; a line is never added for a slot that was filled.
const NOT_HERE_YET: [&str; 1] = [NO_TOKEN_REGISTER];

#[tokio::test(flavor = "multi_thread")]
async fn every_slot_is_filled_but_those_known_to_be_missing() {
    let stack = started(json!({ "persistence": { "mode": "memory" } })).await;
    assert_eq!(stack.unfilled(), NOT_HERE_YET);
    stack.stop().await;
}

/// The same over a store that keeps keys, where the certificate authorities'
/// rows have a holder: without one, a row another node wrote stays old here.
#[tokio::test(flavor = "multi_thread")]
async fn every_slot_is_filled_over_a_store_that_keeps_keys() {
    let at = Scratch::new("slots");
    let stack = started(product(&at.0)).await;
    let sets = stack.persistence.key_sets().unwrap();
    assert!(sets.durable() && sets.authorities_holder().is_some());
    assert_eq!(stack.unfilled(), NOT_HERE_YET);
    stack.stop().await;
}

/// Risk says which of its slots are empty, and a runtime as it is built,
/// before it is started and so before a request, has none of them.
#[tokio::test(flavor = "multi_thread")]
async fn risk_is_given_what_it_acts_through_before_anything_is_served() {
    let settings = sts_core::settings::Settings::new(
        json!({ "persistence": { "mode": "memory" } }),
        crate::test_environment::dials_nobody(),
    );
    let stack = Stack::build(std::sync::Arc::new(settings)).unwrap();
    stack.risk.ready().unwrap();
    let lifecycle = sts_core::realm_lifecycle::RealmLifecycle::new(
        stack.registry.clone(),
        stack.settings.clone(),
        stack.mode.clone(),
    );
    let alone = crate::risk::Risk::declare(crate::risk::Parts {
        settings: stack.settings.clone(),
        mode: stack.mode.clone(),
        registry: stack.registry.clone(),
        lifecycle,
        handles: sts_core::realm_store::StoreHandles::new(),
        persistence: stack.persistence.clone(),
        driver: None,
        store: "memory",
        audit: stack.audit.clone(),
        trust: stack.trust.clone(),
        threads: stack.threads.clone(),
        caches: std::sync::Arc::new(sts_cache::CacheRegistry::new()),
    });
    // Each of the three is missed.
    let missing = || alone.ready().unwrap_err();
    assert_eq!(missing(), "risk has nothing to act through");
    alone.joined_to(&stack.risk.shared().unwrap());
    assert_eq!(missing(), "nobody reviews a risk");
    alone.reviewed_by(&stack.conditional);
    assert_eq!(missing(), "risk has no scheduler");
    alone.scheduled_by(&stack.scheduler);
    alone.ready().unwrap();
}

/// The entries' follower is a slot of its own: empty, it is named.
#[test]
fn nobody_following_the_entries_is_said() {
    struct Nobody;
    impl crate::account_events::Follower for Nobody {
        fn wrote(&self, _: &str, _: &[sts_store::live_directory::EntryWrite]) {}
    }
    use crate::account_events::Keeps;
    let signals = crate::account_events::Signals::default();
    let named = Some("the retention of identity evidence");
    assert_eq!(crate::stack::not_followed(&signals), named);
    let follower = std::sync::Arc::new(Nobody);
    signals.followed_by(Keeps::PasskeyTally, follower.clone());
    assert_eq!(crate::stack::not_followed(&signals), named);
    signals.followed_by(Keeps::EvidenceRetention, follower);
    assert_eq!(crate::stack::not_followed(&signals), None);
}

/// A deletion through the door SCIM's, LDAP's and the API's share.
fn delete(stack: &Stack, dn: &str) {
    let gone = stack.admin.act(|tree| {
        let _own = ProtectedFields::enter_directory();
        tree.perform(&Request {
            dn: dn.to_string(),
            bound_dn: String::new(),
            encrypted: true,
            operation: Operation::Delete,
        })
    });
    assert_eq!(gone.error, None);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_deleted_person_is_forgotten_by_who_holds_their_approvals() {
    let stack = started(json!({ "persistence": { "mode": "memory" } })).await;
    let approvers = stack.handles.handle_for("gnap.approvers").unwrap();
    let approvers = &approvers.access;
    let all = Some(json!(["dora", "emil", "keepers"]));
    approvers.write("default", "app", all.clone()).unwrap();
    let base = stack.registry.base_dn_of(&stack.registry.default_realm());
    let admin = &stack.admin;
    // Nobody else's turn ends between two of these writes.
    let one = admin.serial.lock().await;
    let make = |dn: &str, attribute: &str, name: &str| {
        admin.dir.reload();
        admin.act(|t| {
            let held = [(attribute.to_string(), vec![name.to_string()])];
            t.put_entry(0, dn, &held, Some("test"), None).unwrap();
        });
        admin.dir.reload();
    };
    // A group is nobody's approver.
    let group = format!("cn=keepers,ou=groups,{base}");
    make(&group, "cn", "keepers");
    delete(&stack, &group);
    assert_eq!(approvers.read("default", "app"), all);
    for (name, left) in [
        ("Dora", json!(["emil", "keepers"])),
        ("emil", json!(["keepers"])),
    ] {
        let dn = format!("uid={name},ou=users,{base}");
        make(&dn, "uid", name);
        delete(&stack, &dn);
        assert_eq!(approvers.read("default", "app"), Some(left));
    }
    drop(one);
    stack.stop().await;
}
