// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT THE ASSEMBLED RUNTIME LEFT EMPTY. A slot does nothing until its
//! family fills it, so a filling that is forgotten shows nowhere but here:
//! a deleted person's approvals would live on in silence (#444).

#![allow(clippy::unwrap_used)] // tests

use std::sync::{Arc, Mutex};

use serde_json::json;
use sts_core::realm;
use sts_directory::protected::ProtectedFields;
use sts_directory::{Operation, Request};
use sts_registers::port::Approvals;

use crate::admin_api::first_start::tests::started;
use crate::stack::Stack;

/// THE SLOTS THIS RUNTIME HAS NO FAMILY FOR YET. Take a line out with the
/// change that fills it; a line is never added for a slot that was filled.
const NOT_HERE_YET: [&str; 2] =
    ["GNAP approvals", "Shared Signals of a changed credential"];

#[tokio::test(flavor = "multi_thread")]
async fn every_slot_is_filled_but_those_known_to_be_missing() {
    let stack = started(json!({ "persistence": { "mode": "memory" } })).await;
    assert_eq!(stack.unfilled(), NOT_HERE_YET);
    stack.stop().await;
}

struct Told(Mutex<Vec<(String, String)>>);

impl Approvals for Told {
    fn forget_approver(&self, name: &str) {
        let one = (realm::current_id(), name.to_string());
        self.0.lock().unwrap().push(one);
    }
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
    let told = Arc::new(Told(Mutex::default()));
    // Another family's filling, or this one: the first is the one kept.
    if !stack.forgetters.approvals(told.clone()) {
        stack.stop().await;
        return;
    }
    let base = stack.registry.base_dn_of(&stack.registry.default_realm());
    let admin = &stack.admin;
    for name in ["dora", "emil"] {
        let dn = format!("uid={name},ou=users,{base}");
        admin.dir.reload();
        admin.act(|t| {
            let held = [("uid".to_string(), vec![name.to_string()])];
            t.put_entry(0, &dn, &held, Some("test"), None).unwrap();
        });
        admin.dir.reload();
        delete(&stack, &dn);
    }
    // A group is nobody's approver.
    let group = format!("cn=keepers,ou=groups,{base}");
    admin.dir.reload();
    admin.act(|t| {
        let held = [("cn".to_string(), vec!["keepers".to_string()])];
        t.put_entry(0, &group, &held, Some("test"), None).unwrap();
    });
    admin.dir.reload();
    delete(&stack, &group);
    let heard = told.0.lock().unwrap().clone();
    let default = realm::DEFAULT_ID.to_string();
    assert_eq!(
        heard,
        [(default.clone(), "dora".into()), (default, "emil".into())]
    );
    stack.stop().await;
}
