// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The two registers under several threads: each due opt-out is taken by
//! one caller only, and no holder's choice and no count is lost.

#![allow(clippy::unwrap_used)] // a test file

mod common;

use common::{plain_world, together, Optimistic, TestWorld};
use serde_json::json;
use sts_ssf::register::{change, Register, Rows, StoreError};
use sts_ssf::risc::{AccountNotice, Risc};

struct Store(Optimistic<Rows>);

impl Register for Store {
    fn change(
        &self,
        work: &mut dyn FnMut(&mut Rows),
    ) -> Result<(), StoreError> {
        self.0.change(work);
        Ok(())
    }
}

fn world() -> TestWorld {
    plain_world(json!({
        "risc.enabled": true, "risc.autoEmit": true,
        "risc.autoEmitTypes": "opt-out-initiated,opt-out-effective",
        "risc.honourOptOut": true, "risc.maxAccountsTracked": 1000,
        "risc.optOutDelayHours": 1, "risc.eventsPerAccount": 50,
        "risc.subjectFormat": "iss_sub", "risc.omitEventTimestamp": false,
        "risc.includeReasons": false, "risc.reasonLanguage": "en"
    }))
}

fn opt_out(world: &TestWorld, store: &Store, name: &str) {
    change(store, |rows| {
        let mut risc = Risc::new(world.world(), rows);
        let mut due = risc.observe_act(&AccountNotice {
            act: "optOutInitiated",
            username: name,
            ..AccountNotice::default()
        });
        assert_eq!(due.len(), 1);
        risc.count_opt_move(&mut due[0]);
    })
    .unwrap();
}

#[test]
fn a_due_opt_out_is_taken_once_and_no_choice_is_lost() {
    let mut world = world();
    let store = Store(Optimistic::new(Rows::new()));
    together(24, |i| opt_out(&world, &store, &format!("p{i}")));
    let rows = store.0.read();
    assert_eq!(rows.len(), 24);
    assert!(rows.values().all(|r| r["optOut"] == "opt-out-initiated"));

    world.now_ms += 3_600_000;
    let taken = together(16, |_| {
        change(&store, |rows| Risc::new(world.world(), rows).opt_outs_due())
            .unwrap()
    });
    let mut taken: Vec<String> = taken.into_iter().flatten().collect();
    taken.sort();
    assert_eq!(taken.len(), 24, "each is answered to one caller");
    taken.dedup();
    assert_eq!(taken.len(), 24);
}

#[test]
fn every_own_act_is_kept() {
    let world = world();
    let store = Store(Optimistic::new(Rows::new()));
    opt_out(&world, &store, "alice");
    together(32, |i| {
        change(&store, |rows| {
            Risc::new(world.world(), rows)
                .note_own_act("alice", &format!("t{i}"));
        })
        .unwrap();
    });
    let alice = json!({ "format": "opaque", "id": "alice" });
    let mut rows = store.0.read();
    let risc = Risc::new(world.world(), &mut rows);
    assert!((0..32).all(|i| risc.own_act(&alice, &format!("t{i}"))));
}
