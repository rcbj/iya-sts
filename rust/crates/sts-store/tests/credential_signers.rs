// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The dedicated credential signers in a realm's key set: one key a slot,
//! however many made one at once.
#![allow(clippy::unwrap_used)] // tests

use std::collections::BTreeSet;

use serde_json::json;
use sts_store::key_sets::KeySets;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_slot_keeps_the_first_key_made_for_it() {
    let sets = KeySets::ephemeral();
    let mut tasks = Vec::new();
    for made in 0..16 {
        let sets = sets.clone();
        tasks.push(tokio::spawn(async move {
            let row = |slot: String| json!({ "slot": slot, "made": made });
            let rows = vec![row("RSA".into()), row(format!("only-{}", made))];
            let held = sets.join_credential_signers("", rows).await.unwrap();
            let rsa: Vec<_> = held
                .credential_signers()
                .iter()
                .filter(|one| one["slot"] == "RSA")
                .map(|one| one["made"].to_string())
                .collect();
            assert_eq!(rsa.len(), 1);
            rsa[0].clone()
        }));
    }
    let mut answered = BTreeSet::new();
    for task in tasks {
        answered.insert(task.await.unwrap());
    }
    assert_eq!(answered.len(), 1, "every caller was answered one key");
    let set = sets.open("").unwrap();
    assert_eq!(set.credential_signers().len(), 17);
    assert!(sets.open("acme").is_none());
}
