// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A scheduled run that is another node's by the time the directory is its
//! own to write, which no client can bring about: it writes nobody.

#![allow(clippy::unwrap_used)] // tests

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serde_json::json;
use sts_core::settings::Settings;

use super::*;
use crate::stack::Stack;

const PEOPLE: [&str; 2] = ["ada", "bea"];

fn cost_centre(door: &Door, name: &str) -> Option<String> {
    door.read(|tree, r| {
        let one = person_in(tree, r, name).unwrap();
        one.first("costcenter").map(str::to_string)
    })
    .unwrap()
}

fn seeded(door: &Door, source: &Source) {
    let done = door.act(
        |dir| {
            let mut tree = dir.tree();
            let r = LiveDir::realm_index(&tree, &realm::current_id()).unwrap();
            assert!(write_source(&mut tree, r, source));
            for name in PEOPLE {
                let dn = format!("uid={name},{}", tree.users_dn(r));
                let one = |k: &str, v: &str| (k.to_string(), vec![v.into()]);
                let all = [
                    one("objectClass", "inetOrgPerson"),
                    one("uid", name),
                    one("cn", name),
                    one("sn", name),
                ];
                tree.put_entry(r, &dn, &all, None, None).unwrap();
            }
            Ok::<_, String>(())
        },
        || "contended".to_string(),
    );
    done.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_run_that_is_no_longer_its_own_writes_nobody() {
    let settings = json!({ "persistence": { "mode": "memory" } });
    let settings = Settings::new(settings, HashMap::new());
    let stack = Stack::build(Arc::new(settings)).unwrap();
    stack.start().await.unwrap();
    let (dir, serial) = (stack.admin.dir.clone(), stack.admin.serial.clone());
    let door = Arc::new(Door::new(dir, serial.clone()));
    let body = json!({ "id": "hr", "keyAttribute": "uid",
                       "columns": { "cc": "costCenter" } });
    let source = Source::from_body(&body, None);
    let readings = || {
        let of = |name: &str| Reading {
            username: name.to_string(),
            source: Source::from_body(&body, None),
            key: name.to_string(),
            row: vec![("cc".to_string(), vec!["R7".to_string()])],
        };
        PEOPLE.map(of)
    };
    let there = door.clone();
    let seed = move || seeded(&there, &source);
    tokio::task::spawn_blocking(seed).await.unwrap();

    // It is the run's own as it begins to wait for the directory, and not as
    // it gets it.
    let held = serial.clone().lock_owned().await;
    let mine = Arc::new(AtomicBool::new(true));
    let (there, still, asked) = (door.clone(), mine.clone(), readings());
    let waits = tokio::task::spawn_blocking(move || {
        let mine = || still.load(Ordering::SeqCst);
        write(&there, Turns::Taken, &asked, &mine)
    });
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!waits.is_finished());
    mine.store(false, Ordering::SeqCst);
    drop(held);
    assert!(waits.await.unwrap().is_none());
    assert_eq!(PEOPLE.map(|one| cost_centre(&door, one)), [None, None]);

    // And one that is still its own writes them all.
    let (there, asked) = (door.clone(), readings());
    let written = tokio::task::spawn_blocking(move || {
        write(&there, Turns::Taken, &asked, &|| true)
    });
    let written = written.await.unwrap().unwrap();
    assert!(written
        .iter()
        .all(|one| one.as_ref().unwrap() == &["costCenter"]));
    let both = [Some("R7".to_string()), Some("R7".to_string())];
    assert_eq!(PEOPLE.map(|one| cost_centre(&door, one)), both);
}
