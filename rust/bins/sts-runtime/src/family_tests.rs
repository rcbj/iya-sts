// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The directory as the families write it ([`Door`]), with units of work
//! off and on: nobody's write is lost, a request that fails leaves nothing,
//! and nothing that is not committed is kept as if it were.

#![allow(clippy::unwrap_used)] // tests

use std::collections::HashMap;
use std::sync::Arc;

use serde_json::json;
use sts_core::settings::Settings;
use sts_core::unit::{self, Ended};
use sts_directory::EntryExt;
use sts_store::persistence::LiveDirectory;
use sts_store::shadow::EntryLookup;
use sts_store::StoredEntry;

use crate::admin_api::LiveDir;
use crate::family::Door;
use crate::stack::Stack;

const REALM: &str = "default";

struct World {
    stack: Arc<Stack>,
    door: Arc<Door>,
    dn: String,
    key: String,
}

async fn world(atomic: bool) -> World {
    let settings = Settings::new(
        json!({ "persistence": { "mode": "memory", "atomicUnits": atomic } }),
        HashMap::new(),
    );
    let stack = Stack::build(Arc::new(settings)).unwrap();
    stack.start().await.unwrap();
    let base = stack.registry.base_dn_of(&stack.registry.default_realm());
    let dn = format!("cn=one,ou=roles,{base}");
    let entry = entry(&dn, "0");
    stack.directory.put(REALM, entry);
    let door = Door::new(stack.admin.dir.clone(), stack.admin.serial.clone());
    World {
        key: dn.to_lowercase(),
        dn,
        door: Arc::new(door),
        stack: Arc::new(stack),
    }
}

fn entry(dn: &str, count: &str) -> StoredEntry {
    let mut entry = StoredEntry {
        dn: dn.to_string(),
        ..Default::default()
    };
    for (k, v) in [
        ("cn", "one"),
        ("entryuuid", "one"),
        ("description", count),
        ("sn", "0"),
    ] {
        entry.attributes.insert(k.into(), vec![v.into()]);
    }
    entry
}

fn number(e: &StoredEntry, name: &str) -> usize {
    e.first(name).unwrap().parse().unwrap()
}

// `sn` one higher in the copy, from what the copy holds.
fn one_more(dir: &LiveDir, key: &str) -> usize {
    let mut tree = dir.tree();
    let r = LiveDir::realm_index(&tree, REALM).unwrap();
    let mut mine = tree.get(r, key).unwrap().clone();
    let next = number(&mine, "sn") + 1;
    mine.attributes.insert("sn".into(), vec![next.to_string()]);
    let pairs: Vec<_> = mine.attributes.into_iter().collect();
    tree.put_entry(r, &mine.dn, &pairs, None, None).unwrap();
    next
}

impl World {
    /// An operation on a thread that may wait, as a family's request is:
    /// whether it was kept.
    async fn operation(
        &self,
        keep: bool,
        work: impl FnOnce(&Door, &str) + Send + 'static,
    ) -> bool {
        let (door, key) = (self.door.clone(), self.key.clone());
        let ended = self.stack.units.run(
            "an operation",
            async {
                let around = unit::carried();
                tokio::task::spawn_blocking(move || {
                    let mut work = Some(work);
                    let mut work = || work.take().unwrap()(&door, &key);
                    match around {
                        Some(around) => around(&mut work),
                        None => work(),
                    }
                })
                .await
                .unwrap();
            },
            |()| keep,
        );
        matches!(ended.await, Ended::Committed(()))
    }

    fn held(&self, name: &str) -> usize {
        let e = self.stack.directory.entry_at(REALM, &self.key).unwrap();
        number(&e, name)
    }
}

/// Two acts to an operation, many operations at once, some of them failing,
/// and another door that writes the same entry all the while.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn acts_at_once_lose_nobodys_write() {
    for atomic in [false, true] {
        let world = Arc::new(world(atomic).await);
        let other = world.clone();
        let another = std::thread::spawn(move || {
            for _ in 0..200 {
                let live = &other.stack.directory;
                live.update_entry(REALM, &other.key, &mut |held| {
                    let mut e = held.unwrap().clone();
                    let next = number(&e, "description") + 1;
                    e.attributes
                        .insert("description".into(), vec![next.to_string()]);
                    Some(Some(e))
                });
                std::thread::yield_now();
            }
        });
        let asked: Vec<_> = (0..30)
            .map(|i| {
                let world = world.clone();
                tokio::spawn(async move {
                    let work = |door: &Door, key: &str| {
                        let act = || {
                            // Worked out again as often as it takes.
                            while door
                                .act(|dir| Ok(one_more(dir, key)), || ())
                                .is_err()
                            {}
                        };
                        act();
                        act();
                    };
                    world.operation(i % 3 != 0, work).await
                })
            })
            .collect();
        for (i, one) in asked.into_iter().enumerate() {
            assert_eq!(one.await.unwrap(), !atomic || i % 3 != 0);
        }
        another.join().unwrap();
        let acts = if atomic { 20 } else { 30 };
        assert_eq!(world.held("sn"), 2 * acts, "atomic: {atomic}");
        assert_eq!(world.held("description"), 200, "atomic: {atomic}");
        world.stack.stop().await;
    }
}

/// An act that refuses writes nothing, whatever it had written, and what it
/// refuses over is what is there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_act_that_refuses_writes_nothing() {
    for atomic in [false, true] {
        let world = world(atomic).await;
        world
            .operation(true, |door, key| {
                let refused: Result<(), &str> = door.act(
                    |dir| {
                        one_more(dir, key);
                        Err("no")
                    },
                    || "contended",
                );
                assert_eq!(refused, Err("no"));
                let next = door.act(|dir| Ok(one_more(dir, key)), || ());
                assert_eq!(next, Ok(1));
            })
            .await;
        assert_eq!(world.held("sn"), 1);
        world.stack.stop().await;
    }
}

/// A decision made while an operation is open is made from what the copy
/// shows, and is not kept: the entries it was made from may never be
/// committed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_is_not_committed_is_not_kept() {
    let world = world(true).await;
    let dir = world.stack.admin.dir.clone();
    let sn = |rows: &[StoredEntry]| number(&rows[0], "sn");
    world.door.refresh();
    let (first, rows) = dir.container(REALM, "roles").unwrap();
    assert_eq!((first.is_some(), sn(&rows)), (true, 0));
    let seen = dir.clone();
    let kept = world.operation(false, move |door, key| {
        door.act(|dir| Ok::<_, ()>(one_more(dir, key)), || ())
            .unwrap();
        let (kept_as, rows) = seen.container(REALM, "roles").unwrap();
        assert_eq!((kept_as, number(&rows[0], "sn")), (None, 1));
        // A savepoint of it that fails takes back its own act alone.
        let failed: Result<(), ()> = unit::savepoint_blocking(
            &tokio::runtime::Handle::current(),
            || {
                door.act(|dir| Ok(one_more(dir, key)), || ()).map(|_| ())?;
                Err(())
            },
        );
        assert!(failed.is_err());
        door.refresh();
        let (_, rows) = seen.container(REALM, "roles").unwrap();
        assert_eq!(number(&rows[0], "sn"), 1);
    });
    assert!(!kept.await);
    world.door.refresh();
    let (again, rows) = dir.container(REALM, "roles").unwrap();
    assert_eq!((again, sn(&rows)), (first, 0));
    assert!(world.dn.starts_with("cn=one"));
    world.stack.stop().await;
}
