// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The directory as the families write it ([`Door`]), with units of work
//! off and on: nobody's write is lost, a request that fails leaves nothing,
//! and nothing that is not committed is kept as if it were.

#![allow(clippy::unwrap_used)] // tests

use std::sync::Arc;

use serde_json::json;
use sts_core::settings::Settings;
use sts_core::unit::{self, Ended};
use sts_directory::ports::{DirectoryAuthority, Roles as Held};
use sts_directory::protected::ProtectedFields;
use sts_directory::{Directory, EntryExt, Operation, Request};
use sts_store::persistence::LiveDirectory;
use sts_store::shadow::EntryLookup;
use sts_store::StoredEntry;

use crate::admin_api::{LiveDir, RegisterParts, Registers};
use crate::family::Door;
use crate::stack::Stack;

const REALM: &str = "default";

struct World {
    stack: Arc<Stack>,
    registers: Arc<Registers>,
    door: Arc<Door>,
    dn: String,
    key: String,
}

async fn world(atomic: bool) -> World {
    let settings = Settings::new(
        // The account review's backfill files the people of a new store in an
        // operation of its own, which may commit in the middle of a test's.
        json!({ "persistence": { "mode": "memory", "atomicUnits": atomic },
            "scheduler": { "disabledJobs": ["account.review-backfill"] } }),
        crate::test_environment::dials_nobody(),
    );
    let stack = Stack::build(Arc::new(settings)).unwrap();
    stack.start().await.unwrap();
    // The job that files everybody once would move rows under an act.
    while stack.review.backfill()["done"] != true {}
    let base = stack.registry.base_dn_of(&stack.registry.default_realm());
    let dn = format!("cn=one,ou=roles,{base}");
    let entry = entry(&dn, "0");
    stack.directory.put(REALM, entry);
    // As the families have theirs (`Shared::new()`).
    let registers = Registers::over(&RegisterParts {
        lifecycle: stack.lifecycle.clone(),
        signals: crate::account_events::Signals::default(),
        claims: stack.claims.clone(),
        settings: stack.settings.clone(),
        mode: stack.mode.clone(),
        registry: stack.registry.clone(),
        persistence: stack.persistence.clone(),
        live: stack.directory.clone(),
        audit: stack.audit.clone(),
        trust: stack.trust.door.clone(),
        forgetters: stack.forgetters.clone(),
        gnap: stack.oauth.gnap.clone(),
        devices: stack.admin.dir.devices.clone(),
    });
    let door = Door::new(registers.dir.clone(), stack.admin.serial.clone());
    World {
        key: dn.to_lowercase(),
        dn,
        door: Arc::new(door),
        registers: Arc::new(registers),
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

// `sn` of this file's role among those of the realm.
fn sn_of_one(rows: &[StoredEntry]) -> usize {
    let one = rows.iter().find(|e| e.first("cn") == Some("one"));
    number(one.unwrap(), "sn")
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
        let ended = ended.await;
        let is_kept = matches!(ended, Ended::Committed(()));
        if is_kept != keep {
            eprintln!("the operation ended otherwise: {ended:?}");
        }
        is_kept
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
    let dir = world.registers.dir.clone();

    world.door.refresh();
    let (first, rows) = dir.container(REALM, "roles").unwrap();
    assert_eq!((first.is_some(), sn_of_one(&rows)), (true, 0));
    let seen = dir.clone();
    let kept = world.operation(false, move |door, key| {
        door.act(|dir| Ok::<_, ()>(one_more(dir, key)), || ())
            .unwrap();
        let (kept_as, rows) = seen.container(REALM, "roles").unwrap();
        assert_eq!((kept_as, sn_of_one(&rows)), (None, 1));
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
        assert_eq!(sn_of_one(&rows), 1);
    });
    assert!(!kept.await);
    world.door.refresh();
    let (again, rows) = dir.container(REALM, "roles").unwrap();
    assert_eq!((again, sn_of_one(&rows)), (first, 0));
    assert!(world.dn.starts_with("cn=one"));
    world.stack.stop().await;
}

/// An operation writes an entry that somebody deletes before it is
/// committed, as a request's sign-in does to its own person. The deletion
/// stands, so the commit writes nothing there, and the copy, which has shown
/// the operation's own version, must not go on showing it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_write_that_a_deletion_overtook_is_not_shown() {
    for looked in [true, false] {
        overtaken_by_a_deletion(looked).await;
    }
}

/// `looked`: the operation asks again before it ends.
async fn overtaken_by_a_deletion(looked: bool) {
    let world = world(true).await;
    let (live, stands) = (world.stack.directory.clone(), world.door.clone());
    let kept = world.operation(true, move |door, key| {
        let was = live.row(REALM, key);
        let mut mine = StoredEntry::clone(was.as_ref().unwrap());
        mine.attributes.insert("sn".into(), vec!["7".into()]);
        assert!(live.write_over(REALM, key, was, Some(mine)).wrote);
        door.refresh();
        let sn = |t: &Directory, r| number(t.get(r, key).unwrap(), "sn");
        assert_eq!(door.read(sn), Some(7));
        // Somebody else's thread, and so nobody's unit.
        std::thread::scope(|s| {
            s.spawn(|| live.apply_entry(REALM, key, None));
        });
        if !looked {
            return;
        }
        // The refill that learns of it shows the operation the deletion too:
        // an account that is gone may not act, whatever was written to it.
        door.refresh();
        let there = door.read(|t, r| t.get(r, key).is_some());
        assert_eq!(there, Some(false));
    });
    assert!(kept.await);
    assert_eq!(world.stack.directory.row(REALM, &world.key), None);
    stands.refresh();
    let there = stands.read(|t, r| t.get(r, &world.key).is_some());
    assert_eq!(there, Some(false));
    assert!(!world.registers.dir.differs_in(REALM));
    world.stack.stop().await;
}

// Puts a person, the role that lists them and they own, and the application
// they own into the live directory.
fn known(world: &World) -> (String, String, String) {
    let base = world
        .stack
        .registry
        .base_dn_of(&world.stack.registry.default_realm());
    let eve = format!("uid=eve,ou=users,{base}");
    let role = format!("cn=readers,ou=roles,{base}");
    let app = format!("cn=c-one,ou=applications,{base}");
    let rows: [(&str, &[(&str, &str)]); 3] = [
        (&eve, &[("uid", "eve"), ("cn", "Eve"), ("sn", "E")]),
        (
            &role,
            &[
                ("cn", "readers"),
                ("rolememberuser", "eve"),
                ("owner", &eve),
            ],
        ),
        (
            &app,
            &[
                ("cn", "c-one"),
                ("appidentifier", "c-one"),
                ("appowner", &eve),
            ],
        ),
    ];
    for (dn, held) in rows {
        let mut entry = StoredEntry {
            dn: dn.to_string(),
            ..Default::default()
        };
        entry
            .attributes
            .insert("entryuuid".into(), vec![format!("id of {dn}")]);
        for (name, value) in held {
            entry
                .attributes
                .insert(name.to_string(), vec![value.to_string()]);
        }
        world.stack.directory.put(REALM, entry);
    }
    (eve, role, app)
}

// Whoever is bound administers the directory: a rename asks.
struct Everyone;

impl DirectoryAuthority for Everyone {
    fn roles_of(&self, _: &str, _: &str) -> Held {
        Held {
            write: true,
            ..Held::default()
        }
    }
}

fn administered(tree: &mut Directory) {
    let held = std::mem::replace(tree, Directory::new("dc=x"));
    *tree = held.with_authority(Arc::new(Everyone));
}

/// Somebody deleted or renamed, and the roles and applications that named
/// them, are one act: worked out again together where another door wrote
/// meanwhile, told to the audit log once, and gone together with a unit that
/// is not kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_delete_and_what_follows_it_are_one_act() {
    let rename = || Operation::ModifyDn {
        new_rdn: "uid=opal".into(),
        new_superior: String::new(),
        delete_old_rdn: true,
    };
    for (atomic, keep) in [(false, true), (true, true), (true, false)] {
        for (operation, name) in
            [(Operation::Delete, None), (rename(), Some("opal"))]
        {
            let world = world(atomic).await;
            let (eve, role, app) = known(&world);
            let (registers, live) =
                (world.registers.clone(), world.stack.directory.clone());
            let (gone, other) = (eve.clone(), world.dn.clone());
            let kept = world.operation(keep, move |door, _| {
                let mut turns = 0;
                let rows = door.act(
                    |dir| {
                        turns += 1;
                        if turns == 1 {
                            // Another door, after this act has looked.
                            let live = live.clone();
                            let row = entry(&other, "7");
                            let put = move || live.put(REALM, row);
                            std::thread::spawn(put).join().unwrap();
                        }
                        administered(&mut dir.tree());
                        let (done, rows) = registers.act("a test", |tree| {
                            let _own = ProtectedFields::enter_directory();
                            tree.perform(&Request {
                                dn: gone.clone(),
                                bound_dn: other.clone(),
                                encrypted: true,
                                operation: operation.clone(),
                            })
                        });
                        assert_eq!(done.error, None);
                        Ok::<_, ()>(rows)
                    },
                    || (),
                );
                let rows = rows.unwrap();
                assert!(turns > 1, "the other door was not seen");
                let said = if name.is_none() { 2 } else { 0 };
                assert_eq!(rows.len(), said, "{rows:?}");
                for row in &rows {
                    let detail = row["detail"].as_str().unwrap();
                    assert!(
                        detail.ends_with("(deleted by a test)"),
                        "{detail}"
                    );
                }
            });
            assert_eq!(kept.await, keep);
            let held = |dn: &str| {
                world.stack.directory.entry_at(REALM, &dn.to_lowercase())
            };
            let (role, app) = (held(&role).unwrap(), held(&app).unwrap());
            let named = if keep { name } else { Some("eve") };
            let owner =
                named.map(|n| eve.replace("uid=eve", &format!("uid={n}")));
            assert_eq!(held(&eve).is_none(), keep);
            assert_eq!(role.first("rolememberuser"), named);
            assert_eq!(role.first("owner"), owner.as_deref());
            assert_eq!(app.first("appowner"), owner.as_deref());
            assert_eq!(world.held("description"), 7, "the other door's");
            world.stack.stop().await;
        }
    }
}
