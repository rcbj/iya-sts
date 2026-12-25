// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A unit of work over the declared stores (`unit.rs`, `cells.rs`;
//! `rust/UNITS_OF_WORK.md`, sections 5 and 8): private until it commits,
//! refused where another unit committed first, undone by being dropped at
//! any point, and whole for whoever reads several keys at once.
//!
//! **Each rule is also run with the switch off** where that is possible
//! (`persistence.atomicUnits`), which is the runtime before units: there the
//! same program shows half of an operation, loses an update or keeps what
//! failed. A test that held with units off would say nothing about them.

#![allow(clippy::unwrap_used)] // a test file

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Map, Value as Json};
use sts_core::errors::codes;
use sts_core::mode::Mode;
use sts_core::realm::{self, RealmRegistry, SettingsEnvironment};
use sts_core::realm_lifecycle::RealmLifecycle;
use sts_core::realm_store::{
    OnConflict, RealmMap, Reason, StoreHandles, StoreSpec,
};
use sts_core::settings::Settings;
use sts_core::unit::{
    self, Committer, Ended, InMemory, Later, Refusal, Steps, Units, Work,
};

struct World {
    settings: Arc<Settings>,
    life: Arc<RealmLifecycle>,
    handles: Arc<StoreHandles>,
    units: Arc<Units>,
    notes: Arc<Mutex<Vec<String>>>,
}

fn world(on: bool) -> World {
    world_of(json!({ "persistence": { "atomicUnits": on } }))
}

fn world_of(config: Json) -> World {
    let settings = Arc::new(Settings::new(config, HashMap::new()));
    let registry = Arc::new(RealmRegistry::new(Arc::new(
        SettingsEnvironment::new(settings.clone(), Vec::new()),
    )));
    let life = RealmLifecycle::new(
        registry,
        settings.clone(),
        Arc::new(Mode::new(settings.clone())),
    );
    life.create("acme", "", "", "", &Map::new(), false).unwrap();
    let handles = StoreHandles::new();
    let notes = Arc::new(Mutex::new(Vec::new()));
    let n = notes.clone();
    handles.set_persist_observer(Arc::new(move |h, r, k| {
        n.lock()
            .unwrap()
            .push(format!("{}|{}|{}", h, r, k.unwrap_or("*")))
    }));
    World {
        settings: settings.clone(),
        life,
        handles,
        units: Units::new(settings),
        notes,
    }
}

impl World {
    fn map(&self, spec: StoreSpec) -> RealmMap<Json> {
        RealmMap::new(&self.life, &self.handles, spec)
    }
    fn store(&self, handle: &str) -> RealmMap<Json> {
        self.map(StoreSpec::persisted(handle))
    }
    fn noted(&self) -> Vec<String> {
        std::mem::take(&mut *self.notes.lock().unwrap())
    }
}

fn committed<T>(e: &Ended<T>) -> bool {
    matches!(e, Ended::Committed(_))
}

fn always<T>(_: &T) -> bool {
    true
}

/// The store the test makes fail: every `one_in`-th commit is refused.
struct Flaky {
    inner: InMemory,
    turn: AtomicU64,
    one_in: u64,
}

impl Flaky {
    fn new(one_in: u64) -> Arc<Flaky> {
        Arc::new(Flaky {
            inner: InMemory::default(),
            turn: AtomicU64::new(0),
            one_in,
        })
    }
}

impl Committer for Flaky {
    fn commit(&self, work: Work) -> Later<Result<(), Refusal>> {
        let n = self.turn.fetch_add(1, Ordering::Relaxed) + 1;
        if n % self.one_in == 0 {
            return Box::pin(async {
                tokio::task::yield_now().await;
                Err(Refusal::not_stored("the test took the store away"))
            });
        }
        let commit = self.inner.commit(work);
        Box::pin(async move {
            tokio::task::yield_now().await;
            commit.await
        })
    }
}

#[tokio::test]
async fn off_unless_somebody_sets_it() {
    // The row's own default is true, which is Node's.
    let shipped = cfg!(feature = "units-on");
    assert_eq!(world_of(json!({})).units.on(), shipped);
    assert!(!world(false).units.on());
    assert!(world(true).units.on());
}

/// Whether anybody else sees a write before its operation ends, and whether
/// the operation sees it itself.
async fn seen_early(on: bool) -> (bool, bool) {
    let w = world(on);
    let map = w.store("a.one");
    let other = map.clone();
    let mut own = false;
    let mut early = false;
    let end = w
        .units
        .run(
            "write",
            async {
                map.set("k", json!(1));
                own = map.get("k") == Some(json!(1))
                    && map.keys() == ["k"]
                    && map.len() == 1;
                // Another request: a task of its own.
                early =
                    tokio::spawn(async move { other.has("k") }).await.unwrap();
            },
            always,
        )
        .await;
    assert!(committed(&end));
    assert_eq!(map.get("k"), Some(json!(1)), "published at the end");
    (own, early)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_write_is_the_units_own_until_it_commits() {
    assert_eq!(seen_early(true).await, (true, false));
    assert_eq!(seen_early(false).await, (true, true), "the control");
}

/// An operation that writes two stores and answers a failure.
async fn left_by_a_failure(on: bool) -> (Option<Json>, bool, Vec<String>) {
    let w = world(on);
    let (one, two) = (w.store("a.one"), w.store("a.two"));
    one.set("kept", json!("before"));
    w.noted();
    let end = w
        .units
        .run(
            "fail",
            async {
                one.set("kept", json!("after"));
                one.delete("nothing");
                two.set("made", json!(true));
                Err::<(), &str>("no")
            },
            |answer| answer.is_ok(),
        )
        .await;
    assert_eq!(matches!(end, Ended::RolledBack(_)), on);
    (one.get("kept"), two.has("made"), w.noted())
}

#[tokio::test]
async fn a_failure_leaves_no_trace() {
    assert_eq!(
        left_by_a_failure(true).await,
        (Some(json!("before")), false, Vec::new())
    );
    let (kept, made, noted) = left_by_a_failure(false).await;
    assert_eq!((kept, made), (Some(json!("after")), true), "the control");
    assert_eq!(noted.len(), 3);
}

/// What is written under a claim: the store refuses the first of two, and
/// nobody ever saw it, whatever the switch says.
async fn stored_first(on: bool, blocking: bool) {
    let w = world(on);
    w.units.commit_through(Flaky::new(2));
    let map = w.store("a.one");
    let ends = Arc::new(AtomicUsize::new(0));
    for n in 1..=2_u64 {
        let key = format!("k{n}");
        let (own, other, count) = (map.clone(), map.clone(), ends.clone());
        let work = {
            let key = key.clone();
            move || {
                own.set(&key, json!(n));
                let done = count.clone();
                unit::after_commit(move || {
                    done.fetch_add(1, Ordering::Relaxed);
                });
                unit::compensate(move || async move {
                    count.fetch_add(10, Ordering::Relaxed);
                    Ok(())
                });
                assert!(unit::inside() && own.has(&key));
                std::thread::scope(|s| {
                    let early = s.spawn(|| other.has(&key));
                    assert!(!early.join().unwrap(), "seen before it is stored");
                });
            }
        };
        let units = w.units.clone();
        let end = if blocking {
            let rt = tokio::runtime::Handle::current();
            let run =
                move || units.run_stored_blocking(&rt, "write", work, always);
            tokio::task::spawn_blocking(run).await.unwrap()
        } else {
            units.run_stored("write", async { work() }, always).await
        };
        assert_eq!(committed(&end), n == 1, "{end:?}");
        assert_eq!(map.has(&key), n == 1);
    }
    assert_eq!(
        ends.load(Ordering::Relaxed),
        11,
        "each ended in its own way"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_must_be_stored_first_is_a_unit_whatever_the_switch_says() {
    for on in [false, true] {
        for blocking in [false, true] {
            stored_first(on, blocking).await;
        }
    }
}

/// Two operations that each read a row, wait for each other, and write what
/// they made of it.
async fn two_over_one_key(
    w: &World,
    map: &RealmMap<Json>,
    first: impl Fn(&RealmMap<Json>) + Send + Sync + 'static,
    second: impl Fn(&RealmMap<Json>) + Send + Sync + 'static,
) -> (Ended<()>, Ended<()>) {
    let (read, go) = (
        Arc::new(tokio::sync::Barrier::new(2)),
        Arc::new(tokio::sync::Notify::new()),
    );
    let one = {
        let (units, map) = (w.units.clone(), map.clone());
        let (read, go) = (read.clone(), go.clone());
        tokio::spawn(async move {
            let end = units
                .run(
                    "first",
                    async {
                        map.get("k");
                        read.wait().await;
                        first(&map);
                    },
                    always,
                )
                .await;
            go.notify_one();
            end
        })
    };
    let two = {
        let (units, map) = (w.units.clone(), map.clone());
        tokio::spawn(async move {
            units
                .run(
                    "second",
                    async {
                        map.get("k");
                        read.wait().await;
                        go.notified().await;
                        second(&map);
                    },
                    always,
                )
                .await
        })
    };
    (one.await.unwrap(), two.await.unwrap())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_first_to_end_wins_and_the_later_one_is_refused() {
    let w = world(true);
    let map = w.store("a.one");
    let set = |v: i64| move |m: &RealmMap<Json>| m.set("k", json!(v));
    // Both change a row, both create one, both spend one.
    map.set("k", json!(0));
    let (one, two) = two_over_one_key(&w, &map, set(1), set(2)).await;
    assert!(committed(&one));
    let Ended::Refused((), refusal) = two else {
        panic!("the later unit was not refused");
    };
    assert_eq!(refusal.conflict_in(), Some("a.one"));
    assert!(!refusal.permanent);
    assert!(refusal.why.contains("committed first"));
    assert!(!refusal.why.contains("\"k\""), "a key may be a secret");
    assert_eq!(map.get("k"), Some(json!(1)));

    map.delete("k");
    let (one, two) = two_over_one_key(&w, &map, set(3), set(4)).await;
    assert!(committed(&one) && !committed(&two), "a key both created");
    assert_eq!(map.get("k"), Some(json!(3)));

    let spend = |m: &RealmMap<Json>| {
        m.delete("k");
    };
    let (one, two) = two_over_one_key(&w, &map, spend, spend).await;
    assert!(committed(&one) && !committed(&two), "a row both spent");

    // An equal value put back is still a move: a row is compared by
    // identity.
    map.set("k", json!(7));
    let (one, two) = two_over_one_key(&w, &map, set(7), set(8)).await;
    assert!(committed(&one) && !committed(&two));
}

/// What each declaration answers, for every pair of a write and a delete.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_conflict_is_settled_as_the_store_declares() {
    const WHY: Reason = Reason::new("the test says so");
    let w = world(true);
    let put = |v: i64| {
        move |m: &RealmMap<Json>| {
            m.set("k", json!(v));
        }
    };
    let gone = |m: &RealmMap<Json>| {
        m.delete("k");
    };
    let later = StoreSpec {
        on_conflict: OnConflict::LaterStands(WHY),
        ..StoreSpec::persisted("d.later")
    };
    let ended = StoreSpec {
        tombstone: true,
        ..StoreSpec::persisted("d.tombstone")
    };
    let sum = StoreSpec {
        merge_row: Some(Arc::new(|a: &Json, b: &Json| {
            json!(a.as_i64().unwrap() + b.as_i64().unwrap())
        })),
        ..StoreSpec::persisted("d.merge")
    };
    let both = StoreSpec {
        tombstone: true,
        ..StoreSpec {
            persist: Some("d.both".into()),
            ..sum.clone()
        }
    };
    let checked = StoreSpec::persisted("d.checked");
    // The store, then (committed, what is left) of: put and put, put and
    // delete, delete and put, delete and delete.
    type Want = [(bool, Option<i64>); 4];
    let table: Vec<(StoreSpec, Want)> = vec![
        (
            checked,
            [
                (false, Some(1)),
                (false, Some(1)),
                (false, None),
                (false, None),
            ],
        ),
        (
            later,
            [(true, Some(2)), (true, None), (true, Some(2)), (true, None)],
        ),
        (
            ended,
            // A delete stands whichever ended first; a row spent twice is
            // refused.
            [(false, Some(1)), (true, None), (true, None), (false, None)],
        ),
        (
            sum,
            [
                (true, Some(3)),
                (false, Some(1)),
                (false, None),
                (true, None),
            ],
        ),
        (
            both,
            [(true, Some(3)), (true, None), (true, None), (true, None)],
        ),
    ];
    for (spec, want) in table {
        let name = spec.persist.clone().unwrap();
        let map = w.map(spec);
        for (i, (commits, left)) in want.into_iter().enumerate() {
            map.set("k", json!(0));
            let (one, two) = match i {
                0 => two_over_one_key(&w, &map, put(1), put(2)).await,
                1 => two_over_one_key(&w, &map, put(1), gone).await,
                2 => two_over_one_key(&w, &map, gone, put(2)).await,
                _ => two_over_one_key(&w, &map, gone, gone).await,
            };
            assert!(committed(&one), "{name} {i}");
            assert_eq!(committed(&two), commits, "{name} {i}");
            assert_eq!(map.get("k"), left.map(|n| json!(n)), "{name} {i}");
        }
    }
}

#[tokio::test]
async fn an_independent_store_and_housekeeping_are_nobodys() {
    let w = world(true);
    let seen = w.map(StoreSpec {
        independent: Some(Reason::new("a replay cache")),
        ..StoreSpec::persisted("i.seen")
    });
    let rows = w.store("a.rows");
    rows.set("old", json!(0));
    rows.set("full", json!(5));
    w.noted();
    w.units
        .run(
            "fail",
            async {
                seen.set("nonce", json!(1));
                rows.set("mine", json!(0));
                // Sweeps the shared rows past their life, never the unit's.
                let swept =
                    rows.in_realm("").retain(|_, v| v.as_i64().unwrap() > 0);
                assert_eq!(swept, 1);
                assert!(rows.has("mine"));
                assert!(rows.evict("full"));
                assert!(!rows.evict("mine"));
            },
            |()| false,
        )
        .await;
    assert!(seen.has("nonce"), "it stands though the operation failed");
    assert_eq!(rows.keys(), Vec::<String>::new());
    assert_eq!(
        w.noted(),
        [
            "i.seen|default|nonce",
            "a.rows|default|old",
            "a.rows|default|full"
        ]
    );
}

#[tokio::test]
async fn an_overwrite_stands_and_a_row_relied_on_must_not_move() {
    const WHY: Reason = Reason::new("the whole value is written");
    let w = world(true);
    let map = w.store("a.one");
    let out = w.store("a.out");
    map.set("k", json!(0));
    let outside = map.clone();
    let end = w
        .units
        .run(
            "overwrite",
            async {
                map.overwrite("k", json!(2), WHY);
                tokio::spawn(async move { outside.set("k", json!(1)) })
                    .await
                    .unwrap();
            },
            always,
        )
        .await;
    assert!(committed(&end));
    assert_eq!(map.get("k"), Some(json!(2)));

    let relying = |rely: bool| {
        let (units, map, out) = (w.units.clone(), map.clone(), out.clone());
        async move {
            let other = map.clone();
            let end = units
                .run(
                    "rely",
                    async {
                        map.get("k");
                        if rely {
                            map.rely_on("k");
                        }
                        tokio::spawn(async move { other.set("k", json!(9)) })
                            .await
                            .unwrap();
                        out.set("answer", json!(rely));
                    },
                    always,
                )
                .await;
            committed(&end)
        }
    };
    assert!(relying(false).await, "a row only read is not checked");
    assert!(!relying(true).await);
    assert_eq!(out.get("answer"), Some(json!(false)));
}

#[tokio::test]
async fn a_realm_removed_under_a_unit_refuses_it() {
    let w = world(true);
    let map = w.store("a.one");
    let end = w
        .units
        .run(
            "write",
            async {
                map.in_realm("acme").set("k", json!(1));
                w.life.remove("acme").unwrap();
            },
            always,
        )
        .await;
    assert!(matches!(end, Ended::Refused(..)));
    assert!(!map.in_realm("acme").has("k"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_savepoint_is_kept_or_dropped_alone() {
    let w = world(true);
    let map = w.store("a.one");
    let log = Arc::new(Mutex::new(Vec::new()));
    let undo = |what: &'static str| {
        let log = log.clone();
        move || async move {
            log.lock().unwrap().push(what);
            Ok(())
        }
    };
    let program = |keep: bool| {
        let map = map.clone();
        async move {
            map.set("a", json!(1));
            unit::compensate(undo("outer"));
            let kept: Result<(), ()> = unit::savepoint(async {
                assert_eq!(map.get("a"), Some(json!(1)));
                map.set("a", json!(2));
                map.set("b", json!(2));
                unit::compensate(undo("kept"));
                Ok(())
            })
            .await;
            assert_eq!(kept, Ok(()));
            let dropped: Result<(), ()> = unit::savepoint(async {
                map.delete("a");
                map.update("b", |b| *b = json!(3));
                map.set("c", json!(3));
                unit::compensate(undo("dropped 1"));
                unit::compensate(undo("dropped 2"));
                Err(())
            })
            .await;
            assert_eq!(dropped, Err(()));
            assert_eq!(map.get("a"), Some(json!(2)));
            assert_eq!(map.keys(), ["a", "b"]);
            keep
        }
    };
    let end = w.units.run("keep", program(true), |k| *k).await;
    assert!(committed(&end));
    assert_eq!(map.get("b"), Some(json!(2)));
    assert_eq!(
        std::mem::take(&mut *log.lock().unwrap()),
        ["dropped 2", "dropped 1"],
        "a savepoint undoes its own, the last first"
    );
    map.clear();
    let end = w.units.run("drop", program(false), |k| *k).await;
    assert!(matches!(end, Ended::RolledBack(false)));
    assert!(map.is_empty());
    assert_eq!(
        *log.lock().unwrap(),
        ["dropped 2", "dropped 1", "kept", "outer"]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn work_a_unit_starts_is_waited_for_and_shares_its_fate() {
    let w = world(true);
    let map = w.store("a.one");
    let effects = Arc::new(AtomicUsize::new(0));
    let count = |n: &Arc<AtomicUsize>| {
        let n = n.clone();
        move || {
            n.fetch_add(1, Ordering::SeqCst);
        }
    };
    let acme = w.life.registry().get("acme").unwrap();
    let end = w
        .units
        .run(
            "fan out",
            realm::run(acme, async {
                unit::after_commit(count(&effects));
                for i in 0..50 {
                    let map = map.clone();
                    // Nobody awaits these: the unit does.
                    unit::within(async move {
                        tokio::time::sleep(Duration::from_millis(i % 7)).await;
                        map.set(&i.to_string(), json!(i));
                    });
                }
            }),
            always,
        )
        .await;
    assert!(committed(&end));
    assert_eq!(map.in_realm("acme").len(), 50, "in the unit's realm");
    assert_eq!(effects.load(Ordering::SeqCst), 1);

    // One of them fails: none of it is kept, and no effect starts.
    let late = w.store("a.late");
    let end = w
        .units
        .run(
            "fan out",
            async {
                unit::after_commit(count(&effects));
                map.set("x", json!(1));
                unit::within(async { panic!("the test's own panic") });
                let late = late.clone();
                unit::background("the test's own", async move {
                    late.set("stands", json!(1));
                })
                .await
                .unwrap();
            },
            always,
        )
        .await;
    assert!(matches!(end, Ended::Refused(..)));
    assert!(!map.has("x"));
    assert!(late.has("stands"));
    assert_eq!(effects.load(Ordering::SeqCst), 1);
}

/// Two parts of one unit that change one row at once: one change would be
/// lost, so the unit is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_parts_of_a_unit_do_not_lose_each_others_write() {
    let w = world(true);
    let map = w.store("a.one");
    map.set("k", json!(0));
    let end = w
        .units
        .run(
            "parts",
            async {
                let gate = Arc::new(tokio::sync::Barrier::new(2));
                let parts: Vec<_> = (0..2)
                    .map(|_| {
                        let (map, gate) = (map.clone(), gate.clone());
                        unit::within(async move {
                            unit::savepoint(async {
                                let n = map.get("k").unwrap().as_i64();
                                gate.wait().await;
                                map.set("k", json!(n.unwrap() + 1));
                                Ok::<(), ()>(())
                            })
                            .await
                        })
                    })
                    .collect();
                for p in parts {
                    p.await.unwrap().unwrap();
                }
            },
            always,
        )
        .await;
    let Ended::Refused((), refusal) = end else {
        panic!("an update was lost: {:?}", map.get("k"));
    };
    assert!(refusal.conflict.unwrap().within);
    assert_eq!(map.get("k"), Some(json!(0)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bulk_operation_commits_in_the_steps_it_declares() {
    let w = world(true);
    w.units.commit_through(Flaky::new(4));
    let map = w.store("a.people");
    let end = w
        .units
        .run(
            "import",
            async {
                let mut skipped = Vec::new();
                for i in 0..10 {
                    map.set(&format!("person {i}"), json!(i));
                    map.set(&format!("name {i}"), json!(i));
                    if unit::step().await.is_err() {
                        skipped.push(i);
                    }
                }
                assert_eq!(unit::steps(), 10);
                map.set("half", json!(true));
                skipped
            },
            |_| false,
        )
        .await;
    let Ended::RolledBack(skipped) = end else {
        panic!("the last step was to be rolled back");
    };
    // The steps committed stand though the operation failed after them, and
    // each is whole.
    assert_eq!(skipped, [3, 7]);
    for i in 0..10 {
        let there = !skipped.contains(&i);
        assert_eq!(map.has(&format!("person {i}")), there);
        assert_eq!(map.has(&format!("name {i}")), there);
    }
    assert!(!map.has("half"));
}

/// Three items, the second one's row changed by others while its first
/// `beaten` tries are under way. Answers each item's end, how often the
/// second was tried, and what its row came to.
async fn three_items(beaten: usize, asks: bool) -> (Vec<bool>, usize, Json) {
    let w = world(true);
    let map = w.store("a.people");
    map.set("person 1", json!(0));
    let tried = std::cell::Cell::new(0);
    let work = async {
        map.set("before", json!(true));
        let mut ends = Vec::new();
        for i in 0..3 {
            let key = format!("person {i}");
            let each = || async {
                if asks && i == 1 {
                    unit::outside(async {}).await.unwrap();
                }
                let now = map.get(&key).and_then(|v| v.as_i64()).unwrap_or(0);
                map.set(&key, json!(now + 1));
                if i != 1 {
                    return;
                }
                tried.set(tried.get() + 1);
                if tried.get() <= beaten {
                    let (units, map) = (w.units.clone(), map.clone());
                    let other = async move {
                        let add = async {
                            let now = map.get("person 1").unwrap();
                            let now = now.as_i64().unwrap();
                            map.set("person 1", json!(now + 100));
                        };
                        units.run("another", add, |_| true).await
                    };
                    let ended = tokio::spawn(other).await.unwrap();
                    assert!(committed(&ended));
                }
            };
            ends.push(unit::item(3, each).await.is_ok());
        }
        ends
    };
    let end = w.units.run("bulk", work, |_| true).await;
    let Ended::Committed(ends) = end else {
        panic!("an item's refusal is not the operation's");
    };
    assert!(map.has("before") && map.has("person 0") && map.has("person 2"));
    (ends, tried.get(), map.get("person 1").unwrap())
}

#[tokio::test]
async fn an_item_somebody_else_was_faster_with_is_done_again() {
    // Over what the other one wrote, and once.
    let done = three_items(1, false).await;
    assert_eq!(done, (vec![true, true, true], 2, json!(101)));
    // Beaten every time, it alone is refused.
    let lost = three_items(9, false).await;
    assert_eq!(lost, (vec![true, false, true], 3, json!(300)));
    // The other party was asked already.
    let asked = three_items(1, true).await;
    assert_eq!(asked, (vec![true, false, true], 1, json!(100)));
}

#[tokio::test]
async fn a_call_to_another_party_is_made_with_no_unit_open() {
    let w = world(true);
    let map = w.store("a.one");
    let end = w
        .units
        .run(
            "register",
            async {
                map.set("intent", json!(1));
                let there = map.clone();
                let seen = unit::outside(async {
                    assert!(!unit::inside());
                    tokio::spawn(async move { there.has("intent") })
                        .await
                        .unwrap()
                })
                .await;
                assert!(seen.unwrap(), "stored before the call was made");
                assert!(unit::inside());
                map.set("result", json!(1));
                let refused = unit::savepoint(async {
                    unit::outside(async { panic!("the call was made") }).await
                })
                .await;
                assert!(refused.unwrap_err().permanent);
            },
            |()| false,
        )
        .await;
    assert!(matches!(end, Ended::RolledBack(())));
    assert!(map.has("intent") && !map.has("result"));

    w.units.commit_through(Flaky::new(1));
    let called = AtomicUsize::new(0);
    w.units
        .run(
            "register",
            async {
                map.set("second", json!(1));
                let out = unit::outside(async {
                    called.fetch_add(1, Ordering::SeqCst);
                })
                .await;
                assert!(out.is_err());
            },
            always,
        )
        .await;
    assert_eq!(called.load(Ordering::SeqCst), 0);
}

/// Dropped after each number of polls in turn, an operation leaves all of
/// itself or nothing, and what it did outside its write set is undone
/// exactly when it is not kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_operation_dropped_anywhere_is_whole_or_nothing() {
    use std::future::Future;
    use std::task::Poll;
    let mut ends = [0, 0];
    for polls in 1..60 {
        let w = world(true);
        w.units.commit_through(Flaky::new(u64::MAX));
        let (one, two) = (w.store("a.one"), w.store("a.two"));
        let opened = Arc::new(AtomicUsize::new(0));
        let mut op = Box::pin(w.units.run(
            "dropped",
            async {
                for i in 0..5 {
                    one.set(&i.to_string(), json!(i));
                    opened.fetch_add(1, Ordering::SeqCst);
                    let opened = opened.clone();
                    unit::compensate(move || async move {
                        opened.fetch_sub(1, Ordering::SeqCst);
                        Ok(())
                    });
                    tokio::task::yield_now().await;
                    two.set(&i.to_string(), json!(i));
                    let inner: Result<(), ()> = unit::savepoint(async {
                        one.set("inner", json!(i));
                        tokio::task::yield_now().await;
                        two.set("inner", json!(i));
                        Ok(())
                    })
                    .await;
                    inner.unwrap();
                }
            },
            always,
        ));
        let mut left = polls;
        let done = std::future::poll_fn(|cx| {
            if left == 0 {
                return Poll::Ready(false);
            }
            left -= 1;
            match op.as_mut().poll(cx) {
                Poll::Ready(_) => Poll::Ready(true),
                Poll::Pending => {
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
            }
        })
        .await;
        drop(op);
        // What was dropped while it committed finishes on its own.
        // Both stores as of one moment: it may be publishing now.
        let both = || w.units.view(|| (one.len(), two.len()));
        let (mut kept, mut beside) = both();
        for _ in 0..200 {
            tokio::time::sleep(Duration::from_millis(1)).await;
            (kept, beside) = both();
            if opened.load(Ordering::SeqCst) == if kept > 0 { 5 } else { 0 } {
                break;
            }
        }
        assert!(kept == 0 || kept == 6, "{polls} polls left {kept} rows");
        assert_eq!(beside, kept, "{polls} polls");
        assert_eq!(
            opened.load(Ordering::SeqCst),
            if kept > 0 { 5 } else { 0 },
            "{polls} polls"
        );
        assert!(!done || kept == 6);
        ends[usize::from(kept > 0)] += 1;
    }
    assert!(ends[0] > 5 && ends[1] > 5, "both ends were met: {ends:?}");
}

struct Dice(u64);

impl Dice {
    fn next(&mut self, below: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % below
    }
}

const ACCOUNTS: u64 = 6;
const EACH: i64 = 1000;

/// Many tasks that move amounts between the rows of two stores, some of
/// them failing, some dropped, some refused by the store: whether every
/// reader that looked at all of the rows at once saw the whole amount, and
/// what it comes to at the end.
async fn move_amounts(on: bool) -> (bool, i64, usize) {
    let w = world(on);
    w.units.commit_through(Flaky::new(9));
    let stores = [w.store("m.left"), w.store("m.right")];
    for s in &stores {
        for a in 0..ACCOUNTS {
            s.set(&a.to_string(), json!(EACH));
        }
    }
    let total = |stores: &[RealmMap<Json>; 2]| -> i64 {
        stores
            .iter()
            .flat_map(|s| s.entries())
            .map(|(_, v)| v.as_i64().unwrap())
            .sum()
    };
    let whole = total(&stores);
    let moved = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let reader = {
        let (units, stores, stop) =
            (w.units.clone(), stores.clone(), stop.clone());
        tokio::task::spawn_blocking(move || {
            let mut steady = true;
            while !stop.load(Ordering::Relaxed) {
                steady &= units.view(|| total(&stores)) == whole;
            }
            steady
        })
    };
    let mut tasks = Vec::new();
    for t in 0..16u64 {
        let (units, stores, moved) =
            (w.units.clone(), stores.clone(), moved.clone());
        tasks.push(tokio::spawn(async move {
            let mut dice = Dice(0x9E37_79B9 + t * 7919);
            for _ in 0..150 {
                let from = &stores[dice.next(2) as usize];
                let to = &stores[dice.next(2) as usize];
                let (a, b) = (
                    dice.next(ACCOUNTS).to_string(),
                    dice.next(ACCOUNTS).to_string(),
                );
                let n = dice.next(50) as i64;
                let fate = dice.next(10);
                let op = units.run(
                    "move",
                    async {
                        let had = from.get(&a).unwrap().as_i64().unwrap();
                        from.set(&a, json!(had - n));
                        tokio::task::yield_now().await;
                        to.update(&b, |v| *v = json!(v.as_i64().unwrap() + n));
                        fate != 0
                    },
                    |ok| *ok,
                );
                if fate == 1 {
                    // The client went away: dropped wherever it is.
                    let wait = Duration::from_micros(dice.next(40));
                    if tokio::time::timeout(wait, op).await.is_err() {
                        continue;
                    }
                } else if committed(&op.await) {
                    moved.fetch_add(1, Ordering::Relaxed);
                }
            }
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }
    stop.store(true, Ordering::Relaxed);
    let steady = reader.await.unwrap();
    // A unit dropped while it committed may still be finishing.
    tokio::time::sleep(Duration::from_millis(100)).await;
    (
        steady,
        total(&stores) - whole,
        moved.load(Ordering::Relaxed),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn amounts_moved_by_many_at_once_never_change_the_total() {
    let (steady, lost, moved) = move_amounts(true).await;
    assert!(steady, "a reader saw half of an operation");
    assert_eq!(lost, 0);
    assert!(moved > 200, "only {moved} operations committed");
    let (steady, lost, _) = move_amounts(false).await;
    assert!(!steady && lost != 0, "the control: {steady} {lost}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_view_inside_a_view_does_not_wait_for_a_publisher() {
    let w = world(true);
    let map = w.store("a.one");
    let (units, m) = (w.units.clone(), map.clone());
    let reader = tokio::task::spawn_blocking(move || {
        for _ in 0..2000 {
            units.view(|| {
                let outer = m.get("k");
                std::thread::yield_now();
                assert_eq!(units.view(|| m.get("k")), outer);
            });
        }
    });
    for i in 0..500 {
        let end = w
            .units
            .run("write", async { map.set("k", json!(i)) }, always)
            .await;
        assert!(committed(&end));
    }
    tokio::time::timeout(Duration::from_secs(20), reader)
        .await
        .expect("a reader and a publisher wait for each other")
        .unwrap();
}

const NAME: &str = "saml.organizationName";
const OTHER: &str = "saml.organizationDisplayName";

/// What others hold while an operation that sets a setting runs, and after
/// it failed.
async fn a_setting(on: bool) -> (bool, bool) {
    let w = world(on);
    let one = w.settings.clone();
    let work = async {
        one.set_override(NAME, json!("mine")).unwrap();
        assert_eq!(one.value_of(NAME).as_str(), "mine", "its own");
        let seen = one.clone();
        let early =
            tokio::spawn(
                async move { seen.runtime_overrides().contains_key(NAME) },
            );
        early.await.unwrap()
    };
    let ended = w.units.run("t", work, |_| false).await;
    let (Ended::RolledBack(early) | Ended::Committed(early)) = ended else {
        panic!("{ended:?}");
    };
    (early, w.settings.runtime_overrides().contains_key(NAME))
}

#[tokio::test]
async fn a_setting_is_the_units_own_until_it_commits() {
    assert_eq!(a_setting(true).await, (false, false));
    assert_eq!(a_setting(false).await, (true, true), "before units");
    // Two at once on one key: each is a complete value, the later stands,
    // and a key only one of them set is not undone by the other.
    let w = world(true);
    let s = w.settings.clone();
    let outer = async {
        s.set_override(NAME, json!("later")).unwrap();
        let (units, s) = (w.units.clone(), s.clone());
        let first = tokio::spawn(async move {
            let work = async {
                s.set_override(NAME, json!("first")).unwrap();
                s.set_override(OTHER, json!("other")).unwrap();
            };
            committed(&units.run("first", work, always).await)
        });
        assert!(first.await.unwrap());
    };
    assert!(committed(&w.units.run("later", outer, always).await));
    let held = w.settings.runtime_overrides();
    assert_eq!(held.get(NAME), Some(&json!("later")));
    assert_eq!(held.get(OTHER), Some(&json!("other")));
}

/// The realm's setting, its name, and whether a realm it made is there,
/// after an operation that changed them failed.
async fn a_realm(on: bool) -> (Option<Json>, String, bool) {
    let w = world(on);
    let life = w.life.clone();
    let work = async {
        life.set_override("acme", NAME, json!("mine")).unwrap();
        let name = Some("Mine");
        life.update("acme", name, None, None, None, false, None)
            .unwrap();
        life.create("new", "", "", "", &Map::new(), false).unwrap();
        // Somebody else's, of the same realm: it stays.
        let other = life.clone();
        tokio::spawn(async move {
            other.set_override("acme", OTHER, json!("theirs")).unwrap()
        })
        .await
        .unwrap();
    };
    let ended = w.units.run("t", work, |_| false).await;
    assert_eq!(matches!(ended, Ended::RolledBack(())), on);
    let held = w.life.overrides("acme").unwrap();
    assert_eq!(held.get(OTHER), Some(&json!("theirs")));
    let there = w.life.registry().get("new").is_some();
    let name = w.life.registry().get("acme").unwrap().name.clone();
    (held.get(NAME).cloned(), name, there)
}

#[tokio::test]
async fn a_realm_changed_by_a_failed_operation_is_put_back() {
    assert_eq!(a_realm(true).await, (None, "acme".to_string(), false));
    let kept = (Some(json!("mine")), "Mine".to_string(), true);
    assert_eq!(a_realm(false).await, kept, "before units");
}

/// A guard is held to the unit's end, past its compensations, however it
/// ends: committed, refused by its own answer, or dropped.
#[tokio::test]
async fn a_guard_is_held_until_the_operation_has_ended() {
    struct Guard(Arc<Mutex<Vec<&'static str>>>);
    impl Drop for Guard {
        fn drop(&mut self) {
            self.0.lock().unwrap().push("let go");
        }
    }
    for how in ["kept", "failed", "dropped"] {
        let w = world(true);
        let said = Arc::new(Mutex::new(Vec::new()));
        let (one, two) = (said.clone(), said.clone());
        let map = w.store("a.held");
        let work = async {
            unit::hold(Guard(one.clone()));
            map.set("k", json!(1));
            unit::compensate(move || async move {
                tokio::task::yield_now().await;
                two.lock().unwrap().push("undone");
                Ok(())
            });
            unit::after_commit(move || one.lock().unwrap().push("done"));
            if how == "dropped" {
                std::future::pending::<()>().await;
            }
            said.lock().unwrap().push("answered");
        };
        let run = w.units.run("t", work, |_| how == "kept");
        // One that ends has the time a busy machine takes.
        let most = if how == "dropped" { 50 } else { 20_000 };
        let ended =
            tokio::time::timeout(Duration::from_millis(most), run).await;
        assert_eq!(ended.is_err(), how == "dropped");
        tokio::time::sleep(Duration::from_millis(50)).await;
        let want: &[&str] = match how {
            "kept" => &["answered", "done", "let go"],
            "failed" => &["answered", "undone", "let go"],
            _ => &["undone", "let go"],
        };
        assert_eq!(*said.lock().unwrap(), want, "{how}");
    }
}

/// Work handed to a thread of its own, begun and never waited for by the
/// operation, which ends as `kept` says: what is held then, and in which
/// order the work and the compensation came.
async fn written_on_a_thread(
    carried: bool,
    kept: bool,
) -> (bool, Vec<&'static str>) {
    let w = world(true);
    let store = w.store("s");
    let order: Arc<Mutex<Vec<&'static str>>> = Arc::default();
    let (view, seen) = (store.clone(), order.clone());
    let work = async move {
        let around = if carried { unit::carried() } else { None };
        let undone = seen.clone();
        unit::compensate(move || async move {
            undone.lock().unwrap().push("undone");
            Ok(())
        });
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(30));
            let mut write = || {
                view.in_realm("default").set("k", json!(1));
                seen.lock().unwrap().push("written");
            };
            match around {
                Some(around) => around(&mut write),
                None => write(),
            }
        });
    };
    w.units.run("op", work, move |_| kept).await;
    tokio::time::sleep(Duration::from_millis(60)).await;
    let order = order.lock().unwrap().clone();
    (store.in_realm("default").get("k").is_some(), order)
}

/// A unit waits for what it has on another thread, and what is written
/// there is its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn work_on_another_thread_is_the_operations() {
    assert_eq!(
        written_on_a_thread(true, true).await,
        (true, vec!["written"])
    );
    assert_eq!(
        written_on_a_thread(true, false).await,
        (false, vec!["written", "undone"])
    );
    // Not carried, it writes as nobody's: kept though the operation failed.
    assert_eq!(
        written_on_a_thread(false, false).await,
        (true, vec!["undone", "written"])
    );
    // Taken back before a thread had it, it holds nothing up.
    let w = world(true);
    let work = async { drop(unit::carried()) };
    assert!(committed(&w.units.run("op", work, always).await));
}

/// Work on another thread may end a step itself, also through a second
/// thread it waits for. What was written before is committed when the call
/// is made, what is written after is the next unit's, and the operation's
/// end waits for the work.
#[tokio::test(flavor = "multi_thread")]
async fn work_on_another_thread_ends_a_step_of_its_operation() {
    fn on_a_thread(work: impl FnOnce() + Send + 'static) {
        let around = unit::carried();
        let rt = tokio::runtime::Handle::current();
        let one = std::thread::spawn(move || {
            let _in = rt.enter();
            let mut work = Some(work);
            around.unwrap()(&mut || work.take().unwrap()());
        });
        one.join().unwrap();
    }
    for kept in [true, false] {
        let w = world(true);
        let store = w.store("a");
        let view = store.clone();
        let asked = Arc::new(AtomicU64::new(0));
        let seen = asked.clone();
        let work = async move {
            let work = move || {
                view.in_realm("default").set("before", json!(1));
                on_a_thread(move || {
                    let rt = tokio::runtime::Handle::current();
                    let (there, committed) = (view.clone(), seen.clone());
                    let call = async move {
                        assert!(!unit::inside());
                        let held = there.in_realm("default").get("before");
                        assert_eq!(held, Some(json!(1)));
                        committed.fetch_add(1, Ordering::Relaxed);
                    };
                    rt.block_on(unit::outside(call)).unwrap();
                    assert!(unit::inside());
                    view.in_realm("default").set("after", json!(2));
                });
            };
            tokio::task::block_in_place(|| on_a_thread(work));
        };
        let ended = w.units.run("op", work, move |()| kept);
        let ended = tokio::time::timeout(Duration::from_secs(20), ended);
        assert_eq!(committed(&ended.await.unwrap()), kept);
        assert_eq!(asked.load(Ordering::Relaxed), 1);
        let held = |key: &str| store.in_realm("default").get(key);
        assert_eq!(held("before"), Some(json!(1)));
        assert_eq!(held("after"), kept.then(|| json!(2)));
    }
}

/// A store that can never take one value, and is out for good after `most`
/// commits.
struct Picky {
    inner: InMemory,
    left: AtomicU64,
}

impl Committer for Picky {
    fn commit(&self, work: Work) -> Later<Result<(), Refusal>> {
        if self.left.load(Ordering::Relaxed) == 0 {
            return Box::pin(async {
                Err(Refusal::not_stored("the test took the store away"))
            });
        }
        self.left.fetch_sub(1, Ordering::Relaxed);
        let poison = work
            .parts
            .iter()
            .any(|p| p.written().iter().any(|k| k == "item 7"));
        if poison {
            return Box::pin(async {
                Err(Refusal::permanent("no store can hold item 7"))
            });
        }
        self.inner.commit(work)
    }
}

/// What thirty items in steps of ten leave, and which were told stored.
async fn thirty(on: bool, commits: u64) -> (Vec<String>, Vec<usize>, Steps) {
    let w = world(on);
    w.units.commit_through(Arc::new(Picky {
        inner: InMemory::default(),
        left: AtomicU64::new(commits),
    }));
    let map = w.store("a.items");
    let items: Vec<usize> = (0..30).collect();
    let mut told = Vec::new();
    let steps = w
        .units
        .in_steps(
            "a job",
            &items,
            10,
            |i: &usize| {
                map.set(&format!("item {i}"), json!(i));
                map.set(&format!("name {i}"), json!(i));
                (*i != 12).then_some(*i)
            },
            |i| {
                assert!(!unit::inside(), "told inside a unit");
                told.push(i);
            },
        )
        .await;
    let mut keys = map.keys();
    keys.sort();
    (keys, told, steps)
}

#[tokio::test]
async fn a_bulk_operation_of_a_job_loses_only_the_item_that_is_to_blame() {
    let (keys, told, steps) = thirty(true, u64::MAX).await;
    assert_eq!((steps.passed_over, steps.stopped), (1, None));
    assert_eq!(keys.len(), 58, "item 7 and its name, and nothing else");
    assert!(!keys.contains(&"item 7".to_string()));
    assert!(!keys.contains(&"name 7".to_string()));
    let want: Vec<usize> = (0..30).filter(|i| ![7, 12].contains(i)).collect();
    assert_eq!(told, want);

    // The store goes away: the first step alone (11 tries, one an item)
    // and the second are there, and nothing is told of the third.
    let (keys, told, steps) = thirty(true, 12).await;
    assert_eq!(steps.stopped.unwrap().code, codes::STS_STORE_0066);
    assert_eq!(keys.len(), 38);
    assert_eq!(told.last(), Some(&19));

    // With units off every item is written, whatever the store says.
    let (keys, told, _) = thirty(false, 0).await;
    assert_eq!((keys.len(), told.len()), (60, 29));
}

#[tokio::test]
async fn an_outbound_write_is_held_back_while_a_unit_is_open() {
    let w = world(true);
    assert_eq!(unit::held_back("a message"), None);
    let end = w
        .units
        .run(
            "tell",
            async {
                assert!(unit::held_back("a message").is_some());
                let sent = Arc::new(AtomicUsize::new(0));
                let after = sent.clone();
                unit::after_commit(move || {
                    assert_eq!(unit::held_back("a message"), None);
                    after.fetch_add(1, Ordering::SeqCst);
                });
                let outside = unit::outside(async {
                    unit::held_back("a message").is_none()
                });
                assert!(outside.await.unwrap());
                sent
            },
            always,
        )
        .await;
    let Ended::Committed(sent) = end else {
        panic!("it was not kept");
    };
    assert_eq!(sent.load(Ordering::SeqCst), 1);
}

/// A lock two parts of one operation both come by is taken once, kept to
/// the operation's end, and is another operation's only then.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_guard_of_the_operation_is_taken_once_and_kept_to_its_end() {
    let w = Arc::new(world(true));
    let lock = Arc::new(tokio::sync::Mutex::new(()));
    let inside = Arc::new(AtomicUsize::new(0));
    let asked: Vec<_> = (0..12)
        .map(|i| {
            let (w, lock, inside) = (w.clone(), lock.clone(), inside.clone());
            tokio::spawn(async move {
                let free = lock.clone();
                let work = async {
                    let around = unit::carried().unwrap();
                    let part = move || {
                        around(&mut || {
                            for _ in 0..3 {
                                let guard =
                                    || lock.clone().blocking_lock_owned();
                                assert!(unit::hold_once(1, guard).is_none());
                            }
                            assert_eq!(
                                inside.fetch_add(1, Ordering::SeqCst),
                                0
                            );
                            std::thread::sleep(Duration::from_millis(1));
                            inside.fetch_sub(1, Ordering::SeqCst);
                        });
                    };
                    tokio::task::spawn_blocking(part).await.unwrap();
                };
                w.units.run("one", work, |()| i % 2 == 0).await;
                drop(free);
            })
        })
        .collect();
    for one in asked {
        one.await.unwrap();
    }
    assert!(lock.try_lock().is_ok());
    // Outside an operation it is the caller's own.
    assert!(unit::hold_once(1, || ()).is_some());
}

/// A savepoint of work on a thread that waits is kept or dropped alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_blocking_savepoint_is_kept_or_dropped_alone() {
    let w = world(true);
    let store = Arc::new(w.store("s"));
    let rows = store.clone();
    let work = async {
        let around = unit::carried().unwrap();
        let part = move || {
            around(&mut || {
                let rt = tokio::runtime::Handle::current();
                for (key, kept) in [("kept", true), ("dropped", false)] {
                    let done = unit::savepoint_blocking(&rt, || {
                        rows.set(key, json!(1));
                        kept.then_some(()).ok_or(())
                    });
                    assert_eq!(done.is_ok(), kept);
                    assert_eq!(rows.get(key).is_some(), kept);
                }
            });
        };
        tokio::task::spawn_blocking(part).await.unwrap();
    };
    w.units.run("one", work, |()| true).await;
    assert!(store.get("kept").is_some() && store.get("dropped").is_none());
}

/// A turn whose every move is written down; `refuses` when it is taken back.
struct Told {
    said: Arc<Mutex<Vec<&'static str>>>,
    refuses: bool,
}

impl Told {
    fn say(&self, what: &'static str) {
        self.said.lock().unwrap().push(what);
    }
}

impl unit::Turn for Told {
    fn settle(&self) {
        self.say("settled");
    }
    fn give_up(&self) {
        self.say("given up");
    }
    fn take_back(self: Arc<Self>) -> Later<Result<(), Refusal>> {
        Box::pin(async move {
            self.say("taken back");
            if self.refuses {
                return Err(Refusal::not_stored("somebody else wrote it"));
            }
            Ok(())
        })
    }
}

impl Drop for Told {
    fn drop(&mut self) {
        self.say("let go");
    }
}

/// A wait gives the operation's turns up and takes them back, once for a
/// wait inside a wait, and the turns are let go of when it ends.
#[tokio::test]
async fn a_wait_gives_the_turn_up_once() {
    let w = world(true);
    let said = Arc::new(Mutex::new(Vec::new()));
    let turn = || -> Arc<dyn unit::Turn> {
        Arc::new(Told {
            said: said.clone(),
            refuses: false,
        })
    };
    let act = async {
        unit::hold_turn(1, turn);
        // It has it already.
        unit::hold_turn(1, || panic!("a second turn at one lock"));
        let seven = unit::waiting(async {
            said.lock().unwrap().push("waiting");
            unit::waiting(async { 7 }).await
        });
        assert_eq!(seven.await, 7);
        unit::waiting(async {}).await;
    };
    let ended = w.units.run("waits", act, |()| true).await;
    assert!(matches!(ended, Ended::Committed(())));
    let wait = ["settled", "given up", "waiting", "taken back"];
    let again = ["settled", "given up", "taken back", "let go"];
    assert_eq!(*said.lock().unwrap(), [&wait[..], &again[..]].concat());
}

/// What was overtaken during a wait refuses the operation at its end, also
/// where the wait was in a savepoint, kept or rolled back.
#[tokio::test]
async fn an_operation_overtaken_while_it_waited_is_refused() {
    for savepoint in [None, Some(true), Some(false)] {
        let w = world(true);
        let store = w.store("a.store");
        let said = Arc::new(Mutex::new(Vec::new()));
        let act = async {
            store.set("k", json!(1));
            unit::hold_turn(1, || {
                Arc::new(Told {
                    said: said.clone(),
                    refuses: true,
                })
            });
            let wait = unit::waiting(async {});
            match savepoint {
                None => wait.await,
                Some(keep) => {
                    let part = async {
                        wait.await;
                        if keep {
                            Ok(())
                        } else {
                            Err(())
                        }
                    };
                    assert_eq!(unit::savepoint(part).await.is_ok(), keep);
                }
            }
        };
        let ended = w.units.run("waits", act, |()| true).await;
        assert!(matches!(ended, Ended::Refused(..)), "{savepoint:?}");
        assert_eq!(store.get("k"), None, "{savepoint:?}");
    }
}

/// Claim first, and only the winner deletes: a row whose value is spent by a
/// claim refuses the unit that takes it out without having won one, though
/// nobody else is about.
#[tokio::test]
async fn a_row_spent_before_its_claim_is_won_refuses_the_unit() {
    for (first, scope, kept) in [
        (true, "a.claim", true),
        (false, "a.claim", false),
        (true, "another.claim", false),
    ] {
        let w = world(true);
        let store = w.map(StoreSpec {
            spent_by: Some("a.claim"),
            ..StoreSpec::persisted("spent.store")
        });
        store.set("k", json!(1));
        let act = async {
            if first {
                unit::won(scope);
            }
            // In a part of it, as a grant is redeemed.
            let part = async {
                assert!(store.delete("k"));
                Ok::<_, ()>(())
            };
            unit::savepoint(part).await.unwrap();
            if !first {
                unit::won(scope);
            }
        };
        let ended = w.units.run("spends", act, |()| true).await;
        let committed = matches!(ended, Ended::Committed(()));
        assert_eq!(committed, kept, "{first} {scope}");
        assert_eq!(store.get("k").is_none(), kept, "{first} {scope}");
        // Outside every unit, as without them, nobody asks.
        store.set("k", json!(1));
        assert!(store.delete("k"));
    }
}

/// What let an operation act may be gone when it ends, and then nothing of
/// it is kept; one that answered with a refusal let nobody act, and what it
/// recorded is kept.
#[tokio::test]
async fn a_refusal_stands_whoever_was_signed_out_meanwhile() {
    for refuses in [false, true] {
        let w = world(true);
        let sessions = w.store("the.sessions");
        let recorded = w.store("what.was.recorded");
        sessions.set("ann", json!(1));
        let act = async {
            let mine = sessions.in_realm("default");
            mine.provided("ann", |row| row.is_some());
            recorded.set("k", json!("a refusal"));
            // Somebody else's: a thread carries nobody's unit.
            let theirs = sessions.in_realm("default");
            assert!(std::thread::spawn(move || theirs.delete("ann"))
                .join()
                .unwrap());
            if refuses {
                unit::let_nobody_act();
            }
        };
        let ended = w.units.run("asked twice", act, |()| true).await;
        assert_eq!(committed(&ended), refuses);
        assert_eq!(recorded.get("k").is_some(), refuses);
    }
}
