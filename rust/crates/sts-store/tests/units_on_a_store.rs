// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! UNITS OF WORK AGAINST A STORE (`unit_commit.rs`; `UNITS_OF_WORK.md`,
//! section 8), on both engines. One operation writes a setting, an entry and
//! a minted row, and:
//!
//! * refused at any table, it leaves nothing, in memory or in the store, and
//!   the same operation sent again is done whole;
//! * a value the store can never hold refuses its own unit and no other;
//! * a COMMIT whose answer never came ends as "not done", here and there;
//! * a realm made by an operation that fails is gone again;
//! * many at once, with the store failing, requests dropped anywhere and
//!   one of two processes killed, never make or lose an amount.
//!
//! The first and the last are run with the switch off as well, or were
//! (`UNITS_TEST_OFF=1`): the runtime before units keeps half of what failed.

#![allow(clippy::unwrap_used)] // a test file

mod support;

use std::collections::BTreeMap;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Map};
use sts_core::errors::codes;
use sts_core::unit::Ended;
use sts_store::shadow::EntryLookup;
use support::proxy::{Cut, Proxy};
use support::{entry, process_with, Engine, Owner, Process, ORG, TURN};

const REALM: &str = "default";
const CHILD: &str = "UNITS_KILLED_ENGINE";

fn dn(n: &str) -> String {
    format!("uid={n},dc=example,dc=com")
}

async fn started(engine: Engine, url: &str, atomic: bool) -> Arc<Process> {
    let p = process_with(engine.mode(), Some(engine.driver(url)), atomic);
    p.persistence.start().await.unwrap();
    Arc::new(p)
}

/// One write of every part, by the runtime's own way.
fn write(p: &Process, realm: &str, n: &str, value: &str) {
    p.settings.set_override(ORG, json!(n)).unwrap();
    p.persistence.config_changed(None);
    p.directory
        .put(realm, entry(&dn(n), &[("description", value)]));
    p.persistence.directory_changed(Some(&dn(n)));
    p.minted.in_realm(realm).set(n, json!({ "n": n }));
}

/// Which parts of `write(n)` a process holds.
fn held(p: &Process, realm: &str, n: &str) -> (bool, bool, bool) {
    (
        p.settings.runtime_overrides().get(ORG) == Some(&json!(n)),
        p.directory.entry_at(realm, &dn(n)).is_some(),
        p.minted.in_realm(realm).get(n).is_some(),
    )
}

const ALL: (bool, bool, bool) = (true, true, true);
const NONE: (bool, bool, bool) = (false, false, false);

async fn one(p: &Process, n: &str) -> Ended<()> {
    p.units
        .run("test", async { write(p, REALM, n, n) }, |_| true)
        .await
}

async fn refused_at_each_table(engine: Engine) {
    let Some(url) = engine.url() else {
        return;
    };
    let _turn = TURN.lock().await;
    let owner = Owner::new(engine, &url).await;
    owner.clean().await;
    let p = started(engine, &url, true).await;
    assert!(matches!(one(&p, "0").await, Ended::Committed(())));
    let but_keys = |rows: Vec<String>| -> Vec<String> {
        rows.into_iter()
            .filter(|r| !r.starts_with("sts_keys|") && !r.contains("|keys|"))
            .collect()
    };
    for (i, table) in [
        "sts_appconfig",
        "sts_ldap_entries",
        "sts_minted",
        "sts_changes",
    ]
    .iter()
    .enumerate()
    {
        let n = (i + 1).to_string();
        let before = but_keys(owner.everything().await);
        owner.refuse(table).await;
        let ended = one(&p, &n).await;
        // Nothing is owed: a flush now has nothing of it to write.
        p.persistence.flush().await.unwrap();
        owner.release(table).await;
        let Ended::Refused((), refusal) = ended else {
            panic!("{engine:?}, {table}: {ended:?}");
        };
        assert!(!refusal.permanent, "{engine:?}, {table}: {refusal}");
        assert_eq!(held(&p, REALM, &n), NONE, "{engine:?}, {table}");
        p.persistence.flush().await.unwrap();
        assert_eq!(
            before,
            but_keys(owner.everything().await),
            "{engine:?}, {table}: something of it is stored"
        );
        assert!(matches!(one(&p, &n).await, Ended::Committed(())));
        assert_eq!(held(&p, REALM, &n), ALL);
        // Stored when it answered, without a flush.
        let q = started(engine, &url, true).await;
        assert_eq!(held(&q, REALM, &n), ALL, "{engine:?}, {table}");
    }
    // THE RUNTIME BEFORE UNITS keeps what the store refused.
    let off = started(engine, &url, false).await;
    owner.refuse("sts_minted").await;
    assert!(matches!(one(&off, "off").await, Ended::Committed(())));
    let failed = off.persistence.flush().await;
    assert_eq!(held(&off, REALM, "off"), ALL, "{failed:?}");
    owner.release("sts_minted").await;
    off.persistence.flush().await.unwrap();
    owner.clean().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_refused_at_each_table() {
    refused_at_each_table(Engine::Postgres).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mariadb_refused_at_each_table() {
    refused_at_each_table(Engine::Mariadb).await;
}

/// Ten operations at once, one of which holds what the store never can.
async fn one_bad_value(engine: Engine) {
    let Some(url) = engine.url() else {
        return;
    };
    let _turn = TURN.lock().await;
    let owner = Owner::new(engine, &url).await;
    owner.clean().await;
    let p = started(engine, &url, true).await;
    assert!(matches!(one(&p, "0").await, Ended::Committed(())));
    let bad = match engine {
        Engine::Postgres => "a\u{0}b".to_string(),
        Engine::Mariadb => "x".repeat(400),
    };
    let all = (0..10).map(|i| {
        let (p, bad) = (p.clone(), bad.clone());
        tokio::spawn(async move {
            let n = format!("n{i}");
            let work = async {
                write(&p, REALM, &n, &n);
                if i == 5 {
                    p.directory.put(REALM, entry(&dn(&bad), &[]));
                }
            };
            (i, p.units.run("test", work, |_| true).await)
        })
    });
    for task in all.collect::<Vec<_>>() {
        let (i, ended) = task.await.unwrap();
        match ended {
            Ended::Committed(()) => assert_ne!(i, 5),
            Ended::Refused((), refusal) => {
                assert_eq!((i, refusal.permanent), (5, true), "{refusal}");
                assert_eq!(refusal.code, codes::STS_STORE_0183);
            }
            Ended::RolledBack(()) => panic!("nothing asked for that"),
        }
    }
    let q = started(engine, &url, true).await;
    for i in (0..10).filter(|i| *i != 5) {
        let (_, entry, row) = held(&q, REALM, &format!("n{i}"));
        assert!(entry && row, "{engine:?}: {i}");
    }
    for one in [&p, &q] {
        let (_, entry, row) = held(one, REALM, "n5");
        assert!(!entry && !row, "{engine:?}: the refused one");
        assert!(one.directory.entry_at(REALM, &dn(&bad)).is_none());
    }
    owner.clean().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_one_bad_value_refuses_one_unit() {
    one_bad_value(Engine::Postgres).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mariadb_one_bad_value_refuses_one_unit() {
    one_bad_value(Engine::Mariadb).await;
}

/// The unit is told "not done" and the store may have done it: once the
/// store is back, the two agree that it was not.
async fn a_lost_commit(engine: Engine) {
    let Some(url) = engine.url() else {
        return;
    };
    let _turn = TURN.lock().await;
    let owner = Owner::new(engine, &url).await;
    owner.clean().await;
    let (proxy, through) = Proxy::before(engine, &url).await;
    let p = started(engine, &through, true).await;
    assert!(matches!(one(&p, "0").await, Ended::Committed(())));
    *proxy.armed.lock().unwrap() = Some(Cut::AfterAndGone);
    let ended = one(&p, "1").await;
    assert_eq!(proxy.seen.load(Ordering::SeqCst), 1, "a COMMIT was cut");
    let Ended::Refused((), refusal) = ended else {
        panic!("{engine:?}: {ended:?}");
    };
    assert!(!refusal.permanent);
    assert_eq!(held(&p, REALM, "1"), NONE);
    assert_eq!(held(&p, REALM, "0"), ALL);
    let q = started(engine, &url, true).await;
    assert_eq!(held(&q, REALM, "1"), ALL, "the server had committed it");
    proxy.gone.store(false, Ordering::SeqCst);
    p.persistence.flush().await.unwrap();
    let q = started(engine, &url, true).await;
    assert_eq!(held(&q, REALM, "1"), NONE, "{engine:?}: it is undone");
    assert_eq!(held(&q, REALM, "0"), ALL, "{engine:?}");
    owner.clean().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_a_commit_whose_answer_is_lost_is_undone() {
    a_lost_commit(Engine::Postgres).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mariadb_a_commit_whose_answer_is_lost_is_undone() {
    a_lost_commit(Engine::Mariadb).await;
}

async fn a_new_realm(engine: Engine) {
    let Some(url) = engine.url() else {
        return;
    };
    let _turn = TURN.lock().await;
    let owner = Owner::new(engine, &url).await;
    owner.clean().await;
    let p = started(engine, &url, true).await;
    assert!(matches!(one(&p, "0").await, Ended::Committed(())));
    let make = |p: Arc<Process>| async move {
        let work = async {
            p.lifecycle
                .create("made", "Made", "", "", &Map::new(), false)
                .unwrap();
            write(&p, "made", "1", "1");
        };
        p.units.run("test", work, |_| true).await
    };
    owner.refuse("sts_minted").await;
    let ended = make(p.clone()).await;
    owner.release("sts_minted").await;
    assert!(matches!(ended, Ended::Refused(..)), "{engine:?}: {ended:?}");
    assert!(p.lifecycle.registry().get("made").is_none());
    p.persistence.flush().await.unwrap();
    let q = started(engine, &url, true).await;
    assert!(q.lifecycle.registry().get("made").is_none(), "{engine:?}");
    assert_eq!(owner.count("sts_ldap_entries").await, 1);
    let ended = make(p.clone()).await;
    assert!(matches!(ended, Ended::Committed(())), "{ended:?}");
    let q = started(engine, &url, true).await;
    assert!(q.lifecycle.registry().get("made").is_some(), "{engine:?}");
    assert_eq!(held(&q, "made", "1"), ALL, "{engine:?}");
    owner.clean().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_a_realm_made_by_a_failed_operation_is_gone() {
    a_new_realm(Engine::Postgres).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mariadb_a_realm_made_by_a_failed_operation_is_gone() {
    a_new_realm(Engine::Mariadb).await;
}

// ---------------------------------------------------------------------------
// Histories: amounts moved between rows, each move with a receipt in the
// directory. The receipts say what the balances must be.
// ---------------------------------------------------------------------------

const ACCOUNTS: u64 = 6;

/// Where the next random number comes from; no dependency for a shuffle.
fn next(seed: &mut u64) -> u64 {
    *seed ^= *seed << 13;
    *seed ^= *seed >> 7;
    *seed ^= *seed << 17;
    *seed
}

fn balance(p: &Process, of: &str, n: u64) -> i64 {
    let row = p.minted.in_realm(REALM).get(&format!("{of}{n}"));
    row.map_or(0, |r| r["n"].as_i64().unwrap())
}

/// Moves `amount`, waiting between its writes as a request does.
async fn transfer(p: &Process, of: &str, id: u64, seed: u64) {
    let mut seed = seed;
    let from = next(&mut seed) % ACCOUNTS;
    let to = (from + 1 + next(&mut seed) % (ACCOUNTS - 1)) % ACCOUNTS;
    let amount = (next(&mut seed) % 100) as i64;
    let rows = p.minted.in_realm(REALM);
    let (a, b) = (balance(p, of, from), balance(p, of, to));
    rows.set(&format!("{of}{from}"), json!({ "n": a - amount }));
    tokio::task::yield_now().await;
    let receipt = format!("{from} {to} {amount}");
    let name = dn(&format!("{of}-{id}"));
    p.directory
        .put(REALM, entry(&name, &[("description", &receipt)]));
    p.persistence.directory_changed(Some(&name));
    if seed % 4 == 0 {
        tokio::time::sleep(Duration::from_micros(seed % 700)).await;
    }
    rows.set(&format!("{of}{to}"), json!({ "n": b + amount }));
}

/// The balances held, and the ones the receipts come to.
fn books(p: &Process, of: &str) -> (BTreeMap<u64, i64>, BTreeMap<u64, i64>) {
    let mut due: BTreeMap<u64, i64> = (0..ACCOUNTS).map(|n| (n, 0)).collect();
    let prefix = format!("uid={of}-");
    for (key, e) in p.directory.rows_of(REALM) {
        if !key.starts_with(&prefix) {
            continue;
        }
        let words: Vec<i64> = e.attributes["description"][0]
            .split(' ')
            .map(|w| w.parse().unwrap())
            .collect();
        *due.get_mut(&(words[0] as u64)).unwrap() -= words[2];
        *due.get_mut(&(words[1] as u64)).unwrap() += words[2];
    }
    let held = (0..ACCOUNTS).map(|n| (n, balance(p, of, n))).collect();
    (held, due)
}

fn receipts(p: &Process, of: &str) -> Vec<String> {
    let prefix = format!("uid={of}-");
    let rows = p.directory.rows_of(REALM).into_iter().map(|(k, _)| k);
    let mut out: Vec<String> =
        rows.filter(|k| k.starts_with(&prefix)).collect();
    out.sort();
    out
}

async fn moved_by_many(engine: Engine) {
    let Some(url) = engine.url() else {
        return;
    };
    let _turn = TURN.lock().await;
    let owner = Arc::new(Owner::new(engine, &url).await);
    owner.clean().await;
    let atomic = std::env::var("UNITS_TEST_OFF").is_err();
    let p = started(engine, &url, atomic).await;
    let stop = Arc::new(AtomicBool::new(false));
    let (failing, over) = (owner.clone(), stop.clone());
    let faults = tokio::spawn(async move {
        let tables = ["sts_ldap_entries", "sts_minted", "sts_changes"];
        let mut n = 0;
        while !over.load(Ordering::SeqCst) {
            let table = tables[n % 3];
            failing.refuse(table).await;
            tokio::time::sleep(Duration::from_millis(8)).await;
            failing.release(table).await;
            tokio::time::sleep(Duration::from_millis(25)).await;
            n += 1;
        }
    });
    let (reader, over) = (p.clone(), stop.clone());
    let readers = tokio::task::spawn_blocking(move || {
        let mut read = 0;
        while !over.load(Ordering::SeqCst) {
            let (held, due) = reader.units.view(|| books(&reader, "m"));
            if atomic {
                assert_eq!(held, due, "half an operation was read");
            }
            read += 1;
        }
        read
    });
    let counts = Arc::new([const { AtomicU64::new(0) }; 3]);
    let mut tasks = Vec::new();
    for t in 0..8_u64 {
        let (p, counts) = (p.clone(), counts.clone());
        tasks.push(tokio::spawn(async move {
            let mut seed = 0x9E37_79B9 + t * 7919;
            let mut done = Vec::new();
            for i in 0..60 {
                let id = t * 1000 + i;
                let one = next(&mut seed);
                let run =
                    p.units
                        .run("transfer", transfer(&p, "m", id, one), |_| true);
                // A client that went away, anywhere from the first write
                // to the answer.
                let patience = if one % 3 == 0 {
                    Duration::from_micros(one % 9000)
                } else {
                    Duration::from_secs(60)
                };
                let which = match tokio::time::timeout(patience, run).await {
                    Ok(Ended::Committed(())) => {
                        done.push(dn(&format!("m-{id}")));
                        0
                    }
                    Ok(_) => 1,
                    Err(_) => 2,
                };
                counts[which].fetch_add(1, Ordering::Relaxed);
            }
            done
        }));
    }
    let mut told = Vec::new();
    for t in tasks {
        told.extend(t.await.unwrap());
    }
    stop.store(true, Ordering::SeqCst);
    faults.await.unwrap();
    assert!(readers.await.unwrap() > 0);
    // A unit whose client went away during its commit is still being ended.
    tokio::time::sleep(Duration::from_millis(500)).await;
    p.persistence.flush().await.unwrap();
    let counts: Vec<u64> =
        counts.iter().map(|c| c.load(Ordering::Relaxed)).collect();
    println!("{engine:?}: done, refused, dropped: {counts:?}");
    assert!(!atomic || counts.iter().all(|n| *n > 0), "{counts:?}");
    let q = started(engine, &url, atomic).await;
    for (what, one) in [("held", &p), ("stored", &q)] {
        let (held, due) = books(one, "m");
        assert_eq!(held, due, "{engine:?}: {what}");
        let kept = receipts(one, "m");
        let lost: Vec<_> = told.iter().filter(|k| !kept.contains(k)).collect();
        assert!(lost.is_empty(), "{engine:?}, {what}: lost {lost:?}");
    }
    assert_eq!(receipts(&p, "m"), receipts(&q, "m"), "{engine:?}");
    owner.clean().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn postgres_amounts_moved_by_many_at_once() {
    moved_by_many(Engine::Postgres).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn mariadb_amounts_moved_by_many_at_once() {
    moved_by_many(Engine::Mariadb).await;
}

/// The process that is killed: transfers from many tasks, for ever.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_process_that_only_transfers() {
    let engine = match std::env::var(CHILD).as_deref() {
        Ok("postgres") => Engine::Postgres,
        Ok("mariadb") => Engine::Mariadb,
        _ => return,
    };
    let round = std::env::var("UNITS_KILLED_ROUND").unwrap();
    let atomic = std::env::var("UNITS_TEST_OFF").is_err();
    let p = started(engine, &engine.url().unwrap(), atomic).await;
    let of = format!("k{round}");
    let tasks = (0..4_u64).map(|t| {
        let (p, of) = (p.clone(), of.clone());
        tokio::spawn(async move {
            let mut seed = 0xABCD + t;
            for i in 0..u64::MAX {
                let one = next(&mut seed);
                let work = transfer(&p, &of, t * 1_000_000 + i, one);
                p.units.run("transfer", work, |_| true).await;
            }
        })
    });
    for t in tasks.collect::<Vec<_>>() {
        t.await.unwrap();
    }
}

/// Two processes on one database, the other one killed at any moment, a
/// commit included.
async fn one_of_two_killed(engine: Engine, name: &str) {
    let Some(url) = engine.url() else {
        return;
    };
    let _turn = TURN.lock().await;
    let owner = Owner::new(engine, &url).await;
    owner.clean().await;
    let p = started(engine, &url, true).await;
    let mut stored = 0;
    for round in 0..6_u64 {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "a_process_that_only_transfers"])
            .env(CHILD, name)
            .env("UNITS_KILLED_ROUND", round.to_string())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let before = owner.count("sts_ldap_entries").await;
        let mut mine = 0;
        let mut seed = 77 + round;
        for i in 0..4000 {
            let work = transfer(&p, "s", round * 10_000 + i, next(&mut seed));
            let ended = p.units.run("transfer", work, |_| true).await;
            assert!(matches!(ended, Ended::Committed(())), "{ended:?}");
            mine += 1;
            if owner.count("sts_ldap_entries").await > before + mine + 5 {
                break;
            }
        }
        tokio::time::sleep(Duration::from_micros(round * 1_370)).await;
        child.kill().unwrap();
        child.wait().unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        p.persistence.pull_changes().await.unwrap();
        let q = started(engine, &url, true).await;
        let of = format!("k{round}");
        for (what, one) in [("the other process", &p), ("the store", &q)] {
            for name in ["s", &of] {
                let (held, due) = books(one, name);
                assert_eq!(held, due, "{engine:?} {round} {name}: {what}");
            }
        }
        stored += receipts(&q, &of).len();
    }
    assert!(
        stored > 0,
        "{engine:?}: the killed processes stored nothing"
    );
    owner.clean().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_one_of_two_processes_killed() {
    one_of_two_killed(Engine::Postgres, "postgres").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mariadb_one_of_two_processes_killed() {
    one_of_two_killed(Engine::Mariadb, "mariadb").await;
}

/// A driver that rewrites its files whole is handed them whole, and one
/// that is not there at all leaves the check and the publication.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn units_over_files_and_over_nothing() {
    use sts_store::ldif_driver::LdifDriver;
    use sts_store::persistence::StoreMode;
    let dir = std::env::temp_dir()
        .join(format!("sts-units-ldif-{}", std::process::id()));
    let files = || {
        let d = LdifDriver::new(dir.to_str().unwrap().to_string());
        process_with(StoreMode::Ldif, Some(Arc::new(d)), true)
    };
    let p = files();
    p.persistence.start().await.unwrap();
    for n in ["1", "2"] {
        assert!(matches!(one(&p, n).await, Ended::Committed(())));
    }
    let gone = async {
        p.directory.put(REALM, entry(&dn("3"), &[]));
        sts_store::persistence::LiveDirectory::apply_entry(
            p.directory.as_ref(),
            REALM,
            &dn("1"),
            None,
        );
    };
    let ended = p.units.run("test", gone, |_| true).await;
    assert!(matches!(ended, Ended::Committed(())), "{ended:?}");
    let q = files();
    q.persistence.start().await.unwrap();
    let there = |n: &str| q.directory.entry_at(REALM, &dn(n)).is_some();
    assert_eq!((there("1"), there("2"), there("3")), (false, true, true));
    assert_eq!(q.settings.runtime_overrides().get(ORG), Some(&json!("2")));
    // Neither has a flush to come, which would write into it again.
    q.persistence.stop().await.unwrap();
    p.persistence.stop().await.unwrap();
    std::fs::remove_dir_all(&dir).unwrap();

    let p = process_with(StoreMode::Memory, None, true);
    p.persistence.start().await.unwrap();
    assert!(matches!(one(&p, "1").await, Ended::Committed(())));
    assert_eq!(held(&p, REALM, "1"), ALL);
    let ended = p
        .units
        .run("test", async { write(&p, REALM, "2", "2") }, |_| false)
        .await;
    assert!(matches!(ended, Ended::RolledBack(())));
    assert_eq!(held(&p, REALM, "2"), NONE);
    assert_eq!(p.settings.runtime_overrides().get(ORG), Some(&json!("1")));
}
