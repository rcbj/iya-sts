// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WAITING FOR WHAT THE OTHER NODES COMMITTED (`replication.rs`'s
//! `caught_up()`), over a log that is given and, for a unit of work, over
//! both databases with the log's table locked by somebody else:
//!
//! * a page that takes longer than one reader waits is applied all the
//!   same, and the next reader has it;
//! * a store that is only busy costs an operation time and not a refusal;
//!   one that stays away refuses it in time, and says which of the two;
//! * the wait ends before a claim the operation holds does;
//! * rows applied a run at a time are each taken once and in their order,
//!   whatever becomes of one of them, and a page is passed over by nobody.

#![allow(clippy::unwrap_used)] // a test file

mod support;

use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Map, Value as Json};
use sts_core::unit::{self, Ended};
use sts_store::driver::{
    ChangeLog, ChangeRow, Directory, Driver, StoreError, StoreFuture,
};
use sts_store::model::{DirectoryChange, DirectoryOutcome};
use sts_store::replication::{Applier, Behind, Replication};
use sts_store::shadow::EntryLookup;
use sts_store::StoredEntry;
use support::{entry, process_with, Engine, Owner, Process, TURN};
use tokio::time::Instant;

/// A log of `last` rows, which cannot be read while it is `out`.
#[derive(Default)]
struct Log {
    last: AtomicI64,
    out: AtomicBool,
    asked: AtomicU64,
}

impl ChangeLog for Log {
    fn origin(&self) -> String {
        "here".to_string()
    }
    fn latest_change_seq(&self) -> StoreFuture<'_, i64> {
        Box::pin(async { Ok(self.last.load(Ordering::SeqCst)) })
    }
    fn changes_since(
        &self,
        after: i64,
        _limit: i64,
    ) -> StoreFuture<'_, Vec<ChangeRow>> {
        Box::pin(async move {
            self.asked.fetch_add(1, Ordering::SeqCst);
            if self.out.load(Ordering::SeqCst) {
                return Err(StoreError::new("nobody answers"));
            }
            let row = |seq: i64| ChangeRow {
                seq,
                origin: "elsewhere".to_string(),
                kind: "directory".to_string(),
                realm: "default".to_string(),
                key: seq.to_string(),
            };
            let last = self.last.load(Ordering::SeqCst);
            Ok((after + 1..=last).map(row).collect())
        })
    }
    fn changes_at(&self, _seqs: Vec<i64>) -> StoreFuture<'_, Vec<ChangeRow>> {
        Box::pin(async { Ok(Vec::new()) })
    }
    fn read_entry<'a>(
        &'a self,
        _realm: &'a str,
        _key: &'a str,
    ) -> StoreFuture<'a, Option<StoredEntry>> {
        Box::pin(async { Ok(None) })
    }
}

impl Driver for Log {
    fn change_log(&self) -> Option<&dyn ChangeLog> {
        Some(self)
    }
    fn name(&self) -> &'static str {
        "given"
    }
    fn follow_realms(&self, _: sts_store::realm_rows::RealmsOf) {}
    fn open(&self) -> StoreFuture<'_, ()> {
        Box::pin(async { Ok(()) })
    }
    fn close(&self) -> StoreFuture<'_, ()> {
        Box::pin(async { Ok(()) })
    }
    fn load_directory(&self) -> StoreFuture<'_, Option<Directory>> {
        Box::pin(async { Ok(None) })
    }
    fn load_realms(&self) -> StoreFuture<'_, Option<Vec<Json>>> {
        Box::pin(async { Ok(None) })
    }
    fn load_overrides(&self) -> StoreFuture<'_, Option<Map<String, Json>>> {
        Box::pin(async { Ok(None) })
    }
    fn save_directory<'a>(
        &'a self,
        _change: &'a DirectoryChange,
    ) -> StoreFuture<'a, Vec<DirectoryOutcome>> {
        Box::pin(async { Ok(Vec::new()) })
    }
    fn save_realms<'a>(&'a self, _rows: &'a [Json]) -> StoreFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }
    fn save_overrides<'a>(
        &'a self,
        _overrides: &'a Map<String, Json>,
    ) -> StoreFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }
}

/// Takes `each` over a row, and says which it took.
struct Slow {
    each: Duration,
    took: Mutex<Vec<i64>>,
}

impl Applier for Slow {
    fn run_of(&self, _kind: &str) -> Option<&'static str> {
        None
    }
    fn apply<'a>(&'a self, row: &'a ChangeRow) -> StoreFuture<'a, ()> {
        Box::pin(async move {
            tokio::time::sleep(self.each).await;
            self.took.lock().unwrap().push(row.seq);
            Ok(())
        })
    }
}

fn over(each: u64) -> (Arc<Log>, Arc<Slow>, Arc<Replication>) {
    let log = Arc::new(Log::default());
    heard();
    let slow = Arc::new(Slow {
        each: Duration::from_millis(each),
        took: Mutex::default(),
    });
    let applier: Arc<dyn Applier> = slow.clone();
    let r = Replication::new(log.clone(), Arc::downgrade(&applier), 0);
    (log, slow, r)
}

/// Every line is written, as in a service. Where nobody listens to a line
/// what it says is not worked out either, and a lock that it takes twice is
/// not seen.
fn heard() {
    static HEARD: std::sync::Once = std::sync::Once::new();
    HEARD.call_once(|| {
        let all = tracing_subscriber::registry();
        tracing::subscriber::set_global_default(all).unwrap();
    });
}

/// A start says how far it is and goes on.
#[tokio::test(start_paused = true)]
async fn a_start_that_takes_long_says_so_and_is_finished() {
    let (log, slow, r) = over(1000);
    log.last.store(12, Ordering::SeqCst);
    assert!(r.catch_up().await);
    assert_eq!(slow.took.lock().unwrap().len(), 12);
}

/// Ten rows of a second each, and readers that wait for less than five: the
/// second or the third has them, and no row is applied twice.
#[tokio::test(start_paused = true)]
async fn a_page_slower_than_its_readers_is_finished() {
    let (log, slow, r) = over(1000);
    log.last.store(10, Ordering::SeqCst);
    assert!(!r.sync_now().await.caught_up);
    // A client that went away takes nothing with it either.
    let gone = tokio::time::timeout(Duration::from_secs(1), r.sync_now());
    assert!(gone.await.is_err());
    assert!(r.sync_now().await.caught_up, "{:?}", slow.took);
    let all: Vec<i64> = (1..=10).collect();
    assert_eq!(*slow.took.lock().unwrap(), all);
}

#[tokio::test(start_paused = true)]
async fn a_store_that_is_out_is_asked_now_and_then() {
    let (log, _slow, r) = over(0);
    let limit = Duration::from_secs(10);
    log.out.store(true, Ordering::SeqCst);
    let began = Instant::now();
    let why = r.caught_up(limit).await.unwrap_err();
    assert_eq!(why, Behind::Failed("nobody answers".to_string()));
    assert!(began.elapsed() < limit + Duration::from_secs(1));
    let asked = log.asked.load(Ordering::SeqCst);
    assert!((10..=101).contains(&asked), "{asked} questions");

    let back = log.clone();
    let later = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(8)).await;
        back.out.store(false, Ordering::SeqCst);
    });
    assert_eq!(r.caught_up(limit).await, Ok(()));
    later.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_store_that_is_read_still_says_so() {
    let (log, _slow, r) = over(1000);
    log.last.store(10, Ordering::SeqCst);
    let short = Duration::from_secs(3);
    assert_eq!(r.caught_up(short).await, Err(Behind::Reading));
}

/// Applies runs. One row is refused, or never ends; and a run may be refused
/// as a whole, with nothing applied.
#[derive(Default)]
struct Runs {
    refused: i64,
    endless: AtomicI64,
    whole: bool,
    took: Mutex<Vec<i64>>,
    /// How many rows each run had.
    runs: Mutex<Vec<usize>>,
}

impl Applier for Runs {
    fn apply<'a>(&'a self, row: &'a ChangeRow) -> StoreFuture<'a, ()> {
        Box::pin(async move {
            // Long, but no longer than one row may take.
            tokio::time::sleep(Duration::from_secs(2)).await;
            if row.seq == self.endless.load(Ordering::SeqCst) {
                std::future::pending::<()>().await;
            }
            if row.seq == self.refused {
                return Err(StoreError::new("not this one"));
            }
            self.took.lock().unwrap().push(row.seq);
            Ok(())
        })
    }
    fn run_of(&self, _kind: &str) -> Option<&'static str> {
        Some("any")
    }
    fn apply_run<'a>(
        &'a self,
        rows: &'a [&'a ChangeRow],
    ) -> StoreFuture<'a, Vec<Result<(), StoreError>>> {
        Box::pin(async move {
            self.runs.lock().unwrap().push(rows.len());
            if self.whole {
                return Err(StoreError::new("too many rows"));
            }
            let endless = self.endless.load(Ordering::SeqCst);
            let mut answers = Vec::new();
            for row in rows {
                if row.seq == endless {
                    std::future::pending::<()>().await;
                }
                if row.seq == self.refused {
                    answers.push(Err(StoreError::new("not this one")));
                    continue;
                }
                self.took.lock().unwrap().push(row.seq);
                answers.push(Ok(()));
            }
            Ok(answers)
        })
    }
}

fn in_runs(runs: Runs) -> (Arc<Log>, Arc<Runs>, Arc<Replication>) {
    heard();
    let (log, runs) = (Arc::new(Log::default()), Arc::new(runs));
    let applier: Arc<dyn Applier> = runs.clone();
    let r = Replication::new(log.clone(), Arc::downgrade(&applier), 0);
    (log, runs, r)
}

/// The row is said and passed over, as it was when each row was applied by
/// itself; the others of its run are taken once each and in their order.
#[tokio::test(start_paused = true)]
async fn a_bad_row_of_a_run_neither_loses_nor_repeats_another() {
    for whole in [false, true] {
        let (log, runs, r) = in_runs(Runs {
            refused: 30,
            whole,
            ..Runs::default()
        });
        log.last.store(60, Ordering::SeqCst);
        assert_eq!(r.pull().await, Ok(60), "{whole}");
        let others: Vec<i64> = (1..=60).filter(|n| *n != 30).collect();
        assert_eq!(*runs.took.lock().unwrap(), others, "{whole}");
        assert_eq!(*runs.runs.lock().unwrap(), [25, 25, 10], "{whole}");
        assert_eq!(r.pull().await, Ok(60), "{whole}");
        assert_eq!(runs.took.lock().unwrap().len(), 59, "{whole}: again");
    }
}

/// The position stays before the page, and the next pull reads it again.
#[tokio::test(start_paused = true)]
async fn a_run_that_never_ends_is_not_passed_over() {
    for whole in [false, true] {
        let (log, runs, r) = in_runs(Runs {
            endless: AtomicI64::new(30),
            whole,
            ..Runs::default()
        });
        log.last.store(60, Ordering::SeqCst);
        assert!(r.pull().await.is_err(), "{whole}");
        let before: Vec<i64> = (1..30).collect();
        assert_eq!(*runs.took.lock().unwrap(), before, "{whole}");
        runs.took.lock().unwrap().clear();
        runs.endless.store(0, Ordering::SeqCst);
        assert_eq!(r.pull().await, Ok(60), "{whole}");
        let all: Vec<i64> = (1..=60).collect();
        assert_eq!(*runs.took.lock().unwrap(), all, "{whole}");
    }
}

/// The log's table, locked by somebody else for `held`.
async fn locked(
    engine: Engine,
    url: &str,
    held: Duration,
) -> tokio::task::JoinHandle<()> {
    let other = Owner::new(engine, url).await;
    let (lock, unlock) = match engine {
        Engine::Postgres => (
            "BEGIN; LOCK TABLE sts_changes IN ACCESS EXCLUSIVE MODE",
            "COMMIT",
        ),
        Engine::Mariadb => ("LOCK TABLES sts_changes WRITE", "UNLOCK TABLES"),
    };
    other.run(lock).await;
    tokio::spawn(async move {
        tokio::time::sleep(held).await;
        other.run(unlock).await;
    })
}

fn dn(n: &str) -> String {
    format!("uid={n},dc=example,dc=com")
}

/// An operation that may be done only while somebody may still act.
async fn act(p: &Process, n: &str, claim: Option<Duration>) -> Ended<()> {
    let work = async {
        if let Some(claim) = claim {
            unit::no_later_than(Instant::now() + claim);
        }
        unit::provided((0, "somebody".to_string()), "may act", || true);
        p.directory.put("default", entry(&dn(n), &[("cn", n)]));
        p.persistence.directory_changed(Some(&dn(n)));
    };
    p.units.run("test", work, |_| true).await
}

async fn a_busy_store(engine: Engine) {
    let Some(url) = engine.url() else {
        return;
    };
    let _turn = TURN.lock().await;
    let owner = Owner::new(engine, &url).await;
    owner.clean().await;
    let p = process_with(engine.mode(), Some(engine.driver(&url)), true);
    p.persistence.start().await.unwrap();
    let stored = |n: &str| {
        let sql = format!(
            "SELECT dn_key FROM sts_ldap_entries WHERE dn_key = '{}'",
            dn(n)
        );
        let owner = &owner;
        async move { owner.texts(&sql).await.len() }
    };

    // Longer than one reader of the log waits.
    let other = locked(engine, &url, Duration::from_secs(7)).await;
    let ended = act(&p, "1", None).await;
    assert!(
        matches!(ended, Ended::Committed(())),
        "{engine:?}: {ended:?}"
    );
    assert_eq!(stored("1").await, 1);
    other.await.unwrap();

    // A claim that ends first ends the wait.
    let other = locked(engine, &url, Duration::from_secs(8)).await;
    let began = Instant::now();
    let ended = act(&p, "2", Some(Duration::from_secs(5))).await;
    assert!(matches!(ended, Ended::Refused(..)), "{engine:?}: {ended:?}");
    assert!(began.elapsed() < Duration::from_secs(5));
    other.await.unwrap();

    // And so does the operation's own limit.
    let limit = "workers.readBarrierTimeoutMs";
    p.settings.set_override(limit, json!(3000)).unwrap();
    let other = locked(engine, &url, Duration::from_secs(8)).await;
    let began = Instant::now();
    let ended = act(&p, "3", None).await;
    let Ended::Refused((), refusal) = ended else {
        panic!("{engine:?}: {ended:?}");
    };
    assert!(!refusal.permanent);
    assert!(refusal.why.contains("still being read"), "{refusal}");
    assert!(began.elapsed() < Duration::from_secs(5));
    other.await.unwrap();

    // Nothing of what was refused is kept, and the next one is as ever.
    let ended = act(&p, "4", None).await;
    assert!(
        matches!(ended, Ended::Committed(())),
        "{engine:?}: {ended:?}"
    );
    for (n, there) in [("2", 0), ("3", 0), ("4", 1)] {
        assert_eq!(stored(n).await, there, "{engine:?}: {n}");
        let here = p.directory.entry_at("default", &dn(n)).is_some();
        assert_eq!(here, there == 1, "{engine:?}: {n}");
    }
    p.persistence.stop().await.unwrap();
    owner.clean().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_that_is_busy_costs_time_and_no_refusal() {
    a_busy_store(Engine::Postgres).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mariadb_that_is_busy_costs_time_and_no_refusal() {
    a_busy_store(Engine::Mariadb).await;
}
