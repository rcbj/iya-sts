// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What a connection that is out when the store closes had begun is not
//! stored, on both engines.

#![allow(clippy::unwrap_used)] // tests

use std::sync::Arc;
use std::time::{Duration, Instant};

use mysql_async::prelude::Queryable as _;
use sts_guards::databases::Database;

use crate::driver::{Driver as _, StoreError};
use crate::login::{Login as _, Pooling};
use crate::mariadb::MariadbDriver;
use crate::postgres::PostgresDriver;

const TABLE: &str = "CREATE TABLE IF NOT EXISTS late_writes (n INT)";
const LOCKED: &str = "CREATE TABLE IF NOT EXISTS late_locked (n INT)";
const EMPTY: &str = "DELETE FROM late_writes";
const EMPTY_LOCKED: &str = "DELETE FROM late_locked";
const WRITE: &str = "INSERT INTO late_writes (n) VALUES (1)";
const COUNT: &str = "SELECT COUNT(*) FROM late_writes";
const WRITE_LOCKED: &str = "INSERT INTO late_locked (n) VALUES (1)";
const COUNT_LOCKED: &str = "SELECT COUNT(*) FROM late_locked";
const WRITE_BEFORE: &str = "INSERT INTO late_before (n) VALUES (1)";
const COUNT_BEFORE: &str = "SELECT COUNT(*) FROM late_before";
const GONE_BEFORE: &str = "DROP TABLE late_before";
/// More than a close takes, so that whoever is let go sooner was let go by it.
const LONG: Pooling = Pooling {
    connections: 2,
    wait: Duration::from_secs(20),
    connect: Duration::from_secs(5),
    idle: Duration::from_secs(30),
};

fn no(e: impl std::fmt::Display) -> StoreError {
    StoreError::new(e.to_string())
}

const GONE: &str = "DROP TABLE late_writes, late_locked";

#[tokio::test]
async fn postgres_undoes_what_was_open_at_the_close() {
    let Some(url) = Database::Postgres.address() else {
        return;
    };
    let driver = PostgresDriver::new(&url, false, 3).unwrap();
    let mut open = driver.client().await.unwrap();
    let idle = driver.client().await.unwrap();
    let other = PostgresDriver::new(&url, false, 2).unwrap();
    let mut locks = other.client().await.unwrap();
    for sql in [TABLE, LOCKED, EMPTY, EMPTY_LOCKED] {
        open.batch_execute(sql).await.unwrap();
    }
    // One statement waits for a lock that somebody else has.
    let lock = locks.transaction().await.unwrap();
    lock.batch_execute("LOCK TABLE late_locked IN SHARE MODE")
        .await
        .unwrap();
    let waits = driver.client().await.unwrap();
    let waiting = tokio::spawn(async move {
        waits.batch_execute(WRITE_LOCKED).await.is_err()
    });
    let tx = open.transaction().await.unwrap();
    tx.batch_execute(WRITE).await.unwrap();
    driver.close().await.unwrap();
    lock.commit().await.unwrap();
    assert!(waiting.await.unwrap());
    assert!(tx.commit().await.is_err());
    assert!(idle.batch_execute(WRITE).await.is_err());
    assert!(driver.client().await.is_err());

    for count in [COUNT, COUNT_LOCKED] {
        let held: i64 = locks.query_one(count, &[]).await.unwrap().get(0);
        assert_eq!(held, 0, "{count}");
    }
    locks.batch_execute(GONE).await.unwrap();
    drop(locks);
    other.close().await.unwrap();
}

#[tokio::test]
async fn mariadb_undoes_what_was_open_at_the_close() {
    let Some(url) = Database::Mariadb.address() else {
        return;
    };
    let driver = MariadbDriver::new(&url, false, "", 3).unwrap();
    let mut idle = driver.conn().await.unwrap();
    for sql in [TABLE, LOCKED, EMPTY, EMPTY_LOCKED] {
        idle.query_drop(sql).await.unwrap();
    }
    let other = MariadbDriver::new(&url, false, "", 2).unwrap();
    let mut locks = other.conn().await.unwrap();
    locks
        .query_drop("LOCK TABLES late_locked READ")
        .await
        .unwrap();
    let mut waits = driver.conn().await.unwrap();
    let waiting =
        tokio::spawn(
            async move { waits.query_drop(WRITE_LOCKED).await.is_err() },
        );
    let mut tx = driver.begin().await.unwrap();
    tx.query_drop(WRITE).await.unwrap();
    driver.close().await.unwrap();
    locks.query_drop("UNLOCK TABLES").await.unwrap();
    assert!(waiting.await.unwrap());
    assert!(tx.commit().await.is_err());
    assert!(idle.query_drop(WRITE).await.is_err());
    assert!(driver.conn().await.is_err());

    for count in [COUNT, COUNT_LOCKED] {
        let held: Option<u64> = locks.query_first(count).await.unwrap();
        assert_eq!(held, Some(0), "{count}");
    }
    locks.query_drop(GONE).await.unwrap();
    drop(locks);
    other.close().await.unwrap();
}

/// Whoever holds a connection of the pool that a renewed login replaced is
/// ended by the close as the others are; whoever waits for a free one is told
/// at once, and does not wait out `persistence.poolWaitMs` first.
#[tokio::test]
async fn postgres_ends_those_of_a_pool_of_before_and_who_waits() {
    let Some(url) = Database::Postgres.address() else {
        return;
    };
    let driver = PostgresDriver::new(&url, false, 2).unwrap();
    let driver = driver.pooled(LONG).unwrap();
    let own = "CREATE TABLE IF NOT EXISTS late_before (n INT)";
    let mut before = driver.client().await.unwrap();
    before.batch_execute(own).await.unwrap();
    before
        .batch_execute("DELETE FROM late_before")
        .await
        .unwrap();
    let open = before.transaction().await.unwrap();
    open.batch_execute(WRITE_BEFORE).await.unwrap();
    driver.dial_with(driver.credentials()).unwrap();
    let now = [
        driver.client().await.unwrap(),
        driver.client().await.unwrap(),
    ];
    let driver = Arc::new(driver);
    let waits = driver.clone();
    let waiting = tokio::spawn(async move {
        let one = waits.client().await?;
        one.batch_execute(WRITE_BEFORE).await.map_err(no)
    });
    while driver.waiting() == 0 {
        tokio::task::yield_now().await;
    }
    let asked = Instant::now();
    driver.close().await.unwrap();
    assert!(waiting.await.unwrap().is_err());
    assert!(asked.elapsed() < LONG.wait, "{asked:?}");
    assert!(open.commit().await.is_err());
    for one in now {
        assert!(one.batch_execute(WRITE_BEFORE).await.is_err());
    }
    // Nor does a login that is renewed after it open the store again.
    driver.dial_with(driver.credentials()).unwrap();
    assert!(driver.client().await.is_err());

    let other = PostgresDriver::new(&url, false, 2).unwrap();
    let one = other.client().await.unwrap();
    let held = one.query_one(COUNT_BEFORE, &[]).await.unwrap();
    assert_eq!(held.get::<_, i64>(0), 0);
    one.batch_execute(GONE_BEFORE).await.unwrap();
    drop(one);
    other.close().await.unwrap();
}

#[tokio::test]
async fn mariadb_ends_those_of_a_pool_of_before_and_who_waits() {
    let Some(url) = Database::Mariadb.address() else {
        return;
    };
    let driver = MariadbDriver::new(&url, false, "", 2).unwrap();
    let driver = driver.pooled(LONG).unwrap();
    let mut before = driver.conn().await.unwrap();
    let own = "CREATE TABLE IF NOT EXISTS late_before (n INT)";
    before.query_drop(own).await.unwrap();
    before.query_drop("DELETE FROM late_before").await.unwrap();
    let mut open = driver.begin().await.unwrap();
    open.query_drop(WRITE_BEFORE).await.unwrap();
    driver.dial_with(driver.credentials()).unwrap();
    let now = [driver.conn().await.unwrap(), driver.conn().await.unwrap()];
    let driver = Arc::new(driver);
    let waits = driver.clone();
    let waiting = tokio::spawn(async move {
        let mut one = waits.conn().await?;
        one.query_drop(WRITE_BEFORE).await.map_err(no)
    });
    while driver.waiting() == 0 {
        tokio::task::yield_now().await;
    }
    let asked = Instant::now();
    driver.close().await.unwrap();
    assert!(waiting.await.unwrap().is_err());
    assert!(asked.elapsed() < LONG.wait, "{asked:?}");
    assert!(open.commit().await.is_err());
    for mut one in now {
        assert!(one.query_drop(WRITE_BEFORE).await.is_err());
    }
    assert!(before.query_drop(WRITE_BEFORE).await.is_err());
    // Nor does a login that is renewed after it open the store again.
    driver.dial_with(driver.credentials()).unwrap();
    assert!(driver.conn().await.is_err());

    let other = MariadbDriver::new(&url, false, "", 2).unwrap();
    let mut one = other.conn().await.unwrap();
    let held: Option<u64> = one.query_first(COUNT_BEFORE).await.unwrap();
    assert_eq!(held, Some(0));
    one.query_drop(GONE_BEFORE).await.unwrap();
    drop(one);
    other.close().await.unwrap();
}

/// Who is dropped in the middle of a statement holds nothing any more, and
/// the server is still at it: once it had its lock, the row would be stored.
#[tokio::test]
async fn mariadb_ends_a_statement_nobody_waits_for() {
    let Some(url) = Database::Mariadb.address() else {
        return;
    };
    let other = MariadbDriver::new(&url, false, "", 2).unwrap();
    let mut locks = other.conn().await.unwrap();
    for sql in [
        "CREATE TABLE IF NOT EXISTS late_dropped (n INT)",
        "DELETE FROM late_dropped",
        "LOCK TABLES late_dropped READ",
    ] {
        locks.query_drop(sql).await.unwrap();
    }
    let driver = MariadbDriver::new(&url, false, "", 2).unwrap();
    let mut writes = driver.conn().await.unwrap();
    let id = writes.id();
    let write = "INSERT INTO late_dropped (n) VALUES (1)";
    let writing = tokio::spawn(async move { writes.query_drop(write).await });
    let mut looks = driver.conn().await.unwrap();
    let there = format!(
        "SELECT COUNT(*) FROM information_schema.processlist \
         WHERE id = {id} AND info LIKE 'INSERT INTO late_dropped%'"
    );
    while looks.query_first::<u64, _>(&there).await.unwrap() != Some(1) {
        tokio::task::yield_now().await;
    }
    drop(looks);
    writing.abort();
    assert!(writing.await.unwrap_err().is_cancelled());
    driver.close().await.unwrap();
    locks.query_drop("UNLOCK TABLES").await.unwrap();
    let count = "SELECT COUNT(*) FROM late_dropped";
    let held: Option<u64> = locks.query_first(count).await.unwrap();
    assert_eq!(held, Some(0));
    locks.query_drop("DROP TABLE late_dropped").await.unwrap();
    drop(locks);
    other.close().await.unwrap();
}

/// A connection taken from the pool itself is one that a close does not know
/// of: a stopped process would go on writing over it. Three places take one,
/// `conn()`, `side()` and `begin()`, each held where it is taken. Two more
/// make one that is no pool's: a login that is tried, and the close itself.
#[test]
fn every_connection_of_mariadb_is_held() {
    let from = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut left = vec![from];
    let mut taken = Vec::new();
    while let Some(at) = left.pop() {
        if at.is_dir() {
            let all = std::fs::read_dir(&at).unwrap();
            left.extend(all.map(|one| one.unwrap().path()));
            continue;
        }
        let name = at.file_name().unwrap().to_string_lossy().into_owned();
        if name.ends_with("_tests.rs") || !name.ends_with(".rs") {
            continue;
        }
        let text = std::fs::read_to_string(&at).unwrap();
        let code: String = text.split_whitespace().collect();
        for how in [
            ".get_conn(",
            ".start_transaction(",
            "Conn::new(",
            "Conn::from_url(",
        ] {
            for _ in 0..code.matches(how).count() {
                taken.push(format!("{name}: {how}"));
            }
        }
    }
    taken.sort();
    let known = [
        "mariadb.rs: .get_conn(",
        "mariadb.rs: .get_conn(",
        "mariadb.rs: .start_transaction(",
        "mariadb.rs: Conn::new(",
        "mariadb.rs: Conn::new(",
        "mariadb.rs: Conn::new(",
    ];
    assert_eq!(taken, known, "taken past conn(), side() and begin()");
}
