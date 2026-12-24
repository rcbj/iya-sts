// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What a connection that is out when the store closes had begun is not
//! stored, on both engines.

#![allow(clippy::unwrap_used)] // tests

use mysql_async::prelude::Queryable as _;
use sts_guards::databases::Database;

use crate::driver::Driver as _;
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

/// A connection taken from the pool itself is one that a close does not know
/// of: a stopped process would go on writing over it. Two places take one,
/// `conn()` and `begin()`, and the committer's own is held where it is taken.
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
            "pool.get_conn(",
            "side.get_conn(",
            "pool.start_transaction(",
        ] {
            for _ in 0..code.matches(how).count() {
                taken.push(format!("{name}: {how}"));
            }
        }
    }
    taken.sort();
    let known = [
        "mariadb.rs: pool.get_conn(",
        "mariadb.rs: pool.start_transaction(",
        "mariadb.rs: side.get_conn(",
    ];
    assert_eq!(taken, known, "taken past conn() and begin()");
}
