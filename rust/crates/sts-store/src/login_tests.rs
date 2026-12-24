// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What a connection is waited for, and how long a statement may take.

#![allow(clippy::unwrap_used)] // tests

use std::time::Instant;

use mysql_async::prelude::Queryable as _;
use sts_guards::databases::Database;

use super::*;
use crate::mariadb::MariadbDriver;
use crate::postgres::PostgresDriver;

const TIGHT: Pooling = Pooling {
    connections: 2,
    wait: Duration::from_millis(300),
    connect: Duration::from_secs(5),
    idle: Duration::from_millis(400),
};

#[tokio::test]
async fn postgres_waits_so_long_and_no_longer() {
    let Some(url) = Database::Postgres.address() else {
        return;
    };
    let driver = PostgresDriver::new(&url, false, 10).unwrap();
    let driver = driver.pooled(TIGHT).unwrap();
    let one = driver.client().await.unwrap();
    let two = driver.client().await.unwrap();
    let asked = Instant::now();
    let e = driver.client().await.err().unwrap().to_string();
    assert!(e.contains("persistence.poolWaitMs"), "{e}");
    assert!(asked.elapsed() < Duration::from_secs(3));
    drop((one, two));

    // One is taken, so what is left over is let go of.
    tokio::time::sleep(Duration::from_millis(700)).await;
    let one = driver.client().await.unwrap();
    assert_eq!(driver.connections(), 1);

    driver.bound_statements(200).unwrap();
    let sleep = "SELECT pg_sleep(0.6)";
    one.simple_query(sleep).await.unwrap();
    let after = driver.client().await.unwrap();
    let e = after.simple_query(sleep).await.unwrap_err();
    assert_eq!(e.code().unwrap().code(), "57014");
    driver.bound_statements(0).unwrap();
    let after = driver.client().await.unwrap();
    after.simple_query(sleep).await.unwrap();
}

#[tokio::test]
async fn mariadb_waits_so_long_and_no_longer() {
    let Some(url) = Database::Mariadb.address() else {
        return;
    };
    let driver = MariadbDriver::new(&url, false, "", 10).unwrap();
    let connect = Duration::from_millis(500);
    let driver = driver.pooled(Pooling { connect, ..TIGHT }).unwrap();
    let one = driver.conn().await.unwrap();
    let two = driver.conn().await.unwrap();
    let asked = Instant::now();
    let e = driver.conn().await.err().unwrap().to_string();
    assert!(e.contains("persistence.poolWaitMs"), "{e}");
    assert!(asked.elapsed() < Duration::from_secs(3));
    drop((one, two));

    driver.bound_statements(200).unwrap();
    let long = "SELECT SLEEP(2)";
    let mut after = driver.conn().await.unwrap();
    let e = after.query_drop(long).await.unwrap_err();
    assert!(matches!(e, mysql_async::Error::Server(e) if e.code == 1969));
}

/// A server that takes a connection and says nothing, as one does whose
/// machine is gone: nobody waits for it longer than for a connection.
#[tokio::test]
async fn a_server_that_says_nothing_is_not_waited_for() {
    let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = silent.local_addr().unwrap().port();
    let taking = tokio::spawn(async move {
        let mut taken = Vec::new();
        while let Ok(one) = silent.accept().await {
            taken.push(one);
        }
    });
    let connect = Duration::from_millis(300);
    let how = Pooling { connect, ..TIGHT };
    let asked = Instant::now();
    let url = format!("postgres://a:b@127.0.0.1:{port}/c");
    let driver = PostgresDriver::new(&url, false, 2).unwrap();
    let e = driver.pooled(how).unwrap().client().await.err().unwrap();
    let e = e.to_string();
    assert!(e.contains("persistence.connectTimeoutMs"), "{e}");
    let url = format!("mysql://a:b@127.0.0.1:{port}/c");
    let driver = MariadbDriver::new(&url, false, "", 2).unwrap();
    let e = driver.pooled(how).unwrap().conn().await.err().unwrap();
    let e = e.to_string();
    assert!(e.contains("persistence.connectTimeoutMs"), "{e}");
    assert!(asked.elapsed() < Duration::from_secs(4), "{asked:?}");
    taking.abort();
}
