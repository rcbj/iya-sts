// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A connection of the pool is set up the same at its second use.

#![allow(clippy::unwrap_used)] // tests

use mysql_async::prelude::Queryable as _;
use sts_guards::databases::Database;

use super::MariadbDriver;

type Session = (u64, String, String, String, String);

async fn session(driver: &MariadbDriver) -> Session {
    let asked = "SELECT CONNECTION_ID(), @@SESSION.tx_isolation, \
                 @@SESSION.time_zone, @@SESSION.collation_connection, \
                 @@SESSION.sql_mode";
    let mut conn = driver.conn().await.unwrap();
    conn.query_first(asked).await.unwrap().unwrap()
}

#[tokio::test]
async fn a_connection_used_again_is_set_up_as_it_was() {
    let Some(url) = Database::Mariadb.address() else {
        return;
    };
    let driver = MariadbDriver::new(&url, false, "", 2).unwrap();
    let first = session(&driver).await;
    assert_eq!(first.1, "READ-COMMITTED");
    assert_eq!(first.2, "+00:00");
    assert_eq!(first.3, "utf8mb4_nopad_bin");
    assert!(first.4.contains("PIPES_AS_CONCAT"), "{}", first.4);
    let mut again = 0;
    for _ in 0..8 {
        let next = session(&driver).await;
        again += usize::from(next.0 == first.0);
        assert_eq!((next.1, next.2, next.3), {
            let first = first.clone();
            (first.1, first.2, first.3)
        });
        assert_eq!(next.4, first.4);
    }
    assert!(again > 0, "no connection was used twice");
}

#[tokio::test]
async fn what_was_left_open_is_rolled_back_before_the_next_use() {
    let Some(url) = Database::Mariadb.address() else {
        return;
    };
    let driver = MariadbDriver::new(&url, false, "", 2).unwrap();
    for _ in 0..4 {
        let mut conn = driver.conn().await.unwrap();
        let open = "SELECT @@SESSION.in_transaction";
        let held: Option<u64> = conn.query_first(open).await.unwrap();
        assert_eq!(held, Some(0));
        let options = mysql_async::TxOpts::default();
        let mut left = conn.start_transaction(options).await.unwrap();
        let held: Option<u64> = left.query_first(open).await.unwrap();
        assert_eq!(held, Some(1));
    }
}
