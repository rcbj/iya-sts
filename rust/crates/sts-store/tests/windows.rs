// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The refused passwords every node counts (#1590): two processes on one
//! database count one identity's failures at once, both read the sum, and
//! the store holds no name. On the engines `STS_TEST_DATABASE_URL` and
//! `STS_TEST_MARIADB_URL` name; one that is not named is said to be
//! unchecked.

#![allow(clippy::unwrap_used)] // a test file

use std::collections::HashMap;
use std::sync::Arc;

use serde_json::json;
use sts_core::mode::Mode;
use sts_core::realm::{RealmRegistry, SettingsEnvironment};
use sts_core::realm_lifecycle::RealmLifecycle;
use sts_core::settings::Settings;
use sts_core::windows::{
    shared_failures, SharedWindows, Unshared, FAILURE_WINDOW_MS,
    RATE_LIMIT_SCOPE,
};
use sts_store::mariadb::MariadbDriver;
use sts_store::persistence::{MemoryDirectory, Persistence, StoreMode};
use sts_store::postgres::PostgresDriver;
use sts_store::windows::StoreWindows;
use sts_store::Driver;

fn process(mode: StoreMode, driver: Arc<dyn Driver>) -> Arc<Persistence> {
    let settings = Arc::new(Settings::new(
        json!({ "persistence": { "writeDelay": 0 } }),
        HashMap::new(),
    ));
    let registry = Arc::new(RealmRegistry::new(Arc::new(
        SettingsEnvironment::new(settings.clone(), Vec::new()),
    )));
    let lifecycle = RealmLifecycle::new(
        registry,
        settings.clone(),
        Arc::new(Mode::new(settings.clone())),
    );
    Persistence::new(
        mode,
        Some(driver),
        settings,
        lifecycle,
        Arc::new(MemoryDirectory::default()),
    )
}

async fn check(mode: StoreMode, driver: impl Fn() -> Arc<dyn Driver>) {
    let (a, b) = (process(mode, driver()), process(mode, driver()));
    a.start().await.unwrap();
    b.start().await.unwrap();
    let (wa, wb) = (
        Arc::new(StoreWindows::new(&a)),
        Arc::new(StoreWindows::new(&b)),
    );
    assert!(wa.shares());
    let key = "sign-in|failures|carol";
    wa.clear(RATE_LIMIT_SCOPE, key).await.unwrap();
    assert_eq!(shared_failures(wb.as_ref(), key, false).await, Some(0));

    // Twenty at once, half on each node: none is lost, and each of them is
    // told a count of its own.
    let calls: Vec<_> = (0..20)
        .map(|i| {
            let w = if i % 2 == 0 { wa.clone() } else { wb.clone() };
            tokio::spawn(async move {
                shared_failures(w.as_ref(), key, true).await.unwrap()
            })
        })
        .collect();
    let mut told = Vec::new();
    for one in calls {
        told.push(one.await.unwrap());
    }
    told.sort_unstable();
    assert_eq!(told, (1..=20).collect::<Vec<i64>>());
    for w in [&wa, &wb] {
        assert_eq!(shared_failures(w.as_ref(), key, false).await, Some(20));
    }
    let row = wa.peek(RATE_LIMIT_SCOPE, key).await.unwrap();
    assert!(
        row.remaining_ms > FAILURE_WINDOW_MS - 60_000
            && row.remaining_ms <= FAILURE_WINDOW_MS,
        "{:?}",
        row
    );

    // Under the name in clear there is no row: it is the digest's.
    let raw = driver();
    let named = raw.peek_window(RATE_LIMIT_SCOPE, "", key).await.unwrap();
    assert_eq!(named.unwrap().count, 0, "the name is not in the store");
    let digest = a.shared_digest("cluster-counter", RATE_LIMIT_SCOPE, key);
    let held = raw
        .peek_window(RATE_LIMIT_SCOPE, "", &digest)
        .await
        .unwrap();
    assert_eq!(held.unwrap().count, 20);

    // A success on one node ends the run on both.
    assert!(wb.clear(RATE_LIMIT_SCOPE, key).await.unwrap());
    assert_eq!(shared_failures(wa.as_ref(), key, false).await, Some(0));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_counts_for_every_node() {
    let Ok(url) = std::env::var("STS_TEST_DATABASE_URL") else {
        eprintln!("STS_TEST_DATABASE_URL is not set: not checked");
        return;
    };
    check(StoreMode::Postgres, || {
        Arc::new(PostgresDriver::new(&url, false, 4).unwrap())
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mariadb_counts_for_every_node() {
    let Ok(url) = std::env::var("STS_TEST_MARIADB_URL") else {
        eprintln!("STS_TEST_MARIADB_URL is not set: not checked");
        return;
    };
    check(StoreMode::Mariadb, || {
        Arc::new(MariadbDriver::new(&url, false, "", 4).unwrap())
    })
    .await;
}

/// A store that cannot be asked is told apart from one that shares nothing:
/// the first makes the wait the longest, the second leaves it to this
/// process's own count.
#[tokio::test]
async fn a_store_that_cannot_be_asked_is_not_zero() {
    assert_eq!(shared_failures(&Unshared, "k", true).await, Some(0));
    let gone = PostgresDriver::new(
        "postgres://nobody:none@127.0.0.1:1/none",
        false,
        2,
    )
    .unwrap();
    let p = process(StoreMode::Postgres, Arc::new(gone));
    let windows = StoreWindows::new(&p);
    assert!(windows.shares());
    assert_eq!(shared_failures(&windows, "k", true).await, None);
    assert_eq!(shared_failures(&windows, "k", false).await, None);
}
