// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A code is spent once across every node: two processes on one database
//! raise one counter to one value at the same moment and exactly one is told
//! it advanced. On the engines `STS_TEST_DATABASE_URL` and
//! `STS_TEST_MARIADB_URL` name; one that is not named is said to be
//! unchecked.

#![allow(clippy::unwrap_used)] // a test file

use std::collections::HashMap;
use std::sync::Arc;

use serde_json::json;
use sts_core::counters::{Advance, Counters};
use sts_core::mode::Mode;
use sts_core::realm::{RealmRegistry, SettingsEnvironment};
use sts_core::realm_lifecycle::RealmLifecycle;
use sts_core::settings::Settings;
use sts_store::counters::StoreCounters;
use sts_store::mariadb::MariadbDriver;
use sts_store::persistence::{MemoryDirectory, Persistence, StoreMode};
use sts_store::postgres::PostgresDriver;
use sts_store::Driver;

const SCOPE: &str = "test.hotp-counter";

fn process(
    mode: StoreMode,
    driver: Option<Arc<dyn Driver>>,
) -> Arc<Persistence> {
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
        driver,
        settings,
        lifecycle,
        Arc::new(MemoryDirectory::default()),
    )
}

async fn check(mode: StoreMode, driver: impl Fn() -> Arc<dyn Driver>) {
    let (a, b) = (process(mode, Some(driver())), process(mode, Some(driver())));
    a.start().await.unwrap();
    b.start().await.unwrap();
    let nodes = [
        Arc::new(StoreCounters::new(&a)),
        Arc::new(StoreCounters::new(&b)),
    ];
    let key = format!("hotp-{}", sts_core::time::now_ms_f64());
    // The first code, on an absent row, and then the next, on a held one.
    for value in [7, 8] {
        let calls: Vec<_> = (0..20)
            .map(|i| {
                let (c, k) = (nodes[i % 2].clone(), key.clone());
                tokio::spawn(async move {
                    c.advance(SCOPE, &k, value, "default").await
                })
            })
            .collect();
        let mut won = 0;
        for one in calls {
            match one.await.unwrap() {
                Advance::Ok => won += 1,
                other => assert_eq!(other, Advance::Behind(value)),
            }
        }
        assert_eq!(won, 1, "one of twenty uses of one code wins");
    }
    let held = nodes[0].advance(SCOPE, &key, 3, "default").await;
    assert_eq!(held, Advance::Behind(8));
    // Another realm's counter is its own.
    assert_eq!(nodes[1].advance(SCOPE, &key, 1, "acme").await, Advance::Ok);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_spends_a_code_once() {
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
async fn mariadb_spends_a_code_once() {
    let Ok(url) = std::env::var("STS_TEST_MARIADB_URL") else {
        eprintln!("STS_TEST_MARIADB_URL is not set: not checked");
        return;
    };
    check(StoreMode::Mariadb, || {
        Arc::new(MariadbDriver::new(&url, false, "", 4).unwrap())
    })
    .await;
}

/// A store that cannot be asked proves nothing, whatever this process
/// remembers; a service with no shared store counts by itself.
#[tokio::test]
async fn a_store_that_cannot_be_asked_proves_nothing() {
    let gone = PostgresDriver::new(
        "postgres://nobody:none@127.0.0.1:1/none",
        false,
        2,
    )
    .unwrap();
    let p = process(StoreMode::Postgres, Some(Arc::new(gone)));
    let c = StoreCounters::new(&p);
    let told = c.advance(SCOPE, "k", 1, "default").await;
    assert!(matches!(told, Advance::Unproved(_)), "{told:?}");
    drop(p);
    let told = c.advance(SCOPE, "k", 1, "default").await;
    assert!(matches!(told, Advance::Unproved(_)), "{told:?}");

    let alone = process(StoreMode::Memory, None);
    let c = StoreCounters::new(&alone);
    assert_eq!(c.advance(SCOPE, "k", 1, "default").await, Advance::Ok);
    assert_eq!(
        c.advance(SCOPE, "k", 1, "default").await,
        Advance::Behind(1)
    );
}
