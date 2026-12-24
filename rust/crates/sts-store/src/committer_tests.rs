// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A DATA KEY IS STORED WHILE AN ENTRY IS, on both engines, by a flush and by
//! a unit's commit. The first start of a service stood still there: the
//! entry's batch had taken the data key's row along, whose writer has the
//! keystore's turn until it is answered, and then waited for that turn
//! itself (2026-12-23).
//!
//! The two are held at the point where they meet, which is a few
//! microseconds wide otherwise: [`before_taking`].

#![allow(clippy::unwrap_used)] // tests

// What the integration tests use.
#[path = "../tests/support/mod.rs"]
#[allow(dead_code)]
mod support;

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use sts_core::unit::Ended;
use support::{entry, process_with, Engine, Owner, TURN};

use crate::carried::{carrying, may_wait};
use crate::driver::{Driver, KeyMerge};

type Meeting = Pin<Box<dyn Future<Output = ()> + Send>>;

/// What is done once, just before the next batch of this store takes the
/// rows that wait: other tests store batches beside this one.
static MEETING: Mutex<Option<(usize, Meeting)>> = Mutex::new(None);

fn address(driver: &Arc<dyn Driver>) -> usize {
    Arc::as_ptr(driver).cast::<()>() as usize
}

// Hot path (every batch, in tests alone): no span.
pub(super) async fn before_taking(driver: &Arc<dyn Driver>) {
    let next = MEETING
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take_if(|(of, _)| *of == address(driver));
    if let Some((_, meeting)) = next {
        meeting.await;
    }
}

const DN: &str = "uid=beside,dc=example,dc=com";

fn holds(text: &'static str) -> KeyMerge {
    Arc::new(move |_| Ok(Some(text.to_string())))
}

async fn beside(engine: Engine, atomic: bool) {
    let Some(url) = engine.url() else {
        return;
    };
    let _turn = TURN.lock().await;
    let at = format!("{engine:?}, units {atomic}");
    let owner = Owner::new(engine, &url).await;
    owner.clean().await;
    let driver = engine.without_keys(&url);
    let p = process_with(engine.mode(), Some(driver.clone()), atomic);
    p.persistence.start().await.unwrap();
    p.persistence.flush().await.unwrap();
    let keys = p.persistence.data_keys();
    driver.merge_keys("test-held", holds("1")).await.unwrap();
    // Another process has that row, so whoever writes it here keeps the
    // queue's turn.
    let other = Owner::new(engine, &url).await;
    other.run("BEGIN").await;
    other
        .run("UPDATE sts_keys SET material = '2' WHERE realm = 'test-held'")
        .await;
    let meeting = {
        let (driver, keys) = (driver.clone(), keys.clone());
        async move {
            let waiting = driver.key_queue().unwrap();
            let held = driver.clone();
            let held = tokio::spawn(async move {
                held.merge_keys("test-held", holds("3")).await
            });
            // It has the turn, and has taken its own row to write it.
            while waiting.turn_is_free() {
                tokio::task::yield_now().await;
            }
            while waiting.len() > 0 {
                tokio::task::yield_now().await;
            }
            assert!(keys.ensure_dek("test-class", "acme"));
            let settling = tokio::spawn(async move { keys.settle().await });
            while waiting.len() == 0 {
                tokio::task::yield_now().await;
            }
            tokio::spawn(async move {
                // Once the batch has taken what it takes, and waits.
                tokio::time::sleep(Duration::from_millis(300)).await;
                other.run("COMMIT").await;
                held.await.unwrap().unwrap();
                assert_eq!(settling.await.unwrap(), Ok(()));
            });
        }
    };
    *MEETING.lock().unwrap() = Some((address(&driver), Box::pin(meeting)));
    let write = || {
        p.directory
            .put("default", entry(DN, &[("description", "1")]));
        p.persistence.directory_changed(Some(DN));
    };
    let storing = async {
        if !atomic {
            write();
            return p.persistence.flush().await.map(drop);
        }
        match p.units.run("beside", async { write() }, |()| true).await {
            Ended::Committed(()) => Ok(()),
            other => Err(format!("{other:?}")),
        }
    };
    let ended = tokio::time::timeout(Duration::from_secs(20), storing).await;
    let Ok(stored) = ended else {
        panic!("{at}: the data key and the entry wait for each other");
    };
    assert_eq!(stored, Ok(()), "{at}");
    assert!(MEETING.lock().unwrap().is_none(), "{at}: they never met");
    p.persistence.flush().await.unwrap();
    let rows = driver.load_keys().await.unwrap();
    let dek = |r: &(String, String)| r.1.contains("test-class");
    assert!(rows.iter().any(dek), "{at}: the data key is stored");
    assert_eq!(owner.count("sts_ldap_entries").await, 1, "{at}");
    p.persistence.stop().await.unwrap();
    owner.clean().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_a_data_key_and_an_entry() {
    beside(Engine::Postgres, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_a_data_key_and_an_entry_of_a_unit() {
    beside(Engine::Postgres, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mariadb_a_data_key_and_an_entry() {
    beside(Engine::Mariadb, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mariadb_a_data_key_and_an_entry_of_a_unit() {
    beside(Engine::Mariadb, true).await;
}

/// The rule itself, wherever a batch comes to break it.
#[tokio::test]
#[should_panic(expected = "a turn is waited for")]
async fn who_carries_a_row_waits_for_no_turn() {
    may_wait("a turn");
    carrying(async { may_wait("a turn") }).await;
}
