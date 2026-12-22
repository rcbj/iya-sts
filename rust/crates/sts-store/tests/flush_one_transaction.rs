// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! ONE FLUSH IS ONE DATABASE TRANSACTION (Node's
//! `tests/flush_one_transaction.js`, #1590 P4a and P4b), on both engines:
//!
//! * with a failure injected at any one part — the realms, the settings, the
//!   directory, the minted rows, the change log — nothing of the flush is
//!   stored, and the next flush stores all of it;
//! * a process killed at any moment of its flushes, a commit included,
//!   leaves a store whose parts all say the same thing, and another process
//!   starts on it.

#![allow(clippy::unwrap_used)] // a test file

mod support;

use std::process::Command;
use std::time::Duration;

use serde_json::json;
use sts_store::persistence::Through;
use sts_store::shadow::EntryLookup;
use support::{process, Engine, Owner, FLUSHED, ORG, TURN};

const CHILD: &str = "FLUSH_KILLED_ENGINE";

async fn a_failure_at_each_part(engine: Engine) {
    let Some(url) = engine.url() else {
        return;
    };
    let _turn = TURN.lock().await;
    let owner = Owner::new(engine, &url).await;
    owner.clean().await;
    let p = process(engine.mode(), engine.driver(&url));
    p.persistence.start().await.unwrap();
    p.change("0");
    // Its data keys made and stored, so what follows writes no key row.
    p.persistence.flush().await.unwrap();
    let mut made = 0;
    for (table, _) in FLUSHED {
        if table == "sts_keys" {
            // A flush writes no key row of its own; `committer.rs` has one
            // that waited for it.
            continue;
        }
        // What `change()` marks is marked one thing after another, and a
        // flush of its own accord may start in between and be stored without
        // the refused part. That is another flush than the one asked about,
        // so the change is made again.
        let stored = || p.persistence.status()["writes"].clone();
        let (n, before, answer, after) = loop {
            made += 1;
            assert!(made < 200, "{engine:?}, {table}: never taken whole");
            let n = made.to_string();
            let before = owner.everything().await;
            let writes = stored();
            owner.refuse(table).await;
            p.change(&n);
            let answer = p.through().await;
            let after = owner.everything().await;
            owner.release(table).await;
            if stored() == writes {
                break (n, before, answer, after);
            }
            p.persistence.flush().await.unwrap();
        };
        assert!(
            matches!(&answer, Through::Failed(_)),
            "{engine:?}, {table}: {answer:?}"
        );
        // A data key of the new realm may be stored: it is written before
        // what is sealed under it, in a transaction of its own.
        let but_keys = |rows: &[String]| {
            rows.iter()
                .filter(|r| {
                    !r.starts_with("sts_keys|") && !r.contains("|keys|")
                })
                .cloned()
                .collect::<Vec<_>>()
        };
        assert_eq!(
            but_keys(&before),
            but_keys(&after),
            "{engine:?}: a flush refused at {table} stored a part of itself"
        );
        // The marks are kept: the next flush, asked for with nothing new
        // marked, stores everything.
        p.persistence.flush().await.unwrap();
        let q = process(engine.mode(), engine.driver(&url));
        q.persistence.start().await.unwrap();
        assert_whole(&q, &n);
    }
    owner.clean().await;
}

/// Every part of `change(n)` is what this process read back.
fn assert_whole(q: &support::Process, n: &str) {
    let realm = format!("r{n}");
    let held = q.lifecycle.registry().get(&realm);
    assert_eq!(held.map(|r| r.description.clone()).as_deref(), Some(n));
    assert_eq!(q.settings.runtime_overrides().get(ORG), Some(&json!(n)));
    let dn = format!("uid={n},dc=example,dc=com");
    let entry = q.directory.entry_at(&realm, &dn).unwrap();
    assert_eq!(entry.attributes["description"], vec![n.to_string()]);
    assert_eq!(
        q.minted.in_realm(&realm).get("row"),
        Some(json!({ "n": n }))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_stores_nothing_of_a_failed_flush() {
    a_failure_at_each_part(Engine::Postgres).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mariadb_stores_nothing_of_a_failed_flush() {
    a_failure_at_each_part(Engine::Mariadb).await;
}

/// The process that is killed: one change of every part after another, each
/// flushed. One thread, so a flush takes a whole change (what is taken
/// together is a unit's business, not the flush's).
#[tokio::test]
async fn a_process_that_only_flushes() {
    let engine = match std::env::var(CHILD).as_deref() {
        Ok("postgres") => Engine::Postgres,
        Ok("mariadb") => Engine::Mariadb,
        _ => return,
    };
    let p = process(engine.mode(), engine.driver(&engine.url().unwrap()));
    p.persistence.start().await.unwrap();
    let first = p.lifecycle.registry().count();
    for n in first..100_000 {
        p.change(&n.to_string());
        p.persistence.flush().await.unwrap();
    }
}

async fn killed_while_it_writes(engine: Engine, name: &str) {
    let Some(url) = engine.url() else {
        return;
    };
    let _turn = TURN.lock().await;
    let owner = Owner::new(engine, &url).await;
    owner.clean().await;
    let mut written = 0;
    for round in 0..8u64 {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "a_process_that_only_flushes"])
            .env(CHILD, name)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        // Until it writes, then to a different moment of a flush.
        let held = owner.count("sts_changes").await;
        for _ in 0..400 {
            if owner.count("sts_changes").await != held {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        tokio::time::sleep(Duration::from_micros(40_000 + round * 1_370)).await;
        child.kill().unwrap();
        child.wait().unwrap();
        // Whatever it had open is undone once the server sees it gone.
        tokio::time::sleep(Duration::from_millis(300)).await;
        let q = process(engine.mode(), engine.driver(&url));
        q.persistence.start().await.unwrap();
        let realms = q.lifecycle.registry().count() - 1;
        assert_eq!(
            (
                owner.count("sts_ldap_entries").await,
                owner.count("sts_minted").await
            ),
            (realms, realms),
            "{engine:?}, round {round}: a part of a flush is stored \
             without the others"
        );
        if realms > 0 {
            assert_whole(&q, &realms.to_string());
        }
        assert!(realms >= written, "what was stored stays stored");
        written = realms;
    }
    assert!(written > 0, "{engine:?}: the processes stored nothing");
    owner.clean().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_a_process_killed_while_it_flushes() {
    killed_while_it_writes(Engine::Postgres, "postgres").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mariadb_a_process_killed_while_it_flushes() {
    killed_while_it_writes(Engine::Mariadb, "mariadb").await;
}

/// A flush of many rows of both kinds of minted store is announced in one
/// NOTIFY, which PostgreSQL refuses over 8000 bytes, the transaction with
/// it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn postgres_a_flush_of_many_kinds_of_row_is_announced() {
    let Some(url) = Engine::Postgres.url() else {
        return;
    };
    let _turn = TURN.lock().await;
    let owner = Owner::new(Engine::Postgres, &url).await;
    owner.clean().await;
    let rows = (0..2000)
        .map(|i| sts_store::driver::MintedWrite {
            handle: "test.flush".to_string(),
            realm: "default".to_string(),
            key: format!("k{i:05}"),
            key_sealed: String::new(),
            journal_key: format!("k{i:05}"),
            body: "b".to_string(),
            expires_at: None,
            own: i % 2 == 0,
            tombstone: false,
            merge: None,
            session_index: None,
            lookups: None,
            sort_at: None,
            indexed: false,
        })
        .collect();
    let driver = Engine::Postgres.driver(&url);
    driver.save_minted(rows, Vec::new()).await.unwrap();
    assert_eq!(owner.count("sts_minted").await, 2000);
    owner.clean().await;
}
