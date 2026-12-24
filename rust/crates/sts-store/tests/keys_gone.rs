// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A store whose data keys are gone from the process is not one that seals
//! nothing (`codec::EntryKeys`): it reads and writes no entry, on either
//! engine, and nothing of one reaches a table in the clear. And a data key
//! whose row the store does not take (`DataKeys::settle()`) has nothing
//! stored under it, on the files as well: it would open nowhere after a
//! restart.

#![allow(clippy::unwrap_used)] // a test file

mod support;

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use serde_json::json;
use sts_core::unit::Ended;
use sts_store::keystore::DataKeys;
use sts_store::ldif_driver::LdifDriver;
use sts_store::persistence::StoreMode;
use sts_store::shadow::EntryLookup;
use sts_store::Driver;
use support::{entry, process_with, Engine, Owner, Process, TURN};

const REALM: &str = "default";
const VALUE: &str = "nobody-reads-this@example.com";

fn dn(n: &str) -> String {
    format!("uid={n},dc=example,dc=com")
}

/// Whether what a store holds has a sealed value in it as it was written.
fn clear(rows: &[String]) -> bool {
    rows.iter().any(|r| r.contains(VALUE))
}

fn put(p: &Process, n: &str) {
    let one = entry(&dn(n), &[("uid", n), ("mail", VALUE)]);
    p.directory.put(REALM, one);
    p.persistence.directory_changed(Some(&dn(n)));
}

async fn the_keys_go(engine: Engine, atomic: bool) {
    let Some(url) = engine.url() else {
        return;
    };
    let _turn = TURN.lock().await;
    let owner = Owner::new(engine, &url).await;
    owner.clean().await;
    let driver = engine.driver(&url);
    let p = process_with(engine.mode(), Some(driver.clone()), atomic);
    p.persistence.start().await.unwrap();
    put(&p, "sealed");
    p.persistence.flush().await.unwrap();
    let stored = owner.everything().await;
    assert!(!clear(&stored), "{stored:?}");

    let gone =
        DataKeys::start(p.settings.clone(), &p.lifecycle, Some(driver.clone()));
    driver.adopt_data_keys(&gone.await.unwrap());
    let read = driver.load_directory().await;
    assert!(read.is_err(), "read as something else: {read:?}");
    let log = driver.change_log().unwrap();
    let read = log.read_entry(REALM, &dn("sealed")).await;
    assert!(read.is_err(), "read as something else: {read:?}");
    put(&p, "flushed");
    let flushed = p.persistence.flush().await;
    assert!(flushed.is_err(), "it was written: {flushed:?}");
    let work = async { put(&p, "of-a-unit") };
    let ended = p.units.run("a unit", work, |()| true).await;
    assert_eq!(matches!(ended, Ended::Refused(..)), atomic, "{ended:?}");
    let now = owner.everything().await;
    assert_eq!(now, stored, "something of it was stored");

    // They are back, and what was refused is still owed.
    driver.adopt_data_keys(&p.persistence.data_keys());
    p.persistence.flush().await.unwrap();
    let now = owner.everything().await;
    assert!(now.iter().any(|r| r.contains("uid=flushed")), "{now:?}");
    assert!(!clear(&now), "{now:?}");
    p.persistence.stop().await.unwrap();

    // One nobody handed any keys, and one that is told there are none.
    let bare = engine.without_keys(&url);
    bare.open().await.unwrap();
    assert!(bare.load_directory().await.is_err());
    bare.close().await.unwrap();
    owner.clean().await;
    let plain = engine.driver(&url);
    plain.open().await.unwrap();
    plain.adopt_data_keys(&DataKeys::none());
    assert!(plain.load_directory().await.is_ok());
    plain.close().await.unwrap();
}

#[tokio::test]
async fn postgres_refuses_entries_without_its_keys() {
    the_keys_go(Engine::Postgres, false).await;
    the_keys_go(Engine::Postgres, true).await;
}

#[tokio::test]
async fn mariadb_refuses_entries_without_its_keys() {
    the_keys_go(Engine::Mariadb, false).await;
    the_keys_go(Engine::Mariadb, true).await;
}

const SECRET: &str = "scim.digestPassword";

/// Written before anything else of its class was, so each needs a data key
/// made for it.
fn put_all(p: &Process, n: &str) {
    p.settings.set_override(SECRET, json!(n)).unwrap();
    p.persistence.config_changed(None);
    p.minted.set(n, json!({ "n": n }));
    put(p, n);
}

/// What is written while no key row can be: refused, and still owed.
async fn unsaved(p: &Process, atomic: bool) {
    let flushed = p.persistence.flush().await;
    assert!(flushed.is_ok(), "nothing was written: {flushed:?}");
    if atomic {
        let work = async { put_all(p, "of-a-unit") };
        let ended = p.units.run("a unit", work, |()| true).await;
        assert!(matches!(ended, Ended::Refused(..)), "{ended:?}");
        assert!(!p.minted.has("of-a-unit"), "it is as if it never was");
    }
    put_all(p, "kept");
    for _ in 0..2 {
        let flushed = p.persistence.flush().await;
        assert!(flushed.is_err(), "it was written: {flushed:?}");
    }
}

/// After the store takes them again: the flush that was owed, and a start
/// that opens all of it.
async fn saved(p: Process, start: impl Fn() -> Process) {
    p.persistence.flush().await.unwrap();
    p.persistence.stop().await.unwrap();
    let next = start();
    next.persistence.start().await.unwrap();
    assert_eq!(next.settings.runtime_overrides()[SECRET], "kept");
    let held = next.directory.entry_at(REALM, &dn("kept")).unwrap();
    assert_eq!(held.attributes["mail"], [VALUE]);
    next.persistence.stop().await.unwrap();
}

/// A writer that goes away while the row is written leaves it owed. The
/// database may have finished the row all the same, on a busy machine, so
/// it is done again until one went away in time; what was sealed opens
/// either way.
async fn dropped(p: &Process, driver: Arc<dyn Driver>) {
    let keys = p.persistence.data_keys();
    for n in 0..20 {
        let realm = format!("dropped{n}");
        let sealed = keys.seal("theirs", "sessions", &realm).unwrap();
        let gone = tokio::time::timeout(Duration::ZERO, keys.settle()).await;
        let row = format!("dek:service:{realm}");
        let rows = driver.load_keys().await.unwrap();
        let in_time = gone.is_err() && !rows.iter().any(|(k, _)| *k == row);
        keys.settle().await.unwrap();
        let start = DataKeys::start(
            p.settings.clone(),
            &p.lifecycle,
            Some(driver.clone()),
        );
        let next = start.await.unwrap();
        let opened = next.open(&sealed, "sessions");
        assert_eq!(opened.as_deref(), Some("theirs"));
        if in_time {
            return;
        }
    }
    panic!("no writer went away before its row was written");
}

async fn a_key_is_not_saved(engine: Engine, atomic: bool) {
    let Some(url) = engine.url() else {
        return;
    };
    let _turn = TURN.lock().await;
    let owner = Owner::new(engine, &url).await;
    owner.clean().await;
    let driver = engine.driver(&url);
    let start =
        || process_with(engine.mode(), Some(engine.driver(&url)), atomic);
    let p = process_with(engine.mode(), Some(driver.clone()), atomic);
    p.persistence.start().await.unwrap();
    dropped(&p, driver).await;
    p.persistence.flush().await.unwrap();
    let stored = owner.everything().await;
    owner.refuse("sts_keys").await;
    unsaved(&p, atomic).await;
    assert_eq!(
        owner.everything().await,
        stored,
        "sealed under no saved key"
    );
    owner.release("sts_keys").await;
    saved(p, start).await;
    owner.clean().await;
}

fn files(dir: &Path) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    for file in std::fs::read_dir(dir).unwrap() {
        let path = file.unwrap().path();
        if path.is_file() {
            let name = path.to_str().unwrap().to_string();
            out.push((name, std::fs::read(&path).unwrap()));
        }
    }
    out.sort();
    out
}

#[tokio::test]
async fn the_files_hold_nothing_under_a_key_they_do_not() {
    for atomic in [false, true] {
        let dir = std::env::temp_dir()
            .join(format!("sts-keys-gone-{}-{atomic}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let start = || {
            let driver = Arc::new(LdifDriver::new(dir.clone()));
            process_with(StoreMode::Ldif, Some(driver), atomic)
        };
        let p = start();
        p.persistence.start().await.unwrap();
        p.persistence.flush().await.unwrap();
        // A directory where the file is: neither read nor replaced.
        let (keys, aside) = (dir.join("keys.json"), dir.join("aside"));
        std::fs::rename(&keys, &aside).unwrap();
        std::fs::create_dir(&keys).unwrap();
        let stored = files(&dir);
        unsaved(&p, atomic).await;
        assert_eq!(files(&dir), stored, "sealed under no saved key");
        std::fs::remove_dir(&keys).unwrap();
        std::fs::rename(&aside, &keys).unwrap();
        saved(p, start).await;
        std::fs::remove_dir_all(dir).unwrap();
    }
}

#[tokio::test]
async fn postgres_holds_nothing_under_a_key_it_does_not() {
    a_key_is_not_saved(Engine::Postgres, false).await;
    a_key_is_not_saved(Engine::Postgres, true).await;
}

#[tokio::test]
async fn mariadb_holds_nothing_under_a_key_it_does_not() {
    a_key_is_not_saved(Engine::Mariadb, false).await;
    a_key_is_not_saved(Engine::Mariadb, true).await;
}

/// A data-key row that is damaged while the service runs: it goes on under
/// the keys it holds, and does not write over the row. A start is refused,
/// as Node refuses it: what is sealed under those keys would open no more.
async fn a_row_is_damaged(engine: Engine, atomic: bool) {
    let Some(url) = engine.url() else {
        return;
    };
    let _turn = TURN.lock().await;
    let owner = Owner::new(engine, &url).await;
    owner.clean().await;
    let start =
        || process_with(engine.mode(), Some(engine.driver(&url)), atomic);
    let p = start();
    p.persistence.start().await.unwrap();
    put_all(&p, "before");
    p.persistence.flush().await.unwrap();
    let entries = owner.count("sts_ldap_entries").await;
    let damaged = "SELECT material FROM sts_keys WHERE material = 'damaged'";
    owner
        .run(
            "UPDATE sts_keys SET material = 'damaged' \
              WHERE realm LIKE 'dek:%'",
        )
        .await;
    let rows = owner.texts(damaged).await.len();
    assert!(rows > 0, "{engine:?}: nothing was damaged");
    if atomic {
        let work = async { put_all(&p, "of-a-unit") };
        let ended = p.units.run("a unit", work, |()| true).await;
        assert!(matches!(ended, Ended::Committed(())), "{ended:?}");
    } else {
        put_all(&p, "after");
        p.persistence.flush().await.unwrap();
    }
    assert_eq!(owner.count("sts_ldap_entries").await, entries + 1);
    assert!(!clear(&owner.everything().await), "{engine:?}");
    assert_eq!(owner.texts(damaged).await.len(), rows, "{engine:?}");
    p.persistence.stop().await.unwrap();
    assert!(start().persistence.start().await.is_err(), "{engine:?}");
    owner.clean().await;
}

#[tokio::test]
async fn postgres_a_damaged_key_row_does_not_stop_a_service() {
    a_row_is_damaged(Engine::Postgres, false).await;
    a_row_is_damaged(Engine::Postgres, true).await;
}

#[tokio::test]
async fn mariadb_a_damaged_key_row_does_not_stop_a_service() {
    a_row_is_damaged(Engine::Mariadb, false).await;
    a_row_is_damaged(Engine::Mariadb, true).await;
}

/// A realm is made at one node while another starts, between the read of
/// the data keys and that of the key sets: the one that starts takes the
/// realm's data key with its key set. It said that the key-encryption key
/// was the wrong one, and did not start.
#[tokio::test]
async fn a_realm_made_during_a_start_does_not_stop_it() {
    use sts_store::key_sets::KeySets;
    let dir = std::env::temp_dir()
        .join(format!("sts-keys-start-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let node = || {
        let driver: Arc<dyn Driver> = Arc::new(LdifDriver::new(dir.clone()));
        let kek = std::fs::read(support::kek_file()).unwrap();
        let keys = DataKeys::durable(kek, true, driver.clone(), None).unwrap();
        (keys.clone(), KeySets::new(driver, keys))
    };
    let ((here, sets_here), (starts, sets_there)) = (node(), node());
    here.load(true).await.unwrap();
    sets_here.open_or_make("default").await.unwrap();
    starts.load(true).await.unwrap();
    let made = sets_here.open_or_make("made-meanwhile").await.unwrap();
    assert_eq!(sets_there.load().await, Ok(2));
    let read = sets_there.open("made-meanwhile").unwrap();
    assert_eq!(read.kid(), made.kid());
    std::fs::remove_dir_all(dir).unwrap();
}
