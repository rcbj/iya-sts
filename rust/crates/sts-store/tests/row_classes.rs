// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A key set and a certificate authority share one table, told apart by the
//! row's key, and are sealed under data keys of two classes. Each is opened
//! as the class it was sealed as, and never as the other.
#![allow(clippy::unwrap_used)] // tests

mod support;
use support::{Engine, Owner, Rules};

use std::io::Write;
use std::sync::{Arc, Mutex, PoisonError};

use serde_json::json;
use sts_store::authority_rows::AuthorityRows;
use sts_store::key_sets::KeySets;
use sts_store::keystore::DataKeys;
use sts_store::ldif_driver::LdifDriver;
use sts_store::Driver;

/// The log is the process's, so the two run one after the other: what the
/// second is refused is logged under the code the first must not see.
static ONE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// What this process logged.
#[derive(Clone, Default)]
struct Said(Arc<Mutex<Vec<u8>>>);

impl Said {
    fn text(&self) -> String {
        let held = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        String::from_utf8_lossy(&held).into_owned()
    }
}

impl Write for Said {
    fn write(&mut self, text: &[u8]) -> std::io::Result<usize> {
        let mut held = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        held.extend_from_slice(text);
        Ok(text.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn files(name: &str) -> Arc<dyn Driver> {
    let dir = std::env::temp_dir().join(format!(
        "sts-row-classes-{}-{}",
        name,
        std::process::id()
    ));
    // One left by a run that did not finish; most often there is none.
    if let Err(why) = std::fs::remove_dir_all(&dir) {
        assert_eq!(why.kind(), std::io::ErrorKind::NotFound, "{why}");
    }
    std::fs::create_dir_all(&dir).unwrap();
    Arc::new(LdifDriver::new(dir))
}

/// A process's data keys, read from the store. The key-encryption key is
/// the one the other tests on these databases use.
async fn data_keys(driver: &Arc<dyn Driver>) -> Arc<DataKeys> {
    let kek = vec![0xab_u8; 32];
    let keys = DataKeys::durable(kek, false, driver.clone(), None).unwrap();
    keys.load(true).await.unwrap();
    keys
}

#[tokio::test]
async fn a_new_realms_rows_are_read_as_what_they_were_sealed_as() {
    let _one = ONE.lock().await;
    let said = Said::default();
    let writer = said.clone();
    // The process's, not this thread's: the rows are read on others too.
    tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .init();
    let driver = files("new-realm");
    let keys = data_keys(&driver).await;
    let sets = KeySets::new(driver.clone(), keys.clone());
    sets.open_or_make("acme").await.unwrap();
    let row = json!({ "organisation": "a test" });
    let rows = AuthorityRows::new(Some(sets.clone()), Arc::new(Rules));
    rows.attach("acme", Some(&row));
    rows.settled().await;
    assert_eq!(sets.pki_row("acme"), Some(row.clone()));
    assert_eq!(sets.pki_row_exact("acme"), Some(row.clone()));
    keys.settle().await.unwrap();
    // As the next start reads them, and as another process adopts them.
    let next = KeySets::new(driver.clone(), keys.clone());
    assert_eq!(next.load().await, Ok(1));
    assert_eq!(next.pki_row("acme"), Some(row));
    let other = KeySets::new(driver, keys);
    assert_eq!(other.adopt("pki:acme").await, Ok(true));
    let text = said.text();
    assert!(text.contains("certificate authority was written"), "{text}");
    assert!(!text.contains("STS-KEYS-0259"), "{text}");
}

/// A value whose class is bound to it is opened as that class alone. A
/// certificate authority's row is read at a start as one, so a bound one is
/// opened; a row put under the other's key refuses the start, whichever way
/// round.
async fn bound_rows(empty: impl AsyncFn() -> Arc<dyn Driver>) {
    for (row, sealed_as, opens) in [
        ("pki:acme", "pki-hierarchy", true),
        ("pki:acme", "signing-keys", false),
        ("acme", "signing-keys", true),
        ("acme", "pki-hierarchy", false),
    ] {
        let driver = empty().await;
        let keys = data_keys(&driver).await;
        let organisation = format!("{row} of {sealed_as}");
        let text = json!({ "organisation": organisation }).to_string();
        let cipher = keys
            .seal_bound(&text, sealed_as, "acme", Some("a record"))
            .unwrap();
        keys.settle().await.unwrap();
        driver.save_keys(row, &cipher).await.unwrap();
        // The next start: its keys are read from the store again.
        let next = KeySets::new(driver.clone(), data_keys(&driver).await);
        let loaded = next.load().await;
        assert_eq!(loaded.is_ok(), opens, "{row} as {sealed_as}: {loaded:?}");
        if opens && row.starts_with("pki:") {
            let held = next.pki_row("acme").unwrap();
            assert_eq!(held["organisation"], organisation);
        }
    }
}

#[tokio::test]
async fn a_bound_row_is_read_at_a_start_as_its_own_class() {
    let _one = ONE.lock().await;
    bound_rows(async || files("bound")).await;
}

async fn on(engine: Engine) {
    let _one = ONE.lock().await;
    let Some(url) = engine.url() else {
        return;
    };
    let owner = Owner::new(engine, &url).await;
    let driver = engine.driver(&url);
    bound_rows(async || {
        owner.clean().await;
        driver.clone()
    })
    .await;
    owner.clean().await;
    driver.close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn postgres_reads_a_bound_row_at_a_start() {
    on(Engine::Postgres).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mariadb_reads_a_bound_row_at_a_start() {
    on(Engine::Mariadb).await;
}
