// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `keys.json` holds every realm's key rows in one file. Rows written at the
//! same time are all in it: one that is lost takes with it everything that
//! was sealed under its keys, which is seen only at the next start.

#![allow(clippy::unwrap_used)] // tests

use std::sync::Arc;

use sts_store::ldif_driver::LdifDriver;
use sts_store::Driver;

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn rows_written_at_once_are_all_kept() {
    const ROWS: usize = 32;
    let run = sts_crypto::random::random_uuid().unwrap();
    let dir = std::env::temp_dir().join(format!("sts-ldif-keys-{run}"));
    let driver = Arc::new(LdifDriver::new(&dir));
    driver.open().await.unwrap();
    for round in 0..4 {
        let writers = (0..ROWS).map(|n| {
            let driver = driver.clone();
            tokio::spawn(async move {
                let text = format!("round {round}");
                driver.save_keys(&format!("realm-{n}"), &text).await
            })
        });
        for one in writers.collect::<Vec<_>>() {
            one.await.unwrap().unwrap();
        }
        let held = driver.load_keys().await.unwrap();
        assert_eq!(held.len(), ROWS);
        let now = format!("round {round}");
        assert!(held.iter().all(|(_, text)| *text == now));
    }
    std::fs::remove_dir_all(&dir).unwrap();
}
