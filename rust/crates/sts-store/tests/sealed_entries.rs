// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What a writer sealed INSIDE an entry (a client's secret) opens at the
//! next start: the data key it was sealed under is stored with it, though
//! the entry is all there is to store. Over the ldif store, and over each
//! database there is a URL for (`support`).

#![allow(clippy::unwrap_used)] // a test file

mod support;

use std::sync::Arc;

use sts_store::ldif_driver::LdifDriver;
use sts_store::persistence::StoreMode;
use sts_store::shadow::EntryLookup as _;
use sts_store::Driver;
use support::{entry, process_with, Engine, Owner, TURN};

const LABEL: &str = "client-secret";
const DN: &str = "cn=client,ou=applications,dc=example,dc=com";

async fn opens_at_the_next_start(
    mode: StoreMode,
    open: impl Fn() -> Arc<dyn Driver>,
    atomic: bool,
) {
    let first = process_with(mode, Some(open()), atomic);
    first.persistence.start().await.unwrap();
    // Everything a start leaves to be stored, so the next flush has only
    // the entry.
    first.persistence.flush().await.unwrap();
    let write = async {
        let keys = first.persistence.data_keys();
        let sealed = keys.seal("a secret", LABEL, "").unwrap();
        let client = entry(DN, &[("oauthclientsecret", &sealed)]);
        first.directory.put("default", client);
        first.persistence.directory_changed(Some(DN));
    };
    first.units.run("write", write, |()| true).await;
    first.persistence.flush().await.unwrap();
    // It stops here, as a process that is killed does: nothing more is
    // stored for it.
    let second = process_with(mode, Some(open()), atomic);
    second.persistence.start().await.unwrap();
    let held = second.directory.entry_at("default", DN).unwrap();
    let sealed = &held.attributes["oauthclientsecret"][0];
    let opened = second.persistence.data_keys().open(sealed, LABEL);
    assert_eq!(opened.as_deref(), Some("a secret"), "{mode:?} {atomic}");
    second.persistence.stop().await.unwrap();
    first.persistence.stop().await.unwrap();
}

#[tokio::test]
async fn over_files() {
    for atomic in [false, true] {
        let run = sts_crypto::random::random_uuid().unwrap();
        let dir = std::env::temp_dir().join(format!("sts-sealed-{run}"));
        let open = || Arc::new(LdifDriver::new(&dir)) as Arc<dyn Driver>;
        opens_at_the_next_start(StoreMode::Ldif, open, atomic).await;
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

#[tokio::test]
async fn over_the_databases() {
    for engine in [Engine::Postgres, Engine::Mariadb] {
        let Some(url) = engine.url() else {
            continue;
        };
        let _turn = TURN.lock().await;
        for atomic in [false, true] {
            Owner::new(engine, &url).await.clean().await;
            let open = || engine.driver(&url);
            opens_at_the_next_start(engine.mode(), open, atomic).await;
        }
    }
}
