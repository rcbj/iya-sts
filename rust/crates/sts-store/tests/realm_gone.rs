// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A realm removed by one process while another still writes in it, on each
//! engine: once both are done nothing of it is stored, whichever came first,
//! and a realm made again under the id finds nothing of the old one and
//! loses nothing to work that outlived it.

#![allow(clippy::unwrap_used)] // a test file

use std::sync::Arc;

use serde_json::{json, Map};
use sts_core::realm;
use sts_store::persistence::Through;

mod support;
use support::{entry, Engine, Owner, Process};

/// Every table that holds rows of a realm, with the column that names it.
const TABLES: [(&str, &str); 6] = [
    ("sts_realms", "id"),
    ("sts_ldap_entries", "realm"),
    ("sts_minted", "realm"),
    ("sts_minted_index", "realm"),
    ("sts_sessions", "realm"),
    ("sts_keys", "realm"),
];

async fn left(owner: &Owner, id: &str) -> Vec<&'static str> {
    let mut out = Vec::new();
    for (table, column) in TABLES {
        if owner
            .count(&format!("{table} WHERE {column} = '{id}'"))
            .await
            > 0
        {
            out.push(table);
        }
    }
    out
}

/// One write of every kind in the realm the caller runs in.
fn work(p: &Process, id: &str, n: usize) {
    let dn = format!("uid=p{n},ou=users,dc=example,dc=com");
    p.directory.put(id, entry(&dn, &[("description", "one")]));
    p.persistence.directory_changed(Some(&dn));
    p.minted
        .in_realm(id)
        .set(&format!("row{n}"), json!({ "n": n }));
}

async fn stored(p: &Process) {
    let through = p.through().await;
    assert!(!matches!(through, Through::Failed(_)), "{through:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nothing_is_stored_for_a_realm_another_process_removed() {
    for engine in [Engine::Postgres, Engine::Mariadb] {
        let Some(url) = engine.url() else {
            eprintln!("{engine:?}: UNCHECKED, no database was named");
            continue;
        };
        let _turn = support::TURN.lock().await;
        let owner = Owner::new(engine, &url).await;
        let start = || async {
            let p = support::process(engine.mode(), engine.driver(&url));
            p.persistence.start().await.unwrap();
            Arc::new(p)
        };
        let first = start().await;
        owner.clean().await;
        let other = start().await;
        for round in 0..12 {
            let id = format!("gone{round}");
            let made = first
                .lifecycle
                .create(&id, &id, "", "", &Map::new(), false)
                .unwrap();
            work(&first, &id, 0);
            stored(&first).await;
            other.persistence.pull_changes().await.unwrap();
            let there = other.lifecycle.registry().get(&id).unwrap();
            assert_eq!(there.created_at, made.created_at);
            assert!(!left(&owner, &id).await.is_empty());

            // The other process goes on writing in it all the while.
            let writer = {
                let (other, id) = (other.clone(), id.clone());
                tokio::spawn(realm::run(there.clone(), async move {
                    for n in 1..8 {
                        work(&other, &id, n);
                        stored(&other).await;
                    }
                }))
            };
            tokio::time::sleep(std::time::Duration::from_millis(round * 3))
                .await;
            first.lifecycle.remove(&id).unwrap();
            stored(&first).await;
            writer.await.unwrap();
            assert_eq!(
                left(&owner, &id).await,
                Vec::<&str>::new(),
                "{engine:?}, round {round}"
            );

            // Made again: nothing of the old one is in it, and a request
            // that began in the old one puts nothing into it.
            let again = first
                .lifecycle
                .create(&id, &id, "", "", &Map::new(), false)
                .unwrap();
            assert_ne!(again.created_at, made.created_at);
            assert!(first.directory.rows_of(&id).is_empty());
            assert_eq!(first.minted.in_realm(&id).entries().len(), 0);
            realm::run(there, async {
                work(&other, &id, 9);
                stored(&other).await;
            })
            .await;
            realm::run(made, async { work(&first, &id, 10) }).await;
            stored(&first).await;
            other.persistence.pull_changes().await.unwrap();
            let held = left(&owner, &id).await;
            assert_eq!(held, ["sts_realms"], "{engine:?}, round {round}");
            assert!(other.directory.rows_of(&id).is_empty());
            first.lifecycle.remove(&id).unwrap();
            stored(&first).await;
            other.persistence.pull_changes().await.unwrap();
            assert!(other.lifecycle.registry().get(&id).is_none());
        }
        other.persistence.stop().await.unwrap();
        first.persistence.stop().await.unwrap();
    }
}
