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
use sts_store::shadow::EntryLookup;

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
    // Its certificate authority's and its data keys' are named by it too.
    let keys = format!("sts_keys WHERE realm LIKE '%:{id}'");
    if owner.count(&keys).await > 0 {
        out.push("sts_keys, by its name");
    }
    out
}

/// The data keys in the realm's row: their ids and classes.
async fn data_keys(owner: &Owner, id: &str) -> Vec<(String, String)> {
    let row = format!(
        "SELECT material FROM sts_keys WHERE realm = 'dek:service:{id}'"
    );
    let mut out = Vec::new();
    for material in owner.texts(&row).await {
        let row: serde_json::Value = serde_json::from_str(&material).unwrap();
        for one in row["deks"].as_array().unwrap() {
            let text = |name: &str| one[name].as_str().unwrap().to_string();
            out.push((text("id"), text("cls")));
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

/// Whether a process holds the entry and the minted row of `work(n)`.
fn holds(p: &Process, id: &str, n: usize) -> (bool, bool) {
    let dn = format!("uid=p{n},ou=users,dc=example,dc=com");
    (
        p.directory.entry_at(id, &dn).is_some(),
        p.minted.in_realm(id).get(&format!("row{n}")).is_some(),
    )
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
        // Before the first start: the names of minted rows are digests under a
        // key of the service's own, and a clean table would lose it between
        // the two.
        owner.clean().await;
        let first = start().await;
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
            let old = data_keys(&owner, &id).await;
            assert!(!old.is_empty(), "{engine:?}, round {round}");

            // The other process goes on writing in it all the while.
            let writer = {
                let (other, id) = (other.clone(), id.clone());
                tokio::spawn(realm::run(there.clone(), async move {
                    for n in 1..8 {
                        // Under a key made now, whose row is on its way
                        // while the realm goes.
                        let keys = other.persistence.data_keys();
                        let cls = format!("made-{round}-{n}");
                        assert!(keys.seal("one", &cls, &id).is_some());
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
            // The new one may have data keys already: its own, neither the
            // old one's nor those made while that one went.
            let mut held = left(&owner, &id).await;
            held.retain(|one| *one != "sts_keys, by its name");
            assert_eq!(held, ["sts_realms"], "{engine:?}, round {round}");
            for (key, cls) in data_keys(&owner, &id).await {
                assert!(!old.iter().any(|(one, _)| *one == key), "{cls}");
                assert!(!cls.starts_with("made-"), "{engine:?}: {cls}");
            }
            assert!(other.directory.rows_of(&id).is_empty());

            // What is written in the new one opens at the other process and
            // after a start: the data keys of the old one went with it.
            for (writer, reader, n) in
                [(&first, &other, 11), (&other, &first, 12)]
            {
                work(writer, &id, n);
                // Both rows, where `stored()` waits for the entry's alone.
                writer.persistence.flush().await.unwrap();
                reader.persistence.pull_changes().await.unwrap();
                assert_eq!(
                    holds(reader, &id, n),
                    (true, true),
                    "{engine:?}, {round}: {n}"
                );
            }
            if round % 4 == 0 {
                let later = start().await;
                assert_eq!(
                    holds(&later, &id, 11),
                    (true, true),
                    "{engine:?}, {round}"
                );
                assert_eq!(
                    holds(&later, &id, 12),
                    (true, true),
                    "{engine:?}, {round}"
                );
                later.persistence.stop().await.unwrap();
            }
            first.lifecycle.remove(&id).unwrap();
            stored(&first).await;
            other.persistence.pull_changes().await.unwrap();
            assert!(other.lifecycle.registry().get(&id).is_none());
        }
        other.persistence.stop().await.unwrap();
        first.persistence.stop().await.unwrap();
    }
}

/// A removal the store refuses is owed, and the realm it still holds is
/// whole: what the other process and a fresh start write in it is sealed
/// under a key that is in its row.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_realm_whose_removal_is_not_stored_goes_on_under_its_keys() {
    for engine in [Engine::Postgres, Engine::Mariadb] {
        let Some(url) = engine.url() else {
            eprintln!("{engine:?}: UNCHECKED, no database was named");
            continue;
        };
        let _turn = support::TURN.lock().await;
        let owner = Owner::new(engine, &url).await;
        owner.clean().await;
        let start = || async {
            let p = support::process(engine.mode(), engine.driver(&url));
            p.persistence.start().await.unwrap();
            p
        };
        let (first, other) = (start().await, start().await);
        let none = Map::new();
        let make = || first.lifecycle.create("stays", "", "", "", &none, false);
        make().unwrap();
        work(&first, "stays", 0);
        first.persistence.flush().await.unwrap();
        other.persistence.pull_changes().await.unwrap();

        owner.keep_rows_of("sts_realms").await;
        first.lifecycle.remove("stays").unwrap();
        assert!(first.persistence.flush().await.is_err(), "{engine:?}");
        // Until it is stored, nothing is made in its place.
        assert!(make().is_err(), "{engine:?}");

        work(&other, "stays", 1);
        other.persistence.flush().await.unwrap();
        let begun = start().await;
        assert_eq!(holds(&begun, "stays", 0), (true, true), "{engine:?}");
        assert_eq!(holds(&begun, "stays", 1), (true, true), "{engine:?}");
        work(&begun, "stays", 2);
        begun.persistence.flush().await.unwrap();
        let later = start().await;
        assert_eq!(holds(&later, "stays", 2), (true, true), "{engine:?}");

        owner.let_go_of("sts_realms").await;
        first.persistence.flush().await.unwrap();
        let held = left(&owner, "stays").await;
        assert_eq!(held, Vec::<&str>::new(), "{engine:?}");
        for p in [first, other, begun, later] {
            p.persistence.stop().await.unwrap();
        }
        owner.clean().await;
    }
}

/// THE GUARD: a data key that is in no row of the store seals nothing that is
/// stored, and is put back, whatever took its row away.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nothing_is_stored_under_a_key_the_store_does_not_hold() {
    for engine in [Engine::Postgres, Engine::Mariadb] {
        let Some(url) = engine.url() else {
            eprintln!("{engine:?}: UNCHECKED, no database was named");
            continue;
        };
        let _turn = support::TURN.lock().await;
        let owner = Owner::new(engine, &url).await;
        owner.clean().await;
        let p = support::process(engine.mode(), engine.driver(&url));
        p.persistence.start().await.unwrap();
        let none = Map::new();
        p.lifecycle
            .create("keyed", "", "", "", &none, false)
            .unwrap();
        work(&p, "keyed", 0);
        p.persistence.flush().await.unwrap();
        owner
            .run("DELETE FROM sts_keys WHERE realm = 'dek:service:keyed'")
            .await;
        work(&p, "keyed", 1);
        let mut written = p.persistence.flush().await;
        if written.is_err() {
            written = p.persistence.flush().await;
        }
        written.unwrap();
        let later = support::process(engine.mode(), engine.driver(&url));
        later.persistence.start().await.unwrap();
        for n in [0, 1] {
            let held = holds(&later, "keyed", n);
            assert_eq!(held, (true, true), "{engine:?}: {n}");
        }
        p.persistence.stop().await.unwrap();
        later.persistence.stop().await.unwrap();
        owner.clean().await;
    }
}
