// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT ANOTHER NODE WROTE, TAKEN IN A RUN AT A TIME, over both databases:
//! this node then holds what that one does, and what a node that takes each
//! row by itself does. A key written and deleted, one deleted and written
//! again, one written many times; and a row that cannot be opened, which
//! stays as it was here while every other of its run is taken.

#![allow(clippy::unwrap_used)] // a test file

mod support;

use serde_json::{json, Value as Json};
use sts_store::driver::ChangeRow;
use sts_store::persistence::LiveDirectory as _;
use sts_store::replication::Applier as _;
use sts_store::shadow::EntryLookup as _;
use support::{entry, process, Engine, Owner, Process, TURN};

const KEYS: usize = 40;

fn dn(n: usize) -> String {
    format!("uid=k{n:02},dc=example,dc=com")
}

/// One key of both kinds set, or deleted, and stored by itself.
async fn write(p: &Process, n: usize, value: Option<&str>) {
    let (dn, key) = (dn(n), format!("k{n:02}"));
    match value {
        Some(value) => {
            p.directory.put("default", entry(&dn, &[("v", value)]));
            p.minted.set(&key, json!({ "v": value }));
        }
        None => {
            p.directory.apply_entry("default", &dn, None);
            p.minted.delete(&key);
        }
    }
    p.persistence.directory_changed(Some(&dn));
    p.persistence.flush().await.unwrap();
}

/// What a process holds of every key: the entry's value, the minted one's.
fn held(p: &Process) -> Vec<(Json, Json)> {
    let one = |n: usize| {
        let entry = p.directory.entry_at("default", &dn(n));
        let minted = p.minted.get(&format!("k{n:02}"));
        (
            json!(entry.map(|e| e.attributes["v"][0].clone())),
            minted.map_or(Json::Null, |m| m["v"].clone()),
        )
    };
    (0..KEYS).map(one).collect()
}

/// Every row of the log after `last`, each given by itself and none left
/// out for a later one of its key.
async fn one_by_one(p: &Process, engine: Engine, url: &str, last: &mut i64) {
    let driver = engine.driver(url);
    let log = driver.change_log().unwrap();
    let rows: Vec<ChangeRow> = log.changes_since(*last, 5000).await.unwrap();
    for row in &rows {
        p.persistence.apply(row).await.unwrap();
        *last = row.seq;
    }
    driver.close().await.unwrap();
}

async fn runs_and_rows(engine: Engine) {
    let Some(url) = engine.url() else {
        return;
    };
    let _turn = TURN.lock().await;
    let owner = Owner::new(engine, &url).await;
    owner.clean().await;
    let start = || async {
        let p = process(engine.mode(), engine.driver(&url));
        p.persistence.start().await.unwrap();
        p
    };
    let writer = start().await;
    write(&writer, 0, Some("first")).await;
    let (runs, rows) = (start().await, start().await);
    let mut last = 0;

    for n in 0..KEYS {
        write(&writer, n, Some("one")).await;
    }
    for n in 0..10 {
        write(&writer, n, None).await;
    }
    write(&writer, 5, Some("again")).await;
    for value in ["a", "b", "c"] {
        write(&writer, 12, Some(value)).await;
    }
    runs.persistence.pull_changes().await.unwrap();
    one_by_one(&rows, engine, &url, &mut last).await;
    let want = held(&writer);
    let of = |v: &str| (json!(v), json!(v));
    assert_eq!(want[4], (Json::Null, Json::Null));
    assert_eq!((&want[5], &want[12]), (&of("again"), &of("c")));
    assert_eq!(held(&runs), want, "{engine:?}: in runs");
    assert_eq!(held(&rows), want, "{engine:?}: one by one");

    // Written again and deleted, in the pull after.
    write(&writer, 4, Some("back")).await;
    write(&writer, 5, None).await;
    for n in (13..KEYS).filter(|n| *n != 20) {
        write(&writer, n, Some("two")).await;
    }
    let key = match engine {
        Engine::Postgres => "key",
        Engine::Mariadb => "`key`",
    };
    let bodies = format!(
        "SELECT CONCAT({key}, ' ', body) FROM sts_minted WHERE handle = \
         'test.flush'"
    );
    let before = owner.texts(&bodies).await;
    write(&writer, 20, Some("two")).await;
    let after = owner.texts(&bodies).await;
    let new: Vec<&String> =
        after.iter().filter(|one| !before.contains(one)).collect();
    assert_eq!(new.len(), 1, "{engine:?}");
    let column = new[0].split(' ').next().unwrap();
    // Two rows nobody can open: an entry that is another's, and no JSON.
    let mut want = held(&writer);
    want[20] = of("one");
    let (bad, other) = (dn(20), dn(21));
    let spoilt = match engine {
        Engine::Postgres => format!(
            "UPDATE sts_ldap_entries SET attrs = (SELECT attrs FROM \
             sts_ldap_entries WHERE dn_key = '{other}') WHERE dn_key = \
             '{bad}'"
        ),
        Engine::Mariadb => format!(
            "UPDATE sts_ldap_entries a JOIN sts_ldap_entries b ON b.dn_key \
             = '{other}' SET a.attrs = b.attrs WHERE a.dn_key = '{bad}'"
        ),
    };
    owner.run(&spoilt).await;
    owner
        .run(&format!(
            "UPDATE sts_minted SET body = 'no JSON' WHERE handle = \
             'test.flush' AND {key} = '{column}'"
        ))
        .await;
    runs.persistence.pull_changes().await.unwrap();
    assert_eq!(held(&runs), want, "{engine:?}: beside a bad row");

    // What follows is taken like anything else.
    write(&writer, 21, Some("three")).await;
    want[21] = of("three");
    runs.persistence.pull_changes().await.unwrap();
    assert_eq!(held(&runs), want, "{engine:?}: afterwards");
    for p in [writer, runs, rows] {
        p.persistence.stop().await.unwrap();
    }
    owner.clean().await;
}

#[tokio::test]
async fn postgres_rows_in_runs_come_to_what_each_by_itself_does() {
    runs_and_rows(Engine::Postgres).await;
}

#[tokio::test]
async fn mariadb_rows_in_runs_come_to_what_each_by_itself_does() {
    runs_and_rows(Engine::Mariadb).await;
}
