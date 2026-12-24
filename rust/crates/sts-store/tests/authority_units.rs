// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A CERTIFICATE AND THE ACT IT IS ISSUED IN ARE STORED TOGETHER
//! (`authority_rows.rs`), on both engines:
//!
//! * an act that is refused leaves no issued certificate, in memory or in the
//!   store, and what it revoked stays revoked;
//! * an act that is done has its certificate stored when it answers;
//! * acts at once, at one node and at two, beside a job that writes the same
//!   row, lose none of what each issued;
//! * an act that issued under a certificate authority another node replaced
//!   meanwhile is refused.

#![allow(clippy::unwrap_used)] // a test file

mod support;

use std::collections::BTreeSet;
use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_core::unit::Ended;
use sts_store::authority_rows::AuthorityRows;
use sts_store::key_sets::KeySets;
use support::{process_with, Engine, Owner, Process, Rules, TURN};

const SCOPE: &str = "default";
const ROW: &str = "pki:default";

/// One node: a process, its authorities' rows, and the lock `Authority` has
/// around each change of one.
struct Node {
    process: Process,
    rows: Arc<AuthorityRows>,
    row: std::sync::Mutex<()>,
}

async fn node(engine: Engine, url: &str) -> Arc<Node> {
    let process = process_with(engine.mode(), Some(engine.driver(url)), true);
    process.persistence.start().await.unwrap();
    let sets = process.persistence.key_sets().unwrap();
    // The slot is empty until the rows are made, and says so.
    assert!(sets.authorities_holder().is_none());
    let rows = AuthorityRows::new(Some(sets.clone()), Arc::new(Rules));
    assert!(sets.authorities_holder().is_some());
    Arc::new(Node {
        rows,
        process,
        row: std::sync::Mutex::new(()),
    })
}

impl Node {
    fn change(&self, f: impl FnOnce(&mut Json)) {
        let _one = self.row.lock().unwrap();
        let mut row = self.rows.get(SCOPE).unwrap_or_else(|| json!({}));
        f(&mut row);
        self.rows.attach(SCOPE, Some(&row));
    }

    fn issue(&self, serial: &str) {
        self.change(|row| {
            let mut all = row["issuedKeyPairs"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            all.push(json!({ "serialHex": serial, "useCase": "a test" }));
            row["issuedKeyPairs"] = json!(all);
        });
    }

    fn revoke(&self, serial: &str) {
        self.change(|row| {
            let mut all = row["revoked"]["jose"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            all.push(json!({ "serialHex": serial, "reason": "superseded",
                             "revokedAt": "2026-01-01T00:00:00Z" }));
            row["revoked"] = json!({ "jose": all });
        });
    }

    fn sets(&self) -> Arc<KeySets> {
        self.process.persistence.key_sets().unwrap()
    }

    async fn act(&self, work: impl FnOnce(), marker: &str) -> Ended<()> {
        let rows = self.process.minted.in_realm(SCOPE);
        let work = async {
            work();
            rows.set(marker, json!({ "n": marker }));
        };
        self.process.units.run("test", work, |_| true).await
    }
}

fn serials(row: Option<Json>, of: &str) -> BTreeSet<String> {
    let row = row.unwrap_or(Json::Null);
    let list = row.pointer(of).and_then(Json::as_array);
    list.into_iter()
        .flatten()
        .map(|one| one["serialHex"].as_str().unwrap().to_string())
        .collect()
}

const ISSUED: &str = "/issuedKeyPairs";
const REVOKED: &str = "/revoked/jose";

fn set(of: &[&str]) -> BTreeSet<String> {
    of.iter().map(|one| one.to_string()).collect()
}

async fn stored(engine: Engine, url: &str) -> Option<Json> {
    node(engine, url).await.rows.get(SCOPE)
}

async fn an_act_and_its_certificate(engine: Engine) {
    let Some(url) = engine.url() else {
        return;
    };
    let _turn = TURN.lock().await;
    let owner = Owner::new(engine, &url).await;
    owner.clean().await;
    let p = node(engine, &url).await;
    let done = p.act(|| p.issue("01"), "one").await;
    assert!(matches!(done, Ended::Committed(())), "{engine:?}: {done:?}");
    // Stored when it answered: nothing was waited for.
    let there = stored(engine, &url).await;
    assert_eq!(serials(there, ISSUED), set(&["01"]), "{engine:?}");

    owner.refuse("sts_minted").await;
    let both = || {
        p.issue("02");
        p.revoke("01");
        let seen = p.rows.get(SCOPE);
        assert_eq!(serials(seen, ISSUED), set(&["01", "02"]), "its own");
    };
    let ended = p.act(both, "two").await;
    owner.release("sts_minted").await;
    assert!(matches!(ended, Ended::Refused(..)), "{engine:?}: {ended:?}");
    p.rows.settled().await;
    for row in [p.rows.get(SCOPE), stored(engine, &url).await] {
        assert_eq!(serials(row.clone(), ISSUED), set(&["01"]), "{engine:?}");
        assert_eq!(serials(row, REVOKED), set(&["01"]), "{engine:?}");
    }

    // An answer that is a refusal keeps nothing either.
    let work = async { p.issue("03") };
    let ended = p.process.units.run("test", work, |_| false).await;
    assert!(matches!(ended, Ended::RolledBack(())), "{ended:?}");
    p.rows.settled().await;
    let held = p.rows.get(SCOPE);
    assert_eq!(serials(held, ISSUED), set(&["01"]), "{engine:?}");
    owner.clean().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_stores_a_certificate_with_its_act() {
    an_act_and_its_certificate(Engine::Postgres).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mariadb_stores_a_certificate_with_its_act() {
    an_act_and_its_certificate(Engine::Mariadb).await;
}

const EACH: usize = 12;

async fn many_at_two_nodes(engine: Engine) {
    let Some(url) = engine.url() else {
        return;
    };
    let _turn = TURN.lock().await;
    let owner = Owner::new(engine, &url).await;
    owner.clean().await;
    let nodes = [node(engine, &url).await, node(engine, &url).await];
    let mut wanted = BTreeSet::new();
    let mut tasks = Vec::new();
    for (n, at) in nodes.iter().enumerate() {
        for i in 0..EACH {
            let serial = format!("{:02x}", 0x10 + n * 0x40 + i);
            wanted.insert(serial.clone());
            let at = at.clone();
            tasks.push(tokio::spawn(async move {
                // Every third is a job's, which no unit holds.
                if i % 3 == 0 {
                    at.issue(&serial);
                    return;
                }
                let ended = at.act(|| at.issue(&serial), &serial).await;
                assert!(matches!(ended, Ended::Committed(())), "{ended:?}");
            }));
        }
        let at = at.clone();
        tasks.push(tokio::spawn(async move {
            for _ in 0..EACH {
                at.sets().adopt(ROW).await.unwrap();
                tokio::task::yield_now().await;
            }
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }
    for at in &nodes {
        at.rows.settled().await;
    }
    let there = stored(engine, &url).await;
    assert_eq!(serials(there, ISSUED), wanted, "{engine:?}: the store");
    for at in &nodes {
        at.sets().adopt(ROW).await.unwrap();
        let held = at.rows.get(SCOPE);
        assert_eq!(serials(held, ISSUED), wanted, "{engine:?}: a node");
    }
    owner.clean().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_loses_no_certificate_of_two_nodes() {
    many_at_two_nodes(Engine::Postgres).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mariadb_loses_no_certificate_of_two_nodes() {
    many_at_two_nodes(Engine::Mariadb).await;
}

async fn a_replaced_authority(engine: Engine) {
    let Some(url) = engine.url() else {
        return;
    };
    let _turn = TURN.lock().await;
    let owner = Owner::new(engine, &url).await;
    owner.clean().await;
    let tier = |serial: &str| json!({ "serialHex": serial });
    let p = node(engine, &url).await;
    p.change(|row| row["intermediate"] = tier("0a"));
    p.rows.settled().await;
    let q = node(engine, &url).await;
    q.revoke("77");
    q.change(|row| row["intermediate"] = tier("0b"));
    q.rows.settled().await;
    // p has not heard of it.
    let replace = || p.change(|row| row["intermediate"] = tier("0c"));
    let ended = p.act(replace, "one").await;
    assert!(matches!(ended, Ended::Refused(..)), "{engine:?}: {ended:?}");
    assert_eq!(p.process.minted.in_realm(SCOPE).get("one"), None);
    // One that only issues is merged, and learns of the revocation.
    let ended = p.act(|| p.issue("02"), "two").await;
    assert!(
        matches!(ended, Ended::Committed(())),
        "{engine:?}: {ended:?}"
    );
    for row in [p.rows.get(SCOPE), stored(engine, &url).await] {
        assert_eq!(row.clone().unwrap()["intermediate"], tier("0b"));
        assert_eq!(serials(row.clone(), REVOKED), set(&["77"]));
        assert_eq!(serials(row, ISSUED), set(&["02"]), "{engine:?}");
    }
    owner.clean().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_refuses_an_act_under_a_replaced_authority() {
    a_replaced_authority(Engine::Postgres).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mariadb_refuses_an_act_under_a_replaced_authority() {
    a_replaced_authority(Engine::Mariadb).await;
}
