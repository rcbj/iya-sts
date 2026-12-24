// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT TWO NODES WRITE ABOUT ONE PERSON ALL STANDS: cases B to E of
//! `tests/conditional_access_nodes.js`, over two whole services on one
//! database. A copy that has not heard of the other node's write yet is put
//! back by hand, for how long one is held is the network's to say.

use sts_core::unit::Ended;
use sts_pdp::ca::service::Outcome;
use sts_pdp::ca::store::{RESTRICTIONS, SIGNALS};

use super::*;

const PEOPLE: usize = 20;
const APP: &str = "ledger";

struct Nodes {
    one: Arc<Stack>,
    two: Arc<Stack>,
}

/// An act of a node, and its writes are in the database.
async fn done<R>(at: &Stack, act: impl Fn() -> R) -> R {
    let here = at.registry.default_realm();
    let work = async { realm::run_sync(here, &act) };
    let ended = at.units.run("an act of a node", work, |_| true).await;
    let Ended::Committed(out) = ended else {
        panic!("an act was not stored");
    };
    at.persistence.flush().await.unwrap();
    out
}

async fn noted(at: &Stack, who: &str, kind: &str) {
    let service = &at.conditional.service;
    let noted = || service.note_signal("default", who, kind).unwrap();
    assert!(done(at, noted).await, "{who} is not held");
}

async fn cleared(at: &Stack, who: &str) {
    let service = &at.conditional.service;
    let act = || service.clear_person("default", who, "admin").unwrap();
    let said = done(at, act).await;
    assert!(matches!(said, Outcome::Done(_)), "{who}");
}

fn row(at: &Stack, store: &str, key: &str) -> Json {
    let held = at.handles.handle_for(store).unwrap();
    held.access.read("default", key).unwrap_or(Json::Null)
}

/// The node's copy as it was before it heard of the other's write.
fn as_it_was(at: &Stack, store: &str, key: &str, copy: Json) {
    let held = at.handles.handle_for(store).unwrap();
    held.access.restore("default", key, copy);
}

fn kinds(row: &Json) -> Vec<String> {
    let epoch = &row["epoch"];
    let held = row["types"].as_object().cloned().unwrap_or_default();
    let held = held.into_iter().filter(|(_, one)| one["epoch"] == *epoch);
    held.map(|(kind, _)| kind).collect()
}

impl Nodes {
    async fn heard(&self) {
        for at in [&self.one, &self.two] {
            at.persistence.sync_now().await;
        }
    }

    /// Both nodes hold these and no others, once each has heard.
    async fn hold(&self, uuid: &str, wanted: &[&str], what: &str) {
        self.heard().await;
        for at in [&self.one, &self.two] {
            let held = kinds(&row(at, SIGNALS, uuid));
            assert_eq!(held, wanted, "{what}");
        }
    }

    // B.
    async fn both_signals_are_kept(&self, what: &str) {
        let (who, uuid) = person(0);
        noted(&self.one, &who, "session-revoked").await;
        let before = row(&self.one, SIGNALS, &uuid);
        self.heard().await;
        noted(&self.two, &who, "credential-change").await;
        as_it_was(&self.one, SIGNALS, &uuid, before);
        noted(&self.one, &who, "token-claims-change").await;
        let all = [
            "credential-change",
            "session-revoked",
            "token-claims-change",
        ];
        self.hold(&uuid, &all, what).await;
    }

    // C.
    async fn a_clear_stands_over_what_came_before_it(&self, what: &str) {
        let (who, uuid) = person(1);
        noted(&self.one, &who, "session-revoked").await;
        let before = row(&self.one, SIGNALS, &uuid);
        self.heard().await;
        cleared(&self.two, &who).await;
        as_it_was(&self.one, SIGNALS, &uuid, before);
        noted(&self.one, &who, "account-disabled").await;
        self.hold(&uuid, &[], what).await;
        noted(&self.one, &who, "credential-change").await;
        self.hold(&uuid, &["credential-change"], what).await;
    }

    // D.
    async fn a_lift_stands_over_a_cap_of_its_time(&self, what: &str) {
        let (who, uuid) = person(2);
        let key = format!("{uuid}|user|app:{APP}");
        let capped = |at: &Arc<Stack>| {
            let at = at.clone();
            let asked = json!({
                "kind": "session", "application": APP, "sessionId": "s",
                "sessionAge": 1,
                "subject": { "kind": "user", "name": &who },
            });
            async move {
                let service = &at.conditional.service;
                let act = || service.decide_context("default", &asked, true);
                done(&at, act).await.expect("no decision")
            }
        };
        assert!(capped(&self.one).await.allowed, "{what}");
        let before = row(&self.one, RESTRICTIONS, &key);
        assert_eq!(before["maxAgeSeconds"], 3600, "{what}");
        self.heard().await;
        cleared(&self.two, &who).await;
        as_it_was(&self.one, RESTRICTIONS, &key, before);
        assert!(capped(&self.one).await.allowed, "{what}");
        self.heard().await;
        for at in [&self.one, &self.two] {
            let held = row(at, RESTRICTIONS, &key);
            assert_eq!(held["cleared"], true, "{what}: {held}");
        }
    }

    // E.
    async fn nothing_is_lost_of_many_at_once(&self, what: &str) {
        for n in 0..PEOPLE {
            noted(&self.one, &person(n + 3).0, "session-revoked").await;
        }
        self.heard().await;
        let both = (0..PEOPLE).map(|n| async move {
            let who = person(n + 3).0;
            let (here, there) = (format!("caep-{n}"), format!("risc-{n}"));
            tokio::join!(
                noted(&self.one, &who, &here),
                noted(&self.two, &who, &there)
            );
        });
        futures_util::future::join_all(both).await;
        for n in 0..PEOPLE {
            let (here, there) = (format!("caep-{n}"), format!("risc-{n}"));
            let all = [here.as_str(), &there, "session-revoked"];
            self.hold(&person(n + 3).1, &all, what).await;
        }
    }
}

fn person(n: usize) -> (String, String) {
    let uuid = format!("6a0c1c3e-5b1f-4c55-9a86-0d4b1f3a{n:04x}");
    (format!("person-{n}"), uuid)
}

async fn all_stands(mode: &str, url: &str) {
    let run = sts_crypto::random::random_uuid().unwrap();
    let kek = std::env::temp_dir().join(format!("sts-ca-kek-{run}"));
    std::fs::write(&kek, "00".repeat(32)).unwrap();
    for atomic in [false, true] {
        let what = format!("{mode}, units {atomic}");
        let (one, two) = two_nodes(mode, url, &kek, atomic).await;
        let base = one.registry.base_dn_of(&one.registry.default_realm());
        for n in 0..PEOPLE + 3 {
            let (who, uuid) = person(n);
            for at in [&one, &two] {
                put_person(at, &base, &who, &uuid);
            }
            // Of the run before.
            cleared(&one, &who).await;
        }
        let cap = json!({ "effect": "permit", "actions": [
            { "type": "restrict-session", "maxAgeSeconds": 3600 } ] });
        let one_policy = json!({ "policy": policy("cap", cap) });
        let (status, _, said) = act(&one, "save", one_policy).await;
        assert_eq!(status, 200, "{said}");
        let nodes = Nodes { one, two };
        nodes.heard().await;
        nodes.both_signals_are_kept(&what).await;
        nodes.a_clear_stands_over_what_came_before_it(&what).await;
        nodes.a_lift_stands_over_a_cap_of_its_time(&what).await;
        nodes.nothing_is_lost_of_many_at_once(&what).await;
        nodes.one.stop().await;
        nodes.two.stop().await;
    }
    std::fs::remove_file(kek).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_two_nodes_write_about_a_person_all_stands_on_postgres() {
    if let Some(own) = Database::new(Engine::Postgres).await {
        all_stands("postgres", &own.url).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_two_nodes_write_about_a_person_all_stands_on_mariadb() {
    if let Some(own) = Database::new(Engine::Mariadb).await {
        all_stands("mariadb", &own.url).await;
    }
}
