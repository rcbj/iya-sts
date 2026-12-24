// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! TWO ADMINISTRATORS AT ONCE, each at a node of their own, who decide one
//! thing differently: one of them has it, and both are told the truth.
//!
//! On the PostgreSQL store of the tests of two services (its address is not
//! set: this says so and passes).

#![allow(clippy::unwrap_used)] // tests

use axum::http::{Method, Request};
use serde_json::{json, Value as Json};
use sts_directory::EntryExt as _;
use sts_guards::databases::Database;
use tower::ServiceExt as _;

use crate::admin_api::first_start::tests::started;
use crate::stack::Stack;

struct Nodes {
    both: [Stack; 2],
    run: String,
    kek: std::path::PathBuf,
}

async fn nodes(atomic: bool) -> Option<Nodes> {
    let url = Database::Services.address()?;
    let run = sts_crypto::random::random_uuid().unwrap();
    let kek = std::env::temp_dir().join(format!("sts-two-kek-{run}"));
    // The same at every run: the store keeps what it sealed.
    std::fs::write(&kek, "00".repeat(32)).unwrap();
    let more = |name: &str| {
        json!({
            "persistence": {
                "mode": "postgres", "databaseUrl": url,
                "databaseTlsRejectUnauthorized": false,
                "atomicUnits": atomic,
            },
            "cluster": { "mode": "active-active",
                         "nodeName": format!("{name}-{run}") },
            "keys": { "source": "persisted", "kekProvider": "file",
                      "kekFile": kek.to_str().unwrap() },
            "global": { "publicBaseUrl": "http://sts.example" },
            "adminApi": { "authRequired": false },
            // The store keeps the people of every run.
            "ldap": { "maxEntries": 1_000_000 },
            "yubiotp": { "offered": true },
        })
    };
    let first = started(more("one")).await;
    let both = [first, started(more("two")).await];
    Some(Nodes { both, run, kek })
}

impl Nodes {
    async fn ask(&self, node: usize, path: &str, body: Json) -> (u16, Json) {
        self.sent(Method::POST, node, path, body).await
    }

    async fn sent(
        &self,
        method: Method,
        node: usize,
        path: &str,
        body: Json,
    ) -> (u16, Json) {
        let request = Request::builder()
            .method(method)
            .uri(format!("/admin-api/{path}"))
            .header("host", "sts.example")
            .header("content-type", "application/json")
            .body(axum::body::Body::from(body.to_string()))
            .unwrap();
        let router = self.both[node].router();
        let answer = router.oneshot(request).await.unwrap();
        let status = answer.status().as_u16();
        let text = axum::body::to_bytes(answer.into_body(), usize::MAX);
        let said = serde_json::from_slice(&text.await.unwrap());
        (status, said.unwrap_or(Json::Null))
    }

    async fn ok(&self, path: &str, body: Json) {
        let (status, said) = self.ask(0, path, body).await;
        assert_eq!(status, 200, "{path}: {said}");
    }

    async fn person(&self, name: &str) {
        self.ok(
            "users/create",
            json!({ "username": name, "invent": false, "credential": "none",
                    "attributes": { "cn": name, "sn": name, "givenName": name,
                                    "mail": format!("{name}@example.org") } }),
        )
        .await;
    }

    /// A YubiKey's one-time code is off in a new policy.
    async fn allow_yubikeys(&self) {
        let got = self.sent(Method::GET, 0, "policies", Json::Null).await;
        let mut profile = got.1["authn"]["defaults"].clone();
        assert!(profile.is_object(), "{got:?}");
        profile["profile"] = json!("default");
        profile["yubicoOtpSecondFactor"] = json!(true);
        self.ok("policies/save-authn-policy", profile).await;
    }

    /// Takes a value off an entry behind the register's back.
    fn taken_off(&self, name: &str, attribute: &str) {
        let admin = &self.both[0].admin;
        let _turn = admin.a_turn();
        admin.dir.reload();
        admin.act(|tree| {
            let dn = tree.locate(0, name).unwrap().dn.clone();
            let none = [(attribute.to_string(), Vec::new())];
            assert!(tree.write_person_attributes(0, &dn, &none).unwrap());
        });
    }

    /// Runs a job at the first node, here and now; `ours` is whether the run
    /// is still this node's.
    async fn run_job(&self, name: &str, ours: bool) -> Json {
        self.both[0].scheduler.stop();
        let jobs = self.both[0].families.jobs();
        let job = jobs.into_iter().find(|job| job.id == name).unwrap();
        let context = sts_cluster::schedule::RunContext {
            realm: "default".into(),
            run_id: "one".into(),
            trigger: "test".into(),
            params: Json::Null,
            still_owner: std::sync::Arc::new(move || ours),
            now_ms: std::sync::Arc::new(|| {
                chrono::Utc::now().timestamp_millis() as f64
            }),
        };
        job.run.unwrap()(context).await.unwrap()
    }

    /// What a node holds of somebody once it has read the store.
    async fn of(&self, node: usize, name: &str, attribute: &str) -> String {
        let on = &self.both[node];
        on.persistence.pull_changes().await.unwrap();
        on.admin.dir.reload();
        on.admin.dir.with(|tree| {
            let entry = tree.locate(0, name).unwrap();
            entry.first(attribute).unwrap_or("").to_string()
        })
    }

    async fn stop(self) {
        for on in self.both {
            on.stop().await;
        }
        std::fs::remove_file(self.kek).unwrap();
    }
}

// What a YubiKey types at one touch: its public id, then its private id, its
// counters and their checksum under its key.
fn typed_by(key: &[u8], touch: u8) -> String {
    use sts_crypto::yubiotp::{crc16, encrypt, modhex_encode};
    let mut plain = key[6..12].to_vec();
    plain.extend([1, 0, 0, 0, 0, touch, 0, 0]);
    let sum = !crc16(&plain);
    plain.extend(sum.to_le_bytes());
    let block = encrypt(&key[12..28], &plain).unwrap();
    modhex_encode(&key[..6]) + &modhex_encode(&block)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_given_to_two_people_at_once_is_one_persons() {
    for atomic in [true, false] {
        let Some(on) = nodes(atomic).await else {
            return;
        };
        on.allow_yubikeys().await;
        let mut given = Vec::new();
        for n in 0..6 {
            let [ann, bob] =
                ["ann", "bob"].map(|who| format!("{who}-{n}-{}", on.run));
            on.person(&ann).await;
            on.person(&bob).await;
            let bytes = sts_crypto::random::random_bytes(28).unwrap();
            let hex: String =
                bytes.iter().map(|b| format!("{b:02x}")).collect();
            let modhex = sts_crypto::yubiotp::modhex_encode(&bytes[..6]);
            let serial = format!("T{n}-{}", on.run);
            let csv = format!(
                "serial,public id,private id,aes key\n{serial},{modhex},{},{}",
                &hex[12..24],
                &hex[24..56]
            );
            let import = "hardware-tokens/import-yubiotp";
            on.ok(import, json!({ "csv": csv })).await;
            // The other node reads the inventory and the people.
            on.of(1, &bob, "uid").await;
            let assign = "hardware-tokens/assign-yubiotp";
            // Two touches of the one key: neither is a code seen before.
            let to = |who: &str, touch: u8| {
                json!({ "serial": serial, "username": who,
                        "otp": typed_by(&bytes, touch) })
            };
            let (one, two) = tokio::join!(
                on.ask(0, assign, to(&ann, 0)),
                on.ask(1, assign, to(&bob, 1)),
            );
            let won = [one.0 == 200, two.0 == 200];
            assert_eq!(
                won.iter().filter(|w| **w).count(),
                1,
                "{one:?} {two:?}"
            );
            for node in 0..2 {
                for (who, has) in [(&ann, won[0]), (&bob, won[1])] {
                    let held = on.of(node, who, "stsyubiotptoken").await;
                    assert_eq!(!held.is_empty(), has, "{who} at {node}");
                }
            }
            given.push(if won[0] { ann } else { bob });
        }
        // The job's first run in a process puts every token on its holder.
        on.of(0, &given[0], "uid").await;
        on.taken_off(&given[0], "stsYubiOtpToken");
        assert_eq!(on.of(0, &given[0], "stsyubiotptoken").await, "");
        let job = "hardware-tokens.entries";
        let done = on.run_job(job, false).await;
        assert_eq!(done["written"], 0, "{done}");
        assert_eq!(on.of(0, &given[0], "stsyubiotptoken").await, "");
        let done = on.run_job(job, true).await;
        assert_eq!(done["pending"], 0, "{done}");
        for who in &given {
            let held = on.of(0, who, "stsyubiotptoken").await;
            assert!(!held.is_empty(), "{who}");
        }
        on.stop().await;
    }
}
