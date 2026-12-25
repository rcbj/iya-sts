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
use sts_core::errors::ErrorCode;
use sts_core::unit::Ended;
use sts_directory::EntryExt as _;
use sts_guards::databases::Database;
use tower::ServiceExt as _;

use crate::admin_api::first_start::tests::started;
use crate::stack::Stack;

mod once_tests;

struct Nodes {
    both: [Stack; 2],
    run: String,
    kek: std::path::PathBuf,
}

async fn nodes(atomic: bool) -> Option<Nodes> {
    let url = Database::Services.address()?;
    Some(nodes_over(("postgres", &url), atomic).await)
}

/// `store` is the store's mode and address.
async fn nodes_over((mode, url): (&str, &str), atomic: bool) -> Nodes {
    let run = sts_crypto::random::random_uuid().unwrap();
    let kek = std::env::temp_dir().join(format!("sts-two-kek-{run}"));
    // The same at every run: the store keeps what it sealed.
    std::fs::write(&kek, "00".repeat(32)).unwrap();
    let more = |name: &str| {
        json!({
            "persistence": {
                "mode": mode, "databaseUrl": url,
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
    Nodes { both, run, kek }
}

impl Nodes {
    async fn ask(&self, node: usize, path: &str, body: Json) -> (u16, Json) {
        self.posted(node, &format!("/admin-api/{path}"), body).await
    }

    async fn posted(&self, node: usize, path: &str, body: Json) -> (u16, Json) {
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
            .uri(path)
            .header("host", "sts.example")
            .header("content-type", "application/json")
            .body(axum::body::Body::from(body.to_string()))
            .unwrap();
        let router = self.both[node].router();
        let answer = router.oneshot(request).await.unwrap();
        let status = answer.status().as_u16();
        let again = answer.headers().get("retry-after").cloned();
        let code = answer.extensions().get::<ErrorCode>().copied();
        let text = axum::body::to_bytes(answer.into_body(), usize::MAX);
        let text = text.await.unwrap();
        // What is no JSON is shown as it came.
        let said = serde_json::from_slice(&text).unwrap_or_else(|_| {
            let text = String::from_utf8_lossy(&text);
            Json::String(format!("{text} (retry-after: {again:?}, {code:?})"))
        });
        (status, said)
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
        let got = self
            .sent(Method::GET, 0, "/admin-api/policies", Json::Null)
            .await;
        let mut profile = got.1["authn"]["defaults"].clone();
        assert!(profile.is_object(), "{got:?}");
        profile["profile"] = json!("default");
        profile["yubicoOtpSecondFactor"] = json!(true);
        self.ok("policies/save-authn-policy", profile).await;
    }

    /// Takes a value off an entry behind the register's back.
    fn taken_off(&self, name: &str, attribute: &str) {
        self.written(name, attribute, Vec::new());
    }

    fn written(&self, name: &str, attribute: &str, values: Vec<String>) {
        let admin = &self.both[0].admin;
        let _turn = admin.a_turn();
        admin.dir.reload();
        admin.act(|tree| {
            let dn = tree.locate(0, name).unwrap().dn.clone();
            let values = [(attribute.to_string(), values)];
            assert!(tree.write_person_attributes(0, &dn, &values).unwrap());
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

/// WHAT IS GOOD ONCE IS GOOD ONCE AT TWO NODES, though each reads its own
/// copy of the entry that holds it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_one_time_value_is_spent_at_one_of_two_nodes() {
    for atomic in [true, false] {
        let Some(on) = nodes(atomic).await else {
            return;
        };
        for n in 0..4 {
            on.a_recovery_code(&format!("rec-{n}-{}", on.run)).await;
            on.two_recovery_codes(&format!("two-{n}-{}", on.run)).await;
            on.a_mail_link(&format!("ver-{n}-{}", on.run)).await;
            on.an_activation_link(&format!("act-{n}-{}", on.run)).await;
            on.a_reset_link(&format!("rst-{n}-{}", on.run)).await;
            on.a_challenge(&format!("key-{n}-{}", on.run)).await;
        }
        on.stop().await;
    }
}

const RECOVERY_CODES: [&str; 2] = ["ABCDEFGHJK", "KJHGFEDCBA"];

impl Nodes {
    /// Writes to somebody's entry at the first node; the second has read it.
    async fn holds(&self, who: &str, name: &str, value: &str) {
        self.written(who, name, vec![value.to_string()]);
        self.both[0].persistence.flush().await.unwrap();
        assert_eq!(self.of(1, who, name).await, value);
    }

    /// Two recovery codes of somebody, whose set both nodes have read.
    async fn coded(&self, who: &str) -> [&'static str; 2] {
        self.person(who).await;
        let codes = RECOVERY_CODES;
        let list: Vec<Json> = codes
            .iter()
            .map(|code| {
                let hash = sts_crypto::secrets::hash_secret(
                    code,
                    sts_crypto::secrets::ScryptCost::default(),
                );
                json!({ "hash": hash.unwrap(), "usedAt": 0 })
            })
            .collect();
        let set = json!({ "vault": json!(list).to_string(),
                          "generatedAt": 1 });
        self.holds(who, "stsbackupcodes", &set.to_string()).await;
        codes
    }

    // A sign-in at a node, as far as the code goes, in a unit of its own.
    async fn spends(
        &self,
        node: usize,
        who: &str,
        code: &str,
    ) -> (bool, String) {
        let on = &self.both[node];
        let credentials = on.signin.signin.credentials.clone();
        let (who, code) = (who.to_string(), code.to_string());
        let work = async move {
            match credentials.find_backup_code(&who, &code) {
                Ok(found) => credentials.spend_backup_code(found).await,
                Err(refused) => refused,
            }
        };
        let ended = on.units.run("a recovery code", work, |_| true).await;
        on.persistence.flush().await.unwrap();
        match ended {
            Ended::Committed(said) | Ended::RolledBack(said) => {
                (said.ok(), said.reason().to_string())
            }
            Ended::Refused(_, why) => (false, why.to_string()),
        }
    }

    async fn unused(&self, node: usize, who: &str) -> usize {
        self.of(node, who, "stsbackupcodes").await;
        let credentials = &self.both[node].signin.signin.credentials;
        let good =
            |code: &&&str| credentials.find_backup_code(who, code).is_ok();
        RECOVERY_CODES.iter().filter(good).count()
    }

    async fn a_recovery_code(&self, who: &str) {
        let [code, _] = self.coded(who).await;
        let (one, two) =
            tokio::join!(self.spends(0, who, code), self.spends(1, who, code),);
        assert!(one.0 != two.0, "one code, two sign-ins: {one:?} {two:?}");
        for node in 0..2 {
            assert_eq!(self.unused(node, who).await, 1, "node {node}");
        }
    }

    async fn two_recovery_codes(&self, who: &str) {
        let codes = self.coded(who).await;
        let said = tokio::join!(
            self.spends(0, who, codes[0]),
            self.spends(1, who, codes[1]),
        );
        let won = [said.0 .0, said.1 .0];
        assert!(won[0] || won[1], "neither of two good codes: {said:?}");
        // The one told to try again does, and neither comes back unused.
        for (node, won) in won.into_iter().enumerate() {
            self.unused(node, who).await;
            if !won {
                let again = self.spends(node, who, codes[node]).await;
                assert!(again.0, "{again:?} after {said:?}");
            }
        }
        for node in 0..2 {
            assert_eq!(self.unused(node, who).await, 0, "{said:?}");
        }
    }

    async fn a_mail_link(&self, who: &str) {
        self.person(who).await;
        let (address, token) = (format!("{who}@example.org"), "a-mail-token");
        let hash = sts_crypto::secrets::hash_secret(
            &format!("{token}\n{address}"),
            sts_crypto::secrets::ScryptCost::default(),
        );
        let later = sts_core::time::now_ms_f64() + 600_000.0;
        for (name, value) in [
            ("stsmailverifyexpires", format!("{later:.0}")),
            ("stsmailverifyaddress", address.clone()),
            ("stsmailverifytoken", hash.unwrap()),
        ] {
            self.holds(who, name, &value).await;
        }
        let follows = |node: usize| {
            let body = json!({ "user": who, "token": token });
            async move {
                let path = "/account-api/verify-email";
                let (status, _) = self.posted(node, path, body).await;
                status == 200
            }
        };
        let (one, two) = tokio::join!(follows(0), follows(1));
        assert!(one != two, "one link, followed twice: {one} {two}");
        for on in &self.both {
            on.persistence.flush().await.unwrap();
        }
        for node in 0..2 {
            assert_eq!(self.of(node, who, "stsmailverified").await, address);
            assert_eq!(self.of(node, who, "stsmailverifytoken").await, "");
        }
    }

    async fn an_activation_link(&self, who: &str) {
        self.person(who).await;
        let asked = json!({ "username": who });
        let (status, said) = self.ask(0, "users/issue-activation", asked).await;
        assert_eq!(status, 200, "{said}");
        let link = said["activationUrl"].as_str().unwrap();
        let token = link.rsplit("#token=").next().unwrap().to_string();
        let held = self.of(0, who, "stsactivationtoken").await;
        assert_eq!(self.of(1, who, "stsactivationtoken").await, held);
        let sets = |node: usize, password: &str| {
            let body = json!({ "user": who, "token": token,
                "password": password, "confirm": password });
            async move {
                let path = "/account-api/activation";
                self.posted(node, path, body).await.0 == 200
            }
        };
        let (one, two) = tokio::join!(
            sets(0, "Correct-Horse-Battery-7!"),
            sets(1, "Correct-Horse-Battery-8!"),
        );
        assert!(one != two, "one link, two passwords: {one} {two}");
    }

    async fn a_reset_link(&self, who: &str) {
        self.person(who).await;
        let asked = json!({ "username": who });
        let path = "users/issue-password-reset";
        let (status, said) = self.ask(0, path, asked).await;
        assert_eq!(status, 200, "{said}");
        let link = said["resetUrl"].as_str().unwrap();
        let token = link.rsplit("#token=").next().unwrap().to_string();
        let held = self.of(0, who, "stspasswordresettoken").await;
        assert!(!held.is_empty() && !held.contains(&token), "a hash alone");
        assert_eq!(self.of(1, who, "stspasswordresettoken").await, held);
        let sets = |node: usize, password: &str| {
            let body = json!({ "user": who, "token": token,
                "password": password, "confirm": password });
            async move {
                let path = "/account-api/reset-password";
                self.posted(node, path, body).await.0 == 200
            }
        };
        let passwords =
            ["Correct-Horse-Battery-7!", "Correct-Horse-Battery-8!"];
        let (one, two) =
            tokio::join!(sets(0, passwords[0]), sets(1, passwords[1]));
        assert!(one != two, "one link, two passwords: {one} {two}");
        for on in &self.both {
            on.persistence.flush().await.unwrap();
        }
        let is = if one { passwords[0] } else { passwords[1] };
        for node in 0..2 {
            let hash = self.of(node, who, "userpassword").await;
            assert!(sts_crypto::secrets::verify_secret(is, &hash));
            assert_eq!(self.of(node, who, "stspasswordresettoken").await, "");
            assert!(!sets(node, "Another-Password-1!").await, "spent");
        }
    }

    async fn a_challenge(&self, who: &str) {
        let answer = json!({ "username": who, "credentialId": who,
            "signCount": 1, "flags": {}, "challenge": who, "ttlMs": 60_000 });
        let (one, two) = tokio::join!(
            self.both[0].signin.signin.keys.spend_assertion(&answer),
            self.both[1].signin.signin.keys.spend_assertion(&answer),
        );
        let reasons = [one.reason(), two.reason()];
        let replayed = reasons.iter().filter(|why| **why == "replay").count();
        assert_eq!(replayed, 1, "one challenge, answered twice: {reasons:?}");
    }
}
