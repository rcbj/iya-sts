// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

#![allow(clippy::unwrap_used)] // tests

//! A PERSON'S KERBEROS KEYS, over a running stack in product mode: what is
//! stored after each of a series of password acts is what
//! `krb5_person_keys.ts` stores for the same password, salt and iteration
//! count (`tests/tools/krb5-person-keys-vectors.js`), and what several acts
//! at once leave belongs to the password that is there.
//!
//! The vectors' directory is `STS_CRYPTO_VECTORS`, never committed; unset,
//! that test compares nothing and says so.

use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value as Json};
use sts_core::settings::Settings;
use sts_store::model::StoredEntry;
use sts_store::persistence::LiveDirectory as _;
use sts_store::shadow::EntryLookup as _;

use super::keys::stamp_of;
use crate::stack::Stack;

/// How long a derivation is waited for, and how long nothing is to happen.
const PATIENCE: Duration = Duration::from_secs(20);
const QUIET: Duration = Duration::from_millis(500);

/// Waits until it is so; what follows says what was wanted.
async fn until(so: impl Fn() -> bool) {
    let wait = async {
        while !so() {
            tokio::task::yield_now().await;
        }
    };
    if tokio::time::timeout(PATIENCE, wait).await.is_err() {
        eprintln!("it was not so in {PATIENCE:?}");
    }
}

/// Nothing is to change: gives it the time to be wrong in.
async fn quiet() {
    tokio::time::sleep(QUIET).await;
}

struct Service(Stack);

impl Service {
    async fn start(atomic: bool) -> Service {
        let settings = json!({
            "mode": "product",
            "keys": { "source": "generated" },
            // The vectors hold every enctype, the SHA-1 ones too.
            "krb5": { "enabled": true, "allowSha1Enctypes": true },
            "persistence": { "mode": "memory", "atomicUnits": atomic },
        });
        let settings = Arc::new(Settings::new(
            settings,
            crate::test_environment::dials_nobody(),
        ));
        let stack = Stack::build(settings).unwrap();
        stack.start().await.unwrap();
        Service(stack)
    }

    fn dn(who: &str) -> String {
        format!("uid={who},ou=users,dc=example,dc=com")
    }

    /// Puts the hash on the person's entry, which is made if there is none.
    fn hashed(&self, who: &str, hash: &str) {
        let dn = Self::dn(who);
        let live = &self.0.directory;
        let held = live.entry_at("default", &dn);
        let mut entry = held.unwrap_or_else(|| StoredEntry {
            dn: dn.clone(),
            attributes: [
                ("objectclass", "inetOrgPerson"),
                ("uid", who),
                ("cn", who),
                ("sn", who),
            ]
            .map(|(name, value)| (name.to_string(), vec![value.into()]))
            .into_iter()
            .collect(),
            ..StoredEntry::default()
        });
        entry
            .attributes
            .insert("userpassword".into(), vec![hash.into()]);
        live.apply_entry("default", &dn, Some(entry));
    }

    fn held(&self, who: &str, attribute: &str) -> String {
        let entry = self.0.directory.entry_at("default", &Self::dn(who));
        let entry = entry.unwrap();
        let values = entry.attributes.get(attribute);
        values
            .and_then(|all| all.first())
            .map(|value| value.to_string())
            .unwrap_or_default()
    }

    /// What is stored, without what differs in every run.
    fn stored(&self, who: &str) -> Json {
        let Ok(record) =
            serde_json::from_str::<Json>(&self.held(who, "stskrb5keys"))
        else {
            return Json::Null;
        };
        let info = self.held(who, "stskrb5keyinfo");
        let info: Json = serde_json::from_str(&info).unwrap();
        let stamp = json!(stamp_of(&self.held(who, "userpassword")));
        let version = |one: &Json| {
            json!({ "kvno": one["kvno"], "salt": one["salt"],
                    "keys": one["keys"] })
        };
        let each = |all: &Json, shown: &dyn Fn(&Json) -> Json| -> Json {
            all.as_array().unwrap().iter().map(shown).collect()
        };
        let mut shown = version(&record);
        for name in ["v", "name", "realm", "iterations"] {
            shown[name] = record[name].clone();
        }
        shown["stamped"] = json!(record["stamp"] == stamp);
        shown["previous"] = each(&record["previous"], &version);
        let mut members: Vec<&String> =
            info.as_object().unwrap().keys().collect();
        members.sort();
        json!({
            "record": shown,
            "info": {
                "kvno": info["kvno"], "etypes": info["etypes"],
                "iterations": info["iterations"], "event": info["event"],
                "stamped": info["stamp"] == stamp, "members": members,
                "retained": each(&info["retained"], &|one| {
                    json!({ "kvno": one["kvno"], "etypes": one["etypes"] })
                }),
            },
        })
    }

    fn tell(&self, who: &str, password: &str, event: &str, hash: &str) {
        let facts = json!({ "event": event, "hash": hash });
        self.0.signin.passwords.tell(who, password, &facts);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn what_is_stored_is_what_node_stores() {
    let Ok(dir) = std::env::var("STS_CRYPTO_VECTORS") else {
        eprintln!("STS_CRYPTO_VECTORS is not set: person keys not compared");
        return;
    };
    let file = format!("{dir}/krb5-person-keys-node.json");
    let text = std::fs::read_to_string(&file).unwrap();
    let vectors: Json = serde_json::from_str(&text).unwrap();
    let service = Service::start(false).await;
    let mut compared = 0;
    for series in vectors["series"].as_array().unwrap() {
        let who = series["who"].as_str().unwrap();
        let mut before = Json::Null;
        let mut hash = String::new();
        for (n, step) in series["steps"].as_array().unwrap().iter().enumerate()
        {
            let event = step["event"].as_str().unwrap();
            let password = step["password"].as_str().unwrap();
            let count = step["iterations"].clone();
            let settings = &service.0.settings;
            settings.set_override("krb5.s2kIterations", count).unwrap();
            if event == "set" || hash.is_empty() {
                hash = format!("$scrypt$vector-{who}-{n}");
                service.hashed(who, &hash);
            }
            service.tell(who, password, event, &hash);
            let wanted = &step["stored"];
            if *wanted == before {
                quiet().await;
            }
            until(|| service.stored(who) == *wanted).await;
            let name = series["name"].as_str().unwrap();
            assert_eq!(service.stored(who), *wanted, "{name}, step {n}");
            before = wanted.clone();
            compared += 1;
        }
    }
    assert!(compared >= 10, "{compared}");
    service.0.stop().await;
}

/// The password that is there at the end is the one the keys are for,
/// whatever order the derivations of the others end in.
#[tokio::test(flavor = "multi_thread")]
async fn the_last_password_is_the_one_the_keys_are_for() {
    for atomic in [false, true] {
        let service = Service::start(atomic).await;
        for n in 0..6 {
            let hash = format!("$scrypt$race-{n}");
            service.hashed("krbrace", &hash);
            service.tell("krbrace", &format!("pass-{n}"), "set", &hash);
        }
        // One told late, of a password that is no longer there.
        service.tell("krbrace", "pass-0", "verified", "$scrypt$race-0");
        until(|| service.stored("krbrace")["record"]["stamped"] == json!(true))
            .await;
        quiet().await;
        let stored = service.stored("krbrace");
        assert_eq!(stored["record"]["stamped"], json!(true), "{atomic}");
        let salt = stored["record"]["salt"].as_str().unwrap();
        let found = sts_kerberos::crypto::Enctype::by_id(18).unwrap();
        let key = found.string_to_key("pass-5", salt.as_bytes(), None);
        use base64::Engine as _;
        let engine = base64::engine::general_purpose::STANDARD;
        let key = json!(engine.encode(key.unwrap()));
        assert_eq!(stored["record"]["keys"]["18"], key, "{atomic}");
        service.0.stop().await;
    }
}
