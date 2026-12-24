// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A realm's authorities are used once they are stored, and not before: at
//! two nodes over one database that refuses to store them for a while.

#![allow(clippy::unwrap_used)] // tests

use serde_json::{json, Value as Json};
use sts_core::realm;
use sts_guards::databases::Database;
use sts_spiffe::authority::{Authorities, AuthorityStore as _};

use super::Spiffe;
use crate::admin_api::first_start::tests::started;
use crate::stack::Stack;
use crate::table_lock_tests::{Keeps, Lock};

const DATABASES: [(&str, Database); 2] = [
    ("postgres", Database::Services),
    ("mariadb", Database::ServicesMariadb),
];

struct Nodes {
    both: [Stack; 2],
    id: String,
    kek: std::path::PathBuf,
}

impl Nodes {
    async fn start((mode, url): (&str, &str), units: bool) -> Nodes {
        let run = sts_crypto::random::random_uuid().unwrap();
        let kek = std::env::temp_dir().join(format!("sts-spiffe-kek-{run}"));
        // The same at every run: the store keeps what it sealed.
        std::fs::write(&kek, "00".repeat(32)).unwrap();
        let node = |name: &str| -> Json {
            json!({
                "persistence": {
                    "mode": mode, "databaseUrl": url, "atomicUnits": units,
                    "databaseTlsRejectUnauthorized": false,
                    "statementTimeoutMs": 1500,
                },
                "cluster": { "mode": "active-active",
                             "nodeName": format!("{name}-{run}") },
                "keys": { "source": "persisted", "kekProvider": "file",
                          "kekFile": kek.to_str().unwrap() },
                "global": { "publicBaseUrl": "https://sts.example" },
                "adminApi": { "authRequired": false },
                "realms": { "maxCount": 1000 },
            })
        };
        let one = started(node("one")).await;
        let both = [one, started(node("two")).await];
        let id = format!("spf-{}", &run[..8]);
        let domain = format!("{id}.example");
        let own = [("spiffe.trustDomain".to_string(), json!(domain))];
        let own = own.into_iter().collect();
        let kept = &both[0].lifecycle;
        let made = kept.create(&id, "", "", &domain, &own, false);
        assert!(made.is_ok(), "{:?}", made.err());
        let on = Nodes { both, id, kek };
        on.both[0].persistence.flush().await.unwrap();
        on.both[1].persistence.pull_changes().await.unwrap();
        on
    }

    fn family(&self, node: usize) -> &Spiffe {
        self.both[node].families.the::<Spiffe>()
    }

    fn held(&self, node: usize) -> Authorities {
        self.family(node).stores.read(&self.id).unwrap()
    }

    /// Whether the realm's authorities are there for whoever asks a node.
    async fn ready(&self, node: usize) -> bool {
        let here = self.both[node].registry.get(&self.id).unwrap();
        let authority = self.family(node).authority().unwrap();
        realm::run(here, authority.ready(&self.id)).await.is_ok()
    }

    async fn stop(self) {
        let kept = &self.both[0].lifecycle;
        assert!(kept.remove(&self.id).is_ok());
        self.both[0].persistence.flush().await.unwrap();
        for on in self.both {
            on.stop().await;
        }
        std::fs::remove_file(self.kek).unwrap();
    }
}

async fn nothing_unstored_is_held(which: (&str, &str), units: bool) {
    let what = format!("{}, units {units}", which.0);
    let on = Nodes::start(which, units).await;

    // Not even the name its first authority would fix.
    let lock = Lock::taken(which, "sts_minted", Keeps::Writers).await;
    assert!(!on.ready(0).await, "{what}: it could not be stored");
    assert_eq!(on.held(0), Authorities::default(), "{what}");
    lock.let_go().await;

    let mut fix = |held: &mut Authorities| {
        held.trust_domain = format!("{}.example", on.id);
    };
    let stores = on.family(0).stores.clone();
    let named = stores.establish(&on.id, &mut fix).await.unwrap();
    assert!(!named.trust_domain.is_empty(), "{what}");

    let lock = Lock::taken(which, "sts_minted", Keeps::Writers).await;
    assert!(!on.ready(0).await, "{what}: it could not be stored");
    assert_eq!(on.held(0), named, "{what}: no key of it is held");
    // Whoever was making it may have been heard after all, so nobody else
    // makes one until the claim has run out.
    let claims = &on.family(0).shared.deps.claims;
    let value = format!("jwt:{}", on.id);
    let scope = "spiffe.authority";
    let again = claims.claim(scope, &value, &on.id, 1000.0).await;
    assert!(again.is_err(), "{what}: the claim was given back");
    lock.let_go_and(
        "UPDATE sts_cluster_claims SET expires_at = 0 \
         WHERE scope = 'spiffe.authority'",
    )
    .await;

    let (a, b) = tokio::join!(on.ready(0), on.ready(1));
    assert!(a && b, "{what}: {a} {b}");
    for node in &on.both {
        node.persistence.flush().await.unwrap();
    }
    for node in &on.both {
        node.persistence.pull_changes().await.unwrap();
    }
    let made = on.held(0);
    assert_eq!(made.jwt.len(), 1, "{what}");
    assert_eq!(made, on.held(1), "{what}: one authority at both");
    on.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_authority_the_store_did_not_take_is_not_held() {
    for (mode, database) in DATABASES {
        let Some(url) = database.address() else {
            continue;
        };
        for units in [false, true] {
            nothing_unstored_is_held((mode, &url), units).await;
        }
    }
}
