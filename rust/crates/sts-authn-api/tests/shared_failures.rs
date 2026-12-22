// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A PASSWORD REFUSED AT ONE NODE SLOWS THE NEXT GUESS AT ANOTHER (#1590):
//! two sign-in stacks on one database, in product, driven through the
//! sign-in screen. On the database `STS_TEST_DATABASE_URL` names; unset,
//! the test says it was not checked.

#![allow(clippy::unwrap_used, clippy::expect_used)] // tests

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;

use serde_json::json;
use sts_authn_api::flow::{Answer, Call, Fields, Outcome};
use sts_authn_api::wiring::{RuntimeParts, SignInStack};
use sts_core::mode::Mode;
use sts_core::realm::{RealmRegistry, SettingsEnvironment};
use sts_core::realm_lifecycle::RealmLifecycle;
use sts_core::realm_store::StoreHandles;
use sts_core::settings::Settings;
use sts_store::model::StoredEntry;
use sts_store::persistence::{MemoryDirectory, Persistence, StoreMode};
use sts_store::postgres::PostgresDriver;

const PASSWORD: &str = "a password nobody guesses";

/// One node: its own process state, the database shared. The password hash
/// is made once, both nodes holding the same person.
async fn node(
    url: &str,
    who: &str,
    hash: &str,
) -> (SignInStack, Arc<Persistence>) {
    let settings = Arc::new(Settings::new(
        json!({ "mode": "product",
                "authn": { "allowOptionalSecondFactor": true } }),
        HashMap::new(),
    ));
    let mode = Mode::shared(settings.clone());
    let registry = Arc::new(RealmRegistry::new(Arc::new(
        SettingsEnvironment::new(settings.clone(), Vec::new()),
    )));
    let lifecycle =
        RealmLifecycle::new(registry.clone(), settings.clone(), mode.clone());
    let directory = Arc::new(MemoryDirectory::default());
    // The store alone is opened as development opens it: product asks for a
    // key-encryption key from a secret store, which no test has. What is
    // checked is the product sign-in over it.
    let opened = Arc::new(Settings::new(
        json!({ "persistence": { "writeDelay": 0 } }),
        HashMap::new(),
    ));
    let persistence = Persistence::new(
        StoreMode::Postgres,
        Some(Arc::new(PostgresDriver::new(url, false, 4).unwrap())),
        opened.clone(),
        RealmLifecycle::new(
            registry.clone(),
            opened.clone(),
            Mode::shared(opened),
        ),
        directory.clone(),
    );
    persistence.start().await.unwrap();
    let base = registry.base_dn_of(&registry.default_realm());
    let mut e = StoredEntry {
        dn: format!("uid={who},ou=users,{base}"),
        ..StoredEntry::default()
    };
    e.attributes.insert("uid".into(), vec![who.into()]);
    e.attributes.insert(
        "entryuuid".into(),
        vec!["1f4ec2c8-1105-498d-afe1-cce1da9df4f6".into()],
    );
    e.attributes
        .insert("userpassword".into(), vec![hash.to_string()]);
    directory.put("default", e);
    let stack = SignInStack::declare(RuntimeParts {
        crypto: sts_threads::crypto::CryptoPool::start(1, 16).unwrap(),
        settings,
        mode,
        registry,
        lifecycle,
        handles: StoreHandles::new(),
        index: sts_directory::LiveIndex::new(directory.clone()),
        directory,
        persistence: persistence.clone(),
        records: None,
        audit: None,
        version: "0.0.0".into(),
    });
    (stack, persistence)
}

/// One password at the screen: the answer, and how long it took.
async fn guess(
    s: &SignInStack,
    n: usize,
    who: &str,
    password: &str,
) -> (Answer, u128) {
    let id = format!("pending-{n}");
    let record = json!({ "id": id, "returnTo": "/after", "protocol": "test",
        "application": "",
        "expires": sts_core::time::now_ms_f64() + 600_000.0 });
    s.signin.stores.pending.set(&id, record.clone());
    let fields = Fields {
        action: "login".into(),
        username: who.into(),
        password: password.into(),
        ..Fields::default()
    };
    let call = Call {
        request: Default::default(),
        base: "https://sts.example.com".into(),
        prefix: String::new(),
    };
    let at = Instant::now();
    match s.signin.screen_act(&call, record, &fields).await {
        Outcome::Answered(a) => (a, at.elapsed().as_millis()),
        Outcome::Unported(what) => panic!("unported: {what}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_guess_at_one_node_waits_for_the_refusals_at_the_other() {
    let Ok(url) = std::env::var("STS_TEST_DATABASE_URL") else {
        eprintln!("STS_TEST_DATABASE_URL is not set: not checked");
        return;
    };
    // A name of this run's own: the window outlives the test.
    let who = format!("guessed-{}", sts_core::time::now_ms_f64() as i64);
    let hash =
        sts_crypto::secrets::hash_password(PASSWORD, &Default::default())
            .unwrap();
    let (a, _pa) = node(&url, &who, &hash).await;
    let (b, _pb) = node(&url, &who, &hash).await;
    let wait = |s: &SignInStack| {
        let limits = s.signin.limits.clone();
        let who = who.clone();
        async move { limits.wait_after_failures_ms(&who).await }
    };

    for n in 0..3 {
        let (said, _) = guess(&a, n, &who, "wrong").await;
        assert_ne!(said.status, 200, "{}", said.body);
    }
    // B has refused nobody, and its own count is none.
    assert_eq!(b.signin.limits.failure_delay_ms(&who), 0.0);
    assert_eq!(wait(&b).await, 1000.0);
    // The case of the name is not a way round it.
    let upper = who.to_uppercase();
    assert_eq!(b.signin.limits.wait_after_failures_ms(&upper).await, 1000.0);
    let (_, took) = guess(&b, 3, &who, "wrong").await;
    assert!(took >= 1000, "B answered after {took} ms");
    assert_eq!(wait(&a).await, 2000.0, "and A learns of B's");

    // The right password at B ends the run there and in the store, which
    // is all that a node which refused nobody reads.
    let (said, took) = guess(&b, 4, &who, PASSWORD).await;
    assert_eq!(said.status, 200, "{:?} {}", said.code, said.body);
    assert!(took >= 2000, "{took} ms");
    assert_eq!(wait(&b).await, 0.0);
    let (c, _pc) = node(&url, &who, &hash).await;
    assert_eq!(wait(&c).await, 0.0);
}
