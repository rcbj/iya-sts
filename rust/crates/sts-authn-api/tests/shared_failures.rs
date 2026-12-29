// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A PASSWORD REFUSED AT ONE NODE SLOWS THE NEXT GUESS AT ANOTHER (#1590):
//! two sign-in stacks on one database, in product, driven through the
//! sign-in screen. And A ONE-TIME CODE IS ACCEPTED ONCE BY THE TWO OF THEM,
//! for a person whose only second factor is a token. On the database `STS_TEST_DATABASE_URL` names; unset,
//! the test says it was not checked.

#![allow(clippy::unwrap_used, clippy::expect_used)] // tests

mod gate;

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
use sts_guards::databases::Database;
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
    token: Option<&str>,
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
    if let Some(token) = token {
        e.attributes
            .insert("stshotpcredential".into(), vec![token.to_string()]);
    }
    directory.put("default", e);
    let stack = SignInStack::declare(RuntimeParts {
        authenticators: Arc::new(sts_authn_api::passkey_wiring::NoMetadata),
        risk: None,
        backchannel: None,
        session_management: None,
        devices: None,
        binding: None,
        gate: Arc::new(gate::Gate::Everybody),
        signals: Arc::new(sts_credentials::ports::NoSignals),
        transactions: sts_transactions::Transactions::new(
            sts_transactions::Parts::alone(settings.clone()),
        ),
        crypto: sts_threads::crypto::CryptoPool::start(1, 16).unwrap(),
        settings,
        mode,
        registry,
        lifecycle,
        handles: StoreHandles::new(),
        index: sts_directory::LiveIndex::new(directory.clone()),
        directory,
        persistence: persistence.clone(),
        resets: Arc::new(|| false),
        refused_factors: Arc::new(|_, _, _| ()),
        claims: sts_cluster::membership::StoreClaims::new(
            sts_cluster::membership::MemoryClusterStore::new(Arc::new(
                sts_core::time::now_ms_f64,
            )),
            "a",
        ),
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
        certificate: None,
    };
    let at = Instant::now();
    match s.signin.screen_act(&call, record, &fields).await {
        Outcome::Answered(a) => (a, at.elapsed().as_millis()),
        Outcome::Unported(what) => panic!("unported: {what}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_guess_at_one_node_waits_for_the_refusals_at_the_other() {
    let Some(url) = Database::Postgres.address() else {
        return;
    };
    // A name of this run's own: the window outlives the test.
    let who = format!("guessed-{}", sts_core::time::now_ms_f64() as i64);
    let hash =
        sts_crypto::secrets::hash_password(PASSWORD, &Default::default())
            .unwrap();
    let (a, _pa) = node(&url, &who, &hash, None).await;
    let (b, _pb) = node(&url, &who, &hash, None).await;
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
    let (c, _pc) = node(&url, &who, &hash, None).await;
    assert_eq!(wait(&c).await, 0.0);
}

/// Four uses of one code at the same moment, over two nodes: one session.
/// The person holds an HOTP token and nothing else, so it is also the
/// proof that the screen asks for a token as it asks for an app.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_use_of_a_tokens_code_wins_over_two_nodes() {
    let Some(url) = Database::Postgres.address() else {
        return;
    };
    let now = sts_core::time::now_ms_f64() as i64;
    let who = format!("token-{now}");
    let hash =
        sts_crypto::secrets::hash_password(PASSWORD, &Default::default())
            .unwrap();
    // The secret is this test's own, and the counter this run's.
    let secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
    let token = json!({ "id": format!("hotp-{now}"), "secret": secret,
        "digits": 6, "counter": 5, "sealed": false })
    .to_string();
    let key = sts_credentials::totp::Totp::base32_decode(secret).unwrap();
    let code =
        |n| sts_crypto::secrets::hotp_code(&key, n, Some(6), None).unwrap();
    let (a, _pa) = node(&url, &who, &hash, Some(&token)).await;
    let (b, _pb) = node(&url, &who, &hash, Some(&token)).await;
    let nodes = [Arc::new(a), Arc::new(b)];
    let call = |n: usize| {
        let mut call = Call {
            request: Default::default(),
            base: "https://sts.example.com".into(),
            prefix: String::new(),
            certificate: None,
        };
        // An address of its own, so the budget per address is not spent.
        call.request.address = format!("192.0.2.{n}");
        call
    };
    let mut steps = Vec::new();
    for (n, s) in nodes.iter().enumerate() {
        let (said, _) = guess(s, n, &who, PASSWORD).await;
        assert_eq!(said.status, 200, "{:?} {}", said.code, said.body);
        assert!(said.cookies.is_empty(), "a password alone is no session");
        let held = s.signin.stores.mfa.entries();
        assert_eq!(held.len(), 1);
        assert_eq!(held[0].1["factor"], json!("totp"));
        steps.push(held[0].0.clone());
    }
    // A code far ahead of the window is refused, on its reason.
    let said = nodes[0]
        .signin
        .mfa_totp_act(&call(9), &steps[0], &code(500), "")
        .await;
    let Outcome::Answered(said) = said else {
        panic!("unported")
    };
    assert_eq!(said.code.map(|c| c.as_str()), Some("STS-OATH-0003"));

    let gate = Arc::new(tokio::sync::Barrier::new(4));
    let uses: Vec<_> = (0..4)
        .map(|n| {
            let (s, step) = (nodes[n % 2].clone(), steps[n % 2].clone());
            let (gate, typed, call) = (gate.clone(), code(7), call(n));
            tokio::spawn(async move {
                gate.wait().await;
                match s.signin.mfa_totp_act(&call, &step, &typed, "").await {
                    Outcome::Answered(a) => a,
                    Outcome::Unported(what) => panic!("unported: {what}"),
                }
            })
        })
        .collect();
    let mut sessions = 0;
    for one in uses {
        let said = one.await.unwrap();
        if said.cookies.is_empty() {
            assert_ne!(said.status, 200, "{}", said.body);
        } else {
            sessions += 1;
        }
    }
    assert_eq!(sessions, 1, "one use of one code signs in");
}
