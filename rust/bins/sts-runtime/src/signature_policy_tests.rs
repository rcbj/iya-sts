// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The signature policy of this binary's tests, and that one realm's never
//! decides another's.
//!
//! The installed policy is the process's. The service builds one stack and
//! installs it once; the tests here build many beside each other, and one in
//! product put its RSA floor on another's certificates. So in a test build
//! [`install`] keeps each stack's policy to the thread that built it.

#![allow(clippy::unwrap_used)] // tests

use std::cell::RefCell;
use std::sync::{Arc, Once};

use serde_json::json;
use sts_core::mode::Mode;
use sts_core::realm;
use sts_core::settings::Settings;
use sts_crypto::algorithms::{Cause, SignaturePolicy, Surface};
use sts_crypto::keys::KeyPolicy;
use sts_crypto::signature_policy::{self, RealmSignaturePolicy};
use sts_pki::fields::{certificate_field_problems, FieldOptions};
use sts_pki::listener::{bootstrap, der_of_pem, ListenerIdentity};

use crate::stack::Stack;

thread_local! {
    static POLICY: RefCell<Option<Arc<RealmSignaturePolicy>>> =
        const { RefCell::new(None) };
}

/// A thread that built no stack has the policy of settings nobody has set.
struct PerThread(RealmSignaturePolicy);

impl PerThread {
    fn ask<T>(&self, f: impl FnOnce(&dyn SignaturePolicy) -> T) -> T {
        let own = POLICY.with(|p| p.borrow().clone());
        f(own.as_deref().unwrap_or(&self.0))
    }
}

impl SignaturePolicy for PerThread {
    fn accept_cause(&self, surface: Surface, alg: &str) -> Option<Cause> {
        self.ask(|p| p.accept_cause(surface, alg))
    }
    fn sign_cause(&self, surface: Surface, alg: &str) -> Option<Cause> {
        self.ask(|p| p.sign_cause(surface, alg))
    }
    fn sign_cause_chosen(
        &self,
        surface: Surface,
        alg: &str,
        chosen_by: Option<&str>,
    ) -> Option<Cause> {
        self.ask(|p| p.sign_cause_chosen(surface, alg, chosen_by))
    }
    fn sign_list_names(&self, surface: Surface, alg: &str) -> bool {
        self.ask(|p| p.sign_list_names(surface, alg))
    }
    fn key_policy(&self) -> Option<KeyPolicy> {
        self.ask(|p| p.key_policy())
    }
    fn peer_rsa_floor(&self) -> u32 {
        self.ask(|p| p.peer_rsa_floor())
    }
}

/// What a test build's stack installs with.
#[tracing::instrument(level = "debug", skip_all)]
pub fn install(policy: RealmSignaturePolicy) {
    static INSTALLED: Once = Once::new();
    INSTALLED.call_once(|| {
        let unset = Arc::new(Settings::new(
            json!({}),
            crate::test_environment::dials_nobody(),
        ));
        let mode = Mode::shared(unset.clone());
        signature_policy::install(Arc::new(PerThread(
            RealmSignaturePolicy::new(unset, mode),
        )));
    });
    POLICY.with(|p| *p.borrow_mut() = Some(Arc::new(policy)));
}

#[tokio::test]
async fn one_realms_mode_never_decides_anothers_floor() {
    let stack = Stack::build(Arc::new(Settings::new(
        json!({ "persistence": { "mode": "memory" } }),
        crate::test_environment::dials_nobody(),
    )))
    .unwrap();
    let mut product = serde_json::Map::new();
    product.insert("global.mode".into(), json!("product"));
    let acme = stack
        .lifecycle
        .create("acme", "", "", "", &product, false)
        .unwrap();
    let mut raised = serde_json::Map::new();
    raised.insert("keys.peerRsaMinBits".into(), json!(4096));
    let high = stack
        .lifecycle
        .create("high", "", "", "", &raised, false)
        .unwrap();
    let identity = ListenerIdentity {
        hostnames: vec!["localhost".into()],
        ips: Vec::new(),
        organisation: "a test".into(),
        rsa_bits: 2048,
        self_signed_years: 1,
    };
    let pem = bootstrap(&identity, "rsa").unwrap().cert_pem;
    let der = der_of_pem(&pem).unwrap();
    let asked = |yields: bool| {
        let der = der.clone();
        async move {
            let options = FieldOptions {
                may_be_ca: true,
                ..FieldOptions::default()
            };
            let mut seen = Vec::new();
            for _ in 0..20 {
                let policy = signature_policy::installed();
                let short = certificate_field_problems(&der, &options)
                    .unwrap()
                    .iter()
                    .any(|p| p.check == "key-strength");
                seen.push((
                    policy.peer_rsa_floor(),
                    policy.key_policy() == Some(KeyPolicy::STRICT),
                    short,
                ));
                if yields {
                    tokio::task::yield_now().await;
                }
            }
            seen.dedup();
            seen
        }
    };
    // The three asked in turns, on one thread.
    let (default, strict, higher) = tokio::join!(
        asked(true),
        realm::run(acme, asked(true)),
        realm::run(high, asked(true)),
    );
    assert_eq!(default, [(2048, false, false)]);
    assert_eq!(strict, [(3072, true, true)]);
    assert_eq!(higher, [(4096, false, true)]);
    // And an operator's change is in force at the next question.
    stack
        .settings
        .set_override("global.mode", json!("product"))
        .unwrap();
    assert_eq!(asked(false).await, [(3072, true, true)]);
}
