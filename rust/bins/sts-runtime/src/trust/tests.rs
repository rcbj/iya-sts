// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The ports over the runtime's own directory and stores.

#![allow(clippy::unwrap_used)] // tests

use sts_pki::listener::{bootstrap, ListenerIdentity};

use super::*;
use crate::stack::Stack;

fn stack() -> Stack {
    let settings = Settings::new(
        json!({ "persistence": { "mode": "memory" } }),
        HashMap::new(),
    );
    Stack::build(Arc::new(settings)).unwrap()
}

fn directory(stack: &Stack) -> TrustDirectory {
    TrustDirectory {
        live: stack.directory.clone(),
        index: LiveIndex::new(stack.directory.clone()),
        persistence: stack.persistence.clone(),
        registry: stack.registry.clone(),
        settings: stack.settings.clone(),
        keys: Mutex::default(),
    }
}

fn store(name: &str) -> StoreRow {
    StoreRow {
        name: name.to_string(),
        kind: "x509".to_string(),
        description: "one".to_string(),
        added_by: "a test".to_string(),
        ..StoreRow::default()
    }
}

fn anchor(fingerprint: &str) -> CertificateRow {
    CertificateRow {
        fingerprint: fingerprint.to_string(),
        pem: format!("PEM {fingerprint}"),
        kind: "intermediate".to_string(),
        added_by: "a test".to_string(),
    }
}

#[tokio::test]
async fn a_truststore_is_written_read_and_removed_in_its_own_realm() {
    let stack = stack();
    stack.start().await.unwrap();
    stack
        .lifecycle
        .create("acme", "", "", "", &serde_json::Map::new(), false)
        .unwrap();
    let dir = directory(&stack);
    assert_eq!(dir.list_stores("acme").unwrap(), vec![]);
    // A certificate makes no truststore.
    assert!(!dir.put_cert("acme", "own", &anchor("AA")).unwrap());
    assert!(dir.put_store("acme", &store("own")).unwrap());
    assert!(dir.put_store("acme", &store("a,b")).unwrap());
    assert!(dir.put_cert("acme", "own", &anchor("AA")).unwrap());
    assert!(dir.put_cert("acme", "own", &anchor("BB")).unwrap());
    assert_eq!(
        dir.list_stores("acme").unwrap(),
        vec![store("own"), store("a,b")]
    );
    assert_eq!(
        dir.list_certs("acme", "own").unwrap(),
        vec![anchor("AA"), anchor("BB")]
    );
    assert_eq!(dir.list_certs("acme", "a,b").unwrap(), vec![]);
    for elsewhere in ["default", "nobody"] {
        assert_eq!(dir.list_stores(elsewhere).unwrap(), vec![]);
        assert_eq!(dir.list_certs(elsewhere, "own").unwrap(), vec![]);
    }
    assert!(!dir.put_store("nobody", &store("own")).unwrap());
    assert!(dir.remove_cert("acme", "own", "AA").unwrap());
    assert!(!dir.remove_cert("acme", "own", "AA").unwrap());
    assert_eq!(dir.list_certs("acme", "own").unwrap(), vec![anchor("BB")]);

    let held = Assignments::from([
        ("outbound-ssf".to_string(), vec!["own".to_string()]),
        ("saml".to_string(), vec!["own".into(), "system".into()]),
        ("empty".to_string(), vec![]),
    ]);
    assert!(dir.write_assignments("acme", &held).unwrap());
    let mut read = held.clone();
    read.remove("empty");
    assert_eq!(dir.read_assignments("acme").unwrap(), read);
    // The assignments are an entry beside the truststores and not one.
    assert_eq!(dir.list_stores("acme").unwrap().len(), 2);
    assert!(dir.write_assignments("acme", &Assignments::new()).unwrap());
    assert!(dir.read_assignments("acme").unwrap().is_empty());
    stack.stop().await;
}

#[tokio::test]
async fn a_signer_keeps_its_purposes_and_a_full_directory_takes_none() {
    let stack = stack();
    stack.start().await.unwrap();
    let dir = directory(&stack);
    let row = SignerRow {
        fingerprint: "CC".to_string(),
        pem: "PEM CC".to_string(),
        kind: "anchor".to_string(),
        purposes: vec!["saml-signer".into(), "wst".into()],
        added_by: "a test".to_string(),
        source: "runtime".to_string(),
        ..SignerRow::default()
    };
    assert!(SignerDirectory::put(&dir, "default", &row).unwrap());
    let read = dir.list("default").unwrap();
    assert_eq!(read[0].purposes, row.purposes);
    assert!(!read[0].added_at.is_empty());
    stack
        .settings
        .set_override("ldap.maxEntries", json!(1))
        .unwrap();
    let other = SignerRow {
        fingerprint: "DD".to_string(),
        ..row.clone()
    };
    assert!(!SignerDirectory::put(&dir, "default", &other).unwrap());
    // One that is there is still written over.
    assert!(SignerDirectory::put(&dir, "default", &row).unwrap());
    assert!(SignerDirectory::remove(&dir, "default", "CC").unwrap());
    stack.stop().await;
}

#[tokio::test]
async fn refusals_are_counted_once_each_however_many_at_a_time() {
    let stack = stack();
    stack.start().await.unwrap();
    let rows = Arc::new(TrustRows {
        counts: RealmMap::new(
            &stack.lifecycle,
            &stack.handles,
            StoreSpec::memory(),
        ),
        audits: RealmMap::new(
            &stack.lifecycle,
            &stack.handles,
            StoreSpec::memory(),
        ),
        persistence: Arc::downgrade(&stack.persistence),
        counting: Mutex::default(),
    });
    std::thread::scope(|s| {
        for _ in 0..8 {
            s.spawn(|| {
                for at in 0..100 {
                    rows.count(
                        "default",
                        "saml-signer",
                        (at % 2 == 0).then(|| LastRefusal {
                            code: sts_core::errors::codes::STS_PKI_0238,
                            why: "a test".to_string(),
                            at,
                        }),
                    );
                }
            });
        }
    });
    let read = rows.counts("default", "saml-signer");
    assert_eq!((read[0].assessed, read[0].refused), (800, 400));
    assert_eq!(
        read[0].last_refusal.as_ref().unwrap().code,
        sts_core::errors::codes::STS_PKI_0238
    );
    assert!(rows.counts("other", "saml-signer").is_empty());
    stack.stop().await;
}

#[tokio::test]
async fn the_daily_audit_runs_over_the_runtime() {
    let stack = stack();
    stack.start().await.unwrap();
    assert!(stack
        .scheduler
        .job_ids()
        .contains(&sts_trust::pins::AUDIT_JOB.to_string()));
    let own = bootstrap(
        &ListenerIdentity {
            hostnames: vec!["partner.example".into()],
            ips: vec![],
            organisation: "a test".into(),
            rsa_bits: 2048,
            self_signed_years: 1,
        },
        "rsa",
    )
    .unwrap();
    let dir = directory(&stack);
    let row = SignerRow {
        fingerprint: own.fingerprint256.replace(':', ""),
        pem: own.cert_pem.clone(),
        kind: "accepted".to_string(),
        added_by: "a test".to_string(),
        ..SignerRow::default()
    };
    assert!(SignerDirectory::put(&dir, "default", &row).unwrap());
    let done = stack.trust.pins.audit(Some("default"), None).await;
    assert!(done.is_ok(), "{done:?}");
    stack.stop().await;
}
