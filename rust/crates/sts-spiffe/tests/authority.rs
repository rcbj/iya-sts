// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The life of a realm's authorities: made once however many ask, kept
//! while anybody may still verify with them, and never made where that
//! cannot be known.

#![allow(clippy::unwrap_used)] // a test file

mod common;

use std::sync::atomic::Ordering::SeqCst;
use std::sync::Arc;

use common::world::World;
use serde_json::json;
use sts_pki::authority::{BuildOptions, MemoryRows};
use sts_spiffe::authority::bundle::BundleAsk;
use sts_spiffe::authority::svid::SvidAsk;
use sts_spiffe::authority::{JwtAuthority, SpiffeAuthority};

const NOW: i64 = 1_800_000_000_000;

fn service() -> (Arc<World>, SpiffeAuthority) {
    let w = World::new(NOW);
    w.realm("", "example.org");
    let ca = w.authority(MemoryRows::new());
    (w, ca)
}

fn aud() -> Vec<String> {
    vec!["aud".to_string()]
}

const ID: &str = "spiffe://example.org/w";

/// Sixteen callers at once find one authority of each kind, and what each
/// of them was given verifies.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn an_authority_is_made_once_however_many_ask() {
    for shared in [false, true] {
        for _ in 0..20 {
            let (w, ca) = service();
            w.shared.store(shared, SeqCst);
            w.still.store(true, SeqCst);
            let ca = Arc::new(ca);
            let start = Arc::new(tokio::sync::Barrier::new(16));
            let callers: Vec<_> = (0..16)
                .map(|_| {
                    let (ca, start) = (ca.clone(), start.clone());
                    tokio::spawn(async move {
                        start.wait().await;
                        let ask = SvidAsk::default();
                        ca.mint_jwt("", ID, &aud(), &ask).await.unwrap()
                    })
                })
                .collect();
            for one in callers {
                let token = one.await.unwrap().token;
                ca.validate_jwt("", &token, "aud").await.unwrap();
            }
            let held = w.held.lock().unwrap()[""].clone();
            assert_eq!((held.jwt.len(), held.x509.len()), (1, 1));
            assert!(w.claimed.lock().unwrap().is_empty());
            // Where nodes share the store the making itself is claimed.
            let made = w.claims_made.load(SeqCst);
            assert!(if shared { made >= 2 } else { made == 0 });
        }
    }
}

#[tokio::test]
async fn nothing_is_made_where_it_might_be_a_second() {
    let (w, ca) = service();
    w.shared.store(true, SeqCst);
    w.claims_down.store(true, SeqCst);
    let why = ca.ready("").await.unwrap_err();
    assert!(why.contains("could not be established once"), "{why}");
    assert!(w.held.lock().unwrap()[""].jwt.is_empty());
    // Another node has the claim and never finishes.
    w.claims_down.store(false, SeqCst);
    let claim = "spiffe.authority jwt:".to_string();
    w.claimed.lock().unwrap().insert(claim.clone());
    assert!(ca.ready("").await.is_err());
    assert!(w.now.load(SeqCst) - NOW > 120_000);
    // It finishes while this one waits, and its authority is used.
    let other = service().1.ready("").await.unwrap().jwt.remove(0);
    let theirs: JwtAuthority = other.clone();
    let shared = Arc::downgrade(&w);
    let from = w.pauses.load(SeqCst);
    *w.meanwhile.lock().unwrap() = Some(Box::new(move |so_far| {
        if so_far == from + 3 {
            let w = shared.upgrade().unwrap();
            let mut held = w.held.lock().unwrap();
            held.entry(String::new()).or_default().jwt = vec![theirs.clone()];
            w.claimed.lock().unwrap().remove(&claim);
        }
    }));
    assert_eq!(ca.ready("").await.unwrap().jwt, vec![other]);
}

#[tokio::test]
async fn a_realm_waits_for_its_branch_and_then_does_without() {
    let (w, ca) = service();
    ca.pki.ensure_root(&BuildOptions::default()).unwrap();
    // It arrives while the realm waits.
    let pki = ca.pki.clone();
    *w.meanwhile.lock().unwrap() = Some(Box::new(move |so_far| {
        if so_far == 2 {
            pki.ensure_scope("").unwrap();
        }
    }));
    assert!(ca.ready("").await.unwrap().x509.is_empty());
    assert_eq!(ca.active_x509("").unwrap().unwrap().source, "pki");
    // It never does.
    let (w, ca) = service();
    ca.pki.ensure_root(&BuildOptions::default()).unwrap();
    assert_eq!(ca.ready("").await.unwrap().x509.len(), 1);
    assert!(w.now.load(SeqCst) - NOW >= 20_000);
}

#[tokio::test]
async fn a_retired_authority_verifies_until_it_is_dropped() {
    let (w, ca) = service();
    w.set("", "spiffe.retainedAuthorities", json!(2));
    let ask = SvidAsk::default();
    let old = ca.mint_jwt("", ID, &aud(), &ask).await.unwrap().token;
    let first = ca.active_x509("").unwrap().unwrap().id;
    ca.rotate_jwt("", false).await.unwrap();
    let fresh = ca.rotate_x509("", false).await.unwrap();
    assert!(ca.validate_jwt("", &old, "aud").await.is_ok());
    let anchors = ca.trust_anchors("").unwrap();
    let ids: Vec<&str> = anchors.iter().map(|a| a.id.as_str()).collect();
    assert_eq!(ids, [fresh.id.as_str(), first.as_str()]);
    assert_eq!(ca.bundle("").await.unwrap()["spiffe_sequence"], 3);
    ca.rotate_jwt("", true).await.unwrap();
    let gone = ca.validate_jwt("", &old, "aud").await.unwrap_err();
    assert_eq!(gone.code.unwrap().as_str(), "STS-SPIFFE-0036");
    let told = w.rotations.lock().unwrap();
    let units: Vec<_> = told.iter().map(|r| (r.unit, r.reason)).collect();
    assert_eq!(
        units,
        [
            ("jwt-authority", "requested"),
            ("x509-authority", "requested"),
            ("jwt-authority", "scheduled")
        ]
    );
    assert!(told.iter().all(|r| r.bundle_changed && r.from != r.to));
    assert_eq!(told[1].from, first);
}

/// Two rotations at once both happen.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn rotations_at_once_all_count() {
    let (w, ca) = service();
    w.set("", "spiffe.retainedAuthorities", json!(64));
    ca.ready("").await.unwrap();
    let ca = Arc::new(ca);
    let start = Arc::new(tokio::sync::Barrier::new(8));
    let all: Vec<_> = (0..8)
        .map(|_| {
            let (ca, start) = (ca.clone(), start.clone());
            tokio::spawn(async move {
                start.wait().await;
                ca.rotate_jwt("", false).await.unwrap().id
            })
        })
        .collect();
    for one in all {
        let id = one.await.unwrap();
        let held = w.held.lock().unwrap()[""].clone();
        assert!(held.jwt.iter().any(|a| a.id == id));
    }
    let held = w.held.lock().unwrap()[""].clone();
    assert_eq!((held.jwt.len(), held.sequence), (9, 9));
}

#[tokio::test]
async fn under_the_root_a_rotation_leaves_the_bundle() {
    let (w, ca) = service();
    ca.pki.ensure_root(&BuildOptions::default()).unwrap();
    ca.pki.ensure_scope("").unwrap();
    let before = ca.bundle("").await.unwrap();
    let was = ca.active_x509("").unwrap().unwrap().id;
    let fresh = ca.rotate_x509("", true).await.unwrap();
    assert_ne!(was, fresh.id);
    assert_eq!(w.reissued.load(SeqCst), 1);
    assert_eq!(ca.bundle("").await.unwrap(), before);
    let told = w.rotations.lock().unwrap()[0].clone();
    assert_eq!((told.from, told.to), (was, fresh.id));
    assert!(!told.bundle_changed);
}

#[tokio::test]
async fn a_trust_domain_is_fixed_with_the_first_authority() {
    let (w, ca) = service();
    w.set("", "spiffe.trustDomain", json!(" Example.ORG "));
    ca.ready("").await.unwrap();
    assert_eq!(ca.trust_domain_drift("").unwrap(), None);
    w.set("", "spiffe.trustDomain", json!("new.example"));
    assert_eq!(ca.trust_domain("").unwrap(), "example.org");
    let drift = ca.trust_domain_drift("").unwrap();
    assert_eq!(drift, Some(("example.org".into(), "new.example".into())));
    w.realm("bad", "a b");
    let why = ca.ready("bad").await.unwrap_err();
    assert!(why.contains("not a valid trust domain name"), "{why}");
    assert!(w.held.lock().unwrap().get("bad").is_none());
}

/// A token is refused at the second it expires, and no private key is in
/// what is printed.
#[tokio::test]
async fn a_jwt_svid_ends_when_it_says() {
    let (w, ca) = service();
    let ask = SvidAsk {
        ttl: 60,
        ..SvidAsk::default()
    };
    let token = ca.mint_jwt("", ID, &aud(), &ask).await.unwrap().token;
    w.now.store(NOW + 59_999, SeqCst);
    assert!(ca.validate_jwt("", &token, "aud").await.is_ok());
    w.now.store(NOW + 60_000, SeqCst);
    let late = ca.validate_jwt("", &token, "aud").await.unwrap_err();
    assert_eq!(late.reason, "jwt expired");
    let printed = format!("{:?}", w.held.lock().unwrap());
    assert!(!printed.contains("PRIVATE"));
}

/// Where a realm cannot be read nobody can say its name is a foreign one.
#[tokio::test]
async fn a_name_nobody_can_vouch_for_is_not_foreign() {
    let (w, ca) = service();
    ca.ready("").await.unwrap();
    w.realm("unreadable", "unreadable.example");
    let ask = BundleAsk {
        document: json!({ "keys": [] }),
        ..BundleAsk::default()
    };
    let name = "partner.example";
    let refused = ca.set_federated_bundle("", name, &ask).unwrap_err();
    assert_eq!(refused.code, None);
    assert!(w.federated.lock().unwrap().is_empty());
    assert!(w.changed.lock().unwrap().is_empty());
}

/// The bound holds for bundles given at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn bundles_given_at_once_keep_the_bound() {
    let (w, ca) = service();
    w.set("", "spiffe.maxFederatedBundles", json!(3));
    let ca = Arc::new(ca);
    let start = Arc::new(tokio::sync::Barrier::new(12));
    let all: Vec<_> = (0..12)
        .map(|i| {
            let (ca, start) = (ca.clone(), start.clone());
            tokio::spawn(async move {
                start.wait().await;
                let ask = BundleAsk {
                    document: json!({ "keys": [] }),
                    ..BundleAsk::default()
                };
                let name = format!("p{i}.example");
                ca.set_federated_bundle("", &name, &ask).is_ok()
            })
        })
        .collect();
    let mut taken = 0;
    for one in all {
        taken += usize::from(one.await.unwrap());
    }
    assert_eq!(taken, 3);
    assert_eq!(w.changed.lock().unwrap().len(), 3);
}
