// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A PERSON'S ASSERTION KEY PAIRS: issued beside those already held, up to
//! the cap and never past it on two nodes at once, the private half on no
//! entry; one revoked alone, on its authority's list.

#![allow(clippy::unwrap_used, clippy::expect_used)] // tests

mod support;
use support::{Directory, HeldClaims, Plain};

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use serde_json::{json, Value as Json};
use sts_cluster::schedule::BoxFuture;
use sts_cluster::scheduler::{Claim, ClaimRefused, Claims};
use sts_core::errors::codes;
use sts_core::settings::Settings;
use sts_enroll::assertion_keys::{Asked, AssertionKeys, By, KeysRefused};
use sts_enroll::holder_lock::{HolderLock, Stored};
use sts_enroll::ports::Signals;
use sts_pki::authority::{Authority, MemoryRows, PkiConfig};

const ADMIN: By<'static> = By {
    initiating: "admin",
    via: "/admin/pki",
};

/// Two nodes over one store share everything a store holds.
struct Shared;
impl Stored for Shared {
    fn catch_up(&self) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }
    fn commit(&self) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async { Ok(()) })
    }
}

/// A claim store that cannot be asked.
struct Out;
impl Claims for Out {
    fn claim(
        &self,
        _scope: &str,
        _value: &str,
        _realm: &str,
        _ttl: f64,
    ) -> BoxFuture<'_, Result<Claim, ClaimRefused>> {
        Box::pin(async { Err(ClaimRefused::Store("it is out".into())) })
    }
    fn release(&self, _handle: &Json) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }
}

#[derive(Default)]
struct Heard(Mutex<Vec<(&'static str, Json)>>);
impl Signals for Heard {
    fn certificate_changed(&self, event: &Json) {
        self.0.lock().unwrap().push(("changed", event.clone()));
    }
    fn credential_changed(&self, event: &Json) {
        self.0.lock().unwrap().push(("credential", event.clone()));
    }
    fn credential_compromised(&self, event: &Json) {
        self.0.lock().unwrap().push(("compromised", event.clone()));
    }
}

struct Stand {
    directory: Arc<Directory>,
    authority: Arc<Authority>,
    settings: Arc<Settings>,
    heard: Arc<Heard>,
    claims: Arc<dyn Claims>,
}

impl Stand {
    fn new(claims: Arc<dyn Claims>) -> Stand {
        let authority = Authority::new(
            Arc::new(MemoryRows::default()),
            PkiConfig::development(),
        );
        assert!(authority.start(&["default".to_string()]).built);
        let directory = Arc::new(Directory::default());
        directory.put("person", "alicew", &BTreeMap::new());
        Stand {
            directory,
            authority,
            settings: Arc::new(Settings::new(json!({}), HashMap::new())),
            heard: Arc::new(Heard::default()),
            claims,
        }
    }

    fn node(&self) -> AssertionKeys {
        AssertionKeys {
            entries: self.directory.clone(),
            authority: self.authority.clone(),
            settings: self.settings.clone(),
            keystore: Arc::new(Plain),
            signals: self.heard.clone(),
            lock: HolderLock {
                claims: self.claims.clone(),
                stored: Arc::new(Shared),
            },
        }
    }

    fn held(&self, attribute: &str) -> Vec<Json> {
        self.directory
            .attributes("person", "alicew")
            .get(&attribute.to_lowercase())
            .map(|all| {
                all.iter()
                    .map(|one| serde_json::from_str(one).unwrap())
                    .collect()
            })
            .unwrap_or_default()
    }
}

fn code<T: std::fmt::Debug>(
    r: Result<T, KeysRefused>,
) -> sts_core::errors::ErrorCode {
    r.unwrap_err().code
}

#[tokio::test]
async fn a_key_pair_is_added_and_its_private_half_is_kept_nowhere() {
    let stand = Stand::new(Arc::new(HeldClaims::default()));
    let node = stand.node();
    let asked = Asked {
        label: "laptop".into(),
        issuer: "an-issuer".into(),
        ..Asked::default()
    };
    let first = node.issue("alicew", "jwt", &asked, ADMIN).await.unwrap();
    let second = node
        .issue("alicew", "", &Asked::default(), ADMIN)
        .await
        .unwrap();
    assert!(first.key.private_key_pem.contains("PRIVATE KEY"));
    let held = stand.held("stsAssertionKeyPair");
    let ids: Vec<&str> =
        held.iter().map(|one| one["id"].as_str().unwrap()).collect();
    assert_eq!(ids, [&first.key.kid, &second.key.kid]);
    assert_eq!(held[0]["label"], "laptop");
    assert_eq!(held[0]["privateKeyKept"], false);
    assert_eq!(held[0]["jwk"]["kid"], first.key.kid.as_str());
    assert!(!format!("{held:?}").contains("PRIVATE KEY"));
    let entry = stand.directory.attributes("person", "alicew");
    assert_eq!(entry["stsassertionissuer"], ["an-issuer"]);
    assert!(!entry.contains_key("stsassertionprivatekey"));
    // The other profile's are its own.
    assert!(stand.held("stsSamlAssertionKeyPair").is_empty());
    let saml = node
        .issue("alicew", "saml", &Asked::default(), ADMIN)
        .await
        .unwrap();
    let held = stand.held("stsSamlAssertionKeyPair");
    assert_eq!(held[0]["id"], saml.key.certificate_thumbprint.as_str());
    assert!(held[0]["jwk"].is_null());
    assert_eq!(stand.heard.0.lock().unwrap().len(), 3);
}

struct Listener(Mutex<Vec<Json>>);
impl sts_credentials::ports::AccountSignals for Listener {
    fn recovery_information_changed(&self, _: &Json) {}
    fn credential_change_required(&self, _: &Json) {}
    fn recovery_activated(&self, _: &Json) {}
    fn credential_changed(&self, facts: &Json) {
        self.0.lock().unwrap().push(facts.clone());
    }
}

/// What the one port hears of an issue and of a revocation: a credential
/// change of type x509 that names the certificate, and does not hold it.
#[tokio::test]
async fn a_changed_certificate_is_said_by_its_issuer_and_serial() {
    let stand = Stand::new(Arc::new(HeldClaims::default()));
    let listener = Arc::new(Listener(Mutex::default()));
    let mut node = stand.node();
    node.signals = Arc::new(sts_enroll::wiring::ToldOf(listener.clone()));
    let made = node
        .issue("alicew", "jwt", &Asked::default(), ADMIN)
        .await
        .unwrap();
    node.revoke("alicew", "jwt", &made.key.kid, "", ADMIN)
        .await
        .unwrap();
    let said = listener.0.lock().unwrap().clone();
    let kinds: Vec<&Json> = said.iter().map(|s| &s["changeType"]).collect();
    assert_eq!(kinds, ["create", "revoke"]);
    for one in &said {
        assert_eq!(one["credentialType"], "x509");
        assert_eq!(one["username"], "alicew");
        assert_eq!(one["x509Serial"], made.key.serial_hex.as_str());
        assert!(one["x509Issuer"].as_str().unwrap().contains("CN="));
        assert!(one.get("pem").is_none());
    }
}

#[tokio::test]
async fn what_may_not_be_issued_makes_no_certificate() {
    let stand = Stand::new(Arc::new(HeldClaims::default()));
    let node = stand.node();
    let plain = Asked::default();
    let odd = Asked {
        label: "<b>".into(),
        ..Asked::default()
    };
    let nobody = node.issue("nobody-here", "jwt", &plain, ADMIN).await;
    assert_eq!(code(nobody), codes::STS_PKI_0109);
    let profile = node.issue("alicew", "ssh", &plain, ADMIN).await;
    assert_eq!(code(profile), codes::STS_PKI_0011);
    let label = node.issue("alicew", "jwt", &odd, ADMIN).await;
    assert_eq!(code(label), codes::STS_PKI_0225);
    let out = Stand::new(Arc::new(Out));
    let refused = out.node().issue("alicew", "jwt", &plain, ADMIN).await;
    assert_eq!(code(refused), codes::STS_PKI_0318);
    assert!(out.held("stsAssertionKeyPair").is_empty());
    assert!(stand.heard.0.lock().unwrap().is_empty());
}

/// Every issuance at once, on two nodes: each is made, told that another is
/// being made and asked again, or refused at the cap. None is lost and none
/// is over.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_cap_holds_on_two_nodes_at_once() {
    let stand = Stand::new(Arc::new(HeldClaims::default()));
    let nodes = [Arc::new(stand.node()), Arc::new(stand.node())];
    let cap = nodes[0].max_per_person();
    assert!(cap > 0);
    let mut asked = Vec::new();
    for n in 0..cap + 4 {
        let node = nodes[n % 2].clone();
        asked.push(tokio::spawn(async move {
            loop {
                let answer =
                    node.issue("alicew", "jwt", &Asked::default(), ADMIN).await;
                match answer {
                    Err(e) if e.code == codes::STS_PKI_0317 => {
                        tokio::task::yield_now().await;
                    }
                    other => return other,
                }
            }
        }));
    }
    let mut made = Vec::new();
    for one in asked {
        match one.await.unwrap() {
            Ok(issued) => made.push(issued.key.kid),
            Err(e) => assert_eq!(e.code, codes::STS_PKI_0223),
        }
    }
    assert_eq!(made.len(), cap);
    let mut held: Vec<String> = stand
        .held("stsAssertionKeyPair")
        .iter()
        .map(|one| one["id"].as_str().unwrap().to_string())
        .collect();
    held.sort();
    made.sort();
    assert_eq!(held, made);
}

#[tokio::test]
async fn one_is_revoked_alone_and_the_declaration_goes_with_the_last() {
    let stand = Stand::new(Arc::new(HeldClaims::default()));
    let node = stand.node();
    let asked = Asked {
        issuer: "an-issuer".into(),
        ..Asked::default()
    };
    let one = node.issue("alicew", "jwt", &asked, ADMIN).await.unwrap();
    let two = node.issue("alicew", "jwt", &asked, ADMIN).await.unwrap();
    let revoke = |handle: String, reason: &'static str| {
        let node = &node;
        async move { node.revoke("alicew", "jwt", &handle, reason, ADMIN).await }
    };
    let done = revoke(one.key.kid.clone(), "keyCompromise").await.unwrap();
    assert!(done.on_list && !done.already && !done.undeclared);
    assert_eq!((done.remaining, done.reason.as_str()), (1, "keyCompromise"));
    let listed = |serial: &str| {
        stand
            .authority
            .is_revoked("default", &one.key.use_case, serial)
            .is_some()
    };
    assert!(listed(&one.key.serial_hex));
    assert!(!listed(&two.key.serial_hex));
    let told: Vec<&str> =
        stand.heard.0.lock().unwrap().iter().map(|e| e.0).collect();
    assert_eq!(told, ["changed", "changed", "changed", "compromised"]);
    // Again, by its serial: nothing changes, and nobody is told twice.
    let again = revoke(one.key.serial_hex.clone(), "").await.unwrap();
    assert!(again.already);
    assert_eq!(again.key["reason"], "keyCompromise");
    assert_eq!(stand.heard.0.lock().unwrap().len(), 4);
    let last = revoke(two.key.kid.clone(), "").await.unwrap();
    assert!(last.undeclared);
    assert_eq!(last.reason, "cessationOfOperation");
    let entry = stand.directory.attributes("person", "alicew");
    assert!(!entry.contains_key("stsassertionissuer"));
    // Both records stay, marked, for the count they are still in.
    let held = stand.held("stsAssertionKeyPair");
    assert!(held.iter().all(|one| !one["withdrawnAt"].is_null()));
    let gone = revoke("k-one".into(), "").await;
    assert_eq!(code(gone), codes::STS_PKI_0224);
}
