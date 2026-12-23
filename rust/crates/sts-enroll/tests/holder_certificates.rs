// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The certificates a person or an application holds: what one carries,
//! whose it is, the cap under two nodes at once, and the files it is handed
//! over in.

#![allow(clippy::unwrap_used)] // tests

mod support;
use support::{Directory, HeldClaims};

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use serde_json::{json, Value as Json};
use sts_cluster::schedule::BoxFuture;
use sts_core::errors::codes;
use sts_core::settings::Settings;
use sts_enroll::assertion_keys::By;
use sts_enroll::holder_certificates::{
    password_problem, Asked, HolderCertificates, Kind, Purpose,
    MESSAGE_SIGNING, TLS_CLIENT,
};
use sts_enroll::holder_lock::{HolderLock, Stored};
use sts_enroll::ports::Signals;
use sts_pki::authority::{Authority, MemoryRows, PkiConfig};

const PAGE: By<'_> = By {
    initiating: "admin",
    via: "/admin/users",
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

/// Two nodes over one authority, one directory and one claim store.
fn nodes(settings: Json) -> (Vec<Arc<HolderCertificates>>, Arc<Heard>) {
    nodes_for(&MESSAGE_SIGNING, settings)
}

fn nodes_for(
    purpose: &'static Purpose,
    settings: Json,
) -> (Vec<Arc<HolderCertificates>>, Arc<Heard>) {
    let authority = Authority::new(
        Arc::new(MemoryRows::default()),
        PkiConfig::development(),
    );
    assert!(authority.start(&["default".to_string()]).built);
    let directory = Arc::new(Directory::default());
    directory.put("person", "alicew", &BTreeMap::new());
    let robot = BTreeMap::from([(
        "stsserviceaccount".to_string(),
        vec!["TRUE".to_string()],
    )]);
    directory.put("person", "a-robot", &robot);
    let claims = Arc::new(HeldClaims::default());
    let heard = Arc::new(Heard::default());
    let settings = Arc::new(Settings::new(settings, HashMap::new()));
    let node = || {
        Arc::new(HolderCertificates {
            purpose,
            entries: directory.clone(),
            authority: authority.clone(),
            settings: settings.clone(),
            signals: heard.clone(),
            lock: HolderLock {
                claims: claims.clone(),
                stored: Arc::new(Shared),
            },
        })
    };
    (vec![node(), node()], heard)
}

fn ec() -> Asked {
    Asked {
        key_alg: Some("ec-p256".into()),
        ..Asked::default()
    }
}

#[tokio::test]
async fn one_is_issued_handed_over_and_revoked() {
    let (nodes, heard) = nodes(json!({}));
    let node = &nodes[0];
    let issued = node
        .issue(Kind::Person, "alicew", &ec(), PAGE)
        .await
        .unwrap();
    assert_eq!(issued.implicit_name, "urn:sts:person:alicew");
    let pem = issued.record["certificatePem"].as_str().unwrap();
    let der = sts_pki::x509::keys::pem_to_der(pem).unwrap();
    let named = b"urn:sts:person:alicew";
    assert!(der.windows(named.len()).any(|part| part == named));
    // The log line of an issued one holds no key.
    assert!(!format!("{issued:?}").contains("PRIVATE"));

    let files = HolderCertificates::files(&issued, "a file password").unwrap();
    assert_eq!(files["pkcs12"]["name"], "alicew-message-signing.p12");
    let key = files["key"]["text"].as_str().unwrap();
    assert!(key.starts_with("-----BEGIN ENCRYPTED PRIVATE KEY-----"));
    let chain = files["chain"]["text"].as_str().unwrap();
    assert!(chain.starts_with(pem.trim()));
    assert!(chain.matches("BEGIN CERTIFICATE").count() >= 2);

    let serial = issued.record["serialHex"].as_str().unwrap();
    let standing = nodes[1].standing(Kind::Person, "alicew");
    assert_eq!(standing["active"], 1);
    assert_eq!(standing["certificates"][0]["serialHex"], serial);
    // Nobody else's: another person's, and an application of that name.
    for (kind, holder) in
        [(Kind::Person, "a-robot"), (Kind::Application, "alicew")]
    {
        assert!(node.list(kind, holder).is_empty());
        let e = node.revoke(kind, holder, serial, "", PAGE).unwrap_err();
        assert_eq!(e.code, codes::STS_PKI_0221);
    }
    let done = nodes[1]
        .revoke(Kind::Person, "alicew", serial, "keyCompromise", PAGE)
        .unwrap();
    assert_eq!((done.already, &*done.reason), (false, "keyCompromise"));
    let after = &node.list(Kind::Person, "alicew")[0];
    assert_eq!(after["state"], "revoked");
    let said: Vec<_> = heard.0.lock().unwrap().iter().map(|e| e.0).collect();
    assert_eq!(said, ["changed", "changed", "compromised"]);
    assert_eq!(
        node.implicit_name(Kind::Person, "a-robot"),
        "urn:sts:sa:a-robot"
    );
}

/// A replaced one is revoked in the act and leaves the count; a revoked one
/// counts until it expires.
#[tokio::test]
async fn a_replacement_is_not_counted_and_a_revocation_is() {
    let setting = json!({ "pki.messageSigningCertificateMax": 1 });
    let (nodes, _) = nodes(setting);
    let node = &nodes[0];
    let issue = |asked: Asked| async move {
        node.issue(Kind::Application, "an-app", &asked, PAGE).await
    };
    let first = issue(ec()).await.unwrap();
    let serial = first.record["serialHex"].as_str().unwrap().to_string();
    let e = issue(ec()).await.unwrap_err();
    assert_eq!(e.code, codes::STS_PKI_0220);
    let replacing = |serial: &str| Asked {
        replaces: vec![serial.to_string()],
        ..ec()
    };
    let e = issue(replacing("00ff")).await.unwrap_err();
    assert_eq!(e.code, codes::STS_PKI_0320);
    let second = issue(replacing(&serial)).await.unwrap();
    assert_eq!(second.replaced.len(), 1);
    let serial = second.record["serialHex"].as_str().unwrap();
    node.revoke(Kind::Application, "an-app", serial, "", PAGE)
        .unwrap();
    let e = issue(ec()).await.unwrap_err();
    assert_eq!(e.code, codes::STS_PKI_0220);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_cap_holds_on_two_nodes_at_once() {
    let (nodes, _) = nodes(json!({}));
    let cap = nodes[0].max(Kind::Person);
    assert!(cap > 0);
    let mut asked = Vec::new();
    for n in 0..cap + 4 {
        let node = nodes[n % 2].clone();
        asked.push(tokio::spawn(async move {
            loop {
                let answer =
                    node.issue(Kind::Person, "alicew", &ec(), PAGE).await;
                match answer {
                    Err(e) if e.code == codes::STS_PKI_0317 => {
                        tokio::task::yield_now().await;
                    }
                    other => return other,
                }
            }
        }));
    }
    let mut made = 0;
    for one in asked {
        match one.await.unwrap() {
            Ok(_) => made += 1,
            Err(e) => assert_eq!(e.code, codes::STS_PKI_0220),
        }
    }
    assert_eq!(made, cap);
    assert_eq!(nodes[0].list(Kind::Person, "alicew").len(), cap);
}

#[tokio::test]
async fn what_may_not_be_issued_makes_no_certificate() {
    let (nodes, _) = nodes(json!({ "keys.peerRsaMinBits": 3072 }));
    let node = &nodes[0];
    let with = |alg: &str, label: &str| Asked {
        key_alg: Some(alg.to_string()),
        label: label.to_string(),
        ..Asked::default()
    };
    for (asked, code) in [
        (with("rsa-1024", ""), codes::STS_PKI_0169),
        (with("ed25519", ""), codes::STS_PKI_0169),
        (with("rsa-2048", ""), codes::STS_PKI_0329),
        (with("ec-p256", "a <label>"), codes::STS_PKI_0169),
    ] {
        let e = node
            .issue(Kind::Person, "alicew", &asked, PAGE)
            .await
            .unwrap_err();
        assert_eq!(e.code, code);
    }
    assert!(node.list(Kind::Person, "alicew").is_empty());
    assert_eq!(node.default_key_alg(), "rsa-3072");
    assert!(!node.key_algorithms().contains(&"rsa-2048"));

    assert!(password_problem("short", None).is_some());
    assert!(password_problem("long enough", Some("another one")).is_some());
    assert!(password_problem("long enough", Some("long enough")).is_none());
}

/// A person's own, made on the portal: who they are at a handshake, and
/// nothing that signs a message.
#[tokio::test]
async fn a_person_makes_and_revokes_their_own_tls_client_certificate() {
    let setting = json!({ "pki.personTlsClientCertificateMax": 1 });
    let (nodes, heard) = nodes_for(&TLS_CLIENT, setting);
    let node = &nodes[0];
    let by = By {
        initiating: "user",
        via: "portal",
    };
    let asked = Asked {
        email: "alicew@sts.example".into(),
        label: "laptop".into(),
        ..Asked::default()
    };
    let issued = node.issue(Kind::Person, "alicew", &asked, by).await;
    let issued = issued.unwrap();
    assert_eq!(issued.record["keyAlg"], "rsa-2048");
    let pem = issued.record["certificatePem"].as_str().unwrap();
    let der = sts_pki::x509::keys::pem_to_der(pem).unwrap();
    // The two names, and id-kp-clientAuth.
    let client_auth = [0x2b, 6, 1, 5, 5, 7, 3, 2];
    for part in [
        &b"urn:sts:person:alicew"[..],
        b"alicew@sts.example",
        &client_auth,
    ] {
        assert!(der.windows(part.len()).any(|at| at == part));
    }
    let files = HolderCertificates::pem_files(&issued);
    assert_eq!(files.key_name, "alicew-laptop-tls-client-key.pem");
    assert!(files.key.starts_with("-----BEGIN PRIVATE KEY-----"));
    assert!(files.chain.starts_with(pem.trim()));

    let again = node.issue(Kind::Person, "alicew", &asked, by).await;
    let e = again.unwrap_err();
    assert_eq!(e.code, codes::STS_PKI_0170);
    assert!(e.errors[0].starts_with("You already hold 1 "), "{e:?}");
    let e = node.revoke(Kind::Person, "alicew", "00ff", "", by);
    assert_eq!(e.unwrap_err().code, codes::STS_PKI_0171);
    let serial = issued.record["serialHex"].as_str().unwrap();
    node.revoke(Kind::Person, "alicew", serial, "", by).unwrap();
    let told = heard.0.lock().unwrap();
    assert!(told.iter().all(|(_, e)| e["initiatingEntity"] == "user"));
    let last = &told.last().unwrap().1;
    assert_eq!(last["reasonUser"], "You revoked a TLS client certificate.");
}

/// What signs a message may be post-quantum, and what a browser presents
/// may not; and the floor of XML signatures is not a handshake's.
#[tokio::test]
async fn each_purpose_has_its_own_keys() {
    let floor = json!({ "saml.xmlSignatureMinRsaBits": 3072 });
    let (tls, _) = nodes_for(&TLS_CLIENT, floor.clone());
    let (signing, _) = nodes(floor);
    assert_eq!(tls[0].default_key_alg(), "rsa-2048");
    assert_eq!(signing[0].default_key_alg(), "rsa-3072");
    assert!(signing[0].key_algorithms().contains(&"ml-dsa-65"));
    let asked = Asked {
        key_alg: Some("ml-dsa-65".into()),
        ..Asked::default()
    };
    let e = tls[0].issue(Kind::Person, "alicew", &asked, PAGE).await;
    assert_eq!(e.unwrap_err().code, codes::STS_PKI_0169);
}
