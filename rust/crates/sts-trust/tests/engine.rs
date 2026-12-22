// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What a vector cannot hold, since Node answers one request at a time in
//! it: many callers and one fetch, a caller that goes away, an authority
//! that never answers, what a resumed handshake knows, and the audit of
//! the pinned certificates.

#![allow(clippy::unwrap_used)] // a test file

mod support;

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value as Json};
use sts_core::realm::DEFAULT_ID;
use sts_pki::authority::crl::{sign_crl, CrlInputs};
use sts_pki::x509::algorithms::sig_alg;
use sts_pki::x509::{issue_certificate, Certificate};
use sts_trust::door::Material;
use sts_trust::material::Cert;
use sts_trust::pins::{PinSource, PinnedSource, Pins};
use sts_trust::ports::{BoxFuture, HttpOutcome, PinMail};
use sts_trust::revocation::presented::{Handshake, Pending};
use sts_trust::revocation::{Options, Presented, Status};
use sts_trust::Fault;
use support::{pem_der, World};

const NOW: i64 = 1_798_000_000_000;
const HOUR: i64 = 3_600_000;
const LIST: &str = "http://lists.example/one.crl";

struct Authority {
    pem: String,
    key: String,
    public: String,
}

fn moment(ms: i64) -> String {
    chrono::DateTime::from_timestamp_millis(ms)
        .unwrap()
        .to_rfc3339()
}

impl Authority {
    fn new() -> Authority {
        let (key, public) = sts_crypto::pkcs7::generate_rsa(2048).unwrap();
        let issued = issue_certificate(&json!({
            "subject": "CN=an outside authority",
            "subjectPublicKey": public,
            "issuerPrivateKey": key,
            "signatureAlg": "sha256-rsa",
            "notBefore": moment(NOW - 24 * HOUR),
            "notAfter": moment(NOW + 24 * 365 * HOUR),
            "extensions": {
                "basicConstraints": { "present": true, "critical": true,
                                      "ca": true },
                "keyUsage": { "present": true, "critical": true,
                              "usages": ["keyCertSign", "cRLSign"] },
                "subjectKeyIdentifier": { "present": true }
            }
        }))
        .unwrap();
        Authority {
            pem: issued.pem,
            key,
            public,
        }
    }

    /// A leaf naming `list`: its PEM and its serial number.
    fn leaf(&self, name: &str, list: &str) -> (String, String) {
        let issued = issue_certificate(&json!({
            "subject": format!("CN={name}"),
            "subjectPublicKey": self.public,
            "signatureAlg": "sha256-rsa",
            "issuer": { "certificatePem": self.pem,
                        "privateKeyPem": self.key, "keyAlg": "rsa-2048" },
            "notBefore": moment(NOW - HOUR),
            "notAfter": moment(NOW + 24 * 365 * HOUR),
            "extensions": {
                "basicConstraints": { "present": true, "critical": true,
                                      "ca": false },
                "keyUsage": { "present": true, "critical": true,
                              "usages": ["digitalSignature"] },
                "cRLDistributionPoints": { "present": true,
                                           "urls": [list] }
            }
        }))
        .unwrap();
        (issued.pem, issued.serial_hex)
    }

    fn list(&self, serials: &[&str]) -> Vec<u8> {
        let entries: Vec<Json> = serials
            .iter()
            .map(|s| {
                json!({ "serialHex": s, "revokedAt": moment(NOW - HOUR),
                             "reasonCode": 1 })
            })
            .collect();
        sign_crl(&CrlInputs {
            issuer: &Certificate::from_pem(&self.pem).unwrap(),
            signer_pem: &self.key,
            sig: sig_alg("sha256-rsa").unwrap(),
            entries: &entries,
            this_update: chrono::DateTime::from_timestamp_millis(NOW - HOUR)
                .unwrap(),
            lifetime_ms: 24 * HOUR,
            number: 1,
        })
        .unwrap()
    }
}

fn answer(body: Vec<u8>) -> HttpOutcome {
    HttpOutcome::Answered {
        status: 200,
        location: String::new(),
        body,
    }
}

fn world() -> World {
    let world = World::new(&Json::Null);
    world.clock.0.store(NOW, Ordering::SeqCst);
    world
}

fn presented(ca: &Authority, leaf: &str) -> Presented {
    Presented {
        leaf: pem_der(leaf),
        chain: vec![pem_der(&ca.pem)],
        verified: true,
    }
}

async fn status(world: &World, asked: &Presented) -> Status {
    world
        .revocation
        .verdict_for(asked, &Options::default())
        .await
        .unwrap()
        .status
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn many_callers_and_one_list_make_one_fetch() {
    let world = Arc::new(world());
    let ca = Arc::new(Authority::new());
    let (good, _) = ca.leaf("good", LIST);
    let (bad, serial) = ca.leaf("bad", LIST);
    *world.web.takes.lock().unwrap() = Duration::from_millis(200);
    world
        .web
        .given
        .lock()
        .unwrap()
        .push((LIST.to_string(), answer(ca.list(&[&serial]))));
    // Two certificates, one list: what is shared is the fetch, and never
    // the verdict.
    let asked: Vec<_> = (0..24)
        .map(|i| {
            let world = world.clone();
            let ca = ca.clone();
            let leaf = if i % 2 == 0 {
                good.clone()
            } else {
                bad.clone()
            };
            tokio::spawn(async move {
                (i, status(&world, &presented(&ca, &leaf)).await)
            })
        })
        .collect();
    while world.web.running.load(Ordering::SeqCst) == 0 {
        tokio::task::yield_now().await;
    }
    // The fetch is out, and nothing of the engine waits for it.
    let started = std::time::Instant::now();
    assert_eq!(world.revocation.cache_report().lists.len(), 0);
    assert_eq!(
        world
            .revocation
            .local_verdict_for(&presented(&ca, &good))
            .status,
        Status::Unknown
    );
    assert_eq!(world.revocation.forget_unheld_tiers(), 0);
    assert!(started.elapsed() < Duration::from_millis(150));
    for one in asked {
        let (i, got) = one.await.unwrap();
        let want = if i % 2 == 0 {
            Status::Good
        } else {
            Status::Revoked
        };
        assert_eq!(got, want, "caller {i}");
    }
    assert_eq!(world.web.asked.lock().unwrap().len(), 1);
    assert!(world.web.strays.lock().unwrap().is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_caller_that_goes_away_leaves_the_fetch_to_the_next() {
    let world = Arc::new(world());
    let ca = Authority::new();
    let (good, _) = ca.leaf("good", LIST);
    let asked = presented(&ca, &good);
    *world.web.takes.lock().unwrap() = Duration::from_secs(1);
    world
        .web
        .given
        .lock()
        .unwrap()
        .push((LIST.to_string(), answer(ca.list(&[]))));
    let first = {
        let (world, asked) = (world.clone(), asked.clone());
        tokio::spawn(async move { status(&world, &asked).await })
    };
    while world.web.running.load(Ordering::SeqCst) == 0 {
        tokio::task::yield_now().await;
    }
    let second = {
        let (world, asked) = (world.clone(), asked.clone());
        tokio::spawn(async move { status(&world, &asked).await })
    };
    tokio::task::yield_now().await;
    first.abort();
    assert!(first.await.unwrap_err().is_cancelled());
    assert_eq!(second.await.unwrap(), Status::Good);
    assert_eq!(world.web.asked.lock().unwrap().len(), 2);
}

#[tokio::test(start_paused = true)]
async fn an_authority_that_never_answers_costs_one_timeout() {
    let world = world();
    let ca = Authority::new();
    let (good, _) = ca.leaf("good", LIST);
    let asked = presented(&ca, &good);
    // The port ignores the deadline it was given; the engine does not.
    *world.web.takes.lock().unwrap() = Duration::from_secs(3600);
    world.set(&[("pki.revocationCheck", "hard-fail")]);
    let started = tokio::time::Instant::now();
    let verdict = world
        .revocation
        .verdict_for(&asked, &Options::default())
        .await
        .unwrap();
    assert_eq!(verdict.status, Status::Unknown);
    assert!(verdict.refused);
    let timeout = Duration::from_millis(3000);
    assert!(started.elapsed() >= timeout);
    assert!(started.elapsed() < timeout * 2);
    // Remembered, so the next caller does not wait for it too.
    let again = tokio::time::Instant::now();
    assert_eq!(status(&world, &asked).await, Status::Unknown);
    assert_eq!(again.elapsed(), Duration::ZERO);
    assert_eq!(world.web.asked.lock().unwrap().len(), 1);
    // And after `pki.revocationFailureRetryS` it is asked again.
    world.clock.0.fetch_add(61_000, Ordering::SeqCst);
    *world.web.takes.lock().unwrap() = Duration::ZERO;
    world
        .web
        .given
        .lock()
        .unwrap()
        .push((LIST.to_string(), answer(ca.list(&[]))));
    assert_eq!(status(&world, &asked).await, Status::Good);
}

#[tokio::test(start_paused = true)]
async fn a_resumed_handshake_knows_what_its_full_one_learnt() {
    let world = Arc::new(world());
    let ca = Authority::new();
    let (good, _) = ca.leaf("good", LIST);
    let leaf = pem_der(&good);
    let full = Handshake {
        leaf: leaf.clone(),
        chain: vec![pem_der(&ca.pem)],
        authorized: true,
        resumed: false,
    };
    let resumed = Handshake {
        chain: Vec::new(),
        resumed: true,
        ..full.clone()
    };
    let hold = Pending {
        hold: true,
        ..Pending::default()
    };
    let engine = &world.revocation;
    // Nothing reached this node yet: the wait ends at its budget, and the
    // session is refused rather than taken on the leaf alone.
    assert!(!engine.await_resumed(&resumed, hold).await);
    assert!(engine.settle_resumed(&leaf, hold).is_err());
    assert!(engine.from_handshake(&resumed).unwrap().chain.is_empty());
    // It arrives while a request waits for it.
    let waiting = {
        let (world, resumed) = (world.clone(), resumed.clone());
        tokio::spawn(async move {
            world.revocation.await_resumed(&resumed, hold).await
        })
    };
    tokio::task::yield_now().await;
    assert_eq!(engine.from_handshake(&full).unwrap().chain.len(), 1);
    engine.remember_hold(&leaf, true);
    assert!(waiting.await.unwrap());
    assert!(engine.settle_resumed(&leaf, hold).is_ok());
    assert_eq!(
        engine.from_handshake(&resumed).unwrap().chain,
        vec![pem_der(&ca.pem)]
    );
    // An unverified handshake teaches nothing.
    let stranger = Handshake {
        leaf: pem_der(&ca.pem),
        authorized: false,
        ..full
    };
    engine.from_handshake(&stranger).unwrap();
    assert_eq!(world.written.chains.lock().unwrap().len(), 1);
    // A refused one stays refused.
    engine.remember_hold(&leaf, false);
    assert!(engine.settle_resumed(&leaf, hold).is_err());
}

struct Listed(Mutex<Vec<PinnedSource>>);

impl PinSource for Listed {
    fn list<'a>(
        &'a self,
        _realm: &'a str,
    ) -> BoxFuture<'a, Result<Vec<PinnedSource>, Fault>> {
        let listed = self.0.lock().unwrap().clone();
        Box::pin(async move { Ok(listed) })
    }
}

struct Broken;

impl PinSource for Broken {
    fn list<'a>(
        &'a self,
        _realm: &'a str,
    ) -> BoxFuture<'a, Result<Vec<PinnedSource>, Fault>> {
        Box::pin(async { Err(Fault::new("no answer")) })
    }
}

#[derive(Default)]
struct Sent(Mutex<Vec<String>>);

impl PinMail for Sent {
    fn pin_status(&self, changes: &str, _dedup_key: &str) {
        self.0.lock().unwrap().push(changes.to_string());
    }
}

#[tokio::test(start_paused = true)]
async fn the_audit_tells_of_a_change_once_and_of_nothing_it_could_not_read() {
    let world = world();
    let ca = Authority::new();
    let (bad, serial) = ca.leaf("a partner", LIST);
    let mail = Arc::new(Sent::default());
    let pins = Arc::new(Pins::new(world.door.clone(), mail.clone()));
    let pin = PinnedSource {
        source: "applications".to_string(),
        place: "a partner's certificate".to_string(),
        purpose: "saml-signer".to_string(),
        pem: bad,
        ..PinnedSource::default()
    };
    pins.register("broken", Arc::new(Broken));
    pins.register("listed", Arc::new(Listed(Mutex::new(vec![pin]))));
    world
        .signers
        .add(None, &ca.pem, &Default::default())
        .unwrap();
    world
        .web
        .given
        .lock()
        .unwrap()
        .push((LIST.to_string(), answer(ca.list(&[&serial]))));
    let first = pins.audit(None, None).await.unwrap();
    assert_eq!((first.pins, first.truststore, first.changes), (1, 1, 1));
    let last = pins.last(None);
    assert_eq!(last.pins[0].status, "revoked");
    assert_eq!(last.pins[0].code, "STS-PKI-0118");
    assert_eq!(last.truststore[0].status, "valid");
    assert_eq!(mail.0.lock().unwrap().len(), 1);
    // The same finding is not told twice.
    assert_eq!(pins.audit(None, None).await.unwrap().changes, 0);
    assert_eq!(mail.0.lock().unwrap().len(), 1);
    // A directory that does not answer fails the audit, and what the last
    // one found stays.
    world.fail("signers");
    assert!(pins.audit(None, None).await.is_err());
    assert_eq!(pins.last(None).pins.len(), 1);
    // The audit is a forced read: no counter moved for it.
    assert_eq!(
        world
            .door
            .counters(Some(DEFAULT_ID))
            .values()
            .map(|c| c.assessed)
            .sum::<u64>(),
        0
    );
}

#[tokio::test(start_paused = true)]
async fn a_directory_that_does_not_answer_is_never_an_acceptance() {
    let world = world();
    let ca = Authority::new();
    let (good, _) = ca.leaf("good", LIST);
    let material =
        Material::of(good.as_str(), vec![Cert::Text(ca.pem.clone())]);
    for paranoid in ["on", "off"] {
        world.set(&[("pki.paranoid", paranoid)]);
        for which in ["signers", "truststores"] {
            world.fail(which);
            for id in ["client-attestation", "webauthn-attestation"] {
                let got =
                    world.door.assess(id, &material, &Default::default()).await;
                assert!(
                    got.map_or(true, |v| !v.ok),
                    "{id} with {which} down, paranoid {paranoid}"
                );
            }
        }
    }
}
