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
use sts_core::realm::{self, DEFAULT_ID};
use sts_pki::authority::crl::{sign_crl, CrlInputs};
use sts_pki::der;
use sts_pki::status::ocsp::{build_request, Subject};
use sts_pki::status::Held;
use sts_pki::x509::algorithms::{certificate_signature_identifier, sig_alg};
use sts_pki::x509::issue::sign_bytes;
use sts_pki::x509::keys::SigningKey;
use sts_pki::x509::{issue_certificate, Certificate};
use sts_trust::checks::Ask;
use sts_trust::door::Material;
use sts_trust::material::Cert;
use sts_trust::pins::{PinSource, PinnedSource, Pins};
use sts_trust::ports::{BoxFuture, HttpOutcome, PinMail};
use sts_trust::revocation::presented::{Handshake, Pending};
use sts_trust::revocation::{registered, Options, Presented, Status};
use sts_trust::Fault;
use support::{on_a_small_stack, pem_der, World};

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
        self.issue(
            name,
            json!({ "cRLDistributionPoints": { "present": true,
                                               "urls": [list] } }),
        )
    }

    /// A leaf with these extensions beside the usual two.
    fn issue(&self, name: &str, more: Json) -> (String, String) {
        let mut extensions = json!({
            "basicConstraints": { "present": true, "critical": true,
                                  "ca": false },
            "keyUsage": { "present": true, "critical": true,
                          "usages": ["digitalSignature"] }
        });
        for (name, one) in more.as_object().unwrap() {
            extensions[name] = one.clone();
        }
        let issued = issue_certificate(&json!({
            "subject": format!("CN={name}"),
            "subjectPublicKey": self.public,
            "signatureAlg": "sha256-rsa",
            "issuer": { "certificatePem": self.pem,
                        "privateKeyPem": self.key, "keyAlg": "rsa-2048" },
            "notBefore": moment(NOW - HOUR),
            "notAfter": moment(NOW + 24 * 365 * HOUR),
            "extensions": extensions
        }))
        .unwrap();
        (issued.pem, issued.serial_hex)
    }

    /// Another key that signs its lists, of its own name, which `list` would
    /// name as revoked.
    fn signer_of_lists(&self, list: &str) -> Authority {
        let (key, public) = sts_crypto::pkcs7::generate_rsa(2048).unwrap();
        let issued = issue_certificate(&json!({
            "subject": "CN=an outside authority",
            "subjectPublicKey": public,
            "signatureAlg": "sha256-rsa",
            "issuer": { "certificatePem": self.pem,
                        "privateKeyPem": self.key, "keyAlg": "rsa-2048" },
            "notBefore": moment(NOW - HOUR),
            "notAfter": moment(NOW + 24 * 365 * HOUR),
            "extensions": {
                "keyUsage": { "present": true, "critical": true,
                              "usages": ["cRLSign"] },
                "subjectKeyIdentifier": { "present": true },
                "cRLDistributionPoints": { "present": true, "urls": [list] }
            }
        }))
        .unwrap();
        Authority {
            pem: issued.pem,
            key,
            public,
        }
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

/// The delegated responder's answer that `leaf` is good, with no nonce.
fn ocsp_good(ca: &Authority, leaf: &str, responder: &str) -> Vec<u8> {
    let held = |pem: &str| Held::from_der(&pem_der(pem)).unwrap();
    let subject = Subject::of(&held(leaf), &held(&ca.pem)).unwrap();
    let request = build_request(&subject, &[7; 32]).unwrap();
    // OCSPRequest, TBSRequest, requestList, Request, CertID.
    let mut cert_id = request;
    for _ in 0..4 {
        let inner = der::children(der::read(&cert_id).unwrap().content);
        let first = inner.unwrap()[0].raw.to_vec();
        cert_id = first;
    }
    let at = |ms: i64| {
        let text = chrono::DateTime::from_timestamp_millis(ms)
            .unwrap()
            .format("%Y%m%d%H%M%SZ")
            .to_string();
        der::tlv(der::GENERALIZED_TIME, text.as_bytes())
    };
    let signer = Certificate::from_pem(responder).unwrap();
    let data = der::sequence(&[
        der::context(1, true, &signer.subject_der),
        at(NOW),
        der::sequence(&[der::sequence(&[
            cert_id,
            vec![0x80, 0x00],
            at(NOW - HOUR),
            der::context(0, true, &at(NOW + 24 * HOUR)),
        ])]),
    ]);
    let sig = sig_alg("sha256-rsa").unwrap();
    // Every certificate here is over the one key.
    let key = SigningKey::from_pem(&ca.key).unwrap();
    let signature = sign_bytes(&sig, &key, &data).unwrap();
    let basic = der::sequence(&[
        data,
        certificate_signature_identifier(&sig).unwrap(),
        der::bit_string(&signature),
        der::context(0, true, &der::sequence(&[pem_der(responder)])),
    ]);
    der::sequence(&[
        der::tlv(0x0a, &[0]),
        der::context(
            0,
            true,
            &der::sequence(&[
                der::oid("1.3.6.1.5.5.7.48.1.1").unwrap(),
                der::octet_string(&basic),
            ]),
        ),
    ])
}

fn answer(body: Vec<u8>) -> HttpOutcome {
    HttpOutcome::Answered {
        status: 200,
        location: String::new(),
        body,
    }
}

fn world() -> World {
    let world = World::new(&json!({ "realms": [
        { "id": "acme", "domain": "acme.example.net" }] }));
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
    world.trust(None, &ca.pem);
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

#[tokio::test(start_paused = true)]
async fn a_certificate_that_cannot_be_read_is_never_good() {
    let world = world();
    let engine = &world.revocation;
    let asked = Presented {
        leaf: b"nonsense".to_vec(),
        chain: Vec::new(),
        verified: true,
    };
    let registered = |text: &str| registered::Material {
        certificate: Some(Cert::Text(text.to_string())),
        chain: Vec::new(),
        source: "a partner's key".to_string(),
    };
    for (mode, check, refused) in [
        ("development", "auto", false),
        ("development", "hard-fail", false),
        ("product", "auto", true),
        ("product", "soft-fail", true),
    ] {
        world.set(&[("global.mode", mode), ("pki.revocationCheck", check)]);
        let what = format!("{mode}, {check}");
        let local = engine.local_verdict_for(&asked);
        let whole = engine.verdict_for(&asked, &Options::default()).await;
        for got in [local, whole.unwrap()] {
            assert_eq!(got.status, Status::Unknown, "{what}");
            assert_eq!(got.refused, refused, "{what}");
            assert_eq!(got.code.is_some(), refused, "{what}");
        }
        let given = registered("nonsense");
        let unread = engine.registered_verdict_for(&given).await.unwrap();
        assert_eq!(unread.refused, refused, "{what}");
        assert_ne!(unread.status, Status::Good, "{what}");
        // A key with no certificate at all is still a bare key.
        let given = registered("");
        let bare = engine.registered_verdict_for(&given).await.unwrap();
        assert_eq!((bare.bare, bare.refused), (Some(true), false), "{what}");
    }
    // An administrator who turned the check off has no check to fail.
    world.set(&[("global.mode", "product"), ("pki.revocationCheck", "off")]);
    assert_eq!(engine.local_verdict_for(&asked).status, Status::Unchecked);
}

#[tokio::test(start_paused = true)]
async fn one_realms_pinned_verdict_is_not_anothers() {
    let world = world();
    let ca = Authority::new();
    let (leaf, _) = ca.leaf("a partner", LIST);
    for one in [DEFAULT_ID, "acme"] {
        world.trust(Some(one), &ca.pem);
    }
    // Nothing answers at the list's address, so the policy decides.
    let policy = |check| {
        world.set(&[("pki.paranoid", "on"), ("pki.revocationCheck", check)]);
    };
    let ask = |one: &str| {
        let ask = Ask {
            realm: Some(one.to_string()),
            ..Ask::default()
        };
        let pin = Cert::Text(leaf.clone());
        let held = world.door.pinned("saml-signer", &pin, &ask).unwrap();
        (held.ok, held.why)
    };
    let settled = || async {
        tokio::time::sleep(Duration::from_secs(60)).await;
    };
    policy("hard-fail");
    ask(DEFAULT_ID);
    settled().await;
    let (ok, why) = ask(DEFAULT_ID);
    assert!(!ok, "{why}");
    policy("soft-fail");
    ask("acme");
    settled().await;
    let (ok, why) = ask("acme");
    assert!(ok, "{why}");
    assert!(!ask(DEFAULT_ID).0, "each keeps its own until it ends");
}

#[tokio::test(start_paused = true)]
async fn a_responder_one_realm_doubts_is_asked_again_by_another() {
    const RESPONDER: &str = "http://lists.example/ocsp";
    let ca = Authority::new();
    let (leaf, _) = ca.issue(
        "good",
        json!({ "authorityInfoAccess": { "present": true, "entries": [
            { "method": "ocsp", "url": RESPONDER }] } }),
    );
    // Delegated, and naming nowhere its own status could be asked.
    let (responder, _) = ca.issue(
        "responder",
        json!({ "extKeyUsage": { "present": true,
                                 "usages": ["ocspSigning"] } }),
    );
    let asked = presented(&ca, &leaf);
    let body = ocsp_good(&ca, &leaf, &responder);
    for (first, second) in [("on", "off"), ("off", "on")] {
        let world = world();
        let point = |wanted| {
            world.set(&[
                ("pki.revocationCheck", "hard-fail"),
                ("pki.revocationRequireDistributionPoint", wanted),
            ]);
        };
        *world.web.given.lock().unwrap() =
            vec![(RESPONDER.to_string(), answer(body.clone())); 2];
        let want = |setting| match setting {
            "on" => Status::Unknown,
            _ => Status::Good,
        };
        point(first);
        assert_eq!(status(&world, &asked).await, want(first));
        point(second);
        let acme = world.realms.get("acme").unwrap();
        let theirs = realm::run(acme, status(&world, &asked)).await;
        assert_eq!(theirs, want(second));
        assert_eq!(world.web.asked.lock().unwrap().len(), 2);
        // Its own realm has it to hand still.
        point(first);
        assert_eq!(status(&world, &asked).await, want(first));
        assert_eq!(world.web.asked.lock().unwrap().len(), 2);
    }
}

/// TWO KEYS OF ONE AUTHORITY, EACH SIGNING THE LIST THE OTHER IS ON: which
/// of them is good depends on the other for ever. It is followed so far and
/// no further, and is no answer.
#[test]
fn signers_that_vouch_for_each_other_are_not_followed_round() {
    on_a_small_stack(false, || async {
        const LISTS: [&str; 2] =
            ["http://lists.example/a.crl", "http://lists.example/b.crl"];
        let world = world();
        let ca = Authority::new();
        let signers = LISTS.map(|list| ca.signer_of_lists(list));
        // The first signs the leaf's list and the second's, the second the
        // first's.
        let given = [(LIST, 0), (LISTS[0], 1), (LISTS[1], 0)];
        for (at, by) in given {
            let body = answer(signers[by].list(&[]));
            world.web.given.lock().unwrap().push((at.to_string(), body));
        }
        let mut asked = presented(&ca, &ca.leaf("round", LIST).0);
        asked.chain.extend(signers.iter().map(|s| pem_der(&s.pem)));
        let revocation = &world.revocation;
        let options = Options::default();
        let got = revocation.verdict_for(&asked, &options).await.unwrap();
        assert_eq!(got.status, Status::Unknown);
        let why = &got.unknown[0].why;
        assert!(why.contains("vouch for each other more than 3"), "{why}");
        assert_eq!(world.web.asked.lock().unwrap().len(), 3);
    });
}
