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
        crate::test_environment::dials_nobody(),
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

fn connection(leaf: &[u8], authorized: bool) -> sts_tls::ConnectionFacts {
    sts_tls::ConnectionFacts {
        tls: Some(sts_tls::TlsFacts {
            peer_chain: vec![leaf.to_vec()],
            authorized,
            ..sts_tls::TlsFacts::default()
        }),
        ..sts_tls::ConnectionFacts::default()
    }
}

/// A certificate of the default realm's own, recorded in its register as
/// the application `orders`'s.
fn certified(stack: &Stack, use_case: &str, name: &str, eku: bool) -> Vec<u8> {
    let (_, public) = sts_crypto::pkcs7::generate_rsa(2048).unwrap();
    let mut extensions = json!({
        "subjectAltName": { "present": true, "critical": false,
            "names": [{ "kind": "uri",
                        "value": format!("urn:sts:application:{name}") }] },
    });
    if eku {
        extensions["extKeyUsage"] = json!({
            "present": true, "critical": false,
            "usages": ["clientAuth"],
        });
    }
    let made = stack
        .pki
        .get()
        .unwrap()
        .certify(
            "default",
            use_case,
            &sts_pki::authority::hierarchy::CertifySpec {
                slot: format!("application:{name}:0123456789ab"),
                common_name: Some("orders".to_string()),
                public_key_pem: public,
                alg: "RS256".to_string(),
                key_alg: "rsa-2048".to_string(),
                extensions: Some(extensions),
                ..Default::default()
            },
        )
        .unwrap();
    sts_pki::x509::keys::pem_to_der(made["certificatePem"].as_str().unwrap())
        .unwrap()
}

#[tokio::test]
async fn a_client_certificate_is_an_identity_only_where_it_was_made_one() {
    let stack = stack();
    stack.start().await.unwrap();
    let trust = &stack.trust;
    assert!(trust.client_of(None).await.is_none());
    assert!(trust
        .client_of(Some(sts_tls::ConnectionFacts::default()))
        .await
        .is_none());

    // This realm's own, recorded: an identity, and held.
    let der = certified(&stack, "tls-client", "orders", true);
    let peer = trust.client_of(Some(connection(&der, true))).await.unwrap();
    let who = peer.issued.clone().unwrap();
    assert!(peer.verified, "{who:?} {:?}", peer.revocation_refused);
    assert!(who.issued_here && who.accepted && who.held, "{who:?}");
    assert_eq!((&*who.kind, &*who.username), ("application", "orders"));

    // The same certificate in another realm is nobody's.
    stack
        .lifecycle
        .create("acme", "", "", "", &serde_json::Map::new(), false)
        .unwrap();
    let there = sts_core::realm::run(
        stack.registry.get("acme").unwrap(),
        trust.client_of(Some(connection(&der, true))),
    )
    .await
    .unwrap();
    let who = there.issued.unwrap();
    assert!(
        !there.verified && who.issued_here && !who.accepted,
        "{who:?}"
    );

    // The Root alone vouches for nothing: another use case's certificate,
    // one without clientAuth, and one whose names disagree.
    for (use_case, name, eku) in [
        ("assertions", "orders", true),
        ("tls-client", "orders", false),
        ("tls-client", "others", true),
    ] {
        let der = certified(&stack, use_case, name, eku);
        let peer = trust.client_of(Some(connection(&der, true))).await.unwrap();
        let who = peer.issued.unwrap();
        assert!(
            !peer.verified && who.issued_here && !who.accepted && !who.held,
            "{use_case} {name} {eku}: {who:?}"
        );
        assert!(!who.why.is_empty());
    }

    // One the handshake did not verify is presented, and no more.
    let own = bootstrap(
        &ListenerIdentity {
            hostnames: vec!["client.example".into()],
            ips: vec![],
            organisation: "a test".into(),
            rsa_bits: 2048,
            self_signed_years: 1,
        },
        "rsa",
    )
    .unwrap();
    let der = sts_pki::x509::keys::pem_to_der(&own.cert_pem).unwrap();
    let peer = trust
        .client_of(Some(connection(&der, false)))
        .await
        .unwrap();
    assert!(!peer.verified && peer.self_issued);
    assert!(!peer.issued.unwrap().issued_here);
    // Registered itself, it is held; what cannot be read never is.
    let door = peer.door.unwrap();
    assert_eq!(door.registered(&der), Ok(()));
    assert!(door.registered(b"not a certificate").is_err());
    assert!(
        door.matches("tls_client_auth_san_dns", "CLIENT.example", &der)
            .0
    );
    stack.stop().await;
}

fn atomic_stack() -> Arc<Stack> {
    let settings = Settings::new(
        json!({ "persistence": { "mode": "memory", "atomicUnits": true } }),
        crate::test_environment::dials_nobody(),
    );
    Arc::new(Stack::build(Arc::new(settings)).unwrap())
}

/// Units of work on: every refusal counted stays counted, whatever becomes
/// of the request, and no request is refused because two counted at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refusal_is_counted_whatever_becomes_of_its_request() {
    use sts_core::unit::Ended;
    const REQUESTS: u64 = 64;
    let stack = atomic_stack();
    stack.start().await.unwrap();
    let gate = Arc::new(tokio::sync::Barrier::new(REQUESTS as usize));
    let asked: Vec<_> = (0..REQUESTS)
        .map(|n| {
            let (stack, gate) = (stack.clone(), gate.clone());
            tokio::spawn(async move {
                let work = async {
                    gate.wait().await;
                    let door =
                        sts_oauth::client_auth::CertificateDoor::registered(
                            &*stack.trust,
                            b"not a certificate",
                        );
                    assert!(door.is_err());
                    gate.wait().await;
                };
                // Every other request fails, so its unit is undone.
                let kept = n % 2 == 0;
                match stack.units.run("a test", work, |_| kept).await {
                    Ended::Committed(()) => kept,
                    Ended::RolledBack(()) => !kept,
                    _ => false,
                }
            })
        })
        .collect();
    for one in asked {
        assert!(one.await.unwrap(), "a request ended as it should not");
    }
    let rows = stack.handles.handles();
    let counts = rows.iter().find(|h| h.handle == COUNTS).unwrap();
    let read = counts_of(
        &counts
            .access
            .read("default", "tls-client-self-signed")
            .unwrap(),
    );
    assert_eq!((read.assessed, read.refused), (REQUESTS, REQUESTS));
    stack.stop().await;
}

/// `tls.presentedChains`: written by many at once a row is one of those
/// written, there is never a moment without it, and there are never more
/// than the most there may be.
#[test]
fn a_presented_chain_is_one_whole_row_and_the_rows_are_bounded() {
    let chains = TrustChains {
        rows: SharedMap::new(&Arc::default(), StoreSpec::memory()),
        persistence: Weak::new(),
        deciding: Mutex::default(),
    };
    let row = |n: i64| PresentedRow {
        chain: vec![format!("{n}"); 3],
        until: n,
        held: Some(n % 2 == 0),
        guards: Some(n % 2 == 0),
    };
    let whole = |found: &PresentedRow| *found == row(found.until);
    chains.update("leaf", 4, &mut |_| Some(row(1)));
    std::thread::scope(|s| {
        for n in 1..=4 {
            let (chains, row) = (&chains, &row);
            s.spawn(move || {
                for _ in 0..500 {
                    chains.update("leaf", 4, &mut |_| Some(row(n)));
                }
            });
        }
        s.spawn(|| {
            for _ in 0..2000 {
                assert!(chains.get("leaf").is_some_and(|r| whole(&r)));
            }
        });
    });
    std::thread::scope(|s| {
        for n in 10..50 {
            let (chains, row) = (&chains, &row);
            s.spawn(move || {
                chains.update(&format!("k{n}"), 4, &mut |_| Some(row(n)));
                assert!(chains.entries().len() <= 4);
            });
        }
    });
    assert_eq!(chains.entries().len(), 4);
    // The one written first goes first.
    let first = chains.entries().into_iter().map(|(_, r)| r.until).min();
    chains.update("last", 4, &mut |_| Some(row(99)));
    let left: Vec<i64> =
        chains.entries().iter().map(|(_, r)| r.until).collect();
    assert_eq!(left.len(), 4);
    assert!(left.contains(&99) && !left.contains(&first.unwrap()));
}

/// A resumed session shows its leaf alone, so it is only as good as the
/// handshake it was made from, and nothing is as good as no record of one.
#[tokio::test]
async fn a_resumed_session_is_as_good_as_its_handshake() {
    use crate::listener::ClientHold;
    for paranoid in ["off", "on"] {
        let settings = Settings::new(
            json!({ "persistence": { "mode": "memory" },
                    "pki": { "paranoid": paranoid },
                    "tls": { "resumedChainWaitMs": 0 } }),
            crate::test_environment::dials_nobody(),
        );
        let stack = Stack::build(Arc::new(settings)).unwrap();
        stack.start().await.unwrap();
        let der = certified(&stack, "tls-client", "orders", true);
        let held = |resumed: bool| {
            let mut tls = connection(&der, true).tls.unwrap();
            tls.resumed = resumed;
            let trust = stack.trust.clone();
            async move {
                trust.hold(&mut tls, "a test").await;
                assert_eq!(tls.authorized, tls.authorization_error.is_none());
                tls.authorized
            }
        };
        // Known to nobody: refused only where the full checks are in force.
        assert_eq!(held(true).await, paranoid == "off");
        assert!(held(false).await);
        assert!(held(true).await);
        // The listener's own guard refused a later handshake of the leaf.
        let refused = connection(&der, true).tls.unwrap();
        stack.trust.refused_by_guard(&refused);
        assert!(!held(true).await, "paranoid {paranoid}");
        // Whole again, and so is what resumes it.
        assert!(held(false).await);
        assert!(held(true).await);
        // What is no certificate at all is held to nothing less.
        let mut tls = connection(b"not a certificate", true).tls.unwrap();
        stack.trust.hold(&mut tls, "a test").await;
        assert_eq!(tls.authorized, paranoid == "off");
        stack.stop().await;
    }
}

/// Whatever is remembered of a leaf, a connection that was not verified is
/// not, resumed or new.
#[tokio::test]
async fn what_is_remembered_of_a_certificate_never_makes_it_trusted() {
    let stack = stack();
    stack.start().await.unwrap();
    let der = certified(&stack, "tls-client", "orders", true);
    let revocation = stack.trust.door.revocation();
    // A whole, admitted handshake is remembered.
    let full = stack
        .trust
        .client_of(Some(connection(&der, true)))
        .await
        .unwrap();
    assert!(full.verified);
    revocation.remember_hold(&der, true);
    revocation.remember_guard_verdict(&der, true);
    for resumed in [false, true] {
        let mut facts = connection(&der, false);
        facts.tls.as_mut().unwrap().resumed = resumed;
        let peer = stack.trust.client_of(Some(facts)).await.unwrap();
        assert!(!peer.verified, "resumed: {resumed}");
        assert!(!peer.issued.unwrap().accepted);
    }
    stack.stop().await;
}

/// A listener names this service's own authorities, so a client holding only
/// its leaf verifies, and follows them when a realm's are built.
#[tokio::test]
async fn the_listeners_name_the_authorities_a_client_may_hold_a_leaf_of() {
    let stack = stack();
    stack.start().await.unwrap();
    let trust = &stack.trust;
    let own = stack.pki.get().unwrap();
    let before = trust.client_issuers();
    let row = own.raw_row_for("default").unwrap();
    for tier in [
        &row["intermediate"],
        &row["issuing"]["tls-client"],
        &row["issuing"]["est"],
    ] {
        let pem = tier["certificatePem"].as_str().unwrap();
        assert!(before.iter().any(|held| held == pem));
    }
    // Not an authority whose leaves are no client's.
    let other = row["issuing"]["assertions"]["certificatePem"].as_str();
    assert!(!before.iter().any(|held| Some(held.as_str()) == other));

    let changed = trust.authorities_changed();
    // What the start wrote is told of already.
    tokio::time::timeout(Duration::from_secs(5), changed.notified())
        .await
        .unwrap();
    stack
        .lifecycle
        .create("acme", "", "", "", &serde_json::Map::new(), false)
        .unwrap();
    own.ensure_scope("acme").unwrap();
    tokio::time::timeout(Duration::from_secs(5), changed.notified())
        .await
        .unwrap();
    let after = trust.client_issuers();
    assert!(after.len() > before.len());
    assert_eq!(after[0], before[0], "the Root is first");
    stack.stop().await;
}

/// The `tls-client` use case, assigned: what it names and nothing else.
#[tokio::test]
async fn an_assigned_client_truststore_is_the_one_the_listeners_use() {
    let stack = stack();
    stack.start().await.unwrap();
    assert_eq!(stack.trust.assigned_client_ca(), Ok(None));
    let dir = directory(&stack);
    let anchor_of = |name: &str| {
        bootstrap(
            &ListenerIdentity {
                hostnames: vec![name.into()],
                ips: vec![],
                organisation: "a test".into(),
                rsa_bits: 2048,
                self_signed_years: 1,
            },
            "rsa",
        )
        .unwrap()
    };
    let one = anchor_of("partner.example");
    assert!(dir.put_store("default", &store("own")).unwrap());
    let row = CertificateRow {
        fingerprint: one.fingerprint256.replace(':', ""),
        pem: one.cert_pem.clone(),
        kind: "anchor".to_string(),
        added_by: "a test".to_string(),
    };
    assert!(dir.put_cert("default", "own", &row).unwrap());
    let held =
        Assignments::from([("tls-client".to_string(), vec!["own".into()])]);
    assert!(dir.write_assignments("default", &held).unwrap());
    let got = stack.trust.assigned_client_ca().unwrap().unwrap();
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(got[0].trim(), one.cert_pem.trim());
    stack.stop().await;
}

/// An outside certificate names the one person or application it is stored
/// on. On two entries it names nobody, whichever of them is disabled, so
/// that disabling one of them does not hand its certificate to the other; on
/// one that is disabled it names that one, whose request is refused as
/// theirs.
#[tokio::test]
async fn a_certificate_stored_on_two_entries_names_nobody() {
    let stack = stack();
    stack.start().await.unwrap();
    let dir = directory(&stack);
    let base = dir.base("default").unwrap();
    let trust = stack.trust.clone();
    let made = |name: &str| {
        let (key, public) = sts_crypto::pkcs7::generate_rsa(2048).unwrap();
        let pem = sts_pki::x509::issue::self_signed_cert_pem(&json!({
            "publicPem": public, "privatePem": key,
            "subject": format!("CN={name}"), "serial": "0a",
        }))
        .unwrap();
        let der = sts_trust::material::Cert::from(pem.as_str())
            .entry()
            .unwrap()
            .der
            .clone();
        (pem, der)
    };
    let (mine, der) = made("shared");
    let (_, unknown) = made("nobody");
    let person = |name: &str, more: &[(&str, &str)]| {
        let dn = format!("uid={name},ou=users,{base}");
        let mut attributes = vec![
            classes("inetOrgPerson"),
            one("uid", name),
            one("cn", name),
            one("sn", name),
            one("userCertificate", &mine),
        ];
        attributes.extend(more.iter().map(|(k, v)| one(k, v)));
        dir.put("default", &dn, &attributes, "test").unwrap();
        dn
    };
    let held = |der: &[u8]| match trust.stored_on(der) {
        Ok(on) => format!("{} {} {}", on.kind, on.name, on.serial),
        Err(Unknown::Nowhere(_)) => "nowhere".to_string(),
        Err(Unknown::Twice(why)) => {
            assert!(why.contains("more than one"));
            "twice".to_string()
        }
    };
    assert_eq!(held(&der), "nowhere");
    let ann = person("cert-ann", &[]);
    assert_eq!(held(&der), "person cert-ann 0a");
    assert_eq!(held(&unknown), "nowhere");
    let disabled = [("stsAccountDisabled", "TRUE")];
    let bob = person("cert-bob", &disabled);
    assert_eq!(held(&der), "twice");
    // The one that is left, though it is disabled.
    assert!(dir.remove("default", Some(ann)));
    assert_eq!(held(&der), "person cert-bob 0a");
    let app = format!("appIdentifier=cert-app,ou=applications,{base}");
    let row = [
        one("appIdentifier", "cert-app"),
        one("cn", "cert-app"),
        one("userCertificate", &mine),
    ];
    dir.put("default", &app, &row.to_vec(), "test").unwrap();
    assert_eq!(held(&der), "twice");
    assert!(dir.remove("default", Some(bob)));
    assert_eq!(held(&der), "application cert-app 0a");
    // An entry of no person and no application is nobody's.
    assert!(dir.remove("default", Some(app)));
    let other = format!("cn=cert-other,ou=groups,{base}");
    let row = vec![one("cn", "other"), one("userCertificate", &mine)];
    dir.put("default", &other, &row, "test").unwrap();
    assert_eq!(held(&der), "nowhere");
    stack.stop().await;
}
