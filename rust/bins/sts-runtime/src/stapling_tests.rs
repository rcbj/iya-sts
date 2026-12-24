// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What a client that asks for the certificate status is stapled over a real
//! handshake: the parts of `tests/tls_ocsp_stapling.js` that hold in this
//! process. A running service is asked by `sts_tls_ocsp_stapling.js`.

#![allow(clippy::unwrap_used)] // tests

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::Arc;

use openssl::ssl::{
    SslConnector, SslMethod, SslVerifyMode, SslVersion, StatusType,
};
use serde_json::json;
use sts_core::settings::Settings;
use sts_pki::authority::catalog::PROCESS_SCOPE;
use sts_pki::authority::{Authority, MemoryRows, PkiConfig};
use sts_pki::listener::{
    bootstrap, ListenerCertificate, ListenerIdentity, ProcessBranch,
};
use sts_pki::status::ocsp::{BasicResponse, Subject};
use sts_pki::status::Held;
use sts_threads::blocking::BlockingThreads;
use sts_tls::policy::{policy_for, ListenerKind};
use tokio::net::{TcpListener, TcpStream};

use super::*;
use crate::certificates::register_presented;
use crate::listener::{build_context, TlsListener};

fn settings(stapling: &str) -> Arc<Settings> {
    Arc::new(Settings::new(
        json!({ "tls": { "ocspStapling": stapling,
                         "disableTls12": false } }),
        HashMap::new(),
    ))
}

struct World {
    authority: Arc<Authority>,
    presented: Vec<ListenerCertificate>,
    staples: Arc<Staples>,
    port: u16,
}

/// A listener that presents `algorithms` under a certificate authority made
/// for the test, on the register or not.
async fn world(stapling: &str, algorithms: &[&str], known: bool) -> World {
    let authority =
        Authority::new(Arc::new(MemoryRows::new()), PkiConfig::development());
    authority.start(&[]);
    let identity = ListenerIdentity {
        hostnames: vec!["localhost".into()],
        ips: vec!["127.0.0.1".into()],
        organisation: "iya-sts".into(),
        rsa_bits: 2048,
        self_signed_years: 1,
    };
    let branch = ProcessBranch::from_authority(&authority).unwrap();
    let presented: Vec<ListenerCertificate> = algorithms
        .iter()
        .map(|a| {
            let boot = bootstrap(&identity, a).unwrap();
            branch.certify(&boot, &identity, 30).unwrap()
        })
        .collect();
    if known {
        register_presented(&authority, &presented);
    }
    serving(authority, presented, stapling).await
}

async fn serving(
    authority: Arc<Authority>,
    presented: Vec<ListenerCertificate>,
    stapling: &str,
) -> World {
    let settings = settings(stapling);
    let staples = Staples::new(
        authority.clone(),
        settings.clone(),
        BlockingThreads::new(4),
    );
    let policy = policy_for(&settings, &ListenerKind::Main);
    let applied =
        build_context("t", &policy, &presented, &[], Some(true)).unwrap();
    let listener = TlsListener::new("main", "t", 0, applied);
    listener.staple_from(staples.clone());
    let tcp: TcpListener = listener.bind("127.0.0.1:0").await.unwrap();
    let port = tcp.local_addr().unwrap().port();
    tokio::spawn(listener.serve(tcp, axum::Router::new()));
    World {
        authority,
        presented,
        staples,
        port,
    }
}

/// One handshake that asks for the certificate status: what was stapled.
async fn asked(port: u16, version: SslVersion) -> Option<Vec<u8>> {
    let mut c = SslConnector::builder(SslMethod::tls_client()).unwrap();
    c.set_verify(SslVerifyMode::NONE);
    c.set_min_proto_version(Some(version)).unwrap();
    c.set_max_proto_version(Some(version)).unwrap();
    let mut ssl = c
        .build()
        .configure()
        .unwrap()
        .into_ssl("localhost")
        .unwrap();
    ssl.set_status_type(StatusType::OCSP).unwrap();
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let mut tls = tokio_openssl::SslStream::new(ssl, tcp).unwrap();
    Pin::new(&mut tls).connect().await.unwrap();
    tls.ssl().ocsp_status().map(<[u8]>::to_vec)
}

/// What a client makes of it: signed by the issuer, and about this leaf.
fn verified(der: &[u8], one: &ListenerCertificate) -> bool {
    let held = |pem: &str| {
        Held::from_der(&sts_pki::listener::der_of_pem(pem).unwrap()).unwrap()
    };
    let (leaf, issuer) = (held(&one.cert_pem), held(&one.chain_pem[0]));
    let response = BasicResponse::parse(der).unwrap();
    let subject = Subject::of(&leaf, &issuer).unwrap();
    response.verifies_under(&issuer) && response.about(&subject).is_some()
}

fn says(w: &World) -> Vec<(bool, bool)> {
    let rows = w.staples.rows();
    rows.values()
        .map(|one| (one.held.is_some(), one.revoked))
        .collect()
}

fn serial(one: &ListenerCertificate) -> String {
    let read = Certificate::from_pem(&one.cert_pem).unwrap();
    read.serial.iter().map(|b| format!("{b:02x}")).collect()
}

#[tokio::test]
async fn a_client_that_asks_is_stapled_in_both_versions() {
    let w = world("on", &["rsa"], true).await;
    for version in [SslVersion::TLS1_3, SslVersion::TLS1_2] {
        let der = asked(w.port, version).await.unwrap();
        assert!(verified(&der, &w.presented[0]));
    }
    assert_eq!(says(&w), [(true, false)]);
    let presents = w.staples.rows().values().next().unwrap().presents.clone();
    let stapled = w
        .authority
        .staple_for(&presents.leaves, &presents.issuer)
        .unwrap()
        .unwrap();
    assert_eq!(stapled.ca, "tls");
    assert_eq!(stapled.answer.answers[0]["status"], "good");
}

#[tokio::test]
async fn one_response_is_about_every_leaf_the_port_presents() {
    let w = world("on", &["rsa", "ml-dsa-65"], true).await;
    assert!(asked(w.port, SslVersion::TLS1_3).await.is_some());
    let presents = {
        let rows = w.staples.rows();
        assert_eq!(rows.len(), 1);
        rows.values().next().unwrap().presents.clone()
    };
    let made = w
        .authority
        .staple_for(&presents.leaves, &presents.issuer)
        .unwrap()
        .unwrap();
    let good = |a: &serde_json::Value| a["status"] == "good";
    assert_eq!(made.answer.answers.len(), 2);
    assert!(made.answer.answers.iter().all(good));
}

#[tokio::test]
async fn a_revoked_certificate_is_said_to_be_and_a_released_one_is_not() {
    let w = world("on", &["rsa"], true).await;
    assert!(asked(w.port, SslVersion::TLS1_3).await.is_some());
    let serial = serial(&w.presented[0]);
    let hold = Some("certificateHold");
    w.authority
        .revoke(PROCESS_SCOPE, "tls", &serial, hold, "", "")
        .unwrap();
    // Nothing from before the revocation is served after it.
    assert_eq!(says(&w), [(false, false)]);
    assert!(asked(w.port, SslVersion::TLS1_3).await.is_some());
    assert_eq!(says(&w), [(true, true)]);
    w.authority.release(PROCESS_SCOPE, "tls", &serial).unwrap();
    assert!(asked(w.port, SslVersion::TLS1_3).await.is_some());
    assert_eq!(says(&w), [(true, false)]);
}

#[tokio::test]
async fn without_a_response_the_handshake_goes_on() {
    // Off, and an authority that is not this service's.
    let off = world("off", &["rsa"], true).await;
    assert!(asked(off.port, SslVersion::TLS1_3).await.is_none());
    assert!(off.staples.rows().is_empty());
    assert!(!off.staples.off_reason().is_empty());
    let elsewhere =
        Authority::new(Arc::new(MemoryRows::new()), PkiConfig::development());
    elsewhere.start(&[]);
    let theirs = serving(elsewhere, off.presented.clone(), "on").await;
    assert!(asked(theirs.port, SslVersion::TLS1_3).await.is_none());
    let rows = theirs.staples.rows();
    assert_eq!(rows.values().next().unwrap().state, State::Outside);
}

#[tokio::test]
async fn auto_is_the_modes_answer() {
    let w = world("auto", &["rsa"], true).await;
    assert!(!w.staples.enabled());
    assert!(asked(w.port, SslVersion::TLS1_3).await.is_none());
}

#[tokio::test]
async fn the_job_makes_every_response_again_and_drops_the_idle() {
    let w = world("on", &["rsa"], true).await;
    let first = asked(w.port, SslVersion::TLS1_3).await.unwrap();
    // A second: thisUpdate is written in whole ones.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let done = w.staples.refresh().await;
    assert_eq!((done.made, done.failing, done.dropped), (1, 0, 0));
    assert_ne!(asked(w.port, SslVersion::TLS1_3).await.unwrap(), first);
    if let Some(long_ago) = Instant::now().checked_sub(IDLE * 2) {
        for one in w.staples.rows().values_mut() {
            one.served = long_ago;
        }
        assert_eq!(w.staples.refresh().await.dropped, 1);
    }
}
