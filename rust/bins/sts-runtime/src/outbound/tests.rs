// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The door over real sockets, to servers of the test's own on loopback.

#![allow(clippy::unwrap_used)] // tests

use std::sync::atomic::{AtomicUsize, Ordering};

use axum::extract::Request as Asked;
use axum::response::IntoResponse;
use serde_json::json;
use sts_pki::listener::{bootstrap, ListenerCertificate, ListenerIdentity};
use sts_tls::policy::{policy_for, ListenerKind};
use sts_trust::outbound::policy::{Anchors, FEDERATION, SSF};
use tokio::net::TcpListener;

use super::*;
use crate::listener::{build_context, TlsListener};
use crate::stack::Stack;

#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn door(settings: &[(&str, &str)]) -> (Stack, Arc<OutboundDoor>) {
    let own = Settings::new(
        json!({ "persistence": { "mode": "memory" } }),
        crate::test_environment::dials_nobody(),
    );
    for (key, value) in settings {
        own.set_override(key, json!(value)).unwrap();
    }
    let stack = Stack::build(Arc::new(own)).unwrap();
    let door = stack.trust.outbound.clone();
    (stack, door)
}

fn ask(url: &str) -> Ask<'_> {
    Ask {
        family: &FEDERATION,
        url,
        method: Method::GET,
        headers: vec![("x-asked", "yes".to_string())],
        body: Vec::new(),
        agent: "a-test",
        timeout: Duration::from_secs(5),
        cap: 1024,
        ca: Vec::new(),
        identity: None,
        exemption: Exemption::default(),
        signed_artifact: false,
        effect: Effect::Asks,
    }
}

async fn answers(
    asked: Asked,
    served: Arc<AtomicUsize>,
) -> axum::response::Response {
    served.fetch_add(1, Ordering::SeqCst);
    match asked.uri().path() {
        "/moved" => (
            axum::http::StatusCode::FOUND,
            [("location", "/echo")],
            "gone",
        )
            .into_response(),
        "/large" => vec![b'x'; 5000].into_response(),
        "/slow" => {
            tokio::time::sleep(Duration::from_secs(30)).await;
            "late".into_response()
        }
        _ => {
            let said = |name: &str| {
                asked
                    .headers()
                    .get(name)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string()
            };
            json!({
                "method": asked.method().as_str(),
                "target": asked.uri().to_string(),
                "host": said("host"),
                "agent": said("user-agent"),
                "asked": said("x-asked"),
                "length": said("content-length"),
            })
            .to_string()
            .into_response()
        }
    }
}

fn router() -> (axum::Router, Arc<AtomicUsize>) {
    let served = Arc::new(AtomicUsize::new(0));
    let counted = served.clone();
    let router = axum::Router::new()
        .fallback(move |asked: Asked| answers(asked, counted.clone()));
    (router, served)
}

/// A plain server, until the test ends.
async fn plain() -> (u16, Arc<AtomicUsize>, tokio::task::JoinSet<()>) {
    let (router, served) = router();
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = tcp.local_addr().unwrap().port();
    let mut tasks = tokio::task::JoinSet::new();
    tasks.spawn(async move { axum::serve(tcp, router).await.unwrap() });
    (port, served, tasks)
}

#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn certificate(name: &str, ips: &[&str]) -> ListenerCertificate {
    bootstrap(
        &ListenerIdentity {
            hostnames: vec![name.into()],
            ips: ips.iter().map(ToString::to_string).collect(),
            organisation: "a test".into(),
            rsa_bits: 2048,
            self_signed_years: 1,
        },
        "rsa",
    )
    .unwrap()
}

async fn secure(
    certificate: &ListenerCertificate,
) -> (u16, Arc<AtomicUsize>, tokio::task::JoinSet<()>) {
    let (router, served) = router();
    let (port, tasks) = serving(certificate, router).await;
    (port, served, tasks)
}

/// These routes over TLS, until the test ends.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) async fn serving(
    certificate: &ListenerCertificate,
    router: axum::Router,
) -> (u16, tokio::task::JoinSet<()>) {
    let settings =
        Settings::new(json!({}), crate::test_environment::dials_nobody());
    let policy = policy_for(&settings, &ListenerKind::Main);
    let applied = build_context(
        "t",
        &policy,
        std::slice::from_ref(certificate),
        &[],
        Some(true),
    )
    .unwrap();
    let listener = TlsListener::new("t", "t", 0, applied);
    let tcp = listener.bind("127.0.0.1:0").await.unwrap();
    let port = tcp.local_addr().unwrap().port();
    let mut tasks = tokio::task::JoinSet::new();
    tasks.spawn(async move {
        listener.serve(tcp, router).await;
    });
    (port, tasks)
}

const PLAIN: (&str, &str) = ("federation.outboundAllowHttp", "true");

/// A rollback could not take it back: what changes something at the other
/// party does not leave from inside a unit, and a question does.
#[tokio::test]
async fn a_write_is_not_sent_from_inside_a_unit() {
    let on = [PLAIN, ("persistence.atomicUnits", "true")];
    let (stack, door) = door(&on);
    let (port, served, _tasks) = plain().await;
    let url = format!("http://127.0.0.1:{port}/echo?token=a");
    let with = |method: Method, effect: Effect| Ask {
        method,
        effect,
        ..ask(&url)
    };
    let write = || door.send(with(Method::POST, Effect::Changes));
    let there = Destination {
        host: "127.0.0.1".into(),
        port,
        address: None,
        path: None,
        tls: None,
    };
    let work = async {
        // Whatever the caller says of a DELETE, it is no question.
        let called = door.send(with(Method::DELETE, Effect::Asks)).await;
        let opened = door.connect(&there, Effect::Changes).await;
        for held in [write().await.err(), called.err(), opened.err()] {
            let held = held.unwrap();
            assert_eq!(held.how, How::InUnit);
            assert_eq!(held.code, Some(codes::STS_STORE_0212));
        }
        assert_eq!(served.load(Ordering::SeqCst), 0, "it was sent");
        door.send(ask(&url)).await.unwrap();
        door.send(with(Method::POST, Effect::Asks)).await.unwrap();
        door.connect(&there, Effect::Asks).await.unwrap();
        assert_eq!(served.load(Ordering::SeqCst), 2);
        sts_core::unit::outside(write()).await.unwrap().unwrap();
    };
    stack.units.run("a test", work, |()| true).await;
    assert_eq!(served.load(Ordering::SeqCst), 3);
    write().await.unwrap();
}

#[tokio::test]
async fn a_request_goes_out_as_it_was_asked_and_a_redirect_comes_back() {
    let (_stack, door) = door(&[PLAIN]);
    let (port, served, _tasks) = plain().await;
    let url = format!("http://127.0.0.1:{port}/echo?a=b");
    let answer = door
        .send(Ask {
            method: Method::POST,
            body: b"four".to_vec(),
            ..ask(&url)
        })
        .await
        .unwrap();
    let said: serde_json::Value = serde_json::from_slice(&answer.body).unwrap();
    assert_eq!(answer.status, 200);
    assert_eq!(said["method"], "POST");
    assert_eq!(said["target"], "/echo?a=b");
    assert_eq!(said["host"], format!("127.0.0.1:{port}"));
    assert_eq!(said["asked"], "yes");
    assert_eq!(said["length"], "4");
    assert!(said["agent"].as_str().unwrap().ends_with("(a-test)"));

    let url = format!("http://127.0.0.1:{port}/moved");
    let answer = door.send(ask(&url)).await.unwrap();
    assert_eq!((answer.status, answer.header("location")), (302, "/echo"));
    assert_eq!(served.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn an_answer_is_bounded_in_size_and_in_time() {
    let (_stack, door) = door(&[PLAIN]);
    let (port, _, _tasks) = plain().await;
    let url = format!("http://127.0.0.1:{port}/large");
    let refused = door.send(ask(&url)).await.unwrap_err();
    assert_eq!(refused.how, How::TooLarge);
    let url = format!("http://127.0.0.1:{port}/slow");
    let refused = door
        .send(Ask {
            timeout: Duration::from_millis(200),
            ..ask(&url)
        })
        .await
        .unwrap_err();
    assert_eq!(refused.how, How::TimedOut);
    let url = format!("http://127.0.0.1:{port}/{}", "p".repeat(9000));
    let refused = door.send(ask(&url)).await.unwrap_err();
    assert_eq!(refused.code, Some(codes::STS_HTTP_0035));
    let url = format!("http://127.0.0.1:{port}/");
    let refused = door
        .send(Ask {
            headers: vec![("x-asked", "h".repeat(17000))],
            ..ask(&url)
        })
        .await
        .unwrap_err();
    assert_eq!(refused.code, Some(codes::STS_HTTP_0036));
}

#[tokio::test]
async fn a_family_is_stopped_by_its_own_switch_alone() {
    let (port, _served, _tasks) = plain().await;
    let url = format!("http://127.0.0.1:{port}/");
    for (off, own) in [
        ("federation.outbound", &FEDERATION),
        ("ssf.pushDelivery", &SSF),
    ] {
        let (_stack, door) =
            door(&[PLAIN, ("ssf.pushAllowHttp", "true"), (off, "false")]);
        for family in [&FEDERATION, &SSF] {
            let sent = door
                .send(Ask {
                    family,
                    ..ask(&url)
                })
                .await;
            let how = sent.err().map(|no| no.how);
            let expected = (family.what == own.what).then_some(How::Off);
            assert_eq!(how, expected, "{off} off, {}", family.what);
        }
    }
}

#[tokio::test]
async fn what_the_settings_and_the_mode_refuse_reaches_no_server() {
    let (port, served, _tasks) = plain().await;
    let url = format!("http://127.0.0.1:{port}/");
    let product = ("global.mode", "product");
    let any = ("security.outboundAllowedHosts", "*");
    for (settings, how, code) in [
        (vec![], How::Url, None),
        (
            vec![PLAIN, ("federation.outbound", "false")],
            How::Off,
            None,
        ),
        (
            vec![PLAIN, any, product],
            How::Url,
            Some(codes::STS_FED_0112),
        ),
    ] {
        let (_stack, door) = door(&settings);
        let refused = door.send(ask(&url)).await.unwrap_err();
        assert_eq!((refused.how, refused.code), (how, code), "{settings:?}");
    }
    // A signed document may come over http, and still not from inside.
    let (_stack, door) =
        door(&[product, ("security.outboundAllowedHosts", "")]);
    let refused = door
        .send(Ask {
            signed_artifact: true,
            ..ask(&url)
        })
        .await
        .unwrap_err();
    assert_eq!(refused.how, How::Host);
    let refused = door.send(ask("ftp://a.example/")).await.unwrap_err();
    assert_eq!(refused.how, How::Url);
    assert_eq!(served.load(Ordering::SeqCst), 0);
}

fn to(host: &str, port: u16, pems: &[String]) -> Destination {
    Destination {
        host: host.to_string(),
        port,
        address: Some("127.0.0.1".parse().unwrap()),
        path: None,
        tls: Some(Tls {
            verify: Verify::Against(Anchors {
                system: false,
                pems: pems.to_vec(),
            }),
            identity: None,
            assess: false,
            pin: None,
        }),
    }
}

#[tokio::test]
async fn a_server_is_who_was_asked_for_or_nothing_is_sent() {
    let (_stack, door) = door(&[]);
    let own = certificate("localhost", &["127.0.0.1"]);
    let anchors = vec![own.cert_pem.clone()];
    let (port, served, _tasks) = secure(&own).await;
    for host in ["localhost", "LOCALHOST", "127.0.0.1"] {
        let opened =
            door.connect(&to(host, port, &anchors), Effect::Asks).await;
        assert!(opened.is_ok(), "{host}: {:?}", opened.err());
    }
    for (host, anchors) in [
        ("other.example", &anchors),
        ("127.0.0.2", &anchors),
        ("localhost", &vec![]),
        (
            "localhost",
            &vec![certificate("localhost", &[]).cert_pem.clone()],
        ),
    ] {
        let refused = door
            .connect(&to(host, port, anchors), Effect::Asks)
            .await
            .err();
        assert_eq!(refused.unwrap().how, How::Peer, "{host}");
    }
    assert_eq!(served.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_whole_https_request_and_the_switch_that_verifies_nobody() {
    // By address: which of the two loopbacks a name comes to first is the
    // computer's, and the server listens on one of them.
    let own = certificate("localhost", &["127.0.0.1"]);
    let (port, served, _tasks) = secure(&own).await;
    let url = format!("https://127.0.0.1:{port}/echo");
    let (_stack, door_on) = door(&[]);
    let answer = door_on
        .send(Ask {
            ca: vec![own.cert_pem.clone()],
            ..ask(&url)
        })
        .await
        .unwrap();
    assert_eq!(answer.status, 200);
    let refused = door_on.send(ask(&url)).await.unwrap_err();
    assert_eq!(refused.how, How::Peer);
    let skip = ("federation.outboundSkipTlsVerification", "true");
    let (_stack, development) = door(&[skip]);
    assert_eq!(development.send(ask(&url)).await.unwrap().status, 200);
    // Product ignores it.
    let (_stack, product) = door(&[
        skip,
        ("global.mode", "product"),
        ("security.outboundAllowedHosts", "*"),
    ]);
    let refused = product.send(ask(&url)).await.unwrap_err();
    assert_eq!(refused.how, How::Peer);
    assert_eq!(served.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn an_operators_document_is_fetched_into_a_file() {
    let own = certificate("localhost", &["127.0.0.1"]);
    let (port, _served, _tasks) = secure(&own).await;
    let work = std::env::temp_dir().join(format!("fetch-{port}"));
    std::fs::create_dir(&work).unwrap();
    let ca = work.join("ca.pem");
    std::fs::write(&ca, &own.cert_pem).unwrap();
    let named = ("federation.outboundCaFile", ca.to_str().unwrap());
    let skip = ("federation.outboundSkipTlsVerification", "true");
    let (_stack, trusting) = door(&[named]);
    let url = format!("https://127.0.0.1:{port}");
    let of = |url, cap, into| Fetch {
        url,
        agent: "a-test",
        idle: Duration::from_secs(5),
        cap,
        into,
    };
    let (echo, moved) = (format!("{url}/echo"), format!("{url}/moved"));
    let at = work.join("got");
    let got = trusting.fetch(of(&echo, 1024, Keep::File(&at))).await;
    let got = got.unwrap();
    assert_eq!((got.status, got.body.len()), (200, 0));
    let kept = std::fs::read(&at).unwrap();
    let held = trusting.fetch(of(&echo, 1024, Keep::Memory)).await.unwrap();
    assert_eq!(kept.is_empty(), held.body.is_empty());
    assert!(!kept.is_empty());
    // What is there already is not written over.
    let again = trusting.fetch(of(&echo, 1024, Keep::File(&at))).await;
    assert_eq!(again.unwrap_err().how, How::Build);
    let small = work.join("small");
    let large = trusting.fetch(of(&echo, 3, Keep::File(&small))).await;
    assert_eq!(large.unwrap_err().how, How::TooLarge);
    assert!(std::fs::metadata(&small).unwrap().len() <= 3);
    // A redirect is the caller's to follow, and makes no file.
    let none = work.join("none");
    let sent = trusting.fetch(of(&moved, 1024, Keep::File(&none))).await;
    assert_eq!(sent.unwrap().status, 302);
    assert!(!none.exists());
    let plain = format!("http://127.0.0.1:{port}/echo");
    let plain = trusting.fetch(of(&plain, 1024, Keep::Memory)).await;
    assert_eq!(plain.unwrap_err().how, How::Url);
    // Verified even where development verifies nobody for a partner.
    let (_stack, unknown) = door(&[skip]);
    let refused = unknown.fetch(of(&echo, 1024, Keep::Memory)).await;
    assert_eq!(refused.unwrap_err().how, How::Peer);
    std::fs::remove_dir_all(&work).unwrap();
}

#[tokio::test]
async fn a_connection_waits_for_a_place_and_gives_it_back() {
    let (_stack, door) = door(&[
        ("federation.outboundMaxSockets", "1"),
        ("federation.outboundMaxTotalSockets", "2"),
    ]);
    let (port, _, _tasks) = plain().await;
    let there = Destination {
        tls: None,
        ..to("127.0.0.1", port, &[])
    };
    let first = door.connect(&there, Effect::Asks).await.unwrap();
    let mut second = pin!(door.connect(&there, Effect::Asks));
    assert!(timeout(Duration::from_millis(200), second.as_mut())
        .await
        .is_err());
    drop(first);
    let second = timeout(Duration::from_secs(5), second).await.unwrap();
    assert!(second.is_ok());
    drop(second);
    assert_eq!(door.sockets.held().total, 0);
    assert!(door.sockets.held().per.is_empty());
}

#[tokio::test]
async fn a_local_api_is_asked_over_its_socket() {
    let (router, served) = router();
    let at = std::env::temp_dir().join(format!("l{}.sock", std::process::id()));
    if at.exists() {
        std::fs::remove_file(&at).unwrap();
    }
    let listening = tokio::net::UnixListener::bind(&at).unwrap();
    let mut tasks = tokio::task::JoinSet::new();
    tasks.spawn(async move { axum::serve(listening, router).await.unwrap() });
    let socket = at.to_str().unwrap();

    let (_stack, door_on) = door(&[("federation.maxResponseBytes", "1024")]);
    let answer = door_on.get_local(socket, "/v1/a%2Fb?x=1").await.unwrap();
    let said: serde_json::Value = serde_json::from_slice(&answer.body).unwrap();
    assert_eq!(said["target"], "/v1/a%2Fb?x=1");
    assert_eq!(said["host"], "docker");
    let large = door_on.get_local(socket, "/large").await.unwrap_err();
    assert_eq!(large.how, How::TooLarge);
    let nobody = door_on.get_local("/nowhere.sock", "/").await.unwrap_err();
    assert_eq!(nobody.how, How::Network);

    let before = served.load(Ordering::SeqCst);
    let (_stack, off) = door(&[("federation.outbound", "false")]);
    assert_eq!(off.get_local(socket, "/").await.unwrap_err().how, How::Off);
    assert_eq!(served.load(Ordering::SeqCst), before);
    std::fs::remove_file(&at).unwrap();
}
