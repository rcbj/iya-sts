// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The session, held with a relay of the test's own on loopback, and what
//! it does not say where the relay is not who was asked for.

#![allow(clippy::unwrap_used)] // tests

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use openssl::ssl::{Ssl, SslAcceptor, SslFiletype, SslMethod};
use serde_json::json;
use sts_core::settings::Settings;
use sts_pki::listener::{bootstrap, ListenerCertificate, ListenerIdentity};
use tokio::net::TcpListener;
use tokio::task::JoinSet;

use super::*;
use crate::admin_api::first_start::tests::Scratch;
use crate::stack::Stack;

const RAW: &[u8] = b"Subject: one\r\n\r\n.a line\r\n..\nlast";

/// How the relay behaves, and what it was told.
#[derive(Clone)]
pub(crate) struct Peer {
    pub certificate: ListenerCertificate,
    implicit: bool,
    offers: bool,
    /// Said in the clear behind the answer to STARTTLS.
    early: &'static str,
    /// Its answer to a command that begins with this.
    says: &'static [(&'static str, &'static str)],
    clear: Arc<Mutex<Vec<String>>>,
    pub told: Arc<Mutex<Vec<String>>>,
}

fn certificate() -> ListenerCertificate {
    let identity = ListenerIdentity {
        hostnames: vec!["localhost".into()],
        ips: vec!["127.0.0.1".into()],
        organisation: "a test".into(),
        rsa_bits: 2048,
        self_signed_years: 1,
    };
    bootstrap(&identity, "rsa").unwrap()
}

#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn peer() -> Peer {
    Peer {
        certificate: certificate(),
        implicit: false,
        offers: true,
        early: "",
        says: &[],
        clear: Arc::default(),
        told: Arc::default(),
    }
}

/// Answers until it is told to begin TLS (true), or to stop.
async fn converse<S: AsyncRead + AsyncWrite + Unpin>(
    session: &mut Session<S>,
    peer: &Peer,
    secure: bool,
) -> bool {
    let told = if secure { &peer.told } else { &peer.clear };
    let mut data = false;
    loop {
        let Ok(line) = session.line(&mut 0).await else {
            return false;
        };
        told.lock().unwrap().push(line.clone());
        let offers = peer.offers && !secure;
        let own = peer
            .says
            .iter()
            .find(|(begins, _)| !data && line.starts_with(begins));
        let answer = match (own, line.as_str()) {
            (Some((_, says)), _) => says.to_string(),
            (_, ".") => {
                data = false;
                "250 kept as 7".to_string()
            }
            _ if data => continue,
            (_, "STARTTLS") => format!("220 go\r\n{}", peer.early),
            (_, "DATA") => {
                data = true;
                "354 go on".to_string()
            }
            (_, "QUIT") => return false,
            (_, one) if one.starts_with("EHLO") && offers => {
                "250-here\r\n250 STARTTLS".to_string()
            }
            (_, one) if one.starts_with("AUTH") => "235 in".to_string(),
            _ => "250 fine".to_string(),
        };
        let answer = format!("{}\r\n", answer.trim_end());
        if session.write(answer.as_bytes()).await.is_err() {
            return false;
        }
        if line == "STARTTLS" {
            return true;
        }
    }
}

async fn serve(tcp: tokio::net::TcpStream, peer: Peer) {
    let mut plain = Session::over(tcp);
    if !peer.implicit {
        plain.write(b"220-here\r\n220 ready\r\n").await.unwrap();
        if !converse(&mut plain, &peer, false).await {
            return;
        }
    }
    let mut tls = SslAcceptor::mozilla_intermediate(SslMethod::tls()).unwrap();
    let own = &peer.certificate;
    static NTH: AtomicU64 = AtomicU64::new(0);
    let nth = NTH.fetch_add(1, Ordering::SeqCst);
    let place = Scratch::new(&format!("a-relay-{nth}"));
    let (certificate, key) = (place.0.join("cert"), place.0.join("key"));
    std::fs::write(&certificate, &own.cert_pem).unwrap();
    std::fs::write(&key, &own.private_key_pem).unwrap();
    tls.set_certificate_chain_file(&certificate).unwrap();
    tls.set_private_key_file(&key, SslFiletype::PEM).unwrap();
    let ssl = Ssl::new(tls.build().context()).unwrap();
    let mut stream = tokio_openssl::SslStream::new(ssl, plain.stream).unwrap();
    if Pin::new(&mut stream).accept().await.is_err() {
        return;
    }
    let mut session = Session::over(stream);
    if peer.implicit && session.write(b"220 ready\r\n").await.is_err() {
        return;
    }
    converse(&mut session, &peer, true).await;
}

#[tracing::instrument(level = "debug", skip_all)]
pub(crate) async fn listening(peer: &Peer) -> (i64, JoinSet<()>) {
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = tcp.local_addr().unwrap().port();
    let mut tasks = JoinSet::new();
    let peer = peer.clone();
    tasks.spawn(async move {
        let mut each = JoinSet::new();
        loop {
            let (one, _) = tcp.accept().await.unwrap();
            each.spawn(serve(one, peer.clone()));
        }
    });
    (i64::from(port), tasks)
}

/// One message handed to the relay under these options.
async fn sent(
    peer: &Peer,
    change: impl FnOnce(&mut SmtpOptions),
) -> Result<SmtpAccepted, SmtpFailure> {
    let (port, _tasks) = listening(peer).await;
    let settings = Settings::new(
        json!({ "persistence": { "mode": "memory" } }),
        HashMap::new(),
    );
    let stack = Stack::build(Arc::new(settings)).unwrap();
    let mut options = SmtpOptions {
        host: "127.0.0.1".into(),
        port,
        implicit_tls: peer.implicit,
        require_tls: true,
        server_name: "localhost".into(),
        min_tls: "TLSv1.2".into(),
        timeout_ms: 5000,
        ca_pem: peer.certificate.cert_pem.clone(),
        client_cert_pem: String::new(),
        client_key_pem: String::new(),
        auth: None,
    };
    change(&mut options);
    let relay = Relays(stack.trust.outbound.clone()).open(&options);
    relay.send("sts@a.example", "dora@b.example", RAW).await
}

fn told(lines: &Mutex<Vec<String>>) -> Vec<String> {
    lines.lock().unwrap().clone()
}

fn login(method: &str) -> Option<SmtpAuth> {
    Some(SmtpAuth::Password {
        user: "me".into(),
        pass: "a secret of this test".into(),
        method: method.into(),
    })
}

#[tokio::test]
async fn nothing_but_starttls_is_said_in_the_clear() {
    let peer = peer();
    let taken = sent(&peer, |o| o.auth = login("PLAIN")).await.unwrap();
    assert_eq!(taken.response, "250 kept as 7");
    assert_eq!(told(&peer.clear), ["EHLO a.example", "STARTTLS"]);
    let given = STANDARD.encode("\0me\0a secret of this test");
    let auth = format!("AUTH PLAIN {given}");
    let expected = [
        "EHLO a.example",
        &auth,
        "MAIL FROM:<sts@a.example>",
        "RCPT TO:<dora@b.example>",
        "DATA",
        "Subject: one",
        "",
        "..a line",
        "...",
        "last",
        ".",
    ];
    assert_eq!(told(&peer.told)[..expected.len()], expected);
}

#[tokio::test]
async fn a_relay_may_speak_tls_from_the_first_byte() {
    let peer = Peer {
        implicit: true,
        says: &[
            ("AUTH LOGIN", "334 VXNlcm5hbWU6"),
            ("bWU=", "334 UGFzc3dvcmQ6"),
            ("YSBz", "235 in"),
        ],
        ..peer()
    };
    let taken = sent(&peer, |o| o.auth = login("LOGIN")).await;
    assert!(taken.is_ok(), "{taken:?}");
    assert!(told(&peer.clear).is_empty());
    assert_eq!(told(&peer.told)[2], STANDARD.encode("me"));
}

#[tokio::test]
async fn a_relay_that_is_not_who_was_asked_for_is_told_nothing() {
    // It offers no TLS.
    let silent = Peer {
        offers: false,
        ..peer()
    };
    let no = sent(&silent, |_| {}).await.unwrap_err();
    assert_eq!(no.code, "ETLS", "{no:?}");
    assert_eq!(told(&silent.clear), ["EHLO a.example"]);

    // What came before the handshake is not taken for what came after it.
    let early = Peer {
        early: "250 fine",
        ..peer()
    };
    let no = sent(&early, |_| {}).await.unwrap_err();
    assert_eq!(no.code, "ETLS", "{no:?}");
    assert!(told(&early.told).is_empty());

    // Another's certificate, and one of nobody this service trusts.
    let other = peer();
    let no = sent(&other, |o| o.server_name = "relay.example".into()).await;
    assert!(no.is_err());
    let no = sent(&other, |o| o.ca_pem = certificate().cert_pem).await;
    assert!(no.is_err());
    assert!(told(&other.told).is_empty());
}

#[tokio::test]
async fn what_a_relay_refuses_is_final_or_worth_repeating() {
    use sts_core::errors::codes;
    use sts_mail::transports::classify_smtp;
    let cases: [(&'static [(&str, &str)], _, bool); 4] = [
        (&[("AUTH", "535 no")], codes::STS_MAIL_0021, false),
        (&[("RCPT", "550 nobody")], codes::STS_MAIL_0008, false),
        (&[("RCPT", "451 later")], codes::STS_MAIL_0009, true),
        (&[("DATA", "552 full")], codes::STS_MAIL_0008, false),
    ];
    for (says, code, again) in cases {
        let peer = Peer { says, ..peer() };
        let no = sent(&peer, |o| o.auth = login("PLAIN")).await;
        let no = classify_smtp(&no.unwrap_err());
        assert_eq!((no.code, no.retry), (code, Some(again)), "{says:?}");
    }
    let nobody = sent(&peer(), |o| o.port = 1).await.unwrap_err();
    assert_eq!(classify_smtp(&nobody).retry, Some(true));
}

#[tokio::test]
async fn a_relay_that_stops_or_does_not_stop_holds_nothing_up() {
    let (ours, mut theirs) = tokio::io::duplex(1024);
    let mut session = Session::over(ours);
    let endless =
        async { while theirs.write_all(b"250-more\r\n").await.is_ok() {} };
    let read = async {
        let answer = session.reply().await;
        drop(session);
        answer
    };
    let (answer, ()) = tokio::join!(read, endless);
    assert_eq!(answer.err().unwrap().code, "EPROTOCOL");

    for said in ["hello\r\n", "25\r\n", "250~x\r\n", "\u{e9}50 x\r\n", ""] {
        let (ours, mut theirs) = tokio::io::duplex(1024);
        theirs.write_all(said.as_bytes()).await.unwrap();
        drop(theirs);
        assert!(Session::over(ours).reply().await.is_err(), "{said}");
    }
}

#[test]
fn a_message_ends_where_it_ends_and_nowhere_before() {
    assert_eq!(as_data(b"a\r\n.\r\nb"), b"a\r\n..\r\nb\r\n.\r\n");
    assert_eq!(as_data(b"a\r\r\n.\n"), b"a\r\n..\r\n.\r\n");
    assert_eq!(as_data(b""), b"\r\n.\r\n");
}
