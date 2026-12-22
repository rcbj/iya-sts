// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

#![allow(clippy::unwrap_used)] // tests

//! The running KDC, asked over its own sockets by a client written here.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::Arc;

use axum::body::Body;
use axum::http::Request;
use serde_json::{json, Map, Value as Json};
use sts_core::settings::Settings;
use sts_kdc::pac::{find_pacs, Pac};
use sts_kerberos::crypto::{key_usage, random_bytes, Enctype};
use sts_kerberos::gss;
use sts_kerberos::kkdcp;
use sts_kerberos::messages::{
    ApReq, Authenticator, Checksum, EncKdcRepPart, EncTicketPart,
    EncryptedData, EncryptionKey, KdcRep, KdcReq, KdcReqBody, KrbError, PaData,
    PaEncTsEnc, PrincipalName, Ticket,
};
use sts_kerberos::spnego::{
    decode_negotiation_token, encode_neg_token_init, NegotiationToken,
};
use sts_kerberos::time::KrbTime;
use sts_store::model::StoredEntry;
use sts_store::persistence::LiveDirectory as _;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tower::ServiceExt;

use crate::stack::Stack;

const AES256: i64 = 18;
const PEOPLE_PASSWORD: &str = "password!";

/// A port nobody has, below those the system gives to clients: each test's
/// KDC is started on one of its own.
fn free_port() -> u16 {
    static NEXT: AtomicU16 = AtomicU16::new(0);
    let first = (std::process::id() % 1000) as u16 * 16;
    loop {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let port = 12_000 + (first + n) % 16_000;
        let at = ("127.0.0.1", port);
        let tcp = std::net::TcpListener::bind(at);
        if tcp.is_ok() && std::net::UdpSocket::bind(at).is_ok() {
            return port;
        }
    }
}

/// A stack started as `main.rs` starts one, its families' sockets with it.
async fn start(more: Json) -> (Arc<Stack>, SocketAddr) {
    start_at(more, free_port()).await
}

async fn start_at(more: Json, port: u16) -> (Arc<Stack>, SocketAddr) {
    let mut operator = json!({
        "persistence": { "mode": "memory" },
        "krb5": { "kdcPort": port },
    });
    for (group, values) in more.as_object().unwrap() {
        for (name, value) in values.as_object().unwrap() {
            operator[group][name] = value.clone();
        }
    }
    let settings = Arc::new(Settings::new(operator, HashMap::new()));
    let stack = Stack::build(settings).unwrap();
    stack.start().await.unwrap();
    for listener in stack.families.listeners() {
        listener.listen("127.0.0.1").unwrap();
    }
    (Arc::new(stack), SocketAddr::from(([127, 0, 0, 1], port)))
}

fn acme(stack: &Stack) {
    let mut own = Map::new();
    own.insert("krb5.enabled".into(), json!(true));
    own.insert("krb5.realm".into(), json!("ACME.EXAMPLE"));
    let made =
        stack
            .lifecycle
            .create("acme", "", "", "acme.example", &own, false);
    assert!(made.is_ok(), "{:?}", made.err());
}

#[derive(Clone, Copy, PartialEq)]
enum Over {
    Tcp,
    Udp,
}

async fn send(at: SocketAddr, over: Over, message: &[u8]) -> Vec<u8> {
    let answer = async {
        if over == Over::Udp {
            let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            udp.send_to(message, at).await.unwrap();
            let mut buffer = vec![0; 65_535];
            let (n, _) = udp.recv_from(&mut buffer).await.unwrap();
            buffer.truncate(n);
            return buffer;
        }
        let mut tcp = TcpStream::connect(at).await.unwrap();
        tcp.write_all(&kkdcp::tcp_frame(message)).await.unwrap();
        read_frame(&mut tcp).await
    };
    let wait = std::time::Duration::from_secs(30);
    tokio::time::timeout(wait, answer).await.unwrap()
}

async fn read_frame(tcp: &mut TcpStream) -> Vec<u8> {
    let length = tcp.read_u32().await.unwrap();
    let mut reply = vec![0; length as usize];
    tcp.read_exact(&mut reply).await.unwrap();
    reply
}

fn now() -> KrbTime {
    KrbTime(sts_core::time::now_ms_f64() as i64 / 1000)
}

fn body(realm: &str, client: Option<&str>, service: &[&str]) -> KdcReqBody {
    KdcReqBody {
        kdc_options: vec![1],
        cname: client.map(|c| PrincipalName::new(1, &[c])),
        realm: realm.to_string(),
        sname: Some(PrincipalName::new(2, service)),
        from: None,
        till: KrbTime(now().0 + 3_600),
        rtime: None,
        nonce: 7,
        etypes: vec![AES256],
        addresses: None,
        enc_authorization_data: None,
        additional_tickets: None,
        raw: None,
    }
}

fn password_key(realm: &str, name: &str, password: &str) -> Vec<u8> {
    Enctype::by_id(AES256)
        .unwrap()
        .string_to_key(password, format!("{realm}{name}").as_bytes(), None)
        .unwrap()
}

fn seal(key: &[u8], usage: u32, plain: &[u8]) -> EncryptedData {
    let aes = Enctype::by_id(AES256).unwrap();
    let cipher = aes.encrypt(key, usage, plain, None).unwrap();
    EncryptedData::new(AES256, None, cipher)
}

fn open(key: &[u8], usage: u32, sealed: &EncryptedData) -> Vec<u8> {
    Enctype::by_id(sealed.etype)
        .unwrap()
        .decrypt(key, usage, &sealed.cipher)
        .unwrap()
}

fn as_req(realm: &str, who: &str, password: Option<&str>) -> Vec<u8> {
    let padata = password.map(|password| {
        let key = password_key(realm, who, password);
        let stamp = PaEncTsEnc::encode(now(), Some(1));
        let sealed = seal(&key, key_usage::AS_REQ_PA_ENC_TIMESTAMP, &stamp);
        PaData::new(2, sealed.encode())
    });
    KdcReq {
        pvno: 5,
        msg_type: 10,
        padata: padata.into_iter().collect(),
        req_body: body(realm, Some(who), &["krbtgt", realm]),
    }
    .encode()
    .unwrap()
}

/// A ticket and the key it is used with.
#[derive(Clone)]
struct Held {
    ticket: Ticket,
    key: EncryptionKey,
    realm: String,
    who: String,
}

fn tgt(realm: &str, who: &str, password: &str, reply: &[u8]) -> Held {
    let reply = KdcRep::read(reply)
        .unwrap_or_else(|_| panic!("{:?}", KrbError::read(reply)));
    let key = password_key(realm, who, password);
    let part = open(&key, key_usage::AS_REP_ENCPART, &reply.enc_part);
    let part = EncKdcRepPart::read(&part).unwrap();
    assert_eq!((part.nonce, reply.crealm.as_str()), (7, realm));
    assert_eq!(reply.cname.name, [who]);
    Held {
        ticket: reply.ticket,
        key: part.key,
        realm: realm.to_string(),
        who: who.to_string(),
    }
}

fn tgs_req(held: &Held, realm: &str, service: &[&str]) -> Vec<u8> {
    let aes = Enctype::by_id(AES256).unwrap();
    let mut asked = body(realm, None, service);
    let raw = asked.encode().unwrap();
    asked.raw = Some(raw.clone());
    let usage = key_usage::TGS_REQ_AUTH_CKSUM;
    let proof = Authenticator {
        vno: 5,
        crealm: held.realm.clone(),
        cname: PrincipalName::new(1, &[held.who.as_str()]),
        cksum: Some(Checksum {
            r#type: 16,
            checksum: aes.checksum(&held.key.key, usage, &raw).unwrap(),
        }),
        cusec: i64::from(random_bytes(1).unwrap()[0]),
        ctime: now(),
        subkey: None,
        seq_number: None,
        authorization_data: None,
    };
    let ap = ApReq {
        pvno: 5,
        msg_type: 14,
        ap_options: Vec::new(),
        ticket: held.ticket.clone(),
        authenticator: seal(
            &held.key.key,
            key_usage::TGS_REQ_AUTH,
            &proof.encode(),
        ),
    };
    KdcReq {
        pvno: 5,
        msg_type: 12,
        padata: vec![PaData::new(1, ap.encode().unwrap())],
        req_body: asked,
    }
    .encode()
    .unwrap()
}

/// The inside of a service ticket, opened as the service opens it.
fn served(reply: &[u8], key: &[u8]) -> EncTicketPart {
    let reply = KdcRep::read(reply)
        .unwrap_or_else(|_| panic!("{:?}", KrbError::read(reply)));
    let part = &reply.ticket.enc_part;
    EncTicketPart::read(&open(key, key_usage::KDC_REP_TICKET, part)).unwrap()
}

fn refused(reply: &[u8]) -> i64 {
    KrbError::read(reply).unwrap().error_code
}

async fn signed_in(at: SocketAddr, over: Over, realm: &str, who: &str) -> Held {
    let request = as_req(realm, who, Some(PEOPLE_PASSWORD));
    let reply = send(at, over, &request).await;
    tgt(realm, who, PEOPLE_PASSWORD, &reply)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_person_gets_a_service_ticket_over_both_transports() {
    // A reply with a PAC is larger than a datagram may be by default.
    let (stack, at) =
        start(json!({ "krb5": { "udpMaxReplyBytes": 65000 } })).await;
    let realm = "EXAMPLE.COM";
    for over in [Over::Tcp, Over::Udp] {
        let bare = send(at, over, &as_req(realm, "alice", None)).await;
        assert_eq!(refused(&bare), 25);
        let wrong = as_req(realm, "alice", Some("not it"));
        assert_eq!(refused(&send(at, over, &wrong).await), 24);
        let held = signed_in(at, over, realm, "alice").await;
        let service = ["HTTP", "web.example.com"];
        let reply = send(at, over, &tgs_req(&held, realm, &service)).await;
        let key = Enctype::by_id(AES256)
            .unwrap()
            .string_to_key(
                "service-account-password",
                b"EXAMPLE.COMHTTPweb",
                None,
            )
            .unwrap();
        let inside = served(&reply, &key);
        assert_eq!(inside.cname.name, ["alice"]);
        assert!(inside.authorization_data.is_some());
        let nowhere = ["HTTP", "elsewhere.invalid"];
        let reply = send(at, over, &tgs_req(&held, realm, &nowhere)).await;
        assert_eq!(refused(&reply), 7);
    }
    stack.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn who_may_not_be_delegated_gets_no_forwardable_ticket() {
    let (stack, at) = start(json!({})).await;
    let dn = "uid=guarded,ou=users,dc=example,dc=com";
    let attributes = [
        ("objectclass", "inetOrgPerson"),
        ("uid", "guarded"),
        ("cn", "Guarded"),
        ("sn", "Guarded"),
        ("stsnotdelegated", "TRUE"),
    ];
    let entry = StoredEntry {
        dn: dn.to_string(),
        attributes: attributes
            .map(|(name, value)| (name.to_string(), vec![value.to_string()]))
            .into_iter()
            .collect(),
        ..StoredEntry::default()
    };
    stack.directory.apply_entry("default", dn, Some(entry));
    for (who, forwardable) in [("alice", true), ("guarded", false)] {
        let request = as_req("EXAMPLE.COM", who, Some(PEOPLE_PASSWORD));
        let reply = send(at, Over::Tcp, &request).await;
        let sealed = KdcRep::read(&reply).unwrap().enc_part;
        let key = password_key("EXAMPLE.COM", who, PEOPLE_PASSWORD);
        let part = open(&key, key_usage::AS_REP_ENCPART, &sealed);
        let flags = EncKdcRepPart::read(&part).unwrap().flags;
        assert_eq!(flags.contains(&1), forwardable, "{who}: {flags:?}");
    }
    stack.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn each_realm_has_a_kdc_of_its_own_on_the_one_port() {
    let (stack, at) = start(json!({})).await;
    let unknown = as_req("ACME.EXAMPLE", "dana", Some(PEOPLE_PASSWORD));
    assert_eq!(refused(&send(at, Over::Tcp, &unknown).await), 68);
    acme(&stack);
    let here = signed_in(at, Over::Tcp, "EXAMPLE.COM", "alice").await;
    let there = signed_in(at, Over::Tcp, "ACME.EXAMPLE", "alice").await;
    let service = ["HTTP", "web.acme.example"];
    let own = tgs_req(&there, "ACME.EXAMPLE", &service);
    let reply = send(at, Over::Tcp, &own).await;
    assert!(KdcRep::read(&reply).is_ok(), "{:?}", KrbError::read(&reply));
    // One realm's ticket is nothing in the other.
    let crossed = tgs_req(&here, "ACME.EXAMPLE", &service);
    assert!(KrbError::read(&send(at, Over::Tcp, &crossed).await).is_ok());
    // And a realm that is gone is served no more.
    stack.lifecycle.remove("acme").unwrap();
    assert_eq!(refused(&send(at, Over::Tcp, &unknown).await), 68);
    stack.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn whatever_is_sent_is_answered_or_the_connection_closed() {
    let (stack, at) = start(json!({})).await;
    // The last begins as an AP-REQ does, which no KDC is asked.
    for (bytes, code) in [
        (&b"\x00"[..], 60),
        (&[0x6a, 0x84], 60),
        (b"GET / HTTP/1.1", 60),
        (b"not a kerberos message", 40),
    ] {
        assert_eq!(refused(&send(at, Over::Udp, bytes).await), code);
        assert_eq!(refused(&send(at, Over::Tcp, bytes).await), code);
    }
    assert_eq!(refused(&send(at, Over::Udp, b"").await), 60);
    // Half a request, cut anywhere.
    let whole = as_req("EXAMPLE.COM", "alice", None);
    for end in [1, whole.len() / 2, whole.len() - 1] {
        assert_eq!(refused(&send(at, Over::Udp, &whole[..end]).await), 60);
    }
    let closed = |bytes: Vec<u8>| async move {
        let mut tcp = TcpStream::connect(at).await.unwrap();
        // The far end may close before all of it is written.
        if tcp.write_all(&bytes).await.is_ok() {
            let mut rest = Vec::new();
            match tcp.read_to_end(&mut rest).await {
                Ok(_) => assert!(rest.is_empty()),
                Err(e) => {
                    assert_eq!(e.kind(), std::io::ErrorKind::ConnectionReset)
                }
            }
        }
    };
    closed(vec![0x80, 0, 0, 4, 1, 2, 3, 4]).await;
    // A length nothing may have, and more of it than is kept.
    closed(vec![0x01; 200_000]).await;
    // A message in pieces, and two in one.
    let mut tcp = TcpStream::connect(at).await.unwrap();
    tcp.set_nodelay(true).unwrap();
    let framed = kkdcp::tcp_frame(&whole);
    for piece in framed.chunks(40) {
        tcp.write_all(piece).await.unwrap();
        tokio::task::yield_now().await;
    }
    assert_eq!(refused(&read_frame(&mut tcp).await), 25);
    tcp.write_all(&[framed.clone(), framed].concat())
        .await
        .unwrap();
    assert_eq!(refused(&read_frame(&mut tcp).await), 25);
    assert_eq!(refused(&read_frame(&mut tcp).await), 25);
    stack.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reply_too_big_for_a_datagram_sends_the_client_to_tcp() {
    let (stack, at) =
        start(json!({ "krb5": { "udpMaxReplyBytes": 512 } })).await;
    let request = as_req("EXAMPLE.COM", "alice", Some(PEOPLE_PASSWORD));
    assert_eq!(refused(&send(at, Over::Udp, &request).await), 52);
    assert!(KdcRep::read(&send(at, Over::Tcp, &request).await).is_ok());
    stack.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn many_clients_at_once_are_each_answered_as_themselves() {
    let (stack, at) =
        start(json!({ "krb5": { "udpMaxReplyBytes": 65000 } })).await;
    acme(&stack);
    let mut clients = tokio::task::JoinSet::new();
    for n in 0..48 {
        // Two clients at a time for each person, in both realms.
        clients.spawn(async move {
            let over = [Over::Tcp, Over::Udp][n % 2];
            let (realm, host) = [
                ("EXAMPLE.COM", "app.example.com"),
                ("ACME.EXAMPLE", "app.acme.example"),
            ][n / 2 % 2];
            let who = format!("person{}", n / 4);
            let held = signed_in(at, over, realm, &who).await;
            let request = tgs_req(&held, realm, &["HTTP", host]);
            let reply = send(at, over, &request).await;
            let key = Enctype::by_id(AES256)
                .unwrap()
                .string_to_key(
                    "auto-service-password",
                    format!("{realm}HTTPapp").as_bytes(),
                    None,
                )
                .unwrap();
            let inside = served(&reply, &key);
            assert_eq!(inside.cname.name, [who.as_str()]);
            let pacs = find_pacs(&inside.authorization_data.unwrap());
            let pac = Pac::parse(&pacs[0].bytes).unwrap();
            (realm, pac.logon_info().unwrap().user_id, who)
        });
    }
    // Nobody was given anybody else's RID.
    let seen: HashSet<_> = clients.join_all().await.into_iter().collect();
    let rids: HashSet<_> = seen.iter().map(|(r, rid, _)| (r, rid)).collect();
    assert_eq!((seen.len(), rids.len()), (24, 24), "{seen:?}");
    stack.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_proxy_carries_the_same_messages() {
    let (stack, _) = start(json!({})).await;
    acme(&stack);
    let post = |path: &'static str, body: Vec<u8>| {
        let router = stack.router();
        async move {
            let request = Request::post(path).body(Body::from(body)).unwrap();
            let response = router.oneshot(request).await.unwrap();
            let status = response.status().as_u16();
            let kind = response.headers()["content-type"].clone();
            let body = axum::body::to_bytes(response.into_body(), 1 << 20);
            let kind = kind.to_str().unwrap().to_string();
            (status, kind, body.await.unwrap().to_vec())
        }
    };
    let request = as_req("ACME.EXAMPLE", "alice", Some(PEOPLE_PASSWORD));
    let wrapped = kkdcp::wrap_proxy_message(&request);
    for path in ["/KdcProxy", "/realm/acme/KdcProxy"] {
        let (status, kind, body) = post(path, wrapped.clone()).await;
        assert_eq!((status, kind.as_str()), (200, "application/kerberos"));
        let reply = kkdcp::unwrap_proxy_message(&body).unwrap();
        tgt("ACME.EXAMPLE", "alice", PEOPLE_PASSWORD, &reply);
    }
    // A realm's own address serves its own names only.
    let other = as_req("EXAMPLE.COM", "alice", Some(PEOPLE_PASSWORD));
    let other = kkdcp::wrap_proxy_message(&other);
    let (status, _, body) = post("/realm/acme/KdcProxy", other).await;
    let reply = kkdcp::unwrap_proxy_message(&body).unwrap();
    assert_eq!((status, refused(&reply)), (200, 68));
    let (status, _, body) = post("/KdcProxy", Vec::new()).await;
    assert_eq!(status, 400);
    assert_eq!(body, b"a KDC-PROXY-MESSAGE is required");
    assert_eq!(post("/KdcProxy", b"nothing".to_vec()).await.0, 400);
    stack.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_port_already_taken_is_recorded_and_the_service_goes_on() {
    let (stack, at) = start(json!({})).await;
    let (second, _) = start_at(json!({}), at.port()).await;
    let get = Request::get("/oauth2/token").body(Body::empty()).unwrap();
    assert_eq!(second.router().oneshot(get).await.unwrap().status(), 404);
    second.stop().await;
    signed_in(at, Over::Tcp, "EXAMPLE.COM", "alice").await;
    // Stopped, it lets the port go.
    stack.stop().await;
    let (third, at) = start_at(json!({}), at.port()).await;
    for over in [Over::Tcp, Over::Udp] {
        let bare = as_req("EXAMPLE.COM", "alice", None);
        assert_eq!(refused(&send(at, over, &bare).await), 25);
    }
    third.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn encryption_types_nobody_performs_stop_the_start() {
    let settings = Settings::new(
        json!({
            "persistence": { "mode": "memory" },
            "krb5": { "enctypes": ["18", "3"] },
        }),
        HashMap::new(),
    );
    let why = Stack::build(Arc::new(settings)).err().unwrap();
    assert!(why.contains("NOT STARTING"), "{why}");
}

/// `Authorization: Negotiate` for a service, from somebody signed in.
async fn negotiate(
    at: SocketAddr,
    held: &Held,
    realm: &str,
    host: &str,
) -> (String, EncryptionKey) {
    use base64::Engine as _;
    let request = tgs_req(held, realm, &["HTTP", host]);
    let reply = send(at, Over::Tcp, &request).await;
    let reply = KdcRep::read(&reply)
        .unwrap_or_else(|_| panic!("{:?}", KrbError::read(&reply)));
    let part = open(&held.key.key, 8, &reply.enc_part);
    let session = EncKdcRepPart::read(&part).unwrap().key;
    let flags = gss::build_gss_checksum(&gss::GssChecksumOptions {
        flags: vec![2, 16, 32],
        ..gss::GssChecksumOptions::default()
    });
    let proof = Authenticator {
        vno: 5,
        crealm: held.realm.clone(),
        cname: PrincipalName::new(1, &[held.who.as_str()]),
        cksum: Some(Checksum {
            r#type: gss::CHECKSUM_TYPE_GSS,
            checksum: flags.unwrap(),
        }),
        cusec: i64::from(random_bytes(1).unwrap()[0]),
        ctime: now(),
        subkey: None,
        seq_number: None,
        authorization_data: None,
    };
    let ap = ApReq {
        pvno: 5,
        msg_type: 14,
        ap_options: vec![2],
        ticket: reply.ticket,
        authenticator: seal(
            &session.key,
            key_usage::AP_REQ_AUTH,
            &proof.encode(),
        ),
    };
    let token = gss::encode_initial_context_token(
        gss::TOK_ID_AP_REQ,
        &ap.encode().unwrap(),
    );
    let token = encode_neg_token_init(None, Some(&token), None).unwrap();
    let token = base64::engine::general_purpose::STANDARD.encode(token.token);
    (format!("Negotiate {token}"), session)
}

/// An answer of the door: its status, its headers and its page.
struct Said {
    status: u16,
    headers: axum::http::HeaderMap,
    body: String,
}

impl Said {
    fn header(&self, name: &str) -> &str {
        self.headers.get(name).map_or("", |v| v.to_str().unwrap())
    }

    /// The facts the page's script is given.
    fn view(&self) -> Json {
        let at = "data-sts-state=\"";
        let from = self.body.find(at);
        let from = from.unwrap_or_else(|| panic!("{}", self.body)) + at.len();
        let state = self.body[from..].split('"').next().unwrap();
        let state = state.replace("&quot;", "\"").replace("&#39;", "'");
        let state: Json = serde_json::from_str(&state).unwrap();
        state["view"].clone()
    }

    /// Whether the service proved itself with the session's key.
    fn proved(&self, session: &EncryptionKey) -> bool {
        use base64::Engine as _;
        let sent = self.header("www-authenticate");
        let sent = sent.strip_prefix("Negotiate ").unwrap();
        let sent = base64::engine::general_purpose::STANDARD.decode(sent);
        let token = decode_negotiation_token(&sent.unwrap()).unwrap();
        let NegotiationToken::Resp(resp) = token else {
            panic!("not a NegTokenResp")
        };
        let Some(token) = resp.response_token else {
            return false;
        };
        let token = gss::decode_initial_context_token(&token).unwrap();
        let rep = sts_kerberos::messages::ApRep::read(&token.inner).unwrap();
        !open(&session.key, key_usage::AP_REP_ENCPART, &rep.enc_part).is_empty()
    }
}

async fn asked(
    router: axum::Router,
    path: &str,
    headers: &[(&str, &str)],
) -> Said {
    let mut request = Request::get(path).header("host", "sts.test");
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let request = request.body(Body::empty()).unwrap();
    let response = router.oneshot(request).await.unwrap();
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    let body = axum::body::to_bytes(response.into_body(), 1 << 20);
    let body = String::from_utf8(body.await.unwrap().to_vec()).unwrap();
    Said {
        status,
        headers,
        body,
    }
}

const DOOR: &str = "/authn/spnego";

#[tokio::test(flavor = "multi_thread")]
async fn a_ticket_signs_a_browser_in_once() {
    let (stack, at) = start(json!({})).await;
    let first = asked(stack.router(), DOOR, &[]).await;
    assert_eq!(first.status, 401);
    assert_eq!(first.header("www-authenticate"), "Negotiate");
    assert_eq!(
        first.header("x-krb5-service-principal"),
        "HTTP/web.example.com@EXAMPLE.COM"
    );
    assert_eq!(first.view()["kind"], "challenge");

    let held = signed_in(at, Over::Tcp, "EXAMPLE.COM", "alice").await;
    let (token, session) =
        negotiate(at, &held, "EXAMPLE.COM", "web.example.com").await;
    let sent = [("authorization", token.as_str())];
    // Whoever is first with it, and nobody else, however many ask at once.
    let mut all = tokio::task::JoinSet::new();
    for _ in 0..8 {
        let (router, token) = (stack.router(), token.clone());
        all.spawn(async move {
            asked(router, DOOR, &[("authorization", &token)]).await
        });
    }
    let all = all.join_all().await;
    let (inside, turned): (Vec<_>, Vec<_>) =
        all.iter().partition(|said| said.status == 200);
    assert_eq!((inside.len(), turned.len()), (1, 7));
    let inside = inside[0];
    assert!(inside.proved(&session));
    assert_eq!(inside.header("cache-control"), "no-store");
    let view = inside.view();
    assert_eq!(view["kind"], "signed-in");
    assert_eq!(view["username"], "alice");
    assert_eq!(view["amr"], json!(["pwd"]));
    let cookie = inside.header("set-cookie").split(';').next().unwrap();
    assert!(cookie.contains("sts_session="), "{cookie}");
    for said in turned {
        assert_eq!(said.status, 401);
        assert!(said.body.contains("not a replay"), "{}", said.body);
        assert!(!said.header("set-cookie").contains("sts_session="));
    }
    assert_eq!(asked(stack.router(), DOOR, &sent).await.status, 401);

    // What the test control withholds is the proof and the session.
    let (token, _) =
        negotiate(at, &held, "EXAMPLE.COM", "web.example.com").await;
    let sent = [("authorization", token.as_str())];
    let quiet = asked(stack.router(), "/authn/spnego?mutual=off", &sent).await;
    assert_eq!(
        (quiet.status, quiet.view()["kind"].as_str()),
        (200, Some("withheld"))
    );
    assert!(!quiet.header("set-cookie").contains("sts_session="));
    stack.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_ticket_signs_in_to_the_realm_it_is_presented_in() {
    let (stack, at) = start(json!({})).await;
    acme(&stack);
    let there = signed_in(at, Over::Tcp, "ACME.EXAMPLE", "dana").await;
    let host = "web.acme.example";
    let own = "/realm/acme/authn/spnego";
    let (token, _) = negotiate(at, &there, "ACME.EXAMPLE", host).await;
    let sent = [("authorization", token.as_str())];
    let said = asked(stack.router(), own, &sent).await;
    assert_eq!(
        (said.status, said.view()["username"].clone()),
        (200, json!("dana"))
    );
    // The same acceptor keeps one cache, whichever address is used.
    assert_eq!(asked(stack.router(), DOOR, &sent).await.status, 401);
    // The plain address finds the realm a ticket is for.
    let (token, session) = negotiate(at, &there, "ACME.EXAMPLE", host).await;
    let sent = [("authorization", token.as_str())];
    let said = asked(stack.router(), DOOR, &sent).await;
    assert!(said.proved(&session), "{}", said.body);
    // Another realm's ticket is nothing at a realm's own address.
    let here = signed_in(at, Over::Tcp, "EXAMPLE.COM", "alice").await;
    let (token, _) =
        negotiate(at, &here, "EXAMPLE.COM", "web.example.com").await;
    let sent = [("authorization", token.as_str())];
    let said = asked(stack.router(), own, &sent).await;
    assert_eq!(said.status, 401);
    stack.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sign_in_that_was_waiting_goes_on() {
    let (stack, at) = start(json!({})).await;
    let held = signed_in(at, Over::Tcp, "EXAMPLE.COM", "alice").await;
    let pending = &stack.signin.signin.stores.pending;
    let expires = sts_core::time::now_ms_f64() + 60_000.0;
    pending.set(
        "waiting-here",
        json!({
            "id": "waiting-here", "protocol": "OAuth 2.0",
            "application": "a <client>", "expires": expires,
            "returnTo": "/oauth2/authorize?client_id=x",
        }),
    );
    let path = "/authn/spnego?authn=waiting-here";
    let wrong = [("authorization", "Negotiate YQ==")];
    let refused = asked(stack.router(), path, &wrong).await;
    assert_eq!(refused.status, 401);
    assert!(refused.body.contains("authn=waiting-here"));
    assert!(refused.body.contains("a &lt;client&gt;"));
    let (token, _) =
        negotiate(at, &held, "EXAMPLE.COM", "web.example.com").await;
    let sent = [("authorization", token.as_str())];
    let said = asked(stack.router(), path, &sent).await;
    // As the session this ticket started.
    let back = "/oauth2/authorize?client_id=x&sts_account=";
    assert_eq!(said.status, 303);
    assert!(
        said.header("location").starts_with(back),
        "{:?}",
        said.headers
    );
    assert!(said.header("set-cookie").contains("sts_session="));
    assert!(!stack.signin.signin.stores.pending.has("waiting-here"));
    stack.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_door_that_is_closed_says_so() {
    let (stack, _) =
        start(json!({ "krb5": { "spnegoAuthentication": false } })).await;
    let said = asked(stack.router(), DOOR, &[]).await;
    assert_eq!(
        (said.status, said.view()["kind"].clone()),
        (403, json!("off"))
    );
    assert_eq!(said.header("www-authenticate"), "");
    stack.stop().await;
}
