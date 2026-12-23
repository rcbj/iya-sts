// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE gRPC LISTENERS, driven by the generated clients over real sockets:
//! the ports are on the loopback and the Unix sockets in a directory of the
//! test's own.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::time::Duration;

use hyper::client::conn::http2;
use hyper_util::rt::{TokioExecutor, TokioIo};
use openssl::ssl::{Ssl, SslContext, SslMethod, SslVerifyMode};
use prost::Message;
use serde_json::{json, Value as Json};
use sts_pki::listener::{ListenerCertificate, Provenance};
use sts_spiffe::proto::broker as brokers;
use sts_spiffe::proto::spire::api::server as spire;
use sts_spiffe::proto::spire::api::types;
use sts_spiffe::proto::workload as wire;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpStream, UnixStream};
use tokio_openssl::SslStream;
use tonic::{Code, Request, Status};

use super::route_tests::{asked_with, realm, started_with, Store};
use crate::stack::Stack;

use brokers::api_client::ApiClient;
use spire::agent::v1 as agents;
use spire::agent::v1::agent_client::AgentClient;
use spire::bundle::v1 as bundles;
use spire::bundle::v1::bundle_client::BundleClient;
use spire::debug::v1::debug_client::DebugClient;
use spire::entry::v1 as entries;
use spire::entry::v1::entry_client::EntryClient;
use spire::svid::v1 as svids;
use spire::svid::v1::svid_client::SvidClient;
use spire::trustdomain::v1 as domains;
use spire::trustdomain::v1::trust_domain_client::TrustDomainClient;
use wire::spiffe_workload_api_client::SpiffeWorkloadApiClient;

type Answering = Pin<
    Box<
        dyn Future<
                Output = Result<
                    hyper::Response<hyper::body::Incoming>,
                    hyper::Error,
                >,
            > + Send,
    >,
>;

/// One HTTP/2 connection, gone when its last clone is dropped.
#[derive(Clone)]
pub(super) struct Channel(http2::SendRequest<tonic::body::Body>);

impl tower::Service<hyper::Request<tonic::body::Body>> for Channel {
    type Response = hyper::Response<hyper::body::Incoming>;
    type Error = hyper::Error;
    type Future = Answering;
    fn poll_ready(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), hyper::Error>> {
        self.0.poll_ready(cx)
    }
    fn call(
        &mut self,
        request: hyper::Request<tonic::body::Body>,
    ) -> Answering {
        Box::pin(self.0.send_request(request))
    }
}

async fn over<S>(stream: S) -> Channel
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (send, connection) =
        http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
            .await
            .unwrap();
    tokio::spawn(connection);
    Channel(send)
}

/// Tries until the listener is there: it is bound by a task of its own.
macro_rules! soon {
    ($connect:expr) => {{
        let trying = async {
            loop {
                match $connect.await {
                    Ok(stream) => break stream,
                    Err(_) => tokio::task::yield_now().await,
                }
            }
        };
        let limit = Duration::from_secs(20);
        let there = tokio::time::timeout(limit, trying).await;
        there.expect("nothing listens")
    }};
}

async fn unix(path: &Path) -> Channel {
    over(soon!(UnixStream::connect(path))).await
}

async fn plain(port: u16) -> Channel {
    over(soon!(TcpStream::connect(("127.0.0.1", port)))).await
}

/// An SVID and its key, as a client presents them.
#[derive(Clone)]
pub(super) struct Identity(pub(super) ListenerCertificate);

impl Identity {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn new(chain_der: &[Vec<u8>], key_pem: String) -> Identity {
        let pem =
            |der: &Vec<u8>| sts_pki::x509::keys::der_to_pem(der, "CERTIFICATE");
        Identity(ListenerCertificate {
            algorithm: "supplied".into(),
            private_key_pem: key_pem,
            cert_pem: pem(&chain_der[0]),
            chain_pem: chain_der[1..].iter().map(pem).collect(),
            anchor_pem: None,
            provenance: Provenance::Issued,
            not_before: chrono::Utc::now(),
            not_after: chrono::Utc::now(),
            fingerprint256: String::new(),
        })
    }

    /// From the Workload API's answer: concatenated DER, and PKCS#8.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn of(svid: &wire::X509svid) -> Identity {
        let mut rest = &svid.x509_svid[..];
        let mut chain = Vec::new();
        while !rest.is_empty() {
            // SEQUENCE with a two-byte length, as every certificate here.
            assert_eq!(rest[..2], [0x30, 0x82]);
            let size = 4 + usize::from(rest[2]) * 256 + usize::from(rest[3]);
            chain.push(rest[..size].to_vec());
            rest = &rest[size..];
        }
        let key = &svid.x509_svid_key;
        let key = sts_pki::x509::keys::der_to_pem(key, "PRIVATE KEY");
        Identity::new(&chain, key)
    }
}

/// The TLS of a client, and the names the server's certificate carries.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) async fn tls(port: u16, identity: Option<&Identity>) -> Channel {
    let mut b = SslContext::builder(SslMethod::tls_client()).unwrap();
    b.set_verify(SslVerifyMode::NONE);
    b.set_alpn_protos(b"\x02h2").unwrap();
    if let Some(Identity(held)) = identity {
        let opened = held.open().unwrap();
        b.set_certificate(&opened.leaf).unwrap();
        b.set_private_key(&opened.key).unwrap();
        for one in opened.chain {
            b.add_extra_chain_cert(one).unwrap();
        }
    }
    let stream = soon!(TcpStream::connect(("127.0.0.1", port)));
    let ssl = Ssl::new(&b.build()).unwrap();
    let mut stream = SslStream::new(ssl, stream).unwrap();
    Pin::new(&mut stream).connect().await.unwrap();
    over(stream).await
}

macro_rules! client {
    ($of:ident, $channel:expr) => {
        $of::with_origin($channel, "http://localhost".parse().unwrap())
    };
}
pub(super) use client;

/// A Workload API call, with the header the specification asks for.
fn asking<T>(message: T) -> Request<T> {
    let mut request = Request::new(message);
    let on = "true".parse().unwrap();
    request.metadata_mut().insert("workload.spiffe.io", on);
    request
}

#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn from_broker<T>(message: T) -> Request<T> {
    let mut request = Request::new(message);
    let on = "true".parse().unwrap();
    request.metadata_mut().insert("broker.spiffe.io", on);
    request
}

/// A port nothing holds, given once in this process and from under the
/// kernel's own range: one the kernel chose could be another test's by the
/// time it is bound.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn free_port() -> u16 {
    use std::sync::atomic::{AtomicU32, Ordering};
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let first = std::process::id() % 200 * 50;
    loop {
        let at = first + NEXT.fetch_add(1, Ordering::Relaxed);
        let port = u16::try_from(20_000 + at % 12_000).unwrap();
        if std::net::TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
}

/// A directory of the test's own, gone with it.
pub(super) struct Place(PathBuf);

impl Place {
    fn new(name: &str) -> Place {
        let id = std::process::id();
        let at = std::env::temp_dir().join(format!("sts-spiffe-{id}-{name}"));
        std::fs::create_dir_all(&at).unwrap();
        Place(at)
    }
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn at(&self, name: &str) -> PathBuf {
        self.0.join(name).join("api.sock")
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        if let Err(e) = std::fs::remove_dir_all(&self.0) {
            eprintln!("{}: {e}", self.0.display());
        }
    }
}

/// A service that listens: the Workload API on a socket and a port, the
/// Server API on both too.
pub(super) struct Service {
    pub(super) stack: Stack,
    pub(super) place: Place,
    workload_port: u16,
    pub(super) server_port: u16,
}

impl Service {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn new(units: bool, name: &str, own: Json) -> Service {
        let place = Place::new(&format!("{name}-{units}"));
        let (workload_port, server_port) = (free_port(), free_port());
        let mut spiffe = json!({
            "trustDomain": "one.example", "grpcHost": "127.0.0.1",
            "workloadSocket": place.at("workload"),
            "workloadPort": workload_port,
            "serverSocketEnabled": true,
            "serverSocket": place.at("server"),
            "serverPort": server_port,
        });
        for (key, value) in own.as_object().unwrap() {
            spiffe[key] = value.clone();
        }
        let stack = started_with(units, spiffe).await;
        for one in stack.families.listeners() {
            one.listen("127.0.0.1").unwrap();
        }
        Service {
            stack,
            place,
            workload_port,
            server_port,
        }
    }

    async fn workload(&self) -> SpiffeWorkloadApiClient<Channel> {
        let channel = unix(&self.place.at("workload")).await;
        client!(SpiffeWorkloadApiClient, channel)
    }

    /// This server's own operator, on its private socket.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn local(&self) -> Channel {
        unix(&self.place.at("server")).await
    }

    /// Registers a workload of the Unix socket.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn register(
        &self,
        path: &str,
        more: types::Entry,
    ) -> String {
        let id = |path: &str| {
            Some(types::Spiffeid {
                trust_domain: "one.example".into(),
                path: path.into(),
            })
        };
        let entry = types::Entry {
            spiffe_id: id(path),
            parent_id: more.parent_id.clone().or(id("/spire/server")),
            selectors: if more.selectors.is_empty() {
                vec![types::Selector {
                    r#type: "transport".into(),
                    value: "uds".into(),
                }]
            } else {
                more.selectors.clone()
            },
            ..more
        };
        let made = client!(EntryClient, self.local().await)
            .batch_create_entry(entries::BatchCreateEntryRequest {
                entries: vec![entry],
                output_mask: None,
            })
            .await
            .unwrap()
            .into_inner();
        let one = made.results.into_iter().next().unwrap();
        assert_eq!(one.status.unwrap().code, 0);
        one.entry.unwrap().id
    }

    /// The SVID the Workload API gives for one SPIFFE ID.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn svid(&self, path: &str) -> wire::X509svid {
        let mut stream = self
            .workload()
            .await
            .fetch_x509svid(asking(wire::X509svidRequest {}))
            .await
            .unwrap()
            .into_inner();
        let answer = stream.message().await.unwrap().unwrap();
        let id = format!("spiffe://one.example{path}");
        let mut all = answer.svids.into_iter();
        all.rfind(|s| s.spiffe_id == id).unwrap()
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn stop(self) {
        self.stack.stop().await;
    }
}

#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn request_for(path: Option<&str>) -> (Vec<u8>, String) {
    let (private, public) = sts_crypto::pkcs7::generate_rsa(2048).unwrap();
    let mut spec = json!({
        "subject": "O=SPIRE,C=US",
        "publicKeyPem": public, "privateKeyPem": private,
    });
    if let Some(path) = path {
        let id = format!("spiffe://one.example{path}");
        spec["subjectAltName"] = json!([{ "kind": "uri", "value": id }]);
    }
    let made = sts_pki::x509::issue::certification_request(&spec).unwrap();
    (made.der, private)
}

#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn refused<T>(answer: Result<T, Status>) -> Status {
    match answer {
        Ok(_) => panic!("it was answered"),
        Err(status) => status,
    }
}

async fn a_workload_is_given_its_svids_and_the_bundles(units: bool) {
    let service = Service::new(units, "workload", json!({})).await;
    service.register("/web", types::Entry::default()).await;
    let svid = service.svid("/web").await;
    assert!(!svid.bundle.is_empty());
    // What it presents is what it was given: the Server API knows it.
    let mut api = client!(
        EntryClient,
        tls(service.server_port, Some(&Identity::of(&svid))).await
    );
    let status = refused(
        api.count_entries(entries::CountEntriesRequest::default())
            .await,
    );
    assert_eq!(status.code(), Code::PermissionDenied);
    assert!(status
        .message()
        .contains("spiffe://one.example/web over TCP"));

    let mut workload = service.workload().await;
    let jwt = workload
        .fetch_jwtsvid(asking(wire::JwtsvidRequest {
            audience: vec!["shop".into()],
            spiffe_id: "spiffe://one.example/web".into(),
        }))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(jwt.svids.len(), 1);
    let check = |token: String, audience: &str| {
        asking(wire::ValidateJwtsvidRequest {
            audience: audience.into(),
            svid: token,
        })
    };
    let token = jwt.svids[0].svid.clone();
    let held = workload
        .validate_jwtsvid(check(token.clone(), "shop"))
        .await;
    assert_eq!(
        held.unwrap().into_inner().spiffe_id,
        "spiffe://one.example/web"
    );
    let status = refused(workload.validate_jwtsvid(check(token, "bank")).await);
    assert_eq!(status.code(), Code::InvalidArgument);

    let mut stream = workload
        .fetch_x509_bundles(asking(wire::X509BundlesRequest {}))
        .await
        .unwrap()
        .into_inner();
    let first = stream.message().await.unwrap().unwrap();
    assert_eq!(first.bundles["spiffe://one.example"], svid.bundle);
    let mut stream = workload
        .fetch_jwt_bundles(asking(wire::JwtBundlesRequest {}))
        .await
        .unwrap()
        .into_inner();
    let first = stream.message().await.unwrap().unwrap();
    let keys: Json =
        serde_json::from_slice(&first.bundles["spiffe://one.example"]).unwrap();
    assert_eq!(keys["keys"].as_array().unwrap().len(), 1);
    service.stop().await;
}

async fn a_malformed_workload_call_is_refused_and_served_no_worse_after(
    units: bool,
) {
    let service = Service::new(units, "malformed", json!({})).await;
    service.register("/web", types::Entry::default()).await;
    let mut api = service.workload().await;
    let status = refused(api.fetch_x509svid(wire::X509svidRequest {}).await);
    assert_eq!(status.code(), Code::InvalidArgument);
    assert!(status.message().contains("workload.spiffe.io: true"));
    let ask = |audience: &str, id: &str| {
        asking(wire::JwtsvidRequest {
            audience: vec![audience.into()],
            spiffe_id: id.into(),
        })
    };
    for request in [ask(" ", ""), ask("a", "https://one.example/web")] {
        let status = refused(api.fetch_jwtsvid(request).await);
        assert_eq!(status.code(), Code::InvalidArgument, "{status}");
    }
    let status = refused(
        api.fetch_jwtsvid(ask("a", "spiffe://one.example/nobody"))
            .await,
    );
    assert_eq!(status.code(), Code::PermissionDenied);
    let status = refused(api.fetch_witsvid(asking(Default::default())).await);
    assert_eq!(status.code(), Code::Unimplemented);
    let status =
        refused(api.fetch_jwtsvid(ask(&"a".repeat(5 << 20), "")).await);
    assert_eq!(status.code(), Code::ResourceExhausted, "{status}");

    // A stream is cut off at the client's deadline.
    let mut request = asking(wire::JwtBundlesRequest {});
    request.set_timeout(Duration::from_secs(2));
    let answer = api.fetch_jwt_bundles(request).await.unwrap();
    let mut stream = answer.into_inner();
    assert!(stream.message().await.unwrap().is_some());
    let late = tokio::time::timeout(Duration::from_secs(20), stream.message());
    let late = refused(late.await.unwrap());
    assert_eq!(late.code(), Code::DeadlineExceeded);
    assert_eq!(late.message(), "Deadline exceeded");

    // Not gRPC, a method nobody serves, bytes that are no message, and a
    // deadline that is none.
    let Channel(mut raw) = unix(&service.place.at("workload")).await;
    let mut post = |path: &str, kind: &str, timeout: &str, body: Vec<u8>| {
        let mut request =
            hyper::Request::post(format!("http://localhost{path}"))
                .header("content-type", kind)
                .header("workload.spiffe.io", "true");
        if !timeout.is_empty() {
            request = request.header("grpc-timeout", timeout);
        }
        let body = tonic::body::Body::new(axum::body::Body::from(body));
        raw.send_request(request.body(body).unwrap())
    };
    const FETCH: &str = "/SpiffeWorkloadAPI/FetchJWTSVID";
    let answer = post(FETCH, "text/plain", "", vec![]).await.unwrap();
    assert_eq!(answer.status().as_u16(), 415);
    let status = |answer: hyper::Response<hyper::body::Incoming>| {
        Status::from_header_map(answer.headers()).unwrap()
    };
    let grpc = "application/grpc";
    let none = status(post("/Nothing/Here", grpc, "", vec![]).await.unwrap());
    assert_eq!(none.code(), Code::Unimplemented);
    assert_eq!(
        none.message(),
        "The server does not implement the method /Nothing/Here"
    );
    let junk = vec![0, 0, 0, 0, 3, 0xff, 0xff, 0xff];
    let junk = status(post(FETCH, grpc, "", junk).await.unwrap());
    assert_eq!(junk.code(), Code::Internal, "{junk}");
    let odd = post(FETCH, grpc, "soon", vec![0, 0, 0, 0, 0])
        .await
        .unwrap();
    assert_eq!(status(odd).code(), Code::Internal);

    // Bytes that are no HTTP/2 end that connection alone.
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let at = service.place.at("workload");
    let mut stream = UnixStream::connect(at).await.unwrap();
    stream.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
    let mut rest = Vec::new();
    let ended = stream.read_to_end(&mut rest);
    let ended = tokio::time::timeout(Duration::from_secs(10), ended).await;
    drop(ended.expect("the connection ends"));
    service.svid("/web").await;
    service.stop().await;
}

async fn an_svid_is_sent_again_before_it_expires_until_the_client_leaves(
    units: bool,
) {
    let service = Service::new(units, "rotation", json!({})).await;
    let short = types::Entry {
        x509_svid_ttl: 2,
        ..types::Entry::default()
    };
    service.register("/short", short).await;
    let mut api = service.workload().await;
    let mut stream = api
        .fetch_x509svid(asking(wire::X509svidRequest {}))
        .await
        .unwrap()
        .into_inner();
    let first = stream.message().await.unwrap().unwrap();
    let again = tokio::time::timeout(Duration::from_secs(20), stream.message());
    let second = again.await.unwrap().unwrap().unwrap();
    assert_ne!(first.svids[0].x509_svid, second.svids[0].x509_svid);
    drop((stream, api));
    let issued = || {
        let rows = service.stack.audit.list();
        rows.iter()
            .filter(|r| r.action == "spiffe.svid.issue")
            .count()
    };
    // One that was being made as the client left may still be recorded.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let then = issued();
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(issued(), then, "nobody is there and SVIDs are still made");
    service.svid("/short").await;
    service.stop().await;
}

async fn the_server_api_answers_an_administrators_svid_and_no_other(
    units: bool,
) {
    let own = json!({ "adminIds": "spiffe://one.example/admin" });
    let service = Service::new(units, "server", own).await;
    service.register("/admin", types::Entry::default()).await;
    let admin = Identity::of(&service.svid("/admin").await);
    let port = service.server_port;
    let mut api = client!(EntryClient, tls(port, Some(&admin)).await);
    let ask = entries::CountEntriesRequest::default;
    let counted = api.count_entries(ask()).await.unwrap().into_inner().count;
    assert!(counted >= 1);

    // None at all: only what anybody may ask.
    let nobody = tls(port, None).await;
    let status = refused(
        client!(EntryClient, nobody.clone())
            .count_entries(ask())
            .await,
    );
    assert_eq!(status.code(), Code::Unauthenticated);
    let own = client!(BundleClient, nobody)
        .get_bundle(bundles::GetBundleRequest { output_mask: None })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(own.trust_domain, "one.example");
    assert_eq!(
        (own.x509_authorities.len(), own.jwt_authorities.len()),
        (1, 1)
    );

    // The same name from another service's authority.
    let other = Service::new(units, "other", json!({})).await;
    other.register("/admin", types::Entry::default()).await;
    let wrong = Identity::of(&other.svid("/admin").await);
    let mut api = client!(EntryClient, tls(port, Some(&wrong)).await);
    let status = refused(api.count_entries(ask()).await);
    assert_eq!(status.code(), Code::PermissionDenied);
    assert!(
        status
            .message()
            .contains("No X.509 authority this service holds"),
        "{status}"
    );
    // The plain port of the Workload API is not the Server API's.
    let there = plain(service.workload_port).await;
    let status =
        refused(client!(EntryClient, there).count_entries(ask()).await);
    assert_eq!(status.code(), Code::Unimplemented);

    let rows = service.stack.audit.list();
    let refusals: Vec<_> = rows
        .iter()
        .filter(|r| r.action == "spiffe.call.refuse")
        .collect();
    // Nobody's once, and the foreign one's twice: its authority may have
    // been another node's, so it was asked about again after a catch-up.
    assert_eq!(refusals.len(), 3);
    other.stop().await;
    service.stop().await;
}

/// `AttestAgent` with a join token, over the open port.
async fn attested(
    port: u16,
    token: String,
    csr: Vec<u8>,
) -> Result<agents::AttestAgentResponse, Status> {
    let step = agents::attest_agent_request::Step::Params(
        agents::attest_agent_request::Params {
            data: Some(types::AttestationData {
                r#type: "join_token".into(),
                payload: token.into_bytes(),
            }),
            params: Some(agents::AgentX509svidParams { csr }),
        },
    );
    let ask = agents::AttestAgentRequest { step: Some(step) };
    let mut api = client!(AgentClient, tls(port, None).await);
    let asked = futures_util::stream::iter([ask]);
    let mut answers = api.attest_agent(asked).await?.into_inner();
    Ok(answers.message().await?.expect("an answer"))
}

/// A token, an agent that spends it, and what that agent may do.
async fn an_agent_attests_with_a_join_token_and_serves_its_workloads(
    units: bool,
) {
    let service = Service::new(units, "agent", json!({})).await;
    let mut local = client!(AgentClient, service.local().await);
    let token = local
        .create_join_token(agents::CreateJoinTokenRequest {
            ttl: 600,
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner()
        .value;
    let port = service.server_port;
    let attest = |payload, csr| attested(port, payload, csr);
    let (csr, key) = request_for(None);
    let answer = attest(token.clone(), csr.clone()).await.unwrap();
    let Some(agents::attest_agent_response::Step::Result(done)) = answer.step
    else {
        panic!("a result");
    };
    let svid = done.svid.unwrap();
    let id = svid.id.clone().unwrap();
    // An agent is named by its token's digest: an id is no secret.
    assert!(id.path.starts_with("/spire/agent/join_token/"));
    assert!(!id.path.contains(&token));
    let status = refused(attest(token, csr.clone()).await);
    assert_ne!(status.code(), Code::Ok, "a token is spent once");
    let status = refused(attest(String::new(), Vec::new()).await);
    assert_eq!(status.code(), Code::InvalidArgument);

    let beneath = types::Entry {
        parent_id: Some(id.clone()),
        ..types::Entry::default()
    };
    let mine = service.register("/mine", beneath).await;
    let foreign = service.register("/foreign", types::Entry::default()).await;
    let agent = Identity::new(&svid.cert_chain, key);
    let channel = tls(port, Some(&agent)).await;
    let listed = client!(EntryClient, channel.clone())
        .get_authorized_entries(entries::GetAuthorizedEntriesRequest {
            output_mask: None,
        })
        .await
        .unwrap()
        .into_inner();
    let ids: Vec<_> = listed.entries.iter().map(|e| e.id.clone()).collect();
    assert_eq!(ids, std::slice::from_ref(&mine));
    let mut synced = client!(EntryClient, channel.clone())
        .sync_authorized_entries(futures_util::stream::iter([
            entries::SyncAuthorizedEntriesRequest {
                ids: vec![mine.clone()],
                output_mask: None,
            },
        ]))
        .await
        .unwrap()
        .into_inner();
    let first = synced.message().await.unwrap().unwrap();
    assert_eq!((first.entry_revisions.len(), first.entries.len()), (1, 0));
    assert!(synced.message().await.unwrap().is_none());

    let params = |entry_id: &str, csr: &[u8]| svids::NewX509svidParams {
        entry_id: entry_id.into(),
        csr: csr.to_vec(),
    };
    let made = client!(SvidClient, channel.clone())
        .batch_new_x509svid(svids::BatchNewX509svidRequest {
            params: vec![
                params(&mine, &csr),
                params(&foreign, &csr),
                params("nothing", &csr),
                params(&mine, b"junk"),
            ],
        })
        .await
        .unwrap()
        .into_inner();
    let codes: Vec<i32> = made
        .results
        .iter()
        .map(|r| r.status.as_ref().unwrap().code)
        .collect();
    assert_eq!(codes, [0, 7, 5, 3]);
    let renewed = client!(AgentClient, channel.clone())
        .renew_agent(agents::RenewAgentRequest {
            params: Some(agents::AgentX509svidParams { csr: csr.clone() }),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(renewed.svid.unwrap().id, Some(id.clone()));

    // Banned: on the connection it already has.
    local
        .ban_agent(agents::BanAgentRequest { id: Some(id) })
        .await
        .unwrap();
    let status = refused(
        client!(AgentClient, channel)
            .post_status(agents::PostStatusRequest::default())
            .await,
    );
    assert_eq!(status.code(), Code::PermissionDenied);
    service.stop().await;
}

async fn the_operator_mints_and_federates_on_the_private_socket(units: bool) {
    let service = Service::new(units, "operator", json!({})).await;
    let channel = service.local().await;
    let mut api = client!(SvidClient, channel.clone());
    let (csr, _) = request_for(Some("/minted"));
    let minted = api
        .mint_x509svid(svids::MintX509svidRequest { csr, ttl: 60 })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(minted.svid.unwrap().id.unwrap().path, "/minted");
    let (csr, _) = request_for(None);
    let status = refused(
        api.mint_x509svid(svids::MintX509svidRequest { csr, ttl: 0 })
            .await,
    );
    assert_eq!(status.code(), Code::InvalidArgument);

    let own = client!(BundleClient, channel.clone())
        .get_bundle(bundles::GetBundleRequest { output_mask: None })
        .await
        .unwrap()
        .into_inner();
    let with_x509 = types::Bundle {
        trust_domain: "Else.example".into(),
        ..own
    };
    let theirs = types::Bundle {
        x509_authorities: Vec::new(),
        ..with_x509.clone()
    };
    let mut api = client!(BundleClient, channel.clone());
    for (bundle, wanted) in [(&with_x509, 0), (&theirs, 6)] {
        let create = bundles::BatchCreateFederatedBundleRequest {
            bundle: vec![bundle.clone()],
            output_mask: None,
        };
        let made = api.batch_create_federated_bundle(create).await.unwrap();
        let one = &made.into_inner().results[0];
        let status = one.status.as_ref().unwrap();
        assert_eq!(status.code, wanted, "{}", status.message);
    }
    let listed = client!(TrustDomainClient, channel.clone())
        .list_federation_relationships(
            domains::ListFederationRelationshipsRequest::default(),
        )
        .await
        .unwrap()
        .into_inner();
    let of = &listed.federation_relationships[0].trust_domain;
    assert_eq!(of, "else.example");
    // A workload is told of a trust domain its entry federates with.
    let more = types::Entry {
        federates_with: vec!["else.example".into()],
        ..types::Entry::default()
    };
    service.register("/friend", more).await;
    let delete = |mode| bundles::BatchDeleteFederatedBundleRequest {
        trust_domains: vec!["else.example".into()],
        mode,
    };
    for (mode, wanted) in [(0, 9), (2, 0), (2, 5)] {
        let gone = api.batch_delete_federated_bundle(delete(mode)).await;
        let one = &gone.unwrap().into_inner().results[0];
        assert_eq!(one.status.as_ref().unwrap().code, wanted, "{mode}");
    }
    let mut debug = client!(DebugClient, channel);
    let info = debug
        .get_info(spire::debug::v1::GetInfoRequest {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(info.svid_chain.len(), 1);
    assert!(info.entries_count >= 1);
    let grown = async {
        loop {
            let asked = spire::debug::v1::GetInfoRequest {};
            let info = debug.get_info(asked).await.unwrap().into_inner();
            if info.uptime > 0 {
                break;
            }
        }
    };
    let limit = Duration::from_secs(20);
    tokio::time::timeout(limit, grown).await.expect("no uptime");
    service.stop().await;
}

async fn a_realm_answers_on_its_own_address_in_its_own_name(units: bool) {
    let service = Service::new(units, "realms", json!({})).await;
    drop(service.workload().await);
    let (port, sock) = (free_port(), service.place.at("acme"));
    let off = [
        ("spiffe.trustDomain", json!("two.example")),
        ("spiffe.grpcHost", json!("127.0.0.1")),
        ("spiffe.workloadSocket", json!(sock)),
        ("spiffe.workloadPort", json!(0)),
        ("spiffe.serverSocketEnabled", json!(false)),
        ("spiffe.serverPort", json!(port)),
    ];
    realm(&service.stack, "acme", &off);
    let get = || bundles::GetBundleRequest { output_mask: None };
    let two = client!(BundleClient, tls(port, None).await)
        .get_bundle(get())
        .await
        .unwrap()
        .into_inner();
    assert_eq!(two.trust_domain, "two.example");
    let one = client!(BundleClient, tls(service.server_port, None).await)
        .get_bundle(get())
        .await
        .unwrap()
        .into_inner();
    assert_eq!(one.trust_domain, "one.example");
    assert_ne!(one.jwt_authorities, two.jwt_authorities);
    // One Root signs for both, and each realm knows its own names alone.
    service.register("/admin", types::Entry::default()).await;
    let theirs = Identity::of(&service.svid("/admin").await);
    let mut api = client!(EntryClient, tls(port, Some(&theirs)).await);
    let ask = entries::CountEntriesRequest::default();
    assert_eq!(
        refused(api.count_entries(ask).await).code(),
        Code::PermissionDenied
    );

    // A realm that names an address another holds gets the rest of its own.
    let sock = service.place.at("clash");
    let clash = [
        ("spiffe.trustDomain", json!("three.example")),
        ("spiffe.grpcHost", json!("0.0.0.0")),
        ("spiffe.workloadSocket", json!(sock)),
        ("spiffe.workloadPort", json!(0)),
        ("spiffe.serverPort", json!(port)),
    ];
    realm(&service.stack, "clash", &clash);
    drop(unix(&sock).await);
    let still = client!(BundleClient, tls(port, None).await)
        .get_bundle(get())
        .await
        .unwrap()
        .into_inner();
    assert_eq!(still.trust_domain, "two.example");
    service.stop().await;
    assert!(!sock.exists(), "a socket goes with its listener");
}

async fn an_address_that_is_taken_stops_nothing_else(units: bool) {
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = taken.local_addr().unwrap().port();
    let own = json!({ "workloadPort": port });
    let service = Service::new(units, "taken", own).await;
    let bundle = client!(BundleClient, tls(service.server_port, None).await)
        .get_bundle(bundles::GetBundleRequest { output_mask: None })
        .await;
    assert_eq!(bundle.unwrap().into_inner().trust_domain, "one.example");
    service.stop().await;
}

async fn many_clients_at_once_each_get_their_own_key(units: bool) {
    let service = Service::new(units, "many", json!({})).await;
    service.register("/web", types::Entry::default()).await;
    let at = service.place.at("workload");
    let asking = (0..16).map(|_| {
        let at = at.clone();
        tokio::spawn(async move {
            let api = unix(&at).await;
            let mut api = client!(SpiffeWorkloadApiClient, api);
            let ask = asking(wire::X509svidRequest {});
            let mut stream = api.fetch_x509svid(ask).await?.into_inner();
            let answer = stream.message().await?.expect("an answer");
            Ok::<_, Status>(answer.svids[0].x509_svid_key.clone())
        })
    });
    let mut keys = Vec::new();
    for one in futures_util::future::join_all(asking).await {
        keys.push(one.unwrap().unwrap());
    }
    keys.sort();
    keys.dedup();
    assert_eq!(keys.len(), 16);
    service.stop().await;
}

async fn a_broker_is_given_what_the_process_it_names_is_entitled_to(
    units: bool,
) {
    let port = free_port();
    let own = json!({
        "brokerPort": port,
        "brokers": "spiffe://one.example/broker=pid",
    });
    let service = Service::new(units, "broker", own).await;
    service.register("/broker", types::Entry::default()).await;
    service.register("/web", types::Entry::default()).await;
    let web = Identity::of(&service.svid("/web").await);
    let broker = Identity::of(&service.svid("/broker").await);
    let refer = |kind: &str, value: Vec<u8>| {
        Some(brokers::WorkloadReference {
            reference: Some(prost_types::Any {
                type_url: format!("type.googleapis.com/spiffe.broker.{kind}"),
                value,
            }),
        })
    };
    let pid = |pid: i32| {
        let of = brokers::WorkloadPidReference { pid };
        refer("WorkloadPIDReference", of.encode_to_vec())
    };
    let mine = i32::try_from(std::process::id()).unwrap();
    let ask = |reference| brokers::FetchJwtsvidRequest {
        reference,
        audience: vec!["shop".into()],
        spiffe_id: "spiffe://one.example/process".into(),
    };
    let mut api = client!(ApiClient, tls(port, Some(&broker)).await);
    let bare = refused(api.fetch_jwtsvid(ask(pid(mine))).await);
    assert_eq!(bare.code(), Code::InvalidArgument, "the security header");
    // Nothing of that name is registered for this process yet.
    let none = refused(api.fetch_jwtsvid(from_broker(ask(pid(mine)))).await);
    assert_eq!(none.code(), Code::PermissionDenied);
    assert!(!none.details().is_empty(), "an ErrorInfo");

    let uid = rustix::process::geteuid().as_raw();
    let entry = types::Entry {
        spiffe_id: Some(types::Spiffeid {
            trust_domain: "one.example".into(),
            path: "/process".into(),
        }),
        parent_id: Some(types::Spiffeid {
            trust_domain: "one.example".into(),
            path: "/spire/server".into(),
        }),
        selectors: vec![types::Selector {
            r#type: "unix".into(),
            value: format!("uid:{uid}"),
        }],
        ..types::Entry::default()
    };
    client!(EntryClient, service.local().await)
        .batch_create_entry(entries::BatchCreateEntryRequest {
            entries: vec![entry],
            output_mask: None,
        })
        .await
        .unwrap();
    let got = api.fetch_jwtsvid(from_broker(ask(pid(mine)))).await;
    let got = got.unwrap().into_inner();
    assert_eq!(got.svids.len(), 1);
    assert_eq!(got.svids[0].spiffe_id, "spiffe://one.example/process");
    let mut stream = api
        .subscribe_to_x509svid(from_broker(
            brokers::SubscribeToX509svidRequest {
                reference: pid(mine),
            },
        ))
        .await
        .unwrap()
        .into_inner();
    let first = stream.message().await.unwrap().unwrap();
    let ids: Vec<_> = first.svids.iter().map(|s| &*s.spiffe_id).collect();
    assert!(ids.contains(&"spiffe://one.example/process"), "{ids:?}");
    assert!(!ids.contains(&"spiffe://one.example/web"), "{ids:?}");

    let cases = [
        (None, Code::InvalidArgument),
        (pid(0), Code::InvalidArgument),
        (pid(i32::MAX), Code::NotFound),
        (
            refer("WorkloadPIDReference", vec![0xff]),
            Code::InvalidArgument,
        ),
        (
            refer("KubernetesObjectReference", vec![]),
            Code::PermissionDenied,
        ),
    ];
    for (reference, wanted) in cases {
        let said =
            refused(api.fetch_jwtsvid(from_broker(ask(reference))).await);
        assert_eq!(said.code(), wanted, "{said}");
    }
    // Not a broker, and nobody.
    for (who, wanted) in [
        (Some(&web), Code::PermissionDenied),
        (None, Code::Unauthenticated),
    ] {
        let mut api = client!(ApiClient, tls(port, who).await);
        let said =
            refused(api.fetch_jwtsvid(from_broker(ask(pid(mine)))).await);
        assert_eq!(said.code(), wanted, "{said}");
    }
    service.stop().await;
}

fn entry_of(path: &str) -> types::Entry {
    let id = |path: &str| {
        Some(types::Spiffeid {
            trust_domain: "one.example".into(),
            path: path.into(),
        })
    };
    types::Entry {
        id: format!("entry{}", path.replace('/', "-")),
        spiffe_id: id(path),
        parent_id: id("/spire/server"),
        selectors: vec![types::Selector {
            r#type: "unix".into(),
            value: "uid:7".into(),
        }],
        ..types::Entry::default()
    }
}

async fn created(channel: Channel, path: &str) -> Result<i32, Status> {
    let ask = entries::BatchCreateEntryRequest {
        entries: vec![entry_of(path)],
        output_mask: None,
    };
    let made = client!(EntryClient, channel)
        .batch_create_entry(ask)
        .await?;
    Ok(made.into_inner().results[0].status.as_ref().unwrap().code)
}

async fn counted(service: &Service) -> i32 {
    client!(EntryClient, service.local().await)
        .count_entries(entries::CountEntriesRequest::default())
        .await
        .unwrap()
        .into_inner()
        .count
}

/// Each looks for the entry's id and makes it: one finds it is not there.
/// (Any number of entries may name one SPIFFE ID, as in Node.)
async fn an_entry_asked_for_by_many_at_once_is_made_once(units: bool) {
    let service = Service::new(units, "once", json!({})).await;
    let store = Store::under(&service.stack);
    store.slow.store(true, Ordering::SeqCst);
    let before = counted(&service).await;
    let at = service.place.at("server");
    let asking = (0..8).map(|_| {
        let at = at.clone();
        tokio::spawn(async move { created(unix(&at).await, "/one").await })
    });
    let all = futures_util::future::join_all(asking).await;
    let codes: Vec<i32> =
        all.into_iter().map(|c| c.unwrap().unwrap()).collect();
    assert_eq!(codes.iter().filter(|c| **c == 0).count(), 1, "{codes:?}");
    assert_eq!(counted(&service).await, before + 1);
    service.stop().await;
}

/// A store that fails, and the same call again once it does not. Without
/// units a store in memory has nothing to fail at.
async fn what_the_store_did_not_take_did_not_happen(units: bool) {
    let service = Service::new(units, "undone", json!({})).await;
    let store = Store::under(&service.stack);
    let before = counted(&service).await;
    let port = service.server_port;
    let token = client!(AgentClient, service.local().await)
        .create_join_token(agents::CreateJoinTokenRequest {
            ttl: 600,
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner()
        .value;
    let (csr, _) = request_for(None);
    let agents_here = || async {
        client!(AgentClient, service.local().await)
            .count_agents(agents::CountAgentsRequest::default())
            .await
            .unwrap()
            .into_inner()
            .count
    };
    if units {
        store.fails.store(true, Ordering::SeqCst);
        let status = refused(created(service.local().await, "/one").await);
        assert_eq!(status.code(), Code::Unavailable);
        assert_eq!(
            status.message(),
            "This server could not store what the call changed just now. \
             Retry."
        );
        let status = refused(attested(port, token.clone(), csr.clone()).await);
        assert_eq!(status.code(), Code::Unavailable);
        assert_eq!(counted(&service).await, before);
        assert_eq!(agents_here().await, 0);
        store.fails.store(false, Ordering::SeqCst);
    }
    assert_eq!(created(service.local().await, "/one").await.unwrap(), 0);
    // The token was given back with the rest.
    attested(port, token, csr).await.unwrap();
    assert_eq!(counted(&service).await, before + 1);
    assert_eq!(agents_here().await, 1);
    service.stop().await;
}

/// `/admin-api`, whose token is not these tests' subject.
async fn console(service: &Service, path: &str, act: Json) -> (u16, Json) {
    let open = ("adminApi.authRequired", json!(false));
    if service.stack.settings.set_override(open.0, open.1).is_err() {
        panic!("the management API stays closed");
    }
    asked_with(&service.stack, &format!("/admin-api/spiffe{path}"), act).await
}

async fn an_administrator_changes_what_the_server_api_answers(units: bool) {
    let service = Service::new(units, "console", json!({})).await;
    let before = counted(&service).await;
    let ask = json!({ "spiffeId": "spiffe://one.example/web",
                      "selectors": "unix:uid:7" });
    let (status, made) = console(&service, "/entries/create", ask).await;
    assert_eq!(status, 200, "{made}");
    assert_eq!(counted(&service).await, before + 1);
    let id = made["id"].as_str().unwrap();
    let ask = json!({ "entry": id, "field": "x509SvidTtl", "value": "900" });
    let (status, now) = console(&service, "/entries/update", ask).await;
    assert_eq!((status, &now["entry"]["x509SvidTtl"]), (200, &json!(900)));
    let one = format!("/entries?entry={id}");
    let (_, one) = console(&service, &one, Json::Null).await;
    assert_eq!(
        one["entry"]["attributes"]["entryUUID"][0].as_str(),
        now["entry"]["attributes"]["entryUUID"][0].as_str()
    );
    assert_eq!(one["entry"]["selectorTexts"], json!(["unix:uid:7"]));
    let ask = json!({ "entry": id });
    let gone = console(&service, "/entries/delete", ask.clone()).await;
    assert_eq!(gone.0, 200);
    assert_eq!(counted(&service).await, before);
    let (status, _) = console(&service, "/entries/delete", ask).await;
    assert_eq!(status, 400);
    service.stop().await;
}

async fn an_administrator_bans_an_agent_a_token_attested(units: bool) {
    let service = Service::new(units, "bans", json!({})).await;
    let ask = json!({ "ttl": 600 });
    let (status, token) = console(&service, "/agents/join-token", ask).await;
    assert_eq!(status, 200, "{token}");
    let token = token["token"].as_str().unwrap().to_string();
    let (csr, _) = request_for(None);
    attested(service.server_port, token, csr).await.unwrap();
    let (_, all) = console(&service, "/agents", Json::Null).await;
    let id = &all["agents"][0]["id"];
    for (act, banned) in [("ban", true), ("unban", false)] {
        let path = format!("/agents/{act}");
        let ask = json!({ "agent": id });
        let (status, done) = console(&service, &path, ask).await;
        assert_eq!(status, 200, "{done}");
        assert_eq!(done["agent"]["banned"], banned);
    }
    let ask = json!({ "agent": id });
    assert_eq!(console(&service, "/agents/delete", ask).await.0, 200);
    let (_, all) = console(&service, "/agents", Json::Null).await;
    assert_eq!(all["total"], 0);
    service.stop().await;
}

/// Administrators and callers of the Server API at once: each waits for the
/// other's turn, and nothing either did is lost.
async fn administrators_and_callers_write_side_by_side(units: bool) {
    let service =
        std::sync::Arc::new(Service::new(units, "beside", json!({})).await);
    let store = Store::under(&service.stack);
    store.slow.store(true, Ordering::SeqCst);
    let before = counted(&service).await;
    let at = service.place.at("server");
    let calls = (0..6).map(|i| {
        let (at, service) = (at.clone(), service.clone());
        tokio::spawn(async move {
            let path = format!("/caller/{i}");
            assert_eq!(created(unix(&at).await, &path).await.unwrap(), 0);
            let ask = json!({
                "spiffeId": format!("spiffe://one.example/admin/{i}"),
                "selectors": "unix:uid:7",
            });
            let done = console(&service, "/entries/create", ask).await;
            assert_eq!(done.0, 200, "{}", done.1);
        })
    });
    for done in futures_util::future::join_all(calls).await {
        done.unwrap();
    }
    assert_eq!(counted(&service).await, before + 12);
    let service = std::sync::Arc::into_inner(service).unwrap();
    service.stop().await;
}

async fn an_act_the_store_did_not_take_did_not_happen(units: bool) {
    let service = Service::new(units, "act", json!({})).await;
    let store = Store::under(&service.stack);
    let before = counted(&service).await;
    let ask = json!({ "spiffeId": "spiffe://one.example/lost",
                      "selectors": "unix:uid:7" });
    if units {
        store.fails.store(true, Ordering::SeqCst);
        let lost = console(&service, "/entries/create", ask.clone()).await;
        assert!(lost.0 >= 500, "{lost:?}");
        assert_eq!(counted(&service).await, before);
        store.fails.store(false, Ordering::SeqCst);
    }
    let made = console(&service, "/entries/create", ask).await;
    assert_eq!(made.0, 200, "{}", made.1);
    assert_eq!(counted(&service).await, before + 1);
    service.stop().await;
}

async fn the_pages_say_who_listens_and_who_is_connected(units: bool) {
    let service = Service::new(units, "pages", json!({})).await;
    let open = service.workload().await;
    let port = service.server_port;
    drop(soon!(TcpStream::connect(("127.0.0.1", port))));
    let (status, said) =
        asked_with(&service.stack, "/spiffe", Json::Null).await;
    assert_eq!(status, 200);
    let row = &said["workloadApi"]["listeners"][0];
    assert_eq!(
        (&row["listening"], &row["attested"]),
        (&json!(true), &json!(true))
    );
    assert_eq!(said["serverApi"]["listeners"][0]["restricted"], true);
    let tls = &said["serverApi"]["listeners"][1];
    assert_eq!(
        (&tls["port"], &tls["tls"]),
        (&json!(service.server_port), &json!(true))
    );
    let connections = || async {
        let (_, view) = console(&service, "", Json::Null).await;
        let all = &view["workloadAttestation"]["connections"];
        all.as_array().unwrap().clone()
    };
    let listed = connections().await;
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0]["pid"], std::process::id());
    drop(open);
    let closed = async {
        while !connections().await.is_empty() {
            tokio::task::yield_now().await;
        }
    };
    tokio::time::timeout(Duration::from_secs(20), closed)
        .await
        .unwrap();
    service.stop().await;
}

/// Each of them as it is shipped, and with `persistence.atomicUnits` on.
macro_rules! both {
    ($($name:ident,)*) => {
        mod units_off {
            $(#[tokio::test(flavor = "multi_thread")]
            async fn $name() {
                super::$name(false).await;
            })*
        }
        mod units_on {
            $(#[tokio::test(flavor = "multi_thread")]
            async fn $name() {
                super::$name(true).await;
            })*
        }
    };
}
pub(super) use both;

both! {
    a_workload_is_given_its_svids_and_the_bundles,
    a_malformed_workload_call_is_refused_and_served_no_worse_after,
    an_svid_is_sent_again_before_it_expires_until_the_client_leaves,
    the_server_api_answers_an_administrators_svid_and_no_other,
    an_agent_attests_with_a_join_token_and_serves_its_workloads,
    the_operator_mints_and_federates_on_the_private_socket,
    a_realm_answers_on_its_own_address_in_its_own_name,
    an_address_that_is_taken_stops_nothing_else,
    many_clients_at_once_each_get_their_own_key,
    a_broker_is_given_what_the_process_it_names_is_entitled_to,
    an_entry_asked_for_by_many_at_once_is_made_once,
    what_the_store_did_not_take_did_not_happen,
    an_administrator_changes_what_the_server_api_answers,
    an_administrator_bans_an_agent_a_token_attested,
    administrators_and_callers_write_side_by_side,
    an_act_the_store_did_not_take_did_not_happen,
    the_pages_say_who_listens_and_who_is_connected,
}
