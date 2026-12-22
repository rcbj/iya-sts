// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! ONE CONNECTION TO A gRPC LISTENER: who is at the other end, the TLS a
//! listener speaks as this trust domain's server, and HTTP/2 as Node's
//! gRPC library serves it.

use std::convert::Infallible;
use std::future::Future;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::Body;
use axum::http::{header, HeaderMap, Request, Response, StatusCode};
use hyper::body::{Body as HttpBody, Bytes, Frame, Incoming, SizeHint};
use hyper::server::conn::http2;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use openssl::ssl::{Ssl, SslContext};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::realm;
use sts_pki::listener::{ListenerCertificate, Provenance};
use sts_spiffe::authority::svid::SvidAsk;
use sts_spiffe::id::SpiffeId;
use sts_tls::policy::{
    own_value, policy_for, ClientAuth, ListenerKind, ListenerPolicy, Own,
    WeakHashChain,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpStream, UnixStream};
use tokio::time::{Instant, Sleep};
use tokio_openssl::SslStream;
use tonic::{Code, Status};
use tower::ServiceExt;

use super::caller::{Connected, Surface};
use super::peer::{Boundary, Observed};
use super::ports::{ambient, realm_named};
use super::Spiffe;

/// `POLICY_SIGALGS`: what a client's SVID may be signed with, where the
/// listener's policy says nothing of its own.
const POLICY_SIGALGS: &str = "mldsa65:mldsa87:mldsa44:\
     ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512:\
     ed25519:ed448:rsa_pss_pss_sha256:rsa_pss_pss_sha384:\
     rsa_pss_pss_sha512:rsa_pss_rsae_sha256:rsa_pss_rsae_sha384:\
     rsa_pss_rsae_sha512:rsa_pkcs1_sha256:rsa_pkcs1_sha384:\
     rsa_pkcs1_sha512";

/// Node's `handshakeTimeout`.
const HANDSHAKE: Duration = Duration::from_secs(120);

/// What a listener presents and trusts, as it was last made.
struct Made {
    certificate: ListenerCertificate,
    serial: String,
    /// This realm's own anchors: another set is another Root, and a new
    /// certificate under it.
    own: Vec<String>,
    /// Those of the trust domains it federates with.
    foreign: Vec<String>,
    policy: ListenerPolicy,
    context: SslContext,
}

/// A mutual-TLS listener as `spiffe://<trust domain>/spire/server`
/// (`svidServerCredentials()`). A client certificate is asked for and not
/// required: an agent that attests has none yet, and the method decides.
pub struct Identity {
    spiffe: Arc<Spiffe>,
    kind: ListenerKind,
    label: &'static str,
    failed: ErrorCode,
    made: Mutex<Arc<Made>>,
    /// One maker at a time; a handshake meanwhile uses what is held.
    making: tokio::sync::Mutex<()>,
}

struct Trust {
    own: Vec<String>,
    foreign: Vec<String>,
}

impl Spiffe {
    /// `listenerTrustPem()`.
    fn listener_trust(&self) -> Result<Trust, String> {
        let (realm, authority) = (ambient(), self.authority()?);
        let trimmed = |pem: String| pem.trim().to_string();
        let own = authority.trust_anchors(&realm)?;
        let foreign = authority.federated_x509_authorities_pem(&realm)?;
        Ok(Trust {
            own: own
                .into_iter()
                .map(|a| trimmed(a.certificate_pem))
                .collect(),
            foreign: foreign.into_iter().map(|(_, pem)| trimmed(pem)).collect(),
        })
    }

    /// `policyContextOptions(kind)`.
    fn listener_policy(&self, kind: &ListenerKind) -> ListenerPolicy {
        let mut policy = policy_for(&self.settings, kind);
        // An SVID over a 224-bit hash is refused by the method, by name.
        policy.weak_hash_chain = WeakHashChain::Accepted;
        // These kinds have no setting for it: always asked for, never
        // required.
        policy.client_auth = Some(ClientAuth::Optional);
        policy.sigalgs =
            match own_value(&self.settings, kind, "signatureAlgorithms") {
                Some(Own::Text(own)) => own,
                _ => POLICY_SIGALGS.to_string(),
            };
        policy
    }

    async fn listener_certificate(
        self: &Arc<Self>,
    ) -> Result<(ListenerCertificate, String), String> {
        let id =
            SpiffeId::server(&self.authority()?.trust_domain(&ambient())?)?.id;
        let ask = SvidAsk {
            ttl: self.number("spiffe.caTtl"),
            ..SvidAsk::default()
        };
        let svid = self
            .on_crypto(move |authority, realm| async move {
                authority.mint_x509(&realm, &id, &ask).await
            })
            .await?;
        let mut chain = svid.chain_pem.into_iter();
        let leaf = svid.chain_der.first().map(Vec::as_slice);
        let now = chrono::Utc::now();
        let made = ListenerCertificate {
            algorithm: "supplied".into(),
            private_key_pem: svid.key.map(|k| k.pem).unwrap_or_default(),
            cert_pem: chain.next().unwrap_or_default(),
            chain_pem: chain.collect(),
            anchor_pem: None,
            provenance: Provenance::Issued,
            not_before: now,
            not_after: chrono::DateTime::from_timestamp(svid.expires_at, 0)
                .unwrap_or(now),
            fingerprint256: sts_pki::listener::fingerprint_colon_hex(
                leaf.unwrap_or_default(),
            ),
        };
        Ok((made, svid.serial_hex))
    }

    /// A listener's context, on a crypto thread: it reads a private key.
    async fn listener_context(
        &self,
        kind: &ListenerKind,
        (certificate, serial): (ListenerCertificate, String),
        trust: Trust,
    ) -> Result<Made, String> {
        let policy = self.listener_policy(kind);
        let label = format!("SPIFFE {} {}", kind.name(), realm::current_id());
        let work = move || {
            let mut anchors = trust.own.clone();
            anchors.extend(trust.foreign.iter().cloned());
            let applied = crate::listener::build_context(
                &label,
                &policy,
                std::slice::from_ref(&certificate),
                &anchors,
                Some(true),
            )?;
            Ok::<_, String>(Made {
                certificate,
                serial,
                own: trust.own,
                foreign: trust.foreign,
                policy,
                context: applied.context,
            })
        };
        self.threads
            .crypto
            .run(work)
            .await
            .map_err(|e| e.to_string())?
    }
}

impl Identity {
    /// For the ambient realm.
    #[tracing::instrument(level = "debug", skip(spiffe))]
    pub async fn new(
        spiffe: Arc<Spiffe>,
        surface: Surface,
    ) -> Result<Identity, String> {
        spiffe.ready().await?;
        let (kind, label, failed) = match surface {
            Surface::Broker => (
                ListenerKind::SpiffeBroker,
                Surface::Broker.protocol(),
                codes::STS_SPIFFE_0147,
            ),
            _ => (
                ListenerKind::SpiffeServer,
                Surface::Server.protocol(),
                codes::STS_SPIFFE_0114,
            ),
        };
        let certificate = spiffe.listener_certificate().await?;
        let trust = spiffe.listener_trust()?;
        let made = spiffe.listener_context(&kind, certificate, trust).await?;
        let domain = spiffe.authority()?.trust_domain(&ambient())?;
        tracing::info!(
            "spiffe: the {label} TCP listener is mutual TLS as {} (serial \
             {}). A client verifies it against the bundle at the bundle \
             endpoint, presents its own X509-SVID, and is authorized — see \
             GET /spiffe.",
            SpiffeId::server(&domain)?.id,
            made.serial
        );
        Ok(Identity {
            spiffe,
            kind,
            label,
            failed,
            made: Mutex::new(Arc::new(made)),
            making: tokio::sync::Mutex::default(),
        })
    }

    fn held(&self) -> Arc<Made> {
        self.made
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The context of a handshake that starts now
    /// (`refreshServerApiCredentials()`, `refreshListenerTrust()` and the
    /// policy applier): made again where the policy or the trust moved, and
    /// the one held where that fails.
    #[tracing::instrument(level = "debug", skip_all)]
    async fn context(&self) -> SslContext {
        if let Err(why) = self.refresh().await {
            tracing::error!(
                "{}spiffe: the {} TCP listener could not take its new \
                 certificate or trust, and keeps what it has: {why}",
                tag(self.failed),
                self.label
            );
        }
        self.held().context.clone()
    }

    fn stale(&self) -> Result<Option<Trust>, String> {
        let (held, now) = (self.held(), self.spiffe.listener_trust()?);
        let same = held.own == now.own
            && held.foreign == now.foreign
            && held.policy == self.spiffe.listener_policy(&self.kind);
        Ok((!same).then_some(now))
    }

    async fn refresh(&self) -> Result<(), String> {
        if self.stale()?.is_none() {
            return Ok(());
        }
        let _one = self.making.lock().await;
        let Some(trust) = self.stale()? else {
            return Ok(());
        };
        let held = self.held();
        let certificate = if held.own == trust.own {
            (held.certificate.clone(), held.serial.clone())
        } else {
            self.spiffe.listener_certificate().await?
        };
        let made = self
            .spiffe
            .listener_context(&self.kind, certificate, trust)
            .await?;
        tracing::info!(
            "spiffe: the {} TCP listener presents the certificate of serial \
             {} and trusts {} federated X.509 authority(ies) at the \
             handshake, beside this realm's anchors.",
            self.label,
            made.serial,
            made.foreign.len()
        );
        *self.made.lock().unwrap_or_else(PoisonError::into_inner) =
            Arc::new(made);
        Ok(())
    }
}

/// `socketPrivacy(socketPath)`.
fn privacy(socket: &Path, restricted: bool) -> Boundary {
    if !restricted {
        // Node names its error code here; this sentence reaches the caller.
        return Boundary::Open("the socket could not be made mode 0600".into());
    }
    let directory = socket.parent().unwrap_or(Path::new("/"));
    for (what, at) in [("the socket", socket), ("its directory", directory)] {
        let what = format!("{what} {}", at.display());
        match std::fs::metadata(at) {
            Err(e) => {
                return Boundary::Open(format!(
                    "{what} could not be read ({e})"
                ))
            }
            Ok(held) => {
                let bits = held.permissions().mode() & 0o777;
                if bits & 0o077 != 0 {
                    return Boundary::Open(format!(
                        "{what} is mode {bits:o}, which other users can reach"
                    ));
                }
            }
        }
    }
    Boundary::Private
}

/// One listener: whose realm it is, what it serves, and how it learns who
/// is calling.
pub struct Door {
    pub spiffe: Arc<Spiffe>,
    pub realm: String,
    pub surface: Surface,
    pub router: axum::Router,
    /// `None` for a plain port and for a Unix socket.
    pub identity: Option<Identity>,
    /// Whether the Server API's socket was made mode 0600.
    pub restricted: bool,
}

impl Door {
    /// A TCP connection, from its accept to its end.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn tcp(
        self: Arc<Self>,
        stream: TcpStream,
        from: std::net::SocketAddr,
    ) {
        if let Err(e) = stream.set_nodelay(true) {
            tracing::debug!("spiffe: TCP_NODELAY: {e}");
        }
        let mut of = Connected {
            unix: false,
            // `getPeer()` puts no brackets around an IPv6 address.
            peer: format!("{}:{}", from.ip(), from.port()),
            certificate: None,
            observed: None,
        };
        let Some(identity) = &self.identity else {
            return self.serve(stream, of).await;
        };
        let one = realm_named(&self.spiffe.lifecycle, &self.realm);
        let context = realm::run(one, identity.context()).await;
        let shaken = async {
            let ssl = Ssl::new(&context).map_err(|e| e.to_string())?;
            let mut tls =
                SslStream::new(ssl, stream).map_err(|e| e.to_string())?;
            let accepted = Pin::new(&mut tls).accept();
            match tokio::time::timeout(HANDSHAKE, accepted).await {
                Ok(done) => done.map_err(|e| e.to_string())?,
                Err(_) => return Err("it took too long".to_string()),
            }
            if tls.ssl().selected_alpn_protocol() != Some(b"h2") {
                return Err("the client does not speak HTTP/2".to_string());
            }
            Ok(tls)
        };
        let tls = match shaken.await {
            Ok(tls) => tls,
            Err(why) => {
                tracing::debug!(
                    "spiffe: a handshake with {from} failed: {why}"
                );
                return;
            }
        };
        if let Some(presented) = tls.ssl().peer_certificate() {
            match presented.to_der() {
                Ok(der) => of.certificate = Some(der),
                Err(e) => {
                    tracing::debug!("spiffe: a certificate: {e}");
                    return;
                }
            }
        }
        self.serve(tls, of).await;
    }

    /// A connection to a Unix socket: who is there is asked of the kernel
    /// before a byte is read (`attestConnection()`, `observeLocalCaller()`).
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn unix(self: Arc<Self>, stream: UnixStream, path: Arc<Path>) {
        let one = realm_named(&self.spiffe.lifecycle, &self.realm);
        let root = realm::run_sync(one.clone(), || self.spiffe.proc_root());
        let mut facts = Observed::accepted(&stream, &root);
        if self.surface == Surface::Server {
            facts.local_socket = Some(privacy(&path, self.restricted));
        } else if facts.error.is_empty() {
            match realm::run(one, self.spiffe.attest(facts)).await {
                Ok((of, found)) => {
                    facts = of;
                    match found {
                        Ok(selectors) => facts.selectors = selectors,
                        Err(why) => facts.error = why,
                    }
                }
                Err(why) => {
                    tracing::error!(
                        "{}spiffe: a Workload API connection could not be \
                         attested and was closed: {why}",
                        tag(codes::STS_SPIFFE_0111)
                    );
                    return;
                }
            }
        }
        // Listed for as long as it is open.
        let _listed = self.spiffe.sockets.opened(facts.to_json());
        let of = Connected {
            unix: true,
            peer: facts.tag.clone(),
            certificate: None,
            observed: Some(Arc::new(facts)),
        };
        self.serve(stream, of).await;
    }

    async fn serve<S>(self: Arc<Self>, stream: S, of: Connected)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let of = Arc::new(of);
        let service = service_fn(move |request: Request<Incoming>| {
            let (me, of) = (self.clone(), of.clone());
            // The realm as it is now, on every call.
            let one = realm_named(&me.spiffe.lifecycle, &me.realm);
            realm::run(one, async move {
                Ok::<_, Infallible>(me.answer(request, of).await)
            })
        });
        let served = http2::Builder::new(TokioExecutor::new())
            .max_concurrent_streams(None)
            .serve_connection(TokioIo::new(stream), service)
            .await;
        if let Err(e) = served {
            tracing::debug!("spiffe: a connection ended: {e}");
        }
    }

    async fn answer(
        &self,
        request: Request<Incoming>,
        of: Arc<Connected>,
    ) -> Response<Limited> {
        let grpc = request
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|t| t.starts_with("application/grpc"));
        if !grpc {
            let mut no = Response::new(Limited::of(Body::empty(), None));
            *no.status_mut() = StatusCode::UNSUPPORTED_MEDIA_TYPE;
            return no;
        }
        let deadline = match deadline_of(request.headers()) {
            Ok(deadline) => deadline,
            Err(status) => return status.into_http(),
        };
        let path = request.uri().path().to_string();
        let mut request = request.map(Body::new);
        request.extensions_mut().insert(of);
        let work = self.router.clone().oneshot(request);
        let answer = match deadline {
            None => work.await,
            Some(at) => match tokio::time::timeout_at(at, work).await {
                Ok(answer) => answer,
                Err(_) => return too_late().into_http(),
            },
        };
        let answer = match answer {
            Ok(answer) => answer,
            Err(never) => match never {},
        };
        match Status::from_header_map(answer.headers()) {
            Some(s) if s.code() == Code::OutOfRange => too_large(s).into_http(),
            Some(s)
                if s.code() == Code::Unimplemented
                    && s.message().is_empty() =>
            {
                Status::unimplemented(format!(
                    "The server does not implement the method {path}"
                ))
                .into_http()
            }
            _ => answer.map(|body| Limited::of(body, deadline)),
        }
    }
}

fn too_late() -> Status {
    Status::deadline_exceeded("Deadline exceeded")
}

/// A message over the limit, as Node's library answers it.
#[tracing::instrument(level = "debug")]
pub fn too_large(status: Status) -> Status {
    let said = status.message();
    if status.code() != Code::OutOfRange {
        return status;
    }
    let mut sizes = said
        .split(|c: char| !c.is_ascii_digit())
        .filter(|part| !part.is_empty());
    match (sizes.next(), sizes.next()) {
        (Some(size), Some(max)) => Status::resource_exhausted(format!(
            "Received message larger than max ({size} vs {max})"
        )),
        _ => status,
    }
}

/// `handleTimeoutHeader()`.
fn deadline_of(headers: &HeaderMap) -> Result<Option<Instant>, Status> {
    let Some(raw) = headers.get("grpc-timeout") else {
        return Ok(None);
    };
    let text = raw.to_str().unwrap_or_default().trim();
    let digits = text.bytes().take_while(u8::is_ascii_digit).count();
    let (count, unit) = text.split_at(digits);
    let wrong =
        || Status::internal(format!("Invalid grpc-timeout value \"{text}\""));
    if digits > 8 {
        return Err(wrong());
    }
    let count: u64 = count.parse().map_err(|_| wrong())?;
    let limit = match unit.trim() {
        "H" => Duration::from_secs(count * 3600),
        "M" => Duration::from_secs(count * 60),
        "S" => Duration::from_secs(count),
        "m" => Duration::from_millis(count),
        "u" => Duration::from_micros(count),
        "n" => Duration::from_nanos(count),
        _ => return Err(wrong()),
    };
    Ok(Instant::now().checked_add(limit))
}

/// A response's body, cut off at the call's deadline.
#[derive(Default)]
struct Limited {
    inner: Body,
    late: Option<Pin<Box<Sleep>>>,
    ended: bool,
}

impl Limited {
    fn of(inner: Body, deadline: Option<Instant>) -> Limited {
        Limited {
            inner,
            late: deadline.map(|at| Box::pin(tokio::time::sleep_until(at))),
            ended: false,
        }
    }
}

impl HttpBody for Limited {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        if self.ended {
            return Poll::Ready(None);
        }
        if let Poll::Ready(frame) = Pin::new(&mut self.inner).poll_frame(cx) {
            return Poll::Ready(frame);
        }
        let late = match self.late.as_mut() {
            Some(late) => late.as_mut().poll(cx).is_ready(),
            None => false,
        };
        if !late {
            return Poll::Pending;
        }
        self.ended = true;
        self.inner = Body::empty();
        let mut trailers = HeaderMap::new();
        Poll::Ready(match too_late().add_header(&mut trailers) {
            Ok(()) => Some(Ok(Frame::trailers(trailers))),
            Err(e) => Some(Err(axum::Error::new(e))),
        })
    }

    fn is_end_stream(&self) -> bool {
        self.ended || self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // tests

    use super::*;

    #[test]
    fn a_deadline_is_read_in_every_unit_and_a_wrong_one_is_refused() {
        let asked = |text: &str| {
            let mut headers = HeaderMap::new();
            headers.insert("grpc-timeout", text.parse().unwrap());
            deadline_of(&headers)
        };
        for text in ["1H", "2M", "3S", "4m", "5u", "6n", "99999999H"] {
            assert!(asked(text).is_ok(), "{text}");
        }
        for text in ["", "S", "1", "1x", "123456789S", "-1S"] {
            let status = asked(text).unwrap_err();
            assert_eq!(status.code(), Code::Internal, "{text}");
        }
        assert!(deadline_of(&HeaderMap::new()).unwrap().is_none());
    }

    #[test]
    fn a_message_over_the_limit_is_told_in_nodes_words() {
        let status = too_large(Status::out_of_range(
            "Error, decoded message length too large: found 5000000 bytes, \
             the limit is: 4194304 bytes",
        ));
        assert_eq!(status.code(), Code::ResourceExhausted);
        assert_eq!(
            status.message(),
            "Received message larger than max (5000000 vs 4194304)"
        );
    }
}
