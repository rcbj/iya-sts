// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE ONE OUTBOUND DOOR OF THIS RUNTIME (`federation/federation_http.ts`,
//! `common/outbound_tls.ts` and `common/outbound_limits.ts`). Every
//! connection a feature opens to a host somebody named is opened here, so
//! there is one place that decides:
//!
//! 1. whether the host may be dialled, and to which address (the rules are
//!    `sts_trust::outbound`'s; the address judged is the one connected to);
//! 2. how it is spoken to: the outbound TLS profile, the anchors, the name
//!    in the certificate, the path rules, and in paranoid mode the
//!    certificate's revocation, all before a byte of the request is written;
//! 3. how much of it there may be: connections to one destination and in
//!    all, time to connect, time in all, and bytes read.
//!
//! WHO ASKS HOW. [`OutboundDoor::send`] is an HTTP request under a family's
//! settings: federation, Shared Signals, GNAP, SCIM, SPIFFE and the audit
//! export are callers of it. [`OutboundDoor::connect`] is the connection
//! alone, for a protocol that is not HTTP (SMTP, syslog), and
//! [`OutboundDoor::secure`] takes one to TLS where the protocol says so
//! itself (STARTTLS). Certificate trust's own fetches come through its port,
//! at the end of this file. A family's port is an adapter in the family's
//! file, over one of these, and never a client of its own.
//!
//! A REDIRECT IS ANSWERED, NEVER FOLLOWED: the address that was judged is
//! the only one there is. EVERY REQUEST HAS A CONNECTION OF ITS OWN: a kept
//! one would carry one realm's verdict, or one address's, to another.

// The families' half of the door (`send`, `secure`) is here before they
// are.
#![allow(dead_code)]

mod ldap;
mod local;
mod tls;

use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::pin;
use std::sync::{Arc, Mutex, OnceLock, PoisonError, Weak};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::Body;
use futures_util::StreamExt;
use hyper::header::{HeaderName, HeaderValue};
use hyper::{HeaderMap, Method, Request};
use hyper_util::rt::TokioIo;
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::mode::Mode;
use sts_core::settings::Settings;
use sts_core::unit;
use sts_trust::door::Door;
use sts_trust::outbound::hosts::{
    Exemption, Hosts, Kind, NotDialled, Resolver,
};
use sts_trust::outbound::policy::{Anchors, Family, Policy, FEDERATION};
use sts_trust::outbound::profiles::TlsProfiles;
use sts_trust::ports::{
    self, BoxFuture, HttpOutcome, HttpRequest, LdapOutcome, LdapRequest,
    NamedFiles,
};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt as _, ReadBuf};
use tokio::net::{TcpStream, UnixStream};
use tokio::sync::Notify;
use tokio::time::timeout;
use url::Url;

pub use tls::{LibraryBuilds, RootStore, Verify};

/// RFC 9110 section 4.1's "at least 8000 octets".
const REQUEST_TARGET_MAX: usize = 8192;
/// What a server commonly reads of a request's header section.
const HEADERS_MAX: usize = 16 * 1024;
/// What is read of an answer's.
const ANSWER_HEADERS_MAX: usize = 64 * 1024;

/// Every address of a name, from the system's resolver.
pub struct SystemResolver;

impl Resolver for SystemResolver {
    fn lookup<'a>(
        &'a self,
        host: &'a str,
    ) -> BoxFuture<'a, Result<Vec<IpAddr>, String>> {
        Box::pin(async move {
            let asked = tokio::net::lookup_host((host, 0));
            let found =
                unit::waiting(asked).await.map_err(|e| e.to_string())?;
            let mut out: Vec<IpAddr> = Vec::new();
            for address in found.map(|at| at.ip()) {
                if !out.contains(&address) {
                    out.push(address);
                }
            }
            Ok(out)
        })
    }
}

/// How a request came to no answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum How {
    /// It changes something at the other party, and was asked for inside a
    /// unit of work.
    InUnit,
    /// The family's requests are turned off.
    Off,
    /// Not a URL this service dials.
    Url,
    /// The host may not be dialled.
    Host,
    /// It could not be made: what it is verified with cannot be read, or it
    /// is larger than a request may be.
    Build,
    /// The certificate that answered is not one this service accepts.
    Peer,
    TimedOut,
    TooLarge,
    Network,
}

/// Why there is no answer. `why` never holds a header or a body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unanswered {
    pub how: How,
    /// Where the refusal has a name of its own; a caller gives any other its
    /// own.
    pub code: Option<ErrorCode>,
    /// Whether the host's name had no address just now, which another time
    /// it may have.
    pub unresolved: bool,
    pub why: String,
}

impl Unanswered {
    fn new(how: How, why: impl Into<String>) -> Unanswered {
        Unanswered {
            how,
            code: None,
            unresolved: false,
            why: why.into(),
        }
    }

    fn coded(how: How, code: ErrorCode, why: impl Into<String>) -> Unanswered {
        Unanswered {
            code: Some(code),
            ..Unanswered::new(how, why)
        }
    }
}

impl From<NotDialled> for Unanswered {
    fn from(refused: NotDialled) -> Unanswered {
        Unanswered {
            unresolved: refused.kind == Kind::Unresolved,
            ..Unanswered::new(How::Host, refused.why)
        }
    }
}

fn network(e: impl std::fmt::Display) -> Unanswered {
    Unanswered::new(How::Network, format!("the connection failed: {e}"))
}

/// A client certificate and its key, as PEM.
#[derive(Clone, PartialEq, Eq)]
pub struct Identity {
    pub certificate_pem: String,
    pub key_pem: String,
}

/// Where a connection goes, and what is asked of whoever answers.
#[derive(Clone)]
pub struct Destination {
    /// The name or address in the URL: what the certificate must name.
    pub host: String,
    pub port: u16,
    /// The address it was vetted to; `None` where the mode pins none.
    pub address: Option<IpAddr>,
    /// The path, for a profile chosen by URL prefix.
    pub path: Option<String>,
    pub tls: Option<Tls>,
}

/// The TLS half of a [`Destination`].
#[derive(Clone)]
pub struct Tls {
    pub verify: Verify,
    pub identity: Option<Identity>,
    /// Whether certificate trust assesses the peer, its revocation
    /// included. The fetches that ANSWER that question turn it off, or one
    /// would wait for itself.
    pub assess: bool,
    /// One authority alone, of those one root signed.
    pub pin: Option<Pin>,
}

/// A server that chains to `root` is accepted only where `issuing` signed
/// its certificate; one of another root is not asked about. Both are the
/// SHA-256 of the certificate in hex, and `code` and `why` say a refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pin {
    pub root: String,
    pub issuing: String,
    pub code: ErrorCode,
    pub why: &'static str,
}

/// An answer, whatever its status.
#[derive(Debug, Clone, Default)]
pub struct Answer {
    pub status: u16,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

impl Answer {
    /// A header's text, empty where there is none.
    // Hot path: a lookup.
    pub fn header(&self, name: &str) -> &str {
        self.headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .unwrap_or("")
    }
}

/// What a request does at the other party. The caller says, because the
/// method does not: a token request and a delivery are both a POST.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect {
    /// It asks, and changes nothing a rollback here would have to take back:
    /// a document, a token request, a search.
    Asks,
    /// It changes something there: a delivery, a push, a registration. It
    /// does not leave from inside a unit of work.
    Changes,
}

impl Effect {
    /// The log names the host, never a path or a query.
    #[tracing::instrument(level = "debug")]
    fn may_go(self, what: &str, host: &str) -> Result<(), Unanswered> {
        if self == Effect::Asks || !unit::inside() {
            return Ok(());
        }
        match unit::held_back(&format!("a {what} to {host}")) {
            Some(why) => {
                Err(Unanswered::coded(How::InUnit, codes::STS_STORE_0212, why))
            }
            None => Ok(()),
        }
    }
}

/// One HTTP request under a family's settings.
#[derive(Clone)]
pub struct Ask<'a> {
    pub family: &'static Family,
    pub url: &'a str,
    pub method: Method,
    /// `User-Agent`, `Host` and `Content-Length` are the door's.
    pub headers: Vec<(&'a str, String)>,
    pub body: Vec<u8>,
    /// What the User-Agent says is asking.
    pub agent: &'a str,
    /// Longest wait for the next byte.
    pub timeout: Duration,
    pub cap: usize,
    /// The caller's own CA certificates, beside its use case's.
    pub ca: Vec<String>,
    pub identity: Option<Identity>,
    pub exemption: Exemption,
    /// The answer is a signed document whose signature is checked before a
    /// byte of it is believed, so it may come over plain http.
    pub signed_artifact: bool,
    pub effect: Effect,
}

impl Ask<'_> {
    /// `writeInsideUnit()`. Of the methods that carry a body only a POST may
    /// be a question, whatever the caller says.
    #[tracing::instrument(level = "debug", skip_all)]
    fn may_go(&self) -> Result<(), Unanswered> {
        let asks = [Method::GET, Method::HEAD, Method::POST];
        let effect = if asks.contains(&self.method) {
            self.effect
        } else {
            Effect::Changes
        };
        let url = Url::parse(self.url).ok();
        let host = url.as_ref().and_then(Url::host_str);
        effect.may_go(self.method.as_str(), host.unwrap_or("a partner"))
    }
}

/// How the server is held to its certificate, where that is not the
/// family's own way.
#[derive(Default)]
struct Server {
    /// These anchors, in place of the family's.
    only: Option<Anchors>,
    /// Its chain and not its name.
    any_name: bool,
    pin: Option<Pin>,
}

/// Connections open and being opened, by destination.
#[derive(Default)]
struct Sockets {
    held: Mutex<Held>,
    freed: Notify,
}

#[derive(Default)]
struct Held {
    total: usize,
    per: HashMap<(String, u16), usize>,
    /// Whether the line that says requests are waiting stands.
    waiting_said: bool,
}

impl Sockets {
    fn held(&self) -> std::sync::MutexGuard<'_, Held> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A place, once there is one; the caller bounds the wait.
    async fn place(
        self: &Arc<Self>,
        to: (String, u16),
        per_host: usize,
        in_all: usize,
    ) -> Place {
        loop {
            let mut freed = pin!(self.freed.notified());
            // Listening before looking, so a place freed between the two is
            // not missed.
            freed.as_mut().enable();
            {
                let mut held = self.held();
                let here = held.per.get(&to).copied().unwrap_or(0);
                if here < per_host && held.total < in_all {
                    held.total += 1;
                    held.per.insert(to.clone(), here + 1);
                    return Place {
                        sockets: self.clone(),
                        to,
                    };
                }
                if !held.waiting_said {
                    held.waiting_said = true;
                    tracing::warn!(
                        "{}outbound: requests are waiting for a connection: \
                         {} are open in all and {} to {}:{} \
                         (federation.outboundMaxTotalSockets, \
                         federation.outboundMaxSockets). Said again only \
                         after none has waited.",
                        tag(codes::STS_HTTP_0032),
                        held.total,
                        here,
                        to.0,
                        to.1
                    );
                }
            }
            freed.await;
        }
    }
}

/// A connection's place among those allowed, given back when it is dropped.
struct Place {
    sockets: Arc<Sockets>,
    to: (String, u16),
}

impl Drop for Place {
    fn drop(&mut self) {
        {
            let mut held = self.sockets.held();
            held.total = held.total.saturating_sub(1);
            let left = held.per.get(&self.to).map_or(0, |n| n - 1);
            if left == 0 {
                held.per.remove(&self.to);
            } else {
                held.per.insert(self.to.clone(), left);
            }
            if held.total == 0 {
                held.waiting_said = false;
            }
        }
        self.sockets.freed.notify_waiters();
    }
}

enum Socket {
    Plain(TcpStream),
    Tls(tokio_openssl::SslStream<TcpStream>),
    /// A socket of this host ([`OutboundDoor::get_local`]).
    Local(UnixStream),
}

/// An open connection. Dropped, it is closed and its place given back.
pub struct Connection {
    socket: Socket,
    /// None for one its caller counts ([`OutboundDoor::connect_kept`]).
    place: Option<Place>,
}

impl AsyncRead for Connection {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut Context<'_>,
        into: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match &mut self.socket {
            Socket::Plain(s) => std::pin::Pin::new(s).poll_read(cx, into),
            Socket::Tls(s) => std::pin::Pin::new(s).poll_read(cx, into),
            Socket::Local(s) => std::pin::Pin::new(s).poll_read(cx, into),
        }
    }
}

impl AsyncWrite for Connection {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match &mut self.socket {
            Socket::Plain(s) => std::pin::Pin::new(s).poll_write(cx, bytes),
            Socket::Tls(s) => std::pin::Pin::new(s).poll_write(cx, bytes),
            Socket::Local(s) => std::pin::Pin::new(s).poll_write(cx, bytes),
        }
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        match &mut self.socket {
            Socket::Plain(s) => std::pin::Pin::new(s).poll_flush(cx),
            Socket::Tls(s) => std::pin::Pin::new(s).poll_flush(cx),
            Socket::Local(s) => std::pin::Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        match &mut self.socket {
            Socket::Plain(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            Socket::Tls(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            Socket::Local(s) => std::pin::Pin::new(s).poll_shutdown(cx),
        }
    }
}

/// Where the body of an answer goes.
#[derive(Clone, Copy, Debug)]
pub enum Keep<'a> {
    Memory,
    /// A file this makes, where the status is 200. A body that ends early or
    /// is too large leaves part of itself there.
    File(&'a std::path::Path),
}

/// A document an operator's own command names, whatever it is of.
#[derive(Debug)]
pub struct Fetch<'a> {
    /// https alone.
    pub url: &'a str,
    pub agent: &'a str,
    /// Longest wait for the next byte. There is no other limit in time.
    pub idle: Duration,
    pub cap: usize,
    pub into: Keep<'a>,
}

/// An HTTP request whose destination is settled.
struct Exchange {
    to: Destination,
    /// The socket of this host it goes over, in place of `to`.
    local: Option<String>,
    effect: Effect,
    url: Url,
    method: Method,
    headers: HeaderMap,
    body: Vec<u8>,
    timeout: Duration,
    cap: usize,
}

/// What the door is made of.
pub struct Parts {
    pub settings: Arc<Settings>,
    pub mode: Arc<Mode>,
    pub hosts: Hosts,
    pub policy: Policy,
    pub profiles: Arc<TlsProfiles>,
    pub roots: Arc<RootStore>,
    pub files: Arc<dyn NamedFiles>,
    pub resolver: Arc<dyn Resolver>,
    pub version: String,
}

pub struct OutboundDoor {
    parts: Parts,
    contexts: tls::Contexts,
    sockets: Arc<Sockets>,
    /// Certificate trust, which is itself a caller of this door.
    trust: OnceLock<Weak<Door>>,
}

impl OutboundDoor {
    // Hot path: a constructor.
    pub fn new(parts: Parts) -> OutboundDoor {
        OutboundDoor {
            parts,
            contexts: tls::Contexts::default(),
            sockets: Arc::new(Sockets::default()),
            trust: OnceLock::new(),
        }
    }

    /// The door that assesses a peer, once it is built. Until then a
    /// connection that is to be assessed is refused.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn assessed_by(&self, door: &Arc<Door>) {
        if self.trust.set(Arc::downgrade(door)).is_err() {
            tracing::debug!("the outbound door has its assessor already");
        }
    }

    fn whole(&self, key: &str, least: i64) -> i64 {
        self.parts.settings.value_of(key).as_int().max(least)
    }

    fn millis(&self, key: &str, least: i64) -> Duration {
        let ms = self.whole(key, least);
        Duration::from_millis(u64::try_from(ms).unwrap_or(0))
    }

    /// `version.userAgent(what)`.
    fn agent(&self, what: &str) -> String {
        if self.parts.mode.publishes_build_detail() {
            format!("sts/{} ({what})", self.parts.version)
        } else {
            format!("sts ({what})")
        }
    }

    /// `https.get()` of an operator's command: the host is let through
    /// because they named it, and is vetted as any other is; the server's
    /// certificate is verified in every mode. A redirect is the answer.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn fetch(&self, of: Fetch<'_>) -> Result<Answer, Unanswered> {
        let url = Url::parse(of.url)
            .map_err(|_| Unanswered::new(How::Url, "it is not a URL"))?;
        if url.scheme() != "https" {
            let why =
                format!("only https addresses are fetched, not {}", of.url);
            return Err(Unanswered::new(How::Url, why));
        }
        let host = url.host_str().unwrap_or("").to_string();
        let named = Exemption {
            implicit_suffixes: vec![host.clone()],
            ..Exemption::default()
        };
        let vetted = self.parts.hosts.vet(&host, &named).await?;
        let policy = &self.parts.policy;
        let anchors = policy.anchors(FEDERATION.use_case, &[]);
        let anchors = anchors
            .map_err(|no| Unanswered::coded(How::Build, no.code, no.why))?;
        let agent = HeaderValue::try_from(self.agent(of.agent))
            .map_err(|e| Unanswered::new(How::Build, e.to_string()))?;
        let mut headers = HeaderMap::new();
        headers.insert(hyper::header::USER_AGENT, agent);
        let asked = Exchange {
            local: None,
            to: Destination {
                host,
                port: url.port_or_known_default().unwrap_or(443),
                address: vetted.address,
                path: Some(url.path().to_string()),
                tls: Some(Tls {
                    verify: Verify::Against(anchors),
                    identity: None,
                    assess: true,
                    pin: None,
                }),
            },
            effect: Effect::Asks,
            url,
            method: Method::GET,
            headers,
            body: Vec::new(),
            timeout: of.idle,
            cap: of.cap,
        };
        unit::waiting(self.exchange_now(asked, of.into)).await
    }

    /// An HTTP request, and its answer whatever the status.
    #[tracing::instrument(level = "debug", skip_all, fields(what = ask.family.what))]
    pub async fn send(&self, ask: Ask<'_>) -> Result<Answer, Unanswered> {
        self.ask(ask, Server::default()).await
    }

    /// [`OutboundDoor::send`], the server verified against these CA
    /// certificates and NO others: `requestConfigured()`'s `ca`, which takes
    /// the place of the family's anchors where [`Ask::ca`] is beside them.
    /// One certificate in each text.
    #[tracing::instrument(level = "debug", skip_all, fields(what = ask.family.what))]
    pub async fn send_trusting_only(
        &self,
        ask: Ask<'_>,
        pems: Vec<String>,
    ) -> Result<Answer, Unanswered> {
        let server = Server {
            only: Some(Anchors {
                system: false,
                pems,
            }),
            any_name: false,
            pin: None,
        };
        self.ask(ask, server).await
    }

    /// The same, the server held to `pin` besides. By the family's anchors
    /// where no certificate is given.
    #[tracing::instrument(level = "debug", skip_all, fields(what = ask.family.what))]
    pub async fn send_pinned(
        &self,
        ask: Ask<'_>,
        pems: Vec<String>,
        pin: Option<Pin>,
    ) -> Result<Answer, Unanswered> {
        let only = (!pems.is_empty()).then_some(Anchors {
            system: false,
            pems,
        });
        let server = Server {
            only,
            any_name: false,
            pin,
        };
        self.ask(ask, server).await
    }

    /// The same, the server's chain verified and its NAME not
    /// (`requestConfigured()`'s `chainOnly`): for a server the administrator
    /// reaches at an address its certificate does not name. By the family's
    /// anchors where no certificate is given.
    #[tracing::instrument(level = "debug", skip_all, fields(what = ask.family.what))]
    pub async fn send_to_any_name(
        &self,
        ask: Ask<'_>,
        pems: Vec<String>,
    ) -> Result<Answer, Unanswered> {
        let only = (!pems.is_empty()).then_some(Anchors {
            system: false,
            pems,
        });
        let server = Server {
            only,
            any_name: true,
            pin: None,
        };
        self.ask(ask, server).await
    }

    /// Which hosts may be dialled.
    // Hot path: an accessor.
    pub fn hosts(&self) -> &Hosts {
        &self.parts.hosts
    }

    /// The policy of every family's requests.
    // Hot path: an accessor.
    pub fn policy(&self) -> &Policy {
        &self.parts.policy
    }

    /// Boxed, so that a caller's own futures do not carry the type of a
    /// whole HTTP exchange each.
    fn ask<'a>(
        &'a self,
        ask: Ask<'a>,
        server: Server,
    ) -> BoxFuture<'a, Result<Answer, Unanswered>> {
        Box::pin(self.ask_in(ask, server))
    }

    async fn ask_in(
        &self,
        ask: Ask<'_>,
        server: Server,
    ) -> Result<Answer, Unanswered> {
        ask.may_go()?;
        self.parts
            .policy
            .sends(ask.family)
            .map_err(|why| Unanswered::new(How::Off, why))?;
        let url = Url::parse(ask.url)
            .map_err(|_| Unanswered::new(How::Url, "it is not a URL"))?;
        let host = url.host_str().unwrap_or("").to_string();
        let secure = match url.scheme() {
            "https" => true,
            "http" => false,
            other => {
                return Err(Unanswered::new(
                    How::Url,
                    format!("only http and https are dialled, not {other}:"),
                ))
            }
        };
        if !secure && !ask.signed_artifact {
            self.parts.policy.plain_http(ask.family, &host).map_err(
                |refused| Unanswered {
                    unresolved: false,
                    how: How::Url,
                    code: refused.code,
                    why: refused.why,
                },
            )?;
        }
        let mut headers = HeaderMap::new();
        for (name, value) in &ask.headers {
            let unsendable = |_| {
                Unanswered::new(
                    How::Build,
                    format!("the {name} header cannot be sent"),
                )
            };
            headers.append(
                HeaderName::try_from(*name)
                    .map_err(|e| unsendable(e.to_string()))?,
                HeaderValue::try_from(value)
                    .map_err(|e| unsendable(e.to_string()))?,
            );
        }
        if let Ok(agent) = HeaderValue::try_from(self.agent(ask.agent)) {
            headers.insert(hyper::header::USER_AGENT, agent);
        }
        let vetted = self.parts.hosts.vet(&host, &ask.exemption).await?;
        let tls = if secure {
            let policy = &self.parts.policy;
            let verify = if policy.skips_verification(ask.family) {
                Verify::Nobody
            } else {
                let anchors = match server.only {
                    Some(only) => only,
                    None => policy
                        .anchors(ask.family.use_case, &ask.ca)
                        .map_err(|refused| {
                            Unanswered::coded(
                                How::Build,
                                refused.code,
                                refused.why,
                            )
                        })?,
                };
                if server.any_name {
                    Verify::ChainAgainst(anchors)
                } else {
                    Verify::Against(anchors)
                }
            };
            Some(Tls {
                verify,
                identity: ask.identity,
                assess: true,
                pin: server.pin,
            })
        } else {
            None
        };
        self.exchange(Exchange {
            local: None,
            effect: ask.effect,
            to: Destination {
                host,
                port: url.port_or_known_default().unwrap_or(443),
                address: vetted.address,
                path: Some(url.path().to_string()),
                tls,
            },
            url,
            method: ask.method,
            headers,
            body: ask.body,
            timeout: ask.timeout,
            cap: ask.cap,
        })
        .await
    }

    /// A connection to a host that was vetted, its TLS done and its peer
    /// accepted. `effect` is of all that will be said over it.
    #[tracing::instrument(level = "debug", skip_all, fields(host = %to.host))]
    pub async fn connect(
        &self,
        to: &Destination,
        effect: Effect,
    ) -> Result<Connection, Unanswered> {
        effect.may_go("connection", &to.host)?;
        unit::waiting(async {
            let place = self.placed(to).await;
            self.connected(to, Some(place)).await
        })
        .await
    }

    /// The same for a connection the caller KEEPS and counts itself, against
    /// a limit of its own (`attributeSources.poolSize`): it takes no place
    /// among the family's, which a pool standing idle would use up.
    #[tracing::instrument(level = "debug", skip_all, fields(host = %to.host))]
    pub async fn connect_kept(
        &self,
        to: &Destination,
        effect: Effect,
    ) -> Result<Connection, Unanswered> {
        effect.may_go("connection", &to.host)?;
        unit::waiting(self.connected(to, None)).await
    }

    async fn placed(&self, to: &Destination) -> Place {
        let per_host = self.whole("federation.outboundMaxSockets", 1);
        let in_all = self
            .whole("federation.outboundMaxTotalSockets", 1)
            .max(per_host);
        self.sockets
            .place(
                (to.host.to_lowercase(), to.port),
                usize::try_from(per_host).unwrap_or(1),
                usize::try_from(in_all).unwrap_or(1),
            )
            .await
    }

    async fn connected(
        &self,
        to: &Destination,
        place: Option<Place>,
    ) -> Result<Connection, Unanswered> {
        let bound = self.millis("federation.outboundConnectTimeoutMs", 100);
        let opened = timeout(bound, async {
            let tcp = self.dial(to).await?;
            match &to.tls {
                None => Ok(Socket::Plain(tcp)),
                Some(tls) => self.handshake(tcp, to, tls).await,
            }
        })
        .await;
        let socket = match opened {
            Ok(socket) => socket?,
            Err(_) => {
                let why = format!(
                    "no connection to {}:{} was made within {} ms \
                     (federation.outboundConnectTimeoutMs)",
                    to.host,
                    to.port,
                    bound.as_millis()
                );
                tracing::warn!("{}outbound: {why}.", tag(codes::STS_HTTP_0034));
                return Err(Unanswered::coded(
                    How::TimedOut,
                    codes::STS_HTTP_0034,
                    why,
                ));
            }
        };
        let connection = Connection { socket, place };
        self.assess(connection, to).await
    }

    /// Takes a plain connection to TLS (STARTTLS), its peer accepted.
    #[tracing::instrument(level = "debug", skip_all, fields(host = %to.host))]
    pub async fn secure(
        &self,
        plain: Connection,
        to: &Destination,
    ) -> Result<Connection, Unanswered> {
        let (Socket::Plain(tcp), Some(tls)) = (plain.socket, &to.tls) else {
            return Err(Unanswered::new(
                How::Build,
                "the connection is TLS already, or nothing says how to \
                 verify it",
            ));
        };
        let bound = self.millis("federation.outboundConnectTimeoutMs", 100);
        let done = timeout(bound, self.handshake(tcp, to, tls));
        let socket = unit::waiting(done).await.map_err(|_| {
            Unanswered::coded(
                How::TimedOut,
                codes::STS_HTTP_0034,
                "the TLS handshake did not finish in time",
            )
        })??;
        let connection = Connection {
            socket,
            place: plain.place,
        };
        self.assess(connection, to).await
    }

    async fn dial(&self, to: &Destination) -> Result<TcpStream, Unanswered> {
        let addresses = match to.address {
            Some(address) => vec![address],
            None => self
                .parts
                .resolver
                .lookup(to.host.trim_matches(['[', ']']))
                .await
                .map_err(network)?,
        };
        let mut last = network("the name has no address");
        for address in addresses {
            match TcpStream::connect(SocketAddr::new(address, to.port)).await {
                Ok(tcp) => {
                    if let Err(e) = tcp.set_nodelay(true) {
                        tracing::debug!("no TCP_NODELAY: {e}");
                    }
                    return Ok(tcp);
                }
                Err(e) => last = network(e),
            }
        }
        Err(last)
    }

    /// Asks certificate trust about the peer. Its own time: a responder may
    /// be asked, under the bounds revocation has.
    async fn assess(
        &self,
        connection: Connection,
        to: &Destination,
    ) -> Result<Connection, Unanswered> {
        if let (Socket::Tls(stream), Some(tls)) = (&connection.socket, &to.tls)
        {
            self.accept_peer(stream.ssl(), to, tls).await?;
        }
        Ok(connection)
    }

    /// `guard()`: an exchange within the deadline.
    async fn exchange(&self, asked: Exchange) -> Result<Answer, Unanswered> {
        let deadline = self
            .millis("federation.outboundDeadlineMs", 0)
            .max(asked.timeout);
        let place = format!("{}:{}", asked.to.host, asked.to.port);
        let asked = timeout(deadline, self.exchange_now(asked, Keep::Memory));
        match unit::waiting(asked).await {
            Ok(answered) => answered,
            Err(_) => {
                let why = format!(
                    "the request to {place} was not finished within {} ms \
                     (federation.outboundDeadlineMs)",
                    deadline.as_millis()
                );
                tracing::warn!("{}outbound: {why}.", tag(codes::STS_HTTP_0033));
                Err(Unanswered::coded(How::TimedOut, codes::STS_HTTP_0033, why))
            }
        }
    }

    async fn exchange_now(
        &self,
        asked: Exchange,
        into: Keep<'_>,
    ) -> Result<Answer, Unanswered> {
        let request = request_of(&asked)?;
        let connection = match &asked.local {
            None => self.connect(&asked.to, asked.effect).await?,
            Some(at) => Connection {
                socket: Socket::Local(
                    UnixStream::connect(at).await.map_err(network)?,
                ),
                place: None,
            },
        };
        let (mut sender, conversation) =
            hyper::client::conn::http1::Builder::new()
                .max_buf_size(ANSWER_HEADERS_MAX)
                .handshake::<_, Body>(TokioIo::new(connection))
                .await
                .map_err(network)?;
        let quiet = || {
            Unanswered::new(
                How::TimedOut,
                format!(
                    "nothing was received for {} ms",
                    asked.timeout.as_millis()
                ),
            )
        };
        let work = async {
            let answer = timeout(asked.timeout, sender.send_request(request))
                .await
                .map_err(|_| quiet())?
                .map_err(network)?;
            let (head, body) = answer.into_parts();
            let mut body = Body::new(body).into_data_stream();
            let mut read: Vec<u8> = Vec::new();
            let unkept = |e: std::io::Error| {
                Unanswered::new(How::Build, format!("it was not kept: {e}"))
            };
            let mut file = match into {
                Keep::File(at) if head.status == hyper::StatusCode::OK => {
                    let made = tokio::fs::File::create_new(at).await;
                    Some(made.map_err(unkept)?)
                }
                _ => None,
            };
            let mut received = 0;
            while let Some(part) = timeout(asked.timeout, body.next())
                .await
                .map_err(|_| quiet())?
            {
                let part = part.map_err(network)?;
                received += part.len();
                if received > asked.cap {
                    return Err(Unanswered::new(
                        How::TooLarge,
                        format!(
                            "it answered with more than {} bytes",
                            asked.cap
                        ),
                    ));
                }
                match &mut file {
                    Some(file) => {
                        file.write_all(&part).await.map_err(unkept)?
                    }
                    None => read.extend_from_slice(&part),
                }
            }
            if let Some(mut file) = file {
                file.flush().await.map_err(unkept)?;
            }
            Ok(Answer {
                status: head.status.as_u16(),
                headers: head.headers,
                body: read,
            })
        };
        beside(work, conversation).await
    }
}

/// Runs an exchange beside the connection that carries it: the connection
/// may end first, with the end of the answer still to be read.
async fn beside<T>(
    work: impl Future<Output = T>,
    connection: impl Future<Output = hyper::Result<()>>,
) -> T {
    let mut work = pin!(work);
    tokio::select! {
        done = &mut work => done,
        ended = connection => {
            if let Err(e) = ended {
                tracing::debug!("an outbound connection ended: {e}");
            }
            work.await
        }
    }
}

/// The request as it is written, within what a request may be.
fn request_of(asked: &Exchange) -> Result<Request<Body>, Unanswered> {
    let url = &asked.url;
    let target = match url.query() {
        Some(query) => format!("{}?{query}", url.path()),
        None => url.path().to_string(),
    };
    if target.len() > REQUEST_TARGET_MAX {
        return Err(Unanswered::coded(
            How::Build,
            codes::STS_HTTP_0035,
            format!(
                "its path and query are {} bytes, and at most \
                 {REQUEST_TARGET_MAX} are sent",
                target.len()
            ),
        ));
    }
    let host = match url.port() {
        Some(port) => format!("{}:{port}", asked.to.host),
        None => asked.to.host.clone(),
    };
    let mut request = Request::builder()
        .method(asked.method.clone())
        .uri(target)
        .body(if asked.body.is_empty() {
            Body::empty()
        } else {
            Body::from(asked.body.clone())
        })
        .map_err(|e| Unanswered::new(How::Build, e.to_string()))?;
    let headers = request.headers_mut();
    headers.extend(asked.headers.clone());
    headers.insert(
        hyper::header::HOST,
        HeaderValue::try_from(host)
            .map_err(|e| Unanswered::new(How::Build, e.to_string()))?,
    );
    headers
        .insert(hyper::header::CONNECTION, HeaderValue::from_static("close"));
    let size: usize = headers
        .iter()
        .map(|(name, value)| name.as_str().len() + value.len() + 4)
        .sum();
    if size > HEADERS_MAX {
        return Err(Unanswered::coded(
            How::Build,
            codes::STS_HTTP_0036,
            format!(
                "its headers are {size} bytes, and at most {HEADERS_MAX} \
                 are sent"
            ),
        ));
    }
    Ok(request)
}

// ---------------------------------------------------------------------------
// Certificate trust's port.
// ---------------------------------------------------------------------------

/// A vetted address in the port's spelling, and back.
fn address_text(vetted: sts_trust::outbound::hosts::Vetted) -> Option<String> {
    vetted.address.map(|address| address.to_string())
}

fn address_of(text: Option<&String>) -> Result<Option<IpAddr>, String> {
    text.map(|text| {
        text.parse::<IpAddr>()
            .map_err(|_| "the vetted address is not an address".to_string())
    })
    .transpose()
}

fn trusting(trust: ports::TlsTrust) -> Tls {
    Tls {
        verify: Verify::Against(sts_trust::outbound::policy::Anchors {
            system: trust.system,
            pems: trust.pems,
        }),
        identity: None,
        assess: false,
        pin: None,
    }
}

impl OutboundDoor {
    async fn trust_fetch(&self, asked: HttpRequest) -> HttpOutcome {
        let built = Url::parse(&asked.url)
            .map_err(|e| e.to_string())
            .and_then(|url| Ok((url, address_of(asked.address.as_ref())?)));
        let (url, address) = match built {
            Ok(built) => built,
            Err(why) => return HttpOutcome::Failed(why),
        };
        let mut headers = HeaderMap::new();
        for (name, value) in [
            (hyper::header::USER_AGENT, &asked.user_agent),
            (hyper::header::ACCEPT, &asked.accept),
            (hyper::header::CONTENT_TYPE, &asked.content_type),
        ] {
            if value.is_empty() {
                continue;
            }
            match HeaderValue::try_from(value) {
                Ok(value) => {
                    headers.insert(name, value);
                }
                Err(e) => return HttpOutcome::Failed(e.to_string()),
            }
        }
        let answered = self
            .exchange(Exchange {
                local: None,
                // A status, a list or a certificate: OCSP asks by POST.
                effect: Effect::Asks,
                to: Destination {
                    host: url.host_str().unwrap_or("").to_string(),
                    port: url.port_or_known_default().unwrap_or(443),
                    address,
                    path: Some(url.path().to_string()),
                    tls: (url.scheme() == "https")
                        .then(|| trusting(asked.trust)),
                },
                url,
                method: if asked.body.is_some() {
                    Method::POST
                } else {
                    Method::GET
                },
                headers,
                body: asked.body.unwrap_or_default(),
                timeout: asked.timeout,
                cap: asked.cap,
            })
            .await;
        match answered {
            Ok(answer) => HttpOutcome::Answered {
                status: answer.status,
                location: answer.header("location").to_string(),
                body: answer.body,
            },
            Err(e) if e.how == How::TooLarge => HttpOutcome::TooLarge,
            Err(e) if e.how == How::TimedOut => HttpOutcome::TimedOut,
            Err(e) => HttpOutcome::Failed(e.why),
        }
    }

    async fn trust_search(&self, asked: LdapRequest) -> LdapOutcome {
        let address = match address_of(asked.address.as_ref()) {
            Ok(address) => address,
            Err(why) => return LdapOutcome::Failed(why),
        };
        let search = match ldap::search_request(&asked) {
            Ok(search) => search,
            Err(why) => return LdapOutcome::Failed(why),
        };
        let to = Destination {
            host: asked.host.clone(),
            port: asked.port,
            address,
            path: None,
            tls: asked.tls.then(|| trusting(asked.trust)),
        };
        let work = async {
            match self.connect(&to, Effect::Asks).await {
                Ok(connection) => {
                    ldap::search(connection, &search, asked.cap).await
                }
                Err(e) if e.how == How::TimedOut => LdapOutcome::TimedOut,
                Err(e) => LdapOutcome::Failed(e.why),
            }
        };
        unit::waiting(timeout(asked.timeout, work))
            .await
            .unwrap_or(LdapOutcome::TimedOut)
    }
}

impl ports::Outbound for OutboundDoor {
    fn list_permits(&self, host: &str) -> Result<(), Option<String>> {
        self.parts.hosts.list_permits(host).map_err(|refused| {
            // The engine words a plain refusal by the list itself.
            let address = host.trim_matches(['[', ']']).parse::<IpAddr>();
            (refused.kind == sts_trust::outbound::hosts::Kind::Internal
                && address.is_ok())
            .then_some(refused.why)
        })
    }

    fn vet_host<'a>(
        &'a self,
        host: &'a str,
        chain_named: bool,
    ) -> BoxFuture<'a, Result<Option<String>, String>> {
        Box::pin(async move {
            let exemption = Exemption {
                chain_named,
                ..Exemption::default()
            };
            let vetted = self.parts.hosts.vet(host, &exemption).await;
            vetted.map(address_text).map_err(|refused| refused.why)
        })
    }

    fn vet_exempt_host<'a>(
        &'a self,
        host: &'a str,
    ) -> BoxFuture<'a, Result<Option<String>, String>> {
        Box::pin(async move {
            let vetted = self.parts.hosts.vet_exempt(host).await;
            vetted.map(address_text).map_err(|refused| refused.why)
        })
    }

    fn http(&self, request: HttpRequest) -> BoxFuture<'_, HttpOutcome> {
        Box::pin(self.trust_fetch(request))
    }

    fn ldap(&self, request: LdapRequest) -> BoxFuture<'_, LdapOutcome> {
        Box::pin(self.trust_search(request))
    }
}

#[cfg(test)]
pub(crate) mod tests;
