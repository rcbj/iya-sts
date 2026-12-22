// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE KDC'S TWO SOCKETS (`kerberos/krb5_kdc.js`'s `listen()`): TCP, each
//! message behind four bytes of length, and UDP, a message a datagram, on
//! the port TCP was given. One pair for every trust realm: which KDC
//! answers is in the message.
//!
//! A socket that cannot be bound is recorded and the service goes on
//! without it. An idle connection is kept and none is refused for their
//! number, as in Node.

use std::net::SocketAddr;
use std::sync::Arc;

use serde_json::json;
use sts_audit::AuditLog;
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::realm::{self as ambient, DEFAULT_ID};
use sts_core::unit::background;
use sts_kerberos::kkdcp::{tcp_frame, tcp_unframe, TcpFrame};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

use super::basics::audit_failure;
use super::{KerberosFamily, Via};
use crate::family::FamilyListener;

/// More than any datagram holds.
const DATAGRAM: usize = 65_535;

/// Why a socket's tasks are nobody's part.
const LISTENS: &str = "a listener, started before any operation";
/// Why an exchange is nobody's part.
const ANSWERS: &str = "a client's own exchange, begun by no operation";

/// The KDC's two sockets, as the runtime's listen step starts them.
pub struct Sockets(pub Arc<KerberosFamily>);

impl FamilyListener for Sockets {
    fn name(&self) -> &'static str {
        "krb5"
    }

    /// `listen()`. A failure is said here under its own code, as Node says
    /// it, and is no failure of the listen step's.
    fn listen(&self, host: &str) -> Result<(), String> {
        let family = &self.0;
        let settings = &family.shared.deps.settings;
        let port = settings.value_of("krb5.kdcPort").as_int();
        let port = u16::try_from(port).unwrap_or(0);
        let failed = |code: ErrorCode, socket: &str, port: u16, why: String| {
            tracing::error!(
                "{}krb5: the {socket} listener on port {port} failed: {why}",
                tag(code)
            );
        };
        let host = host.trim_matches(['[', ']']);
        let tcp = std::net::TcpListener::bind((host, port)).and_then(|tcp| {
            tcp.set_nonblocking(true)?;
            TcpListener::from_std(tcp)
        });
        let tcp = match tcp {
            Ok(tcp) => tcp,
            Err(e) => {
                let mut why = e.to_string();
                if e.kind() == std::io::ErrorKind::PermissionDenied {
                    why.push_str(
                        " — port 88 is privileged. Set KRB5_KDC_PORT to \
                         something above 1024 for a host run, and add that \
                         port to the api's krb5AllowedPorts or the relay \
                         will refuse to reach it.",
                    );
                }
                failed(codes::STS_KRB_0052, "TCP", port, why);
                return Ok(());
            }
        };
        let port = tcp.local_addr().map_or(port, |a| a.port());
        let realm = family.principals.contexts.name_of(DEFAULT_ID);
        tracing::info!("krb5: KDC listening on TCP {port} for realm {realm}");
        let udp = std::net::UdpSocket::bind((host, port)).and_then(|udp| {
            udp.set_nonblocking(true)?;
            UdpSocket::from_std(udp)
        });
        let udp = match udp {
            Ok(udp) => {
                tracing::info!(
                    "krb5: KDC listening on UDP {port} for realm {realm}"
                );
                Some(Arc::new(udp))
            }
            Err(e) => {
                failed(codes::STS_KRB_0053, "UDP", port, e.to_string());
                None
            }
        };
        family.serve(background(LISTENS, accept(family.clone(), tcp, port)));
        if let Some(udp) = udp {
            family.serve(background(LISTENS, datagrams(family.clone(), udp)));
        }
        // Every realm's KDC made ready now, rather than at its first
        // request, which waits for its own realm only.
        let ready = family.clone();
        family.serve(background(LISTENS, async move {
            for realm in ready.shared.deps.registry.list() {
                let id = realm.id.clone();
                ambient::run(realm, ready.prepare(&id)).await;
            }
        }));
        Ok(())
    }
}

async fn accept(family: Arc<KerberosFamily>, tcp: TcpListener, port: u16) {
    loop {
        match tcp.accept().await {
            Ok((stream, peer)) => {
                background(
                    ANSWERS,
                    connection(family.clone(), stream, peer, port),
                );
            }
            Err(e) => {
                tracing::debug!("krb5: an accept failed: {e}");
                // Out of descriptors, it may be: those who hold them first.
                tokio::task::yield_now().await;
            }
        }
    }
}

// A hot path (every connection): no span of its own.
async fn connection(
    family: Arc<KerberosFamily>,
    mut stream: TcpStream,
    peer: SocketAddr,
    port: u16,
) {
    let mut buffer: Vec<u8> = Vec::new();
    let mut chunk = vec![0u8; 16 * 1024];
    loop {
        match stream.read(&mut chunk).await {
            Ok(0) => return,
            Ok(n) => buffer.extend_from_slice(&chunk[..n]),
            Err(e) => {
                tracing::debug!("krb5: {peer}: a read ended: {e}");
                return;
            }
        }
        let most = family.shared.deps.settings.value_of("krb5.maxRequestBytes");
        let most = usize::try_from(most.as_int()).unwrap_or(0);
        if buffer.len() > most {
            tracing::warn!(
                "krb5: a TCP client at {peer} sent more than {most} bytes \
                 (krb5.maxRequestBytes); closing"
            );
            let what = "a TCP request to the KDC exceeded \
                        krb5.maxRequestBytes and the connection was closed";
            refused(&family, peer, port, codes::STS_KRB_0049, what);
            return;
        }
        loop {
            let message = match tcp_unframe(&buffer) {
                TcpFrame::Incomplete => break,
                TcpFrame::ReservedBit => {
                    tracing::warn!(
                        "krb5: a TCP client at {peer} sent a length prefix \
                         with the reserved top bit set; closing"
                    );
                    let what = "a TCP request to the KDC carried a length \
                                prefix with the reserved top bit set and the \
                                connection was closed";
                    refused(&family, peer, port, codes::STS_KRB_0050, what);
                    return;
                }
                TcpFrame::Message { message, rest } => {
                    buffer = rest;
                    message
                }
            };
            let address = peer.ip().to_string();
            match family.exchange(message, Via::Tcp, address, None).await {
                Ok(reply) => {
                    let framed = tcp_frame(&reply.bytes);
                    if let Err(e) = stream.write_all(&framed).await {
                        tracing::debug!("krb5: {peer}: a write failed: {e}");
                        return;
                    }
                }
                Err(why) => {
                    tracing::error!(
                        "{}krb5: failed to build a reply: {why}",
                        tag(codes::STS_KRB_0051)
                    );
                    return;
                }
            }
        }
    }
}

fn refused(
    family: &KerberosFamily,
    peer: SocketAddr,
    port: u16,
    code: ErrorCode,
    what: &str,
) {
    let audit = &family.shared.deps.audit;
    AuditLog::with_source(&peer.ip().to_string(), || {
        audit_failure(
            audit,
            code,
            &json!({ "target": format!("KDC TCP {port}"), "summary": what }),
        );
    });
}

async fn datagrams(family: Arc<KerberosFamily>, udp: Arc<UdpSocket>) {
    let mut buffer = vec![0u8; DATAGRAM];
    loop {
        let (n, peer) = match udp.recv_from(&mut buffer).await {
            Ok(got) => got,
            Err(e) => {
                // One sender's unreachable port, told to this socket.
                tracing::debug!("krb5: a datagram was not read: {e}");
                continue;
            }
        };
        let (family, udp) = (family.clone(), udp.clone());
        let message = buffer[..n].to_vec();
        background(ANSWERS, async move {
            let address = peer.ip().to_string();
            match family.exchange(message, Via::Udp, address, None).await {
                Ok(reply) => {
                    if let Err(e) = udp.send_to(&reply.bytes, peer).await {
                        tracing::debug!(
                            "krb5: {peer}: a datagram was not sent: {e}"
                        );
                    }
                }
                Err(why) => tracing::error!(
                    "{}krb5: failed to build a UDP reply: {why}",
                    tag(codes::STS_KRB_0051)
                ),
            }
        });
    }
}
