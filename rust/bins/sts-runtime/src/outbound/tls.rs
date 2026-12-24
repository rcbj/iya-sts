// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The TLS of the outbound door: a client context made from a profile, the
//! anchors and a client certificate; the handshake; and whether the peer
//! that answered is accepted (`outbound_tls.ts`'s `holdSocket()` and
//! `checkServerIdentity`).

use std::collections::VecDeque;
use std::net::IpAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::{Mutex, PoisonError, Weak};
use std::time::{Duration, Instant};

use openssl::error::ErrorStack;
use openssl::ssl::{
    Ssl, SslContext, SslContextBuilder, SslMethod, SslOptions, SslRef,
    SslVerifyMode, SslVersion, StatusType,
};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_pki::listener::{open_anchors, open_identity, split_pem_certificates};
use sts_pki::path::build::chain_rule_problem_under;
use sts_trust::checks::Ask;
use sts_trust::door::Door;
use sts_trust::outbound::identity::names_host;
use sts_trust::outbound::policy::Anchors;
use sts_trust::outbound::profiles::{Builds, Going, Profile, Version};
use sts_trust::ports::SystemRoots;
use sts_trust::truststores::IN_CLUSTER_CA;
use tokio::net::TcpStream;
use tokio_openssl::SslStream;

use super::{
    Destination, How, Identity, OutboundDoor, Socket, Tls, Unanswered,
};

const PURPOSE: &str = "tls-server-outbound";

/// Contexts kept, and for how long: a certificate file changed on disk is
/// read again after it.
const CONTEXTS_HELD: usize = 64;
const CONTEXT_LIFE: Duration = Duration::from_secs(60);

/// Who may answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verify {
    Against(Anchors),
    /// The chain and not the name: a server whose certificate names
    /// something else than the address it is reached at.
    ChainAgainst(Anchors),
    /// Development, with the family's switch on: anybody.
    Nobody,
}

/// THE ROOT STORE THIS RUNTIME SHIPS. Its OpenSSL is built from source and
/// has no store of its own, so it is the image's: `SSL_CERT_FILE` where it
/// is set, else Debian's bundle. `NODE_EXTRA_CA_CERTS` adds an operator's
/// file, as it does to a Node process. Read once, when it is first needed.
#[derive(Default)]
pub struct RootStore {
    read: std::sync::OnceLock<Roots>,
}

#[derive(Default)]
struct Roots {
    bundled: Vec<String>,
    all: Vec<String>,
}

fn certificates_in(file: &str) -> Vec<String> {
    let text = match std::fs::read_to_string(Path::new(file)) {
        Ok(text) => text,
        Err(e) => {
            tracing::error!(
                "{}outbound: the root certificates in {file} cannot be read \
                 ({e}), so no server is verified by them.",
                tag(codes::STS_CORE_0104)
            );
            return Vec::new();
        }
    };
    split_pem_certificates(&text)
        .into_iter()
        .filter(|pem| match open_anchors(std::slice::from_ref(pem)) {
            Ok(_) => true,
            Err(e) => {
                tracing::debug!("a certificate in {file} is left out: {e}");
                false
            }
        })
        .collect()
}

impl RootStore {
    fn roots(&self) -> &Roots {
        self.read.get_or_init(|| {
            let named = |name: &str| {
                std::env::var(name).ok().filter(|file| !file.is_empty())
            };
            let shipped = named("SSL_CERT_FILE").unwrap_or_else(|| {
                "/etc/ssl/certs/ca-certificates.crt".to_string()
            });
            let bundled = certificates_in(&shipped);
            let mut all = bundled.clone();
            if let Some(extra) = named("NODE_EXTRA_CA_CERTS") {
                all.extend(certificates_in(&extra));
            }
            Roots { bundled, all }
        })
    }
}

impl SystemRoots for RootStore {
    fn pems(&self) -> Vec<String> {
        self.roots().all.clone()
    }

    fn bundled(&self) -> Vec<String> {
        self.roots().bundled.clone()
    }

    fn in_cluster_ca(&self) -> String {
        std::fs::read_to_string(IN_CLUSTER_CA).unwrap_or_else(|e| {
            tracing::debug!("no Kubernetes service account CA: {e}");
            String::new()
        })
    }
}

fn version(of: Version) -> SslVersion {
    match of {
        Version::Tls10 => SslVersion::TLS1,
        Version::Tls11 => SslVersion::TLS1_1,
        Version::Tls12 => SslVersion::TLS1_2,
        Version::Tls13 => SslVersion::TLS1_3,
    }
}

/// `clientOptions()`: a profile as OpenSSL takes it.
fn shaped(profile: &Profile) -> Result<SslContextBuilder, ErrorStack> {
    let mut b = SslContextBuilder::new(SslMethod::tls_client())?;
    if profile.min_version.is_some() {
        b.set_min_proto_version(profile.min_version.map(version))?;
    }
    if profile.max_version.is_some() {
        b.set_max_proto_version(profile.max_version.map(version))?;
    }
    if !profile.tls13_suites.is_empty() {
        b.set_ciphersuites(&profile.tls13_suites.join(":"))?;
    }
    if !profile.tls12_ciphers.is_empty() {
        b.set_cipher_list(&profile.tls12_ciphers.join(":"))?;
    }
    if !profile.groups.is_empty() {
        b.set_groups_list(&profile.groups)?;
    }
    if !profile.signature_algorithms.is_empty() {
        b.set_sigalgs_list(&profile.signature_algorithms)?;
    }
    if !profile.renegotiation {
        b.set_options(SslOptions::NO_RENEGOTIATION);
    }
    if !profile.alpn.is_empty() {
        let mut wire = Vec::new();
        for one in &profile.alpn {
            // A profile's id is at most 255 bytes.
            wire.push(u8::try_from(one.len()).unwrap_or(u8::MAX));
            wire.extend_from_slice(one.as_bytes());
        }
        b.set_alpn_protos(&wire)?;
    }
    Ok(b)
}

/// Whether this process's OpenSSL takes what a profile names.
pub struct LibraryBuilds;

impl Builds for LibraryBuilds {
    fn builds(&self, profile: &Profile) -> Result<(), String> {
        shaped(profile).map(|_| ()).map_err(|e| e.to_string())
    }
}

/// What a context is made of, which is what it is kept under.
#[derive(Clone, PartialEq)]
struct Shape {
    profile: Profile,
    verify: Verify,
    identity: Option<Identity>,
}

impl Shape {
    fn build(&self, system: &[String]) -> Result<SslContext, String> {
        let words = |e: ErrorStack| e.to_string();
        let mut b = shaped(&self.profile).map_err(words)?;
        match &self.verify {
            Verify::Nobody => b.set_verify(SslVerifyMode::NONE),
            Verify::Against(anchors) | Verify::ChainAgainst(anchors) => {
                b.set_verify(SslVerifyMode::PEER);
                let store = b.cert_store_mut();
                let shipped: &[String] =
                    if anchors.system { system } else { &[] };
                for pems in [shipped, &anchors.pems] {
                    for one in open_anchors(pems)
                        .map_err(|e| format!("a CA certificate: {e}"))?
                    {
                        store.add_cert(one).map_err(words)?;
                    }
                }
            }
        }
        if let Some(own) = &self.identity {
            let opened = open_identity(&own.certificate_pem, &own.key_pem)
                .map_err(|e| format!("the client certificate: {e}"))?;
            b.set_certificate(&opened.leaf).map_err(words)?;
            b.set_private_key(&opened.key).map_err(words)?;
            b.check_private_key().map_err(words)?;
            for issuer in opened.chain {
                b.add_extra_chain_cert(issuer).map_err(words)?;
            }
        }
        Ok(b.build())
    }
}

/// The contexts in use: making one reads every root there is.
#[derive(Default)]
pub struct Contexts {
    held: Mutex<VecDeque<(Shape, SslContext, Instant)>>,
}

impl Contexts {
    fn held(
        &self,
    ) -> std::sync::MutexGuard<'_, VecDeque<(Shape, SslContext, Instant)>> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn get(&self, shape: &Shape) -> Option<SslContext> {
        let mut held = self.held();
        held.retain(|(_, _, made)| made.elapsed() < CONTEXT_LIFE);
        held.iter()
            .find(|(own, _, _)| own == shape)
            .map(|(_, context, _)| context.clone())
    }

    fn put(&self, shape: Shape, context: SslContext) {
        let mut held = self.held();
        while held.len() >= CONTEXTS_HELD {
            held.pop_front();
        }
        held.push_back((shape, context, Instant::now()));
    }
}

/// The chain a server presented, leaf first.
fn presented(ssl: &SslRef) -> Vec<Vec<u8>> {
    ssl.peer_cert_chain()
        .into_iter()
        .flatten()
        .filter_map(|one| one.to_der().ok())
        .collect()
}

/// The chain OpenSSL verified, the anchor included, or the one presented
/// where nothing was verified.
fn verified(ssl: &SslRef) -> Vec<Vec<u8>> {
    let chain: Vec<Vec<u8>> = ssl
        .verified_chain()
        .into_iter()
        .flatten()
        .filter_map(|one| one.to_der().ok())
        .collect();
    if chain.is_empty() {
        presented(ssl)
    } else {
        chain
    }
}

impl OutboundDoor {
    /// The certificate, key and anchors a profile adds.
    fn with_material(
        &self,
        profile: &Profile,
        tls: &Tls,
    ) -> Result<(Verify, Option<Identity>), Unanswered> {
        let refuse = |why: String| {
            Unanswered::coded(
                How::Build,
                codes::STS_TLS_0086,
                format!("the outbound TLS profile {}: {why}", profile.id),
            )
        };
        let read = |file: &str| {
            self.parts
                .files
                .read(file)
                .map_err(|e| refuse(format!("{file}: {}", e.message())))
        };
        let identity = match &tls.identity {
            Some(own) => Some(own.clone()),
            None if profile.certificate_file.is_empty() => None,
            None => Some(Identity {
                certificate_pem: read(&profile.certificate_file)?,
                key_pem: read(&profile.private_key_file)?,
            }),
        };
        let mut verify = tls.verify.clone();
        if let (
            Verify::Against(anchors) | Verify::ChainAgainst(anchors),
            false,
        ) = (&mut verify, profile.truststore.is_empty())
        {
            anchors.pems.extend(
                self.parts
                    .policy
                    .named_anchors(&profile.truststore)
                    .map_err(refuse)?,
            );
        }
        Ok((verify, identity))
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn handshake(
        &self,
        tcp: TcpStream,
        to: &Destination,
        tls: &Tls,
    ) -> Result<Socket, Unanswered> {
        let build = |why: String| Unanswered::new(How::Build, why);
        let host = to.host.trim_matches(['[', ']']);
        let profile = self
            .parts
            .profiles
            .profile_for(&Going {
                host,
                address: to
                    .address
                    .or_else(|| tcp.peer_addr().ok().map(|at| at.ip())),
                port: to.port,
                path: to.path.as_deref(),
            })
            .map_err(build)?;
        let (verify, identity) = self.with_material(&profile, tls)?;
        let shape = Shape {
            profile: (*profile).clone(),
            verify,
            identity,
        };
        let context = match self.contexts.get(&shape) {
            Some(context) => context,
            None => {
                let roots = self.parts.roots.clone();
                // Some hundred and fifty certificates are parsed.
                let (shape, context) = tokio::task::spawn_blocking(move || {
                    let context = shape.build(&roots.roots().all);
                    (shape, context)
                })
                .await
                .map_err(|e| build(e.to_string()))?;
                let context = context.map_err(build)?;
                self.contexts.put(shape, context.clone());
                context
            }
        };
        let words = |e: ErrorStack| build(e.to_string());
        let mut ssl = Ssl::new(&context).map_err(words)?;
        // An address is not a server name (RFC 6066 section 3).
        let name = if host.parse::<IpAddr>().is_ok() {
            profile.servername.as_str()
        } else {
            host.strip_suffix('.').unwrap_or(host)
        };
        if !name.is_empty() {
            ssl.set_hostname(name).map_err(words)?;
        }
        if tls.assess {
            ssl.set_status_type(StatusType::OCSP).map_err(words)?;
        }
        let mut stream = SslStream::new(ssl, tcp).map_err(words)?;
        if let Err(e) = Pin::new(&mut stream).connect().await {
            let verdict = stream.ssl().verify_result();
            return Err(if verdict.as_raw() == 0 {
                Unanswered::new(
                    How::Network,
                    format!("the TLS handshake failed: {e}"),
                )
            } else {
                Unanswered::new(
                    How::Peer,
                    format!(
                        "the server's certificate was not verified: {}",
                        verdict.error_string()
                    ),
                )
            });
        }
        if stream.ssl().selected_alpn_protocol() == Some(b"h2") {
            return Err(Unanswered::new(
                How::Network,
                "the server chose HTTP/2, which this service does not speak \
                 to one",
            ));
        }
        Ok(Socket::Tls(stream))
    }

    /// Whether the peer is the host that was asked for, on a path that
    /// holds, and not revoked. Nothing has been written to it yet.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn accept_peer(
        &self,
        ssl: &SslRef,
        to: &Destination,
        tls: &Tls,
    ) -> Result<(), Unanswered> {
        let (anchors, named) = match &tls.verify {
            Verify::Against(anchors) => (anchors, true),
            Verify::ChainAgainst(anchors) => (anchors, false),
            Verify::Nobody => return Ok(()),
        };
        let refuse = |why: String| Unanswered::new(How::Peer, why);
        let chain = verified(ssl);
        let staple = ssl.ocsp_status().map(<[u8]>::to_vec);
        let leaf = chain
            .first()
            .ok_or_else(|| refuse("the server has no certificate".into()))?;
        let host = to.host.trim_matches(['[', ']']);
        if named {
            names_host(leaf, host).map_err(refuse)?;
        }
        if let Some(pin) = &tls.pin {
            let seen: Vec<String> = chain
                .iter()
                .map(|der| sts_crypto::content_hash::sha256_hex(der))
                .collect();
            if seen.contains(&pin.root) && seen.get(1) != Some(&pin.issuing) {
                return Err(Unanswered::coded(How::Peer, pin.code, pin.why));
            }
        }
        let accepted = self.parts.policy.accepted_algorithms();
        if let Some(problem) = chain_rule_problem_under(&chain, &accepted) {
            return Err(Unanswered::coded(
                How::Peer,
                codes::STS_PKI_0198,
                problem.why,
            ));
        }
        if !tls.assess {
            return Ok(());
        }
        let door =
            self.trust.get().and_then(Weak::upgrade).ok_or_else(|| {
                refuse("certificate trust is not running yet".to_string())
            })?;
        self.assess_with(&door, &chain, staple, anchors).await
    }

    async fn assess_with(
        &self,
        door: &Door,
        chain: &[Vec<u8>],
        staple: Option<Vec<u8>>,
        anchors: &Anchors,
    ) -> Result<(), Unanswered> {
        let ask = Ask {
            staple,
            pinned_to: anchors.pems.clone(),
            ..Ask::default()
        };
        let verdict =
            door.assess_peer(PURPOSE, chain, &ask).await.map_err(|e| {
                Unanswered::coded(How::Peer, codes::STS_PKI_0242, e.why)
            })?;
        if verdict.ok() {
            return Ok(());
        }
        Err(Unanswered {
            how: How::Peer,
            code: verdict.code().or(Some(codes::STS_PKI_0242)),
            why: verdict.why().to_string(),
            unresolved: false,
        })
    }
}
