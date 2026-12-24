// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE gRPC LISTENERS OF EVERY REALM (`spiffe/spiffe_server.ts`'s
//! `startRealm()`, `bindAll()`, `bindBroker()` and `reconcile()`).
//!
//! The default realm's are always bound and every other's where its own
//! `spiffe.enabled` is on. **An address that cannot be had is recorded on
//! its [`Binding`] and logged, and stops nothing else.** Realms are started
//! and stopped by one task at a time, so two of them never race for one
//! address.

use std::collections::BTreeMap;
use std::os::unix::fs::{
    DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt,
};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};

use indexmap::IndexMap;
use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::realm::{self, Realm};
use sts_core::unit::background;
use sts_spiffe::id::trust_domain_id;
use sts_spiffe::proto::broker::api_server::ApiServer;
use sts_spiffe::proto::spire::api::server as spire;
use sts_spiffe::proto::workload::spiffe_workload_api_server as workload;
use sts_spiffe::surface::{listener_sentence, not_private};
use tokio::net::{TcpListener, UnixListener, UnixStream};
use tokio::runtime::Handle;
use tokio::task::{JoinHandle, JoinSet};
use tonic::codec::CompressionEncoding::{Deflate, Gzip};
use tonic::service::Routes;

use super::broker::BrokerApi;
use super::caller::Surface;
use super::connection::{Door, Identity};
use super::ports::{ambient, realm_named};
use super::server_api::ServerApi;
use super::workload_api::WorkloadApi;
use super::Spiffe;
use crate::family::FamilyListener;

const PRIVATE_DIRECTORY_MODE: u32 = 0o700;
const PUBLIC_DIRECTORY_MODE: u32 = 0o755;
const PRIVATE_SOCKET_MODE: u32 = 0o600;

/// Why a listener's task is nobody's part.
const LISTENS: &str = "a listener, started by no operation";

/// One address, bound or not.
#[derive(Clone, Debug)]
pub struct Binding {
    /// '' for the default realm.
    pub realm: String,
    pub surface: Surface,
    pub address: String,
    pub listening: bool,
    pub error: String,
    pub port: u16,
    pub tls: bool,
    pub socket: bool,
    /// What a caller has to present here.
    pub authentication: String,
    /// What was looked at to bind it; `None` where nothing was tried, and
    /// for the Broker API, which has no socket.
    pub peer: Option<Peer>,
    /// Whether the SPIRE Server API's socket was made private.
    pub restricted: Option<bool>,
}

/// Whether a binding reads who is at the other end.
#[derive(Clone, Copy, Debug)]
pub struct Peer {
    /// It attests the workload.
    pub attested: bool,
    /// It reads the peer's credentials.
    pub credentials: bool,
}

impl Binding {
    /// Its row on the pages.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn to_json(&self) -> Json {
        let mut row = json!({
            "address": self.address, "listening": self.listening,
            "error": self.error, "port": self.port, "tls": self.tls,
            "socket": self.socket, "realm": self.realm,
            "authentication": self.authentication,
        });
        if let Some(peer) = self.peer {
            row["attested"] = json!(peer.attested);
            row["peerCredentials"] = json!(peer.credentials);
        }
        if let Some(restricted) = self.restricted {
            row["restricted"] = json!(restricted);
        }
        row
    }
}

/// An open connection's row, listed until this is dropped.
pub struct Listed {
    sockets: Arc<Sockets>,
    id: u64,
}

impl Drop for Listed {
    fn drop(&mut self) {
        self.sockets.open().rows.remove(&self.id);
    }
}

#[derive(Default)]
struct Open {
    rows: BTreeMap<u64, Json>,
    next: u64,
}

#[derive(Default)]
struct Held {
    bindings: Vec<Binding>,
    tasks: Vec<JoinHandle<()>>,
    /// Unix sockets this process bound: taken away with their listener.
    paths: Vec<PathBuf>,
}

#[derive(Default)]
struct State {
    /// In the order they were started.
    realms: IndexMap<String, Held>,
    stopped: bool,
}

#[derive(Default)]
pub struct Sockets {
    state: Mutex<State>,
    /// `pending`: one reconciliation at a time.
    one: tokio::sync::Mutex<()>,
    started: OnceLock<Handle>,
    open: Mutex<Open>,
}

fn unlink(path: &Path) {
    if let Err(e) = std::fs::remove_file(path) {
        tracing::debug!("spiffe: {}: {e}", path.display());
    }
}

impl Sockets {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `bindingsNow()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn bindings(&self) -> Vec<Binding> {
        let state = self.state();
        state
            .realms
            .values()
            .flat_map(|held| held.bindings.iter().cloned())
            .collect()
    }

    fn open(&self) -> MutexGuard<'_, Open> {
        self.open.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Lists a connection to a Unix socket while what is returned is held.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn opened(self: &Arc<Self>, row: Json) -> Listed {
        let mut open = self.open();
        open.next += 1;
        let id = open.next;
        open.rows.insert(id, row);
        Listed {
            sockets: self.clone(),
            id,
        }
    }

    /// `spiffe_peer.state()`'s connections.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn connections(&self) -> Vec<Json> {
        self.open().rows.values().cloned().collect()
    }

    /// `close()`: at once, and for good.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn stop(&self) {
        let realms = {
            let mut state = self.state();
            state.stopped = true;
            std::mem::take(&mut state.realms)
        };
        for held in realms.into_values() {
            held.tasks.iter().for_each(JoinHandle::abort);
            held.paths.iter().for_each(|path| unlink(path));
        }
    }

    /// Records an address, and what serves it.
    fn keep(
        &self,
        binding: Binding,
        serving: Option<(JoinHandle<()>, Option<PathBuf>)>,
    ) {
        tracing::debug!("spiffe: {binding:?}");
        let mut state = self.state();
        if state.stopped {
            // The process stopped while this was being bound.
            if let Some((task, path)) = serving {
                task.abort();
                path.iter().for_each(|path| unlink(path));
            }
            return;
        }
        let held = state.realms.entry(binding.realm.clone()).or_default();
        held.bindings.push(binding);
        if let Some((task, path)) = serving {
            held.tasks.push(task);
            held.paths.extend(path);
        }
    }

    /// `claimedBy()` and `addressHeldBy()`: the realm that already answers
    /// where another wants to, and the address it does so on.
    fn claimed_by(
        &self,
        address: &str,
        realm: &str,
    ) -> Option<(String, String)> {
        let state = self.state();
        let others = state.realms.iter().filter(|(id, _)| *id != realm);
        others
            .flat_map(|(_, held)| &held.bindings)
            .find(|b| b.listening && overlaps(&b.address, address))
            .map(|b| (b.realm.clone(), b.address.clone()))
    }

    /// `stopRealm(realmId)`. Its connections are gone when this returns.
    async fn stop_realm(&self, id: &str) {
        let Some(held) = self.state().realms.shift_remove(id) else {
            return;
        };
        for task in held.tasks {
            task.abort();
            if let Err(e) = task.await {
                tracing::debug!("spiffe: a listener ended: {e}");
            }
        }
        held.paths.iter().for_each(|path| unlink(path));
        tracing::info!(
            "spiffe: the \"{}\" realm's SPIFFE listeners were closed. Its \
             registration entries and its authorities are untouched — \
             turning it back on binds them again under the same trust \
             domain.",
            shown(id)
        );
    }
}

fn shown(id: &str) -> &str {
    if id.is_empty() {
        realm::DEFAULT_ID
    } else {
        id
    }
}

/// `overlaps(bound, wanted)`: the same address, or one port of which
/// either side takes every address.
fn overlaps(bound: &str, wanted: &str) -> bool {
    if bound == wanted {
        return true;
    }
    if bound.starts_with("unix://") || wanted.starts_with("unix://") {
        return false;
    }
    let (Some(bound), Some(wanted)) =
        (bound.rsplit_once(':'), wanted.rsplit_once(':'))
    else {
        return false;
    };
    let every = |host: &str| ["0.0.0.0", "::", "[::]", ""].contains(&host);
    bound.1 == wanted.1 && (every(bound.0) || every(wanted.0))
}

enum Address {
    Unix(PathBuf),
    Tcp(String, u16),
}

impl Address {
    fn text(&self) -> String {
        match self {
            Address::Unix(path) => format!("unix://{}", path.display()),
            Address::Tcp(host, port) => format!("{host}:{port}"),
        }
    }
}

/// Whether nobody listens on a socket any more. Only a refused connection
/// says so: one that is busy, or that this process may not reach, is
/// somebody's.
async fn is_stale(path: &Path) -> bool {
    match UnixStream::connect(path).await {
        Ok(_) => false,
        Err(e) => e.kind() == std::io::ErrorKind::ConnectionRefused,
    }
}

/// `prepareSocketPath(socketPath, privateSocket)`: its directory, and a
/// stale socket taken out of the way, but never one that another process
/// answers on. Whatever fails here fails again as the socket is bound, and
/// is reported there.
async fn prepare_path(path: &Path, private: bool) {
    let directory = path.parent().unwrap_or(Path::new("/"));
    let mode = if private {
        PRIVATE_DIRECTORY_MODE
    } else {
        PUBLIC_DIRECTORY_MODE
    };
    if directory.exists() {
        warn_about(directory, private);
    } else {
        let mut maker = std::fs::DirBuilder::new();
        let made = maker.recursive(true).mode(mode).create(directory);
        let made = made.and_then(|()| {
            // The process's umask had its say above.
            let mode = std::fs::Permissions::from_mode(mode);
            std::fs::set_permissions(directory, mode)
        });
        if let Err(e) = made {
            tracing::debug!("spiffe: {}: {e}", directory.display());
        }
    }
    match std::fs::metadata(path) {
        Err(e) => tracing::debug!("spiffe: nothing at that path ({e})."),
        Ok(held) if held.file_type().is_socket() => {
            if is_stale(path).await {
                unlink(path);
                tracing::warn!(
                    "spiffe: a stale socket was at {} and has been removed: \
                     nobody was listening there, which is the ordinary \
                     leftover of a killed process.",
                    path.display()
                );
            } else {
                tracing::warn!(
                    "spiffe: another process has the socket {}, so it is \
                     left to it and this one does not listen there.",
                    path.display()
                );
            }
        }
        Ok(_) => tracing::error!(
            "{}spiffe: {} exists and is not a socket, so nothing here will \
             bind it. It is left alone deliberately — removing a file named \
             in configuration on the strength of a typo is not this \
             service's decision to make.",
            tag(codes::STS_SPIFFE_0009),
            path.display()
        ),
    }
}

/// `warnAboutDirectory(directory, privateSocket)`.
fn warn_about(directory: &Path, private: bool) {
    let bits = match std::fs::metadata(directory) {
        Ok(held) => held.mode() & 0o777,
        Err(e) => {
            tracing::debug!("spiffe: {}: {e}", directory.display());
            return;
        }
    };
    let at = directory.display();
    if private && bits & 0o077 != 0 {
        tracing::warn!(
            "spiffe: {at} (mode {bits:o}) is reachable by other users and \
             holds the SPIRE Server API socket, which is the trusted `local` \
             entity. The socket itself is made 0600 once bound, which is the \
             lock that matters; make the directory 0700 as well, or point \
             spiffe.serverSocket somewhere private."
        );
    } else if !private && bits & 0o022 != 0 {
        tracing::warn!(
            "spiffe: {at} (mode {bits:o}) is WRITABLE by other users and \
             holds the Workload API socket. Anybody who can write there can \
             unlink it and bind their own, and every workload would then be \
             answered by them. Remove the group and world write bits."
        );
    }
}

/// `restrictSocket(socketPath)`.
fn restrict(path: &Path) -> bool {
    let mode = std::fs::Permissions::from_mode(PRIVATE_SOCKET_MODE);
    let Err(e) = std::fs::set_permissions(path, mode) else {
        return true;
    };
    tracing::error!(
        "{}spiffe: could not make the SPIRE Server API socket {} mode 0600 \
         ({e}). In a product realm no caller on it is trusted as the `local` \
         entity ({}); in a development realm other users on \
         this machine may be able to connect to it as that entity — turn \
         spiffe.trustLocalSocket off or move the socket until this is \
         fixed.",
        tag(codes::STS_SPIFFE_0010),
        path.display(),
        codes::STS_SPIFFE_0117
    );
    false
}

/// A service that reads a compressed message, as Node's does. What it sends
/// is not compressed.
macro_rules! service {
    ($of:expr) => {
        $of.accept_compressed(Gzip).accept_compressed(Deflate)
    };
}

fn routes(spiffe: &Arc<Spiffe>, surface: Surface) -> axum::Router {
    let me = || ServerApi(spiffe.clone());
    match surface {
        Surface::Workload => {
            let api = WorkloadApi(spiffe.clone());
            let api = workload::SpiffeWorkloadApiServer::new(api);
            Routes::new(service!(api))
        }
        Surface::Broker => {
            let api = BrokerApi(spiffe.clone());
            Routes::new(service!(ApiServer::new(api)))
        }
        Surface::Server => {
            use spire::agent::v1::agent_server::AgentServer;
            use spire::bundle::v1::bundle_server::BundleServer;
            use spire::debug::v1::debug_server::DebugServer;
            use spire::entry::v1::entry_server::EntryServer;
            use spire::svid::v1::svid_server::SvidServer;
            use spire::trustdomain::v1::trust_domain_server as domains;
            let domain = domains::TrustDomainServer::new(me());
            Routes::new(service!(EntryServer::new(me())))
                .add_service(service!(AgentServer::new(me())))
                .add_service(service!(BundleServer::new(me())))
                .add_service(service!(SvidServer::new(me())))
                .add_service(service!(domain))
                .add_service(service!(DebugServer::new(me())))
        }
    }
    .into_axum_router()
}

/// Accepts until it is aborted; its connections go with it.
async fn accept_tcp(door: Arc<Door>, listener: TcpListener) {
    let mut open = JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok((stream, from)) => {
                    open.spawn(door.clone().tcp(stream, from));
                }
                Err(e) => {
                    tracing::debug!("spiffe: an accept failed: {e}");
                    tokio::task::yield_now().await;
                }
            },
            Some(ended) = open.join_next() => gone(ended),
        }
    }
}

async fn accept_unix(door: Arc<Door>, listener: UnixListener, path: Arc<Path>) {
    let mut open = JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => {
                    open.spawn(door.clone().unix(stream, path.clone()));
                }
                Err(e) => {
                    tracing::debug!("spiffe: an accept failed: {e}");
                    tokio::task::yield_now().await;
                }
            },
            Some(ended) = open.join_next() => gone(ended),
        }
    }
}

fn gone(ended: Result<(), tokio::task::JoinError>) {
    if let Err(e) = ended {
        tracing::error!(
            "{}spiffe: a connection ended in a defect of this service: {e}",
            tag(codes::STS_SPIFFE_0143)
        );
    }
}

impl Spiffe {
    /// `addressesFor(surface, realmId)`, for the ambient realm.
    fn addresses(&self, surface: Surface) -> Vec<Address> {
        let (socket, port) = match surface {
            Surface::Workload => (
                Some(("spiffe.workloadSocketEnabled", "spiffe.workloadSocket")),
                "spiffe.workloadPort",
            ),
            Surface::Server => (
                Some(("spiffe.serverSocketEnabled", "spiffe.serverSocket")),
                "spiffe.serverPort",
            ),
            Surface::Broker => (None, "spiffe.brokerPort"),
        };
        let mut out = Vec::new();
        if let Some((_, path)) = socket.filter(|(on, _)| self.on(on)) {
            out.push(Address::Unix(self.text(path).into()));
        }
        let port = u16::try_from(self.number(port)).unwrap_or(0);
        if port != 0 {
            out.push(Address::Tcp(self.text("spiffe.grpcHost"), port));
        }
        out
    }

    /// An address nothing listens on, and why: on its binding and in the
    /// log.
    fn unbound(&self, on: Surface, address: &Address, why: String) {
        self.sockets.keep(
            Binding {
                realm: ambient(),
                surface: on,
                address: address.text(),
                listening: false,
                error: why,
                port: 0,
                tls: false,
                socket: matches!(address, Address::Unix(_)),
                authentication: listener_sentence("nothingListening", None),
                peer: None,
                restricted: None,
            },
            None,
        );
    }

    /// What a caller of an address has to present (`bindAll()`).
    fn has_to_present(
        &self,
        surface: Surface,
        address: &Address,
        tls: bool,
        restricted: bool,
    ) -> String {
        let name = match (address, surface) {
            (Address::Unix(_), Surface::Server) => {
                if !self.on("spiffe.trustLocalSocket") {
                    "svidRequired"
                } else if self.may("trustsUnverifiedLocalSocket") {
                    "localTrusted"
                } else if restricted {
                    "localVerified"
                } else {
                    let why = not_private();
                    let why = Some(("reason", why.as_str()));
                    return listener_sentence("nobodyLocal", why);
                }
            }
            (Address::Unix(_), _) => "workloadNone",
            (_, Surface::Broker) => "brokerMutualTls",
            _ if tls => "mutualTls",
            (_, Surface::Server) => "serverOpen",
            (_, Surface::Workload)
                if self.on("spiffe.workloadTcpSourceAuthenticated")
                    && !self.may("servesUnattestedWorkloadTcp") =>
            {
                "workloadTcpDeclared"
            }
            (_, Surface::Workload) => "workloadTcpUnattested",
        };
        listener_sentence(name, None)
    }

    fn not_bound(&self, code: ErrorCode, what: &str, why: &str) {
        tracing::error!(
            "{}spiffe: the \"{}\" realm's {what} was NOT bound: {why}",
            tag(code),
            shown(&ambient())
        );
    }

    // `CertificateTrust.applies('tls-client')`.
    fn paranoid_tls_client(&self) -> bool {
        let master = match self.text("pki.paranoid").as_str() {
            "on" => true,
            "off" => false,
            _ => self.may("enforcesParanoidPki"),
        };
        master && self.on("pki.paranoidTlsClient")
    }

    /// Whether the TCP address of a surface may be bound, and the mutual
    /// TLS it is bound with. The `Err` is recorded already.
    async fn tcp_terms(
        self: &Arc<Self>,
        surface: Surface,
        address: &Address,
    ) -> Result<Option<Identity>, ()> {
        let refuse = |why: String| self.unbound(surface, address, why);
        match surface {
            Surface::Workload => {
                let Some(r) = self.workload_tcp_posture().refusal else {
                    return Ok(None);
                };
                let what =
                    format!("Workload API TCP port ({})", address.text());
                self.not_bound(r.code, &what, &format!("{}.", r.why));
                refuse(r.why);
                Err(())
            }
            Surface::Broker => {
                match Identity::new(self.clone(), surface).await {
                    Ok(identity) => Ok(Some(identity)),
                    Err(e) => {
                        let why = format!(
                            "it could not be given a mutual-TLS identity \
                             ({e}), and the Broker Endpoint is never served \
                             without one"
                        );
                        self.not_bound(
                            codes::STS_SPIFFE_0140,
                            "SPIFFE Broker API listener",
                            &why,
                        );
                        refuse(why);
                        Err(())
                    }
                }
            }
            Surface::Server if !self.mode.gates_spire_server_api() => Ok(None),
            Surface::Server => {
                let e = match Identity::new(self.clone(), surface).await {
                    Ok(identity) => return Ok(Some(identity)),
                    Err(e) => e,
                };
                tracing::error!(
                    "{}spiffe: the SPIRE Server API could not be given a TLS \
                     identity ({e}), so its TCP port is binding PLAIN and \
                     nothing on it is authenticated. GET /spiffe says so; \
                     this is a fault here rather than a configuration \
                     problem.",
                    tag(codes::STS_SPIFFE_0070)
                );
                if !self.paranoid_tls_client() {
                    return Ok(None);
                }
                tracing::error!(
                    "{}spiffe: paranoid PKI mode refuses to bind the SPIRE \
                     Server API plain, so it is not bound.",
                    tag(codes::STS_SPIFFE_0153)
                );
                refuse(
                    "paranoid PKI mode refuses to bind this plain, and it \
                     could not be given a TLS identity"
                        .into(),
                );
                Err(())
            }
        }
    }

    /// `claimedBy()`: refused, and recorded, where another realm is on the
    /// address.
    fn free(&self, surface: Surface, address: &Address) -> bool {
        let wanted = address.text();
        let realm = ambient();
        let Some((by, held)) = self.sockets.claimed_by(&wanted, &realm) else {
            return true;
        };
        let by = shown(&by);
        let (code, what, why) = if surface == Surface::Broker {
            let why = format!(
                "the \"{by}\" realm already answers on {held} in this \
                 process; give this realm spiffe.grpcHost or \
                 spiffe.brokerPort of its own"
            );
            let what = "SPIFFE Broker API listener".to_string();
            (codes::STS_SPIFFE_0140, what, why)
        } else {
            let wider = if held == wanted {
                String::new()
            } else {
                format!(
                    ", which INCLUDES {wanted} — 0.0.0.0 is every address on \
                     this machine"
                )
            };
            let why = format!(
                "the \"{by}\" realm already answers on {held} in this \
                 process{wider}. Give this realm an address of its own — \
                 spiffe.grpcHost on the realm — or a port of its own; and if \
                 it is the wildcard in the way, give the realm that holds it \
                 a real address too. Two trust domains on one endpoint would \
                 be one socket issuing SVIDs in two names."
            );
            let what = format!("{} listener", surface.name());
            (codes::STS_SPIFFE_0071, what, why)
        };
        self.not_bound(code, &what, &why);
        self.unbound(surface, address, why);
        false
    }

    /// `bindAll()` and `bindBroker()`, for the ambient realm.
    async fn bind(self: &Arc<Self>, surface: Surface) {
        for address in self.addresses(surface) {
            if !self.free(surface, &address) {
                continue;
            }
            let identity = match &address {
                Address::Unix(_) => None,
                Address::Tcp(..) => {
                    match self.tcp_terms(surface, &address).await {
                        Ok(identity) => identity,
                        Err(()) => continue,
                    }
                }
            };
            let tls = identity.is_some();
            if let Err(e) = self.bind_one(surface, &address, identity).await {
                tracing::error!(
                    "{}spiffe: could not bind {}: {e}",
                    tag(codes::STS_SPIFFE_0011),
                    address.text()
                );
                let mut row = self.binding(surface, &address, tls, false);
                row.listening = false;
                row.error = e.to_string();
                self.sockets.keep(row, None);
            }
        }
    }

    /// An address that listens.
    fn binding(
        &self,
        surface: Surface,
        address: &Address,
        tls: bool,
        restricted: bool,
    ) -> Binding {
        let socket = matches!(address, Address::Unix(_));
        Binding {
            realm: ambient(),
            surface,
            address: address.text(),
            listening: true,
            error: String::new(),
            port: 0,
            tls,
            socket,
            authentication: self
                .has_to_present(surface, address, tls, restricted),
            peer: (surface != Surface::Broker).then_some(Peer {
                attested: socket && surface == Surface::Workload,
                credentials: socket,
            }),
            restricted: None,
        }
    }

    async fn bind_one(
        self: &Arc<Self>,
        surface: Surface,
        address: &Address,
        identity: Option<Identity>,
    ) -> std::io::Result<()> {
        let tls = identity.is_some();
        let door = |identity, restricted| {
            Arc::new(Door {
                spiffe: self.clone(),
                realm: ambient(),
                surface,
                router: routes(self, surface),
                identity,
                restricted,
            })
        };
        match address {
            Address::Tcp(host, port) => {
                let host = host.trim_matches(['[', ']']);
                let listener = TcpListener::bind((host, *port)).await?;
                let mut binding = self.binding(surface, address, tls, false);
                binding.port = listener.local_addr()?.port();
                let door = door(identity, false);
                let task = background(LISTENS, accept_tcp(door, listener));
                self.sockets.keep(binding, Some((task, None)));
            }
            Address::Unix(path) => {
                let private = surface == Surface::Server;
                prepare_path(path, private).await;
                let listener = UnixListener::bind(path)?;
                let restricted = private && restrict(path);
                let mut binding =
                    self.binding(surface, address, tls, restricted);
                binding.restricted = private.then_some(restricted);
                let (door, at) = (door(None, restricted), path.as_path());
                let work = accept_unix(door, listener, at.into());
                let task = background(LISTENS, work);
                self.sockets.keep(binding, Some((task, Some(path.clone()))));
            }
        }
        Ok(())
    }

    /// `startRealm(realm)`, inside it.
    async fn start_realm(self: Arc<Self>) {
        let id = ambient();
        // It has an entry whatever comes of it, so it is started once.
        self.sockets.state().realms.entry(id.clone()).or_default();
        if let Err(e) = self.ready().await {
            tracing::error!(
                "{}spiffe: the \"{}\" realm's issuing authority failed, so \
                 its listeners will answer and every call will be refused \
                 with the reason: {}",
                tag(codes::STS_SPIFFE_0072),
                shown(&id),
                String::from(e)
            );
        }
        let seeded = self
            .change(|me| {
                let _one = me.directory.alone();
                let (domain, _) = me.domain()?;
                Ok(me.registry().seed(&domain)?)
            })
            .await;
        if let Err(e) = seeded {
            tracing::error!(
                "{}spiffe: the \"{}\" realm's seed registration entries \
                 could not be created: {}",
                tag(codes::STS_SPIFFE_0073),
                shown(&id),
                e.message
            );
        }
        for surface in [Surface::Workload, Surface::Server, Surface::Broker] {
            self.bind(surface).await;
        }
        let on: Vec<String> = match self.sockets.state().realms.get(&id) {
            Some(held) => held
                .bindings
                .iter()
                .filter(|b| b.listening)
                .map(|b| b.address.clone())
                .collect(),
            None => Vec::new(),
        };
        let domain = self.domain().map(|(domain, _)| domain);
        tracing::info!(
            "spiffe: the \"{}\" realm answers on {} for the trust domain {}.",
            shown(&id),
            on.join(", "),
            domain.map_or_else(|e| e, |domain| trust_domain_id(&domain))
        );
    }

    /// `realmsWithSockets()`.
    fn with_sockets(&self) -> Vec<Arc<Realm>> {
        let mut all = self.lifecycle.registry().list();
        all.retain(|realm| realm.is_default() || self.enabled_in(realm));
        all
    }

    /// `reconcileNow()`: the listeners of a realm that is gone or was
    /// turned off are closed, and then those that should be there are
    /// bound.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn reconcile(self: Arc<Self>) {
        let _one = self.sockets.one.lock().await;
        let wanted = self.with_sockets();
        let id_of = |realm: &Realm| {
            if realm.is_default() {
                String::new()
            } else {
                realm.id.clone()
            }
        };
        let going: Vec<String> = {
            let state = self.sockets.state();
            let held = state.realms.keys();
            held.filter(|id| !wanted.iter().any(|r| id_of(r) == **id))
                .cloned()
                .collect()
        };
        for id in going {
            self.sockets.stop_realm(&id).await;
        }
        for realm in wanted {
            let id = id_of(&realm);
            let skip = {
                let state = self.sockets.state();
                state.stopped || state.realms.contains_key(&id)
            };
            if !skip {
                let one = realm_named(&self.lifecycle, &id);
                realm::run(one, self.clone().start_realm()).await;
            }
        }
    }

    fn reconcile_soon(self: &Arc<Self>) {
        if let Some(runtime) = self.sockets.started.get() {
            // It reports what it does, so it is waited for by nobody.
            let _in = runtime.enter();
            drop(background(LISTENS, self.clone().reconcile()));
        }
    }

    /// The realms made, changed and removed from here on.
    fn follow_realms(self: &Arc<Self>) {
        let me = Arc::downgrade(self);
        let soon = Arc::new(move || {
            if let Some(me) = me.upgrade() {
                me.reconcile_soon();
            }
        });
        let (made, changed, removed) = (soon.clone(), soon.clone(), soon);
        self.lifecycle.on_create(Arc::new(move |_, _| made()));
        self.lifecycle.on_change(Arc::new(move |_| changed()));
        self.lifecycle.on_remove(Arc::new(move |_| removed()));
    }
}

/// `spiffeServer.listen()`: what the shell starts after the main port.
pub struct Listening(pub Arc<Spiffe>);

impl FamilyListener for Listening {
    fn name(&self) -> &'static str {
        "spiffe"
    }

    #[tracing::instrument(level = "debug", skip_all)]
    fn listen(&self, _host: &str) -> Result<(), String> {
        let runtime = Handle::try_current().map_err(|e| e.to_string())?;
        if self.0.sockets.started.set(runtime).is_ok() {
            self.0.follow_realms();
            self.0.reconcile_soon();
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bound(realm: &str, address: &str, error: &str) -> Binding {
        Binding {
            realm: realm.into(),
            surface: Surface::Server,
            address: address.into(),
            listening: error.is_empty(),
            error: error.into(),
            port: 0,
            tls: false,
            socket: false,
            authentication: String::new(),
            peer: None,
            restricted: None,
        }
    }

    #[tokio::test]
    async fn a_socket_somebody_listens_on_is_left_to_them() {
        let id = sts_crypto::random::random_uuid().unwrap();
        let dir = std::env::temp_dir().join(format!("sts-spiffe-{id}"));
        let path = dir.join("api.sock");
        prepare_path(&path, true).await;
        let theirs = UnixListener::bind(&path).unwrap();
        prepare_path(&path, true).await;
        assert!(UnixListener::bind(&path).is_err());
        assert!(UnixStream::connect(&path).await.is_ok());
        // Killed, a process leaves the file and nobody behind it.
        drop(theirs);
        assert!(path.exists());
        prepare_path(&path, true).await;
        assert!(UnixListener::bind(&path).is_ok());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_connection_is_listed_while_it_is_open() {
        let sockets = Arc::new(Sockets::default());
        let first = sockets.opened(json!(1));
        let second = sockets.opened(json!(2));
        assert_eq!(sockets.connections(), [json!(1), json!(2)]);
        drop(first);
        assert_eq!(sockets.connections(), [json!(2)]);
        drop(second);
        assert!(sockets.connections().is_empty());
    }

    #[tokio::test]
    async fn an_address_is_held_by_who_listens_and_until_it_stops() {
        let sockets = Sockets::default();
        let serving = || tokio::spawn(std::future::pending::<()>());
        sockets.keep(bound("a", "10.0.0.1:1", ""), Some((serving(), None)));
        sockets.keep(bound("a", "10.0.0.1:2", "it is in use"), None);
        let held = |at: &str, by: &str| sockets.claimed_by(at, by);
        let wild = held("0.0.0.0:1", "b");
        assert_eq!(wild, Some(("a".into(), "10.0.0.1:1".into())));
        assert_eq!(held("10.0.0.1:1", "a"), None, "its own");
        assert_eq!(held("10.0.0.1:2", "b"), None, "nothing listens there");
        let all = sockets.bindings();
        assert_eq!(all.iter().filter(|b| b.listening).count(), 1);
        assert_eq!(all[1].error, "it is in use");
        sockets.stop_realm("a").await;
        assert_eq!(held("0.0.0.0:1", "b"), None);

        // What is bound as the process stops is not kept.
        sockets.stop();
        let late = serving();
        let stopped = late.abort_handle();
        sockets.keep(bound("a", "10.0.0.1:1", ""), Some((late, None)));
        assert!(sockets.bindings().is_empty());
        tokio::task::yield_now().await;
        assert!(stopped.is_finished());
    }

    #[test]
    fn one_port_overlaps_where_either_side_takes_every_address() {
        assert!(overlaps("127.0.0.1:1", "127.0.0.1:1"));
        assert!(overlaps("0.0.0.0:1", "127.0.0.1:1"));
        assert!(overlaps("127.0.0.1:1", "[::]:1"));
        assert!(!overlaps("127.0.0.1:1", "127.0.0.2:1"));
        assert!(!overlaps("0.0.0.0:1", "127.0.0.1:2"));
        assert!(!overlaps("unix:///a", "0.0.0.0:1"));
    }
}
