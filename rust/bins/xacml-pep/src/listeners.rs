// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! EVERY LISTENER THIS PEP HAS, AND THE ONES THE SERVICE DEFINES (#1760).
//!
//! rcbj (2026-11-14): "provide the ability to define an arbitrary # of
//! listeners (HTTP, HTTPS)" on the PEP's console page. So beside the four
//! the environment binds (`PEP_PORT`, `PEP_HTTPS_PORT`, `PEP_PROXY_PORT`,
//! `PEP_PROXY_HTTPS_PORT`), which are what lets this process reach the
//! service before it has pulled anything and stay exactly as they were, the
//! settings pull may carry `listeners`: definitions of further HTTP or
//! HTTPS listeners, each for the decision API or the reverse proxy.
//!
//! * **BOUND, REBOUND AND UNBOUND WHILE THE PROCESS RUNS.** After every
//!   pull [`ListenerSet::reconcile`] compares what is held with what was
//!   pulled: a new listener is bound, a removed one's accept loop is
//!   aborted (dropping the socket frees the port; connections already open
//!   finish), and one whose protocol, purpose, address or port changed is
//!   unbound and bound again. A failed pull keeps what is held; an older
//!   service's 404 is no definitions at all, so only the environment's four.
//! * **A REFUSED BIND REFUSES THAT LISTENER ONLY** (`STS-XPEP-0103`, logged
//!   once per reason): it is reported `failed` with a reason from a closed
//!   set, and the next reconcile tries again — a port another process held
//!   may be free by then.
//! * **AN HTTPS LISTENER'S KEY IS GENERATED HERE AND NEVER LEAVES.** The PEP
//!   makes the key, proves possession in a PKCS #10 request and sends it to
//!   `POST /xacml/pep/listener-certificate` over its mutual TLS; the answer
//!   is the certificate and its chain, which [`HttpsListener::install`]
//!   checks against the key whole before serving. A new key is made when the
//!   definition's names or `renew` change, or a third of the certificate's
//!   life is left. Until a certificate arrives the listener waits unbound,
//!   as the environment's HTTPS listener waits for its files
//!   (`STS-XPEP-0104` when the request fails).
//! * **A DEFINITION THAT DOES NOT READ IS LEFT OUT** (`STS-XPEP-0105`) and
//!   the others are bound: one listener does not change what another means.
//! * **WHAT EACH IS DOING GOES ON THE HEARTBEAT** ([`ListenerSet::report`]):
//!   the state and reason from closed sets — never the operating system's
//!   sentence, which goes to the log — and the certificate served. Each
//!   listener's counters and pool, and the process's memory and paths, ride
//!   the same object.
//! * **EACH LISTENER HAS ITS OWN POOL.** A defined listener's `tuning`, and
//!   `environmentTuning` for the four the environment binds, change the
//!   acceptor and the pool without rebinding the socket. The pool starts
//!   when the accept loop does, so a listener that is waiting or off holds
//!   no threads. The reverse proxy's default pool is the largest.

use std::collections::HashMap;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};

use chrono::{DateTime, Utc};
use hyper_util::service::TowerToHyperService;
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::rsa::Rsa;
use openssl::x509::{X509NameBuilder, X509ReqBuilder};
use serde_json::{json, Value};
use sts_core::errors::codes;
use sts_core::log::tag;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

use crate::listener::{
    bind_reason, peer_of, ClientAuth, HttpsListener, Transport,
};
use crate::listener_pool::{drive, memory_json, paths_json, ListenerRuntime};
use crate::listener_tuning::Tuning;

/// Builds the handler for one connection, given what is known about it.
pub type MakeService = Arc<
    dyn Fn(Transport) -> TowerToHyperService<axum::routing::Router>
        + Send
        + Sync,
>;

/// What a certificate request answers: the full chain in PEM, or whether
/// the PDP refused it (true) or could not be reached (false), and why.
pub type Certified = Result<String, (bool, String)>;

/// Asks the PDP for a defined listener's certificate: (listener id, CSR in
/// PEM). A function rather than the client so a test can answer it.
pub type Certify = Arc<
    dyn Fn(String, String) -> Pin<Box<dyn Future<Output = Certified> + Send>>
        + Send
        + Sync,
>;

/// The ids the environment's four are reported under; the service reserves
/// them, so a defined listener can never be mistaken for one.
pub const ENVIRONMENT_IDS: &[&str] =
    &["api-http", "api-https", "proxy-http", "proxy-https"];
/// The keys this PEP generates for a defined HTTPS listener.
pub const KEY_ALGS: &[&str] = &["ec-p256", "ec-p384", "rsa-2048", "rsa-3072"];
const MAX_LISTENERS: usize = 32;
const MAX_NAMES: usize = 16;

/// One listener the service defined, as this PEP reads it.
#[derive(Debug, Clone, PartialEq)]
pub struct Def {
    pub id: String,
    pub https: bool,
    pub proxy: bool,
    pub address: IpAddr,
    pub port: u16,
    pub dns_names: Vec<String>,
    pub ip_addresses: Vec<String>,
    pub key_alg: String,
    pub renew: u64,
    /// TLS, HTTP and this listener's pool. Absent on the wire is the
    /// purpose's defaults (`Tuning::overlay`).
    pub tuning: Tuning,
}

impl Def {
    /// What, when it changes, means the socket is bound again.
    fn socket(&self) -> (bool, bool, IpAddr, u16) {
        (self.https, self.proxy, self.address, self.port)
    }

    /// What, when it changes, means a new certificate is asked for.
    fn certificate_key(&self) -> String {
        format!(
            "{}|{}|{}|{}",
            self.dns_names.join(","),
            self.ip_addresses.join(","),
            self.key_alg,
            self.renew
        )
    }
}

/// Reads the pull's `listeners` member, each definition again by the
/// service's own rules: the readable ones, and a sentence for each one left
/// out.
pub fn parse(said: &Value) -> (Vec<Def>, Vec<String>) {
    let mut out: Vec<Def> = Vec::new();
    let mut refused = Vec::new();
    let Some(list) = said.as_array() else {
        return (out, refused);
    };
    for (i, one) in list.iter().enumerate() {
        if out.len() >= MAX_LISTENERS {
            refused.push(format!(
                "listener {} is past the {}",
                i + 1,
                MAX_LISTENERS
            ));
            continue;
        }
        match parse_one(one) {
            Ok(def) => {
                let clash = out.iter().any(|o| {
                    o.id == def.id
                        || (o.port == def.port
                            && (o.address == def.address
                                || o.address.is_unspecified()
                                || def.address.is_unspecified()))
                });
                if clash {
                    refused.push(format!(
                        "listener {} repeats another's id or address and port",
                        def.id
                    ));
                } else {
                    out.push(def);
                }
            }
            Err(why) => refused.push(format!("listener {}: {}", i + 1, why)),
        }
    }
    (out, refused)
}

fn parse_one(one: &Value) -> Result<Def, String> {
    let id = one["id"].as_str().unwrap_or("");
    if id.is_empty()
        || id.len() > 64
        || !id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
        || ENVIRONMENT_IDS.contains(&id)
    {
        return Err("its id is not one a listener may have".into());
    }
    let https = match one["protocol"].as_str() {
        Some("https") => true,
        Some("http") => false,
        _ => return Err(format!("{} has no protocol http or https", id)),
    };
    let proxy = match one["purpose"].as_str() {
        Some("proxy") => true,
        Some("api") => false,
        _ => return Err(format!("{} has no purpose api or proxy", id)),
    };
    let address: IpAddr = one["address"]
        .as_str()
        .unwrap_or("0.0.0.0")
        .parse()
        .map_err(|_| format!("{}'s address is not an IP address", id))?;
    let port = one["port"]
        .as_u64()
        .filter(|p| (1..=65535).contains(p))
        .ok_or_else(|| format!("{}'s port is not 1 to 65535", id))?
        as u16;
    let names = |key: &str| -> Result<Vec<String>, String> {
        let list = one[key].as_array().cloned().unwrap_or_default();
        if list.len() > MAX_NAMES {
            return Err(format!("{} has more than {} {}", id, MAX_NAMES, key));
        }
        list.iter()
            .map(|v| {
                v.as_str()
                    .filter(|s| !s.is_empty() && s.len() <= 253)
                    .map(String::from)
                    .ok_or_else(|| format!("{} has a bad {}", id, key))
            })
            .collect()
    };
    let dns_names = names("dnsNames")?;
    let ip_addresses = names("ipAddresses")?;
    if ip_addresses.iter().any(|a| a.parse::<IpAddr>().is_err()) {
        return Err(format!("{} names an IP address that is not one", id));
    }
    let key_alg = one["keyAlg"].as_str().unwrap_or("").to_string();
    if https && !KEY_ALGS.contains(&key_alg.as_str()) {
        return Err(format!(
            "{}'s key is not one of {}",
            id,
            KEY_ALGS.join(", ")
        ));
    }
    let purpose = if proxy { "proxy" } else { "api" };
    Ok(Def {
        id: id.to_string(),
        https,
        proxy,
        address,
        port,
        dns_names,
        ip_addresses,
        key_alg: if https { key_alg } else { String::new() },
        renew: one["renew"].as_u64().unwrap_or(0),
        tuning: Tuning::overlay(&one["tuning"], purpose, https),
    })
}

/// Generates a defined HTTPS listener's key.
pub fn generate_key(alg: &str) -> Result<PKey<Private>, String> {
    let ec = |nid: Nid| -> Result<PKey<Private>, String> {
        let group = EcGroup::from_curve_name(nid).map_err(|e| e.to_string())?;
        let key = EcKey::generate(&group).map_err(|e| e.to_string())?;
        PKey::from_ec_key(key).map_err(|e| e.to_string())
    };
    let rsa = |bits: u32| -> Result<PKey<Private>, String> {
        let key = Rsa::generate(bits).map_err(|e| e.to_string())?;
        PKey::from_rsa(key).map_err(|e| e.to_string())
    };
    match alg {
        "ec-p256" => ec(Nid::X9_62_PRIME256V1),
        "ec-p384" => ec(Nid::SECP384R1),
        "rsa-2048" => rsa(2048),
        "rsa-3072" => rsa(3072),
        other => Err(format!("{} is not a key this PEP generates", other)),
    }
}

/// A PKCS #10 request over the key, its signature the proof of possession.
/// The subject is the PEP's name; the service names the certificate from
/// the definition and reads nothing else here.
pub fn request_for(key: &PKey<Private>, name: &str) -> Result<String, String> {
    let mut subject = X509NameBuilder::new().map_err(|e| e.to_string())?;
    subject
        .append_entry_by_nid(Nid::COMMONNAME, name)
        .map_err(|e| e.to_string())?;
    let subject = subject.build();
    let mut req = X509ReqBuilder::new().map_err(|e| e.to_string())?;
    req.set_subject_name(&subject).map_err(|e| e.to_string())?;
    req.set_pubkey(key).map_err(|e| e.to_string())?;
    req.sign(key, MessageDigest::sha256())
        .map_err(|e| e.to_string())?;
    let pem = req.build().to_pem().map_err(|e| e.to_string())?;
    String::from_utf8(pem).map_err(|e| e.to_string())
}

/// What is known about the certificate a defined listener holds.
#[derive(Clone)]
struct Held {
    key: String,
    not_before: Option<DateTime<Utc>>,
    not_after: Option<DateTime<Utc>>,
}

impl Held {
    /// A third of its life or less is left.
    fn due(&self, now: DateTime<Utc>) -> bool {
        match (self.not_before, self.not_after) {
            (Some(from), Some(to)) => {
                let life = (to - from).num_seconds().max(1);
                (to - now).num_seconds() * 3 <= life
            }
            _ => true,
        }
    }
}

/// One defined listener and what it is doing.
struct Entry {
    def: Def,
    task: Option<JoinHandle<()>>,
    https: Option<Arc<HttpsListener>>,
    held: Option<Held>,
    state: &'static str,
    reason: &'static str,
    logged: String,
    /// Its pool. Started by the accept loop, so a listener that never
    /// binds reports min and max and holds no threads.
    runtime: ListenerRuntime,
}

impl Drop for Entry {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
        self.runtime.shutdown();
    }
}

/// The state of one of the environment's plain listeners.
#[derive(Default)]
pub struct PlainStatus {
    inner: Mutex<(&'static str, &'static str)>,
}

impl PlainStatus {
    pub fn set(&self, state: &'static str, reason: &'static str) {
        *self.inner.lock().unwrap_or_else(|e| e.into_inner()) = (state, reason);
    }

    fn get(&self) -> (&'static str, &'static str) {
        let held = *self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if held.0.is_empty() {
            ("waiting", "none")
        } else {
            held
        }
    }
}

/// One of the environment's four.
pub enum EnvKind {
    Plain(Arc<PlainStatus>),
    Tls(Arc<HttpsListener>),
    /// Not bound at all: the proxy off (`proxy-off`), or a plain-HTTP
    /// listener nobody turned on (`http-off`, the default since #1760).
    Off(&'static str),
    /// THE CRL-ONLY PLAIN LISTENER (`options::crl_listener`): `PEP_PORT`
    /// with `PEP_HTTP` off and `PEP_CRL_HTTP` on, serving `GET /crl/<name>`
    /// and nothing else. Reported with the purpose `crl` (2026-11-15), so
    /// the console labels it "CRL distribution" rather than the decision
    /// API it does not serve. An older service closes the purpose to its
    /// own set and reads `api`; the `crl-only` reason still says it there.
    Crl(Arc<PlainStatus>),
}

/// One of the two plain-HTTP environment listeners: bound and reported
/// by `status` when its switch is on, else `off` with `http-off` (#1760).
pub fn plain_kind(on: bool, status: Arc<PlainStatus>) -> EnvKind {
    if on {
        EnvKind::Plain(status)
    } else {
        EnvKind::Off("http-off")
    }
}

struct EnvListener {
    id: &'static str,
    https: bool,
    proxy: bool,
    port: u16,
    kind: EnvKind,
    /// The pool for this id. The accept loop starts it when it binds;
    /// an off listener never does.
    runtime: ListenerRuntime,
}

/// Every listener: the environment's, registered at start, and the defined
/// ones, reconciled after each pull.
pub struct ListenerSet {
    name: String,
    api: MakeService,
    proxy: Option<MakeService>,
    client_ca: Option<Vec<u8>>,
    certify: Certify,
    entries: Mutex<HashMap<String, Entry>>,
    order: Mutex<Vec<String>>,
    env: Mutex<Vec<EnvListener>>,
    /// One reconcile at a time.
    running: tokio::sync::Mutex<()>,
    logged_refusals: Mutex<String>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    match m.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    }
}

impl ListenerSet {
    pub fn new(
        name: &str,
        api: MakeService,
        proxy: Option<MakeService>,
        client_ca: Option<Vec<u8>>,
        certify: Certify,
    ) -> ListenerSet {
        ListenerSet {
            name: name.to_string(),
            api,
            proxy,
            client_ca,
            certify,
            entries: Mutex::new(HashMap::new()),
            order: Mutex::new(Vec::new()),
            env: Mutex::new(Vec::new()),
            running: tokio::sync::Mutex::new(()),
            logged_refusals: Mutex::new(String::new()),
        }
    }

    /// Registers one of the environment's four, for the report. The pool
    /// uses the API defaults for `api-http` even when this process is
    /// serving CRLs only: the service does not know `PEP_CRL_HTTP`, and an
    /// administrator sets 1/4 on that listener when that is what it is for.
    pub fn environment(&self, id: &'static str, port: u16, kind: EnvKind) {
        let https = id.ends_with("https");
        let proxy = id.starts_with("proxy");
        let purpose = if proxy { "proxy" } else { "api" };
        let runtime = ListenerRuntime::new(id, purpose, https);
        lock(&self.env).push(EnvListener {
            id,
            https,
            proxy,
            port,
            kind,
            runtime,
        });
    }

    /// The pool registered for `id`, so the accept loop and this set share
    /// one. `None` when that listener was not registered.
    pub fn runtime_of(&self, id: &str) -> Option<ListenerRuntime> {
        lock(&self.env)
            .iter()
            .find(|one| one.id == id)
            .map(|one| one.runtime.clone())
    }

    /// The pull's definitions, read and applied. `environment` is the
    /// pull's `environmentTuning`; null leaves the pools as they are, so an
    /// older service does not reset them.
    pub async fn apply(&self, said: &Value, environment: &Value) {
        let (defs, refused) = parse(said);
        let joined = refused.join("; ");
        {
            let mut last = lock(&self.logged_refusals);
            if !refused.is_empty() && *last != joined {
                tracing::warn!(
                    "{}xacml-pep: listener definitions left out: {}. The \
                     others are bound.",
                    tag(codes::STS_XPEP_0105),
                    joined
                );
            }
            *last = joined;
        }
        self.reconcile(defs).await;
        self.apply_environment(environment);
    }

    /// The four environment listeners' saved tuning. A pull that does not
    /// carry the member (null, or not an object) changes nothing.
    fn apply_environment(&self, environment: &Value) {
        let Some(given) = environment.as_object() else {
            return;
        };
        for one in lock(&self.env).iter() {
            let Some(raw) = given.get(one.id) else {
                continue;
            };
            let purpose = if one.proxy { "proxy" } else { "api" };
            let tuning = Tuning::overlay(raw, purpose, one.https);
            one.runtime.apply(&tuning, one.https);
            if let EnvKind::Tls(https) = &one.kind {
                https.set_tuning(tuning);
            }
        }
    }

    /// Makes what runs match `defs`: see the module header.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn reconcile(&self, defs: Vec<Def>) {
        let _one = self.running.lock().await;
        {
            let mut entries = lock(&self.entries);
            let gone: Vec<String> = entries
                .iter()
                .filter(|(id, e)| {
                    !defs
                        .iter()
                        .any(|d| &d.id == *id && d.socket() == e.def.socket())
                })
                .map(|(id, _)| id.clone())
                .collect();
            for id in gone {
                if entries.remove(&id).is_some() {
                    tracing::info!(
                        "xacml-pep: listener {} is unbound: the service no \
                         longer defines it as it was.",
                        id
                    );
                }
            }
        }
        *lock(&self.order) = defs.iter().map(|d| d.id.clone()).collect();
        for def in defs {
            let held = lock(&self.entries).remove(&def.id);
            let entry = self.converge(def, held).await;
            lock(&self.entries).insert(entry.def.id.clone(), entry);
        }
    }

    async fn converge(&self, def: Def, held: Option<Entry>) -> Entry {
        let mut entry = held.unwrap_or_else(|| {
            let purpose = if def.proxy { "proxy" } else { "api" };
            Entry {
                def: def.clone(),
                task: None,
                https: None,
                held: None,
                state: "waiting",
                reason: "none",
                logged: String::new(),
                runtime: ListenerRuntime::new(&def.id, purpose, def.https),
            }
        });
        let changed_names =
            entry.def.certificate_key() != def.certificate_key();
        entry.def = def.clone();
        entry.runtime.apply(&entry.def.tuning, entry.def.https);
        let make = if def.proxy {
            match &self.proxy {
                Some(make) => make.clone(),
                None => {
                    if let Some(task) = entry.task.take() {
                        task.abort();
                    }
                    entry.state = "off";
                    entry.reason = "proxy-off";
                    return entry;
                }
            }
        } else {
            self.api.clone()
        };
        if def.https {
            let https = entry
                .https
                .get_or_insert_with(|| {
                    Arc::new(HttpsListener::in_memory(
                        def.port,
                        if def.proxy {
                            None
                        } else {
                            self.client_ca.as_deref()
                        },
                        def.proxy,
                    ))
                })
                .clone();
            https.set_tuning(def.tuning.clone());
            let due = match &entry.held {
                None => true,
                Some(h) => {
                    changed_names
                        || h.key != def.certificate_key()
                        || h.due(Utc::now())
                }
            };
            if due {
                match self.obtain(&def, &https).await {
                    Ok(held) => {
                        entry.held = Some(held);
                    }
                    Err((reason, why)) => {
                        self.note(
                            &mut entry,
                            codes::STS_XPEP_0104.as_str(),
                            &why,
                        );
                        if https.current().is_none()
                            && https.refusal().is_none()
                        {
                            entry.state = "waiting";
                            entry.reason = reason;
                            return entry;
                        }
                    }
                }
            }
            // REQUIRED WITH NO TRUST SOURCE (STS-XPEP-0137, logged by the
            // listener): not bound, so a client meets a closed port rather
            // than a handshake that admits it. The certificate is kept, and
            // the next pull that lifts the refusal binds it again.
            if https.refusal().is_some() {
                if let Some(task) = entry.task.take() {
                    task.abort();
                }
                entry.state = "failed";
                entry.reason = "other";
                return entry;
            }
        }
        let alive = entry.task.as_ref().is_some_and(|t| !t.is_finished());
        if !alive {
            match TcpListener::bind((def.address, def.port)).await {
                Ok(socket) => {
                    let https = entry.https.clone();
                    let runtime = entry.runtime.clone();
                    entry.task = Some(tokio::spawn(serve(
                        socket, https, make, def.proxy, runtime,
                    )));
                    tracing::info!(
                        "xacml-pep: listener {} ({}, {}) listens on {}:{}.",
                        def.id,
                        if def.https { "HTTPS" } else { "HTTP" },
                        if def.proxy { "reverse proxy" } else { "API" },
                        def.address,
                        def.port
                    );
                    entry.logged.clear();
                }
                Err(error) => {
                    entry.task = None;
                    entry.state = "failed";
                    entry.reason = bind_reason(&error);
                    self.note(
                        &mut entry,
                        codes::STS_XPEP_0103.as_str(),
                        &format!(
                            "could not listen on {}:{}: {}",
                            def.address, def.port, error
                        ),
                    );
                    return entry;
                }
            }
        }
        entry.state = "listening";
        entry.reason = "none";
        entry
    }

    /// A problem with one listener, logged once per sentence.
    fn note(&self, entry: &mut Entry, code: &str, why: &str) {
        if entry.logged != why {
            tracing::warn!(
                "{}xacml-pep: listener {}: {}. It is tried again after the \
                 next pull.",
                tag(code),
                entry.def.id,
                why
            );
            entry.logged = why.to_string();
        }
    }

    /// A new key, its request, the certificate, installed.
    async fn obtain(
        &self,
        def: &Def,
        https: &HttpsListener,
    ) -> Result<Held, (&'static str, String)> {
        let key = generate_key(&def.key_alg)
            .map_err(|e| ("other", format!("no key was generated: {}", e)))?;
        let csr = request_for(&key, &self.name)
            .map_err(|e| ("other", format!("no request was made: {}", e)))?;
        let chain = (self.certify)(def.id.clone(), csr).await.map_err(
            |(refused, why)| {
                (
                    if refused {
                        "certificate-request-refused"
                    } else {
                        "no-certificate"
                    },
                    format!("the certificate request failed: {}", why),
                )
            },
        )?;
        let key_pem = key
            .private_key_to_pem_pkcs8()
            .map_err(|e| ("other", e.to_string()))?;
        let served =
            https.install(chain.as_bytes(), &key_pem).map_err(|e| {
                (
                    "certificate-refused",
                    format!("the certificate answered is not usable: {}", e),
                )
            })?;
        let time = |k: &str| {
            served[k]
                .as_str()
                .and_then(|t| DateTime::parse_from_rfc3339(t).ok())
                .map(|t| t.with_timezone(&Utc))
        };
        tracing::info!(
            "xacml-pep: listener {} serves certificate {} ({}), issued by {}.",
            def.id,
            served["serialHex"],
            served["subjectAltName"],
            served["issuer"]
        );
        Ok(Held {
            key: def.certificate_key(),
            not_before: time("validFrom"),
            not_after: time("validTo"),
        })
    }

    /// `listeners` on the heartbeat: every listener, the environment's
    /// first, from the closed sets the service keeps.
    pub fn report(&self) -> Value {
        let mut out = Vec::new();
        for one in lock(&self.env).iter() {
            let (state, reason, certificate) = match &one.kind {
                EnvKind::Plain(status) => {
                    let (s, r) = status.get();
                    (s, r, None)
                }
                EnvKind::Tls(https) => https.state(),
                EnvKind::Off(reason) => ("off", *reason, None),
                EnvKind::Crl(status) => {
                    let (s, r) = status.get();
                    (s, r, None)
                }
            };
            let purpose = match (&one.kind, one.proxy) {
                (EnvKind::Crl(_), _) => "crl",
                (_, true) => "proxy",
                _ => "api",
            };
            out.push(json!({
                "id": one.id, "source": "environment",
                "protocol": if one.https { "https" } else { "http" },
                "purpose": purpose,
                "address": "0.0.0.0", "port": one.port,
                "state": state, "reason": reason, "renew": 0,
                "certificate": certificate,
                "stats": one.runtime.stats_json()
            }));
        }
        let entries = lock(&self.entries);
        for id in lock(&self.order).iter() {
            let Some(e) = entries.get(id) else {
                continue;
            };
            let certificate = e
                .https
                .as_ref()
                .and_then(|h| h.state().2)
                .unwrap_or(Value::Null);
            out.push(json!({
                "id": e.def.id, "source": "service",
                "protocol": if e.def.https { "https" } else { "http" },
                "purpose": if e.def.proxy { "proxy" } else { "api" },
                "address": e.def.address.to_string(), "port": e.def.port,
                "state": e.state, "reason": e.reason,
                "renew": if e.held.is_some() { e.def.renew } else { 0 },
                "certificate": certificate,
                "stats": e.runtime.stats_json()
            }));
        }
        let mut doc = json!({ "listeners": out });
        let memory = memory_json();
        if !memory.is_null() {
            doc["memory"] = memory;
        }
        let paths = paths_json();
        if !paths.is_null() {
            doc["paths"] = paths;
        }
        doc
    }

    /// The defined listeners held now, for a test.
    #[cfg(test)]
    pub fn states(&self) -> Vec<(String, &'static str, &'static str)> {
        let entries = lock(&self.entries);
        let mut out: Vec<_> = entries
            .values()
            .map(|e| (e.def.id.clone(), e.state, e.reason))
            .collect();
        out.sort();
        out
    }
}

/// One accept loop, plain or TLS, until its task is aborted. The pool
/// starts here, when the socket is bound, and each accepted connection is
/// handed to it. An HTTPS listener with no certificate yet is not counted
/// as refused: the accept loop drops it and waits, as it always has.
async fn serve(
    socket: TcpListener,
    https: Option<Arc<HttpsListener>>,
    make: MakeService,
    proxy: bool,
    runtime: ListenerRuntime,
) {
    runtime.start();
    loop {
        let Ok((stream, remote)) = socket.accept().await else {
            continue;
        };
        let acceptor = match &https {
            Some(https) => match https.current_served() {
                Some(served) => Some(served),
                None => continue,
            },
            None => None,
        };
        let make = make.clone();
        let job = runtime.clone();
        runtime.hand_off(stream, move |stream| async move {
            if let Some((acceptor, client_auth)) = acceptor {
                let Some(tls) =
                    HttpsListener::accept_tls(stream, &acceptor, &job).await
                else {
                    return;
                };
                let alpn_h2 = tls.ssl().selected_alpn_protocol() == Some(b"h2");
                let peer = peer_of(tls.ssl());
                let cfg = job.http();
                let offer_h2 = cfg.http2 && alpn_h2;
                let transport = Transport {
                    https: true,
                    peer,
                    remote: if proxy { Some(remote) } else { None },
                    crl_only: false,
                    verifies_client_certificates: client_auth
                        == ClientAuth::Verifying,
                };
                drive(tls, make(transport), cfg, offer_h2, job).await;
            } else {
                let cfg = job.http();
                let transport = Transport {
                    https: false,
                    peer: None,
                    remote: if proxy { Some(remote) } else { None },
                    crl_only: false,
                    verifies_client_certificates: false,
                };
                drive(stream, make(transport), cfg, false, job).await;
            }
        });
    }
}

/// The production [`Certify`]: `POST /xacml/pep/listener-certificate`.
pub fn certify_with(client: crate::pdp_client::PdpClient) -> Certify {
    Arc::new(move |id: String, csr: String| {
        let client = client.clone();
        Box::pin(async move {
            let answer = client
                .call_authorized(
                    crate::credential::Resource::Pep,
                    reqwest::Method::POST,
                    "/xacml/pep/listener-certificate",
                    Some(crate::pdp_client::Body::Json(json!({
                        "listener": id, "csr": csr
                    }))),
                )
                .await;
            if let Some(error) = answer.error {
                return Err((false, error));
            }
            if answer.status != 200 {
                return Err((
                    true,
                    format!(
                        "the PDP answered {}{}",
                        answer.status,
                        answer
                            .error_description()
                            .map(|d| format!(": {}", d))
                            .unwrap_or_default()
                    ),
                ));
            }
            answer
                .json
                .as_ref()
                .and_then(|j| j["fullChainPem"].as_str())
                .map(String::from)
                .ok_or((true, "the answer carries no fullChainPem".into()))
        }) as Pin<Box<dyn Future<Output = Certified> + Send>>
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use openssl::asn1::{Asn1Integer, Asn1Time};
    use openssl::bn::BigNum;
    use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
    use openssl::x509::{X509Builder, X509Req, X509};
    use std::sync::atomic::{AtomicU32, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn answering(text: &'static str) -> MakeService {
        Arc::new(move |_transport: Transport| {
            TowerToHyperService::new(
                axum::Router::new().fallback(move || async move { text }),
            )
        })
    }

    /// A port for a test here to bind, BELOW the ephemeral range (#2396).
    /// A port `:0` handed out and released could be handed to any parallel
    /// test the instant it was free, before the listener set bound it, and
    /// the test then failed to bind or asked another test's listener. A
    /// port from 20000-29999 is never handed out by `:0` (the ephemeral
    /// range is 32768-60999 on Linux, 49152-65535 on Windows), and the set
    /// below never hands one port to two tests of this process.
    fn free_port() -> u16 {
        let (held, port) = held_port_outside_the_ephemeral_range();
        drop(held);
        port
    }

    fn def(id: &str, https: bool, proxy: bool, port: u16) -> Def {
        Def {
            id: id.into(),
            https,
            proxy,
            address: "127.0.0.1".parse().unwrap(),
            port,
            dns_names: if https {
                vec!["localhost".into()]
            } else {
                vec![]
            },
            ip_addresses: vec![],
            key_alg: if https {
                "ec-p256".into()
            } else {
                String::new()
            },
            renew: 0,
            // One or two workers: the suite binds many listeners, and the
            // production defaults (proxy 16) would start a pool each time.
            tuning: Tuning::overlay(
                &json!({"threadPoolMin": 1, "threadPoolMax": 2}),
                if proxy { "proxy" } else { "api" },
                https,
            ),
        }
    }

    /// A test CA that signs whatever key a request carries, numbering
    /// each certificate, and counts the requests.
    fn authority() -> (Certify, X509, Arc<AtomicU32>) {
        let ca_key = generate_key("ec-p256").unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "test pep-tls CA").unwrap();
        let name = name.build();
        let mut b = X509Builder::new().unwrap();
        b.set_version(2).unwrap();
        b.set_serial_number(
            &Asn1Integer::from_bn(&BigNum::from_u32(1).unwrap()).unwrap(),
        )
        .unwrap();
        b.set_subject_name(&name).unwrap();
        b.set_issuer_name(&name).unwrap();
        b.set_pubkey(&ca_key).unwrap();
        b.set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        b.set_not_after(&Asn1Time::days_from_now(2).unwrap())
            .unwrap();
        b.append_extension(
            openssl::x509::extension::BasicConstraints::new()
                .critical()
                .ca()
                .build()
                .unwrap(),
        )
        .unwrap();
        b.append_extension(
            openssl::x509::extension::KeyUsage::new()
                .critical()
                .key_cert_sign()
                .build()
                .unwrap(),
        )
        .unwrap();
        b.sign(&ca_key, MessageDigest::sha256()).unwrap();
        let ca = b.build();
        let count = Arc::new(AtomicU32::new(0));
        let (signer, seen) = (ca.clone(), count.clone());
        let certify: Certify = Arc::new(move |_id: String, csr: String| {
            let (ca, ca_key) = (signer.clone(), ca_key.clone());
            let n = seen.fetch_add(1, Ordering::SeqCst) + 2;
            Box::pin(async move {
                let req = X509Req::from_pem(csr.as_bytes()).unwrap();
                let key = req.public_key().unwrap();
                assert!(req.verify(&key).unwrap(), "possession is proved");
                let mut b = X509Builder::new().unwrap();
                b.set_version(2).unwrap();
                b.set_serial_number(
                    &Asn1Integer::from_bn(&BigNum::from_u32(n).unwrap())
                        .unwrap(),
                )
                .unwrap();
                b.set_subject_name(req.subject_name()).unwrap();
                b.set_issuer_name(ca.subject_name()).unwrap();
                b.set_pubkey(&key).unwrap();
                b.set_not_before(&Asn1Time::days_from_now(0).unwrap())
                    .unwrap();
                b.set_not_after(&Asn1Time::days_from_now(1).unwrap())
                    .unwrap();
                let san =
                    openssl::x509::extension::SubjectAlternativeName::new()
                        .dns("localhost")
                        .build(&b.x509v3_context(Some(&ca), None))
                        .unwrap();
                b.append_extension(san).unwrap();
                b.sign(&ca_key, MessageDigest::sha256()).unwrap();
                let mut chain = b.build().to_pem().unwrap();
                chain.extend_from_slice(&ca.to_pem().unwrap());
                Ok(String::from_utf8(chain).unwrap())
            }) as Pin<Box<dyn Future<Output = Certified> + Send>>
        });
        (certify, ca, count)
    }

    fn refusing() -> Certify {
        Arc::new(|_id: String, _csr: String| {
            Box::pin(async { Err((true, "the PDP answered 400".to_string())) })
                as Pin<Box<dyn Future<Output = Certified> + Send>>
        })
    }

    async fn get(port: u16) -> Option<String> {
        let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .ok()?;
        stream
            .write_all(
                b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
            )
            .await
            .ok()?;
        let mut out = String::new();
        stream.read_to_string(&mut out).await.ok()?;
        Some(out)
    }

    async fn get_tls(port: u16, ca: &X509) -> Option<(String, String)> {
        let mut connector = SslConnector::builder(SslMethod::tls()).unwrap();
        connector.cert_store_mut().add_cert(ca.clone()).unwrap();
        connector.set_verify(SslVerifyMode::PEER);
        let connector = connector.build();
        let ssl = connector
            .configure()
            .unwrap()
            .into_ssl("localhost")
            .unwrap();
        let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .ok()?;
        let mut tls = tokio_openssl::SslStream::new(ssl, tcp).ok()?;
        Pin::new(&mut tls).connect().await.ok()?;
        let serial = tls
            .ssl()
            .peer_certificate()?
            .serial_number()
            .to_bn()
            .ok()?
            .to_string();
        tls.write_all(
            b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
        )
        .await
        .ok()?;
        let mut out = String::new();
        // The peer closing without close_notify ends the read with an
        // error after the answer arrived; what was read is the answer.
        tls.read_to_string(&mut out).await.unwrap_or_default();
        Some((out, serial))
    }

    fn set(certify: Certify, proxy: bool) -> ListenerSet {
        ListenerSet::new(
            "pep-1",
            answering("api"),
            proxy.then(|| answering("proxy")),
            None,
            certify,
        )
    }

    #[test]
    fn a_definition_is_read_by_the_service_rules() {
        let (defs, refused) = parse(&json!([
            { "id": "a", "protocol": "http", "purpose": "api", "port": 9001 },
            { "id": "api-http", "protocol": "http", "purpose": "api",
              "port": 9002 },
            { "id": "b", "protocol": "ftp", "purpose": "api", "port": 9003 },
            { "id": "c", "protocol": "http", "purpose": "edge", "port": 9004 },
            { "id": "d", "protocol": "http", "purpose": "api", "port": 0 },
            { "id": "e", "protocol": "http", "purpose": "api",
              "address": "not-an-ip", "port": 9005 },
            { "id": "f", "protocol": "https", "purpose": "proxy",
              "port": 9006, "keyAlg": "dsa" },
            { "id": "a", "protocol": "http", "purpose": "api", "port": 9007 },
            { "id": "g", "protocol": "http", "purpose": "api", "port": 9001 },
            { "id": "h", "protocol": "https", "purpose": "proxy",
              "address": "::", "port": 9008, "keyAlg": "ec-p384",
              "dnsNames": ["app.example"], "renew": 3 }
        ]));
        let ids: Vec<&str> = defs.iter().map(|d| d.id.as_str()).collect();
        assert_eq!(ids, vec!["a", "h"], "{:?}", refused);
        assert_eq!(refused.len(), 8, "each bad one is left out and named");
        assert_eq!(defs[1].renew, 3);
        assert!(defs[1].address.is_unspecified());
        assert!(parse(&Value::Null).0.is_empty(), "absent is none");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_listener_is_bound_and_unbound_while_the_pep_runs() {
        let listeners = set(refusing(), true);
        let (api, proxy) = (free_port(), free_port());
        listeners
            .reconcile(vec![
                def("one", false, false, api),
                def("two", false, true, proxy),
            ])
            .await;
        assert!(get(api).await.unwrap().ends_with("api"));
        assert!(get(proxy).await.unwrap().ends_with("proxy"));
        let report = listeners.report();
        let rows = report["listeners"].as_array().unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["state"], "listening");
        assert_eq!(rows[0]["source"], "service");
        // Removed: the port is free at once.
        listeners
            .reconcile(vec![def("two", false, true, proxy)])
            .await;
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(get(api).await.is_none(), "unbound");
        assert!(get(proxy).await.unwrap().ends_with("proxy"), "kept");
        // Moved to another port: unbound and bound again.
        let moved = free_port();
        listeners
            .reconcile(vec![def("two", false, true, moved)])
            .await;
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(get(proxy).await.is_none());
        assert!(get(moved).await.unwrap().ends_with("proxy"));
        listeners.reconcile(vec![]).await;
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(get(moved).await.is_none(), "none defined, none bound");
        assert!(listeners.report()["listeners"]
            .as_array()
            .unwrap()
            .is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_refused_bind_is_reported_and_tried_again() {
        let listeners = set(refusing(), false);
        let (held, port) = held_port_outside_the_ephemeral_range();
        listeners
            .reconcile(vec![def("busy", false, false, port)])
            .await;
        assert_eq!(
            listeners.states(),
            vec![("busy".to_string(), "failed", "address-in-use")]
        );
        let report = listeners.report();
        assert_eq!(report["listeners"][0]["reason"], "address-in-use");
        drop(held);
        // The listener set tries a refused bind again at the next
        // reconcile; anything else on the host may still take the port in
        // the moment it is free, so a few reconciles are allowed before
        // the bind is asserted (#2396).
        for _ in 0..20 {
            listeners
                .reconcile(vec![def("busy", false, false, port)])
                .await;
            if listeners.states()[0].1 == "listening" {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert_eq!(
            listeners.states(),
            vec![("busy".to_string(), "listening", "none")]
        );
        assert!(get(port).await.unwrap().ends_with("api"));
    }

    /// A port held by this test, chosen BELOW the ephemeral range (#2396).
    /// Every test in the crate that binds `127.0.0.1:0` is handed a port
    /// from the ephemeral range (Linux 32768-60999, Windows 49152-65535),
    /// so a port from 20000-29999 is never one of theirs: not while it is
    /// held, and not in the moment after it is released and before the
    /// listener set binds it. Each port is handed to one test of this
    /// process only (`GIVEN`), so the tests here never share one either.
    fn held_port_outside_the_ephemeral_range() -> (std::net::TcpListener, u16) {
        static GIVEN: std::sync::Mutex<Option<std::collections::HashSet<u16>>> =
            std::sync::Mutex::new(None);
        let mut given = GIVEN.lock().unwrap();
        let given = given.get_or_insert_with(Default::default);
        let start = (std::process::id() % 10000) as u16;
        for step in 0..10000u16 {
            let port = 20000 + (start + step) % 10000;
            if given.contains(&port) {
                continue;
            }
            if let Ok(held) = std::net::TcpListener::bind(("127.0.0.1", port)) {
                given.insert(port);
                return (held, port);
            }
        }
        panic!("no free port in 20000-29999");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_proxy_listener_with_no_proxy_is_off() {
        let listeners = set(refusing(), false);
        let port = free_port();
        listeners.reconcile(vec![def("p", false, true, port)]).await;
        assert_eq!(
            listeners.states(),
            vec![("p".to_string(), "off", "proxy-off")]
        );
        assert!(get(port).await.is_none());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_https_listener_gets_its_certificate_over_its_own_key() {
        let (certify, ca, asked) = authority();
        let listeners = set(certify, false);
        let port = free_port();
        let mut one = def("tls", true, false, port);
        listeners.reconcile(vec![one.clone()]).await;
        assert_eq!(
            listeners.states(),
            vec![("tls".to_string(), "listening", "none")]
        );
        let (body, first) = get_tls(port, &ca).await.unwrap();
        assert!(body.ends_with("api"));
        assert_eq!(asked.load(Ordering::SeqCst), 1);
        let report = listeners.report();
        assert_eq!(
            report["listeners"][0]["certificate"]["subject"],
            "CN=pep-1"
        );
        // The same definition again asks for nothing.
        listeners.reconcile(vec![one.clone()]).await;
        assert_eq!(asked.load(Ordering::SeqCst), 1, "held, not asked again");
        // A renewal: a new key and a new certificate, the socket kept.
        one.renew = 1;
        listeners.reconcile(vec![one.clone()]).await;
        assert_eq!(asked.load(Ordering::SeqCst), 2);
        let (_, second) = get_tls(port, &ca).await.unwrap();
        assert_ne!(first, second, "the new certificate is served");
        assert_eq!(listeners.report()["listeners"][0]["renew"], 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_refused_certificate_request_leaves_it_waiting_unbound() {
        let listeners = set(refusing(), false);
        let port = free_port();
        listeners
            .reconcile(vec![def("tls", true, false, port)])
            .await;
        assert_eq!(
            listeners.states(),
            vec![("tls".to_string(), "waiting", "certificate-request-refused")]
        );
        assert!(get(port).await.is_none(), "not bound without a certificate");
    }

    #[test]
    fn the_environment_is_reported_first() {
        let listeners = set(refusing(), false);
        let status = Arc::new(PlainStatus::default());
        status.set("failed", "permission-denied");
        listeners.environment("api-http", 80, EnvKind::Plain(status));
        listeners.environment("proxy-http", 9180, EnvKind::Off("proxy-off"));
        let report = listeners.report();
        assert_eq!(report["listeners"][0]["id"], "api-http");
        assert_eq!(report["listeners"][0]["reason"], "permission-denied");
        assert_eq!(report["listeners"][1]["source"], "environment");
        assert_eq!(report["listeners"][1]["purpose"], "proxy");
        assert_eq!(report["listeners"][1]["state"], "off");
    }

    #[test]
    fn a_plain_listener_nobody_turned_on_is_reported_http_off() {
        let listeners = set(refusing(), false);
        let status = Arc::new(PlainStatus::default());
        listeners.environment(
            "api-http",
            9090,
            plain_kind(false, status.clone()),
        );
        listeners.environment(
            "proxy-http",
            9180,
            plain_kind(false, status.clone()),
        );
        let report = listeners.report();
        for i in 0..2 {
            assert_eq!(report["listeners"][i]["state"], "off");
            assert_eq!(report["listeners"][i]["reason"], "http-off");
            assert_eq!(report["listeners"][i]["protocol"], "http");
        }
        // Switched on, it is the listener's own status.
        let on = set(refusing(), false);
        status.set("listening", "none");
        on.environment("api-http", 9090, plain_kind(true, status));
        assert_eq!(on.report()["listeners"][0]["state"], "listening");
        assert_eq!(on.report()["listeners"][0]["reason"], "none");
        assert_eq!(on.report()["listeners"][0]["purpose"], "api");
    }

    #[test]
    fn the_crl_only_listener_is_reported_with_the_purpose_crl() {
        let listeners = set(refusing(), false);
        let status = Arc::new(PlainStatus::default());
        status.set("listening", "crl-only");
        listeners.environment("api-http", 9090, EnvKind::Crl(status.clone()));
        listeners.environment(
            "api-https",
            9443,
            EnvKind::Plain(Arc::new(PlainStatus::default())),
        );
        let report = listeners.report();
        assert_eq!(report["listeners"][0]["id"], "api-http");
        assert_eq!(report["listeners"][0]["purpose"], "crl");
        assert_eq!(report["listeners"][0]["state"], "listening");
        assert_eq!(report["listeners"][0]["reason"], "crl-only");
        assert_eq!(report["listeners"][0]["protocol"], "http");
        assert_eq!(
            report["listeners"][0]["stats"]["pool"]["min"].as_u64(),
            Some(4),
            "api-http starts at the API pool even when it serves CRLs"
        );
        assert_eq!(
            report["listeners"][1]["purpose"], "api",
            "only the CRL-only listener changes purpose"
        );
        // A CRL listener that failed to bind is still a CRL listener.
        status.set("failed", "other");
        assert_eq!(listeners.report()["listeners"][0]["purpose"], "crl");
    }

    /// A definition with `tuning` laid over the small test pool.
    fn tuned(id: &str, https: bool, port: u16, tuning: Value) -> Def {
        let mut one = def(id, https, false, port);
        let mut raw = json!({"threadPoolMin": 1, "threadPoolMax": 2});
        if let (Some(raw), Some(more)) =
            (raw.as_object_mut(), tuning.as_object())
        {
            for (k, v) in more {
                raw.insert(k.clone(), v.clone());
            }
        }
        one.tuning = Tuning::overlay(&raw, "api", https);
        one
    }

    /// How long until the server closes a connection that sent `first`
    /// and then nothing, up to `hold`; `None` when it was still open.
    async fn closed_after(
        port: u16,
        first: &[u8],
        hold: std::time::Duration,
    ) -> Option<std::time::Duration> {
        let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        stream.write_all(first).await.unwrap();
        let started = std::time::Instant::now();
        let mut sink = [0u8; 256];
        let read = tokio::time::timeout(hold, async {
            loop {
                match stream.read(&mut sink).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        })
        .await;
        read.ok().map(|_| started.elapsed())
    }

    /// `headersTimeoutS` IS APPLIED (2026-11-16): a request whose head never
    /// finishes is closed `headersTimeoutS` after its first byte, though
    /// the keep-alive is a minute; with 0 it is still open; and a kept-alive
    /// connection IDLE between requests is not a head, so it outlives the
    /// header deadline and answers its next request.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_slow_header_client_is_closed_after_headers_timeout() {
        let listeners = set(refusing(), false);
        let (slow, unset) = (free_port(), free_port());
        listeners
            .reconcile(vec![
                tuned(
                    "slow",
                    false,
                    slow,
                    json!({"headersTimeoutS": 1, "keepAliveTimeoutS": 60}),
                ),
                tuned("unset", false, unset, json!({"keepAliveTimeoutS": 60})),
            ])
            .await;
        let partial = b"GET / HTTP/1.1\r\nHost: x\r\nX-Slow: ";
        let hold = std::time::Duration::from_millis(3500);
        let closed = closed_after(slow, partial, hold).await;
        let after = closed.expect("closed within headersTimeoutS");
        assert!(
            after >= std::time::Duration::from_millis(900)
                && after < std::time::Duration::from_millis(2600),
            "closed after {:?}",
            after
        );
        assert_eq!(
            closed_after(
                unset,
                partial,
                std::time::Duration::from_millis(2500)
            )
            .await,
            None,
            "0 is no deadline of its own: the keep-alive's"
        );
        // Idle between two requests for longer than the deadline.
        let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", slow))
            .await
            .unwrap();
        let ask = b"GET / HTTP/1.1\r\nHost: x\r\n\r\n";
        for round in 0..2 {
            stream.write_all(ask).await.unwrap();
            let mut got = Vec::new();
            let mut buf = [0u8; 512];
            while !got.ends_with(b"api") {
                let n = tokio::time::timeout(
                    std::time::Duration::from_secs(3),
                    stream.read(&mut buf),
                )
                .await
                .unwrap()
                .unwrap();
                assert!(n > 0, "round {}: closed while idle", round);
                got.extend_from_slice(&buf[..n]);
            }
            tokio::time::sleep(std::time::Duration::from_millis(1600)).await;
        }
    }

    /// ALPN SELECTS h2 END TO END (2026-11-16): a client offering h2 and
    /// http/1.1 to a defined HTTPS listener negotiates h2 and the
    /// connection is counted HTTP/2; with `http2` off, http/1.1.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn alpn_offering_h2_negotiates_h2() {
        let (certify, ca, _) = authority();
        let listeners = set(certify, false);
        let (on, off) = (free_port(), free_port());
        listeners
            .reconcile(vec![
                tuned("h2", true, on, json!({})),
                tuned("h1", true, off, json!({"http2": false})),
            ])
            .await;
        let chosen = |port: u16| {
            let ca = ca.clone();
            async move {
                let mut connector =
                    SslConnector::builder(SslMethod::tls()).unwrap();
                connector.cert_store_mut().add_cert(ca).unwrap();
                connector.set_verify(SslVerifyMode::PEER);
                connector.set_alpn_protos(b"\x02h2\x08http/1.1").unwrap();
                let ssl = connector
                    .build()
                    .configure()
                    .unwrap()
                    .into_ssl("localhost")
                    .unwrap();
                let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
                    .await
                    .unwrap();
                let mut tls = tokio_openssl::SslStream::new(ssl, tcp).unwrap();
                Pin::new(&mut tls).connect().await.unwrap();
                let alpn =
                    tls.ssl().selected_alpn_protocol().map(<[u8]>::to_vec);
                // An HTTP/2 preface and SETTINGS frame, so the server
                // starts serving and counts the connection.
                tls.write_all(
                    b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0",
                )
                .await
                .unwrap();
                let mut buf = [0u8; 64];
                let read = tokio::time::timeout(
                    std::time::Duration::from_secs(2),
                    tls.read(&mut buf),
                )
                .await;
                assert!(read.is_ok(), "the server answered the preface");
                alpn
            }
        };
        assert_eq!(chosen(on).await.as_deref(), Some(&b"h2"[..]));
        assert_eq!(chosen(off).await.as_deref(), Some(&b"http/1.1"[..]));
        let report = listeners.report();
        let rows = report["listeners"].as_array().unwrap();
        let h2 = rows.iter().find(|r| r["id"] == "h2").unwrap();
        assert_eq!(h2["stats"]["http2"], 1, "{}", h2);
    }

    /// REQUIRED WITH NO TRUST SOURCE IS NOT BOUND (STS-XPEP-0137): the
    /// defined API listener is `failed`, its port refuses, and a trust
    /// anchors file binds it again — a client without a certificate is
    /// then refused at the handshake.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn require_without_trust_is_refused_and_unbound() {
        let (certify, ca, asked) = authority();
        let listeners = set(certify, false);
        let port = free_port();
        listeners
            .reconcile(vec![tuned(
                "mtls",
                true,
                port,
                json!({"requireClientCertificate": true}),
            )])
            .await;
        assert_eq!(
            listeners.states(),
            vec![("mtls".to_string(), "failed", "other")]
        );
        assert!(get_tls(port, &ca).await.is_none(), "not bound");
        assert_eq!(asked.load(Ordering::SeqCst), 1, "the certificate is held");
        let anchors = std::env::temp_dir()
            .join(format!("pep-listeners-anchors-{}", std::process::id()));
        std::fs::write(&anchors, ca.to_pem().unwrap()).unwrap();
        listeners
            .reconcile(vec![tuned(
                "mtls",
                true,
                port,
                json!({"requireClientCertificate": true,
                       "trustAnchorsFile": anchors.to_str().unwrap()}),
            )])
            .await;
        assert_eq!(
            listeners.states(),
            vec![("mtls".to_string(), "listening", "none")]
        );
        assert_eq!(asked.load(Ordering::SeqCst), 1, "not asked again");
        assert!(
            get_tls(port, &ca)
                .await
                .is_none_or(|(body, _)| body.is_empty()),
            "no client certificate, no answer"
        );
        std::fs::remove_file(&anchors).unwrap();
    }
}
