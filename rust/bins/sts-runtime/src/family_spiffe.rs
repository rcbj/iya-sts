// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! SPIFFE IN THE RUNTIME (`spiffe/spiffe_server.ts`): `sts-spiffe`'s
//! library over what the runtime holds.
//!
//! | What | Where |
//! |---|---|
//! | `GET /spiffe` and `/admin-api/spiffe` | [`console`] |
//! | the bundle endpoint and a federated bundle | [`Spiffe::router`], on the main port |
//! | the Workload API and the SPIRE Server API | gRPC on the realm's own sockets and ports, [`listeners`] |
//!
//! **A TRUST DOMAIN PER REALM, TOLD APART BY ADDRESS.** gRPC has no path to
//! put a realm in, so the realm of a call is the realm whose listener took
//! it, and every call runs inside it.
//!
//! **THE STORES ARE DECLARED BEFORE THE STORE OPENS** ([`Spiffe::new`])
//! and the authority is made once the certificate authority has started
//! ([`Family::opened`]). Nothing binds until [`listeners::Sockets::listen`],
//! which the shell calls after the main port.
//!
//! **WHERE THE CPU WORK RUNS.** Generating a key, signing an SVID and
//! verifying one are done on the crypto threads ([`Spiffe::on_crypto`]).
//! `sts-spiffe`'s functions are `async` because making an authority also
//! waits for the store and an attestation for its client, and no crypto
//! thread waits with them ([`Spiffe::poll_on_crypto`]). Making an authority
//! is done by ONE caller at a time ([`Spiffe::ready`]).

mod attest;
mod attest_unix;
mod broker;
mod caller;
mod calls;
mod connection;
mod console;
mod directory;
#[cfg(test)]
mod establish_tests;
mod evidence;

/// `fromSpiffeBundles()`: the certificates of the foreign trust domains.
fn foreign_pins(
    held: &std::sync::Weak<SpiffeAuthority>,
    realm: &str,
) -> Result<Vec<sts_trust::pins::PinnedSource>, sts_trust::Fault> {
    let Some(authority) = held.upgrade() else {
        return Ok(Vec::new());
    };
    let name = if realm == sts_core::realm::DEFAULT_ID {
        ""
    } else {
        realm
    };
    let foreign = authority
        .federated_bundles(name)
        .map_err(sts_trust::Fault::new)?;
    let mut rows = Vec::new();
    for bundle in foreign {
        let keys = bundle.document["keys"].as_array();
        let certified = keys
            .into_iter()
            .flatten()
            .filter(|key| key["use"] == "x509-svid")
            .filter_map(|key| key["x5c"].as_array())
            .flatten()
            .filter_map(Json::as_str);
        rows.extend(certified.map(|pem| sts_trust::pins::PinnedSource {
            source: "spiffe".into(),
            place: format!("federated bundle {}", bundle.trust_domain),
            purpose: "anchor-admission".into(),
            pem: pem.to_string(),
            href: "/admin/spiffe".into(),
            ..Default::default()
        }));
    }
    Ok(rows)
}

#[cfg(test)]
mod evidence_tests;
#[cfg(test)]
mod grpc_tests;
mod listeners;
mod peer;
mod ports;
#[cfg(test)]
mod route_tests;
mod server_agents;
mod server_api;
mod server_bundles;
mod server_entries;
mod server_svids;
mod stores;
mod wire;
mod workload_api;

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll, Wake, Waker};

use axum::extract::Path;
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::Response;
use axum::routing::get;
use serde_json::{json, Value as Json};
use sts_audit::AuditLog;
use sts_authn::ports::Records;
use sts_cluster::schedule::{JobSpec, Schedule, Scope};
use sts_core::errors::codes;
use sts_core::mode::Mode;
use sts_core::realm::{self, Realm};
use sts_core::realm_lifecycle::RealmLifecycle;
use sts_core::settings::Settings;
use sts_core::unit::Ended;
use sts_directory::LiveIndex;
use sts_mgmt_api::families::Asked;
use sts_mgmt_api::setup::Answered;
use sts_spiffe::attest::join_token::JoinTokens;
use sts_spiffe::attest::NodeAttestation;
use sts_spiffe::authority::{Rotated, SpiffeAuthority};
use sts_spiffe::id::trust_domain_id;
use sts_spiffe::registry::Registry;
use sts_threads::crypto::PoolError;

use crate::family::{
    Family, FamilyListener, HeldCertificate, Opened, Opened as Services, Shared,
};
use crate::threads::Threads;

use self::directory::SpiffeDirectory;
use self::evidence::{Bundles, Foreign};
use self::ports::{
    ambient, realm_named, ClaimPorts, Observer, RealmPorts, Service,
};
use self::stores::{Hierarchy, Stores};

/// SPIFFE, built.
pub struct Spiffe {
    pub(crate) shared: Arc<Shared>,
    pub(crate) settings: Arc<Settings>,
    pub(crate) mode: Arc<Mode>,
    pub(crate) lifecycle: Arc<RealmLifecycle>,
    pub(crate) audit: Arc<AuditLog>,
    pub(crate) records: Arc<dyn Records>,
    pub(crate) threads: Threads,
    pub(crate) service: Arc<Service>,
    pub(crate) observer: Arc<Observer>,
    pub(crate) stores: Stores,
    pub(crate) directory: Arc<SpiffeDirectory>,
    pub(crate) claims: Arc<ClaimPorts>,
    pub(crate) services: OnceLock<Services>,
    process_trust_domain: String,
    /// `BUNDLE_PATH`, read as the process starts.
    bundle_path: String,
    /// When this process started, which `Debug.GetInfo` counts from.
    pub(crate) started_ms: i64,
    authority: OnceLock<Arc<SpiffeAuthority>>,
    pub(crate) attestors: OnceLock<NodeAttestation<'static>>,
    /// One maker of authorities at a time.
    making: tokio::sync::Mutex<()>,
    pub(crate) sockets: Arc<listeners::Sockets>,
}

/// Why the authority did not do what was asked.
#[derive(Debug)]
pub(crate) enum Failed {
    /// No crypto thread took it, or the work panicked.
    Pool(PoolError),
    Work(String),
}

impl From<String> for Failed {
    fn from(why: String) -> Failed {
        Failed::Work(why)
    }
}

impl From<PoolError> for Failed {
    fn from(why: PoolError) -> Failed {
        Failed::Pool(why)
    }
}

impl From<Failed> for String {
    fn from(failed: Failed) -> String {
        match failed {
            Failed::Pool(e) => e.to_string(),
            Failed::Work(why) => why,
        }
    }
}

/// Wakes [`Spiffe::poll_on_crypto`]; a wake during a poll is kept.
#[derive(Default)]
struct Woken(tokio::sync::Notify);

impl Wake for Woken {
    fn wake(self: Arc<Self>) {
        self.0.notify_one();
    }
}

/// `JSON.stringify(document, null, 2)`, and never cached: it is, or names,
/// a key.
fn document(status: StatusCode, body: String) -> Response {
    let own = [
        (header::CONTENT_TYPE, "application/json; charset=utf-8"),
        (header::CACHE_CONTROL, "no-store"),
    ];
    let headers = own.map(|(k, v)| (k, HeaderValue::from_static(v)));
    sts_http::express::send(status, headers.into_iter().collect(), body, true)
}

fn pretty(document: &Json) -> String {
    serde_json::to_string_pretty(document).unwrap_or_default()
}

impl Spiffe {
    /// The stores, under Node's handles, before the store opens.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(shared: Arc<Shared>) -> Arc<Spiffe> {
        let parts = &shared.deps;
        let stores = Stores::declare(
            &parts.lifecycle,
            &parts.handles,
            parts.persistence.clone(),
            parts.units.clone(),
        );
        let directory = Arc::new(SpiffeDirectory {
            live: parts.live.clone(),
            index: LiveIndex::new(parts.live.clone()),
            persistence: parts.persistence.clone(),
            registry: parts.registry.clone(),
            settings: parts.settings.clone(),
            audit: parts.audit.clone(),
            changing: Mutex::default(),
            turn: Arc::default(),
        });
        let configured = parts.settings.value_of("spiffe.trustDomain");
        Arc::new(Spiffe {
            started_ms: chrono::Utc::now().timestamp_millis(),
            // `PROCESS_TRUST_DOMAIN`, read as the process starts.
            process_trust_domain: match configured.as_str() {
                "" => "example.org".into(),
                name => name.to_string(),
            },
            bundle_path: match parts
                .settings
                .value_of("spiffe.bundlePath")
                .as_str()
            {
                "" => "/spiffe/bundle".into(),
                path => path.to_string(),
            },
            service: Arc::new(Service {
                settings: parts.settings.clone(),
                mode: parts.mode.clone(),
            }),
            observer: Arc::new(Observer {
                audit: parts.audit.clone(),
            }),
            claims: Arc::new(ClaimPorts(parts.claims.clone())),
            settings: parts.settings.clone(),
            mode: parts.mode.clone(),
            lifecycle: parts.lifecycle.clone(),
            audit: parts.audit.clone(),
            records: parts.records.clone(),
            threads: parts.threads.clone(),
            stores,
            directory,
            services: OnceLock::new(),
            authority: OnceLock::new(),
            attestors: OnceLock::new(),
            making: tokio::sync::Mutex::default(),
            sockets: Arc::default(),
            shared,
        })
    }

    /// The issuing authority, over the certificate authority once that has
    /// started.
    #[tracing::instrument(level = "debug", skip_all)]
    fn open(&self, services: &Opened) {
        let pki = &services.pki;
        let stores = Arc::new(self.stores.clone());
        let made = SpiffeAuthority {
            process_trust_domain: self.process_trust_domain.clone(),
            pki: pki.clone(),
            branch: Arc::new(Hierarchy { pki: pki.clone() }),
            store: stores.clone(),
            federated: stores,
            federation: Arc::new(Foreign(self.shared.deps.trust.clone())),
            realms: Arc::new(RealmPorts {
                settings: self.settings.clone(),
                lifecycle: self.lifecycle.clone(),
            }),
            claims: self.claims.clone(),
            observer: self.observer.clone(),
            clock: self.service.clone(),
            random: self.service.clone(),
            shadows_told: Mutex::default(),
        };
        let kept = Services {
            pki: pki.clone(),
            barrier: services.barrier.clone(),
            gate: services.gate.clone(),
            units: services.units.clone(),
            load: services.load.clone(),
            scheduler: services.scheduler.clone(),
            challenges: services.challenges.clone(),
            authn: services.authn.clone(),
        };
        let made = Arc::new(made);
        let bundles = Bundles(Arc::downgrade(&made));
        let held = Arc::downgrade(&made);
        crate::trust::pin_sources::register(
            &self.shared.deps.trust.pins,
            "spiffe-bundles",
            move |realm| foreign_pins(&held, realm),
        );
        self.shared.deps.trust.bundles_of(Arc::new(bundles));
        if self.services.set(kept).is_err() || self.authority.set(made).is_err()
        {
            tracing::debug!("spiffe: the authority was already made.");
        }
    }

    // A hot path, every call's first question: no span.
    pub(crate) fn authority(&self) -> Result<&Arc<SpiffeAuthority>, String> {
        self.authority.get().ok_or_else(|| {
            "the certificate authority has not started".to_string()
        })
    }

    /// The ambient realm's registry.
    // A hot path, a borrow of what is held: no span.
    pub(crate) fn registry(&self) -> Registry<'_> {
        Registry {
            store: &*self.directory,
            observer: &*self.observer,
            settings: &*self.service,
            mode: &*self.service,
            clock: &*self.service,
            random: &*self.service,
        }
    }

    /// The ambient realm's join tokens.
    // A hot path, a borrow of what is held: no span.
    pub(crate) fn join_tokens(&self) -> JoinTokens<'_> {
        JoinTokens {
            tokens: &self.stores,
            registry: self.registry(),
        }
    }

    /// `ca.ready()` for the ambient realm: at once where it has its
    /// authorities, and otherwise by one caller at a time.
    ///
    /// NOBODY'S UNIT OF WORK: the call that happened to come first may fail,
    /// and the authorities others have been given meanwhile stand.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn ready(self: &Arc<Self>) -> Result<(), Failed> {
        if self.has_authorities()? {
            return Ok(());
        }
        const WHY: &str = "a realm's authorities, whoever asked first";
        let me = self.clone();
        let made = async move { me.make_ready().await };
        let made = realm::run(realm::current(), made);
        let made = sts_core::unit::background(WHY, made).await;
        made.map_err(|e| Failed::Work(e.to_string()))?
    }

    async fn make_ready(&self) -> Result<(), Failed> {
        let _one = self.making.lock().await;
        if self.has_authorities()? {
            return Ok(());
        }
        self.run_on_crypto(|authority, realm| async move {
            authority.ready(&realm).await.map(|_| ())
        })
        .await
    }

    fn has_authorities(&self) -> Result<bool, String> {
        use sts_spiffe::authority::AuthorityStore;
        let realm = ambient();
        let held = self.stores.read(&realm)?;
        Ok(!held.trust_domain.is_empty()
            && !held.jwt.is_empty()
            && self.authority()?.active_x509(&realm)?.is_some())
    }

    /// Work of the ambient realm's authority that generates, signs or
    /// verifies, on a crypto thread, its authorities made first.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn on_crypto<T, F, W>(
        self: &Arc<Self>,
        work: F,
    ) -> Result<T, Failed>
    where
        T: Send + 'static,
        F: FnOnce(Arc<SpiffeAuthority>, String) -> W + Send + 'static,
        W: Future<Output = Result<T, String>> + Send + 'static,
    {
        self.ready().await?;
        self.run_on_crypto(work).await
    }

    async fn run_on_crypto<T, F, W>(&self, work: F) -> Result<T, Failed>
    where
        T: Send + 'static,
        F: FnOnce(Arc<SpiffeAuthority>, String) -> W + Send + 'static,
        W: Future<Output = Result<T, String>> + Send + 'static,
    {
        let authority = self.authority()?.clone();
        let realm = ambient();
        // The first poll is on a crypto thread, and so is what `work` does
        // before it returns its future.
        let work = async move { work(authority, realm).await };
        self.poll_on_crypto(work).await?.map_err(Failed::Work)
    }

    /// The job's own act for the ambient realm. A unit of its own: the
    /// authorities and the bundle's sequence are several rows, and another
    /// node is shown a new one only with the number that says it is new.
    async fn rotate_due(self: &Arc<Self>) -> Result<Rotated, String> {
        let Some(services) = self.services.get() else {
            return Err("the certificate authority has not started".into());
        };
        self.ready().await?;
        let rotate = self.run_on_crypto(|authority, realm| async move {
            authority.rotate_due(&realm).await
        });
        let name = "the job spiffe.authority-rotation";
        let done = services.units.run_stored(name, rotate, Result::is_ok);
        match done.await {
            Ended::Committed(done) | Ended::RolledBack(done) => Ok(done?),
            Ended::Refused(_, why) => Err(why.to_string()),
        }
    }

    /// Runs a future on the crypto threads, a poll at a time: a thread is
    /// held while it computes and given back while it waits. An attestation
    /// waits for its CLIENT, which may never answer, and a thread that
    /// waited with it would be a thread anybody could take.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn poll_on_crypto<T: Send + 'static>(
        &self,
        work: impl Future<Output = T> + Send + 'static,
    ) -> Result<T, PoolError> {
        let woken = Arc::new(Woken::default());
        let mut work: Pin<Box<dyn Future<Output = T> + Send>> = Box::pin(work);
        loop {
            let waker = Waker::from(woken.clone());
            let (kept, polled) = self
                .threads
                .crypto
                .run(move || {
                    let mut cx = Context::from_waker(&waker);
                    let polled = work.as_mut().poll(&mut cx);
                    (work, polled)
                })
                .await?;
            if let Poll::Ready(done) = polled {
                return Ok(done);
            }
            work = kept;
            woken.0.notified().await;
        }
    }

    /// `enabledIn(realm)`: the setting for the default realm, and for any
    /// other its OWN override, because a realm has no address of its own
    /// until it is given one.
    // A hot path, every call's first question: no span.
    pub(crate) fn enabled_in(&self, realm: &Arc<Realm>) -> bool {
        if realm.is_default() {
            return realm::run_sync(realm.clone(), || {
                self.settings.value_of("spiffe.enabled").as_bool()
            });
        }
        let own = self.lifecycle.overrides(&realm.id);
        match own.as_ref().and_then(|own| own.get("spiffe.enabled")) {
            Some(Json::Bool(on)) => *on,
            Some(Json::String(text)) => text.eq_ignore_ascii_case("true"),
            _ => false,
        }
    }

    // A hot path, every call's first question: no span.
    pub(crate) fn enabled(&self) -> bool {
        self.enabled_in(&realm::current())
    }

    /// The routes on the main port.
    #[tracing::instrument(level = "debug", skip_all)]
    fn router(self: &Arc<Self>) -> axum::Router {
        let (bundle, federated) = (self.clone(), self.clone());
        let described = self.clone();
        axum::Router::new()
            .route(
                "/spiffe",
                get(move |request: axum::extract::Request| {
                    let me = described.clone();
                    async move { me.serve_description(request).await }
                }),
            )
            .route(
                &self.bundle_path,
                get(move || {
                    let me = bundle.clone();
                    async move { me.serve_bundle().await }
                }),
            )
            .route(
                "/spiffe/federated/{trust_domain}",
                get(move |Path(name): Path<String>| {
                    let me = federated.clone();
                    async move { me.serve_federated(&name) }
                }),
            )
    }

    #[tracing::instrument(level = "debug", skip_all)]
    async fn serve_bundle(self: &Arc<Self>) -> Response {
        if !self.enabled() {
            let why = json!({ "error": "SPIFFE is turned off on this \
                                        service (spiffe.enabled)." });
            return sts_http::mark(
                document(StatusCode::NOT_FOUND, why.to_string()),
                codes::STS_SPIFFE_0002,
            );
        }
        let realm = ambient();
        let made = async {
            self.ready().await?;
            let authority = self.authority()?;
            let bundle = authority.bundle(&realm).await?;
            Ok::<_, String>((bundle, authority.trust_domain(&realm)?))
        };
        let (bundle, trust_domain) = match made.await {
            Ok(made) => made,
            Err(why) => {
                tracing::debug!("spiffe: no bundle: {why}");
                let why = json!({
                    "error": format!("This service has no trust bundle: {why}")
                });
                return sts_http::mark(
                    document(StatusCode::SERVICE_UNAVAILABLE, why.to_string()),
                    codes::STS_SPIFFE_0069,
                );
            }
        };
        self.audit.audit(&json!({
            "action": "spiffe.bundle.read", "actor": "",
            "protocol": "SPIFFE", "channel": "http",
            "target": trust_domain_id(&trust_domain),
            "summary": "The trust bundle was fetched",
            "detail": {
                "sequence": bundle["spiffe_sequence"],
                "keys": bundle["keys"].as_array().map_or(0, Vec::len),
            },
        }));
        document(StatusCode::OK, pretty(&bundle))
    }

    #[tracing::instrument(level = "debug", skip(self))]
    fn serve_federated(&self, name: &str) -> Response {
        let realm = ambient();
        let name = name.trim().to_lowercase();
        let found = self.authority().and_then(|authority| {
            Ok(match authority.federated_bundle(&realm, &name)? {
                Some(held) => Ok(held.document),
                None => Err(authority
                    .federated_bundles(&realm)?
                    .into_iter()
                    .map(|one| one.trust_domain)
                    .collect::<Vec<_>>()),
            })
        });
        match found {
            Ok(Ok(held)) => document(StatusCode::OK, pretty(&held)),
            Ok(Err(held)) => {
                let why = json!({
                    "error": format!("This service holds no bundle for the \
                                      trust domain {name}."),
                    "held": held,
                });
                sts_http::mark(
                    document(StatusCode::NOT_FOUND, why.to_string()),
                    codes::STS_SPIFFE_0061,
                )
            }
            Err(why) => {
                tracing::debug!("spiffe: no federated bundle: {why}");
                sts_http::mark(
                    document(
                        StatusCode::SERVICE_UNAVAILABLE,
                        json!({ "error": "The federated bundles could not \
                                          be read." })
                        .to_string(),
                    ),
                    codes::STS_SPIFFE_0069,
                )
            }
        }
    }
}

impl Family for Spiffe {
    fn name(&self) -> &'static str {
        "spiffe"
    }

    fn routes(self: Arc<Self>) -> axum::Router {
        self.router()
    }

    /// `spiffe_ca.ts`'s job: a realm's authorities, rotated once half
    /// their lifetime is gone.
    fn jobs(self: Arc<Self>) -> Vec<JobSpec> {
        let mut job = JobSpec::new(
            "spiffe.authority-rotation",
            "SPIFFE authority rotation",
            "Rotates the realm's SPIFFE X.509 authority once it is past half \
             its lifetime and its JWT authority once it is older than half \
             spiffe.caTtl; the old ones stay published \
             (spiffe.retainedAuthorities).",
            "spiffe/spiffe_ca.ts",
            Schedule::Every(Arc::new(|| 3_600_000.0)),
        );
        job.scope = Scope::Realm;
        let me = self.clone();
        job.off = Some(Arc::new(move |id: &str| {
            // The scheduler names the realm and does not enter it.
            let on = realm::run_sync(realm_named(&me.lifecycle, id), || {
                me.settings.value_of("spiffe.enabled").as_bool()
            });
            Ok(if on { "" } else { "spiffe.enabled is off" }.to_string())
        }));
        job.run = Some(Arc::new(move |_ctx| {
            let me = self.clone();
            Box::pin(async move {
                let done = me.rotate_due().await?;
                Ok(json!({ "x509": done.x509, "jwt": done.jwt }))
            })
        }));
        vec![job]
    }

    fn listeners(self: Arc<Self>) -> Vec<Arc<dyn FamilyListener>> {
        vec![Arc::new(listeners::Listening(self))]
    }

    fn opened(&self, services: &Opened) {
        self.open(services);
    }

    fn certificates(&self) -> Vec<HeldCertificate> {
        self.held_certificates()
    }

    fn stop(&self) {
        self.sockets.stop();
    }

    fn admin(&self, asked: &Asked<'_>) -> Option<Answered> {
        self.admin_answer(asked)
    }
}
