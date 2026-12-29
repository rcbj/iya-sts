// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The composition root (`common/protocol_stack.ts`'s Rust counterpart,
//! rust/DESIGN.md section 4.2): the shared services built in dependency
//! order, then — in later phases — the families in the order of the root
//! `CLAUDE.md` table.
//!
//! What phase 3 builds: the settings and the mode; the realm registry and
//! the realms' lifecycle, which is the settings' realm layer; the declared
//! stores; persistence (memory, ldif, postgres or mariadb, `store.rs`) over
//! the directory, with this process's origin adopted the moment the store
//! is open; the cluster node where the mode clusters; the scheduler —
//! leading at once in a service of one process — with its run history over
//! minted persistence; and the HTTP layer every route sits behind, its read
//! barrier a change-log pull that started after the request. No protocol
//! family is served yet, so every path but the shells, `/web` and
//! `/oauth2/jwks` answers the ordinary 404.

#[path = "realm_chooser.rs"]
mod realm_chooser;

use std::sync::{Arc, OnceLock, Weak};

use serde_json::Value as Json;
use sts_cluster::coordination::{
    ChangePull, CommitGate, CommitLog, ReadBarrier, Topology,
    READ_BARRIER_TIMEOUT_DEFAULT_MS,
};
use sts_cluster::membership::ClusterNode;
use sts_cluster::membership::{resolve_mode, ClusterMode, ModeSettings};
use sts_cluster::schedule::BoxFuture;
use sts_cluster::schedule::{compare_rows, Schedules};
use sts_cluster::scheduler::{Deps, Extras, RuntimeLoad, Scheduler};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::mode::Mode;
use sts_core::realm::{RealmRegistry, SettingsEnvironment};
use sts_core::realm_lifecycle::RealmLifecycle;
use sts_core::realm_store::{RealmMap, SharedMap, StoreHandles, StoreSpec};
use sts_core::settings::Settings;
use sts_core::unit::{Ended, Refusal, Units};
use sts_crypto::random::random_uuid;
use sts_store::ldif_driver::LdifDriver;
use sts_store::persistence::{
    MemoryDirectory, Persistence, StoreHooks, StoreMode,
};
use sts_store::seq_allocator::SeqAllocator;
use sts_store::unit_commit::{Commits, UnitCommits};
use sts_store::Driver;

use crate::key_certification::Certifier;
use crate::solo::{LocalClaims, LocalClock, LogAudit, RunStore, SoloCluster};
use crate::store::{
    open_database, pull_interval_ms, store_mode, MintedRunHistory,
    OriginKeeper, RunsReconcile, RUNS_HANDLE,
};
use crate::threads::Threads;

/// Said of [`Stack::hardware_tokens`] while it is empty.
const NO_TOKEN_REGISTER: &str = "the register of attested tokens";

/// The numbers of the audit log's rows.
struct Numbers(Arc<SeqAllocator>);

impl sts_audit::log::SeqSource for Numbers {
    fn next(&self, name: &str) -> Option<i64> {
        self.0.next(name)
    }
}

/// Everything the runtime built, held for its lifetime. Later phases read
/// the fields this one only holds.
#[allow(dead_code)]
pub struct Stack {
    /// Who else holds something in a person's name, filled by its family.
    pub forgetters: sts_registers::cascade::Forgetters,
    /// What a sign-out tells the partner a session came from through,
    /// filled by its family.
    pub logout_federation: Arc<sts_logout::wiring::FederationSlot>,
    /// What the Kerberos realm says of a person, filled by its family.
    logout_kerberos: Arc<sts_logout::wiring::Krb5Slot>,
    /// The register an attested token is recorded in.
    pub hardware_tokens: Arc<crate::realm_piv::TokenSlot>,
    /// Who hears of a changed or compromised credential.
    pub signals: crate::account_events::Signals,
    /// The dormant and the disabled accounts.
    pub review: Arc<crate::account_review::AccountReview>,
    pub settings: Arc<Settings>,
    pub mode: Arc<Mode>,
    pub registry: Arc<RealmRegistry>,
    pub lifecycle: Arc<RealmLifecycle>,
    pub handles: Arc<StoreHandles>,
    pub directory: Arc<MemoryDirectory>,
    pub persistence: Arc<Persistence>,
    pub scheduler: Arc<Scheduler>,
    /// This node of a clustered service; `None` for one process.
    pub node: Option<Arc<ClusterNode>>,
    /// The HTTP layer every route sits behind (`common/app.js`).
    pub http: Arc<sts_http::HttpLayer>,
    /// How busy this runtime is (#408): a request in flight is one.
    pub load: Arc<RuntimeLoad>,
    /// This process's threads (rust/DESIGN.md 4.6.1).
    pub threads: Threads,
    /// Rule 1: a request is served after what was committed before it.
    pub barrier: Arc<ReadBarrier>,
    /// Rule 2: a request that wrote is answered once its writes commit.
    pub gate: Arc<CommitGate>,
    /// Every request is one unit of work (D17), where
    /// `persistence.atomicUnits` is set on.
    pub units: Arc<Units>,
    /// Every cache describing itself (`common/cache_registry.js`).
    pub caches: Arc<sts_cache::CacheRegistry>,
    /// This process's origin in the change log; `None` without a database.
    pub origin: Option<Arc<OriginKeeper>>,
    /// The cluster mode the settings resolved to, and why.
    pub cluster_mode: (ClusterMode, String),
    /// The sign-on session, the credentials and `/authn-api` with the
    /// sign-in surface's shells (`8` and `8-api`, #444 phase 5).
    pub signin: sts_authn_api::wiring::SignInStack,
    /// Sessions bound to a key their browser holds.
    pub binding: Arc<sts_authn::device_bound::DeviceBound>,
    /// `/authn-api`'s router and the authorization server's, put behind
    /// the HTTP layer.
    pub authn_routes: axum::Router,
    /// The authorization server (`9`, #444 phase 5).
    pub oauth: Arc<crate::oauth::OAuthStack>,
    /// The protocol-independent sign-out.
    pub logout: Arc<sts_logout::Logout>,
    /// What may be issued, to whom, for which application.
    pub(crate) policies: Arc<crate::family_kerberos::policy::Policies>,
    /// Conditional access, which both issuance gates ask.
    pub conditional: Arc<crate::conditional_access::Conditional>,
    /// Certificate enrollment's stores (#444 phase 6): ACME, EST's nonces
    /// and SCEP's transactions, declared before the store opens.
    pub enroll: sts_enroll::wiring::EnrollStack,
    /// Who is asked for new certificates after signing in.
    pub piv_after_sign_in: Arc<crate::post_login_piv::PivActivity>,
    /// The cluster claims the enrollment credentials are spent once
    /// through.
    pub claims: Arc<dyn sts_cluster::scheduler::Claims>,
    /// The certificate authority (#444 phase 6), made once the store is
    /// open: its rows are the keystore's.
    pub pki: OnceLock<Arc<sts_pki::authority::Authority>>,
    /// `/admin-api` and `/account-api` (#444 phase 5's `apis` slice).
    pub admin: Arc<crate::admin_api::AdminStack>,
    /// The directory's back-link repair, which a test runs by itself.
    pub back_links: Arc<crate::admin_api::back_links::BackLinkRepair>,
    /// The revocation lists the directory answers with.
    pub crls: Arc<crate::crl_directory::CrlDirectory>,
    /// `tls.listenerKeys` (#162, #264): each node's own listener key, kept
    /// where minted state persists, keyed `<unit>@<node>`.
    pub listener_keys: Arc<SharedMap<Json>>,
    /// Who counts the policy decisions, and hears of a policy's change.
    pub(crate) watch: Arc<crate::policy_watch::PolicyWatch>,
    /// `cluster.nodeName`, else the host name.
    pub node_name: String,
    /// SAML 2.0 (`10a`, #444 phase 7): its stores and the routes ported.
    pub saml: Arc<crate::saml::SamlStack>,
    /// What was issued that is no JWT, and which of it is revoked.
    pub artifacts: Arc<sts_registers::issued_artifacts::IssuedArtifacts>,
    /// The protocol families that are one file each (`family.rs`).
    pub families: crate::family::Families,
    /// The audit log (`common/audit.js`).
    pub audit: Arc<sts_audit::AuditLog>,
    /// Its two stores, read back into it once the store is open.
    pub audit_ring: Arc<sts_audit::store::StoreRing>,
    /// What its audit rows and delegations are numbered with.
    numbers: Arc<SeqAllocator>,
    /// Certificate trust and the one way out (`trust.rs`, `outbound/`).
    pub trust: Arc<crate::trust::Trust>,
    pub(crate) risk: Arc<crate::risk::Risk>,
    /// The realms' signing keys with their certificates.
    pub certifier: Arc<Certifier>,
    /// The transaction registry (#2447), asked by every door that serves a
    /// marked operation.
    pub transactions: Arc<sts_transactions::Transactions>,
    /// The TLS listeners, made once the store is open.
    pub listeners: OnceLock<Arc<crate::listeners::Listeners>>,
}

/// The change-log pull the read barrier waits on: `syncNow()`, a pull that
/// STARTED after the request was asked about, so every row committed
/// before it is visible to that pull's snapshots. Not caught up within the
/// replication's own deadline is said so (`STS-STORE-0039`), and the
/// barrier asks again until `workers.readBarrierTimeoutMs`.
struct PersistencePull(Weak<Persistence>);

impl ChangePull for PersistencePull {
    fn pull(&self) -> BoxFuture<'_, Result<bool, String>> {
        let p = self.0.upgrade();
        Box::pin(async move {
            let Some(p) = p else {
                return Ok(true);
            };
            Ok(match p.sync_now().await {
                Some(synced) => synced.caught_up || !synced.coordinating,
                // Nothing to coordinate with: nothing to wait for.
                None => true,
            })
        })
    }

    fn coordinates(&self) -> bool {
        self.0.upgrade().is_some_and(|p| p.coordinates())
    }
}

/// Where this process's writes are: the directory's generation, and the
/// wait for it to be written down.
struct PersistenceCommits(Weak<Persistence>);

// WRITE BEFORE ANSWER, FOR EVERY KIND OF WRITE. The position is the
// directory's generation AND the minted journal's (`write_position()`), and
// the wait commits everything pending (`settle_writes()`) rather than the
// directory alone: a code redeemed, a token revoked, a session ended are
// minted rows, and a gate that counted only the directory let their
// answers out before their commit — so a process reading the store the
// moment it held the answer (Node's `/oauth2/introspect` beside this one)
// still saw the token active. Committing what other requests wrote as well
// is a superset of what this one needs, never less.
impl CommitLog for PersistenceCommits {
    fn position(&self) -> u64 {
        self.0.upgrade().map_or(0, |p| p.write_position())
    }

    fn through(
        &self,
        since: u64,
        _position: u64,
    ) -> BoxFuture<'_, Result<(), String>> {
        let p = self.0.upgrade();
        Box::pin(async move {
            let Some(p) = p else {
                return Ok(());
            };
            p.settle_writes().await?;
            // A scheduled flush may have taken this request's write first
            // and found that the store can never hold it.
            if p.lost_since(since) {
                return Err(sts_store::minted::DROPPED.to_string());
            }
            Ok(())
        })
    }
}

/// A node id for this process: a UUID made per start, as Node's
/// `plannedNodeId()` is.
fn node_id() -> Result<String, String> {
    random_uuid().map_err(|e| format!("no random bytes for the node id: {}", e))
}

/// `cluster.js`'s `resolve()`: which cluster mode, and the refusals that
/// are configuration's. Pure: reads the settings.
fn cluster_mode(
    settings: &Settings,
    mode: &Mode,
) -> Result<(ClusterMode, String), String> {
    let s = settings;
    resolve_mode(&ModeSettings {
        cluster_mode: s.value_of("cluster.mode").as_str().to_string(),
        persistence_mode: s.value_of("persistence.mode").as_str().to_string(),
        product: mode.current() == "product",
        global_mode: s.value_of("global.mode").as_str().to_string(),
        keys_source: s.value_of("keys.source").as_str().to_string(),
        public_base_url: s
            .value_of("global.publicBaseUrl")
            .as_str()
            .to_string(),
        minted: s.value_of("persistence.minted").as_bool(),
    })
    .map_err(|r| format!("{}cluster: {}", tag(r.code), r.why))
}

/// `GET /oauth2/jwks`: the ambient realm's published keys as Node's
/// `sendJwks()` builds them (`sts_oauth::jwks`: the signature policy, the
/// Root after the chain, the standby generations), served `no-store` like
/// every document that carries a key, pretty-printed as Node's
/// `JSON.stringify(…, null, 2)`. A realm's set is made on its first use;
/// one that cannot be read or made is answered 500 with `STS-OAUTH-0184`,
/// Node's answer when the JWKS cannot be built.
async fn jwks(
    certifier: Arc<Certifier>,
    settings: Arc<Settings>,
    mode: Arc<Mode>,
) -> axum::response::Response {
    use axum::http::{header, StatusCode};
    use axum::response::IntoResponse;
    let realm = sts_core::realm::current_id();
    let policy = sts_oauth::jwks::JwksPolicy::from_settings(&settings, &mode);
    // THE JWKS TRIGGERS THE WHOLE POST-QUANTUM SET (`pqKeysForAsync()`): a
    // JWKS that grew a key later would leave a client that cached it
    // without the key it needs.
    let built = certifier
        .set(&realm, policy.post_quantum)
        .await
        .and_then(|set| {
            let now_ms = chrono::Utc::now().timestamp_millis() as f64;
            let sources = sts_oauth::jwks::StoredSources {
                realm: certifier.row(&realm),
                service: certifier.row("*service"),
                now_ms,
            };
            sts_oauth::jwks::jwks_keys(&sts_oauth::jwks::JwksInputs {
                blob: &set.blob,
                pq_keys: None,
                sources: &sources,
                policy: &policy,
                now_ms,
            })
        })
        .map(sts_oauth::jwks::jwks_body);

    match built {
        Ok(body) => (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, "application/json; charset=utf-8"),
                (header::CACHE_CONTROL, "no-store"),
            ],
            body,
        )
            .into_response(),
        Err(e) => {
            tracing::error!(
                "{}could not publish the JWKS: {}",
                tag(codes::STS_OAUTH_0184),
                e
            );
            let said = if mode.hides_failure_detail() {
                "server_error"
            } else {
                &e
            };
            sts_http::mark(
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    [(header::CONTENT_TYPE, "application/json; charset=utf-8")],
                    serde_json::json!({ "error": said }).to_string(),
                )
                    .into_response(),
                codes::STS_OAUTH_0184,
            )
        }
    }
}

/// 503 with `Retry-After`, marked with the refusal's code: rule 1's read
/// barrier (`codes::STS_WORKER_0053`) or rule 2's commit gate
/// (`codes::STS_STORE_0066`), or the crypto threads' refusal
/// (`threads.rs`), each named where it is called.
#[tracing::instrument(level = "debug")]
pub(crate) fn unavailable(
    code: sts_core::errors::ErrorCode,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    sts_http::mark(
        (
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            [(axum::http::header::RETRY_AFTER, "1")],
            "Service Unavailable",
        )
            .into_response(),
        code,
    )
}

/// The answer to a request whose unit was not committed: 503 where the
/// client may send it again, 500 where the store can never take it.
fn undone(refusal: &Refusal) -> axum::response::Response {
    use axum::response::IntoResponse;
    if !refusal.permanent {
        return unavailable(refusal.code);
    }
    sts_http::mark(
        (
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            "Internal Server Error",
        )
            .into_response(),
        refusal.code,
    )
}

/// What stands in front of every request.
#[derive(Clone)]
struct Guard {
    settings: Arc<Settings>,
    registry: Arc<RealmRegistry>,
    threads: Threads,
    load: Arc<RuntimeLoad>,
    barrier: Arc<ReadBarrier>,
    gate: Arc<CommitGate>,
    units: Arc<Units>,
}

// A hot path (every request): no span of its own.
async fn guarded(
    guard: Guard,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    // THE BATCH LANE FIRST (`admitBatch()`): what waits there is not yet in
    // flight and holds nothing.
    let _place = match guard
        .threads
        .admit(&guard.settings, &guard.registry, request.uri().path())
        .await
    {
        Ok(place) => place,
        Err(refused) => return *refused,
    };
    // The path without its query, which may hold a credential.
    let _running = guard.threads.request.begin(format!(
        "{} {}",
        request.method(),
        request.uri().path()
    ));
    let _in_flight = guard.load.enter();
    // The barrier's one refusal: never a stale answer.
    if guard.barrier.wait().await.is_err() {
        return unavailable(codes::STS_WORKER_0053);
    }
    let before = guard.gate.mark();
    // The request is one unit of work: kept for every answer but a 5xx that
    // is no protocol's refusal, so
    // a refusal keeps what it recorded (a failed attempt counted, a code
    // spent), and a failure keeps nothing.
    let name = format!("{} {}", request.method(), request.uri().path());
    let work = async {
        let response = next.run(request).await;
        if sts_http::let_nobody_act(&response) {
            sts_core::unit::let_nobody_act();
        }
        response
    };
    let ended = guard.units.run(&name, work, |r| !sts_http::undoes(r)).await;
    let response = match ended {
        Ended::Committed(response) | Ended::RolledBack(response) => response,
        // Never the success of an operation that was undone.
        Ended::Refused(_, refusal) => return undone(&refusal),
    };
    // What is nobody's unit (an independent store's) is waited for as
    // before.
    // The gate's one refusal: never the success of an uncommitted write.
    match guard.gate.hold(before).await {
        Ok(()) => response,
        Err(_) => unavailable(codes::STS_STORE_0066),
    }
}

/// The slot of the entries' follower, where it is empty: without it no
/// evidence of a verification is filed by when it is to be deleted, and it
/// is kept too long with nothing to show it.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn not_followed(
    signals: &crate::account_events::Signals,
) -> Option<&'static str> {
    let keeps = crate::account_events::Keeps::EvidenceRetention;
    (!signals.followed(keeps)).then_some("the retention of identity evidence")
}

impl Stack {
    /// Builds the shared services from the settings. Nothing is opened or
    /// started here; [`Stack::start`] does that.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn build(settings: Arc<Settings>) -> Result<Stack, String> {
        let mode = Mode::shared(settings.clone());
        let threads = Threads::start(&settings)?;
        // Every JWS verification in the process asks this from here on
        // (#1368): `crypto.js` requires the policy itself.
        // Once in the service, which builds one stack, before it opens the
        // store or a listener; it reads the settings of the realm asked in.
        // A test build keeps each stack's to its own thread.
        let policy = sts_crypto::signature_policy::RealmSignaturePolicy::new(
            settings.clone(),
            mode.clone(),
        );
        #[cfg(not(test))]
        sts_crypto::signature_policy::install(Arc::new(policy));
        #[cfg(test)]
        crate::signature_policy_tests::install(policy);
        let environment =
            // A realm named as an enrollment profile would take the address of
            // that profile's EST label (`STS-CORE-0107`).
            Arc::new(SettingsEnvironment::new(
                settings.clone(),
                sts_enroll::core::est_labels(),
            ));
        let registry = Arc::new(RealmRegistry::new(environment));
        let lifecycle = RealmLifecycle::new(
            registry.clone(),
            settings.clone(),
            mode.clone(),
        );
        let handles = StoreHandles::new();
        let directory = Arc::new(MemoryDirectory::default());
        directory.follow(&lifecycle);
        // What changes an account, said to the receivers (`family_ssf`).
        let signals = crate::account_events::Signals::default();
        signals.hear_settings(&settings);
        let index = sts_directory::LiveIndex::new(directory.clone());

        let chosen = store_mode(&settings)?;
        // A database store: postgres, or the same store on MariaDB (#677).
        let database = open_database(&settings, &mode, chosen)?;
        let driver: Option<Arc<dyn Driver>> = match chosen {
            StoreMode::Postgres | StoreMode::Mariadb => {
                database.as_ref().map(|d| d.driver())
            }
            StoreMode::Ldif => {
                let dir = settings
                    .value_of("persistence.dataDir")
                    .as_str()
                    .to_string();
                Some(Arc::new(LdifDriver::new(if dir.is_empty() {
                    "./data".to_string()
                } else {
                    dir
                })))
            }
            _ => None,
        };
        let persistence = Persistence::new(
            chosen,
            driver.clone(),
            settings.clone(),
            lifecycle.clone(),
            directory.clone(),
        );
        // Every declared store's writes are minted state, journalled for
        // the store once it opens (where minted state is persisted).
        persistence.attach_minted(handles.clone());
        let units = Units::new(settings.clone());
        directory.published_through(units.publication());
        units.commit_through(Arc::new(Commits(UnitCommits::new(&persistence))));
        // The audit log (`common/audit.js`): the ring per realm every row
        // of this process lands in, the call log's included, mirrored into
        // `audit.events` and `audit.nums` (persisted where minted state
        // is), the other processes' rows read through the fan-in, each row
        // checksummed under the keystore's digest key, and its origin the
        // change log's.
        let audit_ring =
            sts_audit::store::StoreRing::declare(&lifecycle, &handles);
        let numbers = SeqAllocator::new(Arc::new(
            sts_store::windows::StoreWindows::new(&persistence),
        ));
        let audit = {
            let mut ports = sts_audit::AuditPorts::local(settings.clone());
            ports.seq = Some(Arc::new(Numbers(numbers.clone())));
            ports.sink = Some(audit_ring.clone());
            ports.replication =
                Some(Arc::new(sts_audit::store::FanInReplication(Arc::new(
                    crate::solo::StoreContributions(Arc::downgrade(
                        &persistence,
                    )),
                ))));
            let keys = Arc::downgrade(&persistence);
            ports.digest = Some(Arc::new(move |label: &str, text: &str| {
                keys.upgrade()?.data_keys().keyed_digest(label, text)
            }));
            let log_of = driver.clone();
            ports.origin = Arc::new(move || {
                log_of
                    .as_ref()
                    .and_then(|d| d.change_log().map(|l| l.origin()))
                    .unwrap_or_default()
            });
            Arc::new(sts_audit::AuditLog::new(ports))
        };
        lifecycle.forgotten_by(&audit);
        // Who was last active when, and who is disabled since when: told of
        // every entry written, as the receivers are.
        let review = crate::account_review::AccountReview::declare(
            &lifecycle,
            &handles,
            settings.clone(),
            registry.clone(),
            directory.clone(),
            index.clone(),
        );
        directory.observed_by(Arc::new(crate::account_review::Observers {
            review: review.clone(),
            signals: signals.clone(),
        }));

        // The scheduler's run rows: persisted, tombstoned, merged by rank,
        // each row's expiry the scheduler's own (a forward reference, read
        // at flush time once the scheduler exists).
        let scheduler_slot: Arc<OnceLock<Weak<Scheduler>>> =
            Arc::new(OnceLock::new());
        let slot = scheduler_slot.clone();
        let spec = StoreSpec {
            tombstone: true,
            merge_row: Some(Arc::new(|mine: &Json, theirs: &Json| {
                if compare_rows(mine, theirs).is_gt() {
                    mine.clone()
                } else {
                    theirs.clone()
                }
            })),
            expires_at: Some(Arc::new(move |row: &Json, _key: &str| {
                slot.get()
                    .and_then(Weak::upgrade)
                    .and_then(|s| s.expiry_of(row))
            })),
            ..StoreSpec::persisted(RUNS_HANDLE)
        };
        // Every row admitted from outside this process is shown to the
        // scheduler's watch, and a finished interval run is not held (the
        // `scheduler.runs` reconcile, #623 and #883).
        let runs = RealmMap::with_reconcile(
            &lifecycle,
            &handles,
            spec,
            Some(Arc::new(RunsReconcile(scheduler_slot.clone()))),
        );
        let run_store = Arc::new(RunStore { rows: runs });
        // Declared before the store opens, so its rows are restored.
        let listener_keys =
            SharedMap::new(&handles, StoreSpec::persisted("tls.listenerKeys"));
        let listener_keys = Arc::new(listener_keys);
        let host = std::env::var("HOSTNAME")
            .unwrap_or_else(|_| "localhost".to_string());
        let node_name = {
            let configured = settings
                .value_of("cluster.nodeName")
                .as_str()
                .trim()
                .to_string();
            if configured.is_empty() {
                host.clone()
            } else {
                configured
            }
        };
        // WHICH CLUSTER MODE (`resolve()`), and the refusals that are
        // configuration's: several nodes share a database store in
        // active-passive or active-active mode; anything else is one
        // process, which leads at once.
        let resolved = cluster_mode(&settings, &mode)?;
        let clustered = resolved.0 != ClusterMode::Off;
        let planned = node_id()?;
        let node: Option<Arc<ClusterNode>> =
            database.as_ref().filter(|_| clustered).map(|d| {
                ClusterNode::new(
                    d.cluster_store(),
                    &planned,
                    &node_name,
                    settings.value_of("cluster.heartbeatMs").as_int() as f64,
                    settings.value_of("cluster.nodeTtlMs").as_int() as f64,
                    Arc::new(|code: &'static str, why: String| {
                        tracing::error!("{}cluster: {}", tag(code), why);
                        std::process::exit(1);
                    }),
                )
            });
        // A claimed value's name in the store is keyed once the keystore has
        // started, and is the same on every node (#222).
        let digest: sts_cluster::membership::ClaimDigest = {
            let p = Arc::downgrade(&persistence);
            Arc::new(move |scope, value| {
                p.upgrade().map_or_else(
                    || sts_cluster::membership::claim_digest(scope, value),
                    |p| p.shared_digest("cluster-claim", scope, value),
                )
            })
        };
        if let Some(n) = &node {
            n.set_claim_digest(digest.clone());
        }
        // THIS PROCESS'S ORIGIN (`adoptStableOrigin()`): the front's slot of
        // this node, joined under the membership planned above — '' with
        // clustering off, where nothing is taken over.
        let origin = database.as_ref().map(|d| {
            OriginKeeper::new(
                d.clone(),
                &node_name,
                if clustered { &planned } else { "" },
            )
        });
        let (cluster, claims, clock): (
            Arc<dyn sts_cluster::scheduler::Cluster>,
            Arc<dyn sts_cluster::scheduler::Claims>,
            Arc<dyn sts_cluster::scheduler::Clock>,
        ) = match &node {
            Some(n) => (n.clone(), n.clone(), n.clone()),
            None => (
                Arc::new(SoloCluster { host: host.clone() }),
                // A database is asked whether the service is clustered or
                // not (`clusterStore()`).
                match &database {
                    Some(d) => {
                        let held = sts_cluster::membership::StoreClaims::new(
                            d.cluster_store(),
                            &planned,
                        );
                        held.set_digest(digest);
                        held
                    }
                    None => Arc::new(LocalClaims::default()),
                },
                Arc::new(LocalClock),
            ),
        };
        let enroll_claims = claims.clone();
        let load = RuntimeLoad::new();
        // The threads a cluster run's body is handed to (#408): the tokio
        // runtime's workers, which here serve every request too.
        let request_threads = threads.sizes.request as f64;
        let scheduler = Scheduler::with_extras(
            Schedules::new(settings.clone())
                .with_request_workers(Arc::new(move || request_threads)),
            Deps {
                cluster: cluster.clone(),
                claims,
                rows: run_store.clone(),
                realms: registry.clone(),
                audit: Arc::new(LogAudit(audit.clone())),
                clock,
                host,
                pid: std::process::id(),
                thread: None,
                is_request_worker: false,
            },
            // The durable run history (#883): a run row the map does not
            // hold — a finished interval run, which a start does not read
            // back — is read from minted persistence by id. Cells (#98) are
            // not ported.
            Extras {
                loads: Some(threads.loads(load.clone())),
                history: Some(Arc::new(MintedRunHistory {
                    persistence: Arc::downgrade(&persistence),
                    handles: handles.clone(),
                })),
                cells_multi: None,
            },
        );
        if scheduler_slot.set(Arc::downgrade(&scheduler)).is_err() {
            return Err("the scheduler was built twice".to_string());
        }
        let runs = Arc::downgrade(&scheduler);
        lifecycle.on_remove(Arc::new(move |id: &str| {
            let fenced = runs.upgrade().map_or(0, |s| s.forget_realm(id));
            if fenced > 0 {
                tracing::info!(
                    "scheduler: {fenced} run(s) in the removed realm                      \"{id}\" may write nothing more."
                );
            }
        }));
        scheduler.register_history_job()?;
        scheduler
            .register(threads.lateness_job(settings.clone(), &node_name))?;
        // Applies, in this process, what every other process committed to
        // the change log since this one last looked: per process, recorded
        // quietly, on persistence.pollInterval — every second on a store
        // that sends no nudge, unless the interval was set (`intervalMs()`).
        let without_nudge = database
            .as_ref()
            .and_then(|d| d.driver().dialect())
            .and_then(|dialect| dialect.poll_without_nudge_ms());
        let mut pull = sts_cluster::schedule::JobSpec::new(
            "persistence.change-log-pull",
            "Change-log pull",
            "Applies, in this process, what every other process has committed to the change log since this one \
             last looked. The change log is the contract.",
            "persistence/persistence_replication.js",
            sts_cluster::schedule::Schedule::Every({
                let settings = settings.clone();
                Arc::new(move || pull_interval_ms(&settings, without_nudge))
            }),
        );
        pull.kind = sts_cluster::schedule::Kind::PerProcess;
        pull.quiet = true;
        let watched = Arc::downgrade(&persistence);
        pull.off = Some(Arc::new(move |_realm: &str| {
            Ok(match watched.upgrade() {
                Some(p) if p.coordinates() => String::new(),
                _ => "this process's store does not coordinate".to_string(),
            })
        }));
        let puller = Arc::downgrade(&persistence);
        pull.run = Some(Arc::new(move |_ctx| {
            let puller = puller.clone();
            Box::pin(async move {
                match puller.upgrade() {
                    Some(p) => p.pull_changes().await.map(
                        |applied| serde_json::json!({ "applied": applied }),
                    ),
                    None => Ok(Json::Null),
                }
            })
        }));
        scheduler.register(pull)?;
        if let Some(origin) = &origin {
            scheduler.register(origin.renew_job(clustered))?;
            if let Some(n) = &node {
                origin.ride_on(n);
            }
        }
        // THE STORE'S LIFE, AT THE POINTS ONLY THIS ROOT CAN FILL: the
        // origin adopted the moment the store is open and before anything
        // reads it; what the run store files beside its rows, and that a
        // start reads only its rows with no expiry (#883), before minted
        // state is restored; and, after the last write and before the pool
        // closes, the cluster left and the origin given back (Node's
        // `stop()` chain).
        let opening = origin.clone();
        let gating = node.clone().map(|n| (n, resolved.0));
        let closing = (origin.clone(), node.clone());
        persistence.set_hooks(StoreHooks {
            after_open: opening.map(|o| {
                let step: sts_store::persistence::StoreStep =
                    Arc::new(move || {
                        let o = o.clone();
                        Box::pin(async move { o.adopt().await })
                    });
                step
            }),
            // THE CLUSTER GATE (`cluster.gate()`, #46): after the origin
            // and before anything is read back, this node joins — and in
            // active-passive mode a standby waits here for the service
            // lease, restoring nothing and binding nothing until it holds
            // it.
            cluster_gate: gating.map(|(n, cluster_mode)| {
                let step: sts_store::persistence::StoreStep =
                    Arc::new(move || {
                        let n = n.clone();
                        Box::pin(async move {
                            n.set_mode(cluster_mode);
                            n.join().await?;
                            if cluster_mode == ClusterMode::ActivePassive {
                                n.wait_for_service_lease().await?;
                            }
                            Ok(())
                        })
                    });
                step
            }),
            configure_minted: Some(Arc::new(crate::store::configure_minted)),
            before_close: Some(Arc::new(move || {
                let (origin, node) = closing.clone();
                Box::pin(async move {
                    if let Some(node) = node {
                        if let Err(e) = node.leave().await {
                            tracing::warn!(
                                "runtime: leaving the cluster failed: {}",
                                e
                            );
                        }
                    }
                    if let Some(origin) = origin {
                        origin.release().await;
                    }
                    Ok(())
                })
            })),
        });
        // The two sweeps of the minted table, each once for the cluster:
        // the tombstones of ended rows past persistence.mintedRetention, and
        // the rows no start will read again (#333).
        for (id, title, describe, every_ms) in [
            (
                "persistence.tombstone-purge",
                "Expired tombstones sweep",
                "Deletes the tombstones of ended minted rows older than persistence.mintedRetention from the \
                 shared store.",
                10.0 * 60.0 * 1000.0,
            ),
            (
                "persistence.minted-expiry-purge",
                "Expired minted rows purge",
                "Deletes from the shared store, in batches of 5000 and at most 20 batches of each kind per run, \
                 the minted rows no start will read again: past their own expiry, of a realm that is no longer \
                 defined (written over an hour ago), and a short-lived store's rows with no expiry older than \
                 persistence.mintedRetention.",
                5.0 * 60.0 * 1000.0,
            ),
        ] {
            let mut job = sts_cluster::schedule::JobSpec::new(
                id,
                title,
                describe,
                "persistence/persistence_minted.js",
                sts_cluster::schedule::Schedule::Every(Arc::new(move || every_ms)),
            );
            let tombstones = id == "persistence.tombstone-purge";
            let watched = Arc::downgrade(&persistence);
            job.off = Some(Arc::new(move |_realm: &str| {
                Ok(match watched.upgrade().and_then(|p| p.minted()) {
                    Some(m) if tombstones => m.tombstone_sweep_off(),
                    Some(_) => String::new(),
                    None => "minted state is not persisted here".to_string(),
                })
            }));
            let owner = Arc::downgrade(&persistence);
            job.run = Some(Arc::new(move |_ctx| {
                let owner = owner.clone();
                Box::pin(async move {
                    let Some(minted) = owner.upgrade().and_then(|p| p.minted()) else {
                        return Ok(Json::Null);
                    };
                    let now = sts_core::time::now_ms_f64() as i64;
                    if tombstones {
                        minted
                            .sweep_tombstones(now)
                            .await
                            .map(|n| serde_json::json!({ "removed": n }))
                    } else {
                        minted.purge_expired(now).await
                    }
                })
            }));
            scheduler.register(job)?;
        }
        // The two sweeps of the tables every node shares: the single-use
        // claims and the rate-limit windows.
        for job in sts_store::clean_up::jobs(persistence.driver()) {
            scheduler.register(job)?;
        }
        // The caches' two jobs: ejection in every process, and the
        // snapshot a joined node's heartbeat carries.
        let caches = Arc::new(sts_cache::CacheRegistry::new());
        scheduler.register(sts_cache::jobs::eject_job(caches.clone()))?;
        let joined = node.is_some();
        scheduler.register(sts_cache::jobs::cache_report_job(
            caches.clone(),
            sts_cache::jobs::CacheReport::default(),
            Arc::new(move || {
                if joined {
                    String::new()
                } else {
                    "this service is not clustered".to_string()
                }
            }),
        ))?;
        // What a passkey setting may not be set to.
        sts_credentials::webauthn::write_rules::WebauthnWriteRules::install(
            &settings,
        );
        // What a SPIFFE setting that holds regular expressions may hold.
        sts_spiffe::patterns::PatternRule::install(&settings);
        // The HTTP layer, the static surfaces' host, and the write rule
        // that holds a realm's colours to WCAG 2.2 AA.
        settings.add_write_rule(sts_http::branding::ContrastRule::new(
            settings.clone(),
        ));
        // What a listener may be asked to present, and which there may be.
        settings.add_write_rule(Arc::new(crate::certificates::AlgorithmsRule));
        sts_tls::definitions::judge_writes(&settings);
        let http = sts_http::HttpLayer::new(
            registry.clone(),
            settings.clone(),
            mode.clone(),
        );
        http.set_audit(audit.clone());
        lifecycle.forgotten_by(&http);
        let root = sts_http::files::WebRoot::from_env();
        let version_info = sts_core::version::load(&root.0);
        let version = version_info.version.clone();
        let trust =
            Arc::new(crate::trust::Trust::declare(&crate::trust::TrustParts {
                settings: &settings,
                mode: &mode,
                registry: &registry,
                lifecycle: &lifecycle,
                handles: &handles,
                live: &directory,
                index: &index,
                persistence: &persistence,
                audit: &audit,
                caches: &caches,
                version: &version,
            }));
        for job in trust.jobs() {
            scheduler.register(job)?;
        }
        // THE RISK DATASETS, before the sign-in service, which asks them
        // about authenticators.
        let risk = crate::risk::Risk::declare(crate::risk::Parts {
            settings: settings.clone(),
            mode: mode.clone(),
            registry: registry.clone(),
            lifecycle: lifecycle.clone(),
            handles: handles.clone(),
            persistence: persistence.clone(),
            driver: driver.clone(),
            store: chosen.as_str(),
            audit: audit.clone(),
            trust: trust.clone(),
            threads: threads.clone(),
            caches: caches.clone(),
        });
        risk.scheduled_by(&scheduler);
        for job in risk.jobs() {
            scheduler.register(job)?;
        }
        let surfaces = sts_http::surfaces::SurfaceHost::build(
            settings.clone(),
            mode.clone(),
            registry.clone(),
            root,
        );
        http.add_routes(surfaces.clone());
        // THE SIGN-ON SESSION AND THE SIGN-IN SURFACE (#444 phase 5): its
        // stores declared before the store opens, its shells added after
        // the static surfaces', and its jobs on the one scheduler.
        // THE TOKEN REGISTER AND ITS ONE REVOCATION SET (`admin_stats.tokens`,
        // `revokedJtis`), declared before the store opens so a 1.x
        // install's rows are restored, and the session core's revocation
        // at sign-out over it (`sts_oauth::minted::SessionTokens`): in
        // product a sign-out revokes the access tokens of its session
        // (#1449), and RFC 9700's refresh rule always. The OAuth slice's
        // token endpoint is to issue into this same register (one
        // declaration per handle).
        let revoked = sts_oauth::revocation::RevokedTokens::new(
            &lifecycle,
            &handles,
            settings.clone(),
        );
        let tokens = sts_oauth::minted::TokenRegister::new(
            &lifecycle,
            &handles,
            settings.clone(),
            revoked,
        );
        let hears = signals.clone();
        tokens.tell_of_grants(Arc::new(move |ended| {
            hears.say(crate::account_events::Change::Grant(Box::new(ended)));
        }));
        // What this realm issues that is no JWT, and which of it is revoked.
        let artifacts = {
            let bytes = sts_crypto::random::random_bytes(4);
            let bytes = sts_crypto::random::or_stop(bytes);
            let hex: String =
                bytes.iter().map(|b| format!("{b:02x}")).collect();
            let held = Arc::downgrade(&persistence);
            sts_registers::issued_artifacts::IssuedArtifacts::declare(
                &lifecycle,
                &handles,
                format!("{}-{hex}", std::process::id()),
                Arc::new(move |handle: &str| {
                    held.upgrade()
                        .and_then(|p| p.minted())
                        .map(|m| m.fan_in().remote_rows(handle, None, ""))
                        .unwrap_or_default()
                }),
                Arc::new(|| sts_core::time::now_ms_f64() as i64),
            )
        };
        // TRANSACTION REPLAY PROTECTION (#2447): the registry of single-use
        // identifiers, and its four sweeps.
        let transactions = crate::transactions::registry(
            driver.clone(),
            &settings,
            &persistence,
            &tokens,
            &audit,
        );
        for job in sts_transactions::jobs::jobs(&transactions) {
            scheduler.register(job)?;
        }
        // THE IDENTITY REGISTER (`admin_stats.users`), declared before the
        // store opens and written by every sign-in the session core
        // records (`recordAuthentication()`): the token register's
        // revocation wraps it.
        let identities =
            Arc::new(crate::admin_api::identity::IdentityRecords::declare(
                &lifecycle,
                &handles,
                Arc::new(sts_authn_api::wiring::DirectoryPorts {
                    directory: directory.clone(),
                    index: index.clone(),
                    persistence: persistence.clone(),
                    registry: registry.clone(),
                    settings: settings.clone(),
                    mode: mode.clone(),
                }),
                audit.clone(),
            ));
        let identity_rows = identities.users();
        // The register of applications, which is made further down.
        let clients_say: Arc<
            OnceLock<Arc<sts_registers::applications::ApplicationRegistry>>,
        > = Arc::default();
        let of_client = clients_say.clone();
        // What a realm's credentials assert, which a new person is given;
        // who else holds something in a person's name; and who hears of a
        // changed credential. A slot left empty is named at the start.
        let selected =
            crate::family_oid4vc::SelectedClaims::new(&lifecycle, &handles);
        let forgetters = sts_registers::cascade::Forgetters::default();
        // THE IDENTITY FUNNEL (`admin_stats.recordAuthentication()`'s
        // user observer, `autoCreateUser()`): every authentication the
        // session core and the password grant record is told to the
        // directory first.
        let funnel: Arc<dyn sts_authn::ports::Records> =
            Arc::new(crate::identity_funnel::IdentityFunnel {
                live: directory.clone(),
                index: index.clone(),
                persistence: persistence.clone(),
                registry: registry.clone(),
                settings: settings.clone(),
                mode: mode.clone(),
                selected: selected.clone(),
                review: review.clone(),
                // The identity register (apis4) is told after the
                // directory has the entry, as Node's recordAuthentication()
                // writes its row once the user observer has run.
                inner: Some(identities.clone()),
            });
        let records: Arc<dyn sts_authn::ports::Records> =
            Arc::new(sts_oauth::minted::SessionTokens {
                inner: Some(funnel),
                register: tokens.clone(),
                // An application's own `oauthRevokeRefreshOnLogout`, else
                // the setting; revoked where nobody can be asked.
                revoke_refresh_on_logout: Arc::new(move |client: &str| {
                    let key = "oauth2.revokeRefreshOnLogout";
                    of_client.get().is_none_or(|apps| {
                        apps.setting_for(client, key) == Json::Bool(true)
                    })
                }),
                now_ms: Arc::new(|| chrono::Utc::now().timestamp_millis()),
            });
        let told = Arc::new(sts_logout::wiring::BackSlot::default());
        // THE REGISTER OF DEVICES (`common/devices.ts`), before the sign-in
        // service, which recognises them.
        let devices =
            crate::devices::Register::declare(crate::devices::Parts {
                settings: settings.clone(),
                mode: mode.clone(),
                registry: registry.clone(),
                lifecycle: lifecycle.clone(),
                handles: handles.clone(),
                live: directory.clone(),
                index: index.clone(),
                audit: audit.clone(),
                signals: signals.clone(),
            });
        let signin_gate =
            Arc::new(crate::family_issuance::SignInGateSlot::default());
        let binding = crate::family_device_bound::declare(
            crate::family_device_bound::Parts {
                settings: settings.clone(),
                mode: mode.clone(),
                registry: registry.clone(),
                audit: audit.clone(),
                persistence: persistence.clone(),
            },
        );
        // The mail channel is made later, of what is made here.
        let mails: Arc<OnceLock<(Arc<crate::mail::MailChannel>, Arc<Mode>)>> =
            Arc::default();
        let resets = mails.clone();
        let refused = mails.clone();
        let signin = sts_authn_api::wiring::SignInStack::declare(
            sts_authn_api::wiring::RuntimeParts {
                index: index.clone(),
                settings: settings.clone(),
                mode: mode.clone(),
                registry: registry.clone(),
                lifecycle: lifecycle.clone(),
                handles: handles.clone(),
                directory: directory.clone(),
                persistence: persistence.clone(),
                claims: enroll_claims.clone(),
                resets: Arc::new(move || {
                    let channel = resets.get();
                    channel.is_some_and(|(mail, mode)| mail.offers_reset(mode))
                }),
                refused_factors: Arc::new(
                    move |who, method, after_password| {
                        let method = method.to_string();
                        let notice = crate::mail::SignInNotice::SecondFactor {
                            method,
                            after_password,
                        };
                        if let Some((mail, _)) = refused.get() {
                            mail.tell_sign_in(who, notice);
                        }
                    },
                ),
                version,
                records: Some(records.clone()),
                audit: Some(audit.clone()),
                devices: Some(Arc::new(crate::devices::Recogniser(
                    devices.clone(),
                ))),
                binding: Some(binding.clone()),
                signals: Arc::new(signals.clone()),
                gate: signin_gate.clone(),
                crypto: threads.crypto.clone(),
                backchannel: Some(told.clone()),
                session_management: Some(Arc::new(
                    sts_oauth::session_management::BrowserStateCookie(
                        settings.clone(),
                    ),
                )),
                transactions: transactions.clone(),
                authenticators: risk.clone(),
                risk: Some(risk.clone()),
            },
        );
        lifecycle.forgotten_by(&signin.sessions);
        crate::realm_removal::declare(
            &lifecycle,
            &crate::realm_removal::Leaving {
                sessions: signin.sessions.clone(),
                directory: directory.clone(),
                persistence: persistence.clone(),
                signals: signals.clone(),
            },
        );
        let who = Arc::new(crate::who::Who {
            sessions: signin.sessions.clone(),
            signin: signin.signin.clone(),
        });
        http.set_actor_resolver(who.clone());
        http.set_steps(who);
        // THE REALM CHOOSER in front of /admin, /portal and /report
        // (`common/realm_chooser.ts`), which asks the session core whether
        // the browser is signed in anywhere.
        let callbacks = crate::surface_callbacks::SurfaceCallbacks::new(
            registry.clone(),
            settings.clone(),
            mode.clone(),
        );
        surfaces.set_gates(Arc::new(realm_chooser::RealmChooser {
            registry: registry.clone(),
            settings: settings.clone(),
            sessions: signin.sessions.clone(),
            surfaces: surfaces.shells().surfaces.clone(),
            callbacks: callbacks.clone(),
            persistence: persistence.clone(),
        }));
        scheduler.register(sts_authn::job::session_expiry_job(
            signin.sessions.clone(),
            units.clone(),
        ))?;
        scheduler.register(sts_authn::job::account_set_expiry_job(
            signin.sessions.clone(),
            units.clone(),
        ))?;
        // THE AUTHORIZATION SERVER (`9`, #444 phase 5): its stores declared
        // before the store opens, over the sign-in stack's session core and
        // pending sign-ins, and the live directory.
        let directory_ports = Arc::new(sts_authn_api::wiring::DirectoryPorts {
            directory: directory.clone(),
            index: index.clone(),
            persistence: persistence.clone(),
            registry: registry.clone(),
            settings: settings.clone(),
            mode: mode.clone(),
        });
        let certifier = Certifier::new(
            Arc::downgrade(&persistence),
            threads.crypto.clone(),
        );
        let watch = crate::policy_watch::PolicyWatch::new(
            &lifecycle,
            &handles,
            &persistence,
        );
        let world = Arc::new(crate::family_kerberos::policy::World {
            passkeys: signin.profiles.clone(),
            credentials: signin.signin.credentials.clone(),
            devices: devices.clone(),
            watch: watch.clone(),
            settings: settings.clone(),
            mode: mode.clone(),
            lifecycle: lifecycle.clone(),
            register: Arc::new(
                crate::family_kerberos::register::Register::new(
                    settings.clone(),
                    mode.clone(),
                    registry.clone(),
                    directory.clone(),
                    persistence.clone(),
                    crate::solo::AuditedEffects::new(
                        audit.clone(),
                        trust.door.clone(),
                        settings.clone(),
                        mode.clone(),
                        signals.clone(),
                        // These write no GNAP member of an application.
                        Default::default(),
                    ),
                ),
            ),
            audit: audit.clone(),
            risk: risk.clone(),
        });
        let conditional = crate::conditional_access::Conditional::declare(
            crate::conditional_access::Parts {
                world: world.clone(),
                people: directory_ports.clone(),
                registry: registry.clone(),
                audit: audit.clone(),
                lifecycle: &lifecycle,
                handles: &handles,
                caches: &caches,
            },
        );
        risk.reviewed_by(&conditional);
        let policies = Arc::new(crate::family_kerberos::policy::Policies::new(
            world,
            conditional.clone(),
            None,
        ));
        // THE CLAIM SETS, which a token is issued from and the console
        // changes: the one declaration of both stores.
        let claim_sets =
            crate::claim_sets::ClaimSets::new(&lifecycle, &handles);
        let gnap = crate::family_gnap::Seam::default();
        let custom = Arc::new(crate::claim_sets::Issuing::over(
            &crate::admin_api::RegisterParts {
                lifecycle: lifecycle.clone(),
                devices: devices.clone(),
                signals: signals.clone(),
                // It reads claims, and changes no application.
                gnap: Default::default(),
                claims: enroll_claims.clone(),
                settings: settings.clone(),
                mode: mode.clone(),
                registry: registry.clone(),
                persistence: persistence.clone(),
                live: directory.clone(),
                audit: audit.clone(),
                trust: trust.door.clone(),
                forgetters: forgetters.clone(),
            },
            claim_sets.clone(),
        ));
        let oauth =
            crate::oauth::OAuthStack::declare(crate::oauth::OAuthParts {
                numbers: numbers.clone(),
                node_name: node_name.clone(),
                signals: signals.clone(),
                custom: custom.clone(),
                gnap,
                uma: Default::default(),
                devices: devices.clone(),
                policies: policies.clone(),
                index: index.clone(),
                claims: enroll_claims.clone(),
                trust: trust.clone(),
                caches: caches.clone(),
                audit: audit.clone(),
                settings: settings.clone(),
                mode: mode.clone(),
                registry: registry.clone(),
                lifecycle: lifecycle.clone(),
                handles: handles.clone(),
                persistence: persistence.clone(),
                live: directory.clone(),
                sessions: signin.sessions.clone(),
                footer: sts_http::footer::facts(
                    &version_info,
                    Some(surfaces.shells().surfaces.rules.clone()),
                ),
                pending: signin.signin.stores.pending.clone(),
                homes: signin.signin.homes.clone(),
                profiles: signin.profiles.clone(),
                people: directory_ports.clone(),
                directory_ports: directory_ports.clone(),
                client_display: {
                    let facts = signin.signin.facts.clone();
                    Arc::new(move |client: &str| facts.client_display(client))
                },
                catalogs: sts_http::i18n::Catalogs::shared(
                    &sts_http::i18n::Catalogs::dir_in(
                        &sts_http::files::WebRoot::from_env().0,
                    ),
                ),
                tokens: tokens.clone(),
                credentials: signin.signin.credentials.clone(),
                records: records.clone(),
                crypto: threads.crypto.clone(),
            });
        let authn_routes = signin
            .mount(&http, surfaces.clone(), settings.clone())
            .merge(oauth.router(http.clone()))
            .merge(oauth.consent_router(
                http.clone(),
                surfaces.clone(),
                &signin.api,
            ));
        // Who approved an application is GNAP's, given up with the person.
        if !forgetters.approvals(Arc::new(oauth.gnap.clone())) {
            tracing::warn!("gnap: the approvals were given to another.");
        }
        crate::admin_api::person_delete::forget_holdings(
            &forgetters,
            &signin,
            &oauth.consent.register,
            &identities,
        );

        // THE PROTOCOL-INDEPENDENT SIGN-OUT (`common/protocol_stack.ts`'s
        // 23a, second to last): `/logout`, `/logout/signed-out`, and the
        // page's operations behind `/authn-api/logout`.
        let back: Arc<dyn sts_authn::ports::Backchannel> =
            oauth.channels.back.clone();
        told.set(&back);
        let logout_saml2 = Arc::new(sts_logout::wiring::Saml2Slot::default());
        let logout_wsfed = Arc::new(sts_logout::wiring::WsFedSlot::default());
        let logout_federation =
            Arc::new(sts_logout::wiring::FederationSlot::default());
        let logout_wallet = Arc::new(sts_logout::wiring::Oid4vcSlot::default());
        let logout_kerberos = Arc::new(sts_logout::wiring::Krb5Slot::default());
        let logout = sts_logout::wiring::LogoutStack::build(
            sts_logout::wiring::LogoutParts {
                settings: settings.clone(),
                mode: mode.clone(),
                registry: registry.clone(),
                sessions: signin.sessions.clone(),
                people: signin.people.clone(),
                tokens: Some(tokens),
                pending: signin.signin.stores.pending.clone(),
                http: http.clone(),
                surfaces: surfaces.clone(),
                channels: oauth.channels.clone(),
                saml2: logout_saml2.clone(),
                wsfed: logout_wsfed.clone(),
                federation: logout_federation.clone(),
                artifacts: artifacts.clone(),
                wallet: logout_wallet.clone(),
                kerberos: logout_kerberos.clone(),
                grants: oauth.tokens.grants.clone(),
                gnap: Some(Arc::new(oauth.gnap.clone())),
                uma: Some(Arc::new(oauth.uma.clone())),
            },
        );
        let authn_routes = authn_routes.merge(logout.mount(&signin.api));
        // THE MANAGEMENT API (`19`, #444 phase 5's `apis` slice): phase 4's
        // router over the runtime's registers, its one store declared
        // before the store opens.
        let documents =
            Arc::new(crate::application_documents::DocumentSlot::default());
        let admin = crate::admin_api::AdminStack::declare(
            crate::admin_api::AdminParts {
                units: units.clone(),
                risk: risk.clone(),
                watch: watch.clone(),
                devices: devices.clone(),
                trust: trust.clone(),
                branding: surfaces.branding.clone(),
                claim_sets,
                directory_ports: directory_ports.clone(),
                documents: documents.clone(),
                signals: signals.clone(),
                review: review.clone(),
                claims: enroll_claims.clone(),
                scheduler: scheduler.clone(),
                settings: settings.clone(),
                mode: mode.clone(),
                registry: registry.clone(),
                lifecycle: lifecycle.clone(),
                handles: handles.clone(),
                persistence: persistence.clone(),
                live: directory.clone(),
                oauth: oauth.clone(),
                sessions: signin.sessions.clone(),
                credentials: signin.signin.credentials.clone(),
                profiles: signin.profiles.clone(),
                webauthn: signin.signin.webauthn.clone(),
                catalogs: sts_http::i18n::Catalogs::shared(
                    &sts_http::i18n::Catalogs::dir_in(
                        &sts_http::files::WebRoot::from_env().0,
                    ),
                ),
                version: version_info,
                logout: logout.logout.clone(),
                artifacts: artifacts.clone(),
                identities,
                audit: audit.clone(),
                threads: threads.clone(),
                node_name: node_name.clone(),
                clustered,
                selected: selected.clone(),
                forgetters: forgetters.clone(),
                breached: signin.breached.clone(),
                post_login: signin.post_login.clone(),
                transactions: transactions.clone(),
            },
        );
        signin.breached.register_caches(&caches);
        let piv_after_sign_in = crate::post_login_piv::PivActivity::declare(
            &lifecycle,
            &handles,
            settings.clone(),
            audit.clone(),
            units.clone(),
        );
        if !signin.post_login.reissued_by(piv_after_sign_in.clone()) {
            tracing::warn!("post-login: the cards were answered for twice.");
        }
        signin
            .breached
            .asked_through(Arc::new(crate::breach_ranges::Ranges {
                door: trust.outbound.clone(),
                settings: settings.clone(),
            }));
        let authn_routes = authn_routes.merge(admin.router());
        let admin_stack = admin;
        if clients_say
            .set(admin_stack.registers.applications.clone())
            .is_err()
        {
            tracing::debug!("the register of applications was named already");
        }
        let displayed = admin_stack.registers.applications.clone();
        let shows = Arc::new(move |id: &str| displayed.client_display(id));
        if signin.client_display.set(shows).is_err() {
            tracing::debug!("the screens know what a client shows already");
        }
        let words = crate::scope_words::ScopeWords {
            apps: admin_stack.registers.applications.clone(),
            catalogs: oauth.catalogs.clone(),
        };
        if oauth.consent.words.set(Arc::new(words)).is_err() {
            tracing::debug!("the consent screen has its words already");
        }
        // The address a surface is reached at, on its own client's entry.
        callbacks.over(
            crate::family::Door::new(
                admin_stack.dir.clone(),
                admin_stack.serial.clone(),
            ),
            admin_stack.registers.applications.clone(),
        );
        // The directory's daily repair of the links its groups and roles
        // left on their members (`ldap.back-link-repair`, #1622).
        let back_links = crate::admin_api::back_links::BackLinkRepair::declare(
            admin_stack.clone(),
            audit.clone(),
            units.clone(),
            persistence.clone(),
            &lifecycle,
            &handles,
        );
        scheduler.register(back_links.clone().job())?;
        // The revocation lists at their ldap:// addresses.
        let crls = Arc::new(crate::crl_directory::CrlDirectory {
            admin: admin_stack.clone(),
            units: units.clone(),
            settings: settings.clone(),
            crypto: threads.crypto.clone(),
            numbers: Arc::new(crate::crl_directory::CrlNumbers::new(Arc::new(
                sts_store::counters::StoreCounters::new(&persistence),
            ))),
            saved: Arc::default(),
            authority: OnceLock::new(),
        });
        scheduler.register(crls.clone().job())?;
        scheduler.register(review.job(&units))?;
        admin_stack.mail.started(&scheduler, &signals)?;
        // SAML 2.0 (`10a`, #444 phase 7): its stores under Node's handles,
        // declared before the store opens.
        let saml = crate::saml::SamlStack::declare(
            settings.clone(),
            mode.clone(),
            persistence.clone(),
            &lifecycle,
            &handles,
            certifier.clone(),
        );
        conditional.ends_through(logout.logout.clone());
        if mails.set((admin_stack.mail.clone(), mode.clone())).is_err() {
            return Err("a service has one mail channel".to_string());
        }
        risk.mailed_by(&admin_stack.mail);
        let attested = Arc::<crate::realm_piv::TokenSlot>::default();
        // THE PROTOCOL FAMILIES (`family.rs`), each one file of its own and
        // one line of `family::declare()`; none is named here.
        let families = crate::family::declare(crate::family::FamilyDeps {
            watch: watch.clone(),
            signals: signals.clone(),
            attested: attested.clone(),
            mail: admin_stack.mail.clone(),
            register: admin_stack.register.clone(),
            register_dir: admin_stack.dir.clone(),
            issuing: custom.clone(),
            policies: policies.clone(),
            conditional: conditional.clone(),
            trust: trust.clone(),
            settings: settings.clone(),
            mode: mode.clone(),
            registry: registry.clone(),
            lifecycle: lifecycle.clone(),
            handles: handles.clone(),
            persistence: persistence.clone(),
            units: units.clone(),
            live: directory.clone(),
            threads: threads.clone(),
            http: http.clone(),
            surfaces: surfaces.clone(),
            audit: audit.clone(),
            claims: enroll_claims.clone(),
            scheduler: scheduler.clone(),
            oauth: oauth.clone(),
            certifier: certifier.clone(),
            sessions: signin.sessions.clone(),
            signin: signin.signin.clone(),
            breached: signin.breached.clone(),
            credentials: signin.signin.credentials.clone(),
            passwords: signin.passwords.clone(),
            limits: signin.signin.limits.clone(),
            records: records.clone(),
            logout: logout.logout.clone(),
            logout_saml2,
            logout_wsfed,
            logout_federation: logout_federation.clone(),
            artifacts: artifacts.clone(),
            logout_wallet,
            logout_kerberos: logout_kerberos.clone(),
            signin_gate,
            application_documents: documents,
            saml: saml.clone(),
            identities: identity_rows,
            people: directory_ports.clone(),
            announcements: admin_stack.announcements.clone(),
            serial: admin_stack.serial.clone(),
            caches: caches.clone(),
            clustered,
            cluster: cluster.clone(),
            points: admin_stack.points.clone(),
            selected,
            forgetters: forgetters.clone(),
            devices: devices.clone(),
            binding: binding.clone(),
            passkeys: signin.profiles.clone(),
            post_login: signin.post_login.clone(),
            transactions: transactions.clone(),
            risk: risk.clone(),
        })?;
        for job in families.jobs() {
            scheduler.register(job)?;
        }
        admin_stack.families.set_protocols(families.clone());
        scheduler.register(oauth.ciba_delivery.job())?;
        scheduler.register(
            oauth
                .channels
                .back
                .queue
                .sweep_job(sts_logout::backchannel::SWEEP),
        )?;
        admin_stack.families.set_signals(signals.clone());
        admin_stack.families.set_outbound(oauth.outbound());
        admin_stack
            .families
            .set_directory(index.clone(), audit.clone());
        admin_stack
            .families
            .set_oauth(oauth.clone(), enroll_claims.clone());
        let authn_routes = authn_routes.merge(families.routes());
        let enroll =
            sts_enroll::wiring::EnrollStack::declare(&lifecycle, &handles);
        let barrier_settings = settings.clone();
        let barrier = ReadBarrier::new(
            Arc::new(PersistencePull(Arc::downgrade(&persistence))),
            Arc::new(move || {
                let n = barrier_settings
                    .value_of("workers.readBarrierTimeoutMs")
                    .as_int() as f64;
                if n >= 1.0 {
                    n
                } else {
                    READ_BARRIER_TIMEOUT_DEFAULT_MS
                }
            }),
        );
        let gate = Arc::new(CommitGate::new(Arc::new(PersistenceCommits(
            Arc::downgrade(&persistence),
        ))));
        Ok(Stack {
            conditional,
            forgetters,
            logout_federation,
            logout_kerberos,
            hardware_tokens: attested,
            signals,
            settings,
            mode,
            registry,
            lifecycle,
            handles,
            directory,
            persistence,
            scheduler,
            node,
            http,
            load,
            threads,
            barrier,
            gate,
            units,
            caches,
            origin,
            cluster_mode: resolved,
            signin,
            binding,
            authn_routes,
            oauth,
            logout: logout.logout.clone(),
            policies,
            enroll,
            piv_after_sign_in,
            claims: enroll_claims,
            pki: OnceLock::new(),
            listeners: OnceLock::new(),
            transactions,
            certifier,
            admin: admin_stack,
            back_links,
            crls,
            review,
            listener_keys,
            watch,
            node_name,
            artifacts,
            saml,
            families,
            audit,
            audit_ring,
            numbers,
            trust,
            risk: risk.clone(),
        })
    }

    /// THE SLOTS NOBODY FILLED. Each does nothing until its family fills
    /// it, so it is said at the start, and `stack_slots_tests.rs` holds
    /// the list to what this runtime is known not to have.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn unfilled(&self) -> Vec<&'static str> {
        use sts_credentials::ports::AccountSignals as _;
        let mut out = self.forgetters.unfilled();
        if !self.signals.heard() {
            out.push("Shared Signals of a changed credential");
        }
        if self.hardware_tokens.recorder().is_none() {
            out.push(NO_TOKEN_REGISTER);
        }
        if self.oauth.uma.family().is_none() {
            out.push("a person's claims tokens of User-Managed Access");
        }
        if self.oauth.consent.words.get().is_none() {
            out.push("a scope's words in the person's language");
        }
        // They are made as the stack starts, over a store that keeps keys.
        let sets = self.persistence.key_sets().filter(|s| s.durable());
        if sets.is_some_and(|sets| sets.authorities_holder().is_none()) {
            out.push("a certificate authority changed at another node");
        }
        out.extend(not_followed(&self.signals));
        out
    }

    /// Opens the store and reads it back — fatal when it cannot be — then
    /// starts the scheduler. Before any listener binds.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn start(&self) -> Result<(), String> {
        for slot in self.unfilled() {
            tracing::warn!("nothing in this runtime answers for: {}", slot);
        }
        // Nothing is served before these are there: empty, they answer a
        // request as if a person held nothing.
        self.risk.ready()?;
        self.persistence.start().await?;
        // Once the store is read back: the migrations and the restore take
        // as long as they take.
        let key = "persistence.statementTimeoutMs";
        let ms = self.settings.value_of(key).as_int().max(0);
        self.persistence.bound_statements(ms.unsigned_abs())?;
        // A VALUE BOUND TO ITS RECORD waits for every node of a cluster to
        // read one (`clusterReadsBoundEnvelopes()`). This runtime does not
        // read the members' versions yet, which Node answers with no: such
        // values are written unbound in a cluster, and opened either way.
        self.persistence
            .data_keys()
            .write_bound(self.cluster_mode.0 == ClusterMode::Off);
        // The ring the store kept, per realm (`realms.arr()` restored).
        let realms: Vec<String> =
            self.registry.list().iter().map(|r| r.id.clone()).collect();
        self.audit_ring.restore_into(&self.audit, &realms);
        // What this node numbers its audit rows and delegations with.
        self.numbers.start().await?;
        // THE SECRETS EVERY NODE AGREES ON (`clusterSecrets.start()`,
        // after the keystore opens and before anything is served): the
        // pairwise key among them, Node's row read as Node sealed it.
        self.persistence
            .share_secrets(matches!(
                self.cluster_mode.0,
                ClusterMode::ActiveActive
            ))
            .await?;
        // The application register's directory, from what the store gave
        // back (`oauth.rs`).
        self.oauth.reload_directory();
        self.admin.dir.refresh();
        self.admin.policies.say_unasked();
        // THE DEFAULT REALM'S KEY SET, before anything is served: read
        // from the store, or made on its first start and stored (a set
        // another process stored first is the one kept) — or, where keys do
        // not persist, made for this run.
        if let Some(sets) = self.persistence.key_sets() {
            self.lifecycle.forgotten_by(&sets);
            sets.open_or_make("").await?;
        }
        // THE CERTIFICATE AUTHORITY (`pki.start()`, after the keystore and
        // before anything binds): the stored hierarchy read, or built where
        // there is none — on a crypto thread, a key being a tenth of a
        // second.
        let realms = self.registry.list();
        let authority = crate::pki::authority(
            self.settings.clone(),
            self.mode.clone(),
            self.persistence.key_sets(),
            self.registry.clone(),
            self.trust.authorities_changed(),
            self.certifier.branches(),
            self.crls.saved.clone(),
        );
        self.lifecycle.forgotten_by(&authority);
        self.lifecycle.forgotten_by(&self.certifier);
        let realm_ids: Vec<String> =
            realms.iter().map(|r| r.id.clone()).collect();
        let starting = authority.clone();
        self.threads
            .crypto
            .run(move || starting.start(&realm_ids))
            .await
            .map_err(|e| e.to_string())?;
        self.trust.certificates_of(authority.clone());
        self.certifier.opened(authority.clone());
        if self.crls.authority.set(authority.clone()).is_err() {
            tracing::debug!("pki: the lists' authority was already there.");
        }
        // The default realm's keys are certified before anything is served;
        // another realm's when its keys are first asked for.
        if self.persistence.key_sets().is_some() {
            self.certifier.set("", false).await?;
        }
        self.families.opened(&crate::family::Opened {
            pki: authority.clone(),
            barrier: self.barrier.clone(),
            gate: self.gate.clone(),
            units: self.units.clone(),
            load: self.load.clone(),
            scheduler: Arc::downgrade(&self.scheduler),
            challenges: self.enroll.est.challenges(),
            authn: self.signin.api.clone(),
        });
        if self.pki.set(authority).is_err() {
            tracing::debug!("pki: the authority was already made.");
        }
        let (cluster_mode, why) = self.cluster_mode.clone();
        tracing::debug!("cluster: {:?} ({})", cluster_mode, why);
        // A STORE IS SHARED BY COORDINATION (`coordinationRefusal()`):
        // several processes on one store with no change log answer wrongly.
        Topology {
            several: self.node.is_some(),
            coordinates: self.persistence.coordinates(),
        }
        .check()
        .map_err(|r| format!("{}{}", tag(r.code), r.why))?;
        // A store with nothing in it is given this service's own entries,
        // and every realm its administrator, before anything is served.
        self.signin
            .api
            .share_csrf(&self.persistence.cluster_secrets().text("csrf")?);
        self.admin.first_start(&self.units).await?;
        if let Some(problem) = self.admin.mail.startup_problem().await {
            return Err(problem);
        }
        self.oauth.reload_directory();
        // The node joined at the store's cluster gate, before the restore.
        // The run rows the store gave back went through the run store's
        // reconcile as they were restored: each shown to the scheduler's
        // watch, a finished interval run not held.
        self.scheduler.start(false);
        Ok(())
    }

    /// Every route, behind the HTTP layer.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn router(&self) -> axum::Router {
        let certifier = self.certifier.clone();
        let (settings, mode) = (self.settings.clone(), self.mode.clone());
        let jwks_get = move || {
            let certifier = certifier.clone();
            let (settings, mode) = (settings.clone(), mode.clone());
            async move { jwks(certifier, settings, mode).await }
        };
        // A named authorization server's `jwks_uri` (`/{as}/oauth2/jwks`):
        // the keys are the realm's, whichever server is named.
        let named_jwks = jwks_get.clone();
        let mut routes = self
            .authn_routes
            .clone()
            .layer(axum::middleware::from_fn_with_state(
                self.trust.clone(),
                crate::devices::certificate_of,
            ))
            .route("/oauth2/jwks", axum::routing::get(jwks_get))
            .route(
                "/{as}/oauth2/jwks",
                axum::routing::get(
                    move |axum::extract::Path(_as): axum::extract::Path<
                        String,
                    >| named_jwks(),
                ),
            );
        if let Some(listeners) = self.listeners.get() {
            let listeners = listeners.clone();
            routes = routes.route(
                "/tls/server-certificate",
                axum::routing::get(move || async move {
                    listeners.published_certificate()
                }),
            );
        }
        // `pki/pki_service.ts` (17b): the public revocation surface.
        if let Some(authority) = self.pki.get() {
            routes = routes.merge(crate::pki::routes(
                authority.clone(),
                self.settings
                    .value_of("pki.publishCrlToDirectory")
                    .as_bool(),
                self.threads.crypto.clone(),
                self.crls.numbers.clone(),
            ));
            // ACME, EST and SCEP (23e-g): one registration, issuing through
            // the authority's `issue_enrolled()`.
            let families = self.enroll.families(
                sts_enroll::wiring::RuntimeParts {
                    settings: self.settings.clone(),
                    mode: self.mode.clone(),
                    registry: self.registry.clone(),
                    lifecycle: self.lifecycle.clone(),
                    directory: self.directory.clone(),
                    persistence: self.persistence.clone(),
                    credentials: self.signin.signin.credentials.clone(),
                    claims: self.claims.clone(),
                    signals: Arc::new(self.signals.clone()),
                    http: self.http.clone(),
                    crypto: self.threads.crypto.clone(),
                    fields: self.trust.clone(),
                    gate: Arc::new(crate::issuance::CertificateIssuance {
                        policies: self.policies.clone(),
                    }),
                    devices: Arc::new(crate::devices::Certifier(
                        self.admin.dir.devices.clone(),
                    )),
                    piv: Arc::new(crate::realm_piv::RealmPiv {
                        trust: self.trust.clone(),
                        kerberos: self.logout_kerberos.clone(),
                        tokens: self.hardware_tokens.clone(),
                    }),
                },
                authority.clone(),
            );
            self.trust.enrolled_by(families.clone());
            self.piv_after_sign_in.issues_with(&families, authority);
            // The families' acts on `/admin-api`, once they exist.
            self.admin.families.set_door(
                self.trust.door.clone(),
                self.trust.truststores.clone(),
                self.trust.pins.clone(),
            );
            self.admin.families.install(
                authority.clone(),
                families.clone(),
                self.registry.clone(),
            );
            routes = routes.merge(families.router());
        }
        self.guard(routes)
    }

    /// The routes behind what every request passes first.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn guard(&self, routes: axum::Router) -> axum::Router {
        // OUTSIDE everything else, as Node's request pool and cluster
        // barrier sit in front of the app: the request counts as in flight
        // (#408), waits for what was committed before it (rule 1), and its
        // answer waits for its own writes (rule 2) — each refusal a 503 the
        // client may retry, never a stale or uncommitted answer.
        let guard = Guard {
            settings: self.settings.clone(),
            registry: self.registry.clone(),
            threads: self.threads.clone(),
            load: self.load.clone(),
            barrier: self.barrier.clone(),
            gate: self.gate.clone(),
            units: self.units.clone(),
        };
        let offering = crate::family_device_bound::Offering {
            binding: self.binding.clone(),
            sessions: self.signin.sessions.clone(),
            registry: self.registry.clone(),
        };
        let routes = routes
            .layer(axum::middleware::from_fn(move |request, next| {
                crate::family_device_bound::offer(
                    offering.clone(),
                    request,
                    next,
                )
            }))
            .layer(axum::middleware::from_fn(
                crate::threads::answer_the_refused,
            ));
        // OUTSIDE EVEN THAT, what became of an operation whose transaction
        // identifier was redeemed: its outcome is the answer as it leaves,
        // a unit that could not be committed included.
        let transactions = self.transactions.clone();
        self.http
            .wrap(routes)
            .layer(axum::middleware::from_fn(
                move |request: axum::extract::Request,
                      next: axum::middleware::Next| {
                    guarded(guard.clone(), request, next)
                },
            ))
            .layer(axum::middleware::from_fn(
                move |request: axum::extract::Request,
                      next: axum::middleware::Next| {
                    sts_transactions::exchange::settled(
                        transactions.clone(),
                        request,
                        next,
                    )
                },
            ))
    }

    /// Finishes what is in flight, writes what is pending and closes the
    /// store. Each step has a limit of its own and says what it waited for
    /// (`Threads::stop()`, `Persistence::stop()`).
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn stop(&self) {
        self.families.stop();
        self.scheduler.stop();
        // The runs it began: what one stores after the store has closed is
        // lost, and over files it would stand over the next start's.
        let left = self.scheduler.ended(crate::threads::DRAIN).await;
        if left > 0 {
            tracing::warn!(
                "scheduler: {left} task(s) of the runs in flight had not \
                 ended after {} s and are not waited for any longer. Nothing \
                 they still write is stored.",
                crate::threads::DRAIN.as_secs()
            );
        }
        // Before the last flush: a request in flight, and the work it has on
        // a crypto thread, may still write.
        self.threads.stop().await;
        // The last flush, then the cluster left and the origin released
        // (the store's `before_close` step), then the pool closed.
        if let Err(e) = self.persistence.stop().await {
            tracing::error!(
                "{}runtime: the store could not be closed cleanly: {}",
                tag(codes::STS_STORE_0008),
                e
            );
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // tests

    use axum::body::Body;
    use axum::http::Request;
    use serde_json::json;
    use tower::ServiceExt;

    use super::*;

    fn settings(operator: Json) -> Arc<Settings> {
        Arc::new(Settings::new(
            operator,
            crate::test_environment::dials_nobody(),
        ))
    }

    #[tokio::test]
    async fn a_memory_stack_starts_and_answers_the_404() {
        let stack = Stack::build(settings(
            json!({ "persistence": { "mode": "memory" } }),
        ))
        .unwrap();
        stack.start().await.unwrap();
        assert!(stack
            .scheduler
            .job_ids()
            .contains(&"scheduler.history".to_string()));
        let response = stack
            .router()
            .oneshot(Request::get("/nope").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), 404);
        assert!(response.headers()["content-security-policy"]
            .to_str()
            .unwrap()
            .contains("frame-ancestors 'none'"));
        stack.stop().await;
    }

    #[tokio::test]
    async fn the_authorization_server_is_served() {
        let stack = Stack::build(settings(
            json!({ "persistence": { "mode": "memory" } }),
        ))
        .unwrap();
        stack.start().await.unwrap();
        let response = stack
            .router()
            .oneshot(
                Request::get("/.well-known/oauth-authorization-server")
                    .header("host", "as.example")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let doc: Json = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(doc["issuer"], "http://as.example");
        assert!(doc["signed_metadata"].is_string());
        // An unknown client is refused at the authorization endpoint.
        let response = stack
            .router()
            .oneshot(
                Request::get(
                    "/oauth2/authorize?client_id=nobody&response_type=code\
                     &redirect_uri=https%3A%2F%2Frp.example%2Fcb",
                )
                .body(Body::empty())
                .unwrap(),
            )
            .await
            .unwrap();
        assert!(response.status() == 302 || response.status() == 400);
        stack.stop().await;
    }

    async fn jwks_of(stack: &Stack, path: &str) -> (u16, Json) {
        let response = stack
            .router()
            .oneshot(Request::get(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = response.status().as_u16();
        assert_eq!(response.headers()["cache-control"], "no-store");
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, serde_json::from_slice(&body).unwrap())
    }

    #[tokio::test]
    async fn development_serves_a_jwks_per_realm_made_for_the_run() {
        let stack = Stack::build(settings(
            json!({ "persistence": { "mode": "memory" } }),
        ))
        .unwrap();
        stack.start().await.unwrap();
        stack
            .lifecycle
            .create("acme", "", "", "", &serde_json::Map::new(), false)
            .unwrap();
        let (status, default) = jwks_of(&stack, "/oauth2/jwks").await;
        assert_eq!(status, 200);
        assert_eq!(default["keys"][0]["kty"], "RSA");
        // RSA, ES256, ES384, ES512 and ES256K, and the two request-object
        // encryption keys: the EdDSA and Ed448 keys the set holds are left
        // out while keys.eddsaSigning is off, as Node leaves them out. And
        // the twelve post-quantum keys, which the first JWKS fetch makes
        // (`pqKeysForAsync()`), keys.postQuantumSigning being on.
        assert_eq!(default["keys"].as_array().unwrap().len(), 19);
        assert_eq!(
            default["keys"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|k| k["kty"] == "AKP")
                .count(),
            12
        );
        let (status, acme) = jwks_of(&stack, "/realm/acme/oauth2/jwks").await;
        assert_eq!(status, 200);
        assert_ne!(acme["keys"][0]["kid"], default["keys"][0]["kid"]);
        // The RSA key of both is certified up to the service's one Root, on
        // the first fetch that asked.
        let chain = |set: &Json| set["keys"][0]["x5c"].clone();
        assert_eq!(chain(&default).as_array().unwrap().len(), 4);
        assert_eq!(chain(&acme).as_array().unwrap().len(), 4);
        assert_eq!(chain(&default)[3], chain(&acme)[3]);
        // The address of an enrollment profile's EST label is not a realm's.
        let taken = sts_enroll::core::PROFILE_IDS[0];
        let none = serde_json::Map::new();
        assert!(stack
            .lifecycle
            .create(taken, "", "", "", &none, false)
            .is_err());
        // The same set on the next fetch.
        let (_, again) = jwks_of(&stack, "/realm/acme/oauth2/jwks").await;
        assert_eq!(again, acme);
        stack.stop().await;
    }

    /// Waits, a turn at a time, for what other tasks and threads do.
    async fn until(what: &str, mut reached: impl FnMut() -> bool) {
        for _ in 0..20_000 {
            if reached() {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
        panic!("never reached: {what}");
    }

    /// Every crypto thread, held until the sender is dropped.
    fn hold(stack: &Stack) -> std::sync::mpsc::Sender<()> {
        let (release, held) = std::sync::mpsc::channel::<()>();
        let held = Arc::new(std::sync::Mutex::new(held));
        for _ in 0..stack.threads.sizes.crypto {
            let held = held.clone();
            let work = stack.threads.crypto.run(move || {
                let held = held.lock().unwrap_or_else(|e| e.into_inner());
                // An error is the sender gone, which is the release.
                assert!(held.recv().is_err());
            });
            tokio::spawn(work);
        }
        release
    }

    fn password_grant(password: &str) -> Request<Body> {
        let form = format!(
            "grant_type=password&client_id=thr-flood&username=thr-ann\
             &password={password}"
        );
        Request::post("/oauth2/token")
            .header("host", "as.example")
            .header("content-type", "application/x-www-form-urlencoded")
            .header("content-length", form.len())
            .body(Body::from(form))
            .unwrap()
    }

    /// A FLOOD OF SIGN-INS, on one request thread more than none to spare:
    /// what waits for a crypto thread holds no request thread, the queue
    /// takes what its limit says and no more, and every one it took is
    /// answered.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_flood_of_sign_ins_leaves_the_request_threads_answering() {
        for atomic in [false, true] {
            flood(atomic).await;
        }
    }

    async fn flood(atomic: bool) {
        const QUEUE: usize = 6;
        const SENT: usize = 40;
        let stack = Arc::new(
            Stack::build(settings(json!({
                "persistence": { "mode": "memory", "atomicUnits": atomic },
                "threads": { "crypto": 2, "cryptoQueueLimit": QUEUE },
                // This counts the crypto queue, and the first run of
                // `spiffe.authority-rotation` would have a place in it, as
                // would the signing of the revocation lists.
                "spiffe": { "enabled": false },
                "pki": { "publishCrlToDirectory": false },
            })))
            .unwrap(),
        );
        stack.start().await.unwrap();
        let router = stack.router();
        let release = hold(&stack);
        until("both threads held", || {
            stack.threads.crypto.stats().busy == 2
        })
        .await;
        let before = stack.threads.crypto.stats().refused;
        let sent: Vec<_> = (0..SENT)
            .map(|_| {
                tokio::spawn(router.clone().oneshot(password_grant("invalid")))
            })
            .collect();
        until("the queue full and the rest refused", || {
            let s = stack.threads.crypto.stats();
            s.waiting == QUEUE && s.refused - before == (SENT - QUEUE) as u64
        })
        .await;
        // Not one sign-in has been answered from a crypto thread, and the
        // request threads answer all the same.
        for _ in 0..20 {
            let answer = router
                .clone()
                .oneshot(
                    Request::get("/nothing-here").body(Body::empty()).unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(answer.status(), 404);
        }
        assert_eq!(stack.threads.crypto.stats().waiting, QUEUE);
        drop(release);
        let (mut checked, mut refused) = (0, 0);
        for one in sent {
            let answer = one.await.unwrap().unwrap();
            match answer.status().as_u16() {
                // `invalid` is the password development refuses.
                400 => checked += 1,
                503 => {
                    assert_eq!(answer.headers()["retry-after"], "1");
                    refused += 1;
                }
                other => panic!("answered {other}"),
            }
        }
        assert_eq!((checked, refused), (QUEUE, SENT - QUEUE));
        stack.stop().await;
    }

    /// A STOP LOSES NOTHING IT TOOK: the sign-ins in flight are answered,
    /// and what comes after is refused.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_stop_answers_what_is_in_flight() {
        for atomic in [false, true] {
            stop_in_flight(atomic).await;
        }
    }

    async fn stop_in_flight(atomic: bool) {
        const SENT: usize = 12;
        let stack = Arc::new(
            Stack::build(settings(json!({
                "persistence": { "mode": "memory", "atomicUnits": atomic },
                "threads": { "crypto": 1, "cryptoQueueLimit": 64 },
                // This counts the crypto queue, and the first run of
                // `spiffe.authority-rotation` would have a place in it, as
                // would the signing of the revocation lists.
                "spiffe": { "enabled": false },
                "pki": { "publishCrlToDirectory": false },
            })))
            .unwrap(),
        );
        stack.start().await.unwrap();
        let router = stack.router();
        let release = hold(&stack);
        let sent: Vec<_> = (0..SENT)
            .map(|_| {
                tokio::spawn(router.clone().oneshot(password_grant("invalid")))
            })
            .collect();
        until("all of them waiting", || {
            stack.threads.crypto.stats().waiting == SENT
        })
        .await;
        let stopping = tokio::spawn({
            let stack = stack.clone();
            async move { stack.stop().await }
        });
        drop(release);
        for one in sent {
            assert_eq!(one.await.unwrap().unwrap().status(), 400);
        }
        stopping.await.unwrap();
        let late = router.oneshot(password_grant("invalid")).await.unwrap();
        assert_eq!(late.status(), 503);
    }

    /// The batch lane is held before anything else, and only for its paths.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn batch_traffic_past_its_share_is_refused() {
        let stack = Stack::build(settings(json!({
            "persistence": { "mode": "memory" },
            "threads": { "request": 2 },
            "workers": { "batchWorkerShare": 50, "batchConcurrency": 1,
                         "batchQueueLimit": 1 },
        })))
        .unwrap();
        stack.start().await.unwrap();
        let router = stack.router();
        let ask = |path: &str| {
            let request = Request::get(path).body(Body::empty()).unwrap();
            router.clone().oneshot(request)
        };
        let place = stack
            .threads
            .admit(&stack.settings, &stack.registry, "/scim/v2/Users")
            .await
            .unwrap();
        assert!(place.is_some());
        let waiting = tokio::spawn(ask("/scim/v2/Users"));
        until("one waiting for the lane", || {
            stack.threads.batch.stats().waiting == 1
        })
        .await;
        for path in ["/scim/v2/Users", "/realm/acme/scim/v2/Users"] {
            if path.starts_with("/realm/") {
                stack
                    .lifecycle
                    .create("acme", "", "", "", &serde_json::Map::new(), false)
                    .unwrap();
            }
            let answer = ask(path).await.unwrap();
            assert_eq!(answer.status(), 503, "{path}");
            assert_eq!(answer.headers()["retry-after"], "5");
        }
        assert_eq!(ask("/nothing-here").await.unwrap().status(), 404);
        drop(place);
        assert_ne!(waiting.await.unwrap().unwrap().status(), 503);
        stack.stop().await;
    }

    #[test]
    fn an_unknown_store_is_refused() {
        let err = Stack::build(settings(
            json!({ "persistence": { "mode": "tape" } }),
        ))
        .err()
        .unwrap();
        assert!(err.contains("STS-STORE-0003"));
    }
}
