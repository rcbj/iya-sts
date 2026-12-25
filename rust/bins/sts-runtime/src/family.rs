// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A PROTOCOL FAMILY IN THE RUNTIME (rust/DESIGN.md section 4, "A family
//! is one file"): what a family gives the composition root ([`Family`]),
//! what it is given ([`FamilyDeps`]), and the directory as every family
//! reads and writes it ([`Door`]).
//!
//! A family is one file, `family_<name>.rs`, and one line of [`declare`].
//! `stack.rs` asks this module for the routes, the listeners and the jobs of
//! all of them and names none.

use std::sync::{Arc, Mutex, OnceLock, PoisonError, Weak};

use serde_json::Value as Json;
use sts_core::mode::Mode;
use sts_core::realm::{self, RealmRegistry};
use sts_core::realm_lifecycle::RealmLifecycle;
use sts_core::realm_store::{RealmMap, StoreHandles};
use sts_core::settings::Settings;
use sts_core::unit::{Around, Ended, Refusal};
use sts_directory::Directory;
use sts_mgmt_api::families::{Asked, Receiving, Upload};
use sts_mgmt_api::setup::{Answered, Retiring};
use sts_store::persistence::{MemoryDirectory, Persistence};

use crate::admin_api::{LiveDir, RegisterParts, Registers};
use crate::serial_turn::{self, SerialTurn};

/// A socket of a family's own, bound by `SocketOwners` and never by a
/// constructor: binding can fail, and a failure is the family's to report.
pub trait FamilyListener: Send + Sync {
    fn name(&self) -> &'static str;
    /// Binds and serves; an `Err` is logged under its own code and stops
    /// nothing else.
    fn listen(&self, host: &str) -> Result<(), String>;
}

/// A certificate a family holds, for the catalogue of them all.
pub struct HeldCertificate {
    pub pem: String,
    /// Where it appears, as the page says it.
    pub label: String,
    /// The page's name for its source.
    pub at: &'static str,
}

/// One protocol family. Everything but its name has a default, so a family
/// says only what it has.
pub trait Family: std::any::Any + Send + Sync {
    /// The first segment of its paths under `/admin-api`.
    fn name(&self) -> &'static str;

    /// Its routes, in the realm's own terms: the prefix is off the path and
    /// the realm ambient before one is matched.
    fn routes(self: Arc<Self>) -> axum::Router {
        axum::Router::new()
    }

    /// Its periodic work. Registered with the scheduler before it starts;
    /// no family arms a timer of its own.
    fn jobs(self: Arc<Self>) -> Vec<sts_cluster::schedule::JobSpec> {
        Vec::new()
    }

    fn listeners(self: Arc<Self>) -> Vec<Arc<dyn FamilyListener>> {
        Vec::new()
    }

    /// Whether an operation of `/admin-api/<name>` is this family's: Shared
    /// Signals answers its two profiles' and the inbox's.
    fn administers(&self, name: &str) -> bool {
        self.name() == name
    }

    /// The certificate authority has started, and with it what a family
    /// that issues or that has a socket of its own is built over.
    fn opened(&self, services: &Opened) {
        let _ = services;
    }

    /// The certificates it signs or is verified with in the ambient realm.
    fn certificates(&self) -> Vec<HeldCertificate> {
        Vec::new()
    }

    /// The process is stopping: nothing more is accepted on its sockets.
    /// Called before the last flush.
    fn stop(&self) {}

    /// An operation of its console page. `None` for one it does not have,
    /// which is answered as a route that is not there. It is asked while
    /// the request holds the registers' lock, so it may read and may not
    /// call [`Door::act`]; it writes with [`Door::act_in_turn`].
    fn admin(&self, asked: &Asked<'_>) -> Option<Answered> {
        let _ = asked;
        None
    }

    /// A file its console page takes, read as it arrives.
    fn receive(&self, upload: Upload) -> Option<Receiving> {
        drop(upload);
        None
    }

    /// A read of `/admin-api` that waits for the store, by its
    /// operationId, at the request's base URL. It is asked in the request's
    /// realm, and holds no lock.
    fn waits<'a>(
        &'a self,
        operation: &str,
        base: &'a str,
    ) -> Option<Retiring<'a>> {
        let _ = (operation, base);
        None
    }

    /// A member of an application's page that only this family can fill.
    /// Asked in the application's realm; it reads and writes nothing.
    fn application_page(
        &self,
        row: &serde_json::Value,
    ) -> Option<(&'static str, serde_json::Value)> {
        let _ = row;
        None
    }
}

/// What exists once the certificate authority has started
/// ([`Family::opened`]). A socket of a family's own has no HTTP layer in
/// front of it, so it asks the read barrier and the commit gate itself.
pub struct Opened {
    pub pki: Arc<sts_pki::authority::Authority>,
    pub barrier: Arc<sts_cluster::coordination::ReadBarrier>,
    pub gate: Arc<sts_cluster::coordination::CommitGate>,
    /// An operation of such a socket is a unit of work it opens itself.
    pub units: Arc<sts_core::unit::Units>,
    pub load: Arc<sts_cluster::scheduler::RuntimeLoad>,
    /// Where a family asks for a run of a job of its own.
    pub scheduler: std::sync::Weak<sts_cluster::scheduler::Scheduler>,
    /// `devices.challenges`, which EST's nonces are rows of too.
    pub challenges: sts_core::realm_store::RealmMap<serde_json::Value>,
    /// The sign-in service's API, whose late doors a family fills.
    pub authn: Arc<sts_authn_api::door::AuthnApi>,
}

/// What every family is built over: the runtime's own instances.
pub struct FamilyDeps {
    /// The acts on a person, for their own doors ([`Shared::people`]).
    pub(crate) register: Arc<sts_registers::people::People>,
    /// The copy of the directory `register` reads and writes, which is not
    /// the doors' own.
    pub(crate) register_dir: Arc<LiveDir>,
    /// The register of devices.
    pub(crate) devices: Arc<crate::devices::Register>,
    /// The passkey profiles, as the sign-in service reads them.
    pub passkeys: Arc<sts_authn_api::passkey_wiring::PasskeyProfiles>,
    /// The steps after a sign-in, and how far each person is with them.
    pub post_login: Arc<sts_authn_api::post_login::PostLoginRegister>,
    /// Sessions bound to a key their browser holds.
    pub binding: Arc<sts_authn::device_bound::DeviceBound>,
    /// Where the registers say what changed; Shared Signals hears it.
    pub signals: crate::account_events::Signals,
    /// Where a card's attestation is told to the register of its tokens.
    pub attested: Arc<crate::realm_piv::TokenSlot>,
    /// The mail channel, for what a family tells a person.
    pub mail: Arc<crate::mail::MailChannel>,
    /// The claims a token is issued with.
    pub issuing: Arc<crate::claim_sets::Issuing>,
    pub settings: Arc<Settings>,
    pub mode: Arc<Mode>,
    pub registry: Arc<RealmRegistry>,
    pub lifecycle: Arc<RealmLifecycle>,
    /// What a family declares its own stores on.
    pub handles: Arc<StoreHandles>,
    pub persistence: Arc<Persistence>,
    /// The units of work, for an operation that is no request's: one item
    /// of a job.
    pub units: Arc<sts_core::unit::Units>,
    pub live: Arc<MemoryDirectory>,
    pub threads: crate::threads::Threads,
    pub http: Arc<sts_http::HttpLayer>,
    /// The static surfaces' shells, for a family's description page.
    pub surfaces: Arc<sts_http::surfaces::SurfaceHost>,
    pub audit: Arc<sts_audit::AuditLog>,
    /// The issuance policy and the registers it reads, which the token
    /// endpoint asks too: one copy of the directory for both.
    pub policies: Arc<crate::family_kerberos::policy::Policies>,
    /// Conditional access, which both issuance gates ask.
    pub conditional: Arc<crate::conditional_access::Conditional>,
    /// What is counted of every decision, and who numbers a policy change.
    pub watch: Arc<crate::policy_watch::PolicyWatch>,
    /// The claims one node of the cluster at a time may hold.
    pub claims: Arc<dyn sts_cluster::scheduler::Claims>,
    /// What runs a job by hand.
    pub scheduler: Arc<sts_cluster::scheduler::Scheduler>,
    pub oauth: Arc<crate::oauth::OAuthStack>,
    /// The realms' signing keys, with their certificates.
    pub certifier: Arc<crate::key_certification::Certifier>,
    pub sessions: Arc<sts_authn::Sessions>,
    /// The sign-in screen's logic, for a door that answers one.
    pub signin: Arc<sts_authn_api::flow::SignIn>,
    /// The breached passwords.
    pub breached: Arc<sts_authn_api::breached::BreachedPasswords>,
    pub credentials: Arc<sts_credentials::credentials::Credentials>,
    /// Where the KDC hears a password that is in hand.
    pub passwords: Arc<sts_authn_api::wiring::PasswordSlot>,
    /// The limit on guesses (`common/websecurity`'s doors).
    pub limits: Arc<sts_credentials::limits::RateLimiter>,
    /// The identity register an authentication is recorded in.
    pub records: Arc<dyn sts_authn::ports::Records>,
    /// The credential attributes of a person's entry.
    pub people: Arc<sts_authn_api::wiring::DirectoryPorts>,
    /// That register's rows, for a page that reads one.
    pub identities: sts_core::realm_store::RealmMap<serde_json::Value>,
    pub logout: Arc<sts_logout::Logout>,
    /// Where SAML 2.0 says whom a sign-out tells.
    pub logout_saml2: Arc<sts_logout::wiring::Saml2Slot>,
    /// Where WS-Federation says the same.
    pub logout_wsfed: Arc<sts_logout::wiring::WsFedSlot>,
    /// And federation's, filled by its family.
    pub logout_federation: Arc<sts_logout::wiring::FederationSlot>,
    /// What was issued that is no JWT (`admin_stats.artifacts`).
    pub artifacts: Arc<sts_registers::issued_artifacts::IssuedArtifacts>,
    pub logout_wallet: Arc<sts_logout::wiring::Oid4vcSlot>,
    pub logout_kerberos: Arc<sts_logout::wiring::Krb5Slot>,
    /// Where the sign-in asks whether a session may start.
    pub signin_gate: Arc<crate::family_issuance::SignInGateSlot>,
    /// Where a metadata document written on an application's page goes.
    pub application_documents: Arc<crate::application_documents::DocumentSlot>,
    pub saml: Arc<crate::saml::SamlStack>,
    /// `ssf_receivers.announcements`, which the management API declares.
    pub announcements: sts_core::realm_store::RealmMap<serde_json::Value>,
    /// The management API's one-at-a-time lock ([`Door::act`]).
    pub serial: Arc<tokio::sync::Mutex<()>>,
    pub caches: Arc<sts_cache::CacheRegistry>,
    /// What the realm's credentials assert (`/admin/vc`).
    pub selected: crate::family_oid4vc::SelectedClaims,
    /// Who else holds something in a person's name.
    pub forgetters: sts_registers::cascade::Forgetters,
    /// The transaction registry, asked before a marked operation.
    pub transactions: Arc<sts_transactions::Transactions>,
    /// Certificate trust, and the one way out (`outbound`).
    pub trust: Arc<crate::trust::Trust>,
    /// The risk datasets, and what is made of them.
    pub(crate) risk: Arc<crate::risk::Risk>,
    /// Whether several nodes share the store.
    pub clustered: bool,
    /// This node among them, for a lease of a family's own.
    pub cluster: Arc<dyn sts_cluster::scheduler::Cluster>,
    /// What the console and the points' own doors share of the remote
    /// enforcement points.
    pub(crate) points: Arc<crate::pep_ports::PepShared>,
}

/// The directory as the families have it.
///
/// **A WRITE IS ONE ACT** ([`Door::act`]): it is worked out over the entries
/// as they are now and put back only if nobody wrote to the realm meanwhile,
/// and is worked out again where somebody did. So what a family compares
/// inside the act is what it writes over, which a compare-and-set needs.
///
/// **IN A UNIT OF WORK** (`rust/UNITS_OF_WORK.md`) what an act writes is the
/// unit's. The copy shows it before it is committed, so no other act and no
/// management request runs until the unit has ended.
pub struct Door {
    dir: Arc<LiveDir>,
    // The copy is refilled and written by one request at a time.
    one: Mutex<()>,
    serial: Arc<tokio::sync::Mutex<()>>,
}

// How often an act is worked out again before it is given up as contended.
const TRIES: usize = 8;

impl Door {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn new(
        dir: Arc<LiveDir>,
        serial: Arc<tokio::sync::Mutex<()>>,
    ) -> Door {
        dir.written_at(&serial);
        Door {
            dir,
            one: Mutex::new(()),
            serial,
        }
    }

    /// The copy, for the registers that are made over it.
    /// A hot path, so it carries no span.
    pub(crate) fn dir(&self) -> &Arc<LiveDir> {
        &self.dir
    }

    /// Brings the copy up to date. Every request does this once, first.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn refresh(&self) {
        let _one = self.one.lock().unwrap_or_else(PoisonError::into_inner);
        self.dir.refresh();
    }

    /// Reads the ambient realm's directory; `None` where the realm has
    /// none. A hot path (every read), so it carries no span.
    pub fn read<R>(&self, f: impl FnOnce(&Directory, usize) -> R) -> Option<R> {
        self.dir.with(|tree| {
            let r = LiveDir::realm_index(tree, &realm::current_id())?;
            Some(f(tree, r))
        })
    }

    /// Keeps every other writer of the registers out until the operation has
    /// ended, or while what it answers lives where there is no operation.
    /// An operation that also waits for a name takes this FIRST ([`Names`]):
    /// whoever has the name may be waiting for this.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn turn(&self) -> Option<Arc<dyn sts_core::unit::Turn>> {
        let serial = &self.serial;
        sts_core::unit::hold_turn(serial_turn::at(serial), || {
            let one = serial.clone().blocking_lock_owned();
            SerialTurn::new(self.dir.clone(), serial.clone(), one)
        })
    }

    /// One act on the directory: `f` reads and writes the copy, and what it
    /// wrote goes to the live directory whole. `f` runs again where another
    /// door wrote meanwhile, so it does nothing but read and write the copy.
    /// An `Err` of `f` writes nothing. `contended` is answered where the
    /// directory never held still.
    ///
    /// **NEVER ON A CRYPTO OR A REQUEST THREAD**: it waits for a management
    /// request to finish, and that may be waiting for a crypto thread.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn act<T, E>(
        &self,
        f: impl FnMut(&Arc<LiveDir>) -> Result<T, E>,
        contended: impl FnOnce() -> E,
    ) -> Result<T, E> {
        let _turn = self.turn();
        self.act_in_turn(f, contended)
    }

    /// [`Door::act`] for an operation of `/admin-api`, whose request has the
    /// turn already and would wait for itself.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn act_in_turn<T, E>(
        &self,
        mut f: impl FnMut(&Arc<LiveDir>) -> Result<T, E>,
        contended: impl FnOnce() -> E,
    ) -> Result<T, E> {
        let _one = self.one.lock().unwrap_or_else(PoisonError::into_inner);
        for _ in 0..TRIES {
            self.dir.reload();
            match f(&self.dir) {
                Ok(done) => {
                    if self.dir.write_back_unmoved() {
                        return Ok(done);
                    }
                }
                Err(why) => {
                    // What it wrote before it refused is let go of.
                    self.dir.reload();
                    return Err(why);
                }
            }
        }
        self.dir.reload();
        Err(contended())
    }
}

/// THE NAMES BEING MADE IN THIS PROCESS (`directory_create_arbiter.ts`): one
/// request makes a name at a time, and another that wants it waits until it
/// is given back. What keeps two nodes apart is the store's claim, which a
/// request asks for only once the name is its own here.
#[derive(Default)]
pub struct Names {
    // realm: only while one request runs.
    held: Mutex<std::collections::HashSet<String>>,
    given_back: std::sync::Condvar,
}

impl Names {
    /// Takes a name, waiting at most `patience` for whoever has it: false
    /// where it was still somebody else's then. It blocks, so it is for a
    /// thread of the blocking pool.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn take(&self, name: &str, patience: std::time::Duration) -> bool {
        let held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        let (mut held, _) = self
            .given_back
            .wait_timeout_while(held, patience, |h| h.contains(name))
            .unwrap_or_else(PoisonError::into_inner);
        held.insert(name.to_string())
    }

    /// Gives a name back.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn give_back(&self, name: &str) {
        self.held
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(name);
        self.given_back.notify_all();
    }
}

/// The client certificate of the request's connection, as DER: what an
/// access token may be bound to (`sts_oauth::userinfo::UserinfoAsk`). Every
/// family's door hands it on, or a bound token opens nothing there.
// Hot path: one lookup for each request.
pub(crate) fn presented_certificate(
    found: &axum::http::Extensions,
) -> Option<Vec<u8>> {
    found
        .get::<sts_tls::ConnectionFacts>()
        .and_then(|c| c.tls.as_ref())
        .and_then(|tls| tls.peer_chain.first().cloned())
}

/// `DescriptionPages.wantsJson()`: JSON is asked for, and HTML is not asked
/// for as much.
// A hot path, a header read: no span.
pub(crate) fn prefers_json(accept: &str) -> bool {
    let weight = |wanted: &str| {
        let family = wanted.split('/').next().unwrap_or("");
        accept
            .split(',')
            .filter_map(|one| {
                let mut parts = one.split(';').map(str::trim);
                let name = parts.next()?.to_lowercase();
                let rank = if name == wanted {
                    3
                } else if name == format!("{family}/*") {
                    2
                } else if name == "*/*" {
                    1
                } else {
                    return None;
                };
                let q = parts
                    .find_map(|p| p.strip_prefix("q="))
                    .and_then(|q| q.parse::<f64>().ok())
                    .unwrap_or(1.0);
                Some((rank, q))
            })
            .max_by_key(|(rank, _)| *rank)
            .map_or(0.0, |(_, q)| q)
    };
    let json = weight("application/json");
    json > 0.0 && json > weight("text/html")
}

/// What the families share: their registers over their own copy of the
/// directory, and the access policy.
pub struct Shared {
    pub deps: FamilyDeps,
    pub door: Arc<Door>,
    pub(crate) registers: Registers,
    pub access: crate::family_gate::Access,
    /// The policy engine and its repository over the registers here.
    pub(crate) engines: Arc<crate::family_gate::Engines>,
    /// Whether an application may have something for a person.
    pub issuance: crate::family_issuance::Issuance,
    pub names: Names,
    /// What this realm says of itself as an OpenID4VP Verifier, which its
    /// Entity Configuration carries: made by one family, asked by another.
    pub verifier: OnceLock<VerifierMetadata>,
    /// How a relationship under a Trust Anchor finds its OP.
    pub(crate) anchored: OnceLock<Arc<dyn Anchored>>,
    /// Filled by OpenID4VC, for the portal's own wallet page.
    pub(crate) wallet: OnceLock<Arc<crate::family_oid4vc::wallet::Wallet>>,
    /// Filled by the family, for a sign-in that verified claims.
    pub(crate) verifications:
        OnceLock<Weak<crate::family_verifications::Verifications>>,
    /// The DIDs people have here, and the subjects their wallets proved.
    pub(crate) dids: Arc<crate::family_oid4vc::person_dids::PersonDids>,
    /// The accounts a partner's Shared Signals said are not to be let in
    /// through it (`federation.signalBlocks`): that family's store, which
    /// federation reads. Unset until the family declares it.
    pub partner_blocks: OnceLock<RealmMap<Json>>,
    /// What the AuthZEN access requests keep.
    pub(crate) access_requests: Arc<crate::family_authzen::Stores>,
    /// What AuthZEN signs its documents with; that family opens it.
    pub(crate) authzen_keys: Arc<crate::family_oid4vc::keys::Keys>,
    /// What is being changed at another party, and how it is undone.
    pub(crate) intents: crate::remote_intents::RemoteIntents,
    /// A partner's Shared Signals, for its relationship's page and acts.
    /// Unset until that family is declared.
    pub(crate) partner_signals: OnceLock<Weak<crate::family_ssf::Ssf>>,
    /// The partners a person may connect, for the portal's own page. Unset
    /// until that family is declared.
    pub(crate) federation: OnceLock<Weak<crate::family_federation::Federation>>,
    /// The hardware tokens, for the portal's page of them. Unset likewise.
    pub(crate) hardware_tokens:
        OnceLock<Weak<crate::family_hardware_tokens::HardwareTokenFamily>>,
    /// The KDC, for the portal's own page. Unset until it is declared.
    pub(crate) kerberos: OnceLock<Weak<crate::family_kerberos::KerberosFamily>>,
}

/// `federationVerifierMetadata()` of the ambient realm at a base URL.
pub type VerifierMetadata =
    Box<dyn Fn(&str) -> Option<serde_json::Value> + Send + Sync>;

/// `oidfedRp.effectiveRecord()`: the ambient realm's relationship with an
/// OP that is found through a Trust Chain, its endpoints, its keys and this
/// realm's client_id as the chain has them now. It waits for other
/// entities, so it is for a thread that may.
pub(crate) trait Anchored: Send + Sync {
    /// `root` is the base URL with no realm's segment.
    fn effective(
        &self,
        rt: &tokio::runtime::Handle,
        root: &str,
        record: &sts_federation::record::Record,
    ) -> Result<
        sts_federation::record::Record,
        (sts_core::errors::ErrorCode, String),
    >;
}

impl Shared {
    /// One of the console's acts on a person, for their own door: in turn,
    /// and over the directory as it is now. The register has a copy of its
    /// own, which a door that only refreshes its own leaves behind: whoever
    /// was made a moment ago is nobody there.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn people<T>(
        &self,
        act: impl FnOnce(&sts_registers::people::People) -> T,
    ) -> T {
        let _turn = self.door.turn();
        self.deps.register_dir.reload();
        act(&self.deps.register)
    }

    /// `work`, which writes under a claim: STORED BEFORE ANYBODY IS
    /// ANSWERED, and where the store refuses it none of it is held here for
    /// a later flush either ([`Units::run_stored_blocking`]). `keep` says of
    /// a refusal of `work`'s own whether what it wrote is kept. For a thread
    /// that may wait.
    ///
    /// [`Units::run_stored_blocking`]: sts_core::unit::Units::run_stored_blocking
    #[tracing::instrument(
        level = "debug",
        skip(self, rt, work, keep, not_stored)
    )]
    pub(crate) fn stored<T, E>(
        &self,
        rt: &tokio::runtime::Handle,
        what: &str,
        work: impl FnOnce() -> Result<T, E>,
        keep: impl FnOnce(&E) -> bool,
        not_stored: impl FnOnce(Refusal) -> E,
    ) -> Result<T, E> {
        let kept = |done: &Result<T, E>| match done {
            Ok(_) => true,
            Err(why) => keep(why),
        };
        let units = &self.deps.units;
        match units.run_stored_blocking(rt, what, work, kept) {
            Ended::Committed(done) | Ended::RolledBack(done) => done,
            // What the work refused stays its answer.
            Ended::Refused(Err(why), _) => Err(why),
            Ended::Refused(Ok(_), refusal) => Err(not_stored(refusal)),
        }
    }

    /// The family that asks a federation partner about its signals.
    // A hot path: no span.
    pub(crate) fn signals(&self) -> Option<Arc<crate::family_ssf::Ssf>> {
        self.partner_signals.get().and_then(Weak::upgrade)
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(deps: FamilyDeps) -> Arc<Shared> {
        let registers = Registers::over(&RegisterParts {
            lifecycle: deps.lifecycle.clone(),
            devices: deps.devices.clone(),
            signals: deps.signals.clone(),
            claims: deps.claims.clone(),
            settings: deps.settings.clone(),
            mode: deps.mode.clone(),
            registry: deps.registry.clone(),
            persistence: deps.persistence.clone(),
            live: deps.live.clone(),
            audit: deps.audit.clone(),
            trust: deps.trust.door.clone(),
            forgetters: deps.forgetters.clone(),
            gnap: deps.oauth.gnap.clone(),
        });
        let door =
            Arc::new(Door::new(registers.dir.clone(), deps.serial.clone()));
        let engines = Arc::new(crate::family_gate::Engines::over(
            &deps.settings,
            &deps.mode,
            &deps.registry,
            &deps.audit,
            &registers,
            &deps.watch,
        ));
        deps.lifecycle.forgotten_by(&engines.store);
        deps.watch.number(crate::policy_watch::Numbering {
            store: engines.store.clone(),
            door: door.clone(),
            persistence: deps.persistence.clone(),
            claims: deps.claims.clone(),
            threads: deps.threads.clone(),
        });
        let access = crate::family_gate::Access::new(&engines);
        let issuance = crate::family_issuance::Issuance::new(
            &deps,
            &registers,
            engines.clone(),
        );
        let intents = crate::remote_intents::RemoteIntents::declare(&deps);
        let dids =
            crate::family_oid4vc::person_dids::PersonDids::over(&deps, &door);
        let access_requests =
            Arc::new(crate::family_authzen::Stores::declare(&deps));
        let authzen_keys = crate::family_oid4vc::keys::Keys::over(&deps);
        let shared = Arc::new(Shared {
            authzen_keys,
            dids,
            intents,
            access_requests,
            partner_signals: OnceLock::new(),
            federation: OnceLock::new(),
            hardware_tokens: OnceLock::new(),
            kerberos: OnceLock::new(),
            deps,
            door,
            registers,
            access,
            engines,
            issuance,
            names: Names::default(),
            verifier: OnceLock::new(),
            anchored: OnceLock::new(),
            wallet: OnceLock::new(),
            verifications: OnceLock::new(),
            partner_blocks: OnceLock::new(),
        });
        let seen =
            Arc::new(crate::sightings::ApplicationSightings(shared.clone()));
        if shared.deps.oauth.tokens.sightings.set(seen).is_err() {
            tracing::debug!("the token endpoint writes its clients already");
        }
        let policies = Arc::new(crate::fine_grained::ApplicationPolicies {
            apps: shared.registers.apps.clone(),
            engines: shared.engines.clone(),
        });
        if shared.deps.oauth.tokens.fine.set(policies).is_err() {
            tracing::debug!("the fine-grained policies are there already");
        }
        shared.deps.oauth.registrations.through(shared.clone());
        shared.deps.signin_gate.set(&shared);
        let chosen =
            Arc::new(crate::family_issuance::RoleSelection::over(&shared));
        if !shared.deps.forgetters.chosen(chosen) {
            tracing::warn!("the roles a session chose were given twice");
        }
        shared
    }

    /// `scopePolicy.declares()`: whether an application still declares a
    /// scope; one a delegated permission governs, by its grant alone.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn declares(&self, application: &str, scope: &str) -> bool {
        let scopes = &self.registers.scopes;
        if !scopes.delegated_permission_api_of(scope).is_empty() {
            let held = scopes.delegated_permission_scopes(application);
            return held.iter().any(|one| one == scope);
        }
        let held = scopes.declared_scopes(application);
        held.is_some_and(|held| held.iter().any(|one| one == scope))
    }

    /// Runs a request's work on the blocking pool, where it may wait: for
    /// [`Door::act`], and for what is asynchronous. What is the request's
    /// goes with it: its unit of work, its realm, its call-log row, the
    /// exchange its transaction identifier is settled in, and `address`,
    /// which its audit rows carry. The copy is brought up to
    /// date first. An `Err` says why there is no answer.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn waiting<T: Send + 'static>(
        self: &Arc<Self>,
        address: String,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T, String> {
        let around = [
            sts_core::unit::carried(),
            sts_http::call_log::carried(),
            sts_transactions::exchange::carried(),
            Some(from(address)),
            Some(in_realm(realm::current())),
        ];
        let door = self.door.clone();
        let done = self.deps.threads.blocking.run(move || {
            let mut out = None;
            let mut work = Some(work);
            run_in(&mut around.into_iter().flatten(), &mut || {
                door.refresh();
                out = work.take().map(|work| work());
            });
            out
        });
        match done.await {
            Ok(Some(out)) => Ok(out),
            Ok(None) => Err("the request was not worked on".to_string()),
            Err(e) => Err(e.to_string()),
        }
    }
}

/// What a claim or a counter answers, for work on the threads
/// [`Shared::waiting`] runs on, which may wait for it.
// Hot path (every ceremony that is finished): no span.
pub(crate) fn asked_of_the_cluster<T>(
    work: impl std::future::Future<Output = T>,
) -> T {
    tokio::runtime::Handle::current().block_on(work)
}

// Runs work with each of these around it, the first outermost.
fn run_in(around: &mut dyn Iterator<Item = Around>, work: &mut dyn FnMut()) {
    match around.next() {
        Some(one) => one(&mut || run_in(around, work)),
        None => work(),
    }
}

fn in_realm(one: Arc<realm::Realm>) -> Around {
    Box::new(move |work| realm::run_sync(one, work))
}

// The audit log keeps an address on the thread, and does not take it off
// when the work panics: the next request's rows would carry it.
fn from(address: String) -> Around {
    use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
    Box::new(move |work| {
        let ended = sts_audit::AuditLog::with_source(&address, || {
            catch_unwind(AssertUnwindSafe(work))
        });
        if let Err(panicked) = ended {
            resume_unwind(panicked);
        }
    })
}

/// EVERY FAMILY, ONE LINE EACH, in the order their routes are matched
/// (`common/protocol_stack.ts`). Built before the store opens, so a family
/// declares its stores in its constructor. An `Err` stops the start: a
/// family that would answer wrongly under its settings says so there.
#[tracing::instrument(level = "debug", skip_all)]
pub fn declare(deps: FamilyDeps) -> Result<Families, String> {
    let shared = Shared::new(deps);
    shared.deps.devices.joined_to(&shared);
    shared.deps.risk.joined_to(&shared);
    let kerberos =
        crate::family_kerberos::KerberosFamily::declare(shared.clone())?;
    let saml = crate::family_saml::Saml::over(shared.clone());
    let [saml2, saml11, ws_federation, ws_trust] =
        crate::family_saml::Saml::families(&saml, kerberos.clone());
    let delegation = crate::family_delegation::Delegation::family(
        shared.clone(),
        kerberos.clone(),
    )?;
    let door = shared.door.clone();
    let all: Vec<Arc<dyn Family>> = vec![
        delegation,
        saml2,
        saml11,
        ws_federation,
        ws_trust,
        crate::family_attribute_sources::AttributeSources::family(
            shared.clone(),
        ),
        crate::family_authzen::Authzen::family(shared.clone()),
        crate::family_home::Home::family(shared.clone()),
        crate::family_piv::Piv::family(shared.clone()),
        crate::family_authorizations::Authorizations::family(shared.clone()),
        crate::family_ca_renewal::CaRenewal::family(shared.clone()),
        crate::family_certificate::CertificateSignIn::family(shared.clone()),
        crate::family_launch::Launch::family(shared.clone()),
        crate::family_account::AccountFamily::family(shared.clone()),
        crate::family_report::ReportFamily::family(shared.clone())?,
        crate::family_devices::Devices::family(shared.clone()),
        crate::family_device_bound::DeviceBoundSessions::family(shared.clone()),
        crate::family_risk::RiskAdmin::family(shared.clone()),
        crate::family_verifications::Verifications::family(shared.clone()),
        crate::family_scim::Scim::family(shared.clone()),
        crate::family_ssf::Ssf::family(shared.clone()),
        crate::family_spiffe::Spiffe::new(shared.clone()),
        kerberos,
        crate::family_oidfed::Oidfed::family(shared.clone()),
        crate::family_oid4vc::Vc::family(shared.clone()),
        crate::family_gnap::Gnap::family(shared.clone()),
        crate::family_uma::Uma::family(shared.clone()),
        crate::family_hardware_tokens::HardwareTokenFamily::family(
            shared.clone(),
        ),
        crate::family_federation::Federation::family(shared.clone()),
        crate::family_conditional_access::ConditionalAccessFamily::family(
            shared.clone(),
        ),
        crate::family_xacml::Xacml::family(shared, saml),
    ];
    Ok(Families {
        all: all.into(),
        door,
    })
}

/// The families the runtime has.
#[derive(Clone)]
pub struct Families {
    all: Arc<[Arc<dyn Family>]>,
    door: Arc<Door>,
}

impl Families {
    /// One family as what it is, for a test of its insides.
    #[cfg(test)]
    pub(crate) fn the<T: Family>(&self) -> &T {
        fn any(family: &dyn Family) -> &dyn std::any::Any {
            family
        }
        let mut each = self.all.iter().map(|f| any(f.as_ref()));
        each.find_map(|f| f.downcast_ref()).unwrap()
    }

    /// The same, held as whoever serves with it holds it.
    #[cfg(test)]
    pub(crate) fn the_arc<T: Family>(&self) -> Arc<T> {
        let any =
            |f: &Arc<dyn Family>| -> Arc<dyn std::any::Any + Send + Sync> {
                f.clone()
            };
        let mut each = self.all.iter().map(any);
        each.find_map(|f| f.downcast().ok()).unwrap()
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub fn routes(&self) -> axum::Router {
        self.all
            .iter()
            .fold(axum::Router::new(), |all, f| all.merge(f.clone().routes()))
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub fn jobs(&self) -> Vec<sts_cluster::schedule::JobSpec> {
        self.all.iter().flat_map(|f| f.clone().jobs()).collect()
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub fn listeners(&self) -> Vec<Arc<dyn FamilyListener>> {
        self.all
            .iter()
            .flat_map(|f| f.clone().listeners())
            .collect()
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub fn opened(&self, services: &Opened) {
        self.all.iter().for_each(|f| f.opened(services));
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub fn certificates(&self) -> Vec<HeldCertificate> {
        self.all.iter().flat_map(|f| f.certificates()).collect()
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub fn stop(&self) {
        self.all.iter().for_each(|f| f.stop());
    }

    /// The family an operation of `/admin-api` belongs to, asked. It reads
    /// the families' copy of the directory, which nothing else has brought up
    /// to what the request before this one committed.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn admin(&self, asked: &Asked<'_>) -> Option<Answered> {
        self.door.refresh();
        self.all
            .iter()
            .find(|f| f.administers(asked.family))
            .and_then(|f| f.admin(asked))
    }

    /// The family that takes files in: risk's datasets are the only ones.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn receive(&self, upload: Upload) -> Option<Receiving> {
        let of = self.all.iter().find(|f| f.administers("risk"));
        of.and_then(|f| f.receive(upload))
    }

    /// The family's read that waits for the store.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn waits<'a>(
        &'a self,
        operation: &str,
        base: &'a str,
    ) -> Option<Retiring<'a>> {
        self.all.iter().find_map(|f| f.waits(operation, base))
    }

    /// What the families add to an application's page.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn application_page(
        &self,
        row: &serde_json::Value,
    ) -> Vec<(&'static str, serde_json::Value)> {
        self.door.refresh();
        self.all
            .iter()
            .filter_map(|f| f.application_page(row))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn a_name_is_one_requests_until_it_is_given_back() {
        let names = Arc::new(Names::default());
        assert!(names.take("ann", Duration::ZERO));
        assert!(names.take("bob", Duration::ZERO));
        assert!(!names.take("ann", Duration::from_millis(5)));
        let other = names.clone();
        let waits = std::thread::spawn(move || {
            other.take("ann", Duration::from_secs(20))
        });
        names.give_back("ann");
        assert!(waits.join().unwrap());
        assert!(!names.take("ann", Duration::ZERO));
    }
}
