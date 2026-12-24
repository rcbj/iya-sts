// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! KERBEROS IN THE RUNNING SERVICE (`kerberos/krb5_kdc.js`): the KDC of
//! every trust realm on one TCP and one UDP port, MS-KKDCP at
//! `/KdcProxy`, and the sign-in with a ticket at `/authn/spnego`.
//!
//! `sts-kdc` is the KDC; this file is what it asks of the service. One
//! message is one [`Kdc`] over ports bound to the trust realm whose
//! Kerberos realm it names, run to its answer on the crypto pool (D22):
//! string-to-key and the PAC's signatures are the work, and no thread that
//! serves sockets does any of it.
//!
//! WHERE THE SERVICE HAS NOTHING TO ANSWER A PORT WITH YET, THE PORT
//! REFUSES: no certificate is judged for S4U and PKINIT is not offered.
//!
//! NODE SERVES NO KPASSWD (RFC 3244), and so neither does this.

mod across;
mod admin;
pub(crate) mod basics;
mod exchange;
#[cfg(test)]
mod kerberos_tests;
mod keys;
mod keytab;
mod krbtgt;
mod own_door;
#[cfg(test)]
mod person_key_tests;
mod person_keys;
pub(crate) mod policy;
mod principals;
mod realm;
pub(crate) mod register;
mod service_keys;
mod sign_out;
mod sockets;
mod spnego;
pub(crate) mod tokens;
mod trust_record;
mod trusts_admin;

pub(crate) use admin::with_endpoints;
use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex, OnceLock, PoisonError, Weak};
use std::task::{Context as TaskContext, Poll, Wake, Waker};

use axum::body::Bytes;
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::{json, Value as Json};
use sts_audit::AuditLog;
use sts_cluster::coordination::{CommitGate, ReadBarrier};
use sts_cluster::schedule::BoxFuture;
use sts_cluster::schedule::{JobSpec, Schedule};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::realm::{self as ambient, Realm, DEFAULT_ID};
use sts_core::realm_store::{RealmMap, StoreSpec};
use sts_core::unit::{self, Ended};
use sts_credentials::limits::RateLimiter;
use sts_kdc::claims::{claim_type, ClaimInput, ClaimSpec};
use sts_kdc::kdc::events::{ActKind, KdcEvent};
use sts_kdc::kdc::ports::{
    Database, KdcFuture, KdcRecords, PacClaims, SecondFactor, Unusable,
};
use sts_kdc::kdc::{asked_realm, Kdc, Reply};
use sts_kdc::ports::KdcMode;
use sts_kdc::preauth::fast::Fast;
use sts_kdc::preauth::otp::{CodeVerdict, OtpCodes};
use sts_kdc::preauth::PreauthRealm;
use sts_kdc::principals::{NameKind, People, PersonKeysState, Principal};
use sts_kdc::s2k_grace::{self, GraceRealm, S2kGrace};
use sts_kdc::trusts::{StoredTrust, TrustRecords, Trusts};
use sts_kerberos::crypto::Enctype;
use sts_kerberos::kkdcp;
use sts_kerberos::Krb5Result;
use sts_mgmt_api::families::Asked as AskedOperation;
use sts_mgmt_api::setup::Answered;
use sts_oauth::delegation_acts::Act;
use sts_store::windows::StoreWindows;
use sts_threads::crypto::CryptoPool;

use crate::claim_sets::{pac::PacClaim, Issuing};
use crate::family::{Family, FamilyListener, Opened, Shared};

use self::basics::{
    audit_failure, Failures, KdcConfig, KdcRules, StoredTrusts, SystemRandom,
    Wait, WallClock,
};
use self::keys::{is_person_name, Keys};
use self::policy::{Policies, RealmDelegation};
use self::principals::{Principals, RealmPrincipals};
use self::realm::{Context, Contexts};
use self::register::{Register, View};

/// How often a realm's key grace is looked at (`EVERY_MS`).
const GRACE_EVERY_MS: f64 = 300_000.0;
/// The one row of `krb5.s2kGraceStart`.
const GRACE_RECORD: &str = "start";
/// The actor of the rows the fixtures' delegation rules write.
const FIXTURES: &str = "the Kerberos fixtures (development)";

/// The way a message came, which decides how its refusals are recorded and
/// how large its answer may be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Via {
    Tcp,
    Udp,
    Proxy,
}

/// The Kerberos family.
pub struct KerberosFamily {
    shared: Arc<Shared>,
    /// For what outlives a call and must not keep the family.
    itself: Weak<KerberosFamily>,
    /// The read barrier and the commit gate, once the store is open.
    opened: OnceLock<(Arc<ReadBarrier>, Arc<CommitGate>)>,
    /// What serves its two sockets.
    serving: Mutex<Vec<tokio::task::JoinHandle<()>>>,
    register: Arc<Register>,
    principals: Arc<Principals>,
    keys: Arc<Keys>,
    /// Where people's keys are derived, once the store is open.
    lanes: OnceLock<Arc<person_keys::Lanes>>,
    policies: Arc<Policies>,
    grace: RealmMap<Json>,
    counted: S2kGrace,
    failures: Failures,
    /// What the sign-out asks of it.
    ends: OnceLock<Arc<dyn sts_logout::ports::Krb5Port>>,
    /// What the acceptor and SPNEGO keep.
    spnego: spnego::Stores,
    /// The realms made ready, by the context they were ready for.
    // realm: forgotten with it.
    ready: Mutex<HashMap<String, Arc<Context>>>,
    /// Holds one realm's preparation at a time.
    preparing: tokio::sync::Mutex<()>,
}

impl KerberosFamily {
    /// Declares the family's stores and builds what answers. An `Err` stops
    /// the start.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn declare(shared: Arc<Shared>) -> Result<Arc<KerberosFamily>, String> {
        let parts = &shared.deps;
        let contexts = Arc::new(Contexts::new(
            parts.settings.clone(),
            parts.mode.clone(),
            parts.registry.clone(),
            parts.lifecycle.clone(),
        ));
        if let Some(why) = contexts.startup_problem() {
            return Err(why);
        }
        let register = parts.policies.register();
        let principals = Arc::new(Principals::declare(
            contexts,
            &parts.lifecycle,
            &parts.handles,
            Some(&parts.caches),
        ));
        let grace = RealmMap::new(
            &parts.lifecycle,
            &parts.handles,
            StoreSpec::persisted("krb5.s2kGraceStart"),
        );
        let keys = Arc::new(Keys {
            register: register.clone(),
            persistence: parts.persistence.clone(),
            settings: parts.settings.clone(),
            mode: parts.mode.clone(),
            audit: parts.audit.clone(),
            claims: parts.claims.clone(),
            said: Mutex::default(),
            making: Mutex::default(),
        });
        let policies = parts.policies.clone();
        let windows = Arc::new(StoreWindows::new(&parts.persistence));
        let limiter = RateLimiter::new(
            Arc::new(sts_authn_api::wiring::Environment {
                settings: parts.settings.clone(),
                mode: parts.mode.clone(),
                registry: parts.registry.clone(),
            }),
            Arc::new(sts_credentials::limits::MemoryBuckets::default()),
        )
        .shared_by(windows.clone());
        let failures = Failures {
            mode: parts.mode.clone(),
            limiter: Arc::new(limiter),
            windows,
            settings: parts.settings.clone(),
        };
        let spnego = spnego::Stores::declare(parts);
        let lifecycle = parts.lifecycle.clone();
        let family = Arc::new_cyclic(|itself| KerberosFamily {
            shared,
            itself: itself.clone(),
            opened: OnceLock::new(),
            serving: Mutex::default(),
            register,
            principals,
            keys,
            lanes: OnceLock::new(),
            policies,
            grace,
            counted: S2kGrace::new(),
            failures,
            ends: OnceLock::new(),
            spnego,
            ready: Mutex::default(),
            preparing: tokio::sync::Mutex::new(()),
        });
        let own = Arc::downgrade(&family);
        if family.shared.kerberos.set(own).is_err() {
            tracing::debug!("krb5: a second family of one stack");
        }
        let exchanges = exchange::Exchanges::over(
            &family,
            family.shared.registers.apps.clone(),
        );
        let deps = &family.shared.deps;
        if deps.oauth.tokens.kerberos.set(Arc::new(exchanges)).is_err() {
            tracing::warn!("krb5: the token exchange had its port already.");
        }
        let hearing = person_keys::Hearing(Arc::downgrade(&family));
        family.shared.deps.passwords.fill(Arc::new(hearing));
        let ends: Arc<dyn sts_logout::ports::Krb5Port> =
            Arc::new(sign_out::Tickets(Arc::downgrade(&family)));
        family.shared.deps.logout_kerberos.set(&ends);
        if family.ends.set(ends).is_err() {
            tracing::debug!("krb5: the sign-out had its port already.");
        }
        let watched = Arc::downgrade(&family);
        lifecycle.on_remove(Arc::new(move |id: &str| {
            if let Some(family) = watched.upgrade() {
                family.principals.forget(id);
                family.ready_realms().remove(id);
            }
        }));
        Ok(family)
    }

    fn ready_realms(
        &self,
    ) -> std::sync::MutexGuard<'_, HashMap<String, Arc<Context>>> {
        self.ready.lock().unwrap_or_else(PoisonError::into_inner)
    }

    // `krb5.s2k-grace`: when the grace for keys of an old iteration count
    // began, recorded once a realm.
    fn grace_job(self: &Arc<Self>) -> JobSpec {
        let mut job = JobSpec::new(
            s2k_grace::JOB,
            "Kerberos key grace",
            "Records when the grace for Kerberos keys derived below \
             krb5.s2kIterations began in each realm, and once a day says \
             who still holds one.",
            "kerberos/krb5_s2k_grace.js",
            Schedule::Every(Arc::new(|| GRACE_EVERY_MS)),
        );
        let family = Arc::downgrade(self);
        job.run = Some(Arc::new(move |_ctx| {
            let family = family.clone();
            Box::pin(async move {
                let Some(family) = family.upgrade() else {
                    return Ok(Json::Null);
                };
                let mut said = Vec::new();
                for realm in family.shared.deps.registry.list() {
                    let id = realm.id.clone();
                    let run = family.clone();
                    let one = run.grace_of(&id);
                    let summary = ambient::run(realm, async {
                        run.counted
                            .run_once(
                                &one,
                                run.shared.deps.claims.as_ref(),
                                &WallClock,
                                &KdcConfig(run.shared.deps.settings.clone()),
                            )
                            .await
                    })
                    .await?;
                    said.push(format!("{id}: {summary}"));
                }
                Ok(json!({ "summary": said.join("; ") }))
            })
        }));
        job
    }

    fn grace_of(self: &Arc<Self>, id: &str) -> Grace {
        Grace {
            family: self.clone(),
            ctx: self.principals.contexts.of(id),
        }
    }

    /// Makes a realm's KDC ready, once for each set of settings it is built
    /// from: its configured accounts, its development fixtures' delegation
    /// rules, and the random keys it cannot answer without.
    #[tracing::instrument(level = "debug", skip(self))]
    async fn prepare(&self, id: &str) -> Arc<Context> {
        let ctx = self.principals.realm(id);
        let is_ready = |family: &Self| {
            family
                .ready_realms()
                .get(id)
                .is_some_and(|held| Arc::ptr_eq(held, &ctx))
        };
        if !ctx.kerberos.active || is_ready(self) {
            return ctx;
        }
        let _one = self.preparing.lock().await;
        let Some(family) = self.itself.upgrade().filter(|_| !is_ready(self))
        else {
            return ctx;
        };
        // Nobody's part: a key has to be in the store before the claim to
        // make one is given back, and stays when whoever asked first fails.
        let (mine, realm) = (ctx.clone(), ambient::current());
        let made = unit::background(
            "a realm's keys",
            ambient::run(realm, async move {
                family.seed_delegation(&mine);
                family.keys.ensure(&mine).await
            }),
        );
        // What this could not find out or make is asked again by the next
        // message, not left until the service starts again.
        match unit::waiting(made).await {
            Ok(true) => {
                self.ready_realms().insert(id.to_string(), ctx.clone());
            }
            Ok(false) => {}
            Err(e) => {
                tracing::warn!(
                    "krb5: the keys of realm {id} were not made: {e}"
                );
            }
        }
        ctx
    }

    // `ensureSeeded()`: what each fixture service may delegate, on its own
    // entry, wherever nothing is written there yet.
    fn seed_delegation(&self, ctx: &Context) {
        let realm = &ctx.kerberos.realm;
        for (name, seed) in &ctx.seeds {
            let identifier = format!("{}@{realm}", name.join("/"));
            let holder = self.register.service_of(&identifier, realm);
            if holder.via == register::Via::Listed {
                continue;
            }
            let whole = |names: &[String]| -> Vec<String> {
                names.iter().map(|n| format!("{n}@{realm}")).collect()
            };
            let mut fields: Vec<(&str, Json)> = Vec::new();
            if seed.ok_as_delegate {
                fields.push(("krb5TrustedForDelegation", json!("TRUE")));
            }
            if seed.trusted_to_authenticate {
                fields.push((
                    "appDelegationSemantics",
                    json!(["delegation", "impersonation"]),
                ));
            }
            for (attribute, names) in [
                ("appAllowedToDelegateTo", &seed.allowed_to_delegate_to),
                (
                    "appAllowedToActOnBehalfOf",
                    &seed.allowed_to_act_on_behalf_of,
                ),
            ] {
                if !names.is_empty() {
                    fields.push((attribute, json!(whole(names))));
                }
            }
            self.register
                .with(|view| seed_service(view, &identifier, &fields));
        }
    }

    fn serve(&self, task: tokio::task::JoinHandle<()>) {
        self.serving
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(task);
    }

    /// Answers one message, whatever it is. The peer's address is what the
    /// audit rows, the limits and the records see.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn exchange(
        self: &Arc<Self>,
        message: Vec<u8>,
        via: Via,
        peer: String,
        pinned: Option<Arc<Realm>>,
    ) -> Result<Reply, String> {
        let id = match &pinned {
            Some(realm) => realm.id.clone(),
            None => asked_realm(&message)
                .and_then(|name| {
                    self.principals.contexts.trust_realm_for(&name)
                })
                .unwrap_or_else(|| DEFAULT_ID.to_string()),
        };
        let Some(realm) = pinned
            .clone()
            .or_else(|| self.shared.deps.registry.get(&id))
        else {
            return Err(format!("there is no trust realm \"{id}\""));
        };
        let family = self.clone();
        // Each layer keeps the one inside it: boxed, so that a connection's
        // task stays small.
        let answered = Box::pin(async move {
            Box::pin(family.answer(message, via, pinned.is_some())).await
        });
        let answered = Box::pin(ambient::run(realm, answered));
        AuditLog::scope_source(peer, answered).await
    }

    // In the realm and under the peer's address: caught up first, answered
    // on the crypto pool as one unit of work, and sent once what it wrote is
    // committed.
    async fn answer(
        self: &Arc<Self>,
        message: Vec<u8>,
        via: Via,
        pinned: bool,
    ) -> Result<Reply, String> {
        let (barrier, gate) = self
            .opened
            .get()
            .ok_or_else(|| "the store is not open yet".to_string())?;
        if let Err(e) = barrier.wait().await {
            if self
                .shared
                .deps
                .settings
                .value_of("logout.kerberosSignOut")
                .as_bool()
            {
                tracing::warn!(
                    "{}krb5: a KDC request is answered before this node \
                     caught up with the others ({}, after {} ms); a sign-out \
                     committed on another node in the last moment may not be \
                     honoured by it.",
                    tag(codes::STS_KRB_0118),
                    e.code,
                    e.waited_ms
                );
            }
        }
        let before = gate.mark();
        let message = Arc::new(message);
        let mut reply = match self.as_unit(&message, pinned).await {
            Ok(reply) => reply,
            Err(Unanswered::Undone(why)) => {
                tracing::warn!(
                    "{}krb5: what a KDC request changed was not committed \
                     ({why}), and nothing of it is kept; it is answered \
                     with an error instead of its reply.",
                    tag(codes::STS_KRB_0259)
                );
                let code = if why.permanent {
                    codes::STS_STORE_0183
                } else {
                    codes::STS_KRB_0259
                };
                self.plain(&message, Ask::NotCompleted(code)).await
            }
            Err(Unanswered::NotRun(why)) => {
                tracing::error!(
                    "{}krb5: a KDC request could not be run ({why}); it is \
                     answered KDC_ERR_SVC_UNAVAILABLE.",
                    tag(codes::STS_KRB_0204)
                );
                self.plain(&message, Ask::NotCompleted(codes::STS_KRB_0204))
                    .await
            }
        };
        if let Err(e) = gate.hold(before).await {
            tracing::error!(
                "{}krb5: a KDC request changed the store and the commit of \
                 that change failed ({}); it is answered \
                 KDC_ERR_SVC_UNAVAILABLE instead of its reply. The change is \
                 still in memory, and the store's own retry writes it once \
                 the store answers again.",
                tag(codes::STS_KRB_0259),
                e.why
            );
            reply = self
                .plain(&message, Ask::NotCompleted(codes::STS_KRB_0259))
                .await;
        }
        let most = self.shared.deps.settings.value_of("krb5.udpMaxReplyBytes");
        let most = usize::try_from(most.as_int()).unwrap_or(0);
        if via == Via::Udp && reply.bytes.len() > most {
            tracing::info!(
                "krb5: the reply is {} bytes, too big for UDP; answering \
                 KRB_ERR_RESPONSE_TOO_BIG so the client retries over TCP",
                reply.bytes.len()
            );
            reply = self.plain(&message, Ask::TooBig(reply.bytes.len())).await;
        }
        if via != Via::Proxy {
            self.record_refusal(&reply, via);
        }
        Ok(reply)
    }

    // One exchange is one unit of work, or a part of the request's that
    // brought it (`/KdcProxy`): a ticket is sent if everything that was
    // written for it is kept. A refusal keeps what it counted; one that is
    // KRB_ERR_GENERIC keeps nothing.
    async fn as_unit(
        self: &Arc<Self>,
        message: &Arc<Vec<u8>>,
        pinned: bool,
    ) -> Result<Reply, Unanswered> {
        let work = async {
            let (family, message) = (self.clone(), message.clone());
            let answered =
                on_pool(&self.shared.deps.threads.crypto, async move {
                    Box::pin(family.ask(&message, Ask::Answer { pinned })).await
                })
                .await;
            if answered.as_ref().is_ok_and(|r| r.refusal.is_some()) {
                unit::let_nobody_act();
            }
            match answered {
                Ok(reply) if reply.generic => Err(Ok(reply)),
                Ok(reply) => Ok(reply),
                Err(why) => Err(Err(Unanswered::NotRun(why))),
            }
        };
        let whole = |answer: &Result<_, _>| answer.is_ok();
        let units = &self.shared.deps.units;
        let part = unit::savepoint(work);
        match units.run("a KDC exchange", part, whole).await {
            Ended::Refused(_, why) => Err(Unanswered::Undone(why)),
            Ended::Committed(answer) | Ended::RolledBack(answer) => {
                answer.or_else(|kept_nothing| kept_nothing)
            }
        }
    }

    // An answer that needs no key: made where it stands.
    async fn plain(self: &Arc<Self>, message: &[u8], ask: Ask) -> Reply {
        self.ask(message, ask).await
    }

    // `recordRawRefusal()`.
    fn record_refusal(&self, reply: &Reply, via: Via) {
        let Some(refusal) = &reply.refusal else {
            return;
        };
        let transport = if via == Via::Udp { "UDP" } else { "TCP" };
        audit_failure(
            &self.shared.deps.audit,
            refusal.code,
            &json!({
                "actor": refusal.actor, "target": refusal.target,
                "summary": format!(
                    "the KDC refused a request over {transport} with {}",
                    refusal.krb_error
                ),
            }),
        );
    }

    fn domain_of(&self, id: &str) -> String {
        self.shared
            .deps
            .registry
            .get(id)
            .map(|r| self.shared.deps.registry.domain_of(&r))
            .unwrap_or_default()
    }

    // The principals of the ambient realm, for one request.
    fn database(
        self: &Arc<Self>,
        ctx: &Arc<Context>,
        mode: &KdcRules,
    ) -> Asked {
        Asked {
            family: self.clone(),
            realm: self.accounts(ctx, mode),
        }
    }

    // The accounts of a realm, over the enctypes `mode` permits.
    fn accounts(&self, ctx: &Arc<Context>, mode: &KdcRules) -> RealmPrincipals {
        let p = &self.shared.deps;
        RealmPrincipals {
            all: self.principals.clone(),
            keys: self.keys.clone(),
            offered: ctx
                .kerberos
                .etypes
                .iter()
                .copied()
                .filter(|etype| mode.permits_etype(*etype))
                .collect(),
            auto_creates: p.mode.auto_creates(),
            unknown: p
                .settings
                .value_of("krb5.unknownUsers")
                .as_list()
                .iter()
                .map(|n| n.trim().to_lowercase())
                .collect(),
            ctx: ctx.clone(),
        }
    }

    // One KDC over the ambient realm's ports, asked once.
    async fn ask(self: &Arc<Self>, message: &[u8], ask: Ask) -> Reply {
        let id = ambient::current_id();
        let ctx = match ask {
            Ask::Answer { .. } | Ask::Look(_) => self.prepare(&id).await,
            _ => self.principals.contexts.of(&id),
        };
        let p = &self.shared.deps;
        let settings = KdcConfig(p.settings.clone());
        let mode = KdcRules(p.mode.clone());
        let base = p
            .registry
            .get(&id)
            .map(|r| p.registry.base_dn_of(&r))
            .unwrap_or_default();
        // An answer that opens nothing needs no trust's keys and no krbtgt.
        let opens = matches!(ask, Ask::Answer { .. } | Ask::Look(_));
        let stored = StoredTrusts {
            directory: p.live.clone(),
            persistence: p.persistence.clone(),
            realm: id.clone(),
            base,
        };
        let records: &dyn TrustRecords =
            if opens { &stored } else { &NoTrusts };
        let trusts = Trusts::read(&id, records, &settings, &mode);
        let delegation = RealmDelegation {
            policies: self.policies.clone(),
            local: ctx.kerberos.realm.clone(),
        };
        let database = self.database(&ctx, &mode);
        let unavailable = if opens {
            database.krbtgt_problem()
        } else {
            String::new()
        };
        let codes = Codes(self.clone());
        let fast = Fast {
            realm: PreauthRealm {
                realm: &ctx.kerberos,
                settings: &settings,
                mode: &mode,
                clock: &WallClock,
                random: &SystemRandom,
                database: &database,
                claims: p.claims.as_ref(),
                threads: p.threads.crypto.as_ref(),
                krbtgt_unavailable: &unavailable,
            },
            codes: &codes,
        };
        let default_realm = self.principals.contexts.name_of(DEFAULT_ID);
        let own_domain = self.domain_of(&id);
        let kdc = Kdc {
            realm: &ctx.kerberos,
            default_realm: &default_realm,
            own_domain: &own_domain,
            settings: &settings,
            mode: &mode,
            verifies_credentials: p.mode.verifies_credentials(),
            password_alone: p.mode.issues_tickets_on_password_alone(),
            legacy_hashes: p.mode.allows_legacy_hashes(),
            clock: &WallClock,
            random: &SystemRandom,
            pause: &Wait,
            trusts: &trusts,
            delegation: sts_kdc::delegation::Delegation {
                policy: &delegation,
                trusts: &trusts,
                our_realm: &ctx.kerberos.realm,
            },
            database: &database,
            people: &database,
            policy: self.policies.as_ref(),
            failures: &self.failures,
            claims: &TicketRows(&p.oauth.custom),
            records: &database,
            preauth: Some(&fast),
            pkinit: None,
        };
        match ask {
            Ask::Answer { pinned } => kdc.handle_message(message, pinned).await,
            Ask::NotCompleted(code) => kdc.not_completed(message, code),
            Ask::TooBig(length) => kdc.too_big_for_udp(length),
            Ask::Look(look) => {
                look(&kdc);
                Reply {
                    bytes: Vec::new(),
                    refusal: None,
                    generic: false,
                }
            }
        }
    }

    /// `POST /KdcProxy` (MS-KKDCP), which under a realm's own path answers
    /// for that realm's names only, and `GET /authn/spnego`.
    #[tracing::instrument(level = "debug", skip_all)]
    fn router(self: &Arc<Self>) -> axum::Router {
        let (proxy, door) = (self.clone(), self.clone());
        axum::Router::new()
            .route(
                "/KdcProxy",
                axum::routing::post(move |body: Bytes| {
                    let family = proxy.clone();
                    async move { family.proxy(&body).await }
                }),
            )
            .route(
                spnego::PATH,
                axum::routing::get(move |request| {
                    door.clone().spnego_sign_in(request)
                }),
            )
    }

    async fn proxy(self: &Arc<Self>, body: &[u8]) -> Response {
        let message = match kkdcp::unwrap_proxy_message(body) {
            Ok(message) => message,
            Err(refusal) => {
                tracing::warn!("krb5: KdcProxy refused: {}", refusal.body());
                return said(
                    StatusCode::BAD_REQUEST,
                    refusal.body(),
                    refusal.code(),
                );
            }
        };
        let current = ambient::current();
        let pinned = (current.id != DEFAULT_ID).then_some(current);
        let peer = AuditLog::current_address();
        match self.exchange(message, Via::Proxy, peer, pinned).await {
            Ok(reply) => {
                let response = (
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, "application/kerberos")],
                    kkdcp::wrap_proxy_message(&reply.bytes),
                )
                    .into_response();
                match reply.refusal {
                    Some(refusal) => sts_http::mark(response, refusal.code),
                    None => response,
                }
            }
            Err(why) => {
                tracing::error!("krb5: KdcProxy failed: {why}");
                let body = if self.shared.deps.mode.hides_failure_detail() {
                    "the KDC could not answer.".to_string()
                } else {
                    format!("the KDC could not answer: {why}")
                };
                said(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    body,
                    codes::STS_KRB_0051,
                )
            }
        }
    }
}

impl Family for KerberosFamily {
    fn name(&self) -> &'static str {
        "kerberos"
    }

    fn routes(self: Arc<Self>) -> axum::Router {
        self.router()
    }

    fn jobs(self: Arc<Self>) -> Vec<JobSpec> {
        let mut jobs = self.rotation_jobs();
        jobs.push(self.grace_job());
        jobs
    }

    fn listeners(self: Arc<Self>) -> Vec<Arc<dyn FamilyListener>> {
        vec![Arc::new(sockets::Sockets(self))]
    }

    fn opened(&self, services: &Opened) {
        let held = (services.barrier.clone(), services.gate.clone());
        if self.opened.set(held).is_err() {
            tracing::debug!("krb5: the store was already opened.");
        }
        let lanes = Arc::new(person_keys::Lanes::start(&self.itself));
        if self.lanes.set(lanes).is_err() {
            tracing::debug!("krb5: the lanes were already started.");
        }
    }

    fn stop(&self) {
        let mut serving =
            self.serving.lock().unwrap_or_else(PoisonError::into_inner);
        for task in serving.drain(..) {
            task.abort();
        }
    }

    fn administers(&self, family: &str) -> bool {
        family == "kerberos"
    }

    fn admin(&self, asked: &AskedOperation<'_>) -> Option<Answered> {
        self.administer(asked)
    }

    fn application_page(&self, row: &Json) -> Option<(&'static str, Json)> {
        Some(("krb5Across", self.application_across(row)?))
    }
}

/// `krb5_trusts.acceptsRealm()` of the ambient realm: read from the live
/// directory at each question, so a trust made a moment before counts.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn accepts_realm(
    parts: &crate::admin_api::RegisterParts,
) -> crate::solo::AcceptsRealm {
    let (directory, persistence) =
        (parts.live.clone(), parts.persistence.clone());
    let registry = parts.registry.clone();
    let settings = KdcConfig(parts.settings.clone());
    let mode = KdcRules(parts.mode.clone());
    Arc::new(move |name| {
        let id = ambient::current_id();
        let Some(base) = registry.get(&id).map(|r| registry.base_dn_of(&r))
        else {
            return false;
        };
        let stored = StoredTrusts {
            directory: directory.clone(),
            persistence: persistence.clone(),
            realm: id.clone(),
            base,
        };
        Trusts::read(&id, &stored, &settings, &mode).accepts_realm(name)
    })
}

fn said(status: StatusCode, body: String, code: ErrorCode) -> Response {
    let response = (
        status,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        body,
    )
        .into_response();
    sts_http::mark(response, code)
}

/// What one KDC is asked.
enum Ask {
    Answer {
        pinned: bool,
    },
    NotCompleted(ErrorCode),
    TooBig(usize),
    /// Something other than a message: what it finds, it keeps itself, and
    /// the reply is empty.
    Look(Box<dyn FnOnce(&Kdc<'_>) + Send>),
}

/// Why an exchange has no reply of its own.
enum Unanswered {
    /// Its thread did not finish it.
    NotRun(String),
    /// What it changed could not be kept.
    Undone(unit::Refusal),
}

fn seed_service(view: &View, identifier: &str, fields: &[(&str, Json)]) {
    let Some(row) = view.apps.get(identifier) else {
        let mut all = serde_json::Map::new();
        all.insert("krb5ServicePrincipalName".into(), json!([identifier]));
        for (name, value) in fields {
            all.insert(name.to_string(), value.clone());
        }
        let made = view.apps.create_application(&json!({
            "identifier": identifier, "kind": "kerberos-service",
            "protocols": ["krb5"], "fields": all, "actor": FIXTURES,
        }));
        if made.answer["ok"] != true {
            tracing::warn!(
                "krb5: the fixture service {identifier} could not be given \
                 an entry: {}",
                made.answer["errors"]
            );
        }
        return;
    };
    for (name, value) in fields {
        let held = row["fields"].get(*name);
        if !sts_oauth::delegation_policy::values_of(held).is_empty() {
            continue;
        }
        let (mode, values) = match value {
            Json::Array(all) => ("add", all.clone()),
            one => ("set", vec![one.clone()]),
        };
        for value in values {
            view.apps.update_application(
                identifier,
                &json!({
                    "attribute": name, "mode": mode, "value": value,
                    "actor": FIXTURES,
                }),
            );
        }
    }
}

// What the other nodes stored has been read; an `Err` where it has not, and
// nothing may be decided from this process's copy.
async fn caught_up(
    persistence: &sts_store::persistence::Persistence,
) -> Result<(), String> {
    persistence
        .caught_up(sts_core::unit::time())
        .await
        .map_err(|behind| {
            format!("what other nodes stored has not been read: {behind:?}")
        })
}

/// No trust at all, for an answer that reads none.
struct NoTrusts;

impl TrustRecords for NoTrusts {
    fn stored(&self) -> Vec<StoredTrust> {
        Vec::new()
    }
    fn open(&self, _sealed: &str) -> Option<String> {
        None
    }
}

struct Woken(tokio::sync::Notify);

impl Wake for Woken {
    fn wake(self: Arc<Self>) {
        self.0.notify_one();
    }
}

/// Runs a future to its end on the crypto pool, one job each time it can go
/// on: a pool thread computes and is given back whenever the future waits.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) async fn on_pool<T: Send + 'static>(
    pool: &CryptoPool,
    work: impl Future<Output = T> + Send + 'static,
) -> Result<T, String> {
    let woken = Arc::new(Woken(tokio::sync::Notify::new()));
    let mut work = Box::pin(work);
    let runtime = tokio::runtime::Handle::current();
    loop {
        let waker = Waker::from(woken.clone());
        let runtime = runtime.clone();
        let turn = pool.run(move || {
            // What it waits for may be a timer.
            let _entered = runtime.enter();
            let state =
                work.as_mut().poll(&mut TaskContext::from_waker(&waker));
            (work, state)
        });
        let (rest, state) = turn.await.map_err(|e| format!("{e:?}"))?;
        if let Poll::Ready(done) = state {
            return Ok(done);
        }
        work = rest;
        woken.0.notified().await;
    }
}

/// The realm's claim rows for a ticket, and an application's.
struct TicketRows<'a>(&'a Issuing);

// `codecClaimsOf()`.
fn specs(claims: Vec<PacClaim>) -> Vec<ClaimSpec> {
    let spec = |claim: PacClaim| ClaimSpec {
        id: claim.id,
        r#type: match claim.kind.as_str() {
            "int64" => claim_type::INT64,
            "uint64" => claim_type::UINT64,
            "boolean" => claim_type::BOOLEAN,
            _ => claim_type::STRING,
        },
        values: claim
            .values
            .into_iter()
            .map(|value| match value {
                Json::Bool(on) => ClaimInput::Bool(on),
                Json::String(text) => ClaimInput::Text(text),
                other => ClaimInput::Text(other.to_string()),
            })
            .collect(),
    };
    claims.into_iter().map(spec).collect()
}

impl PacClaims for TicketRows<'_> {
    fn person(&self, username: &str) -> Result<Vec<ClaimSpec>, String> {
        Ok(specs(self.0.ask(|r| r.pac_claims(username))))
    }
    fn application(
        &self,
        spn: &str,
        username: &str,
    ) -> Result<Vec<ClaimSpec>, String> {
        let own = self.0.ask(|r| r.application_pac_claims(spn, username));
        Ok(specs(own))
    }
}

/// The principal database and the people of one realm, for one request.
struct Asked {
    family: Arc<KerberosFamily>,
    realm: RealmPrincipals,
}

fn unusable(state: PersonKeysState) -> Unusable {
    Unusable {
        error_code: state.code(),
        e_text: state.e_text().to_string(),
    }
}

impl Asked {
    // The one component of a name of this realm.
    fn person<'n>(&self, name: &'n [String], realm: &str) -> Option<&'n str> {
        let own = &self.realm.ctx.kerberos.realm;
        match name {
            [one] if !one.is_empty() && (realm.is_empty() || realm == own) => {
                Some(one)
            }
            _ => None,
        }
    }

    // `krbtgtUnavailableReason()`.
    fn krbtgt_problem(&self) -> String {
        let ctx = &self.realm.ctx;
        let realm = &ctx.kerberos.realm;
        let krbtgt = ["krbtgt".to_string(), realm.clone()];
        if !ctx.kerberos.active
            || ctx.krbtgt_from_password
            || self.realm.stored_service(&krbtgt, realm).is_some()
        {
            return String::new();
        }
        format!(
            "no usable random krbtgt key is stored for {realm} yet (product \
             mode keys krbtgt at random, on the directory entry \
             krbtgt/{realm}@{realm}; it is made at the first start, and a \
             record this service cannot open is replaced only by \"rotate \
             and invalidate\" at /admin/kerberos/principals), so this KDC \
             issues no ticket"
        )
    }
}

impl Database for Asked {
    fn find(&self, name: &[String], realm: &str) -> Option<Principal> {
        self.realm.find(name, realm)
    }

    fn lookup_user(
        &self,
        name: &[String],
        realm: &str,
    ) -> Result<Option<Principal>, Unusable> {
        if self.realm.ctx.kerberos.person_shaped(name, realm) {
            return self
                .realm
                .directory_user(&name[0])
                .map(Some)
                .map_err(unusable);
        }
        Ok(self.realm.user_in_database(name, realm))
    }

    fn find_or_create_service(
        &self,
        name: &[String],
        realm: &str,
    ) -> Option<Principal> {
        self.realm.service_in_database(name, realm)
    }

    fn certificate_person(
        &self,
        name: &[String],
        realm: &str,
    ) -> Option<Principal> {
        self.realm
            .ctx
            .kerberos
            .person_shaped(name, realm)
            .then(|| self.realm.certificate_user(&name[0]))
            .flatten()
    }

    fn person_disabled(&self, name: &[String], realm: &str) -> bool {
        let Some(name) =
            self.person(name, realm).filter(|name| is_person_name(name))
        else {
            return false;
        };
        let person = self.realm.keys.person(name).unwrap_or_default();
        if person.disabled {
            return true;
        }
        let status = &person.registration_status;
        if !status.is_empty() && status != "active" {
            let code = codes::STS_SREG_0014;
            tracing::info!(
                "{}krb5: {name} has a registration status that blocks \
                 authentication; refused as a revoked client.",
                tag(code)
            );
            self.family.shared.deps.audit.audit(&json!({
                "action": "authentication.refused", "actor": name,
                "errorCode": code.to_string(), "protocol": "Kerberos",
                "channel": "internal", "target": name,
                "summary": format!(
                    "a Kerberos request for {name} was refused: the \
                     registration status blocks authentication"
                ),
                "detail": { "door": "kerberos" },
            }));
            return true;
        }
        let credentials = &self.family.shared.deps.credentials;
        if credentials.service_account_refuses_door(name, "kerberos") {
            tracing::info!(
                "{}krb5: the service account {name} may not use Kerberos; \
                 refused as a revoked client.",
                tag(codes::STS_SVCACCT_0012)
            );
            return true;
        }
        false
    }

    fn second_factor(&self, name: &[String], realm: &str) -> SecondFactor {
        let Some(name) =
            self.person(name, realm).filter(|name| is_person_name(name))
        else {
            return SecondFactor::default();
        };
        let said = self
            .family
            .shared
            .deps
            .credentials
            .second_factor_demand(name);
        SecondFactor {
            needed: said["needed"] != false,
            holds: said["holds"] == true,
            by_user: said["byUser"] == true,
            totp: said["totp"] == true,
        }
    }

    fn outdated_key(&self, client: &Principal, etype: i64) -> Option<Unusable> {
        if !client.directory_keys || client.keyless {
            return None;
        }
        let name = self.person(&client.name, &client.realm)?;
        let family = &self.family;
        let had = client.iterations.get(&etype).copied();
        if !family.shared.deps.mode.refuses_outdated_kerberos_keys()
            || self.realm.ctx.kerberos.seeds_demo
            || !family.below_count(had, etype)
        {
            return None;
        }
        let grace = s2k_grace::state(
            &family.grace_of(&self.realm.ctx.kerberos.id),
            &KdcConfig(family.shared.deps.settings.clone()),
            sts_core::time::now_ms_f64() as i64,
        );
        if grace.started_at.is_empty() {
            return None;
        }
        if !grace.passed {
            tracing::debug!(
                "krb5: {name}'s key is below the iteration count and is used \
                 until {}",
                grace.ends_at
            );
            return None;
        }
        Some(Unusable {
            error_code: codes::STS_KRB_0268,
            e_text: format!(
                "your Kerberos key was made with fewer PBKDF2 iterations \
                 than this realm requires since {}. Sign in once on the web \
                 with your password, which makes a new key, then run kinit \
                 again",
                grace.ends_at.get(..10).unwrap_or("")
            ),
        })
    }

    fn password_reset_required(&self, username: &str) -> bool {
        self.family
            .shared
            .deps
            .credentials
            .password_reset_required(username)
    }

    fn long_term_key(
        &self,
        principal: &Principal,
        etype: i64,
        mode: &dyn KdcMode,
    ) -> Krb5Result<Vec<u8>> {
        let derive =
            || sts_kdc::principals::long_term_key(principal, etype, mode);
        // Only a key made from a password is worth keeping; the others are
        // on the principal, and a refused etype never reaches the cache.
        if principal.password.is_none()
            || principal.keys.contains_key(&etype)
            || !mode.permits_etype(etype)
        {
            return derive();
        }
        self.family.principals.derived_key(principal, etype, derive)
    }
}

impl People for Asked {
    fn named(
        &self,
        kind: NameKind,
        value: &str,
    ) -> Result<Option<Vec<String>>, String> {
        let register = &self.family.register;
        Ok(Some(match kind {
            NameKind::Username => self
                .realm
                .keys
                .person(value)
                .map(|p| p.username)
                .into_iter()
                .collect(),
            NameKind::Upn => {
                register.with(|v| v.people_with("userprincipalname", value))
            }
            NameKind::Mail => register.with(|v| v.people_with("mail", value)),
        }))
    }
}

impl KerberosFamily {
    // `recordRefusedAuthentication()`. The refusal's own row carries the
    // code; this one, about the person, has it in its detail only, so one
    // failure is counted once.
    fn record_refused(&self, info: &Json) {
        let presented = info["presented"].as_str().unwrap_or("");
        let who = sts_directory::funnel::identity_of(presented, &|_| None);
        if who.key.is_empty() {
            return;
        }
        let sub = self
            .keys
            .person(&who.key)
            .and_then(|p| p.entry_uuids.into_iter().next())
            .map(|uuid| format!("urn:uuid:{uuid}"))
            .unwrap_or_default();
        let method = info["method"].as_str().unwrap_or("");
        self.shared.deps.audit.audit(&json!({
            "action": "authentication.refused", "outcome": "refused",
            "actor": who.key, "actorForm": who.form,
            "protocol": "Kerberos v5", "channel": info["channel"],
            "target": "",
            "summary": format!(
                "{} was refused through Kerberos v5 ({method})", who.key
            ),
            "detail": {
                "method": method, "presented": who.form, "realm": who.realm,
                "sub": sub, "client_id": "", "application": "", "amr": "",
                "acr": "", "sessionId": "", "isClient": false,
                "note": info["note"], "code": info["code"],
            },
        }));
    }
}

impl KdcRecords for Asked {
    fn record(&self, event: KdcEvent) {
        let p = &self.family.shared.deps;
        match event {
            KdcEvent::Authentication {
                presented,
                method,
                application,
                note,
            } => p.records.record_authentication(
                &json!({
                    "presented": presented, "protocol": "Kerberos v5",
                    "method": method, "application": application,
                    "note": note, "address": AuditLog::current_address(),
                }),
                None,
            ),
            KdcEvent::RefusedAuthentication {
                presented,
                error,
                error_code,
            } => self.family.record_refused(&json!({
                "presented": presented, "note": error, "channel": "kerberos",
                "method": format!("KDC request refused with {error}"),
                "code": error_code.to_string(),
            })),
            KdcEvent::ServiceSeen {
                application,
                spn,
                user,
            } => {
                let fields = match spn {
                    Some(spn) => json!({ "krb5ServicePrincipalName": spn }),
                    None => json!({}),
                };
                let detail = json!({
                    "identifier": application, "kind": "kerberos-service",
                    "protocol": "Kerberos v5", "user": user,
                    "note": "a service ticket was issued for this principal",
                    "fields": fields,
                });
                self.family.register.with(|view| {
                    view.apps.seen(&detail);
                });
            }
            KdcEvent::SidFiltered { partner, filtered } => {
                let dropped: Vec<String> = filtered
                    .dropped_buffers
                    .iter()
                    .map(u32::to_string)
                    .collect();
                p.audit.audit(&json!({
                    "action": "krb5.trust.sid-filtered",
                    "protocol": "Kerberos", "channel": "kerberos",
                    "actor": filtered.principal, "target": partner,
                    "summary": filtered.summary(&partner),
                    "detail": {
                        "trust": partner, "trustRealm": ambient::current_id(),
                        "boundary": filtered.boundary.as_str(),
                        "principal": filtered.principal,
                        "removed": filtered.removed.join(" "),
                        "added": filtered.added.join(" "),
                        "droppedBuffers": dropped.join(" "),
                    },
                }));
            }
            // `recordTicket()`.
            KdcEvent::Ticket(ticket) => {
                let mut detail = json!({
                    "subject": ticket.client, "realm": ticket.realm,
                    "service": ticket.service, "etype": ticket.etype,
                    "expiresAt": ticket.expires_at,
                });
                if !ticket.claim_set.is_empty() {
                    detail["claimSet"] = json!(ticket.claim_set);
                    detail["username"] = json!(ticket.username);
                    detail["pacClaims"] = json!(ticket.pac_claims);
                }
                let kind = format!("Kerberos {}", ticket.kind);
                let key = p.artifacts.record(&kind, detail);
                tracing::info!(
                    "krb5: {} for {} to {} ({}), as {key}",
                    ticket.kind,
                    ticket.client,
                    ticket.service,
                    ticket.etype
                );
            }
            KdcEvent::Delegation(record) => {
                let act = match record.r#type {
                    ActKind::S4u2self => Act::Krb5S4u2self,
                    ActKind::S4u2proxyClassic => Act::Krb5S4u2proxyClassic,
                    ActKind::S4u2proxyRbcd => Act::Krb5S4u2proxyRbcd,
                    ActKind::Forwarded => Act::Krb5Forwarded,
                };
                if let Some(acts) = &p.oauth.tokens.acts {
                    acts.record(act, &json!(record));
                }
            }
            KdcEvent::Activity { username } => {
                p.records.note_activity(&username, "");
            }
        }
    }
}

/// The authenticator codes a person holds.
struct Codes(Arc<KerberosFamily>);

impl OtpCodes for Codes {
    fn holds(&self, username: &str) -> bool {
        self.0.shared.deps.credentials.totp_of(username).is_some()
    }

    fn spend<'a>(
        &'a self,
        username: &'a str,
        code: &'a str,
    ) -> KdcFuture<'a, CodeVerdict> {
        Box::pin(async move {
            let p = &self.0.shared.deps;
            // The step is taken in the counter that every node shares.
            match p
                .credentials
                .verify_totp_counted(username, &json!(code))
                .await
            {
                Ok(verdict) if verdict.ok() => CodeVerdict::Accepted,
                Ok(verdict) => match verdict.reason() {
                    "replay" => CodeVerdict::Replayed,
                    "store" => CodeVerdict::Unproved,
                    _ => CodeVerdict::Refused,
                },
                Err(e) => {
                    tracing::warn!(
                        "krb5: an authenticator code of {username} could not \
                         be checked: {e}"
                    );
                    CodeVerdict::Unproved
                }
            }
        })
    }
}

/// One realm's grace for keys of an old iteration count.
struct Grace {
    family: Arc<KerberosFamily>,
    ctx: Arc<Context>,
}
impl KerberosFamily {
    // `wantedIterations()`: the count a key made now gets. A cluster's
    // nodes must all read a raised count first, and this runtime does not
    // read their versions, so a cluster stays at the default.
    fn wanted(&self, etype: &Enctype) -> i64 {
        let usual = i64::from(etype.default_iterations);
        let set = self
            .shared
            .deps
            .settings
            .value_of("krb5.s2kIterations")
            .as_int();
        if set > 0 && !self.shared.deps.clustered {
            set
        } else {
            usual
        }
    }

    // `belowCount()`.
    fn below_count(&self, had: Option<i64>, etype: i64) -> bool {
        let Some(found) = Enctype::find(etype).filter(|e| e.rfc == "RFC 8009")
        else {
            return false;
        };
        let had = had.unwrap_or_else(|| i64::from(found.default_iterations));
        had < self.wanted(found)
    }

    /// `infoBelowCount()`: whether any key was derived below the count
    /// asked for. A hot path of the people's list, so it carries no span.
    fn info_below_count(&self, info: &Json) -> bool {
        let etypes = info["etypes"].as_array().into_iter().flatten();
        !info["kvno"].is_null()
            && etypes.filter_map(Json::as_i64).any(|etype| {
                let had = &info["iterations"][etype.to_string()];
                self.below_count(had.as_i64(), etype)
            })
    }
}

impl GraceRealm for Grace {
    fn id(&self) -> String {
        self.ctx.kerberos.id.clone()
    }
    fn product_kdc(&self) -> bool {
        self.ctx.kerberos.active && !self.ctx.kerberos.seeds_demo
    }
    fn durable(&self) -> bool {
        self.family.shared.deps.persistence.minted().is_some()
    }
    fn record(&self) -> Option<Json> {
        self.family.grace.in_realm(&self.id()).get(GRACE_RECORD)
    }
    fn write(&self, record: Json) -> Result<(), String> {
        self.family
            .grace
            .in_realm(&self.id())
            .set(GRACE_RECORD, record);
        Ok(())
    }
    fn catch_up(&self) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            caught_up(&self.family.shared.deps.persistence).await
        })
    }
    fn outdated(&self) -> Result<Vec<String>, String> {
        let infos = self.family.register.with(View::person_key_infos);
        Ok(infos
            .into_iter()
            .filter(|(_, info)| {
                self.family.info_below_count(&person_keys::info_of(info))
            })
            .map(|(name, _)| name)
            .collect())
    }
}

/// The KDC as the delegation page's Kerberos policy asks it.
impl crate::family_delegation::Kdc for KerberosFamily {
    fn realm(&self) -> String {
        self.principals
            .realm(&ambient::current_id())
            .kerberos
            .realm
            .clone()
    }

    fn service_of(&self, principal: &str, realm: &str) -> String {
        self.register.service_of(principal, realm).identifier
    }

    fn has(&self, name: &[String], realm: &str) -> bool {
        let ctx = self.principals.realm(&ambient::current_id());
        let mode = KdcRules(self.shared.deps.mode.clone());
        self.accounts(&ctx, &mode).find(name, realm).is_some()
    }
}
