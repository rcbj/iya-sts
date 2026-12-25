// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! RISK IN THE RUNTIME: `sts-risk` over this process's store, settings,
//! audit log and one way out. A shared service rather than a protocol
//! family, as [`crate::trust::Trust`] is: the sign-in service asks it about
//! authenticators, so it is built before every family.
//!
//! It decides nothing. What it answers is a fact for whoever decides.

use std::sync::{Arc, OnceLock, Weak};
use std::time::Duration;

use axum::http::Method;
use serde_json::{json, Value as Json};
use sts_cluster::scheduler::{By, Scheduler};
use sts_core::mode::Mode;
use sts_core::realm::{self, RealmRegistry};
use sts_core::realm_lifecycle::RealmLifecycle;
use sts_core::realm_store::{RealmMap, StoreHandles, StoreSpec};
use sts_core::settings::Settings;
use sts_risk::catalogue::Download;
use sts_risk::datasets::Datasets;
use sts_risk::engine::{Engine, Facts};
use sts_risk::failures::{FailurePorts, Failures};
use sts_risk::ports::{
    AccessReview, DatasetPorts, MdsVerdict, PersonMail, PortFuture,
};
use sts_risk::quota::Quota;
use sts_risk::store::RiskStore;
use sts_risk::upload::Uploads;
use sts_store::persistence::Persistence;
use sts_store::risk::RiskChanges;
use sts_store::Driver;
use sts_trust::checks::Ask as TrustAsk;
use sts_trust::material::Cert;
use sts_trust::outbound::hosts::Exemption;
use sts_trust::outbound::policy::FEDERATION;
use sts_trust::revocation::{Options, Presented};

use crate::conditional_access::Conditional;
use crate::family::Shared;
use crate::mail::{MailChannel, SignInNotice};
use crate::outbound::{Ask, Effect};
use crate::threads::Threads;
use crate::trust::Trust;
use engine::Service;

mod android;
mod authenticators;
mod engine;
pub(crate) mod install;
mod jobs;
mod sign_in;

/// What it is built over.
pub(crate) struct Parts {
    pub settings: Arc<Settings>,
    pub mode: Arc<Mode>,
    pub registry: Arc<RealmRegistry>,
    pub lifecycle: Arc<RealmLifecycle>,
    pub handles: Arc<StoreHandles>,
    pub persistence: Arc<Persistence>,
    pub driver: Option<Arc<dyn Driver>>,
    /// The store's name (`persistence.mode`).
    pub store: &'static str,
    pub audit: Arc<sts_audit::AuditLog>,
    pub trust: Arc<Trust>,
    pub threads: Threads,
    pub caches: Arc<sts_cache::CacheRegistry>,
}

/// The service around the datasets.
struct Around {
    settings: Arc<Settings>,
    registry: Arc<RealmRegistry>,
    audit: Arc<sts_audit::AuditLog>,
    trust: Arc<Trust>,
    scheduler: OnceLock<Weak<Scheduler>>,
}

/// Risk, one for the process.
pub(crate) struct Risk {
    /// Its tables, and the totals other families spend in.
    pub store: Arc<RiskStore>,
    pub datasets: Arc<Datasets>,
    pub engine: Arc<Engine>,
    pub failures: Arc<Failures>,
    pub uploads: Arc<Uploads>,
    around: Arc<Around>,
    service: Arc<Service>,
    review: Arc<Review>,
    mail: Arc<ToPeople>,
    settings: Arc<Settings>,
    mode: Arc<Mode>,
    registry: Arc<RealmRegistry>,
    persistence: Arc<Persistence>,
    /// `devices.androidRecheck`: what the last recheck covered.
    rechecked: RealmMap<Json>,
    /// For a question asked on a thread that is not the runtime's.
    runtime: Option<tokio::runtime::Handle>,
}

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

// What a policy is told; null for nothing.
fn facts_json(facts: Option<&Facts>) -> Json {
    let said = facts.map(serde_json::to_value).transpose();
    said.unwrap_or_else(|e| {
        tracing::warn!("risk: facts that are no JSON: {e}");
        None
    })
    .unwrap_or(Json::Null)
}

impl DatasetPorts for Around {
    fn now_ms(&self) -> i64 {
        now_ms()
    }

    fn host(&self) -> String {
        machine_name()
    }

    fn realm_exists(&self, id: &str) -> bool {
        self.registry.get(id).is_some()
    }

    fn audit(&self, event: Json) {
        if self.audit.audit(&event).is_none() {
            tracing::debug!("risk: an audit row was not kept");
        }
    }

    // `federation_http.fetchPublished()`: every rule of the way out, the
    // host of the dataset's own setting being let through for itself.
    fn fetch<'a>(
        &'a self,
        what: &'static Download,
        url: &'a str,
        cap: u64,
    ) -> PortFuture<'a, Result<Vec<u8>, String>> {
        let wait = self
            .settings
            .value_of("federation.outboundTimeoutMs")
            .as_int()
            .max(1);
        let asked = Ask {
            family: &FEDERATION,
            effect: Effect::Asks,
            url,
            method: Method::GET,
            headers: vec![("accept", what.accept.to_string())],
            body: Vec::new(),
            agent: "risk-datasets",
            timeout: Duration::from_millis(wait.unsigned_abs()),
            cap: usize::try_from(cap).unwrap_or(usize::MAX),
            ca: Vec::new(),
            identity: None,
            exemption: Exemption {
                own_download: what.setting.to_string(),
                ..Exemption::default()
            },
            signed_artifact: false,
        };
        Box::pin(async move {
            // Boxed: what a dial awaits is too large to be part of a future.
            let got = Box::pin(self.trust.outbound.send(asked)).await;
            let got = got.map_err(|e| e.why)?;
            match got.status {
                200 => Ok(got.body.to_vec()),
                300..=399 => Err(format!(
                    "it answered {} redirecting to \"{}\", and a redirect \
                     is not followed",
                    got.status,
                    got.header("location")
                )),
                status => Err(format!("it answered {status}")),
            }
        })
    }

    fn verify_mds<'a>(
        &'a self,
        blob: &'a str,
        override_signature: bool,
    ) -> PortFuture<'a, MdsVerdict> {
        Box::pin(Box::pin(self.verdict_on(blob, override_signature)))
    }

    fn android_list_activated(&self, version: &str) {
        self.ask_for(
            android::RECHECK_JOB,
            &format!("the activation of the status list {version}"),
        );
    }
}

impl Around {
    // `requestRun()`: the scheduler's leader does it at its next tick.
    fn ask_for(&self, job: &str, why: &str) {
        let Some(scheduler) = self.scheduler.get().and_then(Weak::upgrade)
        else {
            return;
        };
        let by = By {
            actor: "system",
            via: why,
            channel: "internal",
        };
        let asked = scheduler.request_run(job, None, Json::Null, &by);
        if let Err(no) = asked {
            tracing::warn!("risk: {job} was not asked for: {}", no.why);
        }
    }

    // `fidoMdsRoots()`: the configured ones, else the root FIDO signs under.
    fn mds_anchors(&self) -> Result<Vec<Cert>, String> {
        let stores = &self.trust.truststores;
        let mut pems = stores
            .configured_pems("fido-mds", None)
            .map_err(|fault| fault.why)?;
        if pems.is_empty() {
            pems = stores
                .pems_of(None, "fido-mds-signer")
                .map_err(|fault| fault.why)??;
        }
        let held = sts_pki::foreign::certificate_bundle(&pems.join("\n")).0;
        Ok(held.iter().map(|e| Cert::from(e.der.as_slice())).collect())
    }

    async fn mds_path(
        &self,
        x5c: &[Vec<u8>],
        rfc_rsa_floor: bool,
    ) -> Result<Vec<Vec<u8>>, String> {
        let (leaf, rest) = x5c.split_first().ok_or("it has no chain")?;
        let anchors = self.mds_anchors()?;
        let ask = TrustAsk {
            site_asks_revocation: true,
            rfc_rsa_floor,
            ..TrustAsk::default()
        };
        let door = &self.trust.door;
        if !door
            .anchors_available("fido-mds", &anchors, &ask)
            .map_err(|fault| fault.why)?
        {
            return Err(sts_pki::foreign::NO_FIDO_MDS_ANCHOR.to_string());
        }
        let rest: Vec<Cert> =
            rest.iter().map(|der| Cert::from(der.as_slice())).collect();
        let found = door
            .path("fido-mds", &leaf.as_slice().into(), &rest, &anchors, &ask)
            .await
            .map_err(|fault| fault.why)?;
        if found.ok {
            return Ok(found.chain);
        }
        Err(format!(
            "the BLOB's signing chain does not verify: {}",
            found.reason
        ))
    }

    /// The first half of `importMds()`: the BLOB's signature to its anchor,
    /// then its chain's revocation, which only its status can waive.
    async fn verdict_on(&self, blob: &str, over: bool) -> MdsVerdict {
        let refused = |why: String| MdsVerdict {
            why,
            ..MdsVerdict::default()
        };
        let chain = match sts_pki::foreign::fido_mds_chain(blob) {
            Ok((_, chain)) => chain,
            Err(why) => return refused(why),
        };
        let floor = self.settings.value_of("risk.mdsAcceptRsa2048").as_bool();
        let path = self.mds_path(&chain, floor).await;
        let (anchored, text) = (path.clone(), blob.to_string());
        let mut checked = sts_pki::foreign::verify_fido_mds_signature(
            &text, path, floor, over,
        );
        if checked["ok"] != json!(true) {
            let why = checked["reason"].as_str().unwrap_or("").to_string();
            return refused(why);
        }
        let mut out = MdsVerdict {
            payload: Some(checked["payload"].take()),
            overridden: checked["overridden"]
                .as_str()
                .unwrap_or("")
                .to_string(),
            ..MdsVerdict::default()
        };
        if !out.overridden.is_empty() {
            out.revocation = "unchecked (signature overridden)".into();
            return out;
        }
        let Some((leaf, rest)) =
            anchored.ok().and_then(|c| Some((c.first()?.clone(), c)))
        else {
            return refused("the BLOB's signing chain is empty".into());
        };
        let asked = Presented {
            leaf,
            chain: rest.into_iter().skip(1).collect(),
            verified: true,
        };
        let options = Options {
            admit_chain_hosts: true,
            ..Options::default()
        };
        let revocation = self.trust.door.revocation();
        match Box::pin(revocation.verdict_for(&asked, &options)).await {
            Ok(said) => {
                out.revocation = said.status.as_str().to_string();
                out.revocation_refused = said.refused;
                out.revocation_policy = said.policy;
                out.revocation_why = said.why;
                out
            }
            Err(fault) => refused(format!(
                "the revocation of its signing chain could not be asked: {}",
                fault.why
            )),
        }
    }
}

/// `conditional_access.reevaluate()`, as the engine asks it. The service is
/// made after the engine and before anything is served.
struct Review {
    conditional: OnceLock<Weak<Conditional>>,
    service: Arc<Service>,
}

impl AccessReview for Review {
    fn reevaluate(&self, username: &str, reason: &str) -> Result<(), String> {
        let conditional = self.conditional.get().and_then(Weak::upgrade);
        let conditional =
            conditional.ok_or("conditional access is not there to ask")?;
        drop(self.service.deciding()?);
        let realm = realm::current_id();
        // It reads the directory and ends sessions: not for a thread that
        // serves others.
        tokio::task::block_in_place(|| {
            conditional.service.reevaluate(&realm, username, reason)
        })
        .map(|_ended| ())
        .map_err(|fault| fault.to_string())
    }
}

/// What a person is told by e-mail, through the channel, which is made
/// after the engine and before anything is served.
#[derive(Default)]
struct ToPeople(OnceLock<Weak<MailChannel>>);

impl ToPeople {
    fn tell(&self, username: &str, notice: SignInNotice) -> Result<(), String> {
        let channel = self.0.get().and_then(Weak::upgrade);
        let channel = channel.ok_or("there is no mail channel to ask")?;
        channel.tell_sign_in(username, notice);
        Ok(())
    }
}

impl PersonMail for ToPeople {
    fn sign_in_alert(
        &self,
        username: &str,
        alert: &sts_risk::engine::Alert,
    ) -> Result<(), String> {
        self.tell(username, SignInNotice::Unusual(alert.clone()))
    }
    fn tells_refusals(&self) -> bool {
        let channel = self.0.get().and_then(Weak::upgrade);
        channel.is_some_and(|channel| channel.tells_sign_ins())
    }
    fn refused_attempts(
        &self,
        name: &str,
        count: i64,
        minutes: i64,
    ) -> Result<(), String> {
        self.tell(name, SignInNotice::Refused { count, minutes })
    }
}

/// What another node changed.
struct Heard(Weak<Risk>);

impl RiskChanges for Heard {
    fn dataset_moved(&self, _realm: &str, _dataset: &str) {
        if let Some(risk) = self.0.upgrade() {
            risk.datasets.forget();
        }
    }
    fn standing_moved(&self, realm: &str, subject: &str) {
        if let Some(risk) = self.0.upgrade() {
            risk.engine.standing_moved(realm, subject);
        }
    }
}

/// This machine's name, as an acceptance records it.
#[tracing::instrument(level = "debug")]
pub(crate) fn machine_name() -> String {
    let set = std::env::var("HOSTNAME").ok().filter(|h| !h.is_empty());
    // Outside a container a shell may not have said it.
    set.unwrap_or_else(|| {
        let kernels = std::fs::read_to_string("/proc/sys/kernel/hostname");
        kernels.map_or(String::new(), |name| name.trim().to_string())
    })
}

impl Risk {
    /// Declares its store, so it is called before the store opens. Nothing
    /// is read and nothing is dialled.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn declare(parts: Parts) -> Arc<Risk> {
        let around = Arc::new(Around {
            settings: parts.settings.clone(),
            registry: parts.registry.clone(),
            audit: parts.audit.clone(),
            trust: parts.trust,
            scheduler: OnceLock::new(),
        });
        let store = Arc::new(RiskStore::new(parts.driver, parts.store));
        let datasets = Datasets::new(
            parts.settings.clone(),
            store.clone(),
            around.clone(),
            parts.threads.blocking.clone(),
            Some(&parts.caches),
        );
        let service = Arc::new(Service {
            registry: parts.registry.clone(),
            audit: parts.audit,
            persistence: parts.persistence.clone(),
            mode: parts.mode.clone(),
            shared: OnceLock::new(),
            around: around.clone(),
        });
        let review = Arc::new(Review {
            conditional: OnceLock::new(),
            service: service.clone(),
        });
        let mail = Arc::new(ToPeople::default());
        let engine = Engine::new(
            parts.settings.clone(),
            store.clone(),
            datasets.clone(),
            service.clone(),
            (Some(mail.clone()), Some(review.clone())),
            Some(&parts.caches),
        );
        let failures = Failures::new(
            parts.settings.clone(),
            store.clone(),
            datasets.clone(),
            service.clone(),
            Some(mail.clone()),
        );
        // Uploads in progress are counted in rows every node reads, under
        // the names every node gives them.
        let names = Arc::downgrade(&parts.persistence);
        let quota = Quota::new(
            parts.settings.clone(),
            store.clone(),
            Arc::new(move |scope: &str, key: &str| {
                names.upgrade().map_or_else(String::new, |p| {
                    p.shared_digest("cluster-counter", scope, key)
                })
            }),
        );
        let uploads = Arc::new(Uploads::new(
            parts.settings.clone(),
            datasets.clone(),
            quota,
        ));
        let (gone, held) = (store.clone(), engine.clone());
        parts.lifecycle.on_remove(Arc::new(move |realm: &str| {
            held.forget_realm(realm);
            gone.forget_realm(realm);
        }));
        let risk = Arc::new(Risk {
            store,
            datasets,
            engine,
            failures,
            uploads,
            around,
            service,
            review,
            mail,
            rechecked: RealmMap::new(
                &parts.lifecycle,
                &parts.handles,
                StoreSpec {
                    merge_row: Some(Arc::new(android::later_mark)),
                    ..StoreSpec::persisted("devices.androidRecheck")
                },
            ),
            settings: parts.settings,
            mode: parts.mode,
            registry: parts.registry,
            persistence: parts.persistence,
            runtime: tokio::runtime::Handle::try_current().ok(),
        });
        let heard = Arc::new(Heard(Arc::downgrade(&risk)));
        if !risk.persistence.hear_risk_changes(heard) {
            tracing::debug!("risk: the store's changes are heard already");
        }
        risk
    }

    /// The scheduler its jobs are on.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn scheduled_by(&self, scheduler: &Arc<Scheduler>) {
        if self
            .around
            .scheduler
            .set(Arc::downgrade(scheduler))
            .is_err()
        {
            tracing::debug!("risk: the scheduler was given already");
        }
    }

    /// What it acts through, once the families are declared.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn joined_to(&self, shared: &Arc<Shared>) {
        if self.service.shared.set(Arc::downgrade(shared)).is_err() {
            tracing::debug!("risk: it was joined already");
        }
    }

    // A hot path (every request that asks for a risk): no span.
    pub(crate) fn shared(&self) -> Option<Arc<Shared>> {
        self.service.shared()
    }

    /// An error where it was not given something as the runtime was built.
    /// Without it a person would seem to hold no device and no session, so
    /// the service does not start ([`crate::stack::Stack::start`]).
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn ready(&self) -> Result<(), String> {
        self.service
            .shared
            .get()
            .ok_or("risk has nothing to act through")?;
        self.review
            .conditional
            .get()
            .ok_or("nobody reviews a risk")?;
        self.mail.0.get().ok_or("nobody can be told of a sign-in")?;
        self.around.scheduler.get().ok_or("risk has no scheduler")?;
        Ok(())
    }

    /// `factsForIssuance()`: what an issuance policy is told of the person
    /// or the session a question is about, in the ambient realm.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn facts_for_issuance(&self, asked: &Json) -> Option<Json> {
        let facts = self.engine.facts_for_issuance(asked)?;
        Some(facts_json(Some(&facts))).filter(|facts| !facts.is_null())
    }

    /// Conditional access, told when a person's risk has moved.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn reviewed_by(&self, conditional: &Arc<Conditional>) {
        if self
            .review
            .conditional
            .set(Arc::downgrade(conditional))
            .is_err()
        {
            tracing::debug!("risk: conditional access was given already");
        }
    }

    /// The channel people are told through.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn mailed_by(&self, channel: &Arc<MailChannel>) {
        if self.mail.0.set(Arc::downgrade(channel)).is_err() {
            tracing::debug!("risk: the mail channel was given already");
        }
    }

    /// `standingOf()` of `ca_service.ts`: where a person of the ambient
    /// realm stands. An error is that it could not be read.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn standing_now(&self, name: &str) -> Result<Option<Json>, String> {
        let subject = FailurePorts::subject_of(&*self.service, name);
        let read = self.engine.standing_now(name, &subject);
        let read = self.settle(Box::pin(read))?;
        let facts = read.map_err(|no| no.why)?;
        let facts = facts.map(|facts| facts_json(Some(&facts)));
        Ok(facts.filter(|facts| !facts.is_null()))
    }

    /// Waits for an answer on a thread that may wait: a request's own work,
    /// or a thread that is not the runtime's.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn settle<T>(
        &self,
        work: impl std::future::Future<Output = T>,
    ) -> Result<T, String> {
        let here = tokio::runtime::Handle::try_current();
        let on = here.ok().or_else(|| self.runtime.clone());
        let on = on.ok_or("the service has no runtime to ask on")?;
        Ok(tokio::task::block_in_place(|| on.block_on(work)))
    }
}
