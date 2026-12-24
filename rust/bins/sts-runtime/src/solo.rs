// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What the scheduler stands on in a service that is not clustered: one
//! process that leads at once, claims held in this process, this process's
//! clock, the audit log as log lines, and the run rows in a per-realm store
//! persisted as `scheduler.runs`.
//!
//! The clustered implementations — membership, leases with a fencing token,
//! claims in the store, the database's clock — are `sts-cluster`'s next
//! pieces, and replace these one for one.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock, PoisonError, Weak};

use sts_registers::applications::env::NoEffects as NoAppEffects;
use sts_registers::applications::{AppEffects, ApplicationRegistry};

use serde_json::Value as Json;
use sts_cluster::schedule::{compare_rows, BoxFuture};
use sts_cluster::scheduler::{
    Audit, Claim, ClaimRefused, Claims, Clock, Cluster, LeaseHandler, RunRows,
};
use sts_core::mode::Mode;
use sts_core::realm_store::RealmMap;
use sts_core::settings::Settings;

use crate::account_events::{Change, Signals};

/// A service of one process: the lease is granted at once, token 0.
pub struct SoloCluster {
    pub host: String,
}

impl Cluster for SoloCluster {
    fn enabled(&self) -> bool {
        false
    }
    fn node_id(&self) -> String {
        String::new()
    }
    fn node_name(&self) -> String {
        self.host.clone()
    }
    fn lead(&self, _lease: &str, handler: Arc<dyn LeaseHandler>) {
        handler.on_gain(0);
    }
    fn step_down(&self, _lease: &str) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async { Err("this service is not clustered".to_string()) })
    }
}

/// Claims held in this process, each until its time-to-live passes: for a
/// service with no database, which is one process
/// (`cluster_claims.js`'s `memory`).
#[derive(Default)]
pub struct LocalClaims {
    // realm: every row runs out by itself.
    held: Mutex<HashMap<String, f64>>,
}

impl Claims for LocalClaims {
    fn claim(
        &self,
        scope: &str,
        value: &str,
        realm: &str,
        ttl_ms: f64,
    ) -> BoxFuture<'_, Result<Claim, ClaimRefused>> {
        let now = sts_core::time::now_ms_f64();
        let key = format!("{}|{}|{}", scope, realm, value);
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        held.retain(|_, until| *until > now);
        let answer = if held.contains_key(&key) {
            Err(ClaimRefused::Held)
        } else {
            held.insert(key.clone(), now + ttl_ms);
            sts_core::unit::won(scope);
            Ok(Claim {
                claimed_at: now,
                handle: Json::String(key),
            })
        };
        Box::pin(async move { answer })
    }

    fn release(&self, handle: &Json) -> BoxFuture<'_, ()> {
        if let Some(key) = handle.as_str() {
            self.held
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(key);
        }
        Box::pin(async {})
    }

    fn is_claimed(
        &self,
        scope: &str,
        value: &str,
        realm: &str,
    ) -> BoxFuture<'_, Result<bool, String>> {
        let key = format!("{}|{}|{}", scope, realm, value);
        let held = self
            .held
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&key)
            .is_some_and(|until| *until > sts_core::time::now_ms_f64());
        Box::pin(async move { Ok(held) })
    }
}

/// This process's clock, which is also the "database's" without one.
pub struct LocalClock;

impl Clock for LocalClock {
    fn now(&self) -> f64 {
        sts_core::time::now_ms_f64()
    }
    fn db_now(&self) -> BoxFuture<'_, Result<f64, String>> {
        Box::pin(async { Ok(sts_core::time::now_ms_f64()) })
    }
}

/// The scheduler's rows (`scheduler.run`, `scheduler.step-down`), into
/// the audit log (`common/audit.js`).
pub struct LogAudit(pub Arc<sts_audit::AuditLog>);

impl Audit for LogAudit {
    fn record(&self, event: Json) {
        self.0.audit(&event);
    }
}

/// The run rows: a per-realm store, merged by rank as Node's is.
pub struct RunStore {
    pub rows: RealmMap<Json>,
}

impl RunRows for RunStore {
    fn get(&self, realm: &str, key: &str) -> Option<Json> {
        self.rows.in_realm(realm).get(key)
    }
    fn set(&self, realm: &str, key: &str, row: Json) {
        let view = self.rows.in_realm(realm);
        // The store's merge rule, applied to this process's own copy too.
        if let Some(held) = view.get(key) {
            if compare_rows(&row, &held).is_lt() {
                return;
            }
        }
        view.set(key, row);
    }
    fn rows(&self, realm: &str) -> Vec<Json> {
        self.rows
            .in_realm(realm)
            .entries()
            .into_iter()
            .map(|(_, v)| v)
            .collect()
    }
    fn delete(&self, realm: &str, key: &str) {
        self.rows.in_realm(realm).delete(key);
    }
}

/// Whether a scope would still be granted to an application.
pub type ScopeKept = Arc<dyn Fn(&str, &str) -> bool + Send + Sync>;
/// Whether a trust of the ambient realm accepts a Kerberos realm's tickets.
pub type AcceptsRealm = Arc<dyn Fn(&str) -> bool + Send + Sync>;

/// The application register's side effects (`AppEffects`): its audit rows
/// into the audit log, what changed to the account signals, every other
/// effect the not-yet-loaded families' answer (`NoEffects`).
///
/// An application removed takes the roles it owned, and itself off every
/// other one, once [`AuditedEffects::told`] says which register holds them.
/// Weak, because the application register holds this and that one it.
pub struct AuditedEffects {
    audit: Arc<sts_audit::AuditLog>,
    trust: Arc<sts_trust::door::Door>,
    settings: Arc<Settings>,
    mode: Arc<Mode>,
    signals: Signals,
    /// `scope_policy.judge()` over the same register, which is made after
    /// it. Left empty by a register no act of which removes a scope.
    pub kept: OnceLock<ScopeKept>,
    /// `krb5_trusts.acceptsRealm()`, for the register the console writes.
    /// Left empty by the others, where it accepts none.
    pub kerberos: OnceLock<AcceptsRealm>,
    gnap: crate::family_gnap::Seam,
    /// The register these are the effects of: what it holds may not have
    /// reached another copy of the directory yet.
    register: OnceLock<Weak<ApplicationRegistry>>,
    gone: OnceLock<ApplicationGone>,
}

type ApplicationGone = Box<dyn Fn(&str, &str) + Send + Sync>;

impl AuditedEffects {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(
        audit: Arc<sts_audit::AuditLog>,
        trust: Arc<sts_trust::door::Door>,
        settings: Arc<Settings>,
        mode: Arc<Mode>,
        signals: Signals,
        gnap: crate::family_gnap::Seam,
    ) -> Arc<AuditedEffects> {
        Arc::new(AuditedEffects {
            audit,
            trust,
            settings,
            mode,
            signals,
            kept: OnceLock::new(),
            kerberos: OnceLock::new(),
            gnap,
            register: OnceLock::new(),
            gone: OnceLock::new(),
        })
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub fn of(&self, register: &Arc<ApplicationRegistry>) {
        if self.register.set(Arc::downgrade(register)).is_err() {
            tracing::debug!("applications: these effects have a register.");
        }
    }

    /// Names the registers an application removed is taken out of, once, and
    /// the directory whose remote points may be bound to it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn told(
        &self,
        registers: &sts_registers::cascade::Registers,
        dir: &Arc<crate::admin_api::LiveDir>,
    ) {
        let dir = Arc::downgrade(dir);
        let roles = Arc::downgrade(&registers.roles);
        let applications = Arc::downgrade(&registers.applications);
        let audit = registers.audit.clone();
        let forgetters = registers.forgetters.clone();
        let filled = self.gone.set(Box::new(move |identifier, via| {
            let (Some(roles), Some(applications)) =
                (roles.upgrade(), applications.upgrade())
            else {
                return;
            };
            sts_registers::cascade::Registers {
                roles,
                applications,
                audit: audit.clone(),
                forgetters: forgetters.clone(),
            }
            .application_gone(identifier, via);
            if let Some(dir) = dir.upgrade() {
                let audit = audit.as_ref();
                crate::pep_ports::application_gone(
                    &dir, audit, identifier, via,
                );
            }
        }));
        if filled.is_err() {
            tracing::debug!("the registers were named already");
        }
    }
}

impl AppEffects for AuditedEffects {
    fn audit(&self, row: &Json) {
        self.audit.audit(row);
    }
    fn failure(&self, code: sts_core::errors::ErrorCode, row: &Json) {
        self.audit.failure(code.as_str(), row);
    }
    fn credential_changed(&self, notice: &Json) {
        self.signals.say(Change::Credential(notice.clone()));
    }
    fn certificate_changed(&self, notice: &Json) {
        self.signals.say(Change::Certificate(notice.clone()));
    }
    fn application_removed(&self, identifier: &str, dn: &str, via: &str) {
        if let Some(gone) = self.gone.get() {
            gone(identifier, via);
        }
        self.signals.say(Change::ApplicationRemoved {
            identifier: identifier.to_string(),
            dn: dn.to_string(),
            via: via.to_string(),
        });
    }
    fn end_gnap_grants(&self, id: &str, changed: bool, how: &Json) -> i64 {
        let register = self.register.get().and_then(Weak::upgrade);
        let entry = register.and_then(|r| r.get(id));
        self.gnap
            .end_for_application(id, changed.then_some(entry), how)
    }
    fn claims_fan_out(&self, id: &str, a: &str, removed: &str, aud: &str) {
        self.signals.say(Change::ScopeRemoved {
            identifier: id.to_string(),
            attribute: a.to_string(),
            scope: removed.to_string(),
            audience: aud.to_string(),
        });
    }
    fn scope_kept(&self, scope: &str, identifier: &str) -> bool {
        match self.kept.get() {
            Some(kept) => kept(scope, identifier),
            None => NoAppEffects.scope_kept(scope, identifier),
        }
    }
    fn certificate_registration_problem(
        &self,
        usage: &str,
        der: &[u8],
    ) -> Option<(String, sts_core::errors::ErrorCode)> {
        // `certificateTrust.registrationProblem()`, in the ambient realm.
        let cert = sts_trust::material::Cert::Der(der.to_vec());
        let ask = sts_trust::checks::Ask::default();
        let found = self.trust.registration_problem(usage, &cert, &ask)?;
        Some((found.why, found.code))
    }
    fn xml_rsa_floor_problem(&self, der: &[u8]) -> Option<String> {
        let policy = crate::saml::xml_policy(&self.settings, &self.mode);
        sts_crypto::xmldsig::rsa_floor_registration_problem(der, &policy)
    }
    fn dial_problem(&self, url: &str) -> String {
        sts_trust::outbound::policy::federation_url_problem(
            &self.settings,
            &self.mode,
            url,
        )
    }
    fn ssf_event_known(&self, uri: &str) -> bool {
        sts_ssf::events::by_uri(uri).is_some()
    }
    fn kerberos_accepts_realm(&self, realm: &str) -> bool {
        match self.kerberos.get() {
            Some(accepts) => accepts(realm),
            None => NoAppEffects.kerberos_accepts_realm(realm),
        }
    }
}

/// What the other processes contributed to the audit ring, as the minted
/// store's fan-in holds it (`persistence_replication`); nothing where
/// minted state is not persisted.
pub struct StoreContributions(
    pub std::sync::Weak<sts_store::persistence::Persistence>,
);

impl sts_audit::store::Contributions for StoreContributions {
    fn segmented_rows(&self, handle: &str) -> Vec<Vec<Json>> {
        self.0
            .upgrade()
            .and_then(|p| p.minted())
            .map(|m| m.fan_in().remote_segmented_rows(handle, None))
            .unwrap_or_default()
    }
    fn rows(&self, handle: &str) -> Vec<Json> {
        self.0
            .upgrade()
            .and_then(|p| p.minted())
            .map(|m| m.fan_in().remote_rows(handle, None, ""))
            .unwrap_or_default()
    }
}
