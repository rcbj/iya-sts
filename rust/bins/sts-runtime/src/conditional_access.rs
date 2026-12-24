// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! CONDITIONAL ACCESS IN THE RUNTIME (`conditional-access/ca_service.ts`,
//! #1396): `sts-pdp`'s service over the realm's own rows and registers.
//! There is ONE, which both issuance gates ask, the console's operations
//! change (`family_conditional_access.rs`), and Shared Signals tells what it
//! heard about a person.
//!
//! **THE ROWS ARE THE OPERATION'S** (`rust/UNITS_OF_WORK.md`): a decision
//! that is written down is written with what it decided. Two operations that
//! change one person's signals or one cap are both kept, by the merge two
//! nodes' copies have; making room in the history is nobody's part, so two
//! decisions that drop one old row do not refuse each other.
//!
//! The risk engine tells it that a person's risk has moved, and answers
//! where they stand; that it cannot answer is said, and a document decides
//! what a fact nobody could tell means.
//!
//! There is one cell, so a signal about somebody this realm does not hold
//! has no home to be sent to.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock, PoisonError, RwLock};

use chrono::{DateTime, Utc};
use serde_json::{json, Map, Value as Json};
use sts_audit::AuditLog;
use sts_authn::ports::People as _;
use sts_authn_api::wiring::DirectoryPorts;
use sts_core::realm::RealmRegistry;
use sts_core::realm_lifecycle::RealmLifecycle;
use sts_core::realm_store::{expiry_field, RealmMap, StoreHandles, StoreSpec};
use sts_core::unit;
use sts_logout::{Logout, TerminateOptions};
use sts_pdp::answer::Answer;
use sts_pdp::ca::facts::People;
use sts_pdp::ca::service::{CaService, Surroundings};
use sts_pdp::ca::store::{
    self as rows, merge_restrictions, merge_signals, Change,
};
use sts_pdp::issuance::{Condition, ConditionalAccess, Known};
use sts_pdp::ports::{Asked, Fault};

use crate::family_gate::{no_realm, within};
use crate::family_kerberos::policy::World;

/// `HISTORY_KEY_BYTES`.
const KEY_BYTES: usize = 12;

/// The four stores, under Node's handles.
struct Rows {
    policies: RealmMap<Json>,
    history: RealmMap<Json>,
    signals: RealmMap<Json>,
    restrictions: RealmMap<Json>,
    /// Outside a unit of work: a row is read and written with nobody
    /// between.
    one: Mutex<()>,
    /// And a set that is replaced is read whole.
    whole: RwLock<()>,
    /// The rows about a person or a session that an operation has written
    /// and not ended with. The sweep passes over them.
    written: Arc<Mutex<HashMap<Written, usize>>>,
}

impl Rows {
    fn declare(
        lifecycle: &Arc<RealmLifecycle>,
        handles: &Arc<StoreHandles>,
    ) -> Rows {
        let map = |spec| RealmMap::new(lifecycle, handles, spec);
        Rows {
            policies: map(StoreSpec::persisted(rows::POLICIES)),
            // Written once under a key of its own, and ended with it.
            history: map(StoreSpec {
                tombstone: true,
                expires_at: Some(expiry_field(Some("expiresAtMs"), 1.0)),
                ..StoreSpec::persisted(rows::HISTORY)
            }),
            signals: map(StoreSpec {
                merge_row: Some(Arc::new(|mine, theirs| {
                    merge_signals(Some(mine), Some(theirs))
                })),
                ..StoreSpec::persisted(rows::SIGNALS)
            }),
            restrictions: map(StoreSpec {
                merge_row: Some(Arc::new(|mine, theirs| {
                    merge_restrictions(Some(mine), Some(theirs))
                })),
                ..StoreSpec::persisted(rows::RESTRICTIONS)
            }),
            one: Mutex::new(()),
            whole: RwLock::new(()),
            written: Arc::default(),
        }
    }

    fn of(&self, store: &str) -> Asked<&RealmMap<Json>> {
        match store {
            rows::POLICIES => Ok(&self.policies),
            rows::HISTORY => Ok(&self.history),
            rows::SIGNALS => Ok(&self.signals),
            rows::RESTRICTIONS => Ok(&self.restrictions),
            other => Err(Fault(format!("there is no store \"{other}\""))),
        }
    }
}

/// A row's realm, store and key.
type Written = [String; 3];

/// One operation's mark at a row it writes.
struct Mark {
    all: Arc<Mutex<HashMap<Written, usize>>>,
    at: Written,
}

impl Drop for Mark {
    fn drop(&mut self) {
        let mut all = self.all.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = all.get_mut(&self.at) {
            *count -= 1;
            if *count == 0 {
                all.remove(&self.at);
            }
        }
    }
}

impl Rows {
    // Until the operation has ended; outside one the write is made by then.
    fn being_written(&self, at: [&str; 3]) {
        let at = at.map(str::to_string);
        let mut all =
            self.written.lock().unwrap_or_else(PoisonError::into_inner);
        *all.entry(at.clone()).or_default() += 1;
        drop(all);
        let all = self.written.clone();
        unit::hold(Mark { all, at });
    }

    fn is_being_written(&self, at: [&str; 3]) -> bool {
        let all = self.written.lock().unwrap_or_else(PoisonError::into_inner);
        all.contains_key(&at.map(str::to_string))
    }
}

impl rows::Rows for Rows {
    fn get(&self, realm: &str, store: &str, key: &str) -> Asked<Option<Json>> {
        Ok(self.of(store)?.in_realm(realm).get(key))
    }

    fn all(&self, realm: &str, store: &str) -> Asked<Vec<(String, Json)>> {
        let _whole = self.whole.read().unwrap_or_else(PoisonError::into_inner);
        Ok(self.of(store)?.in_realm(realm).entries())
    }

    fn count(&self, realm: &str, store: &str) -> Asked<usize> {
        Ok(self.of(store)?.in_realm(realm).len())
    }

    fn update(
        &self,
        realm: &str,
        store: &str,
        key: &str,
        change: &mut dyn FnMut(Option<&Json>) -> Change,
    ) -> Asked<()> {
        let view = self.of(store)?.in_realm(realm);
        let swept = matches!(store, rows::SIGNALS | rows::RESTRICTIONS);
        let _one = self.one.lock().unwrap_or_else(PoisonError::into_inner);
        match change(view.get(key).as_ref()) {
            Change::Keep => {}
            Change::Set(row) => {
                if swept {
                    self.being_written([realm, store, key]);
                }
                view.set(key, row);
            }
            // Housekeeping, which gives way to whoever is writing the row:
            // their operation is not refused because the old one went.
            Change::Delete if swept => {
                if !self.is_being_written([realm, store, key]) {
                    view.evict(key);
                }
            }
            Change::Delete => {
                view.delete(key);
            }
        }
        Ok(())
    }

    fn apply(
        &self,
        realm: &str,
        store: &str,
        changes: Vec<(String, Change)>,
    ) -> Asked<()> {
        let view = self.of(store)?.in_realm(realm);
        let _one = self.one.lock().unwrap_or_else(PoisonError::into_inner);
        let _whole = self.whole.write().unwrap_or_else(PoisonError::into_inner);
        for (key, change) in changes {
            match change {
                Change::Keep => {}
                Change::Set(row) => view.set(&key, row),
                // Room made, or a row past its time.
                Change::Delete if store == rows::HISTORY => {
                    view.evict(&key);
                }
                Change::Delete => {
                    view.delete(&key);
                }
            }
        }
        Ok(())
    }

    fn new_key(&self, _: &str) -> Asked<String> {
        let drawn = sts_crypto::random::random_bytes(KEY_BYTES);
        let drawn = drawn.map_err(|e| Fault(e.to_string()))?;
        Ok(sts_crypto::b64::encode(&drawn))
    }
}

/// The rest of the service, as conditional access asks it. A realm is made
/// the ambient one where it is not.
struct Around {
    world: Arc<World>,
    people: Arc<DirectoryPorts>,
    registry: Arc<RealmRegistry>,
    audit: Arc<AuditLog>,
    logout: Arc<OnceLock<Arc<Logout>>>,
}

impl Around {
    fn asked<R>(&self, realm: &str, f: impl FnOnce() -> R) -> Asked<R> {
        within(&self.registry, realm, f).ok_or_else(|| no_realm(realm))
    }
}

impl People for Around {
    fn uuid_of(&self, realm: &str, name: &str) -> Asked<Option<String>> {
        let subject =
            self.asked(realm, || self.people.subject_for_name(name))?;
        let uuid = subject.strip_prefix("urn:uuid:").unwrap_or("");
        Ok((!uuid.is_empty()).then(|| uuid.to_string()))
    }

    fn groups_of(&self, realm: &str, name: &str) -> Asked<Vec<String>> {
        self.asked(realm, || {
            self.world.register.with(|v| v.roles.groups_of(name))
        })
    }
}

impl Surroundings for Around {
    fn standing_risk(&self, realm: &str, name: &str) -> Asked<Option<Json>> {
        self.asked(realm, || self.world.risk.standing_now(name))?
            .map_err(Fault)
    }

    fn end_everything(&self, realm: &str, name: &str) -> Asked<bool> {
        let logout = self.logout.get().ok_or_else(|| {
            Fault("there is no sign-out in this process".to_string())
        })?;
        let options = TerminateOptions {
            by: "conditional access".to_string(),
            actor: "policy".to_string(),
            channel: "internal".to_string(),
            initiating_entity: "policy".to_string(),
            ..TerminateOptions::default()
        };
        let ended =
            self.asked(realm, || logout.terminate(name, &[], &options))?;
        ended.map(|_| true).map_err(|e| Fault(e.to_string()))
    }

    fn send_home(&self, _: &str, _: &str, kind: &str) {
        tracing::info!(
            "conditional access: a {kind} signal names nobody this realm \
             holds, and was not recorded."
        );
    }

    fn is_realm(&self, realm: &str) -> bool {
        self.registry.get(realm).is_some()
    }

    fn audit(&self, realm: &str, row: Map<String, Json>) {
        let row = Json::Object(row);
        if let Err(fault) = self.asked(realm, || self.audit.audit(&row)) {
            tracing::warn!(
                "conditional access: a row was not recorded: {fault}"
            );
        }
    }

    fn now(&self) -> DateTime<Utc> {
        Utc::now()
    }
}

/// What it is made over.
pub struct Parts<'a> {
    pub world: Arc<World>,
    pub people: Arc<DirectoryPorts>,
    pub registry: Arc<RealmRegistry>,
    pub audit: Arc<AuditLog>,
    pub lifecycle: &'a Arc<RealmLifecycle>,
    pub handles: &'a Arc<StoreHandles>,
    pub caches: &'a sts_cache::CacheRegistry,
}

/// Conditional access, as the runtime has it.
pub struct Conditional {
    pub service: CaService,
    logout: Arc<OnceLock<Arc<Logout>>>,
}

impl Conditional {
    /// Made before the store opens: its stores are declared here.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn declare(parts: Parts<'_>) -> Arc<Conditional> {
        let logout = Arc::new(OnceLock::new());
        let around = Around {
            world: parts.world.clone(),
            people: parts.people,
            registry: parts.registry,
            audit: parts.audit,
            logout: logout.clone(),
        };
        let service = CaService::new(
            parts.world.clone(),
            parts.world,
            Arc::new(around),
            Arc::new(Rows::declare(parts.lifecycle, parts.handles)),
            Some(parts.caches),
        );
        Arc::new(Conditional { service, logout })
    }

    /// Who ends what a person holds. The sign-out is made after the gates.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn ends_through(&self, logout: Arc<Logout>) {
        if self.logout.set(logout).is_err() {
            tracing::debug!("conditional access has a sign-out already.");
        }
    }
}

impl ConditionalAccess for Conditional {
    fn enabled(&self, realm: &str) -> Asked<bool> {
        self.service.enabled(realm)
    }

    /// The address of the request being answered is the question's where
    /// its caller did not say one.
    fn decide(
        &self,
        realm: &str,
        asked: &Json,
        answer: &Answer,
        known: &Known,
    ) -> Asked<Option<Condition>> {
        let mut asked = asked.clone();
        if asked.get("requestAddress").is_none() {
            asked["requestAddress"] = json!(AuditLog::current_address());
        }
        ConditionalAccess::decide(&self.service, realm, &asked, answer, known)
    }
}

/// The realm's documents are changed by one node at a time, so that what a
/// change is checked against is what it is made over: the most a realm may
/// hold is over the whole set, and no row of it says how many there are.
/// Held until the operation has ended, whichever way.
pub struct Turn {
    release: Option<Box<dyn FnOnce() + Send>>,
}

impl Turn {
    /// `release` gives the claim back, and may not wait.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(release: impl FnOnce() + Send + 'static) -> Turn {
        Turn {
            release: Some(Box::new(release)),
        }
    }

    /// Kept to the end of the operation; outside a unit of work it is over
    /// here.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn keep(self) {
        unit::hold(self);
    }

    /// Not given back: what was written is not stored yet, and the next to
    /// have the turn would decide without it. The claim runs out by itself.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn run_out(mut self) {
        self.release = None;
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        if let Some(release) = self.release.take() {
            release();
        }
    }
}
