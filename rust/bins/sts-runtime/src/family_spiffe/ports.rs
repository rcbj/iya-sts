// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT `sts-spiffe` ASKS OF THE SERVICE, answered from what the runtime
//! holds: settings, mode, clock, randomness, the realms and the audit log.
//! The authorities' rows are in [`super::stores`] and the registry's
//! entries in [`super::directory`].
//!
//! **WHAT HAS NOTHING BEHIND IT YET REFUSES** ([`NotHere`]): certificate
//! trust (the realm's truststores), the outbound HTTP door and the
//! deployment's files. A node attestor that needs one of them refuses its
//! caller; none of them ever answers that something is trusted.

use std::sync::Arc;

use async_trait::async_trait;
use serde_json::{json, Value as Json};
use sts_audit::AuditLog;
use sts_core::realm;
use sts_core::realm_lifecycle::RealmLifecycle;
use sts_core::settings::SettingValue;
use sts_spiffe::attest::join_token::{Claim, ClaimHandle, OneTimeValues};
use sts_spiffe::authority::bundle::FederationTrust;
use sts_spiffe::authority::{AuthorityObserver, Realms, Rotation};
use sts_spiffe::ports::{
    Clock, Deployment, Mode, Outbound, OutboundAnswer, OutboundAsk, PathAsk,
    Random, Settings, SshAuthorities, Trust,
};
use sts_spiffe::registry::{AuditNote, EntryRemoved, RegistryObserver};

/// `config.value(key)` as the JSON Node's callers see.
// A hot path, every reader's one-line helper: no span.
pub fn json_of(value: SettingValue) -> Json {
    match value {
        SettingValue::Text(t) => json!(t),
        SettingValue::Int(n) => json!(n),
        SettingValue::Bool(b) => json!(b),
        SettingValue::List(l) => json!(l),
    }
}

/// The realm an id names, the default one for '' and for one that is gone.
// A hot path, every realm-scoped read: no span.
pub fn realm_named(
    lifecycle: &RealmLifecycle,
    id: &str,
) -> Arc<sts_core::realm::Realm> {
    let registry = lifecycle.registry();
    registry
        .get(sts_core::realm_store::partition_id(id))
        .unwrap_or_else(|| registry.default_realm())
}

/// `sts-spiffe`'s name for the ambient realm: '' for the default one.
// A hot path, every call's first line: no span.
pub fn ambient() -> String {
    let id = realm::current_id();
    if id == realm::DEFAULT_ID {
        String::new()
    } else {
        id
    }
}

/// The settings, the mode, the clock and the random source, each answering
/// for the realm the call is in.
pub struct Service {
    pub settings: Arc<sts_core::settings::Settings>,
    pub mode: Arc<sts_core::mode::Mode>,
}

impl Settings for Service {
    fn value(&self, key: &str) -> Json {
        json_of(self.settings.value_of(key))
    }
}

impl Mode for Service {
    fn registers_unidentifying_entries(&self) -> bool {
        self.mode
            .predicate("registersUnidentifyingEntries")
            .unwrap_or(false)
    }
    fn seeds_demo_data(&self) -> bool {
        self.mode.predicate("seedsDemoData").unwrap_or(false)
    }
}

impl Clock for Service {
    fn now_ms(&self) -> i64 {
        chrono::Utc::now().timestamp_millis()
    }
}

impl Random for Service {
    fn bytes(&self, n: usize) -> Result<Vec<u8>, String> {
        sts_crypto::random::random_bytes(n).map_err(|e| e.to_string())
    }
    fn string(&self, alphabet: &str, length: usize) -> Result<String, String> {
        sts_crypto::random::random_string(alphabet, length)
            .map_err(|e| e.to_string())
    }
}

/// The trust realms, the default one named ''.
pub struct RealmPorts {
    pub settings: Arc<sts_core::settings::Settings>,
    pub lifecycle: Arc<RealmLifecycle>,
}

impl Realms for RealmPorts {
    fn others(&self) -> Vec<String> {
        let all = self.lifecycle.registry().list();
        all.iter()
            .filter(|r| !r.is_default())
            .map(|r| r.id.clone())
            .collect()
    }
    fn value(&self, id: &str, key: &str) -> Json {
        realm::run_sync(realm_named(&self.lifecycle, id), || {
            json_of(self.settings.value_of(key))
        })
    }
    fn retiring(&self, id: &str) -> Option<String> {
        self.lifecycle.retiring_refusal(id).map(|(_, why)| why)
    }
}

/// `cluster_claims.js` as SPIFFE spends a value once.
pub struct ClaimPorts(pub Arc<dyn sts_cluster::scheduler::Claims>);

#[async_trait]
impl OneTimeValues for ClaimPorts {
    async fn claim(&self, scope: &str, value: &str, ttl_ms: i64) -> Claim {
        use sts_cluster::scheduler::ClaimRefused;
        let realm = realm::current_id();
        match self.0.claim(scope, value, &realm, ttl_ms as f64).await {
            Ok(taken) => Claim::Taken(ClaimHandle(taken.handle.to_string())),
            Err(ClaimRefused::Held) => Claim::Used,
            Err(ClaimRefused::Store(why)) => Claim::Unavailable(why),
        }
    }
    async fn release(&self, handle: &ClaimHandle) {
        match serde_json::from_str::<Json>(&handle.0) {
            Ok(handle) => self.0.release(&handle).await,
            Err(e) => {
                tracing::debug!("spiffe: a claim's handle is not one: {e}");
            }
        }
    }
}

/// Who hears what the registry and the authority did: the audit log. The
/// security events (`account_signals.credentialChanged()`,
/// `service_signals.keyChanged()`) and the credential statistics have no
/// port in this runtime yet, so nothing is sent; an issue or a refusal
/// never depends on them, in Node either.
pub struct Observer {
    pub audit: Arc<AuditLog>,
}

impl RegistryObserver for Observer {
    fn audit(&self, note: AuditNote) {
        self.audit.audit(&json!({
            "action": note.action, "actor": note.actor,
            "protocol": "SPIFFE", "channel": note.channel,
            "target": note.target, "summary": note.summary,
            "detail": note.detail,
        }));
    }
    fn credential_status(&self, id: &str, status: &str, _reason: &str) {
        tracing::debug!("spiffe: {id} is {status}; no statistics hold it.");
    }
    fn entry_removed(&self, removed: EntryRemoved) -> Result<(), String> {
        tracing::debug!(
            "spiffe: the {} of {} is sent to nobody: no Shared Signals \
             transmitter is in this runtime.",
            removed.change_type,
            removed.workload
        );
        Ok(())
    }
}

impl AuthorityObserver for Observer {
    fn rotated(&self, rotation: &Rotation) {
        tracing::debug!(
            "spiffe: the {} of {} went from {} to {}; no Shared Signals \
             transmitter is in this runtime to say so.",
            rotation.unit,
            rotation.trust_domain,
            rotation.from,
            rotation.to
        );
    }
    fn federation_changed(&self, realm: &str) {
        // A listener reads the federated authorities when it is asked for a
        // context (`listeners.rs`), so nothing is told here.
        tracing::debug!("spiffe: the federated bundles of \"{realm}\" changed");
    }
}

/// The parts of the service that are not in this runtime, each refusing.
pub struct NotHere;

const NO_TRUST: &str = "certificate trust for SPIFFE attestation is not in \
                        this runtime yet, so nothing is trusted";
const NO_OUTBOUND: &str =
    "this runtime sends no outbound request for SPIFFE yet";

#[async_trait]
impl Trust for NotHere {
    fn configured_pems(&self, _use_case: &str) -> Vec<String> {
        Vec::new()
    }
    fn anchors_available(&self, _configured: usize) -> bool {
        false
    }
    async fn path(
        &self,
        _leaf: &[u8],
        _intermediates: &[Vec<u8>],
        _anchors: &[Vec<u8>],
        _ask: PathAsk,
    ) -> Result<Vec<Vec<u8>>, String> {
        Err(NO_TRUST.into())
    }
    fn ssh_authorities(&self) -> SshAuthorities {
        SshAuthorities::default()
    }
    fn bundle_anchors(&self) -> Result<Vec<Vec<u8>>, String> {
        Err(NO_TRUST.into())
    }
    fn aws_iid_certificate(
        &self,
        _region: &str,
        _rsa2048: bool,
    ) -> Result<Option<Vec<u8>>, String> {
        Err(NO_TRUST.into())
    }
    fn azure_imds_roots(&self) -> Vec<Vec<u8>> {
        Vec::new()
    }
}

#[async_trait]
impl Outbound for NotHere {
    async fn request(
        &self,
        _url: &str,
        _ask: OutboundAsk,
    ) -> Result<OutboundAnswer, String> {
        Err(NO_OUTBOUND.into())
    }
    async fn http_challenge(
        &self,
        _host: &str,
        _port: u16,
        _path: &str,
    ) -> Result<Vec<u8>, String> {
        Err(NO_OUTBOUND.into())
    }
    async fn lookup(&self, _host: &str) -> Result<Vec<String>, String> {
        Err(NO_OUTBOUND.into())
    }
}

impl Deployment for NotHere {
    fn env(&self, _name: &str) -> String {
        String::new()
    }
    fn read_named_file(&self, _path: &str) -> Result<String, String> {
        Err("this runtime reads no file a SPIFFE setting names yet".into())
    }
    fn assigned_ca(&self, _use_case: &str) -> Option<String> {
        None
    }
}

/// `truststores.trustsSpiffeDomain()` and the field rules of a federated
/// authority: the truststore assignments are not readable here, and a realm
/// may have narrowed whom it trusts, so NO foreign trust domain is trusted.
impl FederationTrust for NotHere {
    fn trusts(&self, _realm: &str, _trust_domain: &str) -> bool {
        false
    }
    fn authority_problem(&self, _realm: &str, _x5c: &Json) -> Option<String> {
        Some(NO_TRUST.into())
    }
}
