// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Every TLS listener this process holds, and what is applied to them all
//! (`tls_server.js`'s `applyAnchors()` and `reapplyPolicy()`,
//! `tls/listeners.js`' `start()`, `renewDue()` and `status()`).
//!
//! ONE PROCESS HOLDS THEM ALL. Node's front process owned every socket and
//! its request workers owned none, which is why the truststore doors and the
//! listener certificate were pinned to it and why a re-issued certificate
//! was reconciled there and pushed to the workers over IPC
//! (`reconcileTheListener()`). The Rust runtime has no request workers: the
//! process that reconciles is the process that serves, so a re-issue or a
//! truststore change is [`Listeners::reapply`] and nothing travels.
//!
//! A change of TLS policy or client authentication is applied IN PLACE, at
//! the next handshake, and only to a listener whose policy moved; only what
//! a socket is made of (its port, its certificate files) would rebind.
//! [`Listeners::follow_settings`] does it for a setting, whichever node
//! wrote it; the truststore doors call [`Listeners::reapply`].

// Some of what is here is the seam a later phase calls
// (/admin-api/listeners); the binary does not call it yet.
#![allow(dead_code)]

use std::sync::{Arc, Mutex, PoisonError, RwLock};

use chrono::{DateTime, Duration, SecondsFormat, Utc};
use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::mode::Mode;
use sts_core::realm_store::SharedMap;
use sts_core::settings::{SettingValue, Settings};
use sts_pki::authority::{catalog::PROCESS_SCOPE, Authority};
use sts_pki::listener::{ListenerCertificate, ProcessBranch, Provenance};
use sts_tls::definitions::ListenerDefinition;
use sts_tls::policy::{
    policy_for, ListenerKind, ListenerPolicy, WeakHashChain,
};
use sts_tls::truststore::{listener_file_anchors, Truststore};

use crate::certificates::ListenerMaterial;
use crate::listener::{build_context, Applied, ListenerStatus, TlsListener};
use crate::trust::Trust;

/// One registered listener: how to read its policy and what it presents.
struct Entry {
    listener: Arc<TlsListener>,
    kind: ListenerKind,
    /// `None`: the service certificate. `Some`: its own.
    own: Option<Vec<ListenerCertificate>>,
}

/// What the listeners' certificates are issued by, and where this node
/// keeps their keys.
pub struct Issuer {
    pub authority: Arc<Authority>,
    pub keys: Arc<SharedMap<Json>>,
    pub node: String,
}

/// The process's TLS listeners.
pub struct Listeners {
    settings: Arc<Settings>,
    /// Only asked a predicate: the process's own Mode is the write gate.
    mode: Mode,
    pub material: RwLock<ListenerMaterial>,
    pub truststore: Arc<Truststore>,
    trust: Arc<Trust>,
    /// `None` where this process holds no certificate authority.
    issuer: Option<Issuer>,
    entries: Mutex<Vec<Entry>>,
    staples: std::sync::OnceLock<Arc<crate::stapling::Staples>>,
}

/// Whether a listener offers HTTP/2 (`http.http2`, or its own `http2`).
#[tracing::instrument(level = "debug", skip_all)]
pub fn http2_for(settings: &Settings, kind: &ListenerKind) -> bool {
    match sts_tls::policy::own_value(settings, kind, "http2") {
        Some(sts_tls::policy::Own::Bool(b)) => b,
        _ => settings.value_of("http.http2").as_bool(),
    }
}

/// `demoteWeakHashChain()`'s mode question and
/// `admit224BitClientSignature()`'s setting.
fn weak_hash_chain_of(mode: &Mode, settings: &Settings) -> WeakHashChain {
    if mode.uses_broken_algorithms() {
        return WeakHashChain::Accepted;
    }
    match settings.value_of("tls.acceptSha224ClientCertificates") {
        SettingValue::Bool(true) => WeakHashChain::AcceptedWithWarning,
        _ => WeakHashChain::Refused,
    }
}

impl Listeners {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(
        settings: Arc<Settings>,
        material: ListenerMaterial,
        truststore: Arc<Truststore>,
        trust: Arc<Trust>,
        issuer: Option<Issuer>,
    ) -> Arc<Listeners> {
        Arc::new(Listeners {
            mode: Mode::new(settings.clone()),
            settings,
            material: RwLock::new(material),
            truststore,
            trust,
            issuer,
            entries: Mutex::new(Vec::new()),
            staples: std::sync::OnceLock::new(),
        })
    }

    /// Whose OCSP responses every listener registered from now on staples.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn staple_from(&self, staples: Arc<crate::stapling::Staples>) {
        if self.staples.set(staples).is_err() {
            tracing::debug!("tls: the listeners already staple.");
        }
    }

    /// A listener's policy, with what a client chain signed over a 224-bit
    /// hash is there (#3070, #3081).
    fn policy_of(&self, kind: &ListenerKind) -> ListenerPolicy {
        let mut policy = policy_for(&self.settings, kind);
        policy.weak_hash_chain = weak_hash_chain_of(&self.mode, &self.settings);
        policy
    }

    /// LDAPS serves the first alone.
    fn certificates_for(
        &self,
        kind: &ListenerKind,
        own: Option<&Vec<ListenerCertificate>>,
    ) -> Vec<ListenerCertificate> {
        match own {
            Some(c) => c.clone(),
            None => {
                let held = self
                    .material
                    .read()
                    .unwrap_or_else(PoisonError::into_inner);
                match kind {
                    ListenerKind::Ldaps => {
                        held.certificates.iter().take(1).cloned().collect()
                    }
                    _ => held.certificates.clone(),
                }
            }
        }
    }

    /// `GET /tls/server-certificate`: every certificate this service
    /// presents, its chain and what they are verified against, for a
    /// caller's truststore. `no-store`, as every document that carries a
    /// key is.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn published_certificate(&self) -> axum::response::Response {
        use axum::http::header;
        use axum::response::IntoResponse;
        let pem = self
            .material
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .published_pem();
        (
            [
                (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
                (header::CACHE_CONTROL, "no-store"),
            ],
            pem,
        )
            .into_response()
    }

    /// The context a listener of this kind gets now.
    #[tracing::instrument(level = "debug", skip(self, own))]
    pub fn context_for(
        &self,
        label: &str,
        kind: &ListenerKind,
        own: Option<&Vec<ListenerCertificate>>,
    ) -> Result<Applied, String> {
        let policy = self.policy_of(kind);
        let ca = match self.trust.assigned_client_ca()? {
            Some(mut assigned) => {
                // A listener's file is its own, and stays its own override.
                if !policy.trust_anchors_file.is_empty() {
                    assigned.extend(listener_file_anchors(
                        &policy.trust_anchors_file,
                    ));
                }
                assigned
            }
            None => self.truststore.ca_for(
                &policy.trust_anchors_file,
                policy.trust_issued,
                &self.trust.client_issuers(),
            ),
        };
        build_context(
            label,
            &policy,
            &self.certificates_for(kind, own),
            &ca,
            self.http2_of(kind),
        )
    }

    fn http2_of(&self, kind: &ListenerKind) -> Option<bool> {
        match kind {
            ListenerKind::Ldaps => None,
            k => Some(http2_for(&self.settings, k)),
        }
    }

    /// Registers a listener so every later re-application reaches it
    /// (`trustClientCertificatesOn()`).
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn register(
        &self,
        listener: Arc<TlsListener>,
        kind: ListenerKind,
        own: Option<Vec<ListenerCertificate>>,
    ) {
        for one in own.iter().flatten() {
            self.register_own(&listener.id, one);
        }
        if let Some(staples) = self.staples.get() {
            listener.staple_from(staples.clone());
        }
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(Entry {
                listener,
                kind,
                own,
            });
    }

    /// A custom listener's leaf on the register, in a slot per listener and
    /// node (`nodeSlot()`).
    fn register_own(&self, listener: &str, one: &ListenerCertificate) {
        let Some(issuer) = &self.issuer else {
            return;
        };
        if one.provenance != Provenance::Issued {
            return;
        }
        crate::certificates::register_listener(
            &issuer.authority,
            &format!("listener:{listener}:{}", issuer.node),
            &format!("listener {listener}"),
            one,
        );
    }

    /// How many of the listeners' certificates this service issues.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn issued_certificates(&self) -> usize {
        let held = self.material.read().unwrap_or_else(PoisonError::into_inner);
        let ours =
            |one: &&ListenerCertificate| one.provenance != Provenance::Supplied;
        held.certificates.iter().filter(ours).count()
    }

    /// `certifyListener()` after the hierarchy moved: the listeners' own
    /// keys certified by the process branch there is now, and every listener
    /// re-keyed. `renew`: although the branch is the one they are under.
    ///
    /// NEVER UNDER A ROOT WHOSE BRANCH HAS NOT ARRIVED: another node's new
    /// Root can be read before the branch rebuilt under it, and a chain that
    /// ends at a Root nobody holds is worse than the old one, which verifies
    /// against the anchor clients still have.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn follow_branch(&self, renew: bool) -> bool {
        let Some(issuer) = &self.issuer else {
            return false;
        };
        if !issuer.authority.scope_chains_to_root(PROCESS_SCOPE) {
            return false;
        }
        let Some(branch) = ProcessBranch::from_authority(&issuer.authority)
        else {
            return false;
        };
        let days = self.settings.value_of("pki.leafLifetimeDays").as_int();
        {
            // Held to the end, so two that follow at once issue once.
            let mut held = self
                .material
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            let current = |one: &ListenerCertificate| {
                one.provenance == Provenance::Supplied
                    || (!renew && branch.issued(one))
            };
            if held.certificates.iter().all(current) {
                return false;
            }
            let kept = (&*issuer.keys, issuer.node.as_str());
            match held.under(branch, days.max(1), kept) {
                Ok(fresh) => {
                    crate::certificates::register_presented(
                        &issuer.authority,
                        &fresh.certificates,
                    );
                    *held = fresh;
                }
                Err(why) => {
                    tracing::error!(
                        "{}tls: the listener certificate could not be \
                         re-issued under the certificate authority this \
                         service now holds: {why}. The listeners keep the \
                         one they have.",
                        tag(codes::STS_TLS_0009)
                    );
                    return false;
                }
            }
            let mut entries =
                self.entries.lock().unwrap_or_else(PoisonError::into_inner);
            for entry in entries.iter_mut() {
                let Some(own) = entry.own.as_mut() else {
                    continue;
                };
                if own.iter().any(|one| one.provenance == Provenance::Supplied)
                {
                    continue;
                }
                match issue_for_hostnames(&held, own_hostnames(own)) {
                    Ok(fresh) => {
                        self.register_own(&entry.listener.id, &fresh);
                        *own = vec![fresh];
                    }
                    Err(why) => tracing::error!(
                        "{}tls: the certificate of {} could not be re-issued: \
                         {why}.",
                        tag(codes::STS_TLS_0009),
                        entry.listener.label
                    ),
                }
            }
        }
        self.reapply(false);
        tracing::info!(
            "tls: the listener certificate was re-issued under the \
             certificate authority this service now holds."
        );
        true
    }

    /// `listenerRenewalOffReason()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn renewal_off_reason(&self) -> String {
        let is_on = |key: &str| self.settings.value_of(key).as_bool();
        if !is_on("tls.serverCertificateRenewal") {
            "tls.serverCertificateRenewal is off".to_string()
        } else if self.issued_certificates() == 0 {
            "the certificate is the operator's (tls.certificateFile), and \
             renewing it is theirs"
                .to_string()
        } else {
            String::new()
        }
    }

    /// `listenerCertificatesDue()`: the presented certificates with less
    /// than a third of their life left, or inside
    /// `tls.serverCertificateRenewLeadDays`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn presented_due(&self, now: DateTime<Utc>) -> Vec<Json> {
        let lead = self
            .settings
            .value_of("tls.serverCertificateRenewLeadDays")
            .as_int();
        let held = self.material.read().unwrap_or_else(PoisonError::into_inner);
        held.certificates
            .iter()
            .filter(|one| one.provenance == Provenance::Issued)
            .filter_map(|one| {
                let why = why_due(one, lead, now)?;
                Some(json!({
                    "algorithm": one.algorithm,
                    "notAfter": one.not_after.to_rfc3339_opts(
                        SecondsFormat::Millis, true),
                    "why": why,
                }))
            })
            .collect()
    }

    /// `renewListenerCertificate()`: those due made again over the same
    /// keys and put on every socket. What was done, for the run's row.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn renew_presented(
        &self,
        audit: &sts_audit::AuditLog,
        now: DateTime<Utc>,
    ) -> &'static str {
        let due = self.presented_due(now);
        if due.is_empty() {
            return "not due";
        }
        let is_done = self.follow_branch(true);
        let mut row = json!({
            "action": "tls.server-certificate.renew", "category": "service",
            "protocol": "TLS", "channel": "scheduler",
            "outcome": "success",
            "summary": format!("{} listener certificate(s) renewed over the \
                                same key", due.len()),
            "detail": { "due": due },
        });
        if !is_done {
            let code = codes::STS_TLS_0078;
            tracing::warn!(
                "{}tls: the listener certificate is due for renewal and was \
                 not re-issued, so it goes on presenting the one it has; see \
                 the lines above for why.",
                tag(code)
            );
            row["outcome"] = json!("failure");
            row["errorCode"] = json!(code.as_str());
            row["summary"] = json!(
                "The listener certificate is due for renewal and was not \
                 re-issued"
            );
        }
        if audit.audit(&row).is_none() {
            tracing::debug!("a renewal's audit row was not kept.");
        }
        if is_done {
            "renewed"
        } else {
            "due, not renewed"
        }
    }

    /// `reapplyIssuedAnchors()`: the listeners follow this service's own
    /// authorities, which are built, reissued and dropped long after a
    /// listener is made. It ends with the process.
    // A hot path in no sense, and a span that never ends: none.
    pub async fn follow_authorities(self: Arc<Self>) {
        let changed = self.trust.authorities_changed();
        let mut applied = self.trust.client_issuers();
        loop {
            changed.notified().await;
            // A build writes several rows in one go.
            tokio::task::yield_now().await;
            self.follow_branch(false);
            let now = self.trust.client_issuers();
            if now == applied {
                continue;
            }
            tracing::info!(
                "tls: this service's certificate authorities changed, so \
                 the listeners name {} of them to clients and were \
                 re-applied.",
                now.len()
            );
            applied = now;
            self.reapply(false);
        }
    }

    /// What a listener verifies a client with beside the truststore's own
    /// anchors (`collisionCandidates()`).
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn also_trusted(&self) -> Vec<String> {
        let mut out = self.trust.client_issuers();
        match self.trust.assigned_client_ca() {
            Ok(assigned) => out.extend(assigned.unwrap_or_default()),
            Err(why) => tracing::debug!("tls: {why}"),
        }
        let kinds: Vec<ListenerKind> = self
            .entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|e| e.kind.clone())
            .collect();
        for kind in &kinds {
            let file = self.policy_of(kind).trust_anchors_file;
            if !file.is_empty() {
                out.extend(listener_file_anchors(&file));
            }
        }
        out
    }

    /// `reloadTrustAnchorsQuietly()` and `reloadTruststoresQuietly()`: the
    /// listeners follow the client truststore and the named ones as the
    /// directory holds them, whichever node changed them. It ends with the
    /// process.
    // A hot path in no sense, and a span that never ends: none.
    pub async fn follow_directory(self: Arc<Self>) {
        let written = self.trust.directory_changed();
        let (_, mut seen) = self.trust.client_anchors_moved(0);
        // What another node changed since this one read it at its start.
        if self.truststore.reload() {
            self.reapply(false);
        }
        loop {
            written.notified().await;
            // A build writes several entries in one go.
            tokio::task::yield_now().await;
            let (moved, now) = self.trust.client_anchors_moved(seen);
            seen = now;
            if moved {
                self.truststore.reload();
                self.reapply(false);
            }
        }
    }

    /// `config.onOverridesChanged(reapplyPolicy)`: a listener whose policy a
    /// setting moved negotiates by the new one from the next handshake. It
    /// ends with the process.
    // A hot path in no sense, and a span that never ends: none.
    pub async fn follow_settings(self: Arc<Self>) {
        let mut changes = self.settings.changes();
        loop {
            let moved = self.reapply(true);
            if moved > 0 {
                let policy = self.policy_of(&ListenerKind::Main);
                tracing::info!(
                    "tls: the TLS policy of {moved} listener(s) changed and \
                     was re-applied (TLS 1.2 {}, TLS 1.3 suites {}{}).",
                    if policy.disable_tls12 { "off" } else { "on" },
                    policy.tls13_suites.join(":"),
                    if policy.pqc_only {
                        ", post-quantum only"
                    } else {
                        ""
                    }
                );
            }
            if changes.changed().await.is_err() {
                return;
            }
        }
    }

    /// `applyAnchors()` / `reapplyPolicy()`: every registered listener
    /// gets a context built now — the current certificate, truststore and
    /// policy. A context that does not build leaves the listener on the one
    /// it has (`STS-TLS-0011`). Answers how many were re-keyed.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn reapply(&self, only_moved: bool) -> usize {
        let entries =
            self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let mut n = 0;
        for e in entries.iter() {
            if only_moved
                && self.policy_of(&e.kind) == e.listener.policy()
                && self.http2_of(&e.kind) == e.listener.offers_http2()
            {
                continue;
            }
            match self.context_for(&e.listener.label, &e.kind, e.own.as_ref()) {
                Ok(applied) => {
                    e.listener.apply(applied);
                    n += 1;
                }
                Err(why) => tracing::error!(
                    "{}tls: the client truststore and policy could not be applied to {}, which keeps its \
                     previous context: {}",
                    tag(codes::STS_TLS_0011),
                    e.listener.label,
                    why
                ),
            }
        }
        n
    }

    /// `tls/listeners.js`' `renewDue()`: a custom listener's ISSUED
    /// certificate past two thirds of its life is re-issued and applied
    /// without closing the listener. The `tls.listener-renew` job's body.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn renew_due(&self) -> usize {
        let now = chrono::Utc::now();
        let mut entries =
            self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let mut renewed = 0;
        for e in entries.iter_mut() {
            let ListenerKind::Custom { id, .. } = &e.kind else {
                continue;
            };
            let Some(own) = &e.own else {
                continue;
            };
            let due = own.iter().any(|c| {
                c.provenance == sts_pki::listener::Provenance::Issued
                    && c.renewal_due(now)
            });
            if !due {
                continue;
            }
            let fresh = {
                let material = self
                    .material
                    .read()
                    .unwrap_or_else(PoisonError::into_inner);
                issue_for_hostnames(&material, own_hostnames(own))
            };
            match fresh {
                Ok(c) => {
                    self.register_own(id, &c);
                    e.own = Some(vec![c]);
                    match self.context_for(&e.listener.label, &e.kind, e.own.as_ref()) {
                        Ok(applied) => {
                            e.listener.apply(applied);
                            renewed += 1;
                        }
                        Err(why) => tracing::error!(
                            "{}tls: listener \"{}\"'s renewed certificate could not be applied: {}",
                            tag(codes::STS_TLS_0011),
                            id,
                            why
                        ),
                    }
                }
                Err(why) => tracing::warn!(
                    "{}tls: listener \"{}\"'s certificate could not be renewed: {}; it keeps the one it has.",
                    tag(codes::STS_TLS_0040),
                    id,
                    why
                ),
            }
        }
        renewed
    }

    /// Whether any custom listener is registered (the renew job's `off`).
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn has_custom(&self) -> bool {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .any(|e| matches!(e.kind, ListenerKind::Custom { .. }))
    }

    /// `status()`: every listener's state, for `/admin-api/listeners`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn status(&self) -> Vec<ListenerStatus> {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|e| {
                e.listener
                    .status
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone()
            })
            .collect()
    }
}

fn own_hostnames(own: &[ListenerCertificate]) -> Vec<String> {
    own.first()
        .and_then(|c| {
            sts_pki::x509::read::Certificate::from_pem(&c.cert_pem).ok()
        })
        .and_then(|c| sts_pki::x509::read::describe_certificate(&c).ok())
        .and_then(|d| {
            d.pointer("/subjectAltName")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|n| {
                            n.get("value")
                                .and_then(|v| v.as_str())
                                .map(str::to_string)
                        })
                        .collect()
                })
        })
        .unwrap_or_default()
}

/// A custom listener with no certificate file: a leaf for its hostnames.
/// Node's comes from the OWNING REALM's `realm-tls` Issuing CA
/// ("Realm Listener TLS Issuing CA", one slot per listener per node), which
/// is phase 6's with the realm branches; until then it is a leaf of the
/// process branch's TLS Issuing CA, which a client trusting the Root
/// verifies all the same.
#[tracing::instrument(level = "debug", skip_all)]
pub fn issue_for_hostnames(
    material: &ListenerMaterial,
    hostnames: Vec<String>,
) -> Result<ListenerCertificate, String> {
    if hostnames.is_empty() {
        return Err("it has no DNS name to issue one for".to_string());
    }
    let mut identity = material.identity.clone();
    identity.hostnames = hostnames;
    identity.ips = Vec::new();
    let boot = sts_pki::listener::bootstrap(&identity, "rsa")
        .map_err(|e| e.to_string())?;
    match &material.branch {
        Some(branch) => branch
            .certify(&boot, &identity, 365)
            .map_err(|e| e.to_string()),
        None => Ok(boot),
    }
}

/// A custom listener's certificate (`certificateFor()`): its files, read
/// whole, or one issued for its hostnames.
#[tracing::instrument(level = "debug", skip_all)]
pub fn certificate_for(
    material: &ListenerMaterial,
    one: &ListenerDefinition,
) -> Result<ListenerCertificate, String> {
    if !one.certificate_file.is_empty() {
        let cert = std::fs::read_to_string(&one.certificate_file)
            .map_err(|e| format!("{}: {}", one.certificate_file, e))?;
        let key = std::fs::read_to_string(&one.private_key_file)
            .map_err(|e| format!("{}: {}", one.private_key_file, e))?;
        return sts_pki::listener::supplied(
            &one.certificate_file,
            &cert,
            &one.private_key_file,
            &key,
        )
        .map_err(|p| p.message);
    }
    issue_for_hostnames(material, one.hostnames.clone())
}

/// WHERE AN APPLICATION'S URLS ARE BUILT (#472, `listener_map.js`'s
/// `advertisedBase()`), the settings' slot: the advertised listener's
/// `publicBaseUrl`, or empty for `main`, which the settings answer with
/// `global.publicBaseUrl`. Which application is on which listener is
/// `listeners.applications`, not ported yet (its routing is phase 4's), so
/// every application is on `main` — what a service with no mapping is.
pub struct AdvertisedListeners {
    pub definitions: Vec<ListenerDefinition>,
}

impl sts_core::settings::AdvertisedBase for AdvertisedListeners {
    fn advertised_base(&self, _surface: &str) -> String {
        String::new()
    }
}

/// Why a certificate is to be renewed at `now`; None, and it is not. A lead
/// of no days adds nothing to the third of its life.
fn why_due(
    one: &ListenerCertificate,
    lead_days: i64,
    now: DateTime<Utc>,
) -> Option<&'static str> {
    if one.renewal_due(now) {
        Some("less than a third of its validity remains")
    } else if lead_days > 0 && one.not_after - now <= Duration::days(lead_days)
    {
        Some("it expires within tls.serverCertificateRenewLeadDays")
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // tests

    use std::collections::HashMap;

    use serde_json::json;

    use super::*;

    #[test]
    fn a_certificate_is_due_in_its_last_third_or_inside_the_lead() {
        let identity = sts_pki::listener::ListenerIdentity {
            hostnames: vec!["localhost".into()],
            ips: Vec::new(),
            organisation: "a test".into(),
            rsa_bits: 2048,
            self_signed_years: 2,
        };
        let mut one =
            sts_pki::listener::bootstrap(&identity, "ec-p256").unwrap();
        let from = one.not_before;
        one.not_after = from + Duration::days(90);
        let on = |day: i64, lead: i64| {
            why_due(&one, lead, from + Duration::days(day))
        };
        assert_eq!(on(59, 0), None);
        assert!(on(60, 0).unwrap().contains("third"));
        assert_eq!(on(49, 40), None);
        assert!(on(50, 40).unwrap().contains("LeadDays"));
        assert!(on(91, 0).is_some());
    }

    #[test]
    fn a_weak_hash_chain_follows_the_mode_and_the_setting() {
        for (mode, setting, expected) in [
            ("development", false, WeakHashChain::Accepted),
            ("development", true, WeakHashChain::Accepted),
            ("product", false, WeakHashChain::Refused),
            ("product", true, WeakHashChain::AcceptedWithWarning),
        ] {
            let settings = Arc::new(Settings::new(json!({}), HashMap::new()));
            settings.set_override("global.mode", json!(mode)).unwrap();
            settings
                .set_override(
                    "tls.acceptSha224ClientCertificates",
                    json!(setting),
                )
                .unwrap();
            assert_eq!(
                weak_hash_chain_of(&Mode::new(settings.clone()), &settings),
                expected,
                "{} {}",
                mode,
                setting
            );
        }
    }
}
