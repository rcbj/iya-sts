// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE FAMILIES' ACTS ON `/admin-api` IN THE RUNTIME (rule 7): the
//! certificate authority's (`admin-ui/pki_admin.ts`'s `pkiAction()`) and
//! ACME's, EST's and SCEP's (`acme_console.ts`, `est_console.ts`,
//! `scep_console.ts`), answered by `sts-pki`'s authority and
//! `sts-enroll`'s core — both made once the store is open, so they are
//! handed over by [`AdminFamilies::install`] when the router is built.
//!
//! PORTED: `pki/build` (the realm's branch built, `buildScope()`),
//! `pki/issue` and `pki/revoke` ([`key_pairs`]),
//! `issue-signing-certificate` and `revoke-signing-certificate` of a
//! person and of an application ([`signing_certificates`]),
//! `pki/revoke-certificate` and `pki/release-hold`; ACME's `create-eab`,
//! `delete-eab`, `revoke-certificate`, `add-host-name` and
//! `remove-host-name`; EST's `revoke-certificate`, `add-host-name` and
//! `remove-host-name`; SCEP's `create-challenge`, `delete-challenge`,
//! `revoke-certificate`, `add-host-name` and `remove-host-name`. An
//! unknown action of the three enrollment routes is refused in its
//! family's words.
//!
//! ACME's `deactivate-account`, EST's `issue-server-key` and SCEP's
//! `reissue-ra` are ported too, and every act records its row in the
//! enrollment monitor where Node's does (`monitor.record()`). The views —
//! `GET /admin-api/acme`, `/est`, `/scep` and their monitors — are
//! [`views`].
//!
//! NOT PORTED, and what is left out of a ported act's answer: the Shared
//! Signals a revocation sends (`accountSignals`,
//! `serviceSignals.caRevoked()` — this runtime has no transmitter, so the
//! core's signals port is quiet), the re-minting of a realm's own
//! signing-key certificates after a build (`recertifyScope()`: the answer
//! says none were), and the console's form fields beyond a build's
//! organisation, country, algorithms and years.

use std::sync::{Arc, OnceLock};

#[path = "admin_family_views.rs"]
pub(crate) mod views;

#[path = "admin_key_pairs.rs"]
mod key_pairs;

#[path = "admin_authorization_servers.rs"]
mod authorization_servers;

#[path = "admin_application_credentials.rs"]
mod application_credentials;
#[path = "admin_certificates.rs"]
pub(crate) mod certificates;
#[path = "admin_client_truststore.rs"]
mod client_truststore;
#[path = "admin_person_credentials.rs"]
mod person_credentials;
#[path = "admin_registrations.rs"]
mod registrations;
#[path = "admin_signer_truststore.rs"]
mod signer_truststore;
#[path = "admin_signing_certificates.rs"]
mod signing_certificates;
#[path = "admin_stored_certificates.rs"]
mod stored_certificates;
#[path = "admin_truststores.rs"]
mod truststores;

#[path = "admin_deliveries.rs"]
pub mod deliveries;
#[path = "admin_pki_acts.rs"]
mod pki_acts;
#[path = "admin_pki_tree.rs"]
mod pki_tree;
#[path = "admin_pki_workbench.rs"]
mod pki_workbench;

use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::realm;
use sts_enroll::core::{Entry, Refusal};
use sts_enroll::holder_certificates::Kind;
use sts_enroll::ports::Monitor;
use sts_mgmt_api::families::{Asked, FamilyPorts, Receiving, Upload};
use sts_mgmt_api::operations::OPERATIONS;
use sts_mgmt_api::request::missing_members;
use sts_mgmt_api::setup::{Answered, Retiring};
use sts_pki::authority::Authority;

/// The authority and the enrollment families, once made.
#[derive(Default)]
pub struct AdminFamilies {
    /// The application register, for the PKI view's issued key pairs.
    apps: OnceLock<Arc<sts_registers::applications::ApplicationRegistry>>,
    authority: OnceLock<Arc<Authority>>,
    enroll: OnceLock<Arc<sts_enroll::wiring::Families>>,
    registry: OnceLock<Arc<sts_core::realm::RealmRegistry>>,
    door: OnceLock<Arc<sts_trust::door::Door>>,
    pins: OnceLock<Arc<sts_trust::pins::Pins>>,
    truststores: OnceLock<Arc<sts_trust::truststores::Truststores>>,
    listeners: OnceLock<Arc<crate::listeners::Listeners>>,
    /// Who stores a certificate, and where an act on one is recorded.
    directory:
        OnceLock<(Arc<sts_directory::LiveIndex>, Arc<sts_audit::AuditLog>)>,
    /// The authorization servers, and what a change of one waits on.
    oauth: OnceLock<(
        Arc<crate::oauth::OAuthStack>,
        sts_oauth::authorization_servers::changes::Together,
    )>,
    /// The kinds of outbound delivery this process queues.
    outbound: OnceLock<Vec<deliveries::OutboundKind>>,
    /// Who is told when a certificate authority changes.
    signals: OnceLock<crate::account_events::Signals>,
    /// The families that are one file each (`family.rs`).
    protocols: OnceLock<crate::family::Families>,
}

fn ok(body: Json) -> Answered {
    Answered {
        status: 200,
        body,
        code: None,
    }
}

fn refused(code: ErrorCode, errors: Vec<String>) -> Answered {
    Answered {
        status: 400,
        body: json!({ "ok": false, "errors": errors }),
        code: Some(code),
    }
}

/// `handedOn(refusal, fallback)`: the core's refusal, its HTTP status
/// dropped.
fn handed_on(r: &Refusal) -> Answered {
    refused(r.code, vec![r.sentence.clone()])
}

fn text(body: &Json, key: &str) -> String {
    match body.get(key) {
        None | Some(Json::Null) => String::new(),
        Some(Json::String(s)) => s.trim().to_string(),
        Some(other) => other.to_string(),
    }
}

/// The refusal of an act whose body lacks a member its operation requires;
/// `None` where it has them all, or the act is none of this family's (which
/// the act itself says).
fn incomplete(asked: &Asked<'_>, code: ErrorCode) -> Option<Answered> {
    let row = OPERATIONS.iter().find(|r| r.id == asked.operation_id)?;
    let missing = missing_members(row, asked.body);
    if missing.is_empty() {
        return None;
    }
    Some(refused(
        code,
        vec![format!(
            "The {} request is not acceptable: \"{}\" is required.",
            asked.action,
            missing.join("\", \"")
        )],
    ))
}

fn entry_of(body: &Json) -> Entry {
    Entry::new(&text(body, "kind"), &text(body, "identifier"))
}

/// `actorOf()` / the actor `acmeAction()` takes: over the management API
/// (`via: 'api'`) it is `admin-api` whoever the caller is — that is who an
/// EAB key or a challenge is `createdBy`, and who a revocation is by.
fn actor_of(asked: &Asked<'_>) -> String {
    let _ = asked;
    "admin-api".to_string()
}

impl AdminFamilies {
    /// The authority and the families, handed over by the composition root
    /// when it builds the router.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn install(
        &self,
        authority: Arc<Authority>,
        enroll: Arc<sts_enroll::wiring::Families>,
        registry: Arc<sts_core::realm::RealmRegistry>,
    ) {
        if self.authority.set(authority).is_err()
            || self.enroll.set(enroll).is_err()
            || self.registry.set(registry).is_err()
        {
            tracing::debug!("admin-api: the families were installed already.");
        }
    }

    /// The live directory's index, and the audit log.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn set_directory(
        &self,
        index: Arc<sts_directory::LiveIndex>,
        audit: Arc<sts_audit::AuditLog>,
    ) {
        if self.directory.set((index, audit)).is_err() {
            tracing::debug!("admin-api: the index was handed over already.");
        }
    }

    /// The certificate authority, once it is open.
    /// A hot path, so it carries no span (the logging rule's exemption).
    pub(crate) fn authority(&self) -> Option<&Arc<Authority>> {
        self.authority.get()
    }

    /// The enrollment families, once they are.
    /// A hot path, so it carries no span (the logging rule's exemption).
    pub(crate) fn enroll(&self) -> Option<&Arc<sts_enroll::wiring::Families>> {
        self.enroll.get()
    }

    /// The listener of what happened to somebody's credential.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn set_signals(&self, signals: crate::account_events::Signals) {
        if self.signals.set(signals).is_err() {
            tracing::debug!("admin-api: the signals were handed over already.");
        }
    }

    fn pki_acts<'a>(
        &'a self,
        authority: &'a Authority,
    ) -> Option<pki_acts::PkiActs<'a>> {
        Some(pki_acts::PkiActs {
            authority,
            registry: self.registry.get()?,
            index: &self.directory.get()?.0,
            signals: self.signals.get()?,
            persistence: &self.oauth.get()?.0.persistence,
            door: self.door.get()?,
            listeners: self.listeners.get(),
        })
    }

    fn stored_certificates(
        &self,
    ) -> Option<stored_certificates::StoredCertificates<'_>> {
        let (index, audit) = self.directory.get()?;
        let enroll = self.enroll.get()?;
        Some(stored_certificates::StoredCertificates {
            apps: self.apps.get()?,
            enroll,
            index,
            audit,
            settings: &enroll.settings,
        })
    }

    /// The TLS listeners, made after the router's parts are.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn set_listeners(&self, all: Arc<crate::listeners::Listeners>) {
        if self.listeners.set(all).is_err() {
            tracing::debug!("admin-api: the listeners were already given.");
        }
    }

    /// The trust door, which verifies an uploaded certificate.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn set_door(
        &self,
        door: Arc<sts_trust::door::Door>,
        truststores: Arc<sts_trust::truststores::Truststores>,
        pins: Arc<sts_trust::pins::Pins>,
    ) {
        if self.door.set(door).is_err()
            || self.pins.set(pins).is_err()
            || self.truststores.set(truststores).is_err()
        {
            tracing::debug!("admin-api: the door was handed over already.");
        }
    }

    /// The authorization servers; `claims` makes each change once across
    /// the nodes.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn set_oauth(
        &self,
        oauth: Arc<crate::oauth::OAuthStack>,
        claims: Arc<dyn sts_cluster::scheduler::Claims>,
    ) {
        let persistence = Arc::downgrade(&oauth.persistence);
        let together = sts_oauth::authorization_servers::changes::Together {
            claims,
            catch_up: Arc::new(move || {
                let persistence = persistence.upgrade();
                Box::pin(async move {
                    let read = match &persistence {
                        Some(store) => store.sync_now().await,
                        None => None,
                    };
                    if read.is_none() {
                        tracing::debug!("admin-api: no other node to read.");
                    }
                })
            }),
        };
        if self.oauth.set((oauth, together)).is_err() {
            tracing::debug!("admin-api: the servers were handed over already.");
        }
    }

    /// The outbound queues, handed over when they are declared.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn set_outbound(&self, kinds: Vec<deliveries::OutboundKind>) {
        if self.outbound.set(kinds).is_err() {
            tracing::debug!("admin-api: the queues were handed over already.");
        }
    }

    /// The protocol families, handed over when they are declared.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn set_protocols(&self, families: crate::family::Families) {
        if self.protocols.set(families).is_err() {
            tracing::debug!(
                "admin-api: the families were handed over already."
            );
        }
    }

    /// A family's read that waits for the store.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn waits<'a>(
        &'a self,
        operation: &str,
        base: &'a str,
    ) -> Option<Retiring<'a>> {
        self.protocols.get()?.waits(operation, base)
    }

    /// The application register, handed over when the API is built.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn set_apps(
        &self,
        apps: Arc<sts_registers::applications::ApplicationRegistry>,
    ) {
        if self.apps.set(apps).is_err() {
            tracing::debug!("admin-api: the register was handed over already.");
        }
    }

    /// `scopeFrom(body)`: the scope a body names, else the ambient realm.
    fn scope_from(body: &Json) -> String {
        let asked = text(body, "scope");
        if !asked.is_empty() && asked != "default" {
            return asked;
        }
        realm::current_id()
    }

    /// A page draws this realm's branch and the ones that belong to none
    /// (`scopeVisible()`), and an act may name no other. Refused rather than
    /// turned to this realm's own: whoever named `acme` meant `acme`.
    fn foreign_scope(body: &Json) -> Option<Answered> {
        use sts_pki::authority::catalog;
        let scope = Self::scope_from(body);
        let here = realm::current_id();
        if scope == here
            || [catalog::PROCESS_SCOPE, catalog::SERVICE_SCOPE]
                .contains(&scope.as_str())
        {
            return None;
        }
        let page = if here.is_empty() { "default" } else { &here };
        Some(refused(
            codes::STS_PKI_0112,
            vec![format!(
                "That action names the \"{scope}\" branch, and this page is \
                 the \"{page}\" realm's. A realm's certificate authority is \
                 edited in that realm: switch to it with the realm switcher \
                 and try again. The Root and the process branch are the \
                 exception and may be edited from any realm, because they \
                 belong to none."
            )],
        ))
    }

    fn pki(&self, a: &Authority, asked: &Asked<'_>) -> Option<Answered> {
        let body = asked.body;
        // `SCOPED_ACTIONS`.
        if matches!(
            asked.operation_id,
            "buildPkiScope"
                | "reissuePkiUseCase"
                | "recertifyPkiUseCase"
                | "importPkiCa"
                | "revokePkiCertificate"
                | "releasePkiCertificateHold"
        ) {
            if let Some(refusal) = Self::foreign_scope(body) {
                return Some(refusal);
            }
        }
        match asked.operation_id {
            act @ ("issuePkiKeyPair"
            | "revokePkiKeyPair"
            | "uploadPkiCertificate") => {
                let (Some(apps), Some(enroll)) =
                    (self.apps.get(), self.enroll.get())
                else {
                    return None;
                };
                let pairs = key_pairs::KeyPairs {
                    authority: a,
                    apps,
                    people: &enroll.assertion_keys,
                    door: self.door.get().map(|door| &**door),
                };
                Some(match act {
                    "issuePkiKeyPair" => pairs.issue(body),
                    "uploadPkiCertificate" => pairs.upload(body),
                    _ => pairs.revoke(body),
                })
            }
            act @ ("applyPkiProfile"
            | "generatePkiKeyPair"
            | "generatePkiAltKeyPair"
            | "usePkiStoredKey"
            | "issuePkiCertificate"
            | "exportPkiKeyPair"
            | "removePkiObject"
            | "clearPkiObjects") => self.workbench(a, act, body),
            "buildPkiRoot" => Some(self.pki_acts(a)?.build_root(body)),
            "buildPkiChain" => {
                let scope = Self::scope_from(&json!({}));
                Some(self.pki_acts(a)?.build_chain(&scope, body))
            }
            act @ ("buildPkiScope"
            | "reissuePkiUseCase"
            | "recertifyPkiUseCase"
            | "importPkiCa"
            | "clearPkiChain") => {
                let of = match act {
                    "clearPkiChain" => json!({}),
                    _ => body.clone(),
                };
                let scope = Self::scope_from(&of);
                Some(self.pki_acts(a)?.act(asked.action, &scope, body))
            }
            "revokePkiCertificate" => {
                let scope = Self::scope_from(body);
                let ca = text(body, "ca");
                let reason = text(body, "reason");
                Some(
                    match a.revoke(
                        &scope,
                        &ca,
                        &text(body, "serialHex"),
                        Some(if reason.is_empty() {
                            "superseded"
                        } else {
                            &reason
                        }),
                        &text(body, "subject"),
                        &text(body, "note"),
                    ) {
                        Err(r) => refused(r.code, vec![r.sentence()]),
                        Ok(done) => {
                            let e = &done.entry;
                            let why = if done.already {
                                format!(
                                    "That certificate was already revoked, at {}, for \"{}\". The entry is \
                                     unchanged: a validator is entitled to act on the first moment it was \
                                     told about, and moving the date forward would be this service saying \
                                     the certificate was valid for longer than it claimed.",
                                    text(e, "revokedAt"),
                                    text(e, "reason")
                                )
                            } else {
                                format!(
                                    "Certificate {} is on the \"{}\" authority's revocation list as \"{}\". \
                                     Its CRL and its OCSP responder say so from now on. NOTHING ELSE CHANGED: \
                                     whoever holds that key still holds it, the certificate still chains, and \
                                     this service does not consult its own lists — so what this buys is that \
                                     a relying party which DOES check can now find out.",
                                    text(e, "serialHex"),
                                    ca,
                                    text(e, "reason")
                                )
                            };
                            let told = match self.pki_acts(a) {
                                Some(acts)
                                    if !done.already
                                        && ["intermediate", "root"]
                                            .contains(&ca.as_str()) =>
                                {
                                    acts.authority_revoked(
                                        &scope,
                                        &ca,
                                        &text(e, "serialHex"),
                                        &text(e, "reason"),
                                    )
                                }
                                _ => String::new(),
                            };
                            ok(json!({ "ok": true, "entry": e,
                                       "already": done.already,
                                       "why": why + &told }))
                        }
                    },
                )
            }
            "releasePkiCertificateHold" => {
                let scope = Self::scope_from(body);
                let serial = text(body, "serialHex");
                Some(match a.release(&scope, &text(body, "ca"), &serial) {
                    Err(r) => refused(r.code, vec![r.sentence()]),
                    Ok(()) => ok(json!({ "ok": true, "why": format!(
                        "The hold on {} is lifted and the serial is off that authority's list. A validator \
                         that cached the previous CRL will go on calling it revoked until that copy expires, \
                         which is pki.crlLifetimeMinutes — a hold is the only reason RFC 5280 lets you undo, \
                         and even then the undoing is not instantaneous anywhere but here.",
                        serial) })),
                })
            }
            _ => None,
        }
    }

    fn acme(
        &self,
        f: &sts_enroll::wiring::Families,
        asked: &Asked<'_>,
    ) -> Option<Answered> {
        const ACTIONS: [&str; 6] = [
            "create-eab",
            "delete-eab",
            "deactivate-account",
            "revoke-certificate",
            "add-host-name",
            "remove-host-name",
        ];
        let body = asked.body;
        let actor = actor_of(asked);
        if let Some(answered) = incomplete(asked, codes::STS_ACME_0091) {
            return Some(answered);
        }
        let core = &f.core;
        Some(match asked.action {
            "create-eab" => {
                let target = entry_of(body);
                let lifetime = body.get("lifetimeS").and_then(Json::as_i64);
                match core.create_eab(&target, lifetime, &actor) {
                    Err(r) => handed_on(&r),
                    Ok(made) => {
                        f.monitor.record(
                            "acme",
                            &json!({
                            "operation": "create-eab",
                            "outcome": "credential", "status": 200,
                            "principal": actor,
                            "target": made.target.uri() }),
                        );
                        let directory =
                            format!("{}/enroll/acme/directory", asked.base);
                        ok(json!({
                            "ok": true,
                            "kid": made.kid,
                            "hmacKey": made.hmac_key,
                            "alg": made.alg,
                            "expiresAt": made.expires_at,
                            "target": made.target.to_json(),
                            "targetUri": made.target.uri(),
                            "directory": directory,
                            "certbot": format!(
                                "certbot register --server {} --eab-kid {} --eab-hmac-key {} --agree-tos \
                                 --no-eff-email --register-unsafely-without-email",
                                directory, made.kid, made.hmac_key
                            ),
                            "message": format!(
                                "An External Account Binding key was created for the {}. The HMAC key is \
                                 shown once and cannot be read back.",
                                made.target.label()
                            ),
                        }))
                    }
                }
            }
            "delete-eab" => {
                let kid = text(body, "kid");
                match core.delete_eab(&kid, &actor) {
                    Err(r) => handed_on(&r),
                    Ok(_) => ok(json!({ "ok": true, "kid": kid,
                        "message": format!(
                            "The External Account Binding key {} is deleted. An account it already bound \
                             keeps its binding.", kid) })),
                }
            }
            "revoke-certificate" => {
                let serial = text(body, "serial");
                let Some(found) = core.find_enrolled(&serial, Some("acme"))
                else {
                    return Some(refused(
                        codes::STS_ACME_0093,
                        vec![format!(
                            "No certificate with serial {} was issued over ACME in this realm.",
                            serial
                        )],
                    ));
                };
                if found
                    .record
                    .get("revoked")
                    .is_some_and(|r| !r.is_null() && r != &json!(false))
                {
                    return Some(refused(
                        codes::STS_ACME_0096,
                        vec!["That certificate is already revoked.".into()],
                    ));
                }
                let reason = match text(body, "reason") {
                    r if r.is_empty() => "unspecified".to_string(),
                    r => r,
                };
                let serial_hex = text(&found.record, "serialHex");
                match core.revoke_enrolled(
                    &serial_hex,
                    &reason,
                    &actor,
                    None,
                    Some("acme"),
                    false,
                ) {
                    Err(r) => handed_on(&r),
                    Ok(done) => {
                        f.monitor.record(
                            "acme",
                            &json!({
                            "operation": "revoke-certificate",
                            "outcome": "revoked", "status": 200,
                            "principal": actor,
                            "target": done.entry.uri(),
                            "serialHex": serial_hex }),
                        );
                        ok(json!({ "ok": true, "serialHex": serial_hex,
                        "reason": reason,
                        "message": format!(
                            "The certificate {} is revoked ({}) and on the ACME Issuing CA's CRL.",
                            serial_hex, reason) }))
                    }
                }
            }
            "add-host-name" | "remove-host-name" => {
                let add = asked.action == "add-host-name";
                let entry = entry_of(body);
                let host = text(body, "hostName");
                let before = core.change_host_name(&entry, &host, add, &actor);
                match before {
                    Err(r) => handed_on(&r),
                    Ok(names) => ok(json!({ "ok": true, "hostNames": names,
                        "entryUri": entry.uri(),
                        "message": format!(
                            "The host names of {} are now: {}.",
                            entry.uri(),
                            if names.is_empty() { "none".to_string() }
                            else { names.join(", ") }) })),
                }
            }
            "deactivate-account" => Self::deactivate_account(f, body, &actor),
            other => refused(
                codes::STS_ACME_0090,
                vec![format!(
                    "Unknown action \"{}\". The six are: {}.",
                    other.chars().take(60).collect::<String>(),
                    ACTIONS.join(", ")
                )],
            ),
        })
    }

    fn est(
        &self,
        f: &sts_enroll::wiring::Families,
        asked: &Asked<'_>,
    ) -> Option<Answered> {
        const ACTIONS: [&str; 4] = [
            "issue-server-key",
            "revoke-certificate",
            "add-host-name",
            "remove-host-name",
        ];
        let body = asked.body;
        let actor = actor_of(asked);
        if let Some(answered) = incomplete(asked, codes::STS_EST_0031) {
            return Some(answered);
        }
        let core = &f.core;
        let answered = match asked.action {
            "revoke-certificate" => {
                let reason = match text(body, "reason") {
                    r if r.is_empty() => "unspecified".to_string(),
                    r => r,
                };
                match core.revoke_enrolled(
                    &text(body, "serial"),
                    &reason,
                    &actor,
                    None,
                    Some("est"),
                    false,
                ) {
                    Err(r) => refused(r.code, vec![r.sentence.clone()]),
                    Ok(found) => {
                        let serial_hex = text(&found.record, "serialHex");
                        ok(json!({ "ok": true, "serialHex": serial_hex,
                            "reason": reason, "entry": found.entry.to_json(),
                            "message": format!(
                                "The EST certificate {} of {} is revoked ({}) and on the EST Issuing CA's \
                                 CRL.", serial_hex, found.entry.uri(), reason) }))
                    }
                }
            }
            "add-host-name" | "remove-host-name" => {
                let add = asked.action == "add-host-name";
                let entry = entry_of(body);
                let host = text(body, "hostName");
                match core.change_host_name(&entry, &host, add, &actor) {
                    Err(r) => refused(r.code, vec![r.sentence.clone()]),
                    Ok(names) => ok(json!({ "ok": true, "hostNames": names,
                        "message": format!(
                            "The host name {} was {}{}.", host,
                            if add { "registered on " } else { "removed from " },
                            entry.uri()) })),
                }
            }
            "issue-server-key" => Self::issue_server_key(f, body, &actor),
            other => refused(
                codes::STS_EST_0032,
                vec![format!(
                    "Unknown action \"{}\". The four are: {}.",
                    other.chars().take(60).collect::<String>(),
                    ACTIONS.join(", ")
                )],
            ),
        };
        // `monitor.record()` after every act that succeeded, as
        // `estAction()` records it.
        if answered.status == 200 && answered.body["ok"] == json!(true) {
            let action = asked.action;
            let record = &answered.body["record"];
            let serial = [&answered.body["serialHex"], &record["serialHex"]]
                .into_iter()
                .find(|v| v.as_str().is_some_and(|s| !s.is_empty()))
                .cloned()
                .unwrap_or(Json::Null);
            f.monitor.record(
                "est",
                &json!({
                    "operation": action,
                    "outcome": match action {
                        "revoke-certificate" => "revoked",
                        "issue-server-key" => "issued",
                        _ => "answered",
                    },
                    "status": 200, "principal": actor,
                    "profile": record.get("profile").cloned()
                        .unwrap_or(Json::Null),
                    "serialHex": serial,
                }),
            );
        }
        Some(answered)
    }

    fn scep(
        &self,
        a: &Authority,
        f: &sts_enroll::wiring::Families,
        asked: &Asked<'_>,
    ) -> Option<Answered> {
        const ACTIONS: [&str; 6] = [
            "create-challenge",
            "delete-challenge",
            "reissue-ra",
            "revoke-certificate",
            "add-host-name",
            "remove-host-name",
        ];
        let body = asked.body;
        // `scep_api.ts` hands `scepAction()` the actor `admin-api` whoever
        // the caller is: that is who a challenge is `createdBy`.
        let actor = "admin-api".to_string();
        if let Some(answered) = incomplete(asked, codes::STS_SCEP_0061) {
            return Some(answered);
        }
        let core = &f.core;
        Some(match asked.action {
            "create-challenge" => {
                let target = entry_of(body);
                let profile = text(body, "profile");
                let lifetime = body.get("lifetimeS").and_then(Json::as_i64);
                match core.create_scep_challenge(
                    &target,
                    Some(profile.as_str()).filter(|p| !p.is_empty()),
                    lifetime,
                    &actor,
                ) {
                    Err(r) => refused(r.code, vec![r.sentence.clone()]),
                    Ok(made) => {
                        f.monitor.record(
                            "scep",
                            &json!({
                            "operation": "create-challenge",
                            "outcome": "credential", "status": 200,
                            "profile": made.profile,
                            "principal": actor,
                            "target": made.target.uri() }),
                        );
                        let url = format!(
                            "{}/enroll/scep/{}",
                            asked.base, made.profile
                        );
                        let plain = format!(
                            "{}{}/enroll/scep/{}",
                            a.config().distribution.http_base(),
                            self.registry
                                .get()
                                .map(|r| r.current_prefix())
                                .unwrap_or_default(),
                            made.profile
                        );
                        let (organisation, country) = core.organisation_of();
                        let hint = [
                            format!("sscep getca -u {} -c ca.crt", plain),
                            format!(
                                "openssl req -new -newkey rsa:2048 -nodes -keyout key.pem -out req.csr \
                                 -addext \"subjectAltName=URI:{}\" -config <(printf \"[req]\\nprompt=no\\n\
                                 distinguished_name=dn\\nattributes=a\\n[dn]\\nCN={}\\nO={}{}\\n[a]\\n\
                                 challengePassword={}\\n\")",
                                made.target.uri(),
                                made.target.id,
                                organisation,
                                if country.is_empty() {
                                    String::new()
                                } else {
                                    format!("\\nC={}", country)
                                },
                                made.challenge
                            ),
                            format!(
                                "sscep enroll -u {} -c ca.crt-0 -e ca.crt-0 -k key.pem -r req.csr -l cert.pem \
                                 -S sha256 -E aes",
                                plain
                            ),
                        ]
                        .join("\n");
                        ok(json!({
                            "ok": true, "id": made.id,
                            "challenge": made.challenge,
                            "profile": made.profile,
                            "expiresAt": made.expires_at,
                            "target": made.target.to_json(),
                            "entryUri": made.target.uri(),
                            "url": url, "plainUrl": plain, "hint": hint,
                            "message": format!(
                                "A challenge password was created for {} ({}). It is shown once.",
                                made.target.uri(), made.profile),
                        }))
                    }
                }
            }
            "delete-challenge" => {
                let id = text(body, "id");
                match core.delete_scep_challenge(&id, &actor) {
                    Err(r) => refused(r.code, vec![r.sentence.clone()]),
                    Ok(entry) => ok(json!({ "ok": true, "id": id,
                        "entryUri": entry.uri(),
                        "message": format!("The challenge {} is deleted.", id) })),
                }
            }
            "revoke-certificate" => {
                let reason = match text(body, "reason") {
                    r if r.is_empty() => "unspecified".to_string(),
                    r => r,
                };
                match core.revoke_enrolled(
                    &text(body, "serial"),
                    &reason,
                    &actor,
                    None,
                    Some("scep"),
                    false,
                ) {
                    Err(r) => refused(r.code, vec![r.sentence.clone()]),
                    Ok(found) => {
                        let serial_hex = text(&found.record, "serialHex");
                        f.monitor.record(
                            "scep",
                            &json!({
                            "operation": "revoke-certificate",
                            "outcome": "revoked", "status": 200,
                            "principal": actor,
                            "target": found.entry.uri(),
                            "serialHex": serial_hex }),
                        );
                        ok(json!({ "ok": true, "serialHex": serial_hex,
                            "entryUri": found.entry.uri(), "reason": reason,
                            "message": format!(
                                "Certificate {} is revoked ({}) and on the SCEP Issuing CA's CRL.",
                                serial_hex, reason) }))
                    }
                }
            }
            "add-host-name" | "remove-host-name" => {
                let add = asked.action == "add-host-name";
                let entry = entry_of(body);
                match core.change_host_name(
                    &entry,
                    &text(body, "hostName"),
                    add,
                    &actor,
                ) {
                    Err(r) => refused(r.code, vec![r.sentence.clone()]),
                    Ok(names) => ok(json!({ "ok": true,
                        "entryUri": entry.uri(), "hostNames": names,
                        "message": format!(
                            "The host names of {} are now {}.", entry.uri(),
                            if names.is_empty() { "none".to_string() }
                            else { names.join(", ") }) })),
                }
            }
            "reissue-ra" => Self::reissue_ra(f),
            other => refused(
                codes::STS_SCEP_0062,
                vec![format!(
                    "Unknown action \"{}\". The {} are: {}.",
                    other,
                    ACTIONS.len(),
                    ACTIONS.join(", ")
                )],
            ),
        })
    }
}

/// Runs one of the families' async acts to its end on this request's
/// thread, as `kid_of()` makes a key set: the router's handler is
/// synchronous, and the runtime is multi-threaded.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn finish<T>(work: impl std::future::Future<Output = T>) -> T {
    tokio::task::block_in_place(|| {
        tokio::runtime::Handle::current().block_on(work)
    })
}

impl AdminFamilies {
    /// ACME's `deactivate-account` (`acmeAction()`): the account is
    /// `deactivated` and authorizes nothing more; one already not `valid`
    /// is left as it is.
    fn deactivate_account(
        f: &sts_enroll::wiring::Families,
        body: &Json,
        actor: &str,
    ) -> Answered {
        let id = text(body, "account");
        let store = f.acme.store();
        let Some(mut account) = store.get_account(&id) else {
            return refused(
                codes::STS_ACME_0092,
                vec![format!(
                    "There is no ACME account \"{}\" in this realm.",
                    id
                )],
            );
        };
        let status = text(&account, "status");
        let already = status != "valid";
        if !already {
            account["status"] = json!("deactivated");
            account["deactivatedAt"] = json!(chrono::Utc::now()
                .to_rfc3339_opts(chrono::SecondsFormat::Millis, true));
            store.save_account(&account);
            let target = account
                .get("entry")
                .and_then(Entry::from_json)
                .map(|e| e.uri())
                .unwrap_or_default();
            f.core.audit().record(&json!({
                "category": "configuration",
                "action": "enrollment.acme.account.deactivate",
                "protocol": "ACME", "outcome": "success", "actor": actor,
                "target": target,
                "summary": "an administrator deactivated an ACME account",
                "detail": { "account": account["id"], "via": "api" },
            }));
        }
        let message = if already {
            format!("The account was already {}; nothing changed.", status)
        } else {
            format!(
                "The ACME account {} is deactivated and authorizes nothing \
                 more.",
                text(&account, "id")
            )
        };
        ok(json!({ "ok": true,
                   "account": views::acme_account_row(&account),
                   "message": message }))
    }

    /// EST's `issue-server-key` (`issueServerKey()`): a certificate with a
    /// key pair this service generates, the private key answered once.
    fn issue_server_key(
        f: &sts_enroll::wiring::Families,
        body: &Json,
        actor: &str,
    ) -> Answered {
        let core = &f.core;
        let entry = entry_of(body);
        if !core.est_switch("serverKeyGeneration", Some(&entry)) {
            return refused(
                codes::STS_EST_0005,
                vec!["Server-side key generation is turned off for EST for \
                      this entry (est.serverKeyGeneration, or the \
                      application's own estServerKeyGeneration)."
                    .into()],
            );
        }
        let profile = match text(body, "profile") {
            p if p.is_empty() => core.default_profile("est", Some(&entry)),
            p => p,
        };
        let key_alg = match text(body, "keyAlg") {
            k if k.is_empty() => "ec-p256".to_string(),
            k => k,
        };
        let kem = sts_pki::authority::catalog::key_alg(&key_alg)
            .is_some_and(|a| a.kind == "pqc" && !a.signs());
        if kem && profile != "key-encipherment" {
            return refused(
                codes::STS_EST_0017,
                vec![format!(
                    "A {} key is a key-encapsulation key and can be \
                     certified only for key-encipherment.",
                    key_alg
                )],
            );
        }
        let spec = sts_enroll::core::issue::IssueSpec {
            family: "est".into(),
            profile: profile.clone(),
            principal: Some(core.session_principal(
                actor,
                "est-api",
                Some(true),
            )),
            target: Some(entry),
            key_alg: key_alg.clone(),
            via: "est:api".into(),
            ..Default::default()
        };
        match finish(core.issue_with_server_key(&spec)) {
            Err(r) => refused(r.code, vec![r.sentence.clone()]),
            Ok(issued) => {
                let mut record = json!({ "entry": issued.target.to_json(),
                                         "entryUri": issued.target.uri() });
                if let (Some(o), Some(more)) =
                    (record.as_object_mut(), issued.record.as_object())
                {
                    for (k, v) in more {
                        o.insert(k.clone(), v.clone());
                    }
                }
                ok(json!({
                    "ok": true,
                    "message": format!(
                        "A {} certificate with a {} key was issued for {}. \
                         The private key is shown ONCE; a sealed copy is \
                         kept on the entry.",
                        profile, key_alg, issued.target.uri()),
                    "target": issued.target.to_json(),
                    "keyAlg": key_alg,
                    "record": views::est_certificate_row(&record),
                    "certificatePem": issued.record["certificatePem"],
                    "chainPem": match &issued.record["chainPem"] {
                        Json::Array(a) => Json::Array(a.clone()),
                        _ => json!([]),
                    },
                    "privateKeyPem": issued.private_key_pem,
                }))
            }
        }
    }

    /// SCEP's `reissue-ra` (`ra.ensure(realm, { force: true })`).
    fn reissue_ra(f: &sts_enroll::wiring::Families) -> Answered {
        match finish(f.scep.reissue_ra()) {
            Err(r) => refused(r.code, vec![r.sentence.clone()]),
            Ok(_) => ok(json!({
                "ok": true,
                "ra": f.scep.describe_ra(),
                "message": "The SCEP RA certificate was re-issued; the one \
                            it replaces is on the SCEP Issuing CA's CRL as \
                            superseded. Clients fetch it again with \
                            GetCACert.",
            })),
        }
    }

    /// The Certificate Workbench's acts. Each is answered with the form as
    /// it should now be and the pane drawn over it, a refused issue too, so
    /// that nothing typed is lost.
    fn workbench(
        &self,
        a: &Authority,
        act: &str,
        body: &Json,
    ) -> Option<Answered> {
        let f = self.enroll.get()?;
        let bench = pki_workbench::Workbench {
            authority: a,
            settings: &f.settings,
            realm: realm::current_id(),
        };
        let none = serde_json::Map::new();
        let body = body.as_object().unwrap_or(&none);
        let drawn = |mut answer: Json, draft: pki_workbench::Draft| {
            match bench.view(Some(draft.clone())) {
                Ok(view) => {
                    answer["draft"] = Json::Object(draft);
                    answer["workbench"] = view;
                }
                Err(e) => tracing::error!(
                    "admin-api: the workbench was not drawn: {e}"
                ),
            }
            answer
        };
        let closed = !matches!(act, "removePkiObject" | "clearPkiObjects");
        if let Some(problem) =
            closed.then(|| bench.closed_field_problem(body)).flatten()
        {
            let answer = json!({ "ok": false, "errors": [problem.sentence] });
            let draft = pki_workbench::draft_of(body);
            return Some(Answered {
                status: 400,
                body: drawn(answer, draft),
                code: Some(problem.code),
            });
        }
        let named = ["objectId", "pki_selected"]
            .iter()
            .map(|name| text(&Json::Object(body.clone()), name))
            .find(|id| !id.is_empty())
            .unwrap_or_default();
        if act == "exportPkiKeyPair" {
            return Some(match bench.export(body, &named) {
                Ok(answer) => ok(answer),
                Err(r) => refused(r.code, r.errors),
            });
        }
        let unchanged = |why: String| pki_workbench::acts::Done {
            draft: pki_workbench::draft_of(body),
            why,
            also: serde_json::Map::new(),
        };
        let done = match act {
            "applyPkiProfile" => {
                let (draft, why) = bench.profile_applied(body);
                Ok(pki_workbench::acts::Done {
                    draft,
                    why,
                    also: serde_json::Map::new(),
                })
            }
            "usePkiStoredKey" => bench.use_key(body, &named),
            "issuePkiCertificate" => bench.issue(body),
            "removePkiObject" => a
                .remove_object(&bench.realm, &named)
                .map(|()| {
                    unchanged(
                        "That object and its key pair are gone. Anything it \
                         ISSUED is kept — those certificates are still valid \
                         documents — and will now say that their issuer is \
                         missing."
                            .into(),
                    )
                })
                .map_err(Into::into),
            "clearPkiObjects" => a
                .clear_objects(&bench.realm)
                .map(|removed| {
                    unchanged(format!(
                        "{removed} key pair(s) and their certificates were \
                         discarded. The hierarchy above is untouched, and \
                         anything those keys signed is still a valid \
                         document that still chains to whatever signed IT."
                    ))
                })
                .map_err(Into::into),
            _ => bench.generate(body, act == "generatePkiAltKeyPair"),
        };
        Some(match done {
            Ok(done) => {
                let mut answer = Json::Object(done.also);
                answer["ok"] = json!(true);
                answer["why"] = json!(done.why);
                ok(drawn(answer, done.draft))
            }
            Err(r) => {
                let mut answer = json!({ "ok": false, "errors": r.errors });
                if act == "issuePkiCertificate" {
                    answer["why"] = json!(r.errors.join(" "));
                    answer = drawn(answer, pki_workbench::draft_of(body));
                }
                Answered {
                    status: 400,
                    body: answer,
                    code: Some(r.code),
                }
            }
        })
    }

    /// The families' views, by operation (`views`).
    fn view(&self, asked: &Asked<'_>) -> Option<Answered> {
        let f = self.enroll.get()?;
        let registry = self.registry.get()?;
        let body = match asked.operation_id {
            "getPki" => {
                let a = self.authority.get()?;
                let mut view = views::pki_view(
                    a,
                    f,
                    asked,
                    self.apps.get().map(|a| a.list()).unwrap_or_default(),
                );
                let bench = pki_workbench::Workbench {
                    authority: a,
                    settings: &f.settings,
                    realm: realm::current_id(),
                };
                match bench.view(None) {
                    Ok(drawn) => view["workbench"] = drawn,
                    Err(e) => tracing::error!(
                        "admin-api: the workbench was not drawn: {e}"
                    ),
                }
                view
            }
            "getAcme" => views::acme_view(f, asked),
            "getAcmeMonitor" => views::acme_monitor_view(f, asked),
            "getEst" => views::est_view(f, registry, asked),
            "getEstMonitor" => views::est_monitor_view(f, asked),
            "getScep" => views::scep_view(f, asked),
            "getScepMonitor" => views::scep_monitor_view(f, asked),
            _ => return None,
        };
        Some(ok(views::with_protocol_endpoints(body, asked)))
    }
}

/// `TIERS`' `what`, in order.
const TIER_WHAT: [&str; 3] = [
    "The trust anchor. Self-signed, the longest-lived of the three, and the only certificate in the \
     hierarchy a relying party has to be given out of band — everything below it travels in the chain.",
    "Signed by the Root. It exists so that the Root's key can be used once and then left alone: a \
     compromise here is repaired by reissuing this tier, and a compromise of the Root is not repaired at \
     all. pathLen is 1, so it may sign one more CA and no deeper.",
    "Signed by the Intermediate, and the only tier that signs anything this service hands out. pathLen is \
     0 — it signs LEAVES and no further CA, which is what makes \"an application certificate cannot be used \
     to mint another\" a property of the encoding rather than of this service's manners.",
];

/// `describeTier()` of the Root: never its key.
fn describe_root(one: &Json) -> Json {
    let text = |name: &str| one[name].as_str().filter(|held| !held.is_empty());
    let ends = text("notAfter")
        .and_then(|at| chrono::DateTime::parse_from_rfc3339(at).ok());
    json!({
        "tier": one["tier"], "useCase": Json::Null, "label": one["label"],
        "what": TIER_WHAT.first().copied().unwrap_or(""),
        "scope": text("scope"), "subject": one["subject"],
        "serialHex": one["serialHex"],
        "notBefore": one["notBefore"], "notAfter": one["notAfter"],
        "keyAlg": one["keyAlg"], "signatureAlg": one["signatureAlg"],
        "altKeyAlg": text("altKeyAlg"),
        "altSignatureAlg": text("altSignatureAlg"),
        "thumbprint": one["thumbprint"],
        "imported": one["imported"] == json!(true),
        "certificatePem": one["certificatePem"],
        "expired": ends.is_some_and(|at| at < chrono::Utc::now()),
    })
}

/// `describeChain(rawChainFor(scope))`: the hierarchy with no private key.
fn describe_chain(a: &Authority, scope: &str) -> Json {
    let Some(tiers) = a.raw_chain_for(scope) else {
        return Json::Null;
    };
    let row = a.raw_row_for(scope).unwrap_or(Json::Null);
    let now = chrono::Utc::now().timestamp_millis();
    let null_if_empty = |v: &Json| match v {
        Json::String(t) if t.is_empty() => Json::Null,
        Json::Null => Json::Null,
        other => other.clone(),
    };
    json!({
        "realm": row["realm"],
        "createdAt": row["createdAt"],
        "keyAlg": row["keyAlg"],
        "signatureAlg": row["signatureAlg"],
        "altKeyAlg": null_if_empty(&row["altKeyAlg"]),
        "organisation": row["organisation"],
        "country": row["country"],
        "issuedCount": row["issuedCount"].as_i64().unwrap_or(0),
        "persisted": a.persists(),
        "tiers": tiers.iter().enumerate().map(|(i, one)| {
            let expired = chrono::DateTime::parse_from_rfc3339(
                one["notAfter"].as_str().unwrap_or(""),
            )
            .map(|t| t.timestamp_millis() < now)
            .unwrap_or(false);
            json!({
                "tier": one["tier"], "label": one["label"],
                "what": TIER_WHAT.get(i).copied().unwrap_or(""),
                "subject": one["subject"], "serialHex": one["serialHex"],
                "notBefore": one["notBefore"], "notAfter": one["notAfter"],
                "keyAlg": one["keyAlg"], "signatureAlg": one["signatureAlg"],
                "altKeyAlg": null_if_empty(&one["altKeyAlg"]),
                "altSignatureAlg": null_if_empty(&one["altSignatureAlg"]),
                "thumbprint": one["thumbprint"],
                "certificatePem": one["certificatePem"],
                "expired": expired,
            })
        }).collect::<Vec<_>>(),
    })
}

impl AdminFamilies {
    /// The `credentials` of one application's page, from its view; `None`
    /// before the register is handed over.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn application_credentials(
        &self,
        row: &Json,
        max_secrets: i64,
    ) -> Option<Json> {
        let mut out = application_credentials::state(
            self.apps.get()?,
            self.enroll.get().map(|all| &**all),
            self.authority.get().is_some_and(|ca| ca.has_root()),
            max_secrets,
            row,
        );
        if let Some(stored) = self.stored_certificates() {
            let who = text(row, "identifier");
            if let Some(held) = stored.of_application(&who) {
                out["stored"] = held;
            }
        }
        Some(out)
    }
}

impl AdminFamilies {
    /// The `softwareStatements` of one application's page; `None` before
    /// the authorization server is handed over.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn application_software_statements(&self, row: &Json) -> Option<Json> {
        let (oauth, _) = self.oauth.get()?;
        Some(oauth.registration.statements.state(row))
    }
}

impl AdminFamilies {
    /// What the protocol families add to one application's page.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn application_page(&self, row: &Json) -> Vec<(&'static str, Json)> {
        self.protocols
            .get()
            .map(|families| families.application_page(row))
            .unwrap_or_default()
    }

    /// The `credentials` of one person's page.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn person_credentials(&self, username: &str) -> Option<Json> {
        let enroll = self.enroll.get()?;
        let authority = self.authority.get()?;
        Some(person_credentials::state(authority, enroll, username))
    }
}

impl FamilyPorts for AdminFamilies {
    fn receive(&self, upload: Upload) -> Option<Receiving> {
        self.protocols.get()?.receive(upload)
    }

    fn answer(&self, asked: &Asked<'_>) -> Option<Answered> {
        if asked.family == "deliveries" {
            let kinds = self.outbound.get()?;
            return match asked.operation_id {
                "getOutboundDeliveries" => {
                    Some(ok(deliveries::view(kinds, asked)))
                }
                "retryOutboundDelivery" => {
                    Some(deliveries::retry(kinds, asked))
                }
                _ => None,
            };
        }
        if asked.family == "signing-certificates" {
            let certificates = signing_certificates::SigningCertificates {
                apps: self.apps.get()?,
                held: if asked.action.ends_with("-tls-client-certificate") {
                    &self.enroll.get()?.tls_client
                } else {
                    &self.enroll.get()?.message_signing
                },
            };
            let kind = if asked.path.contains("/applications/") {
                Kind::Application
            } else {
                Kind::Person
            };
            return Some(certificates.act(asked.action, kind, asked.body));
        }
        if asked.family == "registrations" {
            let desk = registrations::Registrations {
                apps: self.apps.get()?,
                statements: &self.oauth.get()?.0.registration.statements,
            };
            return Some(desk.act(asked));
        }
        if asked.family == "authorization-servers" {
            let (oauth, together) = self.oauth.get()?;
            let named = authorization_servers::NamedServers {
                servers: &oauth.servers,
                mode: &oauth.mode,
                together,
                document: &|profiled| oauth.own_document(profiled),
            };
            return Some(if asked.action.is_empty() {
                named.view(asked.query)
            } else {
                named.act(asked.action, asked.body)
            });
        }
        if asked.family == "certificates" {
            let oauth = &self.oauth.get()?.0;
            let sets = oauth.persistence.key_sets();
            let held = certificates::CertificateViews {
                authority: self.authority.get()?,
                families: self.enroll.get()?,
                applications: self.apps.get()?.list(),
                signing_keys: sets.and_then(|s| s.open(&realm::current_id())),
                listeners: self.listeners.get().map(|l| l.as_ref()),
                others: self
                    .protocols
                    .get()
                    .map(crate::family::Families::certificates)
                    .unwrap_or_default(),
            };
            return Some(if asked.action.is_empty() {
                held.view(asked.query)
            } else {
                held.act(asked.action, asked.body)
            });
        }
        if asked.family == "signer-truststore" {
            let store = &self.oauth.get()?.0.persistence;
            let kept = store.mode().is_database();
            let held = signer_truststore::SignerTrust {
                door: self.door.get()?,
                pins: self.pins.get()?,
                settings: &self.enroll.get()?.settings,
                facts: sts_mgmt_api::config_view::ProcessFacts {
                    persists_appconfig: kept,
                    persists_realms: kept,
                    persistence_mode: store.mode().as_str().to_string(),
                    ..Default::default()
                },
                audit: &self.directory.get()?.1,
                client_anchors: self
                    .listeners
                    .get()
                    .map_or(0, |all| all.truststore.list().len()),
                actor: asked.caller.map_or_else(
                    || actor_of(asked),
                    |caller| caller.name.clone(),
                ),
            };
            return Some(if asked.action.is_empty() {
                held.view(asked.query)
            } else {
                held.act(asked.action, asked.body)
            });
        }
        if asked.family == "client-truststore" {
            let file =
                self.enroll.get()?.settings.value_of("tls.trustAnchorsFile");
            let held = client_truststore::ClientTruststore {
                listeners: self.listeners.get(),
                audit: &self.directory.get()?.1,
                file: file.as_str().trim().to_string(),
                actor: actor_of(asked),
            };
            return Some(if asked.action.is_empty() {
                held.view(asked.query)
            } else {
                held.act(asked.action, asked.body)
            });
        }
        if asked.family == "truststores" {
            let named = truststores::NamedTruststores {
                stores: self.truststores.get()?,
                audit: &self.directory.get()?.1,
                actor: actor_of(asked),
            };
            return Some(if asked.action.is_empty() {
                named.view()
            } else {
                named.act(asked.action, asked.body)
            });
        }
        if asked.family == "stored-certificates" {
            let certificates = self.stored_certificates()?;
            if asked.action.is_empty() {
                let who = match &text(&json!(asked.query), "user") {
                    none if none.is_empty() => {
                        text(&json!(asked.query), "username")
                    }
                    user => user.clone(),
                };
                return Some(certificates.of_person(&who));
            }
            let application = asked.path.contains("/applications/");
            let act = certificates.act(asked.action, application, asked.body);
            return Some(act);
        }
        if !matches!(asked.family, "pki" | "acme" | "est" | "scep") {
            return self.protocols.get()?.admin(asked);
        }
        let authority = self.authority.get()?;
        if asked.action.is_empty() {
            if let Some(answered) = self.view(asked) {
                return Some(answered);
            }
        }
        match asked.family {
            "pki" => self.pki(authority, asked),
            "acme" => self.acme(self.enroll.get()?, asked),
            "est" => self.est(self.enroll.get()?, asked),
            "scep" => self.scep(authority, self.enroll.get()?, asked),
            _ => None,
        }
    }
}
