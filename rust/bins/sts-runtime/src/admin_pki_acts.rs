// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `POST /admin-api/pki/{action}`'s acts on the certificate authority
//! (`admin-ui/pki_admin.ts`): the Root replaced, a branch built again, one
//! use case's Issuing CA reissued or replaced by an operator's own, its
//! certificates renewed, and a realm's branch removed. After each, whoever
//! holds a certificate under what changed is told by the Shared Signals
//! family (`service_signals.ts`).
//!
//! **THE LISTENERS FOLLOW THE PROCESS BRANCH** (`Listeners::follow_branch()`)
//! once the act is stored and before it is answered: presenting a chain that
//! was replaced is presenting one that is on a revocation list.

use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_core::realm::{self, RealmRegistry};
use sts_core::unit;
use sts_credentials::js::Object;
use sts_directory::{EntryExt, Field, LiveIndex};
use sts_mgmt_api::setup::Answered;
use sts_pki::authority::catalog::{use_case, PROCESS_SCOPE};
use sts_pki::authority::hierarchy::BuildOptions;
use sts_pki::authority::imported::ImportedCa;
use sts_pki::authority::{Authority, Refusal};
use sts_registers::js;
use sts_ssf::account_signals::{CertificateNames, Signal};
use sts_ssf::register::StoreError;
use sts_ssf::service_signals::{
    self, Because, CertificateNotice, Hierarchy, Holder, Snapshot,
};
use sts_trust::checks::Ask;
use sts_trust::door::Material;
use sts_trust::material::Cert;

use super::{ok, refused, text};
use crate::account_events::{Change, Signals};

/// The authority and the directory as `service_signals.ts` reads them.
struct Seen<'a> {
    authority: &'a Authority,
    registry: &'a RealmRegistry,
    index: &'a LiveIndex,
}

impl Hierarchy for Seen<'_> {
    fn root_serial(&self) -> Result<String, StoreError> {
        let root = self.authority.service_root();
        Ok(js::or_empty(root.as_ref().and_then(|r| r.get("serialHex"))))
    }

    fn row(&self, scope: &str) -> Result<Object, StoreError> {
        let mut out = Object::new();
        if let Some(Json::Object(row)) = self.authority.raw_row_for(scope) {
            // Of the tiers only what a chain is told by, and no key.
            let tier = |one: &Json| {
                json!({ "serialHex": one["serialHex"],
                        "certificatePem": one["certificatePem"],
                        "subject": one["subject"],
                        "createdAt": one["createdAt"] })
            };
            if let Some(one) = row.get("intermediate") {
                out.insert("intermediate".into(), tier(one));
            }
            if let Some(Json::Object(all)) = row.get("issuing") {
                let all = all.iter().map(|(id, one)| (id.clone(), tier(one)));
                out.insert("issuing".into(), Json::Object(all.collect()));
            }
            for name in ["certs", "issuedKeyPairs"] {
                if let Some(held) = row.get(name) {
                    out.insert(name.into(), held.clone());
                }
            }
        }
        Ok(out)
    }

    fn scopes(&self) -> Result<Vec<String>, StoreError> {
        Ok(self.authority.known_scopes())
    }

    fn is_revoked(
        &self,
        scope: &str,
        use_case: &str,
        serial: &str,
    ) -> Result<bool, StoreError> {
        Ok(self.authority.is_revoked(scope, use_case, serial).is_some())
    }

    fn names_in(&self, pem: &str) -> CertificateNames {
        crate::family_ssf::names_in(pem)
    }

    fn slot_holder(&self, slot: &Json) -> Option<Holder> {
        let (kind, id) = crate::trust::slot_holder(slot.as_str()?)?;
        Some(if kind == "person" {
            Holder::Person(id.to_string())
        } else {
            Holder::Application(id.to_string())
        })
    }

    fn realm_of(&self, scope: &str) -> Option<String> {
        self.registry.get(scope).map(|one| one.id.clone())
    }

    fn name_in(
        &self,
        realm: &str,
        subject: &str,
    ) -> Result<String, StoreError> {
        let subject = subject.to_lowercase();
        let uuid = subject.strip_prefix("urn:uuid:").unwrap_or(&subject);
        let held = self.index.holding(realm, Field::Uuid, uuid);
        let name = held.first().and_then(|(_, entry)| entry.first("uid"));
        Ok(name.unwrap_or_default().to_string())
    }
}

pub(super) struct PkiActs<'a> {
    pub authority: &'a Authority,
    pub registry: &'a Arc<RealmRegistry>,
    pub index: &'a LiveIndex,
    pub signals: &'a Signals,
    pub persistence: &'a sts_store::persistence::Persistence,
    pub door: &'a sts_trust::door::Door,
    /// `None` where this process has no TLS listener.
    pub listeners: Option<&'a Arc<crate::listeners::Listeners>>,
}

/// What a change to the hierarchy is told against.
type Before = Option<Snapshot>;

impl PkiActs<'_> {
    fn seen(&self) -> Seen<'_> {
        Seen {
            authority: self.authority,
            registry: self.registry,
            index: self.index,
        }
    }

    /// `signalsBefore()`: who holds what under the scope. An act is not
    /// refused because the holders could not be read; they are not told.
    fn before(&self, scope: &str, use_case: Option<&str>) -> Before {
        self.before_all(&[scope.to_string()], use_case)
    }

    fn before_all(&self, scopes: &[String], use_case: Option<&str>) -> Before {
        let now = chrono::Utc::now().timestamp_millis();
        service_signals::snapshot(&self.seen(), scopes, use_case, now)
            .map_err(|e| {
                tracing::warn!(
                    "pki: the certificates of {scopes:?} could not be read \
                     before a change to the hierarchy, so no \
                     credential-change is sent for them: {e}"
                );
            })
            .ok()
    }

    /// `signalsAfter()`, and what the act's answer says of it.
    fn after(&self, before: Before, action: &str) -> String {
        let Some(before) = before else {
            return String::new();
        };
        let seen = self.seen();
        let changed = match service_signals::hierarchy_changed(&seen, &before) {
            Ok(changed) => changed,
            Err(e) => {
                tracing::warn!(
                    "pki: whose certificates a change to the hierarchy \
                     reached could not be read, so nobody is told: {e}"
                );
                return String::new();
            }
        };
        let because = Because {
            via: format!("/admin/pki ({action})"),
            ..Because::default()
        };
        self.tell(&changed.notices, &because);
        let people = changed.updated + changed.revoked;
        if people == 0 {
            return String::new();
        }
        format!(
            " {people} certificate(s) held by people were affected — {} \
             re-issued, {} orphaned — and each holder's Shared Signals \
             receivers are sent a CAEP credential-change.",
            changed.updated, changed.revoked
        )
    }

    /// `fanOut()`: said in the holder's realm. The family sends each on a
    /// task of its own, so the act does not wait for a receiver.
    fn tell(&self, notices: &[CertificateNotice], because: &Because) {
        let seen = self.seen();
        for notice in notices {
            let Some((id, raised)) =
                service_signals::told_of(&seen, notice, because)
            else {
                continue;
            };
            let Some(home) = self.registry.get(&id) else {
                continue;
            };
            realm::run_sync(home, || {
                for one in raised {
                    let said = Json::Object(one.notice);
                    self.signals.say(match one.signal {
                        Signal::CredentialChange => Change::Credential(said),
                        _ => Change::Compromised(said),
                    });
                }
            });
        }
    }

    /// `caRevoked()`: an Issuing or Intermediate CA put on a list reaches
    /// every certificate beneath it. The sentence the act's answer gains.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(super) fn authority_revoked(
        &self,
        scope: &str,
        ca: &str,
        serial: &str,
        reason: &str,
    ) -> String {
        let now = chrono::Utc::now().timestamp_millis();
        let seen = self.seen();
        let reached =
            service_signals::ca_revoked(&seen, scope, ca, serial, reason, now);
        let (tier, notices) = match reached {
            Ok(("", _)) => return String::new(),
            Ok(reached) => reached,
            Err(e) => {
                tracing::warn!(
                    "pki: whose certificates a revoked authority reached \
                     could not be read, so nobody is told: {e}"
                );
                return String::new();
            }
        };
        self.tell(
            &notices,
            &Because {
                via: "/admin/pki (revoke-certificate)".into(),
                reason: reason.to_string(),
                ..Because::default()
            },
        );
        let tier = if tier == "issuing-ca" {
            "an Issuing CA"
        } else {
            "an Intermediate CA"
        };
        let compromise =
            if service_signals::COMPROMISE_REASONS.contains(&reason) {
                " and a RISC credential-compromise"
            } else {
                ""
            };
        format!(
            " It is {tier}, so {} certificate(s) held by people beneath it no \
             longer chain to anything a checking relying party accepts, and \
             each holder's Shared Signals receivers are sent a CAEP \
             credential-change{compromise}.",
            notices.len()
        )
    }

    /// `recertifyScope()`: the realm's own signing keys certified under its
    /// new authorities. How many are.
    fn signing_keys(&self, scope: &str) -> usize {
        if scope == PROCESS_SCOPE {
            return self.follow_branch(false);
        }
        let sets = self.persistence.key_sets();
        let Some(set) = sets.and_then(|all| all.open(scope)) else {
            return 0;
        };
        match self.authority.certify_key_set(scope, &set.blob) {
            Ok(done) => done.certified,
            Err(r) => {
                tracing::warn!(
                    "{}pki: the \"{scope}\" realm's keys were not certified: \
                     {}",
                    sts_core::log::tag(r.code),
                    r.sentence()
                );
                0
            }
        }
    }

    /// The listeners' own certificates, issued again once the act is stored:
    /// one that is undone must leave them on the chain it found. How many
    /// there are.
    fn follow_branch(&self, renew: bool) -> usize {
        let Some(listeners) = self.listeners else {
            return 0;
        };
        let all = listeners.clone();
        unit::after_commit(move || {
            all.follow_branch(renew);
        });
        listeners.issued_certificates()
    }

    /// `build-root`: the Root replaced and, in the same act, every branch
    /// rebuilt under it. A Root with the old Intermediates still hanging
    /// from the old one is a tree that does not chain to its own anchor.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn build_root(&self, body: &Json) -> Answered {
        let realms = self.registry.list();
        let realms: Vec<String> =
            realms.into_iter().map(|one| one.id.clone()).collect();
        let before = self.before_all(&realms, None);
        let asked =
            |name: &str| Some(text(body, name)).filter(|v| !v.is_empty());
        let built = self.authority.build_root(&BuildOptions {
            organisation: Some(
                self.authority.config().organisation_or_default(),
            ),
            key_alg: asked("keyAlg"),
            alt_key_alg: asked("altKeyAlg"),
            common_name: asked("commonName"),
            root_years: BuildOptions::from_json(body).root_years,
            ..BuildOptions::default()
        });
        let root = match built {
            Ok(root) => root,
            Err(r) => return refused(r.code, r.errors),
        };
        let mut rebuilt = 0;
        for scope in std::iter::once(PROCESS_SCOPE.to_string()).chain(realms) {
            if let Err(r) = self.authority.repair_branch(&scope) {
                tracing::error!(
                    "{}pki: the \"{scope}\" branch could not be rebuilt under \
                     the new Root: {}",
                    sts_core::log::tag(codes::STS_PKI_0104),
                    r.sentence()
                );
                continue;
            }
            self.signing_keys(&scope);
            rebuilt += 1;
        }
        let told = self.after(before, "build-root");
        ok(json!({
            "ok": true,
            "why": format!(
                "A new Root CA was built for this service, and {rebuilt} \
                 branch(es) were re-issued under it so the whole tree chains \
                 to it. ANYTHING TRUSTING THE OLD ROOT NO LONGER TRUSTS THIS \
                 SERVICE — the new Root is on this page and at GET \
                 /admin-api/pki. The signing keys themselves are unchanged, \
                 so nothing that verifies against the published JWKS is \
                 affected.{told}"
            ),
            "root": super::describe_root(&root),
        }))
    }

    /// One of this file's acts, the scope already read off the body.
    #[tracing::instrument(level = "debug", skip(self, body))]
    pub(super) fn act(
        &self,
        action: &str,
        scope: &str,
        body: &Json,
    ) -> Answered {
        let use_case = text(body, "useCase");
        let done = match action {
            "build-scope" => self.build(scope, body),
            "reissue-use-case" => self.reissue(scope, &use_case),
            "recertify" => self.recertify(scope, &use_case),
            "import-ca" => self.import(scope, &use_case, body),
            _ => self.clear(scope),
        };
        match done {
            Ok(why) => ok(json!({ "ok": true, "why": why })),
            Err(r) => refused(r.code, r.errors),
        }
    }

    fn build(&self, scope: &str, body: &Json) -> Result<String, Refusal> {
        let asked =
            |name: &str| Some(text(body, name)).filter(|v| !v.is_empty());
        let before = self.before(scope, None);
        self.authority.build_scope(
            scope,
            &BuildOptions {
                key_alg: asked("keyAlg"),
                alt_key_alg: asked("altKeyAlg"),
                organisation: Some(
                    self.authority.config().organisation_or_default(),
                ),
                replace_imported: js::truthy(&body["replaceImported"]),
                ..BuildOptions::default()
            },
        )?;
        let again = self.signing_keys(scope);
        let told = self.after(before, "build-scope");
        Ok(format!(
            "That branch was rebuilt — a new Intermediate CA and a new Issuing \
             CA for every use case under it — and {again} certificate(s) were \
             re-minted from the new authorities. The Root is untouched, \
             because every other scope hangs from it.{told}"
        ))
    }

    fn reissue(&self, scope: &str, id: &str) -> Result<String, Refusal> {
        let before = self.before(scope, Some(id));
        let mut done = self.authority.reissue_use_case(scope, id)?;
        done.done += self.of_the_listeners(scope, id);
        let told = self.after(before, "reissue-use-case");
        Ok(format!(
            "The {id} Issuing CA was re-issued from this scope's Intermediate \
             with a new key pair, and {} certificate(s) under it were \
             re-minted from it. Every other use case is untouched, which is \
             the whole reason each has an authority of its own.{told}",
            done.done
        ))
    }

    fn recertify(&self, scope: &str, id: &str) -> Result<String, Refusal> {
        let before = self.before(scope, Some(id));
        let mut done = self.authority.recertify_use_case(scope, id)?;
        done.done += self.of_the_listeners(scope, id);
        let told = self.after(before, "recertify");
        Ok(format!(
            "{} certificate(s) were renewed under the same {id} Issuing CA, \
             with fresh serials and a fresh validity window. THE KEYS ARE \
             UNTOUCHED — this is a renewal rather than a regeneration, so \
             nothing that verifies against the published keys stops \
             verifying.{told}",
            done.done
        ))
    }

    /// The listeners' certificates are the process TLS Issuing CA's.
    fn of_the_listeners(&self, scope: &str, id: &str) -> usize {
        match (scope, id) {
            (PROCESS_SCOPE, "tls") => self.follow_branch(true),
            _ => 0,
        }
    }

    /// `importCa()`: read, held to the realm's rules for an imported
    /// authority where paranoid PKI is on, then put into the branch.
    fn import(
        &self,
        scope: &str,
        id: &str,
        body: &Json,
    ) -> Result<String, Refusal> {
        let ca = ImportedCa::read(
            &text(body, "certificatePem"),
            &text(body, "privateKeyPem"),
        )?;
        let tiers = self.authority.raw_chain_for(scope);
        let chain = tiers.iter().flatten().filter_map(|tier| {
            let pem = tier["certificatePem"].as_str()?;
            (!pem.is_empty()).then(|| Cert::from(pem))
        });
        let is_root = id == "root";
        let chain = if is_root { Vec::new() } else { chain.collect() };
        let mut material = Material::of(ca.certificate_pem(), chain);
        material.pinned = is_root;
        let variant = if is_root { "root" } else { "" };
        let ask = Ask {
            realm: self.registry.get(scope).map(|one| one.id.clone()),
            variant: variant.to_string(),
            ..Ask::default()
        };
        let verdict =
            super::finish(self.door.assess("ca-import", &material, &ask))
                .map_err(|fault| {
                    Refusal::new(
                        codes::STS_PKI_0259,
                        format!("That authority is refused: {}", fault.why),
                    )
                })?;
        if !verdict.ok {
            return Err(Refusal::new(
                verdict.code.unwrap_or(codes::STS_PKI_0259),
                format!("That authority is refused: {}", verdict.why),
            ));
        }
        let before = self.before(scope, Some(id));
        if id == "root" {
            self.authority.import_root(&ca);
            let told = self.after(before, "import-ca");
            return Ok(format!(
                "That CA is now this service's Root. **EVERY BRANCH MUST BE \
                 REBUILT UNDER IT** — the Intermediates still hanging from \
                 the old Root chain to nothing, and until they are rebuilt \
                 every path check in this service fails. Press Rebuild on \
                 each scope below.{told}"
            ));
        }
        let mut done = self.authority.import_issuing(scope, id, &ca)?;
        done.done += self.of_the_listeners(scope, id);
        let told = self.after(before, "import-ca");
        let label = use_case(id).map_or(id, |uc| uc.label);
        Ok(format!(
            "That CA is now the {label} authority for this scope, and {} \
             certificate(s) were re-minted from it. **IT IS NOT UNDER THIS \
             SERVICE'S ROOT** unless you issued it from one — so what it signs \
             chains to YOUR anchor, which is the point of importing one, and \
             this service's own Root no longer covers those \
             certificates.{told}",
            done.done
        ))
    }

    fn clear(&self, scope: &str) -> Result<String, Refusal> {
        let before = self.before(scope, None);
        let issued = self.authority.clear_chain(scope)?;
        let told = self.after(before, "clear");
        Ok(format!(
            "The \"{}\" realm's certificate authority was removed. {issued} \
             certificate(s) were issued from it and every one of them now \
             chains to nothing. The key pairs are still on the application \
             entries and will still SIGN — what stopped is this service \
             being able to see that it issued them.{told}",
            Self::label()
        ))
    }

    fn label() -> String {
        let here = realm::current();
        match here.name.is_empty() {
            true => here.id.clone(),
            false => here.name.clone(),
        }
    }

    /// `build`: the realm's whole branch, by the console's fields.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn build_chain(&self, scope: &str, body: &Json) -> Answered {
        let mut options = BuildOptions::from_json(body);
        if options.organisation.is_none() {
            let org = self.authority.config().organisation_or_default();
            options.organisation = Some(org);
        }
        let before = self.before(scope, None);
        if let Err(r) = self.authority.build_scope(scope, &options) {
            return refused(r.code, vec![r.sentence()]);
        }
        let again = self.signing_keys(scope);
        let told = self.after(before, "build");
        ok(json!({
            "ok": true,
            "why": format!(
                "A three-tier certificate authority was built for the \
                 \"{}\" realm, and {again} certificate(s) this realm's own \
                 signing keys publish were re-minted from it. Anything else \
                 issued from a PREVIOUS hierarchy now chains to nothing — \
                 this service keeps no copy of what it issued, so none of it \
                 can be listed.{told}",
                Self::label()
            ),
            "chain": super::describe_chain(self.authority, scope),
        }))
    }
}
