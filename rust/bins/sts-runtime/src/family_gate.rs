// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE ACCESS GATE AS A PROTOCOL FAMILY ASKS IT (`common/access_gate.ts`,
//! `xacml/xacml_pep_access.ts`): `sts-pdp`'s gate over the families' own
//! registers, so a realm's `access-control` policy decides at every door
//! and not only the built-in document.
//!
//! **WHAT IT CANNOT ANSWER IS A FAULT AND NEVER A PERMIT**: a realm with no
//! directory is an `Err` here, and `sts-pdp` refuses on it in product mode
//! as Node does. [`Engines`] is the same register-backed engine for the
//! console's role pages (`admin_roles.rs`), the one door here that writes a
//! policy: a dynamic role's own.

use std::sync::{Arc, PoisonError};

use serde_json::{json, Map, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::mode::Mode;
use sts_core::realm::{self, RealmRegistry};
use sts_core::settings::Settings;
use sts_directory::EntryExt;
use sts_pdp::access::{AccessGate, AccessPep};
use sts_pdp::answer::Answer;
use sts_pdp::engine::Engine;
use sts_pdp::ports::{
    Asked, Environment, Fault, Information, Journal, OwnedObject,
    PolicyDirectory, Registers as PdpRegisters, StoredPolicy,
};
use sts_pdp::reactions::{ReactionPep, Reactions};
use sts_pdp::store::PolicyStore;
use sts_registers::port::Settings as _;
use sts_registers::roles::Who;

use crate::admin_api::{LiveDir, RegSettings, Registers};
use crate::policy_watch::PolicyWatch;

type Object = Map<String, Json>;

/// Runs `f` with a realm of the register ambient. `None` where there is no
/// such realm.
/// A hot path, so it carries no span (the logging rule's exemption).
pub(crate) fn within<R>(
    registry: &RealmRegistry,
    id: &str,
    f: impl FnOnce() -> R,
) -> Option<R> {
    if realm::current_id() == id {
        return Some(f());
    }
    registry.get(id).map(|one| realm::run_sync(one, f))
}

/// A hot path, so it carries no span (the logging rule's exemption).
pub(crate) fn no_realm(id: &str) -> Fault {
    Fault(format!("there is no realm \"{id}\""))
}

pub(crate) struct RuntimeEnvironment {
    settings: Arc<Settings>,
    mode: Arc<Mode>,
    registry: Arc<RealmRegistry>,
}

impl RuntimeEnvironment {
    // A predicate of the realm's mode; `false`, the stricter answer of the
    // two asked here, where it cannot be told.
    fn predicate(&self, realm: &str, name: &str) -> bool {
        within(&self.registry, realm, || self.mode.predicate(name))
            .flatten()
            .unwrap_or(false)
    }
}

impl Environment for RuntimeEnvironment {
    fn value(&self, realm: &str, key: &str) -> Json {
        let settings = RegSettings(self.settings.clone());
        within(&self.registry, realm, || settings.value(key))
            .unwrap_or(Json::Null)
    }
    fn mode(&self, realm: &str) -> String {
        within(&self.registry, realm, || self.mode.current())
            .unwrap_or("product")
            .to_string()
    }
    fn fails_open_on_policy_fault(&self, realm: &str) -> bool {
        self.predicate(realm, "failsOpenOnPolicyFault")
    }
    fn issues_through_undeclared_protocols(&self, realm: &str) -> bool {
        self.predicate(realm, "issuesThroughUndeclaredProtocols")
    }
}

/// `ou=policies` over the families' copy of the directory.
struct Policies {
    dir: Arc<LiveDir>,
    settings: Arc<Settings>,
    audit: Arc<sts_audit::AuditLog>,
}

// `isApplicationPolicy()`: which of the two ceilings (#1210) an entry is
// counted against.
fn is_application_policy(entry: &sts_directory::Entry) -> bool {
    entry
        .values("xacmlapplication")
        .iter()
        .any(|v| !v.is_empty())
}

impl Policies {
    // `auditPolicyDirectory()`.
    fn audited(&self, action: &str, dn: &str, names: Vec<String>, new: bool) {
        self.audit.audit(&json!({
            "action": action, "actor": "", "protocol": "LDAP",
            "detail": format!(
                "{} {dn} with {}.",
                if new { "Created" } else { "Changed" },
                names.join(", ")
            ),
        }));
    }

    // Whether a new entry fits: its own kind's ceiling, then the
    // directory's.
    fn has_room(
        &self,
        tree: &sts_directory::Directory,
        r: usize,
        dn: &str,
        for_application: bool,
    ) -> bool {
        let held = tree
            .in_container(r, "policies")
            .into_iter()
            .filter(|e| is_application_policy(e) == for_application)
            .count() as i64;
        let most = |key: &str| self.settings.value_of(key).as_int();
        let (code, key) = if for_application {
            (codes::STS_FGA_0024, "xacml.maxApplicationPolicies")
        } else {
            (codes::STS_LDAP_0037, "xacml.maxPolicies")
        };
        if held >= most(key) {
            tracing::warn!(
                "{}ldap: not creating {dn}; ou=policies holds its maximum \
                 of {} ({key}).",
                tag(code),
                most(key)
            );
            return false;
        }
        let total: usize = tree.realms().iter().map(|t| t.entries.len()).sum();
        if total as i64 >= most("ldap.maxEntries") {
            tracing::warn!(
                "{}ldap: not creating {dn}; the directory holds its maximum \
                 of {} entries.",
                tag(codes::STS_LDAP_0007),
                most("ldap.maxEntries")
            );
            return false;
        }
        true
    }
}

// A policy's entry under `ou=policies`, by its name.
/// A hot path, so it carries no span (the logging rule's exemption).
pub(crate) fn policy_entry<'t>(
    tree: &'t sts_directory::Directory,
    r: usize,
    name: &str,
) -> Option<&'t sts_directory::Entry> {
    tree.in_container(r, "policies")
        .into_iter()
        .find(|e| e.first("cn").unwrap_or("").eq_ignore_ascii_case(name))
}

fn values_of(value: &Json) -> Vec<String> {
    match value {
        Json::Array(list) => list.iter().flat_map(values_of).collect(),
        Json::Null => Vec::new(),
        Json::String(text) => vec![text.clone()],
        other => vec![other.to_string()],
    }
}

impl PolicyDirectory for Policies {
    fn all(&self, realm: &str) -> Asked<Vec<StoredPolicy>> {
        let (_, rows) = self
            .dir
            .container(realm, "policies")
            .ok_or_else(|| no_realm(realm))?;
        Ok(rows
            .iter()
            .map(|e| StoredPolicy {
                name: e.first("cn").map(str::to_string).unwrap_or_else(|| {
                    sts_directory::Directory::username_of_dn(&e.dn)
                }),
                dn: e.dn.clone(),
                attributes: attributes_of(e),
            })
            .collect())
    }
    fn generation(&self, realm: &str) -> Asked<Option<String>> {
        let (changed, _) = self
            .dir
            .container(realm, "policies")
            .ok_or_else(|| no_realm(realm))?;
        Ok(changed.map(|n| n.to_string()))
    }
    // `writePolicy()`: created or replaced whole.
    fn write(
        &self,
        realm: &str,
        name: &str,
        attributes: &Object,
    ) -> Asked<bool> {
        let mut to_write: Vec<(String, Vec<String>)> =
            vec![("cn".to_string(), vec![name.to_string()])];
        to_write
            .extend(attributes.iter().map(|(k, v)| (k.clone(), values_of(v))));
        let for_application = to_write.iter().any(|(k, v)| {
            k.eq_ignore_ascii_case("xacmlapplication")
                && v.iter().any(|one| !one.is_empty())
        });
        let (dn, is_new) = {
            let mut tree =
                self.dir.tree.lock().unwrap_or_else(PoisonError::into_inner);
            let r = LiveDir::realm_index(&tree, realm)
                .ok_or_else(|| no_realm(realm))?;
            let before = policy_entry(&tree, r, name).map(|e| {
                (e.dn.clone(), e.origin.clone(), e.created_at.clone())
            });
            let is_new = before.is_none();
            let (dn, origin, created) = before.unwrap_or_else(|| {
                let base = &tree.realms()[r].base;
                let dn = format!("cn={name},ou=policies,{base}");
                (dn, Some("xacml".to_string()), None)
            });
            if is_new && !self.has_room(&tree, r, &dn, for_application) {
                return Ok(false);
            }
            tree.put_entry(r, &dn, &to_write, origin.as_deref(), None)
                .map_err(|e| Fault(e.message))?;
            if let Some(created) = created {
                tree.restamp_created(r, &dn, &created);
            }
            (dn, is_new)
        };
        let mut names: Vec<String> = to_write
            .into_iter()
            .map(|(k, _)| k.to_lowercase())
            .collect();
        names.sort();
        let action = if is_new {
            "entry.create"
        } else {
            "entry.update"
        };
        self.audited(action, &dn, names, is_new);
        Ok(true)
    }
    // `deletePolicy()`.
    fn delete(&self, realm: &str, name: &str) -> Asked<bool> {
        let removed = {
            let mut tree =
                self.dir.tree.lock().unwrap_or_else(PoisonError::into_inner);
            let r = LiveDir::realm_index(&tree, realm)
                .ok_or_else(|| no_realm(realm))?;
            let dn = policy_entry(&tree, r, name).map(|e| e.dn.clone());
            dn.and_then(|dn| tree.remove_entry(r, &dn, "policies"))
        };
        let Some(gone) = removed else {
            return Ok(false);
        };
        let mut names: Vec<String> = gone.attributes.keys().cloned().collect();
        names.sort();
        self.audited("entry.delete", &gone.dn, names, false);
        Ok(true)
    }
}

/// A hot path (once an entry), so it carries no span.
pub(crate) fn attributes_of(entry: &sts_directory::Entry) -> Object {
    entry
        .attributes
        .iter()
        .map(|(k, v)| (k.clone(), json!(v)))
        .collect()
}

struct Registered {
    registry: Arc<RealmRegistry>,
    apps: Arc<sts_registers::applications::ApplicationRegistry>,
    roles: Arc<sts_registers::roles::Roles>,
    ownership: Arc<sts_registers::ownership::Ownership>,
    dir: Arc<LiveDir>,
}

impl Registered {
    fn asked<R>(&self, realm: &str, f: impl FnOnce() -> R) -> Asked<R> {
        within(&self.registry, realm, f).ok_or_else(|| no_realm(realm))
    }
}

impl PdpRegisters for Registered {
    fn required_roles_of(
        &self,
        realm: &str,
        application: &str,
    ) -> Asked<Vec<String>> {
        self.asked(realm, || self.apps.required_roles_of(application))
    }
    fn requires_narrowed_roles(
        &self,
        realm: &str,
        application: &str,
    ) -> Asked<bool> {
        self.asked(realm, || self.apps.requires_narrowed_roles(application))
    }
    fn roles_of(&self, realm: &str, subject: &Object) -> Asked<Vec<String>> {
        let who = Who::from_json(&Json::Object(subject.clone()));
        // No groups given is NO GROUP, as Node has it: a door whose caller
        // may hold a role through one says which.
        self.asked(realm, || self.roles.roles_of(&who))
    }
    fn roles_in_claims(&self, realm: &str, claims: &Json) -> Vec<String> {
        self.asked(realm, || self.roles.roles_in_claims(claims))
            .unwrap_or_default()
    }
    fn configured_roles_of(
        &self,
        realm: &str,
        subject: &Object,
    ) -> Asked<Vec<String>> {
        let who = Who::from_json(&Json::Object(subject.clone()));
        self.asked(realm, || self.roles.configured_roles_of(&who))
    }
}

impl Information for Registered {
    fn entry_of(&self, realm: &str, subject: &str) -> Asked<Option<Object>> {
        self.dir.with(|t| {
            let r = LiveDir::realm_index(t, realm)
                .ok_or_else(|| no_realm(realm))?;
            Ok(t.locate(r, subject).map(attributes_of))
        })
    }
    fn object_of(
        &self,
        realm: &str,
        kind: &str,
        id: &str,
    ) -> Asked<Option<OwnedObject>> {
        let facts = self.asked(realm, || self.ownership.object_of(kind, id))?;
        if facts["found"] != json!(true) {
            return Ok(None);
        }
        Ok(Some(OwnedObject {
            owners: strings(&facts["owners"]),
            protected: facts["protected"] == json!(true),
        }))
    }
    fn owner_identity_of(
        &self,
        realm: &str,
        person: &str,
    ) -> Asked<Vec<String>> {
        self.asked(realm, || {
            strings(&self.ownership.identity_of(person)["keys"])
        })
    }
}

fn strings(list: &Json) -> Vec<String> {
    list.as_array()
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect()
}

pub(crate) struct AuditJournal {
    audit: Arc<sts_audit::AuditLog>,
    registry: Arc<RealmRegistry>,
    watch: Arc<PolicyWatch>,
}

impl Journal for AuditJournal {
    fn audit(&self, realm: &str, row: Object) {
        let row = Json::Object(row);
        if within(&self.registry, realm, || self.audit.audit(&row)).is_none() {
            tracing::warn!("xacml: a decision in no realm was not recorded.");
        }
    }
    fn record(&self, realm: &str, asker: &str, decision: &str, allowed: bool) {
        self.watch.monitor.record(realm, asker, decision, allowed);
    }
}

/// The XACML engine over the registers, and what an enforcement point
/// needs beside it.
pub(crate) struct Engines {
    pub engine: Arc<Engine>,
    pub store: Arc<PolicyStore>,
    pub journal: Arc<dyn Journal>,
    pub(crate) environment: Arc<RuntimeEnvironment>,
}

impl Engines {
    /// The enforcement point of an application's own policy.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn fga(&self) -> sts_pdp::fga::FgaPep {
        sts_pdp::fga::FgaPep::new(self.engine.clone(), self.journal.clone())
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn over(
        settings: &Arc<Settings>,
        mode: &Arc<Mode>,
        registry: &Arc<RealmRegistry>,
        audit: &Arc<sts_audit::AuditLog>,
        registers: &Registers,
        watch: &Arc<PolicyWatch>,
    ) -> Engines {
        let environment = Arc::new(RuntimeEnvironment {
            settings: settings.clone(),
            mode: mode.clone(),
            registry: registry.clone(),
        });
        let registered = Arc::new(Registered {
            registry: registry.clone(),
            apps: registers.apps.clone(),
            roles: registers.roles.clone(),
            ownership: registers.ownership.clone(),
            dir: registers.dir.clone(),
        });
        let store = Arc::new(PolicyStore::new(
            Arc::new(Policies {
                dir: registers.dir.clone(),
                settings: settings.clone(),
                audit: audit.clone(),
            }),
            None,
            Some(watch.observer()),
        ));
        Engines {
            engine: Arc::new(Engine::new(
                store.clone(),
                environment.clone(),
                registered.clone(),
                registered,
            )),
            store,
            journal: Arc::new(AuditJournal {
                audit: audit.clone(),
                registry: registry.clone(),
                watch: watch.clone(),
            }),
            environment,
        }
    }
}

/// `accessGate`: the one door a family asks through.
pub struct Access {
    gate: AccessGate,
    /// `xacml/xacml_signal_pep.ts`, over the same policies.
    reactions: ReactionPep,
}

impl Access {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn new(engines: &Engines) -> Access {
        let engine = engines.engine.clone();
        let pep =
            Arc::new(AccessPep::new(engine.clone(), engines.journal.clone()));
        Access {
            gate: AccessGate::new(Some(pep), engines.environment.clone()),
            reactions: ReactionPep::new(engine),
        }
    }

    /// `accessGate.check(asked)` in the ambient realm, `asked` as Node's
    /// callers write it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn check(&self, asked: &Json) -> Answer {
        self.gate.check(&realm::current_id(), asked)
    }

    /// `xacmlRiskPep.decide(change)` in the ambient realm: what a change of
    /// a person's risk sets off. An `Err` permits nothing.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn on_risk(&self, change: &Json) -> Asked<Reactions> {
        self.reactions.on_risk(&realm::current_id(), change)
    }

    /// `xacmlSignalPep.decide(signal)` in the ambient realm: what a
    /// received security event sets off. An `Err` is a fault, and permits
    /// nothing.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn on_signal(&self, event: &Json) -> Asked<Reactions> {
        self.reactions.on_signal(&realm::current_id(), event)
    }
}
