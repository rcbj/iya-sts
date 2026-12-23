// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE ACCESS GATE AS A PROTOCOL FAMILY ASKS IT (`common/access_gate.ts`,
//! `xacml/xacml_pep_access.ts`): `sts-pdp`'s gate over the families' own
//! registers, so a realm's `access-control` policy decides at every door
//! and not only the built-in document.
//!
//! **WHAT IT CANNOT ANSWER IS A FAULT AND NEVER A PERMIT**: a realm with no
//! directory is an `Err` here, and `sts-pdp` refuses on it in product mode
//! as Node does. A write of a policy is refused: the console's policy pages
//! are the XACML family's.

use std::sync::Arc;

use serde_json::{json, Map, Value as Json};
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
use crate::family::FamilyDeps;

type Object = Map<String, Json>;

/// Runs `f` with a realm of the register ambient. `None` where there is no
/// such realm.
fn within<R>(
    registry: &RealmRegistry,
    id: &str,
    f: impl FnOnce() -> R,
) -> Option<R> {
    if realm::current_id() == id {
        return Some(f());
    }
    registry.get(id).map(|one| realm::run_sync(one, f))
}

fn no_realm(id: &str) -> Fault {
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
struct Policies(Arc<LiveDir>);

impl PolicyDirectory for Policies {
    fn all(&self, realm: &str) -> Asked<Vec<StoredPolicy>> {
        let (_, rows) = self
            .0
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
            .0
            .container(realm, "policies")
            .ok_or_else(|| no_realm(realm))?;
        Ok(changed.map(|n| n.to_string()))
    }
    fn write(&self, _: &str, _: &str, _: &Object) -> Asked<bool> {
        Ok(false)
    }
    fn delete(&self, _: &str, _: &str) -> Asked<bool> {
        Ok(false)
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
}

impl Journal for AuditJournal {
    fn audit(&self, realm: &str, row: Object) {
        let row = Json::Object(row);
        if within(&self.registry, realm, || self.audit.audit(&row)).is_none() {
            tracing::warn!("xacml: a decision in no realm was not recorded.");
        }
    }
    // The decision counters are the XACML monitor's, which is not here yet.
    fn record(&self, realm: &str, asker: &str, decision: &str, allowed: bool) {
        tracing::debug!(realm, asker, decision, allowed, "xacml: decided");
    }
}

/// The PDP over the families' registers, which every gate here asks.
pub(crate) struct Decisions {
    pub(crate) engine: Arc<Engine>,
    pub(crate) store: Arc<PolicyStore>,
    pub(crate) environment: Arc<RuntimeEnvironment>,
    pub(crate) journal: Arc<AuditJournal>,
}

impl Decisions {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn new(deps: &FamilyDeps, registers: &Registers) -> Decisions {
        let environment = Arc::new(RuntimeEnvironment {
            settings: deps.settings.clone(),
            mode: deps.mode.clone(),
            registry: deps.registry.clone(),
        });
        let registered = Arc::new(Registered {
            registry: deps.registry.clone(),
            apps: registers.apps.clone(),
            roles: registers.roles.clone(),
            ownership: registers.ownership.clone(),
            dir: registers.dir.clone(),
        });
        let store = Arc::new(PolicyStore::new(
            Arc::new(Policies(registers.dir.clone())),
            None,
            None,
        ));
        Decisions {
            engine: Arc::new(Engine::new(
                store.clone(),
                environment.clone(),
                registered.clone(),
                registered,
            )),
            store,
            environment,
            journal: Arc::new(AuditJournal {
                audit: deps.audit.clone(),
                registry: deps.registry.clone(),
            }),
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
    pub(crate) fn new(decisions: &Decisions) -> Access {
        let engine = decisions.engine.clone();
        let pep =
            Arc::new(AccessPep::new(engine.clone(), decisions.journal.clone()));
        Access {
            gate: AccessGate::new(Some(pep), decisions.environment.clone()),
            reactions: ReactionPep::new(engine),
        }
    }

    /// `accessGate.check(asked)` in the ambient realm, `asked` as Node's
    /// callers write it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn check(&self, asked: &Json) -> Answer {
        self.gate.check(&realm::current_id(), asked)
    }

    /// `xacmlSignalPep.decide(signal)` in the ambient realm: what a
    /// received security event sets off. An `Err` is a fault, and permits
    /// nothing.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn on_signal(&self, event: &Json) -> Asked<Reactions> {
        self.reactions.on_signal(&realm::current_id(), event)
    }
}
