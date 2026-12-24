// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT THE REMOTE ENFORCEMENT POINTS' REGISTER RESTS ON (#444): `ou=peps`
//! and `ou=pepClusters` over a copy of the directory, the accounts the
//! points sign in as, the realm's applications, roles and mode, and its
//! certificate authority. The console and the points' own doors each have
//! one over their own copy, and [`PepShared`] is what the two share.

use std::net::IpAddr;
use std::sync::{Arc, PoisonError};

use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::mode::Mode;
use sts_core::realm::{self, RealmRegistry};
use sts_core::realm_lifecycle::{ForgetsRealm, RealmLifecycle};
use sts_core::realm_store::{RealmMap, StoreHandles, StoreSpec};
use sts_core::settings::Settings;
use sts_directory::{Directory, EntryExt};
use sts_enroll::assertion_keys::{Asked as KeyAsked, By};
use sts_oauth::clients::Clients;
use sts_pap::peps::acts::PepAdmin;
use sts_pap::peps::binding::Binding;
use sts_pap::peps::certificates::Certificates;
use sts_pap::peps::clusters::Clusters;
use sts_pap::peps::ports::{
    Account, ListenerLeaf, LivenessStore, PepAccounts, PepAuthority,
    PepDirectory, PepKeys, PepRegisters, RequestedKey, StoredEntry,
};
use sts_pap::peps::registry::{merge_liveness, Latest, Liveness, Registry};
use sts_pap::peps::settings::Permits;
use sts_pdp::js::{self, Object};
use sts_pdp::ports::{Asked, Fault};
use sts_pdp::store::Refused;
use sts_pki::authority::catalog;
use sts_pki::authority::hierarchy::{CertifySpec, Refusal};
use sts_pki::x509::read::Certificate;
use sts_registers::applications::ApplicationRegistry;
use sts_registers::roles::{Roles, Who};

use crate::admin_api::{LiveDir, Registers};
use crate::admin_families::{finish, AdminFamilies};
use crate::family_gate::{attributes_of, no_realm, within, Engines};
use crate::policy_watch;

const PEPS: &str = "peps";
const CLUSTERS: &str = "pepClusters";
const CLUSTERS_DESCRIPTION: &str =
    "Logical clusters of remote XACML Policy Enforcement Points that share \
     one configuration: the reverse proxy, the managed settings and the \
     listener definitions are held on the cluster once, and every member \
     pulls them as its own, differing only in its name and its addresses. \
     xacml/xacml_pep_clusters.ts holds the schema.";
/// `CSR_SIGNING_KEY_ALGS`.
const REQUEST_KEYS: [&str; 4] = ["ec-p256", "rsa-2048", "rsa-3072", "rsa-4096"];
/// `TLS_SERVER_KEY_ALGS`.
const LISTENER_KEYS: [&str; 6] = [
    "ec-p256", "ec-p384", "ec-p521", "rsa-2048", "rsa-3072", "rsa-4096",
];

/// What the console and the doors share of the points.
pub(crate) struct PepShared {
    pub settings: Arc<Settings>,
    pub mode: Arc<Mode>,
    pub registry: Arc<RealmRegistry>,
    pub audit: Arc<sts_audit::AuditLog>,
    /// The certificate authority and the assertion keys, once they are open.
    pub families: Arc<AdminFamilies>,
    pub nudger: Arc<crate::pep_nudge::Nudger>,
    liveness: Arc<Heard>,
    latest: Arc<Latest>,
}

impl ForgetsRealm for PepShared {
    fn forget_realm(&self, realm: &str) {
        locked(&self.latest).retain(|(at, _), _| at != realm);
    }
}

impl PepShared {
    /// Declares the points' last words, so it is made before the store
    /// opens.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn declare(
        from: &crate::admin_api::AdminParts,
        families: Arc<AdminFamilies>,
    ) -> Arc<PepShared> {
        let shared = Arc::new(PepShared {
            settings: from.settings.clone(),
            mode: from.mode.clone(),
            registry: from.registry.clone(),
            audit: from.audit.clone(),
            nudger: Arc::new(crate::pep_nudge::Nudger::new(
                from,
                families.clone(),
            )),
            families,
            liveness: Arc::new(Heard::declare(&from.lifecycle, &from.handles)),
            latest: Arc::default(),
        });
        from.lifecycle.forgotten_by(&shared);
        shared
    }

    /// The register and its acts over one copy of the directory.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn over(
        self: &Arc<Self>,
        registers: &Registers,
        engines: &Engines,
    ) -> PepAdmin {
        let entries = Arc::new(Entries {
            dir: registers.dir.clone(),
            settings: self.settings.clone(),
            audit: self.audit.clone(),
        });
        let accounts = Arc::new(Accounts {
            dir: registers.dir.clone(),
            apps: registers.apps.clone(),
            roles: registers.roles.clone(),
            registry: self.registry.clone(),
        });
        let registered = Arc::new(Registered {
            dir: registers.dir.clone(),
            apps: registers.apps.clone(),
            clients: registers.clients.clone(),
            roles: registers.roles.clone(),
            settings: self.settings.clone(),
            mode: self.mode.clone(),
            registry: self.registry.clone(),
        });
        let registry = Arc::new(Registry::new(
            entries,
            registered,
            engines.engine.clone(),
            self.liveness.clone(),
            self.latest.clone(),
        ));
        let clusters = Arc::new(Clusters::new(registry.clone()));
        let binding = Arc::new(Binding {
            accounts,
            registry: registry.clone(),
            journal: engines.journal.clone(),
        });
        let issuing = Arc::new(Issuing {
            families: self.families.clone(),
            registry: self.registry.clone(),
        });
        PepAdmin {
            registry,
            clusters: clusters.clone(),
            certificates: Certificates {
                authority: issuing.clone(),
                keys: issuing,
                binding,
                journal: engines.journal.clone(),
            },
            nudge: Arc::new(crate::pep_nudge::Told {
                nudger: self.nudger.clone(),
                clusters: Arc::downgrade(&clusters),
            }),
            store: engines.store.clone(),
            journal: engines.journal.clone(),
        }
    }
}

// ---------------------------------------------------------------------------
// `xacml_pep_registry.liveness`.
// ---------------------------------------------------------------------------

struct Heard(RealmMap<Json>);

impl Heard {
    fn declare(
        lifecycle: &Arc<RealmLifecycle>,
        handles: &Arc<StoreHandles>,
    ) -> Heard {
        let spec = StoreSpec {
            observation: true,
            merge_row: Some(Arc::new(merge_liveness)),
            ..StoreSpec::persisted("xacml_pep_registry.liveness")
        };
        Heard(RealmMap::new(lifecycle, handles, spec))
    }
}

impl LivenessStore for Heard {
    fn get(&self, realm: &str, name: &str) -> Option<Liveness> {
        let row = self.0.in_realm(realm).get(name)?;
        match serde_json::from_value(row) {
            Ok(row) => Some(row),
            Err(why) => {
                tracing::debug!("a point's last word does not read: {why}");
                None
            }
        }
    }
    fn set(&self, realm: &str, name: &str, row: Liveness) {
        self.0.in_realm(realm).set(name, json!(row));
    }
    fn delete(&self, realm: &str, name: &str) {
        self.0.in_realm(realm).delete(name);
    }
}

// ---------------------------------------------------------------------------
// The entries.
// ---------------------------------------------------------------------------

struct Entries {
    dir: Arc<LiveDir>,
    settings: Arc<Settings>,
    audit: Arc<sts_audit::AuditLog>,
}

fn values_of(value: &Json) -> Vec<String> {
    match value {
        Json::Array(list) => list.iter().flat_map(values_of).collect(),
        Json::Null => Vec::new(),
        Json::String(text) => vec![text.clone()],
        other => vec![other.to_string()],
    }
}

fn entry_named<'t>(
    tree: &'t Directory,
    r: usize,
    ou: &str,
    name: &str,
) -> Option<&'t sts_directory::Entry> {
    tree.in_container(r, ou)
        .into_iter()
        .find(|e| e.first("cn").unwrap_or("").eq_ignore_ascii_case(name))
}

impl Entries {
    fn all(&self, realm: &str, ou: &str) -> Asked<Vec<StoredEntry>> {
        let (_, rows) = self
            .dir
            .container(realm, ou)
            .ok_or_else(|| no_realm(realm))?;
        Ok(rows
            .iter()
            .map(|e| StoredEntry {
                name: e
                    .first("cn")
                    .map(str::to_string)
                    .unwrap_or_else(|| Directory::username_of_dn(&e.dn)),
                dn: e.dn.clone(),
                attributes: attributes_of(e),
            })
            .collect())
    }

    fn most(&self, key: &str) -> i64 {
        self.settings.value_of(key).as_int()
    }

    fn has_room(&self, tree: &Directory, r: usize, dn: &str, ou: &str) -> bool {
        let held = i64::try_from(tree.in_container(r, ou).len());
        let most = self.most("xacml.maxPeps");
        if held.unwrap_or(i64::MAX) >= most {
            tracing::warn!(
                "{}ldap: not creating {dn}; ou={ou} holds its maximum of \
                 {most} (xacml.maxPeps).",
                tag(codes::STS_LDAP_0039)
            );
            return false;
        }
        let total: usize = tree.realms().iter().map(|t| t.entries.len()).sum();
        let most = self.most("ldap.maxEntries");
        if i64::try_from(total).unwrap_or(i64::MAX) >= most {
            tracing::warn!(
                "{}ldap: not creating {dn}; the directory holds its maximum \
                 of {most} entries.",
                tag(codes::STS_LDAP_0007)
            );
            return false;
        }
        true
    }

    // The container a realm made before it was seeded does not have.
    fn contained(&self, tree: &mut Directory, r: usize) -> Asked<()> {
        let dn = format!("ou={CLUSTERS},{}", tree.realms()[r].base);
        if tree.get(r, &dn).is_some() {
            return Ok(());
        }
        let one = |k: &str, v: &str| (k.to_string(), vec![v.to_string()]);
        let attributes = [
            (
                "objectClass".to_string(),
                vec!["top".into(), "organizationalUnit".into()],
            ),
            one("ou", CLUSTERS),
            one("description", CLUSTERS_DESCRIPTION),
        ];
        tree.put_entry(r, &dn, &attributes, Some("seed"), None)
            .map_err(|e| Fault(e.message))?;
        Ok(())
    }

    fn audited(&self, action: &str, dn: &str, mut names: Vec<String>) {
        names.sort();
        let did = if action == "entry.create" {
            "Created"
        } else {
            "Changed"
        };
        self.audit.audit(&json!({
            "action": action, "actor": "", "protocol": "LDAP",
            "detail": format!("{did} {dn} with {}.", names.join(", ")),
        }));
    }

    fn write(
        &self,
        realm: &str,
        ou: &str,
        name: &str,
        attributes: &Object,
    ) -> Asked<bool> {
        let mut to_write = vec![("cn".to_string(), vec![name.to_string()])];
        to_write
            .extend(attributes.iter().map(|(k, v)| (k.clone(), values_of(v))));
        let (dn, is_new) = {
            let mut tree = self.dir.tree();
            let r = LiveDir::realm_index(&tree, realm)
                .ok_or_else(|| no_realm(realm))?;
            let held = entry_named(&tree, r, ou, name).map(|e| {
                (e.dn.clone(), e.origin.clone(), e.created_at.clone())
            });
            let is_new = held.is_none();
            let (dn, origin, created) = held.unwrap_or_else(|| {
                let base = &tree.realms()[r].base;
                let dn = format!("cn={name},ou={ou},{base}");
                (dn, Some("xacml".to_string()), None)
            });
            if is_new && !self.has_room(&tree, r, &dn, ou) {
                return Ok(false);
            }
            if ou == CLUSTERS {
                self.contained(&mut tree, r)?;
            }
            tree.put_entry(r, &dn, &to_write, origin.as_deref(), None)
                .map_err(|e| Fault(e.message))?;
            if let Some(created) = created {
                tree.restamp_created(r, &dn, &created);
            }
            (dn, is_new)
        };
        let action = if is_new {
            "entry.create"
        } else {
            "entry.update"
        };
        let names = to_write.into_iter().map(|(k, _)| k.to_lowercase());
        self.audited(action, &dn, names.collect());
        Ok(true)
    }

    fn delete(&self, realm: &str, ou: &str, name: &str) -> Asked<bool> {
        let removed = {
            let mut tree = self.dir.tree();
            let r = LiveDir::realm_index(&tree, realm)
                .ok_or_else(|| no_realm(realm))?;
            let dn = entry_named(&tree, r, ou, name).map(|e| e.dn.clone());
            dn.and_then(|dn| tree.remove_entry(r, &dn, ou))
        };
        let Some(gone) = removed else {
            return Ok(false);
        };
        let names = gone.attributes.keys().cloned().collect();
        self.audited("entry.delete", &gone.dn, names);
        Ok(true)
    }
}

impl PepDirectory for Entries {
    fn peps(&self, realm: &str) -> Asked<Vec<StoredEntry>> {
        self.all(realm, PEPS)
    }
    fn write_pep(
        &self,
        realm: &str,
        name: &str,
        attributes: &Object,
    ) -> Asked<bool> {
        self.write(realm, PEPS, name, attributes)
    }
    fn delete_pep(&self, realm: &str, name: &str) -> Asked<bool> {
        self.delete(realm, PEPS, name)
    }
    fn clusters(&self, realm: &str) -> Asked<Vec<StoredEntry>> {
        self.all(realm, CLUSTERS)
    }
    fn write_cluster(
        &self,
        realm: &str,
        name: &str,
        attributes: &Object,
    ) -> Asked<bool> {
        self.write(realm, CLUSTERS, name, attributes)
    }
    fn delete_cluster(&self, realm: &str, name: &str) -> Asked<bool> {
        self.delete(realm, CLUSTERS, name)
    }
}

// ---------------------------------------------------------------------------
// The accounts.
// ---------------------------------------------------------------------------

pub(crate) const BOUND: &str = "stspepapplication";

struct Accounts {
    dir: Arc<LiveDir>,
    apps: Arc<ApplicationRegistry>,
    roles: Arc<Roles>,
    registry: Arc<RealmRegistry>,
}

// Writes the binding on an account, or takes it off where `application` is
// empty; false where there is no such entry.
fn bound(
    tree: &mut Directory,
    r: usize,
    dn: &str,
    application: &str,
) -> Asked<bool> {
    let Some(held) = tree.get(r, dn).cloned() else {
        return Ok(false);
    };
    let mut attributes: Vec<(String, Vec<String>)> = held
        .attributes
        .iter()
        .filter(|(name, _)| !name.eq_ignore_ascii_case(BOUND))
        .map(|(name, values)| (name.clone(), values.clone()))
        .collect();
    if !application.is_empty() {
        attributes.push((
            "stsPepApplication".to_string(),
            vec![application.to_string()],
        ));
    }
    tree.put_entry(r, &held.dn, &attributes, held.origin.as_deref(), None)
        .map_err(|e| Fault(e.message))?;
    if let Some(created) = &held.created_at {
        tree.restamp_created(r, &held.dn, created);
    }
    Ok(true)
}

/// `PepBinding.applicationRemoved()`, in the current realm: no point stays
/// bound to an application that was deleted, or one registered later under
/// its name would have it. It never undoes the delete. Called with the
/// directory's lock let go.
#[tracing::instrument(level = "debug", skip(dir, audit))]
pub(crate) fn application_gone(
    dir: &LiveDir,
    audit: &dyn sts_registers::port::Audit,
    identifier: &str,
    via: &str,
) {
    let realm = realm::current_id();
    let failed = |name: &str, why: &str| {
        tracing::warn!(
            "{}xacml: the binding of \"{name}\" to the deleted application \
             \"{identifier}\" could not be removed: {why}",
            tag(codes::STS_XACML_0337)
        );
    };
    let mut cleared = Vec::new();
    {
        let mut tree = dir.tree();
        let Some(r) = LiveDir::realm_index(&tree, &realm) else {
            return;
        };
        for (dn, name) in points_of(&tree, r, identifier) {
            match bound(&mut tree, r, &dn, "") {
                Ok(true) => cleared.push(name),
                Ok(false) => failed(&name, "its entry is gone"),
                Err(e) => failed(&name, &e.0),
            }
        }
    }
    for name in cleared {
        audit.audit(&json!({
            "action": "xacml.pep.binding", "actor": "", "target": name,
            "protocol": "XACML", "channel": "internal",
            "detail": format!(
                "Removed the embedded remote PEP \"{name}\"'s binding: the \
                 application \"{identifier}\" it was bound to was deleted \
                 by {via}."
            ),
        }));
    }
}

/// The people bound to an application: each one's DN and name, by name.
#[tracing::instrument(level = "debug", skip(tree))]
pub(crate) fn points_of(
    tree: &Directory,
    r: usize,
    application: &str,
) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = tree.realms()[r]
        .entries
        .values()
        .filter(|e| e.first(BOUND) == Some(application))
        .filter(|e| tree.is_person_dn(r, &e.dn))
        .map(|e| (e.dn.clone(), Directory::person_name_of(e)))
        .collect();
    out.sort_by(|a, b| a.1.cmp(&b.1));
    out
}

fn is_service_account(entry: &sts_directory::Entry) -> bool {
    entry
        .first("stsserviceaccount")
        .is_some_and(|v| v.eq_ignore_ascii_case("TRUE"))
}

impl PepAccounts for Accounts {
    fn locate(&self, realm: &str, name: &str) -> Asked<Option<Account>> {
        self.dir.with(|tree| {
            let r = LiveDir::realm_index(tree, realm)
                .ok_or_else(|| no_realm(realm))?;
            Ok(tree.locate(r, name).map(|e| Account {
                dn: e.dn.clone(),
                name: Directory::person_name_of(e),
                person: tree.is_person_dn(r, &e.dn),
                service_account: is_service_account(e),
                application: e.first(BOUND).unwrap_or("").to_string(),
            }))
        })
    }

    fn bind(&self, realm: &str, dn: &str, application: &str) -> Asked<bool> {
        let mut tree = self.dir.tree();
        let r = LiveDir::realm_index(&tree, realm)
            .ok_or_else(|| no_realm(realm))?;
        bound(&mut tree, r, dn, application)
    }

    fn roles_of(&self, realm: &str, dn: &str) -> Asked<Vec<String>> {
        within(&self.registry, realm, || {
            self.roles.roles_of(&Who::subject(false, dn, true))
        })
        .ok_or_else(|| no_realm(realm))
    }

    fn identity_of(&self, realm: &str, name: &str) -> Asked<Json> {
        let found = self.dir.with(|tree| {
            let r = LiveDir::realm_index(tree, realm)
                .ok_or_else(|| no_realm(realm))?;
            let person =
                |e: &&sts_directory::Entry| tree.is_person_dn(r, &e.dn);
            Ok(tree.locate(r, name).filter(person).cloned())
        })?;
        let Some(entry) = found else {
            return Ok(Json::Null);
        };
        let is = is_service_account(&entry);
        let owners: Vec<Json> = entry
            .values("stsserviceaccountowner")
            .iter()
            .map(|one| js::trim(one))
            .filter(|one| is && !one.is_empty())
            .map(|dn| {
                let owner = within(&self.registry, realm, || {
                    self.apps.resolve_owner(dn)
                });
                match owner {
                    Some(o) if o.kind == "person" || o.kind == "group" => {
                        json!({ "dn": o.dn, "kind": o.kind, "name": o.name })
                    }
                    _ => json!({ "dn": dn, "kind": "", "name": "" }),
                }
            })
            .collect();
        Ok(json!({
            "username": Directory::person_name_of(&entry),
            "dn": entry.dn, "serviceAccount": is, "owners": owners,
        }))
    }
}

// ---------------------------------------------------------------------------
// The registers and the mode.
// ---------------------------------------------------------------------------

struct Registered {
    dir: Arc<LiveDir>,
    apps: Arc<ApplicationRegistry>,
    clients: Arc<dyn Clients>,
    roles: Arc<Roles>,
    settings: Arc<Settings>,
    mode: Arc<Mode>,
    registry: Arc<RealmRegistry>,
}

impl Registered {
    fn asked<R>(&self, realm: &str, f: impl FnOnce() -> R) -> Asked<R> {
        within(&self.registry, realm, f).ok_or_else(|| no_realm(realm))
    }
}

/// `clearOrigin` and the rest of what a realm's mode allows a point; nothing
/// where the realm cannot be told.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn permits_of(mode: &Mode, settings: &Settings) -> Permits {
    let clear = mode.serves_proxy_browsers_in_the_clear();
    Permits {
        skips_verification: mode.skips_outbound_tls_verification(),
        dials_plain_http: mode.dials_plain_http_outbound(),
        plain_http_proxy: clear
            || settings
                .value_of("xacml.pepPlainHttpProxyListeners")
                .as_bool(),
        clear_origin: clear,
    }
}

impl PepRegisters for Registered {
    fn fields(&self, realm: &str, application: &str) -> Asked<Option<Object>> {
        let found = self.asked(realm, || self.apps.get(application))?;
        Ok(found.and_then(|app| app["fields"].as_object().cloned()))
    }
    fn client_config(&self, realm: &str, client_id: &str) -> Asked<Json> {
        self.asked(realm, || self.clients.client_config_of(client_id))
    }
    fn application_choices(&self, realm: &str) -> Asked<Json> {
        self.asked(realm, || {
            crate::admin_api::application_choices(&self.apps.list())
        })
    }
    fn enforces_fga(&self, realm: &str, application: &str) -> Asked<bool> {
        let all =
            self.asked(realm, || self.apps.applications_enforcing_fga())?;
        Ok(all.iter().any(|one| one == application))
    }
    fn role_exists(&self, realm: &str, name: &str) -> Asked<bool> {
        self.asked(realm, || self.roles.read(name).is_some())
    }
    fn permits(&self, realm: &str) -> Permits {
        self.asked(realm, || permits_of(&self.mode, &self.settings))
            .unwrap_or_default()
    }
    fn revision(&self, realm: &str) -> u64 {
        policy_watch::recorded(&self.dir, realm)
            .and_then(|held| held.revision)
            .unwrap_or(0)
    }
    fn realms(&self) -> Vec<(String, String)> {
        self.registry
            .list()
            .iter()
            .map(|one| (one.id.clone(), one.name.clone()))
            .collect()
    }
}

// ---------------------------------------------------------------------------
// The certificate authority.
// ---------------------------------------------------------------------------

struct Issuing {
    families: Arc<AdminFamilies>,
    registry: Arc<RealmRegistry>,
}

fn refused(refusal: &Refusal) -> Refused {
    Refused::new(refusal.code, refusal.errors.join(" "))
}

fn starting() -> Refused {
    Refused::new(
        codes::STS_XACML_0072,
        "The certificate authority has not started yet.",
    )
}

/// `unique()`: trimmed, the empty and the repeated ones left out.
fn unique(list: &[String]) -> Vec<String> {
    let mut seen: Vec<String> = Vec::new();
    for one in list {
        let one = js::trim(one);
        if !one.is_empty() && !seen.iter().any(|s| s.eq_ignore_ascii_case(one))
        {
            seen.push(one.to_string());
        }
    }
    seen
}

fn is_dns_name(text: &str) -> bool {
    let bare = text.strip_prefix("*.").unwrap_or(text);
    let label = |one: &str| {
        (1..=63).contains(&one.len())
            && one.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !one.starts_with('-')
            && !one.ends_with('-')
    };
    text.len() <= 253 && bare.split('.').all(label)
}

/// `chainThroughRoot()` of a certificate this service's authority signed,
/// each PEM ending in one newline.
fn full_chain(certificate: &str, chain: &[String], root: &str) -> String {
    let mut out: Vec<&str> = vec![certificate];
    for one in chain.iter().map(String::as_str).chain([root]) {
        if !one.is_empty() && !out.contains(&one) {
            out.push(one);
        }
    }
    out.iter()
        .map(|one| format!("{}\n", one.trim_end()))
        .collect()
}

// The names a certificate this authority issued was issued with.
fn names_in(record: &Json) -> (Vec<String>, Vec<String>) {
    let names = record["issuedAs"]["extensions"]["subjectAltName"]["names"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let of = |kind: &str| {
        names
            .iter()
            .filter(|one| one["kind"] == kind)
            .map(|one| js::text(one.get("value")))
            .collect()
    };
    (of("dns"), of("ip"))
}

// `describeCertificate()`, without the internals of a row.
fn described(record: &Json) -> Json {
    let expired = record["notAfter"]
        .as_str()
        .and_then(sts_pki::authority::hierarchy::ms_of)
        .is_some_and(|at| at < chrono::Utc::now().timestamp_millis());
    let mut out = json!({
        "expired": expired,
        "pinned": js::truthy(record.get("pinned")),
        "chainPem": js::strings(record.get("chainPem")),
        "createdAt": record["createdAt"],
    });
    for key in ["alg", "keyAlg", "signatureAlg"] {
        out[key] = json!(js::text(record.get(key)));
    }
    for key in [
        "slot",
        "useCase",
        "label",
        "subject",
        "serialHex",
        "notBefore",
        "notAfter",
        "thumbprint",
        "certificatePem",
    ] {
        out[key] = record[key].clone();
    }
    out
}

const USE_CASE: &str = sts_pap::peps::certificates::USE_CASE;

impl Issuing {
    fn held(
        authority: &sts_pki::authority::hierarchy::Authority,
        slot: &str,
    ) -> Option<Json> {
        authority
            .certificates_for(&realm::current_id(), USE_CASE)
            .into_iter()
            .find(|one| one["slot"] == slot)
    }

    fn listener(&self, leaf: &ListenerLeaf) -> Result<Json, Refused> {
        let refuse = |code: ErrorCode, why: String| Refused::new(code, why);
        let authority = self.families.authority().ok_or_else(starting)?;
        let slot = js::trim(&leaf.slot).to_string();
        if slot.is_empty() {
            return Err(refuse(
                codes::STS_PKI_0165,
                "A listener certificate is issued TO something. Name what \
                 it is for."
                    .into(),
            ));
        }
        let dns = unique(&leaf.dns_names);
        let ips = unique(&leaf.ip_addresses);
        let mut problems: Vec<String> = dns
            .iter()
            .filter(|one| !is_dns_name(one))
            .map(|one| {
                format!(
                    "\"{one}\" is not a DNS name a certificate can carry: \
                     labels of letters, digits and hyphens separated by \
                     dots, with an optional leading \"*.\"."
                )
            })
            .collect();
        problems.extend(
            ips.iter().filter(|one| one.parse::<IpAddr>().is_err()).map(
                |one| format!("\"{one}\" is not an IPv4 or IPv6 address."),
            ),
        );
        if dns.is_empty() && ips.is_empty() {
            problems.push(
                "A server certificate needs at least one DNS name or IP \
                 address in its subjectAltName. A client checks the host it \
                 dialled against those and no longer against the common \
                 name, so a certificate without one would be issued and \
                 accepted by nothing."
                    .into(),
            );
        }
        if !problems.is_empty() {
            return Err(refuse(codes::STS_PKI_0166, problems.join(" ")));
        }
        let key_alg = leaf.key_alg.as_deref().unwrap_or(LISTENER_KEYS[0]);
        let alg = LISTENER_KEYS
            .contains(&key_alg)
            .then(|| catalog::key_alg(key_alg))
            .flatten()
            .ok_or_else(|| {
                refuse(
                    codes::STS_PKI_0167,
                    format!(
                        "\"{key_alg}\" is not a key algorithm a TLS \
                         listener certificate is issued with here. It may \
                         be {}.",
                        LISTENER_KEYS.join(", ")
                    ),
                )
            })?;
        let scope = realm::current_id();
        authority.ensure_scope(&scope).map_err(|r| refused(&r))?;
        let (private_pem, public_pem) = match &leaf.public_key_pem {
            Some(public) => (None, public.clone()),
            None => {
                let (private, public) = alg.generate().map_err(|e| {
                    refuse(codes::STS_XACML_0072, e.to_string())
                })?;
                (Some(private), public)
            }
        };
        let was = Self::held(authority, &slot);
        let named = |kind: &str, list: &[String]| -> Vec<Json> {
            list.iter()
                .map(|value| json!({ "kind": kind, "value": value }))
                .collect()
        };
        let mut names = named("dns", &dns);
        names.extend(named("ip", &ips));
        let usage: &[&str] = if alg.bits > 0 {
            &["digitalSignature", "keyEncipherment"]
        } else {
            &["digitalSignature"]
        };
        let or = |text: &str, other: &str| {
            if text.is_empty() { other } else { text }.to_string()
        };
        let first = dns.first().map_or(slot.as_str(), String::as_str);
        let spec = CertifySpec {
            slot: slot.clone(),
            label: Some(or(&leaf.label, &slot)),
            common_name: Some(or(&leaf.common_name, first)),
            public_key_pem: public_pem,
            key_alg: key_alg.to_string(),
            days: leaf.days,
            profile: Some("tls-server".to_string()),
            key_usage: Some(usage.iter().map(ToString::to_string).collect()),
            extensions: Some(json!({
                "extKeyUsage": { "present": true, "critical": false,
                                 "usages": ["serverAuth"] },
                "subjectAltName": { "present": true, "critical": false,
                                    "names": names },
            })),
            ..CertifySpec::default()
        };
        let record = authority
            .certify(&scope, USE_CASE, &spec)
            .map_err(|r| refused(&r))?;
        let serial = |one: &Json| {
            let text = js::text(one.get("serialHex")).to_lowercase();
            text.trim_start_matches('0').to_string()
        };
        if let Some(was) = &was {
            let note = format!(
                "replaced by a new Remote PEP listeners certificate for \
                 \"{slot}\""
            );
            if serial(was) != serial(&record)
                && !authority.supersede(&scope, USE_CASE, was, &note)
            {
                tracing::debug!("the certificate replaced was not listed");
            }
        }
        let root = authority
            .service_root()
            .map(|root| js::text(root.get("certificatePem")))
            .unwrap_or_default();
        let certificate = js::text(record.get("certificatePem"));
        let chain = js::strings(record.get("chainPem"));
        let mut issued = described(&record);
        issued["scope"] = json!(scope);
        issued["dnsNames"] = json!(dns);
        issued["ipAddresses"] = json!(ips);
        issued["privateKeyPem"] = json!(private_pem);
        issued["fullChainPem"] = json!(full_chain(&certificate, &chain, &root));
        issued["anchorPem"] = json!(root);
        issued["replacedSerialHex"] =
            was.map_or(Json::Null, |was| was["serialHex"].clone());
        Ok(issued)
    }

    fn key(
        &self,
        name: &str,
        csr: &str,
        label: &str,
        days: Option<i64>,
        replace: bool,
    ) -> Result<Json, Refused> {
        let enroll = self.families.enroll().ok_or_else(starting)?;
        let der = der_of(csr);
        if der.is_empty() {
            return Err(Refused::new(
                codes::STS_PKI_0278,
                "No certificate request arrived: `csr` is a PKCS #10 \
                 request (PEM, or base64 DER) signed with the key to be \
                 certified. This service never generates or holds that key.",
            ));
        }
        let parsed = enroll.core.parse_csr(&der, false).map_err(|refusal| {
            Refused::new(
                refusal.code,
                format!(
                    "The certificate request was refused: {}",
                    refusal.sentence
                ),
            )
        })?;
        if !REQUEST_KEYS.contains(&parsed.key_alg.as_str()) {
            return Err(Refused::new(
                codes::STS_PKI_0281,
                format!(
                    "The request carries a {} key. An RFC 7523 key \
                     certified from a request is EC P-256 (ES256, \
                     preferred) or RSA of 2048 bits or more — {}.",
                    parsed.key_alg,
                    REQUEST_KEYS.join(", ")
                ),
            ));
        }
        let asked = KeyAsked {
            label: label.to_string(),
            key_alg: Some(parsed.key_alg.clone()),
            days: days.unwrap_or(0),
            ..KeyAsked::default()
        };
        // A realm made a moment ago has its authority built by the first
        // act that issues from it.
        let authority = self.families.authority().ok_or_else(starting)?;
        authority
            .ensure_scope(&realm::current_id())
            .map_err(|r| refused(&r))?;
        let by = By {
            initiating: "admin",
            via: "issue-pep-credential",
        };
        let (key, replaced) = finish(enroll.assertion_keys.certify(
            name,
            &parsed.public_key_pem,
            &asked,
            replace,
            by,
        ))
        .map_err(|e| Refused::new(e.code, e.errors.join(" ")))?;
        let root = self
            .families
            .authority()
            .and_then(|authority| authority.service_root())
            .map(|root| js::text(root.get("certificatePem")))
            .unwrap_or_default();
        Ok(json!({
            "keyAlg": key.key_alg, "jwsAlg": key.jws_alg,
            "subjectUri": format!("urn:sts:sa:{name}"),
            "kid": key.kid, "serialHex": key.serial_hex,
            "subject": key.subject, "notBefore": key.not_before,
            "notAfter": key.not_after,
            "fullChainPem":
                full_chain(&key.certificate_pem, &key.chain_pem, &root),
            "certificatePem": key.certificate_pem,
            "chainPem": key.chain_pem,
            "replaced": replaced, "notReplaced": [],
        }))
    }
}

/// The bytes between a PEM's lines, or of its base64 alone; none where it
/// is not base64.
/// A hot path, so it carries no span (the logging rule's exemption).
pub(crate) fn der_of(text: &str) -> Vec<u8> {
    let body: String = text
        .lines()
        .filter(|line| !line.trim_start().starts_with("-----"))
        .flat_map(str::chars)
        .filter(|c| !c.is_whitespace())
        .collect();
    sts_crypto::b64::decode_as_node(&body)
}

impl Issuing {
    fn root_pem(&self) -> String {
        self.families
            .authority()
            .and_then(|authority| authority.service_root())
            .map(|root| js::text(root.get("certificatePem")))
            .unwrap_or_default()
    }
}

impl PepAuthority for Issuing {
    fn requested_key(
        &self,
        realm: &str,
        csr: &str,
    ) -> Asked<Option<Result<RequestedKey, String>>> {
        let der = der_of(csr);
        if der.is_empty() {
            return Ok(None);
        }
        let enroll = self
            .families
            .enroll()
            .ok_or_else(|| Fault("enrollment has not started yet".into()))?;
        within(&self.registry, realm, || {
            Some(match enroll.core.parse_csr(&der, false) {
                Ok(read) => Ok(RequestedKey {
                    key_alg: read.key_alg,
                    public_key_pem: read.public_key_pem,
                }),
                Err(refusal) => Err(refusal.sentence),
            })
        })
        .ok_or_else(|| no_realm(realm))
    }
    fn certifies(&self, certificate_pem: &str, public_key_pem: &str) -> bool {
        let held = Certificate::from_der(&der_of(certificate_pem));
        let asked = der_of(public_key_pem);
        held.is_ok_and(|held| !asked.is_empty() && held.spki == asked)
    }
    fn full_chain(&self, certificate_pem: &str, chain: &[String]) -> String {
        full_chain(certificate_pem, chain, &self.root_pem())
    }
    fn listener_certificate(
        &self,
        realm: &str,
        slot: &str,
    ) -> Asked<Option<Json>> {
        // Before the authority is open there is no certificate to show.
        let Some(authority) = self.families.authority() else {
            return Ok(None);
        };
        within(&self.registry, realm, || {
            let held = Self::held(authority, slot)?;
            let (dns, ips) = names_in(&held);
            let mut view = described(&held);
            view["dnsNames"] = json!(dns);
            view["ipAddresses"] = json!(ips);
            Some(view)
        })
        .ok_or_else(|| no_realm(realm))
    }
    fn issue_listener(
        &self,
        realm: &str,
        leaf: &ListenerLeaf,
    ) -> Result<Json, Refused> {
        within(&self.registry, realm, || self.listener(leaf)).unwrap_or_else(
            || {
                Err(Refused::new(
                    codes::STS_XACML_0072,
                    no_realm(realm).to_string(),
                ))
            },
        )
    }
}

impl PepKeys for Issuing {
    fn certify(
        &self,
        realm: &str,
        name: &str,
        csr: &str,
        label: &str,
        days: Option<i64>,
        replace: bool,
    ) -> Result<Json, (Refused, Vec<String>)> {
        within(&self.registry, realm, || {
            self.key(name, csr, label, days, replace)
        })
        .unwrap_or_else(|| {
            Err(Refused::new(
                codes::STS_XACML_0072,
                no_realm(realm).to_string(),
            ))
        })
        .map_err(|refused| (refused, Vec::new()))
    }
}

/// The lock of a map read in one step: a panic elsewhere left it whole.
/// A hot path, so it carries no span (the logging rule's exemption).
pub(crate) fn locked<T>(
    of: &std::sync::Mutex<T>,
) -> std::sync::MutexGuard<'_, T> {
    of.lock().unwrap_or_else(PoisonError::into_inner)
}
