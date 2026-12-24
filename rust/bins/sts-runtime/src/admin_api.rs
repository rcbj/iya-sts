// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `/admin-api` IN THE RUNTIME (`common/protocol_stack.ts`'s `19`,
//! `mgmt-api/admin_api`): phase 4's `sts-mgmt-api` router over what the
//! runtime holds. The router is the crate's, whole — the gate, the request
//! checks, the closed-model check of every answer (#1353) — and this module
//! answers its ports:
//!
//! | Port | Answered by |
//! |---|---|
//! | the key sets the gate verifies a token under | the store's key sets (`KeySets::open`), the DEFAULT realm's for the service credential |
//! | `DPoP-Nonce`, the proof's history | the authorization server's own `DpopStores` (one declaration per handle) |
//! | the revoked-token register, a token's session | the stack's one `TokenRegister`, the session core's `Sessions` |
//! | a disabled account | `sts-credentials`' `account_disabled()` over the live directory |
//! | a client's method, its certificate declaration, the scopes it declares | the application register over the directory, as the token endpoint reads it |
//! | the roles a token's subject holds now | `sts-registers`' `RolePermissions` over `Roles` and the console roster's `roles_of()` |
//! | the console's frame | [`Console`] |
//!
//! **THE DIRECTORY IS THE LIVE ONE, AND A WRITE GOES BACK TO IT.** The
//! registers work on an `sts_directory::Directory`; this module keeps one,
//! refilled from the live directory before each request (as the
//! authorization server refills its own), with a journal that names every
//! entry a write touched — and after the request each touched entry is put
//! back into the live directory and marked for the store's next flush, the
//! way every other door here writes (`DirectoryPorts::write`). So what an
//! operation writes is what the authorization server reads on its next
//! request, and what the store persists.
//!
//! NOT PORTED HERE, and how the gate answers meanwhile: the owner roles
//! (`ownership.ownsAnything()` answers false, so an owner's token is never
//! an owner's); a security change outside `/admin/config`
//! (`SecurityOperations.classify()` answers none, so such a write needs
//! admin:write, not admin:security); a realm administrator's confinement
//! (`admin_scope.refusalFor()` answers none for the operations ported).

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError, Weak};

#[path = "admin_back_links.rs"]
pub mod back_links;
#[path = "admin_bootstrap.rs"]
mod bootstrap;

pub use bootstrap::ConsoleClaim;
#[path = "admin_branding.rs"]
mod branding;
#[path = "admin_claims.rs"]
mod claims;
#[path = "admin_connection.rs"]
mod connection;
#[path = "admin_consents.rs"]
mod consents;
#[path = "admin_directory_pages.rs"]
mod directory_pages;
#[path = "admin_error_codes.rs"]
mod error_codes;
#[path = "admin_factors.rs"]
mod factors;
#[path = "admin_fga.rs"]
mod fga;
#[path = "admin_first_start.rs"]
pub(crate) mod first_start;
#[cfg(test)]
pub(crate) use first_start::{Database, Engine};
#[path = "admin_groups.rs"]
pub(crate) mod groups;
#[path = "admin_identity.rs"]
pub mod identity;
#[path = "admin_owners.rs"]
pub(crate) mod owners;
#[path = "admin_permission_pages.rs"]
mod permission_pages;
#[path = "admin_person_delete.rs"]
pub(crate) mod person_delete;
#[path = "admin_person_ldif.rs"]
mod person_ldif;
#[path = "admin_person_mail.rs"]
mod person_mail;
#[path = "admin_person_records.rs"]
mod person_records;
#[path = "admin_person_sessions.rs"]
mod person_sessions;
#[path = "admin_policies.rs"]
mod policies;
#[path = "admin_realm_seed.rs"]
mod realm_seed;
#[path = "admin_remote_peps.rs"]
pub(crate) mod remote_peps;
#[path = "admin_roles.rs"]
pub(crate) mod roles;
#[path = "admin_scheduler.rs"]
mod scheduler;
#[path = "admin_service_accounts.rs"]
mod service_accounts_views;
pub(crate) use roles::application_choices;
#[path = "admin_authzen.rs"]
pub(crate) mod authzen;
#[path = "admin_sessions.rs"]
mod sessions;
#[path = "admin_tokens.rs"]
mod tokens;
#[path = "admin_used_assertions.rs"]
mod used_assertions;
#[path = "admin_user_rows.rs"]
pub(crate) mod user_rows;
#[path = "admin_views.rs"]
pub(crate) mod views;
pub(crate) use views::text_of;
#[path = "admin_xacml.rs"]
mod xacml;

#[cfg(test)]
#[path = "admin_create_cost.rs"]
mod create_cost;
#[cfg(test)]
#[path = "mail_tests.rs"]
mod mail_tests;
#[cfg(test)]
#[path = "admin_operation_tests.rs"]
pub(crate) mod operation_tests;
#[cfg(test)]
#[path = "admin_person_tests.rs"]
mod person_tests;
#[cfg(test)]
#[path = "admin_register_tests.rs"]
mod register_tests;
#[cfg(test)]
#[path = "admin_xacml_tests.rs"]
mod xacml_tests;

use crate::application_documents::{ApplicationDocuments, DocumentSlot};
use axum::http::HeaderMap;
use serde_json::{json, Value as Json};
use sts_core::mode::Mode;
use sts_core::realm::{self, RealmRegistry};
use sts_core::realm_lifecycle::RealmLifecycle;
use sts_core::realm_store::{RealmMap, StoreHandles, StoreSpec};
use sts_core::settings::Settings;
use sts_core::unit;
use sts_directory::entries::Field;
use sts_directory::shared::SharedDirectory;
use sts_directory::{Directory, EntryExt, Grant};
use sts_ldap::service_dn::normalize_dn;
use sts_mgmt_api::config_view::ProcessFacts;
use sts_mgmt_api::console::ConsolePorts;
use sts_mgmt_api::gate::{Caller, ConsoleOperation, Effective, GatePorts};
use sts_mgmt_api::router::{KeySource, Services};
use sts_mgmt_api::setup::{Listener, Seeded, SetupPorts};
use sts_oauth::clients::Clients;
use sts_registers::applications::ApplicationRegistry;
use sts_registers::port as rp;
use sts_registers::security_roster::{self, NotClaimed, RosterClaims};
use sts_store::key_sets::KeySet;
use sts_store::model::StoredEntry;
use sts_store::persistence::{MemoryDirectory, Persistence, WriteOver};

use crate::live_copy::LiveCopy;
use crate::serial_turn::{self, SerialTurn};

/// The first path segment of every route Node's router serves
/// (`realms.reserved()`, as `GET /admin-api/realms` answers it): a realm
/// may not be called one of them. The Rust router does not register every
/// family yet, so the list is Node's.
const RESERVED: &[&str] = &[
    "access",
    "account-api",
    "admin",
    "admin-api",
    "applications",
    "authn",
    "authn-api",
    "bbs",
    "crypto",
    "docs",
    "enroll",
    "federation",
    "federationmetadata",
    "gnap",
    "gnap-api",
    "healthcheck",
    "home-api",
    "kdcproxy",
    "launch",
    "logout",
    "oauth2",
    "oid4vci",
    "oid4vp",
    "oidfed",
    "pki",
    "policy",
    "portal",
    "realms",
    "report",
    "report-api",
    "saml11",
    "saml2",
    "scim",
    "spiffe",
    "ssf",
    "status-lists",
    "sts",
    "tls",
    "tos",
    "uma",
    "users",
    "vc-api",
    "web",
    "wsfed",
    "xacml",
];

/// What the composition root hands [`AdminStack::declare`].
pub struct AdminParts {
    pub units: Arc<sts_core::unit::Units>,
    /// Where a person stands, for their page.
    pub(crate) risk: Arc<crate::risk::Risk>,
    /// The register of devices.
    pub(crate) devices: Arc<crate::devices::Register>,
    pub trust: Arc<crate::trust::Trust>,
    pub documents: Arc<DocumentSlot>,
    pub signals: crate::account_events::Signals,
    pub review: Arc<crate::account_review::AccountReview>,
    pub settings: Arc<Settings>,
    pub mode: Arc<Mode>,
    pub registry: Arc<RealmRegistry>,
    pub lifecycle: Arc<RealmLifecycle>,
    pub handles: Arc<StoreHandles>,
    pub persistence: Arc<Persistence>,
    pub live: Arc<MemoryDirectory>,
    pub oauth: Arc<crate::oauth::OAuthStack>,
    pub sessions: Arc<sts_authn::Sessions>,
    pub credentials: Arc<sts_credentials::credentials::Credentials>,
    pub profiles: Arc<sts_authn_api::passkey_wiring::PasskeyProfiles>,
    /// The passkey policy, which says when a recovery is held to a passkey.
    pub webauthn: Arc<sts_credentials::webauthn::policy::WebauthnPolicy>,
    pub catalogs: Arc<sts_http::i18n::Catalogs>,
    pub version: sts_core::version::VersionInfo,
    /// The protocol-independent sign-out (`logout/logout.ts`), which a
    /// disable ends everything the person holds through.
    pub logout: Arc<sts_logout::Logout>,
    /// The identity register, written by every sign-in and read by the
    /// views (`admin_identity.rs`).
    pub identities: Arc<identity::IdentityRecords>,
    /// What was issued that is no JWT.
    pub artifacts: Arc<sts_registers::issued_artifacts::IssuedArtifacts>,
    /// The audit log (`sts-audit`), for `GET /admin-api/audit`.
    pub audit: Arc<sts_audit::AuditLog>,
    /// What is counted of every decision, and who numbers a policy change.
    pub watch: Arc<crate::policy_watch::PolicyWatch>,
    /// The jobs, their runs, and who leads them.
    pub scheduler: Arc<sts_cluster::scheduler::Scheduler>,
    /// The cluster's claims, which the console roster takes one of.
    pub claims: Arc<dyn sts_cluster::scheduler::Claims>,
    /// This process's threads: the work the acts are done on, and what
    /// Thread pools and Node Health report.
    pub threads: crate::threads::Threads,
    /// This node's name, and whether it is one of several.
    pub node_name: String,
    pub clustered: bool,
    /// What the realm's credentials assert (`/admin/vc`).
    pub selected: crate::family_oid4vc::SelectedClaims,
    /// The realm's claim sets, which its pages change.
    pub claim_sets: crate::claim_sets::ClaimSets,
    /// The person as a token is about them.
    pub directory_ports: Arc<sts_authn_api::wiring::DirectoryPorts>,
    /// Who else holds something in a person's name.
    pub forgetters: sts_registers::cascade::Forgetters,
    /// The breached passwords.
    pub breached: Arc<sts_authn_api::breached::BreachedPasswords>,
    /// Who is asked for what after signing in.
    pub post_login: Arc<sts_authn_api::post_login::PostLoginRegister>,
    /// The realms' sign-in appearance, whose logos are held here.
    pub branding: Arc<sts_http::branding::Branding>,
    /// The transaction registry, asked before a marked operation.
    pub transactions: Arc<sts_transactions::Transactions>,
}

/// The registers' directory, over the live one.
pub struct LiveDir {
    settings: Arc<Settings>,
    persistence: Arc<Persistence>,
    pub(crate) tree: Arc<SharedDirectory>,
    copy: LiveCopy,
    // Whose devices go when a person does.
    pub(crate) devices: Arc<crate::devices::Register>,
    // The small containers read on every request, by realm and `ou`.
    // realm: forgotten with it.
    containers: Mutex<HashMap<(String, String), Contained>>,
    // Where the turns at writing this copy are.
    turns: std::sync::OnceLock<crate::serial_turn::Serial>,
}

impl sts_core::realm_lifecycle::ForgetsRealm for LiveDir {
    #[tracing::instrument(level = "debug", skip(self))]
    fn forget_realm(&self, id: &str) {
        self.containers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|(realm, _), _| realm != id);
    }
}
/// The attributes a group lists people in.
const MEMBERS: &[&str] = &["member", "uniquemember", "memberuid"];

/// What was under a container: as of which change it was looked at, the
/// change it was last different after, and its entries.
struct Contained {
    looked: u64,
    changed: u64,
    rows: Arc<Vec<sts_directory::Entry>>,
}

impl LiveDir {
    fn new(
        settings: Arc<Settings>,
        registry: Arc<RealmRegistry>,
        live: Arc<MemoryDirectory>,
        persistence: Arc<Persistence>,
        tree: Arc<SharedDirectory>,
        devices: Arc<crate::devices::Register>,
    ) -> Arc<LiveDir> {
        Arc::new(LiveDir {
            devices,
            settings: settings.clone(),
            persistence,
            tree: tree.clone(),
            copy: LiveCopy::written_back(settings, registry, live, tree),
            containers: Mutex::default(),
            turns: std::sync::OnceLock::new(),
        })
    }

    /// Says at which lock the turns at writing this copy are.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn written_at(&self, serial: &crate::serial_turn::Serial) {
        let here = self.turns.get_or_init(|| serial.clone());
        debug_assert!(Arc::ptr_eq(here, serial), "two locks for one copy");
    }

    /// Whether somebody has the turn at this copy. Whoever writes without
    /// one loses it: the end of another's turn takes out what nobody has
    /// written back yet ([`LiveDir::drop_unwritten`]). A copy with no lock
    /// named is nobody's but its owner's, who keeps its own order: the
    /// scope gating's (`Gating::look`), or a unit test's.
    // A hot path (every act that writes an entry asks it): no span.
    fn is_in_turn(&self) -> bool {
        self.turns.get().is_none_or(|s| s.try_lock().is_err())
    }

    /// Whoever asks which groups a person is in decides something by the
    /// answer: the operation is refused at its end where the person has been
    /// taken out of one by then (`unit::provided()`). `found` is
    /// [`groups_of_user`]'s.
    fn act_while_member(&self, realm_id: &str, found: &Json) {
        if !sts_core::unit::inside() {
            return;
        }
        let key_of = |dn: &Json| normalize_dn(dn.as_str());
        let person = key_of(&found["dn"]);
        for group in found["groups"].as_array().into_iter().flatten() {
            let names = [&found["dn"], &found["key"]];
            let names: Vec<String> = names
                .into_iter()
                .filter_map(Json::as_str)
                .map(str::to_lowercase)
                .collect();
            let of = key_of(&group["dn"]);
            if of != person {
                self.act_while_listed(realm_id, &of, MEMBERS, names);
            }
        }
    }

    /// Whoever acts by being listed in an entry acts while it lists them.
    /// Where it does not now, by one of these names, nothing is asked: they
    /// are let in by something else.
    fn act_while_listed(
        &self,
        realm_id: &str,
        key: &str,
        attributes: &'static [&'static str],
        names: Vec<String>,
    ) {
        let what = names.join(" ");
        let listed = move |e: Option<&StoredEntry>| {
            attributes.iter().any(|a| {
                let held = e.and_then(|e| e.attributes.get(*a));
                let mut held = held.into_iter().flatten();
                held.any(|v| names.contains(&v.to_lowercase()))
            })
        };
        let live = &self.copy.live;
        live.stops(realm_id, key, &what, move |e| !listed(e));
    }

    /// The copy itself, held until the guard is dropped.
    // A hot path (every act that writes an entry takes it): no span.
    pub(crate) fn tree(&self) -> sts_directory::shared::TreeGuard<'_> {
        self.tree.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether the copy shows something of a realm that is not committed.
    #[cfg(test)]
    pub(crate) fn differs_in(&self, realm_id: &str) -> bool {
        self.copy.own().differs(|id, _| id == realm_id)
    }

    /// Refills the registers' directory from the live one, before a
    /// request reads it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn reload(&self) {
        self.copy.reload();
    }

    /// The same for whoever has no turn at writing it
    /// ([`LiveCopy::refresh`]).
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn refresh(&self) {
        self.copy.refresh();
    }

    /// Takes out what somebody wrote and will not take back any more. For
    /// whoever has the turn.
    // A hot path (the end of every turn), so it carries no span.
    pub(crate) fn drop_unwritten(&self) {
        let left = {
            let _tree =
                self.tree.lock().unwrap_or_else(PoisonError::into_inner);
            self.copy.touched.any(&|_, _| true)
        };
        if left {
            self.reload();
        }
    }

    /// Puts every entry the request wrote back into the live directory and
    /// marks it for the store's next flush; an entry the request removed is
    /// removed there.
    ///
    /// MERGED WITH WHAT ANOTHER WRITER PUT THERE SINCE IT WAS READ. Put back
    /// whole, the entry undid every such change: a password set, or a second
    /// factor enrolled, while an administrator's request ran. What the two
    /// come to is taken into the copy as well.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn write_back(&self) {
        self.put_back(false);
    }

    /// [`LiveDir::write_back`] only while nobody has written to the realm
    /// since the last [`LiveDir::reload`]: false, with nothing written,
    /// where somebody has. What the request wrote was decided from other
    /// entries too, and is to be worked out again; the next reload takes it
    /// out of the copy.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn write_back_unmoved(&self) -> bool {
        self.put_back(true)
    }

    fn put_back(&self, unmoved: bool) -> bool {
        let as_of = unmoved.then(|| self.copy.seen());
        // The lock first: it is what makes the writes noted the caller's.
        let mut tree = self.tree.lock().unwrap_or_else(PoisonError::into_inner);
        let mut touched = self.copy.touched.take();
        if touched.is_empty() {
            return true;
        }
        debug_assert!(self.is_in_turn(), "a write without a turn at it");
        let owed = self.forget_devices(&mut tree, &touched);
        if !owed.is_empty() {
            touched.extend(self.copy.touched.take());
        }
        let in_a_unit = sts_core::unit::inside();
        let mut by_realm: indexmap::IndexMap<String, Vec<String>> =
            indexmap::IndexMap::new();
        for (realm_id, key) in &touched {
            by_realm
                .entry(realm_id.clone())
                .or_default()
                .push(key.clone());
        }
        let before = self.copy.live.changes();
        let mut applied: u64 = 0;
        for (realm_id, keys) in by_realm {
            let Some(r) = Self::realm_index(&tree, &realm_id) else {
                continue;
            };
            let writes: Vec<WriteOver> = keys
                .into_iter()
                .map(|key| WriteOver {
                    was: self.copy.own().base(&(realm_id.clone(), key.clone())),
                    mine: tree.get(r, &key).cloned(),
                    key,
                })
                .collect();
            // What another realm of the act has written stands: an act is
            // in one realm.
            let as_of = as_of.filter(|_| applied == 0);
            let live = &self.copy.live;
            let over = live.write_all_over(&realm_id, as_of, writes.clone());
            let Some(over) = over else {
                self.copy.touched.add(touched);
                return false;
            };
            for (WriteOver { key, mine, .. }, over) in
                writes.into_iter().zip(over)
            {
                if over.wrote {
                    applied += 1;
                    self.persistence.directory_changed(Some(&key));
                }
                if over.held.as_deref() != mine.as_ref() {
                    match &over.held {
                        Some(held) => tree
                            .restore(&realm_id, vec![StoredEntry::clone(held)]),
                        // Somebody deleted it.
                        None => tree.forget(&realm_id, &key),
                    }
                }
                let at = (realm_id.clone(), key);
                self.copy.own().cover(&at);
                self.copy.own().set_base(&at, over.held);
            }
        }
        if in_a_unit {
            // The copy shows these to the caller alone. In a unit nothing
            // is in the live directory yet: the commit logs each entry
            // there, and the next refill takes them from the log.
            self.copy.own().undone_unless_committed(touched);
        } else {
            self.copy.wrote(before, applied);
        }
        // What follows a delete may come back to the tree.
        drop(tree);
        self.devices.follow_kept(owed);
        true
    }

    // The devices of the people an act deleted go in the same act, through
    // whichever door it came: a person made again under the name would own
    // them.
    fn forget_devices(
        &self,
        tree: &mut Directory,
        touched: &[(String, String)],
    ) -> Vec<(String, Vec<sts_devices::follow::Step>)> {
        let mut gone = Vec::new();
        let mut realms: Vec<&String> = touched.iter().map(|t| &t.0).collect();
        realms.dedup();
        for id in realms {
            let Some(r) = Self::realm_index(tree, id) else {
                continue;
            };
            let taken: Vec<WriteOver> = touched
                .iter()
                .filter(|(one, _)| one == id)
                .map(|(_, key)| WriteOver {
                    was: self.copy.own().base(&(id.clone(), key.clone())),
                    mine: tree.get(r, key).cloned(),
                    key: key.clone(),
                })
                .collect();
            let base = tree.realms()[r].base.clone();
            for dn in crate::devices::people_gone(&taken, &base) {
                gone.push((id.clone(), dn));
            }
        }
        if gone.is_empty() {
            return Vec::new();
        }
        self.devices.forget_owners(tree, &gone)
    }

    /// The live directory's change count.
    // A hot path (every wait outside), so it carries no span.
    pub(crate) fn changes(&self) -> u64 {
        self.copy.live.changes()
    }

    /// [`LiveCopy::overtaken`].
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn overtaken(&self, since: u64) -> Option<(String, String)> {
        self.copy.overtaken(since)
    }

    /// The entries under `ou=<ou>` of a realm, and a number that moves on
    /// with every change to them, none where they are not as they are
    /// committed; `None` for no such realm. It costs the
    /// changes since it was last asked and not the realm's size: these are
    /// read for every decision. A hot path, so it carries no span.
    ///
    /// The number is the COPY's own count and never the live directory's:
    /// what is filed under a change the copy does not hold yet would be
    /// kept as current. Entries written and not committed are read afresh.
    pub(crate) fn container(
        &self,
        realm_id: &str,
        ou: &str,
    ) -> Option<(Option<u64>, Arc<Vec<sts_directory::Entry>>)> {
        let seen = self.copy.seen();
        // One look at the tree: between two of them it may be changed over
        // to another operation's.
        let t = self.tree.lock().unwrap_or_else(PoisonError::into_inner);
        let r = Self::realm_index(&t, realm_id)?;
        let base = &t.realms()[r].base;
        let under = normalize_dn(Some(&format!("ou={ou},{base}")));
        let under = format!(",{under}");
        let read = || {
            let held = t.in_container(r, ou);
            Arc::new(held.into_iter().cloned().collect::<Vec<_>>())
        };
        if self
            .copy
            .own()
            .differs(|id, key| id == realm_id && key.ends_with(&under))
        {
            return Some((None, read()));
        }
        let mut held = self
            .containers
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let key = (realm_id.to_string(), under.clone());
        if let Some(at) = held.get_mut(&key) {
            let same = at.looked == seen
                || self.copy.live.changed_since(at.looked).is_some_and(|l| {
                    !l.iter()
                        .any(|(id, k)| id == realm_id && k.ends_with(&under))
                });
            if same {
                at.looked = seen;
                return Some((Some(at.changed), at.rows.clone()));
            }
        }
        let rows = read();
        held.insert(
            key,
            Contained {
                looked: seen,
                changed: seen,
                rows: rows.clone(),
            },
        );
        Some((Some(seen), rows))
    }

    /// Reads the registers' directory. A hot path: every port's read goes
    /// through it, so it carries no span.
    pub fn with<R>(&self, f: impl FnOnce(&Directory) -> R) -> R {
        let tree = self.tree.lock().unwrap_or_else(PoisonError::into_inner);
        f(&tree)
    }

    // A hot path (every read of the directory), so it carries no span.
    pub(crate) fn realm_index(
        tree: &Directory,
        realm_id: &str,
    ) -> Option<usize> {
        tree.realms().iter().position(|t| t.id == realm_id)
    }
}

/// `groupsOfUser(key)` over the registers' directory, as the registers'
/// ports answer it: every group that LISTS the person, by normalised DN
/// ([`Directory::groups_of_person`], #1622).
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn groups_of_user(tree: &Directory, r: usize, key: &str) -> Json {
    let model = sts_directory::DirectoryModel::get();
    let found = tree.groups_of_person(r, key);
    let groups: Vec<Json> = found
        .groups
        .iter()
        .map(|g| {
            let via: Vec<String> =
                g.via.iter().map(|a| model.canonical_name(a)).collect();
            json!({ "dn": g.dn, "cn": g.cn, "rule": g.rule, "via": via })
        })
        .collect();
    json!({ "key": key.trim(), "dn": found.dn,
            "entryFound": found.entry_found, "groups": groups })
}

/// The console roster's reads, in one realm (`rosterViewFor(realm)`).
struct Roster {
    dir: Arc<LiveDir>,
    realm: String,
}

impl Roster {
    fn r(&self, tree: &Directory) -> usize {
        LiveDir::realm_index(tree, &self.realm).unwrap_or(0)
    }
}

impl rp::RosterDirectory for Roster {
    fn users_dn(&self) -> String {
        self.dir.with(|t| t.users_dn(self.r(t)))
    }
    fn realm_id(&self) -> Option<String> {
        Some(self.realm.clone())
    }
    fn group_dn_for(&self, cn: &str) -> String {
        self.dir
            .with(|t| format!("cn={},{}", cn, t.groups_dn(self.r(t))))
    }
    fn read_group_entry(&self, dn: &str) -> Json {
        // `readGroupEntry(dn)`: the group's entry with every member value
        // RESOLVED (`resolveMember()`: what it holds, the DN it names,
        // whether that is present, and its console name), as the roster
        // view (`rosterFor()`) and the grant's `memberIndex()` read it.
        self.dir.with(|t| {
            groups::Groups {
                tree: t,
                r: self.r(t),
            }
            .read_group_entry(dn)
            .unwrap_or(Json::Null)
        })
    }
    fn write_group_entry(
        &self,
        dn: &str,
        attributes: &Json,
        origin: &str,
        claimed: &str,
    ) -> Json {
        // `writeGroupEntry()`: the roster's writes (`rbac/grant`,
        // `rbac/revoke`, the bootstrap administrator's seeding) through the
        // directory's group writer, in the roster's realm. The directory
        // itself refuses one that takes a Security Administrator away
        // without the claim (#3072).
        let _claim = (!claimed.is_empty())
            .then(|| sts_directory::RosterClaim::hold(claimed));
        groups::write_group_json(
            &self.dir,
            &self.dir.settings,
            &self.realm,
            dn,
            attributes,
            origin,
        )
    }
    fn normalize_dn(&self, dn: &str) -> String {
        sts_ldap::service_dn::normalize_dn(Some(dn))
    }
    fn existing_user_entry(&self, name: &str) -> Json {
        self.dir.with(|t| {
            t.existing_user_entry(self.r(t), name)
                .map_or(Json::Null, |e| json!({ "dn": e.dn }))
        })
    }
    fn name_usable_in_dn(&self, name: &str) -> bool {
        !name.chars().any(|c| ",=+<>#;\"\\".contains(c))
    }
    fn read_person_flags(&self, name: &str) -> Json {
        self.dir.with(|t| {
            let Some(e) = t.locate(self.r(t), name) else {
                return Json::Null;
            };
            let one = |a: &str| e.first(a).unwrap_or("").to_string();
            json!({
                "dn": e.dn,
                "pwdReset": one("pwdreset").eq_ignore_ascii_case("true"),
                "bootstrapAdministrator":
                    one("stsbootstrapadministrator")
                        .eq_ignore_ascii_case("true"),
                "consoleClaimedAt": one("stsconsoleclaimedat"),
                "mfaRequired": one("stsmfarequired")
                    .eq_ignore_ascii_case("true"),
                "accountLockedTime": one("pwdaccountlockedtime"),
            })
        })
    }
    fn groups_of_user(&self, name: &str) -> Json {
        let found = self.dir.with(|t| groups_of_user(t, self.r(t), name));
        self.dir.act_while_member(&self.realm, &found);
        found
    }
}

/// What the role register asks of `ou=roles`, in the ambient realm; the
/// settings bound what a write may add (`roles.maxRoles`,
/// `ldap.maxEntries`).
pub(crate) struct RoleDir(Arc<LiveDir>, Arc<Settings>);

impl rp::RoleDirectory for RoleDir {
    fn act_while_listed(&self, dn: &str, names: &[String]) {
        let names = names.iter().map(|n| n.to_lowercase()).collect();
        let key = normalize_dn(Some(dn));
        let here = realm::current_id();
        let listed = &["rolememberuser", "rolememberapplication"];
        self.0.act_while_listed(&here, &key, listed, names);
    }
    fn all_roles(&self) -> Vec<Json> {
        self.0.with(|t| {
            let Some(r) = LiveDir::realm_index(t, &realm::current_id()) else {
                return Vec::new();
            };
            t.in_container(r, "roles")
                .into_iter()
                .map(|e| {
                    let mut o =
                        sts_registers::applications::store::StoredApplication::of(e)
                            .to_json();
                    let name = e.first("cn").map(str::to_string).unwrap_or_else(
                        || {
                            e.dn.split(',')
                                .next()
                                .unwrap_or("")
                                .trim_start_matches("cn=")
                                .trim_start_matches("CN=")
                                .to_string()
                        },
                    );
                    o["name"] = json!(name);
                    o
                })
                .collect()
        })
    }
    // `writeRole(name, attributes)` (`ldap_server.js`): the role entry
    // stored whole as `cn=<name>,ou=roles,<base>` (or where the role is
    // already filed), `cn` first, its creation instant kept, refused for a
    // full container or a full directory.
    fn write_role(&self, name: &str, attributes: &Json) -> rp::Marked {
        use sts_core::errors::codes;
        let realm_id = realm::current_id();
        let mut tree =
            self.0.tree.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(r) = LiveDir::realm_index(&tree, &realm_id) else {
            return rp::Marked::plain(json!(false));
        };
        let roles = format!("ou=roles,{}", tree.realms()[r].base);
        let in_roles: Vec<(String, Option<String>, Option<String>)> = tree
            .in_container(r, "roles")
            .into_iter()
            .map(|e| {
                (
                    e.first("cn").unwrap_or("").to_string(),
                    Some(e.dn.clone()),
                    e.created_at.clone(),
                )
            })
            .collect();
        let existing = in_roles
            .iter()
            .find(|(cn, _, _)| cn.to_lowercase() == name.to_lowercase());
        let dn = existing
            .and_then(|(_, dn, _)| dn.clone())
            .unwrap_or_else(|| format!("cn={name},{roles}"));
        if existing.is_none() {
            let max = self.1.value_of("roles.maxRoles").as_int();
            if in_roles.len() as i64 >= max {
                tracing::warn!(
                    "{}ldap: not creating {}; ou=roles holds its maximum of \
                     {} entry/entries (roles.maxRoles).",
                    sts_core::log::tag(codes::STS_LDAP_0038),
                    dn,
                    max
                );
                return rp::Marked::plain(json!(false));
            }
            let max = self.1.value_of("ldap.maxEntries").as_int();
            let total: usize =
                tree.realms().iter().map(|t| t.entries.len()).sum();
            if total as i64 >= max {
                tracing::warn!(
                    "{}ldap: not creating {}; the directory holds its \
                     maximum of {} entries.",
                    sts_core::log::tag(codes::STS_LDAP_0007),
                    dn,
                    max
                );
                return rp::Marked::plain(json!(false));
            }
        }
        let origin = if existing.is_some() {
            tree.get(r, &dn).and_then(|e| e.origin.clone())
        } else {
            Some("roles".to_string())
        };
        let created = existing.and_then(|(_, _, c)| c.clone());
        let mut written: Vec<(String, Vec<String>)> =
            vec![("cn".into(), vec![name.to_string()])];
        if let Some(o) = attributes.as_object() {
            for (k, v) in o {
                let values: Vec<String> = match v {
                    Json::Array(a) => a
                        .iter()
                        .map(|x| match x {
                            Json::String(s) => s.clone(),
                            other => other.to_string(),
                        })
                        .collect(),
                    Json::Null => Vec::new(),
                    Json::String(s) => vec![s.clone()],
                    other => vec![other.to_string()],
                };
                if k.eq_ignore_ascii_case("cn") {
                    written[0].1 = values;
                } else {
                    written.push((k.clone(), values));
                }
            }
        }
        match tree.put_entry(r, &dn, &written, origin.as_deref(), None) {
            Ok(_) => {
                if let Some(c) = created {
                    tree.restamp_created(r, &dn, &c);
                }
                rp::Marked::plain(json!(true))
            }
            Err(e) => rp::Marked {
                value: json!({ "ok": false, "errors": [e.message] }),
                code: e.code,
            },
        }
    }
    fn delete_role(&self, name: &str) -> bool {
        let mut tree =
            self.0.tree.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(r) = LiveDir::realm_index(&tree, &realm::current_id()) else {
            return false;
        };
        let dn = tree
            .in_container(r, "roles")
            .into_iter()
            .find(|e| {
                e.first("cn").unwrap_or("").to_lowercase()
                    == name.to_lowercase()
            })
            .map(|e| e.dn.clone());
        dn.is_some_and(|dn| tree.remove_entry(r, &dn, "roles").is_some())
    }
    fn resolve_owner(&self, text: &str) -> Json {
        self.0.with(|t| {
            let (kind, dn, name) =
                match LiveDir::realm_index(t, &realm::current_id()) {
                    Some(r) => groups::Groups { tree: t, r }.owner_of(text),
                    None => Default::default(),
                };
            json!({ "kind": kind, "dn": dn, "name": name })
        })
    }
    fn name_for_subject(&self, subject: &str) -> String {
        self.0
            .with(|t| t.name_for_subject(&realm::current_id(), subject))
    }
    fn groups_of_user(&self, name: &str) -> Vec<String> {
        self.0.with(|t| {
            let Some(r) = LiveDir::realm_index(t, &realm::current_id()) else {
                return Vec::new();
            };
            let found = groups_of_user(t, r, name);
            self.0.act_while_member(&realm::current_id(), &found);
            found["groups"]
                .as_array()
                .map(|g| {
                    g.iter()
                        .filter_map(|x| x["cn"].as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default()
        })
    }
    // `ensureGroup(name, options)`: the group made by `createGroup()`
    // where it is missing; one already there is left as it is.
    fn ensure_group(&self, name: &str, options: &Json) -> Json {
        use sts_registers::port::GroupWriter as _;
        let wanted = name.trim().to_string();
        let dn = self.0.with(|t| {
            LiveDir::realm_index(t, &realm::current_id()).map(|r| {
                let dn = groups::Groups { tree: t, r }.group_dn_for(&wanted);
                (t.get(r, &dn).is_some(), dn)
            })
        });
        if let Some((true, dn)) = dn {
            return json!({ "ok": true, "existed": true, "dn": dn,
                           "group": wanted });
        }
        let writer = groups::GroupWriter {
            dir: self.0.clone(),
            settings: self.1.clone(),
            audit: None,
            remote_peps: None,
        };
        let made = writer.create_group(&wanted, options).value;
        if made.get("ok") == Some(&Json::Bool(true)) {
            let mut out = json!({ "existed": false });
            if let (Some(o), Some(m)) = (out.as_object_mut(), made.as_object())
            {
                for (k, v) in m {
                    o.insert(k.clone(), v.clone());
                }
            }
            return out;
        }
        made
    }
}

/// The settings, in the ambient realm.
pub(crate) struct RegSettings(pub(crate) Arc<Settings>);

impl rp::Settings for RegSettings {
    fn value(&self, key: &str) -> Json {
        match self.0.value_of(key) {
            sts_core::settings::SettingValue::Text(t) => json!(t),
            sts_core::settings::SettingValue::Int(n) => json!(n),
            sts_core::settings::SettingValue::Bool(b) => json!(b),
            sts_core::settings::SettingValue::List(l) => json!(l),
        }
    }
}

/// The mode's questions, in a realm.
struct RegMode {
    mode: Arc<Mode>,
    registry: Arc<RealmRegistry>,
}

impl rp::Mode for RegMode {
    fn opens_console_to_anyone(&self, realm_id: &str) -> bool {
        let one = self
            .registry
            .get(realm_id)
            .unwrap_or_else(|| self.registry.default_realm());
        realm::run_sync(one, || {
            self.mode.predicate("opensConsoleToAnyone").unwrap_or(false)
        })
    }
    fn verifies_credentials(&self) -> bool {
        self.mode.predicate("verifiesCredentials").unwrap_or(true)
    }
    fn requires_evidence_to_clear_factor(&self) -> bool {
        self.mode
            .predicate("requiresEvidenceToClearFactor")
            .unwrap_or(true)
    }
    fn refuses_token_for_gone_subject(&self) -> bool {
        self.mode
            .predicate("refusesTokenForGoneSubject")
            .unwrap_or(false)
    }
}

/// The bootstrap administrator's name (`common/bootstrap_name.ts`).
struct Bootstrap(
    Arc<Settings>,
    Arc<Mode>,
    Arc<sts_store::cluster_secrets::ClusterSecrets>,
);

impl rp::BootstrapName for Bootstrap {
    /// `BootstrapName.current()`, in the ambient realm's mode: the roster
    /// counts the account the seeding makes (`admin-<hmac>` in product).
    fn current(&self) -> String {
        bootstrap::known_name(&self.0, &self.1, &self.2)
    }
}

/// The audit rows the registers write, into the audit log
/// (`common/audit.js`): `record()` is `audit()` here, the ring's one
/// entry point that cannot fail.
struct LogAudit(Arc<sts_audit::AuditLog>);

impl rp::Audit for LogAudit {
    fn audit(&self, row: &Json) {
        self.0.audit(row);
    }
    fn record(&self, row: &Json) {
        self.0.audit(row);
    }
    fn failure(&self, code: sts_core::errors::ErrorCode, row: &Json) {
        self.0.failure(code.as_str(), row);
    }
}

/// The built-in issuance policy's per-scope rules a narrowing meets
/// (`xacml/xacml_scope_verdicts.js`'s `decide()` over the `role-issuance`
/// template, `xacml_templates.ts`): a scope its resource GATES BY ROLE is
/// dropped (`STS-ADMIN-0821`, `scope-not-authorized`), and an application
/// permission an application asks for is dropped (`STS-OAUTH-0957`,
/// `application-permission-not-authorized`), unless a role the subject
/// holds (`held`) is among the roles that authorize it; everything else
/// is kept. The template's other scope rules read facts a narrowing does
/// not carry (the declaration, the stage, consent), and are not met here.
/// A realm's own issuance policy (`ou=policies`) is not read by this
/// runtime yet: the embedded PEP is not ported, so the built-in decides,
/// as Node's `builtInScopeVerdicts()` does when no decider is loaded.
struct RoleIssuance;

impl rp::IssuanceGate for RoleIssuance {
    fn check_scopes(&self, request: &Json) -> Vec<rp::ScopeVerdict> {
        use sts_core::errors::codes;
        use sts_registers::role_permissions::{
            AUTHORIZING_ROLE, SCOPE_APPLICATION_PERMISSION, SCOPE_GATED,
        };
        let strings = |v: &Json| -> Vec<String> {
            v.as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default()
        };
        let held = strings(&request["held"]);
        let facts = request["facts"].as_array().cloned().unwrap_or_default();
        facts
            .iter()
            .map(|fact| {
                let attribute = |id: &str| -> Option<Json> {
                    fact["attributes"].as_array().and_then(|a| {
                        a.iter().find(|x| x["id"] == json!(id)).cloned()
                    })
                };
                let flag = |id: &str| {
                    attribute(id).is_some_and(|a| a["values"][0] == json!(true))
                };
                let authorizing = attribute(AUTHORIZING_ROLE)
                    .map(|a| strings(&a["values"]))
                    .unwrap_or_default();
                let authorized = authorizing.iter().any(|r| held.contains(r));
                let scope = fact["scope"].as_str().unwrap_or("").to_string();
                let (verdict, code) = if flag(SCOPE_GATED) && !authorized {
                    ("drop", Some(codes::STS_ADMIN_0821))
                } else if flag(SCOPE_APPLICATION_PERMISSION) && !authorized {
                    ("drop", Some(codes::STS_OAUTH_0957))
                } else {
                    ("keep", None)
                };
                rp::ScopeVerdict {
                    scope,
                    verdict: verdict.to_string(),
                    code,
                }
            })
            .collect()
    }
}

/// A token's `sub`, resolved to a person in the ambient realm.
struct Subjects(Arc<LiveDir>);

impl rp::Subjects for Subjects {
    fn subject_is_gone(&self, sub: &str) -> bool {
        let lower = sub.trim().to_lowercase();
        if !lower.starts_with("urn:uuid:") {
            return false;
        }
        self.0
            .with(|t| t.name_for_subject(&realm::current_id(), sub).is_empty())
    }
    fn name_for_subject(&self, sub: &str) -> String {
        self.0
            .with(|t| t.name_for_subject(&realm::current_id(), sub))
    }
}

/// The roster's claims over the cluster's (`cluster/cluster_claims`), run to
/// their end on this request's thread.
struct ClusterRosterClaims {
    claims: Arc<dyn sts_cluster::scheduler::Claims>,
    realm: String,
}

impl RosterClaims for ClusterRosterClaims {
    fn claim(&self, key: &str) -> Result<String, NotClaimed> {
        let ttl = security_roster::CLAIM_TTL_MS as f64;
        let work =
            self.claims
                .claim(security_roster::SCOPE, key, &self.realm, ttl);
        match crate::admin_families::finish(work) {
            Ok(held) => {
                // A removal that is rolled back holds nobody off.
                let (claims, handle) =
                    (self.claims.clone(), held.handle.clone());
                sts_core::unit::compensate(move || async move {
                    claims.release(&handle).await;
                    Ok(())
                });
                Ok(held.handle.to_string())
            }
            Err(sts_cluster::scheduler::ClaimRefused::Held) => {
                Err(NotClaimed::Used)
            }
            Err(_) => Err(NotClaimed::Store),
        }
    }
    fn release(&self, handle: &str) {
        match serde_json::from_str(handle) {
            Ok(held) => {
                crate::admin_families::finish(self.claims.release(&held))
            }
            Err(e) => tracing::debug!("a claim's handle is not JSON: {e}"),
        }
    }
}

/// The console roster's read in a realm.
pub(crate) struct RosterRoles {
    claims: Arc<dyn sts_cluster::scheduler::Claims>,
    dir: Arc<LiveDir>,
    settings: Arc<Settings>,
    mode: Arc<RegMode>,
    audit: Arc<sts_audit::AuditLog>,
}

impl RosterRoles {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn rbac(&self, realm_id: &str) -> sts_registers::rbac::Rbac {
        sts_registers::rbac::Rbac::new(
            Some(Arc::new(Roster {
                dir: self.dir.clone(),
                realm: realm_id.to_string(),
            })),
            Arc::new(RegSettings(self.settings.clone())),
            Arc::new(LogAudit(self.audit.clone())),
            self.mode.clone(),
            Arc::new(Bootstrap(
                self.settings.clone(),
                self.mode.mode.clone(),
                self.dir.persistence.cluster_secrets(),
            )),
            self.claims(realm_id),
        )
    }

    /// `BootstrapName.current()`, in the ambient realm's mode.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn bootstrap_name(&self) -> String {
        let secrets = self.dir.persistence.cluster_secrets();
        bootstrap::known_name(&self.settings, &self.mode.mode, &secrets)
    }

    /// What keeps two removals of a realm's last Security Administrators
    /// apart, on any nodes.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn claims(&self, realm_id: &str) -> Arc<dyn RosterClaims> {
        Arc::new(ClusterRosterClaims {
            claims: self.claims.clone(),
            realm: realm_id.to_string(),
        })
    }
}

impl rp::RosterRoles for RosterRoles {
    fn roles_of(&self, name: &str, realm_id: &str) -> Json {
        self.rbac(realm_id).roles_of(name)
    }
}

/// `ldap_server.js`'s `createUser(name, options)`: a person created on
/// purpose at `uid=<name>,ou=users`, refused for a name that is a DN, a
/// subject identifier, a DID or a SPIFFE ID, that carries RFC 4514's
/// reserved characters, or that is taken; held to the realm's attribute
/// policy in product mode (#396), a `cn` made from `givenName sn` first,
/// and a `description` saying why the entry exists. The entry is put back
/// into the live directory at once, so a password set in the same act
/// (`sts-credentials`, over the live directory) finds it.
///
/// In a mode that invents claim values (development) and unless the create
/// said `invent: false`, the person behind the name is written onto the
/// entry under what was typed (`namePlan()`, `applyVcAttributes()`, the
/// `apis5` slice, `sts_registers::persona`); every typed attribute is held
/// to the catalogue and the editor's rows first (STS-LDAP-0047, 0106).
///
/// NOT PORTED: the account observer's notice and the identity register's
/// row.
pub(crate) struct PersonWriter {
    pub(crate) dir: Arc<LiveDir>,
    pub(crate) mode: Arc<Mode>,
    /// What the realm's credentials assert, which an entry is given.
    pub(crate) selected: crate::family_oid4vc::SelectedClaims,
}

impl PersonWriter {
    /// `createUser()` in the registers' directory alone: whoever calls it
    /// puts the entry back into the live one.
    #[tracing::instrument(level = "debug", skip(self, options))]
    pub(crate) fn create(&self, name: &str, options: &Json) -> rp::Marked {
        use sts_core::errors::codes;
        let wanted = name.trim().to_string();
        if wanted.is_empty() {
            return Self::refused(
                codes::STS_LDAP_0042,
                "Which user? Send `username` with the name they will authenticate under — the same string \
                 that would appear in a token's `sub` and on /admin/users."
                    .into(),
            );
        }
        let lower = wanted.to_lowercase();
        let dn_shaped = wanted.split_once('=').is_some_and(|(a, _)| {
            a.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
                && a.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        });
        if dn_shaped {
            return Self::refused(
                codes::STS_LDAP_0043,
                format!(
                    "\"{}\" is a DN and not a username. An entry named by a distinguished name gets here by \
                     presenting a client certificate, where the DN is the identity; there is nothing to create \
                     one from by hand.",
                    wanted
                ),
            );
        }
        if lower.starts_with("urn:uuid:")
            || sts_directory::uuid::uuid_shaped(&lower)
        {
            return Self::refused(
                codes::STS_LDAP_0090,
                format!(
                    "\"{}\" is a subject identifier and not a username. Every person here is given one — their \
                     entryUUID — and a token's sub is urn:uuid:<that value>, so a person named after one would \
                     be a second person answering to somebody else's subject.",
                    wanted
                ),
            );
        }
        if sts_directory::uuid::did_shaped(&wanted) {
            return Self::refused(
                codes::STS_LDAP_0044,
                format!(
                    "\"{}\" is a decentralized identifier and not a username. A DID reaches this directory by \
                     being presented, and where this service knows whose it is the identifier goes onto that \
                     person's entry as didSubject.",
                    wanted.chars().take(48).collect::<String>()
                ),
            );
        }
        if lower.starts_with("spiffe://") {
            return Self::refused(
                codes::STS_LDAP_0045,
                format!(
                    "\"{}\" is a SPIFFE identity and not a username. A workload identity reaches this directory \
                     by being PRESENTED — an X509-SVID over mutual TLS at the SPIRE Server API, an agent \
                     attesting, a JWT-SVID validated at the Workload API — and its entry is named by a digest \
                     with the identity on it as spiffeSubject. What you probably want instead is a REGISTRATION \
                     ENTRY, which is a different thing in a different container: /admin/spiffe/entries, POST \
                     /admin-api/spiffe/entries/create, or BatchCreateEntry.",
                    wanted.chars().take(64).collect::<String>()
                ),
            );
        }
        if wanted.chars().any(|c| ",=+<>#;\"\\".contains(c)) {
            return Self::refused(
                codes::STS_LDAP_0046,
                format!(
                    "\"{}\" cannot be a username here: it carries a character RFC 4514 reserves in a DN (one of \
                     , = + < > # ; \" \\), so the entry would be named something other than what was typed. An \
                     ldapadd can still create such an entry, with the escaping written out.",
                    wanted
                ),
            );
        }
        let realm_id = realm::current_id();
        let outcome = {
            let mut tree =
                self.dir.tree.lock().unwrap_or_else(PoisonError::into_inner);
            let Some(r) = LiveDir::realm_index(&tree, &realm_id) else {
                return Self::refused(
                    codes::STS_LDAP_0008,
                    "This realm has no directory.".into(),
                );
            };
            if let Some(clash) = tree.existing_user_entry(r, &wanted) {
                return rp::Marked {
                    value: json!({ "ok": false,
                        "errors": [format!(
                            "There is already a user called \"{}\" here, at {}. One entry per person is the rule \
                             this directory keeps at every door — whatever protocol authenticated them, and \
                             whichever attribute their entry happens to be named by.",
                            wanted, clash.dn)],
                        "existing": { "dn": clash.dn,
                                      "origin": clash.origin.clone().unwrap_or_default() } }),
                    code: Some(codes::STS_LDAP_0005),
                };
            }
            if let Some(max) = tree.full() {
                return Self::refused(
                    codes::STS_LDAP_0007,
                    format!(
                        "This directory holds its maximum of {max} entries."
                    ),
                );
            }
            let mut attributes: indexmap::IndexMap<String, Vec<String>> =
                indexmap::IndexMap::new();
            attributes.insert(
                "objectclass".into(),
                ["top", "person", "organizationalPerson", "inetOrgPerson"]
                    .iter()
                    .map(|s| s.to_string())
                    .collect(),
            );
            attributes.insert("uid".into(), vec![wanted.clone()]);
            // `personAttributesFrom(opts.attributes)`: every name held to
            // the catalogue and the editor's rows (STS-LDAP-0047, 0106).
            let supplied = match sts_registers::persona::person_attributes_from(
                &options["attributes"],
                &crate::family_policy::PolicyReads::within(
                    &tree,
                    &self.dir.settings,
                    &self.mode,
                )
                .editable_rows(&realm::current_id()),
            ) {
                Ok(s) => s,
                Err((code, value)) => {
                    return rp::Marked {
                        value,
                        code: Some(code),
                    }
                }
            };
            // `namePlan(wanted)` and `invent`: in a mode that invents claim
            // values, and unless the create said `invent: false`, the
            // person behind the name — cn, sn, givenName, displayName and
            // mail from `personaFor()` — under what was typed.
            let invent = options.get("invent").is_none_or(|v| {
                !matches!(v, Json::Null | Json::Bool(false))
                    && v != &json!(0)
                    && v != &json!("")
            }) && self
                .mode
                .predicate("inventsClaimValues")
                .unwrap_or(false);
            let key = sts_registers::persona::plain_identity_key(&wanted);
            if invent {
                // `namePlan()`'s five facts are the identity funnel's
                // (`sts_directory::funnel`), the same draw a sign-in's
                // auto-created entry is given.
                let persona =
                    sts_directory::funnel::persona_for(&wanted, &|_| None);
                attributes.insert("cn".into(), vec![persona.display.clone()]);
                attributes.insert("sn".into(), vec![persona.family]);
                attributes.insert("givenname".into(), vec![persona.given]);
                attributes.insert(
                    "displayname".into(),
                    vec![format!("{} (mock)", persona.display)],
                );
                attributes.insert("mail".into(), vec![persona.email]);
            }
            let mut typed: Vec<String> = Vec::new();
            let mut typed_mail = false;
            for (k, values) in supplied {
                typed_mail |= k.eq_ignore_ascii_case("mail");
                typed.push(k.clone());
                attributes.insert(k.to_lowercase(), values);
            }
            if !attributes.contains_key("description") {
                let note = options["note"].as_str().unwrap_or("").trim();
                attributes.insert(
                    "description".into(),
                    vec![if note.is_empty() {
                        "created by hand rather than by authenticating"
                            .to_string()
                    } else {
                        note.to_string()
                    }],
                );
            }
            if !attributes.contains_key("cn") {
                let given = attributes
                    .get("givenname")
                    .and_then(|v| v.first())
                    .cloned()
                    .unwrap_or_default();
                let sn = attributes
                    .get("sn")
                    .and_then(|v| v.first())
                    .cloned()
                    .unwrap_or_default();
                let cn = format!("{} {}", given, sn).trim().to_string();
                if !cn.is_empty() {
                    attributes.insert("cn".into(), vec![cn]);
                }
            }
            let exempt = options["requiredExempt"]
                .as_str()
                .is_some_and(|e| !e.is_empty());
            if !exempt {
                let enforced = !self
                    .mode
                    .predicate("createsIncompletePeople")
                    .unwrap_or(false);
                let refusal = tree.rules().attribute_create_refusal(
                    tree.place(r),
                    &wanted,
                    &attributes,
                    enforced,
                );
                if let Some(refusal) = refusal {
                    return rp::Marked {
                        value: json!({ "ok": false,
                                       "errors": [refusal.message],
                                       "missing": refusal.names }),
                        code: Some(codes::STS_LDAP_0162),
                    };
                }
            }
            // `applyVcAttributes(created, wanted)`: what the realm's
            // credential claim set asks for and the entry does not hold.
            if invent {
                for (attribute, value) in
                    sts_registers::persona::Persona::generated_for(
                        &key,
                        &self.selected.names(),
                    )
                {
                    if attributes.get(&attribute).is_none_or(Vec::is_empty) {
                        attributes.insert(attribute, vec![value]);
                    }
                }
            }
            let mail = attributes
                .get("mail")
                .and_then(|v| v.first())
                .cloned()
                .unwrap_or_default();
            if typed_mail && !mail.is_empty() {
                // `verifyWrittenMail()`: an address an administrator typed
                // is verified; an invented one is not.
                attributes.insert("stsmailverified".into(), vec![mail]);
            }
            let dn = format!("uid={},{}", wanted, tree.users_dn(r));
            let pairs: Vec<(String, Vec<String>)> =
                attributes.into_iter().collect();
            let origin = options["origin"].as_str().unwrap_or("console");
            // The application that caused the create (#539): SCIM's client.
            // The console names none.
            let application = options["application"].as_str().unwrap_or("");
            match tree.put_entry_for(
                r,
                &dn,
                &pairs,
                Some(origin),
                None,
                application,
            ) {
                Err(e) => Err(e),
                Ok(_) => Ok((
                    dn.clone(),
                    // The entry as it is stored, names in lower case.
                    tree.get(r, &dn).map(|e| {
                        json!({
                            "dn": e.dn,
                            "origin": e.origin.as_deref()
                                .unwrap_or("unstated"),
                            "attributes": e.attributes,
                        })
                    }),
                    typed,
                    invent,
                )),
            }
        };
        let (dn, stored, typed, invent) = match outcome {
            Err(e) => {
                return rp::Marked {
                    value: json!({ "ok": false, "errors": [e.message.clone()] }),
                    code: Some(e.code.unwrap_or(codes::STS_LDAP_0008)),
                }
            }
            Ok(v) => v,
        };
        tracing::info!(
            "audit: user.create {} on request ({})",
            dn,
            options["note"].as_str().unwrap_or("")
        );
        rp::Marked::plain(json!({ "ok": true, "dn": dn, "username": wanted,
                                  "typed": typed, "invented": invent,
                                  "entry": stored }))
    }

    fn refused(code: sts_core::errors::ErrorCode, why: String) -> rp::Marked {
        rp::Marked {
            value: json!({ "ok": false, "errors": [why] }),
            code: Some(code),
        }
    }
}

impl rp::PersonWriter for PersonWriter {
    fn create_user(&self, name: &str, options: &Json) -> rp::Marked {
        let made = self.create(name, options);
        if made.code.is_none() {
            self.dir.write_back();
        }
        made
    }

    fn write_pseudonyms(
        &self,
        who: &str,
        op: &str,
        value: &str,
        _source: &str,
    ) -> Json {
        let answer = self.change_pseudonyms(who, op, value, Naming::Given);
        self.dir.write_back();
        answer
    }

    fn is_email(&self, text: &str) -> bool {
        sts_mail::transports::address_problem(text).is_empty()
    }
}

/// What a link that names nothing here is told, whatever is wrong with it.
pub(crate) const NOT_A_LINK: &str = "This verification link is not valid.";

/// The longest name a person may have, in UTF-16 code units.
pub(crate) const LONGEST_NAME: usize = 254;

/// On what a name is made one to sign in with.
#[derive(Clone, Copy)]
pub(crate) enum Naming<'a> {
    /// An administrator's word.
    Given,
    /// The person's own, which is enough for a name and for the address that
    /// is verified as theirs. Of any other address the answer is
    /// `unconfirmed`, and nothing is written.
    Own,
    /// This link, followed: it goes with it.
    Followed(&'a PendingName),
    /// None yet: this link is what the address waits for, and what waited
    /// before waits no more.
    Waits(&'a PendingName),
}

/// The link of a name that waits to be confirmed, as the entry holds it: its
/// hash, when it ends and the address it was sent to.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct PendingName {
    pub hash: String,
    pub expires: String,
    pub address: String,
}

impl PendingName {
    /// The one an entry holds, if it holds one whole.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn of(entry: &sts_directory::Entry) -> Option<PendingName> {
        let first = |name| {
            let value = entry.first(name).unwrap_or("");
            (!value.is_empty()).then(|| value.to_string())
        };
        Some(PendingName {
            hash: first("stspseudonymverifytoken")?,
            expires: first("stspseudonymverifyexpires")?,
            address: first("stspseudonymverifyaddress")?,
        })
    }
}

impl PersonWriter {
    /// `writePseudonyms(entryOrUsername, spec)` over the copy, which the
    /// caller writes back: `cancel` clears a pending address, `remove`
    /// takes one live name off, `add` makes one live at once after the
    /// shape rules (`pseudonymProblem()`) and the realm's other people
    /// (`existingUserEntry()`, `peopleByMail()`) allow it. The name index
    /// folds the change in on the write (`usernameKeysOf()` reads
    /// `stsPseudonym`).
    ///
    /// The name is claimed by whoever calls this (`sign_in_names.rs`).
    ///
    /// NOT PORTED: the cells' claim (`cell_routing.claimName()`).
    // A dozen words of who and what: its callers carry the span.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn change_pseudonyms(
        &self,
        who: &str,
        op: &str,
        value: &str,
        naming: Naming<'_>,
    ) -> Json {
        use sts_core::errors::codes;
        let refuse = |code: sts_core::errors::ErrorCode, sentence: &str| {
            tracing::info!(
                "{}ldap: a pseudonym was refused.",
                sts_core::log::tag(code)
            );
            json!({ "ok": false, "code": code.as_str(), "sentence": sentence })
        };
        let realm_id = realm::current_id();
        let mut tree =
            self.dir.tree.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(r) = LiveDir::realm_index(&tree, &realm_id) else {
            return json!({ "ok": false, "code": "" });
        };
        let Some(mut stored) = tree
            .locate(r, who)
            .filter(|e| tree.is_person_dn(r, &e.dn))
            .cloned()
        else {
            return json!({ "ok": false, "code": "" });
        };
        let list = |e: &sts_directory::Entry| -> Vec<String> {
            e.values("stspseudonym").to_vec()
        };
        let pending_of = |e: &sts_directory::Entry| -> String {
            e.first("stspseudonymverifyaddress")
                .unwrap_or("")
                .to_string()
        };
        let answer = |e: &sts_directory::Entry| {
            let pending = pending_of(e);
            json!({ "ok": true,
                    "username": sts_directory::Directory::person_name_of(e),
                    "pseudonyms": list(e),
                    "pending": if pending.is_empty() { Json::Null }
                               else { json!(pending) } })
        };
        let clear_pending = |e: &mut sts_directory::Entry, fold: &str| {
            let pending = pending_of(e).trim().to_lowercase();
            if fold.is_empty() || pending == fold {
                for a in [
                    "stspseudonymverifytoken",
                    "stspseudonymverifyexpires",
                    "stspseudonymverifyaddress",
                ] {
                    e.attributes.shift_remove(a);
                }
            }
        };
        let fold = value.trim().to_lowercase();
        match op {
            "cancel" => {
                if pending_of(&stored).is_empty() {
                    return answer(&stored);
                }
                clear_pending(&mut stored, "");
            }
            "remove" => {
                let before = list(&stored);
                let kept: Vec<String> = before
                    .iter()
                    .filter(|one| one.trim().to_lowercase() != fold)
                    .cloned()
                    .collect();
                if kept.len() == before.len() {
                    return answer(&stored);
                }
                if kept.is_empty() {
                    stored.attributes.shift_remove("stspseudonym");
                } else {
                    stored.attributes.insert("stspseudonym".into(), kept);
                }
            }
            "add" => {
                let text = value.trim().to_string();
                let held = |e: &sts_directory::Entry| {
                    list(e).iter().any(|one| one.trim().to_lowercase() == fold)
                };
                let followed = match naming {
                    Naming::Followed(link) => Some(link),
                    _ => None,
                };
                if followed.is_some()
                    && PendingName::of(&stored).as_ref() != followed
                {
                    return refuse(codes::STS_PORTAL_0624, NOT_A_LINK);
                }
                let email =
                    sts_mail::transports::address_problem(&text).is_empty();
                let mut waits = None;
                if held(&stored) {
                    if followed.is_none() {
                        return answer(&stored);
                    }
                } else {
                    let mut own: Vec<String> = Vec::new();
                    for v in stored.values("uid").iter().cloned().chain([
                        sts_directory::Directory::username_of_dn(&stored.dn),
                    ]) {
                        let k = v.trim().to_lowercase();
                        if !k.is_empty() && !own.contains(&k) {
                            own.push(k);
                        }
                    }
                    if let Some((code, sentence)) =
                        pseudonym_problem(&text, &own, list(&stored).len())
                    {
                        return refuse(code, sentence);
                    }
                    let verified = stored.first("stsmailverified");
                    let verified = verified.unwrap_or("").trim();
                    match naming {
                        Naming::Own
                            if email && verified.to_lowercase() != fold =>
                        {
                            return json!({ "ok": false, "unconfirmed": true });
                        }
                        Naming::Waits(link) => waits = Some(link),
                        _ => {}
                    }
                }
                if let Some(link) = waits {
                    for (name, value) in [
                        ("stspseudonymverifytoken", &link.hash),
                        ("stspseudonymverifyexpires", &link.expires),
                        ("stspseudonymverifyaddress", &link.address),
                    ] {
                        let value = vec![value.clone()];
                        stored.attributes.insert(name.into(), value);
                    }
                } else {
                    if !held(&stored) {
                        let same = |dn: &str| {
                            sts_ldap::service_dn::normalize_dn(Some(dn))
                                == sts_ldap::service_dn::normalize_dn(Some(
                                    &stored.dn,
                                ))
                        };
                        let entries = &tree.realms()[r].entries;
                        let mailed =
                            || entries.holding(Field::Mail, &fold).into_iter();
                        if email
                            && mailed().any(|(_, e)| {
                                tree.is_person_dn(r, &e.dn) && !same(&e.dn)
                            })
                        {
                            return refuse(
                                codes::STS_LDAP_0202,
                                "That address is already somebody else's.",
                            );
                        }
                        if tree
                            .existing_user_entry(r, &text)
                            .is_some_and(|other| !same(&other.dn))
                        {
                            return refuse(
                            codes::STS_LDAP_0200,
                            "Somebody else in this realm already answers to that \
                             name.",
                        );
                        }
                        let mut next: Vec<String> = list(&stored)
                            .into_iter()
                            .filter(|one| one.trim().to_lowercase() != fold)
                            .collect();
                        next.push(text);
                        stored.attributes.insert("stspseudonym".into(), next);
                    }
                    clear_pending(&mut stored, &fold);
                }
            }
            _ => {
                return refuse(
                    codes::STS_LDAP_0199,
                    "A pseudonym change is add, remove or cancel.",
                );
            }
        }
        // `commitPseudonymChange()`: the entry written back, its creation
        // instant kept, the name index folding the change in.
        let created = stored.created_at.clone();
        let pairs: Vec<(String, Vec<String>)> = stored
            .attributes
            .iter()
            .filter(|(k, _)| {
                !sts_directory::directory::OPERATIONAL.contains(&k.as_str())
            })
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let origin = stored.origin.clone();
        if let Err(e) =
            tree.put_entry(r, &stored.dn, &pairs, origin.as_deref(), None)
        {
            tracing::debug!("the pseudonym was not written: {}", e.message);
            return refuse(
                codes::STS_LDAP_0093,
                "Whether that name is already taken could not be decided.",
            );
        }
        if let Some(c) = created {
            tree.restamp_created(r, &stored.dn, &c);
        }
        let written = tree.get(r, &stored.dn).cloned().unwrap_or(stored);
        answer(&written)
    }
}

/// `pseudonym_rules.js`'s `pseudonymProblem(value, options)`: what is wrong
/// with one pseudonym before any directory lookup, or None. Its length is
/// counted in UTF-16 code units, as `text.length` counts it.
fn pseudonym_problem(
    text: &str,
    own: &[String],
    live: usize,
) -> Option<(sts_core::errors::ErrorCode, &'static str)> {
    use sts_core::errors::codes;
    let fold = text.to_lowercase();
    let units = text.encode_utf16().count();
    if text.is_empty() || units > LONGEST_NAME {
        return Some((
            codes::STS_LDAP_0199,
            "A pseudonym is one name of at most 254 characters.",
        ));
    }
    if text.chars().any(|c| ",=+<>#;\"\\".contains(c)) {
        return Some((
            codes::STS_LDAP_0199,
            "A pseudonym cannot contain a character a distinguished name \
             reserves.",
        ));
    }
    let dn_shaped = text.split_once('=').is_some_and(|(a, _)| {
        a.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
            && a.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    });
    let did = regex_lite_did(&fold);
    if dn_shaped
        || fold.starts_with("urn:uuid:")
        || sts_directory::uuid::uuid_shaped(&fold)
        || did
        || fold.starts_with("spiffe://")
    {
        return Some((
            codes::STS_LDAP_0199,
            "A pseudonym cannot be a distinguished name, a subject, a DID, \
             or a SPIFFE identity.",
        ));
    }
    // `/\+(ml-dsa(-[0-9]+)?|pqc)$/i`: a sign-in lane's name.
    let lane = fold.ends_with("+pqc")
        || fold.ends_with("+ml-dsa")
        || fold.rsplit_once("+ml-dsa-").is_some_and(|(_, n)| {
            !n.is_empty() && n.chars().all(|c| c.is_ascii_digit())
        });
    if fold == "invalid" || lane {
        return Some((codes::STS_LDAP_0199, "That name is reserved."));
    }
    if own.contains(&fold) {
        return Some((
            codes::STS_LDAP_0201,
            "That name is already this person's uid.",
        ));
    }
    if live >= 8 {
        return Some((
            codes::STS_LDAP_0199,
            "A person holds at most eight pseudonyms.",
        ));
    }
    None
}

/// `/^did:[a-z0-9]+:/i`.
fn regex_lite_did(fold: &str) -> bool {
    fold.strip_prefix("did:").is_some_and(|rest| {
        rest.split_once(':').is_some_and(|(method, _)| {
            !method.is_empty()
                && method.chars().all(|c| c.is_ascii_alphanumeric())
        })
    })
}

/// `common/credentials.ts` as the users acts ask it, over `sts-credentials`.
struct PeopleCredentials {
    credentials: Arc<sts_credentials::credentials::Credentials>,
    webauthn: Arc<sts_credentials::webauthn::policy::WebauthnPolicy>,
}

fn marked(v: sts_credentials::Verdict) -> rp::Marked {
    rp::Marked {
        value: v.value,
        code: v.code,
    }
}

impl rp::Credentials for PeopleCredentials {
    fn account_disabled_state(&self, name: &str) -> sts_directory::AccountLock {
        self.credentials.account_disabled_state(name)
    }
    fn set_account_disabled(
        &self,
        name: &str,
        disabled: bool,
        options: &Json,
    ) -> rp::Marked {
        // `credentials.setAccountDisabled()`: the lock on the entry, and
        // the reason for the event that tells of it.
        let reason = options["riscReason"].as_str().unwrap_or("");
        let v = crate::account_events::because(reason, || {
            self.credentials.set_account_disabled(name, disabled)
        });
        rp::Marked {
            value: v.value,
            code: v.code,
        }
    }
    fn generate_password(&self, name: &str) -> Result<String, String> {
        self.credentials.generate_password(name)
    }
    fn set_password(
        &self,
        name: &str,
        password: &str,
        options: &Json,
    ) -> rp::Marked {
        match self.credentials.set_password(name, password, options) {
            Ok(v) => rp::Marked {
                value: v.value,
                code: v.code,
            },
            Err(e) => rp::Marked::plain(json!({ "ok": false, "errors": [e] })),
        }
    }
    fn password_reset_required(&self, name: &str) -> bool {
        self.credentials.password_reset_required(name)
    }
    fn set_password_reset_required(&self, name: &str, flag: bool) -> Json {
        json!(self.credentials.set_password_reset_required(name, flag))
    }
    fn note_recovery(&self, name: &str, door: &str) -> bool {
        self.credentials.note_recovery(&self.webauthn, name, door)
    }
    fn recovery_hold_required(&self, name: &str) -> bool {
        self.credentials
            .recovery_hold_required(&self.webauthn, name)
    }
    fn issue_password_reset(&self, name: &str) -> rp::Marked {
        let v = self.credentials.issue_password_reset(name, false);
        rp::Marked {
            value: v.value,
            code: v.code,
        }
    }
    fn remove_password(&self, name: &str) -> rp::Marked {
        let v = self.credentials.remove_password(name);
        rp::Marked {
            value: v.value,
            code: v.code,
        }
    }
    fn consume_password_reset(&self, name: &str) -> bool {
        self.credentials.consume_password_reset(name)
    }
    fn remove_factor(&self, name: &str, kind: &str, id: &str) -> rp::Removed {
        use sts_core::errors::codes;
        let held = &self.credentials;
        let mut gone = Json::Null;
        let v = match kind {
            "totp" => held.remove_totp(name),
            "hotp" => held.remove_hotp(name, None),
            "yubiotp" if held.yubi_status_of(name).is_none() => {
                return rp::Removed {
                    said: rp::Marked {
                        value: json!({ "ok": false, "errors": [format!(
                            "No YubiKey OTP is enrolled for {name}."
                        )] }),
                        code: Some(codes::STS_YUBIOTP_0030),
                    },
                    gone,
                }
            }
            "yubiotp" => held.remove_yubi_otp(name, None),
            "backup-code" => held.remove_backup_codes(name),
            _ => {
                let key = held
                    .keys_of(name)
                    .into_iter()
                    .find(|k| k["credentialId"].as_str() == Some(id));
                if let Some(mut key) = key {
                    key["credentialType"] = json!(
                        sts_credentials::session_checks::key_credential_type(
                            &key
                        )
                    );
                    gone = key;
                }
                held.remove_key(name, id, false)
            }
        };
        rp::Removed {
            said: rp::Marked {
                value: v.value,
                code: v.code,
            },
            gone,
        }
    }
    fn remove_primary_keys(&self, name: &str) -> rp::Marked {
        marked(self.credentials.remove_primary_keys(name))
    }
    fn remove_second_factors(&self, name: &str) -> rp::Marked {
        marked(self.credentials.remove_second_factors(name))
    }
    fn set_mfa_required(&self, name: &str, required: bool) -> rp::Marked {
        marked(self.credentials.set_mfa_required(name, required))
    }
    fn mfa_requirement_for(&self, name: &str) -> Json {
        self.credentials.mfa_requirement_for(name)
    }
    fn mechanisms_for(&self, name: &str) -> Json {
        self.credentials.mechanisms_for(name)
    }
    fn create_app_password(&self, name: &str, spec: &Json) -> rp::Marked {
        marked(self.credentials.create_app_password(name, spec))
    }
    fn revoke_app_password(&self, name: &str, id: &str) -> rp::Marked {
        marked(self.credentials.revoke_app_password(name, id))
    }
    fn rename_key(&self, name: &str, id: &str, label: &str) -> rp::Marked {
        let v = self.credentials.rename_key(name, id, label);
        rp::Marked {
            value: v.value,
            code: v.code,
        }
    }
    fn issue_activation(&self, name: &str) -> rp::Marked {
        let v = self.credentials.issue_activation(name);
        rp::Marked {
            value: v.value,
            code: v.code,
        }
    }
}

/// `admin_stats.identityKeyOf(name)`: the name itself.
struct Names;

impl rp::IdentityKeys for Names {
    fn identity_key_of(&self, name: &str) -> String {
        name.to_string()
    }
}

/// `logout.terminate(key, selection, options)` over the runtime's
/// sign-out: what a disable ends (`endEverything()`).
struct EndEverything(Arc<sts_logout::Logout>);

/// The options a sign-out is given, as the register writes them.
fn ending_options(options: &Json) -> sts_logout::TerminateOptions {
    let text = |k: &str| options[k].as_str().unwrap_or("").to_string();
    sts_logout::TerminateOptions {
        actor: text("actor"),
        by: text("by"),
        channel: text("channel"),
        initiating_entity: text("initiatingEntity"),
        no_provider_command: options["providerCommand"] == json!(false),
        ..Default::default()
    }
}

impl rp::Logout for EndEverything {
    fn end_factor_sessions(
        &self,
        name: &str,
        factor: &Json,
        options: &Json,
    ) -> Json {
        self.0
            .end_factor_sessions(name, factor, &ending_options(options))
    }
    fn terminate(&self, key: &str, selection: &Json, options: &Json) -> Json {
        let opts = ending_options(options);
        let chosen: Vec<String> = selection
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        match self.0.terminate(key, &chosen, &opts) {
            Ok(v) => v,
            Err(e) => json!({ "message": e }),
        }
    }
}

/// The gate's registers.
struct Gate {
    registry: Arc<RealmRegistry>,
    tokens: Arc<sts_oauth::minted::TokenRegister>,
    sessions: Arc<sts_authn::Sessions>,
    credentials: Arc<sts_credentials::credentials::Credentials>,
    clients: Arc<dyn Clients>,
    scopes: Arc<sts_oauth::scopes::ScopePolicy>,
    roles: Arc<sts_registers::role_permissions::RolePermissions>,
    /// The console roster, for `holdsSecurity()`.
    roster: Arc<RosterRoles>,
    ownership: Arc<sts_registers::ownership::Ownership>,
    dir: Arc<LiveDir>,
    apps: Arc<ApplicationRegistry>,
    scheduler: Weak<sts_cluster::scheduler::Scheduler>,
}

/// `securityChangeOf()`'s hooks: what the Security Administrator rules read
/// of the realm the request is about.
struct SecurityHooks<'a> {
    dir: &'a LiveDir,
    roster: &'a RosterRoles,
    apps: &'a ApplicationRegistry,
    realm: &'a str,
}

impl sts_mgmt_api::security::SecurityReads for SecurityHooks<'_> {
    /// By `cn`, or by the DN the group writer would write to: both reach
    /// the one group, so both are asked as it.
    fn names_security_group(&self, group: &str) -> bool {
        let roster = self.roster.rbac(self.realm).roster_for("security");
        let dn = roster["dn"].as_str().unwrap_or("");
        let cn = roster["cn"].as_str().unwrap_or("");
        let key = |t: &str| sts_ldap::service_dn::normalize_dn(Some(t));
        (!cn.is_empty() && group.trim().eq_ignore_ascii_case(cn))
            || (!dn.is_empty()
                && (key(group) == key(dn)
                    || self.dir.with(|t| {
                        LiveDir::realm_index(t, self.realm).is_some_and(|r| {
                            key(&groups::Groups { tree: t, r }
                                .group_dn_for(group.trim()))
                                == key(dn)
                        })
                    })))
    }
    fn holds_security(&self, username: &str) -> bool {
        let held = rp::RosterRoles::roles_of(self.roster, username, self.realm);
        held.get("security") == Some(&Json::Bool(true))
            && held.get("open") != Some(&Json::Bool(true))
    }
    fn application_values(&self, id: &str, attribute: &str) -> Vec<String> {
        let row = self.apps.get(id).unwrap_or(Json::Null);
        let held = row["fields"]
            .as_object()
            .and_then(|f| {
                f.iter().find(|(k, _)| k.eq_ignore_ascii_case(attribute))
            })
            .map(|(_, v)| v.clone());
        match held {
            Some(Json::Array(list)) => list
                .iter()
                .map(|v| v.as_str().unwrap_or("").to_string())
                .collect(),
            Some(Json::String(s)) => vec![s],
            _ => Vec::new(),
        }
    }
    fn person_values(&self, name: &str, attribute: &str) -> Vec<String> {
        self.dir.with(|t| {
            LiveDir::realm_index(t, self.realm)
                .and_then(|r| t.existing_user_entry(r, name))
                .map(|e| e.values(&attribute.to_lowercase()).to_vec())
                .unwrap_or_default()
        })
    }
    fn group_values(&self, group: &str, attribute: &str) -> Vec<String> {
        self.dir.with(|t| {
            let Some(r) = LiveDir::realm_index(t, self.realm) else {
                return Vec::new();
            };
            let named = groups::Groups { tree: t, r }.group_dn_for(group);
            t.get(r, &named)
                .or_else(|| t.get(r, group))
                .map(|e| e.values(&attribute.to_lowercase()).to_vec())
                .unwrap_or_default()
        })
    }
}

/// A role entry's three member lists, and a group's.
const ROLE_MEMBERS: &[&str] =
    &["roleMemberUser", "roleMemberGroup", "roleMemberApplication"];
const GROUP_MEMBERS: &[&str] = &["member", "uniqueMember", "memberUid"];

/// `isSecurityAdminMembers()`: who holds SECURITY_ADMIN is held in two
/// places, the role entry's member lists and the roster group's `member`.
fn security_grants(
    ownership: &sts_registers::ownership::Ownership,
    rbac: &sts_registers::rbac::Rbac,
) -> Vec<Grant> {
    let role = ownership.object_of("role", "SECURITY_ADMIN");
    let roster = rbac.roster_for("security");
    [(&role, ROLE_MEMBERS), (&roster, &["member"][..])]
        .into_iter()
        .filter_map(|(object, fields)| {
            let dn = object["dn"].as_str().filter(|d| !d.is_empty())?;
            Some(Grant::new(dn, fields))
        })
        .collect()
}

/// `ownerMayChangeRoleMembers()` and `ownerMayChangeGroupMembers()`, of the
/// one object the request names: the caller owns it now and it is open to
/// its owners now. SECURITY_ADMIN and the console roster's groups are
/// refused by name, so the exception does not rest on their being native.
fn owner_grant(
    ownership: &sts_registers::ownership::Ownership,
    rbac: &sts_registers::rbac::Rbac,
    name: &str,
    kind: &str,
    id: &str,
) -> Option<Grant> {
    let object = ownership.object_of(kind, id);
    let dn = object["dn"].as_str().filter(|d| !d.is_empty())?;
    let grant = match kind {
        "role" => Grant::new(dn, ROLE_MEMBERS),
        "group" => Grant::new(dn, GROUP_MEMBERS),
        _ => return None,
    };
    let reserved = if kind == "role" {
        object["name"]
            .as_str()
            .is_some_and(|n| n.eq_ignore_ascii_case("SECURITY_ADMIN"))
    } else {
        rbac.roster().iter().any(|one| {
            Grant::new(one["dn"].as_str().unwrap_or(""), &[]).dn == grant.dn
        })
    };
    (!reserved
        && object["protected"] == json!(false)
        && ownership.owns(name, kind, id))
    .then_some(grant)
}

impl Gate {
    fn in_realm<R>(&self, realm_id: &str, f: impl FnOnce() -> R) -> R {
        let one = self
            .registry
            .get(realm_id)
            .unwrap_or_else(|| self.registry.default_realm());
        realm::run_sync(one, f)
    }
}

impl GatePorts for Gate {
    fn write_grants(&self, realm_id: &str, caller: &Caller) -> Vec<Grant> {
        let carries = |s: &str| caller.scopes.iter().any(|c| c == s);
        self.in_realm(realm_id, || {
            let rbac = self.roster.rbac(realm_id);
            let mut out = Vec::new();
            // The default realm's roster is the service's, over every
            // realm; a realm's own reaches that realm.
            if carries("admin:security")
                && caller.roles.iter().any(|r| r == "SECURITY_ADMIN")
                && (caller.realm == "default" || caller.realm == realm_id)
            {
                out.extend(security_grants(&self.ownership, &rbac));
            }
            if let Some(owned) = caller.owned.as_ref().filter(|_| {
                carries("owner:write")
                    && caller.kind == "person"
                    && caller.realm == realm_id
            }) {
                out.extend(owner_grant(
                    &self.ownership,
                    &rbac,
                    &caller.name,
                    &owned.kind,
                    &owned.id,
                ));
            }
            out
        })
    }
    fn revoked(&self, realm_id: &str, jti: &str) -> bool {
        self.in_realm(realm_id, || {
            let revoked = self.tokens.is_revoked(jti);
            if !revoked {
                self.tokens.act_while_not_revoked(jti);
            }
            revoked
        })
    }
    fn disabled(&self, realm_id: &str, sub: &str) -> bool {
        self.in_realm(realm_id, || self.credentials.account_disabled(sub))
    }
    fn session_ended(&self, realm_id: &str, jti: &str) -> bool {
        self.in_realm(realm_id, || {
            let sid = self
                .tokens
                .get(realm_id, jti)
                .and_then(|row| row["sessionId"].as_str().map(str::to_string))
                .unwrap_or_default();
            if sid.is_empty() {
                return false;
            }
            let why = sts_oauth::token_endpoint::GrantSessions::ended(
                self.sessions.as_ref(),
                &sid,
            );
            if why.is_empty() {
                self.sessions.act_while_live(&sid);
            }
            !why.is_empty()
        })
    }
    fn client_method(&self, realm_id: &str, client: &str) -> String {
        self.in_realm(realm_id, || {
            self.clients.client_config_of(client)["token_endpoint_auth_method"]
                .as_str()
                .unwrap_or("")
                .to_string()
        })
    }
    fn certificate_declaration(&self, realm_id: &str, client: &str) -> String {
        // `mtls.certificateDeclaration(clientConfigOf(client))`.
        self.in_realm(realm_id, || {
            let r = self.clients.client_config_of(client);
            if r["known"] != json!(true) {
                return String::new();
            }
            const CERTIFICATE_METHODS: [&str; 2] =
                ["tls_client_auth", "self_signed_tls_client_auth"];
            let listed: Vec<String> = r["token_endpoint_auth_methods"]
                .as_array()
                .filter(|l| !l.is_empty())
                .map(|l| {
                    l.iter()
                        .map(|m| m.as_str().unwrap_or("").trim().to_string())
                        .collect()
                })
                .unwrap_or_else(|| {
                    vec![r["token_endpoint_auth_method"]
                        .as_str()
                        .unwrap_or("")
                        .trim()
                        .to_string()]
                });
            if let Some(m) = listed
                .iter()
                .find(|m| CERTIFICATE_METHODS.contains(&m.as_str()))
            {
                return format!("token_endpoint_auth_method={}", m);
            }
            if r["tls_client_certificate_bound_access_tokens"] == json!(true) {
                return "tls_client_certificate_bound_access_tokens=true"
                    .to_string();
            }
            String::new()
        })
    }
    fn declares(&self, realm_id: &str, client: &str, scope: &str) -> bool {
        // `scopePolicy.declares()`: a word a delegated permission grant
        // governs, by that grant alone (#1141); otherwise an exact listing.
        // (The Shared Signals coverage rule, #334, governs no admin scope.)
        self.in_realm(realm_id, || {
            if !self.scopes.delegated_permission_api_of(scope).is_empty() {
                return self
                    .scopes
                    .delegated_permission_scopes(client)
                    .iter()
                    .any(|s| s == scope);
            }
            self.scopes
                .declared_scopes(client)
                .is_some_and(|held| held.iter().any(|s| s == scope))
        })
    }
    fn effective_roles(
        &self,
        realm_id: &str,
        claims: &Json,
        scopes: &[String],
    ) -> Effective {
        self.in_realm(realm_id, || {
            let e = self.roles.effective_roles(claims, scopes);
            let list = |v: &Json| -> Vec<String> {
                v.as_array()
                    .map(|a| {
                        a.iter()
                            .map(|x| x.as_str().unwrap_or("").to_string())
                            .collect()
                    })
                    .unwrap_or_default()
            };
            Effective {
                roles: list(&e["roles"]),
                withdrawn: list(&e["withdrawn"]),
                why: e["why"].as_str().unwrap_or("").to_string(),
                subject_kind: e["subject"]["kind"]
                    .as_str()
                    .unwrap_or("")
                    .to_string(),
                subject_name: e["subject"]["name"]
                    .as_str()
                    .unwrap_or("")
                    .to_string(),
            }
        })
    }
    fn is_service_account(&self, realm_id: &str, name: &str) -> bool {
        self.dir.with(|t| {
            LiveDir::realm_index(t, realm_id)
                .and_then(|r| t.existing_user_entry(r, name))
                .and_then(|e| e.first("stsserviceaccount"))
                .is_some_and(|v| v.eq_ignore_ascii_case("true"))
        })
    }
    fn security_change(
        &self,
        realm_id: &str,
        operation: &ConsoleOperation,
        body: &Json,
    ) -> Option<String> {
        self.in_realm(realm_id, || {
            sts_mgmt_api::security::classify(
                operation,
                body,
                &SecurityHooks {
                    dir: &self.dir,
                    roster: &self.roster,
                    apps: &self.apps,
                    realm: realm_id,
                },
            )
        })
    }
    fn realm_refusal(
        &self,
        _realm: &str,
        operation: &ConsoleOperation,
        body: Option<&Json>,
    ) -> Option<String> {
        let jobs = self.scheduler.upgrade()?;
        scheduler::refused_to_a_realm(&jobs, operation, body)
    }
}

/// The key sets and the nonce.
struct Keys {
    persistence: Arc<Persistence>,
    dpop: Arc<sts_oauth::dpop_stores::DpopStores>,
}

impl KeySource for Keys {
    fn key_set(&self, realm_id: &str) -> Option<KeySet> {
        let id = if realm_id == realm::DEFAULT_ID {
            ""
        } else {
            realm_id
        };
        self.persistence.key_sets().and_then(|s| s.open(id))
    }
    fn issue_nonce(&self) -> String {
        self.dpop.issue_nonce().unwrap_or_default()
    }
}

/// The setup operations' reads.
struct Setup {
    lifecycle: Arc<RealmLifecycle>,
    person_acts: Arc<person_delete::PersonActs>,
    documents: Arc<ApplicationDocuments>,
    node: crate::admin_node::NodeViews,
    scheduler: scheduler::ConsoleScheduler,
    audit: Arc<sts_audit::AuditLog>,
    settings: Arc<Settings>,
    families: Arc<crate::admin_families::AdminFamilies>,
    /// A new realm's subtree, applications and native roles
    /// (`admin_realm_seed.rs`).
    builder: Arc<realm_seed::RealmBuilder>,
    /// The reads answered over the runtime (`admin_views.rs`).
    views: Arc<views::Views>,
    /// A new realm's bootstrap administrator (`admin_bootstrap.rs`).
    seeder: Arc<bootstrap::Seeder>,
    persistence: Arc<Persistence>,
    used: Arc<sts_oauth::used_assertions::UsedAssertions>,
    appearance: Arc<branding::Appearance>,
    apps: Arc<ApplicationRegistry>,
    people: Arc<sts_registers::people::People>,
    tokens: Arc<sts_oauth::minted::TokenRegister>,
    artifacts: Arc<sts_registers::issued_artifacts::IssuedArtifacts>,
    sessions: Arc<sts_authn::Sessions>,
    dir: Arc<LiveDir>,
    started: std::time::Instant,
    started_at: String,
}

impl SetupPorts for Setup {
    fn build_realm(&self, realm: &str) {
        // `ldap_server.js`'s `realms.onCreate()` builder.
        if let Err(why) = self.builder.build(realm) {
            tracing::error!(
                "{}ldap: the \"{realm}\" realm was made and nothing in it \
                 was: {why}. A start of this service builds it.",
                sts_core::log::tag(sts_core::errors::codes::STS_REG_0002)
            );
        }
    }
    fn seed_administrator(&self, realm: &str) -> Seeded {
        // `rbac.seedBootstrapAdministrator()` (`admin_bootstrap.rs`).
        self.seeder.seed(realm)
    }
    fn kid_of(&self, realm_id: &str) -> String {
        let Some(sets) = self.persistence.key_sets() else {
            return String::new();
        };
        if let Some(kid) = sets.open(realm_id).and_then(|s| s.kid()) {
            return kid;
        }
        // A realm made a moment ago has no key set yet: made now, as
        // `stsKeysFor()` makes one.
        let id = realm_id.to_string();
        tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current()
                .block_on(async { sets.open_or_make(&id).await })
        })
        .ok()
        .and_then(|s| s.kid())
        .unwrap_or_default()
    }
    fn listeners_of(&self, _realm: &str) -> Vec<Listener> {
        Vec::new()
    }
    fn advertised_base(&self, _realm: &str) -> String {
        String::new()
    }
    fn reserved(&self) -> Vec<String> {
        RESERVED.iter().map(|s| s.to_string()).collect()
    }
    fn totals(&self, realm_id: &str) -> Json {
        let held = self.tokens_held(realm_id);
        let people = self.dir.with(|t| {
            LiveDir::realm_index(t, realm_id).map_or(0, |r| {
                t.realms()[r]
                    .entries
                    .values()
                    .filter(|e| t.is_person_dn(r, &e.dn))
                    .count()
            })
        });
        json!({
            "issuer": "",
            "startedAt": self.started_at,
            "uptimeMs": self.started.elapsed().as_millis() as u64,
            "calls": 0,
            "tokensHeld": held.0,
            "tokensHeldOnly": false,
            "tokensRevoked": held.1,
            "artifactsHeld": self.artifacts.held(),
            "signOnSessions": self.sessions_held(),
            "usersKnown": people,
            "usersAuthenticatedHere": 0,
        })
    }
    fn person_act(
        &self,
        action: &str,
        body: &Json,
        caller: Option<&sts_mgmt_api::gate::Caller>,
    ) -> Option<sts_mgmt_api::setup::Answered> {
        self.person_acts.run(action, body, caller)
    }
    fn later(
        &self,
        asked: sts_mgmt_api::setup::Later,
    ) -> sts_mgmt_api::setup::Retiring<'_> {
        Box::pin(async move {
            match asked.operation_id {
                "getUsedAssertions" => self.used_assertions(&asked.query).await,
                "testMalwareScanning" => {
                    branding::scanner_test(&self.appearance.malware).await
                }
                "uploadBrandingLogo" => self.appearance.upload(&asked).await,
                id => match self.families.waits(id, &asked.base) {
                    Some(answer) => answer.await,
                    None => sts_mgmt_api::setup::Answered {
                        status: 404,
                        body: json!({ "ok": false, "errors": [] }),
                        code: None,
                    },
                },
            }
        })
    }
    fn retire(&self, realm: String) -> sts_mgmt_api::setup::Retiring<'_> {
        Box::pin(crate::realm_removal::retire(
            self.lifecycle.clone(),
            self.persistence.clone(),
            realm,
        ))
    }
    fn applications(&self) -> Option<Arc<ApplicationRegistry>> {
        Some(self.apps.clone())
    }
    fn application_ports(
        &self,
    ) -> Arc<dyn sts_registers::applications::actions::ActionPorts> {
        self.documents.clone()
    }
    fn people(&self) -> Option<Arc<sts_registers::people::People>> {
        Some(self.people.clone())
    }
    fn application_credentials(&self, row: &Json) -> Option<Json> {
        let max = self.settings.value_of("oauth2.clientSecretsMax").as_int();
        self.families.application_credentials(row, max)
    }
    fn application_roles(&self, row: &Json) -> Option<Json> {
        let identifier = row["identifier"].as_str()?;
        let required = match &row["fields"]["appRequiredRole"] {
            Json::Null => Vec::new(),
            Json::Array(all) => all.clone(),
            one => vec![one.clone()],
        };
        let required: Vec<String> = required
            .iter()
            .filter_map(|one| one.as_str().map(str::to_string))
            .collect();
        Some(self.views.roles.of_application(identifier, &required))
    }
    fn application_fga(&self, identifier: &str) -> Option<Json> {
        self.views.fga.state(identifier)
    }
    fn application_passkey_policies(&self, row: &Json) -> Option<Json> {
        Some(self.views.policies.passkeys_of_application(row))
    }
    fn application_software_statements(&self, row: &Json) -> Option<Json> {
        self.families.application_software_statements(row)
    }
    fn application_points(&self, row: &Json) -> Option<Json> {
        let identifier = row["identifier"].as_str()?;
        let points = self.views.xacml.of_application(identifier);
        let mut page = points.unwrap_or_else(|e| {
            tracing::warn!("an application's points are not read: {}", e.0);
            json!({})
        });
        // Null for an application that is not declared for Kerberos.
        page["krb5Across"] = Json::Null;
        for (name, value) in self.families.application_page(row) {
            page[name] = value;
        }
        Some(page)
    }
    fn view(
        &self,
        asked: &sts_mgmt_api::families::Asked<'_>,
    ) -> Option<sts_mgmt_api::setup::Answered> {
        let answered = self.node.answer(asked);
        let answered = answered.or_else(|| self.scheduler.answer(asked));
        let answered =
            answered.or_else(|| error_codes::answer(&self.audit, asked));
        let mut answered = answered.or_else(|| self.views.answer(asked))?;
        if asked.operation_id == "getUsers" && answered.body["known"] == true {
            // The key pairs are the enrollment register's, which is made
            // after the views are.
            let key = answered.body["user"]["key"].as_str().unwrap_or("");
            if let Some(held) = self.families.person_credentials(key) {
                answered.body["credentials"] = held;
            }
        }
        Some(answered)
    }
}

impl Setup {
    /// `snap.tokens.held` and `snap.tokens.revoked`: the realm's token
    /// register and its revoked list.
    fn tokens_held(&self, realm_id: &str) -> (usize, usize) {
        self.tokens.held_in(realm_id)
    }
    /// `sessions.size`: the ambient realm's sign-on sessions.
    fn sessions_held(&self) -> usize {
        self.sessions.store().len()
    }
}

/// The console's first screen.
struct Console {
    settings: Arc<Settings>,
    version: sts_core::version::VersionInfo,
    mode: Arc<Mode>,
    roster: Arc<RosterRoles>,
    persistence: Arc<Persistence>,
    catalogs: Arc<sts_http::i18n::Catalogs>,
    announcements: RealmMap<Json>,
}

impl ConsolePorts for Console {
    fn roster(&self, name: &str, realm_id: &str) -> Option<Json> {
        Some(rp::RosterRoles::roles_of(
            self.roster.as_ref(),
            name,
            realm_id,
        ))
    }
    fn roster_available(&self) -> bool {
        true
    }
    fn approvers(&self, authority: &str) -> usize {
        // `holders(role)`: people only, each once, and of the Security
        // Administrators those who could also reach the decision.
        let rbac = self.roster.rbac(&realm::current_id());
        let holders = |role: &str| -> std::collections::BTreeSet<String> {
            let one = rbac.roster_for(role);
            let members = one["members"].as_array().cloned();
            members
                .unwrap_or_default()
                .iter()
                .filter(|m| m["present"] != json!(false))
                .filter(|m| {
                    !["application", "group"]
                        .contains(&m["kind"].as_str().unwrap_or(""))
                })
                .filter_map(|m| m["username"].as_str())
                .map(|name| name.trim().to_lowercase())
                .filter(|name| !name.is_empty())
                .collect()
        };
        let writers = holders("write");
        if authority == "SECURITY_ADMIN" {
            holders("security").intersection(&writers).count()
        } else {
            writers.len()
        }
    }
    fn database_credential(&self) -> Json {
        let status = self.persistence.status();
        let database = !["memory", "ldif"]
            .contains(&status["mode"].as_str().unwrap_or("memory"));
        // No client certificate is presented and no password is read from a
        // provider here: the one credential is the address's own.
        let url = self.settings.value_of("persistence.databaseUrl");
        let password = url
            .as_str()
            .split_once("://")
            .and_then(|(_, rest)| rest.split(['/', '?']).next())
            .and_then(|authority| authority.rsplit_once('@'))
            .and_then(|(user, _)| user.split_once(':'))
            .is_some_and(|(_, password)| !password.is_empty());
        json!({ "database": database, "certificate": false,
                "password": database && password })
    }
    fn masked_attributes(&self) -> Vec<String> {
        let id = realm::current_id();
        self.roster.dir.with(|t| {
            let Some(r) = LiveDir::realm_index(t, &id) else {
                return Vec::new();
            };
            t.in_container(r, "attributeDefinitions")
                .into_iter()
                .filter(|e| {
                    e.first("stsattributemasked")
                        .is_some_and(|v| v.eq_ignore_ascii_case("true"))
                })
                .filter_map(|e| e.first("cn"))
                .map(str::to_lowercase)
                .collect()
        })
    }
    fn runtime_facts(&self) -> Json {
        let status = self.persistence.status();
        let mode = status["mode"].as_str().unwrap_or("memory").to_string();
        json!({
            "process": "single process",
            "mode": self.mode.current(),
            "database": match mode.as_str() {
                "memory" => "memory (nothing written down)".to_string(),
                other => other.to_string(),
            },
        })
    }
    fn persistence(&self) -> (bool, String) {
        let status = self.persistence.status();
        (
            status["enabled"].as_bool().unwrap_or(false),
            status["mode"].as_str().unwrap_or("").to_string(),
        )
    }
    fn locale(
        &self,
        headers: &HeaderMap,
        _username: &str,
        as_files: bool,
    ) -> Json {
        let preferences = sts_mgmt_api::console::preferences_of(headers, None);
        if as_files {
            sts_mgmt_api::console::locale_files(
                &self.catalogs,
                &preferences,
                &self.version,
            )
        } else {
            sts_mgmt_api::console::locale_data(
                &self.catalogs,
                &preferences,
                &["console"],
            )
        }
    }
    fn announcements(&self, surface: &str, since: i64) -> Json {
        announcements_for(&self.announcements, &self.settings, surface, since)
    }
}

/// `SsfReceivers.announcementsFor(surface, since)`: what a broadcast left
/// for this surface since the caller's first answer, oldest first; a row
/// older than `ssf.announcementKeepS` is never answered.
#[tracing::instrument(level = "debug", skip_all)]
pub fn announcements_for(
    store: &RealmMap<Json>,
    settings: &Settings,
    surface: &str,
    since: i64,
) -> Json {
    let now = chrono::Utc::now().timestamp_millis();
    let keep_ms = settings.value_of("ssf.announcementKeepS").as_int() * 1000;
    let mut found: Vec<Json> = store
        .in_realm(&realm::current_id())
        .entries()
        .into_iter()
        .map(|(_, row)| row)
        .filter(|row| {
            let at = row["atMs"].as_f64().unwrap_or(0.0) as i64;
            now - at <= keep_ms
                && since > 0
                && row["surface"].as_str() == Some(surface)
                && at > since
        })
        .collect();
    found.sort_by_key(|row| row["atMs"].as_f64().unwrap_or(0.0) as i64);
    json!({
        "now": now,
        "everyMs": settings.value_of("ssf.announcementPollMs").as_int(),
        "announcements": found.iter().map(|row| {
            let at = row["atMs"].as_f64().unwrap_or(0.0) as i64;
            json!({ "id": row["jti"], "at": chrono::DateTime::from_timestamp_millis(at)
                        .map(sts_core::time::iso).unwrap_or_default(),
                    "message": row["message"] })
        }).collect::<Vec<_>>(),
    })
}

/// What a set of registers is made over.
pub(crate) struct RegisterParts {
    pub lifecycle: Arc<RealmLifecycle>,
    pub signals: crate::account_events::Signals,
    pub claims: Arc<dyn sts_cluster::scheduler::Claims>,
    pub settings: Arc<Settings>,
    pub mode: Arc<Mode>,
    pub registry: Arc<RealmRegistry>,
    pub persistence: Arc<Persistence>,
    pub live: Arc<MemoryDirectory>,
    pub devices: Arc<crate::devices::Register>,
    pub audit: Arc<sts_audit::AuditLog>,
    /// Which certificates an application may register.
    pub trust: Arc<sts_trust::door::Door>,
    pub forgetters: sts_registers::cascade::Forgetters,
    pub gnap: crate::family_gnap::Seam,
}

/// The registers over one copy of the live directory: the applications, the
/// roles, who owns what, and the console's roster.
#[derive(Clone)]
pub(crate) struct Registers {
    pub dir: Arc<LiveDir>,
    pub apps: Arc<ApplicationRegistry>,
    pub clients: Arc<dyn Clients>,
    pub scopes: Arc<sts_oauth::scopes::ScopePolicy>,
    pub roles: Arc<sts_registers::roles::Roles>,
    pub ownership: Arc<sts_registers::ownership::Ownership>,
    pub service_accounts:
        Arc<sts_registers::service_accounts::ServiceAccountRegister>,
    pub roster: Arc<RosterRoles>,
    forgetters: sts_registers::cascade::Forgetters,
}

impl Registers {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn over(parts: &RegisterParts) -> Registers {
        let settings = parts.settings.clone();
        let mode = parts.mode.clone();
        let domain = settings.value_of("global.domain");
        // The settings say who the bootstrap administrator is, whom no
        // delete removes.
        let tree = Arc::new(SharedDirectory::from(
            Directory::new(&realm::base_dn_of_domain(domain.as_str()))
                .with_settings(settings.clone())
                .with_rules(Arc::new(crate::person_rules::RealmRules {
                    settings: settings.clone(),
                    mode: mode.clone(),
                })),
        ));
        let dir = LiveDir::new(
            settings.clone(),
            parts.registry.clone(),
            parts.live.clone(),
            parts.persistence.clone(),
            tree.clone(),
            parts.devices.clone(),
        );
        parts.lifecycle.forgotten_by(&dir);
        let effects = crate::solo::AuditedEffects::new(
            parts.audit.clone(),
            parts.trust.clone(),
            settings.clone(),
            parts.mode.clone(),
            parts.signals.clone(),
            parts.gnap.clone(),
        );
        let apps = Arc::new(ApplicationRegistry::new(
            Some(tree),
            Arc::new(crate::oauth::SealingEnv {
                core: sts_registers::applications::env::CoreEnv {
                    settings: settings.clone(),
                    mode: mode.clone(),
                },
                persistence: parts.persistence.clone(),
            }),
            effects.clone(),
        ));
        apps.set_value_sources(Arc::new(crate::value_sources::Sources {
            tree: dir.tree.clone(),
            settings: settings.clone(),
            mode: mode.clone(),
        }));
        effects.of(&apps);
        let accepts = mode.clone();
        let clients: Arc<dyn Clients> =
            Arc::new(sts_oauth::clients::RegisterClients {
                registry: apps.clone(),
                now_s: Arc::new(|| chrono::Utc::now().timestamp()),
                accepts_unregistered: Arc::new(move || {
                    accepts.accepts_unregistered_addresses()
                }),
            });
        let scopes = Arc::new(sts_oauth::scopes::ScopePolicy {
            settings: settings.clone(),
            mode: mode.clone(),
            clients: clients.clone(),
            credential_scopes: Vec::new(),
        });
        // Weakly: the policy holds the register that asks it.
        let judge = Arc::downgrade(&scopes);
        let judge: crate::solo::ScopeKept = Arc::new(move |scope, id| {
            judge.upgrade().is_none_or(|scopes| {
                let kept = scopes.judge(scope, id).kept;
                kept.iter().any(|one| one == scope)
            })
        });
        if effects.kept.set(judge).is_err() {
            tracing::warn!("the scope policy was given twice");
        }
        let accepts = crate::family_kerberos::accepts_realm(parts);
        if effects.kerberos.set(accepts).is_err() {
            tracing::warn!("the Kerberos trusts were given twice");
        }
        let reg_mode = Arc::new(RegMode {
            mode: mode.clone(),
            registry: parts.registry.clone(),
        });
        let roster = Arc::new(RosterRoles {
            claims: parts.claims.clone(),
            dir: dir.clone(),
            settings: settings.clone(),
            mode: reg_mode.clone(),
            audit: parts.audit.clone(),
        });
        let roles = Arc::new(sts_registers::roles::Roles::new(
            Some(Arc::new(RoleDir(dir.clone(), settings.clone()))),
            Arc::new(RegSettings(settings.clone())),
        ));
        sts_registers::registration_rules::RegistrationRules::install(
            &settings, &roles,
        );
        roles.set_selection_reader(Arc::new(parts.forgetters.clone()));
        // THE OWNERSHIP REGISTER (rule 3cn), which the owner roles are
        // computed from and the access policy's owner PIP reads.
        let service_accounts =
            crate::person_rules::register(&dir, &settings, &mode);
        let ownership = Arc::new(sts_registers::ownership::Ownership::new(
            sts_registers::ownership::OwnershipDeps {
                settings: Arc::new(RegSettings(settings.clone())),
                directory: Arc::new(owners::OwnerDir(dir.clone())),
                roles: roles.clone(),
                applications: apps.clone(),
                service_accounts: service_accounts.clone(),
                scope_policy: Arc::new(owners::OwnerScopes {
                    settings: settings.clone(),
                    scopes: scopes.clone(),
                }),
            },
        ));
        // Weak: the ownership register holds the accounts it is told to.
        let owners = Arc::downgrade(&ownership);
        service_accounts.callers_are(Arc::new(move |who| {
            let Some(owners) = owners.upgrade() else {
                return (String::new(), Vec::new());
            };
            let found = owners.identity_of(who);
            let keys = found["keys"].as_array().into_iter().flatten();
            (
                found["dn"].as_str().unwrap_or("").to_string(),
                keys.filter_map(|k| k.as_str().map(String::from)).collect(),
            )
        }));
        // An application removed leaves no role and no remote point that names
        // it.
        let told = sts_registers::cascade::Registers {
            roles: roles.clone(),
            applications: apps.clone(),
            audit: Arc::new(LogAudit(parts.audit.clone())),
            forgetters: parts.forgetters.clone(),
        };
        effects.told(&told, &dir);
        Registers {
            forgetters: parts.forgetters.clone(),
            dir,
            apps,
            clients,
            scopes,
            roles,
            ownership,
            service_accounts,
            roster,
        }
    }

    /// The role permissions (`role_permissions.ts`) over these registers.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn permissions_in(
        &self,
        mode: &Arc<Mode>,
        registry: &Arc<sts_core::realm::RealmRegistry>,
        audit: Arc<sts_audit::AuditLog>,
    ) -> Arc<sts_registers::role_permissions::RolePermissions> {
        let mode = RegMode {
            mode: mode.clone(),
            registry: registry.clone(),
        };
        self.permissions(Arc::new(mode), audit)
    }

    fn permissions(
        &self,
        mode: Arc<RegMode>,
        audit: Arc<sts_audit::AuditLog>,
    ) -> Arc<sts_registers::role_permissions::RolePermissions> {
        use sts_registers::role_permissions::{
            RolePermissions, RolePermissionsDeps,
        };
        Arc::new(RolePermissions::new(RolePermissionsDeps {
            roles: self.roles.clone(),
            applications: self.apps.clone(),
            audit: Arc::new(LogAudit(audit)),
            roster: self.roster.clone(),
            ownership: Arc::new(owners::Owns(self.ownership.clone())),
            gate: Arc::new(RoleIssuance),
            subjects: Arc::new(Subjects(self.dir.clone())),
            mode,
        }))
    }
}

impl Registers {
    /// Deletes or renames ([`Directory::perform`]), and has the roles and
    /// applications that named them follow, in the caller's one act
    /// (`Door::act`): so both are written, worked out again or rolled back
    /// together. Answers the audit rows too, for when the act is kept: one
    /// that is worked out again has not happened.
    #[tracing::instrument(level = "debug", skip(self, work))]
    pub(crate) fn act<R>(
        &self,
        via: &str,
        work: impl FnOnce(&mut Directory) -> R,
    ) -> (R, Vec<Json>) {
        let kept = Arc::new(KeptRows {
            via: format!("(deleted by {via})"),
            rows: Mutex::default(),
        });
        let registers = sts_registers::cascade::Registers {
            roles: self.roles.clone(),
            applications: self.apps.clone(),
            audit: kept.clone(),
            forgetters: self.forgetters.clone(),
        };
        let realms = &self.dir.copy.registry;
        let out = registers.act(&self.dir.tree, realms, work);
        let mut rows = kept.rows.lock().unwrap_or_else(PoisonError::into_inner);
        (out, std::mem::take(&mut *rows))
    }
}

/// The rows of a cascade, kept for the end of the act. The directory calls
/// every delete an LDAP one, and the door knows its own name.
struct KeptRows {
    via: String,
    rows: Mutex<Vec<Json>>,
}

impl rp::Audit for KeptRows {
    fn audit(&self, row: &Json) {
        let mut row = row.clone();
        if let Some(detail) = row["detail"].as_str() {
            let said = detail.replace("(deleted by an LDAP delete)", &self.via);
            row["detail"] = json!(said);
        }
        self.rows
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(row);
    }
    fn record(&self, row: &Json) {
        self.audit(row);
    }
    fn failure(&self, code: sts_core::errors::ErrorCode, row: &Json) {
        let mut row = row.clone();
        row["errorCode"] = json!(code.as_str());
        self.audit(&row);
    }
}

/// `/admin-api`, built.
pub struct AdminStack {
    pub services: Arc<Services>,
    pub dir: Arc<LiveDir>,
    /// One request at a time: the registers' directory is refilled before
    /// a request and written back after it, so two at once would undo each
    /// other's writes.
    pub(crate) serial: Arc<tokio::sync::Mutex<()>>,
    /// The acts on a person, for their own doors.
    pub(crate) register: Arc<sts_registers::people::People>,
    /// `/account-api` over the same services.
    /// The families' acts, answered once the router hands them over.
    pub families: Arc<crate::admin_families::AdminFamilies>,
    /// Written by this service's own Shared Signals receivers
    /// (`family_ssf`), and declared here.
    pub(crate) announcements: RealmMap<Json>,
    /// What the console shares of the remote enforcement points with the
    /// points' own doors (`family_xacml`).
    pub(crate) points: Arc<crate::pep_ports::PepShared>,
    /// What a start finds missing.
    first: first_start::FirstStart,
    /// The policies' page.
    pub(crate) policies: Arc<policies::ConsolePolicies>,
    /// The roles and applications that name who is deleted or renamed.
    pub(crate) registers: sts_registers::cascade::Registers,
    /// The mail channel.
    pub mail: Arc<crate::mail::MailChannel>,
}

/// The request with its body here in full, before it takes the turn: a
/// client may take its time over it. One that is too long, or that breaks
/// off, is none, as the handlers read it.
async fn received(request: axum::extract::Request) -> axum::extract::Request {
    // A dataset's file is left where it is: it is read with the turn given
    // up.
    if sts_http::body::is_streamed_upload(
        request.method(),
        request.uri().path(),
    ) {
        return request;
    }
    let (head, body) = request.into_parts();
    let body = axum::body::to_bytes(body, sts_http::body::LIMIT).await;
    let body = body.unwrap_or_else(|e| {
        tracing::debug!("the body could not be read: {e}");
        axum::body::Bytes::new()
    });
    axum::extract::Request::from_parts(head, body.into())
}

/// The remote PEPs' service accounts, over a directory of the registers.
fn designator_over(
    parts: &AdminParts,
    dir: Arc<LiveDir>,
) -> remote_peps::Designator {
    remote_peps::Designator {
        dir,
        settings: parts.settings.clone(),
        mode: parts.mode.clone(),
        secrets: parts.persistence.cluster_secrets(),
        credentials: parts.credentials.clone(),
        logout: parts.logout.clone(),
        audit: parts.audit.clone(),
    }
}

impl AdminStack {
    /// Builds the API over the runtime, declaring its one store (the
    /// announcements a broadcast leaves) before the store opens.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn declare(parts: AdminParts) -> Arc<AdminStack> {
        let settings = parts.settings.clone();
        let mode = parts.mode.clone();
        // The registers over the directory this module keeps, made as each
        // protocol family's own are (`family.rs`).
        let register_parts = RegisterParts {
            lifecycle: parts.lifecycle.clone(),
            devices: parts.devices.clone(),
            signals: parts.signals.clone(),
            claims: parts.claims.clone(),
            settings: settings.clone(),
            mode: mode.clone(),
            registry: parts.registry.clone(),
            persistence: parts.persistence.clone(),
            live: parts.live.clone(),
            audit: parts.audit.clone(),
            trust: parts.trust.door.clone(),
            forgetters: parts.forgetters.clone(),
            gnap: parts.oauth.gnap.clone(),
        };
        let registers = Registers::over(&register_parts);
        let person_writer = Arc::new(PersonWriter {
            dir: registers.dir.clone(),
            mode: mode.clone(),
            selected: parts.selected.clone(),
        });
        let claiming_writer = Arc::new(crate::sign_in_names::ClaimingWriter {
            writer: person_writer.clone(),
            claims: parts.claims.clone(),
            persistence: parts.persistence.clone(),
            units: parts.units.clone(),
        });
        let resolver = crate::claim_sets::Resolver::new(
            parts.claim_sets.clone(),
            &settings,
            &mode,
            &parts.audit,
            &registers.dir,
            &registers.apps,
            &registers.roles,
        );
        let resolver = Arc::new(resolver.telling(&parts.signals));
        let console_claims = claims::ConsoleClaims {
            requested: sts_oauth::requested_claims::RequestedClaims {
                directory: Arc::new(crate::oauth::ClaimEntries(
                    parts.directory_ports.clone(),
                )),
                catalogue: resolver.clone(),
                settings: settings.clone(),
                invents: {
                    let mode = mode.clone();
                    Arc::new(move || mode.invents_claim_values())
                },
                now_ms: Arc::new(|| chrono::Utc::now().timestamp_millis()),
            },
            resolver,
            people: parts.directory_ports.clone(),
            settings: settings.clone(),
        };
        let engines = crate::family_gate::Engines::over(
            &settings,
            &mode,
            &parts.registry,
            &parts.audit,
            &registers,
            &parts.watch,
        );
        let console_roles =
            Arc::new(roles::ConsoleRoles::new(&settings, &registers, &engines));
        let families =
            Arc::new(crate::admin_families::AdminFamilies::default());
        let points =
            crate::pep_ports::PepShared::declare(&parts, families.clone());
        let console_xacml = xacml::ConsoleXacml::new(
            &points,
            &engines,
            &registers,
            &parts.registry,
            &mode,
            &parts.watch,
        );
        let reg_mode = Arc::new(RegMode {
            mode: mode.clone(),
            registry: parts.registry.clone(),
        });
        let permissions =
            registers.permissions(reg_mode.clone(), parts.audit.clone());
        let fga_policies = Arc::new(fga::FgaPolicies {
            settings: settings.clone(),
            store: console_roles.store.clone(),
            audit: parts.audit.clone(),
            apps: Arc::downgrade(&registers.apps),
        });
        registers.apps.set_fga_lifecycle(Some(fga_policies.clone()));
        let Registers {
            dir,
            apps,
            clients,
            scopes,
            roles,
            ownership,
            service_accounts,
            roster,
            forgetters,
        } = registers.clone();
        let builder = Arc::new(realm_seed::RealmBuilder {
            dir: dir.clone(),
            apps: apps.clone(),
            roles: roles.clone(),
            settings: settings.clone(),
            mode: mode.clone(),
            registry: parts.registry.clone(),
            audit: parts.audit.clone(),
            persistence: parts.persistence.clone(),
        });
        let register = parts.oauth.tokens.register.clone();
        let identity_register = Arc::new(views::IdentityRegister::over(
            parts.identities.users(),
            parts.persistence.clone(),
            register.clone(),
            dir.clone(),
        ));
        let dpop = parts.oauth.tokens.dpop.clone();
        let credentials: Arc<dyn rp::Credentials> =
            Arc::new(PeopleCredentials {
                credentials: parts.credentials.clone(),
                webauthn: parts.webauthn.clone(),
            });
        let roster_now = roster.clone();
        let mail = crate::mail::MailChannel::declare(crate::mail::MailParts {
            settings: settings.clone(),
            mode: mode.clone(),
            registry: parts.registry.clone(),
            lifecycle: parts.lifecycle.clone(),
            handles: parts.handles.clone(),
            directory: parts.directory_ports.clone(),
            claims: parts.claims.clone(),
            catalogs: parts.catalogs.clone(),
            policies: crate::family_policy::PersonAttributes::new(
                dir.clone(),
                settings.clone(),
                mode.clone(),
            ),
            audit: parts.audit.clone(),
            outbound: parts.trust.outbound.clone(),
            administrators: Arc::new(move || {
                let realm = realm::current_id();
                let held = roster_now.rbac(&realm).roster_for("write");
                let members = held["members"].as_array();
                members
                    .into_iter()
                    .flatten()
                    .filter(|one| one["present"] == true)
                    .filter_map(|one| one["username"].as_str())
                    .filter(|name| !name.is_empty())
                    .map(str::to_string)
                    .collect()
            }),
            threads: parts.threads.clone(),
            node_name: parts.node_name.clone(),
        });
        let designator = Arc::new(designator_over(&parts, dir.clone()));
        let callers = Arc::new(authzen::Callers {
            dir: dir.clone(),
            apps: apps.clone(),
            settings: settings.clone(),
            audit: parts.audit.clone(),
            groups: Arc::new(groups::GroupWriter {
                dir: dir.clone(),
                settings: settings.clone(),
                audit: Some(parts.audit.clone()),
                remote_peps: Some(designator.clone()),
            }),
        });
        let people = Arc::new(sts_registers::people::People::new(
            sts_registers::people::PeopleDeps {
                people: Some(claiming_writer),
                groups: Some(Arc::new(groups::GroupWriter {
                    dir: dir.clone(),
                    settings: settings.clone(),
                    audit: Some(parts.audit.clone()),
                    remote_peps: Some(designator.clone()),
                })),
                credentials: credentials.clone(),
                service_accounts: service_accounts.clone(),
                signals: Arc::new(parts.signals.clone()),
                mailer: mail.clone(),
                editing: Arc::new(crate::person_editing::Editing {
                    dir: dir.clone(),
                    policies: crate::family_policy::PersonAttributes::new(
                        dir.clone(),
                        settings.clone(),
                        mode.clone(),
                    ),
                }),
                mode: Arc::new(RegMode {
                    mode: mode.clone(),
                    registry: parts.registry.clone(),
                }),
                audit: Arc::new(LogAudit(parts.audit.clone())),
            },
            Arc::new(sts_registers::people::AccountState::new(
                credentials,
                Arc::new(Names),
                Some(Arc::new(EndEverything(parts.logout.clone()))),
                mail.clone(),
                Arc::new(LogAudit(parts.audit.clone())),
            )),
        ));
        let register_of_people = people.clone();
        let person_acts = Arc::new(person_delete::PersonActs {
            registers: registers.clone(),
            roster: roster.clone(),
            audit: parts.audit.clone(),
            logout: Arc::new(EndEverything(parts.logout.clone())),
            settings: settings.clone(),
            mode: mode.clone(),
            people: person_writer,
            credentials: parts.credentials.clone(),
            signals: parts.signals.clone(),
            register: people.clone(),
            mail: mail.mail.clone(),
            mail_factor: sts_credentials::mail_factor::MailFactor::new(
                Arc::new(sts_authn_api::wiring::Environment {
                    settings: settings.clone(),
                    mode: mode.clone(),
                    registry: parts.registry.clone(),
                }),
                Arc::new(person_mail::Factor {
                    dir: dir.clone(),
                    policies: parts.profiles.clone(),
                    audit: parts.audit.clone(),
                    signals: parts.signals.clone(),
                    mail: mail.mail.clone(),
                }),
            ),
        });
        let announcements = RealmMap::new(
            &parts.lifecycle,
            &parts.handles,
            StoreSpec::persisted("ssf_receivers.announcements"),
        );
        let appearance = branding::Appearance::declare(&parts);
        let store = parts.persistence.status();
        let seeder = Arc::new(bootstrap::Seeder {
            dir: dir.clone(),
            settings: settings.clone(),
            mode: mode.clone(),
            registry: parts.registry.clone(),
            roster: roster.clone(),
            credentials: parts.credentials.clone(),
            secrets: parts.persistence.cluster_secrets(),
            audit: parts.audit.clone(),
            selected: parts.selected.clone(),
            remote_peps: designator.clone(),
        });
        let registers = sts_registers::cascade::Registers {
            roles: roles.clone(),
            applications: apps.clone(),
            audit: Arc::new(LogAudit(parts.audit.clone())),
            forgetters,
        };
        let first = first_start::FirstStart {
            builder: builder.clone(),
            seeder: seeder.clone(),
            claims: parts.claims.clone(),
            persistence: parts.persistence.clone(),
            crypto: parts.threads.crypto.clone(),
            policies: engines.store.clone(),
        };
        // WHAT THE ROLES GRANT AT THE AUTHORIZATION AND TOKEN ENDPOINTS
        // (rule 3bq), and the claim the console's sign-in makes, over
        // registers of their own.
        let live = Registers::over(&register_parts);
        parts.oauth.console_claim.install(bootstrap::Gating {
            permissions: live.permissions(reg_mode, parts.audit.clone()),
            seeder: bootstrap::Seeder {
                dir: live.dir.clone(),
                settings: settings.clone(),
                mode: mode.clone(),
                registry: parts.registry.clone(),
                roster: live.roster,
                credentials: parts.credentials.clone(),
                secrets: parts.persistence.cluster_secrets(),
                audit: parts.audit.clone(),
                selected: parts.selected.clone(),
                remote_peps: Arc::new(designator_over(&parts, live.dir)),
            },
            one: Mutex::default(),
            recorded: Arc::default(),
        });
        families.set_apps(apps.clone());
        crate::trust::pin_sources::of_registers(
            &parts.trust.pins,
            &settings,
            &apps,
            &dir,
        );
        let policies = Arc::new(policies::ConsolePolicies {
            mail: mail.mail.clone(),
            dir: dir.clone(),
            apps: apps.clone(),
            settings: settings.clone(),
            mode: mode.clone(),
            registry: parts.registry.clone(),
            audit: parts.audit.clone(),
            webauthn: parts.webauthn.clone(),
            catalogs: parts.catalogs.clone(),
            post_login: parts.post_login.clone(),
        });
        let services = Arc::new(Services {
            passwords: Arc::new(crate::breach_ranges::Screen(
                parts.breached.clone(),
            )),
            crypto: parts.threads.crypto.clone(),
            settings: settings.clone(),
            mode: mode.clone(),
            lifecycle: parts.lifecycle.clone(),
            registry: parts.registry.clone(),
            tokens: Arc::new(
                sts_oauth::jwt_access_token::JwtAccessTokens::new(
                    settings.clone(),
                ),
            ),
            keys: Arc::new(Keys {
                persistence: parts.persistence.clone(),
                dpop: dpop.clone(),
            }),
            gate_ports: Arc::new(Gate {
                registry: parts.registry.clone(),
                tokens: register.clone(),
                sessions: parts.sessions.clone(),
                credentials: parts.credentials.clone(),
                clients,
                scopes,
                roles: permissions,
                roster: roster.clone(),
                ownership: ownership.clone(),
                dir: dir.clone(),
                apps: apps.clone(),
                scheduler: Arc::downgrade(&parts.scheduler),
            }),
            acts: Arc::new(sts_mgmt_api::acts::ProcessCounter::default()),
            transactions: parts.transactions.clone(),
            access: Arc::new(owners::OwnerAccess::new(ownership.clone())),
            dpop,
            setup_ports: Arc::new(Setup {
                audit: parts.audit.clone(),
                used: parts.oauth.used.clone(),
                appearance: appearance.clone(),
                lifecycle: parts.lifecycle.clone(),
                person_acts: person_acts.clone(),
                documents: Arc::new(ApplicationDocuments {
                    slot: parts.documents.clone(),
                    apps: apps.clone(),
                    claims: console_claims.resolver.clone(),
                }),
                settings: settings.clone(),
                families: families.clone(),
                scheduler: scheduler::ConsoleScheduler(Arc::downgrade(
                    &parts.scheduler,
                )),
                node: crate::admin_node::NodeViews::new(
                    settings.clone(),
                    parts.threads.clone(),
                    &parts.node_name,
                    parts.clustered,
                ),
                builder,
                seeder: seeder.clone(),
                views: Arc::new(views::Views {
                    people: people.clone(),
                    review: parts.review.clone(),
                    person_acts: person_acts.clone(),
                    mode: mode.clone(),
                    roster: roster.clone(),
                    role_actions: Arc::new(
                        sts_registers::role_actions::RoleActions::new(
                            roles.clone(),
                            apps.clone(),
                            Arc::new(LogAudit(parts.audit.clone())),
                            console_roles.clone(),
                        ),
                    ),
                    roles: console_roles,
                    claims: console_claims,
                    version: parts.version.version.clone(),
                    factors: factors::ConsoleFactors {
                        credentials: parts.credentials.clone(),
                        webauthn: parts.webauthn.clone(),
                        settings: settings.clone(),
                        risk: parts.risk.clone(),
                    },
                    sessions: sessions::ConsoleSessions {
                        logout: parts.logout.clone(),
                        register: identity_register.clone(),
                        settings: settings.clone(),
                        mode: mode.clone(),
                        back: parts.oauth.channels.back.clone(),
                        audit: parts.audit.clone(),
                    },
                    service_accounts:
                        service_accounts_views::ConsoleServiceAccounts {
                            accounts: service_accounts.clone(),
                            ownership: ownership.clone(),
                            dir: dir.clone(),
                            settings: settings.clone(),
                            mode: mode.clone(),
                        },
                    xacml: console_xacml,
                    authzen: authzen::ConsoleAuthzen {
                        callers: callers.clone(),
                        watch: parts.watch.clone(),
                        families: families.clone(),
                    },
                    fga: fga::FgaSwitch {
                        policies: fga_policies,
                        apps: apps.clone(),
                        engine: engines.engine.clone(),
                        callers,
                        watch: parts.watch.clone(),
                    },
                    consents: consents::ConsoleConsents {
                        apps: apps.clone(),
                        dir: dir.clone(),
                        endpoint: parts.oauth.tokens.clone(),
                        audit: parts.audit.clone(),
                    },
                    issued: tokens::ConsoleTokens {
                        register: register.clone(),
                        artifacts: parts.artifacts.clone(),
                        endpoint: parts.oauth.tokens.clone(),
                        identities: identity_register.clone(),
                        settings: settings.clone(),
                    },
                    policies: policies.clone(),
                    registry: parts.registry.clone(),
                    pushed: parts.oauth.pushed.clone(),
                    appearance: appearance.clone(),
                    mail: mail.clone(),
                    app_permissions: Arc::new(
                        sts_registers::app_permissions::AppPermissions::new(
                            apps.clone(),
                        ),
                    ),
                    apps: apps.clone(),
                    dir: dir.clone(),
                    settings: settings.clone(),
                    register: identity_register,
                    audit: parts.audit.clone(),
                    persistence: parts.persistence.clone(),
                    risk: parts.risk.clone(),
                    artifacts: parts.artifacts.clone(),
                    gnap: parts.oauth.gnap.clone(),
                    uma: parts.oauth.uma.clone(),
                }),
                persistence: parts.persistence.clone(),
                apps,
                people,
                tokens: register,
                artifacts: parts.artifacts.clone(),
                sessions: parts.sessions.clone(),
                dir: dir.clone(),
                started: std::time::Instant::now(),
                started_at: sts_core::time::iso(chrono::Utc::now()),
            }),
            console: Arc::new(Console {
                settings: settings.clone(),
                version: parts.version.clone(),
                mode: mode.clone(),
                roster,
                persistence: parts.persistence.clone(),
                catalogs: parts.catalogs.clone(),
                announcements: announcements.clone(),
            }),
            families: families.clone(),
            connections: Arc::new(connection::Connections(parts.trust.clone())),
            facts: ProcessFacts {
                // `resolveConfigFile()` and `DEFAULTS_FILE`: absolute, as
                // Node reports them (`path.join(ROOT, ...)`).
                config_file: std::env::var("CONFIG_FILE").ok().map(|f| {
                    std::path::absolute(&f)
                        .map_or(f, |p| p.to_string_lossy().replace("/./", "/"))
                }),
                defaults_file: std::path::absolute("./env/defaults.js")
                    .map_or("./env/defaults.js".to_string(), |p| {
                        p.to_string_lossy().replace("/./", "/")
                    }),
                persists_appconfig: parts.persistence.mode().is_database(),
                persists_realms: parts.persistence.mode().is_database(),
                persistence_mode: store["mode"]
                    .as_str()
                    .unwrap_or("memory")
                    .to_string(),
                persistence_enabled: store["enabled"]
                    .as_bool()
                    .unwrap_or(false),
            },
            version: parts.version,
            eddsa_curve: String::new(),
            now: Arc::new(|| chrono::Utc::now().timestamp()),
        });
        let serial = Arc::new(tokio::sync::Mutex::new(()));
        dir.written_at(&serial);
        Arc::new(AdminStack {
            register: register_of_people,
            services,
            dir,
            families,
            points,
            first,
            policies,
            registers,
            serial,
            announcements,
            mail,
        })
    }

    /// THE DOOR A DELETE OR A RENAME OF AN ENTRY GOES THROUGH, SCIM's and
    /// LDAP's: the work on the directory, then what the registers owe it,
    /// then both into the live directory together. In a unit of work they
    /// are stored together or not at all.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn act<R>(&self, work: impl FnOnce(&mut Directory) -> R) -> R {
        let realms = &self.dir.copy.registry;
        let out = self.registers.act(&self.dir.tree, realms, work);
        self.dir.write_back();
        out
    }

    /// The turn, for a test that works on the copy as a request does and is
    /// none.
    #[cfg(test)]
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn a_turn(&self) -> Option<tokio::sync::OwnedMutexGuard<()>> {
        // Two seconds of a job that has it, such as the one that publishes
        // the revocation lists; a caller that has it itself goes on.
        (0..2000).find_map(|_| {
            let one = self.serial.clone().try_lock_owned();
            one.inspect_err(|_| {
                std::thread::sleep(std::time::Duration::from_millis(1));
            })
            .ok()
        })
    }

    /// Seeds what a start finds missing (`admin_first_start.rs`), once the
    /// store is open and before anything is served.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn first_start(
        &self,
        units: &Arc<sts_core::unit::Units>,
    ) -> Result<(), String> {
        let _one = self.serial.lock().await;
        self.first.run(units).await
    }

    /// The router, every path under `/admin-api`: the registers' directory
    /// refilled before the request and its writes put back after it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn router(&self) -> axum::Router {
        self.one_at_a_time(sts_mgmt_api::router::router(self.services.clone()))
    }

    /// The routes that work on the registers' directory.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn one_at_a_time(&self, routes: axum::Router) -> axum::Router {
        let dir = self.dir.clone();
        let serial = self.serial.clone();
        routes.layer(axum::middleware::from_fn(
            move |request: axum::extract::Request,
                  next: axum::middleware::Next| {
                let (dir, serial) = (dir.clone(), serial.clone());
                async move {
                    let request = received(request).await;
                    let one = serial.clone().lock_owned().await;
                    let of = serial_turn::at(&serial);
                    let turn = SerialTurn::new(dir.clone(), serial, one);
                    dir.reload();
                    // In a unit it is the unit's, to its end: the next
                    // request works on what this one committed.
                    let run = next.run(request);
                    // Outside one it is this function's, until what the
                    // request wrote is taken back.
                    let mine = unit::hold_turn(of, || turn);
                    let response = match &mine {
                        None => run.await,
                        Some(turn) => unit::in_turn(turn.clone(), run).await,
                    };
                    dir.write_back();
                    drop(mine);
                    response
                }
            },
        ))
    }
}
