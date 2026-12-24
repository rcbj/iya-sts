// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A REALM'S BOOTSTRAP ADMINISTRATOR (#444, phase 5, the `apis3` slice):
//! `common/bootstrap_name.ts`'s `BootstrapName.current()` and
//! `admin-ui/admin_rbac.ts`'s `seedBootstrapAdministrator()`, with the
//! product password `adminActions.realmsAction()`'s `create` hands back.
//!
//! **THE NAME IS DECIDED IN THE REALM'S MODE** (`mode.generatesBootstrapName()`
//! asked inside the realm): a product realm whose configured name is a
//! default one (`admin`, `root`, `sa`, `administrator`, or none) is
//! administered by `admin-<the first 16 hex of HMAC-SHA-256 over the csrf
//! cluster secret and this domain>`, a development realm by the name as
//! configured. The roster's reads ask the same function, so the account the
//! seeding makes and the account the console counts as the bootstrap are
//! one.
//!
//! The seeding: the person's entry made where it is missing (exempt from
//! the attribute policy, as `createPerson()` makes it), marked
//! `stsBootstrapAdministrator` and, when made here, `pwdReset`; given both
//! console roles through the roster (`grant()` with `via: bootstrap`); and,
//! when somebody else already administers the realm, the console window
//! closed at once (`stsConsoleClaimedAt`). In the default realm it is the
//! Security Administrator as well, while that role's group does not exist
//! (`seedSecurityAdministrator()`, #645): a group that does, members or
//! none, is somebody's decision.
//!
//! A realm's create seeds its own here; a start seeds every realm's
//! (`admin_first_start.rs`).
//!
//! NOT PORTED: CAEP's `credential-change` for the bootstrap password
//! (`noteBootstrapPassword()` — no transmitter in this runtime).

use std::collections::HashSet;
use std::sync::{Arc, Mutex, PoisonError};

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_core::mode::Mode;
use sts_core::realm::{self, RealmRegistry};
use sts_core::settings::Settings;
use sts_directory::EntryExt;
use sts_mgmt_api::setup::Seeded;
use sts_oauth::authorize::IssuanceSubject;
use sts_registers::port::{Audit as _, PersonWriter as _};
use sts_store::cluster_secrets::{ClusterSecrets, BOOTSTRAP_NAME};
use sts_store::persistence::LiveDirectory as _;

use super::groups::Groups;
use super::LiveDir;

/// `DEFAULT_NAMES`.
const DEFAULT_NAMES: [&str; 4] = ["admin", "root", "sa", "administrator"];

/// `DOMAIN`, the HMAC's message.
const DOMAIN: &str = "iya-sts bootstrap administrator name";

/// `BootstrapName.current()`, in the AMBIENT realm's mode: the configured
/// name, or the generated one where product does not allow a default. Its
/// key is the `bootstrap-name` secret every node of the store agrees on, so
/// it is the same name on each of them and at every start, and nobody
/// else's guess. `Err` where it cannot be derived, which is never answered
/// with the name of a key that has nothing in it.
#[tracing::instrument(level = "debug", skip_all)]
pub fn bootstrap_name(
    settings: &Settings,
    mode: &Mode,
    secrets: &ClusterSecrets,
) -> Result<String, String> {
    let named = settings
        .value_of("admin.bootstrapUsername")
        .as_str()
        .trim()
        .to_string();
    let lower = named.to_lowercase();
    let is_default =
        lower.is_empty() || DEFAULT_NAMES.contains(&lower.as_str());
    if !mode.predicate("generatesBootstrapName").unwrap_or(false) || !is_default
    {
        return Ok(named);
    }
    let key = secrets.text(BOOTSTRAP_NAME)?;
    let digest =
        sts_crypto::raw_sig::hmac_sha256(key.as_bytes(), DOMAIN.as_bytes())
            .map_err(|e| e.to_string())?;
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    Ok(format!("admin-{}", &hex[..16.min(hex.len())]))
}

/// [`bootstrap_name`] for a question about somebody: nobody is called by the
/// name that could not be derived, which is said.
// A hot path (every roster read), so it carries no span.
pub(super) fn known_name(
    settings: &Settings,
    mode: &Mode,
    secrets: &ClusterSecrets,
) -> String {
    bootstrap_name(settings, mode, secrets).unwrap_or_else(|why| {
        tracing::error!(
            "{}admin_rbac: the bootstrap administrator's name could not be \
             derived: {why}",
            sts_core::log::tag(codes::STS_ADMIN_0706)
        );
        String::new()
    })
}

/// What the seeding needs.
pub struct Seeder {
    pub dir: Arc<LiveDir>,
    pub settings: Arc<Settings>,
    pub mode: Arc<Mode>,
    pub registry: Arc<RealmRegistry>,
    pub roster: Arc<super::RosterRoles>,
    pub credentials: Arc<sts_credentials::credentials::Credentials>,
    pub secrets: Arc<ClusterSecrets>,
    pub audit: Arc<sts_audit::AuditLog>,
    pub selected: crate::family_oid4vc::SelectedClaims,
    pub remote_peps: Arc<super::remote_peps::Designator>,
}

impl Seeder {
    /// `writePersonFlag(key, name, value)`: TRUE, a text, or removed.
    #[tracing::instrument(level = "debug", skip(self, value))]
    pub(super) fn write_flag(
        &self,
        realm_id: &str,
        name: &str,
        flag: &str,
        value: &str,
    ) {
        {
            let mut tree =
                self.dir.tree.lock().unwrap_or_else(PoisonError::into_inner);
            let Some(r) = LiveDir::realm_index(&tree, realm_id) else {
                return;
            };
            let Some(mut stored) = tree.locate(r, name).cloned() else {
                tracing::warn!(
                    "{}ldap: \"{}\" has no entry in this realm, so {} was \
                     not written.",
                    sts_core::log::tag(codes::STS_LDAP_0078),
                    name,
                    flag
                );
                return;
            };
            let lower = flag.to_lowercase();
            if value.is_empty() {
                stored.attributes.shift_remove(&lower);
            } else {
                stored.attributes.insert(lower, vec![value.to_string()]);
            }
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
            if tree
                .put_entry(r, &stored.dn, &pairs, origin.as_deref(), None)
                .is_ok()
            {
                if let Some(c) = created {
                    tree.restamp_created(r, &stored.dn, &c);
                }
            }
        }
        self.dir.write_back();
    }

    /// `readPersonFlags(name)`: `(dn, bootstrapAdministrator,
    /// consoleClaimedAt)`, or None for nobody.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(super) fn flags(
        &self,
        realm_id: &str,
        name: &str,
    ) -> Option<(String, bool, String)> {
        self.dir.with(|t| {
            let r = LiveDir::realm_index(t, realm_id)?;
            let e = t.locate(r, name)?;
            Some((
                e.dn.clone(),
                e.first("stsbootstrapadministrator")
                    .is_some_and(|v| v.eq_ignore_ascii_case("true")),
                e.first("stsconsoleclaimedat").unwrap_or("").to_string(),
            ))
        })
    }

    /// The people the realm's roster already names, the bootstrap
    /// administrator left out (`roster()`'s members and claimed).
    #[tracing::instrument(level = "debug", skip(self))]
    pub(super) fn administered_by(
        &self,
        realm_id: &str,
        name: &str,
    ) -> Vec<String> {
        let mut groups = vec![
            self.settings
                .value_of("admin.readGroup")
                .as_str()
                .to_string(),
            self.settings
                .value_of("admin.writeGroup")
                .as_str()
                .to_string(),
        ];
        // A service role: no other realm has the group.
        if realm_id == realm::DEFAULT_ID {
            groups.push(self.security_group());
        }
        groups.retain(|cn| !cn.trim().is_empty());
        self.dir.with(|t| {
            let Some(r) = LiveDir::realm_index(t, realm_id) else {
                return Vec::new();
            };
            let reads = Groups { tree: t, r };
            let mut names: Vec<String> = Vec::new();
            for cn in &groups {
                let info =
                    reads.groups_for(&self.settings, &reads.group_dn_for(cn));
                let group = &info["group"];
                for one in group["members"].as_array().into_iter().flatten() {
                    let who = one["userKey"].as_str().unwrap_or("").to_string();
                    if !who.is_empty()
                        && who.to_lowercase() != name.to_lowercase()
                        && !names.contains(&who)
                    {
                        names.push(who);
                    }
                }
            }
            names
        })
    }

    /// `seedBootstrapAdministrator()` in a realm, then the product password.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn seed(&self, realm_id: &str) -> Seeded {
        let Some(one) = self.registry.get(realm_id) else {
            return Seeded::default();
        };
        // A realm made in this request is not in the registers' directory
        // yet: it was refilled before the request.
        if self
            .dir
            .with(|t| LiveDir::realm_index(t, realm_id).is_none())
        {
            let mut tree =
                self.dir.tree.lock().unwrap_or_else(PoisonError::into_inner);
            tree.add_realm(realm_id, &self.registry.base_dn_of(&one));
            let entries: Vec<_> = self
                .dir
                .copy
                .live
                .realm_entries(realm_id)
                .into_values()
                .collect();
            tree.restore(realm_id, entries);
        }
        // `mode.isProduct()` in the realm the create was asked in.
        let product_here = self.mode.current() == "product";
        let seeded = realm::run_sync(one.clone(), || {
            let seeded = self.seed_account(realm_id);
            self.remote_peps.everybody(realm_id, "a realm created");
            seeded
        });
        if !(seeded.ran && seeded.created && product_here) {
            return seeded;
        }
        // In product nobody's password is accepted unchecked: a generated
        // one, handed back ONCE, and changed at the first sign-in.
        let password = realm::run_sync(one, || {
            let who = &seeded.username;
            let made = self.credentials.generate_password(who);
            let set = made.and_then(|generated| {
                let how = json!({ "generated": true });
                let set =
                    self.credentials.set_password(who, &generated, &how)?;
                Ok((set, generated))
            });
            match set {
                Ok((v, generated))
                    if v.value.get("ok") == Some(&Json::Bool(true)) =>
                {
                    self.write_flag(
                        realm_id,
                        &seeded.username,
                        "pwdReset",
                        "TRUE",
                    );
                    Some(generated)
                }
                _ => {
                    tracing::error!(
                        "{}admin: the bootstrap administrator \"{}\" of the \
                         \"{}\" realm could not be given a password.",
                        sts_core::log::tag(codes::STS_ADMIN_0706),
                        seeded.username,
                        realm_id
                    );
                    None
                }
            }
        });
        Seeded { password, ..seeded }
    }

    fn security_group(&self) -> String {
        let named = self.settings.value_of("admin.securityGroup");
        named.as_str().trim().to_string()
    }

    /// `seedSecurityAdministrator()`.
    fn seed_security_administrator(&self, realm_id: &str, name: &str) {
        let cn = self.security_group();
        if realm_id != realm::DEFAULT_ID || cn.is_empty() {
            return;
        }
        let there = self.dir.with(|t| {
            let reads = Groups { tree: t, r: 0 };
            t.get(0, &reads.group_dn_for(&cn)).is_some()
        });
        if there {
            return;
        }
        let rbac = self.roster.rbac(realm_id);
        let granted = rbac.grant(name, "security", "bootstrap", "bootstrap");
        if granted.refused() {
            tracing::error!(
                "{}admin_rbac: the bootstrap administrator \"{}\" could not \
                 be made the Security Administrator: {}",
                sts_core::log::tag(codes::STS_ADMIN_0706),
                name,
                granted.answer["errors"]
            );
            return;
        }
        tracing::info!(
            "admin_rbac: \"{}\" is the Security Administrator: the group {} \
             did not exist, so it was created with the bootstrap \
             administrator in it. Only its members may change a policy or \
             grant the role.",
            name,
            cn
        );
    }

    /// `seedBootstrapAdministrator()` in the AMBIENT realm, which
    /// `realm_id` names: the account, and no password.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(super) fn seed_account(&self, realm_id: &str) -> Seeded {
        let name = known_name(&self.settings, &self.mode, &self.secrets);
        if name.is_empty() {
            return Seeded::default();
        }
        let mut flags = self.flags(realm_id, &name);
        if let Some((_, true, claimed)) = &flags {
            if !claimed.is_empty() {
                // A deployment administered before the role existed.
                self.seed_security_administrator(realm_id, &name);
                return Seeded {
                    ran: false,
                    username: name,
                    created: false,
                    password: None,
                };
            }
        }
        let administered = self.administered_by(realm_id, &name);
        let mut created = false;
        if flags.is_none() {
            let writer = super::PersonWriter {
                dir: self.dir.clone(),
                mode: self.mode.clone(),
                selected: self.selected.clone(),
            };
            let made = writer.create_user(
                &name,
                &json!({ "requiredExempt": "bootstrap administrator" }),
            );
            if made.value.get("ok") != Some(&Json::Bool(true)) {
                tracing::error!(
                    "{}admin_rbac: the bootstrap administrator \"{}\" could \
                     not be created in the \"{}\" realm: {}",
                    sts_core::log::tag(codes::STS_ADMIN_0706),
                    name,
                    realm_id,
                    made.value["errors"]
                );
                return Seeded {
                    ran: false,
                    username: name,
                    created: false,
                    password: None,
                };
            }
            created = true;
            flags = self.flags(realm_id, &name);
        }
        if !flags.as_ref().is_some_and(|f| f.1) {
            self.write_flag(
                realm_id,
                &name,
                "stsBootstrapAdministrator",
                "TRUE",
            );
        }
        if created {
            self.write_flag(realm_id, &name, "pwdReset", "TRUE");
        }
        let rbac = self.roster.rbac(realm_id);
        let failed: Vec<String> = ["read", "write"]
            .iter()
            .map(|id| rbac.grant(&name, id, "bootstrap", "bootstrap"))
            .filter(|one| one.refused())
            .map(|one| one.answer["errors"].to_string())
            .collect();
        if !failed.is_empty() {
            tracing::error!(
                "{}admin_rbac: the bootstrap administrator \"{}\" could not \
                 be given both console roles: {}",
                sts_core::log::tag(codes::STS_ADMIN_0706),
                name,
                failed.join(" ")
            );
        }
        self.seed_security_administrator(realm_id, &name);
        let closed_at_once = !administered.is_empty();
        if closed_at_once {
            let now = chrono::Utc::now().format("%Y%m%d%H%M%SZ").to_string();
            self.write_flag(realm_id, &name, "stsConsoleClaimedAt", &now);
        }
        // WHAT HAPPENED, NOT WHAT WAS MEANT (ASVS 5.0.0 2.3.3).
        let dn = self.flags(realm_id, &name).map(|f| f.0);
        super::LogAudit(self.audit.clone()).audit(&json!({
            "action": "admin.console.bootstrap",
            "outcome": if failed.is_empty() { "success" } else { "error" },
            "errorCode": if failed.is_empty() {
                ""
            } else {
                codes::STS_ADMIN_0706.as_str()
            },
            "summarised": true,
            "actor": "bootstrap",
            "target": dn,
            "channel": "internal",
            "summary": format!(
                "The bootstrap administrator \"{name}\" was {}{}{}",
                if created { "created and " } else { "" },
                if failed.is_empty() {
                    "given both console roles".to_string()
                } else {
                    format!("given {} of the 2 console roles",
                            2 - failed.len())
                },
                if closed_at_once {
                    "; the console was already administered, so it is not \
                     opened to everybody"
                } else {
                    ""
                }
            ),
            "detail": {
                "event": "seeded", "username": name, "created": created,
                "realm": realm_id, "passwordResetRequired": created,
                "administeredBy":
                    administered.iter().take(20).collect::<Vec<_>>(),
                "windowClosed": closed_at_once,
            },
        }));
        tracing::info!(
            "admin_rbac: \"{}\" in the \"{}\" realm holds Admin Read and \
             Admin Write{}. {}",
            name,
            realm_id,
            if created {
                ", and must change its password at its first sign-in"
            } else {
                ""
            },
            if closed_at_once {
                format!(
                    "The roster already named {}, so the console stays \
                     enforced.",
                    administered.join(", ")
                )
            } else {
                "Until it first signs in to /admin, every signed-in person \
                 may use the console."
                    .to_string()
            }
        );
        Seeded {
            ran: true,
            username: name,
            created,
            password: None,
        }
    }
}

/// The console client's id (`CONSOLE_CLIENT_ID`).
const CONSOLE_CLIENT_ID: &str = "sts-admin-console";

/// WHAT THE AUTHORIZATION AND TOKEN ENDPOINTS ASK OF THE ROLES: the
/// bootstrap administrator's claim (`role_permissions.ts`'s and
/// `admin_rbac.ts`'s `noteConsoleSignIn()`) and the scopes a resource gates
/// by role (rule 3bq, `role_permissions.ts`). The port is made before the
/// registers it asks, and handed them when the admin API is built.
///
/// **IT REFUSES WHERE IT CANNOT ASK.** With no registers yet, or no
/// directory for the realm, it is not known which permissions are gated, so
/// nothing that names a scope is granted.
#[derive(Default)]
pub struct ConsoleClaim {
    gating: std::sync::OnceLock<Gating>,
}

/// The roles as the live directory has them, for a token about to be issued.
///
/// **REGISTERS OF ITS OWN, BROUGHT UP TO DATE BEFORE EVERY LOOK**, so a role
/// given or taken away through any door, or by another node once the store
/// has brought it here, decides the next token. The management API's
/// registers are that API's: they are written by the request that holds its
/// one-at-a-time lock, which no token waits for.
///
/// One look at a time, never across an await. What a look shows is what is
/// committed and what the caller's own operation wrote: the claim just made
/// counts, and an operation still running elsewhere does not.
pub(crate) struct Gating {
    pub(crate) permissions:
        Arc<sts_registers::role_permissions::RolePermissions>,
    /// Over the same registers.
    pub(crate) seeder: Seeder,
    pub(crate) one: Mutex<()>,
    /// The administrators whose claim this process has recorded, by the
    /// identity of their entry: one for each realm. No act opens a console
    /// that was claimed, so an identity is claimed once.
    // realm: by the identity of an entry, which no other realm has.
    pub(crate) recorded: Arc<Mutex<HashSet<String>>>,
}

/// The bootstrap administrator's claim, as a sign-in made it.
struct Claimed {
    dn: String,
    uuid: String,
    at: String,
}

impl Gating {
    /// `None` where the ambient realm has no directory to ask.
    // A hot path (every token), so it carries no span.
    fn look<R>(&self, ask: impl FnOnce(&Gating) -> R) -> Option<R> {
        let _one = self.one.lock().unwrap_or_else(PoisonError::into_inner);
        let dir = &self.seeder.dir;
        dir.reload();
        let id = realm::current_id();
        let held = dir.with(|t| {
            LiveDir::realm_index(t, &id)
                .is_some_and(|r| !t.realms()[r].entries.is_empty())
        });
        if !held {
            tracing::error!(
                "{}oauth2: the realm \"{id}\" has no directory to read its \
                 roles from, so no scope is granted.",
                sts_core::log::tag(codes::STS_ADMIN_0822)
            );
            return None;
        }
        Some(ask(self))
    }
}

impl Gating {
    /// `noteConsoleSignIn()` and its audit row, ONE FOR EACH CLAIM. Two
    /// sign-ins whose units overlap each find the console unclaimed and
    /// each claim it, so the row is written once the claim is stored, and
    /// by the first of them to be. Two nodes that are signed in to at once
    /// each record what was done there, as Node's do.
    fn claim(&self, username: &str, amr: &[String], authority: &str) {
        let seeder = &self.seeder;
        let Some(made) = seeder.note_console_sign_in(username, amr, authority)
        else {
            return;
        };
        let (audit, recorded) = (seeder.audit.clone(), self.recorded.clone());
        let name = username.to_string();
        sts_core::unit::after_commit(move || {
            let first = recorded
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(format!("{} {}", made.dn, made.uuid));
            if !first {
                return;
            }
            super::LogAudit(audit).audit(&json!({
                "action": "admin.console.bootstrap", "outcome": "success",
                "actor": name, "target": made.dn, "channel": "internal",
                "summary": format!(
                    "The bootstrap administrator \"{name}\" signed in to the \
                     console; it is enforced from now on"
                ),
                "detail": { "event": "claimed", "username": name,
                            "at": made.at },
            }));
        });
    }
}

impl ConsoleClaim {
    /// The registers, once the admin API is built.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn install(&self, gating: Gating) {
        if self.gating.set(gating).is_err() {
            tracing::debug!("admin: the scope gating was installed already.");
        }
    }

    // A hot path (every token), so it carries no span.
    fn look<R>(&self, ask: impl FnOnce(&Gating) -> R) -> Option<R> {
        self.gating.get()?.look(ask)
    }
}

fn who_is(
    subject: &IssuanceSubject,
) -> sts_registers::role_permissions::Subject {
    sts_registers::role_permissions::Subject {
        application: subject.application,
        name: subject.name.clone(),
        authenticated: subject.authenticated,
    }
}

impl ConsoleClaim {
    fn narrowed(
        &self,
        scope: &str,
        subject: &IssuanceSubject,
        context: &Json,
    ) -> Json {
        self.look(|g| {
            g.permissions.narrow_scope(scope, &who_is(subject), context)
        })
        .unwrap_or_else(|| {
            json!({ "scope": "", "emptied": true,
                    "why": "the roles that authorize a permission cannot \
                            be read" })
        })
    }
}

impl sts_oauth::authorize::GatedScopes for ConsoleClaim {
    // `rolePermissions.asksForGated(scope)`.
    fn asks_for_gated(&self, scope: &str) -> bool {
        self.look(|g| g.permissions.asks_for_gated(scope))
            .unwrap_or(!scope.trim().is_empty())
    }
    // `rolePermissions.asksFor(scope, subject)`.
    fn asks_for(&self, scope: &str, subject: &IssuanceSubject) -> bool {
        self.look(|g| g.permissions.asks_for(scope, &who_is(subject)))
            .unwrap_or(!scope.trim().is_empty())
    }
    // `rolePermissions.narrowScope(scope, person, {clientId, grant,
    // sessionId})`.
    fn narrow(
        &self,
        scope: &str,
        subject: &IssuanceSubject,
        client_id: &str,
        grant: &str,
        session_id: &str,
    ) -> Json {
        let context = json!({ "clientId": client_id, "grant": grant,
                              "sessionId": session_id });
        self.narrowed(scope, subject, &context)
    }
    fn would_narrow(
        &self,
        scope: &str,
        subject: &IssuanceSubject,
        client_id: &str,
        grant: &str,
    ) -> Json {
        let context = json!({ "clientId": client_id, "grant": grant,
                              "record": false });
        self.narrowed(scope, subject, &context)
    }
    fn note_console_sign_in(
        &self,
        username: &str,
        authenticated: bool,
        client_id: &str,
        amr: &[String],
        authority: &str,
    ) {
        if client_id != CONSOLE_CLIENT_ID
            || !authenticated
            || username.trim().is_empty()
        {
            return;
        }
        self.look(|g| g.claim(username.trim(), amr, authority));
    }
}

impl Seeder {
    /// `noteConsoleSignIn(username, session)` in the AMBIENT realm (the
    /// one the sign-in came from): the bootstrap administrator closes the
    /// window by signing in to the console — in product, only with a
    /// password verified here (`passwordSignIn()`: a local authority, `pwd`
    /// and no `federated`). What it wrote, when this call closed it.
    #[tracing::instrument(level = "debug", skip(self, amr))]
    fn note_console_sign_in(
        &self,
        username: &str,
        amr: &[String],
        authority: &str,
    ) -> Option<Claimed> {
        let wanted = known_name(&self.settings, &self.mode, &self.secrets);
        if wanted.is_empty() || username.to_lowercase() != wanted.to_lowercase()
        {
            return None;
        }
        let realm_id = realm::current_id();
        let opens =
            self.mode.predicate("opensConsoleToAnyone").unwrap_or(false);
        let password = authority == "local"
            && amr.iter().any(|m| m == "pwd")
            && !amr.iter().any(|m| m == "federated");
        if !opens && !password {
            tracing::debug!(
                "A sign-in as the bootstrap administrator that is not a \
                 password verified here claims nothing in product mode."
            );
            return None;
        }
        let Some((dn, true, claimed)) = self.flags(&realm_id, &wanted) else {
            return None;
        };
        if !claimed.is_empty() {
            return None;
        }
        let now = chrono::Utc::now().format("%Y%m%d%H%M%SZ").to_string();
        self.write_flag(&realm_id, &wanted, "stsConsoleClaimedAt", &now);
        tracing::info!(
            "admin_rbac: the bootstrap administrator \"{}\" of the \"{}\" \
             realm signed in to the console. That realm's roster is enforced \
             from now on: only members of its two role groups may use it.",
            username,
            realm_id
        );
        let uuid = self.dir.with(|t| {
            let r = LiveDir::realm_index(t, &realm_id)?;
            Some(t.locate(r, &wanted)?.entry_uuid())
        });
        Some(Claimed {
            dn,
            uuid: uuid.unwrap_or_default(),
            at: now,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::ConsoleClaim;
    use sts_oauth::authorize::{GatedScopes, IssuanceSubject};

    #[test]
    fn no_scope_is_granted_while_no_role_can_be_asked_about() {
        let gate = ConsoleClaim::default();
        let who = IssuanceSubject {
            application: true,
            name: "a client".into(),
            authenticated: true,
        };
        assert!(!gate.asks_for("", &who));
        for scope in ["openid profile", "openid ssf.read", "a:permission"] {
            assert!(gate.asks_for(scope, &who));
            assert!(gate.asks_for_gated(scope));
            let none = gate.narrow(scope, &who, "a client", "g", "");
            assert_eq!(none["scope"], "");
            assert_eq!(none["emptied"], true);
        }
    }
}
