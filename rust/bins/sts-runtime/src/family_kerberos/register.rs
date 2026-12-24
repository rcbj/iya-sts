// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE DIRECTORY'S REGISTERS AS THE KDC READS AND WRITES THEM: the
//! applications (a Kerberos service is one), the roles, the policies and
//! the people, over a copy of the live directory of this family's own.
//!
//! ONE LOCK, AND NEVER ACROSS AN AWAIT. A reload puts back whatever the
//! copy holds that the live directory does not, so a reload in the middle
//! of another thread's write would undo it. [`Register::with`] is
//! therefore one critical section: catch up, act, write back. It is
//! synchronous, and it is not re-entrant — what is asked inside it may not
//! ask it again.

use std::collections::HashSet;
use std::sync::{Arc, Mutex, PoisonError};

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::mode::Mode;
use sts_core::realm::{self, RealmRegistry};
use sts_core::settings::Settings;
use sts_directory::entries::Field;
use sts_directory::ports::DirectoryJournal as _;
use sts_directory::shared::SharedDirectory;
use sts_directory::{Directory, EntryExt as _};
use sts_ldap::service_dn::{is_under, normalize_dn};
use sts_oauth::delegation_policy::{values_of, DelegationDirectory};
use sts_registers::applications::store::StoredApplication;
use sts_registers::applications::ApplicationRegistry;
use sts_registers::port::{Marked, RoleDirectory, Settings as RoleSettings};
use sts_registers::roles::{Roles, Who};
use sts_store::persistence::{
    LiveDirectory as _, MemoryDirectory, Persistence,
};
use sts_store::shadow::EntryLookup as _;

use super::basics::setting_json;
use crate::live_copy::LiveCopy;

/// What the registers are read through.
pub struct Register {
    section: Mutex<()>,
    copy: LiveCopy,
    persistence: Arc<Persistence>,
    pub live: Arc<MemoryDirectory>,
    // realm: only which log lines were said.
    said: Mutex<HashSet<String>>,
    view: View,
}

/// The registers, for as long as the section lasts.
pub struct View {
    pub apps: Arc<ApplicationRegistry>,
    pub roles: Arc<Roles>,
    tree: Arc<SharedDirectory>,
}

/// `kerberosServiceOf()`: the application a service principal is.
#[derive(Debug, Clone, PartialEq)]
pub struct Holder {
    pub identifier: String,
    pub via: Via,
    pub application: Option<Json>,
    /// Several entries claim it.
    pub conflicting: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Via {
    Entry,
    Listed,
    Nobody,
}

/// A person's Kerberos half (`readPerson()`).
#[derive(Debug, Clone, Default)]
pub struct PersonEntry {
    pub dn: String,
    pub username: String,
    pub keys: String,
    /// The public half (`stsKrb5KeyInfo`), as text.
    pub info: String,
    pub password_hash: String,
    pub disabled: bool,
    pub registration_status: String,
    pub entry_uuids: Vec<String>,
}

/// An application's stored key (`readService()`).
#[derive(Debug, Clone, Default)]
pub struct ServiceEntry {
    pub dn: String,
    pub keys: String,
    pub info: String,
}

struct Settled(Arc<Settings>);

impl RoleSettings for Settled {
    fn value(&self, key: &str) -> Json {
        setting_json(self.0.value_of(key))
    }
}

impl Register {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(
        settings: Arc<Settings>,
        mode: Arc<Mode>,
        registry: Arc<RealmRegistry>,
        live: Arc<MemoryDirectory>,
        persistence: Arc<Persistence>,
        effects: Arc<crate::solo::AuditedEffects>,
    ) -> Register {
        let domain = settings.value_of("global.domain");
        let tree = Arc::new(SharedDirectory::from(Directory::new(
            &realm::base_dn_of_domain(domain.as_str()),
        )));
        let env = Arc::new(crate::oauth::SealingEnv {
            core: sts_registers::applications::env::CoreEnv {
                settings: settings.clone(),
                mode: mode.clone(),
            },
            persistence: persistence.clone(),
        });
        let apps = Arc::new(ApplicationRegistry::new(
            Some(tree.clone()),
            env,
            effects,
        ));
        apps.set_value_sources(Arc::new(crate::value_sources::Sources {
            tree: tree.clone(),
            settings: settings.clone(),
            mode: mode.clone(),
        }));
        let roles = Arc::new(Roles::new(
            Some(Arc::new(RoleEntries(tree.clone()))),
            Arc::new(Settled(settings.clone())),
        ));
        Register {
            section: Mutex::new(()),
            // Written back by itself (below); the copy keeps what each entry
            // was for the caller's own rows.
            copy: LiveCopy::written_back(
                settings,
                registry,
                live.clone(),
                tree.clone(),
            ),
            persistence,
            live,
            said: Mutex::new(HashSet::new()),
            view: View { apps, roles, tree },
        }
    }

    /// One critical section over the registers: see the module's note. What
    /// the act wrote is put into the live directory only where nobody else
    /// changed those entries meanwhile; where somebody did, the act is made
    /// again over what they wrote, so neither write is lost.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn with<R>(&self, act: impl Fn(&View) -> R) -> R {
        let _section =
            self.section.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            let seen = self.live.changes();
            self.copy.reload();
            let answer = act(&self.view);
            let touched = {
                // Under the lock, where what was touched is the caller's.
                let _tree = self.view.tree.lock();
                self.copy.touched.take()
            };
            if touched.is_empty() {
                return answer;
            }
            if self.write_back(seen, &touched) {
                if sts_core::unit::inside() {
                    // Not committed yet: nobody else's to see.
                    let _tree = self.view.tree.lock();
                    let own = self.copy.own();
                    touched.iter().for_each(|at| own.cover(at));
                    own.undone_unless_committed(touched);
                }
                return answer;
            }
            // The next reload puts these back to what the directory holds.
            for (realm, key) in &touched {
                self.copy.touched.touched(realm, key);
            }
        }
    }

    // Whether everything the act wrote went into the live directory over
    // the entries it read.
    fn write_back(&self, seen: u64, touched: &[(String, String)]) -> bool {
        let read: Vec<_> = touched
            .iter()
            .map(|(realm, key)| self.live.entry_at(realm, key))
            .collect();
        let Some(others) = self.live.changed_since(seen) else {
            return false;
        };
        if touched.iter().any(|one| others.contains(one)) {
            return false;
        }
        for ((realm, key), was) in touched.iter().zip(read) {
            let next = {
                let tree = self
                    .view
                    .tree
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                tree.realms()
                    .iter()
                    .position(|t| t.id == *realm)
                    .and_then(|r| tree.get(r, key).cloned())
            };
            if !self.live.swap_entry(realm, key, was.as_ref(), next) {
                return false;
            }
            self.persistence.directory_changed(Some(key));
        }
        true
    }

    /// `kerberosServiceOf()`, its conflicts said once a process.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn service_of(&self, principal: &str, local: &str) -> Holder {
        let (holder, listers) =
            self.with(|view| view.service_of(principal, local));
        if listers.is_empty() {
            return holder;
        }
        let who = listers.join(", ");
        let full = &holder.identifier;
        let line = format!("{full}|{who}");
        if !self
            .said
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(line)
        {
            return holder;
        }
        if holder.via == Via::Entry {
            tracing::warn!(
                "{}applications: {full} has an entry of its own AND {who} \
                 list it on krb5ServicePrincipalName. The entry {full} is \
                 the Kerberos service (its keys, its delegation, its box); \
                 the application listing it is not. Delete the {full} entry \
                 to make the application the service, or remove the SPN from \
                 the application.",
                tag(codes::STS_REG_0378)
            );
        } else {
            tracing::warn!(
                "{}applications: {} applications list {full} on \
                 krb5ServicePrincipalName ({who}), so it is NONE of them: \
                 the KDC holds no key for it and the delegation policy knows \
                 no such service until all but one of them drop it. An SPN \
                 names one service.",
                tag(codes::STS_REG_0379),
                listers.len()
            );
        }
        holder
    }

    /// `writePerson()`: both halves in one write, on the live entry, unless
    /// its password, its keys or their public half are no longer what
    /// `read` says. `None` removes a half. Whether it was written.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn write_person(
        &self,
        read: &PersonEntry,
        keys: Option<&str>,
        info: Option<&str>,
    ) -> bool {
        let compared = [
            ("userpassword", &read.password_hash),
            ("stskrb5keys", &read.keys),
            ("stskrb5keyinfo", &read.info),
        ];
        let halves = [("stskrb5keys", keys), ("stskrb5keyinfo", info)];
        self.write_if(&read.dn, &compared, &halves)
    }

    /// `writeService()`: the same for an application's stored key.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn write_service(
        &self,
        read: &ServiceEntry,
        keys: Option<&str>,
        info: Option<&str>,
    ) -> bool {
        let compared = [
            ("krb5servicekeys", &read.keys),
            ("krb5servicekeyinfo", &read.info),
        ];
        let halves = [("krb5servicekeys", keys), ("krb5servicekeyinfo", info)];
        self.write_if(&read.dn, &compared, &halves)
    }

    // One compare-and-set of an entry's attributes in the live directory.
    fn write_if(
        &self,
        dn: &str,
        compared: &[(&str, &String)],
        written: &[(&str, Option<&str>)],
    ) -> bool {
        let realm = realm::current_id();
        let key = dn.to_lowercase();
        let mut stood = false;
        let stamp = chrono::Utc::now().format("%Y%m%d%H%M%SZ").to_string();
        self.live.update_entry(&realm, &key, &mut |held| {
            // It may be asked again over a newer entry.
            stood = false;
            let mut entry = held?.clone();
            let same = compared.iter().all(|(name, value)| {
                entry.first(name).unwrap_or("") == value.as_str()
            });
            if !same {
                return None;
            }
            let a = &mut entry.attributes;
            for (name, value) in written {
                match value {
                    Some(value) => {
                        a.insert((*name).into(), vec![value.to_string()]);
                    }
                    None => {
                        a.shift_remove(*name);
                    }
                }
            }
            a.insert("modifytimestamp".into(), vec![stamp.clone()]);
            stood = true;
            Some(Some(entry))
        });
        if stood {
            self.persistence.directory_changed(Some(&key));
        }
        stood
    }

    /// `writeService()` for a first key: both halves in one write, on the
    /// live entry, unless it was given a key meanwhile. Whether it was
    /// written.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn write_service_if_unkeyed(
        &self,
        dn: &str,
        keys: &str,
        info: &str,
    ) -> bool {
        let realm = realm::current_id();
        let key = dn.to_lowercase();
        let mut written = false;
        let stamp = chrono::Utc::now().format("%Y%m%d%H%M%SZ").to_string();
        self.live.update_entry(&realm, &key, &mut |held| {
            let mut entry = held?.clone();
            let keyed = entry.first("krb5servicekeys");
            if keyed.is_some_and(|k| !k.is_empty()) {
                return None;
            }
            let a = &mut entry.attributes;
            a.insert("krb5servicekeys".into(), vec![keys.to_string()]);
            a.insert("krb5servicekeyinfo".into(), vec![info.to_string()]);
            a.insert("modifytimestamp".into(), vec![stamp.clone()]);
            written = true;
            Some(Some(entry))
        });
        if written {
            self.persistence.directory_changed(Some(&key));
        }
        written
    }
}

// What an entry says of a person's Kerberos half.
fn person_of(e: &sts_directory::Entry) -> PersonEntry {
    let first = |a: &str| e.first(a).unwrap_or("").to_string();
    let mut entry_uuids = vec![e.entry_uuid()];
    for alias in e.values("stsentryuuidalias") {
        entry_uuids.push(alias.to_lowercase());
    }
    entry_uuids.retain(|u| !u.is_empty());
    PersonEntry {
        dn: e.dn.clone(),
        username: Directory::person_name_of(e),
        keys: first("stskrb5keys"),
        info: first("stskrb5keyinfo"),
        password_hash: first("userpassword"),
        disabled: !first("pwdaccountlockedtime").is_empty(),
        registration_status: first("stsregistrationstatus"),
        entry_uuids,
    }
}

fn tree_realm(tree: &Directory) -> Option<usize> {
    let id = realm::current_id();
    tree.realms().iter().position(|t| t.id == id)
}

fn whole_groups(
    tree: &Directory,
    r: usize,
    who: &str,
) -> Vec<(String, String)> {
    tree.groups_of_person(r, who)
        .groups
        .into_iter()
        .map(|g| (g.dn, g.cn))
        .collect()
}

impl View {
    /// The entries themselves, for a test that writes one.
    #[cfg(test)]
    pub fn entries(&self) -> &SharedDirectory {
        &self.tree
    }

    // Asks the tree in the ambient realm.
    fn tree<R>(&self, ask: impl FnOnce(&Directory, usize) -> R) -> Option<R> {
        let tree = self.tree.lock().unwrap_or_else(PoisonError::into_inner);
        let r = tree_realm(&tree)?;
        Some(ask(&tree, r))
    }

    #[tracing::instrument(level = "debug", skip(self))]
    pub(super) fn service_of(
        &self,
        principal: &str,
        local: &str,
    ) -> (Holder, Vec<String>) {
        let text = principal.trim();
        let (spn, realm) = text.rsplit_once('@').unwrap_or((text, local));
        let full = if realm.is_empty() {
            spn.to_string()
        } else {
            format!("{spn}@{realm}")
        };
        let nobody = Holder {
            identifier: full.clone(),
            via: Via::Nobody,
            application: None,
            conflicting: false,
        };
        if !spn.contains('/') {
            return (nobody, Vec::new());
        }
        let own = self.apps.get(&full);
        let local_name = !realm.is_empty() && realm == local;
        let mut listers: Vec<(String, Json)> = Vec::new();
        let names = [full.as_str(), spn];
        let names = if local_name { &names[..] } else { &names[..1] };
        for app in self.apps.holding_any("krb5ServicePrincipalName", names) {
            let id = app["identifier"].as_str().unwrap_or("").to_string();
            if id != full && !listers.iter().any(|(i, _)| *i == id) {
                listers.push((id, app));
            }
        }
        let ids: Vec<String> = listers.iter().map(|(i, _)| i.clone()).collect();
        if own.is_some() {
            let holder = Holder {
                identifier: full,
                via: Via::Entry,
                application: own,
                conflicting: !ids.is_empty(),
            };
            return (holder, ids);
        }
        if listers.len() == 1 {
            let (identifier, app) = listers.remove(0);
            let holder = Holder {
                identifier,
                via: Via::Listed,
                application: Some(app),
                conflicting: false,
            };
            return (holder, Vec::new());
        }
        let conflicting = !ids.is_empty();
        (
            Holder {
                conflicting,
                ..nobody
            },
            ids,
        )
    }

    /// `readPerson()`: by a name, a subject or a DN.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn person(&self, name: &str) -> Option<PersonEntry> {
        self.tree(|tree, r| {
            let e = tree.locate(r, name)?;
            tree.is_person_dn(r, &e.dn).then(|| person_of(e))
        })
        .flatten()
    }

    /// Whether the application, or a group the person is in, names an
    /// authentication policy of its own.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn names_authn_policy(&self, application: &str, person: &str) -> bool {
        let named = |v: &str| {
            let v = v.trim();
            !v.is_empty() && !v.eq_ignore_ascii_case("default")
        };
        let app = self.apps.get(application);
        app.is_some_and(|a| {
            values_of(a["fields"].get("appAuthnPolicy"))
                .iter()
                .any(|v| named(v))
        }) || self
            .tree(|tree, r| {
                whole_groups(tree, r, person).iter().any(|(dn, _)| {
                    tree.get(r, &dn.to_lowercase()).is_some_and(|g| {
                        g.first("stsauthnpolicy").is_some_and(named)
                    })
                })
            })
            .unwrap_or(false)
    }

    /// `peopleNamed()`: the people who hold a mail address or a
    /// `userPrincipalName`, three at most (two already refuse the name).
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn people_with(&self, attribute: &str, value: &str) -> Vec<String> {
        let wanted = value.trim().to_lowercase();
        if wanted.is_empty() {
            return Vec::new();
        }
        self.tree(|tree, r| {
            let named = |e: &sts_directory::Entry| {
                (tree.is_person_dn(r, &e.dn)
                    && e.values(attribute)
                        .iter()
                        .any(|v| v.trim().to_lowercase() == wanted))
                .then(|| Directory::person_name_of(e))
            };
            let entries = &tree.realms()[r].entries;
            if attribute == "mail" {
                let held = entries.holding(Field::Mail, &wanted);
                held.into_iter()
                    .filter_map(|(_, e)| named(e))
                    .take(3)
                    .collect()
            } else {
                // No index files a userPrincipalName, so this is a walk.
                entries
                    .iter()
                    .filter_map(|(_, e)| named(e))
                    .take(3)
                    .collect()
            }
        })
        .unwrap_or_default()
    }

    /// `personKeyInfos()`: the public half of every person's keys, for the
    /// people who hold some.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn person_key_infos(&self) -> Vec<(String, String)> {
        self.tree(|tree, r| {
            tree.realms()[r]
                .entries
                .iter()
                .filter(|(_, e)| tree.is_person_dn(r, &e.dn))
                .filter(|(_, e)| {
                    e.first("stskrb5keys").is_some_and(|k| !k.is_empty())
                })
                .filter_map(|(_, e)| {
                    let info = e.first("stskrb5keyinfo")?.to_string();
                    Some((Directory::person_name_of(e), info))
                })
                .collect()
        })
        .unwrap_or_default()
    }

    /// Everybody whose entry says anything of Kerberos keys.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn people_keyed(&self) -> Vec<PersonEntry> {
        let holds = |e: &sts_directory::Entry| {
            ["stskrb5keys", "stskrb5keyinfo"]
                .iter()
                .any(|a| e.first(a).is_some_and(|v| !v.is_empty()))
        };
        self.tree(|tree, r| {
            tree.realms()[r]
                .entries
                .iter()
                .filter(|(_, e)| holds(e) && tree.is_person_dn(r, &e.dn))
                .map(|(_, e)| person_of(e))
                .collect()
        })
        .unwrap_or_default()
    }

    /// Every application whose entry holds a stored key, or says it held
    /// one, by its identifier.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn services_keyed(&self) -> Vec<(String, ServiceEntry)> {
        let listed = self.apps.list();
        let ids = listed.iter().filter_map(|a| a["identifier"].as_str());
        ids.filter_map(|id| Some((id.to_string(), self.service_entry(id)?)))
            .filter(|(_, e)| !e.keys.is_empty() || !e.info.is_empty())
            .collect()
    }

    /// `readService()`: an application entry's stored key.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn service_entry(&self, identifier: &str) -> Option<ServiceEntry> {
        let app = self.apps.get(identifier)?;
        let dn = app["dn"].as_str()?.to_string();
        self.tree(|tree, r| {
            let e = tree.get(r, &dn)?;
            let first = |a: &str| e.first(a).unwrap_or("").to_string();
            Some(ServiceEntry {
                keys: first("krb5servicekeys"),
                info: first("krb5servicekeyinfo"),
                dn,
            })
        })
        .flatten()
    }

    /// Every entry under a container of the realm, as the registers spell
    /// an entry, with its cn as `name`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn entries_under(&self, ou: &str) -> Vec<Json> {
        self.tree(|tree, r| entries_under(tree, r, ou))
            .unwrap_or_default()
    }

    /// An entry's attributes by whatever names it (`locateEntry()`).
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn attributes_of(&self, key: &str) -> Option<Json> {
        self.tree(|tree, r| {
            tree.locate(r, key).map(|e| {
                StoredApplication::of(e).to_json()["attributes"].take()
            })
        })
        .flatten()
    }
}

fn entries_under(tree: &Directory, r: usize, ou: &str) -> Vec<Json> {
    let top = format!("ou={ou},{}", tree.realms()[r].base);
    let key = normalize_dn(Some(&top));
    tree.realms()[r]
        .entries
        .iter()
        .filter(|(k, e)| **k != key && is_under(Some(&e.dn), Some(&top)))
        .map(|(_, e)| {
            let mut o = StoredApplication::of(e).to_json();
            o["name"] = json!(e.first("cn").unwrap_or(""));
            o
        })
        .collect()
}

/// `ou=roles`, read: the KDC writes no role.
struct RoleEntries(Arc<SharedDirectory>);

impl RoleEntries {
    fn ask<R>(&self, ask: impl FnOnce(&Directory, usize) -> R) -> Option<R> {
        let tree = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let r = tree_realm(&tree)?;
        Some(ask(&tree, r))
    }
}

impl RoleDirectory for RoleEntries {
    fn all_roles(&self) -> Vec<Json> {
        self.ask(|tree, r| entries_under(tree, r, "roles"))
            .unwrap_or_default()
    }
    fn write_role(&self, _name: &str, _attributes: &Json) -> Marked {
        Marked::plain(json!(false))
    }
    fn delete_role(&self, _name: &str) -> bool {
        false
    }
    fn resolve_owner(&self, _text: &str) -> Json {
        json!({ "kind": "", "dn": "", "name": "" })
    }
    fn groups_of_user(&self, name: &str) -> Vec<String> {
        self.ask(|tree, r| whole_groups(tree, r, name))
            .unwrap_or_default()
            .into_iter()
            .map(|(_, cn)| cn)
            .collect()
    }
    fn ensure_group(&self, _name: &str, _options: &Json) -> Json {
        Json::Null
    }
    fn name_for_subject(&self, subject: &str) -> String {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .name_for_subject(&realm::current_id(), subject)
    }
}

/// `delegation_policy.ts`'s directory, inside one section of the register.
pub struct Delegating {
    pub apps: Arc<ApplicationRegistry>,
    pub roles: Arc<Roles>,
    pub tree: Arc<SharedDirectory>,
}

impl Register {
    /// The delegation policy's directory over these registers: asked only
    /// inside [`Register::with`].
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn delegating(&self) -> Delegating {
        Delegating {
            apps: self.view.apps.clone(),
            roles: self.view.roles.clone(),
            tree: self.view.tree.clone(),
        }
    }
}

impl DelegationDirectory for Delegating {
    fn get(&self, identifier: &str) -> Option<Json> {
        self.apps.get(identifier)
    }
    fn for_client_id(&self, client_id: &str) -> Option<Json> {
        self.apps.for_client_id(client_id)
    }
    fn for_audience(&self, audience: &str) -> Option<Json> {
        self.apps.for_audience(audience)
    }
    fn for_applies_to(&self, applies_to: &str) -> Option<Json> {
        self.apps.for_applies_to(applies_to)
    }
    fn is_resource_server(&self, id: &str) -> bool {
        self.apps.is_resource_server(id)
    }
    fn required_roles_of(&self, identifier: &str) -> Vec<String> {
        self.apps.required_roles_of(identifier)
    }
    fn list(&self) -> Vec<Json> {
        self.apps.list()
    }
    fn at_dn(&self, dn: &str) -> Option<Json> {
        self.apps.at_dn(dn)
    }
    fn roles_of(&self, kind: &str, name: &str) -> Vec<String> {
        self.roles
            .roles_of(&Who::subject(kind == "application", name, true))
    }
    // `readDelegationFacts()`: the KDC never reads `mayAct`'s delegate.
    fn delegation_facts(&self, key: &str) -> Json {
        let nobody = json!({ "found": false, "person": false });
        let tree = self.tree.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(r) = tree_realm(&tree) else {
            return nobody;
        };
        let Some(stored) = tree.locate(r, key) else {
            return nobody;
        };
        let person = tree.is_person_dn(r, &stored.dn);
        let groups: Vec<Json> = whole_groups(&tree, r, &stored.dn)
            .into_iter()
            .map(|(dn, cn)| json!({ "dn": dn, "cn": cn }))
            .collect();
        json!({
            "found": true, "person": person, "dn": stored.dn,
            "username": if person {
                Directory::username_of_dn(&stored.dn)
            } else { String::new() },
            "sub": if person {
                format!("urn:uuid:{}", stored.entry_uuid())
            } else { String::new() },
            "notDelegated": stored.first("stsnotdelegated")
                .is_some_and(|v| v.eq_ignore_ascii_case("true")),
            "mayAct": stored.first("stsmayact").unwrap_or(""),
            "delegate": Json::Null, "groups": groups,
            "semantics": stored.values("stsdelegationsemantics"),
            "defaultSemantics": stored
                .first("stsdefaultdelegationsemantics").unwrap_or(""),
        })
    }
}
