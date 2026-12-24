// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT A PERSON'S WRITE IS HELD TO, by the realm's stored policies, and the
//! service accounts kept on the person entries.
//!
//! [`RealmRules`] is asked by the directory itself, which hands it the tree
//! the write is made in: a rule that went to [`LiveDir`] for its policy
//! would wait for the lock its own caller holds.

use std::sync::Arc;

use serde_json::{Map, Value as Json};
use sts_core::mode::Mode;
use sts_core::realm;
use sts_core::settings::Settings;
use sts_directory::entries::Field;
use sts_directory::ports::{
    DefaultPersonRules, PersonRules, Place, PolicyRefusal, PreparedPassword,
};
use sts_directory::{Attributes, Directory, EntryExt};
use sts_policy::kinds::service_account::ServiceAccountPolicy;
use sts_registers::port as rp;
use sts_registers::service_accounts::{
    Destinations, Held, Owner, ServiceAccountDeps, ServiceAccountDirectory,
    ServiceAccountRegister, ServiceAccountRules, ATTRIBUTES,
};

use crate::admin_api::groups::Groups;
use crate::admin_api::LiveDir;
use crate::family_policy::{PersonAttributes, PolicyReads};

/// The rules of the realm a write is made in.
pub struct RealmRules {
    pub settings: Arc<Settings>,
    pub mode: Arc<Mode>,
}

#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn object_of(attributes: &Attributes) -> Map<String, Json> {
    let held = attributes.iter();
    held.map(|(k, v)| (k.clone(), Json::from(v.clone())))
        .collect()
}

fn unmarked(message: String) -> PolicyRefusal {
    PolicyRefusal {
        code: None,
        message,
        names: Vec::new(),
    }
}

fn naming((message, names): (String, Vec<String>)) -> PolicyRefusal {
    PolicyRefusal {
        names,
        ..unmarked(message)
    }
}

impl RealmRules {
    fn reads<'a>(&'a self, at: Place<'a>) -> (PolicyReads<'a>, &'a str) {
        let realm = at.tree.realms()[at.realm].id.as_str();
        let reads = PolicyReads::within(at.tree, &self.settings, &self.mode);
        (reads, realm)
    }
}

impl PersonRules for RealmRules {
    // The password a directory's own handler writes is that handler's to
    // wire, with the credentials: until then it is refused, never stored.
    fn prepare_password(
        &self,
        username: &str,
        password: &str,
        current: &str,
        history: &[String],
    ) -> Result<PreparedPassword, PolicyRefusal> {
        DefaultPersonRules
            .prepare_password(username, password, current, history)
    }

    fn population_language(
        &self,
        at: Place<'_>,
        application: &str,
        dn: &str,
    ) -> String {
        let (reads, realm) = self.reads(at);
        reads.population_language(realm, application, dn)
    }

    fn service_account_reference_refusal(
        &self,
        at: Place<'_>,
        attributes: &Attributes,
    ) -> Option<PolicyRefusal> {
        let (reads, realm) = self.reads(at);
        reads
            .service_accounts()
            .write_refusal(realm, &object_of(attributes))
            .map(|(code, message)| PolicyRefusal {
                code: Some(code),
                ..unmarked(message)
            })
    }

    fn service_account_requires_owner(
        &self,
        at: Place<'_>,
        reference: &str,
        uid: &str,
    ) -> bool {
        let (reads, realm) = self.reads(at);
        reads.requires_owner(realm, reference, uid)
    }

    fn attribute_create_refusal(
        &self,
        at: Place<'_>,
        uid: &str,
        attributes: &Attributes,
        enforced: bool,
    ) -> Option<PolicyRefusal> {
        let (reads, realm) = self.reads(at);
        let given = object_of(attributes);
        let said = enforced
            .then(|| reads.create_refusal(realm, uid, &given))
            .flatten();
        said.map(naming)
    }

    fn attribute_edit_refusal(
        &self,
        at: Place<'_>,
        uid: &str,
        before: &Attributes,
        after: &Attributes,
        enforced: bool,
    ) -> Option<PolicyRefusal> {
        let (reads, realm) = self.reads(at);
        let (before, after) = (object_of(before), object_of(after));
        let said = enforced
            .then(|| reads.edit_refusal(realm, uid, &before, &after))
            .flatten();
        said.map(naming)
    }
}

/// The service accounts of the ambient realm, over the registers' directory.
pub struct Accounts(pub Arc<LiveDir>);

impl Accounts {
    fn at<R>(&self, read: impl FnOnce(&Directory, usize) -> R) -> Option<R> {
        self.0.with(|t| {
            let r = LiveDir::realm_index(t, &realm::current_id())?;
            Some(read(t, r))
        })
    }
}

impl ServiceAccountDirectory for Accounts {
    fn read(&self, key: &str) -> Option<Held> {
        self.at(|t, r| {
            let entry = t.locate(r, key)?;
            let person = t.is_person_dn(r, &entry.dn);
            let values = ATTRIBUTES.iter().filter_map(|name| {
                let name = name.to_lowercase();
                let held = entry.values(&name).to_vec();
                (!held.is_empty()).then_some((name, held))
            });
            Some(Held {
                person,
                dn: entry.dn.clone(),
                username: if person {
                    Directory::username_of_dn(&entry.dn)
                } else {
                    String::new()
                },
                values: values.collect(),
            })
        })
        .flatten()
    }

    fn write(&self, dn: &str, changes: &[(&str, Vec<String>)]) -> bool {
        let written = {
            let mut tree = self.0.tree();
            LiveDir::realm_index(&tree, &realm::current_id())
                .is_some_and(|r| tree.write_service_account(r, dn, changes))
        };
        if written {
            self.0.write_back();
        }
        written
    }

    fn names(&self) -> Vec<String> {
        self.at(|t, r| {
            let held =
                t.realms()[r].entries.holding(Field::ServiceAccount, "true");
            held.into_iter()
                .filter(|(_, e)| t.is_person_dn(r, &e.dn))
                .map(|(_, e)| Directory::username_of_dn(&e.dn))
                .collect()
        })
        .unwrap_or_default()
    }

    fn resolve_owner(&self, value: &str) -> Owner {
        let found = self.at(|t, r| Groups { tree: t, r }.owner_of(value));
        let (kind, dn, name) = found.unwrap_or_default();
        Owner {
            kind: match kind.as_str() {
                "person" => "person",
                "group" => "group",
                _ => "",
            },
            dn,
            name,
        }
    }

    // By the owners' index: no entry that none of them owns is read.
    fn owned_by(&self, dns: &[String]) -> Vec<String> {
        self.at(|t, r| {
            let entries = &t.realms()[r].entries;
            let mut found = std::collections::BTreeSet::new();
            for dn in dns {
                let key = sts_ldap::service_dn::normalize_dn(Some(dn));
                if key.is_empty() {
                    continue;
                }
                for (_, e) in entries.holding(Field::Owner, &key) {
                    if Directory::is_service_account(&e.attributes)
                        && t.is_person_dn(r, &e.dn)
                    {
                        found.insert(Directory::username_of_dn(&e.dn));
                    }
                }
            }
            found.into_iter().collect()
        })
        .unwrap_or_default()
    }
}

impl ServiceAccountRules for PersonAttributes {
    fn write_refusal(&self, attributes: &Json) -> Option<rp::PolicyRefusal> {
        let given = attributes.as_object().cloned().unwrap_or_default();
        let reads = self.reads();
        reads
            .service_accounts()
            .write_refusal(&realm::current_id(), &given)
            .map(|(code, message)| rp::PolicyRefusal { code, message })
    }

    fn requires_owner(&self, reference: &str, holder: &str) -> bool {
        self.reads()
            .requires_owner(&realm::current_id(), reference, holder)
    }

    fn allows_browser(&self, reference: &str, holder: &str) -> bool {
        let reads = self.reads();
        let kind = reads.service_accounts();
        let named = Json::from(reference);
        let realm = realm::current_id();
        let held = kind.profile_for_reference(&realm, &named, holder);
        ServiceAccountPolicy::allows(&held, "browser")
    }
}

/// The family an application that is a push destination is declared for
/// (`common/secret_destinations.ts`).
const DESTINATION: &str = "secret-destination";

/// `secretDestinations.get(id)`: an application of the realm declared a push
/// destination, by its DN or its identifier.
impl Destinations for Accounts {
    fn is_one(&self, id: &str) -> Option<bool> {
        self.at(|t, r| {
            let under = t.in_container(r, "applications");
            let key = sts_ldap::service_dn::normalize_dn(Some(id));
            under.iter().any(|e| {
                (e.first("appidentifier") == Some(id)
                    || sts_ldap::service_dn::normalize_dn(Some(&e.dn)) == key)
                    && e.values("appallowedprotocol")
                        .iter()
                        .any(|one| one.trim().eq_ignore_ascii_case(DESTINATION))
            })
        })
    }
}

/// The register over the registers' own copy of the directory.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn register(
    dir: &Arc<LiveDir>,
    settings: &Arc<Settings>,
    mode: &Arc<Mode>,
) -> Arc<ServiceAccountRegister> {
    Arc::new(ServiceAccountRegister::new(ServiceAccountDeps {
        directory: Arc::new(Accounts(dir.clone())),
        rules: Arc::new(PersonAttributes::new(
            dir.clone(),
            settings.clone(),
            mode.clone(),
        )),
        destinations: Arc::new(Accounts(dir.clone())),
    }))
}
