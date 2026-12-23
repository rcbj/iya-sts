// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE ATTRIBUTE POLICY AS A PROTOCOL FAMILY ASKS IT
//! (`common/attribute_policy.ts`, #396): the realm's custom attributes and
//! what a person must have, by `sts-policy`'s kind over the families' copy
//! of the directory, and the person editor's check of a value
//! (`ldap/person_editor.ts`).
//!
//! It reads. A write of a profile or a definition is refused: those are the
//! console's policy pages, which are not in this runtime yet.

use std::sync::Arc;

use serde_json::{Map, Value as Json};
use sts_core::mode::Mode;
use sts_core::realm;
use sts_core::settings::Settings;
use sts_directory::EntryExt;
use sts_policy::kinds::attributes::{AttributePolicy, Definition, Subject};
use sts_policy::kinds::authn::AuthnPolicy;
use sts_policy::ports::{
    ApplicationRegister, Container, GroupReference, OfferedRow, PeopleNaming,
    PolicyDirectory, PolicyEntry, PolicyEnvironment, Ports, RealmFacts,
    RegistrationRows, WriteOutcome,
};
use sts_registers::port::Settings as _;

use crate::admin_api::{groups_of_user, LiveDir, RegSettings};
use crate::family_gate::attributes_of;

type Object = Map<String, Json>;

/// The ports of one realm, which is the ambient one.
struct Reads {
    dir: Arc<LiveDir>,
    settings: Arc<Settings>,
    mode: Arc<Mode>,
}

// The containers this module reads.
fn ou_of(container: Container) -> Option<&'static str> {
    match container {
        Container::Attributes => Some("attributePolicies"),
        Container::Authn => Some("authnPolicies"),
        Container::AttributeDefinitions => Some("attributeDefinitions"),
        Container::Password => Some("passwordPolicies"),
        _ => None,
    }
}

impl Reads {
    fn references(
        &self,
        dns: &[String],
        attribute: &str,
    ) -> Vec<GroupReference> {
        self.dir.with(|t| {
            let Some(r) = LiveDir::realm_index(t, &realm::current_id()) else {
                return Vec::new();
            };
            dns.iter()
                .filter_map(|dn| {
                    let e = t.get(r, dn)?;
                    let of = |a: &str| e.first(a).unwrap_or("").to_string();
                    Some(GroupReference {
                        cn: of("cn"),
                        dn: e.dn.clone(),
                        value: of(&attribute.to_lowercase()),
                    })
                })
                .collect()
        })
    }
}

impl PolicyDirectory for Reads {
    fn installed(&self, container: Container) -> bool {
        ou_of(container).is_some()
    }
    fn entries(
        &self,
        realm: &str,
        container: Container,
    ) -> Option<Vec<PolicyEntry>> {
        let (_, rows) = self.dir.container(realm, ou_of(container)?)?;
        Some(
            rows.iter()
                .map(|e| PolicyEntry {
                    name: e.first("cn").map(str::to_string).unwrap_or_else(
                        || sts_directory::Directory::username_of_dn(&e.dn),
                    ),
                    dn: e.dn.clone(),
                    attributes: attributes_of(e),
                })
                .collect(),
        )
    }
    fn write(
        &self,
        _: &str,
        _: Container,
        _: &str,
        _: &Object,
    ) -> WriteOutcome {
        WriteOutcome::Full
    }
    fn delete(&self, _: &str, _: Container, _: &str) -> bool {
        false
    }
    fn person_group_references(
        &self,
        realm: &str,
        person: &str,
        attribute: &str,
    ) -> Option<Vec<GroupReference>> {
        let found = self.dir.with(|t| {
            Some(groups_of_user(t, LiveDir::realm_index(t, realm)?, person))
        })?;
        let dns: Vec<String> = found["groups"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|g| g["dn"].as_str().map(str::to_string))
            .collect();
        Some(self.references(&dns, attribute))
    }
    fn groups_naming_policy(
        &self,
        _: &str,
        _: &str,
        _: &str,
    ) -> Option<Vec<String>> {
        None
    }
    fn group_references(
        &self,
        realm: &str,
        groups: &[String],
        attribute: &str,
    ) -> Option<Vec<GroupReference>> {
        let dns: Vec<String> = self.dir.with(|t| {
            let r = LiveDir::realm_index(t, realm)?;
            let tree = crate::admin_api::groups::Groups { tree: t, r };
            Some(
                groups
                    .iter()
                    .map(|g| {
                        if g.contains('=') {
                            g.clone()
                        } else {
                            tree.group_dn_for(g)
                        }
                    })
                    .collect(),
            )
        })?;
        Some(self.references(&dns, attribute))
    }
    fn people_naming_policy(
        &self,
        _: &str,
        _: &str,
        _: &str,
    ) -> Option<PeopleNaming> {
        None
    }
    fn known_name(&self, _: &str, name: &str) -> String {
        name.to_string()
    }
    fn holders(&self, _: &str, _: &str) -> u64 {
        0
    }
}

// No application names an attribute policy.
impl ApplicationRegister for Reads {
    fn by_client_id(&self, _: &str, _: &str) -> Option<Object> {
        None
    }
    fn by_identifier(&self, _: &str, _: &str) -> Option<Object> {
        None
    }
    fn naming_policy(&self, _: &str, _: &str, _: &str) -> Vec<String> {
        Vec::new()
    }
}

// The attribute kind asks three of these; the others are the other kinds'
// questions and are answered with nothing.
impl PolicyEnvironment for Reads {
    fn setting(&self, _: &str, key: &str) -> Json {
        RegSettings(self.settings.clone()).value(key)
    }
    fn verifies_credentials(&self, _: &str) -> bool {
        self.mode.predicate("verifiesCredentials").unwrap_or(true)
    }
    fn recovers_weaker_than_passkeys(&self, _: &str) -> bool {
        false
    }
    fn creates_incomplete_people(&self, _: &str) -> bool {
        self.mode
            .predicate("createsIncompletePeople")
            .unwrap_or(false)
    }
    fn mail_available(&self, _: &str) -> bool {
        false
    }
    fn realm(&self, realm: &str) -> RealmFacts {
        RealmFacts {
            id: realm.to_string(),
            ..RealmFacts::default()
        }
    }
    fn authn_vocabularies(&self) -> (Vec<String>, Vec<String>) {
        (Vec::new(), Vec::new())
    }
    fn destination_count(&self, _: &str) -> i64 {
        -1
    }
    fn service_account_reference(&self, _: &str, _: &str) -> String {
        String::new()
    }
    fn service_accounts_naming(&self, _: &str, _: &str) -> Vec<String> {
        Vec::new()
    }
    fn is_service_account(&self, _: &str, _: &Object) -> bool {
        false
    }
    fn offers_post_quantum(&self, _: &str, _: &RegistrationRows) -> bool {
        false
    }
    fn canonical_locale(&self, tag: &str) -> String {
        tag.to_string()
    }
    fn offered_attributes(&self, _: &str) -> Result<Vec<OfferedRow>, String> {
        Err("the person editor's rows are not in this runtime".to_string())
    }
    fn passkey_clients_act(
        &self,
        _: &str,
        _: &str,
        _: &Object,
    ) -> sts_policy::Answer {
        sts_policy::Answer::of(Json::Null)
    }
}

/// The named authentication policies in the ambient realm
/// (`common/authn_policy.ts`).
pub struct SignInPolicies(Reads);

impl SignInPolicies {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn new(
        dir: Arc<LiveDir>,
        settings: Arc<Settings>,
        mode: Arc<Mode>,
    ) -> SignInPolicies {
        SignInPolicies(Reads {
            dir,
            settings,
            mode,
        })
    }

    /// `mechanismsFor(fields, person)`: the policy that applies, with its
    /// `mechanisms` and `secondFactors`.
    #[tracing::instrument(level = "debug", skip(self, fields))]
    pub fn mechanisms_for(
        &self,
        fields: Option<&Object>,
        person: &str,
    ) -> Json {
        AuthnPolicy::new(Ports {
            directory: &self.0,
            applications: &self.0,
            env: &self.0,
        })
        .mechanisms_for(&realm::current_id(), fields, person)
    }
}

/// The attribute policy in the ambient realm.
pub struct PersonAttributes(Reads);

impl PersonAttributes {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn new(
        dir: Arc<LiveDir>,
        settings: Arc<Settings>,
        mode: Arc<Mode>,
    ) -> PersonAttributes {
        PersonAttributes(Reads {
            dir,
            settings,
            mode,
        })
    }

    fn kind(&self) -> AttributePolicy<'_> {
        AttributePolicy::new(Ports {
            directory: &self.0,
            applications: &self.0,
            env: &self.0,
        })
    }

    /// `passwordPolicy.profileFor(name)`: the password rules of a person.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn password_profile(&self, name: &str) -> Json {
        let kind = sts_policy::kinds::password::PasswordPolicy::new(Ports {
            directory: &self.0,
            applications: &self.0,
            env: &self.0,
        });
        kind.profile_for(&realm::current_id(), name, "")
    }

    /// `definitions()`: the realm's custom attributes.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn definitions(&self) -> Vec<Definition> {
        self.kind().definitions(&realm::current_id())
    }

    /// `required()`, where the realm enforces it.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn required(&self) -> Option<Vec<String>> {
        let (kind, id) = (self.kind(), realm::current_id());
        kind.enforced(&id).then(|| kind.required(&id, None))
    }

    /// `createRefusal()`: the sentence, where a new person is incomplete.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn create_refusal(&self, uid: &str, given: &Object) -> Option<String> {
        said(&self.kind().create_refusal(
            &realm::current_id(),
            given,
            Some(&subject(uid, given)),
        ))
    }

    /// `editRefusal()`: the sentence, where an edit takes away what a
    /// person must have.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn edit_refusal(
        &self,
        uid: &str,
        before: &Object,
        after: &Object,
    ) -> Option<String> {
        let mut whole = before.clone();
        whole.extend(after.clone());
        said(&self.kind().edit_refusal(
            &realm::current_id(),
            before,
            after,
            Some(&subject(uid, &whole)),
        ))
    }

    /// `personEditor.checkCreateValues()`: the values as they are stored, or
    /// why one is not a value of the attribute.
    #[tracing::instrument(level = "debug", skip(self, values))]
    pub fn check_values(
        &self,
        name: &str,
        values: &[String],
    ) -> Result<Vec<String>, String> {
        use sts_registers::persona::{check_create_values, EditableRow};
        let custom: Vec<EditableRow> = self
            .definitions()
            .iter()
            .map(|d| EditableRow::custom(&d.name, &d.syntax, d.multi))
            .collect();
        let Some(checked) = check_create_values(name, values, &custom) else {
            return Err(format!("{name} is not an attribute of this realm."));
        };
        match checked["error"].as_str() {
            Some(why) => Err(why.to_string()),
            None => Ok(checked["values"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()),
        }
    }
}

fn subject(uid: &str, attributes: &Object) -> Subject {
    Subject {
        uid: Some(uid.to_string()),
        attributes: Some(attributes.clone()),
        groups: Vec::new(),
    }
}

fn said(refusal: &Json) -> Option<String> {
    refusal["message"].as_str().map(str::to_string)
}
