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
use sts_directory::{Directory, Entry, EntryExt, Field};
use sts_policy::kinds::attributes::{AttributePolicy, Definition, Subject};
use sts_policy::kinds::authn::AuthnPolicy;
use sts_policy::kinds::locale::LocalePolicy;
use sts_policy::kinds::passkey::PasskeyPolicy;
use sts_policy::kinds::password::PasswordPolicy;
use sts_policy::kinds::post_login::PostLoginPolicy;
use sts_policy::kinds::service_account::ServiceAccountPolicy;
use sts_policy::ports::{
    ApplicationRegister, Container, GroupReference, OfferedRow, PeopleNaming,
    PolicyDirectory, PolicyEntry, PolicyEnvironment, Ports, RealmFacts,
    RegistrationRows, WriteOutcome,
};
use sts_registers::persona::EditableRow;
use sts_registers::port::Settings as _;

use crate::admin_api::{groups_of_user, LiveDir, RegSettings};
use crate::family_gate::attributes_of;

type Object = Map<String, Json>;

/// The attributes an application names a policy in.
const APPLICATION_POLICIES: [&str; 5] = [
    "appAuthnPolicy",
    "appLocalePolicy",
    "appPasskeyPolicy",
    "appPasswordPolicy",
    "appPostLoginPolicy",
];

/// Where a policy is read: the registers' directory, or the tree a write
/// to it is being made in, whose lock the writer holds.
#[derive(Clone, Copy)]
enum Source<'a> {
    Live(&'a LiveDir),
    Within(&'a Directory),
}

/// What the policies' kinds read, for one question.
pub(crate) struct PolicyReads<'a> {
    source: Source<'a>,
    settings: &'a Arc<Settings>,
    mode: &'a Arc<Mode>,
}

// The containers this module reads.
fn ou_of(container: Container) -> &'static str {
    match container {
        Container::Attributes => "attributePolicies",
        Container::Authn => "authnPolicies",
        Container::AttributeDefinitions => "attributeDefinitions",
        Container::Password => "passwordPolicies",
        Container::Locale => "localePolicies",
        Container::Passkey => "passkeyPolicies",
        Container::PostLogin => "postLoginPolicies",
        Container::ServiceAccount => "serviceAccountPolicies",
    }
}

impl<'a> PolicyReads<'a> {
    /// Over the tree a write is being made in.
    // A hot path (made at every person written), so it carries no span.
    pub(crate) fn within(
        tree: &'a Directory,
        settings: &'a Arc<Settings>,
        mode: &'a Arc<Mode>,
    ) -> PolicyReads<'a> {
        PolicyReads {
            source: Source::Within(tree),
            settings,
            mode,
        }
    }

    fn with<R>(&self, read: impl FnOnce(&Directory) -> R) -> R {
        match self.source {
            Source::Live(dir) => dir.with(read),
            Source::Within(tree) => read(tree),
        }
    }

    // A hot path (asked for every person written): no span.
    pub(crate) fn ports(&self) -> Ports<'_> {
        Ports {
            directory: self,
            applications: self,
            env: self,
        }
    }

    /// The service-account policy's kind.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn service_accounts(&self) -> ServiceAccountPolicy<'_> {
        ServiceAccountPolicy::new(self.ports())
    }

    /// `definitions()`: the realm's custom attributes.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn definitions(&self, realm: &str) -> Vec<Definition> {
        AttributePolicy::new(self.ports()).definitions(realm)
    }

    /// The policies of a kind an application may name, in the order its
    /// register lists them.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn names_of(&self, kind: &str, realm: &str) -> Vec<String> {
        let listed = match kind {
            "authn" => {
                let named = AuthnPolicy::new(self.ports()).named(realm);
                return named.into_iter().map(|p| p.name).collect();
            }
            "passkey" => PasskeyPolicy::new(self.ports()).list(realm),
            "locale" => LocalePolicy::new(self.ports()).list(realm),
            "password" => PasswordPolicy::new(self.ports()).list(realm),
            "post_login" => PostLoginPolicy::new(self.ports()).list(realm),
            _ => Vec::new(),
        };
        let names = listed.iter().filter_map(|one| one["name"].as_str());
        names.map(str::to_lowercase).collect()
    }

    /// `requiresOwner(profileForReference(reference, holder))`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn requires_owner(
        &self,
        realm: &str,
        reference: &str,
        holder: &str,
    ) -> bool {
        let named = Json::from(reference);
        let kind = self.service_accounts();
        kind.profile_for_reference(realm, &named, holder)["requireOwner"]
            == true
    }

    /// `localePolicy.populationFor(application, person)`: the language a new
    /// person's entry is given, or "".
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn population_language(
        &self,
        realm: &str,
        application: &str,
        person: &str,
    ) -> String {
        let kind = LocalePolicy::new(self.ports());
        let profile = kind.for_application(realm, application, person);
        if profile["populatePreferredLanguage"] == true {
            sts_policy::js::text(&profile["defaultLocale"])
        } else {
            String::new()
        }
    }

    /// What of the editor's rows is the realm's: its own attributes, and the
    /// policies a person may name, as there are now.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn editable_rows(&self, realm: &str) -> Vec<EditableRow> {
        let mut rows = self.with(|t| {
            LiveDir::realm_index(t, realm)
                .map(|r| EditableRow::of_realm(t, r))
                .unwrap_or_default()
        });
        let kinds = [
            (
                "stsServiceAccountPolicy",
                self.service_accounts().list(realm),
            ),
            (
                "stsAttributePolicy",
                AttributePolicy::new(self.ports()).list(realm),
            ),
        ];
        for (name, held) in kinds {
            let mut choices = vec!["default".to_string()];
            for one in &held {
                let named = one["name"].as_str().unwrap_or("");
                let named = named.trim().to_lowercase();
                if !named.is_empty() && !choices.contains(&named) {
                    choices.push(named);
                }
            }
            rows.push(EditableRow::reference(name, choices));
        }
        rows
    }

    /// `createRefusal()`: the sentence and the attributes that are missing,
    /// where a new person is incomplete.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn create_refusal(
        &self,
        realm: &str,
        uid: &str,
        given: &Object,
    ) -> Option<(String, Vec<String>)> {
        let kind = AttributePolicy::new(self.ports());
        let about = subject(uid, given);
        let refusal = kind.create_refusal(realm, given, Some(&about));
        said(&refusal).map(|why| (why, named(&refusal["missing"])))
    }

    /// `editRefusal()`: the sentence and the attributes, where an edit takes
    /// away what a person must have. `after` is the whole entry as it would
    /// stand.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn edit_refusal(
        &self,
        realm: &str,
        uid: &str,
        before: &Object,
        after: &Object,
    ) -> Option<(String, Vec<String>)> {
        let kind = AttributePolicy::new(self.ports());
        let about = subject(uid, after);
        let refusal = kind.edit_refusal(realm, before, after, Some(&about));
        said(&refusal).map(|why| (why, named(&refusal["removed"])))
    }

    // The policy references of the application filed under a value.
    fn application(
        &self,
        realm: &str,
        field: Field,
        value: &str,
    ) -> Option<Object> {
        self.with(|t| {
            let r = LiveDir::realm_index(t, realm)?;
            let held = t.realms().get(r)?;
            let under =
                format!(",ou=applications,{}", held.base).to_lowercase();
            let filed = held.entries.holding(field, value);
            let (_, e) =
                filed.into_iter().find(|(key, _)| key.ends_with(&under))?;
            let named = APPLICATION_POLICIES.iter().filter_map(|name| {
                let held = e.first(&name.to_lowercase())?;
                Some((name.to_string(), Json::from(held)))
            });
            Some(named.collect())
        })
    }

    fn references(
        &self,
        dns: &[String],
        attribute: &str,
    ) -> Vec<GroupReference> {
        self.with(|t| {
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

impl PolicyDirectory for PolicyReads<'_> {
    fn installed(&self, _: Container) -> bool {
        true
    }
    fn entries(
        &self,
        realm: &str,
        container: Container,
    ) -> Option<Vec<PolicyEntry>> {
        let ou = ou_of(container);
        let one = |e: &Entry| PolicyEntry {
            name: e.first("cn").map_or_else(
                || Directory::username_of_dn(&e.dn),
                str::to_string,
            ),
            dn: e.dn.clone(),
            attributes: attributes_of(e),
        };
        match self.source {
            Source::Live(dir) => {
                let (_, rows) = dir.container(realm, ou)?;
                Some(rows.iter().map(one).collect())
            }
            Source::Within(tree) => {
                let r = LiveDir::realm_index(tree, realm)?;
                Some(tree.in_container(r, ou).into_iter().map(one).collect())
            }
        }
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
        let found = self.with(|t| {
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
        let dns: Vec<String> = self.with(|t| {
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

// An application by its own entry, whose `app…Policy` attributes the kinds
// ask for by their names in the model.
impl ApplicationRegister for PolicyReads<'_> {
    fn by_client_id(&self, realm: &str, id: &str) -> Option<Object> {
        self.application(realm, Field::ClientId, id)
    }
    fn by_identifier(&self, realm: &str, id: &str) -> Option<Object> {
        self.application(realm, Field::Application, id)
    }
    fn naming_policy(&self, _: &str, _: &str, _: &str) -> Vec<String> {
        Vec::new()
    }
}

// What the policies read here ask; the others are questions of the kinds
// that are not, and are answered with nothing.
impl PolicyEnvironment for PolicyReads<'_> {
    fn setting(&self, _: &str, key: &str) -> Json {
        RegSettings((*self.settings).clone()).value(key)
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
    fn service_account_reference(&self, realm: &str, who: &str) -> String {
        self.with(|t| {
            LiveDir::realm_index(t, realm)
                .and_then(|r| t.locate(r, who))
                .filter(|e| Directory::is_service_account(&e.attributes))
                .and_then(|e| e.first("stsserviceaccountpolicy"))
                .map(|v| v.trim().to_lowercase())
                .unwrap_or_default()
        })
    }
    fn service_accounts_naming(&self, _: &str, _: &str) -> Vec<String> {
        Vec::new()
    }
    fn is_service_account(&self, _: &str, attributes: &Object) -> bool {
        sts_policy::js::values_of(attributes, "stsServiceAccount")
            .first()
            .is_some_and(|v| v.eq_ignore_ascii_case("true"))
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
pub struct SignInPolicies(PersonAttributes);

impl SignInPolicies {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn new(
        dir: Arc<LiveDir>,
        settings: Arc<Settings>,
        mode: Arc<Mode>,
    ) -> SignInPolicies {
        SignInPolicies(PersonAttributes::new(dir, settings, mode))
    }

    /// The policy itself, over the realm's entries as they are now.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn with<T>(&self, f: impl FnOnce(&AuthnPolicy<'_>) -> T) -> T {
        f(&AuthnPolicy::new(self.0.reads().ports()))
    }

    /// The passkey policy, read the same way.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn with_passkeys<T>(
        &self,
        f: impl FnOnce(&PasskeyPolicy<'_>) -> T,
    ) -> T {
        f(&PasskeyPolicy::new(self.0.reads().ports()))
    }

    /// `mechanismsFor(fields, person)`: the policy that applies, with its
    /// `mechanisms` and `secondFactors`.
    #[tracing::instrument(level = "debug", skip(self, fields))]
    pub fn mechanisms_for(
        &self,
        fields: Option<&Object>,
        person: &str,
    ) -> Json {
        AuthnPolicy::new(self.0.reads().ports()).mechanisms_for(
            &realm::current_id(),
            fields,
            person,
        )
    }
}

/// The attribute policy in the ambient realm.
pub struct PersonAttributes {
    dir: Arc<LiveDir>,
    settings: Arc<Settings>,
    mode: Arc<Mode>,
}

impl PersonAttributes {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn new(
        dir: Arc<LiveDir>,
        settings: Arc<Settings>,
        mode: Arc<Mode>,
    ) -> PersonAttributes {
        PersonAttributes {
            dir,
            settings,
            mode,
        }
    }

    /// What the kinds read, for one question.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn reads(&self) -> PolicyReads<'_> {
        PolicyReads {
            source: Source::Live(&self.dir),
            settings: &self.settings,
            mode: &self.mode,
        }
    }

    /// `localePolicy.defaultLocaleFor()`: the language of who asked for
    /// none, English where the policy says nothing.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn default_locale_for(
        &self,
        application: &str,
        person: &str,
    ) -> String {
        let reads = self.reads();
        let kind = LocalePolicy::new(reads.ports());
        let profile =
            kind.for_application(&realm::current_id(), application, person);
        match sts_policy::js::text(&profile["defaultLocale"]) {
            none if none.is_empty() => "en".to_string(),
            tag => tag,
        }
    }

    /// `passwordPolicy.profileFor(name)`: the password rules of a person.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn password_profile(&self, name: &str) -> Json {
        let reads = self.reads();
        let kind =
            sts_policy::kinds::password::PasswordPolicy::new(reads.ports());
        kind.profile_for(&realm::current_id(), name, "")
    }

    /// `definitions()`: the realm's custom attributes.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn definitions(&self) -> Vec<Definition> {
        self.reads().definitions(&realm::current_id())
    }

    /// `required()`, where the realm enforces it.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn required(&self) -> Option<Vec<String>> {
        let reads = self.reads();
        let kind = AttributePolicy::new(reads.ports());
        let id = realm::current_id();
        kind.enforced(&id).then(|| kind.required(&id, None))
    }

    /// `required(subject)`: what the policy asks of the person whose entry
    /// this is, whether the realm enforces it or not.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn required_of(&self, whole: &Object) -> Vec<String> {
        let reads = self.reads();
        let kind = AttributePolicy::new(reads.ports());
        let uid = whole.get("uid").and_then(|v| v[0].as_str());
        let about = subject(uid.unwrap_or_default(), whole);
        kind.required(&realm::current_id(), Some(&about))
    }

    /// `createRefusal()`: the sentence, where a new person is incomplete.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn create_refusal(&self, uid: &str, given: &Object) -> Option<String> {
        self.reads()
            .create_refusal(&realm::current_id(), uid, given)
            .map(|(why, _)| why)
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
        // The rows of the edit alone, as the kind reads them; the subject
        // is the whole entry.
        let reads = self.reads();
        let kind = AttributePolicy::new(reads.ports());
        let about = subject(uid, &whole);
        let id = realm::current_id();
        said(&kind.edit_refusal(&id, before, after, Some(&about)))
    }

    /// `editRefusal()` of one attribute, where `whole` is the entry as the
    /// edit leaves it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn edit_refusal_of(
        &self,
        before: &Object,
        after: &Object,
        whole: &Object,
    ) -> Option<String> {
        let reads = self.reads();
        let kind = AttributePolicy::new(reads.ports());
        let uid = whole.get("uid").and_then(|v| v[0].as_str());
        let uid = uid.unwrap_or_default();
        let about = subject(uid, whole);
        let id = realm::current_id();
        said(&kind.edit_refusal(&id, before, after, Some(&about)))
    }

    /// Whether a person may be given a value of it here
    /// (`checkCreateValues()` knows the name).
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn is_askable(&self, name: &str) -> bool {
        let custom = self.reads().editable_rows(&realm::current_id());
        let one = ["x".to_string()];
        sts_registers::persona::check_create_values(name, &one, &custom)
            .is_some()
    }

    /// What a form calls an attribute: the editor's label, a realm's own
    /// attribute's, or its name.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn label_of(&self, name: &str) -> String {
        if let Some(label) = sts_registers::persona::label_of(name) {
            return label.to_string();
        }
        let own = self.definitions().into_iter();
        own.filter(|d| d.name.eq_ignore_ascii_case(name))
            .map(|d| d.label)
            .find(|label| !label.is_empty())
            .unwrap_or_else(|| name.to_string())
    }

    /// `personEditor.checkCreateValues()`: the values as they are stored, or
    /// why one is not a value of the attribute.
    #[tracing::instrument(level = "debug", skip(self, values))]
    pub fn check_values(
        &self,
        name: &str,
        values: &[String],
    ) -> Result<Vec<String>, String> {
        use sts_registers::persona::check_create_values;
        let custom = self.reads().editable_rows(&realm::current_id());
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

fn named(names: &Json) -> Vec<String> {
    let names = names.as_array().into_iter().flatten();
    names.filter_map(Json::as_str).map(str::to_string).collect()
}

fn said(refusal: &Json) -> Option<String> {
    refusal["message"].as_str().map(str::to_string)
}
