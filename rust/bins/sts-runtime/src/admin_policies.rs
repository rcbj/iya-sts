// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! DIRECTORY > POLICIES (`admin_views.ts`'s `policiesViewAsync()` and
//! `admin_actions.ts`'s `policiesAction()`, #444): what `GET
//! /admin-api/policies` shows and its operations change, over `sts-policy`'s
//! kinds and the registers' directory.
//!
//! **NOT HERE YET**: the clients a passkey ceremony failed for
//! (`common/passkey_clients.ts`, #1112). Nothing in this runtime learns one,
//! so the register is shown empty and its two acts are not registered.

use std::sync::Arc;

use serde_json::{json, Map, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::mode::Mode;
use sts_core::realm::{self, RealmRegistry};
use sts_core::settings::Settings;
use sts_credentials::webauthn::policy::{Rows, WebauthnPolicy};
use sts_directory::entries::Field;
use sts_directory::model::DirectoryModel;
use sts_directory::{Directory, Entry, EntryExt};
use sts_ldap::service_dn::{escape_dn_value, is_under, normalize_dn};
use sts_mgmt_api::families::Asked;
use sts_mgmt_api::paging::{Options, Paging};
use sts_policy::describe::{describe, fill, is_unasked, NOT_ASKED};
use sts_policy::kinds::attributes::{AttributePolicy, REFERENCE};
use sts_policy::kinds::passkey::PasskeyPolicy;
use sts_policy::kinds::post_login::PostLoginPolicy;
use sts_policy::ports::{
    Container, GroupReference, OfferedRow, PeopleNaming, PolicyDirectory,
    PolicyEntry, PolicyEnvironment, Ports, RealmFacts, RegistrationRows,
    WriteOutcome,
};
use sts_policy::registry::{self, PolicyKind, Verb, MESSAGES};
use sts_policy::{view, Answer};
use sts_registers::applications::ApplicationRegistry;
use sts_registers::js;
use sts_registers::outcome::Outcome;
use sts_registers::port::Settings as _;

use super::views::text_of;
use super::{groups_of_user, LiveDir, RegSettings};
use crate::family_gate::attributes_of;
use crate::family_policy::PolicyReads;

type Object = Map<String, Json>;

/// `mfa_mechanisms.IDS`: the second factors a named authentication policy
/// may list.
const SECOND_FACTORS: [&str; 9] = [
    "password",
    "securityKey",
    "totp",
    "hotp",
    "yubico-otp",
    "recoveryCode",
    "emailCode",
    "emailLink",
    "wallet",
];
/// The most people one answer names as holding a policy.
const MOST_HOLDERS: usize = 50;
/// How many people are counted before the directory is let go.
const COUNTED_AT_ONCE: usize = 500;
/// `passkey_clients.ts`'s bound, page size and longest window.
const MOST_CLIENTS: u64 = 500;
const CLIENTS_PER: u64 = 25;
const CLIENT_WINDOW_HOURS: f64 = 168.0;

/// The policies' page and its operations, over the registers.
pub struct ConsolePolicies {
    pub mail: Arc<sts_mail::channel::Mail>,
    pub dir: Arc<LiveDir>,
    pub apps: Arc<ApplicationRegistry>,
    pub settings: Arc<Settings>,
    pub mode: Arc<Mode>,
    pub registry: Arc<RealmRegistry>,
    pub audit: Arc<sts_audit::AuditLog>,
    pub webauthn: Arc<WebauthnPolicy>,
    pub catalogs: Arc<sts_http::i18n::Catalogs>,
    /// Who is asked for what after signing in.
    pub post_login: Arc<sts_authn_api::post_login::PostLoginRegister>,
}

/// A container's `ou`, and the origin an entry written there carries.
fn place_of(container: Container) -> (&'static str, &'static str) {
    match container {
        Container::Password => ("passwordPolicies", "password policy"),
        Container::Authn => ("authnPolicies", "authentication policy"),
        Container::ServiceAccount => {
            ("serviceAccountPolicies", "service-account policy")
        }
        Container::Passkey => ("passkeyPolicies", "passkey policy"),
        Container::Locale => ("localePolicies", "locale policy"),
        Container::Attributes => ("attributePolicies", "attribute policy"),
        Container::AttributeDefinitions => {
            ("attributeDefinitions", "custom attribute")
        }
        Container::PostLogin => {
            ("postLoginPolicies", "post-login activity policy")
        }
    }
}

fn values_of(value: &Json) -> Vec<String> {
    match value {
        Json::Array(list) => list.iter().flat_map(values_of).collect(),
        Json::Null => Vec::new(),
        one => vec![sts_policy::js::text(one)],
    }
}

fn username_of(entry: &Entry) -> String {
    let named = entry.first("uid").map(str::to_string);
    named.unwrap_or_else(|| Directory::username_of_dn(&entry.dn))
}

fn is_service_account(entry: &Entry) -> bool {
    entry
        .first("stsserviceaccount")
        .is_some_and(|v| v.eq_ignore_ascii_case("true"))
}

impl ConsolePolicies {
    fn ports(&self) -> Ports<'_> {
        Ports {
            directory: self,
            applications: self.apps.as_ref(),
            env: self,
        }
    }

    /// The entries whose `attribute` names a policy: the ones the index
    /// files under the pair.
    fn naming<R>(
        &self,
        realm: &str,
        (attribute, name): (&str, &str),
        read: impl Fn(&Directory, usize, &Entry) -> Option<R>,
    ) -> Vec<R> {
        let wanted = Directory::policy_reference_key(attribute, name);
        self.dir.with(|t| {
            let Some(r) = LiveDir::realm_index(t, realm) else {
                return Vec::new();
            };
            t.realms()[r]
                .entries
                .holding(Field::PolicyReference, &wanted)
                .into_iter()
                .filter_map(|(_, entry)| read(t, r, entry))
                .collect()
        })
    }

    // `auditPolicyDirectory()`.
    fn audited(&self, action: &str, entry: &Entry) {
        let mut names: Vec<&str> =
            entry.attributes.keys().map(String::as_str).collect();
        names.sort_unstable();
        let done = if action == "entry.create" {
            "Created"
        } else {
            "Changed"
        };
        self.audit.audit(&json!({
            "action": action, "actor": "", "protocol": "LDAP",
            "detail": format!(
                "{done} {} with {}.", entry.dn, names.join(", ")),
        }));
    }

    /// `newPolicyJson(query)`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new_form(&self, asked: &Asked<'_>) -> Json {
        let wanted = text_of(asked.query, "kind");
        view::new_form(self.ports(), &realm::current_id(), &wanted)
    }

    /// `policiesViewAsync(query)`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn view(&self, asked: &Asked<'_>) -> Json {
        let realm_id = realm::current_id();
        let (mut out, rows) = view::policies(
            self.ports(),
            &realm_id,
            view::Asked {
                mode: self.mode.current().to_string(),
                missing: (text_of(asked.query, "missing") == "count")
                    .then(|| self.people_missing(&realm_id)),
                clients: self.no_clients(asked),
            },
        );
        let paging = Paging::of(asked.query, rows.len(), Options::default());
        out["profiles"] = json!(paging.slice(&rows));
        out["paging"] = paging.to_json();
        out
    }

    /// `peopleMissing()`: how many of the realm's people hold no value of an
    /// attribute their own profile requires.
    ///
    /// A WALK OVER THE REALM'S PEOPLE, made only for somebody who asks for
    /// the count by name. The directory is had for some of them at a time,
    /// so nobody's write waits for the whole of it.
    #[tracing::instrument(level = "debug", skip(self))]
    fn people_missing(&self, realm: &str) -> Option<usize> {
        let policy = AttributePolicy::new(self.ports());
        let named = |name: &str| {
            let ports = self.ports().directory;
            let held = ports.groups_naming_policy(realm, REFERENCE, name);
            held.is_some_and(|groups| !groups.is_empty())
        };
        let mut judge = policy.judge(realm, named);
        let people: Vec<String> = self.dir.with(|t| {
            let r = LiveDir::realm_index(t, realm)?;
            let all = t.realms()[r].entries.values();
            let people = all.filter(|e| t.is_person_dn(r, &e.dn));
            Some(people.map(|e| e.dn.clone()).collect())
        })?;
        let mut count = 0;
        for some in people.chunks(COUNTED_AT_ONCE) {
            count += self.dir.with(|t| {
                let r = LiveDir::realm_index(t, realm)?;
                let reads = PolicyReads::within(t, &self.settings, &self.mode);
                let policy = AttributePolicy::new(reads.ports());
                let lacking = some.iter().filter_map(|dn| t.get(r, dn));
                let lacking = lacking.filter(|e| {
                    let wanted = policy.judged(
                        realm,
                        &mut judge,
                        &Directory::person_name_of(e),
                        e.first(&REFERENCE.to_lowercase()).unwrap_or(""),
                    );
                    let holds = |name: &String| {
                        e.values(name).iter().any(|v| !v.trim().is_empty())
                    };
                    !wanted.iter().all(holds)
                });
                Some(lacking.count())
            })?;
        }
        Some(count)
    }

    /// `passkey_clients.view(query)` over a register with nothing in it.
    fn no_clients(&self, asked: &Asked<'_>) -> Json {
        let setting = |key: &str| RegSettings(self.settings.clone()).value(key);
        let at_least_one =
            |key: &str| setting(key).as_f64().filter(|n| *n >= 1.0);
        let threshold = at_least_one("webauthn.clientLearningFailures")
            .map_or(3, |n| n.floor().min(20.0) as i64);
        let hours = at_least_one("webauthn.clientLearningWindowHours")
            .unwrap_or(CLIENT_WINDOW_HOURS);
        let per = text_of(asked.query, "clientsPer")
            .parse::<u64>()
            .ok()
            .filter(|n| *n >= 1)
            .map_or(CLIENTS_PER, |n| n.min(200));
        json!({
            "learning": setting("webauthn.clientLearning") == json!(true),
            "threshold": threshold, "windowHours": hours.round() as i64,
            "bound": MOST_CLIENTS, "learnedCount": 0, "rows": [],
            "paging": { "page": 1, "per": per, "pages": 1, "total": 0 },
            "actions": { "clear": "clear-passkey-client",
                         "clearAll": "clear-passkey-clients" } })
    }

    /// The `passkeyPolicies` of an application's page (#609, #1235), of its
    /// view (`applicationPasskeyPolicies(row)`): the policy it names, and
    /// the one a sign-in for it gets before anybody is known.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn passkeys_of_application(&self, row: &Json) -> Json {
        let named = match &row["fields"]["appPasskeyPolicy"] {
            Json::Array(all) => all.first().cloned().unwrap_or_default(),
            one => one.clone(),
        };
        let named = json!(js::or_empty(Some(&named)));
        let mut out = PasskeyPolicy::new(self.ports())
            .for_application(&realm::current_id(), &named);
        out["link"] = json!(match out["applies"].as_str() {
            None | Some("default") => "/admin/policies#passkey".to_string(),
            Some(name) => format!("/admin/policies#passkey-profile-{name}"),
        });
        out
    }

    /// `policiesAction(body, { via: 'api', actor })`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn act(&self, body: &Json, actor: &str) -> Outcome {
        let empty = Object::new();
        let given = body.as_object().unwrap_or(&empty);
        let action = js::or_empty(given.get("action"));
        let Some((kind, verb)) = registry::for_action(&action) else {
            return refused(registry::unknown_action(&action));
        };
        // A name that is there and says nothing would overwrite `default`.
        let named = given.get("profile");
        let creating = given.get("newProfile") == Some(&json!(true))
            || js::or_empty(given.get("newProfile")) == "1";
        let blank = named.is_some_and(|name| {
            js::trim(&sts_policy::js::text(name)).is_empty() || name.is_null()
        });
        if verb == Verb::Save && (blank || (creating && named.is_none())) {
            return Outcome::marked(
                codes::STS_ADMIN_0549,
                json!({ "ok": false, "errors": ["A name is required."] }),
            );
        }
        let realm_id = realm::current_id();
        let name = js::or_empty(named);
        let name = match js::trim(&name) {
            "" => "default",
            name => name,
        };
        let before = match verb {
            Verb::Act => Json::Null,
            _ => view::read(self.ports(), &realm_id, kind.id, name),
        };
        let done = registry::answer(self.ports(), &realm_id, &action, given);
        if done.is_refusal() {
            return refused(done);
        }
        let done = done.value;
        match verb {
            Verb::Act => self.acted(kind, &action, given, actor, done),
            Verb::Save => self.saved(kind, actor, &before, &done),
            Verb::Reset => self.put_back(kind, actor, &before, &done),
        }
    }

    fn acted(
        &self,
        kind: &PolicyKind,
        action: &str,
        given: &Object,
        actor: &str,
        done: Json,
    ) -> Outcome {
        let name = [given.get("name"), given.get("client")]
            .map(js::or_empty)
            .into_iter()
            .find(|one| !one.is_empty())
            .unwrap_or_default();
        let target = [done.get("dn"), done["definition"].get("dn")]
            .map(js::or_empty)
            .into_iter()
            .find(|one| !one.is_empty())
            .unwrap_or_default();
        let row = kind.extra_actions.iter().find(|one| one.action == action);
        self.audit.audit(&json!({
            "action": row.map_or("", |one| one.audit_action),
            "actor": actor, "target": target, "channel": "http",
            "summary": format!("{action} {name}"),
            "detail": { "via": "api", "kind": kind.id, "action": action,
                        "name": name } }));
        let mut out = json!({ "kind": kind.id });
        if let (Some(into), Json::Object(from)) = (out.as_object_mut(), done) {
            into.extend(from);
        }
        Outcome::ok(out)
    }

    fn changed(
        &self,
        kind: &PolicyKind,
        actor: &str,
        (target, summary): (&Json, String),
        (before, after): (&Json, &Json),
    ) {
        self.audit.audit(&json!({
            "action": kind.audit_action, "actor": actor, "target": target,
            "channel": "http", "summary": summary,
            "detail": { "via": "api", "kind": kind.id,
                        "before": view::values_of(kind.id, before),
                        "after": view::values_of(kind.id, after) } }));
    }

    fn saved(
        &self,
        kind: &PolicyKind,
        actor: &str,
        before: &Json,
        done: &Json,
    ) -> Outcome {
        let profile = &done["profile"];
        let [name, dn] = ["name", "dn"].map(|k| js::or_empty(profile.get(k)));
        let noun = kind.noun();
        self.changed(
            kind,
            actor,
            (&profile["dn"], format!("saved the {noun} \"{name}\"")),
            (before, profile),
        );
        let enforced = profile["enforced"] == json!(true);
        let said = if enforced {
            "saved"
        } else {
            "savedNotEnforced"
        };
        let mut told = message(
            said,
            &[
                ("noun", &noun),
                ("name", &name),
                ("dn", &dn),
                ("appliesTo", kind.applies_to),
            ],
        );
        if is_unasked(self.ports(), kind.id, profile) {
            told = format!("{told} {NOT_ASKED}");
            tracing::error!(
                "{}post-login: the policy \"{name}\" was saved. {NOT_ASKED}",
                tag(codes::STS_AUTHN_0581)
            );
        }
        Outcome::ok(json!({
            "ok": true, "kind": kind.id, "profile": profile,
            "rules": self.rules(kind, profile),
            "enforced": profile["enforced"],
            "message": told }))
    }

    /// Says at the start which realms' post-login policies ask for an
    /// activity: nobody is asked for one here.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn say_unasked(&self) {
        for realm in self.registry.list() {
            let named: Vec<String> = PostLoginPolicy::new(self.ports())
                .list(&realm.id)
                .iter()
                .filter(|one| is_unasked(self.ports(), "postLogin", one))
                .map(|one| js::or_empty(one.get("name")))
                .collect();
            if !named.is_empty() {
                tracing::error!(
                    "{}post-login: the realm \"{}\" has policies that ask \
                     for an activity ({}). {NOT_ASKED}",
                    tag(codes::STS_AUTHN_0581),
                    realm.id,
                    named.join(", ")
                );
            }
        }
    }

    fn put_back(
        &self,
        kind: &PolicyKind,
        actor: &str,
        before: &Json,
        done: &Json,
    ) -> Outcome {
        let profile = &done["profile"];
        let removed = done["removed"] == json!(true);
        if removed {
            let summary = format!(
                "put the {} \"{}\" back to {}",
                kind.noun(),
                js::or_empty(before.get("name")),
                kind.falls_back_to
            );
            self.changed(
                kind,
                actor,
                (&before["dn"], summary),
                (before, profile),
            );
        }
        let rules = self.rules(kind, profile);
        let said = if removed { "removed" } else { "nothingStored" };
        Outcome::ok(json!({
            "ok": true, "kind": kind.id, "removed": removed,
            "profile": profile,
            "message": message(said, &[
                ("fallsBackTo", kind.falls_back_to),
                ("rules", &rules.join(", "))]),
            "rules": rules }))
    }

    fn rules(&self, kind: &PolicyKind, profile: &Json) -> Vec<String> {
        describe(self.ports(), &realm::current_id(), kind.id, profile)
    }
}

fn refused(answer: Answer) -> Outcome {
    let code = answer.code.unwrap_or(codes::STS_ADMIN_0549);
    Outcome::marked(code, answer.value)
}

/// One of `MESSAGES`, filled.
fn message(key: &str, values: &[(&str, &str)]) -> String {
    MESSAGES
        .iter()
        .find(|(held, _)| *held == key)
        .map_or_else(String::new, |(_, said)| fill(said, values))
}

impl PolicyDirectory for ConsolePolicies {
    fn installed(&self, _: Container) -> bool {
        true
    }

    fn entries(
        &self,
        realm: &str,
        container: Container,
    ) -> Option<Vec<PolicyEntry>> {
        let (_, rows) = self.dir.container(realm, place_of(container).0)?;
        let held = rows.iter().map(|e| PolicyEntry {
            name: e
                .first("cn")
                .map_or_else(|| Directory::username_of_dn(&e.dn), String::from),
            dn: e.dn.clone(),
            attributes: attributes_of(e),
        });
        Some(held.collect())
    }

    /// `writePolicyEntryIn()`: the entry whole, and its container where a
    /// restored directory has none.
    fn write(
        &self,
        realm: &str,
        container: Container,
        name: &str,
        attributes: &Object,
    ) -> WriteOutcome {
        let (ou, origin) = place_of(container);
        let mut to_write = vec![("cn".to_string(), vec![name.to_string()])];
        to_write
            .extend(attributes.iter().map(|(k, v)| (k.clone(), values_of(v))));
        let written = {
            let mut tree = self.dir.tree();
            let Some(r) = LiveDir::realm_index(&tree, realm) else {
                tracing::error!(
                    "{}ldap: the realm {realm} has no directory to write a \
                     policy to.",
                    tag(codes::STS_LDAP_0007)
                );
                return WriteOutcome::Full;
            };
            let above = format!("ou={ou},{}", tree.realms()[r].base);
            let dn = format!("cn={},{above}", escape_dn_value(Some(name)));
            let was = tree.get(r, &dn).map(|e| {
                (e.dn.clone(), e.origin.clone(), e.created_at.clone())
            });
            let most = self.settings.value_of("ldap.maxEntries").as_int();
            let held: usize =
                tree.realms().iter().map(|t| t.entries.len()).sum();
            if was.is_none() && held as i64 >= most {
                tracing::warn!(
                    "{}ldap: not creating {dn}; the directory holds its \
                     maximum of {most} entries.",
                    tag(codes::STS_LDAP_0007)
                );
                return WriteOutcome::Full;
            }
            if tree.get(r, &above).is_none() {
                let unit = [
                    (
                        "objectClass".to_string(),
                        vec!["top".into(), "organizationalUnit".into()],
                    ),
                    ("ou".to_string(), vec![ou.to_string()]),
                ];
                let put = tree.put_entry(r, &above, &unit, Some(origin), None);
                if let Err(e) = put {
                    return refusal_of(&e);
                }
            }
            let action = if was.is_some() {
                "entry.update"
            } else {
                "entry.create"
            };
            let (dn, origin, created) =
                was.unwrap_or((dn, Some(origin.to_string()), None));
            let put =
                tree.put_entry(r, &dn, &to_write, origin.as_deref(), None);
            if let Err(e) = put {
                return refusal_of(&e);
            }
            if let Some(created) = created {
                tree.restamp_created(r, &dn, &created);
            }
            tree.get(r, &dn).cloned().map(|entry| (action, entry))
        };
        if let Some((action, entry)) = written {
            self.audited(action, &entry);
        }
        WriteOutcome::Written
    }

    fn delete(&self, realm: &str, container: Container, name: &str) -> bool {
        let ou = place_of(container).0;
        let gone = {
            let mut tree = self.dir.tree();
            LiveDir::realm_index(&tree, realm).and_then(|r| {
                let base = &tree.realms()[r].base;
                let cn = escape_dn_value(Some(name));
                let dn = format!("cn={cn},ou={ou},{base}");
                tree.remove_entry(r, &dn, "policies")
            })
        };
        if let Some(entry) = &gone {
            self.audited("entry.delete", entry);
        }
        gone.is_some()
    }

    fn person_group_references(
        &self,
        realm: &str,
        person: &str,
        attribute: &str,
    ) -> Option<Vec<GroupReference>> {
        let groups = self.dir.with(|t| {
            Some(groups_of_user(t, LiveDir::realm_index(t, realm)?, person))
        })?;
        let dns: Vec<String> = groups["groups"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|g| g["dn"].as_str().map(str::to_string))
            .collect();
        self.group_references(realm, &dns, attribute)
    }

    /// In DN order, as the group index lists them.
    fn groups_naming_policy(
        &self,
        realm: &str,
        attribute: &str,
        name: &str,
    ) -> Option<Vec<String>> {
        let mut held = self.naming(realm, (attribute, name), |t, r, e| {
            is_under(Some(&e.dn), Some(&t.groups_dn(r)))
                .then(|| (normalize_dn(Some(&e.dn)), Directory::group_name(e)))
        });
        held.sort();
        Some(held.into_iter().map(|(_, cn)| cn).collect())
    }

    fn group_references(
        &self,
        realm: &str,
        groups: &[String],
        attribute: &str,
    ) -> Option<Vec<GroupReference>> {
        let attribute = attribute.to_lowercase();
        self.dir.with(|t| {
            let r = LiveDir::realm_index(t, realm)?;
            let tree = super::groups::Groups { tree: t, r };
            let held = groups.iter().filter_map(|one| {
                let named =
                    (!one.contains('=')).then(|| tree.group_dn_for(one));
                let e = t.get(r, named.as_ref().unwrap_or(one))?;
                Some(GroupReference {
                    cn: e.first("cn").unwrap_or("").to_string(),
                    dn: e.dn.clone(),
                    value: e.first(&attribute).unwrap_or("").to_string(),
                })
            });
            Some(held.collect())
        })
    }

    fn people_naming_policy(
        &self,
        realm: &str,
        attribute: &str,
        name: &str,
    ) -> Option<PeopleNaming> {
        let mut people = self.naming(realm, (attribute, name), |t, r, e| {
            t.is_person_dn(r, &e.dn).then(|| username_of(e))
        });
        let complete = people.len() <= MOST_HOLDERS;
        people.truncate(MOST_HOLDERS);
        Some(PeopleNaming { people, complete })
    }

    fn known_name(&self, _: &str, name: &str) -> String {
        DirectoryModel::get()
            .known_name(&name.to_lowercase())
            .unwrap_or("")
            .to_string()
    }

    /// `peopleHolding(name)`: a walk of the realm's people, asked once when
    /// an administrator removes a custom attribute, as Node asks it.
    fn holders(&self, realm: &str, name: &str) -> u64 {
        let lower = name.to_lowercase();
        self.dir.with(|t| {
            let Some(r) = LiveDir::realm_index(t, realm) else {
                return 0;
            };
            t.realms()[r]
                .entries
                .iter()
                .filter(|(_, e)| {
                    e.values(&lower).iter().any(|v| !v.trim().is_empty())
                        && t.is_person_dn(r, &e.dn)
                })
                .count() as u64
        })
    }
}

fn refusal_of(e: &sts_directory::LdapError) -> WriteOutcome {
    WriteOutcome::Refused {
        nul: e.code == Some(codes::STS_LDAP_0008),
        errors: vec![e.message.clone()],
    }
}

impl PolicyEnvironment for ConsolePolicies {
    fn asks_after_sign_in(&self, row: &str) -> bool {
        self.post_login.answers(row)
    }
    fn setting(&self, _: &str, key: &str) -> Json {
        RegSettings(self.settings.clone()).value(key)
    }
    fn verifies_credentials(&self, _: &str) -> bool {
        self.mode.predicate("verifiesCredentials").unwrap_or(true)
    }
    fn recovers_weaker_than_passkeys(&self, _: &str) -> bool {
        self.mode
            .predicate("recoversWeakerThanPasskeys")
            .unwrap_or(false)
    }
    fn creates_incomplete_people(&self, _: &str) -> bool {
        self.mode
            .predicate("createsIncompletePeople")
            .unwrap_or(false)
    }
    fn mail_available(&self, _: &str) -> bool {
        self.mail.available()
    }
    fn realm(&self, realm: &str) -> RealmFacts {
        let found = self.registry.list().into_iter().find(|r| r.id == realm);
        let named = found.as_ref();
        RealmFacts {
            id: realm.to_string(),
            name: named.map(|r| r.name.clone()).unwrap_or_default(),
            domain: named
                .map(|r| self.registry.domain_of(r))
                .unwrap_or_default(),
        }
    }
    fn authn_vocabularies(&self) -> (Vec<String>, Vec<String>) {
        (
            sts_oauth::signin::MECHANISM_IDS.map(String::from).to_vec(),
            SECOND_FACTORS.map(String::from).to_vec(),
        )
    }
    // The register of secret destinations is not in this runtime.
    fn destination_count(&self, _: &str) -> i64 {
        -1
    }
    fn service_account_reference(&self, realm: &str, who: &str) -> String {
        self.dir.with(|t| {
            LiveDir::realm_index(t, realm)
                .and_then(|r| t.locate(r, who))
                .filter(|e| is_service_account(e))
                .and_then(|e| e.first("stsserviceaccountpolicy"))
                .map(|v| v.trim().to_lowercase())
                .unwrap_or_default()
        })
    }
    fn service_accounts_naming(&self, realm: &str, name: &str) -> Vec<String> {
        self.naming(realm, ("stsServiceAccountPolicy", name), |_, _, e| {
            is_service_account(e).then(|| username_of(e))
        })
    }
    fn is_service_account(&self, _: &str, attributes: &Object) -> bool {
        sts_policy::js::values_of(attributes, "stsServiceAccount")
            .first()
            .is_some_and(|v| v.eq_ignore_ascii_case("true"))
    }
    fn offers_post_quantum(&self, _: &str, rows: &RegistrationRows) -> bool {
        self.webauthn.offers_post_quantum(Some(&Rows {
            registration_algorithms: rows.registration_algorithms.clone(),
            registration_mode: rows.registration_mode.clone(),
            post_quantum_required: rows.post_quantum_required.clone(),
            lanes: rows.lanes.clone(),
        }))
    }
    fn canonical_locale(&self, tag: &str) -> String {
        sts_http::i18n::canonical(tag)
    }
    fn draws_locale(&self, tag: &str) -> bool {
        let canonical = sts_http::i18n::canonical(tag);
        !canonical.is_empty() && self.catalogs.chain_for(&canonical).1
    }
    fn offered_attributes(
        &self,
        realm: &str,
    ) -> Result<Vec<OfferedRow>, String> {
        let kind =
            sts_policy::kinds::attributes::AttributePolicy::new(self.ports());
        Ok(view::offered(&kind.definitions(realm)))
    }
    /// The two acts are not registered, so nothing asks this.
    fn passkey_clients_act(&self, _: &str, _: &str, _: &Object) -> Answer {
        Answer::refused(
            codes::STS_ADMIN_0549,
            vec!["No passkey client is learned here.".to_string()],
        )
    }
}
