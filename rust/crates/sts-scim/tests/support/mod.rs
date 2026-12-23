// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What the runtime will fill the traits with, kept in memory: the same
//! directory and the same answers `tests/tools/scim-vectors.js` puts under
//! Node.

// Each test file uses a part of it.
#![allow(dead_code)]

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use indexmap::IndexMap;
use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_directory::{Attributes, Entry};
use sts_scim::auth::{
    Access, Ask, AuthDeps, Caller, Certificate, Connection, DigestHashes, Host,
    Password, Passwords, Presented, Records, Registered, Session, Sessions,
    Token, TokenRefused, Tokens,
};
use sts_scim::challenges::Challenges;
use sts_scim::endpoint::{Endpoint, OneCell};
use sts_scim::realm_schema::{Definition, RealmAttributes};
use sts_scim::schemes::AuthSettings;
use sts_scim::service::Deps;
use sts_scim::store::{
    Audit, Authority, Configuration, Create, DeleteRefused, Directory, Done,
    FederationLinks, GroupEntry, Held, Link, Member, NewPerson, NotCreated,
    NotHeld, PersonPolicy, Reason, Settings, Still, WriteRefused, Writing,
};

const PEOPLE: &str = "ou=users,dc=x";
const GROUPS: &str = "ou=groups,dc=x";
const WHEN: &str = "2026-01-02T03:04:05Z";

#[derive(Debug, Default)]
pub struct State {
    pub entries: IndexMap<String, Attributes>,
    pub made: usize,
    pub settled: Vec<String>,
    pub audits: Vec<Json>,
    pub windowed: bool,
    /// The names held for a rename and how each ended. Node holds none, so
    /// they are apart from what is compared with it.
    pub renames: Vec<String>,
    /// The application that is a Security Administrator loses the role between the service's
    /// look and its write.
    pub loses_role: bool,
    pub lost_role: bool,
    /// The person called `admin` is disabled then too.
    pub is_locked_out: bool,
    pub disabled: bool,
    /// Another node is making every name a rename asks for.
    pub renames_taken: bool,
}

pub struct World {
    pub state: Arc<Mutex<State>>,
    pub settings: Settings,
}

fn lock(state: &Mutex<State>) -> MutexGuard<'_, State> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

fn under(dn: &str, base: &str) -> bool {
    dn.to_lowercase().ends_with(&format!(",{base}"))
}

fn shown(dn: &str, held: &Attributes) -> Entry {
    Entry {
        dn: dn.to_string(),
        attributes: held.clone(),
        created_at: Some(WHEN.to_string()),
        modified_at: Some(WHEN.to_string()),
        ..Entry::default()
    }
}

fn first<'a>(held: &'a Attributes, name: &str) -> &'a str {
    held.get(name)
        .and_then(|v| v.first())
        .map_or("", String::as_str)
}

fn person(name: &str) -> String {
    format!("uid={name},{PEOPLE}")
}

impl State {
    fn locate(&self, id: &str, base: &str) -> Option<String> {
        self.entries
            .iter()
            .filter(|(dn, _)| under(dn, base))
            .find(|(dn, held)| {
                dn.eq_ignore_ascii_case(id) || first(held, "entryuuid") == id
            })
            .map(|(dn, _)| dn.clone())
    }

    fn entry(&self, id: &str, base: &str) -> Option<Entry> {
        let dn = self.locate(id, base)?;
        Some(shown(&dn, &self.entries[&dn]))
    }

    fn new_id(&mut self) -> Vec<String> {
        self.made += 1;
        vec![format!("new-{}", self.made)]
    }

    fn write(
        &mut self,
        dn: &str,
        read: Option<&Entry>,
        attributes: &Attributes,
    ) -> Result<bool, WriteRefused> {
        let old = self.entries.get(dn).cloned();
        if old.as_ref() != read.map(|e| &e.attributes) {
            return Err(WriteRefused::Changed);
        }
        let said = ["title", "description"]
            .iter()
            .find_map(|n| attributes.get(*n))
            .and_then(|v| v.first())
            .map_or("", String::as_str);
        match said {
            "protected" => {
                return Err(WriteRefused::Protected("Not yours.".to_string()))
            }
            "protected-bare" => {
                return Err(WriteRefused::Protected(String::new()))
            }
            "full" => return Err(WriteRefused::Full(None)),
            "schema" => {
                return Err(WriteRefused::Other(Reason {
                    code: None,
                    why: "schema".to_string(),
                }))
            }
            _ => {}
        }
        let id = old.as_ref().and_then(|o| o.get("entryuuid")).cloned();
        let created = id.is_none();
        let mut next = Attributes::new();
        let id = id.unwrap_or_else(|| self.new_id());
        next.insert("entryuuid".to_string(), id);
        for (name, values) in attributes {
            let name = name.to_lowercase();
            if name != "entryuuid" {
                next.insert(name, values.clone());
            }
        }
        if let Some(uid) = old.as_ref().and_then(|o| o.get("uid")) {
            next.entry("uid".to_string()).or_insert_with(|| uid.clone());
        }
        self.entries.insert(dn.to_string(), next);
        Ok(created)
    }

    fn remove(&mut self, id: &str, base: &str) -> Result<(), DeleteRefused> {
        let dn = self.locate(id, base).ok_or(DeleteRefused::Absent(None))?;
        let rdn = dn.split(',').next().unwrap_or_default();
        match rdn.split_once('=').map_or("", |(_, v)| v) {
            "boot" => return Err(DeleteRefused::Bootstrap(None)),
            "parent" => return Err(DeleteRefused::NotLeaf(None)),
            "last" => {
                return Err(DeleteRefused::LastSecurityAdministrator(
                    "The last one.".to_string(),
                ))
            }
            _ => {}
        }
        self.entries.shift_remove(&dn);
        Ok(())
    }
}

struct Name(Arc<Mutex<State>>, String, bool);

impl Held for Name {
    fn settle(self: Box<Self>, succeeded: bool) {
        let said = format!("{} {succeeded}", self.1);
        let mut state = lock(&self.0);
        let list = if self.2 {
            &mut state.renames
        } else {
            &mut state.settled
        };
        list.push(said);
    }
}

impl World {
    // The start of an act, where the service is asked again.
    fn acting(&self, still: Still<'_>) -> bool {
        let mut state = lock(&self.state);
        state.lost_role = state.loses_role;
        state.disabled = state.is_locked_out;
        drop(state);
        still()
    }
}

impl Directory for World {
    fn users_dn(&self) -> String {
        PEOPLE.to_string()
    }
    fn max_entries(&self) -> u64 {
        99
    }
    fn person(&self, id: &str) -> Option<Entry> {
        lock(&self.state).entry(id, PEOPLE)
    }
    fn people(&self) -> Vec<Entry> {
        lock(&self.state)
            .entries
            .iter()
            .filter(|(dn, _)| under(dn, PEOPLE))
            .map(|(dn, held)| shown(dn, held))
            .collect()
    }
    fn is_windowed(&self) -> bool {
        lock(&self.state).windowed
    }
    fn person_named(&self, name: &str) -> Option<Entry> {
        self.people().into_iter().find(|e| {
            first(&e.attributes, "uid").to_lowercase() == name.to_lowercase()
        })
    }
    fn people_holding(&self, attribute: &str) -> Vec<Entry> {
        let name = attribute.to_lowercase();
        let mut all = self.people();
        all.retain(|e| e.attributes.contains_key(&name));
        all
    }
    fn user_name_of(&self, entry: &Entry) -> String {
        first(&entry.attributes, "uid").to_string()
    }
    fn groups_of(&self, dn: &str) -> Vec<(String, String)> {
        lock(&self.state)
            .entries
            .iter()
            .filter(|(at, held)| {
                under(at, GROUPS)
                    && held
                        .get("member")
                        .is_some_and(|m| m.iter().any(|one| one == dn))
            })
            .map(|(at, held)| (at.clone(), first(held, "cn").to_string()))
            .collect()
    }
    fn find_principal(&self, principal: &str) -> Option<String> {
        lock(&self.state).locate(&person(principal), PEOPLE)
    }
    fn create_person(
        &self,
        asked: &NewPerson<'_>,
        still: Still<'_>,
    ) -> Result<String, NotCreated> {
        if !self.acting(still) {
            return Err(NotCreated::default());
        }
        let dn = person(asked.user_name);
        let refused = |existing, errors: &[&str]| {
            Err(NotCreated {
                code: None,
                existing,
                errors: errors.iter().map(|e| e.to_string()).collect(),
            })
        };
        if asked.user_name.contains([',', '=']) {
            return refused(false, &["A name", "with no comma."]);
        }
        let mut state = lock(&self.state);
        if state.locate(&dn, PEOPLE).is_some() {
            return refused(true, &["It is taken."]);
        }
        let mut held = Attributes::new();
        held.insert("entryuuid".to_string(), state.new_id());
        held.insert("uid".to_string(), vec![asked.user_name.to_string()]);
        if asked.invent {
            let language = vec!["en".to_string()];
            held.insert("preferredlanguage".to_string(), language);
        }
        state.entries.insert(dn.clone(), held);
        Ok(dn)
    }
    fn undo_create(&self, dn: &str) -> Result<(), String> {
        lock(&self.state)
            .remove(dn, PEOPLE)
            .map_err(|e| format!("{e:?}"))
    }
    fn invent(&self, dn: &str) {
        if let Some(held) = lock(&self.state).entries.get_mut(dn) {
            let born = vec!["XX".to_string()];
            held.insert("placeofbirthcountry".to_string(), born);
        }
    }
    fn write_person(
        &self,
        read: &Entry,
        attributes: &Attributes,
        _writing: Writing<'_>,
        still: Still<'_>,
    ) -> Result<(), WriteRefused> {
        if !self.acting(still) {
            return Err(WriteRefused::Changed);
        }
        lock(&self.state)
            .write(&read.dn, Some(read), attributes)
            .map(|_| ())
    }
    fn delete_person(
        &self,
        id: &str,
        _read: Option<&Entry>,
        still: Still<'_>,
    ) -> Result<(), DeleteRefused> {
        if !self.acting(still) {
            return Err(DeleteRefused::Changed);
        }
        lock(&self.state).remove(id, PEOPLE)
    }
    fn group(&self, id: &str) -> Option<GroupEntry> {
        let state = lock(&self.state);
        let entry = state.entry(id, GROUPS)?;
        let members = entry.attributes.get("member").cloned();
        let members = members
            .unwrap_or_default()
            .into_iter()
            .map(|dn| Member {
                is_group: under(&dn, GROUPS),
                present: state.entries.contains_key(&dn),
                dn,
            })
            .collect();
        Some(GroupEntry { entry, members })
    }
    fn groups(&self) -> Vec<GroupEntry> {
        let dns: Vec<String> = lock(&self.state)
            .entries
            .keys()
            .filter(|dn| under(dn, GROUPS))
            .cloned()
            .collect();
        dns.iter().filter_map(|dn| self.group(dn)).collect()
    }
    fn name_usable_in_dn(&self, name: &str) -> bool {
        !name.contains([',', '=', '+', '<', '>', '#', ';', '"', '\\'])
    }
    fn group_dn_for(&self, name: &str) -> String {
        format!("cn={name},{GROUPS}")
    }
    fn write_group(
        &self,
        dn: &str,
        read: Option<&Entry>,
        attributes: &Attributes,
        _by: &Caller,
        still: Still<'_>,
    ) -> Result<bool, WriteRefused> {
        if !self.acting(still) {
            return Err(WriteRefused::Changed);
        }
        let mut state = lock(&self.state);
        let members = attributes.get("member").cloned().unwrap_or_default();
        let gone: Vec<String> = members
            .into_iter()
            .filter(|dn| !state.entries.contains_key(dn))
            .collect();
        if !gone.is_empty() {
            return Err(WriteRefused::Dangling(None, gone));
        }
        state.write(dn, read, attributes)
    }
    fn delete_group(
        &self,
        id: &str,
        _read: Option<&Entry>,
        still: Still<'_>,
    ) -> Result<(), DeleteRefused> {
        if !self.acting(still) {
            return Err(DeleteRefused::Changed);
        }
        lock(&self.state).remove(id, GROUPS)
    }
    fn id_of_dn(&self, dn: &str) -> String {
        let state = lock(&self.state);
        let id = state.entries.get(dn).map(|held| first(held, "entryuuid"));
        id.unwrap_or(dn).to_string()
    }
    fn dn_of_id(&self, id: &str) -> Result<String, String> {
        if id == "boom" {
            return Err("The directory is away.".to_string());
        }
        let state = lock(&self.state);
        Ok(state
            .locate(id, PEOPLE)
            .or_else(|| state.locate(id, GROUPS))
            .unwrap_or_else(|| id.to_string()))
    }
    fn same_dn(&self, a: &str, b: &str) -> bool {
        a.eq_ignore_ascii_case(b)
    }
    fn hold(&self, what: Create<'_>) -> Result<Box<dyn Held>, NotHeld> {
        let name = match what {
            Create::Person(name) | Create::Group(name) => name,
            Create::HobaKey(kid) => kid,
            Create::Rename(name) if lock(&self.state).renames_taken => {
                return Err(NotHeld::Taken(format!("used {name}")));
            }
            Create::Rename(name) => {
                let held = Name(self.state.clone(), name.to_string(), true);
                return Ok(Box::new(held));
            }
        };
        match name {
            n if n.starts_with("long") => {
                Err(NotHeld::Name(format!("name {n}")))
            }
            n if n.starts_with("away") => {
                Err(NotHeld::Store(format!("store {n}")))
            }
            n if n.starts_with("busy") => {
                Err(NotHeld::Taken(format!("used {n}")))
            }
            n => Ok(Box::new(Name(self.state.clone(), n.to_string(), false))),
        }
    }
}

impl PersonPolicy for World {
    fn derive_common_name(&self, held: &mut Attributes) -> bool {
        let Some(sn) = held.get("sn").filter(|_| !held.contains_key("cn"))
        else {
            return false;
        };
        let name = format!("derived {}", sn.first().map_or("", |s| s));
        held.insert("cn".to_string(), vec![name]);
        true
    }
    fn create_refusal(&self, name: &str, held: &Attributes) -> Option<String> {
        (!held.contains_key("sn")).then(|| format!("{name} needs a surname."))
    }
    fn edit_refusal(
        &self,
        _name: &str,
        before: &Attributes,
        after: &Attributes,
    ) -> Option<String> {
        (before.contains_key("sn") && !after.contains_key("sn"))
            .then(|| "It keeps its surname.".to_string())
    }
}

impl FederationLinks for World {
    fn resolve(
        &self,
        relationship: Option<&Json>,
        issuer: Option<&Json>,
        subject: Option<&Json>,
    ) -> Result<String, Reason> {
        let text = |v: Option<&Json>| {
            v.and_then(Json::as_str).unwrap_or_default().to_string()
        };
        if text(subject).is_empty() {
            return Err(Reason {
                code: Some(codes::STS_FED_0105),
                why: "A link has a subject.".to_string(),
            });
        }
        let parts = [text(relationship), text(issuer), text(subject)];
        Ok(parts.join("|"))
    }
    fn holders(&self, value: &str) -> Vec<(String, String)> {
        self.people_holding("federationlink")
            .into_iter()
            .filter(|e| {
                e.attributes["federationlink"].iter().any(|v| v == value)
            })
            .map(|e| (e.dn.clone(), self.user_name_of(&e)))
            .collect()
    }
    fn parse(&self, value: &str) -> Option<Link> {
        let mut parts = value.split('|').map(str::to_string);
        Some(Link {
            relationship: parts.next()?,
            issuer: parts.next()?,
            subject: parts.next()?,
        })
    }
}

impl Authority for World {
    fn holds_security(&self, name: &str) -> Result<bool, String> {
        Ok(name == "sec")
    }
    fn application_holds_security(&self, name: &str) -> Result<bool, String> {
        Ok(name == "secapp" && !lock(&self.state).lost_role)
    }
    fn is_disabled(&self, name: &str) -> Result<bool, String> {
        Ok(name == "admin" && lock(&self.state).disabled)
    }
    fn administers(&self, name: &str) -> Result<bool, String> {
        Ok(["admin", "sec"].contains(&name))
    }
    fn confers_role(&self, group: &str) -> Result<bool, String> {
        let name = group.to_lowercase();
        let name = name.strip_prefix("cn=").unwrap_or(&name);
        let name = name.split(',').next().unwrap_or_default();
        Ok(["role", "secadmins"].contains(&name))
    }
}

impl Audit for World {
    fn done(&self, what: &Done<'_>) {
        let row = json!({
            "action": what.action,
            "actor": what.by.principal(),
            "target": what.target,
            "attributes": what.attributes,
        });
        lock(&self.state).audits.push(row);
    }
}

impl Configuration for World {
    fn settings(&self) -> Settings {
        self.settings.clone()
    }
}

impl RealmAttributes for World {
    fn definitions(&self) -> Vec<Definition> {
        Vec::new()
    }
    fn required(&self) -> Option<Vec<String>> {
        None
    }
    fn check_values(
        &self,
        _name: &str,
        values: &[String],
    ) -> Result<Vec<String>, String> {
        Ok(values.to_vec())
    }
}

/// A turnstile that takes HTTP Basic, any password, and says which
/// principal is an application.
pub struct Open;

impl Tokens for Open {
    fn present(&self, sent: &Presented<'_>) -> Result<Token, TokenRefused> {
        // `Bearer <name>`: the name's own application token.
        let name = sent.authorization.unwrap_or_default();
        let name = name.trim_start_matches("Bearer ");
        Ok(Token::Verified {
            dpop: false,
            claims: json!({
                "typ": "Bearer",
                "client_id": name,
                "scope": "scim:read scim:write",
            }),
            jkt: None,
        })
    }
    fn is_revoked(&self, _jti: &str) -> bool {
        false
    }
    fn name_of(&self, _subject: &str) -> Option<String> {
        None
    }
}

impl Passwords for Open {
    fn is_blocked(&self, _sent: &Presented<'_>, _name: &str) -> bool {
        false
    }
    fn verify(&self, _name: &str, _password: &str) -> Password {
        Password::Accepted
    }
    fn failed(&self, _sent: &Presented<'_>, _name: &str) {}
    fn succeeded(&self, _sent: &Presented<'_>, _name: &str) {}
    fn shared_digest_password(&self) -> String {
        String::new()
    }
}

impl Sessions for Open {
    fn of(&self, _sent: &Presented<'_>) -> Option<Session> {
        None
    }
    fn record(&self, _caller: &Caller, _key: &str) -> Result<Session, String> {
        Ok(Session::default())
    }
}

impl Access for Open {
    fn declares(&self, _application: &str, _scope: &str) -> bool {
        true
    }
    fn console_groups(&self, _name: &str) -> Vec<String> {
        Vec::new()
    }
    fn check(&self, _ask: &Ask<'_>) -> Result<(), (Option<ErrorCode>, String)> {
        Ok(())
    }
}

impl DigestHashes for Open {
    fn hex(&self, _hash: &str, _text: &str) -> Option<String> {
        None
    }
}

impl Host for Open {
    fn now_ms(&self) -> i64 {
        0
    }
    fn random(&self, bytes: usize) -> Vec<u8> {
        vec![7; bytes]
    }
}

impl Records for Open {
    fn signed_in(&self, _caller: &Caller) -> Result<(), String> {
        Ok(())
    }
    fn not_taken(&self, _code: ErrorCode, _target: &str, _why: &str) {}
    fn key_registered(&self, _key: &Registered) {}
}

/// A connection with no certificate on it.
pub struct Plain;

impl Connection for Plain {
    fn presented_certificate(&self) -> Option<&[u8]> {
        None
    }
    fn certificate(&self) -> Certificate {
        Certificate::None
    }
}

pub fn auth_settings() -> AuthSettings {
    AuthSettings {
        enabled: true,
        bearer: true,
        basic: true,
        digest: true,
        hoba: true,
        cookie: true,
        client_cert: true,
        discovery: false,
        realm: String::new(),
        scope_read: String::new(),
        scope_write: String::new(),
        digest_md5: false,
        digest_nonce_seconds: 300,
        max_digest_nonces: 100,
        hoba_max_age_seconds: 300,
        max_hoba_challenges: 100,
        max_hoba_seen: 100,
        verifies_credentials: false,
        opens_test_controls: true,
        auto_creates: true,
        restricts_unscoped_people: false,
    }
}

/// The service over a directory, and the directory.
pub fn endpoint(world: World) -> Endpoint {
    let world = Arc::new(world);
    let open = Arc::new(Open);
    Endpoint {
        service: Deps {
            directory: world.clone(),
            attributes: world.clone(),
            policy: world.clone(),
            links: world.clone(),
            authority: world.clone(),
            audit: world.clone(),
            configuration: world.clone(),
        },
        auth: AuthDeps {
            tokens: open.clone(),
            passwords: open.clone(),
            sessions: open.clone(),
            access: open.clone(),
            ledger: Arc::new(Challenges::new()),
            hashes: open.clone(),
            host: open.clone(),
            records: open,
            directory: world,
        },
        cells: Arc::new(OneCell),
    }
}

/// One family of `scim-node.json`, where the vectors have been made.
pub fn vectors(family: &str) -> Option<Json> {
    let dir = std::env::var("STS_CRYPTO_VECTORS").ok()?;
    let path = std::path::Path::new(&dir).join("scim-node.json");
    let text = std::fs::read_to_string(path).ok()?;
    let all: Json = serde_json::from_str(&text).ok()?;
    Some(all[family].clone())
}

pub fn s(v: &Json) -> &str {
    v.as_str().unwrap_or_default()
}

pub fn rows(v: &Json) -> &[Json] {
    v.as_array().map_or(&[], Vec::as_slice)
}

/// The directory every case starts from.
pub fn seed() -> State {
    let mut state = State::default();
    let mut at = |dn: &str, n: usize, held: Json| {
        let mut all = Attributes::new();
        all.insert("entryuuid".to_string(), vec![format!("id-{n}")]);
        for (name, values) in held.as_object().into_iter().flatten() {
            let values = rows(values).iter().map(|v| s(v).to_string());
            all.insert(name.clone(), values.collect());
        }
        state.entries.insert(dn.to_string(), all);
    };
    let person = |name: &str| format!("uid={name},ou=users,dc=x");
    let group = |name: &str| format!("cn={name},ou=groups,dc=x");
    at(
        &person("alice"),
        1,
        json!({
            "uid": ["alice"], "cn": ["alice cn"], "sn": ["Sn"],
            "mail": ["a@x"], "title": ["Dr"], "givenname": ["Al"],
            "manager": [person("bob")], "federationlink": ["p|i|s1"],
        }),
    );
    for (n, name) in [
        (2, "bob"),
        (3, "admin"),
        (4, "sec"),
        (5, "boot"),
        (6, "parent"),
        (7, "last"),
    ] {
        let mut held = json!({
            "uid": [name], "cn": [format!("{name} cn")], "sn": ["Sn"],
        });
        if name == "bob" {
            held["departmentnumber"] = json!(["D"]);
        }
        at(&person(name), n, held);
    }
    at(
        &group("staff"),
        11,
        json!({
            "cn": ["staff"], "description": ["d"],
            "member": [person("alice"), group("inner")],
        }),
    );
    for (n, name) in [
        (12, "inner"),
        (13, "role"),
        (14, "secadmins"),
        (15, "parent"),
    ] {
        at(&group(name), n, json!({ "cn": [name] }));
    }
    state
}
