// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE REGISTER, AND EVERY ACT ON IT (`Devices`).
//!
//! [`Reader`] looks a device up; [`Register`] changes one. Both work over
//! the directory as the caller has it, so an act and what it compared are
//! put back together or not at all. A lookup by a key, a secret or an owner
//! asks [`Find`], which proposes entries; the entry itself decides.
//!
//! An act answers what it did and the steps that follow from it
//! ([`crate::follow`]), which are taken once it is kept.

use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_credentials::js::{
    length, number_text, string, string_or, string_or_empty, trim, truthy_opt,
};
use sts_crypto::jws_alg::Hash;
use sts_crypto::{b64, jws, keys, random, secrets};
use sts_directory::{
    Directory, Entry, EntryExt as _, Field as Filed, LiveIndex,
};
use sts_ldap::service_dn::{
    escape_dn_value, is_under, normalize_dn, parent_dn,
};
use sts_pki::fields::certificate_identifiers;
use sts_pki::x509::Certificate;
use sts_registers::applications::checks::validation::json_parse;
use sts_store::persistence::MemoryDirectory;

use crate::follow::{Bound, Ended, Signal, Step};
use crate::model::{
    android_marker_of, credential_of, has, is_android_recheckable, is_attested,
    iso, level_of, public_jwk_members, same_dn, sentence, text, Device,
    Enrolment, Object, ATTESTATION_FORMATS, COMPLIANCE_SOURCES,
    COMPLIANCE_STATES, DEVICE_SECRET_CREDENTIAL_TYPE, ENROLMENT_METHODS,
    KEY_KINDS, KEY_PROOFS, MAX_LABEL, OWNER_KINDS, PLATFORMS,
    PRIVATE_JWK_MEMBERS, RISK_LEVELS, RISK_SOURCES, STATUSES,
};

/// What a device is looked up by.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Field {
    /// `<kind>:<thumbprint>`.
    KeyThumbprint,
    SecretHash,
    CredentialId,
}

impl Field {
    pub const ALL: [Field; 3] =
        [Field::KeyThumbprint, Field::SecretHash, Field::CredentialId];

    /// The attribute, as an entry keeps its name.
    // A hot path, a lookup in a fixed table: no span.
    pub fn attribute(self) -> &'static str {
        match self {
            Field::KeyThumbprint => "stsdevicekeythumbprint",
            Field::SecretHash => "stsdevicesecrethash",
            Field::CredentialId => "stsdevicecredentialid",
        }
    }
}

/// Which entries may hold a value (`deviceEntryByIndex()`): their keys, in
/// the store's order. It may name one that holds it no more.
pub trait Find {
    fn holding(&self, field: Field, value: &str) -> Vec<String>;
}

/// The directory of one realm, as a reading has it: an act's copy, or the
/// live one with what the caller's own unit of work wrote.
pub trait Tree {
    /// The realm's DN.
    fn base(&self) -> String;
    /// The entry at a DN.
    fn entry(&self, dn: &str) -> Option<Entry>;
    /// The entries filed under a value, in the form its field names.
    fn holding(&self, field: Filed, value: &str) -> Vec<Entry>;
}

/// An act's copy.
pub struct InTree<'a> {
    pub directory: &'a mut Directory,
    /// The realm's place in it.
    pub realm: usize,
}

// Hot paths, all three: every lookup of a device.
impl Tree for InTree<'_> {
    fn base(&self) -> String {
        self.directory.realms()[self.realm].base.clone()
    }
    fn entry(&self, dn: &str) -> Option<Entry> {
        self.directory.get(self.realm, dn).cloned()
    }
    fn holding(&self, field: Filed, value: &str) -> Vec<Entry> {
        let entries = &self.directory.realms()[self.realm].entries;
        let found = entries.holding(field, value).into_iter();
        found.map(|(_, entry)| entry.clone()).collect()
    }
}

/// The live directory of a realm.
pub struct Live<'a> {
    pub live: &'a MemoryDirectory,
    pub index: &'a LiveIndex,
    pub realm: &'a str,
    pub base: String,
}

// Hot paths, all three: every lookup of a device.
impl Tree for Live<'_> {
    fn base(&self) -> String {
        self.base.clone()
    }
    fn entry(&self, dn: &str) -> Option<Entry> {
        let row = self.live.row(self.realm, &normalize_dn(Some(dn)))?;
        Some(Entry::clone(&row))
    }
    fn holding(&self, field: Filed, value: &str) -> Vec<Entry> {
        let found = self.index.holding(self.realm, field, value).into_iter();
        found.map(|(_, entry)| entry).collect()
    }
}

/// What an act asks of the service around it.
pub trait World {
    /// `config.value(key)`.
    fn setting(&self, key: &str) -> Json;
    fn now_ms(&self) -> i64;
    /// `credentials.keysOf(username)`.
    fn security_keys(&self, username: &str) -> Vec<Json>;
    /// Whether an act may give this key to a device: a service of several
    /// nodes keeps the others from it until the act is written.
    // Hot path: nothing, here.
    fn hold_key(&self, _thumbprint: &str) -> Result<(), Refused> {
        Ok(())
    }
}

/// `Number(config.value(key))`.
// A hot path, a setting's read: no span.
fn number(world: &dyn World, key: &str) -> f64 {
    sts_credentials::js::number(&world.setting(key))
}

/// An act refused; nothing was written.
#[derive(Clone, Debug, PartialEq)]
pub struct Refused {
    pub code: ErrorCode,
    pub why: String,
}

fn refused<T>(code: ErrorCode, why: impl Into<String>) -> Result<T, Refused> {
    Err(Refused {
        code,
        why: why.into(),
    })
}

fn no_device<T>(id: &str) -> Result<T, Refused> {
    refused(
        codes::STS_DEVICE_0007,
        format!("There is no device \"{id}\" in this realm."),
    )
}

/// The owner of a device, or what a DN names (`ownerOf()`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Owner {
    pub kind: &'static str,
    pub name: String,
    pub dn: String,
}

/// Who acted, for an event (`ActOptions`).
#[derive(Clone, Copy, Debug, Default)]
pub struct By<'a> {
    /// `admin`, `user`, `policy` or `system`; '' where the act says which.
    pub entity: &'a str,
    pub via: &'a str,
    /// Nobody is told and nothing is ended.
    pub quiet: bool,
    /// A key issued again over an old one.
    pub renewal: bool,
}

impl By<'_> {
    // `Devices.entityOf()`.
    fn entity_or(&self, fallback: &str) -> String {
        let known = ["admin", "user", "policy", "system"];
        if known.contains(&self.entity) {
            self.entity.to_string()
        } else {
            fallback.to_string()
        }
    }
}

/// What an act did.
#[derive(Clone, Debug, Default)]
pub struct Done {
    /// The device as it stands; the one that went, for a removal.
    pub device: Device,
    /// The id of what was removed: the device, or the key.
    pub removed: String,
    pub key: Option<Json>,
    pub changed: Vec<&'static str>,
    pub previous: String,
    pub status: String,
    pub moved: bool,
    /// A receiver was told, compliance being what it is on the wire.
    pub signalled: bool,
    /// The device's Native SSO secret went with it.
    pub secret_revoked: bool,
    /// The risk engine's level was not taken: the device is compromised.
    pub held: bool,
    pub message: String,
    pub steps: Vec<Step>,
}

impl Done {
    /// `remove()`'s sentence, once it is known what ended.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn removal_message(&self, ended: &Ended) -> String {
        let tail = if ended.certificates > 0 || ended.sessions > 0 {
            format!(
                ": {} sign-on session(s) it authenticated were ended and {} \
                 certificate(s) issued to it were revoked",
                ended.sessions, ended.certificates
            )
        } else {
            String::new()
        };
        format!("Device {} is removed{tail}.", self.removed)
    }
}

/// A Native SSO device, and the secret it is handed (`issueForSession()`).
pub struct Issued {
    pub secret: String,
    pub device: Device,
    pub reused: bool,
    pub steps: Vec<Step>,
}

/// The sign-on session a Native SSO secret is issued for.
pub struct Session<'a> {
    pub username: &'a str,
    pub id: &'a str,
    pub client_id: &'a str,
    pub label: &'a str,
    /// The secret the client sent, where it has one.
    pub presented: &'a str,
}

fn sha256(data: &[u8]) -> Vec<u8> {
    Hash::Sha256.digest(data)
}

/// `Devices.hashOf()`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn hash_of(secret: &str) -> String {
    b64::encode(&sha256(secret.as_bytes()))
}

/// `certificateSpkiThumbprint()`: PEM, or base64 DER.
#[tracing::instrument(level = "debug", skip_all)]
pub fn spki_thumbprint(certificate: &str) -> Result<String, String> {
    let spki =
        jws::certificate_spki_der(certificate).map_err(|e| e.to_string())?;
    Ok(b64::encode(&sha256(&spki)))
}

// The DER of the first certificate of a text, or of bare base64.
fn der_of(certificate: &str) -> Vec<u8> {
    let begin = "-----BEGIN CERTIFICATE-----";
    let body = certificate.find(begin).map_or(certificate, |at| {
        let rest = &certificate[at + begin.len()..];
        rest.split("-----END").next().unwrap_or(rest)
    });
    b64::decode_as_node(body)
}

/// Reads the register of one realm.
#[derive(Clone, Copy)]
pub struct Reader<'a> {
    pub tree: &'a dyn Tree,
    pub find: &'a dyn Find,
}

impl Reader<'_> {
    fn dn_of(&self, id: &str) -> String {
        let base = self.tree.base();
        format!("cn={},ou=devices,{base}", escape_dn_value(Some(id)))
    }

    // Whether a DN is of an entry in a container of the realm.
    fn is_in(&self, ou: &str, dn: &str) -> bool {
        let of = normalize_dn(Some(&format!("ou={ou},{}", self.tree.base())));
        let key = normalize_dn(Some(dn));
        key != of && is_under(Some(&key), Some(&of))
    }

    /// `all()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn all(&self) -> Vec<Device> {
        let of =
            normalize_dn(Some(&format!("ou=devices,{}", self.tree.base())));
        let all = self.tree.holding(Filed::Container, &of);
        all.iter().map(Device::from_entry).collect()
    }

    /// `count()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn count(&self) -> usize {
        let of = format!("ou=devices,{}", self.tree.base());
        let of = normalize_dn(Some(&of));
        self.tree.holding(Filed::Container, &of).len()
    }

    /// `byId()`.
    // A hot path, asked by every decision about a recognised device.
    pub fn by_id(&self, id: &str) -> Option<Device> {
        if id.is_empty() {
            return None;
        }
        let entry = self.tree.entry(&self.dn_of(id))?;
        Some(Device::from_entry(&entry)).filter(|one| one.id == id)
    }

    // The devices an index proposes, and that hold the value.
    fn by(
        &self,
        field: Field,
        value: &str,
        test: impl Fn(&Device) -> bool,
    ) -> Option<Device> {
        if value.is_empty() {
            return None;
        }
        let keys = self.find.holding(field, value);
        keys.iter()
            .filter_map(|key| self.tree.entry(key))
            .filter(|entry| self.is_in("devices", &entry.dn))
            .map(|entry| Device::from_entry(&entry))
            .find(test)
    }

    /// `byKeyThumbprint()`: of one kind, or of any where `kind` is ''.
    // A hot path, asked by every recognition.
    pub fn by_key(&self, thumbprint: &str, kind: &str) -> Option<Device> {
        if thumbprint.is_empty() {
            return None;
        }
        KEY_KINDS
            .iter()
            .filter(|one| kind.is_empty() || **one == kind)
            .find_map(|one| {
                let value = format!("{one}:{thumbprint}");
                self.by(Field::KeyThumbprint, &value, |d| {
                    d.key(one, thumbprint).is_some()
                })
            })
    }

    /// `byCredentialId()`.
    // A hot path, asked by every recognition.
    pub fn by_credential(&self, id: &str) -> Option<Device> {
        self.by(Field::CredentialId, id, |d| {
            d.keys.iter().any(|key| {
                key["kind"] == "webauthn"
                    && text(&key["material"], "credentialId") == id
            })
        })
    }

    /// `bySecret()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn by_secret(&self, secret: &str) -> Option<Device> {
        if secret.is_empty() {
            return None;
        }
        let hash = hash_of(secret);
        self.by(Field::SecretHash, &hash, |d| {
            secrets::constant_time_equals(
                d.secret_hash.as_bytes(),
                hash.as_bytes(),
            )
        })
    }

    /// `listForOwner()`: the last used first.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn owned_by(&self, dn: &str) -> Vec<Device> {
        if dn.is_empty() {
            return Vec::new();
        }
        let held = self.tree.holding(Filed::Owner, &normalize_dn(Some(dn)));
        let mut out: Vec<Device> = held
            .iter()
            .filter(|entry| self.is_in("devices", &entry.dn))
            .map(Device::from_entry)
            .filter(|one| same_dn(&one.owner, dn))
            .collect();
        by_recency(&mut out);
        out
    }

    /// `listFor()`: a person's.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn list_for(&self, username: &str) -> Vec<Device> {
        self.owned_by(&self.person_dn(username))
    }

    /// `holdsAny()`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn holds_any(&self, username: &str) -> bool {
        !self.list_for(username).is_empty()
    }

    /// `personDnOf()`: '' for nobody. Whose entry is at the name's own DN,
    /// else the first who answers to it.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn person_dn(&self, username: &str) -> String {
        let wanted = username.trim().to_lowercase();
        if wanted.is_empty() {
            return String::new();
        }
        let users = format!("ou=users,{}", self.tree.base());
        if let Some(entry) = self.tree.entry(&format!("uid={username},{users}"))
        {
            return entry.dn;
        }
        let users = normalize_dn(Some(&users));
        let named = self.tree.holding(Filed::Name, &wanted).into_iter();
        named
            .map(|entry| entry.dn)
            .find(|dn| normalize_dn(Some(&parent_dn(Some(dn)))) == users)
            .unwrap_or_default()
    }

    /// `applicationDnOf()`: by its client id, then by its identifier; ''
    /// for none.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn application_dn(&self, name: &str) -> String {
        if name.is_empty() {
            return String::new();
        }
        [
            (Filed::ClientId, name.to_string()),
            (Filed::CommonName, trim(name).to_lowercase()),
            (Filed::Application, name.to_string()),
        ]
        .into_iter()
        .flat_map(|(field, value)| self.tree.holding(field, &value))
        .map(|entry| entry.dn)
        .find(|dn| self.is_in("applications", dn))
        .unwrap_or_default()
    }

    /// `ownerOf()`: the person or the application a DN names.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn owner(&self, dn: &str) -> Option<Owner> {
        if dn.is_empty() {
            return None;
        }
        let entry = self.tree.entry(dn)?;
        let first = |name: &str| entry.first(name).unwrap_or("").to_string();
        let (kind, name) = if self.is_in("users", &entry.dn) {
            ("person", first("uid"))
        } else if self.is_in("applications", &entry.dn) {
            let name = first("appidentifier");
            let name = if name.is_empty() { first("cn") } else { name };
            ("application", name)
        } else {
            return None;
        };
        Some(Owner {
            kind,
            name,
            dn: entry.dn,
        })
    }

    // `ownerDnFor()`: a name, or a DN, of a kind ('' for either).
    fn owner_dn_for(&self, name: &str, kind: &str) -> String {
        if name.contains('=') {
            return self
                .owner(name)
                .filter(|owner| kind.is_empty() || owner.kind == kind)
                .map(|owner| owner.dn)
                .unwrap_or_default();
        }
        if kind == "application" {
            self.application_dn(name)
        } else {
            self.person_dn(name)
        }
    }

    /// `list(filter)`: the last used first.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn list(&self, filter: &Json) -> Vec<Device> {
        let asked =
            |name: &str| trim(&string_or_empty(filter.get(name))).to_string();
        let owner = asked("owner");
        let owner_kind = asked("ownerKind");
        let owner_dn = if owner.is_empty() {
            String::new()
        } else {
            self.owner_dn_for(&owner, &owner_kind)
        };
        let application = asked("application");
        let app_dn = if application.contains('=') {
            application.clone()
        } else {
            self.application_dn(&application)
        };
        let needle = asked("q").to_lowercase();
        let is = |name: &str, value: &str| {
            let wanted = asked(name);
            wanted.is_empty() || wanted == value
        };
        let key_kind = asked("keyKind");
        let mut out = if owner.is_empty() {
            self.all()
        } else {
            self.owned_by(&owner_dn)
        };
        out.retain(|d| {
            is("ownerKind", &d.owner_kind)
                && (application.is_empty()
                    || d.applications.iter().any(|dn| same_dn(dn, &app_dn)))
                && is("compliance", &d.compliance)
                && is("attestation", &d.attestation)
                && is("status", &d.status)
                && (key_kind.is_empty() || d.key_kinds().contains(&key_kind))
                && (needle.is_empty() || haystack(d).contains(&needle))
        });
        by_recency(&mut out);
        out
    }
}

fn haystack(d: &Device) -> String {
    let mut out: Vec<String> =
        [&d.id, &d.label, &d.owner, &d.platform, &d.model, &d.os]
            .map(String::clone)
            .to_vec();
    out.extend(d.keys.iter().map(|key| {
        format!("{} {}", string(&key["thumbprint"]), string(&key["label"]))
    }));
    out.join("\n").to_lowercase()
}

// `byRecency()`: instants of one form, so their text is their order.
fn by_recency(devices: &mut [Device]) {
    devices.sort_by(|a, b| b.last_used.cmp(&a.last_used));
}

/// Changes the register of one realm.
pub struct Register<'a> {
    pub world: &'a dyn World,
    pub tree: InTree<'a>,
    pub find: &'a dyn Find,
}

impl Register<'_> {
    /// The register as it stands within the act.
    // A hot path, an accessor: no span.
    pub fn read(&self) -> Reader<'_> {
        Reader {
            tree: &self.tree,
            find: self.find,
        }
    }

    fn now(&self) -> String {
        iso(self.world.now_ms())
    }

    // `write()`: false where the directory is full or refused it.
    fn write(&mut self, device: &Device) -> bool {
        let dn = self.read().dn_of(&device.id);
        let was = self.tree.entry(&dn);
        if was.is_none() {
            if let Some(max) = self.tree.directory.full() {
                tracing::warn!(
                    "{}ldap: not creating {dn}; the directory holds its \
                     maximum of {max} entries.",
                    sts_core::log::tag(codes::STS_LDAP_0007)
                );
                return false;
            }
        }
        let attributes = device.attributes(&self.now());
        let origin = match &was {
            Some(entry) => entry.origin.clone(),
            None => Some("device".to_string()),
        };
        let realm = self.tree.realm;
        let put = self.tree.directory.put_entry(
            realm,
            &dn,
            &attributes,
            origin.as_deref(),
            None,
        );
        if let Err(e) = put {
            tracing::warn!("devices: {dn} was not written: {}", e.message);
            return false;
        }
        if let Some(created) = was.and_then(|entry| entry.created_at) {
            self.tree.directory.restamp_created(realm, &dn, &created);
        }
        true
    }

    fn delete(&mut self, id: &str, via: &str) -> bool {
        let dn = self.read().dn_of(id);
        let realm = self.tree.realm;
        self.tree.directory.remove_entry(realm, &dn, via).is_some()
    }

    // As it was stored, or as it was to be.
    fn again(&self, device: Device) -> Device {
        self.read().by_id(&device.id).unwrap_or(device)
    }

    // The name of the owner, where it is of the kind.
    fn owner_name(&self, device: &Device, kind: &str) -> String {
        if device.owner_kind != kind {
            return String::new();
        }
        self.read()
            .owner(&device.owner)
            .filter(|owner| owner.kind == kind)
            .map(|owner| owner.name)
            .unwrap_or_default()
    }

    // `deviceNotice()`.
    fn notice(&self, device: &Device, extra: Json) -> Object {
        let mut out = Object::new();
        out.insert("deviceId".into(), json!(device.id));
        let person = self.owner_name(device, "person");
        out.insert("username".into(), json!(person));
        let application = self.owner_name(device, "application");
        out.insert("application".into(), json!(application));
        out.insert("ownerKind".into(), json!(device.owner_kind));
        out.insert("deviceLabel".into(), json!(device.label));
        if let Json::Object(extra) = extra {
            out.extend(extra);
        }
        out
    }

    // `recordAudit()`.
    fn audit(
        action: &str,
        actor: &str,
        device: &Device,
        summary: String,
        detail: Json,
    ) -> Step {
        let mut all = json!({
            "id": device.id, "ownerKind": device.owner_kind,
        });
        if let (Some(all), Json::Object(more)) = (all.as_object_mut(), detail) {
            all.extend(more);
        }
        Step::Audit(json!({
            "action": action, "actor": actor, "target": device.owner,
            "outcome": "success", "summary": summary, "detail": all,
        }))
    }

    // `noteEvent()`.
    fn event(
        &self,
        kind: &str,
        device: &Device,
        reason: &str,
        extra: Json,
    ) -> Step {
        let mut row = json!({
            "at": self.world.now_ms(), "kind": kind, "device": device.id,
            "ownerKind": device.owner_kind,
            "method": device.enrolment.method, "reason": reason,
        });
        if let (Some(row), Json::Object(extra)) = (row.as_object_mut(), extra) {
            row.extend(extra);
        }
        Step::Event(row)
    }

    // `credentialChanged()`; no key is the Native SSO secret.
    fn credential_changed(
        &self,
        device: &Device,
        change: &str,
        key: Option<&Json>,
        by: &By<'_>,
        fallback: &str,
        why: &str,
    ) -> Step {
        let of = match key {
            Some(key) => Json::Object(credential_of(key)),
            None => json!({
                "credentialType": DEVICE_SECRET_CREDENTIAL_TYPE,
                "friendlyName": "Native SSO device_secret",
            }),
        };
        let did = match change {
            "create" => "was added",
            "update" => "was renewed",
            "revoke" => "was revoked",
            _ => "was removed",
        };
        let notice = self.notice(
            device,
            json!({
                "type": "credential-change", "act": "credential",
                "values": {
                    "credential_type": of["credentialType"],
                    "change_type": change,
                    "friendly_name": text(&of, "friendlyName"),
                    "x509_issuer": text(&of, "x509Issuer"),
                    "x509_serial": text(&of, "x509Serial"),
                    "fido2_aaguid": text(&of, "fido2Aaguid"),
                },
                "initiatingEntity": by.entity_or(fallback),
                "via": by.via,
                "reasonAdmin": why,
                "reasonUser": format!(
                    "A credential of your device \"{}\" {did}.",
                    device.label
                ),
            }),
        );
        Step::Signal(Signal::Device, notice)
    }

    // `sessionsRevoked()`: a person's sessions on it are over.
    fn sessions_revoked(
        &self,
        device: &Device,
        entity: &str,
        why: &str,
    ) -> Option<Step> {
        if self.owner_name(device, "person").is_empty() {
            return None;
        }
        let notice = self.notice(
            device,
            json!({
                "initiatingEntity": entity, "reasonAdmin": why,
                "reasonUser": format!(
                    "Your sessions on the device \"{}\" were ended.",
                    device.label
                ),
            }),
        );
        Some(Step::Signal(Signal::SessionsRevoked, notice))
    }

    // `afterRemoval()`.
    fn after_removal(
        &self,
        device: &Device,
        by: &By<'_>,
        fallback: &str,
        actor: &str,
        why: &str,
    ) -> Vec<Step> {
        let entity = by.entity_or(fallback);
        let id = &device.id;
        let via = match entity.as_str() {
            "admin" => format!("an administrator removing device {id}"),
            "user" => format!("the owner removing device {id}"),
            _ => format!("the removal of device {id}"),
        };
        let mut out = vec![
            Step::RevokeCertificates {
                device: id.clone(),
                keys: device.keys.clone(),
                reason: end_reason(device),
                actor: actor.to_string(),
            },
            Step::EndSessions {
                device: id.clone(),
                via,
                entity: entity.clone(),
            },
        ];
        let held = device.keys.iter().map(Some);
        let secret = (!device.secret_hash.is_empty()).then_some(None);
        out.extend(held.chain(secret).map(|key| {
            self.credential_changed(device, "delete", key, by, fallback, why)
        }));
        out.extend(self.sessions_revoked(device, &entity, why));
        out
    }

    // `linkApplication()`.
    fn link_application(&self, device: &mut Device, client_id: &str) {
        let dn = self.read().application_dn(client_id);
        if !dn.is_empty()
            && !device.applications.iter().any(|one| same_dn(one, &dn))
        {
            device.applications.push(dn);
        }
    }

    fn cap_for(&self, kind: &str) -> f64 {
        let key = if kind == "application" {
            "devices.maxPerApplication"
        } else {
            "devices.maxPerPerson"
        };
        number(self.world, key)
    }

    /// `noteRecognized()`: the application it was seen at, and its last
    /// use, which moves once per `devices.lastUsedResolutionSeconds`. True
    /// where the entry was written.
    #[tracing::instrument(level = "debug", skip(self, device))]
    pub fn note_recognized(&mut self, device: &Device, client: &str) -> bool {
        // As it is now: it was looked up before the act.
        let Some(mut now) = self.read().by_id(&device.id) else {
            return false;
        };
        if !self.is_worth_noting(&now, client) {
            return false;
        }
        self.link_application(&mut now, client);
        now.last_used = self.now();
        self.write(&now)
    }

    /// Whether [`Register::note_recognized`] would write.
    #[tracing::instrument(level = "debug", skip(self, device))]
    pub fn is_worth_noting(&self, device: &Device, client: &str) -> bool {
        worth_noting(self.world, &self.read(), device, client)
    }

    /// `noteUse()`: the Native SSO exchange.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn note_use(&mut self, id: &str, client: &str) -> bool {
        let Some(mut device) = self.read().by_id(id) else {
            return false;
        };
        device.last_used = self.now();
        self.link_application(&mut device, client);
        self.write(&device)
    }

    /// `setBrowserState()`: a remembered browser's own state.
    #[tracing::instrument(level = "debug", skip(self, state))]
    pub fn set_browser_state(&mut self, id: &str, state: &Json) -> bool {
        let Some(mut device) = self.read().by_id(id) else {
            return false;
        };
        if device.browser.is_null() || !state.is_object() {
            return false;
        }
        device.browser = state.clone();
        device.last_used = self.now();
        self.write(&device)
    }

    /// `revokeSecret()` (RFC 7009); `None` where no device holds it.
    #[tracing::instrument(level = "debug", skip(self, secret))]
    pub fn revoke_secret(
        &mut self,
        secret: &str,
        by: &By<'_>,
    ) -> Option<Vec<Step>> {
        let mut device = self.read().by_secret(secret)?;
        device.secret_hash.clear();
        device.session.clear();
        if !self.write(&device) {
            return None;
        }
        let why = format!(
            "The Native SSO device_secret of device {} was revoked (RFC \
             7009).",
            device.id
        );
        Some(vec![self.credential_changed(
            &device, "revoke", None, by, "user", &why,
        )])
    }

    /// `issueForSession()`: the device the first application of a Native
    /// SSO sign-in makes, or the one whose secret it already has. At the
    /// person's bound the one last used longest ago goes, one whose session
    /// has ended first.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn issue_for_session(
        &mut self,
        spec: &Session<'_>,
        is_live: impl Fn(&str) -> bool,
    ) -> Result<Issued, String> {
        let stored = "the directory did not store the device";
        let owner = self.read().person_dn(spec.username);
        if owner.is_empty() {
            return Err(format!(
                "there is no directory entry for \"{}\"",
                spec.username
            ));
        }
        if spec.id.is_empty() {
            return Err("the grant names no sign-on session".into());
        }
        let now = self.now();
        let known = self
            .read()
            .by_secret(spec.presented)
            .filter(|known| same_dn(&known.owner, &owner));
        if let Some(mut known) = known {
            known.session = spec.id.to_string();
            known.last_used = now;
            self.link_application(&mut known, spec.client_id);
            if !self.write(&known) {
                return Err(stored.into());
            }
            return Ok(Issued {
                secret: spec.presented.to_string(),
                device: known,
                reused: true,
                steps: Vec::new(),
            });
        }
        let mut steps = Vec::new();
        let held = self.read().owned_by(&owner);
        if held.len() as f64 >= self.cap_for("person") {
            let oldest = held
                .iter()
                .rev()
                .find(|one| one.session.is_empty() || !is_live(&one.session));
            if let Some(victim) = oldest.or(held.last()).cloned() {
                if self.delete(&victim.id, "a device delete") {
                    steps.extend(self.evicted(&victim, spec.username));
                }
                tracing::info!(
                    "devices: {} holds {} devices (devices.maxPerPerson); \
                     {}, last used {}, was removed to make room for a new \
                     one.",
                    spec.username,
                    held.len(),
                    victim.id,
                    victim.last_used
                );
            }
        }
        let secret = b64::encode(&random::or_stop(random::random_bytes(32)));
        let label = cut(spec.label, MAX_LABEL);
        let label = if label.is_empty() {
            "a device".to_string()
        } else {
            label
        };
        let mut device =
            blank(&owner, "person", label, "native-sso", &now, spec.username);
        device.secret_hash = hash_of(&secret);
        device.session = spec.id.to_string();
        self.link_application(&mut device, spec.client_id);
        if !self.write(&device) {
            return Err(stored.into());
        }
        steps.push(self.event("created", &device, "", Json::Null));
        let client = if spec.client_id.is_empty() {
            "a client"
        } else {
            spec.client_id
        };
        let why = format!(
            "A Native SSO device_secret was issued for new device {} to \
             {client}.",
            device.id
        );
        let user = By {
            entity: "user",
            ..By::default()
        };
        steps.push(
            self.credential_changed(
                &device, "create", None, &user, "user", &why,
            ),
        );
        Ok(Issued {
            secret,
            device,
            reused: false,
            steps,
        })
    }

    fn evicted(&self, victim: &Device, username: &str) -> Vec<Step> {
        let mut out = vec![
            self.event("evicted", victim, "devices.maxPerPerson", Json::Null),
            Self::audit(
                "device.evict",
                username,
                victim,
                format!(
                    "device {} removed at devices.maxPerPerson to make room \
                     for a new one",
                    victim.id
                ),
                Json::Null,
            ),
        ];
        let policy = By {
            entity: "policy",
            ..By::default()
        };
        let why = format!(
            "Device {} was removed at devices.maxPerPerson to make room for \
             a new one.",
            victim.id
        );
        out.extend(
            self.after_removal(victim, &policy, "policy", username, &why),
        );
        out
    }

    // `applyDescription()`: what a spec says of it; what it leaves out
    // stays.
    fn describe(&self, d: &mut Device, spec: &Json) -> Result<(), Refused> {
        if let Some(label) = spec.get("label") {
            let label = checked_text("label", label)?;
            d.label = if label.is_empty() {
                "a device".into()
            } else {
                label
            };
        }
        if let Some(platform) = spec.get("platform") {
            let platform = string_or(Some(platform), "");
            let platform = trim(&platform).to_lowercase();
            if !platform.is_empty() && !PLATFORMS.contains(&platform.as_str()) {
                return refused(
                    codes::STS_DEVICE_0010,
                    format!(
                        "Unknown platform \"{platform}\". The {} are: {} — \
                         or none.",
                        PLATFORMS.len(),
                        sentence(&PLATFORMS)
                    ),
                );
            }
            d.platform = platform;
        }
        if let Some(model) = spec.get("model") {
            d.model = checked_text("model", model)?;
        }
        if let Some(os) = spec.get("os") {
            d.os = checked_text("operating system", os)?;
        }
        Ok(())
    }

    // `applicationDns()`: a list, or names split at commas and spaces.
    fn applications(&self, names: &Json) -> Result<Vec<String>, Refused> {
        let names: Vec<String> = match names {
            Json::Array(list) => {
                list.iter().map(|n| string_or(Some(n), "")).collect()
            }
            other => string_or(Some(other), "")
                .split(|c: char| c == ',' || sts_credentials::js::is_space(c))
                .map(str::to_string)
                .collect(),
        };
        let mut out: Vec<String> = Vec::new();
        for name in names.iter().map(|n| trim(n)).filter(|n| !n.is_empty()) {
            let dn = self.read().owner_dn_for(name, "application");
            if dn.is_empty() {
                return refused(
                    codes::STS_DEVICE_0012,
                    format!(
                        "There is no application \"{name}\" in this realm's \
                         directory."
                    ),
                );
            }
            if !out.iter().any(|one| same_dn(one, &dn)) {
                out.push(dn);
            }
        }
        Ok(out)
    }

    // `resolveOwner()`: the DN, and the kind.
    fn owner_named(
        &self,
        owner: &Json,
        kind: &str,
    ) -> Result<(String, &'static str), Refused> {
        let kind = trim(kind);
        let Some(kind) = OWNER_KINDS.into_iter().find(|one| *one == kind)
        else {
            return refused(
                codes::STS_DEVICE_0001,
                format!(
                    "Unknown owner kind \"{kind}\". The two are: person and \
                     application."
                ),
            );
        };
        let name = string_or(Some(owner), "");
        let name = trim(&name);
        if name.is_empty() {
            return refused(
                codes::STS_DEVICE_0001,
                "Name the device's owner in `owner` — a username, or with \
                 `ownerKind` application an application's identifier.",
            );
        }
        let dn = self.read().owner_dn_for(name, kind);
        if dn.is_empty() {
            return refused(
                codes::STS_DEVICE_0001,
                format!(
                    "There is no {kind} \"{name}\" in this realm's \
                     directory to own a device."
                ),
            );
        }
        Ok((dn, kind))
    }

    // `underCap()`.
    fn under_cap(
        &self,
        owner: &str,
        kind: &str,
        except: &str,
    ) -> Result<(), Refused> {
        let held = self.read().owned_by(owner);
        let held = held.iter().filter(|d| d.id != except).count();
        if (held as f64) < self.cap_for(kind) {
            return Ok(());
        }
        let (code, setting) = if kind == "application" {
            (codes::STS_DEVICE_0003, "devices.maxPerApplication")
        } else {
            (codes::STS_DEVICE_0002, "devices.maxPerPerson")
        };
        refused(
            code,
            format!(
                "That {kind} already owns {held} device(s), which is the \
                 most this realm allows ({setting}). Remove one first."
            ),
        )
    }

    // `webauthnMaterial()`: a credential its owner enrolled.
    fn linked_credential(
        &self,
        id: &str,
        owner: &str,
        kind: &str,
    ) -> Result<Result<(String, Json), String>, Refused> {
        let username = if kind == "person" {
            self.read().owner(owner).map(|o| o.name).unwrap_or_default()
        } else {
            String::new()
        };
        let held = if username.is_empty() {
            None
        } else {
            let keys = self.world.security_keys(&username);
            keys.into_iter().find(|k| string(&k["credentialId"]) == id)
        };
        let Some(held) = held else {
            let tail = if kind == "person" {
                ""
            } else {
                " — a WebAuthn credential belongs to a person, and this \
                 device's owner is an application"
            };
            return refused(
                codes::STS_DEVICE_0015,
                format!(
                    "No security key with credential id \"{id}\" is enrolled \
                     by this device's owner{tail}."
                ),
            );
        };
        let material = json!({
            "credentialId": id,
            "aaguid": text(&held, "aaguid"),
            "attachment": text(&held, "attachment"),
        });
        Ok(jwk_thumbprint(&held["publicKeyJwk"]).map(|t| (t, material)))
    }

    // `prepareKey()`.
    fn prepare_key(
        &self,
        spec: &Json,
        owner: &str,
        owner_kind: &str,
        actor: &str,
    ) -> Result<Json, Refused> {
        let kind = text(spec, "kind");
        let kind = trim(&kind);
        if !KEY_KINDS.contains(&kind) {
            return refused(
                codes::STS_DEVICE_0004,
                format!(
                    "Unknown key kind \"{kind}\". The three are: {}.",
                    sentence(&KEY_KINDS)
                ),
            );
        }
        let label = match spec.get("label") {
            Some(label) => checked_text("key label", label)?,
            None => String::new(),
        };
        let proof = string_or(spec.get("proof"), "admin");
        let given = &spec["attestation"];
        let format = string_or(given.get("format"), "none");
        if !KEY_PROOFS.contains(&proof.as_str())
            || !ATTESTATION_FORMATS.contains(&format.as_str())
        {
            return refused(
                codes::STS_DEVICE_0004,
                format!(
                    "Unknown proof \"{proof}\" or attestation format \
                     \"{format}\"."
                ),
            );
        }
        let value = |name: &str| {
            let named = spec.get(name).filter(|v| truthy_opt(Some(v)));
            let given = string_or(named.or(spec.get("value")), "");
            trim(&given).to_string()
        };
        let read = match kind {
            "x509" => x509_material(&value("certificate")),
            "jwk" => {
                let none = Json::Null;
                let given =
                    spec.get("jwk").or(spec.get("value")).unwrap_or(&none);
                jwk_material(given)?
            }
            _ => self.linked_credential(
                &value("credentialId"),
                owner,
                owner_kind,
            )?,
        };
        let (thumbprint, material) = match read {
            Ok(read) => read,
            Err(e) => {
                return refused(
                    codes::STS_DEVICE_0004,
                    format!("That {kind} key could not be read: {e}"),
                )
            }
        };
        let now = self.now();
        let attested = given["level"] == "attested";
        let mut attestation = json!({
            "level": if attested { "attested" } else { "self-asserted" },
            "format": format,
            "summary": cut(&text(given, "summary"), 500),
            "verifiedAt": if attested {
                string_or(given.get("verifiedAt"), &now)
            } else {
                String::new()
            },
        });
        if let Some(serials) = given["chainSerials"].as_array() {
            let serials: Vec<String> =
                serials.iter().take(10).map(string).collect();
            attestation["chainSerials"] = json!(serials);
        }
        if given["revocation"].is_object() {
            attestation["revocation"] = given["revocation"].clone();
        }
        if given["freshness"].is_object() {
            attestation["freshness"] = json!({
                "status": text(&given["freshness"], "status"),
                "detail": cut(&text(&given["freshness"], "detail"), 300),
            });
        }
        let id = b64::encode(&random::or_stop(random::random_bytes(9)));
        Ok(json!({
            "id": format!("k-{id}"),
            "kind": kind, "thumbprint": thumbprint,
            "label": if label.is_empty() {
                format!("{kind} key")
            } else {
                label
            },
            "added": now, "addedBy": actor, "proof": proof,
            "attestation": attestation, "material": material,
        }))
    }

    // `keyTaken()`: a key identifies one device.
    fn not_taken(&self, key: &Json) -> Result<(), Refused> {
        let thumbprint = string(&key["thumbprint"]);
        self.world.hold_key(&thumbprint)?;
        match self.read().by_key(&thumbprint, "") {
            Some(holder) => refused(
                codes::STS_DEVICE_0005,
                format!(
                    "That key ({} {thumbprint}) is already registered to \
                     device {}: a key identifies ONE device.",
                    string(&key["kind"]),
                    holder.id
                ),
            ),
            None => Ok(()),
        }
    }

    /// `create()`.
    #[tracing::instrument(level = "debug", skip(self, spec, by))]
    pub fn create(
        &mut self,
        spec: &Json,
        actor: &str,
        by: &By<'_>,
    ) -> Result<Done, Refused> {
        let method = string_or(spec.get("method"), "admin");
        if !ENROLMENT_METHODS.contains(&method.as_str())
            || method == "native-sso"
        {
            return refused(
                codes::STS_DEVICE_0010,
                format!("Unknown enrolment method \"{method}\"."),
            );
        }
        let kind = string_or(spec.get("ownerKind"), "person");
        let (owner, kind) = self.owner_named(&spec["owner"], &kind)?;
        self.under_cap(&owner, kind, "")?;
        let now = self.now();
        let label = "a device".to_string();
        let mut device = blank(&owner, kind, label, &method, &now, actor);
        let none = Vec::new();
        let specs = spec["keys"].as_array().unwrap_or(&none);
        if method == "browser" {
            if !spec["browser"].is_object() || !specs.is_empty() {
                return refused(
                    codes::STS_DEVICE_0044,
                    "A remembered browser is registered with its state and \
                     no keys.",
                );
            }
            device.browser = spec["browser"].clone();
            device.attestation = "bearer".into();
        }
        self.describe(&mut device, spec)?;
        if let Some(names) = spec.get("applications") {
            device.applications = self.applications(names)?;
        }
        let max = number(self.world, "devices.maxKeysPerDevice");
        if specs.len() as f64 > max {
            return refused(
                codes::STS_DEVICE_0006,
                format!(
                    "A device holds at most {} keys \
                     (devices.maxKeysPerDevice).",
                    number_text(max)
                ),
            );
        }
        for one in specs {
            let key = self.prepare_key(one, &owner, kind, actor)?;
            let twice = |k: &Json| k["thumbprint"] == key["thumbprint"];
            if device.keys.iter().any(twice) {
                return refused(
                    codes::STS_DEVICE_0005,
                    "The same key is named twice.",
                );
            }
            self.not_taken(&key)?;
            device.keys.push(key);
        }
        if !self.write(&device) {
            return refused(
                codes::STS_DEVICE_0009,
                "The directory did not store the device (it may hold its \
                 maximum of entries).",
            );
        }
        let mut steps = vec![self.event("created", &device, "", Json::Null)];
        if !android_marker_of(&device.keys).is_empty() {
            steps.push(Step::Android(format!("device {}", device.id)));
        }
        steps.push(Self::audit(
            "device.create",
            actor,
            &device,
            format!(
                "device {} registered ({method}) for {}",
                device.id, device.owner
            ),
            json!({ "method": method, "keys": device.keys.len() }),
        ));
        if !by.quiet {
            let fallback = if method == "portal" { "user" } else { "admin" };
            let why = format!(
                "Device {} was registered ({method}) holding this key.",
                device.id
            );
            steps.extend(device.keys.iter().map(|key| {
                self.credential_changed(
                    &device,
                    "create",
                    Some(key),
                    by,
                    fallback,
                    &why,
                )
            }));
        }
        Ok(Done {
            message: format!("Device {} is registered.", device.id),
            device: self.again(device),
            steps,
            ..Done::default()
        })
    }

    /// `update()`. A new owner does not get the Native SSO secret: it was
    /// issued to the old one's session.
    #[tracing::instrument(level = "debug", skip(self, changes))]
    pub fn update(
        &mut self,
        id: &str,
        changes: &Json,
        actor: &str,
    ) -> Result<Done, Refused> {
        let Some(mut device) = self.read().by_id(id) else {
            return no_device(id);
        };
        let mut steps = Vec::new();
        let mut changed = Vec::new();
        let named = changes.get("owner").map(string);
        if named.is_some_and(|owner| !trim(&owner).is_empty()) {
            let kind = string_or(changes.get("ownerKind"), &device.owner_kind);
            let (owner, kind) = self.owner_named(&changes["owner"], &kind)?;
            if !same_dn(&owner, &device.owner) {
                self.under_cap(&owner, kind, &device.id)?;
                if !device.secret_hash.is_empty() {
                    let admin = By {
                        entity: "admin",
                        ..By::default()
                    };
                    let why = format!(
                        "Device {} was given to another owner, and its \
                         Native SSO device_secret went with the old owner's \
                         session.",
                        device.id
                    );
                    steps.push(self.credential_changed(
                        &device, "revoke", None, &admin, "admin", &why,
                    ));
                }
                device.owner = owner;
                device.owner_kind = kind.to_string();
                device.secret_hash.clear();
                device.session.clear();
                changed.push("owner");
            }
        }
        let said = |d: &Device| {
            [&d.label, &d.platform, &d.model, &d.os].map(String::clone)
        };
        let before = said(&device);
        self.describe(&mut device, changes)?;
        if before != said(&device) {
            changed.push("description");
        }
        if let Some(names) = changes.get("applications") {
            device.applications = self.applications(names)?;
            changed.push("applications");
        }
        if !self.write(&device) {
            return not_stored("the change");
        }
        let what = if changed.is_empty() {
            "nothing".to_string()
        } else {
            changed.join(", ")
        };
        steps.push(Self::audit(
            "device.update",
            actor,
            &device,
            format!("device {} changed: {what}", device.id),
            json!({ "changed": changed }),
        ));
        let tail = if changed.contains(&"owner") {
            " under its new owner, without the Native SSO secret the old \
             owner's session held"
        } else {
            ""
        };
        Ok(Done {
            message: format!("Device {} is saved{tail}.", device.id),
            device: self.again(device),
            changed,
            steps,
            ..Done::default()
        })
    }

    /// `remove()`: `owner` is the person whose it has to be, where one of
    /// them asks.
    #[tracing::instrument(level = "debug", skip(self, by))]
    pub fn remove(
        &mut self,
        id: &str,
        owner: Option<&str>,
        actor: &str,
        by: &By<'_>,
    ) -> Result<Done, Refused> {
        let device = self.read().by_id(id);
        let theirs = |d: &Device| {
            owner.is_none_or(|name| {
                same_dn(&d.owner, &self.read().person_dn(name))
            })
        };
        let Some(device) = device.filter(theirs) else {
            let tail = if owner.is_some() { " is yours" } else { "" };
            return refused(
                codes::STS_DEVICE_0007,
                format!("no device with that id{tail}."),
            );
        };
        if !self.delete(&device.id, "a device delete") {
            return refused(
                codes::STS_DEVICE_0009,
                "the directory did not remove it.",
            );
        }
        let actor = if actor.is_empty() {
            owner.unwrap_or("")
        } else {
            actor
        };
        let mut steps = vec![
            self.event("removed", &device, "", Json::Null),
            Self::audit(
                "device.delete",
                actor,
                &device,
                format!("device {} removed", device.id),
                Json::Null,
            ),
        ];
        if !by.quiet {
            let fallback = if owner.is_some() { "user" } else { "admin" };
            let why =
                format!("Device {} was removed from the register.", device.id);
            steps
                .extend(self.after_removal(&device, by, fallback, actor, &why));
        }
        Ok(Done {
            removed: device.id.clone(),
            device,
            steps,
            ..Done::default()
        })
    }

    /// `forgetOwner()`: the devices of a person whose entry went. `door`
    /// says how it went. How many could not be removed is the second.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn forget_owner(
        &mut self,
        owner_dn: &str,
        door: &str,
    ) -> (usize, usize, Vec<Step>) {
        let mut steps = Vec::new();
        let (mut removed, mut failed) = (0, 0);
        for device in self.read().owned_by(owner_dn) {
            let id = &device.id;
            if !self.delete(id, "a device delete") {
                failed += 1;
                tracing::error!(
                    "{}devices: device {id} of the deleted person \
                     {owner_dn} was not removed, so a person made again \
                     under the name owns it; remove it on the Devices page.",
                    sts_core::log::tag(codes::STS_DEVICE_0053)
                );
                continue;
            }
            removed += 1;
            steps.push(self.event(
                "removed",
                &device,
                "owner deleted",
                Json::Null,
            ));
            steps.push(Self::audit(
                "device.delete",
                "",
                &device,
                format!(
                    "device {id} removed: its owner {owner_dn} was deleted \
                     ({door})"
                ),
                Json::Null,
            ));
            steps.push(Step::RevokeCertificates {
                device: id.clone(),
                keys: device.keys.clone(),
                reason: end_reason(&device),
                actor: "system".into(),
            });
        }
        (removed, failed, steps)
    }

    /// `addKey()`.
    #[tracing::instrument(level = "debug", skip(self, spec, by))]
    pub fn add_key(
        &mut self,
        id: &str,
        spec: &Json,
        actor: &str,
        by: &By<'_>,
    ) -> Result<Done, Refused> {
        let Some(mut device) = self.read().by_id(id) else {
            return no_device(id);
        };
        if device.keys.len() as f64
            >= number(self.world, "devices.maxKeysPerDevice")
        {
            return refused(
                codes::STS_DEVICE_0006,
                format!(
                    "This device already holds {} keys, the most this realm \
                     allows (devices.maxKeysPerDevice). Remove one first.",
                    device.keys.len()
                ),
            );
        }
        let key =
            self.prepare_key(spec, &device.owner, &device.owner_kind, actor)?;
        self.not_taken(&key)?;
        device.keys.push(key.clone());
        if !self.write(&device) {
            return not_stored("the key");
        }
        let kind = string(&key["kind"]);
        let mut steps = Vec::new();
        if is_android_recheckable(&key) {
            steps.push(Step::Android(format!("a key of device {}", device.id)));
        }
        steps.push(Self::audit(
            "device.key-add",
            actor,
            &device,
            format!("a {kind} key was added to device {}", device.id),
            json!({
                "key": key["id"], "thumbprint": key["thumbprint"],
                "proof": key["proof"],
            }),
        ));
        let (change, did) = if by.renewal {
            ("update", "re-issued for")
        } else {
            ("create", "added to")
        };
        let why = format!(
            "A {kind} key was {did} device {} ({}).",
            device.id,
            string(&key["proof"])
        );
        steps.push(self.credential_changed(
            &device,
            change,
            Some(&key),
            by,
            "admin",
            &why,
        ));
        device.attestation = level_of(&device.keys, false).to_string();
        Ok(Done {
            message: format!("The {kind} key is added."),
            device,
            key: Some(key),
            steps,
            ..Done::default()
        })
    }

    /// `removeKey()`: by its id or its thumbprint.
    #[tracing::instrument(level = "debug", skip(self, by))]
    pub fn remove_key(
        &mut self,
        id: &str,
        key_id: &str,
        actor: &str,
        by: &By<'_>,
    ) -> Result<Done, Refused> {
        let Some(mut device) = self.read().by_id(id) else {
            return no_device(id);
        };
        let at = device
            .keys
            .iter()
            .position(|k| k["id"] == key_id || k["thumbprint"] == key_id);
        let Some(at) = at else {
            return refused(
                codes::STS_DEVICE_0008,
                format!("Device {} holds no key \"{key_id}\".", device.id),
            );
        };
        let key = device.keys.remove(at);
        if !self.write(&device) {
            return not_stored("the change");
        }
        let kind = string(&key["kind"]);
        let reason = if by.renewal {
            "superseded"
        } else {
            end_reason(&device)
        };
        let mut steps = vec![
            Self::audit(
                "device.key-remove",
                actor,
                &device,
                format!("a {kind} key was removed from device {}", device.id),
                json!({ "key": key["id"], "thumbprint": key["thumbprint"] }),
            ),
            Step::RevokeCertificates {
                device: device.id.clone(),
                keys: vec![key.clone()],
                reason,
                actor: actor.to_string(),
            },
        ];
        if !by.renewal {
            let why =
                format!("A {kind} key was removed from device {}.", device.id);
            steps.push(self.credential_changed(
                &device,
                "delete",
                Some(&key),
                by,
                "admin",
                &why,
            ));
        }
        Ok(Done {
            message: format!("The {kind} key is removed."),
            device,
            removed: string(&key["id"]),
            steps,
            ..Done::default()
        })
    }

    /// `setCompliance()`: by an administrator, an MDM feed, a received CAEP
    /// event or the test control. A receiver knows two states, so one that
    /// is not known to be compliant is not, and is told only what moved.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn set_compliance(
        &mut self,
        id: &str,
        status: &str,
        source: &str,
        actor: &str,
        reason: &str,
    ) -> Result<Done, Refused> {
        if !COMPLIANCE_STATES.contains(&status)
            || !COMPLIANCE_SOURCES.contains(&source)
        {
            return refused(
                codes::STS_DEVICE_0011,
                format!(
                    "A compliance status is one of {}, set by one of {}.",
                    sentence(&COMPLIANCE_STATES),
                    sentence(&COMPLIANCE_SOURCES)
                ),
            );
        }
        let Some(mut device) = self.read().by_id(id) else {
            return no_device(id);
        };
        if status == "compliant" && device.attestation == "bearer" {
            return refused(
                codes::STS_DEVICE_0039,
                format!(
                    "Device {} is known only by a remembered browser's \
                     cookie, which proves no key, so it cannot be marked \
                     compliant.",
                    device.id
                ),
            );
        }
        let previous =
            std::mem::replace(&mut device.compliance, status.to_string());
        let why = cut(reason, 500);
        device.compliance_change = json!({
            "status": status, "previous": previous, "at": self.now(),
            "source": source, "actor": actor, "reason": why,
        });
        if !self.write(&device) {
            return not_stored("the change");
        }
        let mut steps = vec![Self::audit(
            "device.compliance",
            actor,
            &device,
            format!(
                "device {} is {status} (was {previous}, by {source})",
                device.id
            ),
            json!({
                "previous": previous, "status": status, "source": source,
            }),
        )];
        let moved = previous != status;
        if moved {
            let extra = json!({
                "source": source, "previous": previous, "status": status,
            });
            steps.push(self.event("compliance", &device, &why, extra));
        }
        let wire = |state: &str| {
            if state == "compliant" {
                "compliant"
            } else {
                "not-compliant"
            }
        };
        let signalled = wire(&previous) != wire(status);
        if signalled {
            let whose = match source {
                "mdm" => "the MDM feed",
                "test-control" => "the development test control",
                "caep" => "a received CAEP event",
                _ => "an administrator",
            };
            let reason = if why.is_empty() {
                format!(
                    "Device {} was reported {status} by {whose}.",
                    device.id
                )
            } else {
                why
            };
            let meets = if status == "compliant" {
                "meets"
            } else {
                "no longer meets"
            };
            let entity = if source == "admin" { "admin" } else { "system" };
            let notice = self.notice(
                &device,
                json!({
                    "type": "device-compliance-change",
                    "act": "compliance",
                    "values": {
                        "previous_status": wire(&previous),
                        "current_status": wire(status),
                    },
                    "initiatingEntity": entity,
                    "reasonAdmin": reason,
                    "reasonUser": format!(
                        "Your device \"{}\" {meets} this service's \
                         requirements.",
                        device.label
                    ),
                }),
            );
            steps.push(Step::Signal(Signal::Device, notice));
        }
        Ok(Done {
            device,
            previous,
            status: status.to_string(),
            moved,
            signalled,
            steps,
            ..Done::default()
        })
    }

    /// `setRiskLevel()`: '' forgets it. The risk engine's word is not taken
    /// about a compromised device, whose level is HIGH until it is
    /// restored.
    #[tracing::instrument(level = "debug", skip(self, by))]
    pub fn set_risk_level(
        &mut self,
        id: &str,
        level: &str,
        reason: &str,
        source: &str,
        actor: &str,
        by: &By<'_>,
    ) -> Result<Done, Refused> {
        self.risk(id, level, reason, source, actor, by, None)
    }

    #[allow(clippy::too_many_arguments)]
    fn risk(
        &mut self,
        id: &str,
        level: &str,
        reason: &str,
        source: &str,
        actor: &str,
        by: &By<'_>,
        before_compromise: Option<&str>,
    ) -> Result<Done, Refused> {
        let wanted = level.to_uppercase();
        if (!wanted.is_empty() && !RISK_LEVELS.contains(&wanted.as_str()))
            || !RISK_SOURCES.contains(&source)
        {
            return refused(
                codes::STS_DEVICE_0033,
                format!(
                    "A device's risk level is one of {} (or empty, to \
                     forget it), set by one of {}.",
                    sentence(&RISK_LEVELS),
                    sentence(&RISK_SOURCES)
                ),
            );
        }
        let Some(mut device) = self.read().by_id(id) else {
            return no_device(id);
        };
        let previous = device.risk_level.clone();
        if source == "risk" && device.status == "compromised" {
            return Ok(Done {
                device,
                status: previous.clone(),
                previous,
                held: true,
                ..Done::default()
            });
        }
        let moved = previous != wanted;
        let mut steps = Vec::new();
        let or = |value: &str| {
            if value.is_empty() {
                "unassessed"
            } else {
                value
            }
            .to_string()
        };
        if moved {
            device.risk_level.clone_from(&wanted);
            device.risk_change = json!({
                "level": wanted, "previous": previous, "at": self.now(),
                "source": source, "actor": actor,
                "reason": cut(reason, 500),
            });
            if let Some(before) = before_compromise {
                device.risk_change["beforeCompromise"] = json!(before);
            }
            if !self.write(&device) {
                return not_stored("the change");
            }
            steps.push(Self::audit(
                "device.risk",
                if actor.is_empty() { source } else { actor },
                &device,
                format!(
                    "device {}'s risk level is {} (was {}, by {source})",
                    device.id,
                    or(&wanted),
                    or(&previous)
                ),
                json!({
                    "previous": previous, "level": wanted, "source": source,
                }),
            ));
        }
        if moved && !wanted.is_empty() {
            let mut values = json!({
                "principal": "DEVICE", "current_level": wanted,
            });
            if !previous.is_empty() {
                values["previous_level"] = json!(previous);
            }
            let mut because = String::new();
            if !reason.is_empty() {
                values["risk_reason"] = json!(cut(reason, 500));
                because = format!(" ({reason})");
            }
            let fallback = if source == "admin" { "admin" } else { "system" };
            let notice = self.notice(
                &device,
                json!({
                    "type": "risk-level-change", "act": "risk",
                    "values": values,
                    "initiatingEntity": by.entity_or(fallback),
                    "reasonAdmin": format!(
                        "Device {}'s risk level went from {} to {wanted}\
                         {because}.",
                        device.id,
                        or(&previous)
                    ),
                    "reasonUser": format!(
                        "The risk this service sees in your device \"{}\" \
                         changed.",
                        device.label
                    ),
                }),
            );
            steps.push(Step::Signal(Signal::Device, notice));
        }
        Ok(Done {
            device,
            previous,
            status: wanted,
            moved,
            steps,
            ..Done::default()
        })
    }

    /// `setStatus()`. A device marked compromised ends everything its keys
    /// were trusted with; restored, it has its risk level back and nothing
    /// else.
    #[tracing::instrument(level = "debug", skip(self, by))]
    pub fn set_status(
        &mut self,
        id: &str,
        status: &str,
        actor: &str,
        reason: &str,
        by: &By<'_>,
    ) -> Result<Done, Refused> {
        if !STATUSES.contains(&status) {
            return refused(
                codes::STS_DEVICE_0011,
                format!("A device's status is {}.", sentence(&STATUSES)),
            );
        }
        let Some(mut device) = self.read().by_id(id) else {
            return no_device(id);
        };
        let previous =
            std::mem::replace(&mut device.status, status.to_string());
        let why = cut(reason, 500);
        let compromising = status == "compromised" && previous != status;
        let had_secret = !device.secret_hash.is_empty();
        device.status_change = json!({
            "status": status, "previous": previous, "at": self.now(),
            "actor": actor, "reason": why,
        });
        if compromising {
            device.secret_hash.clear();
            device.session.clear();
        }
        if !self.write(&device) {
            return not_stored("the change");
        }
        let mut steps = vec![Self::audit(
            "device.update",
            actor,
            &device,
            format!("device {} is {status} (was {previous})", device.id),
            json!({ "previous": previous, "status": status }),
        )];
        if compromising {
            steps.extend(
                self.compromised(&device, had_secret, actor, &why, by)?,
            );
        } else if status == "active"
            && previous == "compromised"
            && device.risk_change["source"] == "compromise"
        {
            let level = text(&device.risk_change, "beforeCompromise");
            let entity = by.entity_or("admin");
            let by = By {
                entity: &entity,
                ..By::default()
            };
            let reason = "the device was restored to active";
            let risk = self.set_risk_level(
                &device.id,
                &level,
                reason,
                "compromise",
                actor,
                &by,
            )?;
            steps.extend(risk.steps);
        }
        Ok(Done {
            device: self.again(device),
            previous,
            status: status.to_string(),
            secret_revoked: compromising && had_secret,
            moved: compromising,
            steps,
            ..Done::default()
        })
    }

    // `compromised()`.
    fn compromised(
        &mut self,
        device: &Device,
        had_secret: bool,
        actor: &str,
        why: &str,
        by: &By<'_>,
    ) -> Result<Vec<Step>, Refused> {
        let id = &device.id;
        let entity = by.entity_or("admin");
        let tail = if why.is_empty() {
            String::new()
        } else {
            format!(": {why}")
        };
        let reason = format!("Device {id} was marked compromised{tail}.");
        let mut out = Vec::new();
        if had_secret {
            out.push(self.credential_changed(
                device, "revoke", None, by, "admin", &reason,
            ));
        }
        let via = if entity == "admin" {
            format!("an administrator marking device {id} compromised")
        } else {
            format!("device {id} being marked compromised")
        };
        out.extend([
            Step::RevokeCertificates {
                device: id.clone(),
                keys: device.keys.clone(),
                reason: "keyCompromise",
                actor: actor.to_string(),
            },
            Step::EndSessions {
                device: id.clone(),
                via,
                entity: entity.clone(),
            },
            Step::EndGrants {
                device: id.clone(),
                bound: bound_by(&device.keys),
                entity: entity.clone(),
                actor: actor.to_string(),
                why: reason.clone(),
            },
        ]);
        let of = By {
            entity: &entity,
            ..By::default()
        };
        let before = device.risk_level.clone();
        let risk = self.risk(
            id,
            "HIGH",
            "DEVICE_COMPROMISED",
            "compromise",
            actor,
            &of,
            Some(&before),
        )?;
        out.extend(risk.steps);
        if !self.owner_name(device, "person").is_empty() {
            let mut types: Vec<String> = Vec::new();
            for key in &device.keys {
                let kind = string(&credential_of(key)["credentialType"]);
                if !types.contains(&kind) {
                    types.push(kind);
                }
            }
            if had_secret {
                types.push(DEVICE_SECRET_CREDENTIAL_TYPE.into());
            }
            for kind in types {
                let notice = self.notice(
                    device,
                    json!({
                        "credentialType": kind,
                        "initiatingEntity": entity,
                        "reasonAdmin": reason,
                        "reasonUser": format!(
                            "A credential held by your device \"{}\" is no \
                             longer trusted.",
                            device.label
                        ),
                    }),
                );
                out.push(Step::Signal(Signal::CredentialCompromised, notice));
            }
            out.extend(self.sessions_revoked(device, &entity, &reason));
        }
        Ok(out)
    }

    /// `downgradeKeyAttestation()`: Google's list marks a certificate of
    /// the key's chain. `None` where the key is attested no more anyway.
    #[tracing::instrument(level = "debug", skip(self, revocation))]
    pub fn downgrade_attestation(
        &mut self,
        id: &str,
        key_id: &str,
        revocation: &Json,
    ) -> Result<Option<Done>, Refused> {
        let device = self.read().by_id(id);
        let at = device
            .as_ref()
            .and_then(|d| d.keys.iter().position(|k| k["id"] == key_id));
        let (Some(mut device), Some(at)) = (device, at) else {
            return refused(
                codes::STS_DEVICE_0007,
                format!(
                    "There is no device \"{id}\" with the key \"{key_id}\"."
                ),
            );
        };
        if !is_attested(&device.keys[at]) {
            return Ok(None);
        }
        let of = |name: &str, or: &str| string_or(revocation.get(name), or);
        let because = if has(revocation, "reason") {
            format!(" ({})", of("reason", ""))
        } else {
            String::new()
        };
        let why = format!(
            "Google's Android attestation status list {} marks certificate \
             {} of its chain {}{because}",
            of("listVersion", ""),
            of("serial", "?"),
            of("status", "revoked").to_uppercase()
        );
        let attestation = &mut device.keys[at]["attestation"];
        let was = text(attestation, "summary");
        attestation["level"] = json!("self-asserted");
        attestation["verifiedAt"] = json!("");
        attestation["summary"] =
            json!(cut(&format!("{was} DOWNGRADED: {why}."), 500));
        attestation["revocation"] = if revocation.is_object() {
            revocation.clone()
        } else {
            json!({})
        };
        let key = device.keys[at].clone();
        let before = std::mem::replace(
            &mut device.attestation,
            level_of(&device.keys, false).to_string(),
        );
        if !self.write(&device) {
            return not_stored(&format!("device {}", device.id));
        }
        let level = device.attestation.clone();
        let mut steps = vec![Self::audit(
            "device.attestation-revoked",
            "system",
            &device,
            format!(
                "the key {key_id} of device {} is self-asserted now: {why}",
                device.id
            ),
            json!({
                "keyId": key_id, "levelBefore": before, "level": level,
                "errorCode": codes::STS_DEVICE_0047.as_str(),
            }),
        )];
        steps.push(self.credential_changed(
            &device,
            "update",
            Some(&key),
            &By::default(),
            "system",
            &format!("Its attestation was revoked: {why}."),
        ));
        tracing::warn!(
            "{}devices: the key {key_id} of device {} is no longer \
             attested: {why}.",
            sts_core::log::tag(codes::STS_DEVICE_0047),
            device.id
        );
        Ok(Some(Done {
            device,
            previous: before,
            status: level,
            moved: true,
            steps,
            ..Done::default()
        }))
    }
}

/// Whether a recognition is written down: at an application it was not seen
/// at, or once its last use is old enough. Asked of a reading first, so a
/// recognition that writes nothing takes no turn at the directory.
#[tracing::instrument(level = "debug", skip_all)]
pub fn worth_noting(
    world: &dyn World,
    reader: &Reader<'_>,
    device: &Device,
    client: &str,
) -> bool {
    let resolution =
        number(world, "devices.lastUsedResolutionSeconds") * 1000.0;
    let last = chrono::DateTime::parse_from_rfc3339(&device.last_used)
        .map_or(0, |at| at.timestamp_millis());
    if (world.now_ms() - last) as f64 >= resolution {
        return true;
    }
    let dn = reader.application_dn(client);
    !dn.is_empty() && !device.applications.iter().any(|one| same_dn(one, &dn))
}

fn not_stored<T>(what: &str) -> Result<T, Refused> {
    refused(
        codes::STS_DEVICE_0009,
        format!("The directory did not store {what}."),
    )
}

// Why the certificates of a device that goes are revoked.
fn end_reason(device: &Device) -> &'static str {
    if device.status == "compromised" {
        "keyCompromise"
    } else {
        "cessationOfOperation"
    }
}

// `Devices.blank()`.
fn blank(
    owner: &str,
    owner_kind: &str,
    label: String,
    method: &str,
    now: &str,
    actor: &str,
) -> Device {
    Device {
        id: random::or_stop(random::random_uuid()),
        owner: owner.to_string(),
        owner_kind: owner_kind.to_string(),
        label,
        attestation: "self-asserted".into(),
        compliance: "unknown".into(),
        status: "active".into(),
        enrolment: Enrolment {
            method: method.to_string(),
            at: now.to_string(),
            actor: actor.to_string(),
        },
        last_used: now.to_string(),
        created: now.to_string(),
        ..Device::default()
    }
}

/// `text.slice(0, max)`, in JavaScript's units.
#[tracing::instrument(level = "debug", skip_all)]
pub fn cut(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_string();
    }
    let units: Vec<u16> = text.encode_utf16().take(max).collect();
    String::from_utf16_lossy(&units)
}

// `checkedText()`, at most MAX_LABEL long.
fn checked_text(name: &str, value: &Json) -> Result<String, Refused> {
    let text = string_or_empty(Some(value));
    let text = trim(&text);
    if length(text) > MAX_LABEL || sts_credentials::js::has_control(text) {
        return refused(
            codes::STS_DEVICE_0010,
            format!(
                "A device's {name} is at most {MAX_LABEL} characters of \
                 text on one line."
            ),
        );
    }
    Ok(text.to_string())
}

type Material = Result<(String, Json), String>;

// `x509Material()`.
fn x509_material(pem: &str) -> Material {
    let thumbprint = spki_thumbprint(pem)?;
    let der = der_of(pem);
    // Node names only a PEM certificate.
    let named = if pem.contains("-----BEGIN CERTIFICATE-----") {
        certificate_identifiers(&der).and_then(|names| {
            let read = Certificate::from_der(&der).map_err(|e| e.0)?;
            Ok((names, sts_core::time::iso(read.not_after)))
        })
    } else {
        Err("it is not PEM".into())
    };
    let ((issuer, serial, subject), not_after) = named.unwrap_or_else(|e| {
        tracing::debug!("devices: a certificate is not named: {e}");
        Default::default()
    });
    Ok((
        thumbprint,
        json!({
            "certificate": pem, "subject": subject, "issuer": issuer,
            "serial": serial, "notAfter": not_after,
        }),
    ))
}

// `jwkThumbprint()`, with the sentences it throws.
fn jwk_thumbprint(jwk: &Json) -> Result<String, String> {
    if let Some(found) = keys::jwk_thumbprint(jwk) {
        return Ok(found);
    }
    let kty = string_or(jwk.get("kty"), "");
    let members: &[&str] = match kty.as_str() {
        "" => return Err("a JWK Thumbprint needs a key with a kty.".into()),
        "RSA" => &["e", "kty", "n"],
        "EC" => &["crv", "kty", "x", "y"],
        "OKP" => &["crv", "kty", "x"],
        "AKP" => &["alg", "kty", "pub"],
        _ => return Err(format!("no RFC 7638 member list for kty {kty}.")),
    };
    let missing: Vec<&str> = members
        .iter()
        .filter(|name| string_or(jwk.get(**name), "").is_empty())
        .copied()
        .collect();
    Err(format!("this {kty} key is missing {}.", missing.join(", ")))
}

// `jwkMaterial()`: the outer refusal is of a key that is not public.
fn jwk_material(value: &Json) -> Result<Material, Refused> {
    let jwk = match value {
        Json::String(text) => match json_parse(text) {
            Ok(jwk) => jwk,
            Err(e) => return Ok(Err(e)),
        },
        other => other.clone(),
    };
    if !jwk.is_object() {
        return Ok(Err("a JWK is a JSON object".into()));
    }
    let private: Vec<&str> = PRIVATE_JWK_MEMBERS
        .into_iter()
        .filter(|name| jwk.get(name).is_some())
        .collect();
    if jwk["kty"] == "oct" || !private.is_empty() {
        let what = if jwk["kty"] == "oct" {
            "is a symmetric key".to_string()
        } else {
            format!("carries the private member(s) {}", private.join(", "))
        };
        return refused(
            codes::STS_DEVICE_0004,
            format!(
                "A device key is PUBLIC material: this JWK {what}, and \
                 nothing was stored."
            ),
        );
    }
    Ok(jwk_thumbprint(&jwk)
        .map(|t| (t, json!({ "jwk": public_jwk_members(&jwk) }))))
}

// What a grant or a token may name the device's keys by
// (`endGrantsBoundTo()`).
fn bound_by(all: &[Json]) -> Bound {
    let mut out = Bound::default();
    let thumb = |key: &Json| string_or(key.get("thumbprint"), "");
    for key in all {
        let of = &key["material"];
        let named = thumb(key);
        let is_jwk = key["kind"] == "jwk";
        if !is_jwk && key["kind"] != "x509" {
            continue;
        }
        if !named.is_empty() {
            out.keys.push(named.clone());
        }
        if is_jwk {
            if !named.is_empty() {
                out.jkt.push(named);
            }
            match keys::spki_of_jwk(&of["jwk"]) {
                Ok(spki) => {
                    out.spki.push(b64::encode(&sha256(&spki)));
                }
                Err(e) => {
                    tracing::debug!("devices: a key has no SPKI: {e}");
                }
            }
        } else {
            let pem = text(of, "certificate");
            if !pem.is_empty() {
                let whole = sha256(&der_of(&pem));
                out.x5t.push(b64::encode(&whole));
            }
            if !named.is_empty() {
                out.spki.push(named);
            }
        }
    }
    out
}
