// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE PHYSICAL TOKENS OF A REALM (`common/hardware_tokens.ts`, #1955): one
//! record per YubiKey or smart card, by vendor and serial, with the
//! credentials on it.
//!
//! **A serial is recorded only from attestation**: [`HardwareTokens::
//! record_attested`] is the one writer, and takes the evidence's source from
//! a closed list. A serial a request declared would let anybody claim
//! somebody else's key, and every later rule reads this as evidence.
//!
//! **The person's entry is the master, this register its index** (#2051).
//! Each write goes to the entries of everybody the token names and then to
//! the row. What a sign-in asks (does THIS person's key have evidence?) is
//! read off their entry, which costs one read however many tokens the realm
//! has.
//!
//! **A lost token is marked first and then retired**, each credential by
//! the [`Retire`] of its kind. A kind nobody retires is reported, not
//! skipped: the credential is still live, and the answer says which.

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::realm_store::RealmMap;

use crate::js;
use crate::ports::{Environment, Hook};

/// The attribute of a person's entry that holds their tokens.
pub const ATTRIBUTE: &str = "stsHardwareToken";
/// The store's handle.
pub const HANDLE: &str = "hardware_tokens.register";

/// The kinds of credential a token lists.
pub const CREDENTIAL_KINDS: [&str; 7] = [
    "fido",
    "x509",
    "hotp",
    "totp",
    "yubico-otp",
    "ssh",
    "openpgp",
];
/// Where a serial may come from.
pub const EVIDENCE_SOURCES: [&str; 6] = [
    "fido-enterprise-attestation",
    "piv-attestation",
    "vendor-import",
    "pskc-import",
    "yubiotp-import",
    "ssh-security-key-attestation",
];
const FORM_FACTORS: [&str; 7] = [
    "",
    "usb-a",
    "usb-c",
    "nfc",
    "lightning",
    "smart-card",
    "other",
];
const MOST_CREDENTIALS: usize = 64;
const MOST_EVIDENCE: usize = 16;
const MOST_TEXT: usize = 128;
/// The most rows of one page.
pub const MOST_ROWS: usize = 300;

/// The people a token names, and their entries. A person is their
/// `entryUUID`, so a rename moves nothing.
pub trait Holders: Send + Sync {
    /// The `entryUUID` of a username; `None` where there is no such person.
    fn id_of(&self, username: &str) -> Hook<Option<String>>;
    /// Their username now.
    fn name_of(&self, id: &str) -> Hook<Option<String>>;
    /// The values of the tokens' attribute ([`ATTRIBUTE`], or the OATH
    /// inventory's); `None` where the entry is gone.
    fn read(&self, id: &str) -> Hook<Option<Vec<String>>>;
    fn write(&self, id: &str, values: &[String]) -> Hook<()>;
}

/// Records what was done to a token.
pub trait Recorder: Send + Sync {
    fn record(&self, row: &Json);
}

/// Who reported a token lost, and whose credential is being retired.
#[derive(Debug, Clone, Default)]
pub struct Loss {
    pub actor: String,
    pub via: String,
    /// An administrator reported it, not its holder.
    pub by_admin: bool,
    /// The username whose credential this is.
    pub username: String,
}

/// Why a credential on a lost token is still live.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StillLive {
    pub code: ErrorCode,
    pub why: String,
}

/// Retires one kind of credential. Answers how many sessions it ended.
pub trait Retire: Send + Sync {
    /// The kind in the words of a page.
    fn label(&self) -> &'static str;
    fn retire(
        &self,
        token: &Json,
        credential: &Json,
        loss: &Loss,
    ) -> Result<u64, StillLive>;
}

/// Notes, before a lost token's passkeys go, that somebody is left with no
/// other: their next sign-in is held to the recovery rule (#724).
pub trait LossRecovery: Send + Sync {
    /// Whether one was noted. `lost` are the credential ids that go.
    fn note(&self, username: &str, lost: &[String]) -> bool;
}

/// A credential on a token, as its enrolment door names it.
#[derive(Debug, Clone, Default)]
pub struct OnToken {
    pub kind: &'static str,
    /// The credential id, or `sha256:<hex>` of a certificate.
    pub reference: String,
    pub family: String,
    pub label: String,
    pub algorithm: String,
    pub serial: String,
    pub thumbprint: String,
}

/// What an attestation said.
#[derive(Debug, Clone, Default)]
pub struct Evidence {
    pub source: &'static str,
    pub format: String,
    pub aaguid: String,
    pub key_id: String,
    pub detail: String,
    pub smart_card: bool,
    pub pin_policy: String,
    pub touch_policy: String,
    /// The PIV slot.
    pub slot: String,
}

/// [`HardwareTokens::record_attested`]'s subject.
#[derive(Debug, Clone, Default)]
pub struct Attested {
    pub username: String,
    pub vendor: String,
    pub serial: String,
    pub model: String,
    pub firmware: String,
    pub form_factor: String,
    pub fips: bool,
    pub credential: OnToken,
    pub evidence: Evidence,
    /// Who enrolled it, where that is not the person.
    pub actor: String,
    pub via: String,
}

/// What recorded evidence says of one credential's key. Its default is no
/// evidence.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeyEvidence {
    pub hardware: bool,
    pub smart_card: bool,
    pub token: String,
    pub source: String,
    pub pin_policy: String,
    pub touch_policy: String,
    pub firmware: String,
    pub form_factor: String,
    pub fips: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Refused {
    pub code: ErrorCode,
    pub why: String,
}

fn refused(code: ErrorCode, why: impl Into<String>) -> Refused {
    Refused {
        code,
        why: why.into(),
    }
}

/// [`HardwareTokens::list`]'s answer.
#[derive(Debug, Clone, Default)]
pub struct Page {
    pub tokens: Vec<Json>,
    pub total: usize,
}

/// `HardwareTokens.text()`.
// A hot path: every member of every record goes through it.
fn text(value: &str) -> String {
    let kept: String = value
        .chars()
        .filter(|c| !matches!(c, '\u{0}'..='\u{1f}' | '\u{7f}'))
        .collect();
    kept.trim().chars().take(MOST_TEXT).collect()
}

fn held(value: &Json, name: &str) -> String {
    js::string_or_empty(value.get(name))
}

fn hex(value: &str) -> String {
    let lower = value.to_lowercase();
    lower.chars().filter(char::is_ascii_hexdigit).collect()
}

fn rows<'a>(record: &'a Json, name: &str) -> &'a [Json] {
    record[name].as_array().map_or(&[], Vec::as_slice)
}

/// A vendor as the register keys it: Yubico is `yubico` whichever place
/// named it, so one key's FIDO and PIV evidence meet on one record.
#[tracing::instrument(level = "debug", skip_all)]
pub fn vendor_slug(vendor: &str) -> String {
    let lower = vendor.trim().to_lowercase();
    if lower.contains("yubico") {
        return "yubico".into();
    }
    let mut out = String::new();
    for c in lower.chars() {
        let kept = matches!(c, 'a'..='z' | '0'..='9' | ':' | '-');
        if kept {
            out.push(c);
        } else if !out.ends_with('\u{0}') {
            out.push('\u{0}');
        }
    }
    let out = out.replace('\u{0}', "-");
    out.trim_matches('-').chars().take(64).collect()
}

/// `<vendor>/<serial>`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn key_of(vendor: &str, serial: &str) -> String {
    format!("{}/{serial}", vendor_slug(vendor))
}

/// The vendor a FIDO attestation's serial belongs to: a serial is unique
/// per maker, and an AAGUID names one maker's model.
#[tracing::instrument(level = "debug", skip_all)]
pub fn fido_vendor(attestation: &Json) -> String {
    let vendor = held(attestation, "deviceVendor");
    let model = held(attestation, "model").to_lowercase();
    if held(attestation, "deviceSerialSource") == "yubico-extension"
        || model.contains("yubico")
        || model.contains("yubikey")
        || vendor.to_lowercase().contains("yubico")
    {
        return "yubico".into();
    }
    let slug = vendor_slug(&vendor);
    if !slug.is_empty() {
        return slug;
    }
    match held(attestation, "aaguid").to_lowercase() {
        aaguid if aaguid.is_empty() => String::new(),
        aaguid => format!("aaguid:{aaguid}"),
    }
}

/// `refOf()`: a certificate's thumbprint whole, its serial without leading
/// zeros and separators, any other reference as given.
#[tracing::instrument(level = "debug", skip_all)]
pub fn reference_of(kind: &str, reference: &str) -> String {
    let given = text(reference);
    if kind != "x509" {
        return given;
    }
    if given.to_lowercase().starts_with("sha256:") {
        let digest = hex(&given[7..]);
        return match digest.len() {
            64 => format!("sha256:{digest}"),
            _ => String::new(),
        };
    }
    let digits = hex(&given);
    match digits.trim_start_matches('0') {
        "" if !digits.is_empty() => "0".into(),
        rest => rest.into(),
    }
}

/// A value as an entry holds it: JSON with its members in order, so an
/// unchanged token compares equal.
fn stored(value: &Json) -> String {
    fn sorted(value: &Json) -> Json {
        match value {
            Json::Object(members) => {
                let members: BTreeMap<_, _> =
                    members.iter().map(|(k, v)| (k, sorted(v))).collect();
                json!(members)
            }
            Json::Array(all) => all.iter().map(sorted).collect(),
            other => other.clone(),
        }
    }
    sorted(value).to_string()
}

fn read_value(value: &str) -> Option<Json> {
    match serde_json::from_str::<Json>(value) {
        Ok(read) => read.is_object().then_some(read),
        Err(e) => {
            // Not ours: written by hand.
            tracing::debug!("Caught in read_value(): {e}");
            None
        }
    }
}

/// Everybody a record names: its holder and each credential's.
fn people_of(record: &Json) -> Vec<String> {
    let own = std::iter::once(held(record, "holder"));
    let theirs = rows(record, "credentials").iter();
    let mut out: Vec<String> = Vec::new();
    for who in own.chain(theirs.map(|c| held(c, "holder"))) {
        if !who.is_empty() && !out.contains(&who) {
            out.push(who);
        }
    }
    out
}

fn owner_of(record: &Json, credential: &Json) -> String {
    match held(credential, "holder") {
        who if who.is_empty() => held(record, "holder"),
        who => who,
    }
}

/// `entryValueOf()`: one person's value for a token, or `None` where it
/// does not name them.
#[tracing::instrument(level = "debug", skip_all)]
pub fn entry_value_of(key: &str, record: &Json, person: &str) -> Option<Json> {
    if !people_of(record).iter().any(|one| one == person) {
        return None;
    }
    let theirs: Vec<&Json> = rows(record, "credentials")
        .iter()
        .filter(|c| owner_of(record, c) == person)
        .collect();
    let status = match held(record, "status") {
        s if s.is_empty() => "active".to_string(),
        s => s,
    };
    let mut value = json!({
        "key": key, "vendor": held(record, "vendor"),
        "serial": held(record, "serial"), "model": held(record, "model"),
        "firmware": held(record, "firmware"),
        "formFactor": held(record, "formFactor"), "status": status,
        "lost": record["lost"], "holder": held(record, "holder") == person,
        "credentials": theirs, "evidence": rows(record, "evidence"),
        "registeredAt": held(record, "registeredAt"),
        "updatedAt": held(record, "updatedAt"),
    });
    if record["fips"] == json!(true) {
        value["fips"] = json!(true);
    }
    if js::truthy(&record["previousLoss"]) {
        value["previousLoss"] = record["previousLoss"].clone();
    }
    Some(value)
}

/// The last `most` of a list.
fn newest(mut all: Vec<Json>, most: usize) -> Vec<Json> {
    let over = all.len().saturating_sub(most);
    all.split_off(over)
}

pub struct HardwareTokens {
    env: Arc<dyn Environment>,
    holders: Arc<dyn Holders>,
    recorder: Arc<dyn Recorder>,
    recovery: Arc<dyn LossRecovery>,
    retirers: BTreeMap<&'static str, Arc<dyn Retire>>,
    register: RealmMap<Json>,
}

/// What [`HardwareTokens`] is made of.
pub struct Parts {
    pub env: Arc<dyn Environment>,
    pub holders: Arc<dyn Holders>,
    pub recorder: Arc<dyn Recorder>,
    pub recovery: Arc<dyn LossRecovery>,
    /// By kind. A kind that is not here is reported at each loss.
    pub retirers: BTreeMap<&'static str, Arc<dyn Retire>>,
    /// Declared under [`HANDLE`].
    pub register: RealmMap<Json>,
}

impl HardwareTokens {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(parts: Parts) -> HardwareTokens {
        HardwareTokens {
            env: parts.env,
            holders: parts.holders,
            recorder: parts.recorder,
            recovery: parts.recovery,
            retirers: parts.retirers,
            register: parts.register,
        }
    }

    // A hot path: the clock.
    fn now(&self) -> String {
        sts_core::time::iso_now()
    }

    /// '' for nobody, and for a directory that cannot be asked: neither
    /// holds a token.
    fn holder_of(&self, username: &str) -> String {
        self.holders
            .id_of(username)
            .unwrap_or_else(|e| {
                tracing::debug!("Caught in holder_of(): {e}");
                None
            })
            .unwrap_or_default()
    }

    fn name_of(&self, holder: &str) -> String {
        if holder.is_empty() {
            return String::new();
        }
        self.holders
            .name_of(holder)
            .unwrap_or_else(|e| {
                tracing::debug!("Caught in name_of(): {e}");
                None
            })
            .unwrap_or_default()
    }

    /// THE ONE WRITE: the entries, then the row. A row whose entries were
    /// not all written says so, and [`HardwareTokens::sync`] writes them.
    fn put(&self, key: &str, mut next: Json, previous: Option<&Json>) {
        let mut people = people_of(&next);
        for one in previous.map(people_of).unwrap_or_default() {
            if !people.contains(&one) {
                people.push(one);
            }
        }
        let mut whole = true;
        for person in &people {
            let value = entry_value_of(key, &next, person);
            if let Err(e) =
                project(self.holders.as_ref(), person, ("key", key), value)
            {
                tracing::warn!(
                    "{}hardware tokens: {ATTRIBUTE} of {person} could not \
                     be written for {key} ({e}); the row is marked pending \
                     and the entries job writes it again.",
                    tag(codes::STS_HWTOKEN_0015)
                );
                whole = false;
            }
        }
        if let Some(row) = next.as_object_mut() {
            if whole {
                row.remove("entrySync");
            } else {
                row.insert("entrySync".into(), json!("pending"));
            }
        }
        self.register.set(key, next);
    }

    fn audit(&self, action: &str, actor: &str, target: &str, said: Json) {
        let mut row = json!({ "action": action, "actor": actor,
                              "target": target, "outcome": "success",
                              "summary": said["summary"],
                              "detail": said["detail"] });
        if let Some(code) = said.get("errorCode") {
            row["errorCode"] = code.clone();
        }
        self.recorder.record(&row);
    }

    /// `recordAttested()`: a credential on a token, the serial taken from
    /// its attestation. Answers the token, and whether it is new.
    ///
    /// Two people with certificates of their own on one YubiKey is expected
    /// and is not blocked.
    /// The holder is whoever registered it FIRST: a second person's
    /// credential is filed under that person and moves nothing, or anybody
    /// who enrolled on a key could take its record. A lost token registered
    /// again begins a new life, with its loss kept beside it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn record_attested(
        &self,
        spec: &Attested,
    ) -> Result<(Json, bool), Refused> {
        let evidence = &spec.evidence;
        let credential = &spec.credential;
        if !EVIDENCE_SOURCES.contains(&evidence.source) {
            return Err(refused(
                codes::STS_HWTOKEN_0001,
                format!(
                    "A token's serial is recorded only from attestation \
                     ({}); \"{}\" is not one.",
                    EVIDENCE_SOURCES.join(", "),
                    text(evidence.source)
                ),
            ));
        }
        let vendor = vendor_slug(&spec.vendor);
        let serial = text(&spec.serial);
        let plain = serial.bytes().all(|b| b.is_ascii_graphic());
        if vendor.is_empty() || serial.is_empty() || serial.len() > 64 || !plain
        {
            return Err(refused(
                codes::STS_HWTOKEN_0002,
                "The attestation named no vendor and serial this register \
                 can key a token by.",
            ));
        }
        let reference = self.reference(credential)?;
        let holder = self.holder_of(&spec.username);
        if holder.is_empty() {
            return Err(refused(
                codes::STS_HWTOKEN_0004,
                format!(
                    "The person \"{}\" has no directory entry to hold a \
                     token.",
                    text(&spec.username)
                ),
            ));
        }
        let key = key_of(&vendor, &serial);
        let now = self.now();
        let was = self.register.get(&key);
        let live = was.as_ref().filter(|r| held(r, "status") != "lost");
        let created = live.is_none();
        let known = FORM_FACTORS.contains(&spec.form_factor.as_str());
        let mut base = live.cloned().unwrap_or_else(|| {
            json!({
                "vendor": vendor, "serial": serial, "holder": holder,
                "model": "", "firmware": "",
                "formFactor":
                    if known { spec.form_factor.as_str() } else { "other" },
                "credentials": [], "evidence": [], "status": "active",
                "lost": null, "registeredAt": now, "updatedAt": now,
                "previousLoss":
                    was.as_ref().map_or(Json::Null, |r| r["lost"].clone()),
            })
        });
        let first = held(&base, "holder");
        if first.is_empty() {
            base["holder"] = json!(holder);
        }
        for (name, given) in
            [("model", &spec.model), ("firmware", &spec.firmware)]
        {
            if !given.is_empty() {
                base[name] = json!(text(given));
            }
        }
        if known && !spec.form_factor.is_empty() {
            base["formFactor"] = json!(spec.form_factor);
        }
        if spec.fips {
            base["fips"] = json!(true);
        }
        let x509 = credential.kind == "x509";
        let card = evidence.smart_card || base["formFactor"] == "smart-card";
        let mut entry = self.entry(credential, &reference, &holder, &now);
        let mut proof = json!({ "source": evidence.source, "hardware": true,
                                "smartCard": x509 && card });
        for (name, given) in [
            ("pinPolicy", text(&evidence.pin_policy)),
            ("touchPolicy", text(&evidence.touch_policy)),
            ("slot", text(&evidence.slot).to_lowercase()),
        ] {
            if !given.is_empty() {
                proof[name] = json!(given);
            }
        }
        entry["evidence"] = proof;
        if x509 && !credential.serial.is_empty() {
            entry["serial"] = json!(reference_of("x509", &credential.serial));
        }
        if x509 && !credential.thumbprint.is_empty() {
            entry["thumbprint"] = json!(hex(&credential.thumbprint));
        }
        listed(&mut base, entry);
        let mut proofs = rows(&base, "evidence").to_vec();
        proofs.push(json!({
            "source": evidence.source, "at": now,
            "format": text(&evidence.format),
            "aaguid": text(&evidence.aaguid),
            "keyId": text(&evidence.key_id),
            "detail": text(&evidence.detail),
        }));
        base["evidence"] = json!(newest(proofs, MOST_EVIDENCE));
        base["updatedAt"] = json!(now);
        self.put(&key, base.clone(), was.as_ref());
        self.recorded(spec, &key, &vendor, &serial, created);
        if !created && !first.is_empty() && first != holder {
            let actor = self.actor(spec);
            self.audit(
                "hardware-token.holder-change",
                &actor,
                &spec.username,
                json!({ "summary": format!(
                            "Hardware token {key} carries a credential of a \
                             second person; its holder is unchanged"),
                        "detail": { "key": key,
                                    "holder": self.name_of(&first) } }),
            );
        }
        Ok((self.view(&key, &base, None), created))
    }

    fn actor(&self, spec: &Attested) -> String {
        match spec.actor.as_str() {
            "" => spec.username.clone(),
            actor => actor.to_string(),
        }
    }

    fn recorded(
        &self,
        spec: &Attested,
        key: &str,
        vendor: &str,
        serial: &str,
        created: bool,
    ) {
        let kind = spec.credential.kind;
        let source = spec.evidence.source;
        let (action, what) = if created {
            ("hardware-token.create", "Hardware token")
        } else {
            (
                "hardware-token.credential-add",
                "A credential was added to hardware token",
            )
        };
        self.audit(
            action,
            &self.actor(spec),
            &spec.username,
            json!({ "summary": format!(
                        "{what} {vendor} {serial} ({kind}, from {source})"),
                    "detail": { "key": key, "kind": kind, "source": source,
                                "via": spec.via } }),
        );
    }

    fn reference(&self, credential: &OnToken) -> Result<String, Refused> {
        let reference = reference_of(credential.kind, &credential.reference);
        if CREDENTIAL_KINDS.contains(&credential.kind) && !reference.is_empty()
        {
            return Ok(reference);
        }
        Err(refused(
            codes::STS_HWTOKEN_0003,
            format!(
                "Unknown credential kind \"{}\" or an empty reference. The \
                 kinds are {}.",
                text(credential.kind),
                CREDENTIAL_KINDS.join(", ")
            ),
        ))
    }

    fn entry(
        &self,
        credential: &OnToken,
        reference: &str,
        holder: &str,
        now: &str,
    ) -> Json {
        let mut entry = json!({ "kind": credential.kind, "ref": reference,
                                "holder": holder, "addedAt": now });
        for (name, given) in [
            ("family", &credential.family),
            ("label", &credential.label),
            ("algorithm", &credential.algorithm),
        ] {
            let given = text(given);
            if !given.is_empty() {
                entry[name] = json!(given);
            }
        }
        entry
    }

    /// `attachCredential()`: a credential that is NOT evidence (an escrowed
    /// key its holder loaded), listed so that a loss retires it too.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn attach(
        &self,
        key: &str,
        username: &str,
        credential: &OnToken,
        actor: &str,
    ) -> Result<Json, Refused> {
        let holder = self.holder_of(username);
        let was = self.register.get(key).filter(|record| {
            held(record, "status") == "active"
                && !holder.is_empty()
                && people_of(record).contains(&holder)
        });
        let Some(was) = was else {
            return Err(refused(
                codes::STS_PIV_0025,
                format!(
                    "No active hardware token \"{}\" is held by you.",
                    text(key)
                ),
            ));
        };
        let reference = self.reference(credential)?;
        let now = self.now();
        let mut entry = self.entry(credential, &reference, &holder, &now);
        entry["evidence"] = json!({ "source": "escrow", "hardware": false,
                                    "smartCard": false });
        let mut next = was.clone();
        listed(&mut next, entry);
        next["updatedAt"] = json!(now);
        self.put(key, next.clone(), Some(&was));
        let actor = if actor.is_empty() { username } else { actor };
        self.audit(
            "hardware-token.credential-add",
            actor,
            username,
            json!({ "summary": format!(
                        "A credential was added to hardware token {key} \
                         ({}, from escrow)", credential.kind),
                    "detail": { "key": key, "kind": credential.kind,
                                "source": "escrow" } }),
        );
        Ok(self.view(key, &next, None))
    }

    /// `noteFidoKey()`: a passkey just enrolled, where its attestation is
    /// verified, trusted and names the device.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn note_fido_key(
        &self,
        username: &str,
        key: &Json,
        actor: &str,
        via: &str,
    ) -> Option<Result<(Json, bool), Refused>> {
        let att = &key["attestation"];
        let serial = held(att, "deviceSerial");
        if serial.is_empty()
            || att["verified"] != json!(true)
            || att["trusted"] != json!(true)
        {
            return None;
        }
        let named =
            js::truthy(&key["algorithm"]) || js::truthy(&key["coseAlg"]);
        let algorithm = if named {
            held(&crate::credentials::Credentials::key_algorithm(key), "name")
        } else {
            String::new()
        };
        let aaguid = match held(att, "aaguid") {
            one if one.is_empty() => held(key, "aaguid"),
            one => one,
        };
        Some(self.record_attested(&Attested {
            username: username.into(),
            vendor: fido_vendor(att),
            serial,
            model: held(att, "model"),
            form_factor: form_factor_of(key).into(),
            credential: OnToken {
                kind: "fido",
                reference: held(key, "credentialId"),
                label: held(key, "label"),
                algorithm,
                ..OnToken::default()
            },
            evidence: Evidence {
                source: "fido-enterprise-attestation",
                format: held(att, "format"),
                aaguid,
                key_id: held(att, "attestationKeyId"),
                detail: held(att, "deviceSerialSource"),
                ..Evidence::default()
            },
            actor: actor.into(),
            via: via.into(),
            ..Attested::default()
        }))
    }

    /// This person's values, read off their entry.
    fn values_of(&self, holder: &str) -> Vec<Json> {
        if holder.is_empty() {
            return Vec::new();
        }
        match self.holders.read(holder) {
            Ok(values) => {
                let values = values.unwrap_or_default();
                values.iter().filter_map(|one| read_value(one)).collect()
            }
            // A read that failed is no evidence: the claim is not earned.
            Err(e) => {
                tracing::debug!("Caught in values_of(): {e}");
                Vec::new()
            }
        }
    }

    /// `forgetCredential()`: one that left by another door.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn forget(&self, username: &str, kind: &str, reference: &str) -> bool {
        let holder = self.holder_of(username);
        let is = |c: &Json| c["kind"] == kind && c["ref"] == reference;
        let found = self
            .values_of(&holder)
            .iter()
            .find(|value| rows(value, "credentials").iter().any(is))
            .map(|value| held(value, "key"));
        let Some(key) = found else {
            return false;
        };
        let Some(was) = self.register.get(&key) else {
            return false;
        };
        let mut next = was.clone();
        let kept = rows(&was, "credentials").iter().filter(|c| !is(c));
        next["credentials"] = kept.cloned().collect();
        next["updatedAt"] = json!(self.now());
        self.put(&key, next, Some(&was));
        true
    }

    /// `byKey()`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn by_key(&self, key: &str) -> Option<Json> {
        let record = self.register.get(key)?;
        Some(self.view(key, &record, None))
    }

    /// `tokensOf()`: a person's tokens, with their own credentials.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn tokens_of(&self, username: &str) -> Vec<Json> {
        let holder = self.holder_of(username);
        let mut out: Vec<Json> = self
            .values_of(&holder)
            .iter()
            .filter_map(|value| {
                let key = held(value, "key");
                let record = self.register.get(&key)?;
                people_of(&record)
                    .contains(&holder)
                    .then(|| self.view(&key, &record, Some(&holder)))
            })
            .collect();
        newest_first(&mut out);
        out
    }

    /// `list()`: the realm's tokens, or those a serial or a username names.
    /// An administrator's page, never a request's path.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn list(
        &self,
        q: &str,
        status: &str,
        offset: usize,
        limit: usize,
    ) -> Page {
        let q = text(q);
        let mut out = if q.is_empty() {
            Vec::new()
        } else {
            self.tokens_of(&q)
        };
        let person: HashSet<String> =
            out.iter().map(|one| held(one, "key")).collect();
        let mut others: Vec<Json> = self
            .register
            .entries()
            .iter()
            .filter(|(key, record)| {
                q.is_empty()
                    || (held(record, "serial") == q && !person.contains(key))
            })
            .map(|(key, record)| self.view(key, record, None))
            .collect();
        newest_first(&mut others);
        out.append(&mut others);
        if matches!(status, "active" | "lost") {
            out.retain(|one| one["status"] == status);
        }
        let limit = limit.clamp(1, MOST_ROWS);
        Page {
            total: out.len(),
            tokens: out.into_iter().skip(offset).take(limit).collect(),
        }
    }

    /// `evidenceFor()`, of a credential of `username`: only an ACTIVE
    /// token's, and never a card-authentication key's (slot 9e), which
    /// works without a PIN.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn evidence_for(
        &self,
        username: &str,
        kind: &str,
        reference: &str,
    ) -> KeyEvidence {
        let wanted = reference_of(kind, reference);
        if wanted.is_empty() {
            return KeyEvidence::default();
        }
        let holder = self.holder_of(username);
        if holder.is_empty() {
            return KeyEvidence::default();
        }
        for value in self.values_of(&holder) {
            let credentials = rows(&value, "credentials");
            let found = credentials
                .iter()
                .find(|c| c["kind"] == kind && c["ref"] == wanted);
            let Some(found) = found else {
                continue;
            };
            // The entry can be written by another door until the observer
            // puts it back, so the register has the last word, and it says
            // whose the credential is.
            let key = held(&value, "key");
            let confirmed = self.register.get(&key).filter(|record| {
                record["status"] == "active"
                    && owner_of(record, found) == holder
                    && rows(record, "credentials").contains(found)
            });
            let proof = &found["evidence"];
            let Some(record) = confirmed.filter(|_| proof["slot"] != "9e")
            else {
                return KeyEvidence::default();
            };
            return KeyEvidence {
                hardware: proof["hardware"] == json!(true),
                smart_card: proof["smartCard"] == json!(true),
                token: key,
                source: held(proof, "source"),
                pin_policy: held(proof, "pinPolicy"),
                touch_policy: held(proof, "touchPolicy"),
                firmware: held(&record, "firmware"),
                form_factor: held(&record, "formFactor"),
                fips: record["fips"] == json!(true),
            };
        }
        KeyEvidence::default()
    }

    /// `certificateEvidence()`: by the SHA-256 thumbprint. A row filed by
    /// serial alone (before the #1955 review) counts only where it names
    /// this thumbprint: a serial is unique per issuer only.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn certificate_evidence(
        &self,
        username: &str,
        thumbprint: &str,
        serial: &str,
    ) -> KeyEvidence {
        let thumb = hex(thumbprint);
        if thumb.len() != 64 {
            return KeyEvidence::default();
        }
        let by_print =
            self.evidence_for(username, "x509", &format!("sha256:{thumb}"));
        if !by_print.token.is_empty() || serial.is_empty() {
            return by_print;
        }
        let old = self.evidence_for(username, "x509", serial);
        let wanted = reference_of("x509", serial);
        let same = self.register.get(&old.token).is_some_and(|record| {
            rows(&record, "credentials").iter().any(|c| {
                c["ref"] == json!(wanted) && c["thumbprint"] == json!(thumb)
            })
        });
        if same {
            old
        } else {
            KeyEvidence::default()
        }
    }

    /// `inferenceAllowed()`: `hardwareTokens.hardwareClaims` is not
    /// `evidence`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn inference_allowed(&self) -> bool {
        self.env.setting("hardwareTokens.hardwareClaims") != "evidence"
    }

    /// `certificateAmr()`: what a certificate sign-in earns.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn certificate_amr(
        &self,
        username: &str,
        thumbprint: &str,
        serial: &str,
    ) -> Vec<&'static str> {
        let proof = self.certificate_evidence(username, thumbprint, serial);
        match (proof.hardware, proof.smart_card) {
            (true, true) => vec!["hwk", "sc"],
            (true, false) => vec!["hwk"],
            _ => vec!["swk"],
        }
    }

    /// `fidoAmr()`: under `evidence`, `hwk` only where the passkey's
    /// attestation was verified and trusted. A synced passkey proves a key,
    /// not where it lives.
    #[tracing::instrument(level = "debug", skip(self, key))]
    pub fn fido_amr(&self, username: &str, key: &Json) -> &'static str {
        if self.inference_allowed() {
            return "hwk";
        }
        let id = held(key, "credentialId");
        let att = &key["attestation"];
        let trusted =
            att["verified"] == json!(true) && att["trusted"] == json!(true);
        if trusted || self.evidence_for(username, "fido", &id).hardware {
            "hwk"
        } else {
            "swk"
        }
    }

    /// `tokenKeyOf()`: a token's key, or a credential's on it. An importer
    /// answers its own key, `<vendor>/<serial>/<key id>` (#2095), whose
    /// token is what stands before the key id.
    fn token_key_of(&self, given: &str) -> String {
        if self.register.has(given) {
            return given.to_string();
        }
        let mut parts = given.splitn(3, '/');
        let token = match (parts.next(), parts.next(), parts.next()) {
            (Some(vendor), Some(serial), Some(_)) => {
                format!("{vendor}/{serial}")
            }
            _ => return given.to_string(),
        };
        let lists = self.register.get(&token).is_some_and(|record| {
            rows(&record, "credentials")
                .iter()
                .any(|c| c["ref"] == given)
        });
        if lists {
            token
        } else {
            given.to_string()
        }
    }

    /// `markLost()`: marked FIRST, so that a sign-in racing it finds no
    /// evidence, and then each credential retired. `only` is the portal's
    /// caller, who may report a token they hold or have a credential on,
    /// and whose own credentials are the only ones retired.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn mark_lost(
        &self,
        given: &str,
        loss: &Loss,
        only: Option<&str>,
    ) -> Result<Json, Refused> {
        let key = self.token_key_of(given);
        let caller = only.map(|name| self.holder_of(name));
        let theirs = |record: &Json| match &caller {
            None => true,
            Some(who) => !who.is_empty() && people_of(record).contains(who),
        };
        let Some(was) = self.register.get(&key).filter(theirs) else {
            // The key as given: a token somebody else holds is not named.
            return Err(refused(
                codes::STS_HWTOKEN_0005,
                format!(
                    "No hardware token \"{}\" is {}",
                    text(given),
                    if only.is_some() {
                        "held by you."
                    } else {
                        "in this realm's register."
                    }
                ),
            ));
        };
        if was["status"] == "lost" {
            return Err(refused(
                codes::STS_HWTOKEN_0006,
                format!(
                    "Hardware token {key} was already reported lost on {}.",
                    held(&was["lost"], "at")
                ),
            ));
        }
        let now = self.now();
        let mut marked = was.clone();
        marked["status"] = json!("lost");
        marked["lost"] = json!({ "at": now, "by": loss.actor,
                                 "via": loss.via, "retired": [] });
        marked["updatedAt"] = json!(now);
        self.put(&key, marked.clone(), Some(&was));
        let noted = self.recoveries(&marked, caller.as_deref());
        let mut retired = Vec::new();
        let mut live = Vec::new();
        for credential in rows(&marked, "credentials") {
            let owner = owner_of(&marked, credential);
            let done = self.retire(&marked, credential, &owner, loss, &caller);
            if done["ok"] == json!(true) {
                retired.push(done);
            } else {
                live.push(done);
            }
        }
        // The retirers may have written the row (a passkey that was
        // forgotten), so it is read again.
        let mut done = self.register.get(&key).unwrap_or(marked.clone());
        let all: Vec<&Json> = retired.iter().chain(&live).collect();
        done["lost"]["retired"] = all
            .iter()
            .map(|r| {
                json!({ "kind": r["kind"], "ref": r["ref"], "ok": r["ok"],
                        "errorCode": r["errorCode"] })
            })
            .collect();
        for c in done["credentials"].as_array_mut().into_iter().flatten() {
            let of =
                |r: &&&Json| r["kind"] == c["kind"] && r["ref"] == c["ref"];
            if let Some(r) = all.iter().find(of) {
                c["retired"] = json!({ "at": now, "ok": r["ok"],
                                       "code": r["errorCode"] });
            }
        }
        self.put(&key, done.clone(), Some(&marked));
        let first = live.first().map(|r| held(r, "errorCode"));
        let mut said = json!({
            "summary": format!(
                "Hardware token {key} was reported lost: {} credential(s) \
                 retired, {} not", retired.len(), live.len()),
            "detail": { "key": key, "via": loss.via, "retired": retired,
                        "notRetired": live, "recoveryNoted": noted },
        });
        if let Some(code) = first {
            tracing::error!(
                "{code} hardware tokens: token {key} was reported lost and \
                 {} credential(s) on it were not retired.",
                live.len()
            );
            said["errorCode"] = json!(code);
        }
        let holder = self.name_of(&held(&was, "holder"));
        self.audit("hardware-token.lost", &loss.actor, &holder, said);
        Ok(json!({ "ok": true, "token": self.view(&key, &done, None),
                   "retired": retired, "notRetired": live,
                   "recoveryNoted": noted }))
    }

    /// One credential of a lost token, by its kind's retirer.
    fn retire(
        &self,
        token: &Json,
        credential: &Json,
        owner: &str,
        loss: &Loss,
        caller: &Option<String>,
    ) -> Json {
        let kind = held(credential, "kind");
        let row = |ok: bool, code: &str, why: &str| {
            json!({ "kind": kind, "ref": credential["ref"], "ok": ok,
                    "errorCode": code, "why": why, "sessionsEnded": 0 })
        };
        if caller.as_deref().is_some_and(|who| who != owner) {
            let code = codes::STS_HWTOKEN_0010.as_str();
            return row(false, code, "another person registered it");
        }
        let Some(retirer) = self.retirers.get(kind.as_str()) else {
            let why = format!("no retirer is installed for {kind}");
            return row(false, codes::STS_HWTOKEN_0009.as_str(), &why);
        };
        let loss = Loss {
            username: self.name_of(owner),
            ..loss.clone()
        };
        let mut out = match retirer.retire(token, credential, &loss) {
            Ok(ended) => {
                let mut out = row(true, "", "");
                out["sessionsEnded"] = json!(ended);
                out
            }
            Err(live) => row(false, live.code.as_str(), &live.why),
        };
        out["label"] = json!(retirer.label());
        out
    }

    /// `noteLossRecoveries()`: before the passkeys go.
    fn recoveries(&self, token: &Json, only: Option<&str>) -> Vec<String> {
        let mut lost: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for c in rows(token, "credentials") {
            let who = owner_of(token, c);
            if c["kind"] == "fido" && only.is_none_or(|one| one == who) {
                lost.entry(who).or_default().push(held(c, "ref"));
            }
        }
        lost.into_iter()
            .filter_map(|(who, ids)| {
                let name = self.name_of(&who);
                (!name.is_empty() && self.recovery.note(&name, &ids))
                    .then_some(name)
            })
            .collect()
    }

    /// `view()`: what a page draws, each holder by the name they have now.
    fn view(&self, key: &str, record: &Json, only: Option<&str>) -> Json {
        let evidence = rows(record, "evidence");
        let mut sources: Vec<String> = Vec::new();
        for one in evidence {
            let source = held(one, "source");
            if !sources.contains(&source) {
                sources.push(source);
            }
        }
        let credentials: Vec<Json> = rows(record, "credentials")
            .iter()
            .filter(|c| only.is_none_or(|who| owner_of(record, c) == who))
            .map(|c| {
                let mut one = json!({
                    "kind": held(c, "kind"), "ref": held(c, "ref"),
                    "label": held(c, "label"),
                    "holder": self.name_of(&held(c, "holder")),
                    "addedAt": held(c, "addedAt"),
                    "source": held(&c["evidence"], "source"),
                    "smartCard": c["evidence"]["smartCard"] == json!(true),
                    "retired": c["retired"]["ok"] == json!(true),
                });
                let algorithm = held(c, "algorithm");
                if !algorithm.is_empty() {
                    one["algorithm"] = json!(algorithm);
                }
                one
            })
            .collect();
        let status = match held(record, "status") {
            s if s.is_empty() => "active".to_string(),
            s => s,
        };
        json!({
            "key": key, "vendor": held(record, "vendor"),
            "serial": held(record, "serial"), "model": held(record, "model"),
            "firmware": held(record, "firmware"),
            "formFactor": held(record, "formFactor"),
            "holder": self.name_of(&held(record, "holder")),
            "attested": !evidence.is_empty(), "evidenceSources": sources,
            "status": status, "lostAt": held(&record["lost"], "at"),
            "lostBy": held(&record["lost"], "by"),
            "registeredAt": held(record, "registeredAt"),
            "updatedAt": held(record, "updatedAt"),
            "credentials": credentials,
        })
    }

    /// What `syncEntries()`, the entries job's part, has to look at: the
    /// rows marked pending, or every row at a process's first run.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn owing(&self, every: bool) -> Vec<String> {
        let mut rows = self.register.entries();
        rows.retain(|(_, row)| every || row["entrySync"] == "pending");
        rows.into_iter().map(|(key, _)| key).collect()
    }

    /// `syncEntries()` of one row, as it is now: whether nothing of it is
    /// owed any more.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn sync_one(&self, key: &str) -> bool {
        self.register.rely_on(key);
        let Some(mut row) = self.register.get(key) else {
            return true;
        };
        let whole = people_of(&row).iter().all(|person| {
            let value = entry_value_of(key, &row, person);
            project(self.holders.as_ref(), person, ("key", key), value)
                .inspect_err(|e| tracing::debug!("Caught in sync_one(): {e}"))
                .is_ok()
        });
        if whole != (row["entrySync"] == "pending") {
            return whole;
        }
        if let Some(members) = row.as_object_mut() {
            if whole {
                members.remove("entrySync");
            } else {
                members.insert("entrySync".into(), json!("pending"));
            }
        }
        self.register.set(key, row);
        whole
    }
}

/// One token's value put on a person's entry, or taken off. An entry that
/// is gone took its values with it. `member` is the one that names a token
/// in the attribute's values.
#[tracing::instrument(level = "debug", skip(holders, value))]
pub fn project(
    holders: &dyn Holders,
    person: &str,
    (member, key): (&str, &str),
    value: Option<Json>,
) -> Hook<()> {
    let Some(before) = holders.read(person)? else {
        return Ok(());
    };
    let mut wanted = value.as_ref().map(stored);
    let mut after = Vec::new();
    for one in &before {
        // A value that is not ours goes with any write.
        let Some(read) = read_value(one) else {
            continue;
        };
        if held(&read, member) == key {
            after.extend(wanted.take());
        } else {
            after.push(one.clone());
        }
    }
    after.extend(wanted);
    if after == before {
        return Ok(());
    }
    holders.write(person, &after)
}

/// The credential on the record, in place of the one of its reference.
fn listed(record: &mut Json, entry: Json) {
    let mut all: Vec<Json> = rows(record, "credentials")
        .iter()
        .filter(|c| c["kind"] != entry["kind"] || c["ref"] != entry["ref"])
        .cloned()
        .collect();
    all.push(entry);
    record["credentials"] = json!(newest(all, MOST_CREDENTIALS));
}

fn newest_first(tokens: &mut [Json]) {
    tokens.sort_by_key(|one| std::cmp::Reverse(held(one, "registeredAt")));
}

/// `formFactorOf()`: what the transports of a FIDO key say of how it is
/// made, where they say anything.
#[tracing::instrument(level = "debug", skip_all)]
pub fn form_factor_of(key: &Json) -> &'static str {
    let transports = rows(key, "transports");
    if transports.iter().any(|one| one == "smart-card") {
        "smart-card"
    } else if transports.len() == 1 && transports[0] == "nfc" {
        "nfc"
    } else {
        ""
    }
}
