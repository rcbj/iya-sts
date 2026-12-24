// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE KEYS THE DIRECTORY HOLDS (`kerberos/krb5_person_keys.ts`'s KDC
//! half): a person's, derived from their own password, a service's and the
//! realm's krbtgt's, random. Read, opened and judged here; the only key
//! written is a krbtgt's or the acceptor's that does not exist yet.
//!
//! A record is sealed with the data key wherever this service persists,
//! and one found in the clear there is refused: it was not written by this
//! service.

use std::collections::{BTreeMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError};

use base64::Engine as _;
use serde_json::{json, Map, Value as Json};
use sts_cluster::scheduler::{ClaimRefused, Claims};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::mode::Mode;
use sts_core::realm;
use sts_core::settings::Settings;
use sts_crypto::jws_alg::Hash;
use sts_kdc::ports::Secret;
use sts_kdc::principals::{PersonKeysState, RetainedKeys};
use sts_kerberos::crypto::Enctype;
use sts_store::keystore::DataKeys;
use sts_store::persistence::Persistence;

use super::realm::Context;
use super::register::{PersonEntry, Register, ServiceEntry, Via};

/// The seal every key record is under.
const SEAL_LABEL: &str = "kerberos-keys";
pub(super) const RECORD_VERSION: i64 = 1;
/// How long one node has to make a realm's first key.
const CREATE_CLAIM_MS: f64 = 60_000.0;
/// The mark on a key made for the acceptor rather than asked for.
const ACCEPTOR_GENERATED: &str = "acceptor";

pub type KeyMap = BTreeMap<i64, Secret<Vec<u8>>>;

/// Keys that can be used, and the versions kept beside them.
#[derive(Debug, Clone, Default)]
pub struct Held {
    pub kvno: i64,
    pub salt: String,
    pub etypes: Vec<i64>,
    pub keys: KeyMap,
    pub iterations: BTreeMap<i64, i64>,
    pub retained: Vec<RetainedKeys>,
}

/// What `personKeys()` answers.
pub enum PersonKeys {
    Usable {
        held: Box<Held>,
        entry_uuids: Vec<String>,
    },
    Refused {
        state: PersonKeysState,
        entry_uuids: Vec<String>,
    },
}

/// Which principal a stored record belongs to.
struct Record(Json);

pub struct Keys {
    pub register: Arc<Register>,
    pub persistence: Arc<Persistence>,
    pub settings: Arc<Settings>,
    pub mode: Arc<Mode>,
    pub audit: Arc<sts_audit::AuditLog>,
    pub claims: Arc<dyn Claims>,
    // realm: only which log lines were said.
    pub said: Mutex<HashSet<String>>,
    // realm: only while one request runs.
    pub making: Mutex<HashSet<String>>,
}

/// `personNameProblem()`: not a name a person can have.
/// A hot path (every lookup), so it carries no span.
pub fn is_person_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && !name.chars().any(|c| {
            c.is_whitespace() || c.is_control() || "/@=,\\".contains(c)
        })
}

// A hot path (every record read), so it carries no span.
pub(super) fn instant(value: &Json) -> Option<i64> {
    let text = value.as_str()?;
    chrono::DateTime::parse_from_rfc3339(text)
        .ok()
        .map(|t| t.timestamp_millis())
}

// A hot path (every record read), so it carries no span.
pub(super) fn number(value: &Json) -> Option<i64> {
    value
        .as_i64()
        .or_else(|| value.as_f64().map(|n| n as i64))
        .or_else(|| value.as_str().and_then(|s| s.parse().ok()))
}

/// `stampOf()`: which password hash a person's keys were derived beside.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn stamp_of(hash: &str) -> String {
    let digest = Hash::Sha256.digest(hash.as_bytes());
    digest[..16].iter().map(|b| format!("{b:02x}")).collect()
}

// A hot path (every record read), so it carries no span.
pub(super) fn pairs(keys: &Json, offered: &[i64]) -> (Vec<i64>, KeyMap) {
    let mut etypes = Vec::new();
    let mut out = KeyMap::new();
    for etype in offered {
        let Some(text) = keys[etype.to_string()].as_str() else {
            continue;
        };
        match base64::engine::general_purpose::STANDARD.decode(text) {
            Ok(key) => {
                etypes.push(*etype);
                out.insert(*etype, Secret(key));
            }
            Err(e) => tracing::warn!(
                "krb5-keys: a stored key of type {etype} is not base64: {e}"
            ),
        }
    }
    (etypes, out)
}

impl Keys {
    fn seconds(&self, key: &str) -> i64 {
        self.settings.value_of(key).as_int()
    }

    /// The enctypes the realm's KDC performs in this mode: what a key made
    /// now is made for (`KDC_ETYPES`).
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn offered(&self, ctx: &Context) -> Vec<i64> {
        let rules = super::basics::KdcRules(self.mode.clone());
        sts_kdc::enctypes::offered(&ctx.kerberos.etypes, &rules)
    }

    /// `retainedTtlSeconds()`, or a krbtgt's own.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn ttl_seconds(&self, krbtgt: bool) -> i64 {
        let configured = self.seconds("krb5.retainedKeyTtlS");
        if configured > 0 {
            return configured;
        }
        let ticket = self.seconds("krb5.ticketLifetimeSeconds");
        let longest = if krbtgt {
            ticket.max(self.seconds("krb5.renewLifetimeSeconds"))
        } else {
            ticket
        };
        longest + self.seconds("krb5.clockSkew")
    }

    // `retainedVersionsLimit()`.
    fn versions(&self) -> usize {
        self.seconds("krb5.retainedKeyVersions").max(0) as usize
    }

    // `withinBounds()`: the versions still kept at `now`, newest first,
    // each with its kvno and the instant it stops.
    fn within<'a>(
        &self,
        previous: &'a Json,
        now: i64,
        ttl_seconds: i64,
    ) -> Vec<(i64, i64, &'a Json)> {
        let until = |entry: &Json| -> Option<i64> {
            let by_now = instant(&entry["retiredAt"])? + ttl_seconds * 1000;
            let bounded = instant(&entry["expiresAt"])
                .map_or(by_now, |stamped| stamped.min(by_now));
            Some(match instant(&entry["holdUntil"]) {
                Some(held) => bounded.max(held),
                None => bounded,
            })
        };
        let mut kept: Vec<_> = previous
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|e| Some((number(&e["kvno"])?, until(e)?, e)))
            .filter(|(_, until, _)| *until > now)
            .collect();
        kept.sort_by_key(|(kvno, _, _)| std::cmp::Reverse(*kvno));
        kept.truncate(self.versions());
        kept
    }

    // `retainedForKdc()`.
    fn retained(
        &self,
        previous: &Json,
        offered: &[i64],
        krbtgt: bool,
    ) -> Vec<RetainedKeys> {
        let now = sts_core::time::now_ms_f64() as i64;
        self.within(previous, now, self.ttl_seconds(krbtgt))
            .into_iter()
            .map(|(kvno, expires_at, e)| RetainedKeys {
                kvno,
                expires_at,
                keys: pairs(&e["keys"], offered).1,
            })
            .filter(|r| !r.keys.is_empty())
            .collect()
    }

    /// `retire()`: what a new record keeps when `outgoing` stops being the
    /// current one. A record of the same kvno is not retired: the same
    /// password with another enctype is the same version.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn retire(
        &self,
        outgoing: Option<&Json>,
        new_kvno: i64,
        now: i64,
        ttl_seconds: i64,
        hold_ms: i64,
    ) -> Vec<Json> {
        let Some(outgoing) = outgoing else {
            return Vec::new();
        };
        let kvno = number(&outgoing["kvno"]).unwrap_or(0);
        let mut kept: Vec<Json> = self
            .within(&outgoing["previous"], now, ttl_seconds)
            .into_iter()
            .map(|(_, _, one)| one.clone())
            .collect();
        if kvno == new_kvno || self.versions() == 0 {
            return kept;
        }
        let made = [&outgoing["derivedAt"], &outgoing["createdAt"]]
            .into_iter()
            .find_map(|at| at.as_str().filter(|at| !at.is_empty()));
        let iso = sts_kdc::ndr::iso_ms;
        let mut entry = json!({
            "kvno": kvno, "salt": outgoing["salt"].as_str().unwrap_or(""),
            "createdAt": made.unwrap_or(""), "retiredAt": iso(now),
            "expiresAt": iso(now + ttl_seconds * 1000),
        });
        if hold_ms > 0 {
            entry["holdUntil"] = json!(iso(now + hold_ms));
        }
        entry["keys"] = outgoing["keys"].clone();
        kept.retain(|one| number(&one["kvno"]) != Some(kvno));
        kept.push(entry);
        self.within(&json!(kept), now, ttl_seconds)
            .into_iter()
            .map(|(_, _, one)| one.clone())
            .collect()
    }

    /// `retainedInfo()`: the public half of a sealed `previous` list.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn retained_info(
        &self,
        previous: &Json,
        now: i64,
        ttl_seconds: i64,
    ) -> Vec<Json> {
        let of = |(kvno, until, one): (i64, i64, &Json)| {
            let mut etypes: Vec<i64> = one["keys"]
                .as_object()
                .into_iter()
                .flatten()
                .filter_map(|(etype, _)| etype.parse().ok())
                .collect();
            // The order JavaScript lists such names in.
            etypes.sort_unstable();
            json!({ "kvno": kvno, "etypes": etypes,
                    "retiredAt": one["retiredAt"],
                    "expiresAt": sts_kdc::ndr::iso_ms(until) })
        };
        let kept = self.within(previous, now, ttl_seconds);
        kept.into_iter().map(of).collect()
    }

    /// A stored record, or why this service cannot use it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn opened(&self, value: &str) -> Result<Json, &'static str> {
        self.open(value).map(|Record(record)| record)
    }

    /// The krbtgt's record, as [`Keys::krbtgt_keys`] reads it, `None` where
    /// there is none.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn krbtgt_record(
        &self,
        ctx: &Context,
    ) -> Result<Option<Json>, &'static str> {
        Ok(self.read_krbtgt(ctx)?.map(|Record(record)| record))
    }

    /// `retainedForView()`: the kept versions still in their window, from
    /// the public half.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn retained_rows(
        &self,
        retained: &Json,
        ttl_seconds: i64,
    ) -> Vec<Json> {
        let now = sts_core::time::now_ms_f64() as i64;
        let kept = self.within(retained, now, ttl_seconds);
        kept.into_iter()
            .map(|(kvno, until, one)| {
                json!({
                    "kvno": kvno,
                    "etypes": super::service_keys::etype_rows(&one["etypes"]),
                    "retiredAt": one["retiredAt"],
                    "expiresAt": sts_kdc::ndr::iso_ms(until),
                })
            })
            .collect()
    }

    /// A stored record, when this service can read it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn record(&self, value: &str) -> Option<Json> {
        if value.is_empty() {
            return None;
        }
        self.open(value).ok().map(|Record(record)| record)
    }

    // `openRecord()`: the record, or why it cannot be used.
    fn open(&self, value: &str) -> Result<Record, &'static str> {
        let plain = if sts_crypto::secrets::is_encrypted_with_kek(value) {
            self.persistence
                .data_keys()
                .open(value, SEAL_LABEL)
                .filter(|p| !p.is_empty())
                .ok_or("sealed under a different key-encryption key")?
        } else if DataKeys::persists(&self.settings, &self.mode) {
            return Err(
                "stored in the clear, which this service never writes \
                        while its key-encryption key persists",
            );
        } else {
            value.to_string()
        };
        match serde_json::from_str::<Json>(&plain) {
            Ok(record)
                if number(&record["v"]) == Some(RECORD_VERSION)
                    && record["keys"].is_object() =>
            {
                Ok(Record(record))
            }
            Ok(_) => Err("not a record this service wrote"),
            Err(_) => Err("not JSON"),
        }
    }

    /// `sealRecord()`: the text stored, and whether it is sealed.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn seal(&self, record: &Json) -> Option<(String, bool)> {
        let plain = record.to_string();
        if !DataKeys::persists(&self.settings, &self.mode) {
            return Some((plain, false));
        }
        self.persistence
            .data_keys()
            .seal(&plain, SEAL_LABEL, &realm::current_id())
            .filter(|s| !s.is_empty())
            .map(|s| (s, true))
    }

    /// `readPerson()`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn person(&self, name: &str) -> Option<PersonEntry> {
        is_person_name(name)
            .then(|| self.register.with(|view| view.person(name)))
            .flatten()
    }

    /// `personKeys()`: the keys a person's entry holds, or why there are
    /// none the KDC can use.
    #[tracing::instrument(level = "debug", skip(self, ctx))]
    pub fn person_keys(&self, name: &str, ctx: &Context) -> PersonKeys {
        let refused =
            |state, entry_uuids| PersonKeys::Refused { state, entry_uuids };
        if !self.settings.value_of("krb5.personKeys").as_bool() {
            return refused(PersonKeysState::Off, Vec::new());
        }
        let Some(current) = self.person(name) else {
            return refused(PersonKeysState::Unknown, Vec::new());
        };
        let entry_uuids = current.entry_uuids;
        if current.keys.is_empty() {
            return refused(PersonKeysState::None, entry_uuids);
        }
        let record = match self.open(&current.keys) {
            Ok(Record(record)) => record,
            Err(why) => {
                tracing::info!(
                    "krb5-keys: the Kerberos keys stored for {name} cannot \
                     be used: {why}."
                );
                return refused(PersonKeysState::Unreadable, entry_uuids);
            }
        };
        let of = record["name"].as_str().unwrap_or("");
        let in_realm = record["realm"] == ctx.kerberos.realm.as_str();
        if of != name || !in_realm {
            if in_realm && of.to_lowercase() != name.to_lowercase() {
                tracing::info!(
                    "{}krb5-keys: a principal resolved to a person whose \
                     stored keys are bound to a different name.",
                    tag(codes::STS_KRB_0243)
                );
            }
            return refused(PersonKeysState::Unknown, Vec::new());
        }
        if current.password_hash.is_empty()
            || record["stamp"] != stamp_of(&current.password_hash).as_str()
        {
            return refused(PersonKeysState::Stale, entry_uuids);
        }
        let held = self.held(&record, ctx, false);
        if held.keys.is_empty() {
            return refused(PersonKeysState::None, entry_uuids);
        }
        PersonKeys::Usable {
            held: Box::new(held),
            entry_uuids,
        }
    }

    fn held(&self, record: &Json, ctx: &Context, krbtgt: bool) -> Held {
        let offered = &ctx.kerberos.etypes;
        let (etypes, keys) = pairs(&record["keys"], offered);
        let mut iterations = BTreeMap::new();
        for etype in &etypes {
            let usual = Enctype::find(*etype)
                .map_or(0, |e| i64::from(e.default_iterations));
            if usual == 0 {
                continue;
            }
            let stored = number(&record["iterations"][etype.to_string()])
                .filter(|n| *n > 0);
            iterations.insert(*etype, stored.unwrap_or(usual));
        }
        Held {
            kvno: number(&record["kvno"]).unwrap_or(0),
            salt: record["salt"].as_str().unwrap_or("").to_string(),
            retained: self.retained(&record["previous"], offered, krbtgt),
            etypes,
            keys,
            iterations,
        }
    }

    fn info_of(entry: &ServiceEntry) -> Json {
        serde_json::from_str(&entry.info).unwrap_or(Json::Null)
    }

    // `serviceEntryOf()`: the entry a service principal is, and how.
    fn service_entry(
        &self,
        spn: &str,
        ctx: &Context,
    ) -> (String, Via, Option<ServiceEntry>) {
        let local = &ctx.kerberos.realm;
        let holder = self.register.service_of(&format!("{spn}@{local}"), local);
        let entry = self
            .register
            .with(|view| view.service_entry(&holder.identifier));
        (holder.identifier, holder.via, entry)
    }

    /// `serviceKeys()`: a service principal's stored random key.
    #[tracing::instrument(level = "debug", skip(self, ctx))]
    pub fn service_keys(&self, spn: &str, ctx: &Context) -> Option<Held> {
        let (_, via, entry) = self.service_entry(spn, ctx);
        let entry = entry.filter(|e| !e.keys.is_empty())?;
        // A key made for the acceptor gives way to a password somebody
        // configured for it since.
        if Keys::info_of(&entry)["generated"] == ACCEPTOR_GENERATED
            && ctx.service.available
            && ctx.service.spn == spn
        {
            return None;
        }
        let why = match self.open(&entry.keys) {
            Ok(Record(record)) => {
                let here = record["realm"] == ctx.kerberos.realm.as_str();
                if here && record["spn"] == spn {
                    let held = self.held(&record, ctx, false);
                    return (!held.keys.is_empty()).then_some(held);
                }
                if here && via == Via::Listed {
                    // The application's key is another of its SPNs'.
                    return None;
                }
                "it is bound to another principal"
            }
            Err(why) => why,
        };
        tracing::warn!(
            "krb5-keys: the stored key for {spn} cannot be used ({why}). \
             Rotate it at /admin/kerberos/principals."
        );
        None
    }

    /// The entry the realm's own key is on.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn krbtgt_identifier(ctx: &Context) -> String {
        format!("krbtgt/{0}@{0}", ctx.kerberos.realm)
    }

    /// The krbtgt key there is: its version, and a hash of what is stored.
    #[cfg(test)]
    pub(super) fn krbtgt_mark(&self, ctx: &Context) -> Option<(i64, String)> {
        let record = self.read_krbtgt(ctx).unwrap()?;
        let kept = record.0.to_string();
        let mark = sts_crypto::content_hash::sha256_hex(kept.as_bytes());
        Some((record.0["kvno"].as_i64()?, mark))
    }

    // `readKrbtgt()`: the record, or why the one there cannot be used;
    // neither where there is none.
    fn read_krbtgt(
        &self,
        ctx: &Context,
    ) -> Result<Option<Record>, &'static str> {
        let identifier = Keys::krbtgt_identifier(ctx);
        let entry = self.register.with(|v| v.service_entry(&identifier));
        let Some(entry) = entry.filter(|e| !e.keys.is_empty()) else {
            return Ok(None);
        };
        let record = self.open(&entry.keys)?;
        let realm = &ctx.kerberos.realm;
        if record.0["spn"] != format!("krbtgt/{realm}").as_str()
            || record.0["realm"] != realm.as_str()
        {
            return Err("it is bound to another principal");
        }
        Ok(Some(record))
    }

    /// `krbtgtKeys()`: the realm's own ticket-granting key, made at its
    /// first use where one process alone keeps the store. With a shared
    /// store it is made at the start, under a claim ([`Keys::ensure`]).
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn krbtgt_keys(&self, ctx: &Context) -> Option<Held> {
        let read = |keys: &Keys| match keys.read_krbtgt(ctx) {
            Ok(Some(Record(r))) => Some(keys.held(&r, ctx, true)),
            Ok(None) => None,
            Err(why) => {
                keys.unreadable(ctx, why);
                Some(Held::default())
            }
        };
        if let Some(held) = read(self) {
            return (!held.keys.is_empty()).then_some(held);
        }
        if ctx.krbtgt_from_password || self.persistence.coordinates() {
            return None;
        }
        if !self.create_krbtgt(ctx, "first use") {
            return None;
        }
        read(self).filter(|h| !h.keys.is_empty())
    }

    fn once(&self, what: &str, realm: &str) -> bool {
        self.said
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(format!("{what}|{realm}"))
    }

    fn unreadable(&self, ctx: &Context, why: &str) {
        if self.once("unreadable", &ctx.kerberos.id) {
            tracing::error!(
                "{}krb5-keys: the stored krbtgt key of {} cannot be used \
                 ({why}). It is NOT rewritten; the KDC issues no \
                 ticket-granting ticket until \"Rotate and invalidate\" at \
                 /admin/kerberos/principals replaces it. Said once per \
                 process.",
                tag(codes::STS_KRB_0161),
                ctx.kerberos.realm
            );
        }
    }

    /// One random key for every enctype the realm's KDC performs.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn random_keys(
        &self,
        ctx: &Context,
    ) -> Result<Map<String, Json>, String> {
        let mut keys = Map::new();
        for etype in &self.offered(ctx) {
            let bytes = Enctype::by_id(*etype)
                .and_then(|e| sts_kerberos::crypto::random_bytes(e.key_bytes))
                .map_err(|e| e.to_string())?;
            keys.insert(
                etype.to_string(),
                json!(base64::engine::general_purpose::STANDARD.encode(bytes)),
            );
        }
        Ok(keys)
    }

    // A principal's first key, on an entry made for it where there is
    // none. A principal keyed meanwhile keeps the key it has.
    fn create(
        &self,
        ctx: &Context,
        identifier: &str,
        spn: &str,
        extra: Json,
    ) -> Result<bool, String> {
        let entry = |keys: &Keys| {
            keys.register.with(|view| view.service_entry(identifier))
        };
        if entry(self).is_none() {
            let detail = json!({
                "identifier": identifier, "kind": "kerberos-service",
                "protocols": ["krb5"],
                "fields": { "krb5ServicePrincipalName": identifier },
                "actor": "",
            });
            let made =
                self.register.with(|v| v.apps.create_application(&detail));
            if made.answer["ok"] != true {
                tracing::debug!(
                    "krb5-keys: no entry was made for {identifier}: {}",
                    made.answer["errors"]
                );
            }
        }
        let found = entry(self).ok_or_else(|| {
            format!("no entry could be made for {identifier}")
        })?;
        if !found.keys.is_empty() {
            return Ok(false);
        }
        let now = chrono::Utc::now()
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let kvno = ctx.kerberos.kvno;
        let record = json!({
            "v": RECORD_VERSION, "spn": spn, "realm": ctx.kerberos.realm,
            "kvno": kvno, "createdAt": now, "keys": self.random_keys(ctx)?,
            "previous": [],
        });
        let (value, sealed) = self.seal(&record).ok_or(
            "the key could not be encrypted under the key-encryption key",
        )?;
        let mut info = json!({
            "kvno": kvno, "etypes": self.offered(ctx), "sealed": sealed,
            "createdAt": now,
        });
        if let (Some(info), Some(extra)) =
            (info.as_object_mut(), extra.as_object())
        {
            info.extend(extra.clone());
            if extra.contains_key("krbtgt") {
                info.insert("keyCreatedAt".into(), json!(now));
            }
        }
        if !self.register.write_service_if_unkeyed(
            &found.dn,
            &value,
            &info.to_string(),
        ) {
            return Ok(false);
        }
        Ok(true)
    }

    // `createKrbtgtKey()`: whether the realm has a key afterwards.
    fn create_krbtgt(&self, ctx: &Context, via: &str) -> bool {
        let realm = &ctx.kerberos.realm;
        let identifier = Keys::krbtgt_identifier(ctx);
        let extra = json!({
            "krbtgt": true, "rotatedAt": "", "invalidatedAt": "",
            "retained": [],
        });
        match self.create(ctx, &identifier, &format!("krbtgt/{realm}"), extra) {
            Ok(true) => {
                let kvno = ctx.kerberos.kvno;
                self.audit.audit(&json!({
                    "action": "krb5.krbtgt.created", "actor": "",
                    "protocol": "Kerberos", "channel": "internal",
                    "target": identifier,
                    "summary": format!(
                        "The krbtgt key of {realm} was created (kvno \
                         {kvno}) through the {via}"
                    ),
                    "detail": {
                        "kvno": kvno, "previousKvno": Json::Null,
                        "etypes": ctx.kerberos.etypes, "retainedKvnos": [],
                        "invalidated": false, "reason": "", "via": via,
                    },
                }));
                tracing::info!(
                    "krb5-keys: the krbtgt key of {realm} was created at \
                     kvno {kvno}."
                );
                true
            }
            Ok(false) => true,
            Err(why) => {
                tracing::error!(
                    "{}krb5-keys: the krbtgt key of {realm} could not be \
                     made: {why}.",
                    tag(codes::STS_KRB_0160)
                );
                false
            }
        }
    }

    // `acceptorKeyWanted()`.
    fn acceptor_wanted(&self, ctx: &Context) -> bool {
        self.mode.generates_acceptor_key()
            && ctx.kerberos.active
            && !ctx.service.available
            && ctx.service.password_refused
            && !ctx.service.spn.is_empty()
    }

    fn acceptor_keyed(&self, ctx: &Context) -> bool {
        let (_, _, entry) = self.service_entry(&ctx.service.spn, ctx);
        entry.is_some_and(|e| !e.keys.is_empty())
    }

    fn create_acceptor(&self, ctx: &Context) {
        let spn = &ctx.service.spn;
        let local = &ctx.kerberos.realm;
        let principal = format!("{spn}@{local}");
        let holder = self.register.service_of(&principal, local);
        let extra = json!({
            "spn": spn, "generated": ACCEPTOR_GENERATED, "rotatedAt": "",
            "retained": [],
        });
        let made = if holder.conflicting {
            Err(format!("{principal} is claimed by several entries"))
        } else {
            self.create(ctx, &holder.identifier, spn, extra)
        };
        match made {
            Ok(true) => {
                let kvno = ctx.kerberos.kvno;
                self.audit.audit(&json!({
                    "action": "admin.krb5.service.created", "actor": "",
                    "protocol": "Kerberos", "channel": "internal",
                    "target": principal,
                    "summary": format!(
                        "The Kerberos service principal {principal} was \
                         created with a random key (kvno {kvno}) through \
                         the startup"
                    ),
                    "detail": {
                        "kvno": kvno, "etypes": ctx.kerberos.etypes,
                        "application": holder.identifier,
                        "via": "startup", "retainedKvnos": [],
                    },
                }));
                tracing::info!(
                    "krb5-keys: {principal} created at kvno {kvno} for this \
                     service's own acceptor; no keytab was handed out \
                     (rotate it at /admin/kerberos/principals for one)."
                );
            }
            Ok(false) => {}
            Err(why) => {
                if self.once("acceptor", &ctx.kerberos.id) {
                    tracing::error!(
                        "{}krb5-keys: no key could be made for the \
                         acceptor's SPN {spn}@{} ({why}), so the acceptor \
                         accepts no ticket; set krb5.servicePassword, or \
                         create the SPN at /admin/kerberos/principals. Said \
                         once per process.",
                        tag(codes::STS_KRB_0210),
                        ctx.kerberos.realm
                    );
                }
            }
        }
    }

    /// `ensureKrbtgtKey()` and `ensureAcceptorKey()`, in the ambient realm:
    /// what a KDC keyed at random needs before it answers, made once
    /// however many nodes start together. `false` where that is not known to
    /// be done, so that it is asked again.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn ensure(&self, ctx: &Context) -> bool {
        if !ctx.kerberos.active {
            return true;
        }
        let mut done = true;
        if !ctx.krbtgt_from_password {
            let there = || match self.read_krbtgt(ctx) {
                Ok(record) => record.is_some(),
                Err(why) => {
                    self.unreadable(ctx, why);
                    true
                }
            };
            done &= self
                .make_once(
                    Making {
                        scope: "krb5.krbtgt-create",
                        value: ctx.kerberos.realm.clone(),
                        what: format!(
                            "the krbtgt key of {}",
                            ctx.kerberos.realm
                        ),
                        lost: codes::STS_KRB_0162,
                        unasked: codes::STS_KRB_0163,
                    },
                    &there,
                    &|| {
                        self.create_krbtgt(ctx, "startup");
                    },
                )
                .await;
        }
        if self.acceptor_wanted(ctx) {
            let spn = format!("{}@{}", ctx.service.spn, ctx.kerberos.realm);
            done &= self
                .make_once(
                    Making {
                        scope: "krb5.acceptor-create",
                        what: format!("the acceptor key of {spn}"),
                        value: spn,
                        lost: codes::STS_KRB_0211,
                        unasked: codes::STS_KRB_0212,
                    },
                    &|| self.acceptor_keyed(ctx),
                    &|| self.create_acceptor(ctx),
                )
                .await;
        }
        done
    }

    // `false` where no key is there and none was tried: somebody else is
    // making it, or whether there is one could not be known.
    async fn make_once(
        &self,
        making: Making,
        there: &(dyn Fn() -> bool + Send + Sync),
        make: &(dyn Fn() + Send + Sync),
    ) -> bool {
        if there() {
            return true;
        }
        if !self.persistence.coordinates() {
            make();
            return true;
        }
        let id = realm::current_id();
        let mine = format!("{}|{id}", making.scope);
        if !self
            .making
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(mine.clone())
        {
            return false;
        }
        // Whatever way this ends, the next call may try again.
        let _done = Done(&self.making, mine);
        let claimed = self
            .claims
            .claim(making.scope, &making.value, &id, CREATE_CLAIM_MS)
            .await;
        let what = &making.what;
        let claim = match claimed {
            Ok(claim) => claim,
            Err(ClaimRefused::Held) => {
                if let Err(why) = self.sync().await {
                    tracing::debug!("Caught in make_once(): {why}");
                }
                let found = there();
                if !found {
                    tracing::warn!(
                        "{}krb5-keys: another node is making {what} and it \
                         has not reached this one yet; it is refused here \
                         until it does.",
                        tag(making.lost)
                    );
                }
                return found;
            }
            Err(ClaimRefused::Store(why)) => {
                tracing::error!(
                    "{}krb5-keys: {what} was NOT made: the store could not \
                     be asked whether another node is making it ({why}).",
                    tag(making.unasked)
                );
                return false;
            }
        };
        // Without what the other nodes stored, a key that is there looks
        // missing, and a second one would be made over it.
        if let Err(why) = self.sync().await {
            tracing::error!(
                "{}krb5-keys: {what} was NOT made: {why}, so whether there \
                 is one already is not known.",
                tag(making.unasked)
            );
            self.claims.release(&claim.handle).await;
            return false;
        }
        if !there() {
            make();
        }
        // The key is in the store before another node may claim the right
        // to make one.
        if let Err(e) = self.persistence.settle_writes().await {
            tracing::error!(
                "{}krb5-keys: {what} was made and is not stored yet: {e}",
                tag(codes::STS_KRB_0160)
            );
        }
        self.claims.release(&claim.handle).await;
        true
    }

    async fn sync(&self) -> Result<(), String> {
        super::caught_up(&self.persistence).await
    }
}

struct Making {
    scope: &'static str,
    value: String,
    what: String,
    lost: ErrorCode,
    unasked: ErrorCode,
}

struct Done<'a>(&'a Mutex<HashSet<String>>, String);

impl Drop for Done<'_> {
    fn drop(&mut self) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.1);
    }
}
