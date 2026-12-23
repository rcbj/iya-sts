// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What a device is: its entry read and written (`fromConcept()`,
//! `write()`), and what is shown of it (`view()`).
//!
//! A key, and what last changed about the compliance, the status and the
//! risk level, are JSON on the entry and stay JSON here: a member another
//! release wrote is carried, not dropped.

use serde_json::{json, Map, Value as Json};
use sts_credentials::js::{string, string_or, truthy, truthy_opt};
use sts_directory::{Entry, EntryExt as _};

/// A JSON object.
pub type Object = Map<String, Json>;

pub const OWNER_KINDS: [&str; 2] = ["person", "application"];
pub const KEY_KINDS: [&str; 3] = ["x509", "jwk", "webauthn"];
/// What the list may be narrowed by: a key's kind, or the Native SSO secret.
pub const KEY_KIND_FILTERS: [&str; 4] =
    ["x509", "jwk", "webauthn", "native-sso"];
pub const KEY_PROOFS: [&str; 7] = [
    "admin",
    "webauthn",
    "jwk-proof",
    "dpop",
    "est",
    "scep",
    "mtls",
];
pub const ATTESTATION_LEVELS: [&str; 3] =
    ["attested", "self-asserted", "bearer"];
pub const ATTESTATION_FORMATS: [&str; 11] = [
    "none",
    "packed",
    "tpm",
    "android-key",
    "android-safetynet",
    "fido-u2f",
    "apple",
    "compound",
    "tcg-tpm2-key",
    "android-key-attestation",
    "apple-app-attest",
];
pub const COMPLIANCE_STATES: [&str; 3] =
    ["compliant", "not-compliant", "unknown"];
pub const COMPLIANCE_SOURCES: [&str; 4] =
    ["admin", "mdm", "test-control", "caep"];
pub const ENROLMENT_METHODS: [&str; 6] =
    ["native-sso", "admin", "portal", "est", "scep", "browser"];
pub const STATUSES: [&str; 2] = ["active", "compromised"];
pub const PLATFORMS: [&str; 8] = [
    "ios", "ipados", "android", "macos", "windows", "linux", "chromeos",
    "other",
];
/// What the register's events count, a compliance change apart.
pub const EVENT_KINDS: [&str; 3] = ["created", "removed", "evicted"];
pub const RISK_LEVELS: [&str; 3] = ["LOW", "MEDIUM", "HIGH"];
pub const RISK_SOURCES: [&str; 3] = ["risk", "compromise", "admin"];

pub const DEVICE_KEY_CREDENTIAL_TYPE: &str =
    "urn:iya:sts:credential-type:device-key";
pub const DEVICE_SECRET_CREDENTIAL_TYPE: &str =
    "urn:iya:sts:credential-type:device-secret";

/// The members of a JWK that are not public.
pub(crate) const PRIVATE_JWK_MEMBERS: [&str; 10] =
    ["d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv", "seed"];

/// The most characters of a label, a model or an operating system.
pub const MAX_LABEL: usize = 128;

/// How a device came to be registered.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Enrolment {
    pub method: String,
    pub at: String,
    pub actor: String,
}

/// A device, as its entry says it. An absent attribute is '' or `Null`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Device {
    pub id: String,
    pub dn: String,
    pub owner: String,
    pub owner_kind: String,
    pub label: String,
    pub applications: Vec<String>,
    pub keys: Vec<Json>,
    pub attestation: String,
    pub compliance: String,
    pub compliance_change: Json,
    pub status: String,
    pub status_change: Json,
    pub risk_level: String,
    pub risk_change: Json,
    pub platform: String,
    pub model: String,
    pub os: String,
    pub enrolment: Enrolment,
    pub secret_hash: String,
    pub session: String,
    pub last_used: String,
    pub created: String,
    pub browser: Json,
}

/// `String(value[name] || '')`.
// A hot path, a member read: no span.
pub(crate) fn text(value: &Json, name: &str) -> String {
    string_or(value.get(name), "")
}

// `Devices.parsed()`: an object, or `Null` for anything else.
fn parsed(value: &str) -> Json {
    match serde_json::from_str::<Json>(value) {
        Ok(out) if out.is_object() || out.is_array() => out,
        Ok(_) => Json::Null,
        Err(e) => {
            if !value.is_empty() {
                tracing::debug!("devices: a value is not JSON: {e}");
            }
            Json::Null
        }
    }
}

fn listed(list: &[&str], value: &str) -> bool {
    list.contains(&value)
}

/// Whether an attestation of the key was verified.
// A hot path, a member read: no span.
pub fn is_attested(key: &Json) -> bool {
    key["attestation"]["level"] == "attested"
}

/// `Devices.levelOf()`: attested where any key's attestation was verified,
/// and `bearer` for a remembered browser that holds no key at all.
#[tracing::instrument(level = "debug", skip(keys))]
pub fn level_of(keys: &[Json], remembered_browser: bool) -> &'static str {
    if keys.iter().any(is_attested) {
        "attested"
    } else if remembered_browser && keys.is_empty() {
        "bearer"
    } else {
        "self-asserted"
    }
}

/// `isAndroidRecheckable()`: a key attested by Android, whose chain is
/// looked up in Google's status list again.
#[tracing::instrument(level = "debug", skip_all)]
pub fn is_android_recheckable(key: &Json) -> bool {
    let of = &key["attestation"];
    is_attested(key)
        && (of["format"] == "android-key-attestation"
            || of["format"] == "android-key")
        && of["chainSerials"]
            .as_array()
            .is_some_and(|serials| !serials.is_empty())
}

/// `androidMarkerOf()`: the ids of those keys, sorted.
#[tracing::instrument(level = "debug", skip_all)]
pub fn android_marker_of(keys: &[Json]) -> Vec<String> {
    let mut out: Vec<String> = keys
        .iter()
        .filter(|key| is_android_recheckable(key))
        .map(|key| string(&key["id"]))
        .collect();
    out.sort();
    out
}

/// `publicJwkMembers()`: the members of a JWK that are text, a flag, a
/// number or a list of text, in the order of their names.
#[tracing::instrument(level = "debug", skip_all)]
pub fn public_jwk_members(jwk: &Json) -> Json {
    let Some(members) = jwk.as_object() else {
        return json!({});
    };
    let mut names: Vec<&String> = members.keys().collect();
    names.sort();
    let mut out = Object::new();
    for name in names {
        let value = &members[name];
        let kept = match value {
            Json::String(_) | Json::Bool(_) | Json::Number(_) => true,
            Json::Array(list) => list.iter().all(Json::is_string),
            _ => false,
        };
        if kept {
            out.insert(name.clone(), value.clone());
        }
    }
    Json::Object(out)
}

/// `Devices.sentence()`: `a, b and c`.
#[tracing::instrument(level = "debug")]
pub fn sentence(list: &[&str]) -> String {
    match list {
        [] => String::new(),
        [one] => (*one).to_string(),
        [head @ .., last] => format!("{} and {last}", head.join(", ")),
    }
}

/// `Devices.sameDn()`: one DN, however it is cased or spaced at its commas.
// A hot path, once for each device of a list: no span.
pub fn same_dn(a: &str, b: &str) -> bool {
    let norm = |dn: &str| {
        let parts: Vec<String> =
            dn.split(',').map(|p| p.trim().to_lowercase()).collect();
        parts.join(",")
    };
    !a.is_empty() && norm(a) == norm(b)
}

impl Device {
    /// `Devices.fromEntry()`.
    // A hot path, once for each device of a list: no span.
    pub fn from_entry(entry: &Entry) -> Device {
        let first = |name: &str| entry.first(name).unwrap_or("").to_string();
        let keys: Vec<Json> = entry
            .values("stsdevicekey")
            .iter()
            .map(|one| parsed(one))
            .filter(|key| {
                key["id"].is_string()
                    && key["kind"]
                        .as_str()
                        .is_some_and(|kind| listed(&KEY_KINDS, kind))
            })
            .collect();
        let browser = parsed(&first("stsdevicebrowser"));
        let enrolment = parsed(&first("stsdeviceenrolment"));
        let one_of = |list: &[&str], value: String, other: &str| {
            if listed(list, &value) {
                value
            } else {
                other.to_string()
            }
        };
        let or = |value: String, other: &str| {
            if value.is_empty() {
                other.to_string()
            } else {
                value
            }
        };
        Device {
            id: first("cn"),
            dn: entry.dn.clone(),
            owner: first("owner"),
            owner_kind: or(first("stsdeviceownerkind"), "person"),
            label: first("description"),
            applications: entry.values("stsdeviceapplication").to_vec(),
            attestation: level_of(&keys, !browser.is_null()).to_string(),
            keys,
            compliance: one_of(
                &COMPLIANCE_STATES,
                first("stsdevicecompliance"),
                "unknown",
            ),
            compliance_change: parsed(&first("stsdevicecompliancechange")),
            status: one_of(
                &["compromised"],
                first("stsdevicestatus"),
                "active",
            ),
            status_change: parsed(&first("stsdevicestatuschange")),
            risk_level: one_of(&RISK_LEVELS, first("stsdevicerisklevel"), ""),
            risk_change: parsed(&first("stsdeviceriskchange")),
            platform: first("stsdeviceplatform"),
            model: first("stsdevicemodel"),
            os: first("stsdeviceos"),
            enrolment: Enrolment {
                method: string_or(enrolment.get("method"), "native-sso"),
                at: text(&enrolment, "at"),
                actor: text(&enrolment, "actor"),
            },
            secret_hash: first("stsdevicesecrethash"),
            session: first("stsdevicesession"),
            last_used: first("stsdevicelastused"),
            created: first("createtimestamp"),
            browser,
        }
    }

    /// The attributes `write()` stores; `now` stands for a last use nobody
    /// noted.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn attributes(&self, now: &str) -> Vec<(String, Vec<String>)> {
        let or = |value: &str, other: &str| {
            if value.is_empty() { other } else { value }.to_string()
        };
        let enrolment = json!({
            "method": self.enrolment.method, "at": self.enrolment.at,
            "actor": self.enrolment.actor,
        });
        let mut out: Vec<(&str, Vec<String>)> = vec![
            (
                "objectClass",
                ["top", "device", "stsDevice"].map(String::from).to_vec(),
            ),
            ("cn", vec![self.id.clone()]),
            ("owner", vec![self.owner.clone()]),
            ("stsDeviceOwnerKind", vec![or(&self.owner_kind, "person")]),
            ("description", vec![or(&self.label, "a device")]),
            // The remembered browser is not written into the level: it is
            // read off the entry's own state again.
            (
                "stsDeviceAttestation",
                vec![level_of(&self.keys, false).to_string()],
            ),
            ("stsDeviceEnrolment", vec![enrolment.to_string()]),
            ("stsDeviceLastUsed", vec![or(&self.last_used, now)]),
        ];
        for (name, value) in [
            ("stsDevicePlatform", &self.platform),
            ("stsDeviceModel", &self.model),
            ("stsDeviceOs", &self.os),
            ("stsDeviceSecretHash", &self.secret_hash),
            ("stsDeviceSession", &self.session),
            ("stsDeviceRiskLevel", &self.risk_level),
        ] {
            if !value.is_empty() {
                out.push((name, vec![value.clone()]));
            }
        }
        let credential_ids: Vec<String> = self
            .keys
            .iter()
            .filter(|key| {
                key["kind"] == "webauthn"
                    && truthy(&key["material"]["credentialId"])
            })
            .map(|key| string(&key["material"]["credentialId"]))
            .collect();
        for (name, values) in [
            ("stsDeviceApplication", self.applications.clone()),
            (
                "stsDeviceKey",
                self.keys.iter().map(Json::to_string).collect(),
            ),
            (
                "stsDeviceKeyThumbprint",
                self.keys.iter().map(thumbprint_value).collect(),
            ),
            ("stsDeviceCredentialId", credential_ids),
            ("stsDeviceAndroidKey", android_marker_of(&self.keys)),
        ] {
            if !values.is_empty() {
                out.push((name, values));
            }
        }
        if !self.compliance.is_empty() && self.compliance != "unknown" {
            out.push(("stsDeviceCompliance", vec![self.compliance.clone()]));
        }
        if self.status == "compromised" {
            out.push(("stsDeviceStatus", vec![self.status.clone()]));
        }
        for (name, value) in [
            ("stsDeviceComplianceChange", &self.compliance_change),
            ("stsDeviceStatusChange", &self.status_change),
            ("stsDeviceRiskChange", &self.risk_change),
            ("stsDeviceBrowser", &self.browser),
        ] {
            if !value.is_null() {
                out.push((name, vec![value.to_string()]));
            }
        }
        out.into_iter()
            .map(|(name, values)| (name.to_string(), values))
            .collect()
    }

    /// `Devices.keyKindsOf()`: the kinds of its keys, each once, and the
    /// Native SSO secret.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn key_kinds(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for key in &self.keys {
            let kind = string(&key["kind"]);
            if !out.contains(&kind) {
                out.push(kind);
            }
        }
        if !self.secret_hash.is_empty() {
            out.push("native-sso".into());
        }
        out
    }

    /// The key of a kind with a thumbprint.
    // A hot path, asked by every recognition: no span.
    pub fn key(&self, kind: &str, thumbprint: &str) -> Option<&Json> {
        self.keys
            .iter()
            .find(|k| k["kind"] == kind && k["thumbprint"] == thumbprint)
    }

    /// `Devices.view()`: the device as a page and an answer show it. The
    /// secret's hash is not shown, only that there is one; `is_live` says
    /// whether a sign-on session is.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn view(&self, is_live: impl Fn(&str) -> bool) -> Json {
        let by = self.keys.iter().find(|key| is_attested(key));
        let of = |name: &str| by.map(|key| key["attestation"][name].clone());
        let keys: Vec<Json> = self
            .keys
            .iter()
            .map(|key| {
                let mut key = key.clone();
                if truthy(&key["material"]["jwk"]) {
                    key["material"]["jwk"] =
                        public_jwk_members(&key["material"]["jwk"]);
                }
                key
            })
            .collect();
        let browser = &self.browser;
        let remembered = if browser.is_null() {
            Json::Null
        } else {
            json!({
                "generation":
                    sts_credentials::js::number_or(browser.get("gen"), 0.0)
                        as i64,
                "issuedAt": text(browser, "issuedAt"),
                "browser": text(&browser["context"], "ua"),
                "secondFactorAt": text(browser, "mfaAt"),
            })
        };
        let risk = if self.risk_level.is_empty() {
            "unassessed"
        } else {
            &self.risk_level
        };
        json!({
            "id": self.id, "dn": self.dn, "owner": self.owner,
            "ownerKind": self.owner_kind, "label": self.label,
            "applications": self.applications,
            "keys": keys,
            "keyKinds": self.key_kinds(),
            "attestation": {
                "level": self.attestation,
                "format": of("format").unwrap_or(json!("none")),
                "summary": of("summary").unwrap_or(json!("")),
                "keyId": by.map_or(json!(""), |key| key["id"].clone()),
            },
            "compliance": self.compliance,
            "complianceChange": self.compliance_change,
            "status": self.status,
            "statusChange": self.status_change,
            "riskLevel": risk,
            "riskChange": self.risk_change,
            "platform": self.platform, "model": self.model, "os": self.os,
            "enrolment": {
                "method": self.enrolment.method, "at": self.enrolment.at,
                "actor": self.enrolment.actor,
            },
            "nativeSso": !self.secret_hash.is_empty(),
            "rememberedBrowser": remembered,
            "sessionLive": !self.secret_hash.is_empty()
                && !self.session.is_empty() && is_live(&self.session),
            "lastUsed": self.last_used, "created": self.created,
        })
    }
}

/// `<kind>:<thumbprint>`, what a device is looked up by.
// A hot path, asked by every recognition: no span.
pub fn thumbprint_value(key: &Json) -> String {
    format!("{}:{}", string(&key["kind"]), string(&key["thumbprint"]))
}

/// `Devices.credentialOf()`: a key as an event names it.
#[tracing::instrument(level = "debug", skip_all)]
pub fn credential_of(key: &Json) -> Object {
    let of = &key["material"];
    let kind = string(&key["kind"]);
    let mut out = Object::new();
    let mut set = |name: &str, value: String| {
        out.insert(name.into(), json!(value));
    };
    set("credentialType", DEVICE_KEY_CREDENTIAL_TYPE.into());
    set(
        "friendlyName",
        string_or(key.get("label"), &format!("{kind} key")),
    );
    if kind == "x509" {
        set("credentialType", "x509".into());
        set("x509Issuer", text(of, "issuer"));
        set("x509Serial", text(of, "serial"));
    } else if kind == "webauthn" {
        // `accountSignals.keyCredentialType()`.
        let platform = of["attachment"] == "platform";
        let kind = if platform {
            "fido2-platform"
        } else {
            "fido2-roaming"
        };
        set("credentialType", kind.into());
        let aaguid = text(of, "aaguid");
        let none = aaguid == "00000000-0000-0000-0000-000000000000";
        set("fido2Aaguid", if none { String::new() } else { aaguid });
    }
    out
}

/// `counts()`: the whole register, tallied.
#[tracing::instrument(level = "debug", skip_all)]
pub fn counts<'a>(
    devices: impl Iterator<Item = &'a Device>,
    is_live: impl Fn(&Device) -> bool,
) -> Json {
    let zero = |list: &[&str]| {
        let mut out = Object::new();
        for one in list {
            out.insert((*one).into(), json!(0));
        }
        Json::Object(out)
    };
    let mut out = json!({
        "total": 0,
        "byOwnerKind": zero(&OWNER_KINDS),
        "byCompliance": zero(&COMPLIANCE_STATES),
        "byAttestation": zero(&ATTESTATION_LEVELS),
        "byKeyKind": zero(&KEY_KIND_FILTERS),
        "byEnrolment": zero(&ENROLMENT_METHODS),
        "byStatus": zero(&STATUSES),
        "byRiskLevel": zero(&["LOW", "MEDIUM", "HIGH", "unassessed"]),
        "byKeyAttestationFormat": {},
        "keys": 0,
        "nativeSso": { "live": 0, "ended": 0, "none": 0 },
    });
    fn bump(slot: &mut Json, by: u64) {
        *slot = json!(slot.as_u64().unwrap_or(0) + by);
    }
    for d in devices {
        bump(&mut out["total"], 1);
        bump(&mut out["byOwnerKind"][&d.owner_kind], 1);
        bump(&mut out["byCompliance"][&d.compliance], 1);
        bump(&mut out["byAttestation"][&d.attestation], 1);
        bump(&mut out["byStatus"][&d.status], 1);
        let risk = if d.risk_level.is_empty() {
            "unassessed"
        } else {
            &d.risk_level
        };
        bump(&mut out["byRiskLevel"][risk], 1);
        bump(&mut out["byEnrolment"][&d.enrolment.method], 1);
        bump(&mut out["keys"], d.keys.len() as u64);
        for key in &d.keys {
            let format = string_or(key["attestation"].get("format"), "none");
            bump(&mut out["byKeyAttestationFormat"][&format], 1);
        }
        for kind in d.key_kinds() {
            bump(&mut out["byKeyKind"][&kind], 1);
        }
        let sso = if d.secret_hash.is_empty() {
            "none"
        } else if !d.session.is_empty() && is_live(d) {
            "live"
        } else {
            "ended"
        };
        bump(&mut out["nativeSso"][sso], 1);
    }
    out
}

fn zero_sources() -> Json {
    let mut out = Object::new();
    for source in COMPLIANCE_SOURCES {
        out.insert(source.into(), json!(0));
    }
    Json::Object(out)
}

fn iso_at(ms: i64) -> String {
    chrono::DateTime::from_timestamp_millis(ms)
        .map(sts_core::time::iso)
        .unwrap_or_default()
}

/// An instant as `toISOString()` writes it.
// A hot path, asked by every act: no span.
pub fn iso(ms: i64) -> String {
    iso_at(ms)
}

/// `timeline(days)`: what was created, removed and evicted, and whose word
/// on compliance was taken, for each of the last days. `events` are the
/// rows of `devices.events`, in any order.
#[tracing::instrument(level = "debug", skip(events))]
pub fn timeline(events: &[Json], days: f64, now_ms: i64) -> Json {
    const DAY: i64 = 86_400_000;
    let asked = if days.is_nan() || days == 0.0 {
        30.0
    } else {
        days
    };
    let span = asked.clamp(1.0, 366.0);
    let today = now_ms.div_euclid(DAY);
    let blank = |day: Option<String>| {
        let mut out = Object::new();
        if let Some(day) = day {
            out.insert("day".into(), json!(day));
        }
        for kind in EVENT_KINDS {
            out.insert(kind.into(), json!(0));
        }
        out.insert("compliance".into(), zero_sources());
        Json::Object(out)
    };
    // A part of a day asked for starts at that part of the first one.
    let mut rows: Vec<Json> = Vec::new();
    let mut day = today as f64 - span + 1.0;
    while day <= today as f64 {
        let at = iso_at((day * DAY as f64) as i64);
        rows.push(blank(Some(at[..10].to_string())));
        day += 1.0;
    }
    let mut totals = blank(None);
    let mut since = String::new();
    let mut events: Vec<&Json> = events.iter().collect();
    let at = |e: &Json| sts_credentials::js::number_opt(e.get("at"));
    events.sort_by(|a, b| at(a).total_cmp(&at(b)));
    fn bump(slot: &mut Json) {
        *slot = json!(slot.as_u64().unwrap_or(0) + 1);
    }
    for e in events {
        let kind = text(e, "kind");
        let source = text(e, "source");
        let compliance = kind == "compliance"
            && COMPLIANCE_SOURCES.contains(&source.as_str());
        if !compliance && !EVENT_KINDS.contains(&kind.as_str()) {
            continue;
        }
        let when = iso_at(at(e) as i64);
        if since.is_empty() {
            since.clone_from(&when);
        }
        let row = rows
            .iter_mut()
            .find(|row| when.starts_with(row["day"].as_str().unwrap_or("-")));
        for table in std::iter::once(&mut totals).chain(row) {
            if compliance {
                bump(&mut table["compliance"][&source]);
            } else {
                bump(&mut table[&kind]);
            }
        }
    }
    json!({
        "days": sts_credentials::js::num(span), "rows": rows,
        "totals": totals, "since": since,
    })
}

/// `truthy`, over a member that may be missing.
// A hot path, a member read: no span.
pub(crate) fn has(value: &Json, name: &str) -> bool {
    truthy_opt(value.get(name))
}
