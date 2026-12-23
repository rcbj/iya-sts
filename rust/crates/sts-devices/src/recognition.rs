// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHICH REGISTERED DEVICE A REQUEST COMES FROM
//! (`common/device_recognition.ts`): the first of the evidence it carries
//! that names one, strongest first, as a fact the authentication event and
//! the issuance request record. What was proved is proved by whoever hands
//! it here: the handshake, the assertion, the DPoP proof.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};

use serde_json::{json, Value as Json};
use sts_credentials::js::{string, string_or};

use crate::model::{iso, text, Device, Object};
use crate::register::{spki_thumbprint, Reader};

/// How a device was recognised, strongest first.
pub const VIAS: [&str; 5] =
    ["x509", "webauthn", "jwk", "native-sso", "browser-cookie"];

/// A client certificate of the connection. One refused on revocation is no
/// evidence and is not handed over.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Certificate {
    pub der: Vec<u8>,
    /// Whether its chain verified.
    pub verified: bool,
}

/// What a request proved.
#[derive(Default)]
pub struct Evidence<'a> {
    pub certificate: Option<&'a Certificate>,
    pub credential_id: &'a str,
    pub dpop_jkt: &'a str,
    pub device_secret: &'a str,
    /// The remembered browser's device, and what its token said.
    pub browser: Option<(Device, Json)>,
    /// Who the request is for, where it is known.
    pub subject: Option<&'a str>,
    /// The application asking.
    pub client_id: &'a str,
}

struct Found {
    device: Device,
    via: &'static str,
    key: Option<Json>,
    chain_verified: Option<bool>,
    browser: Option<Json>,
}

/// A device recognised, and what is recorded of it.
pub struct Recognised {
    pub device: Device,
    pub via: &'static str,
    pub fact: Json,
}

fn all(reader: &Reader<'_>, e: &Evidence<'_>) -> Vec<Found> {
    let mut out = Vec::new();
    let mut found =
        |device: Option<Device>, via, key: &dyn Fn(&Json) -> bool| {
            if let Some(device) = device {
                let key = device
                    .keys
                    .iter()
                    .find(|k| k["kind"] == via && key(k))
                    .cloned();
                out.push(Found {
                    device,
                    via,
                    key,
                    chain_verified: None,
                    browser: None,
                });
            }
        };
    if let Some(certificate) = e.certificate {
        let pem =
            sts_pki::x509::keys::der_to_pem(&certificate.der, "CERTIFICATE");
        match spki_thumbprint(&pem) {
            Ok(thumbprint) => {
                let device = reader.by_key(&thumbprint, "x509");
                found(device, "x509", &|k| k["thumbprint"] == *thumbprint);
            }
            Err(e) => {
                tracing::debug!("devices: a client certificate: {e}");
            }
        }
    }
    found(reader.by_credential(e.credential_id), "webauthn", &|k| {
        text(&k["material"], "credentialId") == e.credential_id
    });
    found(reader.by_key(e.dpop_jkt, "jwk"), "jwk", &|k| {
        k["thumbprint"] == e.dpop_jkt
    });
    found(reader.by_secret(e.device_secret), "native-sso", &|_| false);
    for one in &mut out {
        if one.via == "x509" {
            one.chain_verified = e.certificate.map(|c| c.verified);
        }
    }
    if let Some((device, flags)) = &e.browser {
        out.push(Found {
            device: device.clone(),
            via: "browser-cookie",
            key: None,
            chain_verified: None,
            browser: Some(flags.clone()),
        });
    }
    out
}

/// `recognize(evidence)`; `None` where no registered device is behind it.
#[tracing::instrument(level = "debug", skip_all)]
pub fn recognize(
    reader: &Reader<'_>,
    evidence: &Evidence<'_>,
    now_ms: i64,
) -> Option<Recognised> {
    let mut found = all(reader, evidence).into_iter();
    let first = found.next()?;
    let device = first.device;
    // Two of the evidence name two devices: the first counts, and the fact
    // says so.
    let conflict: Vec<String> = found
        .map(|one| one.device.id)
        .filter(|id| *id != device.id)
        .collect();
    let owner = reader
        .owner(&device.owner)
        .map(|owner| owner.name)
        .unwrap_or_default();
    let key = first.key.unwrap_or_default();
    let mut fact = json!({
        "id": device.id, "via": first.via,
        "keyId": string_or(key.get("id"), ""),
        "owner": device.owner, "ownerKind": device.owner_kind,
        "ownerName": owner,
        "status": device.status, "attestation": device.attestation,
        "keyAttestation": string_or(key["attestation"].get("level"), ""),
        "compliance": device.compliance, "riskLevel": device.risk_level,
    });
    if let Some(verified) = first.chain_verified {
        fact["chainVerified"] = json!(verified);
    }
    fact["at"] = json!(iso(now_ms));
    if let Some(flags) = first.browser {
        fact["browserToken"] = flags;
    }
    if let Some(subject) = evidence.subject {
        fact["ownerMatches"] =
            json!(device.owner_kind == "person" && owner == subject);
    }
    if !conflict.is_empty() {
        fact["conflict"] = json!(conflict);
    }
    let by = match string(&fact["keyId"]) {
        id if id.is_empty() => String::new(),
        id => format!(" key {id}"),
    };
    tracing::info!(
        "devices: device {} ({}) recognised by {}{by}.",
        device.id,
        device.status,
        first.via
    );
    Some(Recognised {
        device,
        via: first.via,
        fact,
    })
}

/// `current(fact)`: a recorded fact with the device's standing as it is
/// now, or `None` once the device is gone.
#[tracing::instrument(level = "debug", skip_all)]
pub fn current(reader: &Reader<'_>, fact: &Json) -> Option<Json> {
    let id = string_or(fact.get("id"), "");
    if id.is_empty() {
        return Some(fact.clone()).filter(|f| !f.is_null());
    }
    let device = reader.by_id(&id)?;
    let mut out = fact.clone();
    out["status"] = json!(device.status);
    out["compliance"] = json!(device.compliance);
    out["attestation"] = json!(device.attestation);
    out["riskLevel"] = json!(device.risk_level);
    let was = string_or(fact.get("owner"), "");
    if device.owner.to_lowercase() != was.to_lowercase() {
        let owner = reader.owner(&device.owner);
        out["owner"] = json!(device.owner);
        out["ownerKind"] = json!(device.owner_kind);
        out["ownerName"] = json!(owner.map(|o| o.name).unwrap_or_default());
        if let Some(out) = out.as_object_mut() {
            out.shift_remove("ownerMatches");
        }
    }
    Some(out)
}

/// `ownedBy(fact, subject)`.
#[tracing::instrument(level = "debug", skip(fact))]
pub fn owned_by(fact: &Json, kind: &str, name: &str) -> bool {
    let kind = if kind == "application" {
        "application"
    } else {
        "person"
    };
    !name.is_empty() && fact["ownerKind"] == kind && fact["ownerName"] == name
}

/// What this process recognised and enrolled since it started, by realm
/// (`activity()`). It is a view's and decides nothing.
#[derive(Default)]
pub struct Activity(Mutex<HashMap<String, Object>>);

impl Activity {
    fn bump(&self, realm: &str, table: &str, key: &str) {
        let mut all = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let row = all.entry(realm.to_string()).or_default();
        let table = row.entry(table.to_string()).or_insert_with(|| json!({}));
        table[key] = json!(table[key].as_u64().unwrap_or(0) + 1);
    }

    /// A device recognised.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn recognised(&self, realm: &str, via: &str) {
        self.bump(realm, "recognitions", via);
    }

    /// `noteEnrolment()`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn enrolled(
        &self,
        realm: &str,
        method: &str,
        level: &str,
        format: &str,
    ) {
        let format = if format.is_empty() { "none" } else { format };
        self.bump(realm, "enrolments", method);
        self.bump(realm, "attestationLevels", level);
        self.bump(realm, "attestationFormats", format);
    }

    /// `noteAttestationRefused()`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn refused(&self, realm: &str, format: &str) {
        let format = if format.is_empty() { "none" } else { format };
        self.bump(realm, "attestationRefusals", format);
    }

    /// `activity()`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn view(&self, realm: &str) -> Json {
        let all = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let row = all.get(realm);
        let read = |table: &str, always: &[&str]| {
            let mut out = Object::new();
            for one in always {
                out.insert((*one).into(), json!(0));
            }
            if let Some(Json::Object(held)) = row.and_then(|r| r.get(table)) {
                out.extend(held.clone());
            }
            Json::Object(out)
        };
        json!({
            "scope": "this process, since it started",
            "recognitions": read("recognitions", &VIAS),
            "enrolments": read("enrolments", &["portal", "est", "scep"]),
            "attestationLevels":
                read("attestationLevels", &["attested", "self-asserted"]),
            "attestationFormats": read("attestationFormats", &[]),
            "attestationRefusals": read("attestationRefusals", &[]),
        })
    }
}
