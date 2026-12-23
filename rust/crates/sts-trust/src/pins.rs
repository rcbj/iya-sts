// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Every certificate a realm pins, and the daily audit that holds each to
//! the checks of paranoid PKI mode whether it is in force or not
//! (`certificate_trust.ts`'s `pinnedCertificates()` and `auditRealm()`,
//! `certificate_pins.ts`'s sources).
//!
//! A source is a [`PinSource`]. The ones that read a setting or a port of
//! this crate are here whole; the ones that read a registration are here as
//! functions over the entry, for the crate that holds the entries.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value as Json};
use sts_cluster::schedule::{BoxFuture, JobSpec, Schedule, Scope};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::realm::DEFAULT_ID;
use sts_core::settings::{SettingValue, Settings};
use sts_pki::fields::certificate_facts;

use crate::checks::{Ask, Outcome};
use crate::door::{is_self_signed, Door, Material};
use crate::material::{blocks_of, Cert};
use crate::ports::{ClientTruststore, PinMail, SpiffeBundles};
use crate::revocation::ldap_url::encoded;
use crate::{locked, Fault};

/// `CertificateTrust.AUDIT_JOB`.
pub const AUDIT_JOB: &str = "pki.pins.audit";
const DAY_MS: i64 = 86_400_000;
const AUDIT_TIMEOUT_S: f64 = 600.0;

/// A certificate configuration names.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PinnedSource {
    pub source: String,
    /// Where it is configured, for an administrator.
    #[serde(rename = "where")]
    pub place: String,
    pub purpose: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub pem: String,
    pub chain: Vec<String>,
    /// All that is held of it, where the certificate is not.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub thumbprint: String,
    pub href: String,
}

/// The same, audited.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct PinnedCertificate {
    #[serde(flatten)]
    pub pin: PinnedSource,
    pub subject: String,
    pub not_before: i64,
    pub not_after: i64,
    pub self_signed: bool,
    pub chained_to: String,
    pub revocation: String,
    pub status: String,
    pub code: String,
    pub fingerprint256: String,
}

/// A row of the signer truststore, audited.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AuditedAnchor {
    pub fingerprint256: String,
    pub subject: String,
    pub status: String,
    pub code: String,
}

/// `lastAudit()`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Audit {
    pub assessed_at: i64,
    pub pins: Vec<PinnedCertificate>,
    pub truststore: Vec<AuditedAnchor>,
}

/// What an audit came to.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Audited {
    pub pins: usize,
    pub truststore: usize,
    pub changes: usize,
}

/// One place certificates are pinned, asked with the realm ambient.
pub trait PinSource: Send + Sync {
    fn list<'a>(
        &'a self,
        realm: &'a str,
    ) -> BoxFuture<'a, Result<Vec<PinnedSource>, Fault>>;
}

struct Change {
    fingerprint: String,
    subject: String,
    place: String,
    status: String,
}

const TOLD: [&str; 4] = ["expiring", "expired", "revoked", "chain-missing"];

/// The audit.
pub struct Pins {
    door: Arc<Door>,
    mail: Arc<dyn PinMail>,
    // realm: holds nothing of a realm.
    sources: Mutex<IndexMap<String, Arc<dyn PinSource>>>,
}

impl Pins {
    // Hot path: a constructor.
    pub fn new(door: Arc<Door>, mail: Arc<dyn PinMail>) -> Pins {
        Pins {
            door,
            mail,
            sources: Mutex::new(IndexMap::new()),
        }
    }

    /// `registerPinSource()`.
    #[tracing::instrument(level = "debug", skip(self, source))]
    pub fn register(&self, name: &str, source: Arc<dyn PinSource>) {
        locked(&self.sources).insert(name.to_string(), source);
    }

    /// `forgetPinSource()`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn forget(&self, name: &str) {
        locked(&self.sources).shift_remove(name);
    }

    /// `pinRow()`.
    async fn row(
        &self,
        pin: PinnedSource,
        realm: &str,
        horizon_ms: i64,
        now: i64,
    ) -> Result<PinnedCertificate, Fault> {
        let mut out = PinnedCertificate {
            status: "unreadable".to_string(),
            pin,
            ..PinnedCertificate::default()
        };
        if out.pin.pem.is_empty() {
            if !out.pin.thumbprint.is_empty() {
                out.status = "thumbprint-only".to_string();
                out.fingerprint256.clone_from(&out.pin.thumbprint);
            }
            return Ok(out);
        }
        let der = Cert::Text(out.pin.pem.clone()).der();
        let facts = der.as_ref().and_then(|der| certificate_facts(der).ok());
        let (Some(der), Some(facts)) = (der, facts) else {
            return Ok(out);
        };
        out.subject = facts.subject;
        out.not_before = facts.not_before;
        out.not_after = facts.not_after;
        out.fingerprint256 = facts.fingerprint256;
        out.self_signed = is_self_signed(&der);
        let chain: Vec<Cert> =
            out.pin.chain.iter().cloned().map(Cert::Text).collect();
        let verdict = self
            .door
            .assess(
                &out.pin.purpose,
                &Material {
                    leaf: Some(Cert::Der(der)),
                    chain: chain.clone(),
                    pinned: true,
                    registered: Some(chain),
                    ..Material::default()
                },
                &Ask {
                    realm: Some(realm.to_string()),
                    force: true,
                    now_ms: Some(now),
                    ..Ask::default()
                },
            )
            .await?;
        out.code = verdict
            .code
            .map(|c| c.as_str().to_string())
            .unwrap_or_default();
        out.chained_to.clone_from(&verdict.anchor);
        out.revocation = verdict
            .revocation
            .as_ref()
            .map(|r| r.status.as_str().to_string())
            .unwrap_or_default();
        out.status = if now > facts.not_after {
            "expired"
        } else if now < facts.not_before {
            "not-yet-valid"
        } else if verdict.check("revocation") == Outcome::Failed {
            "revoked"
        } else if facts.not_after - now < horizon_ms {
            "expiring"
        } else if verdict.check("path") == Outcome::Failed {
            "chain-missing"
        } else if out.self_signed {
            "self-signed"
        } else {
            "valid"
        }
        .to_string();
        Ok(out)
    }

    fn no_such_realm() -> Fault {
        Fault::new(format!(
            "{}certificate trust: no such realm",
            tag(codes::STS_PKI_0271)
        ))
    }

    /// `pinnedCertificates()`: every pin of the realm, audited now. A
    /// source that fails is said and left out.
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn certificates(
        &self,
        realm: Option<&str>,
        now_ms: Option<i64>,
    ) -> Result<Vec<PinnedCertificate>, Fault> {
        let id = self.door.rules.realm_id(realm);
        let now = now_ms.unwrap_or_else(|| self.door.clock.now_ms());
        self.door
            .rules
            .within_async(&id, Box::pin(self.certificates_in(&id, now)))
            .await
            .map_err(|_| Pins::no_such_realm())?
    }

    async fn certificates_in(
        &self,
        realm: &str,
        now: i64,
    ) -> Result<Vec<PinnedCertificate>, Fault> {
        let days = self
            .door
            .rules
            .settings
            .value_of("pki.pinnedCertificateWarningDays")
            .as_int();
        let horizon = days.saturating_mul(DAY_MS);
        let sources: Vec<(String, Arc<dyn PinSource>)> = locked(&self.sources)
            .iter()
            .map(|(name, source)| (name.clone(), source.clone()))
            .collect();
        let mut rows = Vec::new();
        for (name, source) in sources {
            match source.list(realm).await {
                Err(e) => tracing::error!(
                    "{}pki: the pin source \"{}\" could not list its certificates: {}",
                    tag(codes::STS_PKI_0265),
                    name,
                    e
                ),
                Ok(listed) => {
                    for pin in listed {
                        rows.push(self.row(pin, realm, horizon, now).await?);
                    }
                }
            }
        }
        Ok(rows)
    }

    /// `lastAudit()`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn last(&self, realm: Option<&str>) -> Audit {
        if self.door.rules.missing(realm) {
            return Audit::default();
        }
        let id = self.door.rules.realm_id(realm);
        let held = self.door.store().last_audit(&id).unwrap_or(Json::Null);
        if held.is_null() {
            return Audit::default();
        }
        serde_json::from_value(held).unwrap_or_else(|e| {
            tracing::warn!("pki: the last pin audit cannot be read: {}", e);
            Audit::default()
        })
    }

    /// `auditRealm()`: every pin and every row of the signer truststore,
    /// held, kept, and what changed for the worse told once.
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn audit(
        &self,
        realm: Option<&str>,
        now_ms: Option<i64>,
    ) -> Result<Audited, Fault> {
        let id = self.door.rules.realm_id(realm);
        let now = now_ms.unwrap_or_else(|| self.door.clock.now_ms());
        self.door
            .rules
            .within_async(&id, Box::pin(self.audit_in(&id, now)))
            .await
            .map_err(|_| Pins::no_such_realm())?
    }

    async fn audit_in(&self, id: &str, now: i64) -> Result<Audited, Fault> {
        let before = self.last(Some(id));
        let pins = self.certificates_in(id, now).await?;
        let held = self.door.signer_store().list(Some(id))?;
        let anchors: Vec<Cert> = held
            .iter()
            .filter(|row| row.kind == "anchor")
            .map(|row| Cert::Text(row.pem.clone()))
            .collect();
        let mut entries = Vec::new();
        for row in &held {
            let verdict = self
                .door
                .assess(
                    "anchor-admission",
                    &Material::of(row.pem.as_str(), Vec::new()),
                    &Ask {
                        realm: Some(id.to_string()),
                        force: true,
                        now_ms: Some(now),
                        role: Some(row.kind.clone()),
                        held_anchors: anchors.clone(),
                        ..Ask::default()
                    },
                )
                .await?;
            entries.push(AuditedAnchor {
                fingerprint256: row.fingerprint256.clone(),
                subject: row.subject.clone(),
                status: if now > row.not_after {
                    "expired"
                } else if verdict.ok {
                    "valid"
                } else {
                    "chain-missing"
                }
                .to_string(),
                code: verdict
                    .code
                    .map(|c| c.as_str().to_string())
                    .unwrap_or_default(),
            });
        }
        let changes = changed(&before, &pins, &entries);
        for one in &changes {
            let code = if one.status == "expiring" {
                codes::STS_PKI_0263
            } else {
                codes::STS_PKI_0264
            };
            tracing::warn!(
                "{}pki: {}: \"{}\" is now {}.",
                tag(code),
                one.place,
                one.subject,
                one.status
            );
        }
        let out = Audited {
            pins: pins.len(),
            truststore: entries.len(),
            changes: changes.len(),
        };
        let audit = Audit {
            assessed_at: now,
            pins,
            truststore: entries,
        };
        let row = serde_json::to_value(&audit)
            .map_err(|e| Fault::new(e.to_string()))?;
        self.door.store().set_last_audit(id, row);
        self.tell(&changes);
        Ok(out)
    }

    /// `mailChanges()`.
    fn tell(&self, changes: &[Change]) {
        if changes.is_empty() {
            return;
        }
        let lines: Vec<String> = changes
            .iter()
            .map(|c| format!("{}: {} ({})", c.place, c.subject, c.status))
            .collect();
        let keys: Vec<String> = changes
            .iter()
            .map(|c| format!("{}={}", c.fingerprint, c.status))
            .collect();
        self.mail.pin_status(
            &lines.join("\n"),
            &format!("pki-pin-status:{}", keys.join(",")),
        );
    }

    /// `install()`: the daily job, for the scheduler the wiring runs. A
    /// cluster job of every realm, which an administrator may run now.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn job(self: &Arc<Self>) -> JobSpec {
        let pins = self.clone();
        JobSpec {
            scope: Scope::Realm,
            timeout_s: Some(Arc::new(|| AUDIT_TIMEOUT_S)),
            run: Some(Arc::new(move |ctx| {
                let pins = pins.clone();
                Box::pin(async move {
                    pins.audit(Some(&ctx.realm), None)
                        .await
                        .map(|done| json!(done))
                        .map_err(|e| e.to_string())
                })
            })),
            ..JobSpec::new(
                AUDIT_JOB,
                "Pinned certificate audit",
                "Holds every pinned certificate and every signer truststore \
                 entry of the realm to the checks of paranoid PKI mode, \
                 keeps the result /admin/pki/trust draws, and logs and \
                 mails what changed.",
                "common/certificate_trust.ts",
                Schedule::Every(Arc::new(|| DAY_MS as f64)),
            )
        }
    }
}

/// What is told: a status that is not the last audit's, and is bad.
fn changed(
    before: &Audit,
    pins: &[PinnedCertificate],
    entries: &[AuditedAnchor],
) -> Vec<Change> {
    let was: HashMap<&str, &str> = before
        .pins
        .iter()
        .map(|p| (p.fingerprint256.as_str(), p.status.as_str()))
        .chain(
            before
                .truststore
                .iter()
                .map(|e| (e.fingerprint256.as_str(), e.status.as_str())),
        )
        .collect();
    let now = pins
        .iter()
        .map(|p| Change {
            fingerprint: p.fingerprint256.clone(),
            subject: p.subject.clone(),
            place: p.pin.place.clone(),
            status: p.status.clone(),
        })
        .chain(entries.iter().map(|e| Change {
            fingerprint: e.fingerprint256.clone(),
            subject: e.subject.clone(),
            place: "the signer truststore".to_string(),
            status: e.status.clone(),
        }));
    now.filter(|c| {
        was.get(c.fingerprint.as_str()) != Some(&c.status.as_str())
            && TOLD.contains(&c.status.as_str())
    })
    .collect()
}

// ---------------------------------------------------------------------------
// The sources (`certificate_pins.ts`).
// ---------------------------------------------------------------------------

const VC: &str = "/admin/vc";
const WEBAUTHN: &str = "/admin/webauthn";
const DEVICES: &str = "/admin/devices";
const SPIFFE: &str = "/admin/spiffe";
const ANCHOR: &str = "anchor-admission";

const SETTINGS: [(&str, &str, &str); 15] = [
    ("oid4vp.trustedIssuerCertificates", VC, "vc-issuer"),
    ("oid4vp.mdocTrustAnchors", VC, ANCHOR),
    ("oid4vci.keyAttestationTrustedCertificates", VC, ANCHOR),
    ("webauthn.attestationTrustAnchors", WEBAUTHN, ANCHOR),
    (
        "webauthn.attestationEvidenceTsaTrustAnchors",
        WEBAUTHN,
        ANCHOR,
    ),
    (
        "oauth2.clientAttestationTrustAnchors",
        "/admin/oauth2",
        ANCHOR,
    ),
    ("devices.androidAttestationTrustAnchors", DEVICES, ANCHOR),
    ("devices.appleAppAttestTrustAnchors", DEVICES, ANCHOR),
    ("devices.tpmTrustAnchors", DEVICES, ANCHOR),
    ("saml2.metadataTrustAnchors", "/admin/saml2", ANCHOR),
    ("risk.mdsTrustAnchors", "/admin/risk", ANCHOR),
    ("spiffe.x509popCaBundle", SPIFFE, ANCHOR),
    ("spiffe.tpmDevidCaBundle", SPIFFE, ANCHOR),
    ("spiffe.tpmEndorsementCaBundle", SPIFFE, ANCHOR),
    ("spiffe.azureImdsTrustBundle", SPIFFE, ANCHOR),
];

const APPLICATION_CERTIFICATES: [(&str, &str); 5] = [
    ("samlSigningCertificate", "saml-signer"),
    ("samlSpMetadataSigningCertificate", "saml-signer"),
    ("samlEncryptionCertificate", "encryption-recipient"),
    ("oauthSamlAssertionSigningCertificate", "saml-signer"),
    ("oauthSamlAssertionCertificate", "saml-signer"),
];
const APPLICATION_JWKS: [&str; 2] = ["oauthJwks", "oauthAssertionJwks"];
const THUMBPRINT: &str = "oauthTlsClientCertificateThumbprint";
const PROXIES: &str = "tls.trustedProxyCertificates";

/// The settings that hold certificates (`fromSettings()` and
/// `fromTrustedProxies()`).
pub struct SettingPins(pub Arc<Settings>);

impl PinSource for SettingPins {
    fn list<'a>(
        &'a self,
        _realm: &'a str,
    ) -> BoxFuture<'a, Result<Vec<PinnedSource>, Fault>> {
        let mut rows = Vec::new();
        for (key, href, purpose) in SETTINGS {
            let held = self.0.value_of(key);
            for (at, pem) in blocks_of(held.as_str()).into_iter().enumerate() {
                rows.push(PinnedSource {
                    source: "setting".to_string(),
                    place: format!("{} #{}", key, at + 1),
                    purpose: purpose.to_string(),
                    pem,
                    href: href.to_string(),
                    ..PinnedSource::default()
                });
            }
        }
        Box::pin(async move { Ok(rows) })
    }
}

/// A trusted proxy's certificate or key, by digest.
pub struct ProxyPins(pub Arc<Settings>);

/// `pinOf()`: the digest a proxy pin names, and whether it is the key's.
fn proxy_key(text: &str) -> Option<String> {
    let lower = text.trim().to_lowercase();
    let hex: String = lower
        .strip_prefix("spki:")?
        .chars()
        .filter(|c| *c != ':' && !c.is_whitespace())
        .collect();
    let digest = hex.len() == 64 && hex.chars().all(|c| c.is_ascii_hexdigit());
    digest.then_some(hex)
}

impl PinSource for ProxyPins {
    fn list<'a>(
        &'a self,
        _realm: &'a str,
    ) -> BoxFuture<'a, Result<Vec<PinnedSource>, Fault>> {
        let held = match self.0.value_of(PROXIES) {
            SettingValue::List(rows) => rows,
            other => other.as_str().split(',').map(str::to_string).collect(),
        };
        let rows = held
            .iter()
            .map(|one| one.trim())
            .filter(|one| !one.is_empty())
            .enumerate()
            .map(|(at, one)| {
                let key = proxy_key(one);
                PinnedSource {
                    source: "setting".to_string(),
                    place: format!(
                        "{} #{}{}",
                        PROXIES,
                        at + 1,
                        if key.is_some() { " (key)" } else { "" }
                    ),
                    purpose: "tls-client".to_string(),
                    thumbprint: key.map_or_else(
                        || one.to_string(),
                        |k| format!("spki:{}", k),
                    ),
                    href: "/admin/listeners".to_string(),
                    ..PinnedSource::default()
                }
            })
            .collect();
        Box::pin(async move { Ok(rows) })
    }
}

/// The client truststore, which is the process's and told of once, in the
/// default realm (`fromClientTruststore()`).
pub struct ClientTruststorePins(pub Arc<dyn ClientTruststore>);

impl PinSource for ClientTruststorePins {
    fn list<'a>(
        &'a self,
        realm: &'a str,
    ) -> BoxFuture<'a, Result<Vec<PinnedSource>, Fault>> {
        let held = if realm == DEFAULT_ID {
            self.0.anchor_pems()
        } else {
            Vec::new()
        };
        let rows = held
            .iter()
            .filter_map(|pem| crate::material::facts_of_pem(pem))
            .map(|facts| PinnedSource {
                source: "client-truststore".to_string(),
                place: facts.subject,
                purpose: ANCHOR.to_string(),
                thumbprint: facts.fingerprint256,
                href: "/admin/tls/trust".to_string(),
                ..PinnedSource::default()
            })
            .collect();
        Box::pin(async move { Ok(rows) })
    }
}

/// The trust domains a realm federates with (`fromSpiffeBundles()`).
pub struct SpiffePins(pub Arc<dyn SpiffeBundles>);

impl PinSource for SpiffePins {
    fn list<'a>(
        &'a self,
        realm: &'a str,
    ) -> BoxFuture<'a, Result<Vec<PinnedSource>, Fault>> {
        let mut rows = Vec::new();
        for domain in self.0.federated(realm) {
            for pem in self.0.bundle(realm, &domain).pems {
                rows.push(PinnedSource {
                    source: "spiffe".to_string(),
                    place: format!("federated bundle {}", domain),
                    purpose: ANCHOR.to_string(),
                    pem,
                    href: SPIFFE.to_string(),
                    ..PinnedSource::default()
                });
            }
        }
        Box::pin(async move { Ok(rows) })
    }
}

fn field(entry: &Json, name: &str) -> String {
    let raw = &entry["fields"][name];
    let one = raw
        .as_array()
        .map_or(raw, |all| all.first().unwrap_or(&Json::Null));
    match one {
        Json::Null => String::new(),
        Json::String(text) => text.clone(),
        other => other.to_string(),
    }
}

/// `x5cOf()`: the certificates a JWK Set carries.
fn x5c_of(text: &str) -> Vec<(String, Vec<String>)> {
    let parsed: Json = match serde_json::from_str(text) {
        Ok(parsed) => parsed,
        Err(e) => {
            tracing::debug!("a registered key set cannot be read: {}", e);
            return Vec::new();
        }
    };
    let words = |one: &Json| one.as_str().unwrap_or("").to_string();
    parsed["keys"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|key| key["x5c"].as_array())
        .filter_map(|x5c| x5c.split_first())
        .map(|(first, above)| (words(first), above.iter().map(words).collect()))
        .collect()
}

/// `fromApplications()`, for one application of the directory
/// (`{ identifier, fields }`).
#[tracing::instrument(level = "debug", skip_all)]
pub fn application_pins(app: &Json) -> Vec<PinnedSource> {
    let id = app["identifier"].as_str().unwrap_or("");
    let row = |attribute: &str, purpose: &str| PinnedSource {
        source: "application".to_string(),
        place: format!("{} {}", id, attribute),
        purpose: purpose.to_string(),
        href: format!("/admin/applications?application={}", encoded(id)),
        ..PinnedSource::default()
    };
    let mut rows = Vec::new();
    for (attribute, purpose) in APPLICATION_CERTIFICATES {
        let pem = field(app, attribute);
        if !pem.is_empty() {
            rows.push(PinnedSource {
                pem,
                ..row(attribute, purpose)
            });
        }
    }
    for attribute in APPLICATION_JWKS {
        let text = field(app, attribute);
        if text.is_empty() {
            continue;
        }
        for (pem, chain) in x5c_of(&text) {
            rows.push(PinnedSource {
                pem,
                chain,
                ..row(attribute, "jose-signer")
            });
        }
    }
    let thumbprint = field(app, THUMBPRINT);
    if !thumbprint.is_empty() {
        rows.push(PinnedSource {
            thumbprint,
            ..row(THUMBPRINT, "tls-client-self-signed")
        });
    }
    rows
}

/// `fromGnapClients()`, for one application.
#[tracing::instrument(level = "debug", skip_all)]
pub fn gnap_pins(app: &Json) -> Vec<PinnedSource> {
    let id = app["identifier"].as_str().unwrap_or("");
    let text = field(app, "gnapKey");
    if text.is_empty() {
        return Vec::new();
    }
    let key: Json = serde_json::from_str(&text).unwrap_or_else(|e| {
        tracing::debug!("a GNAP client's key cannot be read: {}", e);
        Json::Null
    });
    let said = |name: &str| {
        key[name]
            .as_str()
            .filter(|t| !t.is_empty())
            .map(str::to_string)
    };
    let row = PinnedSource {
        source: "gnap".to_string(),
        place: format!("{} gnapKey", id),
        purpose: "tls-client-self-signed".to_string(),
        href: format!("/admin/applications?application={}", encoded(id)),
        ..PinnedSource::default()
    };
    match (said("cert"), said("cert#S256")) {
        (Some(pem), _) => vec![PinnedSource { pem, ..row }],
        (None, Some(thumbprint)) => vec![PinnedSource { thumbprint, ..row }],
        (None, None) => Vec::new(),
    }
}

/// `fromFederation()`, for one relationship.
#[tracing::instrument(level = "debug", skip_all)]
pub fn federation_pins(relationship: &Json) -> Vec<PinnedSource> {
    let text = |name: &str| relationship[name].as_str().unwrap_or("");
    let id = text("id");
    let row = |attribute: &str| PinnedSource {
        source: "federation".to_string(),
        place: format!("{} {}", id, attribute),
        purpose: "federation-partner".to_string(),
        href: format!("/admin/federation/{}", encoded(id)),
        ..PinnedSource::default()
    };
    let mut rows: Vec<PinnedSource> = blocks_of(text("fedSigningCertificate"))
        .into_iter()
        .map(|pem| PinnedSource {
            pem,
            ..row("fedSigningCertificate")
        })
        .collect();
    if !text("fedJwks").is_empty() {
        rows.extend(x5c_of(text("fedJwks")).into_iter().map(|(pem, chain)| {
            PinnedSource {
                pem,
                chain,
                ..row("fedJwks")
            }
        }));
    }
    rows
}

/// `fromCloudAnchors()`: the cloud certificates the service ships, from
/// `pki_cloud_anchors.json`; told of once, in the default realm.
#[tracing::instrument(level = "debug", skip(table))]
pub fn cloud_pins(realm: &str, table: &Json) -> Vec<PinnedSource> {
    if realm != DEFAULT_ID {
        return Vec::new();
    }
    let mut named: Vec<(String, &Json)> = Vec::new();
    for name in ["awsRsa2048", "awsRsa1024"] {
        for (region, pem) in table[name].as_object().into_iter().flatten() {
            named.push((format!("{} {}", name, region), pem));
        }
    }
    named.push((
        "awsRsa1024 default".to_string(),
        &table["awsRsa1024Default"],
    ));
    for (at, pem) in table["azureRoots"]
        .as_array()
        .into_iter()
        .flatten()
        .enumerate()
    {
        named.push((format!("azureRoots #{}", at + 1), pem));
    }
    let mut seen = HashSet::new();
    named
        .into_iter()
        .filter_map(|(place, pem)| Some((place, pem.as_str()?)))
        .filter(|(_, pem)| seen.insert(*pem))
        .map(|(place, pem)| PinnedSource {
            source: "cloud".to_string(),
            place,
            purpose: "spiffe-attestation".to_string(),
            pem: pem.to_string(),
            href: SPIFFE.to_string(),
            ..PinnedSource::default()
        })
        .collect()
}
