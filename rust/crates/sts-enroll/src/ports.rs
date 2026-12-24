// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT THE CORE AND THE THREE FAMILIES READ FROM THE REST OF THE SERVICE,
//! one trait per module `cert_enrollment.ts` and its families require
//! (`CertEnrollmentDeps`, `AcmeDeps`, `EstDeps`, `ScepDeps`). The runtime
//! answers each in [`crate::wiring`]; a test answers them with fakes.
//!
//! * [`Entries`] is the directory SLOT `ldap/ldap_server.js` fills —
//!   `read()`, `write()`, `holdersWithValues()` — over the AMBIENT realm,
//!   plus `helpers.subjectForName()` / `nameForSubject()`, which the core
//!   reads a holder's subject through (`findEnrolled()`'s rename rule).
//! * [`Applications`] is `common/applications.js` as the core reads it:
//!   an entry by client id or identifier, one of its fields, its secret.
//! * [`Passwords`] is `credentials.verifyAsync()` in the ambient realm.
//! * [`Roster`] is `admin_rbac.rolesOf(name, realm)`.
//! * [`IssuanceGate`] is `issuance_gate.check()` asked the tenth kind,
//!   `issue-certificate` (#380).
//! * [`Audit`], [`Signals`] and [`Monitor`] are `audit.js`,
//!   `ssf/account_signals.ts` and `common/enrollment_monitor.ts`.
//! * [`PivDoor`] is what a PIV card's attestation is held to and where
//!   its token is recorded.
//! * [`Devices`] is the register of devices, for the `device` profile.

use serde_json::Value as Json;
use sts_cluster::schedule::BoxFuture;
use sts_core::errors::ErrorCode;
use sts_threads::crypto::PoolError;

use crate::core::{Entry, Outcome};

/// An entry as the slot's `read()` answers it: its DN and its attributes
/// by LOWER-CASED name (the store's spelling).
#[derive(Debug, Clone, Default)]
pub struct EntryRead {
    pub dn: String,
    pub attributes: std::collections::BTreeMap<String, Vec<String>>,
}

impl EntryRead {
    /// The values of an attribute, any case.
    // A hot path: every attribute read of every entry; no span.
    pub fn values(&self, name: &str) -> Vec<String> {
        self.attributes
            .get(&name.to_ascii_lowercase())
            .cloned()
            .unwrap_or_default()
    }

    /// Its first value, or `''`.
    // A hot path: as `values()`; no span.
    pub fn first(&self, name: &str) -> String {
        self.values(name).into_iter().next().unwrap_or_default()
    }
}

/// The directory slot, over the ambient realm.
pub trait Entries: Send + Sync {
    /// `read(kind, id)`: a person by username, an application by its
    /// identifier; none for no such entry.
    fn read(&self, kind: &str, id: &str) -> Option<EntryRead>;
    /// `write(kind, id, name, values)`: REPLACES the attribute; an empty
    /// list removes it. False for no such entry.
    fn write(
        &self,
        kind: &str,
        id: &str,
        name: &str,
        values: &[String],
    ) -> bool;
    /// `holdersWithValues(kind, name)`: `(id, values)` of every entry of
    /// the kind carrying the attribute, in the directory's order.
    fn holders_with_values(
        &self,
        kind: &str,
        name: &str,
    ) -> Vec<(String, Vec<String>)>;
    /// `holdingAny(names)`: every person carrying one of the attributes,
    /// whole, in the directory's order.
    fn people_holding(&self, names: &[&str]) -> Vec<(String, EntryRead)> {
        let mut out: Vec<(String, EntryRead)> = Vec::new();
        for name in names {
            for (id, _) in self.holders_with_values("person", name) {
                if out.iter().any(|(held, _)| *held == id) {
                    continue;
                }
                if let Some(entry) = self.read("person", &id) {
                    out.push((id, entry));
                }
            }
        }
        out
    }
    /// `helpers.subjectForName(name)`: the person's `urn:uuid:` subject.
    fn subject_for_name(&self, name: &str) -> String;
    /// `helpers.nameForSubject(subject)`: the person now holding it.
    fn name_for_subject(&self, subject: &str) -> String;
}

/// An application as `applications.get()` / `forClientId()` answer it.
#[derive(Debug, Clone, Default)]
pub struct Application {
    pub identifier: String,
    /// `view.fields`: attribute name (canonical spelling) to its values.
    pub fields: std::collections::BTreeMap<String, Vec<String>>,
}

impl Application {
    /// `view.fields[name]`, as the values held.
    // A hot path: every rule an application's enrolment reads; no span.
    pub fn field(&self, name: &str) -> Vec<String> {
        self.fields
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    }
}

/// `common/applications.js`, as the core reads it.
pub trait Applications: Send + Sync {
    /// `applications.forClientId(id) || applications.get(id)`.
    fn find(&self, client_id_or_identifier: &str) -> Option<Application>;
    /// `applications.get(identifier)`.
    fn get(&self, identifier: &str) -> Option<Application>;
    /// `clientConfigOf(identifier).client_secret`, `''` for none.
    fn client_secret(&self, identifier: &str) -> String;
}

/// `credentials.verifyAsync()`'s answer.
#[derive(Debug, Clone, Default)]
pub struct PasswordVerdict {
    pub ok: bool,
    /// The app password's name, where one was used.
    pub app_password: Option<String>,
    /// The verifier's `reason` where it refused (`second-factor-required`
    /// for a right password held back for want of a second factor).
    pub reason: String,
}

/// `credentials.verifyAsync(name, password, { via, door })`, in the
/// ambient realm. `Err` where nothing was checked: no thread to hash on.
pub trait Passwords: Send + Sync {
    fn verify<'a>(
        &'a self,
        name: &'a str,
        password: &'a str,
        via: &'a str,
        door: &'a str,
    ) -> BoxFuture<'a, Result<PasswordVerdict, PoolError>>;
}

/// `admin_rbac.rolesOf(name, realm)`'s three answers the core reads.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Roles {
    pub write: bool,
    pub open: bool,
    pub claim_pending: bool,
}

/// `admin_rbac.rolesOf(name, realm)`.
pub trait Roster: Send + Sync {
    fn roles_of(&self, name: &str, realm: &str) -> Roles;
}

/// `issuance_gate.check({ kind: 'issue-certificate', ... })` for an
/// application subject: whether it may be issued a certificate over the
/// family. An EMPTY gate answers "allowed" (rule 3v).
pub trait IssuanceGate: Send + Sync {
    fn certificate_allowed(&self, application: &str, family: &str) -> bool;
}

/// The certificate trust door (`CertificateTrust`), under
/// `enrollment-credential`. The refusal is its code and its sentence.
pub trait CertificateFields: Send + Sync {
    /// `realmLeaf()`: a certificate presented as a credential verifies to
    /// THIS realm's authority with revocation read, and its fields pass
    /// where paranoid PKI mode asks them; `scep` for the signer of a SCEP
    /// message, whose key signs and encrypts.
    fn credential(
        &self,
        der: &[u8],
        scep: bool,
    ) -> Result<(), CertificateRefused>;
    /// The signer of any SCEP message, which may be self-signed: `fields()`
    /// alone, which asks nothing where paranoid PKI mode is off.
    fn signer(&self, der: &[u8]) -> Result<(), CertificateRefused>;
}

/// Why [`CertificateFields`] refuses one.
pub type CertificateRefused = (ErrorCode, String);

/// `audit.record(row)` and `audit.failure(code, row)`.
pub trait Audit: Send + Sync {
    fn record(&self, row: &Json);
    fn failure(&self, code: ErrorCode, row: &Json);
}

/// `ssf/account_signals.ts`'s three doors the core calls.
pub trait Signals: Send + Sync {
    fn certificate_changed(&self, event: &Json);
    fn credential_changed(&self, event: &Json);
    fn credential_compromised(&self, event: &Json);
}

/// `enrollment_monitor.record(family, detail)`.
pub trait Monitor: Send + Sync {
    fn record(&self, family: &str, detail: &Json);
}

/// The answers of a port nothing has been configured for yet, where silence
/// permits nothing: the audit and the signals log, the monitor counts
/// nothing. What the runtime installs where a family is not ported.
pub struct Quiet;

impl Audit for Quiet {
    fn record(&self, row: &Json) {
        tracing::info!("audit: {}", row);
    }
    fn failure(&self, code: ErrorCode, row: &Json) {
        tracing::info!("{}audit: {}", sts_core::log::tag(code.as_str()), row);
    }
}

impl Signals for Quiet {
    fn certificate_changed(&self, event: &Json) {
        tracing::debug!("signals: certificate changed {}", event);
    }
    fn credential_changed(&self, event: &Json) {
        tracing::debug!("signals: credential changed {}", event);
    }
    fn credential_compromised(&self, event: &Json) {
        tracing::debug!("signals: credential compromised {}", event);
    }
}

impl Monitor for Quiet {
    fn record(&self, family: &str, detail: &Json) {
        tracing::debug!("enrollment monitor: {} {}", family, detail);
    }
}

/// A device as an enrolment asks about it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Device {
    pub id: String,
    /// The entry that owns it.
    pub owner: Entry,
}

/// What a request's attestation was found to be.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Attested {
    pub attestation: Json,
    /// What a TPM was given to sign over.
    pub extra_data: Option<Vec<u8>>,
}

/// A certificate issued for a device's key.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct DeviceCertificate {
    pub device: String,
    pub family: String,
    pub label: String,
    pub pem: String,
    /// RFC 7638's or the SPKI's, by which a key is one device's.
    pub thumbprint: String,
    pub attestation: Json,
    pub actor: String,
    /// CAEP's `initiating_entity`.
    pub entity: String,
}

/// The register of devices (`common/devices.ts`, and what of
/// `device_attestation.ts` and `device_enrolment.ts` a certificate request
/// asks). Each waits: for the directory, a claim or a signature.
#[async_trait::async_trait]
pub trait Devices: Send + Sync {
    /// `byId()`.
    async fn by_id(&self, id: &str) -> Outcome<Option<Device>>;
    /// The id of the device a certificate key is one of.
    async fn holder(&self, thumbprint: &str) -> Outcome<Option<String>>;
    /// `csrAttestation()`.
    async fn attested(
        &self,
        bundle: Option<Vec<u8>>,
        public_key_pem: &str,
    ) -> Outcome<Attested>;
    /// `spendAttestationNonce()`: for the cookie and the identity the nonce
    /// was issued to.
    async fn spend_nonce(
        &self,
        nonce: &[u8],
        session: &str,
        identity: &str,
    ) -> Outcome<()>;
    /// `noteAttestationRefused()`.
    fn refused(&self, format: &str);
    /// `create()`, with no key yet; its id.
    async fn create(
        &self,
        owner: &Entry,
        family: &str,
        label: &str,
        actor: &str,
    ) -> Outcome<String>;
    /// Takes back one that was given no certificate; nobody is told.
    async fn withdraw(&self, device: &str, actor: &str);
    /// Keeps the certificate on its device, in place of an older one of the
    /// same key.
    async fn keep(&self, certificate: DeviceCertificate) -> Outcome<()>;
}

/// The path an attestation was validated along, the slot's certificate
/// first, and where its anchors are from.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PivPath {
    pub chain: Vec<Vec<u8>>,
    /// `configured` or `shipped`.
    pub source: &'static str,
}

/// A person's id-pkinit-san (RFC 4556 section 3.2.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrincipalSan {
    /// How the certificate's record names it.
    pub label: String,
    pub der: Vec<u8>,
}

/// What issuing for a PIV card asks of the rest of the service.
#[async_trait::async_trait]
pub trait PivDoor: Send + Sync {
    /// The slot's attestation certificate to an anchor of the realm; why
    /// not, as the refusal says it.
    async fn path(
        &self,
        slot: &[u8],
        above: &[Vec<u8>],
    ) -> Result<PivPath, String>;
    /// `pkinitSanFor()`; `None` where the realm has no Kerberos realm.
    fn principal(&self, person: &str) -> Option<PrincipalSan>;
    /// `hardware_tokens.recordAttested()`.
    fn record_token(&self, token: &Json) -> Result<(), String>;
}
