// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What the remote enforcement points' register reaches outside itself for.
//! Each method takes the realm, and one that cannot answer says so
//! ([`Fault`](sts_pdp::ports::Fault)): an act over a register that could not
//! be read is refused, never made from "nothing".

use serde_json::Value as Json;
use sts_pdp::js::Object;
use sts_pdp::ports::Asked;
use sts_pdp::store::Refused;

use super::registry::Liveness;
use super::settings::Permits;

/// One entry of `ou=peps` or `ou=pepClusters`.
#[derive(Debug, Clone, PartialEq)]
pub struct StoredEntry {
    pub name: String,
    pub dn: String,
    pub attributes: Object,
}

/// `PepDirectory` and `ClusterDirectory`. A write is of the entry whole, and
/// answers false where the directory has no room for it.
pub trait PepDirectory: Send + Sync {
    fn peps(&self, realm: &str) -> Asked<Vec<StoredEntry>>;
    fn write_pep(
        &self,
        realm: &str,
        name: &str,
        attributes: &Object,
    ) -> Asked<bool>;
    fn delete_pep(&self, realm: &str, name: &str) -> Asked<bool>;
    fn clusters(&self, realm: &str) -> Asked<Vec<StoredEntry>>;
    fn write_cluster(
        &self,
        realm: &str,
        name: &str,
        attributes: &Object,
    ) -> Asked<bool>;
    fn delete_cluster(&self, realm: &str, name: &str) -> Asked<bool>;
}

/// The account a point signs in as (`BindingDirectory`'s `locate()`).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Account {
    pub dn: String,
    pub name: String,
    /// Whether it is under the realm's `ou=users`.
    pub person: bool,
    pub service_account: bool,
    /// The application it is bound to; empty for none.
    pub application: String,
}

/// The bindings, kept on the accounts themselves.
pub trait PepAccounts: Send + Sync {
    fn locate(&self, realm: &str, name: &str) -> Asked<Option<Account>>;
    /// Binds the account, or unbinds it where `application` is empty. False
    /// where the directory refused.
    fn bind(&self, realm: &str, dn: &str, application: &str) -> Asked<bool>;
    /// `roles.rolesOf()` of the account, signed in.
    fn roles_of(&self, realm: &str, dn: &str) -> Asked<Vec<String>>;
    /// `service_accounts.identityOf()`, as the point's row shows it.
    fn identity_of(&self, realm: &str, name: &str) -> Asked<Json>;
}

/// The realm's registers and settings, as a point's configuration asks them.
pub trait PepRegisters: Send + Sync {
    /// `applications.get(id).fields`; none where there is no such one.
    fn fields(&self, realm: &str, application: &str) -> Asked<Option<Object>>;
    /// `applications.clientConfigOf()`, its secrets with it.
    fn client_config(&self, realm: &str, client_id: &str) -> Asked<Json>;
    /// `applicationChoices()`: what a route's application may be.
    fn application_choices(&self, realm: &str) -> Asked<Json>;
    /// `applicationsEnforcingFga()` names it.
    fn enforces_fga(&self, realm: &str, application: &str) -> Asked<bool>;
    /// Whether the realm has a CONFIGURED role of the name.
    fn role_exists(&self, realm: &str, name: &str) -> Asked<bool>;
    /// What the realm's mode allows a point.
    fn permits(&self, realm: &str) -> Permits;
    /// The realm's policy repository's revision, as it is recorded.
    fn revision(&self, realm: &str) -> u64;
    /// The realms there are: their ids and names.
    fn realms(&self) -> Vec<(String, String)>;
}

/// The records of `xacml_pep_registry.liveness`: what a heartbeat said,
/// shared between nodes. It is an observation and decides nothing.
pub trait LivenessStore: Send + Sync {
    fn get(&self, realm: &str, name: &str) -> Option<Liveness>;
    fn set(&self, realm: &str, name: &str, row: Liveness);
    fn delete(&self, realm: &str, name: &str);
}

/// What `issueTlsServerKeyPair()` is told for a point's listener.
#[derive(Debug, Clone, Default)]
pub struct ListenerLeaf {
    pub slot: String,
    pub label: String,
    pub common_name: String,
    pub dns_names: Vec<String>,
    pub ip_addresses: Vec<String>,
    pub key_alg: Option<String>,
    pub days: Option<i64>,
    /// The point's own key. None has the service make the pair.
    pub public_key_pem: Option<String>,
}

/// The key in a certificate request that proved it holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestedKey {
    pub key_alg: String,
    pub public_key_pem: String,
}

/// The realm's certificate authority, for the points.
pub trait PepAuthority: Send + Sync {
    /// `parseCsr()`: the key of a PKCS #10 request, as PEM or base64 of its
    /// DER. None where no request arrived at all; an error is why the one
    /// that did was refused.
    fn requested_key(
        &self,
        realm: &str,
        csr: &str,
    ) -> Asked<Option<Result<RequestedKey, String>>>;
    /// `certifiesKey()`: false for what cannot be read.
    fn certifies(&self, certificate_pem: &str, public_key_pem: &str) -> bool;
    /// `chainThroughRoot()`, joined.
    fn full_chain(&self, certificate_pem: &str, chain: &[String]) -> String;
    /// The certificate a slot of the points' Issuing CA holds, described as
    /// Node describes one, with `dnsNames` and `ipAddresses`.
    fn listener_certificate(
        &self,
        realm: &str,
        slot: &str,
    ) -> Asked<Option<Json>>;
    /// Certifies a listener; the slot's certificate before it is superseded.
    /// The answer is `result.issued`, with `fullChainPem`.
    fn issue_listener(
        &self,
        realm: &str,
        leaf: &ListenerLeaf,
    ) -> Result<Json, Refused>;
}

/// The assertion keys of the points' accounts.
pub trait PepKeys: Send + Sync {
    /// Certifies the key of a certificate request as the account's.
    /// `replace` withdraws every other valid one it holds. The answer is
    /// `certifyRequest()`'s, `fullChainPem` with it; what was revoked and
    /// what could not be is in `replaced` and `notReplaced` of either.
    fn certify(
        &self,
        realm: &str,
        name: &str,
        csr: &str,
        label: &str,
        days: Option<i64>,
        replace: bool,
    ) -> Result<Json, (Refused, Vec<String>)>;
}

/// What became of one nudge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nudged {
    pub ok: bool,
    pub status: u16,
    pub why: String,
}

/// The word to a point that there is something to pull.
pub trait Nudge: Send + Sync {
    /// `urlVerdict()`: why the address is not dialled, or none.
    fn url_problem(&self, realm: &str, url: &str) -> Option<String>;
    /// `describe()` of the transport: the `notify` member of the register.
    fn described(&self, realm: &str) -> Json;
    /// Tells one point now, and says what it answered. Nothing the
    /// operation has written may be waiting to be committed.
    fn now(&self, realm: &str, name: &str, url: &str, full: bool) -> Nudged;
    /// Tells these points once the operation is committed.
    fn later(&self, realm: &str, names: &[String], why: &str);
}
