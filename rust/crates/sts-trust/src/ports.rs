// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What this crate asks of the rest of the service, and the wiring fills.
//!
//! A synchronous port reads memory (the directory's, the keystore's rows)
//! and is never called with a lock of this crate held, except the
//! truststores' own act lock, which serialises administrators and no
//! request. The two that wait — [`Outbound`] and [`ChainStore::next_pull`] —
//! are asynchronous.

use std::collections::BTreeMap;
use std::time::Duration;

use serde_json::Value as Json;
pub use sts_cluster::schedule::BoxFuture;
use sts_core::errors::ErrorCode;

use crate::Fault;

/// The moment, in milliseconds since the epoch.
pub trait Clock: Send + Sync {
    fn now_ms(&self) -> i64;
}

/// The machine's clock.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> i64 {
        chrono::Utc::now().timestamp_millis()
    }
}

/// The nonce of an OCSP request (RFC 9654: 32 octets). A port so a vector
/// can replay the bytes Node sent.
pub trait Nonces: Send + Sync {
    /// `Err` where the generator failed, and nothing is asked.
    fn nonce(&self) -> Result<[u8; 32], String>;
}

/// The random generator's.
#[derive(Debug, Clone, Copy, Default)]
pub struct RandomNonces;

impl Nonces for RandomNonces {
    fn nonce(&self) -> Result<[u8; 32], String> {
        let bytes =
            sts_crypto::random::random_bytes(32).map_err(|e| e.to_string())?;
        <[u8; 32]>::try_from(bytes.as_slice()).map_err(|e| e.to_string())
    }
}

// ---------------------------------------------------------------------------
// The outbound door.
// ---------------------------------------------------------------------------

/// What an https or ldaps peer's certificate is verified against. The
/// server's name is ALWAYS checked against its subjectAltName, and its path
/// against `peerChainProblem()`'s rules; there is no way to ask for less.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TlsTrust {
    /// The root store the runtime ships, beside `pems`.
    pub system: bool,
    pub pems: Vec<String>,
}

/// One request. A redirect is ANSWERED, never followed: the address a
/// certificate names is the only one its issuer signed.
#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub url: String,
    /// The address the host was vetted to, which is the one dialled;
    /// `None` where the name was not pinned (development mode).
    pub address: Option<String>,
    /// A POST of these bytes, or a GET.
    pub body: Option<Vec<u8>>,
    pub content_type: String,
    pub accept: String,
    pub user_agent: String,
    pub timeout: Duration,
    /// More than this many bytes of body and the connection is dropped.
    pub cap: usize,
    pub trust: TlsTrust,
}

/// How it ended. The sentences are the engine's; a `Failed` carries the
/// transport's own words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpOutcome {
    Answered {
        status: u16,
        location: String,
        body: Vec<u8>,
    },
    TooLarge,
    TimedOut,
    Failed(String),
}

/// One base-object search over a connection of its own.
#[derive(Debug, Clone)]
pub struct LdapRequest {
    pub tls: bool,
    /// The name the certificate is checked against.
    pub host: String,
    pub address: Option<String>,
    pub port: u16,
    pub dn: String,
    pub filter: String,
    pub attributes: Vec<String>,
    pub timeout: Duration,
    pub cap: usize,
    pub trust: TlsTrust,
}

/// An entry's attributes: the type as it came, options included.
pub type LdapAttributes = Vec<(String, Vec<Vec<u8>>)>;

/// How the search ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LdapOutcome {
    /// The entries, and the result code.
    Done {
        status: i64,
        entries: Vec<LdapAttributes>,
    },
    /// A referral, which is not followed.
    Referred(Vec<String>),
    /// The server answered the search with an error.
    SearchFailed(String),
    TooLarge,
    TimedOut,
    /// The connection could not be made, or broke.
    Failed(String),
}

/// The one way out (`federation_http.ts`'s vetting and the two clients).
///
/// Neither `http` nor `ldap` may dial an address other than the one given,
/// and neither may be handed a host this crate did not vet first.
pub trait Outbound: Send + Sync {
    /// `outboundListPermits(host)`: `Ok(())` where
    /// `security.outboundAllowedHosts` permits it; `Err(Some(why))` where
    /// the refusal is of an internal address and says so itself.
    fn list_permits(&self, host: &str) -> Result<(), Option<String>>;

    /// `vetHost(host, { chainNamed })`: the address to dial, `None` where
    /// the mode pins none; `Err` is why it is not dialled.
    fn vet_host<'a>(
        &'a self,
        host: &'a str,
        chain_named: bool,
    ) -> BoxFuture<'a, Result<Option<String>, String>>;

    /// `vetExemptHost(host)`: for a host `pki.revocationInternalHosts`
    /// lists, which may resolve inside.
    fn vet_exempt_host<'a>(
        &'a self,
        host: &'a str,
    ) -> BoxFuture<'a, Result<Option<String>, String>>;

    fn http(&self, request: HttpRequest) -> BoxFuture<'_, HttpOutcome>;

    fn ldap(&self, request: LdapRequest) -> BoxFuture<'_, LdapOutcome>;
}

// ---------------------------------------------------------------------------
// This service's own hierarchy.
// ---------------------------------------------------------------------------

/// The certificate authorities this service holds, and their registers.
/// Implemented here for `sts-pki`'s `Authority`.
pub trait OwnAuthorities: Send + Sync {
    /// `keystore.pkiAll()`: every scope and its row, the service's
    /// included.
    fn rows(&self) -> Vec<(String, Json)>;
    /// `rawRowFor(scope)`.
    fn row(&self, scope: &str) -> Option<Json>;
    /// `trustAnchorsFor(scope)`: the Root's PEM, where the scope has a
    /// chain.
    fn trust_anchors(&self, scope: &str) -> Vec<String>;
    /// `pki_revocation.js`'s `isRevoked()`.
    fn revoked(&self, scope: &str, ca: &str, serial: &str) -> Option<Json>;

    /// `serviceRoot()`'s certificate.
    fn root_pem(&self) -> Option<String> {
        self.row(sts_pki::authority::catalog::SERVICE_SCOPE)?
            .get("root")?
            .get("certificatePem")?
            .as_str()
            .filter(|p| !p.is_empty())
            .map(str::to_string)
    }
}

impl OwnAuthorities for sts_pki::authority::Authority {
    fn rows(&self) -> Vec<(String, Json)> {
        let service = sts_pki::authority::catalog::SERVICE_SCOPE;
        std::iter::once(service.to_string())
            .chain(self.known_scopes())
            .filter_map(|s| self.raw_row_for(&s).map(|row| (s, row)))
            .collect()
    }

    fn row(&self, scope: &str) -> Option<Json> {
        self.raw_row_for(scope)
    }

    fn trust_anchors(&self, scope: &str) -> Vec<String> {
        self.trust_anchors_for(scope)
    }

    fn revoked(&self, scope: &str, ca: &str, serial: &str) -> Option<Json> {
        self.is_revoked(scope, ca, serial)
    }
}

// ---------------------------------------------------------------------------
// The directory.
// ---------------------------------------------------------------------------

/// A named truststore's entry (`stsTruststore`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StoreRow {
    pub name: String,
    /// `x509`, `jwks`, `ssh`, `cosign`, `sigstore-root` or `tuf-root`.
    pub kind: String,
    pub description: String,
    pub added_by: String,
    /// A key set's: the one party it speaks for, and its keys or address.
    pub party: String,
    pub jwks: String,
    pub jwks_uri: String,
    /// An SSH CA truststore's keys, one a line.
    pub ssh_keys: String,
    /// A document truststore's document.
    pub document: String,
}

/// A certificate in a named truststore.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CertificateRow {
    /// Upper-case hex SHA-256, no colons.
    pub fingerprint: String,
    pub pem: String,
    /// `anchor` or `intermediate`.
    pub kind: String,
    pub added_by: String,
}

/// The use cases a realm assigns, each with its truststores in order.
pub type Assignments = BTreeMap<String, Vec<String>>;

/// `ou=truststores` of the realm named (`ldap_server.js`'s hooks). A realm
/// that does not exist holds nothing. A write answers `false` where the
/// directory is full; `Err` is a store that failed.
pub trait TruststoreDirectory: Send + Sync {
    fn list_stores(&self, realm: &str) -> Result<Vec<StoreRow>, Fault>;
    fn put_store(&self, realm: &str, row: &StoreRow) -> Result<bool, Fault>;
    fn remove_store(&self, realm: &str, name: &str) -> Result<bool, Fault>;
    fn list_certs(
        &self,
        realm: &str,
        name: &str,
    ) -> Result<Vec<CertificateRow>, Fault>;
    fn put_cert(
        &self,
        realm: &str,
        name: &str,
        row: &CertificateRow,
    ) -> Result<bool, Fault>;
    fn remove_cert(
        &self,
        realm: &str,
        name: &str,
        fingerprint: &str,
    ) -> Result<bool, Fault>;
    fn read_assignments(&self, realm: &str) -> Result<Assignments, Fault>;
    fn write_assignments(
        &self,
        realm: &str,
        held: &Assignments,
    ) -> Result<bool, Fault>;
}

/// A row of the signer truststore (`ou=signerTrustAnchors`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SignerRow {
    pub fingerprint: String,
    pub pem: String,
    /// `anchor`, `intermediate` or `accepted`.
    pub kind: String,
    /// The purposes it is held to; none is every purpose.
    pub purposes: Vec<String>,
    pub added_by: String,
    pub added_at: String,
    /// `file`, `runtime` or `import`.
    pub source: String,
}

/// `ou=signerTrustAnchors` of the realm named.
pub trait SignerDirectory: Send + Sync {
    fn list(&self, realm: &str) -> Result<Vec<SignerRow>, Fault>;
    fn put(&self, realm: &str, row: &SignerRow) -> Result<bool, Fault>;
    fn remove(&self, realm: &str, fingerprint: &str) -> Result<bool, Fault>;
}

// ---------------------------------------------------------------------------
// What else a truststore can be a view of.
// ---------------------------------------------------------------------------

/// The client-certificate truststore (`tls_server.js`'s `listAnchors()`),
/// which is the process's: its certificates, as PEM.
pub trait ClientTruststore: Send + Sync {
    fn anchor_pems(&self) -> Vec<String>;
}

/// A SPIFFE trust domain's authorities as a realm holds them.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SpiffeBundle {
    pub own: bool,
    pub pems: Vec<String>,
    pub jwt_keys: Vec<Json>,
}

/// `spiffe_ca`'s bundles, in the realm named.
pub trait SpiffeBundles: Send + Sync {
    /// The realm's own trust domain, or empty.
    fn trust_domain(&self, realm: &str) -> String;
    /// The own domain's bundle, or a federated one; one nobody federates
    /// with is empty.
    fn bundle(&self, realm: &str, trust_domain: &str) -> SpiffeBundle;
    /// The trust domains the realm federates with.
    fn federated(&self, realm: &str) -> Vec<String>;
}

/// The root store the runtime verifies a server with.
pub trait SystemRoots: Send + Sync {
    /// `tls.getCACertificates('default')`: the shipped roots with
    /// whatever the operator added (`NODE_EXTRA_CA_CERTS`).
    fn pems(&self) -> Vec<String>;
    /// `tls.rootCertificates`: the shipped roots alone.
    fn bundled(&self) -> Vec<String>;
    /// The text of the Kubernetes service account CA
    /// ([`crate::truststores::IN_CLUSTER_CA`]); empty outside a cluster.
    fn in_cluster_ca(&self) -> String;
}

/// `helpers.holdsSigningKey(pem)`: whether the certificate's key is one of
/// this service's own signing keys, which may be shorter than a peer's.
pub trait HeldKeys: Send + Sync {
    fn holds_signing_key(&self, pem: &str) -> bool;
}

// ---------------------------------------------------------------------------
// What the door writes down.
// ---------------------------------------------------------------------------

/// How often a purpose was assessed in a realm.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Counts {
    pub assessed: u64,
    pub refused: u64,
    pub last_refusal: Option<LastRefusal>,
}

/// The newest refusal. A store writes the code as its text, and reads it
/// back with `sts_core::errors::known()`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct LastRefusal {
    #[serde(serialize_with = "code_name")]
    pub code: ErrorCode,
    pub why: String,
    pub at: i64,
}

fn code_name<S: serde::Serializer>(
    code: &ErrorCode,
    s: S,
) -> Result<S::Ok, S::Error> {
    s.serialize_str(code.as_str())
}

/// `pki.door.counts` and `pki.pins.lastAudit`: a realm's rows, replicated.
///
/// `count` is one step — read, add, write — so that two requests refused at
/// once are two refusals; it answers for the caller's realm.
pub trait DoorStore: Send + Sync {
    /// One assessment, with its refusal.
    fn count(&self, realm: &str, purpose: &str, refusal: Option<LastRefusal>);
    /// This process's row and the other processes' (`remoteRows()`).
    fn counts(&self, realm: &str, purpose: &str) -> Vec<Counts>;
    fn last_audit(&self, realm: &str) -> Option<Json>;
    fn set_last_audit(&self, realm: &str, audit: Json);
}

/// `audit.failure(code, row)`.
pub trait AuditSink: Send + Sync {
    fn failure(&self, code: ErrorCode, row: Json);
}

/// `mail_uses.pkiPinStatus()`.
pub trait PinMail: Send + Sync {
    /// The changes, one a line, and the key that keeps the mail to one.
    fn pin_status(&self, changes: &str, dedup_key: &str);
}

/// A file a setting names (`outbound_tls.ts`'s `readNamedFile()`):
/// [`crate::files::ConfinedFiles`], or a test's.
pub trait NamedFiles: Send + Sync {
    fn read(&self, file: &str) -> Result<String, FileProblem>;
    /// Its modification time, once it is allowed to be read at all.
    fn modified_ms(&self, file: &str) -> Result<i64, FileProblem>;
}

/// Why it was not read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileProblem {
    /// Outside the directories `security.fileRoots` lists.
    NotAllowed,
    /// The system's code (`ENOENT`) and words.
    Io { code: String, message: String },
}

impl FileProblem {
    /// The message Node's exception carries.
    // Hot path: a formatter, called while a warning is worded.
    pub fn message(&self) -> String {
        match self {
            FileProblem::NotAllowed => "that is not a file in a directory \
                 security.fileRoots lists"
                .to_string(),
            FileProblem::Io { message, .. } => message.clone(),
        }
    }
}

// ---------------------------------------------------------------------------
// The chains presented on a full handshake.
// ---------------------------------------------------------------------------

/// A leaf's remembered row (`tls.presentedChains`).
#[derive(
    Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize,
)]
pub struct PresentedRow {
    /// Base64 DER, above the leaf.
    pub chain: Vec<String>,
    pub until: i64,
    /// Whether the full handshake passed the path rules.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub held: Option<bool>,
    /// Whether the listener's own guard admitted it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub guards: Option<bool>,
}

/// `realms.sharedMap({ persist: 'tls.presentedChains' })`: one map for the
/// process, replicated to every node.
pub trait ChainStore: Send + Sync {
    fn get(&self, key: &str) -> Option<PresentedRow>;
    /// `update` decides on the row held, in one step, and answers the row
    /// to write or `None` to leave it. A row written is the newest, and the
    /// store makes room for it first: at most `max` rows, the oldest write
    /// gone.
    fn update(
        &self,
        key: &str,
        max: usize,
        update: &mut dyn FnMut(Option<&PresentedRow>) -> Option<PresentedRow>,
    );
    fn entries(&self) -> Vec<(String, PresentedRow)>;
    /// One pull of what the other nodes wrote (`persistence.syncNow()`),
    /// asked for in a loop by a handshake waiting for a row. A pull that
    /// fails is the store's to log, and resolves like any other; the store
    /// leaves the 50 ms between two pulls that Node's caller left, so that
    /// a waiting handshake never spins on it.
    fn next_pull(&self) -> BoxFuture<'_, ()>;
}
