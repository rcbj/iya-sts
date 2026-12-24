// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT THIS CRATE ASKS OF THE SERVICE AROUND IT: the settings, the mode,
//! the clock and the random source, each answering for the realm the call is
//! in; and, for attestation, what it trusts, what it may fetch and what it
//! may read. The registry's store and observer are in [`crate::registry`],
//! and the cloud services' in their attestors, beside what uses them.

use async_trait::async_trait;
use serde_json::Value as Json;

/// `config.value(key)`.
pub trait Settings: Send + Sync {
    fn value(&self, key: &str) -> Json;
}

/// The predicates of `common/mode.js` SPIFFE asks.
pub trait Mode: Send + Sync {
    /// `registersUnidentifyingEntries()`.
    fn registers_unidentifying_entries(&self) -> bool;
    /// `seedsDemoData()`.
    fn seeds_demo_data(&self) -> bool;
}

/// `Date.now()`.
pub trait Clock: Send + Sync {
    fn now_ms(&self) -> i64;
}

/// `crypto.randomBytes(n)`: from `sts_crypto::random` in the service. A
/// failure refuses the operation; nothing is made of weaker randomness.
pub trait Random: Send + Sync {
    fn bytes(&self, n: usize) -> Result<Vec<u8>, String>;
    /// `crypto.randomString(alphabet, length)`.
    fn string(&self, alphabet: &str, length: usize) -> Result<String, String>;
}

/// How a certificate path is asked for, where it is not the plain way.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PathAsk {
    /// The certificate-trust use case's variant: `tpm-ek`, or ''.
    pub variant: &'static str,
    /// Extensions the leaf may mark critical though no rule reads them.
    pub allow_critical: &'static [&'static str],
}

/// The realm's `sshpop` certificate authorities.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SshAuthorities {
    /// From assigned truststores, rather than from the setting.
    pub assigned: bool,
    /// `authorized_keys` lines.
    pub keys: Vec<String>,
}

/// Certificate trust (`common/certificate_trust.ts` and
/// `common/truststores`), for the `spiffe-attestation` use case.
#[async_trait]
pub trait Trust: Send + Sync {
    /// `truststores.configuredPems(useCase)`.
    fn configured_pems(&self, use_case: &str) -> Vec<String>;
    /// `CertificateTrust.anchorsAvailable()`: whether anything is trusted,
    /// given how many certificates were configured.
    fn anchors_available(&self, configured: usize) -> bool;
    /// `CertificateTrust.path()`: the verified chain as DER, leaf first and
    /// anchor last, or why there is none. Revocation is asked here when the
    /// realm's certificate trust asks it.
    async fn path(
        &self,
        leaf: &[u8],
        intermediates: &[Vec<u8>],
        anchors: &[Vec<u8>],
        ask: PathAsk,
    ) -> Result<Vec<Vec<u8>>, String>;
    /// `truststores.sshAuthorities('spiffe-sshpop')`.
    fn ssh_authorities(&self) -> SshAuthorities;
    /// `ca.trustAnchors(null)`: the realm's own X.509 authorities, as DER.
    fn bundle_anchors(&self) -> Result<Vec<Vec<u8>>, String>;
    /// `pki.awsIidCertificate(region, 'rsa2048' | 'rsa1024')`: the
    /// certificate AWS signs a region's documents with, `None` for a region
    /// there is none for, `Err` for one the field rules refuse.
    fn aws_iid_certificate(
        &self,
        region: &str,
        rsa2048: bool,
    ) -> Result<Option<Vec<u8>>, String>;
    /// `pki.azureImdsRoots()`, as DER.
    fn azure_imds_roots(&self) -> Vec<Vec<u8>>;
}

/// A request to a URL the ADMINISTRATOR configured.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OutboundAsk {
    /// `GET` when empty.
    pub method: &'static str,
    pub headers: Vec<(&'static str, String)>,
    pub body: Option<String>,
    /// PEM roots to verify the server with, in place of the usual ones.
    pub ca: String,
    /// The answer is a signed artifact whose signature is checked before a
    /// byte of it is believed, so plain http is allowed.
    pub signed_artifact: bool,
    /// Plain http to 127.0.0.1, which is a kubelet's read-only port.
    pub loopback_http: bool,
    /// The server's chain is verified and its name is not.
    pub chain_only: bool,
    /// A client certificate and its key, as PEM.
    pub identity: Option<(String, String)>,
    /// The server is a kubelet, for which a realm in development may turn
    /// verification off (`spiffe.k8sSkipKubeletVerification`).
    pub kubelet: bool,
}

/// What it answered, when it answered well.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OutboundAnswer {
    pub body: Vec<u8>,
    /// The `Expires` header, or ''.
    pub expires: String,
}

/// Why a local API gave no document; `refused` where it answered that it
/// will not (a 4xx), which asking again does not change.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalRefusal {
    pub refused: bool,
    pub why: String,
}

/// `requestLocalSocket()`: a GET over a Unix socket the administrator named.
#[async_trait]
pub trait LocalApi: Send + Sync {
    async fn get(
        &self,
        socket: &str,
        path: &str,
    ) -> Result<Vec<u8>, LocalRefusal>;
}

/// The outbound door (`federation/federation_http.ts`). `Err` is its `why`,
/// for a refusal, a failure and any status that is not a success.
#[async_trait]
pub trait Outbound: Send + Sync {
    /// `requestConfigured(url, options)`.
    async fn request(
        &self,
        url: &str,
        ask: OutboundAsk,
    ) -> Result<OutboundAnswer, String>;
    /// `fetchHttpChallenge(host, port, path)`: the one address a CALLER
    /// names, vetted and pinned by the door, with no redirect and at most 64
    /// bytes read.
    async fn http_challenge(
        &self,
        host: &str,
        port: u16,
        path: &str,
    ) -> Result<Vec<u8>, String>;
    /// Every address a host name resolves to.
    async fn lookup(&self, host: &str) -> Result<Vec<String>, String>;
}

/// What this process may read of where it runs.
pub trait Deployment: Send + Sync {
    /// An environment variable, '' when it is not set.
    fn env(&self, name: &str) -> String;
    /// `outbound_tls.readNamedFile(path)`: a file a setting names, confined
    /// to where such files may be.
    fn read_named_file(&self, path: &str) -> Result<String, String>;
    /// `OutboundTls.assignedCa(useCase)`: the roots a truststore gives a use
    /// case, `None` where none is assigned or it cannot be used.
    fn assigned_ca(&self, use_case: &str) -> Option<String>;
}

/// A setting that is a number, 0 where it is not one.
// A hot path, every reader's one-line helper: no span.
pub(crate) fn number(settings: &dyn Settings, key: &str) -> i64 {
    match settings.value(key) {
        Json::Number(n) => n.as_f64().unwrap_or(0.0) as i64,
        Json::String(s) => s.trim().parse().unwrap_or(0),
        _ => 0,
    }
}

/// A setting that is a list, or text separated by commas: its elements
/// trimmed, the empty ones dropped.
// A hot path, every reader's one-line helper: no span.
pub(crate) fn list(settings: &dyn Settings, key: &str) -> Vec<String> {
    crate::patterns::elements(&settings.value(key))
}

/// `String(config.value(key) || '')`.
// A hot path, every reader's one-line helper: no span.
pub(crate) fn text(settings: &dyn Settings, key: &str) -> String {
    crate::js::text_or_empty(&settings.value(key))
}

/// `!!config.value(key)`.
// A hot path, every reader's one-line helper: no span.
pub(crate) fn on(settings: &dyn Settings, key: &str) -> bool {
    crate::js::truthy(&settings.value(key))
}
