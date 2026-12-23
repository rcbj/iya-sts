// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Truststores by name, and which use case reaches which
//! (`truststores.ts`, #2118).
//!
//! A name is one of six things: a BUILT-IN (this service's Root, the
//! runtime's store, a vendor's shipped roots), a VIEW of a store kept
//! elsewhere (the signer truststore, the client-certificate truststore), a
//! `setting:` that names certificates, a `spiffe:` trust domain's bundle,
//! the registered key sets, or a truststore an administrator made in
//! `ou=truststores`. A use case holds the truststores assigned to it, or
//! its defaults, or — where those hold no anchor — its fallback.
//!
//! A `service` use case is decided with no realm in hand, so it reads the
//! default realm's assignment; an outbound one may be overridden by the
//! realm that dials.
//!
//! A directory that cannot be read is a [`Fault`], never an empty
//! truststore: an empty one falls back to the defaults, which would trust
//! what an administrator replaced.

use std::sync::{Arc, Mutex};

use serde::Serialize;
use serde_json::{Map, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::realm::DEFAULT_ID;
use sts_core::settings::{self, SettingValue};
use sts_pki::fields::certificate_facts;
use sts_pki::foreign::{node_base64, parse_ssh_authorized_key};
use sts_pki::path::anchors::{anchor_problem, AnchorOptions, CertificateInput};
use sts_pki::x509::keys::{der_to_pem, describe_public_pem};

use crate::material::{
    blocks_of, der_of_pem, entry_of_pem, fingerprint_of, self_issued_pem,
    typed_fingerprint,
};
use crate::ports::{
    Assignments, CertificateRow, ClientTruststore, Clock, NamedFiles,
    OwnAuthorities, SpiffeBundle, SpiffeBundles, StoreRow, SystemRoots,
    TruststoreDirectory,
};
use crate::rules::Rules;
use crate::shipped::{self, Kind};
use crate::signers::{
    ordered_blocks, rejected, Added, Rejected, SignerTruststore, MAX_ANCHORS,
    MAX_INTERMEDIATES,
};
use crate::use_cases::{self, UseCase};
use crate::{locked, ActError, Fault, Refused};

pub const MAX_STORES: usize = 64;
const MAX_KEYS: usize = 32;
const MAX_SSH_KEYS: usize = 32;
const MAX_COSIGN_KEYS: usize = 32;
const MAX_DOCUMENT: usize = 256 * 1024;

/// Where a pod finds the CA of the cluster it runs in.
pub const IN_CLUSTER_CA: &str =
    "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt";

const BUILT_INS: [(&str, &str); 9] = [
    (
        "system",
        "Node's own root store, with NODE_EXTRA_CA_CERTS.",
    ),
    ("service-root", "This service's Root CA."),
    (
        "fido-mds",
        "The attestation roots the FIDO MDS3 entry of the authenticator being checked lists.",
    ),
    (
        "fido-mds-signer",
        "GlobalSign Root CA - R3, from node's root store: the anchor of the FIDO MDS3 BLOB.",
    ),
    (
        "yubico-piv",
        "Yubico's PIV attestation roots and intermediates, shipped and pinned by SHA-256.",
    ),
    (
        "device-vendors",
        "Google's Android Key Attestation and Apple's App Attest roots, shipped and pinned by SHA-256.",
    ),
    (
        "cloud-attestation",
        "The Azure roots SPIRE embeds for its IMDS attestor, shipped and pinned.",
    ),
    (
        "k8s-in-cluster",
        "The Kubernetes service account CA at /var/run/secrets/kubernetes.io/serviceaccount/ca.crt, where the service runs in a cluster.",
    ),
    ("mdoc-own-iaca", "This realm's own mdoc Issuing Authority CA."),
];

const VIEWS: [(&str, &str); 2] = [
    (
        "signers",
        "The signer truststore: Protocols → PKI trust, ou=signerTrustAnchors and pki.signerTrustAnchorsFile.",
    ),
    (
        "client-certificates",
        "The client-certificate truststore: /admin/tls/trust, ou=trustAnchors and tls.trustAnchorsFile.",
    ),
];

const KEYSET_VIEW: (&str, &str) = (
    "registered-keys",
    "Each party's own registered key set: a client's jwks or jwks_uri, a federation relationship's fedJwks or fedJwksUri, a claims provider's jwksUri. Changed where each party is registered.",
);

const PARTIES: [&str; 5] = [
    "client",
    "federation",
    "claims-provider",
    "oidfed-anchor",
    "actor-issuer",
];

const SECRET_MEMBERS: [&str; 8] = ["d", "p", "q", "dp", "dq", "qi", "oth", "k"];

const NO_DIRECTORY: &str = "the directory is not installed in this process";

fn built_in(name: &str) -> bool {
    BUILT_INS.iter().any(|(one, _)| *one == name)
}

fn view(name: &str) -> bool {
    VIEWS.iter().any(|(one, _)| *one == name)
}

fn is_document(kind: &str) -> bool {
    matches!(kind, "cosign" | "sigstore-root" | "tuf-root")
}

/// Whether a kind of truststore holds something other than certificates.
fn not_x509(kind: &str) -> bool {
    matches!(kind, "jwks" | "ssh") || is_document(kind)
}

/// How a setting names certificates (`SETTING_FORMATS`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Format {
    PemOrFile,
    SshLines,
    Files(&'static str),
    DerCsv,
    ServiceRootWhenTrue,
}

fn format_of(key: &str) -> Format {
    match key {
        "spiffe.sshpopCertAuthorities" => Format::SshLines,
        "spiffe.dockerSigstorePublicKeyFiles" => Format::Files("cosign"),
        "spiffe.dockerSigstoreTrustedRootFile" => {
            Format::Files("sigstore-root")
        }
        "spiffe.dockerSigstoreTufRootFile" => Format::Files("tuf-root"),
        "saml2.metadataTrustAnchors" => Format::DerCsv,
        "tls.trustIssuedClientCertificates" => Format::ServiceRootWhenTrue,
        _ => Format::PemOrFile,
    }
}

fn setting_kind(key: &str) -> &'static str {
    match format_of(key) {
        Format::SshLines => "ssh",
        Format::Files(kind) => kind,
        _ => "x509",
    }
}

fn pem_of_der(der: &[u8]) -> String {
    der_to_pem(der, "CERTIFICATE")
}

/// What a truststore could not give, and which one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Problem {
    #[serde(serialize_with = "code_text")]
    pub code: ErrorCode,
    pub store: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    pub why: String,
}

fn code_text<S: serde::Serializer>(
    code: &ErrorCode,
    s: S,
) -> Result<S::Ok, S::Error> {
    s.serialize_str(code.as_str())
}

/// What only the caller knows: the authenticator's own roots, the realm's
/// own mdoc authority, the trust domain in hand.
#[derive(Debug, Clone, Default)]
pub struct Context {
    /// The purpose the signer truststore's rows are filtered by.
    pub purpose: String,
    pub trust_domain: String,
    pub fido_mds_roots: Vec<String>,
    pub own_iaca: Vec<String>,
}

/// `resolve()`'s options.
#[derive(Debug, Clone, Default)]
pub struct Ask<'a> {
    pub realm: Option<&'a str>,
    /// The runtime's root store as certificates, rather than as `system`.
    pub expand_system: bool,
    pub context: Context,
}

/// The anchors a use case reaches, as PEM.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Resolution {
    pub use_case: String,
    pub realm_id: String,
    pub names: Vec<String>,
    /// Whether an administrator chose them.
    pub assigned: bool,
    pub fallback: bool,
    pub system: bool,
    pub anchors: Vec<String>,
    pub intermediates: Vec<String>,
    pub problems: Vec<Problem>,
    pub jwt_keys: Vec<Json>,
}

/// The truststores a use case holds.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Names {
    pub names: Vec<String>,
    pub assigned: bool,
}

/// The certificates a TLS client verifies a server with.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ca {
    /// The runtime's own store as it stands: Node's `ca: undefined`.
    pub default_only: bool,
    /// Otherwise these, the runtime's among them where `system` is named.
    pub pems: Vec<String>,
    pub names: Vec<String>,
    pub problems: Vec<Problem>,
}

/// A certificate of a truststore as the console draws it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Certificate {
    pub pem: String,
    pub kind: String,
    pub subject: String,
    pub issuer: String,
    pub not_before: i64,
    pub not_after: i64,
    pub fingerprint256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unadmittable: Option<String>,
}

/// A truststore as the console lists it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StoreView {
    pub name: String,
    pub kind: String,
    /// What it holds, where that is not certificates.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub store_kind: Option<String>,
    pub scope: String,
    pub read_only: bool,
    pub description: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trust_domain: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub added_by: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub party: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub keys: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jwks_uri: Option<String>,
    pub anchors: usize,
    pub intermediates: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jwt_keys: Option<usize>,
    pub problem: String,
}

/// One truststore with what it holds.
#[derive(Debug, Clone, PartialEq)]
pub struct StoreDetail {
    pub row: StoreView,
    pub certificates: Vec<Certificate>,
    pub jwt_keys: Vec<Json>,
}

impl Serialize for StoreDetail {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::Error;
        // The list's count of JWT keys gives way to the keys.
        let mut out = match serde_json::to_value(&self.row) {
            Ok(Json::Object(map)) => map,
            Ok(_) => Map::new(),
            Err(e) => return Err(S::Error::custom(e)),
        };
        let certificates = serde_json::to_value(&self.certificates)
            .map_err(S::Error::custom)?;
        out.insert("certificates".into(), certificates);
        out.insert("jwtKeys".into(), Json::Array(self.jwt_keys.clone()));
        Json::Object(out).serialize(s)
    }
}

/// A use case as the console draws it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UseCaseView {
    pub id: String,
    pub title: String,
    pub scope: String,
    pub kind: String,
    pub direction: String,
    pub names: Vec<String>,
    pub defaults: Vec<String>,
    pub fallback: Vec<String>,
    pub assigned: bool,
    pub assignable: bool,
    pub overridable: bool,
    pub realm_override: bool,
    pub sites: Vec<String>,
}

/// A new truststore, or a change to its keys.
#[derive(Debug, Clone, Default)]
pub struct Spec {
    pub name: String,
    /// `x509` where empty.
    pub kind: String,
    pub description: String,
    pub added_by: String,
    pub party: String,
    pub jwks: String,
    pub jwks_uri: String,
    pub ssh_keys: String,
    pub document: String,
}

/// One key set a party's signature is verified with.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct KeySet {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub keys: Option<Vec<Json>>,
    /// Whose it is, where every party's were asked for.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub party: Option<String>,
}

/// The key sets a JWS use case reaches.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct KeySources {
    /// Whether the party's own registered keys are among them.
    pub registered: bool,
    pub sets: Vec<KeySet>,
    pub names: Vec<String>,
    pub assigned: bool,
    pub problems: Vec<Problem>,
}

/// One document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Document {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    pub text: String,
}

/// The documents a use case reaches.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Documents {
    pub documents: Vec<Document>,
    pub names: Vec<String>,
    pub assigned: bool,
    pub problems: Vec<Problem>,
}

/// The SSH CA keys a use case reaches.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct SshAuthorities {
    pub keys: Vec<String>,
    pub names: Vec<String>,
    pub assigned: bool,
    pub problems: Vec<Problem>,
}

/// What the truststores read.
pub struct Sources {
    pub rules: Arc<Rules>,
    pub clock: Arc<dyn Clock>,
    /// `ou=truststores`; `None` until the directory is there
    /// (`STS-PKI-0300`).
    pub directory: Option<Arc<dyn TruststoreDirectory>>,
    pub own: Arc<dyn OwnAuthorities>,
    pub signers: Arc<SignerTruststore>,
    pub client: Arc<dyn ClientTruststore>,
    pub spiffe: Arc<dyn SpiffeBundles>,
    pub system: Arc<dyn SystemRoots>,
    pub files: Arc<dyn NamedFiles>,
}

/// The truststores.
pub struct Truststores {
    from: Sources,
    /// One administrative act at a time in this process, as one node
    /// process gives Node: a name is free, a cap is not reached and an
    /// assignment is as read until the write that relied on it is done.
    acts: Mutex<()>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Place {
    BuiltIn,
    View,
    Setting,
    Spiffe,
    KeySets,
    Named,
}

struct Where {
    place: Place,
    realm: String,
    holds: String,
    row: Option<StoreRow>,
}

#[derive(Default)]
struct Holdings {
    anchors: Vec<String>,
    intermediates: Vec<String>,
    jwt_keys: Vec<Json>,
    problem: Option<Problem>,
}

#[derive(Default)]
struct Gathered {
    system: bool,
    anchors: Vec<String>,
    intermediates: Vec<String>,
    jwt_keys: Vec<Json>,
    problems: Vec<Problem>,
}

impl Truststores {
    // Hot path: a constructor.
    pub fn new(from: Sources) -> Truststores {
        Truststores {
            from,
            acts: Mutex::new(()),
        }
    }

    /// `systemPems()`.
    // Hot path: a delegation.
    pub fn system_pems(&self) -> Vec<String> {
        self.from.system.pems()
    }

    /// The signer truststore these are read beside.
    // Hot path: an accessor.
    pub fn signers(&self) -> &Arc<SignerTruststore> {
        &self.from.signers
    }

    fn realm_id(&self, realm: Option<&str>) -> String {
        self.from.rules.realm_id(realm)
    }

    // -----------------------------------------------------------------
    // What a name holds.
    // -----------------------------------------------------------------

    fn service_root(&self, realm: &str) -> Vec<String> {
        let held = self.from.own.trust_anchors(realm);
        if held.is_empty() {
            self.from.own.root_pem().into_iter().collect()
        } else {
            held
        }
    }

    fn setting_pems(
        &self,
        realm: &str,
        key: &str,
    ) -> (Vec<String>, Option<Problem>) {
        let raw = self.from.rules.setting(realm, key);
        match format_of(key) {
            Format::SshLines | Format::Files(_) => (Vec::new(), None),
            Format::ServiceRootWhenTrue => (
                if raw.as_bool() {
                    self.service_root(realm)
                } else {
                    Vec::new()
                },
                None,
            ),
            Format::DerCsv => (
                list_of(&raw)
                    .iter()
                    .map(|one| one.split_whitespace().collect::<String>())
                    .filter(|one| !one.is_empty())
                    .map(|one| pem_of_der(&node_base64(&one)))
                    .collect(),
                None,
            ),
            Format::PemOrFile => {
                let text = raw.as_str().trim();
                if text.is_empty() {
                    return (Vec::new(), None);
                }
                if text.contains("-----BEGIN") {
                    return (blocks_of(text), None);
                }
                match crate::files::ca_file_pems(&*self.from.files, text) {
                    Ok(pems) => (pems, None),
                    Err(read) => (
                        Vec::new(),
                        Some(Problem {
                            code: codes::STS_CORE_0104,
                            store: format!("setting:{}", key),
                            file: None,
                            why: format!(
                                "{} names \"{}\", and {}",
                                key, text, read
                            ),
                        }),
                    ),
                }
            }
        }
    }

    fn built_in_pems(
        &self,
        realm: &str,
        name: &str,
        context: &Context,
    ) -> (Vec<String>, Vec<String>) {
        let pems = |ders: Vec<Vec<u8>>| -> Vec<String> {
            ders.iter().map(|d| pem_of_der(d)).collect()
        };
        let one = match name {
            "system" => self.from.system.pems(),
            "service-root" => self.service_root(realm),
            "fido-mds" => context.fido_mds_roots.clone(),
            "fido-mds-signer" => {
                pems(shipped::fido_mds_roots(&self.from.system.bundled()))
            }
            "yubico-piv" => {
                return (
                    pems(shipped::certificates(Kind::YubicoPivAttestation)),
                    pems(shipped::certificates(Kind::YubicoPivIntermediate)),
                );
            }
            "device-vendors" => {
                let mut both =
                    shipped::certificates(Kind::AndroidKeyAttestation);
                both.extend(shipped::certificates(Kind::AppleAppAttest));
                pems(both)
            }
            "cloud-attestation" => pems(shipped::azure_roots()),
            "k8s-in-cluster" => blocks_of(&self.from.system.in_cluster_ca()),
            "mdoc-own-iaca" => context.own_iaca.clone(),
            _ => Vec::new(),
        };
        (one, Vec::new())
    }

    fn view_pems(
        &self,
        realm: &str,
        name: &str,
        purpose: &str,
    ) -> Result<Vec<String>, Fault> {
        if name == "signers" {
            let held = self.from.signers.anchors_for(Some(realm), purpose)?;
            return Ok(held
                .anchors
                .iter()
                .chain(&held.intermediates)
                .map(|der| pem_of_der(der))
                .collect());
        }
        Ok(self
            .from
            .client
            .anchor_pems()
            .into_iter()
            .filter(|pem| !pem.is_empty())
            .collect())
    }

    fn spiffe_domains(&self, realm: &str) -> Vec<String> {
        let own = self.from.spiffe.trust_domain(realm);
        std::iter::once(own)
            .chain(self.from.spiffe.federated(realm))
            .filter(|one| !one.is_empty())
            .collect()
    }

    fn named_rows(
        &self,
        realm: &str,
        name: &str,
    ) -> Result<Vec<CertificateRow>, Fault> {
        match &self.from.directory {
            Some(d) => d.list_certs(realm, name),
            None => Ok(Vec::new()),
        }
    }

    fn named_stores(&self, realm: &str) -> Result<Vec<StoreRow>, Fault> {
        match &self.from.directory {
            Some(d) => d.list_stores(realm),
            None => Ok(Vec::new()),
        }
    }

    fn setting_known(key: &str) -> bool {
        use_cases::legacy_settings().contains(&key)
            && settings::row(key).is_some()
    }

    /// `locate()`: what a name is, and whose. A realm sees its own named
    /// truststores and, behind them, the default realm's.
    fn locate(&self, realm: &str, name: &str) -> Result<Option<Where>, Fault> {
        let at = |place: Place, holds: &str| Where {
            place,
            realm: realm.to_string(),
            holds: holds.to_string(),
            row: None,
        };
        if built_in(name) {
            return Ok(Some(at(Place::BuiltIn, "")));
        }
        if view(name) {
            let mut found = at(Place::View, "");
            if name == "client-certificates" {
                found.realm = DEFAULT_ID.to_string();
            }
            return Ok(Some(found));
        }
        if let Some(key) = name.strip_prefix("setting:") {
            return Ok(Self::setting_known(key)
                .then(|| at(Place::Setting, setting_kind(key))));
        }
        if name.starts_with("spiffe:") {
            return Ok(Some(at(Place::Spiffe, "")));
        }
        if name == KEYSET_VIEW.0 {
            return Ok(Some(at(Place::KeySets, "jwks")));
        }
        let find =
            |rows: Vec<StoreRow>| rows.into_iter().find(|row| row.name == name);
        let mut owner = realm;
        let mut row = find(self.named_stores(realm)?);
        if row.is_none() && realm != DEFAULT_ID {
            owner = DEFAULT_ID;
            row = find(self.named_stores(DEFAULT_ID)?);
        }
        Ok(row.map(|row| Where {
            place: Place::Named,
            realm: owner.to_string(),
            holds: if row.kind.is_empty() {
                "x509".to_string()
            } else {
                row.kind.clone()
            },
            row: Some(row),
        }))
    }

    fn holdings(
        &self,
        realm: &str,
        name: &str,
        context: &Context,
        asking: Option<&str>,
    ) -> Result<Holdings, Fault> {
        let mut out = Holdings::default();
        let Some(at) = self.locate(realm, name)? else {
            out.problem = Some(Problem {
                code: codes::STS_PKI_0301,
                store: name.to_string(),
                file: None,
                why: format!("no truststore is named \"{}\"", name),
            });
            return Ok(out);
        };
        if not_x509(&at.holds) {
            return Ok(out);
        }
        let pems = match at.place {
            Place::BuiltIn => {
                let (pems, intermediates) =
                    self.built_in_pems(&at.realm, name, context);
                out.intermediates = intermediates;
                pems
            }
            Place::View => self.view_pems(&at.realm, name, &context.purpose)?,
            Place::Setting => {
                let key = name.trim_start_matches("setting:");
                let (pems, problem) =
                    self.setting_pems(asking.unwrap_or(&at.realm), key);
                out.problem = problem;
                pems
            }
            Place::Spiffe => {
                let named = name.trim_start_matches("spiffe:");
                let domain = if named == "*" {
                    context.trust_domain.as_str()
                } else {
                    named
                };
                let bundle = if domain.is_empty() {
                    SpiffeBundle::default()
                } else {
                    self.from.spiffe.bundle(&at.realm, domain)
                };
                out.jwt_keys = bundle.jwt_keys;
                bundle.pems
            }
            Place::KeySets => Vec::new(),
            Place::Named => {
                for row in self.named_rows(&at.realm, name)? {
                    if row.kind == "intermediate" {
                        out.intermediates.push(row.pem);
                    } else {
                        out.anchors.push(row.pem);
                    }
                }
                return Ok(out);
            }
        };
        for pem in pems {
            if at.place == Place::Spiffe || self_issued_pem(&pem) {
                out.anchors.push(pem);
            } else {
                out.intermediates.push(pem);
            }
        }
        Ok(out)
    }

    // -----------------------------------------------------------------
    // Which truststores a use case reaches.
    // -----------------------------------------------------------------

    /// `resolvingRealm()`.
    fn resolving_realm(
        &self,
        use_case: Option<&UseCase>,
        realm: Option<&str>,
    ) -> Result<String, Fault> {
        let here = self.realm_id(realm);
        let Some(row) = use_case.filter(|row| row.scope == "service") else {
            return Ok(here);
        };
        let overrides = here != DEFAULT_ID
            && row.overridable()
            && self.overrides(&here, &row.id)?;
        Ok(if overrides {
            here
        } else {
            DEFAULT_ID.to_string()
        })
    }

    fn overrides(&self, realm: &str, use_case: &str) -> Result<bool, Fault> {
        Ok(self
            .assignments(Some(realm))?
            .get(use_case)
            .is_some_and(|names| !names.is_empty()))
    }

    fn assigning_realm(
        &self,
        use_case: Option<&UseCase>,
        realm: Option<&str>,
    ) -> String {
        match use_case {
            Some(row) if row.scope == "service" && !row.overridable() => {
                DEFAULT_ID.to_string()
            }
            _ => self.realm_id(realm),
        }
    }

    /// `assignments()`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn assignments(
        &self,
        realm: Option<&str>,
    ) -> Result<Assignments, Fault> {
        match &self.from.directory {
            Some(d) => d.read_assignments(&self.realm_id(realm)),
            None => Ok(Assignments::new()),
        }
    }

    /// `namesFor()`: the truststores assigned, or the defaults.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn names_for(
        &self,
        use_case: &str,
        realm: Option<&str>,
    ) -> Result<Names, Fault> {
        let Some(row) = use_cases::get(use_case) else {
            return Ok(Names::default());
        };
        let id = self.resolving_realm(Some(row), realm)?;
        let held = if row.assignable() {
            self.assignments(Some(&id))?.remove(use_case)
        } else {
            None
        };
        Ok(match held {
            Some(names) if !names.is_empty() => Names {
                names,
                assigned: true,
            },
            _ => Names {
                names: row.defaults.clone(),
                assigned: false,
            },
        })
    }

    fn gather(
        &self,
        names: &[String],
        realm: &str,
        asking: &str,
        ask: &Ask<'_>,
    ) -> Result<Gathered, Fault> {
        let mut out = Gathered::default();
        for name in names {
            if name == "system" {
                out.system = true;
                if !ask.expand_system {
                    continue;
                }
            }
            let held =
                self.holdings(realm, name, &ask.context, Some(asking))?;
            for pem in held.anchors {
                if !out.anchors.contains(&pem) {
                    out.anchors.push(pem);
                }
            }
            for pem in held.intermediates {
                if !out.intermediates.contains(&pem) {
                    out.intermediates.push(pem);
                }
            }
            out.jwt_keys.extend(held.jwt_keys);
            out.problems.extend(held.problem);
        }
        Ok(out)
    }

    /// `resolve()`: what a use case trusts, gathered from its truststores.
    #[tracing::instrument(level = "debug", skip(self, ask))]
    pub fn resolve(
        &self,
        use_case: &str,
        ask: &Ask<'_>,
    ) -> Result<Resolution, Fault> {
        let row = use_cases::get(use_case);
        let realm = self.resolving_realm(row, ask.realm)?;
        let asking = self.realm_id(ask.realm);
        let chosen = self.names_for(use_case, Some(&realm))?;
        let mut names = chosen.names;
        let mut got = self.gather(&names, &realm, &asking, ask)?;
        let mut fallback = false;
        // An assignment is what an administrator chose, and is never
        // widened; only the defaults have something behind them.
        if let Some(row) = row {
            if !chosen.assigned
                && !row.fallback.is_empty()
                && got.anchors.is_empty()
                && !got.system
            {
                names = row.fallback.clone();
                let mut second = self.gather(&names, &realm, &asking, ask)?;
                let mut problems = got.problems;
                problems.append(&mut second.problems);
                second.problems = problems;
                got = second;
                fallback = true;
            }
        }
        Ok(Resolution {
            use_case: use_case.to_string(),
            realm_id: realm,
            names,
            assigned: chosen.assigned,
            fallback,
            system: got.system,
            anchors: got.anchors,
            intermediates: got.intermediates,
            problems: got.problems,
            jwt_keys: got.jwt_keys,
        })
    }

    /// `configuredPems()`: what an operator configured for a use case,
    /// without the built-ins its defaults carry.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn configured_pems(
        &self,
        use_case: &str,
        realm: Option<&str>,
    ) -> Result<Vec<String>, Fault> {
        let id = self.resolving_realm(use_cases::get(use_case), realm)?;
        let chosen = self.names_for(use_case, Some(&id))?;
        let asking = self.realm_id(realm);
        if chosen.assigned {
            let mut got = self.resolve(
                use_case,
                &Ask {
                    realm: Some(&asking),
                    ..Ask::default()
                },
            )?;
            got.anchors.append(&mut got.intermediates);
            return Ok(got.anchors);
        }
        let mut out = Vec::new();
        for name in &chosen.names {
            if name.starts_with("setting:") {
                let held = self.holdings(
                    &id,
                    name,
                    &Context::default(),
                    Some(&asking),
                )?;
                out.extend(held.anchors);
                out.extend(held.intermediates);
            }
        }
        Ok(out)
    }

    /// `trustsSpiffeDomain()`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn trusts_spiffe_domain(
        &self,
        use_case: &str,
        trust_domain: &str,
        realm: Option<&str>,
    ) -> Result<bool, Fault> {
        let chosen = self.names_for(use_case, realm)?;
        let own = format!("spiffe:{}", trust_domain);
        Ok(!chosen.assigned
            || chosen
                .names
                .iter()
                .any(|name| name == "spiffe:*" || *name == own))
    }

    /// `caFor()`: what a TLS client verifies a server with.
    #[tracing::instrument(level = "debug", skip(self, extra))]
    pub fn ca_for(
        &self,
        use_case: &str,
        realm: Option<&str>,
        extra: &[String],
    ) -> Result<Ca, Fault> {
        let mut got = self.resolve(
            use_case,
            &Ask {
                realm,
                ..Ask::default()
            },
        )?;
        let mut own = got.anchors;
        own.append(&mut got.intermediates);
        own.extend(extra.iter().cloned());
        let default_only = got.system && own.is_empty();
        let pems = if default_only || !got.system {
            own
        } else {
            let mut all = self.from.system.pems();
            all.append(&mut own);
            all
        };
        Ok(Ca {
            default_only,
            pems,
            names: got.names,
            problems: got.problems,
        })
    }

    // -----------------------------------------------------------------
    // Assigning.
    // -----------------------------------------------------------------

    /// `assignmentProblem()`: why these truststores cannot serve it.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn assignment_problem(
        &self,
        use_case: &str,
        names: &[String],
        realm: Option<&str>,
    ) -> Result<Option<Refused>, Fault> {
        let refuse =
            |code: ErrorCode, why: String| Ok(Some(Refused::new(code, why)));
        let Some(row) = use_cases::get(use_case) else {
            return refuse(
                codes::STS_PKI_0303,
                format!("there is no use case \"{}\"", use_case),
            );
        };
        if !row.assignable() {
            let what = match row.kind.as_str() {
                "pins" => {
                    "trusted through the certificate registered on each entry"
                }
                "admission" => "an admission rule, not a trust decision",
                _ => "this service's own hierarchy by definition",
            };
            return refuse(
                codes::STS_PKI_0303,
                format!(
                    "\"{}\" is {}, so it is not assigned truststores",
                    use_case, what
                ),
            );
        }
        if names.is_empty() {
            return refuse(
                codes::STS_PKI_0303,
                "a use case is assigned at least one truststore; to return it to its default, clear its assignment".to_string(),
            );
        }
        let id = self.assigning_realm(Some(row), realm);
        for name in names {
            let Some(at) = self.locate(&id, name)? else {
                return refuse(
                    codes::STS_PKI_0301,
                    format!("no truststore is named \"{}\"", name),
                );
            };
            if (row.kind == "spiffe") != (at.place == Place::Spiffe) {
                return refuse(
                    codes::STS_PKI_0304,
                    if row.kind == "spiffe" {
                        format!(
                            "\"{}\" is a SPIFFE use case and may name only SPIFFE bundle truststores (spiffe:<trust domain>)",
                            use_case
                        )
                    } else {
                        format!(
                            "\"{}\" is a SPIFFE bundle truststore, which only a SPIFFE use case may name",
                            name
                        )
                    },
                );
            }
            let wants = if not_x509(&row.kind) {
                row.kind.as_str()
            } else {
                "x509"
            };
            let holds = if not_x509(&at.holds) {
                at.holds.as_str()
            } else {
                "x509"
            };
            if wants != holds {
                return refuse(
                    codes::STS_PKI_0309,
                    match wants {
                        "jwks" => format!(
                            "\"{}\" verifies a JSON Web Signature and may name only key sets (registered-keys, or a key-set truststore)",
                            use_case
                        ),
                        "x509" => format!(
                            "\"{}\" holds {}, which only a use case of that kind may name",
                            name, holds
                        ),
                        _ => format!(
                            "\"{}\" may name only {} truststores, and \"{}\" holds {}",
                            use_case, wants, name, holds
                        ),
                    },
                );
            }
            if row.scope == "service"
                && at.place == Place::Named
                && at.realm != DEFAULT_ID
                && !(row.overridable() && at.realm == id)
            {
                return refuse(
                    codes::STS_PKI_0302,
                    format!(
                        "\"{}\" is decided with no realm in hand, so it may name only truststores defined in the default realm",
                        use_case
                    ),
                );
            }
        }
        Ok(None)
    }

    fn directory(&self) -> Result<&Arc<dyn TruststoreDirectory>, Refused> {
        self.from
            .directory
            .as_ref()
            .ok_or_else(|| Refused::new(codes::STS_PKI_0300, NO_DIRECTORY))
    }

    /// `assign()`: the truststores a use case reaches; none returns it to
    /// its defaults.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn assign(
        &self,
        realm: Option<&str>,
        use_case: &str,
        names: &[String],
    ) -> Result<(), ActError> {
        let directory = self.directory()?;
        let _one_at_a_time = locked(&self.acts);
        let row = use_cases::get(use_case);
        let id = self.assigning_realm(row, realm);
        let mut held = self.assignments(Some(&id))?;
        if names.is_empty() {
            if row.is_none() {
                return Err(Refused::new(
                    codes::STS_PKI_0303,
                    format!("there is no use case \"{}\"", use_case),
                )
                .into());
            }
            held.remove(use_case);
        } else {
            if let Some(problem) =
                self.assignment_problem(use_case, names, Some(&id))?
            {
                return Err(problem.into());
            }
            let mut list: Vec<String> = Vec::new();
            for name in names {
                if !list.contains(name) {
                    list.push(name.clone());
                }
            }
            held.insert(use_case.to_string(), list);
        }
        written(directory.write_assignments(&id, &held)?)
    }

    // -----------------------------------------------------------------
    // Drawing them.
    // -----------------------------------------------------------------

    fn counted(
        &self,
        realm: &str,
        mut row: StoreView,
    ) -> Result<StoreView, Fault> {
        let held =
            self.holdings(realm, &row.name, &Context::default(), None)?;
        row.anchors = held.anchors.len();
        row.intermediates = held.intermediates.len();
        row.problem = held.problem.map(|p| p.why).unwrap_or_default();
        Ok(row)
    }

    fn setting_view(&self, realm: &str, key: &str) -> Result<StoreView, Fault> {
        let row = StoreView {
            name: format!("setting:{}", key),
            kind: "setting".to_string(),
            scope: "realm".to_string(),
            read_only: true,
            ..StoreView::default()
        };
        let kind = setting_kind(key);
        if is_document(kind) {
            let read = self.setting_documents(realm, key);
            return Ok(StoreView {
                store_kind: Some(kind.to_string()),
                description: format!(
                    "The file(s) the setting {} names. Change them with the setting.",
                    key
                ),
                keys: Some(read.documents.len()),
                problem: read
                    .problems
                    .into_iter()
                    .next()
                    .map(|p| p.why)
                    .unwrap_or_default(),
                ..row
            });
        }
        if kind == "ssh" {
            return Ok(StoreView {
                store_kind: Some(kind.to_string()),
                description: format!(
                    "The SSH CA keys the setting {} holds. Change them with the setting.",
                    key
                ),
                keys: Some(self.ssh_setting_keys(realm, key).len()),
                ..row
            });
        }
        self.counted(
            realm,
            StoreView {
                description: format!(
                    "What the setting {} names, read where it is kept. Change it with the setting.",
                    key
                ),
                ..row
            },
        )
    }

    fn named_view(
        &self,
        realm: &str,
        owner: &str,
        row: &StoreRow,
    ) -> Result<StoreView, Fault> {
        let base = StoreView {
            name: row.name.clone(),
            kind: "named".to_string(),
            scope: if owner == DEFAULT_ID {
                "service".to_string()
            } else {
                "realm".to_string()
            },
            read_only: owner != realm,
            description: row.description.clone(),
            added_by: Some(row.added_by.clone()),
            ..StoreView::default()
        };
        if not_x509(&row.kind) {
            let kept = StoreView {
                store_kind: Some(row.kind.clone()),
                ..base
            };
            return Ok(match row.kind.as_str() {
                "ssh" => {
                    let read = ssh_keys_of_text(&row.ssh_keys);
                    StoreView {
                        keys: Some(read.as_ref().map_or(0, Vec::len)),
                        problem: read.err().unwrap_or_default(),
                        ..kept
                    }
                }
                "jwks" => {
                    let read = keys_of_text(&row.jwks);
                    StoreView {
                        party: Some(row.party.clone()),
                        jwks_uri: Some(row.jwks_uri.clone()),
                        keys: Some(read.as_ref().map_or(0, Vec::len)),
                        problem: read.err().unwrap_or_default(),
                        ..kept
                    }
                }
                _ => {
                    let why = document_problem(&row.kind, &row.document)
                        .unwrap_or_default();
                    StoreView {
                        keys: Some(usize::from(why.is_empty())),
                        problem: why,
                        ..kept
                    }
                }
            });
        }
        let rows = self.named_rows(owner, &row.name)?;
        let intermediates =
            rows.iter().filter(|r| r.kind == "intermediate").count();
        Ok(StoreView {
            anchors: rows.len() - intermediates,
            intermediates,
            ..base
        })
    }

    /// `stores()`: every truststore a realm can name.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn stores(&self, realm: Option<&str>) -> Result<Vec<StoreView>, Fault> {
        let id = self.realm_id(realm);
        let mut out = Vec::new();
        for (name, description) in BUILT_INS {
            let row = StoreView {
                name: name.to_string(),
                kind: "built-in".to_string(),
                scope: "service".to_string(),
                read_only: true,
                description: description.to_string(),
                ..StoreView::default()
            };
            out.push(if name == "system" {
                StoreView {
                    anchors: self.from.system.pems().len(),
                    ..row
                }
            } else {
                self.counted(&id, row)?
            });
        }
        for (name, description) in VIEWS {
            out.push(self.counted(
                &id,
                StoreView {
                    name: name.to_string(),
                    kind: "view".to_string(),
                    scope: if name == "client-certificates" {
                        "service".to_string()
                    } else {
                        "realm".to_string()
                    },
                    read_only: true,
                    description: description.to_string(),
                    ..StoreView::default()
                },
            )?);
        }
        out.push(StoreView {
            name: KEYSET_VIEW.0.to_string(),
            kind: "view".to_string(),
            store_kind: Some("jwks".to_string()),
            scope: "realm".to_string(),
            read_only: true,
            description: KEYSET_VIEW.1.to_string(),
            ..StoreView::default()
        });
        for key in use_cases::legacy_settings() {
            out.push(self.setting_view(&id, key)?);
        }
        for domain in self.spiffe_domains(&id) {
            let bundle = self.from.spiffe.bundle(&id, &domain);
            out.push(StoreView {
                name: format!("spiffe:{}", domain),
                kind: "spiffe".to_string(),
                scope: "realm".to_string(),
                read_only: bundle.own,
                description: if bundle.own {
                    "This realm's own SPIFFE trust domain.".to_string()
                } else {
                    "A federated SPIFFE trust domain's bundle.".to_string()
                },
                trust_domain: Some(domain),
                anchors: bundle.pems.len(),
                jwt_keys: Some(bundle.jwt_keys.len()),
                ..StoreView::default()
            });
        }
        let own = self.named_stores(&id)?;
        for row in &own {
            out.push(self.named_view(&id, &id, row)?);
        }
        if id != DEFAULT_ID {
            for row in self.named_stores(DEFAULT_ID)? {
                if !own.iter().any(|one| one.name == row.name) {
                    out.push(self.named_view(&id, DEFAULT_ID, &row)?);
                }
            }
        }
        Ok(out)
    }

    fn describe(pem: &str, kind: &str) -> Certificate {
        let mut row = Certificate {
            pem: pem.to_string(),
            kind: kind.to_string(),
            ..Certificate::default()
        };
        let read = entry_of_pem(pem)
            .and_then(|e| certificate_facts(&e.der).ok().map(|f| (e, f)));
        match read {
            Some((entry, facts)) => {
                row.subject = facts.subject;
                row.issuer = facts.issuer;
                row.not_before = facts.not_before;
                row.not_after = facts.not_after;
                row.fingerprint256 = fingerprint_of(&entry.der);
            }
            None => {
                row.unadmittable =
                    Some("this is not an X.509 certificate".to_string());
            }
        }
        row
    }

    fn described(held: &Holdings) -> Vec<Certificate> {
        held.anchors
            .iter()
            .map(|pem| Self::describe(pem, "anchor"))
            .chain(
                held.intermediates
                    .iter()
                    .map(|pem| Self::describe(pem, "intermediate")),
            )
            .collect()
    }

    /// `store()`: one truststore, with what it holds.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn store(
        &self,
        realm: Option<&str>,
        name: &str,
    ) -> Result<Option<StoreDetail>, Fault> {
        let id = self.realm_id(realm);
        let row = self.stores(Some(&id))?.into_iter().find(|r| r.name == name);
        let Some(row) = row else {
            return Ok(None);
        };
        let held = self.holdings(&id, name, &Context::default(), None)?;
        Ok(Some(StoreDetail {
            row,
            certificates: Self::described(&held),
            jwt_keys: held.jwt_keys,
        }))
    }

    /// `certificatesOf()`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn certificates_of(
        &self,
        realm: Option<&str>,
        name: &str,
    ) -> Result<Vec<Certificate>, Fault> {
        let id = self.realm_id(realm);
        Ok(Self::described(&self.holdings(
            &id,
            name,
            &Context::default(),
            None,
        )?))
    }

    /// `pemsOf()`: a truststore's certificates, or why it gives none.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn pems_of(
        &self,
        realm: Option<&str>,
        name: &str,
    ) -> Result<Result<Vec<String>, String>, Fault> {
        let id = self.realm_id(realm);
        let Some(at) = self.locate(&id, name)? else {
            return Ok(Err(format!("no truststore is named \"{}\"", name)));
        };
        if !at.holds.is_empty() && at.holds != "x509" {
            return Ok(Err(format!(
                "the truststore \"{}\" holds {}, not X.509 certificates",
                name, at.holds
            )));
        }
        let mut held = self.holdings(&id, name, &Context::default(), None)?;
        if let Some(problem) = held.problem {
            return Ok(Err(problem.why));
        }
        held.anchors.append(&mut held.intermediates);
        Ok(Ok(held.anchors))
    }

    /// `usedBy()`: the use cases that reach a truststore.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn used_by(
        &self,
        realm: Option<&str>,
        name: &str,
    ) -> Result<Vec<String>, Fault> {
        let id = self.realm_id(realm);
        let mut out = Vec::new();
        for row in use_cases::rows().iter().filter(|row| row.assignable()) {
            let chosen = self.names_for(&row.id, Some(&id))?;
            if chosen.names.iter().any(|one| one == name) {
                out.push(row.id.clone());
            }
        }
        Ok(out)
    }

    /// `useCases()`: every use case with what it reaches in a realm.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn use_cases(
        &self,
        realm: Option<&str>,
    ) -> Result<Vec<UseCaseView>, Fault> {
        let id = self.realm_id(realm);
        use_cases::rows()
            .iter()
            .map(|row| {
                let chosen = self.names_for(&row.id, Some(&id))?;
                Ok(UseCaseView {
                    id: row.id.clone(),
                    title: row.title.clone(),
                    scope: row.scope.clone(),
                    kind: row.kind.clone(),
                    direction: row.direction.clone(),
                    names: chosen.names,
                    defaults: row.defaults.clone(),
                    fallback: row.fallback.clone(),
                    assigned: chosen.assigned,
                    assignable: row.assignable(),
                    overridable: row.overridable(),
                    realm_override: row.overridable()
                        && id != DEFAULT_ID
                        && self.overrides(&id, &row.id)?,
                    sites: row.sites.clone(),
                })
            })
            .collect()
    }

    // -----------------------------------------------------------------
    // Changing one.
    // -----------------------------------------------------------------

    /// `create()`.
    #[tracing::instrument(level = "debug", skip(self, spec))]
    pub fn create(
        &self,
        realm: Option<&str>,
        spec: &Spec,
    ) -> Result<(), ActError> {
        let id = self.realm_id(realm);
        let name = spec.name.trim();
        let directory = self.directory()?;
        if !name_holds(name)
            || built_in(name)
            || view(name)
            || name == KEYSET_VIEW.0
        {
            return Err(Refused::new(
                codes::STS_PKI_0305,
                "a truststore name is 1 to 63 lower-case letters, digits and hyphens, starting with a letter or digit, and is not one of the built-in names",
            )
            .into());
        }
        let _one_at_a_time = locked(&self.acts);
        let stores = self.named_stores(&id)?;
        if stores.iter().any(|row| row.name == name) {
            return Err(Refused::new(
                codes::STS_PKI_0305,
                format!(
                    "this realm already has a truststore named \"{}\"",
                    name
                ),
            )
            .into());
        }
        if stores.len() >= MAX_STORES {
            return Err(Refused::new(
                codes::STS_PKI_0306,
                format!(
                    "this realm already holds {} named truststores",
                    MAX_STORES
                ),
            )
            .into());
        }
        let kind = if spec.kind.is_empty() {
            "x509"
        } else {
            spec.kind.as_str()
        };
        let mut row = StoreRow {
            name: name.to_string(),
            kind: kind.to_string(),
            description: spec.description.clone(),
            added_by: spec.added_by.clone(),
            ..StoreRow::default()
        };
        let refuse = |why: String| Refused::new(codes::STS_PKI_0308, why);
        match kind {
            "x509" => {}
            "ssh" => {
                row.ssh_keys = ssh_keys_of_text(&spec.ssh_keys)
                    .map_err(refuse)?
                    .join("\n");
            }
            "jwks" => {
                if let Some(why) = key_set_problem(spec, None) {
                    return Err(refuse(why).into());
                }
                row.party = spec.party.trim().to_string();
                row.jwks = spec.jwks.trim().to_string();
                row.jwks_uri = spec.jwks_uri.trim().to_string();
            }
            _ if is_document(kind) => {
                let text = spec.document.trim();
                if let Some(why) = document_problem(kind, text) {
                    return Err(refuse(why).into());
                }
                row.document = text.to_string();
            }
            _ => {
                return Err(refuse("a truststore holds x509 certificates, a jwks key set, ssh CA keys, or a cosign, sigstore-root or tuf-root document".to_string()).into());
            }
        }
        written(directory.put_store(&id, &row)?)
    }

    fn own_store(
        &self,
        realm: &str,
        name: &str,
    ) -> Result<Option<StoreRow>, Fault> {
        Ok(self
            .named_stores(realm)?
            .into_iter()
            .find(|row| row.name == name))
    }

    /// `remove()`: never one a use case still reaches.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn remove(
        &self,
        realm: Option<&str>,
        name: &str,
    ) -> Result<bool, ActError> {
        let id = self.realm_id(realm);
        let directory = self.directory()?;
        let _one_at_a_time = locked(&self.acts);
        if self.own_store(&id, name)?.is_none() {
            return Err(Refused::new(
                codes::STS_PKI_0301,
                format!("this realm holds no named truststore \"{}\"", name),
            )
            .into());
        }
        let users = self.used_by(Some(&id), name)?;
        if !users.is_empty() {
            return Err(Refused::new(
                codes::STS_PKI_0307,
                format!(
                    "\"{}\" is assigned to {}; assign those use cases something else first",
                    name,
                    users.join(", ")
                ),
            )
            .into());
        }
        for row in self.named_rows(&id, name)? {
            directory.remove_cert(&id, name, &row.fingerprint)?;
        }
        Ok(directory.remove_store(&id, name)?)
    }

    /// `addCertificates()`: every certificate in a text, the self-signed
    /// first, each held to the admission rule.
    #[tracing::instrument(level = "debug", skip(self, text))]
    pub fn add_certificates(
        &self,
        realm: Option<&str>,
        name: &str,
        text: &str,
        added_by: &str,
    ) -> Result<Added<Certificate>, Fault> {
        let id = self.realm_id(realm);
        let mut out = Added::default();
        let whole = |code: ErrorCode, why: String| Rejected {
            subject: String::new(),
            code,
            why,
        };
        let Some(directory) = &self.from.directory else {
            out.refused
                .push(whole(codes::STS_PKI_0300, NO_DIRECTORY.to_string()));
            return Ok(out);
        };
        let _one_at_a_time = locked(&self.acts);
        let Some(store) = self.own_store(&id, name)? else {
            out.refused.push(whole(
                codes::STS_PKI_0301,
                format!(
                    "this realm holds no named truststore \"{}\"; a built-in, a view or a setting is changed where it is kept",
                    name
                ),
            ));
            return Ok(out);
        };
        if store.kind == "jwks" {
            out.refused.push(whole(
                codes::STS_PKI_0309,
                format!(
                    "\"{}\" is a key set: its keys are changed with set-keys, and it holds no certificate",
                    name
                ),
            ));
            return Ok(out);
        }
        let blocks = ordered_blocks(text);
        if blocks.is_empty() {
            out.refused.push(whole(
                codes::STS_PKI_0238,
                "no PEM certificate was given".to_string(),
            ));
        }
        for pem in blocks {
            let held = self.named_rows(&id, name)?;
            let Some(entry) = entry_of_pem(&pem) else {
                out.refused.push(whole(
                    codes::STS_PKI_0238,
                    "this is not an X.509 certificate".to_string(),
                ));
                continue;
            };
            let fingerprint = fingerprint_of(&entry.der);
            if held.iter().any(|row| row.fingerprint == fingerprint) {
                out.duplicates += 1;
                continue;
            }
            let (below, tops): (Vec<_>, Vec<_>) =
                held.iter().partition(|row| row.kind == "intermediate");
            let problem = anchor_problem(
                CertificateInput::Der(&entry.der),
                &AnchorOptions {
                    role: None,
                    held_anchors: tops
                        .iter()
                        .map(|row| CertificateInput::Pem(&row.pem))
                        .collect(),
                    held_intermediates: below
                        .iter()
                        .filter_map(|row| der_of_pem(&row.pem))
                        .collect(),
                    now_ms: Some(self.from.clock.now_ms()),
                },
            );
            if let Some(p) = problem {
                out.refused.push(rejected(&pem, p.code, p.why));
                continue;
            }
            let (kind, same, cap) = if self_issued_pem(&pem) {
                ("anchor", tops.len(), MAX_ANCHORS)
            } else {
                ("intermediate", below.len(), MAX_INTERMEDIATES)
            };
            if same >= cap {
                out.refused.push(rejected(
                    &pem,
                    codes::STS_PKI_0306,
                    format!("this truststore already holds {} {}s", cap, kind),
                ));
                continue;
            }
            let row = CertificateRow {
                fingerprint,
                pem,
                kind: kind.to_string(),
                added_by: added_by.to_string(),
            };
            if !directory.put_cert(&id, name, &row)? {
                out.refused.push(rejected(
                    &row.pem,
                    codes::STS_PKI_0306,
                    "the directory is full".to_string(),
                ));
                continue;
            }
            out.added.push(Self::describe(&row.pem, kind));
        }
        Ok(out)
    }

    /// `removeCertificate()`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn remove_certificate(
        &self,
        realm: Option<&str>,
        name: &str,
        fingerprint: &str,
    ) -> Result<bool, ActError> {
        let id = self.realm_id(realm);
        let wanted = typed_fingerprint(fingerprint);
        let directory = self.directory()?;
        let _one_at_a_time = locked(&self.acts);
        let held = self.named_rows(&id, name)?;
        if !held.iter().any(|row| row.fingerprint == wanted) {
            return Err(Refused::new(
                codes::STS_PKI_0301,
                format!(
                    "the truststore \"{}\" holds no certificate with that fingerprint",
                    name
                ),
            )
            .into());
        }
        Ok(directory.remove_cert(&id, name, &wanted)?)
    }

    /// `setKeys()`: a key set's, an SSH store's or a document store's new
    /// contents. What the row is, and whose, never changes.
    #[tracing::instrument(level = "debug", skip(self, spec))]
    pub fn set_keys(
        &self,
        realm: Option<&str>,
        name: &str,
        spec: &Spec,
    ) -> Result<(), ActError> {
        let id = self.realm_id(realm);
        let directory = self.directory()?;
        let _one_at_a_time = locked(&self.acts);
        let Some(row) = self.own_store(&id, name)? else {
            return Err(Refused::new(
                codes::STS_PKI_0301,
                format!("this realm holds no named truststore \"{}\"", name),
            )
            .into());
        };
        let refuse = |why: String| Refused::new(codes::STS_PKI_0308, why);
        let mut next = StoreRow {
            name: row.name.clone(),
            kind: row.kind.clone(),
            description: row.description.clone(),
            added_by: row.added_by.clone(),
            ..StoreRow::default()
        };
        match row.kind.as_str() {
            "ssh" => {
                next.ssh_keys = ssh_keys_of_text(&spec.ssh_keys)
                    .map_err(refuse)?
                    .join("\n");
            }
            "jwks" => {
                if let Some(why) = key_set_problem(spec, Some(&row.party)) {
                    return Err(refuse(why).into());
                }
                next.party = row.party;
                next.jwks = spec.jwks.trim().to_string();
                next.jwks_uri = spec.jwks_uri.trim().to_string();
            }
            kind if is_document(kind) => {
                let text = spec.document.trim();
                if let Some(why) = document_problem(kind, text) {
                    return Err(refuse(why).into());
                }
                next.document = text.to_string();
            }
            _ => {
                return Err(Refused::new(
                    codes::STS_PKI_0309,
                    format!("\"{}\" holds certificates, not a key set", name),
                )
                .into());
            }
        }
        written(directory.put_store(&id, &next)?)
    }

    // -----------------------------------------------------------------
    // The truststores that hold no certificate.
    // -----------------------------------------------------------------

    /// `keySources()`: the key sets one party's signature is verified
    /// with. An answer for a use case that verifies no JWS is the party's
    /// registered keys, as in Node.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn key_sources(
        &self,
        use_case: &str,
        party_kind: &str,
        party_id: &str,
        realm: Option<&str>,
    ) -> Result<KeySources, Fault> {
        let wanted = format!("{}:{}", party_kind, party_id);
        self.key_sets(use_case, realm, |name, row| {
            if row.party != wanted {
                return None;
            }
            if !row.jwks_uri.is_empty() {
                return Some(Ok(KeySet {
                    name: name.to_string(),
                    uri: Some(row.jwks_uri.clone()),
                    keys: None,
                    party: None,
                }));
            }
            Some(keys_of_text(&row.jwks).map(|keys| KeySet {
                name: name.to_string(),
                uri: None,
                keys: Some(keys),
                party: None,
            }))
        })
    }

    /// `boundKeySets()`: the pasted key sets of every party of a kind.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn bound_key_sets(
        &self,
        use_case: &str,
        party_kind: &str,
        realm: Option<&str>,
    ) -> Result<KeySources, Fault> {
        let prefix = format!("{}:", party_kind);
        self.key_sets(use_case, realm, |name, row| {
            let party = row.party.strip_prefix(&prefix)?;
            if !row.jwks_uri.is_empty() {
                return None;
            }
            Some(keys_of_text(&row.jwks).map(|keys| KeySet {
                name: name.to_string(),
                uri: None,
                keys: Some(keys),
                party: Some(party.to_string()),
            }))
        })
    }

    fn key_sets(
        &self,
        use_case: &str,
        realm: Option<&str>,
        read: impl Fn(&str, &StoreRow) -> Option<Result<KeySet, String>>,
    ) -> Result<KeySources, Fault> {
        let row = use_cases::get(use_case).filter(|row| row.kind == "jwks");
        let Some(row) = row else {
            return Ok(KeySources {
                registered: true,
                ..KeySources::default()
            });
        };
        let chosen = self.names_for(use_case, realm)?;
        let here = self.resolving_realm(Some(row), realm)?;
        let mut out = KeySources {
            registered: chosen.names.iter().any(|n| n == KEYSET_VIEW.0),
            assigned: chosen.assigned,
            ..KeySources::default()
        };
        for name in &chosen.names {
            let held = self
                .locate(&here, name)?
                .filter(|at| at.holds == "jwks")
                .and_then(|at| at.row);
            match held.and_then(|row| read(name, &row)) {
                Some(Ok(set)) => out.sets.push(set),
                Some(Err(why)) => out.problems.push(Problem {
                    code: codes::STS_PKI_0308,
                    store: name.clone(),
                    file: None,
                    why,
                }),
                None => {}
            }
        }
        out.names = chosen.names;
        Ok(out)
    }

    fn setting_documents(&self, realm: &str, key: &str) -> Documents {
        let raw = self.from.rules.setting(realm, key);
        let store = format!("setting:{}", key);
        let mut out = Documents::default();
        for file in list_of(&raw) {
            match self.from.files.read(&file) {
                Ok(text) => out.documents.push(Document {
                    name: store.clone(),
                    file: Some(file),
                    text,
                }),
                Err(e) => out.problems.push(Problem {
                    code: codes::STS_PKI_0308,
                    store: store.clone(),
                    why: format!("{} could not be read: {}", file, e.message()),
                    file: Some(file),
                }),
            }
        }
        out
    }

    /// `documentsFor()`: the documents a use case verifies with. One that
    /// could not be read is a problem beside the others, never silence.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn documents_for(
        &self,
        use_case: &str,
        realm: Option<&str>,
    ) -> Result<Documents, Fault> {
        let row = use_cases::get(use_case).filter(|r| is_document(&r.kind));
        let Some(row) = row else {
            return Ok(Documents::default());
        };
        let chosen = self.names_for(use_case, realm)?;
        let here = self.resolving_realm(Some(row), realm)?;
        let mut out = Documents::default();
        for name in &chosen.names {
            let Some(at) =
                self.locate(&here, name)?.filter(|at| at.holds == row.kind)
            else {
                continue;
            };
            if let Some(key) = name.strip_prefix("setting:") {
                let read = self.setting_documents(&at.realm, key);
                out.documents.extend(read.documents);
                out.problems.extend(read.problems);
            } else {
                out.documents.push(Document {
                    name: name.clone(),
                    file: None,
                    text: at.row.map(|r| r.document).unwrap_or_default(),
                });
            }
        }
        out.names = chosen.names;
        out.assigned = chosen.assigned;
        Ok(out)
    }

    fn ssh_setting_keys(&self, realm: &str, key: &str) -> Vec<String> {
        ssh_lines(self.from.rules.setting(realm, key).as_str())
    }

    /// `sshAuthorities()`: the SSH CA keys a use case reaches.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn ssh_authorities(
        &self,
        use_case: &str,
        realm: Option<&str>,
    ) -> Result<SshAuthorities, Fault> {
        let row = use_cases::get(use_case).filter(|row| row.kind == "ssh");
        let Some(row) = row else {
            return Ok(SshAuthorities::default());
        };
        let chosen = self.names_for(use_case, realm)?;
        let here = self.resolving_realm(Some(row), realm)?;
        let mut out = SshAuthorities::default();
        for name in &chosen.names {
            let Some(at) =
                self.locate(&here, name)?.filter(|at| at.holds == "ssh")
            else {
                continue;
            };
            if let Some(key) = name.strip_prefix("setting:") {
                out.keys.extend(self.ssh_setting_keys(&at.realm, key));
                continue;
            }
            let held = at.row.map(|r| r.ssh_keys).unwrap_or_default();
            match ssh_keys_of_text(&held) {
                Ok(keys) => out.keys.extend(keys),
                Err(why) => out.problems.push(Problem {
                    code: codes::STS_PKI_0308,
                    store: name.clone(),
                    file: None,
                    why,
                }),
            }
        }
        out.names = chosen.names;
        out.assigned = chosen.assigned;
        Ok(out)
    }
}

fn written(done: bool) -> Result<(), ActError> {
    if done {
        Ok(())
    } else {
        Err(Refused::new(codes::STS_PKI_0306, "the directory is full").into())
    }
}

/// A setting that lists things: a csv row, or a text of commas.
fn list_of(raw: &SettingValue) -> Vec<String> {
    let rows: Vec<String> = match raw {
        SettingValue::List(rows) => rows.clone(),
        other => other.as_str().split(',').map(str::to_string).collect(),
    };
    rows.iter()
        .map(|one| one.trim().to_string())
        .filter(|one| !one.is_empty())
        .collect()
}

/// `/^[a-z0-9][a-z0-9-]{0,62}$/`.
fn name_holds(name: &str) -> bool {
    let bytes = name.as_bytes();
    let plain = |b: &u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    (1..=63).contains(&bytes.len())
        && bytes.first().is_some_and(plain)
        && bytes.iter().all(|b| plain(b) || *b == b'-')
}

/// `<kind>:<up to 255 characters, none of them a space>`.
fn party_holds(party: &str) -> bool {
    party.split_once(':').is_some_and(|(kind, id)| {
        PARTIES.contains(&kind)
            && (1..=255).contains(&id.encode_utf16().count())
            && !id.chars().any(|c| c.is_whitespace() || c == '\u{feff}')
    })
}

/// `keysOfText()`: a pasted key set's keys, or why it is not one. An empty
/// text is a set of none.
#[tracing::instrument(level = "debug", skip_all)]
pub fn keys_of_text(text: &str) -> Result<Vec<Json>, String> {
    if text.is_empty() {
        return Ok(Vec::new());
    }
    let parsed: Json = serde_json::from_str(text).map_err(|e| {
        tracing::debug!("a key set: {}", e);
        "the key set is not JSON".to_string()
    })?;
    let keys = parsed
        .get("keys")
        .and_then(Json::as_array)
        .filter(|keys| !keys.is_empty())
        .ok_or_else(|| {
            "a key set is a JSON object whose \"keys\" array holds at least one key"
                .to_string()
        })?;
    if keys.len() > MAX_KEYS {
        return Err(format!("a key set holds at most {} keys", MAX_KEYS));
    }
    let named = |one: &Json| match one.get("kty") {
        None | Some(Json::Null | Json::Bool(false)) => false,
        Some(Json::String(kty)) => !kty.is_empty(),
        Some(Json::Number(n)) => n.as_f64() != Some(0.0),
        Some(_) => true,
    };
    if !keys.iter().all(named) {
        return Err("every key names its kty".to_string());
    }
    let secret =
        |one: &Json| SECRET_MEMBERS.iter().any(|m| one.get(m).is_some());
    if keys.iter().any(secret) {
        return Err("a key set holds public keys only: a private or a symmetric key is never stored here".to_string());
    }
    Ok(keys.clone())
}

/// `keySetProblem()`: `bound_to` is the party of a set whose keys are being
/// changed; a new one names its own.
#[tracing::instrument(level = "debug", skip_all)]
pub fn key_set_problem(spec: &Spec, bound_to: Option<&str>) -> Option<String> {
    let party = spec.party.trim();
    let jwks = spec.jwks.trim();
    let uri = spec.jwks_uri.trim();
    if bound_to.is_none() && !party_holds(party) {
        return Some("a key set names the one party it speaks for: client:<client_id>, federation:<relationship id>, claims-provider:<provider id> or oidfed-anchor:<entity id> or actor-issuer:<iss>".to_string());
    }
    if jwks.is_empty() == uri.is_empty() {
        return Some("a key set is either pasted keys or a jwks_uri, not both and not neither".to_string());
    }
    if !jwks.is_empty() {
        return keys_of_text(jwks).err();
    }
    let whose = bound_to.filter(|b| !b.is_empty()).unwrap_or(party);
    if whose.starts_with("actor-issuer:") {
        return Some("an actor assertion issuer's key set is pasted keys: its keys are trusted out of band, never fetched".to_string());
    }
    if whose.starts_with("oidfed-anchor:") {
        return Some("a Trust Anchor's key set is pasted keys: its keys are trusted out of band, never fetched".to_string());
    }
    match url::Url::parse(uri) {
        Ok(url) if matches!(url.scheme(), "https" | "http") => None,
        Ok(_) => Some("a jwks_uri is an https URL".to_string()),
        Err(e) => {
            tracing::debug!("a jwks_uri: {}", e);
            Some("a jwks_uri is an https URL".to_string())
        }
    }
}

/// The PUBLIC KEY blocks of a text.
fn public_keys_of(text: &str) -> Vec<&str> {
    const BEGIN: &str = "-----BEGIN PUBLIC KEY-----";
    const END: &str = "-----END PUBLIC KEY-----";
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(at) = rest.find(BEGIN) {
        let body = &rest[at + BEGIN.len()..];
        // At least one character between them, as the pattern asks.
        let Some(first) = body.chars().next().map(char::len_utf8) else {
            break;
        };
        let Some(end) = body[first..].find(END) else {
            break;
        };
        let stop = at + BEGIN.len() + first + end + END.len();
        out.push(&rest[at..stop]);
        rest = &rest[stop..];
    }
    out
}

/// `documentProblem()`: why a text is not the document its kind asks for.
#[tracing::instrument(level = "debug", skip(text))]
pub fn document_problem(kind: &str, text: &str) -> Option<String> {
    if text.is_empty() {
        return Some(format!(
            "a {} truststore holds a document; none was given",
            kind
        ));
    }
    if text.len() > MAX_DOCUMENT {
        return Some("a document is at most 256 KiB".to_string());
    }
    if kind == "cosign" {
        let blocks = public_keys_of(text);
        if blocks.is_empty() || blocks.len() > MAX_COSIGN_KEYS {
            return Some(format!(
                "a cosign truststore holds 1 to {} PEM public keys",
                MAX_COSIGN_KEYS
            ));
        }
        return blocks
            .iter()
            .any(|one| describe_public_pem(one).is_none())
            .then(|| "every block is a PEM public key".to_string());
    }
    let doc = serde_json::from_str::<Json>(text)
        .map_err(|e| tracing::debug!("a truststore document: {}", e))
        .ok()
        .filter(|doc| doc.is_object() || doc.is_array());
    let Some(doc) = doc else {
        return Some(format!("a {} document is JSON", kind));
    };
    let array = |name: &str| doc.get(name).is_some_and(Json::is_array);
    match kind {
        "sigstore-root"
            if !array("certificateAuthorities") && !array("tlogs") =>
        {
            Some(
                "a Sigstore trusted root names certificateAuthorities or tlogs"
                    .to_string(),
            )
        }
        "tuf-root"
            if doc.get("signed").and_then(|s| s.get("_type"))
                != Some(&Json::from("root")) =>
        {
            Some(
                "a TUF root is a signed document whose _type is root"
                    .to_string(),
            )
        }
        _ => None,
    }
}

fn ssh_lines(text: &str) -> Vec<String> {
    text.split('\n')
        .map(|one| one.trim().to_string())
        .filter(|one| !one.is_empty() && !one.starts_with('#'))
        .collect()
}

/// `sshKeysOfText()`: SSH CA keys in `authorized_keys` form.
#[tracing::instrument(level = "debug", skip_all)]
pub fn ssh_keys_of_text(text: &str) -> Result<Vec<String>, String> {
    let lines = ssh_lines(text);
    if lines.is_empty() {
        return Err(
            "SSH CA keys are at least one public key in authorized_keys form"
                .to_string(),
        );
    }
    if lines.len() > MAX_SSH_KEYS {
        return Err(format!(
            "a truststore holds at most {} SSH CA keys",
            MAX_SSH_KEYS
        ));
    }
    if lines
        .iter()
        .any(|one| parse_ssh_authorized_key(one).is_none())
    {
        return Err("every line is an SSH public key in authorized_keys form"
            .to_string());
    }
    Ok(lines)
}
