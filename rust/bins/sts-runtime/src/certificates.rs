// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The listener certificate as `tls/tls_server.js` settles it at start,
//! read from the settings: a supplied pair (`tls.certificateFile`,
//! `tls.keyFile`), or the self-signed bootstrap over a key made now —
//! one per algorithm `tls.certificateAlgorithms` names — certified under
//! the process branch's TLS Issuing CA where `pki.autoBuild` is on
//! (`certifyServerCertificateUnderPki()`, `takeIssuedCertificate()`).
//!
//! THE HIERARCHY IS THE AUTHORITY'S (#444 phase 6): the Root and process
//! branch `sts-pki`'s authority holds — read from the keystore where key
//! material persists, built at this start where it does not, as Node's
//! development mode builds it. Only without an authority is the old
//! in-memory stand-in built. The runtime says which it did.

use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::realm_store::SharedMap;
use sts_core::settings::{SettingValue, Settings, WriteRule};
use sts_pki::authority::catalog::PROCESS_SCOPE;
use sts_pki::authority::Authority;
use sts_pki::listener::{
    bootstrap, supplied, BranchOptions, DistributionPoints,
    ListenerCertificate, ListenerIdentity, ProcessBranch,
};

/// What the listeners present, and the Root they chain to.
pub struct ListenerMaterial {
    /// Every certificate, the first the RSA one (LDAPS serves the first).
    pub certificates: Vec<ListenerCertificate>,
    /// The process branch, where one was built.
    pub branch: Option<ProcessBranch>,
    pub identity: ListenerIdentity,
}

impl ListenerMaterial {
    /// The same keys under `branch`, a certificate from a file as it is.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn under(
        &self,
        branch: ProcessBranch,
        days: i64,
        kept: (&SharedMap<Json>, &str),
    ) -> sts_pki::PkiResult<ListenerMaterial> {
        use sts_pki::listener::Provenance;
        let mut certificates = Vec::new();
        for one in &self.certificates {
            if one.provenance == Provenance::Supplied {
                certificates.push(one.clone());
                continue;
            }
            let issued = branch.certify(one, &self.identity, days)?;
            remember_listener_certificate(
                kept.0,
                kept.1,
                &issued,
                &self.identity,
            );
            certificates.push(issued);
        }
        Ok(ListenerMaterial {
            certificates,
            branch: Some(branch),
            identity: self.identity.clone(),
        })
    }

    /// The service Root, for the client truststore's issued anchor.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn root_pem(&self) -> Option<String> {
        self.branch.as_ref().map(|b| b.root_pem().to_string())
    }

    /// `listenerChainPem()`: the leaves first, a reader looking for the
    /// server's certificate taking the first; then each issuer once; then
    /// the anchors. A supplied certificate brings its own anchor or none,
    /// and is never said to be under this service's Root.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn published_pem(&self) -> String {
        let leaves = self.certificates.iter().map(|one| &one.cert_pem);
        let issuers = self.certificates.iter().flat_map(|one| &one.chain_pem);
        let anchors = self
            .certificates
            .iter()
            .filter_map(|c| c.anchor_pem.as_ref());
        let mut out: Vec<&str> = Vec::new();
        for pem in leaves.chain(issuers).chain(anchors) {
            let pem = pem.trim();
            if !out.contains(&pem) {
                out.push(pem);
            }
        }
        out.iter().map(|pem| format!("{pem}\n")).collect()
    }

    /// `certificateProvenance()`'s phrase.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn provenance(&self) -> &'static str {
        match self.certificates.first().map(|c| c.provenance) {
            Some(sts_pki::listener::Provenance::Supplied) => {
                "issued by somebody else and read from disk at startup (tls.certificateFile), so it does \
                 NOT change when this service restarts — trust its issuer once"
            }
            Some(sts_pki::listener::Provenance::Issued) => {
                "issued by this service's TLS Issuing CA under its own Root, over a key each node keeps \
                 where minted state persists and makes at every start where it does not, so trust the \
                 Root (/pki/revocation lists it) rather than the certificate itself"
            }
            _ => "self-signed and regenerated on every start",
        }
    }
}

/// `settleListenerKey()` (#162, #264): the key this node stored for the
/// unit where it still fits — so a restart presents the same key under the
/// Root it kept — and otherwise the key made at this start, stored.
fn settle_listener_key(
    map: &SharedMap<Json>,
    node: &str,
    bootstrap: &ListenerCertificate,
    identity: &ListenerIdentity,
) -> ListenerCertificate {
    let unit = bootstrap.algorithm.clone();
    let name = format!("{}@{}", unit, node);
    if let Some(held) = map.get(&name) {
        let problem = sts_pki::listener::stored_key_problem(
            &unit,
            &held,
            identity.rsa_bits,
        );
        let pem = held.get("privateKeyPem").and_then(Json::as_str);
        if let (true, Some(pem)) = (problem.is_empty(), pem) {
            tracing::info!(
                "tls: this node ({}) keeps its {} listener key across restarts, and the one it stored \
                 is used again.",
                node,
                unit
            );
            return sts_pki::listener::with_stored_key(bootstrap, pem);
        }
        tracing::warn!(
            "{}tls: the {} listener key stored for this node ({}) cannot be used — {} — so the key \
             made at this start replaces it, and a new certificate is issued over it.",
            tag(codes::STS_TLS_0048),
            unit,
            node,
            problem
        );
    }
    let mut row = json!({
        "unit": unit,
        "node": node,
        "privateKeyPem": bootstrap.private_key_pem,
        "createdAt": chrono::Utc::now()
            .format("%Y-%m-%dT%H:%M:%S%.3fZ")
            .to_string(),
    });
    if unit == "rsa" {
        row["bits"] = Json::from(identity.rsa_bits);
    }
    map.set(&name, row);
    bootstrap.clone()
}

/// The certificates the main port presents, on the authority's register:
/// `server` for the first, `server:<algorithm>` for each beside it.
#[tracing::instrument(level = "debug", skip_all)]
pub fn register_presented(
    authority: &Authority,
    presented: &[ListenerCertificate],
) {
    for (at, one) in presented.iter().enumerate() {
        if one.provenance != sts_pki::listener::Provenance::Issued {
            continue;
        }
        let (slot, label) = if at == 0 {
            ("server".to_string(), "TLS server certificate".to_string())
        } else {
            (
                format!("server:{}", one.algorithm),
                format!("TLS server certificate ({})", one.algorithm),
            )
        };
        register_listener(authority, &slot, &label, one);
    }
}

/// One listener certificate on the register. A failure leaves the listener
/// its certificate: what is missing is the responder's answer about it.
#[tracing::instrument(level = "debug", skip(authority, one))]
pub fn register_listener(
    authority: &Authority,
    slot: &str,
    label: &str,
    one: &ListenerCertificate,
) {
    if let Err(why) = authority.record_listener_certificate(slot, label, one) {
        tracing::error!(
            "{}tls: the {label} was issued and could not be put on the \
             certificate register: {why}. This service's OCSP responder will \
             answer `unknown` about it.",
            tag(codes::STS_PKI_0024)
        );
    }
}

/// `issuanceSignature()`: what a certificate was issued for, so one for other
/// names is not presented again. A row Node wrote spells it otherwise, and
/// its certificate is replaced once.
fn issuance_of(identity: &ListenerIdentity) -> String {
    json!([identity.hostnames, identity.ips, identity.organisation]).to_string()
}

/// `heldListenerCertificate()`: the certificate this node last took over its
/// key, where it is still the one to present. A restart then presents what
/// its clients already know, and the register gains no serial.
fn held_certificate(
    held: &Json,
    boot: &ListenerCertificate,
    branch: &ProcessBranch,
    identity: &ListenerIdentity,
    authority: &Authority,
) -> Option<ListenerCertificate> {
    let text = |name: &str| held.get(name).and_then(Json::as_str);
    if text("privateKeyPem")? != boot.private_key_pem
        || text("issuedFor")? != issuance_of(identity)
    {
        return None;
    }
    let chain: Vec<&str> = held
        .get("chainPem")?
        .as_array()?
        .iter()
        .filter_map(Json::as_str)
        .collect();
    let one = branch.present_again(boot, text("certificatePem")?, &chain)?;
    let serial = sts_pki::x509::read::Certificate::from_pem(&one.cert_pem)
        .ok()?
        .serial;
    let serial: String = serial.iter().map(|b| format!("{b:02x}")).collect();
    authority
        .is_revoked(PROCESS_SCOPE, "tls", &serial)
        .is_none()
        .then_some(one)
}

/// `rememberListenerCertificate()`: the certificate taken, on this node's
/// row beside its key.
fn remember_listener_certificate(
    map: &SharedMap<Json>,
    node: &str,
    issued: &ListenerCertificate,
    identity: &ListenerIdentity,
) {
    let name = format!("{}@{}", issued.algorithm, node);
    let Some(mut held) = map.get(&name) else {
        return;
    };
    if held.get("privateKeyPem").and_then(Json::as_str)
        != Some(issued.private_key_pem.as_str())
    {
        return;
    }
    held["certificatePem"] = Json::from(issued.cert_pem.clone());
    held["chainPem"] = Json::from(issued.chain_pem.clone());
    held["issuedFor"] = Json::from(issuance_of(identity));
    held["certifiedAt"] = Json::from(
        chrono::Utc::now()
            .format("%Y-%m-%dT%H:%M:%S%.3fZ")
            .to_string(),
    );
    map.set(&name, held);
}

/// Why the material could not be made: fatal at start.
pub struct MaterialProblem {
    pub code: ErrorCode,
    pub message: String,
}

fn text(settings: &Settings, key: &str) -> String {
    settings.value_of(key).as_str().trim().to_string()
}

fn int(settings: &Settings, key: &str) -> i64 {
    settings.value_of(key).as_int()
}

/// The identity a listener certificate is made for.
#[tracing::instrument(level = "debug", skip_all)]
pub fn identity(settings: &Settings) -> ListenerIdentity {
    let hostnames = settings.value_of("tls.hostnames").as_list().to_vec();
    let bits = int(settings, "tls.selfSignedKeyBits");
    ListenerIdentity {
        hostnames: if hostnames.is_empty() {
            vec!["localhost".to_string()]
        } else {
            hostnames
        },
        ips: settings.value_of("tls.ips").as_list().to_vec(),
        organisation: {
            let o = text(settings, "tls.selfSignedOrganization");
            if o.is_empty() {
                "iya-sts".to_string()
            } else {
                o
            }
        },
        rsa_bits: u32::try_from(bits)
            .ok()
            .filter(|b| *b >= 2048)
            .unwrap_or(2048),
        self_signed_years: i32::try_from(int(
            settings,
            "tls.selfSignedValidityYears",
        ))
        .ok()
        .filter(|y| *y > 0)
        .unwrap_or(2),
    }
}

/// `pki_revocation.js`'s `httpBase()` and the ldap half of
/// `distributionPoints()`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn distribution_points(settings: &Settings) -> DistributionPoints {
    let host = settings
        .value_of("tls.hostnames")
        .as_list()
        .first()
        .cloned()
        .unwrap_or_else(|| "localhost".to_string());
    let published = |set: &str, listener: &str| {
        let named = int(settings, set);
        if named > 0 {
            named
        } else {
            int(settings, listener)
        }
    };
    let base = text(settings, "pki.distributionBaseUrl");
    let http_base = if !base.is_empty() {
        base.trim_end_matches('/').to_string()
    } else if int(settings, "pki.httpPort") > 0 {
        format!(
            "http://{}:{}",
            host,
            published("pki.distributionPort", "pki.httpPort")
        )
    } else {
        format!(
            "{}://{}:{}",
            if settings.value_of("global.https").as_bool() {
                "https"
            } else {
                "http"
            },
            host,
            published("pki.distributionPort", "global.port")
        )
    };
    let ldap_host = {
        let set = text(settings, "pki.distributionLdapHost");
        if set.is_empty() {
            host.clone()
        } else {
            set
        }
    };
    DistributionPoints {
        http_base,
        ldap_base: format!(
            "ldap://{}:{}",
            ldap_host,
            published("pki.distributionLdapPort", "ldap.port")
        ),
        directory_base: sts_core::realm::base_dn_of_domain(
            settings.value_of("global.domain").as_str(),
        ),
    }
}

/// `certificateAlgorithmsWriteRule()`: a list that one listener cannot
/// present is refused at every door that writes it.
pub(crate) struct AlgorithmsRule;

impl WriteRule for AlgorithmsRule {
    fn problem(
        &self,
        key: &str,
        parsed: &SettingValue,
        _in_realm: bool,
    ) -> Option<(String, ErrorCode)> {
        if key != "tls.certificateAlgorithms" {
            return None;
        }
        let named = parsed.as_list();
        if named.iter().all(|one| one.trim().is_empty()) {
            return None;
        }
        let problem = sts_pki::listener::certificate_algorithms_problem(named)?;
        let said = format!("\"{key}\" cannot be served: {problem}.");
        Some((said, codes::STS_TLS_0103))
    }
}

/// The algorithms `tls.certificateAlgorithms` names, RSA first; an unknown
/// one is skipped with a warning, and none at all is RSA alone.
fn algorithms(settings: &Settings) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for a in settings.value_of("tls.certificateAlgorithms").as_list() {
        let a = a.trim().to_ascii_lowercase();
        if sts_pki::listener::is_certificate_algorithm(&a) {
            if !out.contains(&a) {
                out.push(a);
            }
        } else {
            tracing::warn!(
                "tls: tls.certificateAlgorithms names \"{}\", which no \
                 certificate is made with here; it is skipped.",
                a
            );
        }
    }
    if out.is_empty() {
        out.push("rsa".to_string());
    }
    out.sort_by_key(|a| !a.starts_with("rsa"));
    out
}

/// The listener material, as `tls_server.js` settles it before anything
/// binds.
#[tracing::instrument(level = "debug", skip_all)]
pub fn settle(
    settings: &Settings,
    authority: Option<&sts_pki::authority::Authority>,
    keys: Option<(&SharedMap<Json>, &str)>,
) -> Result<ListenerMaterial, MaterialProblem> {
    let identity = identity(settings);
    let cert_file = text(settings, "tls.certificateFile");
    let key_file = text(settings, "tls.keyFile");
    if !cert_file.is_empty() || !key_file.is_empty() {
        if cert_file.is_empty() || key_file.is_empty() {
            return Err(MaterialProblem {
                code: codes::STS_TLS_0002,
                message: format!(
                    "tls.certificateFile and tls.keyFile go together: {} is not set. Set both, or neither \
                     to keep the self-signed certificate this service issues at startup.",
                    if cert_file.is_empty() {
                        "tls.certificateFile"
                    } else {
                        "tls.keyFile"
                    }
                ),
            });
        }
        let read = |f: &str| std::fs::read_to_string(f);
        let (cert_text, key_text) = match (read(&cert_file), read(&key_file)) {
            (Ok(c), Ok(k)) => (c, k),
            (Err(e), _) | (_, Err(e)) => {
                return Err(MaterialProblem {
                    code: codes::STS_TLS_0003,
                    message: format!(
                        "tls: cannot read the certificate or key named by tls.certificateFile / \
                         tls.keyFile: {}",
                        e
                    ),
                })
            }
        };
        let one = supplied(&cert_file, &cert_text, &key_file, &key_text)
            .map_err(|p| MaterialProblem {
                code: p.code,
                message: format!("tls: {}", p.message),
            })?;
        if !settings
            .value_of("tls.certificateAlgorithms")
            .as_list()
            .is_empty()
            && algorithms(settings) != vec!["rsa".to_string()]
        {
            tracing::info!(
                "tls: tls.certificateAlgorithms is ignored while tls.certificateFile is set: it chooses among \
                 certificates this service issues."
            );
        }
        return Ok(ListenerMaterial {
            certificates: vec![one],
            branch: None,
            identity,
        });
    }
    let fail = |e: sts_pki::PkiError| MaterialProblem {
        code: codes::STS_TLS_0009,
        message: format!(
            "tls: the listener certificate could not be made: {}",
            e
        ),
    };
    let named = algorithms(settings);
    if let Some(clash) =
        sts_pki::listener::certificate_algorithms_problem(&named)
    {
        return Err(MaterialProblem {
            code: codes::STS_TLS_0103,
            message: format!(
                "tls.certificateAlgorithms (STS_TLS_CERT_ALGS) cannot be \
                 served: {clash}."
            ),
        });
    }
    let mut bootstraps = Vec::new();
    for a in named {
        bootstraps.push(bootstrap(&identity, &a).map_err(fail)?);
    }
    if !settings.value_of("pki.autoBuild").as_bool() {
        return Ok(ListenerMaterial {
            certificates: bootstraps,
            branch: None,
            identity,
        });
    }
    // THE STORED HIERARCHY (#444 phase 6): the Root and process branch the
    // authority holds — a 1.x install's, read from its keystore, or the one
    // it built at this start where there was none.
    if let Some(branch) = authority.and_then(ProcessBranch::from_authority) {
        let days = int(settings, "pki.leafLifetimeDays").max(1);
        let mut certificates = Vec::new();
        for b in &bootstraps {
            let boot = match keys {
                Some((map, node)) => {
                    settle_listener_key(map, node, b, &identity)
                }
                None => b.clone(),
            };
            let held = keys.and_then(|(map, node)| {
                held_certificate(
                    &map.get(&format!("{}@{}", boot.algorithm, node))?,
                    &boot,
                    &branch,
                    &identity,
                    authority?,
                )
            });
            if let Some(held) = held {
                certificates.push(held);
                continue;
            }
            let issued =
                branch.certify(&boot, &identity, days).map_err(fail)?;
            if let Some((map, node)) = keys {
                remember_listener_certificate(map, node, &issued, &identity);
            }
            certificates.push(issued);
        }
        if let Some(authority) = authority {
            register_presented(authority, &certificates);
        }
        tracing::info!(
            "tls: the listener certificate is a leaf of the process branch's TLS Issuing CA under the \
             service Root{}.",
            if authority.is_some_and(|a| a.persists()) {
                " this service keeps in its store"
            } else {
                " built for this run (development: key material is generated per start)"
            }
        );
        return Ok(ListenerMaterial {
            certificates,
            branch: Some(branch),
            identity,
        });
    }
    let options = BranchOptions {
        organisation: {
            let o = text(settings, "pki.organisation");
            if o.is_empty() {
                "iya-sts".to_string()
            } else {
                o
            }
        },
        key_algorithm: text(settings, "pki.keyAlgorithm"),
        root_years: i32::try_from(int(settings, "pki.rootLifetimeYears"))
            .unwrap_or(0),
        intermediate_years: i32::try_from(int(
            settings,
            "pki.intermediateLifetimeYears",
        ))
        .unwrap_or(0),
        issuing_years: i32::try_from(int(settings, "pki.issuingLifetimeYears"))
            .unwrap_or(0),
        points: distribution_points(settings),
    };
    let (branch, fell_back) = ProcessBranch::build(&options).map_err(fail)?;
    if fell_back {
        tracing::warn!(
            "{}pki: pki.keyAlgorithm names a composite ML-DSA key ({}), which the TLS listeners cannot load, so \
             the service Root and the process branch were built with the classical default instead.",
            tag(codes::STS_PKI_0273),
            options.key_algorithm
        );
    }
    let days = int(settings, "pki.leafLifetimeDays").max(1);
    let mut certificates = Vec::new();
    for b in &bootstraps {
        certificates.push(branch.certify(b, &identity, days).map_err(fail)?);
    }
    tracing::info!(
        "tls: the listener certificate is a leaf of the TLS Issuing CA under a service Root built for this \
         run (the stored hierarchy of a product install is read in phase 6)."
    );
    Ok(ListenerMaterial {
        certificates,
        branch: Some(branch),
        identity,
    })
}
