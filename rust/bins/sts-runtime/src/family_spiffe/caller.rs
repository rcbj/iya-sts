// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHO IS CALLING, AND WHAT THEY MAY DO (`spiffe/spiffe_auth.ts`): the
//! X509-SVID of a mutual TLS caller verified, the caller classified as
//! local, admin, agent or downstream, and a SPIRE Server API method held to
//! SPIRE's own table.
//!
//! [`Spiffe::verify_certificate`] parses and verifies, so its caller runs
//! it on a crypto thread. Everything else here reads what is held.

use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_pki::fields::{
    certificate_facts, certificate_field_problems, EkuRule, FieldOptions,
};
use sts_pki::path::build::{verify_issued_directly, PathOptions};
use sts_pki::path::rules::RuleOptions;
use sts_pki::x509::keys::pem_to_der;
use sts_pki::x509::read::Certificate;
use sts_spiffe::id::SpiffeId;
use sts_spiffe::registry::Selector;

use super::peer::{Boundary, Observed};
use super::ports::ambient;
use super::Spiffe;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Surface {
    Workload,
    Server,
    Broker,
}

impl Surface {
    // A hot path, a name: no span.
    pub fn name(self) -> &'static str {
        match self {
            Surface::Workload => "workload",
            Surface::Server => "server",
            Surface::Broker => "broker",
        }
    }
    // A hot path, a name: no span.
    pub fn protocol(self) -> &'static str {
        match self {
            Surface::Workload => "SPIFFE Workload API",
            Surface::Server => "SPIRE Server API",
            Surface::Broker => "SPIFFE Broker API",
        }
    }
}

/// What a listener knows of a connection.
#[derive(Debug)]
pub struct Connected {
    pub unix: bool,
    /// `ip:port`, or the tag of an observed Unix peer.
    pub peer: String,
    /// The client certificate the handshake presented, not yet believed.
    pub certificate: Option<Vec<u8>>,
    pub observed: Option<Arc<Observed>>,
}

/// SPIRE's four kinds of caller.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Entities {
    pub local: bool,
    pub admin: bool,
    pub agent: bool,
    pub downstream: bool,
}

impl Entities {
    // `ENTITY_ORDER`.
    fn names(self) -> Vec<&'static str> {
        [
            ("local", self.local),
            ("admin", self.admin),
            ("agent", self.agent),
            ("downstream", self.downstream),
        ]
        .into_iter()
        .filter_map(|(name, held)| held.then_some(name))
        .collect()
    }
    fn meets(self, row: Entities) -> bool {
        (self.local && row.local)
            || (self.admin && row.admin)
            || (self.agent && row.agent)
            || (self.downstream && row.downstream)
    }
}

/// Why something presented was not accepted.
#[derive(Clone, Debug)]
pub struct Refusal {
    pub code: ErrorCode,
    pub why: String,
}

fn refused(code: ErrorCode, why: impl Into<String>) -> Refusal {
    Refusal {
        code,
        why: why.into(),
    }
}

#[derive(Clone, Debug, Default)]
pub struct Caller {
    pub unix: bool,
    pub peer: String,
    /// Empty until a certificate has been verified.
    pub spiffe_id: String,
    pub authenticated: bool,
    pub claimed: String,
    pub entities: Entities,
    /// The presented certificate's SHA-256, whether or not it was accepted.
    pub fingerprint: Option<String>,
    pub refusal: Option<Refusal>,
    pub local_refusal: Option<Refusal>,
    pub selectors: Vec<Selector>,
    pub brokered: bool,
    pub broker_id: String,
    pub broker_types: Vec<String>,
}

impl Caller {
    /// `describeCaller()`.
    // A hot path, one line of text: no span.
    pub fn describe(&self) -> String {
        let who = if self.authenticated {
            self.spiffe_id.clone()
        } else if !self.claimed.is_empty() {
            format!("an unverified {}", self.claimed)
        } else {
            "an anonymous caller".to_string()
        };
        let over = if self.unix { "the Unix socket" } else { "TCP" };
        let held = self.entities.names();
        let held = if held.is_empty() {
            "no entity".to_string()
        } else {
            held.join(", ")
        };
        format!("{who} over {over} ({held})")
    }
}

enum Row {
    Any,
    Of(Entities),
}

/// SPIRE's `policy_data.json`, row for row (`POLICY`).
// A hot path, every Server API call: no span.
fn policy(method: &str) -> Option<Row> {
    let none = Entities::default();
    let admin = Entities {
        admin: true,
        local: true,
        ..none
    };
    let agent = Entities {
        agent: true,
        ..none
    };
    let downstream = Entities {
        downstream: true,
        ..none
    };
    Some(match method {
        "Entry.CountEntries"
        | "Entry.ListEntries"
        | "Entry.GetEntry"
        | "Entry.BatchCreateEntry"
        | "Entry.BatchUpdateEntry"
        | "Entry.BatchDeleteEntry"
        | "Agent.CountAgents"
        | "Agent.ListAgents"
        | "Agent.GetAgent"
        | "Agent.DeleteAgent"
        | "Agent.BanAgent"
        | "Agent.CreateJoinToken"
        | "Bundle.CountBundles"
        | "Bundle.AppendBundle"
        | "Bundle.ListFederatedBundles"
        | "Bundle.BatchCreateFederatedBundle"
        | "Bundle.BatchUpdateFederatedBundle"
        | "Bundle.BatchSetFederatedBundle"
        | "Bundle.BatchDeleteFederatedBundle"
        | "SVID.MintX509SVID"
        | "SVID.MintJWTSVID"
        | "SVID.MintWITSVID"
        | "TrustDomain.ListFederationRelationships"
        | "TrustDomain.GetFederationRelationship"
        | "TrustDomain.BatchCreateFederationRelationship"
        | "TrustDomain.BatchUpdateFederationRelationship"
        | "TrustDomain.BatchDeleteFederationRelationship"
        | "TrustDomain.RefreshBundle" => Row::Of(admin),
        "Bundle.GetFederatedBundle" => Row::Of(Entities {
            agent: true,
            ..admin
        }),
        "Entry.GetAuthorizedEntries"
        | "Entry.SyncAuthorizedEntries"
        | "Agent.RenewAgent"
        | "Agent.PostStatus"
        | "SVID.BatchNewX509SVID"
        | "SVID.NewJWTSVID"
        | "SVID.BatchNewWITSVID" => Row::Of(agent),
        "Bundle.PublishJWTAuthority"
        | "Bundle.PublishWITAuthority"
        | "SVID.NewDownstreamX509CA" => Row::Of(downstream),
        "Agent.AttestAgent" | "Bundle.GetBundle" => Row::Any,
        "Debug.GetInfo" => Row::Of(Entities {
            local: true,
            ..none
        }),
        _ => return None,
    })
}

/// A refusal of the method itself, with the gRPC status it is answered.
#[derive(Clone, Debug)]
pub struct Denied {
    pub unauthenticated: bool,
    pub code: ErrorCode,
    pub message: String,
}

/// Whether the Workload API is answered over TCP in this realm.
pub struct Posture {
    pub refusal: Option<Refusal>,
    /// `POSTURE_STATES`, and why it is so.
    pub state: &'static str,
    pub why: String,
}

/// `spiffeIdFromCertificate()`.
fn id_of(uris: &[String]) -> Result<SpiffeId, Refusal> {
    match uris {
        [] => Err(refused(
            codes::STS_SPIFFE_0016,
            "The certificate carries no URI subjectAltName, so it is not an \
             X509-SVID. An SVID's identity is its URI SAN; nothing else on \
             a certificate names one.",
        )),
        [one] => SpiffeId::parse(one).map_err(|why| {
            refused(
                codes::STS_SPIFFE_0018,
                format!(
                    "The certificate's URI subjectAltName is not a valid \
                     SPIFFE ID: {why}"
                ),
            )
        }),
        many => Err(refused(
            codes::STS_SPIFFE_0017,
            format!(
                "The certificate carries {} URI subjectAltNames. An \
                 X509-SVID has exactly one — choosing between them would be \
                 deciding which identity you have.",
                many.len()
            ),
        )),
    }
}

/// `leafSvidProblem()`: the model's rules of a leaf X509-SVID.
fn leaf_problem(ca: bool, usages: &[&str]) -> Option<String> {
    let broken = sts_spiffe::model::svid_rules().iter().find(|rule| {
        if rule["fact"] == "ca" {
            return json!(ca) != rule["equals"];
        }
        if let Some(needed) = rule["includes"].as_str() {
            return !usages.contains(&needed);
        }
        rule["excludes"].as_array().is_some_and(|no| {
            no.iter()
                .filter_map(Json::as_str)
                .any(|one| usages.contains(&one))
        })
    })?;
    Some(broken["problem"].as_str().unwrap_or_default().to_string())
}

fn der_of(pem: &str) -> Option<Vec<u8>> {
    pem_to_der(pem)
        .inspect_err(|e| tracing::debug!("spiffe: an authority: {e}"))
        .ok()
}

struct AuthorityOf {
    trust_domain: String,
    der: Vec<u8>,
}

impl Spiffe {
    // A hot path, every call: no span.
    pub(crate) fn on(&self, key: &str) -> bool {
        self.settings.value_of(key).as_bool()
    }
    // A hot path, every call: no span.
    pub(crate) fn text(&self, key: &str) -> String {
        self.settings.value_of(key).as_str().to_string()
    }
    // A hot path, every call: no span.
    pub(crate) fn number(&self, key: &str) -> i64 {
        self.settings.value_of(key).as_int()
    }
    // A hot path, every call: no span.
    pub(crate) fn may(&self, predicate: &str) -> bool {
        self.mode.predicate(predicate).unwrap_or(false)
    }

    /// `procRoot()`.
    // A hot path, every connection to a socket: no span.
    pub(crate) fn proc_root(&self) -> String {
        match self.text("spiffe.workloadProcRoot") {
            root if root.is_empty() => "/proc".to_string(),
            root => root,
        }
    }

    /// `localTrust(call)`: whether a caller on the Server API's socket is
    /// this server's own operator.
    fn local_trust(&self, of: &Connected) -> Result<(), Option<Refusal>> {
        if !self.on("spiffe.trustLocalSocket") {
            return Err(None);
        }
        if self.may("trustsUnverifiedLocalSocket") {
            return Ok(());
        }
        const NOT: &str = "arrived on the Unix domain socket and is NOT \
                           trusted as local: this realm is in product mode, ";
        let no = |code, why: String| Err(Some(refused(code, why)));
        let facts = of.observed.as_deref();
        let uid = facts.filter(|f| f.error.is_empty()).and_then(|f| f.uid);
        let Some(uid) = uid else {
            let problem = match facts {
                Some(f) if !f.error.is_empty() => f.error.as_str(),
                Some(_) => "the kernel named no uid",
                None => {
                    "the connection was not accepted by a listener that \
                     reads the peer's credentials"
                }
            };
            return no(
                codes::STS_SPIFFE_0119,
                format!(
                    "{NOT}where the caller's kernel uid must be read and \
                     this one could not be ({problem})"
                ),
            );
        };
        let open = match facts.and_then(|f| f.local_socket.as_ref()) {
            Some(Boundary::Private) => None,
            Some(Boundary::Open(why)) => Some(why.as_str()),
            None => Some(
                "the socket's permissions were not checked when this \
                 connection was accepted",
            ),
        };
        if let Some(why) = open {
            return no(
                codes::STS_SPIFFE_0117,
                format!(
                    "{NOT}where the socket must be verified private, and {why}"
                ),
            );
        }
        let own = rustix::process::geteuid().as_raw();
        if uid != own {
            return no(
                codes::STS_SPIFFE_0118,
                format!(
                    "{NOT}and the caller runs as uid {uid}, not this \
                     service's uid {own}"
                ),
            );
        }
        Ok(())
    }

    /// `workloadTcpPosture()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn workload_tcp_posture(&self) -> Posture {
        let host = self.text("spiffe.grpcHost");
        let (state, refusal) = if self.number("spiffe.workloadPort") == 0 {
            let why = "the Workload API TCP port is turned off";
            let refusal = refused(codes::STS_SPIFFE_0120, why);
            ("off (spiffe.workloadPort is 0)", Some(refusal))
        } else if self.may("servesUnattestedWorkloadTcp") {
            ("served (development, not attested)", None)
        } else if !self.on("spiffe.workloadTcpSourceAuthenticated") {
            let state =
                "not served (product, source not declared authenticated)";
            let refusal = refused(
                codes::STS_SPIFFE_0120,
                "this realm is in product mode, where the Workload API is \
                 not served over TCP unless \
                 spiffe.workloadTcpSourceAuthenticated declares that the \
                 network authenticates source addresses — the SPIFFE \
                 Workload Endpoint specification, section 3, allows TCP on \
                 no other condition. Use the Unix socket, or declare the \
                 network and name its address in spiffe.grpcHost",
            );
            (state, Some(refusal))
        } else if ["0.0.0.0", "::", "[::]", ""].contains(&host.as_str()) {
            let state = "not served (product, wildcard bind address)";
            let refusal = refused(
                codes::STS_SPIFFE_0121,
                format!(
                    "spiffe.workloadTcpSourceAuthenticated declares one \
                     network's source addresses authenticated, and \
                     spiffe.grpcHost is \"{host}\" — every interface on this \
                     host, including ones that declaration was never about. \
                     Product mode refuses it: set spiffe.grpcHost to the \
                     address on the network you vouch for"
                ),
            );
            (state, Some(refusal))
        } else {
            ("served (product, source declared authenticated)", None)
        };
        let why = match &refusal {
            Some(refusal) => refusal.why.clone(),
            None if self.may("servesUnattestedWorkloadTcp") => {
                "development mode serves the Workload API over TCP; a caller \
                 there is identified by its transport, the endpoint it \
                 reached and its source address, and nothing attests it"
                    .into()
            }
            None => format!(
                "spiffe.workloadTcpSourceAuthenticated declares that the \
                 network at {host} authenticates source addresses, so a TCP \
                 caller is identified by its peer: address, and a \
                 registration entry must select one (or another identifying \
                 selector) to answer it"
            ),
        };
        Posture {
            refusal,
            state,
            why,
        }
    }

    /// `authorityCertificates()`: this trust domain's authorities, and
    /// those of each foreign one the realm trusts.
    fn authorities_of(
        &self,
        realm: &str,
    ) -> Result<(String, Vec<AuthorityOf>), String> {
        let authority = self.authority()?;
        let own = authority.trust_domain(realm)?;
        let mut out = Vec::new();
        let state = authority.state(realm)?;
        for one in state["x509Authorities"].as_array().into_iter().flatten() {
            let pem = one["certificatePem"].as_str().unwrap_or_default();
            match der_of(pem) {
                Some(der) => out.push(AuthorityOf {
                    trust_domain: own.clone(),
                    der,
                }),
                None => tracing::error!(
                    "{}spiffe: one of this trust domain's own X.509 \
                     authorities would not parse and cannot verify anything",
                    tag(codes::STS_SPIFFE_0025)
                ),
            }
        }
        for (name, pem) in authority.federated_x509_authorities_pem(realm)? {
            if name == own || !authority.federation.trusts(realm, &name) {
                continue;
            }
            match der_of(&pem) {
                Some(der) => out.push(AuthorityOf {
                    trust_domain: name,
                    der,
                }),
                None => tracing::warn!(
                    "spiffe: an x5c entry in the {name} bundle would not \
                     parse and cannot verify anything"
                ),
            }
        }
        Ok((own, out))
    }

    // `CertificateTrust.applies('spiffe-svid')`.
    fn paranoid(&self) -> bool {
        let master = match self.text("pki.paranoid").as_str() {
            "on" => true,
            "off" => false,
            _ => self.may("enforcesParanoidPki"),
        };
        master && self.on("pki.paranoidSpiffeSvid")
    }

    /// `revocationStatus.localVerdictFor()`: this service's own register,
    /// asked about a leaf one of its authorities signed. `None` is "not
    /// revoked, or not this service's to say".
    fn revoked(&self, authority: &[u8], serial: &str) -> Option<Json> {
        let pki = &self.services.get()?.pki;
        let is = |tier: &Json| {
            tier["certificatePem"]
                .as_str()
                .and_then(der_of)
                .is_some_and(|der| der == authority)
        };
        for realm in self.lifecycle.registry().list() {
            let Some(row) = pki.raw_row_for(&realm.id) else {
                continue;
            };
            if is(&row["intermediate"]) {
                return pki.is_revoked(&realm.id, "intermediate", serial);
            }
            let issuing = row["issuing"].as_object();
            let held = issuing.into_iter().flatten().find(|(_, t)| is(t));
            if let Some((ca, _)) = held {
                return pki.is_revoked(&realm.id, ca, serial);
            }
        }
        if pki.service_root().is_some_and(|root| is(&root)) {
            let scope = sts_pki::authority::catalog::SERVICE_SCOPE;
            return pki.is_revoked(scope, "root", serial);
        }
        None
    }

    /// `verifyPresentedCertificate()`: the SPIFFE ID a certificate proves
    /// in the ambient realm, or the ID it claims and why it is not
    /// believed. CPU work: a crypto thread's.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn verify_certificate(
        &self,
        der: &[u8],
    ) -> Result<SpiffeId, (String, Refusal)> {
        let unread = |why: String| {
            let why =
                format!("The presented certificate would not parse: {why}");
            (String::new(), refused(codes::STS_SPIFFE_0019, why))
        };
        let parsed =
            Certificate::from_der(der).map_err(|e| unread(e.to_string()))?;
        let id = id_of(&sts_enroll::core::trust::san_uris(&parsed))
            .map_err(|why| (String::new(), why))?;
        let facts = certificate_facts(der).map_err(unread)?;
        self.verify_for(der, &facts, &id)
            .map(|()| id.clone())
            .map_err(|why| (id.id.clone(), why))
    }

    fn verify_for(
        &self,
        der: &[u8],
        facts: &sts_pki::fields::CertificateFacts,
        id: &SpiffeId,
    ) -> Result<(), Refusal> {
        if !self.mode.uses_broken_algorithms() {
            let chain = [der.to_vec()];
            let weak = sts_pki::listener::weak_hash_links(&chain);
            if let Some((_, _, hash)) = weak.first() {
                if !self.on("tls.acceptSha224ClientCertificates") {
                    return Err(refused(
                        codes::STS_SPIFFE_0160,
                        format!(
                            "The presented SVID is signed over {hash}, a \
                             224-bit hash, which this service does not rely \
                             on."
                        ),
                    ));
                }
                crate::listener::announce_admission(
                    &facts.fingerprint256.replace(':', "").to_lowercase(),
                    hash,
                    "the SPIFFE APIs",
                );
            }
        }
        let skew = self.number("spiffe.clockSkew");
        let now_ms = chrono::Utc::now().timestamp_millis();
        let now = now_ms.div_euclid(1000);
        if now + skew < facts.not_before.div_euclid(1000) {
            return Err(refused(
                codes::STS_SPIFFE_0020,
                format!(
                    "The presented SVID is not valid until {} and it is now \
                     {} here (allowing {skew}s of skew).",
                    facts.valid_from,
                    chrono::Utc::now()
                        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
                ),
            ));
        }
        if now - skew > facts.not_after.div_euclid(1000) {
            return Err(refused(
                codes::STS_SPIFFE_0021,
                format!(
                    "The presented SVID expired at {}. SVIDs here live for \
                     {}s — fetch a new one rather than reusing this.",
                    facts.valid_to,
                    self.number("spiffe.svidTtl")
                ),
            ));
        }
        let none = |why: String| {
            tracing::debug!("spiffe: no authority to verify with: {why}");
            refused(
                codes::STS_SPIFFE_0022,
                "This service holds no X.509 authority to verify an SVID \
                 against, which is a fault here rather than a problem with \
                 your certificate. See GET /spiffe.",
            )
        };
        let (own, authorities) =
            self.authorities_of(&ambient()).map_err(none)?;
        if authorities.is_empty() {
            return Err(none("none is held".into()));
        }
        let options = PathOptions {
            rules: RuleOptions::default(),
            now_ms,
            skew_ms: skew * 1000,
        };
        for one in &authorities {
            let anchors = [one.der.clone()];
            let (path, _) = verify_issued_directly(der, &anchors, &options);
            if !path.ok && path.check == "no-path" {
                continue;
            }
            return self.judge(der, facts, id, one, &own, path, &options);
        }
        Err(refused(
            codes::STS_SPIFFE_0024,
            format!(
                "No X.509 authority this service holds signed that \
                 certificate — neither this trust domain's ({own}) nor any \
                 federated one. It is a certificate from somewhere else, or \
                 from a previous run: the authorities here are generated at \
                 startup and do not survive a restart."
            ),
        ))
    }

    /// The certificate once an authority is known to have signed it.
    #[allow(clippy::too_many_arguments)]
    fn judge(
        &self,
        der: &[u8],
        facts: &sts_pki::fields::CertificateFacts,
        id: &SpiffeId,
        by: &AuthorityOf,
        own: &str,
        path: sts_pki::path::build::PathVerdict,
        options: &PathOptions,
    ) -> Result<(), Refusal> {
        let domain = &by.trust_domain;
        let revocation = self.text("pki.revocationCheck") != "off";
        let mut problem = (!path.ok).then_some(path.reason);
        if self.paranoid() {
            // `CertificateTrust.direct()` in force: the leaf's own fields
            // are named before the path that failed.
            let asked = FieldOptions {
                now_ms: Some(options.now_ms),
                skew_ms: options.skew_ms,
                key_usage: vec!["digitalSignature".into()],
                eku: Some(EkuRule {
                    oids: vec![
                        "1.3.6.1.5.5.7.3.2".into(),
                        "1.3.6.1.5.5.7.3.1".into(),
                    ],
                    required: true,
                }),
                ..FieldOptions::default()
            };
            let fields = match certificate_field_problems(der, &asked) {
                Ok(found) => found.into_iter().next().map(|p| p.why),
                Err(why) => Some(why),
            };
            problem = fields.or(problem);
            if problem.is_none() && domain == own && !revocation {
                problem = Some(
                    "revocation was not consulted (pki.revocationCheck is \
                     off)"
                        .into(),
                );
            }
        }
        if let Some(why) = problem {
            return Err(refused(
                codes::STS_SPIFFE_0144,
                format!(
                    "The presented SVID was signed by {domain}'s authority \
                     and its path is refused: {why}."
                ),
            ));
        }
        let usages = facts.key_usage.clone().unwrap_or_default();
        if let Some(why) = leaf_problem(facts.ca, &usages) {
            return Err(refused(
                codes::STS_SPIFFE_0144,
                format!(
                    "The presented certificate is not a leaf X509-SVID: \
                     {why} (X509-SVID section 4.3)."
                ),
            ));
        }
        if id.trust_domain != *domain {
            return Err(refused(
                codes::STS_SPIFFE_0023,
                format!(
                    "The certificate says it is {}, but the authority that \
                     signed it belongs to the trust domain {domain}. A \
                     bundle verifies identities in ITS OWN trust domain and \
                     nowhere else; accepting this would be exactly the \
                     cross-domain confusion federation exists to prevent.",
                    id.id
                ),
            ));
        }
        if !revocation {
            return Ok(());
        }
        let Some(row) = self.revoked(&by.der, &facts.serial_hex) else {
            return Ok(());
        };
        let policy = match self.text("pki.revocationCheck").as_str() {
            said @ ("hard-fail" | "soft-fail") => said.to_string(),
            _ if self.may("refusesUnknownRevocationStatus") => {
                "hard-fail".to_string()
            }
            _ => "soft-fail".to_string(),
        };
        let said = |key: &str, or: &str| match row[key].as_str() {
            Some(text) if !text.is_empty() => text.to_string(),
            _ => or.to_string(),
        };
        Err(refused(
            codes::STS_PKI_0118,
            format!(
                "The presented SVID was signed by {domain}'s authority and \
                 was REFUSED ON REVOCATION (pki.revocationCheck is \
                 {policy}): REVOKED: \"{}\" (serial {}) was revoked at {} \
                 for \"{}\", according to this service's own register.",
                facts.subject,
                facts.serial_hex,
                said("revokedAt", "an unstated time"),
                said("reason", "unspecified"),
            ),
        ))
    }

    /// `classify(id)`.
    fn classify(&self, id: &SpiffeId) -> Result<Entities, String> {
        let named = self.text("spiffe.adminIds");
        let mut out = Entities {
            admin: named
                .split(|c: char| c.is_whitespace() || c == ',')
                .any(|one| one == id.id),
            ..Entities::default()
        };
        let registry = self.registry();
        for entry in registry.entries_for_spiffe_id(&id.id)? {
            if !entry.expired {
                out.admin |= entry.admin;
                out.downstream |= entry.downstream;
            }
        }
        if id.is_agent() {
            out.agent = registry.agent(&id.id)?.is_some_and(|a| !a.banned);
        }
        Ok(out)
    }

    /// `callerOf(call, surface)`. It verifies a certificate, so it is a
    /// crypto thread's work where there is one.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn caller_of(&self, of: &Connected, on: Surface) -> Caller {
        let mut caller = Caller {
            unix: of.unix,
            peer: of.peer.clone(),
            ..Caller::default()
        };
        if of.unix && on != Surface::Server {
            caller.entities.local = self.on("spiffe.trustLocalSocket");
        } else if of.unix {
            match self.local_trust(of) {
                Ok(()) => caller.entities.local = true,
                Err(why) => caller.local_refusal = why,
            }
        }
        let Some(der) = &of.certificate else {
            return caller;
        };
        caller.fingerprint =
            Some(sts_pki::listener::fingerprint_colon_hex(der));
        match self.verify_certificate(der) {
            Err((claimed, why)) => {
                caller.claimed = claimed;
                caller.refusal = Some(why);
            }
            Ok(id) => {
                caller.spiffe_id = id.id.clone();
                caller.authenticated = true;
                match self.classify(&id) {
                    Ok(held) => {
                        caller.entities.admin |= held.admin;
                        caller.entities.agent |= held.agent;
                        caller.entities.downstream |= held.downstream;
                    }
                    // It is who it says it is, and may do nothing.
                    Err(why) => tracing::error!(
                        "{}spiffe: a caller could not be classified and \
                         holds no entity: {why}",
                        tag(codes::STS_SPIFFE_0015)
                    ),
                }
            }
        }
        caller
    }

    /// `authorize(caller, method)`.
    #[tracing::instrument(level = "debug", skip(self, caller))]
    pub(crate) fn authorize(
        &self,
        caller: &Caller,
        method: &str,
    ) -> Result<(), Denied> {
        if !self.mode.gates_spire_server_api() {
            return Ok(());
        }
        let row = match policy(method) {
            Some(Row::Any) => return Ok(()),
            Some(Row::Of(row)) => row,
            None => {
                tracing::error!(
                    "{}spiffe: {method} has no row in the policy table, so \
                     it is refused. That is a defect in this service.",
                    tag(codes::STS_SPIFFE_0013)
                );
                return Err(Denied {
                    unauthenticated: false,
                    code: codes::STS_SPIFFE_0013,
                    message: format!(
                        "{method} has no authorization rule in this \
                         service, so it is refused rather than allowed. \
                         That is a bug here rather than a problem with your \
                         call — please report it."
                    ),
                });
            }
        };
        if caller.entities.meets(row) {
            return Ok(());
        }
        let nothing = !caller.authenticated
            && caller.fingerprint.is_none()
            && !caller.entities.local;
        let mut message = format!(
            "{method} is allowed to: {}. This call came from {}.",
            row.names().join(", "),
            caller.describe()
        );
        if let Some(r) = &caller.refusal {
            message += " The certificate presented was not accepted: ";
            message += &r.why;
        }
        if let Some(r) = &caller.local_refusal {
            message += &format!(" The caller {}.", r.why);
        }
        message += " The rule is SPIRE's own — see GET /spiffe for the \
                    whole table.";
        let known = caller.refusal.as_ref().or(caller.local_refusal.as_ref());
        Err(Denied {
            unauthenticated: nothing,
            code: known.map_or(
                if nothing {
                    codes::STS_SPIFFE_0014
                } else {
                    codes::STS_SPIFFE_0015
                },
                |r| r.code,
            ),
            message,
        })
    }

    /// `sessionForCaller()`: a record that an SVID was accepted, one for
    /// each identity, and nothing that can be presented in its place.
    fn session_for(&self, id: &str) -> Option<String> {
        let digest = sts_crypto::jws_alg::Hash::Sha256
            .digest(format!("spire-server-api {id}").as_bytes());
        let key = sts_pki::der::hex(&digest);
        let detail = json!({
            "key": &key[..24], "cookie": false,
            "summary": format!(
                "{id} authenticated at the SPIRE Server API with an \
                 X509-SVID over mutual TLS; session created"
            ),
            "note": "An X509-SVID was presented over mutual TLS and \
                     accepted. This session is a RECORD that it was, not a \
                     thing that can be presented in its place: every call \
                     authenticates again.",
        });
        let mut detail = detail.as_object().cloned().unwrap_or_default();
        let made = self.shared.deps.sessions.start_session(
            &mut sts_authn::ports::Response::default(),
            id,
            &["swk".to_string()],
            "1",
            "SPIRE Server API",
            &mut detail,
            None,
        );
        if made.is_none() {
            tracing::error!(
                "{}spiffe: a session could not be recorded and the call is \
                 unaffected.",
                tag(codes::STS_SPIFFE_0006)
            );
        }
        made.and_then(|s| s["id"].as_str().map(str::to_string))
    }

    /// `policyRefusal()`: the realm's access policy, asked about a caller
    /// SPIRE's own table lets through. A blocking thread's work.
    #[tracing::instrument(level = "debug", skip(self, caller))]
    pub(crate) fn policy_refusal(
        &self,
        caller: &Caller,
        method: &str,
    ) -> Result<(), Denied> {
        if !caller.authenticated {
            return Ok(());
        }
        let session = self.session_for(&caller.spiffe_id);
        self.shared.door.refresh();
        let answer = self.shared.access.check(&json!({
            "resource": "spire-server-api", "action": "write",
            "subject": {
                "name": caller.spiffe_id, "authenticated": true,
                "sessionId": session,
            },
            "context": {
                "method": method,
                "transport": if caller.unix { "uds" } else { "tcp" },
            },
        }));
        if answer.allowed {
            return Ok(());
        }
        let why = answer.why.text();
        tracing::info!(
            "spiffe: the access policy refused {method} for {}. {why}",
            caller.describe()
        );
        Err(Denied {
            unauthenticated: false,
            code: codes::STS_SPIFFE_0005,
            message: format!(
                "The access policy refused this call. {why} This is a \
                 POLICY decision rather than SPIRE's own per-method rule, \
                 which allowed it. The document is on /admin/xacml and \
                 xacml.enforceAccess turns the layer off."
            ),
        })
    }

    /// `brokerOf(caller)`: the reference types an authorized broker may use.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn broker_of(
        &self,
        caller: &Caller,
    ) -> Result<Vec<String>, Denied> {
        if !caller.authenticated {
            let why = match &caller.refusal {
                Some(r) => format!(": {}", r.why),
                None => ", and none was presented".to_string(),
            };
            return Err(Denied {
                unauthenticated: true,
                code: codes::STS_SPIFFE_0133,
                message: format!(
                    "The SPIFFE Broker Endpoint requires mutual TLS with an \
                     X509-SVID (SPIFFE Broker Endpoint section 5){why}."
                ),
            });
        }
        sts_spiffe::brokers::parse(&self.text("spiffe.brokers"))
            .into_iter()
            .find(|b| b.problem.is_empty() && b.id == caller.spiffe_id)
            .map(|b| b.types)
            .ok_or_else(|| Denied {
                unauthenticated: false,
                code: codes::STS_SPIFFE_0134,
                message: format!(
                    "{} is not an authorized broker here (spiffe.brokers).",
                    caller.spiffe_id
                ),
            })
    }

    /// `workloadSelectors()`: what this service saw of a Workload API
    /// caller, and what it asserted where the mode takes its word.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn workload_selectors(
        &self,
        caller: &Caller,
        attested: &[Selector],
        asserted: &[String],
    ) -> Vec<Selector> {
        let of = |kind: &str, value: String| Selector {
            kind: kind.to_string(),
            value,
        };
        let mut out = Vec::new();
        if caller.unix {
            out.push(of("transport", "uds".into()));
            let at = self.text("spiffe.workloadSocket");
            if !at.is_empty() {
                out.push(of("endpoint", at));
            }
        } else {
            out.push(of("transport", "tcp".into()));
            let host = self.text("spiffe.grpcHost");
            let port = self.number("spiffe.workloadPort");
            out.push(of("endpoint", format!("{host}:{port}")));
            let from = match caller.peer.rsplit_once(':') {
                Some((ip, _)) => ip,
                None => caller.peer.as_str(),
            };
            if !from.is_empty() {
                out.push(of("peer", from.to_string()));
            }
        }
        out.extend(attested.iter().cloned());
        let believed = self
            .mode
            .value_in_force("spiffe.acceptAssertedSelectors")
            .as_bool();
        if !believed {
            return out;
        }
        let mut said = Vec::new();
        for text in asserted.iter().flat_map(|v| v.split(',')) {
            match Selector::parse(text) {
                Some(selector) => said.push(selector),
                None if text.trim().is_empty() => {}
                None => tracing::warn!(
                    "spiffe: a caller asserted the selector \"{}\", which is \
                     not `type:value` and was ignored.",
                    text.trim()
                ),
            }
        }
        if !said.is_empty() {
            let all: Vec<String> = said.iter().map(Selector::text).collect();
            tracing::info!(
                "spiffe: a Workload API caller asserted {} selector(s) — {}. \
                 NOTHING VERIFIED THEM; this is \
                 spiffe.acceptAssertedSelectors, which exists so that \
                 selector matching can be exercised at all.",
                said.len(),
                all.join(" ")
            );
        }
        out.extend(said);
        out
    }

    /// `recordCaller()`: an accepted certificate is an identity, recorded
    /// once per connection.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn record_caller(&self, caller: &Caller) {
        if !caller.authenticated {
            return;
        }
        let once = format!(
            "{}|{}",
            caller.fingerprint.as_deref().unwrap_or_default(),
            caller.peer
        );
        let cap = self.number("spiffe.maxRecordedConnections");
        let now = chrono::Utc::now().timestamp();
        let cap = usize::try_from(cap).unwrap_or(0);
        if self.stores.first_seen(&once, now, cap) {
            self.record_identity(
                &caller.spiffe_id,
                "X509-SVID (mTLS)",
                &caller.describe(),
            );
        }
    }

    /// `recordIdentity()`.
    #[tracing::instrument(level = "debug", skip(self, note))]
    pub(crate) fn record_identity(&self, id: &str, method: &str, note: &str) {
        self.records.record_authentication(
            &json!({
                "presented": id, "protocol": "SPIFFE", "method": method,
                "application": id, "note": note,
            }),
            None,
        );
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // tests

    use super::*;
    use sts_spiffe::surface;

    /// What the pages say a method asks for is what it asks for.
    #[test]
    fn the_policy_drawn_is_the_policy_applied() {
        let said = surface::authentication(&Default::default());
        let rows = said["policy"].as_array().unwrap();
        assert!(rows.len() > 30, "{}", rows.len());
        for row in rows {
            let names = match policy(row["method"].as_str().unwrap()) {
                None => panic!("no row for {row}"),
                Some(Row::Any) => vec!["any"],
                Some(Row::Of(who)) => who.names(),
            };
            assert_eq!(json!(names), row["allow"], "{row}");
        }
    }

    #[test]
    fn a_method_without_a_row_has_none_and_debug_is_local_alone() {
        assert!(policy("Entry.Nothing").is_none());
        let Some(Row::Of(row)) = policy("Debug.GetInfo") else {
            panic!("a row");
        };
        assert_eq!(row.names(), ["local"]);
        let admin = Entities {
            admin: true,
            ..Entities::default()
        };
        assert!(!admin.meets(row));
    }

    #[test]
    fn a_leaf_that_is_an_authority_is_no_svid() {
        assert!(leaf_problem(true, &["digitalSignature"]).is_some());
        assert!(leaf_problem(false, &["keyCertSign"]).is_some());
        assert!(leaf_problem(false, &["digitalSignature"]).is_none());
    }
}
