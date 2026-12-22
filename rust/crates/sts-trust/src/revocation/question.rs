// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! ONE QUESTION ABOUT ONE CHAIN: the walk up it (`walk()`), each foreign
//! link resolved (`resolveForeign()`), and the verdict (`verdictFor()`,
//! `localVerdictFor()`, `crlInHandVerdict()`).

use std::collections::HashSet;
use std::sync::{Arc, OnceLock};

use serde_json::Value as Json;
use sts_pki::authority::catalog::{PROCESS_SCOPE, SERVICE_SCOPE};
use sts_pki::status::names::Name;
use sts_pki::status::points::{
    self, distribution_points, no_rev_avail_conflicts, ocsp_responders,
};
use sts_pki::status::{serial_key, Held};
use url::Url;

use super::fetch::is_ip;
use super::policy::Policy;
use super::verdict::{
    combined_unknown, AuthorityName, Evidence, Found, Link, Status,
    UnknownLink, Verdict,
};
use super::{Revocation, MAX_DEPTH};
use crate::ports::OwnAuthorities;
use crate::Fault;

/// A chain as it was presented: DER, the leaf apart.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Presented {
    pub leaf: Vec<u8>,
    pub chain: Vec<Vec<u8>>,
    /// Whether it verified to an anchor; nothing is dialled for one that
    /// did not.
    pub verified: bool,
}

/// What is said of a link whose issuer nobody presented, instead of the
/// default.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Missing {
    pub kind: String,
    pub refusable: bool,
    pub why: String,
}

/// Answers for a link whose issuer is not at hand.
pub type IssuerMissing<'a> = &'a (dyn Fn(&Link) -> Missing + Send + Sync);

/// `verdictFor()`'s options.
#[derive(Clone, Default)]
pub struct Options<'a> {
    /// A stapled OCSP response about the leaf.
    pub stapled: Option<Vec<u8>>,
    /// `external: 'not-consulted'`: the registers only.
    pub registers_only: bool,
    /// Admit the hosts the verified chain names its revocation information
    /// at, for this question alone.
    pub admit_chain_hosts: bool,
    /// Hosts admitted by whoever asks (`withChainHosts()`).
    pub admitted: Option<Arc<HashSet<String>>>,
    pub issuer_missing: Option<IssuerMissing<'a>>,
}

/// One of this service's authorities, as its row holds it.
pub(super) struct Tier {
    pub scope: String,
    pub ca: String,
    pub tier: Json,
}

/// `heldAuthorities()`: every tier this service holds, unparsed.
// Hot path: asked of every certificate, and no span.
pub(super) fn authority_tiers(own: &dyn OwnAuthorities) -> Vec<Tier> {
    let mut out = Vec::new();
    for (scope, mut row) in own.rows() {
        let mut take = |ca: &str, tier: Json| {
            if !tier.is_null() {
                out.push(Tier {
                    scope: scope.clone(),
                    ca: ca.to_string(),
                    tier,
                });
            }
        };
        if scope == SERVICE_SCOPE {
            take("root", row["root"].take());
            continue;
        }
        take("intermediate", row["intermediate"].take());
        if let Json::Object(issuing) = row["issuing"].take() {
            for (use_case, tier) in issuing {
                take(&use_case, tier);
            }
        }
    }
    out
}

/// An authority with its certificate read.
struct Authority {
    scope: String,
    ca: String,
    cert: Arc<Held>,
}

/// A certificate whose lists are asked for, and what may sign them.
pub(super) struct Target {
    pub cert: Arc<Held>,
    pub issuer: Arc<Held>,
    pub offered: Arc<Vec<Arc<Held>>>,
    /// The fingerprints of every issuer above it.
    pub above: HashSet<String>,
    pub issuer_name: Name,
    pub issuer_key: String,
    pub serial: String,
    pub is_ca: bool,
    pub subject: String,
    pub stapled: Option<Vec<u8>>,
}

/// A link this service holds no authority for.
struct Foreign {
    cert: Arc<Held>,
    issuer: Option<Arc<Held>>,
}

/// The certificates a chain offered, shared by its links.
type Offered = Arc<Vec<Arc<Held>>>;

struct Walked {
    link: Link,
    foreign: Option<Foreign>,
}

/// The engine, for one question.
pub(super) struct Question<'a> {
    pub engine: &'a Revocation,
    pub admitted: Option<Arc<HashSet<String>>>,
    authorities: OnceLock<Vec<Authority>>,
}

fn blank_link(depth: usize, cert: &Held, source: &'static str) -> Link {
    Link {
        depth,
        subject: cert.subject.clone(),
        serial_hex: cert.serial_hex.clone(),
        issuer: None,
        authority: None,
        source,
        status: Status::Good,
        why: String::new(),
        evidence: Evidence::default(),
        unknown_kind: None,
        refusable: None,
        invalid: None,
        no_rev_avail: None,
        not_dialled: None,
        distribution_points: None,
        ocsp_order: None,
    }
}

fn authority_name(scope: &str, ca: &str) -> AuthorityName {
    let who = match scope {
        s if s == SERVICE_SCOPE => "service",
        s if s == PROCESS_SCOPE => "process",
        "" => "default",
        other => other,
    };
    AuthorityName {
        scope: scope.to_string(),
        ca: ca.to_string(),
        label: format!("{}/{}", who, ca),
    }
}

/// The one that signed it, among those at hand.
// Hot path: asked of every certificate, and no span.
pub(super) fn signer_of(cert: &Held, among: &[Arc<Held>]) -> Option<Arc<Held>> {
    among.iter().find(|one| cert.signed_by(one)).cloned()
}

/// `namesSource()`: whether a certificate names anywhere its revocation
/// could be asked. One that cannot be read is taken to.
// Hot path: asked of every certificate of a verdict.
pub fn names_source(der: &[u8]) -> bool {
    Held::from_der(der).is_none_or(|cert| held_names_source(&cert))
}

fn held_names_source(cert: &Held) -> bool {
    // An address refused is an address named: `other` counts too.
    let points = distribution_points(cert, &|_| Ok(()));
    let responders = ocsp_responders(cert);
    !(points.fetchable.is_empty()
        && points.other.is_empty()
        && responders.fetchable.is_empty()
        && responders.other.is_empty())
}

impl<'a> Question<'a> {
    // Hot path: asked of every certificate, and no span.
    pub(super) fn new(
        engine: &'a Revocation,
        admitted: Option<Arc<HashSet<String>>>,
    ) -> Question<'a> {
        Question {
            engine,
            admitted,
            authorities: OnceLock::new(),
        }
    }

    fn authorities(&self) -> &[Authority] {
        self.authorities.get_or_init(|| {
            authority_tiers(&*self.engine.paths.own)
                .into_iter()
                .filter_map(|one| {
                    let pem = one.tier["certificatePem"].as_str()?;
                    Some(Authority {
                        cert: self.engine.tier(pem)?,
                        scope: one.scope,
                        ca: one.ca,
                    })
                })
                .collect()
        })
    }

    /// `heldCertificates()`.
    // Hot path: asked of every certificate, and no span.
    pub(super) fn held_certificates(&self) -> Vec<Arc<Held>> {
        self.authorities().iter().map(|a| a.cert.clone()).collect()
    }

    /// `localIssuerOf()`: whether one of this service's authorities signed
    /// it.
    // Hot path: asked of every certificate, and no span.
    pub(super) fn locally_issued(&self, cert: &Held) -> bool {
        self.local_issuer(cert).is_some()
    }

    fn local_issuer(&self, cert: &Held) -> Option<&Authority> {
        self.authorities().iter().find(|a| cert.signed_by(&a.cert))
    }

    /// The register's word on a certificate one of our authorities signed.
    fn registered_link(&self, link: &mut Link, by: &Authority) {
        let entry =
            self.engine
                .paths
                .own
                .revoked(&by.scope, &by.ca, &link.serial_hex);
        link.issuer = Some(by.cert.subject.clone());
        link.authority = Some(authority_name(&by.scope, &by.ca));
        let text = |key: &str| {
            entry
                .as_ref()
                .and_then(|e| e[key].as_str())
                .unwrap_or("")
                .to_string()
        };
        let (reason, at) = (text("reason"), text("revokedAt"));
        if let Some(entry) = &entry {
            link.status = Status::Revoked;
            link.evidence.reason_code = entry["reasonCode"].as_i64();
            link.why = format!(
                "on the {} authority's own revocation list since {} ({})",
                by.ca, at, reason
            );
        } else {
            link.why = format!(
                "signed by this service's {} authority, whose list does not name it",
                by.ca
            );
        }
        link.evidence.reason = Some(reason);
        link.evidence.revoked_at = Some(at);
    }

    /// `walk()`: up the chain, the registers asked on the way. `None` for a
    /// leaf that cannot be read.
    fn walk(&self, input: &Presented) -> Option<(Vec<Walked>, Offered)> {
        let offered: Offered = Arc::new(
            input
                .chain
                .iter()
                .filter_map(|der| Held::from_der(der))
                .collect(),
        );
        let mut links = Vec::new();
        let mut current = Some(Held::from_der(&input.leaf)?);
        for depth in 0..MAX_DEPTH {
            let Some(cert) = current.take() else {
                break;
            };
            if cert.self_signed() {
                let mut link = blank_link(depth, &cert, "anchor");
                link.why = if depth == 0 {
                    "self-signed: there is no issuer to revoke it"
                } else {
                    "a trust anchor, which no list can revoke"
                }
                .to_string();
                links.push(Walked {
                    link,
                    foreign: None,
                });
                break;
            }
            if let Some(by) = self.local_issuer(&cert) {
                let mut link = blank_link(depth, &cert, "register");
                self.registered_link(&mut link, by);
                links.push(Walked {
                    link,
                    foreign: None,
                });
                current = Some(by.cert.clone());
                continue;
            }
            let issuer = signer_of(&cert, &offered);
            let mut link = blank_link(depth, &cert, "crl");
            link.status = Status::Unknown;
            link.issuer = Some(cert.issuer.clone());
            link.why = if issuer.is_some() {
                "signed by an authority this service does not hold"
            } else {
                "its issuer is neither held here nor in the chain that was \
                 presented, so nothing can verify a list about it"
            }
            .to_string();
            current.clone_from(&issuer);
            links.push(Walked {
                link,
                foreign: Some(Foreign { cert, issuer }),
            });
        }
        Some((links, offered))
    }

    /// `targetOf()`: `None` where the certificate or its issuer cannot be
    /// read closely enough.
    // Hot path: asked of every certificate, and no span.
    pub(super) fn target(
        &self,
        cert: &Arc<Held>,
        issuer: &Arc<Held>,
        offered: &Offered,
    ) -> Option<Target> {
        issuer.parts.as_ref()?;
        let parts = cert.parts.as_ref()?;
        let issuer_name = cert.issuer_name()?;
        let mut above = HashSet::new();
        let mut current = Some(issuer.clone());
        for _ in 0..MAX_DEPTH {
            let Some(at) = current.take() else {
                break;
            };
            if !above.insert(at.fingerprint256.clone()) || at.self_signed() {
                break;
            }
            current = signer_of(&at, offered);
        }
        Some(Target {
            issuer: issuer.clone(),
            offered: offered.clone(),
            above,
            issuer_key: issuer_name.key(),
            issuer_name,
            serial: serial_key(&parts.serial),
            is_ca: cert.is_ca(),
            subject: cert.subject.clone(),
            stapled: None,
            cert: cert.clone(),
        })
    }

    /// `resolveForeign()`: what the issuer of a certificate this service
    /// holds no authority for says about it.
    async fn resolve(
        &self,
        link: &mut Link,
        at: &Foreign,
        offered: &Offered,
        verified: bool,
        options: &Options<'_>,
    ) -> Result<(), Fault> {
        let e = self.engine;
        let Some(issuer) = &at.issuer else {
            if e.rules.in_force(None).in_force && !held_names_source(&at.cert) {
                link.unsettled(
                    "no-distribution-point",
                    e.policy().require_distribution_point,
                    "it names no CRL distribution point and no OCSP \
                     responder, so there is no check to perform",
                );
                return Ok(());
            }
            let why = link.why.clone();
            link.unsettled("issuer-not-presented", true, why);
            if let Some(said) = options.issuer_missing.map(|ask| ask(link)) {
                link.unsettled(&said.kind, said.refusable, said.why);
            }
            return Ok(());
        };
        if !verified {
            link.unsettled(
                "unverified-chain",
                false,
                "signed by an authority this service does not hold, in a \
                 chain that did not verify — so no URL it names was dialled",
            );
            return Ok(());
        }
        if let Some(conflicts) = no_rev_avail_conflicts(&at.cert) {
            if !conflicts.is_empty() {
                link.unsettled(
                    "norevavail-invalid",
                    true,
                    format!(
                        "it carries RFC 9608 noRevAvail beside {}, which section 3 says makes it INVALID — its issuer both disclaims revocation information and says where to find it",
                        conflicts.join(", ")
                    ),
                );
                link.invalid = Some(true);
                return Ok(());
            }
            link.status = Status::Good;
            link.evidence.answered_by = Some("norevavail");
            link.no_rev_avail = Some(true);
            link.why = "it carries RFC 9608 noRevAvail: its issuer declares \
                        that no revocation information will ever be \
                        published for it, and section 4 skips the check"
                .to_string();
            return Ok(());
        }
        let Some(mut target) = self.target(&at.cert, issuer, offered) else {
            link.unsettled(
                "unreadable",
                true,
                "the certificate or its issuer could not be read closely \
                 enough to build an OCSP request or decide a CRL's scope",
            );
            return Ok(());
        };
        if link.depth == 0 {
            target.stapled.clone_from(&options.stapled);
        }
        self.ask_routes(link, &target).await
    }

    async fn ask_routes(
        &self,
        link: &mut Link,
        target: &Target,
    ) -> Result<(), Fault> {
        let e = self.engine;
        let dial = |uri: &str| self.dialability(uri);
        let named = distribution_points(&target.cert, &dial);
        link.distribution_points =
            Some([named.fetchable, named.other].concat());
        let order = e.ocsp_order();
        link.ocsp_order = Some(order.clone());
        let routes: &[bool] = match order.as_str() {
            "first" => &[true, false],
            "after-crl" => &[false, true],
            _ => &[false],
        };
        let mut results: Vec<Found> = Vec::new();
        let doubted =
            |all: &[Found]| all.iter().any(|r| r.kind == "responder-unknown");
        for &ocsp in routes {
            let result = if ocsp {
                self.ocsp_route(target).await?
            } else {
                self.crl_route(target, None, 0).await?
            };
            // A responder that says it does not know the certificate is not
            // overruled by a list that merely does not name it.
            if result.status == Status::Revoked
                || (result.status == Status::Good && !doubted(&results))
            {
                results.retain(|r| !r.none);
                link.answer(result, &results);
                return Ok(());
            }
            results.push(result);
        }
        if order == "off" {
            let named = ocsp_responders(&target.cert);
            let undialled: Vec<String> = named
                .fetchable
                .iter()
                .chain(&named.other)
                .map(|one| format!("{} (pki.revocationOcsp is off)", one))
                .collect();
            if !undialled.is_empty() {
                e.warn_not_dialled(&link.subject, &undialled);
                results.push(Found {
                    not_dialled: undialled.clone(),
                    ..Found::unknown(
                        "not-dialled",
                        format!(
                            "the OCSP responder it names is not asked ({})",
                            undialled.join(", ")
                        ),
                    )
                });
            }
        }
        match results.iter().position(|r| r.kind == "responder-unknown") {
            Some(i) => {
                let signed = results.remove(i);
                results.retain(|r| !r.none);
                link.answer(signed, &results);
            }
            None => link.answer(combined_unknown(&results, &e.policy()), &[]),
        }
        Ok(())
    }
}

/// An answer about a certificate that cannot be read at all: never `good`,
/// since nothing was looked up, and refused in product, where a check that
/// cannot be made has failed.
// Hot path: a constructor.
pub(super) fn unreadable(policy: &Policy) -> Verdict {
    let mut out = Verdict::unasked(Status::Unknown, true);
    out.unknown.push(UnknownLink {
        depth: 0,
        subject: None,
        kind: "unreadable".to_string(),
        refusable: false,
        why: "the certificate could not be read, so there is nothing to look \
              up"
        .to_string(),
        invalid: policy.refuses_unreadable.then_some(true),
        not_dialled: None,
    });
    out.decide(policy)
}

impl Revocation {
    /// `verdictFor()`: the whole chain, its foreign links resolved over the
    /// network where it verified.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn verdict_for(
        &self,
        input: &Presented,
        options: &Options<'_>,
    ) -> Result<Verdict, Fault> {
        let policy = self.policy();
        if policy.effective == "off" {
            return Ok(
                Verdict::unasked(Status::Unchecked, false).decide(&policy)
            );
        }
        let admitted = options.admitted.clone().or_else(|| {
            (options.admit_chain_hosts && input.verified)
                .then(|| Arc::new(self.chain_hosts(input)))
        });
        let question = Question::new(self, admitted);
        let Some((mut walked, offered)) = question.walk(input) else {
            return Ok(unreadable(&policy));
        };
        let revoked = walked.iter().any(|w| w.link.status == Status::Revoked);
        for one in &mut walked {
            let Some(foreign) = &one.foreign else {
                continue;
            };
            if revoked || options.registers_only {
                let why = one.link.why.clone();
                let kind = if revoked {
                    "not-needed"
                } else {
                    "not-consulted"
                };
                one.link.unsettled(kind, false, why);
                continue;
            }
            question
                .resolve(
                    &mut one.link,
                    foreign,
                    &offered,
                    input.verified,
                    options,
                )
                .await?;
        }
        let links = walked.into_iter().map(|w| w.link).collect();
        Ok(Verdict::summarise(links).decide(&policy))
    }

    /// `localVerdictFor()`: this service's registers alone, for a caller
    /// that cannot wait. Never refuses what it did not ask.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn local_verdict_for(&self, input: &Presented) -> Verdict {
        let policy = self.policy();
        if policy.effective == "off" {
            return Verdict::unasked(Status::Unchecked, false).decide(&policy);
        }
        let question = Question::new(self, None);
        let Some((walked, _)) = question.walk(input) else {
            return unreadable(&policy);
        };
        let mut links: Vec<Link> =
            walked.into_iter().map(|one| one.link).collect();
        for one in links.iter_mut().filter(|l| l.source == "crl") {
            one.unsettled(
                "not-consulted",
                false,
                "signed by an authority this service does not hold; this \
                 door consults the register only",
            );
        }
        Verdict::summarise(links).decide(&policy)
    }

    /// `walk()`'s links: who signed each certificate, told apart as this
    /// service's own register and everybody else, whatever the revocation
    /// policy is. Empty for a leaf that cannot be read.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn issuers_of(&self, input: &Presented) -> Vec<Link> {
        Question::new(self, None)
            .walk(input)
            .map(|(walked, _)| walked.into_iter().map(|w| w.link).collect())
            .unwrap_or_default()
    }

    /// `pathNamesSource()`: whether any certificate of the chain another
    /// authority issued says where to ask.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn path_names_source(&self, input: &Presented) -> bool {
        Question::new(self, None).walk(input).is_none_or(|(w, _)| {
            w.iter()
                .filter_map(|one| one.foreign.as_ref())
                .any(|f| held_names_source(&f.cert))
        })
    }

    /// `heldCertificates()`: this service's own authorities.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn held_certificates(&self) -> Vec<Arc<Held>> {
        Question::new(self, None).held_certificates()
    }

    /// `chainRevocationHosts()`: the host NAMES a chain publishes its
    /// revocation information at, over http or https.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn chain_hosts(&self, input: &Presented) -> HashSet<String> {
        std::iter::once(&input.leaf)
            .chain(&input.chain)
            .filter_map(|der| Held::from_der(der))
            .flat_map(|cert| {
                let mut urls =
                    distribution_points(&cert, &|_| Ok(())).fetchable;
                urls.extend(ocsp_responders(&cert).fetchable);
                urls
            })
            .filter(|url| points::is_http(url))
            .filter_map(|url| {
                let host = Url::parse(&url).ok()?.host_str()?.to_lowercase();
                Some(host.strip_suffix('.').unwrap_or(&host).to_string())
            })
            .filter(|host| !host.is_empty() && !is_ip(host))
            .collect()
    }

    /// `crlInHandVerdict()`: the CRL route over lists already in hand, for
    /// the conformance suites that supply them.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn crl_in_hand(
        &self,
        certificate: &[u8],
        issuer: &[u8],
        others: &[Vec<u8>],
        lists: &[Vec<u8>],
    ) -> Result<(Status, String), Fault> {
        let question = Question::new(self, None);
        let offered: Offered = Arc::new(
            others
                .iter()
                .filter_map(|der| Held::from_der(der))
                .collect(),
        );
        let target = Held::from_der(certificate)
            .zip(Held::from_der(issuer))
            .and_then(|(c, i)| question.target(&c, &i, &offered));
        let Some(target) = target else {
            return Ok((
                Status::Unknown,
                "the certificate or its issuer could not be read".to_string(),
            ));
        };
        let found = question.crl_route(&target, Some(lists), 0).await?;
        Ok((found.status, found.why))
    }
}
