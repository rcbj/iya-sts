// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The CRL route (`crlRoute()` and what it stands on): the points a
//! certificate names, who may sign the list at each, whether the list
//! covers the certificate, its delta, and the signer's own status.
//!
//! These run once a foreign certificate, over many short steps; the span is
//! the verdict's.

use std::collections::HashSet;
use std::sync::Arc;

use serde::Serialize;
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_pki::foreign::iso_ms;
use sts_pki::path::accept;
use sts_pki::status::crl::{
    delta_problem, merged_entry, scope_problem, CrlDocument, CrlFacts, Entry,
    SignedList,
};
use sts_pki::status::held::certificates_of_document;
use sts_pki::status::names::{whole_name, Name};
use sts_pki::status::points::{
    ca_issuers, distribution_points, freshest_points, is_ldap, Point, Points,
};
use sts_pki::status::{
    Held, ALL_REASONS, KEY_USAGE_CRL_SIGN, REASON_CERTIFICATE_HOLD,
    REASON_REMOVE_FROM_CRL,
};

use super::fetch::{LdapWanted, Wanted};
use super::ldap_url::encoded;
use super::question::{signer_of, Question, Target};
use super::verdict::{said, Evidence, Found, Status};
use super::{Attempt, Fetched, Revocation, MAX_DEPTH};
use crate::checks::Ask;
use crate::material::Cert;
use crate::ports::BoxFuture;
use crate::Fault;

/// How many certificates that sign each other's lists are followed.
const CRL_SIGNER_DEPTH: usize = 3;
/// `keyUsage`'s keyCertSign bit.
const KEY_USAGE_CERT_SIGN: usize = 5;

const CRL_ATTRIBUTES: [&str; 3] = [
    "certificaterevocationlist",
    "authorityrevocationlist",
    "deltarevocationlist",
];

/// A list that was read and verified.
#[derive(Debug)]
pub(super) struct List {
    pub facts: CrlFacts,
    pub signer_fingerprint: String,
}

impl List {
    fn signed(&self) -> SignedList<'_> {
        SignedList {
            facts: &self.facts,
            signer_fingerprint: &self.signer_fingerprint,
        }
    }
}

/// The same, as the cache holds it.
#[derive(Debug)]
pub(super) struct ListEntry {
    pub list: List,
    pub url: String,
    pub fetched_at: String,
    pub expires_ms: i64,
}

/// A list a point led to.
#[derive(Clone)]
pub(super) struct GotList {
    entry: Arc<ListEntry>,
    from_cache: bool,
}

/// Which list is wanted.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Wants {
    Base,
    Delta,
}

/// `crlContextFor()`: who may have signed a point's list.
struct Signers {
    indirect: bool,
    certs: Vec<Arc<Held>>,
    expect: Name,
    /// Why nobody here may, said where the list turns up unsigned.
    local_why: String,
}

/// Why a list cannot be used, and what the log line says of it.
struct Unusable {
    signer: bool,
    ca_issuers: bool,
    why: String,
}

impl Unusable {
    fn list(why: impl Into<String>) -> Unusable {
        Unusable {
            signer: false,
            ca_issuers: false,
            why: why.into(),
        }
    }

    fn signer(why: impl Into<String>) -> Unusable {
        Unusable {
            signer: true,
            ..Unusable::list(why)
        }
    }
}

fn once_each(all: impl IntoIterator<Item = Arc<Held>>) -> Vec<Arc<Held>> {
    let mut seen = HashSet::new();
    all.into_iter()
        .filter(|one| seen.insert(one.fingerprint256.clone()))
        .collect()
}

fn subject_key(cert: &Held) -> Option<String> {
    cert.subject_name().map(|n| n.key())
}

/// node's `X509Certificate.ca`.
fn may_issue(cert: &Held) -> bool {
    cert.is_ca() && cert.key_usage_allows(KEY_USAGE_CERT_SIGN)
}

/// How a point's list was reached, for the evidence.
struct Applied<'a> {
    url: &'a str,
    got: &'a GotList,
    delta_url: Option<String>,
    indirect: bool,
}

impl Applied<'_> {
    fn evidence(&self) -> Evidence {
        Evidence {
            answered_by: Some("crl"),
            crl_url: said(self.url),
            crl_next_update: said(&self.got.entry.list.facts.next_update),
            crl_from_cache: Some(self.got.from_cache),
            delta_url: self.delta_url.clone(),
            indirect: Some(self.indirect),
            ..Evidence::default()
        }
    }

    fn how(&self) -> String {
        format!(
            "the CRL at {}{}, signed by {}",
            self.url,
            self.delta_url
                .as_ref()
                .map(|d| format!(" with its delta at {}", d))
                .unwrap_or_default(),
            if self.indirect {
                "the CRL issuer the certificate names"
            } else {
                "its issuer"
            }
        )
    }

    /// `crlRevokedResult()`.
    fn revoked(&self, entry: &Entry) -> Found {
        Found::known(
            Status::Revoked,
            Evidence {
                reason: said(&entry.reason),
                reason_code: Some(entry.reason_code),
                revoked_at: said(&entry.revoked_at),
                ..self.evidence()
            },
            format!(
                "{}, lists it as revoked since {} ({})",
                self.how(),
                entry.revoked_at,
                entry.reason
            ),
        )
    }

    fn good(&self) -> Found {
        let until = &self.got.entry.list.facts.next_update;
        Found::known(
            Status::Good,
            self.evidence(),
            format!(
                "{} and fresh until {}, does not list it",
                self.how(),
                if until.is_empty() {
                    "an unstated time"
                } else {
                    until
                }
            ),
        )
    }
}

impl Revocation {
    /// Whether the realm accepts the algorithm a list or a response is
    /// signed with (`pki.acceptedSignatureAlgorithms`, #1368). One it does
    /// not accept verifies nothing.
    // Hot path: asked of every certificate, and no span.
    pub(super) fn accepts(&self, signature_oid: &str) -> bool {
        let accepted = self.rules.accepted_algorithms();
        let cause = accept::accept_x509_cause(signature_oid, "", &accepted);
        if let Some(why) = &cause {
            tracing::warn!(
                "{}revocation: a signature is not accepted: {}",
                tag(accept::ACCEPT_CODE),
                why
            );
        }
        cause.is_none()
    }

    /// `crlSignerOf()`: whichever of them the signature verifies under.
    fn verifying(
        &self,
        document: &CrlDocument,
        signers: &[Arc<Held>],
    ) -> Option<Arc<Held>> {
        if signers.is_empty() || !self.accepts(document.signature_oid()) {
            return None;
        }
        signers
            .iter()
            .find(|one| {
                one.parts
                    .as_ref()
                    .is_some_and(|p| document.verifies_under(&p.spki))
            })
            .cloned()
    }

    /// `revocationSignerHeld()`: the signer under its own purpose.
    // Hot path: asked of every certificate, and no span.
    pub(super) fn signer_held(
        &self,
        cert: &Held,
        variant: &str,
        may_be_ca: bool,
    ) -> Result<(), String> {
        let held = self.checks.fields(
            "revocation-signer",
            &Cert::Der(cert.der.clone()),
            &Ask {
                variant: variant.to_string(),
                may_be_ca,
                ..Ask::default()
            },
        );
        if held.ok {
            Ok(())
        } else {
            Err(held.why)
        }
    }
}

/// `scopeProblem()` for a target.
fn out_of_scope(
    list: &List,
    target: &Target,
    point: &Point,
) -> Option<&'static str> {
    scope_problem(&list.facts, target.is_ca, point)
}

fn joined(problems: &[String]) -> String {
    problems.join("; ")
}

impl Question<'_> {
    /// `certificatesFrom()`: what a caIssuers address holds. Fetched
    /// certificates are candidates, never trusted for being there.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn certificates_from(
        &self,
        url: &str,
    ) -> Attempt<Vec<Arc<Held>>> {
        let e = self.engine;
        let key = format!("certificates|{}", url);
        let now = e.now();
        if let Some(hit) = e.issuers.live(&key, |c| c.expires_ms <= now) {
            return Ok(Ok(hit.certs));
        }
        if let Some(why) = e.failed_recently(&key, true) {
            return Ok(Err(why));
        }
        e.issuer_flights
            .once(&key, || async {
                // Somebody else's flight may have landed since.
                if let Some(hit) =
                    e.issuers.peek_live(&key, |c| c.expires_ms <= now)
                {
                    return Ok(Ok(hit.certs));
                }
                self.fetch_certificates(url, &key).await
            })
            .await
    }

    async fn fetch_certificates(
        &self,
        url: &str,
        key: &str,
    ) -> Attempt<Vec<Arc<Held>>> {
        let e = self.engine;
        let fetched = if is_ldap(url) {
            self.fetch_ldap(
                url,
                LdapWanted {
                    allowed: &["cacertificate"],
                    defaults: &["cACertificate;binary"],
                    what: "a CA certificate",
                },
            )
            .await?
        } else {
            self.fetch_bytes(
                url,
                Wanted {
                    accept: "application/pkix-cert, application/pkcs7-mime, \
                             */*",
                    body: None,
                    content_type: "",
                },
            )
            .await
            .map(|der| vec![der])
        };
        let certs = fetched.and_then(|documents| {
            let certs = certificates_of_document(&documents);
            if certs.is_empty() {
                Err("what it answered holds no certificate".to_string())
            } else {
                Ok(certs)
            }
        });
        match certs {
            Ok(certs) => {
                e.issuers.put(
                    key,
                    Fetched {
                        certs: certs.clone(),
                        expires_ms: e.now().saturating_add(e.crl_max_age_ms()),
                    },
                    e.cache_limit(),
                );
                Ok(Ok(certs))
            }
            Err(why) => {
                tracing::warn!(
                    "{}revocation: no certificate could be taken from the caIssuers address {}: {}.",
                    tag(codes::STS_PKI_0126),
                    url,
                    why
                );
                e.remember_failure(key, &why);
                Ok(Err(why))
            }
        }
    }

    /// Everything here that could have signed a list: what was presented,
    /// this service's own, and the CRL issuers configured.
    fn signer_pool(&self, target: &Target) -> Result<Vec<Arc<Held>>, Fault> {
        let mut pool: Vec<Arc<Held>> = target.offered.to_vec();
        pool.extend(self.held_certificates());
        pool.extend(self.engine.configured_crl_issuers()?);
        Ok(pool)
    }

    /// `crlSignerAuthorised()`: it may sign lists, is valid now, and
    /// chains to an authority the certificate's own path passes through. A
    /// name alone authorises nobody.
    fn authorised(
        &self,
        candidate: &Arc<Held>,
        target: &Target,
        pool: &[Arc<Held>],
    ) -> bool {
        let (now, skew) = (self.engine.now(), self.engine.skew_ms());
        if candidate.parts.is_none()
            || !candidate.key_usage_allows(KEY_USAGE_CRL_SIGN)
            || !candidate.valid_at(now, skew)
        {
            return false;
        }
        let mut current = Some(candidate.clone());
        for _ in 0..MAX_DEPTH {
            let Some(at) = current.take() else {
                return false;
            };
            if target.above.contains(&at.fingerprint256) {
                return true;
            }
            if at.self_signed() {
                return false;
            }
            current = pool
                .iter()
                .find(|one| {
                    may_issue(one)
                        && one.valid_at(now, skew)
                        && at.signed_by(one)
                })
                .cloned();
        }
        false
    }

    /// `crlContextFor()`.
    fn signers_for(
        &self,
        target: &Target,
        point: &Point,
    ) -> Result<Result<Signers, String>, Fault> {
        let pool = self.signer_pool(target)?;
        if !point.crl_issuer_named {
            // The issuer itself, and any other certificate of its name that
            // may sign for it: a CA's CRL key can be another key.
            let others = pool.iter().filter(|one| {
                one.fingerprint256 != target.issuer.fingerprint256
                    && subject_key(one).as_ref() == Some(&target.issuer_key)
                    && self.authorised(one, target, &pool)
            });
            return Ok(Ok(Signers {
                indirect: false,
                certs: once_each(
                    std::iter::once(&target.issuer).chain(others).cloned(),
                ),
                expect: target.issuer_name.clone(),
                local_why: String::new(),
            }));
        }
        let Some(wanted) = &point.crl_issuer else {
            tracing::warn!(
                "{}revocation: \"{}\" names a CRL issuer that is not a directory name.",
                tag(codes::STS_PKI_0125),
                target.subject
            );
            return Ok(Err("it names a CRL issuer that is not a directory \
                           name, which this service has no way to look for"
                .to_string()));
        };
        let pool = once_each(pool);
        let key = wanted.key();
        let named: Vec<&Arc<Held>> = pool
            .iter()
            .filter(|one| subject_key(one).as_ref() == Some(&key))
            .collect();
        let certs: Vec<Arc<Held>> = named
            .iter()
            .filter(|one| self.authorised(one, target, &pool))
            .map(|one| (*one).clone())
            .collect();
        let local_why = if !certs.is_empty() {
            String::new()
        } else if named.is_empty() {
            format!(
                "it names \"{}\" as its CRL issuer, and no certificate for that name is in the presented chain, among this service's authorities or in pki.revocationCrlIssuersFile",
                wanted.describe()
            )
        } else {
            format!(
                "the CRL issuer it names, \"{}\", has a certificate here only in forms that may not sign CRLs, are not valid now or do not chain to an authority its own path passes through",
                wanted.describe()
            )
        };
        Ok(Ok(Signers {
            indirect: true,
            certs,
            expect: wanted.clone(),
            local_why,
        }))
    }

    /// `crlSignerFromCaIssuers()`: the signer's certificate from where the
    /// list says it is. `Err` is why not, and whether an address was named.
    async fn signer_from_ca_issuers(
        &self,
        document: &CrlDocument,
        signers: &Signers,
        target: &Target,
    ) -> Result<Result<Arc<Held>, (bool, String)>, Fault> {
        let dial = |uri: &str| self.dialability(uri);
        let urls = ca_issuers(document.authority_info_access(), &dial);
        if urls.is_empty() {
            return Ok(Err((
                false,
                "the list names no caIssuers address to fetch its signer's \
                 certificate from"
                    .to_string(),
            )));
        }
        let wanted = signers.expect.key();
        let mut problems = Vec::new();
        for url in &urls {
            let certs = match self.certificates_from(url).await? {
                Ok(certs) => certs,
                Err(why) => {
                    problems.push(format!("{}: {}", url, why));
                    continue;
                }
            };
            let mut pool = self.signer_pool(target)?;
            pool.extend(certs.iter().cloned());
            let pool = once_each(pool);
            let named: Vec<&Arc<Held>> = certs
                .iter()
                .filter(|one| subject_key(one).as_ref() == Some(&wanted))
                .collect();
            let authorised: Vec<Arc<Held>> = named
                .iter()
                .filter(|one| self.authorised(one, target, &pool))
                .map(|one| (*one).clone())
                .collect();
            if authorised.is_empty() {
                let expect = signers.expect.describe();
                problems.push(if named.is_empty() {
                    format!(
                        "{}: none of the {} certificate(s) there is for \"{}\"",
                        url,
                        certs.len(),
                        expect
                    )
                } else {
                    format!(
                        "{}: the certificate there for \"{}\" may not sign CRLs, is not valid now or does not chain to an authority the presented path passes through",
                        url, expect
                    )
                });
                continue;
            }
            if let Some(found) = self.engine.verifying(document, &authorised) {
                return Ok(Ok(found));
            }
            problems.push(format!(
                "{}: the certificate there does not verify the list's signature",
                url
            ));
        }
        Ok(Err((
            true,
            format!(
                "no certificate fetched from its caIssuers address could sign it — {}",
                joined(&problems)
            ),
        )))
    }

    /// `readCrl()`: a list read, its signer found and held to its purpose.
    /// `target` is given where the signer may be fetched.
    async fn read_list(
        &self,
        document: &[u8],
        signers: &Signers,
        target: Option<&Target>,
    ) -> Result<Result<List, Unusable>, Fault> {
        let e = self.engine;
        let crl = match CrlDocument::parse(document) {
            Ok(crl) => crl,
            Err(why) => {
                return Ok(Err(Unusable::list(format!(
                    "what it answered is not a CRL: {}",
                    why
                ))))
            }
        };
        if crl.issuer.key() != signers.expect.key() {
            let by = crl.issuer.describe();
            return Ok(Err(Unusable::signer(if signers.indirect {
                format!(
                    "the list is issued by \"{}\", not by the CRL issuer the certificate names",
                    by
                )
            } else {
                format!(
                    "the list is issued by \"{}\", somebody other than the certificate's issuer — and the certificate names no separate CRL issuer who could have signed it",
                    by
                )
            })));
        }
        let mut signer = e.verifying(&crl, &signers.certs);
        let mut tried = None;
        if let (None, Some(target)) = (&signer, target) {
            match self.signer_from_ca_issuers(&crl, signers, target).await? {
                Ok(found) => signer = Some(found),
                Err(why) => tried = Some(why),
            }
        }
        let Some(signer) = signer else {
            let first = if signers.local_why.is_empty() {
                format!(
                    "its signature does not verify against the {}, so it says nothing about what that issuer revoked",
                    if signers.indirect {
                        "certificate of the CRL issuer the certificate names"
                    } else {
                        "issuer's certificate"
                    }
                )
            } else {
                signers.local_why.clone()
            };
            let (named, also) = tried
                .map_or((false, String::new()), |(named, why)| {
                    (named, format!("; and {}", why))
                });
            return Ok(Err(Unusable {
                ca_issuers: named,
                ..Unusable::signer(format!("{}{}", first, also))
            }));
        };
        if !signer.key_usage_allows(KEY_USAGE_CRL_SIGN) {
            return Ok(Err(Unusable::signer(
                "it was signed by a certificate whose keyUsage does not \
                 include cRLSign (RFC 5280 section 4.2.1.3)",
            )));
        }
        if let Err(why) = e.signer_held(&signer, "crl", true) {
            return Ok(Err(Unusable::signer(format!(
                "its signer is refused: {}",
                why
            ))));
        }
        let dial = |uri: &str| self.dialability(uri);
        Ok(crl
            .facts(e.now(), e.skew_ms(), &dial)
            .map(|facts| List {
                facts,
                signer_fingerprint: signer.fingerprint256.clone(),
            })
            .map_err(Unusable::list))
    }

    /// `listFrom()`: the list at an address, from the cache where it was
    /// verified under the same signers for a path of the same issuers.
    async fn list_from(
        &self,
        url: &str,
        signers: &Signers,
        target: &Target,
        wants: Wants,
    ) -> Attempt<GotList> {
        let e = self.engine;
        let by: Vec<&str> = signers
            .certs
            .iter()
            .map(|one| one.fingerprint256.as_str())
            .collect();
        let mut above: Vec<&str> =
            target.above.iter().map(String::as_str).collect();
        above.sort_unstable();
        let key = format!("{}|{}|{}", url, by.join(","), above.join(","));
        let now = e.now();
        let cached = |entry| GotList {
            entry,
            from_cache: true,
        };
        if let Some(hit) = e.lists.live(&key, |l| l.expires_ms <= now) {
            return Ok(Ok(cached(hit)));
        }
        if let Some(why) = e.failed_recently(&key, true) {
            return Ok(Err(why));
        }
        e.list_flights
            .once(&key, || async {
                if let Some(hit) =
                    e.lists.peek_live(&key, |l| l.expires_ms <= now)
                {
                    return Ok(Ok(cached(hit)));
                }
                self.fetch_list(url, &key, signers, target, wants).await
            })
            .await
    }

    /// `fetchCrlDocument()`.
    async fn list_document(
        &self,
        url: &str,
        is_ca: bool,
        wants: Wants,
    ) -> Attempt<Vec<u8>> {
        if !is_ldap(url) {
            return Ok(self
                .fetch_bytes(
                    url,
                    Wanted {
                        accept: "application/pkix-crl, \
                                 application/octet-stream, */*",
                        body: None,
                        content_type: "",
                    },
                )
                .await);
        }
        let defaults: &[&str] = match (wants, is_ca) {
            (Wants::Delta, _) => &[
                "deltaRevocationList;binary",
                "certificateRevocationList;binary",
            ],
            (Wants::Base, true) => &[
                "authorityRevocationList;binary",
                "certificateRevocationList;binary",
            ],
            (Wants::Base, false) => &["certificateRevocationList;binary"],
        };
        let got = self
            .fetch_ldap(
                url,
                LdapWanted {
                    allowed: &CRL_ATTRIBUTES,
                    defaults,
                    what: "a revocation list",
                },
            )
            .await?;
        Ok(got.map(|values| values.into_iter().next().unwrap_or_default()))
    }

    async fn fetch_list(
        &self,
        url: &str,
        key: &str,
        signers: &Signers,
        target: &Target,
        wants: Wants,
    ) -> Attempt<GotList> {
        let e = self.engine;
        let document =
            match self.list_document(url, target.is_ca, wants).await? {
                Ok(document) => document,
                Err(why) => {
                    tracing::warn!(
                        "{}revocation: the CRL at {} could not be fetched: {}.",
                        tag(codes::STS_PKI_0120),
                        url,
                        why
                    );
                    e.remember_failure(key, &why);
                    return Ok(Err(why));
                }
            };
        let list =
            match self.read_list(&document, signers, Some(target)).await? {
                Ok(list) => list,
                Err(problem) => {
                    let (code, what) = if wants == Wants::Delta {
                        (codes::STS_PKI_0124, "the delta CRL")
                    } else if problem.ca_issuers {
                        (codes::STS_PKI_0126, "the CRL")
                    } else if signers.indirect && problem.signer {
                        (codes::STS_PKI_0125, "the indirect CRL")
                    } else {
                        (codes::STS_PKI_0121, "the CRL")
                    };
                    tracing::warn!(
                        "{}revocation: {} at {} cannot be used: {}.",
                        tag(code),
                        what,
                        url,
                        problem.why
                    );
                    e.remember_failure(key, &problem.why);
                    return Ok(Err(problem.why));
                }
            };
        let now = e.now();
        let ceiling = now.saturating_add(e.crl_max_age_ms());
        let expires_ms = list
            .facts
            .next_update_ms
            .map_or(ceiling, |n| n.min(ceiling));
        tracing::info!(
            "revocation: fetched and verified the {}CRL at {} ({} entry(ies), nextUpdate {}).",
            if list.facts.is_delta() { "delta " } else { "" },
            url,
            list.facts.entries.len(),
            said(&list.facts.next_update)
                .unwrap_or_else(|| "absent".to_string())
        );
        let entry = Arc::new(ListEntry {
            list,
            url: url.to_string(),
            fetched_at: iso_ms(now),
            expires_ms,
        });
        e.lists.put(key, entry.clone(), e.cache_limit());
        Ok(Ok(GotList {
            entry,
            from_cache: false,
        }))
    }

    /// `deltaFor()`: the first delta that applies to the base.
    async fn delta_from(
        &self,
        urls: &[String],
        base: &GotList,
        signers: &Signers,
        target: &Target,
    ) -> Attempt<(String, GotList)> {
        let mut problems = Vec::new();
        for url in urls {
            let got =
                match self.list_from(url, signers, target, Wants::Delta).await?
                {
                    Ok(got) => got,
                    Err(why) => {
                        problems.push(format!("{}: {}", url, why));
                        continue;
                    }
                };
            let Some(why) = delta_problem(
                base.entry.list.signed(),
                got.entry.list.signed(),
            ) else {
                return Ok(Ok((url.clone(), got)));
            };
            tracing::warn!(
                "{}revocation: the delta CRL at {} cannot be applied to the CRL at {}: {}.",
                tag(codes::STS_PKI_0124),
                url,
                base.entry.url,
                why
            );
            problems.push(format!("{}: {}", url, why));
        }
        Ok(Err(format!(
            "the delta CRL it names could not be applied — {}",
            joined(&problems)
        )))
    }

    async fn list_in_hand(
        &self,
        at: usize,
        document: &[u8],
        signers: &Signers,
    ) -> Result<Option<GotList>, Fault> {
        let read = self.read_list(document, signers, None).await?;
        Ok(match read {
            Ok(list) => Some(GotList {
                entry: Arc::new(ListEntry {
                    list,
                    url: format!("list {} in hand", at),
                    fetched_at: String::new(),
                    expires_ms: 0,
                }),
                from_cache: false,
            }),
            Err(problem) => {
                tracing::debug!("list {} in hand: {}", at, problem.why);
                None
            }
        })
    }

    /// `inHandDelta()`.
    async fn delta_in_hand(
        &self,
        lists: &[Vec<u8>],
        base: &GotList,
        signers: &Signers,
    ) -> Attempt<(String, GotList)> {
        let mut problems = Vec::new();
        for (i, document) in lists.iter().enumerate() {
            let Some(got) = self
                .list_in_hand(i, document, signers)
                .await?
                .filter(|got| got.entry.list.facts.is_delta())
            else {
                continue;
            };
            match delta_problem(
                base.entry.list.signed(),
                got.entry.list.signed(),
            ) {
                None => return Ok(Ok((got.entry.url.clone(), got))),
                Some(why) => {
                    problems.push(format!("list {} in hand: {}", i, why));
                }
            }
        }
        Ok(Err(format!(
            "no delta CRL in hand applies{}",
            if problems.is_empty() {
                String::new()
            } else {
                format!(" — {}", joined(&problems))
            }
        )))
    }

    /// `crlSignerStatusProblem()`: a list signed by a certificate that is
    /// not the issuer's own is only as good as that certificate's status.
    async fn signer_problem(
        &self,
        got: &GotList,
        signers: &Signers,
        target: &Target,
        in_hand: Option<&[Vec<u8>]>,
        depth: usize,
    ) -> Result<Option<String>, Fault> {
        let by = &got.entry.list.signer_fingerprint;
        if *by == target.issuer.fingerprint256
            || *by == target.cert.fingerprint256
        {
            return Ok(None);
        }
        let held = self.held_certificates();
        let signer = signers.certs.iter().find(|c| c.fingerprint256 == *by);
        let Some(signer) = signer
            .filter(|_| !held.iter().any(|one| one.fingerprint256 == *by))
        else {
            return Ok(None);
        };
        if depth >= CRL_SIGNER_DEPTH {
            return Ok(Some(format!(
                "the certificates that sign its lists vouch for each other more than {} deep, which is not followed further",
                CRL_SIGNER_DEPTH
            )));
        }
        let above: Vec<Arc<Held>> = target
            .offered
            .iter()
            .chain(&held)
            .filter(|one| one.fingerprint256 != *by)
            .cloned()
            .collect();
        let Some(issuer) = signer_of(signer, &above) else {
            return Ok(Some(
                "the certificate that signed it has no issuer here to \
                 establish its status against"
                    .to_string(),
            ));
        };
        let status = match self.target(signer, &issuer, &target.offered) {
            Some(one) => self.crl_route(&one, in_hand, depth + 1).await?,
            None => Found::unknown("", "it could not be read".to_string()),
        };
        if status.status == Status::Good
            || (status.none && !self.engine.policy().require_distribution_point)
        {
            return Ok(None);
        }
        Ok(Some(format!(
            "the certificate that signed it is {} ({})",
            status.status.as_str(),
            status.why
        )))
    }

    /// `relativeAddressOf()`: a point named relative to its CRL issuer, as
    /// the key a list's own name is compared by, and the address where the
    /// configured directory holds it.
    fn relative_address(
        &self,
        point: &Point,
        rdn: &[u8],
        target: &Target,
    ) -> (Option<String>, Result<String, String>) {
        let issuer = point.crl_issuer.as_ref().unwrap_or(&target.issuer_name);
        let whole = match whole_name(issuer, rdn) {
            Ok(whole) => whole,
            Err(why) => return (None, Err(why)),
        };
        let directory = self.engine.setting_text("pki.revocationLdapDirectory");
        let directory = directory.trim_end_matches('/');
        let url = if directory.is_empty() {
            Err(format!(
                "it names its list relative to its CRL issuer, as \"{}\", and says nothing about which directory holds it — pki.revocationLdapDirectory names none",
                whole.dn
            ))
        } else if !is_bare_directory(directory) {
            Err("pki.revocationLdapDirectory is not an ldap:// or ldaps:// \
                 address with a host and nothing after it"
                .to_string())
        } else {
            let url = format!("{}/{}", directory, encoded(&whole.dn));
            self.dialability(&url).map(|()| url)
        };
        (Some(whole.key), url)
    }

    /// The points a certificate names, relative ones resolved.
    fn points_of(&self, target: &Target, in_hand: bool) -> Points {
        let dial = |uri: &str| self.dialability(uri);
        let mut named = distribution_points(&target.cert, &dial);
        if in_hand && named.points.is_empty() {
            named.points.push(Point::unnamed());
        }
        for point in &mut named.points {
            let Some(rdn) = point.relative_rdn.clone() else {
                continue;
            };
            let (key, address) = self.relative_address(point, &rdn, target);
            point.keys.extend(key);
            match address {
                Ok(url) => point.urls.push(url),
                Err(_) if in_hand => {}
                Err(why) => {
                    tracing::warn!(
                        "{}revocation: a distribution point of \"{}\" is not dialled: {}.",
                        tag(codes::STS_PKI_0128),
                        target.subject,
                        why
                    );
                    let said =
                        format!("a name relative to its CRL issuer ({})", why);
                    point.other.push(said.clone());
                    named.other.push(said);
                }
            }
        }
        named
    }

    /// `crlNoPointResult()`: no list this service may fetch. An address it
    /// is told not to dial is not the same as none.
    fn no_point(&self, named: &Points, target: &Target) -> Found {
        let mut undialled = named.other.clone();
        if undialled.is_empty() && named.indirect > 0 {
            undialled.push(
                "a CRL issuer named with no address to fetch its list from \
                 (a list found by that issuer's name alone would need a \
                 directory the certificate does not name)"
                    .to_string(),
            );
        }
        if undialled.is_empty() {
            return Found {
                none: true,
                refusable: false,
                ..Found::unknown(
                    "no-distribution-point",
                    "its issuer publishes no CRL for it — it names no \
                     distribution point"
                        .to_string(),
                )
            };
        }
        self.engine.warn_not_dialled(&target.subject, &undialled);
        let why = format!(
            "its issuer publishes a CRL for it only at addresses this service is configured not to dial ({}), so its status could not be established",
            undialled.join(", ")
        );
        Found {
            not_dialled: undialled,
            ..Found::unknown("not-dialled", why)
        }
    }

    /// The lists one point leads to: the first of its addresses that
    /// answers, or every list in hand that is signed for it.
    async fn lists_at(
        &self,
        point: &Point,
        signers: &Signers,
        target: &Target,
        in_hand: Option<&[Vec<u8>]>,
        problems: &mut Vec<String>,
    ) -> Result<Vec<(String, GotList)>, Fault> {
        let mut out = Vec::new();
        if let Some(lists) = in_hand {
            for (i, document) in lists.iter().enumerate() {
                let Some(got) = self.list_in_hand(i, document, signers).await?
                else {
                    continue;
                };
                match out_of_scope(&got.entry.list, target, point) {
                    Some(why) => {
                        problems.push(format!("list {} in hand: {}", i, why));
                    }
                    None => out.push((got.entry.url.clone(), got)),
                }
            }
            if out.is_empty() {
                problems.push(
                    "no list in hand is signed by the issuer and covers it"
                        .to_string(),
                );
            }
            return Ok(out);
        }
        for url in &point.urls {
            match self.list_from(url, signers, target, Wants::Base).await? {
                Ok(got) => {
                    out.push((url.clone(), got));
                    break;
                }
                Err(why) => problems.push(format!("{}: {}", url, why)),
            }
        }
        Ok(out)
    }

    /// `crlRoute()`: RFC 5280 section 6.3.3 over every point the
    /// certificate names, until its revocation is found or every reason is
    /// covered.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn crl_route<'q>(
        &'q self,
        target: &'q Target,
        in_hand: Option<&'q [Vec<u8>]>,
        depth: usize,
    ) -> BoxFuture<'q, Result<Found, Fault>> {
        Box::pin(async move {
            let named = self.points_of(target, in_hand.is_some());
            let usable: Vec<&Point> = named
                .points
                .iter()
                .filter(|p| in_hand.is_some() || !p.urls.is_empty())
                .collect();
            if usable.is_empty() {
                return Ok(self.no_point(&named, target));
            }
            let mut walk = Walk {
                key: format!("{}|{}", target.issuer_key, target.serial),
                problems: Vec::new(),
                covered: 0,
                answered: None,
            };
            for point in usable {
                let signers = match self.signers_for(target, point)? {
                    Ok(signers) => signers,
                    Err(why) => {
                        walk.problems.push(why);
                        continue;
                    }
                };
                let lists = self
                    .lists_at(
                        point,
                        &signers,
                        target,
                        in_hand,
                        &mut walk.problems,
                    )
                    .await?;
                for (url, got) in &lists {
                    let settled = self
                        .apply_list(
                            &mut walk, url, got, point, &signers, target,
                            in_hand, depth,
                        )
                        .await?;
                    if let Some(found) = settled {
                        return Ok(found);
                    }
                }
            }
            Ok(match walk.answered {
                Some(url) if walk.problems.is_empty() => Found::unknown(
                    "incomplete-reasons",
                    format!(
                        "the lists it names cover only some revocation reasons between them (RFC 5280 section 6.3.3), and the CRL at {} does not list it for those",
                        url
                    ),
                ),
                _ => Found::unknown(
                    "unreachable",
                    format!(
                        "no distribution point it names produced a usable list — {}",
                        joined(&walk.problems)
                    ),
                ),
            })
        })
    }

    /// One list held against the certificate: an answer where it settles
    /// the question, `None` where the walk goes on.
    #[allow(clippy::too_many_arguments)]
    async fn apply_list(
        &self,
        walk: &mut Walk,
        url: &str,
        got: &GotList,
        point: &Point,
        signers: &Signers,
        target: &Target,
        in_hand: Option<&[Vec<u8>]>,
        depth: usize,
    ) -> Result<Option<Found>, Fault> {
        let list = &got.entry.list;
        if let Some(why) = out_of_scope(list, target, point) {
            tracing::warn!(
                "{}revocation: the CRL at {} does not cover \"{}\": {}.",
                tag(codes::STS_PKI_0121),
                url,
                target.subject,
                why
            );
            walk.problems.push(format!("{}: {}", url, why));
            return Ok(None);
        }
        if let Some(why) = self
            .signer_problem(got, signers, target, in_hand, depth)
            .await?
        {
            walk.problems.push(format!("{}: {}", url, why));
            return Ok(None);
        }
        let base_entry = list.facts.entries.get(&walk.key);
        let dial = |uri: &str| self.dialability(uri);
        let freshest = freshest_points(&target.cert, &dial);
        let delta = if let Some(lists) = in_hand {
            if freshest.points.is_empty() && list.facts.freshest_named == 0 {
                None
            } else {
                Some(self.delta_in_hand(lists, got, signers).await?)
            }
        } else {
            let urls = super::verdict::distinct(
                freshest.fetchable.iter().chain(&list.facts.freshest),
            );
            if urls.is_empty() {
                None
            } else {
                Some(self.delta_from(&urls, got, signers, target).await?)
            }
        };
        let mut delta_url = None;
        let entry = match &delta {
            None => base_entry,
            Some(Ok((from, held))) => {
                delta_url = Some(from.clone());
                merged_entry(
                    &list.facts.entries,
                    &held.entry.list.facts.entries,
                    &walk.key,
                )
            }
            // Without its delta a base list still revokes, for good, what
            // it lists; a hold may since have been lifted, and a silence
            // may since have been broken.
            Some(Err(why)) => {
                let final_word = base_entry.filter(|entry| {
                    entry.reason_code != REASON_CERTIFICATE_HOLD
                        && entry.reason_code != REASON_REMOVE_FROM_CRL
                });
                if final_word.is_none() {
                    walk.problems.push(format!("{}: {}", url, why));
                    return Ok(None);
                }
                final_word
            }
        };
        let applied = Applied {
            url,
            got,
            delta_url,
            indirect: signers.indirect,
        };
        if let Some(entry) =
            entry.filter(|e| e.reason_code != REASON_REMOVE_FROM_CRL)
        {
            return Ok(Some(applied.revoked(entry)));
        }
        walk.covered |= point.reasons & list.facts.idp.reasons;
        walk.answered = Some(url.to_string());
        Ok((walk.covered & ALL_REASONS == ALL_REASONS).then(|| applied.good()))
    }
}

/// Where the walk over the points has got to.
struct Walk {
    key: String,
    problems: Vec<String>,
    covered: u16,
    /// The address of the last list that did not name the certificate.
    answered: Option<String>,
}

/// `/^ldaps?:\/\/[^/?]+$/i`.
fn is_bare_directory(address: &str) -> bool {
    is_ldap(address)
        && address.split_once("://").is_some_and(|(_, host)| {
            !host.is_empty() && !host.contains(['/', '?'])
        })
}

/// A cached list as a page lists it (`cacheReport()`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ListRow {
    pub url: String,
    pub signer_fingerprints: String,
    pub delta: bool,
    pub indirect: bool,
    pub entries: usize,
    pub fetched_at: String,
    pub next_update: String,
    pub expires_at: String,
}

impl ListEntry {
    // Hot path: asked of every certificate, and no span.
    pub(super) fn row(&self, key: &str) -> ListRow {
        ListRow {
            url: self.url.clone(),
            signer_fingerprints: key
                .split('|')
                .nth(1)
                .unwrap_or("")
                .to_string(),
            delta: self.list.facts.is_delta(),
            indirect: self.list.facts.idp.indirect,
            entries: self.list.facts.entries.len(),
            fetched_at: self.fetched_at.clone(),
            next_update: self.list.facts.next_update.clone(),
            expires_at: iso_ms(self.expires_ms),
        }
    }
}
