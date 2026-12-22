// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The OCSP route (`ocspRoute()`, `ocspFrom()`, `readOcsp()`): the
//! responders a certificate names, RFC 6960's rules about who may sign the
//! answer, and the status of a responder the issuer delegated to.

use std::sync::Arc;

use serde::Serialize;
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_pki::foreign::iso_ms;
use sts_pki::status::ocsp::{
    build_request, BasicResponse, CertStatus, Nonce, Subject, NONCE_LEN,
};
use sts_pki::status::points::ocsp_responders;
use sts_pki::status::{oid, Held};

use super::fetch::Wanted;
use super::question::{Question, Target};
use super::verdict::{said, Evidence, Found, Status};
use super::Attempt;
use crate::Fault;

/// What a leaf that names no responder is answered by, where the server
/// stapled a response.
const STAPLED: &str = "the stapled OCSP response";

/// A delegated responder's own status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ResponderStatus {
    pub status: Status,
    /// Whether hard-fail refuses the answer for it.
    pub refusable: bool,
    pub why: String,
}

/// Who signed a response.
#[derive(Debug, Clone, PartialEq, Eq)]
enum SignedBy {
    Issuer,
    Delegated {
        name: String,
        status: ResponderStatus,
    },
}

impl SignedBy {
    fn as_str(&self) -> &'static str {
        match self {
            SignedBy::Issuer => "issuer",
            SignedBy::Delegated { .. } => "delegated",
        }
    }

    fn status(&self) -> Option<&ResponderStatus> {
        match self {
            SignedBy::Issuer => None,
            SignedBy::Delegated { status, .. } => Some(status),
        }
    }
}

/// An answer believed.
#[derive(Debug, Clone)]
pub(super) struct Answer {
    status: CertStatus,
    by: SignedBy,
    nonce: Nonce,
    this_update_ms: i64,
    next_update_ms: Option<i64>,
}

/// The same, as the cache holds it.
#[derive(Debug)]
pub(super) struct AnswerEntry {
    answer: Answer,
    url: String,
    fetched_at: String,
    pub expires_ms: i64,
    /// The realm whose policy the delegated responder's own status was
    /// asked under.
    realm: String,
}

#[derive(Clone)]
pub(super) struct GotAnswer {
    entry: Arc<AnswerEntry>,
    from_cache: bool,
}

/// Why a response is not an answer.
struct NoAnswer {
    /// The responder could not be asked, or would not answer.
    transport: bool,
    why: String,
}

impl NoAnswer {
    fn document(why: impl Into<String>) -> NoAnswer {
        NoAnswer {
            transport: false,
            why: why.into(),
        }
    }
}

impl Question<'_> {
    /// `responderStatusOf()`: RFC 6960 section 4.2.2.2.1.
    async fn responder_status(
        &self,
        responder: &Arc<Held>,
        target: &Target,
    ) -> Result<ResponderStatus, Fault> {
        if responder.extension(oid::OCSP_NOCHECK).is_some() {
            return Ok(ResponderStatus {
                status: Status::NotChecked,
                refusable: false,
                why: "its certificate carries id-pkix-ocsp-nocheck, so its \
                      own status is not checked (RFC 6960 section 4.2.2.2.1)"
                    .to_string(),
            });
        }
        let Some(own) = self.target(responder, &target.issuer, &target.offered)
        else {
            return Ok(ResponderStatus {
                status: Status::Unknown,
                refusable: true,
                why: "its certificate could not be read closely enough to \
                      look it up"
                    .to_string(),
            });
        };
        let found = self.crl_route(&own, None, 0).await?;
        let refusable = found.status == Status::Unknown
            && if found.none {
                self.engine.policy().require_distribution_point
            } else {
                found.refusable
            };
        Ok(ResponderStatus {
            status: found.status,
            refusable,
            why: format!("from its CRL: {}", found.why),
        })
    }

    /// `ocspSignerOf()`: the issuer, or somebody it delegated to.
    async fn answer_signer(
        &self,
        basic: &BasicResponse,
        target: &Target,
    ) -> Result<Result<SignedBy, String>, Fault> {
        let e = self.engine;
        // Asked once: the algorithm is the response's, whoever signed it.
        let accepted = e.accepts(basic.signature_oid());
        let verifies = |cert: &Held| accepted && basic.verifies_under(cert);
        let mut tried = Vec::new();
        if basic.responder.names(&target.issuer) {
            if verifies(&target.issuer) {
                return Ok(Ok(SignedBy::Issuer));
            }
            tried.push(
                "it names the issuer as its responder, and the issuer's key \
                 does not verify its signature"
                    .to_string(),
            );
        }
        for cert in &basic.certificates {
            if !basic.responder.names(cert) {
                continue;
            }
            let name = cert
                .subject_name()
                .map(|n| n.describe())
                .unwrap_or_default();
            let label = format!("the responder certificate \"{}\"", name);
            if !cert.signed_by(&target.issuer) {
                tried.push(format!(
                    "{} was not issued by the certificate's issuer, so the issuer never delegated anything to it",
                    label
                ));
                continue;
            }
            if !cert.has_extended_key_usage(oid::KP_OCSP_SIGNING) {
                tried.push(format!(
                    "{} carries no id-kp-OCSPSigning in its extendedKeyUsage, so its issuer did not make it a responder (RFC 6960 section 4.2.2.2)",
                    label
                ));
                continue;
            }
            if !cert.valid_at(e.now(), e.skew_ms()) {
                tried.push(format!("{} is outside its validity period", label));
                continue;
            }
            if let Err(why) = e.signer_held(cert, "", false) {
                tried.push(format!("{} is refused: {}", label, why));
                continue;
            }
            if !verifies(cert) {
                tried.push(format!(
                    "{}'s key does not verify its signature",
                    label
                ));
                continue;
            }
            let status = self.responder_status(cert, target).await?;
            if status.status != Status::Revoked {
                return Ok(Ok(SignedBy::Delegated { name, status }));
            }
            tracing::warn!(
                "{}revocation: the delegated OCSP responder \"{}\" is itself revoked: {}.",
                tag(codes::STS_PKI_0127),
                name,
                status.why
            );
            tried.push(format!(
                "{} is itself REVOKED — {} — so nothing it signs is an answer (RFC 6960 section 4.2.2.2.1)",
                label, status.why
            ));
        }
        Ok(Err(if tried.is_empty() {
            "its responderID names neither the certificate's issuer nor a \
             responder certificate the response carries, so nothing the \
             issuer vouched for signed it"
                .to_string()
        } else {
            format!(
                "it was not signed by anybody the issuer authorised — {}",
                tried.join("; ")
            )
        }))
    }

    /// `readOcsp()`. `sent` is `None` for a stapled response.
    async fn read_answer(
        &self,
        document: &[u8],
        target: &Target,
        subject: &Subject,
        sent: Option<&[u8; NONCE_LEN]>,
    ) -> Result<Result<Answer, NoAnswer>, Fault> {
        let e = self.engine;
        let basic = match BasicResponse::parse(document) {
            Ok(basic) => basic,
            Err(problem) => {
                return Ok(Err(NoAnswer {
                    transport: problem.transport,
                    why: problem.why,
                }))
            }
        };
        let Some(single) = basic.about(subject) else {
            return Ok(Err(NoAnswer::document(
                "it carries no answer about this certificate — no single \
                 response names its issuer and serial",
            )));
        };
        let by = match self.answer_signer(&basic, target).await? {
            Ok(by) => by,
            Err(why) => return Ok(Err(NoAnswer::document(why))),
        };
        let nonce = match basic.nonce(sent, e.requires_nonce()) {
            Ok(nonce) => nonce,
            Err(why) => return Ok(Err(NoAnswer::document(why))),
        };
        if let Some(why) =
            single.freshness_problem(e.now(), e.skew_ms(), e.ocsp_max_age_ms())
        {
            return Ok(Err(NoAnswer::document(why)));
        }
        Ok(Ok(Answer {
            status: single.status.clone(),
            by,
            nonce,
            this_update_ms: single.this_update_ms,
            next_update_ms: single.next_update_ms,
        }))
    }

    /// `ocspFrom()`: a responder's answer about the certificate; the
    /// stapled response first, where there is one.
    async fn answer_from(
        &self,
        url: &str,
        target: &Target,
    ) -> Attempt<GotAnswer> {
        let e = self.engine;
        let Some(subject) = Subject::of(&target.cert, &target.issuer) else {
            return Ok(Err("the request could not be built: the certificate \
                           could not be read"
                .to_string()));
        };
        if let Some(stapled) = &target.stapled {
            let read =
                self.read_answer(stapled, target, &subject, None).await?;
            match read {
                Ok(answer) => {
                    return Ok(Ok(GotAnswer {
                        entry: Arc::new(AnswerEntry {
                            answer,
                            url: url.to_string(),
                            fetched_at: String::new(),
                            expires_ms: 0,
                            realm: e.rules.realm_id(None),
                        }),
                        from_cache: false,
                    }))
                }
                Err(problem) if url == STAPLED => return Ok(Err(problem.why)),
                Err(problem) => {
                    tracing::debug!("a stapled response: {}", problem.why);
                }
            }
        }
        let key = format!(
            "{}|{}|{}",
            url, target.issuer.fingerprint256, target.serial
        );
        // An answer whose signer's own status is unknown is one realm's: what
        // could be asked, and what that is worth, is that realm's policy.
        let here = e.rules.realm_id(None);
        let ours = format!("{}|{}", key, here);
        let now = e.now();
        let held = || {
            let live = |a: &Arc<AnswerEntry>| a.expires_ms <= now;
            e.answers
                .peek_live(&key, live)
                .or_else(|| e.answers.peek_live(&ours, live))
                .map(|entry| GotAnswer {
                    entry,
                    from_cache: true,
                })
        };
        let hit = held();
        e.answers.note(hit.is_some());
        if let Some(hit) = hit {
            return Ok(Ok(hit));
        }
        if let Some(why) = e.failed_recently(&key, true) {
            return Ok(Err(why));
        }
        let fly = || async {
            match held() {
                Some(hit) => Ok(Ok(hit)),
                None => self.ask(url, &key, target, &subject).await,
            }
        };
        let got = e.answer_flights.once(&key, fly).await?;
        match got {
            // Shared with a realm it does not speak for.
            Ok(got) if got.entry.doubted() && got.entry.realm != here => {
                e.answer_flights.once(&ours, fly).await
            }
            got => Ok(got),
        }
    }

    async fn ask(
        &self,
        url: &str,
        key: &str,
        target: &Target,
        subject: &Subject,
    ) -> Attempt<GotAnswer> {
        let e = self.engine;
        let built = e.nonces.nonce().and_then(|nonce| {
            build_request(subject, &nonce)
                .map(|der| (nonce, der))
                .map_err(|p| p.to_string())
        });
        let (nonce, request) = match built {
            Ok(built) => built,
            Err(why) => {
                tracing::warn!(
                    "{}revocation: an OCSP request for {} could not be built: {}.",
                    tag(codes::STS_PKI_0122),
                    url,
                    why.trim_end_matches('.')
                );
                return Ok(Err(format!(
                    "the request could not be built: {}",
                    why
                )));
            }
        };
        let fetched = self
            .fetch_bytes(
                url,
                Wanted {
                    accept: "application/ocsp-response",
                    body: Some(request),
                    content_type: "application/ocsp-request",
                },
            )
            .await;
        let read = match fetched {
            Ok(document) => {
                self.read_answer(&document, target, subject, Some(&nonce))
                    .await?
            }
            Err(why) => Err(NoAnswer {
                transport: true,
                why,
            }),
        };
        let answer = match read {
            Ok(answer) => answer,
            Err(problem) => {
                if problem.transport {
                    tracing::warn!(
                        "{}revocation: the OCSP responder at {} could not be asked: {}.",
                        tag(codes::STS_PKI_0122),
                        url,
                        problem.why
                    );
                } else {
                    tracing::warn!(
                        "{}revocation: the OCSP response from {} cannot be used: {}.",
                        tag(codes::STS_PKI_0123),
                        url,
                        problem.why
                    );
                }
                e.remember_failure(key, &problem.why);
                return Ok(Err(problem.why));
            }
        };
        let (now, max_age) = (e.now(), e.ocsp_max_age_ms());
        let until = answer
            .next_update_ms
            .unwrap_or_else(|| answer.this_update_ms.saturating_add(max_age));
        tracing::info!(
            "revocation: the OCSP responder at {} answered {} (signed by {}, nonce {}).",
            url,
            status_of(&answer.status).as_str(),
            answer.by.as_str(),
            answer.nonce.as_str()
        );
        let entry = Arc::new(AnswerEntry {
            answer,
            url: url.to_string(),
            fetched_at: iso_ms(now),
            expires_ms: until.min(now.saturating_add(max_age)),
            realm: e.rules.realm_id(None),
        });
        let kept = if entry.doubted() {
            format!("{}|{}", key, entry.realm)
        } else {
            key.to_string()
        };
        e.answers.put(&kept, entry.clone(), e.cache_limit());
        Ok(Ok(GotAnswer {
            entry,
            from_cache: false,
        }))
    }

    /// `ocspRoute()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn ocsp_route(
        &self,
        target: &Target,
    ) -> Result<Found, Fault> {
        let e = self.engine;
        let mut named = ocsp_responders(&target.cert);
        if target.stapled.is_some() && named.fetchable.is_empty() {
            named.fetchable = vec![STAPLED.to_string()];
        }
        if named.fetchable.is_empty() {
            if named.other.is_empty() {
                return Ok(Found {
                    none: true,
                    refusable: false,
                    ..Found::unknown(
                        "no-responder",
                        "it names no OCSP responder".to_string(),
                    )
                });
            }
            let undialled: Vec<String> = named
                .other
                .iter()
                .map(|one| {
                    format!(
                        "{} (an OCSP responder is asked over http or https only — RFC 6960 appendix A defines no other transport)",
                        one
                    )
                })
                .collect();
            e.warn_not_dialled(&target.subject, &undialled);
            let why = format!(
                "it names only OCSP responders this service does not dial ({})",
                undialled.join(", ")
            );
            return Ok(Found {
                not_dialled: undialled,
                ..Found::unknown("not-dialled", why)
            });
        }
        let mut problems = Vec::new();
        for url in &named.fetchable {
            let got = match self.answer_from(url, target).await? {
                Ok(got) => got,
                Err(why) => {
                    problems.push(format!("{}: {}", url, why));
                    continue;
                }
            };
            let doubted = got
                .entry
                .answer
                .by
                .status()
                .filter(|s| s.status == Status::Unknown && s.refusable);
            if let Some(s) = doubted.filter(|_| e.policy().hard()) {
                tracing::warn!(
                    "{}revocation: the answer from {} is not used under hard-fail — its delegated responder's own status could not be established: {}.",
                    tag(codes::STS_PKI_0127),
                    url,
                    s.why
                );
                problems.push(format!(
                    "{}: it was signed by a delegated responder whose own status could not be established — {}",
                    url, s.why
                ));
                continue;
            }
            return Ok(found(url, &got));
        }
        Ok(Found::unknown(
            "unreachable",
            format!(
                "no OCSP responder it names gave a usable answer — {}",
                problems.join("; ")
            ),
        ))
    }
}

fn status_of(status: &CertStatus) -> Status {
    match status {
        CertStatus::Good => Status::Good,
        CertStatus::Revoked { .. } => Status::Revoked,
        CertStatus::Unknown => Status::Unknown,
    }
}

fn found(url: &str, got: &GotAnswer) -> Found {
    let answer = &got.entry.answer;
    let next_update = answer.next_update_ms.map(iso_ms).unwrap_or_default();
    let evidence = Evidence {
        answered_by: Some("ocsp"),
        ocsp_url: said(url),
        ocsp_from_cache: Some(got.from_cache),
        ocsp_responder: Some(answer.by.as_str()),
        ocsp_nonce: Some(answer.nonce.as_str()),
        ocsp_next_update: said(&next_update),
        ocsp_responder_status: answer.by.status().map(|s| s.status.as_str()),
        ..Evidence::default()
    };
    let by = match &answer.by {
        SignedBy::Issuer => "its issuer".to_string(),
        SignedBy::Delegated { name, status } => format!(
            "a responder its issuer delegated (\"{}\", whose own status is {}: {})",
            name,
            status.status.as_str(),
            status.why
        ),
    };
    let from = format!(
        "the OCSP responder at {}, in a response signed by {}",
        url, by
    );
    match &answer.status {
        CertStatus::Revoked {
            at,
            reason,
            reason_code,
        } => Found::known(
            Status::Revoked,
            Evidence {
                reason: said(reason),
                reason_code: Some(*reason_code),
                revoked_at: said(at),
                ..evidence
            },
            format!(
                "{}, answers that it was revoked at {} ({})",
                from,
                if at.is_empty() {
                    "an unstated time"
                } else {
                    at
                },
                reason
            ),
        ),
        CertStatus::Good => Found::known(
            Status::Good,
            evidence,
            format!(
                "{} and fresh until {}, answers good",
                from,
                if next_update.is_empty() {
                    "pki.revocationOcspMaxAgeS runs out"
                } else {
                    &next_update
                }
            ),
        ),
        CertStatus::Unknown => Found {
            evidence,
            ..Found::unknown(
                "responder-unknown",
                format!(
                    "{}, answers UNKNOWN — it does not know this certificate",
                    from
                ),
            )
        },
    }
}

/// A cached answer as a page lists it (`cacheReport()`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AnswerRow {
    pub url: String,
    pub status: Status,
    pub responder: &'static str,
    pub nonce: &'static str,
    pub fetched_at: String,
    pub next_update: String,
    pub expires_at: String,
}

impl AnswerEntry {
    /// Whether the delegated responder's own status is unknown.
    // Hot path: a comparison.
    fn doubted(&self) -> bool {
        self.answer
            .by
            .status()
            .is_some_and(|s| s.status == Status::Unknown)
    }

    // Hot path: asked of every certificate, and no span.
    pub(super) fn row(&self) -> AnswerRow {
        AnswerRow {
            url: self.url.clone(),
            status: status_of(&self.answer.status),
            responder: self.answer.by.as_str(),
            nonce: self.answer.nonce.as_str(),
            fetched_at: self.fetched_at.clone(),
            next_update: self
                .answer
                .next_update_ms
                .map(iso_ms)
                .unwrap_or_default(),
            expires_at: iso_ms(self.expires_ms),
        }
    }
}
