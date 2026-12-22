// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What a revocation check answers, as `revocation_status.js` writes it,
//! and what it comes to: `summarise()`, `decide()`, `unknownCodeOf()`.

use serde::Serialize;
use sts_core::errors::{codes, ErrorCode};

use super::policy::Policy;

/// The status of a certificate, a link or a whole chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Status {
    Good,
    Revoked,
    Unknown,
    /// The policy is off.
    Unchecked,
    /// A responder whose own status RFC 6960 says is not asked.
    NotChecked,
}

impl Status {
    // Hot path: a name.
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Good => "good",
            Status::Revoked => "revoked",
            Status::Unknown => "unknown",
            Status::Unchecked => "unchecked",
            Status::NotChecked => "not-checked",
        }
    }
}

/// What answered, and what it said. A field is absent where the route that
/// answered had nothing to put in it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Evidence {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub answered_by: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub crl_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub crl_next_update: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub crl_from_cache: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delta_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub indirect: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ocsp_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ocsp_from_cache: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ocsp_responder: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ocsp_nonce: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ocsp_next_update: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ocsp_responder_status: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<String>,
}

/// Text that says something: Node leaves an empty value off a link.
// Hot path: asked of every certificate, and no span.
pub(super) fn said(text: &str) -> Option<String> {
    (!text.is_empty()).then(|| text.to_string())
}

/// Which of this service's authorities signed a certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AuthorityName {
    pub scope: String,
    pub ca: String,
    pub label: String,
}

/// One certificate of the chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Link {
    pub depth: usize,
    pub subject: String,
    pub serial_hex: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authority: Option<AuthorityName>,
    /// `anchor`, `register` or `crl`.
    pub source: &'static str,
    pub status: Status,
    pub why: String,
    #[serde(flatten)]
    pub evidence: Evidence,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unknown_kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refusable: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub invalid: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub no_rev_avail: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_dialled: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub distribution_points: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ocsp_order: Option<String>,
}

/// The certificate that is revoked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RevokedLink {
    pub depth: usize,
    pub subject: String,
    pub serial_hex: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<String>,
    pub source: &'static str,
    pub answered_by: &'static str,
}

/// A certificate whose status could not be established, and whether
/// hard-fail refuses it for that.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UnknownLink {
    pub depth: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    pub kind: String,
    pub refusable: bool,
    pub why: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub invalid: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_dialled: Option<Vec<String>>,
}

/// The whole answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Verdict {
    pub status: Status,
    pub checked: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_dialled: Option<Vec<String>>,
    /// The subjects whose issuer publishes nothing, and says so.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub no_rev_avail: Option<Vec<String>>,
    pub revoked: Option<RevokedLink>,
    pub unknown: Vec<UnknownLink>,
    pub links: Vec<Link>,
    pub policy: String,
    pub policy_configured: String,
    pub refused: bool,
    pub why: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub registered: Option<bool>,
    /// A registered key with no certificate, which nothing can revoke.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bare: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuers_fetched: Option<Vec<String>>,
    /// The code a refusal is recorded under; never in an answer.
    #[serde(skip)]
    pub code: Option<ErrorCode>,
}

impl Verdict {
    /// The answer where no list was asked at all.
    // Hot path: asked of every certificate, and no span.
    pub(super) fn unasked(status: Status, checked: bool) -> Verdict {
        Verdict {
            status,
            checked,
            not_dialled: None,
            no_rev_avail: None,
            revoked: None,
            unknown: Vec::new(),
            links: Vec::new(),
            policy: String::new(),
            policy_configured: String::new(),
            refused: false,
            why: String::new(),
            registered: None,
            bare: None,
            source: None,
            issuers_fetched: None,
            code: None,
        }
    }

    /// `codeOf()`: what a refusal over this answer is recorded under.
    // Hot path: a lookup.
    pub fn code_of(&self) -> ErrorCode {
        self.code.unwrap_or(if self.status == Status::Revoked {
            codes::STS_PKI_0118
        } else {
            codes::STS_PKI_0119
        })
    }

    /// `registeredSummary()`.
    // Hot path: a formatter.
    pub fn registered_summary(&self) -> String {
        if self.bare == Some(true) {
            return "revocation: not checked (a bare key has no certificate)"
                .to_string();
        }
        format!(
            "revocation: {}{} under {}",
            self.status.as_str(),
            if self.refused { " (refused)" } else { "" },
            self.policy
        )
    }

    /// `summarise()`.
    // Hot path: asked of every certificate, and no span.
    pub(super) fn summarise(links: Vec<Link>) -> Verdict {
        let revoked =
            links.iter().find(|l| l.status == Status::Revoked).map(|l| {
                RevokedLink {
                    depth: l.depth,
                    subject: l.subject.clone(),
                    serial_hex: l.serial_hex.clone(),
                    reason: l.evidence.reason.clone(),
                    reason_code: l.evidence.reason_code,
                    revoked_at: l.evidence.revoked_at.clone(),
                    source: l.source,
                    answered_by: l.evidence.answered_by.unwrap_or(""),
                }
            });
        let unknown: Vec<UnknownLink> = links
            .iter()
            .filter(|l| l.status == Status::Unknown)
            .map(|l| UnknownLink {
                depth: l.depth,
                subject: Some(l.subject.clone()),
                kind: l.unknown_kind.clone().unwrap_or_default(),
                refusable: l.refusable == Some(true),
                why: l.why.clone(),
                invalid: l.invalid,
                not_dialled: l.not_dialled.clone(),
            })
            .collect();
        let status = if revoked.is_some() {
            Status::Revoked
        } else if unknown.is_empty() {
            Status::Good
        } else {
            Status::Unknown
        };
        let mut out = Verdict::unasked(status, true);
        out.not_dialled = Some(distinct(
            links.iter().flat_map(|l| l.not_dialled.iter().flatten()),
        ));
        out.no_rev_avail = Some(
            links
                .iter()
                .filter(|l| l.no_rev_avail == Some(true))
                .map(|l| l.subject.clone())
                .collect(),
        );
        out.revoked = revoked;
        out.unknown = unknown;
        out.links = links;
        out
    }

    /// `decide()`: what the policy makes of the status. A revoked
    /// certificate is refused under every policy but `off`.
    // Hot path: asked of every certificate, and no span.
    pub(super) fn decide(mut self, policy: &Policy) -> Verdict {
        self.policy.clone_from(&policy.effective);
        self.policy_configured.clone_from(&policy.configured);
        self.refused = false;
        match self.status {
            Status::Unchecked | Status::NotChecked => {
                self.why = "Revocation is not consulted (pki.revocationCheck \
                            is off)."
                    .to_string();
            }
            Status::Revoked => {
                self.refused = true;
                self.why = self
                    .revoked
                    .as_ref()
                    .map(revoked_sentence)
                    .unwrap_or_default();
                self.code = Some(codes::STS_PKI_0118);
            }
            Status::Unknown => {
                let invalid =
                    self.unknown.iter().any(|u| u.invalid == Some(true));
                self.refused = invalid
                    || (policy.hard()
                        && self.unknown.iter().any(|u| u.refusable));
                let head = if invalid {
                    "REFUSED: the certificate is invalid — ".to_string()
                } else if self.refused {
                    "REFUSED UNDER HARD-FAIL: the revocation status could \
                     not be established — "
                        .to_string()
                } else {
                    format!(
                        "Status unknown and accepted ({}): ",
                        policy.effective
                    )
                };
                let whys: Vec<&str> =
                    self.unknown.iter().map(|u| u.why.as_str()).collect();
                self.why = format!("{}{}.", head, whys.join("; "));
                if self.refused {
                    self.code = Some(unknown_code(&self.unknown));
                }
            }
            Status::Good => {
                let skipped = self.no_rev_avail.as_ref().map_or(0, Vec::len);
                let except = if skipped > 0 {
                    format!(
                        " — except {} carrying RFC 9608 noRevAvail, whose issuer publishes no revocation information for it and whose check section 4 skips",
                        skipped
                    )
                } else {
                    String::new()
                };
                self.why = format!(
                    "Not revoked: every certificate in the chain was looked up and none is on a list{}.",
                    except
                );
            }
        }
        self
    }
}

fn revoked_sentence(r: &RevokedLink) -> String {
    let or = |text: &Option<String>, other: &str| {
        text.clone()
            .filter(|t| !t.is_empty())
            .unwrap_or_else(|| other.to_string())
    };
    format!(
        "REVOKED: \"{}\" (serial {}) was revoked at {} for \"{}\", according to {}.",
        r.subject,
        r.serial_hex,
        or(&r.revoked_at, "an unstated time"),
        or(&r.reason, "unspecified"),
        match (r.source, r.answered_by) {
            ("register", _) => "this service's own register",
            (_, "ocsp") => "its issuer's OCSP responder",
            _ => "its issuer's CRL",
        }
    )
}

/// `unknownCodeOf()`: which refusal an unknown status is.
fn unknown_code(unknown: &[UnknownLink]) -> ErrorCode {
    if unknown.iter().any(|u| u.invalid == Some(true)) {
        return codes::STS_PKI_0189;
    }
    let kinds: Vec<&str> = unknown
        .iter()
        .filter(|u| u.refusable)
        .map(|u| u.kind.as_str())
        .collect();
    let only = |allowed: &[&str]| {
        !kinds.is_empty() && kinds.iter().all(|k| allowed.contains(k))
    };
    if only(&["no-distribution-point"]) {
        codes::STS_PKI_0190
    } else if only(&["not-dialled", "no-distribution-point"]) {
        codes::STS_PKI_0188
    } else {
        codes::STS_PKI_0119
    }
}

/// Each text once, in the order it first came.
// Hot path: asked of every certificate, and no span.
pub(super) fn distinct<'a>(
    all: impl IntoIterator<Item = &'a String>,
) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for one in all {
        if !out.contains(one) {
            out.push(one.clone());
        }
    }
    out
}

/// What one route — the CRLs or the OCSP responders — came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Found {
    pub status: Status,
    /// Why it is unknown, for the code; empty otherwise.
    pub kind: &'static str,
    /// The certificate names no source of this kind.
    pub none: bool,
    pub refusable: bool,
    pub not_dialled: Vec<String>,
    pub why: String,
    pub evidence: Evidence,
}

impl Found {
    // Hot path: asked of every certificate, and no span.
    pub(super) fn known(
        status: Status,
        evidence: Evidence,
        why: String,
    ) -> Found {
        Found {
            status,
            kind: "",
            none: false,
            refusable: false,
            not_dialled: Vec::new(),
            why,
            evidence,
        }
    }

    // Hot path: asked of every certificate, and no span.
    pub(super) fn unknown(kind: &'static str, why: String) -> Found {
        Found {
            kind,
            refusable: true,
            ..Found::known(Status::Unknown, Evidence::default(), why)
        }
    }
}

impl Link {
    /// `applyRouteResult()`.
    // Hot path: asked of every certificate, and no span.
    pub(super) fn answer(&mut self, result: Found, others: &[Found]) {
        self.evidence = result.evidence;
        self.status = result.status;
        self.why = if others.is_empty() {
            result.why
        } else {
            let also: Vec<&str> =
                others.iter().map(|o| o.why.as_str()).collect();
            format!("{} (and {})", result.why, also.join("; "))
        };
        if result.status == Status::Unknown {
            self.unknown_kind = Some(result.kind.to_string());
            self.refusable = Some(result.refusable);
        }
        self.not_dialled = Some(distinct(
            others
                .iter()
                .flat_map(|o| &o.not_dialled)
                .chain(&result.not_dialled),
        ))
        .filter(|all| !all.is_empty());
    }

    /// An unknown, said where no route was asked.
    // Hot path: asked of every certificate, and no span.
    pub(super) fn unsettled(
        &mut self,
        kind: &str,
        refusable: bool,
        why: impl Into<String>,
    ) {
        self.status = Status::Unknown;
        self.unknown_kind = Some(kind.to_string());
        self.refusable = Some(refusable);
        self.why = why.into();
    }
}

/// `combinedUnknown()`: what the routes come to together where none gave an
/// answer.
// Hot path: asked of every certificate, and no span.
pub(super) fn combined_unknown(results: &[Found], policy: &Policy) -> Found {
    let (none, failed): (Vec<&Found>, Vec<&Found>) =
        results.iter().partition(|r| r.none);
    let Some(first) = failed.first() else {
        let whys: Vec<&str> = results.iter().map(|r| r.why.as_str()).collect();
        let configured = &policy.require_distribution_point_configured;
        let tail = if policy.require_distribution_point {
            format!(
                " — so nobody can ever revoke it, and pki.revocationRequireDistributionPoint is {}{}",
                configured,
                if configured == "auto" {
                    ", which in product mode refuses such a certificate"
                } else {
                    ""
                }
            )
        } else {
            String::new()
        };
        return Found {
            refusable: policy.require_distribution_point,
            ..Found::unknown(
                "no-distribution-point",
                format!("{}{}", whys.join(", and "), tail),
            )
        };
    };
    let whys: Vec<&str> =
        failed.iter().chain(&none).map(|r| r.why.as_str()).collect();
    Found {
        not_dialled: results
            .iter()
            .flat_map(|r| r.not_dialled.iter().cloned())
            .collect(),
        ..Found::unknown(first.kind, whys.join("; and "))
    }
}
