// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A certificate a PARTY REGISTERED, asked about when it verifies a
//! signature (`registeredVerdictFor()`): nobody presented a chain with it,
//! so its issuers come from what was registered beside it and from the
//! caIssuers addresses it names.

use std::sync::Arc;

use serde_json::Value as Json;
use sts_core::errors::codes;
use sts_pki::status::points::ca_issuers;
use sts_pki::status::{oid, Held};

use super::question::{
    signer_of, unreadable, Missing, Options, Presented, Question,
};
use super::verdict::{Link, Status, Verdict};
use super::{Revocation, MAX_DEPTH};
use crate::material::{blocks_of, Cert};
use crate::Fault;

/// What was registered.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Material {
    /// `None` for a bare key.
    pub certificate: Option<Cert>,
    pub chain: Vec<Cert>,
    /// Who names it, for the sentence: `client "x"'s key`.
    pub source: String,
}

impl Material {
    /// `registeredKeyMaterial()`: a JWK's `x5c`.
    // Hot path: a conversion.
    pub fn of_key(jwk: &Json, source: &str) -> Material {
        let mut x5c = jwk["x5c"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|one| Cert::Text(one.as_str().unwrap_or("").to_string()));
        Material {
            certificate: x5c.next(),
            chain: x5c.collect(),
            source: if source.is_empty() {
                "a registered key".to_string()
            } else {
                source.to_string()
            },
        }
    }
}

/// `registeredCertificateOf()`.
fn held_of(cert: &Cert) -> Option<Arc<Held>> {
    Held::from_der(&cert.der()?)
}

/// `registeredChainOf()`: a member may be a bundle.
fn chain_of(chain: &[Cert]) -> Vec<Arc<Held>> {
    chain
        .iter()
        .flat_map(|one| match one {
            Cert::Text(text) if !blocks_of(text).is_empty() => {
                blocks_of(text).into_iter().map(Cert::Text).collect()
            }
            other => vec![other.clone()],
        })
        .filter_map(|one| held_of(&one))
        .collect()
}

/// `issuersFetchedFor()`'s answer.
struct Issuers {
    certs: Vec<Arc<Held>>,
    problems: Vec<String>,
}

fn one_line(name: &str) -> String {
    name.replace('\n', ", ")
}

/// Why the issuer of a registered certificate is not at hand.
fn missing(link: &Link, problems: &[String], require_point: bool) -> Missing {
    let subject = one_line(&link.subject);
    if problems.is_empty() {
        return Missing {
            kind: "no-distribution-point".to_string(),
            refusable: require_point,
            why: format!(
                "\"{}\" was issued by an authority that is neither held here nor registered with it, and it names no caIssuers address to fetch it from, so nothing can verify a list about it",
                subject
            ),
        };
    }
    Missing {
        kind: "issuer-not-fetched".to_string(),
        refusable: true,
        why: format!(
            "\"{}\" names a caIssuers address and its issuer could not be taken from it — {}",
            subject,
            problems.join("; ")
        ),
    }
}

/// `asRegistered()`.
fn as_registered(mut verdict: Verdict, source: &str) -> Verdict {
    verdict.registered = Some(true);
    verdict.bare = Some(false);
    verdict.source = Some(source.to_string());
    if verdict.refused {
        verdict.why =
            format!("The certificate {} names: {}", source, verdict.why);
        verdict.code = Some(codes::STS_PKI_0129);
    }
    verdict
}

impl Question<'_> {
    /// `issuersFetchedFor()`: up from the leaf through each caIssuers
    /// address, a certificate taken only where it signed the one below.
    async fn issuers_fetched(
        &self,
        leaf: &Arc<Held>,
        offered: &[Arc<Held>],
    ) -> Result<Issuers, Fault> {
        let mut fetched: Vec<Arc<Held>> = Vec::new();
        let mut problems = Vec::new();
        let mut current = leaf.clone();
        for _ in 0..MAX_DEPTH {
            if current.self_signed() || self.locally_issued(&current) {
                break;
            }
            if let Some(held) = signer_of(&current, offered)
                .or_else(|| signer_of(&current, &fetched))
            {
                current = held;
                continue;
            }
            let dial = |uri: &str| self.dialability(uri);
            let urls = ca_issuers(
                current.extension(oid::AUTHORITY_INFO_ACCESS),
                &dial,
            );
            let mut found = None;
            for url in &urls {
                match self.certificates_from(url).await? {
                    Err(why) => problems.push(format!("{}: {}", url, why)),
                    Ok(certs) => {
                        found = signer_of(&current, &certs);
                        if found.is_some() {
                            break;
                        }
                        problems.push(format!(
                            "{}: none of the {} certificate(s) there signed \"{}\"",
                            url,
                            certs.len(),
                            current.subject_line()
                        ));
                    }
                }
            }
            let Some(next) = found else {
                break;
            };
            fetched.push(next.clone());
            current = next;
        }
        let e = self.engine;
        if !fetched.is_empty() && e.rules.applies("saml-signer", None) {
            let ders: Vec<Vec<u8>> =
                fetched.iter().map(|one| one.der.clone()).collect();
            if !e.paths.reaches_held(&leaf.der, &ders)? {
                problems.push(
                    "what its Authority Information Access led to reaches no \
                     anchor this realm holds"
                        .to_string(),
                );
                fetched.clear();
            }
        }
        Ok(Issuers {
            certs: fetched,
            problems,
        })
    }
}

impl Revocation {
    /// `registeredVerdictFor()`. A bare key has nothing to ask about, and
    /// the answer says so rather than `good`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn registered_verdict_for(
        &self,
        material: &Material,
    ) -> Result<Verdict, Fault> {
        let policy = self.policy();
        let source = if material.source.is_empty() {
            "a registered certificate"
        } else {
            &material.source
        };
        let unchecked =
            || Verdict::unasked(Status::Unchecked, false).decide(&policy);
        let named = material.certificate.as_ref();
        let Some(leaf) = named.and_then(held_of) else {
            // A certificate that cannot be read is not the absence of one.
            if policy.refuses_unreadable
                && policy.effective != "off"
                && named.is_some_and(|one| !one.is_empty())
            {
                return Ok(as_registered(unreadable(&policy), source));
            }
            let mut bare = as_registered(unchecked(), source);
            bare.bare = Some(true);
            bare.why = format!(
                "Nothing to check: {} is a bare key with no certificate, so it has no issuer, no serial and no list that could revoke it. Taking it off the entry is the only way to stop it verifying.",
                source
            );
            return Ok(bare);
        };
        if policy.effective == "off" {
            return Ok(as_registered(unchecked(), source));
        }
        let offered = chain_of(&material.chain);
        let found = Question::new(self, None)
            .issuers_fetched(&leaf, &offered)
            .await?;
        let require = policy.require_distribution_point;
        let problems = found.problems;
        let answer = |link: &Link| missing(link, &problems, require);
        let verdict = self
            .verdict_for(
                &Presented {
                    leaf: leaf.der.clone(),
                    chain: offered
                        .iter()
                        .chain(&found.certs)
                        .map(|one| one.der.clone())
                        .collect(),
                    verified: true,
                },
                &Options {
                    issuer_missing: Some(&answer),
                    ..Options::default()
                },
            )
            .await?;
        let mut verdict = as_registered(verdict, source);
        verdict.issuers_fetched =
            Some(found.certs.iter().map(|one| one.subject_line()).collect());
        Ok(verdict)
    }

    /// `registeredKeyVerdictFor()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn registered_key_verdict_for(
        &self,
        jwk: &Json,
        source: &str,
    ) -> Result<Verdict, Fault> {
        self.registered_verdict_for(&Material::of_key(jwk, source))
            .await
    }
}
