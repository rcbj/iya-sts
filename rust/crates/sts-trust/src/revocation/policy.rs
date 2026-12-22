// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What the settings and the mode ask of a revocation check: `policy()`,
//! the readers of `pki.revocation*`, the write rule of
//! `pki.revocationInternalHosts`, and `describePolicy()`.
//!
//! The one-line readers are a hot path and carry no span.

use std::time::Duration;

use serde::Serialize;
use sts_core::errors::{codes, ErrorCode};
use sts_core::settings::{SettingValue, WriteRule};

use super::Revocation;
use crate::rules::Rules;

/// `policy()`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Policy {
    pub configured: String,
    /// `off`, `soft-fail` or `hard-fail`.
    pub effective: String,
    /// Whether a certificate nobody could ever revoke is refused.
    pub require_distribution_point: bool,
    pub require_distribution_point_configured: String,
    pub decided_by: String,
    /// Whether a certificate that cannot be read is refused, whatever
    /// `pki.revocationCheck` says of a status nobody could establish.
    #[serde(skip)]
    pub refuses_unreadable: bool,
}

impl Policy {
    // Hot path: a comparison.
    pub fn hard(&self) -> bool {
        self.effective == "hard-fail"
    }
}

const POLICIES: [&str; 4] = ["auto", "off", "soft-fail", "hard-fail"];

fn text(rules: &Rules, key: &str) -> String {
    rules.settings.text_named(key)
}

fn or_default(value: String, default: &str, known: &[&str]) -> String {
    if known.contains(&value.as_str()) {
        value
    } else {
        default.to_string()
    }
}

/// A count or a duration that has to be at least one.
fn at_least_one(rules: &Rules, key: &str) -> i64 {
    rules.settings.value_of(key).as_int().max(1)
}

/// `policy()`: what is done with a status that could not be established.
#[tracing::instrument(level = "debug", skip_all)]
pub fn policy(rules: &Rules) -> Policy {
    let mut configured = text(rules, "pki.revocationCheck");
    if configured.is_empty() {
        configured = "auto".to_string();
    }
    let decided = configured != "auto" && POLICIES.contains(&&*configured);
    let effective = if decided {
        configured.clone()
    } else if rules.mode.refuses_unknown_revocation_status() {
        "hard-fail".to_string()
    } else {
        "soft-fail".to_string()
    };
    let require = or_default(
        text(rules, "pki.revocationRequireDistributionPoint"),
        "auto",
        &["auto", "on", "off"],
    );
    let decided_by = if configured != "auto" {
        format!("pki.revocationCheck is set to {}", configured)
    } else if rules.mode.enforces_paranoid_pki() {
        "pki.revocationCheck is auto, so the mode decides: product mode \
         hard-fails"
            .to_string()
    } else {
        "pki.revocationCheck is auto, so the mode decides: development mode \
         soft-fails"
            .to_string()
    };
    Policy {
        configured,
        effective,
        require_distribution_point: require == "on"
            || (require == "auto"
                && rules.mode.refuses_unrevocable_certificates()
                && !rules.in_force(None).in_force),
        require_distribution_point_configured: require,
        decided_by,
        refuses_unreadable: rules.mode.refuses_unknown_revocation_status(),
    }
}

/// The settings a fetch and an answer are held to.
impl Revocation {
    pub(super) fn setting_text(&self, key: &str) -> String {
        text(&self.rules, key)
    }

    pub(super) fn skew_ms(&self) -> i64 {
        self.rules
            .settings
            .value_of("pki.revocationClockSkewS")
            .as_int()
            .max(0)
            .saturating_mul(1000)
    }

    pub(super) fn ocsp_max_age_ms(&self) -> i64 {
        at_least_one(&self.rules, "pki.revocationOcspMaxAgeS")
            .saturating_mul(1000)
    }

    pub(super) fn crl_max_age_ms(&self) -> i64 {
        at_least_one(&self.rules, "pki.revocationCrlMaxAgeS")
            .saturating_mul(1000)
    }

    /// `ocspOrder()`: `first`, `after-crl` or `off`.
    pub(super) fn ocsp_order(&self) -> String {
        or_default(
            self.setting_text("pki.revocationOcsp"),
            "first",
            &["first", "after-crl", "off"],
        )
    }

    /// `ldapPolicy()`: `ldaps`, `ldaps-and-ldap` or `off`.
    pub(super) fn ldap_policy(&self) -> String {
        or_default(
            self.setting_text("pki.revocationLdap"),
            "ldaps",
            &["ldaps", "ldaps-and-ldap", "off"],
        )
    }

    pub(super) fn requires_nonce(&self) -> bool {
        self.rules
            .settings
            .value_of("pki.revocationOcspRequireNonce")
            .as_bool()
    }

    pub(super) fn cache_limit(&self) -> usize {
        usize::try_from(at_least_one(
            &self.rules,
            "pki.revocationCrlCacheEntries",
        ))
        .unwrap_or(1)
    }

    pub(super) fn byte_cap(&self) -> usize {
        usize::try_from(at_least_one(&self.rules, "pki.revocationMaxCrlBytes"))
            .unwrap_or(1)
    }

    pub(super) fn fetch_timeout(&self) -> Duration {
        Duration::from_millis(
            at_least_one(&self.rules, "pki.revocationFetchTimeoutMs")
                .unsigned_abs(),
        )
    }

    /// How long a failure is remembered; `None` remembers nothing.
    pub(super) fn failure_memory_ms(&self) -> Option<i64> {
        let seconds = self
            .rules
            .settings
            .value_of("pki.revocationFailureRetryS")
            .as_int();
        (seconds > 0).then(|| seconds.saturating_mul(1000))
    }
}

/// `wholeTopLevelDomain()`: `.com` would name every host of it.
fn whole_top_level_domain(entry: &str) -> bool {
    entry
        .strip_prefix('.')
        .is_some_and(|rest| !rest.contains('.'))
}

fn hosts_of(value: &SettingValue) -> Vec<String> {
    let text = match value {
        SettingValue::List(list) => list.join(","),
        other => other.as_str().to_string(),
    };
    text.split(',')
        .map(|one| one.trim().to_lowercase())
        .filter(|one| !one.is_empty())
        .collect()
}

/// `internalHostsWriteRule()`.
pub struct InternalHostsWriteRule;

impl WriteRule for InternalHostsWriteRule {
    #[tracing::instrument(level = "debug", skip(self, parsed))]
    fn problem(
        &self,
        key: &str,
        parsed: &SettingValue,
        _in_realm: bool,
    ) -> Option<(String, ErrorCode)> {
        if key != "pki.revocationInternalHosts" {
            return None;
        }
        let bare = hosts_of(parsed)
            .into_iter()
            .find(|one| whole_top_level_domain(one))?;
        Some((
            format!(
                "pki.revocationInternalHosts is refused: {} would name every host of a top-level domain. Name the hosts, or a domain of at least two labels (.pki.example.internal).",
                bare
            ),
            codes::STS_PKI_0327,
        ))
    }
}

/// `internalHostListed()`: a host an operator says revocation information
/// is served from inside.
pub(super) fn internal_host_listed(rules: &Rules, host: &str) -> bool {
    let named = host
        .strip_prefix('[')
        .unwrap_or(host)
        .trim_end_matches(']')
        .to_lowercase();
    !named.is_empty()
        && hosts_of(&rules.settings.value_of("pki.revocationInternalHosts"))
            .iter()
            .filter(|one| !whole_top_level_domain(one))
            .any(|one| {
                if one.starts_with('.') {
                    named.ends_with(one)
                } else {
                    named == *one
                }
            })
}

/// `describePolicy()`: the policy as a page draws it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Description {
    pub configured: String,
    pub effective: String,
    pub decided_by: String,
    pub require_distribution_point: bool,
    pub require_distribution_point_configured: String,
    pub not_dialled: Vec<String>,
    pub names_none: String,
    pub consulted_at: Vec<&'static str>,
    pub ocsp: String,
    pub ocsp_requires_nonce: bool,
    pub clock_skew_s: i64,
    pub crl_issuers_file: String,
    pub not_consulted_at: Vec<&'static str>,
    pub ldap: String,
    pub sentence: String,
}

const CONSULTED_AT: [&str; 5] = [
    "GET /tls/sign-in (a session and the recorded authentication)",
    "the main port (the remote XACML PEP and XACML user chains, SCIM's \
     client-certificate scheme, RFC 8705 client authentication)",
    "the SPIRE Server API (the register only)",
    "an RFC 7523 assertion's x5c chain (the register only)",
    "a REGISTERED certificate when it verifies a signature — an RFC 7523 \
     key's x5c, an RFC 7522 certificate, a federation relationship's signing \
     certificate or partner key, a trusted OID4VP issuer certificate",
];

const NOT_CONSULTED_AT: [&str; 5] = [
    "LDAPS 636, which asks for no client certificate",
    "a BARE registered key with no certificate, which names no list",
    "RFC 8705 token binding, which authenticates nobody",
    "a delegated OCSP responder carrying id-pkix-ocsp-nocheck",
    "an end-entity certificate carrying RFC 9608 noRevAvail, whose issuer \
     publishes no revocation information for it (section 4 skips the check)",
];

impl Revocation {
    fn not_dialled_now(&self, p: &Policy) -> Vec<String> {
        let mut out: Vec<&str> = Vec::new();
        match self.ldap_policy().as_str() {
            "off" => out.push(
                "every ldap: and ldaps: address (pki.revocationLdap is off)",
            ),
            "ldaps" => out.push(
                "a plain ldap: address (pki.revocationLdap is ldaps; \
                 ldaps-and-ldap dials it)",
            ),
            _ => {}
        }
        if self.setting_text("pki.revocationLdapDirectory").is_empty() {
            out.push(
                "a distribution point named relative to its CRL issuer \
                 (pki.revocationLdapDirectory names no directory to look it \
                 up in)",
            );
        }
        out.push(
            "a relative name that is a multi-valued RDN, an LDAP URL with no \
             host or a critical extension, and a CRL issuer named with no \
             address (no setting dials these)",
        );
        out.push(
            "any scheme but http, https, ldap and ldaps, and an OCSP \
             responder that is not http or https (RFC 6960 appendix A)",
        );
        if self.ocsp_order() == "off" {
            out.push("every OCSP responder (pki.revocationOcsp is off)");
        }
        let tail = if p.hard() {
            format!(
                " — refused when it is all a certificate names ({})",
                codes::STS_PKI_0188
            )
        } else {
            format!(" — reported, and accepted under {}", p.effective)
        };
        out.iter().map(|one| format!("{}{}", one, tail)).collect()
    }

    fn sentence(&self, p: &Policy) -> String {
        if p.effective == "off" {
            return "CONSULTED NOWHERE: pki.revocationCheck is off, so a \
                    presented certificate is checked against its anchors and \
                    against no list."
                .to_string();
        }
        let order = match self.ocsp_order().as_str() {
            "first" => {
                "by the OCSP responder it names, falling back to the CRL it \
                 names"
            }
            "after-crl" => {
                "by the CRL it names, falling back to the OCSP responder it \
                 names"
            }
            _ => "by the CRL it names (OCSP is off)",
        };
        let plain = if self.ldap_policy() == "ldaps-and-ldap" {
            " (and plain ldap)"
        } else {
            ""
        };
        let configured = &p.require_distribution_point_configured;
        let unknown = if !p.hard() {
            "one whose status could not be established is accepted and \
             reported."
                .to_string()
        } else {
            let nobody = if p.require_distribution_point {
                format!(
                    "; and one — issued by a CA, without RFC 9608 noRevAvail — whose issuer names no list and no responder at all, which nobody could ever revoke ({}, pki.revocationRequireDistributionPoint is {}).",
                    codes::STS_PKI_0190, configured
                )
            } else {
                format!(
                    ". One whose issuer names no list and no responder at all is accepted (pki.revocationRequireDistributionPoint is {}): there is nothing an attacker could block, and nothing that could ever revoke it.",
                    configured
                )
            };
            format!(
                "so is one whose status could not be fetched, verified or trusted as fresh, or that the responder does not know, and one whose only list or responder is at an address this service is configured not to dial ({} — the issuer published a list, and this service's own policy is what stopped it being read){}",
                codes::STS_PKI_0188, nobody
            )
        };
        format!(
            "CONSULTED, {} ({}). A presented certificate this service issued is looked up in its own register — the whole chain, including the tiers it did not send — and one from another authority, for a chain that verified, {}, over http, https or ldaps{}, with delta CRLs merged, indirect CRLs read per issuer, a list's signer fetched from its caIssuers address where nothing here holds it, and a delegated responder's own status asked of its CRL. A REGISTERED certificate is checked the same way when it verifies a signature. A revoked certificate is refused; {} LDAPS 636 requests no client certificate.",
            p.effective.to_uppercase(),
            p.decided_by,
            order,
            plain,
            unknown
        )
    }

    /// `describePolicy()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn describe_policy(&self) -> Description {
        let p = self.policy();
        let configured = p.require_distribution_point_configured.clone();
        let names_none = if p.require_distribution_point {
            format!(
                "REFUSED under hard-fail ({}): a certificate issued by an authority this service does not hold that names no CRL and no OCSP responder, and carries no RFC 9608 noRevAvail, can never be revoked (pki.revocationRequireDistributionPoint is {}).",
                codes::STS_PKI_0190, configured
            )
        } else {
            format!(
                "ACCEPTED: a certificate that names no CRL and no OCSP responder gives an attacker nothing to block, and pki.revocationRequireDistributionPoint is {}{}",
                configured,
                if configured == "off" {
                    " — which accepts certificates nobody can ever revoke."
                } else {
                    ", which accepts it in development mode."
                }
            )
        };
        Description {
            not_dialled: self.not_dialled_now(&p),
            names_none,
            consulted_at: CONSULTED_AT.to_vec(),
            ocsp: self.ocsp_order(),
            ocsp_requires_nonce: self.requires_nonce(),
            clock_skew_s: self.skew_ms() / 1000,
            crl_issuers_file: self.setting_text("pki.revocationCrlIssuersFile"),
            not_consulted_at: NOT_CONSULTED_AT.to_vec(),
            ldap: self.ldap_policy(),
            sentence: self.sentence(&p),
            configured: p.configured,
            effective: p.effective,
            decided_by: p.decided_by,
            require_distribution_point: p.require_distribution_point,
            require_distribution_point_configured: configured,
        }
    }
}
