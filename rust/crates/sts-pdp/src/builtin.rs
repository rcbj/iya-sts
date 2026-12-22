// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The built-in policies: what decides in a realm that stored none of its
//! own. They are CALLED rather than seeded, as Node's are, so every realm
//! has them with nothing written down and nothing to delete.
//!
//! Node builds each from a template with every parameter at its default
//! (`templates.build(id, {}, { name })`). The documents here are what those
//! builds are, exported as XACML 3.0 XML by `tests/tools/pdp-vectors.js`
//! (`STS_WRITE_POLICIES`) and read by the engine's own reader; only the
//! identifier prefix depends on the name, and it is filled in here. The
//! template catalogue, with the parameters an administrator may answer, is
//! the policy editor's and is not ported (README.md).

use std::sync::Arc;

use sts_cache::{BoundedLru, LruOptions};
use sts_xacml::policy::PolicyNode;
use sts_xacml::xml;

/// What stands for `urn:sts:xacml:policy:<slug>` in an exported document.
const BASE: &str = "urn:sts:xacml:policy:sts-built-in-name";

/// Documents kept parsed: four kinds under the names realms give them.
const KEPT: usize = 256;

/// The policies this service carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BuiltIn {
    /// `role-issuance`: whether anything may be issued, and the verdicts on
    /// scopes, exchanges, transfers and passkeys.
    Issuance,
    /// `access-control`: who reaches the service's own surfaces.
    Access,
    /// `risk-response`: what a rise in a person's risk sets off.
    RiskResponse,
    /// `signal-response`: what a received security event sets off.
    SignalResponse,
}

impl BuiltIn {
    /// Every one of them.
    pub const ALL: [BuiltIn; 4] = [
        BuiltIn::Issuance,
        BuiltIn::Access,
        BuiltIn::RiskResponse,
        BuiltIn::SignalResponse,
    ];

    /// The template's id, which is also the policy's name where the setting
    /// names none.
    pub const fn template(self) -> &'static str {
        match self {
            BuiltIn::Issuance => "role-issuance",
            BuiltIn::Access => "access-control",
            BuiltIn::RiskResponse => "risk-response",
            BuiltIn::SignalResponse => "signal-response",
        }
    }

    /// The setting that names the policy in force.
    pub const fn setting(self) -> &'static str {
        match self {
            BuiltIn::Issuance => "xacml.issuancePolicy",
            BuiltIn::Access => "xacml.accessPolicy",
            BuiltIn::RiskResponse => "xacml.riskResponsePolicy",
            BuiltIn::SignalResponse => "xacml.signalResponsePolicy",
        }
    }

    /// The exported document.
    const fn exported(self) -> &'static str {
        match self {
            BuiltIn::Issuance => include_str!("../policies/role-issuance.xml"),
            BuiltIn::Access => include_str!("../policies/access-control.xml"),
            BuiltIn::RiskResponse => {
                include_str!("../policies/risk-response.xml")
            }
            BuiltIn::SignalResponse => {
                include_str!("../policies/signal-response.xml")
            }
        }
    }

    /// The document as it is under a policy name.
    #[tracing::instrument(level = "debug")]
    pub fn document(self, name: &str) -> String {
        without_licence(self.exported())
            .replace(BASE, &format!("urn:sts:xacml:policy:{}", slug(name)))
    }
}

/// A document of `policies/` as Node has it: without the licence lines the
/// file carries after its declaration.
/// A hot path, so it carries no span (the logging rule's exemption).
pub fn without_licence(file: &str) -> String {
    let marker = "<!--\nSPDX-";
    let end = "-->\n";
    let Some(from) = file.find(marker) else {
        return file.to_string();
    };
    match file[from..].find(end) {
        Some(to) => {
            let rest = &file[from + to + end.len()..];
            format!("{}{rest}", &file[..from])
        }
        None => file.to_string(),
    }
}

/// `PolicyBuilders.slug()`: lower case, each run of anything but a letter or
/// a digit one dash, none at the ends, and `x` for nothing.
/// A hot path, so it carries no span (the logging rule's exemption).
pub fn slug(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for c in name.to_lowercase().chars() {
        if c.is_ascii_lowercase() || c.is_ascii_digit() {
            out.push(c);
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    let out = out.trim_matches('-');
    if out.is_empty() {
        "x".to_string()
    } else {
        out.to_string()
    }
}

/// The built-in policies, parsed once per name.
pub struct BuiltInPolicies {
    held: BoundedLru<(BuiltIn, String), Arc<PolicyNode>>,
}

impl Default for BuiltInPolicies {
    fn default() -> BuiltInPolicies {
        BuiltInPolicies::new()
    }
}

impl BuiltInPolicies {
    #[tracing::instrument(level = "debug")]
    pub fn new() -> BuiltInPolicies {
        let options = LruOptions::new("xacml.built-in-policies", || KEPT);
        BuiltInPolicies {
            held: BoundedLru::new(options, None),
        }
    }

    /// The policy under a name. The error is a defect of this build rather
    /// than a configuration, and its callers refuse on it.
    /// A hot path, so it carries no span (the logging rule's exemption).
    pub fn policy(
        &self,
        kind: BuiltIn,
        name: &str,
    ) -> Result<Arc<PolicyNode>, String> {
        let key = (kind, slug(name));
        if let Some(found) = self.held.get(&key) {
            return Ok(found);
        }
        let policy = xml::parse_policy(&kind.document(name))
            .map_err(|e| e.message.clone())?;
        let policy = Arc::new(policy);
        self.held.insert(key, policy.clone());
        Ok(policy)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn a_slug_is_nodes() {
        assert_eq!(slug("role-issuance"), "role-issuance");
        assert_eq!(slug("  My Policy (2) "), "my-policy-2");
        assert_eq!(slug("---"), "x");
        assert_eq!(slug(""), "x");
    }

    #[test]
    fn every_built_in_document_parses_under_its_own_name() {
        let policies = BuiltInPolicies::new();
        for kind in BuiltIn::ALL {
            let policy = policies.policy(kind, "House Rules").unwrap();
            assert!(policy.id().contains("house-rules"), "{}", policy.id());
            assert!(!kind.document("a").contains(BASE));
        }
    }
}
