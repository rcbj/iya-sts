// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A path to the anchors this service holds by name (`pki.js`'s
//! `namedAnchors()`, `certificate_trust.ts`'s `assignedAnchors()` and
//! `reachesHeld()`).

use std::sync::Arc;

use sts_pki::path::build::{verify_path_to_anchors, PathOptions, PathVerdict};
use sts_pki::path::entry::Entry;
use sts_pki::path::rules::RuleOptions;

use crate::checks::Ask;
use crate::material::der_of_pem;
use crate::ports::{Clock, OwnAuthorities};
use crate::rules::Rules;
use crate::truststores::{self, Context, Truststores};
use crate::{use_cases, Fault};

/// Anchors and intermediates as DER: an `Entry` is parsed where it is used
/// and never held across a wait.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Anchors {
    pub anchors: Vec<Vec<u8>>,
    pub intermediates: Vec<Vec<u8>>,
    /// The truststores they came from, where a use case named them.
    pub names: Vec<String>,
}

/// Where a path may end.
pub struct Paths {
    pub rules: Arc<Rules>,
    pub truststores: Arc<Truststores>,
    pub own: Arc<dyn OwnAuthorities>,
    pub clock: Arc<dyn Clock>,
}

/// The anchors as the path builder takes them; one that cannot be read is
/// left out.
// Hot path: asked of every certificate, and no span.
pub(crate) fn entries(ders: &[Vec<u8>]) -> Vec<Entry> {
    ders.iter().filter_map(|d| Entry::from_der(d)).collect()
}

impl Paths {
    /// A caller's options, as the path builder reads them.
    // Hot path: asked of every certificate, and no span.
    pub(crate) fn options(&self, ask: &Ask) -> PathOptions {
        PathOptions {
            rules: RuleOptions {
                allow_critical: ask.allow_critical.clone(),
                allow_sha1: ask.allow_sha1,
                policy: ask.policy.clone(),
                ..self.rules.path_rules()
            },
            now_ms: ask.now_ms.unwrap_or_else(|| self.clock.now_ms()),
            skew_ms: ask.skew_ms,
        }
    }

    /// `assignedAnchors()`: what the truststores assigned to the purpose's
    /// use case hold; nothing for one no truststore is assigned to.
    #[tracing::instrument(level = "debug", skip(self, ask))]
    pub fn assigned(&self, purpose: &str, ask: &Ask) -> Result<Anchors, Fault> {
        let row = use_cases::for_purpose(purpose, &ask.variant)
            .filter(|row| row.assignable());
        let Some(row) = row else {
            return Ok(Anchors::default());
        };
        let realm = self.rules.realm_id(ask.realm.as_deref());
        let mut context = ask.trust_context.clone();
        if context.purpose.is_empty() {
            context = Context {
                purpose: purpose.to_string(),
                ..context
            };
        }
        let got = self.truststores.resolve(
            &row.id,
            &truststores::Ask {
                realm: Some(&realm),
                expand_system: true,
                context,
            },
        )?;
        let ders = |pems: &[String]| {
            pems.iter()
                .filter_map(|p| der_of_pem(p))
                .collect::<Vec<_>>()
        };
        Ok(Anchors {
            anchors: ders(&got.anchors),
            intermediates: ders(&got.intermediates),
            names: got.names,
        })
    }

    /// `namedAnchors('signer-truststore')`: the truststores assigned to the
    /// purpose, or the realm's signer truststore itself.
    #[tracing::instrument(level = "debug", skip(self, ask))]
    pub fn signers(&self, purpose: &str, ask: &Ask) -> Result<Anchors, Fault> {
        if use_cases::for_purpose(purpose, &ask.variant)
            .is_some_and(|row| row.assignable())
        {
            return self.assigned(purpose, ask);
        }
        let realm = self.rules.realm_id(ask.realm.as_deref());
        let held = self
            .truststores
            .signers()
            .anchors_for(Some(&realm), purpose)?;
        Ok(Anchors {
            anchors: held.anchors,
            intermediates: held.intermediates,
            names: Vec::new(),
        })
    }

    /// `namedAnchors('realm')`: this service's own Root.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn realm(&self, realm: Option<&str>) -> Anchors {
        Anchors {
            anchors: self
                .own
                .trust_anchors(&self.rules.realm_id(realm))
                .iter()
                .filter_map(|pem| der_of_pem(pem))
                .collect(),
            ..Anchors::default()
        }
    }

    /// `verifyPathToAnchors()` with the intermediates offered and those
    /// held beside the anchors.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn build(
        &self,
        leaf: &[u8],
        offered: &[Vec<u8>],
        to: &Anchors,
        ask: &Ask,
    ) -> PathVerdict {
        let mut between = offered.to_vec();
        between.extend(to.intermediates.iter().cloned());
        verify_path_to_anchors(
            leaf,
            &between,
            &entries(&to.anchors),
            &self.options(ask),
        )
    }

    /// `reachesHeld()`: whether what an Authority Information Access led to
    /// ends at an anchor this realm holds. A certificate fetched from an
    /// address its own holder wrote vouches for nothing by being there.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn reaches_held(
        &self,
        leaf: &[u8],
        issuers: &[Vec<u8>],
    ) -> Result<bool, Fault> {
        let ask = Ask::default();
        let signers = self.signers("saml-signer", &ask)?;
        Ok(self.build(leaf, issuers, &signers, &ask).ok
            || self.build(leaf, issuers, &self.realm(None), &ask).ok)
    }
}
