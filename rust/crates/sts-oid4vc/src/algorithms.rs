// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `vc_algorithms.ts`: which algorithms a credential, a request and a
//! presentation may be signed with here — `oid4vc.walletCompatibility`,
//! which turns the post-quantum ones off, and the realm's own sign list.

use std::sync::Arc;

use serde_json::Value as Json;
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_crypto::algorithms::Cause;
use sts_crypto::jws_alg::JwsAlg;
use sts_oauth::js::node_segment_json;

use crate::js;
use crate::ports::{JosePolicy, Settings};
use crate::VcError;

/// `VcAlgorithms`, over the ambient realm.
#[derive(Clone)]
pub struct Algorithms {
    settings: Arc<dyn Settings>,
    policy: Arc<dyn JosePolicy>,
}

/// `isPqJwsAlg()`.
fn post_quantum(alg: &str) -> bool {
    JwsAlg::by_name(alg).is_some_and(JwsAlg::is_post_quantum)
}

/// `isEddsaJwsAlg()`. A hot path of every list: no span.
pub(crate) fn is_eddsa(alg: &str) -> bool {
    matches!(alg, "EdDSA" | "Ed25519" | "Ed448")
}

impl Algorithms {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(
        settings: Arc<dyn Settings>,
        policy: Arc<dyn JosePolicy>,
    ) -> Algorithms {
        Algorithms { settings, policy }
    }

    // A hot path of every list: no span.
    pub(crate) fn settings(&self) -> &dyn Settings {
        self.settings.as_ref()
    }

    // A hot path of every list: no span.
    pub(crate) fn policy(&self) -> &dyn JosePolicy {
        self.policy.as_ref()
    }

    /// `walletCompatibility()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn wallet_compatibility(&self) -> bool {
        self.settings.flag("oid4vc.walletCompatibility")
    }

    /// `turnedOff(alg)`: a post-quantum algorithm in compatibility mode.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn turned_off(&self, alg: &str) -> bool {
        post_quantum(alg) && self.wallet_compatibility()
    }

    /// `offered(list)`: a list as a metadata document may advertise it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn offered<S: AsRef<str>>(&self, list: &[S]) -> Vec<String> {
        let on = self.policy.post_quantum_on() && !self.wallet_compatibility();
        list.iter()
            .map(|alg| alg.as_ref().to_string())
            .filter(|alg| on || !post_quantum(alg))
            .collect()
    }

    /// `signingRefusal(alg, asker)`: why nothing is signed with `alg` in
    /// compatibility mode; `asker` is the setting that names it.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn signing_refusal(&self, alg: &str, asker: &str) -> Option<VcError> {
        if !self.turned_off(alg) {
            return None;
        }
        tracing::error!(
            "{}oid4vc: {} names {}, and oid4vc.walletCompatibility is on, so \
             nothing is signed with it.",
            tag(codes::STS_VC_0152),
            asker,
            alg
        );
        Some(VcError::coded(
            format!(
                "{} names {}, a post-quantum algorithm, and this realm is in \
                 wallet compatibility mode (oid4vc.walletCompatibility), \
                 which signs nothing with one.",
                asker, alg
            ),
            codes::STS_VC_0152,
        ))
    }

    /// `credentialAlg()`: the algorithm credentials are signed with, which
    /// `keys.pqcOnly` replaces when it is what refuses the configured one
    /// (`underPqcOnly()`).
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn credential_alg(&self) -> String {
        let named = self.settings.text("oid4vci.credentialSigningAlgorithm");
        let alg = if named.is_empty() {
            "RS256".to_string()
        } else {
            named
        };
        let refused = self
            .policy
            .sign_cause(&alg)
            .is_some_and(|cause| cause.code == codes::STS_KEYS_0191);
        if refused {
            self.policy.default_alg()
        } else {
            alg
        }
    }

    /// `unlistedCause(alg)`: why `keys.signingAlgorithms` refuses it.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn unlisted_cause(&self, alg: &str) -> Option<Cause> {
        self.policy
            .sign_cause(alg)
            .filter(|cause| cause.code == codes::STS_KEYS_0166)
    }

    /// `credentialRefusal(alg, asker)`: a credential is not signed with an
    /// algorithm the realm does not list; at the credential endpoint the
    /// answer is `credential_request_denied`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn credential_refusal(
        &self,
        alg: &str,
        asker: &str,
    ) -> Option<VcError> {
        let cause = self.unlisted_cause(alg)?;
        tracing::error!(
            "{}oid4vc: {} names {}, so nothing is signed with it: {}",
            tag(codes::STS_KEYS_0166),
            asker,
            alg,
            cause.message
        );
        let message = format!("{} names {}: {}", asker, alg, cause.message);
        Some(VcError {
            credential_request_denied: true,
            ..VcError::coded(message, codes::STS_KEYS_0166)
        })
    }

    /// `acceptanceRefusal(alg, what)`: why something a wallet sent is not
    /// accepted in compatibility mode.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn acceptance_refusal(&self, alg: &str, what: &str) -> Option<VcError> {
        if !self.turned_off(alg) {
            return None;
        }
        tracing::info!(
            "{}oid4vc: {} is signed with {}, which \
             oid4vc.walletCompatibility refuses.",
            tag(codes::STS_VC_0153),
            what,
            alg
        );
        Some(VcError::coded(
            format!(
                "{} is signed with {}, a post-quantum algorithm, and this \
                 realm is in wallet compatibility mode, which accepts none.",
                what, alg
            ),
            codes::STS_VC_0153,
        ))
    }
}

/// `algOf(jws)`: the `alg` an UNVERIFIED compact JWS names, or empty. It
/// chooses a refusal's words and never a verification algorithm.
#[tracing::instrument(level = "debug", skip_all)]
pub fn alg_of(jws: &str) -> String {
    let segment = jws.split('.').next().unwrap_or("");
    match node_segment_json(segment) {
        Ok(Json::Object(header)) => js::or_empty(header.get("alg")),
        _ => String::new(),
    }
}
