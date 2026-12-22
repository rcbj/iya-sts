// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `saml/signing_failure.ts` (#1865): a signature that could not be made is
//! a document that is NOT SENT.
//!
//! Every signer in this crate answers `Result<_, SigningFailure>`, so there
//! is no value a caller could send by mistake: until #1865 each one logged
//! the failure and handed the document back unsigned, in every mode, on the
//! argument that the peer would refuse it. The profiles require the
//! signature exactly because one may not. The only road to an unsigned
//! document is a caller that passes no signer, which is the setting
//! (`saml2.signResponse`, `sign: false`) and not a failure.
//!
//! [`SigningFailure::refuse`] writes the operator's line under the signer's
//! code where the failure is detected. This crate holds no audit log, so the
//! `protocol.failure` row is the door's: it marks [`SigningFailure::code`]
//! on its response.

use sts_core::errors::ErrorCode;

/// What a signer answers when a signature it must make cannot be made.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SigningFailure {
    /// STS-SAML-0013, 0014, 0023, 0024 or 0033.
    pub code: ErrorCode,
    /// What was not sent: "SAML 2.0 Response", "SAML 1.1 assertion".
    pub what: String,
    /// Why, for the log only.
    pub reason: String,
}

impl SigningFailure {
    /// `SigningFailure.refuse(code, what, cause, refusal)`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn refuse(code: ErrorCode, what: &str, reason: &str) -> SigningFailure {
        tracing::error!(
            "{}{} could not be signed and was NOT sent: {}",
            sts_core::log::tag(code.as_str()),
            what,
            reason
        );
        SigningFailure {
            code,
            what: what.to_string(),
            reason: reason.to_string(),
        }
    }
}

impl std::fmt::Display for SigningFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} could not be signed: {}", self.what, self.reason)
    }
}

impl std::error::Error for SigningFailure {}
