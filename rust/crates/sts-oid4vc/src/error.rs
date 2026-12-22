// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What went wrong, in words, and the operator's code where Node marks one.
//! The code is recorded by the caller and never sent, so it is never in the
//! message.

use sts_core::errors::ErrorCode;
use sts_crypto::CryptoError;

/// A refusal or a failure of this crate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VcError {
    pub message: String,
    pub code: Option<ErrorCode>,
    /// `credentialRequestDenied`: OpenID4VCI section 8.3.1.2's
    /// `credential_request_denied` is the answer at the credential
    /// endpoint.
    pub credential_request_denied: bool,
}

impl VcError {
    /// A refusal with no code of its own; the caller marks the one its
    /// endpoint records.
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn new(message: impl Into<String>) -> VcError {
        VcError {
            message: message.into(),
            code: None,
            credential_request_denied: false,
        }
    }

    /// A refusal Node marks with a code.
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn coded(message: impl Into<String>, code: ErrorCode) -> VcError {
        VcError {
            code: Some(code),
            ..VcError::new(message)
        }
    }
}

impl std::fmt::Display for VcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for VcError {}

impl From<CryptoError> for VcError {
    fn from(e: CryptoError) -> VcError {
        VcError {
            code: e.code(),
            ..VcError::new(e.0)
        }
    }
}

pub type VcResult<T> = Result<T, VcError>;
