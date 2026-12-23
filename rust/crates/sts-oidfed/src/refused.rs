// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Why a document or a request was refused.

use sts_core::errors::ErrorCode;

/// A refusal: the operator's code, which is recorded and never sent, and
/// the sentence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refused {
    pub code: ErrorCode,
    pub why: String,
}

impl Refused {
    // A hot path, built on every refusal of a hostile document; no span.
    pub fn new(code: ErrorCode, why: impl Into<String>) -> Refused {
        Refused {
            code,
            why: why.into(),
        }
    }
}

/// A refusal with the federation error a caller is told (OpenID Federation
/// 1.1, section 8.9) and the status it is told it with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Denied {
    pub code: ErrorCode,
    pub why: String,
    pub error: String,
    pub status: u16,
}

impl Denied {
    // A hot path, built on every refused request; no span.
    pub fn new(
        code: ErrorCode,
        why: impl Into<String>,
        error: &str,
        status: u16,
    ) -> Denied {
        Denied {
            code,
            why: why.into(),
            error: error.to_string(),
            status,
        }
    }
}
