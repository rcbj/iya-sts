// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What every GNAP rule answers when it refuses: the operator's code, the
//! sentence, and the GNAP error a client is told (RFC 9635 section 3.6).

use std::fmt;

use serde_json::Value as Json;
use sts_core::errors::{codes, ErrorCode};

/// The `continue` member a refusal carries when the grant goes on. It holds a
/// continuation token.
#[derive(Clone, PartialEq, Eq)]
pub struct KeepGoing(pub Json);

/// Never the token.
impl fmt::Debug for KeepGoing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeepGoing")
    }
}

/// A refusal. The code is recorded, never sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub code: ErrorCode,
    pub why: String,
    /// The GNAP error code of the answer.
    pub gnap_error: &'static str,
    /// The HTTP status, where the rule decides it itself.
    pub status: Option<u16>,
    /// What the client goes on with, where the grant is not over.
    pub keep_going: Option<Box<KeepGoing>>,
}

impl Refusal {
    /// A refusal answered `invalid_request`.
    // A hot path, built on every refusal: no span.
    pub fn new(code: ErrorCode, why: impl Into<String>) -> Refusal {
        Refusal {
            code,
            why: why.into(),
            gnap_error: "invalid_request",
            status: None,
            keep_going: None,
        }
    }

    /// Something that ought not to fail did. Nothing was granted.
    // A hot path, as above: no span.
    pub fn failed(why: impl Into<String>) -> Refusal {
        Refusal::new(codes::STS_GNAP_0160, why)
            .answered("request_denied")
            .status(500)
    }

    /// The same refusal under another GNAP error.
    // A hot path, as above: no span.
    pub fn answered(mut self, gnap_error: &'static str) -> Refusal {
        self.gnap_error = gnap_error;
        self
    }

    /// The same refusal with its HTTP status.
    // A hot path, as above: no span.
    pub fn status(mut self, status: u16) -> Refusal {
        self.status = Some(status);
        self
    }

    /// The same refusal of a grant that goes on.
    // A hot path, as above: no span.
    pub fn keep_going(mut self, member: Json) -> Refusal {
        self.keep_going = Some(Box::new(KeepGoing(member)));
        self
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.why)
    }
}

impl std::error::Error for Refusal {}
