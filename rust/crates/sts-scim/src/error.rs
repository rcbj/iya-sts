// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What a SCIM operation can fail with, and the Error body a client reads
//! (RFC 7644 section 3.12; `Scim.sendScimError()`).
//!
//! **THE CODE IS RECORDED AND NEVER SENT** (root `CLAUDE.md`, *Every failure
//! has an error code*): [`ScimError::code`] is for the audit row and the log
//! line, and [`ScimError::body`] does not carry it.

use serde_json::{json, Value};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;

/// The schema of an Error body.
pub const ERROR_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:Error";

/// RFC 7644 section 3.12's `scimType` values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScimType {
    Uniqueness,
    TooMany,
    InvalidFilter,
    Mutability,
    InvalidSyntax,
    InvalidPath,
    NoTarget,
    InvalidValue,
}

impl ScimType {
    // A hot path: a table lookup, so no span.
    /// The value as the body spells it.
    pub fn as_str(self) -> &'static str {
        match self {
            ScimType::Uniqueness => "uniqueness",
            ScimType::TooMany => "tooMany",
            ScimType::InvalidFilter => "invalidFilter",
            ScimType::Mutability => "mutability",
            ScimType::InvalidSyntax => "invalidSyntax",
            ScimType::InvalidPath => "invalidPath",
            ScimType::NoTarget => "noTarget",
            ScimType::InvalidValue => "invalidValue",
        }
    }

    // Which status a value belongs to; Table 9 lists every other one
    // under 400.
    fn status(self) -> u16 {
        match self {
            ScimType::Uniqueness => 409,
            ScimType::TooMany => 413,
            _ => 400,
        }
    }
}

/// The statuses an Error body may carry.
const STATUSES: [u16; 11] =
    [307, 308, 400, 401, 403, 404, 409, 412, 413, 500, 501];

/// A refusal in SCIM's own shape.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{status}: {detail}")]
pub struct ScimError {
    /// The HTTP status.
    pub status: u16,
    /// The detail error keyword, where the refusal has one.
    pub scim_type: Option<ScimType>,
    /// The sentence the client reads.
    pub detail: String,
    /// The code it is recorded under, where the refusal has one of its own.
    pub code: Option<ErrorCode>,
}

impl ScimError {
    // A hot path: builds a refusal's value, so no span.
    /// A refusal recorded under no code of its own.
    pub fn new(
        status: u16,
        scim_type: Option<ScimType>,
        detail: impl Into<String>,
    ) -> ScimError {
        ScimError {
            status,
            scim_type,
            detail: detail.into(),
            code: None,
        }
    }

    // A hot path, as `new()`.
    /// The same refusal, recorded under a code.
    pub fn coded(mut self, code: ErrorCode) -> ScimError {
        self.code = Some(code);
        self
    }

    /// The code the answer is recorded under: its own, or the one for its
    /// class of status.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn recorded_as(&self) -> ErrorCode {
        self.code.unwrap_or(if self.status >= 500 {
            codes::STS_SCIM_0022
        } else {
            codes::STS_SCIM_0021
        })
    }

    /// `sendScimError()`'s check: a status and a keyword RFC 7644 section
    /// 3.12 allows together, or the same sentence as a 500.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn sendable(self) -> ScimError {
        let paired = self.scim_type.is_none_or(|t| t.status() == self.status);
        if paired && STATUSES.contains(&self.status) {
            return self;
        }
        tracing::error!(
            "{}scim: a SCIM error with status {} and scimType {} (raised as \
             {}) is not one RFC 7644 section 3.12 allows, and was sent as \
             500.",
            tag(codes::STS_SCIM_0075),
            self.status,
            self.scim_type.map_or("(none)", ScimType::as_str),
            self.code.map_or("no code", |c| c.as_str()),
        );
        ScimError::new(500, None, self.detail).coded(codes::STS_SCIM_0075)
    }

    /// The Error body, its members in the order Node writes them.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn body(&self) -> Value {
        let mut out = json!({
            "schemas": [ERROR_SCHEMA],
            "status": self.status.to_string(),
        });
        if let Some(t) = self.scim_type {
            out["scimType"] = json!(t.as_str());
        }
        if !self.detail.is_empty() {
            out["detail"] = json!(self.detail);
        }
        out
    }
}

/// Why a step stopped: a refusal already in SCIM's shape, or a value that
/// is not what its schema says, whose status depends on who asked — an
/// `invalidValue` where a client sent it, a 500 where the service did.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Thrown {
    /// Already a refusal.
    #[error(transparent)]
    Scim(#[from] ScimError),
    /// A value of the wrong kind, said in a sentence.
    #[error("{0}")]
    Type(String),
}

impl Thrown {
    // A hot path: builds a value, so no span.
    /// A refusal, from its parts.
    pub fn scim(
        status: u16,
        scim_type: Option<ScimType>,
        detail: impl Into<String>,
    ) -> Thrown {
        Thrown::Scim(ScimError::new(status, scim_type, detail))
    }

    // A hot path, as `scim()`.
    /// The sentence, with something added at its end.
    pub fn and(mut self, more: &str) -> Thrown {
        match &mut self {
            Thrown::Scim(e) => e.detail.push_str(more),
            Thrown::Type(text) => text.push_str(more),
        }
        self
    }

    /// What a value from a client that does not fit its schema is:
    /// 400 `invalidValue`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn as_invalid_value(self) -> ScimError {
        match self {
            Thrown::Scim(e) => e,
            Thrown::Type(text) => {
                ScimError::new(400, Some(ScimType::InvalidValue), text)
            }
        }
    }

    /// What reaches `sendScimError()`: anything that is not a refusal is a
    /// 500, under its own code.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn into_error(self) -> ScimError {
        match self {
            Thrown::Scim(e) => e,
            Thrown::Type(text) => {
                ScimError::new(500, None, text).coded(codes::STS_SCIM_0020)
            }
        }
    }
}
