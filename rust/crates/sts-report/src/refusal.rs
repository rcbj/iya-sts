// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A refusal of the reports: Node's `{ ok: false, code, error, description }`.

use sts_core::errors::ErrorCode;
use sts_core::log::tag;

/// Why something was not done. The code is recorded and never sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub code: ErrorCode,
    /// The token a caller reads.
    pub error: String,
    pub description: String,
    /// A read refused as unbounded, which `mode: auto` makes a job of.
    pub unbounded: bool,
}

impl Refusal {
    #[tracing::instrument(level = "debug", skip(description))]
    pub fn new(
        code: ErrorCode,
        error: &str,
        description: impl Into<String>,
    ) -> Refusal {
        Refusal {
            code,
            error: error.to_string(),
            description: description.into(),
            unbounded: false,
        }
    }

    /// The same, written in the log.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn logged(self) -> Refusal {
        tracing::warn!("{}report: {}", tag(self.code), self.description);
        self
    }

    /// The same, as one a job could still answer.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn as_unbounded(mut self) -> Refusal {
        self.unbounded = true;
        self
    }
}
