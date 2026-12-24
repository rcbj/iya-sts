// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Why something asked of the datasets was not done.

use sts_core::errors::{codes, ErrorCode};
use sts_store::{driver::Fault, StoreError};

/// A refusal: the code an operator reads, and the sentence the caller does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub code: ErrorCode,
    pub why: String,
    pub dataset: String,
    /// The version recorded as refused, if one was.
    pub version: String,
    /// The store did not answer: nothing is wrong with what was asked.
    pub fault: bool,
}

impl Refusal {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(code: ErrorCode, why: impl Into<String>) -> Refusal {
        Refusal {
            code,
            why: why.into(),
            dataset: String::new(),
            version: String::new(),
            fault: false,
        }
    }

    /// The store failed. What it can never hold is refused, and is no
    /// fault: sent again, it is refused again.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn store(e: StoreError) -> Refusal {
        Refusal {
            fault: e.fault != Fault::Permanent,
            ..Refusal::new(codes::STS_RISK_0005, e.message)
        }
    }

    /// The same, of a dataset.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn of(mut self, dataset: &str, version: &str) -> Refusal {
        self.dataset = dataset.to_string();
        self.version = version.to_string();
        self
    }
}
