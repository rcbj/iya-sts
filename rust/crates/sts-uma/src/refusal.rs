// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A refusal: what a client is told, and the code it is recorded under,
//! which no client is told.

use serde_json::{Map, Value as Json};
use sts_core::errors::ErrorCode;

#[derive(Clone, Debug, PartialEq)]
pub struct Refusal {
    pub status: u16,
    pub code: ErrorCode,
    /// The protocol's own word for it, or `""` for none.
    pub error: &'static str,
    pub why: String,
    /// The other members of the answer: a new ticket, the claims needed.
    pub extra: Map<String, Json>,
}

impl Refusal {
    /// A plain constructor, so it carries no span.
    pub fn new(
        status: u16,
        code: ErrorCode,
        error: &'static str,
        why: impl Into<String>,
    ) -> Refusal {
        Refusal {
            status,
            code,
            error,
            why: why.into(),
            extra: Map::new(),
        }
    }

    /// The same, with a member more. A plain setter: no span.
    #[must_use]
    pub fn with(mut self, name: &str, value: Json) -> Refusal {
        self.extra.insert(name.to_string(), value);
        self
    }
}
