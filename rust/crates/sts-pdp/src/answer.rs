// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What an enforcement point answers.

use serde_json::{json, Map, Value};
use sts_core::errors::ErrorCode;
use sts_xacml::request::Response;

use crate::js::Object;
use crate::say::Why;

/// An issuance or access decision, as Node's points answer one. The members
/// every answer has are fields; what one kind of answer adds — `risk`,
/// `device`, `scopes`, `conditionalAccess` — is in [`Answer::detail`] under
/// Node's name.
#[derive(Debug, Clone, PartialEq)]
pub struct Answer {
    pub allowed: bool,
    pub decision: String,
    pub why: Why,
    pub roles: Vec<String>,
    pub required: Vec<String>,
    /// The policy that decided; `None` where none was asked.
    pub policy: Option<String>,
    /// The error code Node marks on the answer, which is an operator's and
    /// is never part of what a client is sent.
    pub code: Option<ErrorCode>,
    pub detail: Object,
}

impl Answer {
    /// The gate's `allow(why)`: nothing was asked of any policy.
    /// A hot path, so it carries no span (the logging rule's exemption).
    pub fn unasked(why: impl Into<Why>) -> Answer {
        Answer {
            allowed: true,
            decision: "NotApplicable".to_string(),
            why: why.into(),
            roles: Vec::new(),
            required: Vec::new(),
            policy: None,
            code: None,
            detail: Map::new(),
        }
    }

    /// A refusal no policy was asked for.
    /// A hot path, so it carries no span (the logging rule's exemption).
    pub fn refused(
        decision: &str,
        why: impl Into<Why>,
        code: Option<ErrorCode>,
    ) -> Answer {
        Answer {
            allowed: false,
            decision: decision.to_string(),
            code,
            ..Answer::unasked(why)
        }
    }

    /// Adds a member under Node's name.
    /// A hot path, so it carries no span (the logging rule's exemption).
    pub fn with(mut self, name: &str, value: Value) -> Answer {
        self.detail.insert(name.to_string(), value);
        self
    }

    /// The answer as Node's object, `why` in words and `said` where a
    /// sentence can be translated (`issuance_gate.js`'s `asText()`).
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn to_json(&self) -> Value {
        let mut out = self.detail.clone();
        let mut set = |name: &str, value: Value| {
            out.insert(name.to_string(), value);
        };
        set("allowed", json!(self.allowed));
        set("decision", json!(self.decision));
        set("why", json!(self.why.text()));
        if let Some(sentence) = self.why.sentence() {
            set("said", sentence.to_json());
        }
        set("roles", json!(self.roles));
        set("required", json!(self.required));
        set("policy", json!(self.policy));
        Value::Object(out)
    }
}

/// `answer.status`.
/// A hot path, so it carries no span (the logging rule's exemption).
pub fn status_json(answer: &Response) -> Value {
    let mut status = json!({ "code": answer.status.code.uri() });
    if let Some(message) = &answer.status.message {
        status["message"] = json!(message);
    }
    status
}
