// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! FINE-GRAINED AUTHORIZATION AT ISSUANCE (#564, `authorization_details.ts`'s
//! `fineGrainedRefusal()`).
//!
//! A detail whose type belongs to an application that enforces fine-grained
//! authorization is granted only where that application's own policy permits
//! it. The policy is another crate's, so it is asked through [`FineGrained`],
//! which the service fills in once its policies are there. **An empty slot
//! refuses**: such a detail is then undecided, and is not issued.
//!
//! One question for each detail, in order, and the first refusal answers: a
//! grant is all of its details or nothing.

use std::sync::{Arc, OnceLock};

use serde_json::{Map, Value as Json};
use sts_core::errors::{codes, ErrorCode};

use crate::authorization_details::RichAuthorization;

/// Who asks, for whom, and where in the flow.
#[derive(Debug, Clone, Copy, Default)]
pub struct Asked<'a> {
    /// `par`, `authorize`, `token`, `refresh` or `exchange`.
    pub stage: &'a str,
    pub client: &'a str,
    /// The person or the application; '' where nobody has signed in yet.
    pub subject: &'a str,
    /// `user`, `application`, or '' with no subject.
    pub subject_kind: &'a str,
    pub grant_type: &'a str,
    /// Decided and not recorded: a question asked again.
    pub is_dry_run: bool,
}

/// What the policy says of one detail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Permitted,
    Denied(ErrorCode),
    /// The policy cannot be evaluated.
    Undecided(ErrorCode),
}

/// The policy of the application that declares a detail's type.
pub trait FineGrained: Send + Sync {
    fn decide(
        &self,
        detail: &Json,
        definition: &Map<String, Json>,
        asked: &Asked<'_>,
    ) -> Verdict;
}

/// Filled once, by the service, after its policies are there.
pub type FineGrainedSlot = OnceLock<Arc<dyn FineGrained>>;

/// Why details are not granted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotGranted {
    pub code: ErrorCode,
    /// A decision, which is the client's to hear; else a fault.
    pub is_denied: bool,
    pub why: String,
}

impl NotGranted {
    /// The status and the error of the token endpoint and of a push.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn at_the_back(&self) -> (u16, &'static str) {
        if self.is_denied {
            (400, "invalid_authorization_details")
        } else {
            (500, "server_error")
        }
    }

    /// The error of an authorization response.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn at_the_front(&self) -> &'static str {
        if self.is_denied {
            "access_denied"
        } else {
            "server_error"
        }
    }
}

/// The grant an authorization request of these response types leads to.
#[tracing::instrument(level = "debug")]
pub fn grant_of(types: &[String]) -> &'static str {
    if types.iter().any(|one| one == "code") {
        "authorization_code"
    } else {
        "implicit"
    }
}

impl RichAuthorization {
    /// `fineGrainedRefusal(details, facts)`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn fine_grained(
        &self,
        details: &Json,
        asked: &Asked<'_>,
    ) -> Result<(), NotGranted> {
        let Some(all) = details.as_array().filter(|all| !all.is_empty()) else {
            return Ok(());
        };
        let declared = self.clients.access_types();
        for (i, detail) in all.iter().enumerate() {
            let kind = detail["type"].as_str().unwrap_or_default();
            let Some(definition) = declared.get(kind).and_then(Json::as_object)
            else {
                continue;
            };
            if definition.get("fgaEnforced") != Some(&Json::Bool(true)) {
                continue;
            }
            let verdict = match self.fine.get() {
                Some(policy) => policy.decide(detail, definition, asked),
                None => Verdict::Undecided(codes::STS_FGA_0015),
            };
            let named: String = kind.chars().take(200).collect();
            let place =
                format!("authorization_details[{i}] (type \"{named}\")");
            match verdict {
                Verdict::Permitted => {}
                Verdict::Denied(code) => {
                    return Err(NotGranted {
                        code,
                        is_denied: true,
                        why: format!(
                            "{place} is not granted: the fine-grained \
                             authorization policy of the application that \
                             declares the type does not permit it."
                        ),
                    })
                }
                Verdict::Undecided(code) => {
                    return Err(NotGranted {
                        code,
                        is_denied: false,
                        why: format!(
                            "{place} could not be decided: the fine-grained \
                             authorization policy of the application that \
                             declares the type cannot be evaluated, so it is \
                             refused rather than issued undecided."
                        ),
                    })
                }
            }
        }
        Ok(())
    }
}
