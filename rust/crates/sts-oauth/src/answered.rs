// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! ONE ANSWER PER REQUEST, ACROSS THE CLUSTER (#2845): what a person's
//! answer to a device code and to a CIBA request share. The state is on a
//! replicated row, so two answers at two nodes each find it pending: the
//! answer is claimed first, and only the winner writes.

use std::sync::Arc;

use sts_cluster::scheduler::{release_unless_committed, ClaimRefused, Claims};
use sts_core::errors::{codes, ErrorCode};

/// Why an answer was not taken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unanswered {
    /// `None` where nothing is waiting, which is no error.
    pub code: Option<ErrorCode>,
    /// It was answered already, here or at another node.
    pub answered: bool,
    /// For the person.
    pub why: String,
}

impl Unanswered {
    /// Nothing that can be answered.
    // Hot path: a constructor.
    pub fn nothing(answered: bool, why: &str) -> Unanswered {
        Unanswered {
            code: None,
            answered,
            why: why.to_string(),
        }
    }
}

/// What is being answered, for the claim and the log.
pub(crate) struct Answering<'a> {
    pub scope: &'a str,
    pub key: &'a str,
    pub ttl_ms: f64,
    pub client: &'a str,
    /// `device authorization` or `ciba`.
    pub what: &'a str,
    /// The sentence for the second of two answers.
    pub used: &'a str,
}

impl Answering<'_> {
    /// The answer claimed, or why it is not this caller's to give. A claim
    /// store that cannot be asked refuses. The claim is given back where
    /// the act is rolled back (#1590).
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn claim(
        &self,
        claims: &Arc<dyn Claims>,
    ) -> Result<(), Unanswered> {
        let realm = sts_core::realm::current_id();
        // The device's sentences end without a full stop, CIBA's with one.
        let stop = if self.used.ends_with('.') { "." } else { "" };
        let claimed = claims.claim(self.scope, self.key, &realm, self.ttl_ms);
        match claimed.await {
            Ok(claim) => {
                release_unless_committed(claims, &claim);
                Ok(())
            }
            Err(ClaimRefused::Held) => {
                tracing::warn!(
                    "{}{}: an answer for \"{}\" was refused: it was already \
                     answered, at this node or another.",
                    sts_core::log::tag(codes::STS_OAUTH_1032),
                    self.what,
                    self.client
                );
                Err(Unanswered {
                    code: Some(codes::STS_OAUTH_1032),
                    answered: true,
                    why: self.used.to_string(),
                })
            }
            Err(ClaimRefused::Store(why)) => {
                tracing::error!(
                    "{}{}: whether a request of \"{}\" was already answered \
                     could not be asked of the claim store ({why}). Refused.",
                    sts_core::log::tag(codes::STS_OAUTH_1033),
                    self.what,
                    self.client
                );
                Err(Unanswered {
                    code: Some(codes::STS_OAUTH_1033),
                    answered: false,
                    why: format!(
                        "the answer could not be recorded; try again{stop}"
                    ),
                })
            }
        }
    }
}
