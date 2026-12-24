// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The changes of level whose reactions are still owed, decided again: at
//! the person's next standing, and by the scheduler's job, which finds
//! those of a node that is gone as well.

use std::sync::atomic::Ordering;

use serde::Serialize;
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::realm;
use sts_store::risk::Owed;

use super::{Answered, Change, Engine};
use crate::properties::{
    OWED_FIRST_ATTEMPT_MS, OWED_FIRST_MS, OWED_PAGE, OWED_REST_MS, OWED_SLOW_MS,
};
use crate::refusal::Refusal;

/// What one look at everything that is owed came to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct OwedRun {
    /// The changes answered, and those that are still owed.
    pub answered: u64,
    pub owed: u64,
}

impl Change {
    /// As it is written down. A session is not named in it.
    // Hot path (every standing): no span.
    pub(super) fn owed(&self) -> Owed {
        Owed {
            claim: self.claim.clone(),
            username: self.username.clone(),
            level: self.level.clone(),
            score: self.score,
            signals: self.signals.clone(),
            earlier_only: self.held_before.is_some(),
            compromise_announced: self.compromise_announced,
            assessment: self.assessment.clone(),
            ..Owed::default()
        }
    }
}

impl Engine {
    /// Whether a change is so new that whoever made it is answering it now.
    /// Two that answer one at once take each reaction once, by its claim,
    /// but each a part of them, and the audit log then has two halves of
    /// one response. Another node's clock may be ahead of this one's.
    // Hot path (every standing): no span.
    pub(super) fn being_answered(&self, one: &Owed) -> bool {
        (self.ports.now_ms() - one.at).abs() < OWED_FIRST_ATTEMPT_MS
    }

    /// Answers a change that was written down, in the ambient realm, which
    /// is the change's.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn answer_owed(
        &self,
        (realm, subject): (&str, &str),
        one: Owed,
    ) -> Answered {
        let held_before = if one.earlier_only {
            match self.ports.held_before(&one.username, one.at) {
                Ok(held) => Some(held),
                Err(why) => {
                    tracing::warn!(
                        "{}risk: what {} held is not known, so the reactions \
                         to their risk stay owed: {why}",
                        tag(codes::STS_RISK_0020),
                        one.username
                    );
                    return Answered {
                        owed: true,
                        ..Answered::default()
                    };
                }
            }
        } else {
            None
        };
        let reacted = one.reacted;
        let change = Change {
            realm: realm.to_string(),
            subject: subject.to_string(),
            username: one.username,
            level: one.level,
            previous: one.previous,
            score: one.score,
            signals: one.signals,
            held_before,
            compromise_announced: one.compromise_announced,
            assessment: one.assessment,
            claim: one.claim,
        };
        if reacted {
            return Answered {
                owed: !self.review(&change) || !self.settled(&change).await,
                ..Answered::default()
            };
        }
        self.respond(change).await
    }

    /// Everything that is owed, in every realm there is.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn answer_all_owed(&self) -> Result<OwedRun, Refusal> {
        let mut run = OwedRun::default();
        let mut left = false;
        let mut after = (String::new(), String::new());
        loop {
            let history = self.history();
            let page = history.owed_after((&after.0, &after.1), OWED_PAGE);
            let page = page.await.map_err(Refusal::store)?;
            let Some(last) = page.last() else {
                break;
            };
            after = (last.realm.clone(), last.subject.clone());
            for of in page {
                // What was owed in a realm that is gone goes with its rows.
                let Some(home) = self.ports.realm(&of.realm) else {
                    continue;
                };
                for one in of.changes {
                    if self.being_answered(&one) {
                        left = true;
                        run.owed += 1;
                        continue;
                    }
                    let to = (of.realm.as_str(), of.subject.as_str());
                    let done = self.answer_owed(to, one);
                    let done = realm::run(home.clone(), done).await;
                    if done.owed {
                        run.owed += 1;
                    } else {
                        run.answered += 1;
                    }
                }
            }
        }
        self.look_again(run, left);
        Ok(run)
    }

    // Soon where the last look got somewhere or left something alone, less
    // often where it did not.
    fn look_again(&self, run: OwedRun, left: bool) {
        let next = if run.owed == 0 {
            OWED_REST_MS
        } else if run.answered > 0 || left {
            OWED_FIRST_MS
        } else {
            match self.owed_every_ms() {
                OWED_REST_MS => OWED_FIRST_MS,
                last => last.saturating_mul(2).min(OWED_SLOW_MS),
            }
        };
        self.owed_every_ms.store(next, Ordering::Relaxed);
    }

    /// How long the job waits before it looks again.
    // Hot path (every tick of the scheduler): no span.
    pub fn owed_every_ms(&self) -> i64 {
        self.owed_every_ms.load(Ordering::Relaxed)
    }
}
