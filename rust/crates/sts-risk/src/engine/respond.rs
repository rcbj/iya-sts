// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What a change of a person's level sets off (`noteChange()`,
//! `respond()`): the reactions the risk-response policy permits, each taken
//! once of every node, and no other.
//!
//! **A DECISION NOBODY COULD MAKE IS OWED, WHICH NODE'S IS NOT.** Node takes
//! no reaction where the policy or conditional access cannot be asked, and
//! never asks again. Here nothing is taken on it either, and the change
//! stays owed ([`sts_store::risk::Owed`]) until it has been answered.

use std::collections::BTreeMap;
use std::sync::Arc;

use serde_json::json;
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::{realm, unit};

use sts_store::risk::{Owed, OwedStep};

use super::{lock, Change, Decided, Engine};

/// What `respond()` did, each reaction in one of them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Answered {
    pub taken: Vec<String>,
    /// Permitted, and only recorded in a mode that observes.
    pub observed: Vec<String>,
    pub failed: Vec<String>,
    /// Whoever found the evidence has already sent it.
    pub already_sent: Vec<String>,
    /// Some of it could not be decided, and is asked again.
    pub owed: bool,
}

impl Answered {
    fn nothing(&self) -> bool {
        let done = [
            &self.taken,
            &self.observed,
            &self.failed,
            &self.already_sent,
        ];
        done.iter().all(|list| list.is_empty())
    }
}

fn bump(counts: &mut BTreeMap<String, u64>, reaction: &str) {
    *counts.entry(reaction.to_string()).or_default() += 1;
}

impl Engine {
    /// `noteChange()`, by somebody nobody waits for. What is still owed
    /// from earlier goes first.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn level_moved(
        self: &Arc<Self>,
        change: Change,
        earlier: Vec<Owed>,
    ) {
        let moved = !change.level.is_empty()
            && change.level != "UNSCORED"
            && change.level != change.previous
            && !change.username.is_empty();
        if !moved && earlier.is_empty() {
            return;
        }
        let engine = self.clone();
        unit::background(
            "a reaction to a person's risk is no part of the sign-in",
            realm::run(realm::current(), async move {
                let mut owed = false;
                for one in earlier {
                    // Looked at again by the job, should that one not end.
                    if engine.being_answered(&one) {
                        owed = true;
                        continue;
                    }
                    let of = (change.realm.as_str(), change.subject.as_str());
                    owed |= engine.answer_owed(of, one).await.owed;
                }
                if moved {
                    owed |= engine.respond(change).await.owed;
                }
                if owed {
                    engine.ports.stays_owed();
                }
            }),
        );
    }

    /// A step with what this change is owed. An error leaves it owed.
    async fn owed_step(
        &self,
        change: &Change,
        step: OwedStep<'_>,
    ) -> Result<bool, ()> {
        let of = (change.level.as_str(), change.claim.as_str());
        let history = self.history();
        history
            .owed_step(&change.realm, &change.subject, of, step)
            .await
            .map_err(|e| {
                tracing::warn!(
                    "{}risk: what {}'s risk going to {} sets off stays owed: \
                     {}",
                    tag(codes::STS_RISK_0021),
                    change.username,
                    change.level,
                    e.message
                );
            })
    }

    /// `respond(change)`, in the ambient realm.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn respond(&self, change: Change) -> Answered {
        let mut out = self.react(&change).await;
        // Asked whatever became of the reactions: it is another question.
        let looked = self.review(&change);
        out.owed = out.owed || !looked || !self.settled(&change).await;
        out
    }

    /// The reactions. `owed` where one of them was not decided, or not told
    /// to be done with.
    async fn react(&self, change: &Change) -> Answered {
        let mut out = Answered::default();
        let decided = self.ports.decide(change).unwrap_or_else(|why| Decided {
            undecided: why,
            ..Decided::default()
        });
        if !decided.undecided.is_empty() {
            tracing::warn!(
                "{}risk: the reactions to {}'s risk going to {} were not \
                 decided, and stay owed: {}",
                tag(codes::STS_RISK_0020),
                change.username,
                change.level,
                decided.undecided
            );
            out.owed = true;
        }
        let enforced = self.enforced();
        for reaction in &decided.reactions {
            // One that cannot be claimed is not taken: another node may be
            // taking it.
            match self.owed_step(change, OwedStep::Claim(reaction)).await {
                Ok(true) => {}
                Ok(false) => continue,
                Err(()) => {
                    out.owed = true;
                    continue;
                }
            }
            if reaction != "risk-announce" && !enforced {
                bump(&mut lock(&self.tally).observed, reaction);
                out.observed.push(reaction.clone());
                continue;
            }
            if reaction == "risk-credential-compromise"
                && change.compromise_announced
            {
                bump(&mut lock(&self.tally).taken, reaction);
                out.already_sent.push(reaction.clone());
                continue;
            }
            match self.ports.take(reaction, change).await {
                Ok(()) => {
                    bump(&mut lock(&self.tally).taken, reaction);
                    out.taken.push(reaction.clone());
                }
                Err(why) => {
                    bump(&mut lock(&self.tally).refused, reaction);
                    tracing::warn!(
                        "{}risk: the reaction {reaction} to {}'s risk going \
                         to {} failed: {why}",
                        tag(codes::STS_RISK_0021),
                        change.username,
                        change.level
                    );
                    out.failed.push(reaction.clone());
                }
            }
        }
        // Of two that answer one change, one says that it was answered.
        let last = if out.owed {
            false
        } else {
            let done = self.owed_step(change, OwedStep::Reacted).await;
            out.owed = done.is_err();
            done == Ok(true)
        };
        if last || !out.nothing() {
            self.tell(change, &decided, &out);
        }
        out
    }

    /// Nothing is owed any more. `false` where that could not be written.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn settled(&self, change: &Change) -> bool {
        self.owed_step(change, OwedStep::Settle).await.is_ok()
    }

    /// Conditional access looks at the person again. `false` where it could
    /// not.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn review(&self, change: &Change) -> bool {
        let reason = change.signals.join(",");
        let looked = self.access.as_ref().map_or(Ok(()), |access| {
            access.reevaluate(&change.username, &reason)
        });
        if let Err(why) = looked {
            tracing::warn!(
                "{}risk: conditional access could not be reevaluated for {}, \
                 which stays owed: {why}",
                tag(codes::STS_CA_0002),
                change.username
            );
            return false;
        }
        true
    }

    fn tell(&self, change: &Change, decided: &Decided, done: &Answered) {
        let from = match change.previous.as_str() {
            "" => "none",
            level => level,
        };
        let mut summary = format!(
            "{}'s risk went from {from} to {}",
            change.username, change.level
        );
        for (said, list) in [
            ("taken", &done.taken),
            ("observed only", &done.observed),
            ("already sent by its detector", &done.already_sent),
            ("FAILED", &done.failed),
        ] {
            if !list.is_empty() {
                summary.push_str(&format!("; {said}: {}", list.join(", ")));
            }
        }
        let mut event = json!({
            "action": "risk.response", "actor": "risk scoring",
            "protocol": "Risk scoring", "channel": "internal",
            "target": change.username, "summary": summary,
            "detail": { "level": change.level, "previous": change.previous,
                "signals": change.signals.join(", "),
                "assessment": change.assessment, "policy": decided.policy,
                "permitted": decided.reactions.join(", "),
                "alreadySent": done.already_sent.join(", ") }
        });
        let code = if !done.failed.is_empty() {
            Some(codes::STS_RISK_0021)
        } else if !done.observed.is_empty() {
            Some(codes::STS_RISK_0019)
        } else {
            None
        };
        if let Some(code) = code {
            event["errorCode"] = json!(code.to_string());
        }
        self.ports.audit(event);
        let permitted = match decided.reactions.join(", ") {
            none if none.is_empty() => "nothing".to_string(),
            all => all,
        };
        let only = if done.observed.is_empty() {
            String::new()
        } else {
            format!(" (observed only: {})", done.observed.join(", "))
        };
        tracing::info!(
            "risk: {} went from {from} to {}; the risk-response policy \
             permitted {permitted}{only}.",
            change.username,
            change.level
        );
    }
}
