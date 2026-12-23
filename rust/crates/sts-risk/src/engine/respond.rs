// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What a change of a person's level sets off (`noteChange()`,
//! `respond()`): the reactions the risk-response policy permits, each taken
//! once of every node, and no other.

use std::collections::BTreeMap;
use std::sync::Arc;

use serde_json::json;
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::{realm, unit};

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
}

fn bump(counts: &mut BTreeMap<String, u64>, reaction: &str) {
    *counts.entry(reaction.to_string()).or_default() += 1;
}

impl Engine {
    /// `noteChange()`, by somebody nobody waits for.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn level_moved(self: &Arc<Self>, change: Change) {
        if change.level.is_empty()
            || change.level == "UNSCORED"
            || change.level == change.previous
            || change.username.is_empty()
        {
            return;
        }
        let engine = self.clone();
        unit::background(
            "a reaction to a person's risk is no part of the sign-in",
            realm::run(realm::current(), async move {
                engine.respond(change).await;
            }),
        );
    }

    /// `respond(change)`, in the ambient realm.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn respond(&self, change: Change) -> Answered {
        let decided = self.ports.decide(&change);
        let enforced = self.enforced();
        let mut out = Answered::default();
        for reaction in &decided.reactions {
            // One that cannot be claimed is not taken: another node may be
            // taking it.
            let claimed = self
                .history()
                .claim_action(
                    &change.realm,
                    &change.subject,
                    reaction,
                    &change.claim,
                )
                .await
                .inspect_err(|e| {
                    tracing::debug!("risk: not claimed: {}", e.message);
                });
            if !matches!(claimed, Ok(true)) {
                continue;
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
            match self.ports.take(reaction, &change).await {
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
        self.tell(&change, &decided, &out);
        let reason = change.signals.join(",");
        let looked = self.access.as_ref().map_or(Ok(()), |access| {
            access.reevaluate(&change.username, &reason)
        });
        if let Err(why) = looked {
            tracing::warn!(
                "{}risk: conditional access could not be reevaluated for {}: \
                 {why}",
                tag(codes::STS_CA_0002),
                change.username
            );
        }
        out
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
