// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT IS STILL OWED TO A CHANGE OF A PERSON'S LEVEL: the reactions nobody
//! has decided or taken yet. Node decides them once, in the process that saw
//! the change, and takes none where the question fails. Here the change is
//! written with the level, in one transaction, and stays until it has been
//! answered: at the person's next change, or by the scheduler's job.
//!
//! It is kept in `actions`, which already says for which assessment each
//! reaction was last claimed: `actions.owed.<LEVEL>`, so there are never
//! more than there are levels. Every step is made on the locked row by the
//! functions here, the same for each store.

use serde_json::{json, Map};

use super::*;

const OWED: &str = "owed";

/// A change of level whose reactions are owed.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Owed {
    /// What names this change, among those to the same level.
    pub claim: String,
    pub at: i64,
    pub username: String,
    pub previous: String,
    pub level: String,
    pub score: Option<f64>,
    pub signals: Vec<String>,
    /// Only what the person held before `at` is ended. The sessions are not
    /// named: a session's handle is its bearer's secret, and changes.
    pub earlier_only: bool,
    pub compromise_announced: bool,
    pub assessment: String,
    /// The reactions somebody has already set out to take.
    pub claimed: Vec<String>,
    /// Every reaction is done with; conditional access is still to look.
    pub reacted: bool,
}

/// What a caller does with a change that is owed.
#[derive(Clone, Copy, Debug)]
pub enum OwedStep<'a> {
    /// Sets out to take one reaction: once for a change, of every node.
    Claim(&'a str),
    /// Every reaction is done with.
    Reacted,
    /// Nothing is owed any more.
    Settle,
}

/// What a standing replaced.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Stood {
    /// The level it had, empty for a person with none.
    pub before: String,
    /// The changes owed from earlier, the oldest first.
    pub earlier: Vec<Owed>,
}

/// A person something is owed to.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct OwedTo {
    pub realm: String,
    pub subject: String,
    pub changes: Vec<Owed>,
}

/// The oldest first. One that cannot be read is said, and is not lost.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn all(actions: &Json) -> Vec<Owed> {
    let held = actions[OWED].as_object().into_iter().flatten();
    let mut out: Vec<Owed> = held
        .filter_map(|(level, one)| {
            serde_json::from_value(one.clone())
                .inspect_err(|e| {
                    tracing::warn!("risk: what {level} owes is not read: {e}");
                })
                .ok()
        })
        .collect();
    out.sort_by_key(|one| one.at);
    out
}

/// Writes a change down. One to the same level that is still owed is part
/// of it from here on: what was found then is still known.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn owe(actions: &mut Json, mut owed: Owed) {
    if !actions.is_object() {
        *actions = json!({});
    }
    let earlier = all(actions).into_iter().find(|o| o.level == owed.level);
    if let Some(earlier) = earlier.filter(|one| !one.reacted) {
        owed.compromise_announced &= earlier.compromise_announced;
        for signal in earlier.signals {
            if !owed.signals.contains(&signal) {
                owed.signals.push(signal);
            }
        }
    }
    if !actions[OWED].is_object() {
        actions[OWED] = Json::Object(Map::new());
    }
    let level = owed.level.clone();
    actions[OWED][level] = json!(owed);
}

/// Makes the step, and answers whether this caller is the one who did.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn step(
    actions: &mut Json,
    level: &str,
    claim: &str,
    step: OwedStep<'_>,
) -> bool {
    let Some(mut one) = all(actions)
        .into_iter()
        .find(|one| one.level == level && one.claim == claim)
    else {
        return false;
    };
    match step {
        OwedStep::Claim(reaction) => {
            if one.claimed.iter().any(|taken| taken == reaction) {
                return false;
            }
            one.claimed.push(reaction.to_string());
            // Where Node keeps it.
            actions[reaction] = json!(claim);
        }
        OwedStep::Reacted if one.reacted => return false,
        OwedStep::Reacted => one.reacted = true,
        OwedStep::Settle => {
            if let Some(held) = actions[OWED].as_object_mut() {
                held.remove(level);
                if held.is_empty() {
                    actions.as_object_mut().map(|all| all.remove(OWED));
                }
            }
            return true;
        }
    }
    actions[OWED][level] = json!(one);
    true
}
