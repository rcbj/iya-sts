// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A RECOVERY CODE IS SPENT ONCE, AT EVERY NODE: `verifyBackupCodeAsync()`'s
//! `spendBackupCode()`, `claimedButUnmarked()` and `reconcileBackupCodes()`.
//!
//! Each node reads "unused" off its own copy of the entry, so the code is
//! claimed before it is accepted, under Node's scope and value: a Node
//! process on the same store refuses what this one spent.
//!
//! **THE SET IS ONE VALUE AND MOVES ONE STEP AT A TIME.** Two codes spent at
//! two nodes each write the whole set, and the later write would show the
//! other's code unused again. Node repairs that eight seconds later. Here the
//! step from the set as it was read is claimed first, and the code only by
//! the one who has the step: of two at once one is told to try again, and its
//! code is not touched. What a Node process spent meanwhile is asked about,
//! as Node asks.

use futures_util::future::join_all;
use serde_json::{json, Value as Json};
use sts_cluster::scheduler::{Claim, ClaimRefused};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::realm;

use super::{coded, Credentials, FoundCode};
use crate::js;
use crate::Verdict;

/// `RECOVERY_SCOPE`.
const SCOPE: &str = "authn.recovery-code";
/// The step from one state of a set to the next.
const STEP_SCOPE: &str = "authn.recovery-code-set";
/// `RECOVERY_CLAIM_TTL_MS`.
const TTL_MS: f64 = 30.0 * 24.0 * 60.0 * 60.0 * 1000.0;
/// How long a step is one request's: until every node has read the set it
/// left. An act the store took back leaves the set as it was, and the next
/// code waits this long at most.
const STEP_TTL_MS: f64 = 60.0 * 1000.0;

/// `recoveryClaimOf()`'s value.
fn value_of(name: &str, one: &Json) -> String {
    format!("{name}\n{}", js::string(&one["hash"]))
}

fn unproved(name: &str, why: &str) -> Verdict {
    tracing::error!(
        "{}credentials: a recovery code for {name} matched and could not be \
         proved unspent ({why}), so it was refused.",
        tag(codes::STS_AUTHN_0182)
    );
    coded(
        codes::STS_AUTHN_0182,
        json!({ "ok": false, "reason": "store",
            "detail": "That code could not be checked just now. Try again in \
                       a moment." }),
    )
}

fn spent(name: &str) -> Verdict {
    tracing::warn!(
        "credentials: a recovery code for {name} matched a code this entry \
         shows unused and was REFUSED: it has already been spent, by another \
         node or a request racing this one."
    );
    coded(
        codes::STS_AUTHN_0091,
        json!({ "ok": false, "reason": "spent",
            "detail": "That recovery code has already been used. Each one \
                       works once — use the next unused code on your list." }),
    )
}

/// The step from the set as it was read, won.
struct Step {
    claim: Claim,
    /// The codes another node has spent and the entry does not say so.
    others: Vec<usize>,
    /// The attribute the step is from.
    seen: String,
}

impl Credentials {
    /// `spendBackupCode()`: the code [`Credentials::find_backup_code`] found,
    /// spent. A code that cannot be proved unspent is refused, and one that
    /// verified and could not be written keeps its claim: a code somebody was
    /// told not to use must not work at the next node.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn spend_backup_code(&self, found: FoundCode) -> Verdict {
        let FoundCode { name, held, index } = &found;
        let code = value_of(name, &held["codes"][*index]);
        let step = match self.stepped(&found).await {
            Ok(step) => step,
            Err(refused) => {
                // This very code may be what the step was taken for.
                let here = realm::current_id();
                let asked = self.d.claims.is_claimed(SCOPE, &code, &here);
                return match asked.await {
                    Ok(true) => spent(name),
                    _ => refused,
                };
            }
        };
        let (others, seen) = (&step.others, Some(step.seen.as_str()));
        let refused = match self.claimed(SCOPE, &code, TTL_MS).await {
            Ok(_) => {
                let done = self.finish_backup_code(&found, others, seen);
                if done.ok() {
                    return done;
                }
                done
            }
            // `reconcileBackupCodes()`: written as spent, with the others.
            Err(ClaimRefused::Held) => {
                if self.finish_backup_code(&found, others, seen).ok() {
                    return spent(name);
                }
                tracing::error!(
                    "{}credentials: {} recovery code(s) of {name} spent on \
                     another node could not be written as spent. Their \
                     claims still refuse them.",
                    tag(codes::STS_AUTHN_0184),
                    others.len() + 1
                );
                spent(name)
            }
            Err(ClaimRefused::Store(why)) => unproved(name, &why),
        };
        // Nothing was written: the next code may take the step.
        self.d.claims.release(&step.claim.handle).await;
        refused
    }

    async fn claimed(
        &self,
        scope: &str,
        value: &str,
        ttl_ms: f64,
    ) -> Result<Claim, ClaimRefused> {
        let here = realm::current_id();
        self.d.claims.claim(scope, value, &here, ttl_ms).await
    }

    /// The step from the set as it was read. A set issued since is left
    /// alone: the old one written over it would be worse than the use of one
    /// code.
    async fn stepped(&self, found: &FoundCode) -> Result<Step, Verdict> {
        let FoundCode { name, held, index } = found;
        let value = format!("{name}\n{}", held["codes"]);
        let claim = match self.claimed(STEP_SCOPE, &value, STEP_TTL_MS).await {
            Ok(claim) => claim,
            Err(ClaimRefused::Held) => {
                return Err(unproved(
                    name,
                    "another code of the same set is being spent",
                ))
            }
            Err(ClaimRefused::Store(why)) => return Err(unproved(name, &why)),
        };
        let others = self.spent_elsewhere(name, held, *index).await;
        let directory = self.d.directory.as_ref();
        let seen =
            directory.and_then(|d| d.read_backup_codes(name).ok().flatten());
        let now = self.backup_codes_of(name).unwrap_or_default();
        match seen {
            Some(seen) if now["codes"] == held["codes"] => Ok(Step {
                claim,
                others,
                seen,
            }),
            _ => {
                self.d.claims.release(&claim.handle).await;
                Err(unproved(name, "the set was changed meanwhile"))
            }
        }
    }

    /// `claimedButUnmarked()`.
    async fn spent_elsewhere(
        &self,
        name: &str,
        held: &Json,
        except: usize,
    ) -> Vec<usize> {
        let here = realm::current_id();
        let list = held["codes"].as_array().cloned().unwrap_or_default();
        let asked = list.iter().enumerate().map(|(i, one)| {
            let here = &here;
            async move {
                if i == except || js::truthy_opt(one.get("usedAt")) {
                    return None;
                }
                let value = value_of(name, one);
                let asked = self.d.claims.is_claimed(SCOPE, &value, here);
                match asked.await {
                    Ok(true) => Some(i),
                    Ok(false) => None,
                    Err(e) => {
                        // Not claimed as far as can be told. Presented, it is
                        // refused by its claim all the same.
                        tracing::debug!("credentials: a claim unread: {e}");
                        None
                    }
                }
            }
        });
        join_all(asked).await.into_iter().flatten().collect()
    }
}
