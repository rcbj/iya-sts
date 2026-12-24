// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `/admin-api/conditional-access` (`mgmt-api/conditional_access_api.ts`)
//! and conditional access' sweep, over [`crate::conditional_access`].
//!
//! A refusal's body is what the caller may read of it: `ok` and `errors`.
//! The code is the operator's.

use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value as Json};
use sts_cluster::schedule::{JobSpec, Schedule, Scope};
use sts_cluster::scheduler::ClaimRefused;
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::realm;
use sts_core::unit::{self, Ended};
use sts_mgmt_api::families::Asked;
use sts_mgmt_api::setup::Answered;
use sts_pdp::ca::names::SWEEP_EVERY_MS;
use sts_pdp::ca::service::Outcome;

use crate::admin_families::finish;
use crate::conditional_access::Turn;
use crate::family::{Family, Shared};

const NAME: &str = "conditional-access";
const SWEEP: &str = "conditional-access.sweep";

/// The claim one node holds while it changes a realm's documents, and how
/// long another waits for it.
const CLAIM: &str = "conditional-access.policies";
const CLAIM_MS: f64 = 60_000.0;
const PATIENCE: Duration = Duration::from_secs(5);
const ASK_AGAIN: Duration = Duration::from_millis(50);

/// What changes the documents.
const CHANGES: [&str; 3] = ["save", "remove", "import"];

/// The family.
pub struct ConditionalAccessFamily {
    shared: Arc<Shared>,
}

// Nothing was decided and nothing is said to have been done.
fn failed(why: &str) -> Answered {
    let code = codes::STS_CA_0002;
    tracing::error!("{}conditional access could not answer: {why}", tag(code));
    Answered {
        status: 500,
        body: json!({ "ok": false,
                      "errors": ["Conditional access could not answer."] }),
        code: Some(code),
    }
}

impl ConditionalAccessFamily {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn family(shared: Arc<Shared>) -> Arc<dyn Family> {
        Arc::new(ConditionalAccessFamily { shared })
    }

    /// This node's turn at the realm's documents, with what the others
    /// stored read. An `Err` says why there is none.
    async fn turn(&self) -> Result<Turn, String> {
        let deps = &self.shared.deps;
        let here = realm::current_id();
        let mut waited = Duration::ZERO;
        let claim = loop {
            let asked = deps.claims.claim(CLAIM, "all", &here, CLAIM_MS);
            match asked.await {
                Ok(claim) => break claim,
                Err(ClaimRefused::Held) if waited < PATIENCE => {
                    tokio::time::sleep(ASK_AGAIN).await;
                    waited += ASK_AGAIN;
                }
                Err(ClaimRefused::Held) => {
                    return Err("another node is changing them".to_string());
                }
                Err(ClaimRefused::Store(why)) => return Err(why),
            }
        };
        let claims = deps.claims.clone();
        let runtime = tokio::runtime::Handle::current();
        let turn = Turn::new(move || {
            // What drops it may be on a thread with no runtime.
            let _in = runtime.enter();
            let given = async move { claims.release(&claim.handle).await };
            drop(unit::background("a claim given back", given));
        });
        match deps.persistence.caught_up(unit::time()).await {
            Ok(()) => Ok(turn),
            Err(why) => {
                tracing::debug!("conditional access: not caught up: {why:?}");
                Err("what other nodes stored could not be read".to_string())
            }
        }
    }

    fn act(&self, asked: &Asked<'_>) -> Answered {
        let service = &self.shared.deps.conditional.service;
        let here = realm::current_id();
        let actor = asked.caller.map_or("", |caller| caller.name.as_str());
        let changes = CHANGES.contains(&asked.action);
        let turn = match changes.then(|| finish(self.turn())).transpose() {
            Ok(turn) => turn,
            Err(why) => return failed(&why),
        };
        let said = service.act(&here, asked.action, asked.body, actor);
        if let Some(turn) = turn {
            // Without units what was written is not stored yet, and the
            // next node would not see it.
            if !unit::inside() {
                let stored = self.shared.deps.persistence.settle_writes();
                if let Err(why) = finish(stored) {
                    turn.run_out();
                    return failed(&why);
                }
            }
            turn.keep();
        }
        match said {
            Ok(Outcome::Done(body)) => Answered {
                status: 200,
                body,
                code: None,
            },
            Ok(Outcome::Refused { code, errors }) => Answered {
                status: 400,
                body: json!({ "ok": false, "errors": errors }),
                code: Some(code),
            },
            Err(fault) => failed(&fault.to_string()),
        }
    }

    // One realm's sweep, in a unit of its own. One that met another
    // operation on a row is put back, and the next run does it.
    async fn swept(&self) -> Result<String, String> {
        let shared = self.shared.clone();
        let work = async move {
            let here = realm::current_id();
            shared.deps.conditional.service.sweep(&here)
        };
        match self.shared.deps.units.run(SWEEP, work, Result::is_ok).await {
            Ended::Committed(Ok(swept)) => Ok(format!(
                "{} signals, {} restrictions, {} decisions",
                swept.signals, swept.restrictions, swept.history
            )),
            Ended::Committed(Err(why))
            | Ended::RolledBack(Err(why))
            | Ended::Refused(Err(why), _) => Err(why.to_string()),
            Ended::RolledBack(Ok(_)) => Err("it was put back".to_string()),
            Ended::Refused(Ok(_), refusal) if refusal.is_of_the_work() => {
                Ok("left to the next run".to_string())
            }
            Ended::Refused(Ok(_), refusal) => Err(refusal.to_string()),
        }
    }

    fn sweep_job(self: &Arc<Self>) -> JobSpec {
        let mut job = JobSpec::new(
            SWEEP,
            "Conditional access sweep",
            "Drops the conditional access signals past \
             conditionalAccess.signalTtlMinutes, lifts the session caps \
             whose policy was changed or removed, and drops the decision \
             rows past their retention or the cap, in each realm.",
            "conditional-access/ca_service.ts",
            Schedule::Every(Arc::new(|| SWEEP_EVERY_MS as f64)),
        );
        job.scope = Scope::Realm;
        let family = Arc::downgrade(self);
        job.run = Some(Arc::new(move |_| {
            let family = family.clone();
            Box::pin(async move {
                let Some(family) = family.upgrade() else {
                    return Ok(Json::Null);
                };
                Ok(json!({ "summary": family.swept().await? }))
            })
        }));
        job
    }
}

impl Family for ConditionalAccessFamily {
    fn name(&self) -> &'static str {
        NAME
    }

    fn jobs(self: Arc<Self>) -> Vec<JobSpec> {
        vec![self.sweep_job()]
    }

    fn admin(&self, asked: &Asked<'_>) -> Option<Answered> {
        if !asked.action.is_empty() {
            return Some(self.act(asked));
        }
        let service = &self.shared.deps.conditional.service;
        Some(match service.view(&realm::current_id()) {
            Ok(Outcome::Done(body)) => Answered {
                status: 200,
                body,
                code: None,
            },
            Ok(Outcome::Refused { errors, .. }) => failed(&errors.join(" ")),
            Err(fault) => failed(&fault.to_string()),
        })
    }
}

#[cfg(test)]
#[path = "family_conditional_access_tests.rs"]
mod tests;
