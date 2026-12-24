// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! ONE CHANGE AT A TIME OF WHAT ONE OWNER HOLDS. How many resources an owner
//! has is a count of rows, and no row is written over by two requests that
//! each add one: so an act that counts, or that edits the owner's document,
//! has the owner to itself until it has ended, here by a name and among the
//! nodes by a claim.

use std::sync::Arc;
use std::time::Duration;

use serde_json::Value as Json;
use sts_cluster::scheduler::ClaimRefused;
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::realm;
use sts_core::unit;
use tokio::runtime::Handle;

use crate::family::Shared;

const SCOPE: &str = "uma.owner";
/// Past any act; a node that dies holding one lets go of it by then.
const CLAIM_MS: f64 = 60_000.0;
/// How long an act waits for another of this process.
const PATIENCE: Duration = Duration::from_secs(5);
/// And how often it asks for one of another node's.
const TRIES: u32 = 20;
const BETWEEN: Duration = Duration::from_millis(100);

/// Somebody else is at it, or nobody can say.
#[derive(Debug, Clone, Copy)]
pub struct Busy {
    pub code: ErrorCode,
    pub why: &'static str,
}

const HELD: Busy = Busy {
    code: codes::STS_STORE_0217,
    why: "Another request is changing what this resource owner holds. Send \
          this one again.",
};
const UNSAID: Busy = Busy {
    code: codes::STS_UMA_0001,
    why: "This service could not confirm just now that nobody else is \
          changing what this resource owner holds. Send this one again.",
};

struct Turn {
    shared: Arc<Shared>,
    runtime: Handle,
    name: String,
    claim: Option<Json>,
    settles: bool,
}

/// What an act needs around it where there is no operation to end.
pub struct Mine(Option<Turn>);

impl Drop for Mine {
    fn drop(&mut self) {
        if let Some(turn) = self.0.take() {
            // Outside an operation it goes at once.
            unit::hold(turn);
        }
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        let shared = self.shared.clone();
        let (name, claim) = (std::mem::take(&mut self.name), self.claim.take());
        let Some(claim) = claim else {
            shared.names.give_back(&name);
            return;
        };
        let settles = self.settles;
        let _in = self.runtime.enter();
        unit::background("a resource owner's turn is over", async move {
            let deps = &shared.deps;
            let written = match settles {
                true => deps.persistence.settle_writes().await,
                false => Ok(()),
            };
            match written {
                Ok(()) => deps.claims.release(&claim).await,
                // It runs out by itself, once the store has what was written.
                Err(e) => tracing::debug!("uma: a turn runs out: {e}"),
            }
            shared.names.give_back(&name);
        });
    }
}

/// Runs to its end what is asynchronous, on a thread that may wait.
// A hot path: no span.
pub fn wait<T>(rt: &Handle, work: impl std::future::Future<Output = T>) -> T {
    tokio::task::block_in_place(|| rt.block_on(work))
}

/// The owner is this act's until its operation has ended. `sync` where the
/// act reads what other nodes wrote until now. A thread of the blocking
/// pool, or a request that may wait.
#[tracing::instrument(level = "debug", skip(shared, rt))]
pub fn of(
    shared: &Arc<Shared>,
    rt: &Handle,
    owner: &str,
) -> Result<Mine, Busy> {
    let deps = &shared.deps;
    let here = realm::current_id();
    let name = format!("{here}\n{SCOPE}\n{owner}");
    if !shared.names.take(&name, PATIENCE) {
        return Err(HELD);
    }
    let mut turn = Turn {
        shared: shared.clone(),
        runtime: rt.clone(),
        name,
        claim: None,
        settles: !unit::inside(),
    };
    if !deps.persistence.coordinates() {
        return Ok(Mine(Some(turn)));
    }
    let claimed = wait(rt, async {
        let mut tries = 0;
        loop {
            match deps.claims.claim(SCOPE, owner, &here, CLAIM_MS).await {
                Err(ClaimRefused::Held) if tries < TRIES => {
                    tries += 1;
                    tokio::time::sleep(BETWEEN).await;
                }
                other => return other,
            }
        }
    });
    match claimed {
        Ok(claim) => turn.claim = Some(claim.handle),
        Err(ClaimRefused::Held) => return Err(HELD),
        Err(ClaimRefused::Store(why)) => {
            tracing::error!(
                "{}uma: an owner's turn could not be claimed: {why}",
                tag(codes::STS_UMA_0001)
            );
            return Err(UNSAID);
        }
    }
    // What the last to have it wrote is read before anything is counted, or
    // nothing is.
    let read = wait(rt, deps.persistence.caught_up(unit::time()));
    if let Err(why) = read {
        tracing::error!(
            "{}uma: what other nodes wrote for an owner could not be read \
             ({why:?}).",
            tag(codes::STS_UMA_0001)
        );
        return Err(UNSAID);
    }
    Ok(Mine(Some(turn)))
}
