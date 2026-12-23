// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! AN ACT THAT ASKS ANOTHER PARTY, WITH NOTHING HELD MEANWHILE.
//!
//! A request of `/admin-api` has the registers to itself until it is
//! answered, and a unit of work open. A partner answers when it likes, so
//! neither may wait for one: every other administrator, and every writer of
//! the directory, would wait with it. Such an act is therefore three steps,
//! and [`while_nothing_is_held`] is the middle one:
//!
//! 1. READ what the call needs, and keep it. What is written here is
//!    committed before the call is made, so a row that says what is about to
//!    be asked is there if nobody comes back.
//! 2. LET GO, and ask.
//! 3. WRITE, in a new unit with the registers held again, IF WHAT WAS READ
//!    STILL STANDS. The act compares it itself: only it knows what it relied
//!    on. Where it does not stand, the act is refused and nothing of the
//!    answer is kept.
//!
//! A call that CHANGES something at the other party has a fourth need, a way
//! back when step 3 refuses: `remote_intents.rs`, which is made of this.
//!
//! Elsewhere (a job, a protocol's own request) there is no such turn, and
//! the same call only commits what the operation has written so far.

use std::future::Future;
use std::sync::{Arc, Mutex, PoisonError};

use sts_core::unit::{self, Refusal};
use tokio::runtime::Handle;
use tokio::sync::OwnedMutexGuard;

use crate::admin_api::LiveDir;

/// The turn of one request at the registers, which it may give away and take
/// again.
struct Turn {
    serial: Arc<tokio::sync::Mutex<()>>,
    dir: Arc<LiveDir>,
    held: Mutex<Option<OwnedMutexGuard<()>>>,
}

tokio::task_local! {
    static TURN: Arc<Turn>;
}

impl Turn {
    // Hot path: twice for each request.
    fn swap(
        &self,
        with: Option<OwnedMutexGuard<()>>,
    ) -> Option<OwnedMutexGuard<()>> {
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        std::mem::replace(&mut held, with)
    }

    // Hot path: a look.
    fn is_held(&self) -> bool {
        let held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        held.is_some()
    }

    async fn take(&self) {
        let one = self.serial.clone().lock_owned().await;
        self.dir.reload();
        self.swap(Some(one));
    }
}

/// Runs a request that works on the registers' directory: the copy refilled
/// before it, and its writes put back after it, with every other such
/// request kept out until its unit has ended.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) async fn in_turn<T>(
    serial: Arc<tokio::sync::Mutex<()>>,
    dir: Arc<LiveDir>,
    request: impl Future<Output = T>,
) -> T {
    let turn = Arc::new(Turn {
        serial,
        dir,
        held: Mutex::default(),
    });
    turn.take().await;
    let out = TURN.scope(turn.clone(), request).await;
    turn.dir.write_back();
    // To the unit's end: the copy shows what the request wrote, and the next
    // one may read it once that is committed or put back.
    unit::hold(turn.swap(None));
    out
}

/// Runs `call` with neither the registers' turn nor a unit of work held.
/// What the operation wrote so far is committed first; where that is refused
/// the call is not made. The registers' copy is read again afterwards, so
/// what the caller had read of it is old. A family reads another copy, and
/// refills it itself (`Door::refresh`) before it asks whether what it read
/// still stands.
///
/// It waits, so it is for a thread that may: the request's own, given away
/// with `block_in_place`, or one of the blocking pool. Never a crypto
/// thread's, where the request's turn is not to be seen.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn while_nothing_is_held<T>(
    rt: &Handle,
    call: impl FnOnce() -> T,
) -> Result<T, Refusal> {
    // Nothing to let go of where this is inside another such call.
    let turn = TURN.try_with(Arc::clone).ok().filter(|turn| turn.is_held());
    if let Some(turn) = &turn {
        turn.dir.write_back();
    }
    unit::outside_blocking(rt, || {
        // Only now: the copy showed what was not yet committed.
        if let Some(turn) = &turn {
            drop(turn.swap(None));
        }
        let out = call();
        if let Some(turn) = &turn {
            rt.block_on(turn.take());
        }
        out
    })
}
