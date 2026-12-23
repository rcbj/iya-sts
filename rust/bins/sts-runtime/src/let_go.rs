// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! AN ACT THAT ASKS ANOTHER PARTY, WITH NOTHING HELD MEANWHILE.
//!
//! A request of `/admin-api` has the registers to itself until it is
//! answered, and a unit of work open. A partner answers when it likes, so
//! neither may wait for one. Such an act is therefore three steps, and
//! [`while_nothing_is_held`] is the middle one:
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

use sts_core::unit::{self, Refusal};
use tokio::runtime::Handle;

/// [`unit::outside`] for a call that waits on its own thread: neither the
/// registers' turn nor a unit of work is held while it runs. What the
/// operation wrote so far is committed first; where that is refused the call
/// is not made. What the caller had read of the registers is old afterwards:
/// it refills its copy (`Door::refresh`) before it asks whether that still
/// stands.
///
/// It waits, so it is for a thread that may: the request's own, given away
/// with `block_in_place`, or one of the blocking pool. Never a crypto
/// thread's.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn while_nothing_is_held<T>(
    rt: &Handle,
    call: impl FnOnce() -> T,
) -> Result<T, Refusal> {
    // The call waits for futures of its own, which only a thread that is
    // given away may do inside this one.
    rt.block_on(unit::outside(async { tokio::task::block_in_place(call) }))
}
