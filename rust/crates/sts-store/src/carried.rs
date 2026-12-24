// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHO CARRIES ANOTHER CALLER'S ROW WAITS FOR NOTHING THAT CALLER MAY HOLD.
//!
//! A batch takes along the key rows that wait in this process
//! (`commit.rs`, `KeyQueue`), and each one's caller waits for its answer. That
//! caller may hold the keystore's turn (`DataKeys::settle()`), the queue's,
//! or a flush's. If the batch waits for one of them, the two wait for each
//! other, and every flush behind them, without end.
//!
//! These are tokio's locks, held over a wait and by a task that changes its
//! thread, so `sts-core`'s `order.rs`, which counts by thread, cannot hold
//! them to an order. This asks the one question that matters of the task
//! instead: whether it carries rows. A debug build panics at the line that
//! would wait, whether or not anybody is there to wait for; in a release
//! build nothing is asked.

use std::future::Future;

#[cfg(debug_assertions)]
tokio::task_local! {
    static CARRIED: ();
}

/// `work` while it has the rows of others in hand, and has not answered
/// them.
// Hot path (every flush that carries a key row): no span.
pub(crate) async fn carrying<T>(work: impl Future<Output = T>) -> T {
    #[cfg(debug_assertions)]
    {
        CARRIED.scope((), work).await
    }
    #[cfg(not(debug_assertions))]
    work.await
}

/// Said before `what` is waited for, by everything one of those callers may
/// hold.
///
/// # Panics
/// In a debug build, where the task carries somebody's row.
// Hot path (every flush): no span.
#[inline]
pub(crate) fn may_wait(what: &str) {
    #[cfg(debug_assertions)]
    assert!(
        CARRIED.try_with(|()| ()).is_err(),
        "{what} is waited for with another caller's key row in hand, and \
         that caller may hold it (sts-store, carried.rs)"
    );
    #[cfg(not(debug_assertions))]
    let _ = what;
}
