// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A COUNT INSIDE A FIXED WINDOW, AGREED BY EVERY NODE: the port onto
//! `cluster/cluster_counters.js`'s windows (`sts_cluster_windows`), and the
//! one question about them the sign-in asks.
//!
//! Here, and not beside the store that answers it, so that a crate which
//! counts (the credential crates) needs no store to depend on. The store's
//! half is `sts_store::windows::StoreWindows`.

use std::future::Future;
use std::pin::Pin;

use crate::errors::codes;
use crate::log::tag;

/// `SHARED_SCOPE` (`common/websecurity.ts`): the scope every rate-limit
/// window is counted under.
pub const RATE_LIMIT_SCOPE: &str = "security.rate-limit";
/// `FAILURE_QUIET_MS`: a run of refused passwords' shared window, a quarter
/// of an hour from the FIRST of them.
pub const FAILURE_WINDOW_MS: i64 = 900_000;

/// `{ count, remainingMs }`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WindowCount {
    pub count: i64,
    pub remaining_ms: i64,
}

/// A future of the windows' store.
pub type WindowFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// The three window operations. A bucket belongs to no realm. `key` is
/// given in clear and is never stored so: the implementation digests it.
/// An `Err` is a store that could not be asked, which the caller logs and
/// decides about.
pub trait SharedWindows: Send + Sync {
    /// `sharesWindows()`: is there a store every process counts in? Asked
    /// first; with none a caller counts on its own.
    fn shares(&self) -> bool;
    /// `countInWindow()`: counts one attempt, and answers the count with it.
    fn count<'a>(
        &'a self,
        scope: &'a str,
        key: &'a str,
        window_ms: i64,
    ) -> WindowFuture<'a, Result<WindowCount, String>>;
    /// `peekWindow()`: the count, counting nothing.
    fn peek<'a>(
        &'a self,
        scope: &'a str,
        key: &'a str,
    ) -> WindowFuture<'a, Result<WindowCount, String>>;
    /// `clearWindow()`: what a success does. Whether there was one.
    fn clear<'a>(
        &'a self,
        scope: &'a str,
        key: &'a str,
    ) -> WindowFuture<'a, Result<bool, String>>;
}

/// No shared store: a memory or ldif service.
pub struct Unshared;

impl SharedWindows for Unshared {
    fn shares(&self) -> bool {
        false
    }
    fn count<'a>(
        &'a self,
        _scope: &'a str,
        _key: &'a str,
        _window_ms: i64,
    ) -> WindowFuture<'a, Result<WindowCount, String>> {
        Box::pin(async { Err("no shared store".to_string()) })
    }
    fn peek<'a>(
        &'a self,
        _scope: &'a str,
        _key: &'a str,
    ) -> WindowFuture<'a, Result<WindowCount, String>> {
        Box::pin(async { Err("no shared store".to_string()) })
    }
    fn clear<'a>(
        &'a self,
        _scope: &'a str,
        _key: &'a str,
    ) -> WindowFuture<'a, Result<bool, String>> {
        Box::pin(async { Err("no shared store".to_string()) })
    }
}

/// `sharedFailures(identity, count)` (#1590): how many refused passwords
/// every node counted for an identity, one more counted first when `count`.
/// 0 where nothing is shared. **`None` when the shared store could not be
/// asked, and the wait is then the longest one, never this process's count
/// alone.** `key` is the limiter's own failure key.
#[tracing::instrument(level = "debug", skip_all, fields(count = count))]
pub async fn shared_failures(
    windows: &dyn SharedWindows,
    key: &str,
    count: bool,
) -> Option<i64> {
    if !windows.shares() {
        return Some(0);
    }
    let asked = if count {
        windows
            .count(RATE_LIMIT_SCOPE, key, FAILURE_WINDOW_MS)
            .await
    } else {
        windows.peek(RATE_LIMIT_SCOPE, key).await
    };
    match asked {
        Ok(w) if w.remaining_ms > 0 => Some(w.count),
        Ok(_) => Some(0),
        Err(why) => {
            tracing::warn!(
                "{}cluster counters: the store could not be asked to {} a \
                 \"{}\" window: {}.",
                tag(codes::STS_CLUSTER_0023),
                if count { "count in" } else { "read" },
                RATE_LIMIT_SCOPE,
                why
            );
            None
        }
    }
}
