// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `cluster/cluster_counters.js`'s windows over the store
//! (`sts_cluster_windows`): the port `sts_core::windows` names.
//!
//! THE KEY IS DIGESTED, UNDER THE KEYSTORE'S DIGEST KEY (#222). What is
//! counted is often guessable — a username, an address — and an unkeyed
//! hash of it in the store is recovered by hashing the guesses. Every node
//! holds the same key, so every node counts in the same row. Where there is
//! none (development) it is the plain digest, which every process without a
//! key computes alike.

use std::sync::{Arc, Weak};

use sts_core::windows::{SharedWindows, WindowCount, WindowFuture};

use crate::persistence::Persistence;
use crate::Driver;

/// The windows of one process's store.
pub struct StoreWindows(Weak<Persistence>);

impl StoreWindows {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(persistence: &Arc<Persistence>) -> StoreWindows {
        StoreWindows(Arc::downgrade(persistence))
    }

    /// The driver, and a key as the store names it.
    fn asked(
        &self,
        scope: &str,
        key: &str,
    ) -> Result<(Arc<dyn Driver>, String), String> {
        let p = self.0.upgrade().ok_or("the store is closed")?;
        let driver = p.driver().ok_or("no shared store")?;
        Ok((driver, p.shared_digest("cluster-counter", scope, key)))
    }
}

fn answered(
    row: crate::StoreResult<Option<crate::driver::WindowCount>>,
) -> Result<WindowCount, String> {
    let w = row.map_err(|e| e.to_string())?.ok_or("no shared store")?;
    Ok(WindowCount {
        count: w.count,
        remaining_ms: w.remaining_ms,
    })
}

impl SharedWindows for StoreWindows {
    fn shares(&self) -> bool {
        self.0
            .upgrade()
            .and_then(|p| p.driver())
            .is_some_and(|d| d.shares_windows())
    }

    fn count<'a>(
        &'a self,
        scope: &'a str,
        key: &'a str,
        window_ms: i64,
    ) -> WindowFuture<'a, Result<WindowCount, String>> {
        Box::pin(async move {
            let (driver, digest) = self.asked(scope, key)?;
            answered(driver.count_window(scope, "", &digest, window_ms).await)
        })
    }

    fn peek<'a>(
        &'a self,
        scope: &'a str,
        key: &'a str,
    ) -> WindowFuture<'a, Result<WindowCount, String>> {
        Box::pin(async move {
            let (driver, digest) = self.asked(scope, key)?;
            answered(driver.peek_window(scope, "", &digest).await)
        })
    }

    fn clear<'a>(
        &'a self,
        scope: &'a str,
        key: &'a str,
    ) -> WindowFuture<'a, Result<bool, String>> {
        Box::pin(async move {
            let (driver, digest) = self.asked(scope, key)?;
            driver
                .clear_window(scope, "", &digest)
                .await
                .map_err(|e| e.to_string())
        })
    }
}
