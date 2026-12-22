// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE WAIT AFTER REFUSED PASSWORDS IS EVERY NODE'S (#1590): guesses spread
//! over several nodes wait as long as guesses at one, a success on one ends
//! the run on all, and a count that cannot be read is the longest wait.

#![allow(clippy::unwrap_used, clippy::expect_used)] // tests

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use serde_json::{json, Value as Json};
use sts_core::windows::{
    SharedWindows, WindowCount, WindowFuture, FAILURE_WINDOW_MS,
    RATE_LIMIT_SCOPE,
};
use sts_credentials::limits::{
    MemoryBuckets, RateLimiter, FAILURE_DELAY_CAP_MS,
};
use sts_credentials::ports::Environment;

struct Product;

impl Environment for Product {
    fn setting(&self, _key: &str) -> Json {
        Json::Null
    }
    fn predicate(&self, name: &str) -> bool {
        name == "verifiesCredentials"
    }
    fn now_ms(&self) -> f64 {
        1_000_000.0
    }
    fn realm_id(&self) -> String {
        "default".into()
    }
    fn random_bytes(&self, n: usize) -> Vec<u8> {
        vec![0; n]
    }
    fn random_int(&self, min: u64, _max: u64) -> u64 {
        min
    }
    fn hash_secret(&self, _plaintext: &str) -> String {
        json!("").to_string()
    }
}

/// One store both nodes ask.
#[derive(Default)]
struct Store {
    counts: Mutex<HashMap<String, i64>>,
    out: AtomicBool,
}

impl Store {
    fn asked(&self, key: &str, more: i64) -> Result<WindowCount, String> {
        if self.out.load(Ordering::SeqCst) {
            return Err("out".into());
        }
        let mut held = self.counts.lock().unwrap();
        let n = held.entry(key.to_string()).or_insert(0);
        *n += more;
        Ok(WindowCount {
            count: *n,
            remaining_ms: 1000,
        })
    }
}

impl SharedWindows for Store {
    fn shares(&self) -> bool {
        true
    }
    fn count<'a>(
        &'a self,
        scope: &'a str,
        key: &'a str,
        window_ms: i64,
    ) -> WindowFuture<'a, Result<WindowCount, String>> {
        assert_eq!((scope, window_ms), (RATE_LIMIT_SCOPE, FAILURE_WINDOW_MS));
        Box::pin(async move { self.asked(key, 1) })
    }
    fn peek<'a>(
        &'a self,
        _scope: &'a str,
        key: &'a str,
    ) -> WindowFuture<'a, Result<WindowCount, String>> {
        Box::pin(async move { self.asked(key, 0) })
    }
    fn clear<'a>(
        &'a self,
        _scope: &'a str,
        key: &'a str,
    ) -> WindowFuture<'a, Result<bool, String>> {
        Box::pin(async move {
            Ok(self.counts.lock().unwrap().remove(key).is_some())
        })
    }
}

fn node(store: &Arc<Store>) -> RateLimiter {
    RateLimiter::new(Arc::new(Product), Arc::new(MemoryBuckets::default()))
        .shared_by(store.clone())
}

#[tokio::test]
async fn guesses_over_two_nodes_wait_as_guesses_at_one() {
    let store = Arc::new(Store::default());
    let (a, b) = (node(&store), node(&store));
    a.note_failure("Dora").await;
    a.note_failure("dora").await;
    assert_eq!(b.wait_after_failures_ms("dora").await, 500.0);
    b.note_failure("dora").await;
    assert_eq!(a.wait_after_failures_ms("dora").await, 1000.0);
    assert_eq!(b.wait_after_failures_ms("dora").await, 1000.0);
    assert_eq!(b.wait_after_failures_ms("emil").await, 0.0);
    b.forget_failures("dora").await;
    assert_eq!(b.wait_after_failures_ms("dora").await, 0.0);
}

#[tokio::test]
async fn a_count_that_cannot_be_read_is_the_longest_wait() {
    let store = Arc::new(Store::default());
    let a = node(&store);
    assert_eq!(a.wait_after_failures_ms("dora").await, 0.0);
    store.out.store(true, Ordering::SeqCst);
    assert_eq!(a.wait_after_failures_ms("dora").await, FAILURE_DELAY_CAP_MS);
}
