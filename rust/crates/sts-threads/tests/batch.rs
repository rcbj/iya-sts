// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The batch lane (`workers.batch*`), on multi-threaded runtimes.

#![allow(clippy::unwrap_used)] // a test file

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value as Json};
use sts_core::settings::Settings;
use sts_threads::batch::{
    is_batch, lane_size, BatchLane, BatchRefusal, Limits,
};

const LONG: Duration = Duration::from_secs(600);

fn limits(cap: usize, queue: usize) -> Limits {
    Limits {
        cap: Some(cap),
        queue,
        wait: LONG,
    }
}

/// `laneSize()`'s rule.
#[test]
fn a_lane_leaves_a_thread_free() {
    for (count, share, want) in [
        (1, 50, 1),
        (2, 50, 1),
        (3, 50, 1),
        (4, 50, 2),
        (8, 99, 7),
        (8, 100, 8),
        (8, 1, 1),
    ] {
        assert_eq!(lane_size(count, share), want, "{count} at {share}%");
    }
}

#[test]
fn the_settings_keep_their_meaning() {
    let s = Settings::new(Json::Null, HashMap::new());
    let l = Limits::from_settings(&s, 4);
    assert_eq!(l.cap, Some(16));
    assert_eq!(l.queue, 5000);
    assert_eq!(l.wait, Duration::from_secs(60));
    for (path, batch) in [
        ("/scim/v2/Users", true),
        ("/scim", true),
        ("/scimitar", false),
        ("/portal/signals/receive", true),
        ("/admin-api/users", false),
    ] {
        assert_eq!(is_batch(&s, path), batch, "{path}");
    }
    let off = Settings::new(
        json!({ "workers": { "batchConcurrency": 0, "batch": "" } }),
        HashMap::new(),
    );
    assert_eq!(Limits::from_settings(&off, 4).cap, None);
    assert!(!is_batch(&off, "/scim/v2/Users"));
}

/// Never more than the cap at once, everyone is served, and what is left is
/// nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_cap_holds_under_a_race() {
    let lane = BatchLane::new();
    let (now, most) =
        (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let requests: Vec<_> = (0..500)
        .map(|_| {
            let (lane, now, most) = (lane.clone(), now.clone(), most.clone());
            tokio::spawn(async move {
                let _in = lane.admit(limits(3, 1000)).await.unwrap();
                let n = now.fetch_add(1, Ordering::SeqCst) + 1;
                most.fetch_max(n, Ordering::SeqCst);
                tokio::task::yield_now().await;
                now.fetch_sub(1, Ordering::SeqCst);
            })
        })
        .collect();
    for one in requests {
        one.await.unwrap();
    }
    assert!(most.load(Ordering::SeqCst) <= 3);
    let s = lane.stats();
    assert_eq!((s.in_flight, s.waiting, s.refused), (0, 0, 0));
}

/// Requests dropped at every moment of their wait give their place up.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_that_goes_away_takes_no_place() {
    let lane = BatchLane::new();
    for round in 0..200 {
        let requests: Vec<_> = (0..16)
            .map(|_| {
                let lane = lane.clone();
                tokio::spawn(async move {
                    let _in = lane.admit(limits(2, 1000)).await.unwrap();
                    tokio::task::yield_now().await;
                })
            })
            .collect();
        for (n, one) in requests.iter().enumerate() {
            if (n + round) % 3 == 0 {
                one.abort();
            }
        }
        for one in requests {
            if let Err(e) = one.await {
                assert!(e.is_cancelled());
            }
        }
        let s = lane.stats();
        assert_eq!((s.in_flight, s.waiting), (0, 0), "round {round}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_full_queue_refuses_and_a_long_wait_ends() {
    let lane = BatchLane::new();
    let held = lane.admit(limits(1, 1)).await.unwrap();
    let waiting = {
        let lane = lane.clone();
        tokio::spawn(async move { lane.admit(limits(1, 1)).await.is_ok() })
    };
    while lane.stats().waiting == 0 {
        tokio::task::yield_now().await;
    }
    let refused = lane.admit(limits(1, 1)).await.err();
    assert_eq!(refused, Some(BatchRefusal::Full(1)));
    let brief = Limits {
        wait: Duration::from_millis(1),
        ..limits(1, 5)
    };
    let late = lane.admit(brief).await.err();
    assert_eq!(late, Some(BatchRefusal::TimedOut(brief.wait)));
    drop(held);
    assert!(waiting.await.unwrap());
    let s = lane.stats();
    assert_eq!((s.in_flight, s.waiting), (0, 0));
    assert_eq!((s.refused, s.timed_out, s.queued), (1, 1, 2));
}

/// A cap raised while requests wait lets them in with the next one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_raised_cap_lets_the_waiting_in() {
    let lane = BatchLane::new();
    let _held = lane.admit(limits(1, 9)).await.unwrap();
    let waiting = {
        let lane = lane.clone();
        tokio::spawn(async move { lane.admit(limits(1, 9)).await.is_ok() })
    };
    while lane.stats().waiting == 0 {
        tokio::task::yield_now().await;
    }
    let _in = lane.admit(limits(3, 9)).await.unwrap();
    assert!(waiting.await.unwrap());
}
