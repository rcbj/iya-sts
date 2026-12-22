// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The request threads' lateness, and the blocking threads' counts.

#![allow(clippy::unwrap_used)] // a test file

use std::sync::mpsc::channel;
use std::time::Duration;

use sts_threads::blocking::BlockingThreads;
use sts_threads::request::RequestThreads;

#[test]
fn the_window_is_a_percentile_and_a_worst() {
    let t = RequestThreads::new();
    assert_eq!(t.lateness(), None);
    for n in 1..=200 {
        t.note(f64::from(n));
    }
    let l = t.lateness().unwrap();
    assert_eq!((l.samples, l.p99_ms, l.max_ms), (200, 198.0, 200.0));
    assert_eq!((l.mean_ms, l.worst_ms), (100.5, 200.0));
    // A clock that went backwards is not early.
    t.note(-5.0);
    assert_eq!(t.lateness().unwrap().samples, 201);
}

/// A probe asked for while the only request thread is held is late by as
/// long as it was held.
#[test]
fn a_held_thread_is_seen() {
    const HELD: Duration = Duration::from_millis(50);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let t = RequestThreads::new();
    let (began, holding) = channel();
    let held = runtime.spawn(async move {
        began.send(()).unwrap();
        std::thread::sleep(HELD);
    });
    holding.recv().unwrap();
    // This thread is not one of the runtime's.
    let asked = std::time::Instant::now();
    runtime.block_on(t.probe());
    runtime.block_on(held).unwrap();
    let l = t.lateness().unwrap();
    assert_eq!(l.samples, 1);
    assert!(l.max_ms <= asked.elapsed().as_secs_f64() * 1000.0);
    // The hold may have been partly over when the probe asked, on a busy
    // machine all of it; it is never more than what passed since.
    assert!(l.max_ms > 0.0);
}

#[test]
fn a_late_report_names_what_was_running() {
    let t = RequestThreads::new();
    assert_eq!(t.describe(), "no request in flight; none finished.");
    let one = t.begin("GET /oauth2/jwks".into());
    let all: Vec<_> = (0..12).map(|n| t.begin(format!("GET /{n}"))).collect();
    assert_eq!(t.running(), 13);
    let said = t.describe();
    assert!(said.starts_with("in flight: GET /oauth2/jwks ("), "{said}");
    assert!(said.contains(" and 3 more; none finished."), "{said}");
    drop(all);
    drop(one);
    let said = t.describe();
    assert!(
        said.starts_with(
            "no request in flight; the longest that finished \
             was GET /oauth2/jwks ("
        ),
        "{said}"
    );
    assert!(t.describe().ends_with("none finished."));
    assert_eq!(t.running(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blocking_work_is_counted_however_it_ends() {
    let threads = BlockingThreads::new(4);
    let (open, wait) = channel::<()>();
    let (say, began) = channel();
    let held = threads.run(move || {
        say.send(()).unwrap();
        assert!(wait.recv().is_err());
    });
    began.recv().unwrap();
    assert_eq!((threads.stats().busy, threads.stats().waiting), (1, 0));
    drop(open);
    held.await.unwrap();
    assert!(threads.run(|| panic!("one that panics")).await.is_err());
    let s = threads.stats();
    assert_eq!((s.busy, s.waiting, s.finished), (0, 0, 1));
}

/// A stop waits for the last request, whenever it ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn idle_is_when_the_last_one_ends() {
    let t = RequestThreads::new();
    t.idle().await;
    for _ in 0..200 {
        let running: Vec<_> =
            (0..8).map(|n| t.begin(format!("GET /{n}"))).collect();
        for one in running {
            tokio::spawn(async move { drop(one) });
        }
        t.idle().await;
        assert_eq!(t.running(), 0);
    }
}
