// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The crypto pool, on multi-threaded runtimes: its bound under a race, what
//! becomes of work whose request has gone, a panic, and the end of the
//! service. Gates and counts, no timings.

#![allow(clippy::unwrap_used)] // a test file

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Barrier, Mutex};

use sts_core::errors::codes;
use sts_core::realm::{self, Realm};
use sts_crypto::signer::{
    CryptoThreads, SignatureScheme, SigningKey, SoftwareKey,
};
use sts_threads::crypto::{CryptoPool, PoolError, Working};
use sts_threads::shed;

/// Work that says it has begun and then waits to be let go.
struct Gate {
    began: Receiver<()>,
    say: Sender<()>,
    open: Vec<Sender<()>>,
}

impl Gate {
    fn new() -> Gate {
        let (say, began) = channel();
        Gate {
            began,
            say,
            open: Vec::new(),
        }
    }

    fn hold(&mut self, pool: &CryptoPool) -> Working<()> {
        let (open, wait) = channel::<()>();
        self.open.push(open);
        let say = self.say.clone();
        pool.run(move || {
            say.send(()).unwrap();
            // Ends when the gate opens, by its sender being dropped.
            assert!(wait.recv().is_err());
        })
    }

    /// Every thread of `pool` held.
    fn hold_all(&mut self, pool: &CryptoPool) -> Vec<Working<()>> {
        let n = pool.stats().threads;
        let held = (0..n).map(|_| self.hold(pool)).collect();
        for _ in 0..n {
            self.began.recv().unwrap();
        }
        held
    }

    fn open(&mut self) {
        self.open.clear();
    }
}

/// Many threads offer work at the same instant to a pool whose threads are
/// all held: exactly `limit` are taken, whoever wins, every time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_bound_holds_under_a_race() {
    const LIMIT: usize = 5;
    const OFFERS: usize = 64;
    for _ in 0..50 {
        let pool = CryptoPool::start(2, LIMIT).unwrap();
        let mut gate = Gate::new();
        let held = gate.hold_all(&pool);
        let ran = Arc::new(AtomicUsize::new(0));
        let start = Arc::new(Barrier::new(OFFERS));
        let offers: Vec<Working<()>> = std::thread::scope(|scope| {
            let threads: Vec<_> = (0..OFFERS)
                .map(|_| {
                    let (pool, ran, start) =
                        (pool.clone(), ran.clone(), start.clone());
                    scope.spawn(move || {
                        start.wait();
                        pool.run(move || {
                            ran.fetch_add(1, Ordering::SeqCst);
                        })
                    })
                })
                .collect();
            threads.into_iter().map(|t| t.join().unwrap()).collect()
        });
        assert_eq!(pool.stats().waiting, LIMIT);
        assert_eq!(pool.stats().refused, (OFFERS - LIMIT) as u64);
        gate.open();
        let mut done = 0;
        for offer in offers {
            match offer.await {
                Ok(()) => done += 1,
                Err(why) => assert_eq!(why, PoolError::Full),
            }
        }
        for one in held {
            one.await.unwrap();
        }
        assert_eq!(done, LIMIT);
        assert_eq!(ran.load(Ordering::SeqCst), LIMIT);
        assert_eq!(pool.stats().waiting, 0);
        assert_eq!(pool.stats().busy, 0);
    }
}

/// A pool as large as its threads takes that much with nothing waiting, even
/// before a thread has picked any of it up.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_idle_thread_is_room() {
    let pool = CryptoPool::start(4, 1).unwrap();
    let mut gate = Gate::new();
    let held: Vec<_> = (0..5).map(|_| gate.hold(&pool)).collect();
    assert_eq!(pool.stats().refused, 0);
    assert_eq!(pool.run(|| ()).await, Err(PoolError::Full));
    gate.open();
    for one in held {
        one.await.unwrap();
    }
}

/// THE FLOOD (rust/DESIGN.md 4.6.1): with every crypto thread and the whole
/// queue taken, the one request thread there is still answers.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn a_full_pool_holds_no_request_thread() {
    let pool = CryptoPool::start(2, 8).unwrap();
    let mut gate = Gate::new();
    let held = gate.hold_all(&pool);
    let sign_ins: Vec<_> = (0..8)
        .map(|_| {
            let work = pool.run(|| ());
            tokio::spawn(work)
        })
        .collect();
    // Each of these needs the request thread, which would be held for good
    // if a sign-in waited on it: the gate is still shut.
    for n in 0..100 {
        assert_eq!(tokio::spawn(async move { n }).await.unwrap(), n);
    }
    assert_eq!(pool.stats().waiting, 8);
    assert!(sign_ins.iter().all(|t| !t.is_finished()));
    gate.open();
    for one in sign_ins {
        one.await.unwrap().unwrap();
    }
    for one in held {
        one.await.unwrap();
    }
}

/// A client that gave up leaves the queue: its work never runs, what it
/// owned is dropped, and its place is another's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn work_whose_request_has_gone_leaves_the_queue() {
    let pool = CryptoPool::start(1, 1).unwrap();
    let mut gate = Gate::new();
    let held = gate.hold_all(&pool);
    let owned = Arc::new(());
    let theirs = owned.clone();
    let abandoned = pool.run(move || {
        drop(theirs);
        unreachable!("nobody waits for this");
    });
    assert_eq!(Arc::strong_count(&owned), 2);
    drop(abandoned);
    assert_eq!(Arc::strong_count(&owned), 1);
    assert_eq!(pool.stats().cancelled, 1);
    let next = pool.run(|| 7);
    gate.open();
    assert_eq!(next.await, Ok(7));
    for one in held {
        one.await.unwrap();
    }
    assert_eq!(pool.stats().panicked, 0);
}

/// Work already running is finished, its result dropped, and the thread
/// goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_that_goes_while_its_work_runs() {
    let pool = CryptoPool::start(1, 4).unwrap();
    let mut gate = Gate::new();
    drop(gate.hold_all(&pool));
    assert_eq!(pool.stats().busy, 1);
    assert_eq!(pool.stats().cancelled, 0);
    let next = pool.run(|| 1);
    gate.open();
    assert_eq!(next.await, Ok(1));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_panic_is_that_works_alone() {
    let pool = CryptoPool::start(1, 16).unwrap();
    let work: Vec<Working<u32>> = (0..10)
        .map(|n| {
            pool.run(move || {
                assert!(n % 2 == 0, "one that panics");
                n
            })
        })
        .collect();
    for (n, one) in (0..).zip(work) {
        let want = if n % 2 == 0 {
            Ok(n)
        } else {
            Err(PoolError::Panicked)
        };
        assert_eq!(one.await, want);
    }
    let s = pool.stats();
    assert_eq!((s.panicked, s.finished, s.busy), (5, 10, 0));
}

/// NOTHING IS LOST AT SHUTDOWN: while threads keep offering work, the pool
/// stops. All it took is done and answered, all else is refused, and the
/// two add up.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stopping_finishes_what_was_taken() {
    for _ in 0..50 {
        let pool = CryptoPool::start(2, 1_000_000).unwrap();
        let ran = Arc::new(AtomicUsize::new(0));
        let start = Arc::new(tokio::sync::Barrier::new(5));
        let offering: Vec<_> = (0..4)
            .map(|_| {
                let (pool, ran, start) =
                    (pool.clone(), ran.clone(), start.clone());
                tokio::spawn(async move {
                    start.wait().await;
                    let work: Vec<_> = (0..200)
                        .map(|_| {
                            let ran = ran.clone();
                            pool.run(move || {
                                ran.fetch_add(1, Ordering::SeqCst);
                            })
                        })
                        .collect();
                    let mut answered = (0, 0);
                    for one in work {
                        match one.await {
                            Ok(()) => answered.0 += 1,
                            Err(why) => {
                                assert_eq!(why, PoolError::Stopping);
                                answered.1 += 1;
                            }
                        }
                    }
                    answered
                })
            })
            .collect();
        start.wait().await;
        pool.stop().await;
        // Every thread has ended, so nothing runs after this.
        let ran_by_then = ran.load(Ordering::SeqCst);
        let (mut done, mut refused) = (0, 0);
        for one in offering {
            let (d, r) = one.await.unwrap();
            done += d;
            refused += r;
        }
        assert_eq!(done + refused, 800);
        assert_eq!(done, ran_by_then);
        assert_eq!(done, ran.load(Ordering::SeqCst));
        assert_eq!(pool.run(|| ()).await, Err(PoolError::Stopping));
        // Asked for twice, it answers.
        pool.stop().await;
    }
}

/// The realm, and the runtime a write's flush is spawned on, go with the
/// work; and nothing of it stays on the thread for the next.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_work_runs_in_its_callers_realm() {
    let pool = CryptoPool::start(1, 16).unwrap();
    let acme = Arc::new(Realm {
        id: "acme".into(),
        ..Realm::default_realm()
    });
    let seen = realm::run(acme, async {
        pool.run(|| (realm::current_id(), tokio::spawn(async { 3 })))
            .await
            .unwrap()
    })
    .await;
    assert_eq!(seen.0, "acme");
    assert_eq!(seen.1.await.unwrap(), 3);
    let after = pool.run(realm::current_id).await.unwrap();
    assert_eq!(after, realm::current_id());
}

/// The signer's door: a software key signs on these threads, and a full
/// pool is the future's error with its code.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_software_key_signs_here() {
    let pool = CryptoPool::start(1, 1).unwrap();
    let threads: Arc<dyn CryptoThreads> = pool.clone();
    let key = SoftwareKey::new(
        sts_crypto::jws::generate_key("ES256").unwrap(),
        threads,
    );
    let scheme = SignatureScheme::jose("ES256").unwrap();
    assert_eq!(key.sign(scheme, b"x").await.unwrap().len(), 64);
    assert_eq!(pool.stats().finished, 1);
    let mut gate = Gate::new();
    let held = gate.hold_all(&pool);
    let waiting = key.sign(scheme, b"x");
    let refused = key.sign(scheme, b"x").await.unwrap_err();
    assert_eq!(refused.code(), Some(codes::STS_WORKER_0061));
    gate.open();
    waiting.await.unwrap();
    for one in held {
        one.await.unwrap();
    }
}

/// The request is told of a refusal however deep it happened, and only the
/// request it happened to.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refusal_is_noted_on_its_request() {
    let pool = CryptoPool::start(1, 1).unwrap();
    let mut gate = Gate::new();
    let held = gate.hold_all(&pool);
    let waiting = pool.run(|| ());
    let swallowed = || async {
        match pool.run(|| ()).await {
            Ok(()) => 200,
            Err(_) => 500,
        }
    };
    let (told, other) = tokio::join!(
        shed::watch(swallowed()),
        shed::watch(async { tokio::task::yield_now().await })
    );
    assert_eq!(told, (500, Some(PoolError::Full)));
    assert_eq!(other.1, None);
    gate.open();
    waiting.await.unwrap();
    for one in held {
        one.await.unwrap();
    }
}

/// First come, first served, and the waits are counted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_order_is_the_order_of_arrival() {
    let pool = CryptoPool::start(1, 100).unwrap();
    let mut gate = Gate::new();
    let held = gate.hold_all(&pool);
    let order = Arc::new(Mutex::new(Vec::new()));
    let work: Vec<_> = (0..100)
        .map(|n| {
            let order = order.clone();
            pool.run(move || order.lock().unwrap().push(n))
        })
        .collect();
    assert!(pool.stats().oldest_waiting > std::time::Duration::ZERO);
    gate.open();
    for one in work {
        one.await.unwrap();
    }
    for one in held {
        one.await.unwrap();
    }
    assert_eq!(*order.lock().unwrap(), (0..100).collect::<Vec<_>>());
    let s = pool.stats();
    assert_eq!(s.started, 101);
    assert!(s.longest_wait > std::time::Duration::ZERO);
    assert!(s.waited >= s.longest_wait);
}

tokio::task_local! {
    static WHO: String;
}

/// What a carrier takes from the calling task is around its work, and
/// around no other.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_carrier_takes_the_callers_context() {
    let pool = CryptoPool::start(1, 16).unwrap();
    for _ in 0..2 {
        pool.carry(Box::new(|| {
            let who = WHO.try_with(Clone::clone).ok()?;
            Some(Box::new(move |work| WHO.sync_scope(who, work)))
        }));
    }
    let read = || WHO.try_with(Clone::clone).ok();
    let seen = WHO
        .scope("bob".into(), async { pool.run(read).await })
        .await;
    assert_eq!(seen, Ok(Some("bob".to_string())));
    assert_eq!(pool.run(read).await, Ok(None));
    // One that forgets its work fails that work and no thread.
    pool.carry(Box::new(|| Some(Box::new(|_work| ()))));
    assert_eq!(pool.run(|| 1).await, Err(PoolError::Panicked));
    assert_eq!(pool.stats().busy, 0);
}
