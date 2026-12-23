// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What the engine remembers, bounded, and the single flight that makes two
//! requests in need of one list make one fetch (`remember()`, `cached()`,
//! `failedRecently()`, `once()`).
//!
//! Every function here is a hot path and carries no span; the locks guard
//! map operations and are never held across a wait.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};

use sts_cache::{BoundedMap, Counter, Policy};
use tokio::sync::OnceCell;

use crate::locked;

/// A bounded map whose oldest WRITE goes first, counted once it is
/// registered.
pub(crate) struct Counted<V> {
    held: Mutex<BoundedMap<String, V>>,
    counter: OnceLock<Counter>,
}

impl<V: Clone> Counted<V> {
    pub(crate) fn new(name: &str) -> Counted<V> {
        Counted {
            held: Mutex::new(BoundedMap::new(
                name,
                Policy::EvictOldest,
                Counter::detached(),
            )),
            counter: OnceLock::new(),
        }
    }

    /// The registry's counter, once.
    pub(crate) fn counted_by(&self, counter: Counter) {
        if self.counter.set(counter).is_err() {
            tracing::debug!("a cache was registered twice");
        }
    }

    pub(crate) fn note(&self, hit: bool) {
        if let Some(c) = self.counter.get() {
            if hit {
                c.hit();
            } else {
                c.miss();
            }
        }
    }

    /// `cached()`: a live value, an expired one dropped. Counted.
    pub(crate) fn live(
        &self,
        key: &str,
        expired: impl Fn(&V) -> bool,
    ) -> Option<V> {
        let found = self.peek_live(key, expired);
        self.note(found.is_some());
        found
    }

    /// The same for a second look, which is not a lookup of its own.
    pub(crate) fn peek_live(
        &self,
        key: &str,
        expired: impl Fn(&V) -> bool,
    ) -> Option<V> {
        let mut held = locked(&self.held);
        let key = key.to_string();
        let found = held.peek(&key).cloned()?;
        if expired(&found) {
            held.remove(&key);
            return None;
        }
        Some(found)
    }

    /// `remember()`: written last, and the oldest write dropped to stay
    /// inside the bound.
    pub(crate) fn put(&self, key: &str, value: V, max: usize) {
        let mut held = locked(&self.held);
        let key = key.to_string();
        held.remove(&key);
        let before = held.len();
        let room = held.insert(key, value, max.max(1), None);
        if room.evicted > 0 {
            tracing::debug!("{} of {} evicted", room.evicted, before);
            if let Some(c) = self.counter.get() {
                c.evicted(room.evicted);
            }
        }
    }

    pub(crate) fn remove(&self, key: &str) {
        locked(&self.held).remove(&key.to_string());
    }

    pub(crate) fn eject(&self, expired: impl Fn(&V) -> bool) -> usize {
        locked(&self.held).eject(|_, v| expired(v))
    }

    /// Drops what `keep` does not want, whatever its age.
    pub(crate) fn retain(&self, keep: impl Fn(&str) -> bool) -> usize {
        locked(&self.held).eject(|k, _| !keep(k))
    }

    pub(crate) fn clear(&self) {
        locked(&self.held).eject(|_, _| true);
    }

    pub(crate) fn len(&self) -> usize {
        locked(&self.held).len()
    }

    /// Each entry through `read`, for a page.
    pub(crate) fn rows<R>(&self, read: impl Fn(&str, &V) -> R) -> Vec<R> {
        locked(&self.held).iter().map(|(k, v)| read(k, v)).collect()
    }
}

/// `once()`: one piece of work per key at a time, its answer shared by
/// everybody who asked while it ran.
///
/// WHO WAITS HERE HAS NO TURN ([`sts_core::unit::waiting`]): the one doing
/// the work gives its turn up while it asks another party, and wants it back
/// before its answer is anybody's. With somebody who had taken that turn
/// waiting here for the answer, each waited for the other.
///
/// CANCELLATION-SAFE, which a promise need not be: where the caller doing
/// the work goes away, the next one waiting takes the work over, and the
/// seat is given up when nobody is left at it.
pub(crate) struct Flights<T> {
    // realm: only while one request runs.
    running: Mutex<HashMap<String, Arc<OnceCell<T>>>>,
}

struct Seat<'a, T> {
    flights: &'a Flights<T>,
    key: &'a str,
    cell: Arc<OnceCell<T>>,
}

impl<T> Drop for Seat<'_, T> {
    fn drop(&mut self) {
        let mut running = locked(&self.flights.running);
        // Two holders are the map and this seat: nobody else is waiting.
        let last =
            self.cell.initialized() || Arc::strong_count(&self.cell) <= 2;
        let ours = running
            .get(self.key)
            .is_some_and(|held| Arc::ptr_eq(held, &self.cell));
        if ours && last {
            running.remove(self.key);
        }
    }
}

/// Makes a future on the heap, in a frame that is gone by the time it runs.
#[inline(never)]
fn boxed<W: Future>(work: impl FnOnce() -> W) -> Pin<Box<W>> {
    Box::pin(work())
}

impl<T: Clone> Flights<T> {
    pub(crate) fn new() -> Flights<T> {
        Flights {
            running: Mutex::new(HashMap::new()),
        }
    }

    pub(crate) async fn once<F, W>(&self, key: &str, work: F) -> T
    where
        F: FnOnce() -> W,
        W: Future<Output = T>,
    {
        let cell = locked(&self.running)
            .entry(key.to_string())
            .or_default()
            .clone();
        let seat = Seat {
            flights: self,
            key,
            cell,
        };
        // On the heap, all of it: a question asks others from in here, one
        // in the other, and a stack that runs out ends the process.
        let done = seat.cell.get_or_init(|| boxed(work));
        sts_core::unit::waiting(done).await.clone()
    }

    #[cfg(test)]
    pub(crate) fn in_flight(&self) -> usize {
        locked(&self.running).len()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    #[tokio::test]
    async fn one_flight_for_everybody_waiting() {
        let flights = Arc::new(Flights::<usize>::new());
        let made = Arc::new(AtomicUsize::new(0));
        let asked: Vec<_> = (0..20)
            .map(|_| {
                let (flights, made) = (flights.clone(), made.clone());
                tokio::spawn(async move {
                    flights
                        .once("a", || async {
                            tokio::time::sleep(Duration::from_millis(20)).await;
                            made.fetch_add(1, Ordering::SeqCst) + 1
                        })
                        .await
                })
            })
            .collect();
        for one in asked {
            assert_eq!(one.await.unwrap(), 1);
        }
        assert_eq!(made.load(Ordering::SeqCst), 1);
        assert_eq!(flights.in_flight(), 0);
    }

    /// One turn, which whoever takes it back waits for.
    struct Turn(Arc<tokio::sync::Semaphore>);

    impl sts_core::unit::Turn for Turn {
        fn settle(&self) {}
        fn give_up(&self) {
            self.0.add_permits(1);
        }
        fn take_back(
            self: Arc<Self>,
        ) -> sts_core::unit::Later<Result<(), sts_core::unit::Refusal>>
        {
            Box::pin(async move {
                self.0.acquire().await.unwrap().forget();
                Ok(())
            })
        }
    }

    /// The one that asks gives its turn up, another takes the turn and wants
    /// the same answer: neither waits for the other.
    #[tokio::test]
    async fn who_waits_for_an_answer_keeps_no_turn_from_who_gets_it() {
        use sts_core::unit::{in_turn, waiting};
        let flights = Arc::new(Flights::<usize>::new());
        let free = Arc::new(tokio::sync::Semaphore::new(1));
        let go = Arc::new(tokio::sync::Notify::new());
        let one = |free: Arc<tokio::sync::Semaphore>| {
            let (flights, go) = (flights.clone(), go.clone());
            async move {
                free.acquire().await.unwrap().forget();
                let ask = flights.once("a", || async move {
                    waiting(go.notified()).await;
                    7
                });
                let said = in_turn(Arc::new(Turn(free.clone())), ask).await;
                free.add_permits(1);
                said
            }
        };
        let both = async {
            let first = tokio::spawn(one(free.clone()));
            let second = tokio::spawn(one(free.clone()));
            for _ in 0..20 {
                tokio::task::yield_now().await;
            }
            go.notify_one();
            (first.await.unwrap(), second.await.unwrap())
        };
        let said = tokio::time::timeout(Duration::from_secs(5), both).await;
        assert_eq!(said.expect("each waited for the other"), (7, 7));
    }

    #[tokio::test]
    async fn work_abandoned_is_taken_over_and_no_seat_is_left() {
        let flights = Arc::new(Flights::<usize>::new());
        let first = {
            let flights = flights.clone();
            tokio::spawn(async move {
                flights.once("a", std::future::pending::<usize>).await
            })
        };
        tokio::task::yield_now().await;
        let second = {
            let flights = flights.clone();
            tokio::spawn(async move { flights.once("a", || async { 7 }).await })
        };
        tokio::task::yield_now().await;
        first.abort();
        assert!(first.await.is_err());
        assert_eq!(second.await.unwrap(), 7);
        assert_eq!(flights.in_flight(), 0);
        let alone = {
            let flights = flights.clone();
            tokio::spawn(async move {
                flights.once("b", std::future::pending::<usize>).await
            })
        };
        tokio::task::yield_now().await;
        alone.abort();
        assert!(alone.await.is_err());
        assert_eq!(flights.in_flight(), 0);
    }

    #[test]
    fn the_oldest_write_goes_first() {
        let cache = Counted::<i64>::new("t");
        cache.put("a", 1, 2);
        cache.put("b", 2, 2);
        cache.put("a", 3, 2);
        cache.put("c", 4, 2);
        assert_eq!(cache.peek_live("b", |_| false), None);
        assert_eq!(cache.peek_live("a", |_| false), Some(3));
        assert_eq!(cache.peek_live("a", |v| *v == 3), None);
        assert_eq!(cache.len(), 1);
    }
}
