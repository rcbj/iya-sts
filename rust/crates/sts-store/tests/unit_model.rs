// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE UNITS' OWN CODE IN EVERY ORDER OF ITS THREADS
//! (`rust/UNITS_OF_WORK.md`, 5.2, 5.3 and 8). `publish_model.rs` models the
//! protocol; this compiles `sts-core/src/cells.rs` itself, whose locks come
//! from `crate::sync`: `std` in the runtime, `loom` here.
//!
//! 1. a reader inside a view sees all of a unit or none of it;
//! 2. a value two units checked is spent by one of them;
//! 3. a unit the store refused leaves no trace;
//! 4. a write that is no unit's, landing between a unit's check and its
//!    publication, is settled as the store declares and reported;
//! 5. two parts of one unit that change one key lose no change, or the unit
//!    is refused.
//!
//! The first two are also run with the lock that gives them left out, where
//! the model must find the order that breaks them.

#![allow(clippy::unwrap_used)] // a test file
#![allow(dead_code)] // the included source is larger than what is modelled

mod sync {
    pub use loom::sync::{Mutex, MutexGuard, RwLock};
    pub use sts_core::order::Rank;

    /// Loom runs its threads on one, so whose lock it is cannot be told
    /// here; a wait for ever it finds itself.
    pub fn holding(_: Rank) -> NoOrder {
        NoOrder
    }

    pub struct NoOrder;

    pub struct Placed<G>(G);

    impl<G> Placed<G> {
        pub fn new(guard: G, _: NoOrder) -> Placed<G> {
            Placed(guard)
        }
    }

    impl<G: std::ops::Deref> std::ops::Deref for Placed<G> {
        type Target = G::Target;
        fn deref(&self) -> &G::Target {
            &self.0
        }
    }

    impl<G: std::ops::DerefMut> std::ops::DerefMut for Placed<G> {
        fn deref_mut(&mut self) -> &mut G::Target {
            &mut self.0
        }
    }
}

#[path = "../../sts-core/src/cells.rs"]
mod cells;
#[path = "../../sts-core/src/ordered.rs"]
#[allow(dead_code)] // what the cells do not ask of it
mod ordered;

use std::sync::Arc;

use cells::{
    check, publish, Cells, Checked, Kind, Opening, Part, Place, Publication,
    Settle, Settled, Staged,
};
use loom::thread;

/// A store whose rows are amounts, and add up.
struct Adds;

impl Settle<i64> for Adds {
    fn settle(
        &self,
        _key: &str,
        base: Option<&i64>,
        mine: Option<&i64>,
        theirs: Option<&i64>,
    ) -> Settled<i64> {
        let n = |v: Option<&i64>| v.copied().unwrap_or(0);
        Settled::Row(Some(Arc::new(n(mine) + n(theirs) - n(base))))
    }
}

struct Shared {
    publication: Publication,
    committer: loom::sync::Mutex<()>,
    stores: [Arc<Cells<i64>>; 2],
}

#[derive(Debug, PartialEq, Eq)]
enum Ended {
    Committed,
    Conflict,
    NotStored,
}

impl Shared {
    fn new() -> Arc<Shared> {
        let shared = Shared {
            publication: Publication::default(),
            committer: loom::sync::Mutex::new(()),
            stores: [Arc::default(), Arc::default()],
        };
        for s in &shared.stores {
            s.put("k", Some(Arc::new(0)), || {});
        }
        Arc::new(shared)
    }

    fn stage(
        &self,
        store: usize,
        settle: Arc<dyn Settle<i64>>,
    ) -> Arc<Staged<i64>> {
        Arc::new(Staged::new(
            Opening {
                place: Place {
                    kind: Kind::Store,
                    store: store.to_string(),
                    realm: String::new(),
                },
                cells: self.stores[store].clone(),
                settle,
                published: Arc::new(|_| {}),
                journal: Arc::new(|_| {}),
                there: Arc::new(|| true),
            },
            None,
        ))
    }

    /// A unit's end; `alone` is the lock one committer is.
    fn end(
        &self,
        parts: &[Arc<dyn Part>],
        stored: bool,
        alone: bool,
    ) -> (Ended, usize) {
        let _one = alone.then(|| self.committer.lock().unwrap());
        if check(parts).is_err() {
            return (Ended::Conflict, 0);
        }
        // The database transaction: other threads run while it does.
        thread::yield_now();
        if !stored {
            return (Ended::NotStored, 0);
        }
        (Ended::Committed, publish(&self.publication, parts).len())
    }

    fn value(&self, store: usize) -> Option<i64> {
        self.stores[store].get("k").map(|v| *v)
    }
}

fn row(n: i64) -> Option<Arc<i64>> {
    Some(Arc::new(n))
}

fn a_reader_beside_a_unit(in_a_view: bool, stored: bool) {
    loom::model(move || {
        let shared = Shared::new();
        let writer = {
            let shared = shared.clone();
            thread::spawn(move || {
                let parts: [Arc<dyn Part>; 2] = [0, 1].map(|i| {
                    let mine = shared.stage(i, Arc::new(Checked));
                    mine.put("k", row(1));
                    mine as Arc<dyn Part>
                });
                shared.end(&parts, stored, true).0
            })
        };
        let both = || (shared.value(0), shared.value(1));
        let (a, b) = if in_a_view {
            shared.publication.view(both)
        } else {
            both()
        };
        assert_eq!(a, b, "a reader saw half of a unit");
        if !stored {
            assert_eq!(a, Some(0), "a reader saw what was not stored");
        }
        let ended = writer.join().unwrap();
        let (ends, left) = if stored {
            (Ended::Committed, Some(1))
        } else {
            (Ended::NotStored, Some(0))
        };
        assert_eq!(ended, ends);
        assert_eq!((shared.value(0), shared.value(1)), (left, left));
    });
}

#[test]
fn a_reader_sees_all_of_a_unit_or_none() {
    a_reader_beside_a_unit(true, true);
}

#[test]
#[should_panic(expected = "a reader saw half of a unit")]
fn outside_a_view_a_half_is_seen() {
    a_reader_beside_a_unit(false, true);
}

#[test]
fn a_unit_the_store_refused_leaves_no_trace() {
    a_reader_beside_a_unit(false, false);
}

/// Reads a code as unspent, takes it out and counts it spent.
fn spend(shared: &Shared, alone: bool) -> Ended {
    let code = shared.stage(0, Arc::new(Checked));
    let count = shared.stage(1, Arc::new(Adds));
    if code.get("k").is_none() {
        return Ended::Conflict;
    }
    code.put("k", None);
    count.update("k", |n| *n += 1);
    let parts: [Arc<dyn Part>; 2] = [code, count];
    shared.end(&parts, true, alone).0
}

/// Two units that spend one code.
fn two_units_spend_one_code(alone: bool) {
    loom::model(move || {
        let shared = Shared::new();
        let other = {
            let shared = shared.clone();
            thread::spawn(move || spend(&shared, alone))
        };
        let mine = spend(&shared, alone);
        let theirs = other.join().unwrap();
        let spent = [mine, theirs]
            .iter()
            .filter(|e| **e == Ended::Committed)
            .count();
        assert_eq!(spent, 1, "the code was spent {spent} times");
        assert_eq!(shared.value(0), None);
        assert_eq!(shared.value(1), Some(1));
    });
}

#[test]
fn a_checked_value_is_spent_once() {
    two_units_spend_one_code(true);
}

#[test]
#[should_panic(expected = "the code was spent 2 times")]
fn without_one_committer_it_is_spent_twice() {
    two_units_spend_one_code(false);
}

/// A job's write beside a unit's commit, over a store that adds up and one
/// that is checked.
#[test]
fn a_write_that_is_no_units_is_settled_and_reported() {
    loom::model(|| {
        let shared = Shared::new();
        let job = {
            let shared = shared.clone();
            thread::spawn(move || {
                shared.stores[0].update("k", |n| *n += 10, || {});
                shared.stores[1].put("k", row(10), || {});
            })
        };
        let sum = shared.stage(0, Arc::new(Adds));
        let checked = shared.stage(1, Arc::new(Checked));
        sum.update("k", |n| *n += 1);
        checked.put("k", row(1));
        let parts: [Arc<dyn Part>; 2] = [sum, checked];
        let (ended, late) = shared.end(&parts, true, true);
        job.join().unwrap();
        match ended {
            Ended::Committed => {
                assert_eq!(shared.value(0), Some(11), "an amount was lost");
                // The unit's, where the job came first or in between; the
                // job's, where it came after. Never both forgotten.
                let left = shared.value(1);
                assert!(left == Some(1) || left == Some(10));
                assert!(late <= 2);
            }
            Ended::Conflict => {
                assert_eq!(shared.value(0), Some(10));
                assert_eq!(shared.value(1), Some(10));
            }
            Ended::NotStored => unreachable!(),
        }
    });
}

/// Two parts of one unit add to one row at once.
#[test]
fn parts_of_a_unit_lose_no_change_unseen() {
    loom::model(|| {
        let shared = Shared::new();
        let unit = shared.stage(0, Arc::new(Checked));
        let other = {
            let unit = unit.clone();
            thread::spawn(move || {
                unit.update("k", |n| *n += 1);
            })
        };
        unit.update("k", |n| *n += 1);
        other.join().unwrap();
        let parts: [Arc<dyn Part>; 1] = [unit];
        match shared.end(&parts, true, true).0 {
            Ended::Committed => assert_eq!(shared.value(0), Some(2)),
            Ended::Conflict => assert_eq!(shared.value(0), Some(0)),
            Ended::NotStored => unreachable!(),
        }
    });
}
