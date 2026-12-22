// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! PUBLISH AND READ, IN EVERY ORDER (`rust/UNITS_OF_WORK.md`, 5.2 and 8): a
//! model of the end of a unit, which `loom` runs through every interleaving
//! of its threads. Three properties:
//!
//! 1. a reader sees all of a unit or none of it;
//! 2. a value two units checked is spent by one of them;
//! 3. a unit the store refused leaves no trace.
//!
//! WHAT IS MODELLED is the protocol, not the stores: two keys in two maps of
//! their own, as a realm and an entry are, one publication lock and one
//! committer. The units' own code replaces [`Shared`] as it is written: it
//! is to take its locks from one module, which is `std` in the runtime and
//! `loom` here. Each property is also asked of the protocol with its lock
//! left out, where the model must find the order that breaks it: a model
//! that cannot fail proves nothing.

#![allow(clippy::unwrap_used)] // a test file

use loom::sync::{Arc, Mutex, RwLock};
use loom::thread;

/// A value and how many times it was published over.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Held {
    value: u8,
    version: u8,
}

/// What a protocol is modelled without.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Without {
    Nothing,
    /// Readers do not take the publication lock.
    ReadersLock,
    /// Units end each on their own thread, with no one committer.
    OneCommitter,
}

/// The shared copy: two stores with a lock each, and the publication lock.
struct Shared {
    without: Without,
    publication: RwLock<()>,
    committer: Mutex<()>,
    stores: [Mutex<Held>; 2],
}

/// A unit's write set: for a store, the base it read and the new value.
#[derive(Clone, Copy, Default)]
struct Unit {
    writes: [Option<(Held, u8)>; 2],
}

impl Unit {
    fn set(mut self, store: usize, base: Held, value: u8) -> Unit {
        self.writes[store] = Some((base, value));
        self
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Ended {
    Committed,
    /// A base moved: another unit committed in between.
    Conflict,
    /// The store did not take it.
    NotStored,
}

impl Shared {
    fn new(without: Without) -> Arc<Shared> {
        Arc::new(Shared {
            without,
            publication: RwLock::new(()),
            committer: Mutex::new(()),
            stores: [Mutex::default(), Mutex::default()],
        })
    }

    fn get(&self, store: usize) -> Held {
        *self.stores[store].lock().unwrap()
    }

    /// Both stores, as one consistent view.
    fn view(&self) -> [Held; 2] {
        let _view = (self.without != Without::ReadersLock)
            .then(|| self.publication.read().unwrap());
        [self.get(0), self.get(1)]
    }

    /// Check, store, publish, answer.
    fn end(&self, unit: &Unit, stored: bool) -> Ended {
        let _one = (self.without != Without::OneCommitter)
            .then(|| self.committer.lock().unwrap());
        for (i, write) in unit.writes.iter().enumerate() {
            if write.is_some_and(|(base, _)| self.get(i) != base) {
                return Ended::Conflict;
            }
        }
        // The database transaction: other threads run while it does.
        thread::yield_now();
        if !stored {
            return Ended::NotStored;
        }
        let _all = self.publication.write().unwrap();
        for (i, write) in unit.writes.iter().enumerate() {
            if let Some((base, value)) = write {
                *self.stores[i].lock().unwrap() = Held {
                    value: *value,
                    version: base.version + 1,
                };
            }
        }
        Ended::Committed
    }
}

/// One unit that writes both stores, and a reader beside it.
fn a_reader_beside_a_unit(without: Without) {
    loom::model(move || {
        let shared = Shared::new(without);
        let writer = {
            let shared = shared.clone();
            thread::spawn(move || {
                let [a, b] = shared.view();
                let unit = Unit::default().set(0, a, 1).set(1, b, 1);
                assert_eq!(shared.end(&unit, true), Ended::Committed);
            })
        };
        let [a, b] = shared.view();
        assert_eq!(a, b, "a reader saw half of a unit");
        writer.join().unwrap();
        assert_eq!(shared.view().map(|h| h.value), [1, 1]);
    });
}

#[test]
fn a_reader_sees_all_of_a_unit_or_none() {
    a_reader_beside_a_unit(Without::Nothing);
}

#[test]
#[should_panic(expected = "a reader saw half of a unit")]
fn without_the_readers_lock_a_half_is_seen() {
    a_reader_beside_a_unit(Without::ReadersLock);
}

/// Two units that each read a code as unspent and spend it.
fn two_units_spend_one_value(without: Without) {
    loom::model(move || {
        let shared = Shared::new(without);
        let spend = |shared: Arc<Shared>, who: u8| {
            move || {
                let code = shared.get(0);
                if code.value != 0 {
                    return false;
                }
                let unit = Unit::default().set(0, code, who);
                shared.end(&unit, true) == Ended::Committed
            }
        };
        let other = thread::spawn(spend(shared.clone(), 1));
        let mine = spend(shared.clone(), 2)();
        let theirs = other.join().unwrap();
        assert!(
            mine != theirs,
            "spent {}",
            if mine { "twice" } else { "never" }
        );
        assert_eq!(shared.get(0).value, if mine { 2 } else { 1 });
    });
}

#[test]
fn a_checked_value_is_spent_once() {
    two_units_spend_one_value(Without::Nothing);
}

#[test]
#[should_panic(expected = "spent twice")]
fn without_one_committer_it_is_spent_twice() {
    two_units_spend_one_value(Without::OneCommitter);
}

/// A unit the store refuses, beside one it takes and a reader: nobody ever
/// sees the refused one, and the other is judged as if it had not been.
#[test]
fn a_unit_that_was_not_stored_leaves_no_trace() {
    loom::model(|| {
        let shared = Shared::new(Without::Nothing);
        let refused = {
            let shared = shared.clone();
            thread::spawn(move || {
                let unit = Unit::default().set(0, Held::default(), 9).set(
                    1,
                    Held::default(),
                    9,
                );
                let ended = shared.end(&unit, false);
                assert_ne!(ended, Ended::Committed);
            })
        };
        let reader = {
            let shared = shared.clone();
            thread::spawn(move || {
                let [a, b] = shared.view();
                assert!(a == b && a.value != 9, "{a:?} {b:?}");
            })
        };
        let unit = Unit::default().set(0, Held::default(), 1).set(
            1,
            Held::default(),
            1,
        );
        assert_eq!(shared.end(&unit, true), Ended::Committed);
        refused.join().unwrap();
        reader.join().unwrap();
        assert_eq!(shared.view().map(|h| h.value), [1, 1]);
    });
}
