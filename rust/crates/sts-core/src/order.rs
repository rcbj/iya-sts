// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The order in which locks that are held together are taken.
//!
//! Two threads that take the same two locks the other way round wait for
//! each other, for ever, and only now and then: a test that ran a hundred
//! times said nothing of it. So the order is written down once, here and
//! with its reasons in `rust/DESIGN.md` 4.6.2, and a debug build holds every
//! thread to it: taking a lock while one that comes after it is held panics
//! at that line, whether or not another thread is there to wait for.
//!
//! **It knows only what is told**: a lock whose taking is not announced by
//! [`holding`] is not checked. What is announced is every lock one of whose
//! holders takes another one. A lock nothing is taken under needs no place.
//!
//! In a release build none of it is there.

use std::ops::{Deref, DerefMut};

/// A lock's place, the outermost first: a thread takes them downwards.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Rank {
    /// `Publication`: read by a view, written by a commit.
    Publication,
    /// A directory copy's tree (`SharedDirectory`).
    Tree,
    /// `LiveCopy::made_at`: what the copy was made of.
    CopyMadeAt,
    /// `LiveCopy::passed_over`.
    CopyPassedOver,
    /// `OwnRows::layered`: whose rows are laid over the tree.
    CopyLayers,
    /// The live directory's index (`LiveIndex`).
    LiveIndex,
    /// Whether a run of a job is asked for already (`Scheduler`).
    RunAsked,
    /// The audit log's rings, which a row's store is written under. So
    /// nothing is audited while one of the locks below is held.
    Audit,
    /// A unit's private writes over one store (`Staged`). The one place a
    /// thread may hold twice: a part of a unit (a savepoint) has a set of
    /// its own over the unit's, and looks through it, never the other way.
    WriteSet,
    /// The committed rows of one partition (`Cells`).
    Rows,
    /// The live directory's list of the newest writes.
    ChangeList,
    /// The scheduler's own state.
    Scheduler,
    /// The change log's reader (`Replication`).
    Replication,
    /// What is to be flushed (`Persistence`).
    Persistence,
    /// What was minted and not stored (`Minted`).
    Minted,
    /// What the store is known to hold (`Persistence`).
    Shadow,
    /// The process-wide overrides of the settings (`Settings`): anybody
    /// reads a setting, whatever they hold, and a write there tells nobody.
    Settings,
}

#[cfg(debug_assertions)]
thread_local! {
    static HELD: std::cell::RefCell<Vec<Rank>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// The place of a lock, for as long as the lock is held.
#[must_use = "the lock counts as held for as long as this is"]
pub struct InOrder {
    #[cfg(debug_assertions)]
    rank: Rank,
    // A lock's guard stays on its thread, and so does this.
    _here: std::marker::PhantomData<*const ()>,
}

// Hot path (every lock below it): no span.
/// Announces that a lock is taken. TO BE CALLED BEFORE THE LOCK IS WAITED
/// FOR, or the panic would come only where nobody waited.
///
/// # Panics
/// In a debug build, where the thread holds a lock that comes after this
/// one, or this one: a second one of the same place has no order (but see
/// [`Rank::WriteSet`]).
pub fn holding(rank: Rank) -> InOrder {
    #[cfg(debug_assertions)]
    HELD.with_borrow_mut(|held| {
        let after = held.iter().filter(|one| {
            **one > rank || (**one == rank && rank != Rank::WriteSet)
        });
        let after = after.max();
        if let (Some(after), false) = (after, std::thread::panicking()) {
            panic!(
                "locks out of order: {rank:?} is taken while {after:?} is \
                 held, and comes before it (sts-core, order.rs)"
            );
        }
        held.push(rank);
    });
    #[cfg(not(debug_assertions))]
    let _ = rank;
    InOrder {
        #[cfg(debug_assertions)]
        rank,
        _here: std::marker::PhantomData,
    }
}

#[cfg(debug_assertions)]
impl Drop for InOrder {
    fn drop(&mut self) {
        // Guards are let go of in any order. A thread that ends has its
        // list gone first, and then there is nothing to take off.
        let gone = HELD.try_with(|held| {
            let mut held = held.borrow_mut();
            if let Some(at) = held.iter().rposition(|one| *one == self.rank) {
                held.remove(at);
            }
        });
        if gone.is_err() {
            tracing::trace!("a lock was let go of as its thread ended.");
        }
    }
}

/// A lock's guard with its place, where the guard is handed on.
pub struct Placed<G> {
    guard: G,
    _order: InOrder,
}

impl<G> Placed<G> {
    // Hot path: no span.
    pub fn new(guard: G, order: InOrder) -> Placed<G> {
        let _order = order;
        Placed { guard, _order }
    }
}

impl<G: Deref> Deref for Placed<G> {
    type Target = G::Target;

    fn deref(&self) -> &G::Target {
        &self.guard
    }
}

impl<G: DerefMut> DerefMut for Placed<G> {
    fn deref_mut(&mut self) -> &mut G::Target {
        &mut self.guard
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refused(f: impl FnOnce() + Send + 'static) -> Option<String> {
        let ended = std::thread::spawn(f).join();
        ended
            .err()
            .and_then(|e| e.downcast_ref::<String>().cloned())
    }

    #[test]
    fn two_locks_taken_against_the_order_are_refused() {
        assert_eq!(
            refused(|| {
                let _tree = holding(Rank::Tree);
                let _at = holding(Rank::CopyMadeAt);
                let _rows = holding(Rank::Rows);
            }),
            None
        );
        let said = refused(|| {
            let _at = holding(Rank::CopyMadeAt);
            let _tree = holding(Rank::Tree);
        });
        let said = said.unwrap();
        assert!(said.contains("Tree") && said.contains("CopyMadeAt"));
        // Two of one place have no order between them.
        assert!(refused(|| {
            let _one = holding(Rank::Rows);
            let _other = holding(Rank::Rows);
        })
        .is_some());
    }

    #[test]
    fn a_lock_let_go_of_no_longer_counts() {
        assert_eq!(
            refused(|| {
                let at = holding(Rank::CopyMadeAt);
                let rows = holding(Rank::Rows);
                // Not the last one taken.
                drop(at);
                drop(rows);
                let _tree = holding(Rank::Tree);
            }),
            None
        );
    }
}
