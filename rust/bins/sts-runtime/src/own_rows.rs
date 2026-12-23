// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT AN OPERATION WROTE INTO A SHARED COPY OF THE DIRECTORY, kept from
//! every other operation until it is committed (`rust/UNITS_OF_WORK.md`).
//!
//! A copy ([`crate::live_copy::LiveCopy`]) is one tree for all the requests
//! that read it, and an operation works in it: its writes are in the tree
//! before they are committed, and may never be. So the tree has a LAYER of
//! one operation over the committed rows at a time, and is changed over
//! when another operation takes its lock: the rows the first one wrote are
//! put aside with what it had read them as, the committed ones come back,
//! and its own are laid on again when it returns. That costs the rows not
//! yet committed, and nothing while the same operation, or nobody with
//! anything to hide, comes by. With units off there is one caller, nobody,
//! and nothing is ever changed over.
//!
//! **A committed row the operation deleted comes back last in the tree's
//! order**, having lost its place: a list read during a delete that is then
//! rolled back has it at its end.
//!
//! Every function here but [`OwnRows::undone`]'s closure is called under the
//! tree's lock.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use indexmap::IndexMap;
use sts_core::order::{holding, Placed, Rank};
use sts_core::unit::{self, Operation};
use sts_directory::shared::Layers;
use sts_directory::Directory;
use sts_store::model::StoredEntry;

use crate::live_copy::Touched;

/// A realm and a key.
pub type At = (String, String);

/// An entry as it was read into a copy, `None` for none. It is the live
/// directory's own, shared.
type Row = Option<Arc<StoredEntry>>;

/// What an operation put into the copy and took back.
type Undone = (Operation, Vec<At>);

type Bases = HashMap<At, Arc<StoredEntry>>;

/// Whose rows the tree shows over the committed ones, and which they are.
#[derive(Default)]
struct Layer {
    whose: Option<Operation>,
    /// Written into the live directory by the operation, or taken from it,
    /// in the order they were, which they are laid on again in; and each
    /// one's row as the copy had it under them. That one comes back, not
    /// what is committed by then: the copy is of one moment, and what was
    /// committed since comes with the next refill, a unit at a time.
    shown: IndexMap<At, Row>,
    /// It was put aside since its last refill: what it shows may have been
    /// changed by others meanwhile, or be committed.
    stale: bool,
}

impl Layer {
    fn of(whose: Option<Operation>) -> Layer {
        Layer {
            whose,
            ..Layer::default()
        }
    }

    // Whether anybody can come back for it.
    fn wanted(&self) -> bool {
        !self.whose.as_ref().is_some_and(Operation::ended)
    }
}

/// One row put aside: as the tree had it, and what it had been read as.
struct Held {
    at: At,
    entry: Option<StoredEntry>,
    base: Row,
}

struct Aside {
    layer: Layer,
    /// Written into the tree and not taken back to the live directory yet.
    touched: Vec<At>,
    rows: Vec<Held>,
}

#[derive(Default)]
struct Layered {
    laid: Layer,
    aside: Vec<Aside>,
}

/// The layers of one copy, and what its rows were read as.
pub struct OwnRows {
    touched: Arc<Touched>,
    /// `None` for a copy nothing is written back from.
    bases: Option<Mutex<Bases>>,
    layered: Mutex<Layered>,
    /// What an operation wrote before a part of it was rolled back, to be
    /// put back at its next refill.
    undone: Arc<Mutex<Vec<Undone>>>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Puts a row into the tree, or takes it out.
// A hot path (every row of a refill), so it carries no span.
pub fn place(tree: &mut Directory, at: &At, entry: Option<StoredEntry>) {
    match entry {
        Some(e) => tree.restore(&at.0, vec![e]),
        None => tree.forget(&at.0, &at.1),
    }
}

impl OwnRows {
    fn layered(&self) -> Placed<MutexGuard<'_, Layered>> {
        let order = holding(Rank::CopyLayers);
        Placed::new(lock(&self.layered), order)
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(touched: Arc<Touched>, written_back: bool) -> OwnRows {
        OwnRows {
            touched,
            bases: written_back.then(Mutex::default),
            layered: Mutex::default(),
            undone: Arc::default(),
        }
    }

    // A hot path, so it carries no span.
    /// Whether the copy is written back from.
    pub fn written_back(&self) -> bool {
        self.bases.is_some()
    }

    // A hot path (every write), so it carries no span.
    /// The entry as it was read into the copy.
    pub fn base(&self, at: &At) -> Row {
        lock(self.bases.as_ref()?).get(at).cloned()
    }

    // A hot path (every write), so it carries no span.
    /// The entry is this one in the copy from now on.
    pub fn set_base(&self, at: &At, entry: Row) {
        if let Some(bases) = &self.bases {
            match entry {
                Some(e) => lock(bases).insert(at.clone(), e),
                None => lock(bases).remove(at),
            };
        }
    }

    /// The copy is made anew: no row was read as anything, and the caller
    /// has none of its own in it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn emptied(&self) {
        if let Some(bases) = &self.bases {
            lock(bases).clear();
        }
        let mut layered = self.layered();
        layered.laid.shown.clear();
        layered.laid.stale = false;
    }

    // A hot path (every refill), so it carries no span.
    /// What the caller, or whoever else has no operation, wrote into the
    /// tree and has not taken back to the live directory.
    pub fn unwritten(&self) -> HashSet<At> {
        self.touched.all().into_iter().collect()
    }

    // A hot path (every refill), so it carries no span.
    /// The caller's rows that are to be put back as they are committed: what
    /// it wrote into the tree and not into the live directory, unless that
    /// is to be `kept`, what a part of it wrote that was rolled back, and
    /// all it has where it was put aside.
    pub fn to_refill(&self, kept: bool) -> Vec<At> {
        let mut out = if kept {
            Vec::new()
        } else {
            self.touched.take()
        };
        let mut layered = self.layered();
        let laid = &mut layered.laid;
        if let Some(me) = &laid.whose {
            lock(&self.undone).retain_mut(|(whose, rows)| {
                if whose == me {
                    out.append(rows);
                }
                whose != me && !whose.ended()
            });
        }
        if std::mem::take(&mut laid.stale) {
            out.extend(laid.shown.keys().cloned());
        }
        out
    }

    // A hot path (every refill), so it carries no span.
    /// The tree has these rows as they are committed again.
    pub fn refilled<'a>(&self, rows: impl Iterator<Item = &'a At>) {
        let mut layered = self.layered();
        if !layered.laid.shown.is_empty() {
            let rows: HashSet<&At> = rows.collect();
            layered.laid.shown.retain(|at, _| !rows.contains(at));
        }
    }

    // A hot path (every write), so it carries no span.
    /// The tree is about to have the caller's own row there.
    pub fn cover(&self, at: &At) {
        let mut layered = self.layered();
        if layered.laid.whose.is_some() {
            let under = || self.base(at);
            let shown = &mut layered.laid.shown;
            shown.entry(at.clone()).or_insert_with(under);
        }
    }

    // A hot path (every write), so it carries no span.
    /// The caller's unit has these rows in the live directory, where nobody
    /// else sees them ([`OwnRows::cover`]ed, each): they go where the part
    /// of it that is running is rolled back.
    pub fn undone_unless_committed(&self, rows: Vec<At>) {
        let Some(me) = self.layered().laid.whose.clone() else {
            return;
        };
        let undone = self.undone.clone();
        unit::compensate(move || async move {
            lock(&undone).push((me, rows));
            Ok(())
        });
    }

    // A hot path (every access decision), so it carries no span.
    /// Whether any entry a test holds of, by realm and key, is not as it is
    /// committed in the tree the caller has.
    pub fn differs(&self, test: impl Fn(&str, &str) -> bool) -> bool {
        self.touched.any(&test)
            || self
                .layered()
                .laid
                .shown
                .keys()
                .any(|(id, key)| test(id, key))
    }

    // Takes the layer off the tree, and puts it aside where its operation
    // may come back.
    fn take_off(&self, layered: &mut Layered, tree: &mut Directory) {
        let layer = std::mem::take(&mut layered.laid);
        let touched = self.touched.take();
        let mut rows = layer.shown.clone();
        for at in &touched {
            // Not taken back yet, so its base is what the copy had there.
            rows.entry(at.clone()).or_insert_with(|| self.base(at));
        }
        if rows.is_empty() {
            return;
        }
        let wanted = layer.wanted();
        let mut held = Vec::new();
        for (at, under) in rows {
            if wanted {
                let realm = tree.realms().iter().position(|t| t.id == at.0);
                held.push(Held {
                    entry: realm.and_then(|r| tree.get(r, &at.1).cloned()),
                    base: self.base(&at),
                    at: at.clone(),
                });
            }
            place(tree, &at, under.as_deref().cloned());
            self.set_base(&at, under);
        }
        if wanted {
            layered.aside.push(Aside {
                layer,
                touched,
                rows: held,
            });
        }
    }

    fn lay_on(&self, mut aside: Aside, tree: &mut Directory) -> Layer {
        for Held { at, entry, base } in aside.rows {
            if let Some(under) = aside.layer.shown.get_mut(&at) {
                *under = self.base(&at);
            }
            place(tree, &at, entry);
            self.set_base(&at, base);
        }
        self.touched.add(aside.touched);
        Layer {
            stale: true,
            ..aside.layer
        }
    }
}

impl Layers for OwnRows {
    // A hot path (every read of the copy), so it carries no span.
    fn enter(&self, tree: &mut Directory) {
        let who = unit::operation();
        let mut layered = self.layered();
        if layered.laid.whose == who {
            return;
        }
        self.take_off(&mut layered, tree);
        layered.aside.retain(|one| one.layer.wanted());
        let mine = layered.aside.iter().position(|a| a.layer.whose == who);
        layered.laid = match mine {
            Some(at) => {
                let aside = layered.aside.swap_remove(at);
                self.lay_on(aside, tree)
            }
            None => Layer::of(who),
        };
    }
}
