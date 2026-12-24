// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A [`Directory`] several requests read and write, which may show each of
//! them something else: what an operation has written and not committed is
//! that operation's alone (`rust/UNITS_OF_WORK.md`).
//!
//! The tree is one, so whoever keeps it changes it over as another
//! operation comes to it ([`Layers`]). It is done where the lock is taken,
//! because every reader has to come by there: a check each of them had to
//! remember would be missing from the next one written.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LockResult, Mutex, MutexGuard, OnceLock, PoisonError};

use sts_core::order::{holding, Placed, Rank};

use crate::Directory;

/// The tree, held.
pub type TreeGuard<'a> = Placed<MutexGuard<'a, Directory>>;

/// What the tree is to show whoever just took its lock.
pub trait Layers: Send + Sync {
    /// Makes it the caller's. It runs under the lock, on every read.
    fn enter(&self, tree: &mut Directory);
}

/// The directory behind its lock.
pub struct SharedDirectory {
    tree: Mutex<Directory>,
    layers: OnceLock<Arc<dyn Layers>>,
    records: AtomicU64,
}

impl From<Directory> for SharedDirectory {
    fn from(tree: Directory) -> SharedDirectory {
        SharedDirectory {
            tree: Mutex::new(tree),
            layers: OnceLock::new(),
            records: AtomicU64::new(0),
        }
    }
}

impl SharedDirectory {
    /// Has `layers` decide what each operation sees. Once: the first stays.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn layered(&self, layers: Arc<dyn Layers>) {
        if self.layers.set(layers).is_err() {
            tracing::debug!("the directory's layers are kept already.");
        }
    }

    // Hot path: one count.
    /// A register built the record of one entry.
    pub fn record_built(&self) {
        self.records.fetch_add(1, Ordering::Relaxed);
    }

    // Hot path: one count.
    /// How many records the registers over this directory have built: what a
    /// request costs of them, which a test holds to be the same however many
    /// entries there are.
    pub fn records_built(&self) -> u64 {
        self.records.load(Ordering::Relaxed)
    }

    // A HOT PATH: every read of a copy, so no span.
    /// The tree, as the calling operation is to see it.
    ///
    /// # Errors
    /// As [`Mutex::lock`]: a holder panicked. The tree is in the error.
    pub fn lock(&self) -> LockResult<TreeGuard<'_>> {
        let order = holding(Rank::Tree);
        let (tree, poisoned) = match self.tree.lock() {
            Ok(tree) => (tree, false),
            Err(e) => (e.into_inner(), true),
        };
        let mut tree = Placed::new(tree, order);
        if let Some(layers) = self.layers.get() {
            layers.enter(&mut tree);
        }
        if poisoned {
            return Err(PoisonError::new(tree));
        }
        Ok(tree)
    }
}
