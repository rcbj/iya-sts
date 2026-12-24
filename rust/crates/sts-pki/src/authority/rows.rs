// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Where a certificate authority's `pki:<scope>` row is held: the
//! keystore's `pkiFor()`, `attachPki()` and `pkiAll()`.
//!
//! **The row is Node's JSON, carried WHOLE** — every member this port does
//! not read (a pinned signer, a stored object, a generation's slot) is
//! kept as Node wrote it and written back, so a row Rust saved is a row
//! Node reads and the reverse. One row per scope: `*service` holds the
//! Root, `*process` the process branch, and each realm (`default` for the
//! default realm) its Intermediate, its Issuing CAs, the certificates they
//! issued and the revocation lists.
//!
//! [`MemoryRows`] is development's arrangement — the hierarchy lives as
//! long as the process, as Node's does when nothing persists — and every
//! test's. The runtime's store-backed implementation seals each row under
//! the realm's `pki-hierarchy` data key and merges it under the row's lock
//! (`sts-store`'s `authority_rows.rs`), in the operation's own transaction
//! where there is one.

use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};

use serde_json::Value as Json;

/// The keystore's three calls for a certificate authority row.
pub trait RowStore: Send + Sync {
    /// `pkiFor(scope)`: the row, or `None`.
    fn get(&self, scope: &str) -> Option<Json>;
    /// The row looked at where it is held, by somebody who makes no other of
    /// it.
    fn look(&self, scope: &str, at: &mut dyn FnMut(&Json)) {
        if let Some(row) = self.get(scope) {
            at(&row);
        }
    }
    /// Whether the caller's operation has changed the row and is not yet
    /// done.
    fn changing(&self, scope: &str) -> bool;
    /// `attachPki(scope, row)`: hold it, and write it where rows persist;
    /// `None` REMOVES it everywhere.
    fn attach(&self, scope: &str, row: Option<&Json>);
    /// The realm of this scope is gone: what this process holds of it goes,
    /// and nothing is written, since its removal takes the stored row.
    fn forget(&self, scope: &str);
    /// `pkiAll()`'s scope ids.
    fn scopes(&self) -> Vec<String>;
    /// Whether the rows survive a restart (`keystore.persists()`).
    fn persists(&self) -> bool {
        false
    }
}

/// Rows held in this process only.
#[derive(Default)]
pub struct MemoryRows {
    // realm: forgotten with it.
    rows: Mutex<BTreeMap<String, Json>>,
}

impl MemoryRows {
    #[tracing::instrument(level = "debug")]
    pub fn new() -> MemoryRows {
        MemoryRows::default()
    }
}

impl std::fmt::Debug for MemoryRows {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryRows").finish()
    }
}

impl RowStore for MemoryRows {
    fn get(&self, scope: &str) -> Option<Json> {
        self.rows
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(scope)
            .cloned()
    }

    fn changing(&self, _scope: &str) -> bool {
        false
    }

    fn forget(&self, scope: &str) {
        self.attach(scope, None);
    }

    fn attach(&self, scope: &str, row: Option<&Json>) {
        let mut rows = self.rows.lock().unwrap_or_else(PoisonError::into_inner);
        match row {
            Some(row) => {
                rows.insert(scope.to_string(), row.clone());
            }
            None => {
                rows.remove(scope);
            }
        }
    }

    fn scopes(&self) -> Vec<String> {
        self.rows
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .keys()
            .cloned()
            .collect()
    }
}
