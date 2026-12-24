// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The one place the runtime writes anything down (`persistence/`).
//!
//! Three modes, by `persistence.mode`: `memory` (the default: nothing is
//! written or read), `ldif` (local development: an RFC 2849 file per realm
//! and JSON for the realm registry and the overrides) and `postgres` (the
//! shared store). Every driver implements [`Driver`]; the capability groups
//! a driver may lack — minted state, the change log, the used-assertion
//! history — are separate traits a driver answers for by name, so a driver
//! without one is a smaller store rather than a broken one, and the absence
//! is reported rather than silent.

#![forbid(unsafe_code)]

// The integration tests' support, which a test in here uses as well, names
// this crate from outside.
#[cfg(test)]
extern crate self as sts_store;

pub mod authority_rows;
pub mod batch;
mod carried;
pub mod clean_up;
pub mod cluster_secrets;
pub mod codec;
pub mod commit;
pub mod committer;
pub mod counters;
pub mod dialect;
pub mod driver;
pub mod fan_in;
mod flush_turn;
mod in_hand;
#[cfg(test)]
mod in_hand_tests;
pub mod key_sets;
pub mod keystore;
pub mod ldif;
pub mod ldif_driver;
pub mod live_directory;
pub mod login;
pub mod mariadb;
pub mod memory;
pub mod merge;
pub mod minted;
pub mod model;
pub mod origin;
pub mod persistence;
pub mod postgres;
pub mod reader_pull;
pub mod realm_rows;
pub mod replication;
pub mod report_artifacts;
pub mod risk;
pub mod schema;
pub mod sealed_rows;
pub mod sealed_settings;
pub mod seq_allocator;
pub mod shadow;
pub mod side;
pub mod transactions;
pub mod unit_commit;
pub mod windows;

pub use driver::{Driver, StoreError, StoreFuture, StoreResult};
pub use model::{
    DirectoryChange, DirectoryDelete, DirectoryOutcome, DirectoryUpsert,
    StoredEntry,
};
