// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What every crate shares: the log, the clock format, the version, the
//! error codes, the settings and the mode. Crypto and PKI are phase 2's next
//! (rust/DESIGN.md section 11).

#![forbid(unsafe_code)]

pub mod appconfig;
pub mod bounds;
pub mod cells;
pub mod counters;
pub mod errors;
pub mod indexed_rows;
pub mod issuance;
pub mod log;
pub mod mode;
pub mod model_schema;
mod mtls_base;
pub mod order;
pub mod ordered;
pub mod realm;
pub mod realm_lifecycle;
pub mod realm_store;
pub mod secrets;
pub mod sentence;
pub mod settings;
pub mod startup;
pub mod time;
pub mod transactions;
pub mod unit;
pub mod version;
pub mod windows;

/// Where [`cells`] takes its locks from: `std` here, `loom` in the model
/// that runs the same source (`sts-store/tests/unit_model.rs`).
mod sync {
    pub use crate::order::{holding, Placed, Rank};
    pub use std::sync::{Mutex, MutexGuard, RwLock};
}
