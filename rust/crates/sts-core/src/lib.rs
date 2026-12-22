// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What every crate shares: the log, the clock format, the version, the
//! error codes, the settings and the mode. Crypto and PKI are phase 2's next
//! (rust/DESIGN.md section 11).

#![forbid(unsafe_code)]

pub mod appconfig;
pub mod counters;
pub mod errors;
pub mod log;
pub mod mode;
mod mtls_base;
pub mod realm;
pub mod realm_lifecycle;
pub mod realm_store;
pub mod secrets;
pub mod settings;
pub mod startup;
pub mod time;
pub mod version;
pub mod windows;
