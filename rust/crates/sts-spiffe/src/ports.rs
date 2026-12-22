// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT THIS CRATE ASKS OF THE SERVICE AROUND IT: the settings, the mode,
//! the clock and the random source, each answering for the realm the call is
//! in. The registry's store and observer are in [`crate::registry`], beside
//! what uses them.

use serde_json::Value as Json;

/// `config.value(key)`.
pub trait Settings: Send + Sync {
    fn value(&self, key: &str) -> Json;
}

/// The predicates of `common/mode.js` SPIFFE asks.
pub trait Mode: Send + Sync {
    /// `registersUnidentifyingEntries()`.
    fn registers_unidentifying_entries(&self) -> bool;
    /// `seedsDemoData()`.
    fn seeds_demo_data(&self) -> bool;
}

/// `Date.now()`.
pub trait Clock: Send + Sync {
    fn now_ms(&self) -> i64;
}

/// `crypto.randomBytes(n)`: from `sts_crypto::random` in the service. A
/// failure refuses the operation; nothing is made of weaker randomness.
pub trait Random: Send + Sync {
    fn bytes(&self, n: usize) -> Result<Vec<u8>, String>;
}

/// A setting that is a number, 0 where it is not one.
// A hot path, every reader's one-line helper: no span.
pub(crate) fn number(settings: &dyn Settings, key: &str) -> i64 {
    match settings.value(key) {
        Json::Number(n) => n.as_f64().unwrap_or(0.0) as i64,
        Json::String(s) => s.trim().parse().unwrap_or(0),
        _ => 0,
    }
}
