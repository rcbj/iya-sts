// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What the KDC asks of the service around it. Node's modules read an
//! AMBIENT trust realm; here every port is handed over already bound to the
//! one realm a request is answered for, so nothing below can read another
//! realm's setting by accident.
//!
//! **None of them promises that a write is visible before the operation
//! ends** (D17, `rust/UNITS_OF_WORK.md`): a rule here never writes and then
//! reads the same thing back.

use std::fmt;

/// The settings of one realm, `krb5.*` among them, as `config.value()`
/// answers them there.
pub trait KdcSettings: Send + Sync {
    fn number(&self, key: &str) -> f64;
    fn flag(&self, key: &str) -> bool;
    fn text(&self, key: &str) -> String;
    fn list(&self, key: &str) -> Vec<String>;
}

/// The questions of `common/mode.js` the KDC asks, for one realm.
pub trait KdcMode: Send + Sync {
    /// `seedsDemoData()`: the fixture accounts and the partner realm exist.
    fn seeds_demo_data(&self) -> bool;
    /// `autoCreates()`: a name nobody registered may be created on sight.
    fn auto_creates(&self) -> bool;
    /// `inventsClaimValues()`: a PAC may say what nobody recorded.
    fn invents_claim_values(&self) -> bool;
    /// `requiresSidFilteringOnTrusts()`.
    fn requires_sid_filtering_on_trusts(&self) -> bool;
    /// `allowsValue('krb5.enctypes', [etype])`: product withholds RC4.
    fn permits_etype(&self, etype: i64) -> bool;
    /// `allowsLegacyHashes()`: SHA-1 where a client offers nothing better.
    fn allows_legacy_hashes(&self) -> bool;
    /// `valueInForce('krb5.clockOffset')`, in seconds.
    fn clock_offset_seconds(&self) -> f64;
}

/// This process's clock, in milliseconds since the Unix epoch.
pub trait KdcClock: Send + Sync {
    fn now_ms(&self) -> i64;
}

/// The KDC's own time: the clock moved by `krb5.clockOffset`, Node's
/// `kdcNowMs()`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn kdc_now_ms(clock: &dyn KdcClock, mode: &dyn KdcMode) -> i64 {
    let offset = mode.clock_offset_seconds();
    let offset = if offset.is_finite() { offset } else { 0.0 };
    clock.now_ms() + (offset * 1000.0) as i64
}

/// Something that must never be printed: a password or a key. Its `Debug`
/// says that it is there and nothing else.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret<T>(pub T);

impl<T> fmt::Debug for Secret<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[secret]")
    }
}
