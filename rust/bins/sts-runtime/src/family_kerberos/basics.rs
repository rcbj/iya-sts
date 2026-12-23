// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The KDC's small ports: its settings, the mode, the clock, the random
//! source, the wait before a refusal, the count of failed
//! pre-authentications, and the trust records. Each reads what the running
//! service has, in the ambient trust realm.

use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Map, Value as Json};
use sts_core::mode::Mode;
use sts_core::settings::{SettingValue, Settings};
use sts_core::windows::{SharedWindows, RATE_LIMIT_SCOPE};
use sts_credentials::limits::{Limit, RateLimiter};
use sts_directory::EntryExt as _;
use sts_kdc::kdc::ports::{KdcFuture, KdcRandom, Pause, PreauthFailures};
use sts_kdc::ports::{KdcClock, KdcMode, KdcSettings};
use sts_kdc::trusts::{StoredTrust, TrustRecords};
use sts_kerberos::Krb5Result;
use sts_store::persistence::{
    LiveDirectory as _, MemoryDirectory, Persistence,
};

/// What a setting holds, as Node's `config.value()` answers it. A hot path
/// (every setting a request reads), so it carries no span.
pub fn setting_json(value: SettingValue) -> Json {
    match value {
        SettingValue::Text(t) => json!(t),
        SettingValue::Int(n) => json!(n),
        SettingValue::Bool(b) => json!(b),
        SettingValue::List(l) => json!(l),
    }
}

/// The settings, read when they are asked for.
pub struct KdcConfig(pub Arc<Settings>);

impl KdcSettings for KdcConfig {
    fn number(&self, key: &str) -> f64 {
        match self.0.value_of(key) {
            SettingValue::Int(n) => n as f64,
            SettingValue::Text(t) => t.trim().parse().unwrap_or(f64::NAN),
            _ => f64::NAN,
        }
    }
    fn flag(&self, key: &str) -> bool {
        matches!(self.0.value_of(key), SettingValue::Bool(true))
    }
    fn text(&self, key: &str) -> String {
        match self.0.value_of(key) {
            SettingValue::Text(t) => t,
            SettingValue::Int(n) => n.to_string(),
            SettingValue::Bool(b) => b.to_string(),
            SettingValue::List(l) => l.join(","),
        }
    }
    fn list(&self, key: &str) -> Vec<String> {
        match self.0.value_of(key) {
            SettingValue::List(l) => l,
            _ => Vec::new(),
        }
    }
}

/// `common/mode.js`, as the KDC asks it.
pub struct KdcRules(pub Arc<Mode>);

impl KdcRules {
    /// `etypePermitted()`. A hot path (every key of every ticket): no span.
    pub fn permits(&self, etype: i64) -> bool {
        self.0.allows_value(
            "krb5.enctypes",
            &SettingValue::List(vec![etype.to_string()]),
        )
    }
}

impl KdcMode for KdcRules {
    fn seeds_demo_data(&self) -> bool {
        self.0.seeds_demo_data()
    }
    fn auto_creates(&self) -> bool {
        self.0.auto_creates()
    }
    fn invents_claim_values(&self) -> bool {
        self.0.invents_claim_values()
    }
    fn requires_sid_filtering_on_trusts(&self) -> bool {
        self.0.requires_sid_filtering_on_trusts()
    }
    fn permits_etype(&self, etype: i64) -> bool {
        self.permits(etype)
    }
    fn allows_legacy_hashes(&self) -> bool {
        self.0.allows_legacy_hashes()
    }
    fn clock_offset_seconds(&self) -> f64 {
        match self.0.value_in_force("krb5.clockOffset") {
            SettingValue::Int(n) => n as f64,
            SettingValue::Text(t) => t.trim().parse().unwrap_or(0.0),
            _ => 0.0,
        }
    }
}

/// The machine's clock.
pub struct WallClock;

impl KdcClock for WallClock {
    fn now_ms(&self) -> i64 {
        sts_core::time::now_ms_f64() as i64
    }
}

/// The one random source.
pub struct SystemRandom;

impl KdcRandom for SystemRandom {
    fn bytes(&self, n: usize) -> Krb5Result<Vec<u8>> {
        sts_kerberos::crypto::random_bytes(n)
    }
}

/// The wait before a refusal, on the runtime's timer.
pub struct Wait;

impl Pause for Wait {
    fn pause(&self, ms: u64) -> KdcFuture<'_, ()> {
        Box::pin(tokio::time::sleep(Duration::from_millis(ms)))
    }
}

/// The door a principal's failures are counted under.
const DOOR: &str = "krb5-preauth";

/// `preauthBlocked()`, `notePreauthFailure()` and `notePreauthSuccess()`:
/// counted only where a password is checked at all, by the principal and
/// by the peer's address where the message had one.
pub struct Failures {
    pub mode: Arc<Mode>,
    pub limiter: Arc<RateLimiter>,
    pub windows: Arc<dyn SharedWindows>,
    pub settings: Arc<Settings>,
}

impl Failures {
    fn address() -> (String, Limit) {
        let address = sts_audit::AuditLog::current_address();
        if address.is_empty() {
            (address, Limit::IDENTITY_ONLY)
        } else {
            (address, Limit::default())
        }
    }

    fn window_ms(&self) -> i64 {
        let seconds =
            self.settings.value_of("security.rateLimitWindowS").as_int();
        seconds.max(1) * 1000
    }

    // The windows every node counts in: the principal's, and the
    // address's where there is one.
    fn shared_checks(&self, principal: &str) -> Vec<(String, i64)> {
        let (address, _) = Failures::address();
        let limit = |key: &str| self.settings.value_of(key).as_int();
        let mut out = vec![(
            format!("{DOOR}|id|{}", principal.to_lowercase()),
            limit("security.rateLimitPerIdentity"),
        )];
        if !address.is_empty() {
            out.push((
                format!("{DOOR}|ip|{address}"),
                limit("security.rateLimitPerAddress"),
            ));
        }
        out
    }
}

impl PreauthFailures for Failures {
    fn blocked<'a>(&'a self, principal: &'a str) -> KdcFuture<'a, bool> {
        Box::pin(async move {
            if !self.mode.verifies_credentials() {
                return false;
            }
            let (address, limit) = Failures::address();
            if self
                .limiter
                .blocked(DOOR, &address, principal, &limit)
                .is_some()
            {
                return true;
            }
            if !self.windows.shares() {
                return false;
            }
            for (key, most) in self.shared_checks(principal) {
                match self.windows.peek(RATE_LIMIT_SCOPE, &key).await {
                    Ok(seen) if most > 0 && seen.count >= most => return true,
                    Ok(_) => {}
                    // A count nobody can read is not a count of none.
                    Err(e) => {
                        tracing::warn!(
                            "krb5: the shared count of failed \
                             pre-authentications could not be read, so {} \
                             is refused: {}",
                            principal,
                            e
                        );
                        return true;
                    }
                }
            }
            false
        })
    }

    fn failed<'a>(&'a self, principal: &'a str) -> KdcFuture<'a, ()> {
        Box::pin(async move {
            if !self.mode.verifies_credentials() {
                return;
            }
            let (address, limit) = Failures::address();
            let verdict =
                self.limiter.attempt(DOOR, &address, principal, &limit);
            if !verdict.ok() {
                tracing::info!(
                    "krb5: {principal} has failed pre-authentication as \
                     often as this realm allows."
                );
            }
            if !self.windows.shares() {
                return;
            }
            let span = self.window_ms();
            for (key, _) in self.shared_checks(principal) {
                if let Err(e) =
                    self.windows.count(RATE_LIMIT_SCOPE, &key, span).await
                {
                    tracing::warn!(
                        "krb5: a failed pre-authentication of {principal} \
                         was counted in this process only: {e}"
                    );
                }
            }
        })
    }

    fn succeeded<'a>(&'a self, principal: &'a str) -> KdcFuture<'a, ()> {
        Box::pin(async move {
            if !self.mode.verifies_credentials() {
                return;
            }
            let (address, _) = Failures::address();
            self.limiter.succeeded(DOOR, &address, principal, true);
            if !self.windows.shares() {
                return;
            }
            let key = format!("{DOOR}|id|{}", principal.to_lowercase());
            if let Err(e) = self.windows.clear(RATE_LIMIT_SCOPE, &key).await {
                tracing::warn!(
                    "krb5: the shared count of {principal}'s failures was \
                     not cleared: {e}"
                );
            }
        })
    }
}

/// `ou=kerberosTrusts` of one trust realm, and the seal its keys are under.
pub struct StoredTrusts {
    pub directory: Arc<MemoryDirectory>,
    pub persistence: Arc<Persistence>,
    pub realm: String,
    pub base: String,
}

/// The seal a trust's keys are under.
pub const TRUST_KEYS_LABEL: &str = "kerberos-trust-keys";

impl TrustRecords for StoredTrusts {
    fn stored(&self) -> Vec<StoredTrust> {
        let under = format!(",ou=kerberostrusts,{}", self.base).to_lowercase();
        self.directory
            .realm_entries(&self.realm)
            .iter()
            .filter(|(key, _)| key.ends_with(&under))
            .map(|(_, e)| StoredTrust {
                dn: e.dn.clone(),
                data: e.first("stskrb5trustdata").unwrap_or("").to_string(),
                keys: e.first("stskrb5trustkeys").unwrap_or("").to_string(),
            })
            .collect()
    }

    fn open(&self, sealed: &str) -> Option<String> {
        if !sts_crypto::secrets::is_encrypted_with_kek(sealed) {
            return Some(sealed.to_string());
        }
        self.persistence.data_keys().open(sealed, TRUST_KEYS_LABEL)
    }
}

/// One audit row, under the protocol this family is.
#[tracing::instrument(level = "debug", skip_all)]
pub fn audit_failure(
    audit: &sts_audit::AuditLog,
    code: sts_core::errors::ErrorCode,
    row: &Json,
) {
    let mut out: Map<String, Json> =
        row.as_object().cloned().unwrap_or_default();
    out.insert("protocol".into(), json!("Kerberos"));
    out.insert("channel".into(), json!("kerberos"));
    out.insert("outcome".into(), json!("refused"));
    audit.failure(code.as_str(), &Json::Object(out));
}
