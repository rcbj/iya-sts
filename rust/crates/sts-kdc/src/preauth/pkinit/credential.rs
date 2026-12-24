// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The KDC certificates a process holds, one a trust realm
//! (`Krb5Pkinit.kdcCredential()`).

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use super::ports::{KdcCertificateAsk, KdcCertificateAuthority, KdcCredential};

/// How long before its end a certificate is replaced.
pub const KDC_RENEW_MARGIN_MS: i64 = 24 * 60 * 60 * 1000;

/// What one realm holds, and the last issue that failed, by its number.
#[derive(Debug, Default)]
struct State {
    held: Option<Arc<KdcCredential>>,
    failed: Option<(u64, String)>,
}

#[derive(Debug, Default)]
struct Slot {
    /// Held across an issue, so that there is one at a time.
    state: tokio::sync::Mutex<State>,
    /// How many issues have ended.
    issues: AtomicU64,
}

/// A process's KDC certificates. Shared by every request.
#[derive(Debug, Default)]
pub struct KdcCertificates {
    // realm: forgotten with it.
    slots: Mutex<HashMap<String, Arc<Slot>>>,
}

impl KdcCertificates {
    /// The realm's certificate, made when there is none or the one held is
    /// about to end. **Requests that arrive together share one issue**, and
    /// its failure where it fails; a later one asks again.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn current(
        &self,
        authority: &dyn KdcCertificateAuthority,
        ask: &KdcCertificateAsk,
        now_ms: i64,
    ) -> Result<Arc<KdcCredential>, String> {
        let slot = {
            let mut slots =
                self.slots.lock().unwrap_or_else(PoisonError::into_inner);
            slots.entry(ask.realm_id.clone()).or_default().clone()
        };
        let before = slot.issues.load(Ordering::Acquire);
        let mut state = slot.state.lock().await;
        if let Some(held) = state
            .held
            .as_ref()
            .filter(|c| c.not_after_ms - KDC_RENEW_MARGIN_MS > now_ms)
        {
            return Ok(held.clone());
        }
        if let Some((number, why)) = &state.failed {
            // The issue this request waited for.
            if *number > before {
                return Err(why.clone());
            }
        }
        let made = authority.issue(ask).await;
        let number = slot.issues.fetch_add(1, Ordering::AcqRel) + 1;
        match made {
            Ok(made) => {
                let made = Arc::new(made);
                state.held = Some(made.clone());
                state.failed = None;
                Ok(made)
            }
            Err(why) => {
                state.failed = Some((number, why.clone()));
                Err(why)
            }
        }
    }
}

impl sts_core::realm_lifecycle::ForgetsRealm for KdcCertificates {
    #[tracing::instrument(level = "debug", skip(self))]
    fn forget_realm(&self, id: &str) {
        self.slots
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(id);
    }
}
