// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Whether an Android key attestation's chain is on Google's status list
//! (`attestation_revocation.ts`'s `consult()`, `untrusts()` and
//! `describe()`).
//!
//! The list is a risk dataset, loaded by its own job and asked here through
//! [`AttestationList`]. The recheck of what is stored walks the credentials
//! and the devices and belongs with them; it asks [`Android::verdict_of`].

use std::sync::Arc;

use chrono::DateTime;
use serde::Serialize;
use sts_core::mode::Mode;
use sts_pki::status::Held;

use crate::material::Cert;
use crate::ports::{BoxFuture, Clock};

const MAX_CHAIN: usize = 10;

/// A serial the list names.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Hit {
    pub serial: String,
    /// `REVOKED` or `SUSPENDED`.
    pub status: String,
    pub reason: String,
}

/// What the dataset answered.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Lookup {
    /// `false` where no usable list is active, and `why`.
    pub checked: bool,
    pub version: String,
    pub hits: Vec<Hit>,
    pub why: String,
}

/// `risk_datasets.lookupAttestationSerials()`.
pub trait AttestationList: Send + Sync {
    fn lookup<'a>(
        &'a self,
        serials: &'a [String],
    ) -> BoxFuture<'a, Result<Lookup, String>>;
}

/// What the list says of a chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum AndroidStatus {
    Good,
    Revoked,
    Suspended,
    Unchecked,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AndroidVerdict {
    pub status: AndroidStatus,
    pub reason: String,
    pub serial: String,
    pub list_version: String,
    pub checked_at: String,
    pub chain_serials: Vec<String>,
    pub why: String,
}

/// `serialsOf()`: lower-case hex, at most ten certificates; one that cannot
/// be read has no serial to ask about.
#[tracing::instrument(level = "debug", skip_all)]
pub fn serials_of(chain: &[Cert]) -> Vec<String> {
    chain
        .iter()
        .take(MAX_CHAIN)
        .filter_map(|one| Held::from_der(&one.der()?))
        .map(|cert| cert.serial_hex.clone())
        .filter(|serial| !serial.is_empty())
        .collect()
}

/// The question.
pub struct Android {
    pub list: Arc<dyn AttestationList>,
    pub mode: Arc<Mode>,
    pub clock: Arc<dyn Clock>,
}

impl Android {
    /// `consult()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn consult(&self, chain: &[Cert]) -> AndroidVerdict {
        self.verdict_of(serials_of(chain)).await
    }

    /// `verdictOf()`: a list that cannot be read is `unchecked`, never
    /// `good`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn verdict_of(&self, serials: Vec<String>) -> AndroidVerdict {
        let checked_at = DateTime::from_timestamp_millis(self.clock.now_ms())
            .map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Millis, true))
            .unwrap_or_default();
        let lookup =
            self.list.lookup(&serials).await.unwrap_or_else(|e| Lookup {
                why: format!(
                    "the Android attestation status list could not be read: {}",
                    e
                ),
                ..Lookup::default()
            });
        let mut out = AndroidVerdict {
            status: AndroidStatus::Unchecked,
            reason: String::new(),
            serial: String::new(),
            list_version: lookup.version,
            checked_at,
            chain_serials: serials,
            why: String::new(),
        };
        if !lookup.checked {
            out.why = if lookup.why.is_empty() {
                "no list".to_string()
            } else {
                lookup.why
            };
            return out;
        }
        let named =
            |status: &str| lookup.hits.iter().find(|h| h.status == status);
        let (status, hit) = match (named("REVOKED"), named("SUSPENDED")) {
            (Some(hit), _) => (AndroidStatus::Revoked, Some(hit)),
            (None, Some(hit)) => (AndroidStatus::Suspended, Some(hit)),
            (None, None) => (AndroidStatus::Good, None),
        };
        out.status = status;
        if let Some(hit) = hit {
            out.reason.clone_from(&hit.reason);
            out.serial.clone_from(&hit.serial);
        }
        out
    }

    /// `untrusts()`: revoked and suspended always; unchecked where the mode
    /// refuses what it could not check.
    // Hot path: a lookup.
    pub fn untrusts(&self, verdict: &AndroidVerdict) -> bool {
        match verdict.status {
            AndroidStatus::Revoked | AndroidStatus::Suspended => true,
            AndroidStatus::Unchecked => {
                self.mode.refuses_unchecked_attestation_revocation()
            }
            AndroidStatus::Good => false,
        }
    }
}

impl AndroidVerdict {
    /// `describe()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn describe(&self) -> String {
        let list = if self.list_version.is_empty() {
            "Google's Android attestation status list".to_string()
        } else {
            format!(
                "Google's Android attestation status list {}",
                self.list_version
            )
        };
        let on_it = |status: &str| {
            let reason = if self.reason.is_empty() {
                String::new()
            } else {
                format!(" ({})", self.reason)
            };
            format!(
                "certificate {} of the chain is {}{} in {}",
                self.serial, status, reason, list
            )
        };
        match self.status {
            AndroidStatus::Good => {
                format!("no certificate of the chain is revoked ({})", list)
            }
            AndroidStatus::Revoked => on_it("REVOKED"),
            AndroidStatus::Suspended => on_it("SUSPENDED"),
            AndroidStatus::Unchecked => format!(
                "its revocation is UNCHECKED: {}",
                if self.why.is_empty() {
                    "no list"
                } else {
                    &self.why
                }
            ),
        }
    }
}
