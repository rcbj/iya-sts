// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! HOW MANY DATASET UPLOADS ONE PERSON, AND ONE REALM, HAS IN PROGRESS
//! (`risk/risk_upload_quota.ts`). An upload takes a lease before a byte of
//! its file is written, and gives it back when the file goes.
//!
//! **EVERY NODE COUNTS IN THE SAME ROWS** ([`BudgetTables`]), the person's
//! and the realm's spent in one transaction. A store that cannot be asked
//! refuses the upload: a limit that cannot be shown to be kept is not one to
//! let something past.
//!
//! **A NODE THAT DIES HOLDING A LEASE** never gives it back, so a lease is
//! counted in periods of `risk.importStallMinutes`: spent in this one and
//! the next, and carried forward by the clean-up job while its upload lives.
//! One that nobody carries is gone two periods later, however busy the row.
//!
//! [`BudgetTables`]: sts_store::risk::budgets::BudgetTables

use std::sync::Arc;

use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::settings::Settings;
use sts_store::risk::budgets::{Spend, Spent};

use crate::properties::MINUTE_MS;
use crate::refusal::Refusal;
use crate::store::RiskStore;

/// The rows' scope, as Node names it.
const SCOPE: &str = "risk.upload-in-progress";
/// The row of everybody in a realm; a person's is `person:` and their name,
/// so nobody can be called this.
const REALM_KEY: &str = "realm";

/// A key, as every node names it in the store: `(scope, key)`.
pub type Digest = Arc<dyn Fn(&str, &str) -> String + Send + Sync>;

/// One upload's place.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lease {
    realm: String,
    person: String,
    bytes: i64,
    /// The periods it is spent in.
    periods: Vec<i64>,
}

#[derive(Clone, Copy)]
struct Limits {
    /// The most uploads, and the most bytes between them.
    person: (i64, i64),
    realm: (i64, i64),
}

/// The uploads in progress.
pub struct Quota {
    settings: Arc<Settings>,
    store: Arc<RiskStore>,
    digest: Digest,
}

impl Quota {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(
        settings: Arc<Settings>,
        store: Arc<RiskStore>,
        digest: Digest,
    ) -> Quota {
        Quota {
            settings,
            store,
            digest,
        }
    }

    fn number(&self, key: &str) -> i64 {
        self.settings.value_of(key).as_int()
    }

    fn limits(&self) -> Limits {
        Limits {
            person: (
                self.number("risk.uploadsInProgressPerPerson"),
                self.number("risk.uploadBytesInProgressPerPerson"),
            ),
            realm: (
                self.number("risk.uploadsInProgressPerRealm"),
                self.number("risk.uploadBytesInProgressPerRealm"),
            ),
        }
    }

    /// How long a period is.
    fn period_ms(&self) -> i64 {
        self.number("risk.importStallMinutes").max(2) * MINUTE_MS
    }

    /// The rows of a lease in some periods, the person's before the
    /// realm's: every node locks them in this order.
    fn rows(
        &self,
        lease: &Lease,
        periods: &[i64],
        limits: Option<Limits>,
    ) -> Vec<Spend> {
        let person = format!("person:{}", lease.person);
        let kept = [
            (person.as_str(), limits.map(|l| l.person)),
            (REALM_KEY, limits.map(|l| l.realm)),
        ];
        let each = kept.iter().flat_map(|(key, limit)| {
            periods.iter().map(move |period| {
                // A row for the odd periods and one for the even, so this
                // one and the next are two rows.
                let key = format!("{key}#{}", period % 2);
                Spend {
                    scope: SCOPE,
                    realm: lease.realm.clone(),
                    key: (self.digest)(SCOPE, &key),
                    period: *period,
                    amount: lease.bytes,
                    count: 1,
                    limit: limit.map(|(count, bytes)| (bytes, count)),
                    expires_at: (period + 1) * self.period_ms(),
                }
            })
        });
        each.collect()
    }

    /// `over()`: which limit, in the words of whoever meets it.
    fn over(person: bool, limits: Limits, bytes: i64) -> Refusal {
        let ((count, most), who, whose) = if person {
            (limits.person, "You already have", "Person")
        } else {
            (limits.realm, "This realm already has", "Realm")
        };
        Refusal::new(
            codes::STS_RISK_0059,
            format!(
                "{who} as many dataset uploads in progress as may be: at \
                 most {count} at once and {most} bytes between them \
                 (risk.uploadsInProgressPer{whose} and \
                 risk.uploadBytesInProgressPer{whose}), and this one would \
                 count {bytes} bytes. An upload stops counting when its \
                 import ends; try again then. Nothing was stored."
            ),
        )
    }

    /// A place for an upload of `bytes`, the most it can become.
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn acquire(
        &self,
        realm: &str,
        person: &str,
        bytes: i64,
        now_ms: i64,
    ) -> Result<Lease, Refusal> {
        let current = now_ms / self.period_ms();
        let lease = Lease {
            realm: realm.to_string(),
            person: match person {
                "" => "unknown".to_string(),
                named => named.to_string(),
            },
            bytes: bytes.max(0),
            periods: vec![current, current + 1],
        };
        let limits = self.limits();
        let rows = self.rows(&lease, &lease.periods, Some(limits));
        let tables = self.store.datasets();
        if let Err(e) = tables.purge_budgets(SCOPE, realm).await {
            // What is left over refuses sooner than it should; the spend
            // says when the store is away.
            tracing::debug!("risk: old upload counts were not purged: {e}");
        }
        match tables.spend(&rows).await {
            Ok(Spent::All(_)) => Ok(lease),
            Ok(Spent::Over(row)) => {
                let person = row < lease.periods.len();
                let refused = Quota::over(person, limits, lease.bytes);
                tracing::warn!(
                    "{}risk: an upload of {} bytes by {} was refused: {}",
                    tag(refused.code),
                    lease.bytes,
                    lease.person,
                    refused.why
                );
                Err(refused)
            }
            Err(e) => {
                tracing::error!(
                    "{}risk: an upload was refused because the store every \
                     node shares could not count it against the upload \
                     quota: {e}",
                    tag(codes::STS_RISK_0060)
                );
                Err(Refusal {
                    fault: true,
                    ..Refusal::new(
                        codes::STS_RISK_0060,
                        "The uploads in progress could not be counted, so \
                         this one cannot be admitted: the shared store did \
                         not answer. Try again shortly. Nothing was stored.",
                    )
                })
            }
        }
    }

    /// The lease as it is to be held now: spent in this period and the next
    /// too. `None`: it is already. One that cannot be renewed is tried
    /// again at the next run of the clean-up job.
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn renewed(&self, lease: &Lease, now_ms: i64) -> Option<Lease> {
        let current = now_ms / self.period_ms();
        let missing: Vec<i64> = [current, current + 1]
            .into_iter()
            .filter(|period| !lease.periods.contains(period))
            .collect();
        if missing.is_empty() {
            return None;
        }
        let rows = self.rows(lease, &missing, None);
        let spent = self.store.datasets().spend(&rows).await;
        if !matches!(spent, Ok(Spent::All(_))) {
            tracing::warn!(
                "risk: an upload's place was not renewed: {spent:?}"
            );
            return None;
        }
        let mut held = lease.clone();
        held.periods.retain(|period| *period >= current - 1);
        held.periods.extend(missing);
        Some(held)
    }

    /// Gives a lease back in the periods it is spent in, or in those of
    /// `held` that `kept` has not: what a renewal took that came too late.
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn release(&self, held: &Lease, kept: Option<&Lease>) {
        let periods: Vec<i64> = held
            .periods
            .iter()
            .filter(|p| kept.is_none_or(|k| !k.periods.contains(p)))
            .copied()
            .collect();
        let rows = self.rows(held, &periods, None);
        if let Err(e) = self.store.datasets().refund(&rows).await {
            tracing::error!(
                "{}risk: an upload's place could not be given back, and ends \
                 with its period: {e}",
                tag(codes::STS_CLUSTER_0163)
            );
        }
    }
}
