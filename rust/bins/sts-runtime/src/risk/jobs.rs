// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE PERIODIC WORK of the datasets, as the scheduler's jobs
//! (`RiskDatasets.registerJobs()`, `AttestationRevocation.registerJobs()`).

use std::sync::{Arc, Weak};

use serde_json::{json, Value as Json};
use sts_cluster::schedule::{BoxFuture, JobSpec, RunContext, Schedule, Unit};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_risk::refusal::Refusal;

use super::android::{RECHECK_JOB, REFRESH_JOB};
use super::Risk;

const HOUR_MS: f64 = 60.0 * 60.0 * 1000.0;

type Work =
    fn(Arc<Risk>, RunContext) -> BoxFuture<'static, Result<Json, String>>;

struct Job {
    id: &'static str,
    title: &'static str,
    describe: &'static str,
    owner: &'static str,
    every: Schedule,
    /// The setting without which it has nothing to do.
    needs: Option<&'static str>,
    work: Work,
}

fn setting(key: &str) -> Schedule {
    Schedule::EverySetting {
        key: key.to_string(),
        unit: Unit::S,
    }
}

fn why(e: Refusal) -> String {
    e.why
}

impl Job {
    fn spec(self, risk: &Arc<Risk>) -> JobSpec {
        let mut one = JobSpec::new(
            self.id,
            self.title,
            self.describe,
            self.owner,
            self.every,
        );
        if let Some(key) = self.needs {
            let risk = Arc::downgrade(risk);
            one.off = Some(Arc::new(move |_realm: &str| {
                let set = risk.upgrade().is_some_and(|risk| {
                    !risk.settings.value_of(key).as_str().is_empty()
                });
                Ok(if set {
                    String::new()
                } else {
                    format!("{key} is empty")
                })
            }));
        }
        let (risk, work): (Weak<Risk>, Work) =
            (Arc::downgrade(risk), self.work);
        one.run = Some(Arc::new(move |ctx| {
            let risk = risk.clone();
            Box::pin(async move {
                let risk = risk.upgrade().ok_or("the service is stopping")?;
                work(risk, ctx).await
            })
        }));
        one
    }
}

/// Every job of the datasets.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn all(risk: &Arc<Risk>) -> Vec<JobSpec> {
    let due = Arc::downgrade(risk);
    let mds = Schedule::Every(Arc::new(move || {
        let Some(risk) = due.upgrade() else {
            return HOUR_MS;
        };
        if risk.datasets.mds_overdue() {
            return HOUR_MS;
        }
        let every = risk.settings.value_of("risk.mdsRefreshS").as_int();
        every as f64 * 1000.0
    }));
    [
        Job {
            id: "risk.dataset-directory",
            title: "Risk dataset directory import",
            describe: "Imports each dataset an operator put in \
                risk.datasetsDirectory, by its manifest, verifying and \
                activating it; a version already recorded is not loaded \
                again.",
            owner: "risk/risk_datasets.ts",
            every: setting("risk.datasetsDirectoryScanS"),
            needs: Some("risk.datasetsDirectory"),
            work: |risk, _| {
                Box::pin(async move {
                    risk.datasets.import_directory().await.map_err(why)
                })
            },
        },
        Job {
            id: "risk.mds-refresh",
            title: "FIDO metadata download",
            describe: "Downloads the FIDO MDS3 BLOB from risk.mdsUrl and \
                imports it when its serial is newer than the active one — \
                verified to the FIDO root, its chain's revocation checked, \
                under a recorded acceptance of the fido-mds3 terms. Daily \
                (risk.mdsRefreshS), hourly once the active BLOB is past its \
                own nextUpdate.",
            owner: "risk/risk_datasets.ts",
            every: mds,
            needs: Some("risk.mdsUrl"),
            work: |risk, _| {
                Box::pin(async move {
                    let done = risk.datasets.refresh_mds().await;
                    done.map(|done| done.to_json()).map_err(why)
                })
            },
        },
        Job {
            id: "risk.stalled-imports",
            title: "Stalled risk imports",
            describe: "Marks refused (STS-RISK-0035) every dataset version \
                left loading with no progress for risk.importStallMinutes — \
                an import whose process stopped part-way — and drops \
                whatever rows it had written.",
            owner: "risk/risk_datasets.ts",
            every: setting("risk.uploadSweepS"),
            needs: None,
            work: |risk, _| {
                Box::pin(async move {
                    let done = risk.datasets.abandon_stalled().await;
                    let (versions, rows) = done.map_err(why)?;
                    Ok(json!({ "versions": versions, "rows": rows }))
                })
            },
        },
        Job {
            id: "risk.retention",
            title: "Risk retention",
            describe: "Deletes the rows of dataset versions superseded more \
                than risk.supersededRetentionDays ago and of refused \
                versions, holds each dataset to risk.maxVersionsKept \
                (oldest superseded first, then oldest ready), the failures \
                older than risk.failureRetentionDays, and the assessments \
                and the model's history past risk.assessmentRetentionDays \
                and risk.historyRetentionDays.",
            owner: "risk/risk_datasets.ts",
            every: Schedule::Every(Arc::new(|| HOUR_MS)),
            needs: None,
            work: |risk, _| {
                Box::pin(async move {
                    risk.retain().await.map_err(|e| {
                        tracing::warn!(
                            "{}risk: the retention job failed: {e}",
                            tag(codes::STS_RISK_0009)
                        );
                        e
                    })
                })
            },
        },
        Job {
            id: REFRESH_JOB,
            title: "Android attestation status list download",
            describe: "Downloads Google's Android key attestation status \
                list from devices.androidStatusUrl and loads it as the risk \
                dataset android.attestation-status: which attestation \
                certificates are revoked or suspended. Daily \
                (devices.androidStatusRefreshS); a list identical to the \
                active one loads nothing.",
            owner: "common/attestation_revocation.ts",
            every: setting("devices.androidStatusRefreshS"),
            needs: Some("devices.androidStatusUrl"),
            work: |risk, _| {
                Box::pin(async move {
                    let done = risk.datasets.refresh_android().await;
                    done.map(|done| done.to_json()).map_err(why)
                })
            },
        },
        Job {
            id: RECHECK_JOB,
            title: "Android attestation recheck",
            describe: "Asks the active Android attestation status list \
                about every stored Android chain — device keys and WebAuthn \
                credentials, in every realm — and downgrades the ones it \
                revokes or suspends: self-asserted, audited, CAEP \
                credential-change. Reads only the people and devices marked \
                as holding one, a page at a time, and skips a realm where \
                neither the list nor the registrations moved since its last \
                recheck. Run when a list is activated, and daily.",
            owner: "common/attestation_revocation.ts",
            every: Schedule::Every(Arc::new(|| 24.0 * HOUR_MS)),
            needs: None,
            work: |risk, ctx| {
                Box::pin(async move { risk.recheck_all(ctx).await })
            },
        },
    ]
    .into_iter()
    .map(|job| job.spec(risk))
    .collect()
}

impl Risk {
    /// Its periodic work.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn jobs(self: &Arc<Self>) -> Vec<JobSpec> {
        all(self)
    }

    // The retention job.
    async fn retain(&self) -> Result<Json, String> {
        let (versions, rows) =
            self.datasets.retain_versions().await.map_err(why)?;
        Ok(json!({ "versions": versions, "rows": rows }))
    }
}
