// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE PERIODIC WORK of a realm's relationships, as the scheduler's jobs.

use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_cluster::schedule::{JobSpec, OffCheck, Schedule, Scope};
use sts_core::realm;
use tokio::runtime::Handle;

use super::Federation;

type Work = fn(&Arc<Federation>, &Handle) -> Json;

const MINUTE_MS: f64 = 60_000.0;

// Why a job has nothing to do in a realm, or ''.
fn off(
    fed: &Arc<Federation>,
    idle: fn(&Federation) -> &'static str,
) -> OffCheck {
    let fed = Arc::downgrade(fed);
    Arc::new(move |id: &str| {
        let Some(fed) = fed.upgrade() else {
            return Ok("the service is stopping".to_string());
        };
        let registry = &fed.shared.deps.registry;
        let one = registry.get(id).unwrap_or_else(realm::current);
        Ok(realm::run_sync(one, || {
            if fed.enabled() {
                idle(&fed)
            } else {
                "federation.enabled is off"
            }
            .to_string()
        }))
    })
}

// A job, once in every realm, on the blocking pool.
fn job(
    fed: &Arc<Federation>,
    id: &'static str,
    title: &'static str,
    describe: &'static str,
    owner: &'static str,
    every_ms: f64,
    work: Work,
) -> JobSpec {
    let every = Schedule::Every(Arc::new(move || every_ms));
    let mut one = JobSpec::new(id, title, describe, owner, every);
    one.scope = Scope::Realm;
    one.off = Some(off(fed, |_| ""));
    let fed = Arc::downgrade(fed);
    one.run = Some(Arc::new(move |_| {
        let fed = fed.clone();
        Box::pin(async move {
            let fed = fed.upgrade().ok_or("the service is stopping")?;
            let (here, rt) = (realm::current(), Handle::current());
            let deps = &fed.shared.deps;
            deps.oauth.reload_directory();
            let me = fed.clone();
            let done = deps.threads.blocking.run(move || {
                realm::run_sync(here, || {
                    me.shared.door.refresh();
                    work(&me, &rt)
                })
            });
            done.await.map_err(|e| e.to_string())
        })
    }));
    one
}

/// Every job of the family.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn all(fed: &Arc<Federation>) -> Vec<JobSpec> {
    vec![
        job(
            fed,
            "federation.encryption-key-retire",
            "Federation encryption key retirement",
            "Removes from each federation relationship the encryption key a \
             rotation replaced, once federation.encryptionKeyGraceS has \
             passed. The key stopped decrypting at that instant already; \
             this takes it off the entry.",
            "federation/federation_encryption.ts",
            5.0 * MINUTE_MS,
            |fed, _| json!({ "retired": fed.retire_keys() }),
        ),
        job(
            fed,
            "federation.client-certificate-renew",
            "Federation client certificate renewal",
            "Issues a TLS client certificate to each FAPI 1.0 Advanced \
             federation relationship that holds none, and a new one with \
             the same subject to each whose certificate ends within \
             federation.clientCertificateRenewDays.",
            "federation/federation_client_certificate.ts",
            60.0 * MINUTE_MS,
            |fed, rt| {
                let (issued, failed) = fed.renew_certificates(rt);
                json!({ "issued": issued, "failed": failed })
            },
        ),
        {
            let mut one = job(
                fed,
                "federation.partner-refresh",
                "Federated sessions' partner refresh",
                "For an OpenID Connect relationship with fedRefreshTokens \
                 on: refreshes the partner's tokens of each session that \
                 holds one when it is due, checks the new ID Token and \
                 UserInfo still name the person, and ends the session when \
                 the partner refuses or the answer does not (#930).",
                "federation/federation_sp.ts",
                15_000.0,
                |fed, rt| fed.refresh_due(rt),
            );
            one.off = Some(off(fed, |fed| {
                if fed.stores.refreshes().is_empty() {
                    "no session in this realm holds a partner's refresh token"
                } else {
                    ""
                }
            }));
            one
        },
    ]
}
