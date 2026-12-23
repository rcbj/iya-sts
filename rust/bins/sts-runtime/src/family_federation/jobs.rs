// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE PERIODIC WORK of a realm's relationships, as the scheduler's jobs.

use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_cluster::schedule::{JobSpec, OffCheck, Schedule, Scope};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::realm;
use sts_core::time::now_ms_f64;
use sts_directory::ports::generalized_time_of;
use sts_directory::Directory;
use sts_federation::person;
use sts_logout::TerminateOptions;
use tokio::runtime::Handle;

use super::ports::{people, record_of, relationships};
use super::Federation;

type Work = fn(&Arc<Federation>, &Handle) -> Json;

const MINUTE_MS: f64 = 60_000.0;
const IDLE_JOB: &str = "federation.provision-idle";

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
        crate::remote_intents::job(&fed.shared),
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
        job(
            fed,
            IDLE_JOB,
            "Federated provisioning idle sweep",
            "Disables a person whose only sign-in path is one federation \
             relationship, once federationLastSeen is older than that \
             relationship's fedProvisionIdleMinutes. Empty or 0 leaves \
             everybody. The entry and the link are kept. A local password, \
             or a link through another relationship, is left alone.",
            "federation/federation_provision.ts",
            5.0 * MINUTE_MS,
            |fed, _| json!({ "disabled": fed.sweep_idle(now_ms_f64()) }),
        ),
    ]
}

/// Whether somebody was last seen before a time in milliseconds; `false`
/// where when they were is not to be read.
fn seen_before(seen: &str, limit_ms: f64) -> bool {
    let limit = generalized_time_of((limit_ms / 1000.0).ceil() as i64);
    let time = |text: &str| {
        let at = text.get(..14).map(str::to_string);
        at.filter(|at| at.bytes().all(|b| b.is_ascii_digit()))
    };
    match (time(seen), time(&limit)) {
        (Some(seen), Some(limit)) => seen < limit,
        _ => false,
    }
}

impl Federation {
    // `sweepIdle(nowMs)`: how many were disabled.
    fn sweep_idle(&self, now: f64) -> usize {
        let mut disabled = 0;
        for entry in relationships(&self.shared).iter() {
            let record = record_of(entry);
            let minutes = record.provision_idle_minutes();
            if !record.is_relying() || !record.signs_in() || minutes <= 0.0 {
                continue;
            }
            let (id, limit) = (record.id(), now - minutes * MINUTE_MS);
            let idle = self.shared.door.read(|tree, r| {
                people(tree, r)
                    .filter(|one| {
                        person::idle_candidate(one, id)
                            .is_some_and(|seen| seen_before(&seen, limit))
                    })
                    .map(Directory::person_name_of)
                    .collect::<Vec<_>>()
            });
            for username in idle.unwrap_or_default() {
                match self.disable_idle(id, &username, minutes) {
                    Ok(changed) => disabled += usize::from(changed),
                    Err(why) => tracing::error!(
                        "{}federation: {id} could not disable {username} for \
                         being idle: {why}.",
                        tag(codes::STS_FED_0162)
                    ),
                }
            }
        }
        disabled
    }

    // `accountState.setDisabled()`: the lock, what the account held ended,
    // and the row that says so.
    fn disable_idle(
        &self,
        id: &str,
        username: &str,
        minutes: f64,
    ) -> Result<bool, String> {
        let deps = &self.shared.deps;
        let done = deps.credentials.set_account_disabled(username, true);
        if done.value["ok"] != true {
            let why = done.value["errors"][0].as_str();
            return Err(why.unwrap_or("the account was not changed").into());
        }
        let actor = format!("federation:{id}");
        let options = TerminateOptions {
            actor: actor.clone(),
            by: format!("the idle sweep of federation relationship {id}"),
            initiating_entity: "policy".into(),
            channel: "internal".into(),
            ..TerminateOptions::default()
        };
        let ended = deps
            .logout
            .terminate(username, &[], &options)
            .map(|done| done["terminated"].as_array().map_or(0, Vec::len))?;
        deps.audit.audit(&json!({
            "action": "account.disable", "actor": actor,
            "channel": "internal", "protocol": "Directory",
            "target": username,
            "summary": format!(
                "{username}'s account was DISABLED from {IDLE_JOB}; {ended} \
                 live item(s) were ended"
            ),
            "detail": {
                "username": username, "attribute": "pwdAccountLockedTime",
                "reason": format!(
                    "{id} disables a person whose only sign-in path is that \
                     relationship once federationLastSeen is older than \
                     {minutes} minutes"
                ),
                "ended": ended.to_string(),
            },
        }));
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_time_that_is_not_one_is_not_long_ago() {
        // 2026-12-22T00:00:00Z.
        let limit = 1_797_897_600_000.0;
        assert!(seen_before("20261221235959Z", limit));
        assert!(!seen_before("20261222000000Z", limit));
        assert!(seen_before("20261222000000Z", limit + 1.0));
        for not in ["", "2026", "2026122x000000Z", "never was a time"] {
            assert!(!seen_before(not, limit), "{not}");
        }
    }
}
