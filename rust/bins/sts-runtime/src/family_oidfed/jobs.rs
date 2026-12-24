// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE PERIODIC WORK of a realm in a federation, as the scheduler's jobs:
//! its keys' rotation, due and by hand, the Entity Collection's crawl, and
//! the clients whose registration has ended.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_cluster::schedule::{
    JobRun, JobSpec, OffCheck, RunContext, Schedule, Scope, Unit,
};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::realm;
use sts_core::unit::Ended;
use sts_oidfed::acts::Prepared;
use sts_oidfed::entity::Entity;
use sts_oidfed::entity_collection::CRAWL_JOB;
use sts_oidfed::federation_keys::{ROTATE_JOB, ROTATE_NOW_JOB};
use sts_oidfed::registration::EXPIRE_JOB;
use sts_registers::js::truthy;

use super::Oidfed;

const KEYS: &str = "oidfed/federation_keys.ts";
const HOURLY_MS: f64 = 3_600_000.0;
/// How many of the entities left out are named in the log.
const NAMED: usize = 5;

type Ran = Pin<Box<dyn Future<Output = Result<Json, String>> + Send>>;

fn body(
    family: &Arc<Oidfed>,
    work: impl Fn(Arc<Oidfed>, RunContext) -> Ran + Send + Sync + 'static,
) -> JobRun {
    let family = Arc::downgrade(family);
    let work = Arc::new(work);
    Arc::new(move |run| {
        let (family, work) = (family.clone(), work.clone());
        Box::pin(async move {
            let family = family.upgrade().ok_or("the service is stopping")?;
            family.shared.deps.oauth.reload_directory();
            work(family, run).await
        })
    })
}

fn off(
    family: &Arc<Oidfed>,
    why: impl Fn(&Arc<Oidfed>) -> &'static str + Send + Sync + 'static,
) -> OffCheck {
    let family = Arc::downgrade(family);
    Arc::new(move |id: &str| {
        let Some(family) = family.upgrade() else {
            return Ok("the service is stopping".to_string());
        };
        let registry = &family.shared.deps.registry;
        let one = registry.get(id).unwrap_or_else(realm::current);
        Ok(realm::run_sync(one, || why(&family).to_string()))
    })
}

fn hourly() -> Schedule {
    Schedule::Every(Arc::new(|| HOURLY_MS))
}

/// Every job of the family.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn all(family: &Arc<Oidfed>) -> Vec<JobSpec> {
    let mut rotate = JobSpec::new(
        ROTATE_JOB,
        "OpenID Federation key rotation",
        "Keeps each realm's Federation Entity Keys one rotation ahead \
         \u{2014} a next key published before it signs \u{2014} and rotates \
         once the current key is older than oidfed.keyRotationDays and the \
         next has been published for the whole oidfed.keyOverlapDays.",
        KEYS,
        hourly(),
    );
    rotate.scope = Scope::Realm;
    rotate.manual = true;
    rotate.off = Some(off(family, |family| {
        if family.shared.deps.mode.rotates_signing_keys() {
            ""
        } else {
            "development mode: a development process's keys are new at \
             every start"
        }
    }));
    rotate.run = Some(body(family, |family, _| {
        Box::pin(async move { family.keys.scheduled(&family.job_host()).await })
    }));

    let mut now = JobSpec::new(
        ROTATE_NOW_JOB,
        "OpenID Federation key rotation, by hand",
        "Rotates the realm's Federation Entity Key now \u{2014} or, as an \
         emergency, revokes the current and next keys as compromised and \
         replaces them.",
        KEYS,
        Schedule::ManualOnly,
    );
    now.scope = Scope::Realm;
    now.manual = true;
    now.run = Some(body(family, |family, run| {
        Box::pin(async move {
            let emergency = truthy(&run.params["emergency"]);
            let why = match run.params["reason"].as_str() {
                None | Some("") => "by hand",
                Some(why) => why,
            };
            let here = family.job_host();
            family.keys.rotate(&here, emergency, why).await
        })
    }));

    let mut crawl = JobSpec::new(
        CRAWL_JOB,
        "OpenID Federation Entity Collection crawl",
        "Walks every entity beneath the realm \u{2014} each resolved to the \
         realm before its own list is fetched \u{2014} and keeps what it \
         finds for the collection endpoint (#136).",
        "oidfed/entity_collection.ts",
        Schedule::EverySetting {
            key: "oidfed.collectionCrawlS".to_string(),
            unit: Unit::S,
        },
    );
    crawl.scope = Scope::Realm;
    crawl.manual = true;
    crawl.off = Some(off(family, |family| {
        let entity = Entity::of(family.job_host(), &realm::current_id());
        entity.crawl_off()
    }));
    crawl.run = Some(body(family, |family, _| {
        Box::pin(async move { family.crawled().await })
    }));

    let mut ended = JobSpec::new(
        EXPIRE_JOB,
        "OpenID Federation registrations that ended",
        "Removes each client registered through an OpenID Federation Trust \
         Chain whose registration has ended (12.3). Every endpoint already \
         answers such a client as unknown; this only stops the entry \
         lingering.",
        "oidfed/oidfed_registration.ts",
        hourly(),
    );
    ended.scope = Scope::Realm;
    ended.manual = true;
    ended.run = Some(body(family, |family, _| {
        Box::pin(async move { family.expired().await })
    }));
    vec![rotate, now, crawl, ended]
}

/// The entities a crawl left out, said once for the crawl.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn left_out(problems: &[String]) {
    if !problems.is_empty() {
        let first = &problems[..problems.len().min(NAMED)];
        tracing::info!(
            "oidfed: the Entity Collection crawl left {} entities out: {}",
            problems.len(),
            first.join("; ")
        );
    }
}

impl Oidfed {
    /// `scheduledCrawl()`.
    async fn crawled(self: &Arc<Self>) -> Result<Json, String> {
        let id = realm::current_id();
        let entity = Entity::of(self.job_host(), &id);
        let failed = |why: String| {
            tracing::error!(
                "{}oidfed: the Entity Collection crawl failed: {why}",
                tag(codes::STS_OIDFED_0066)
            );
            format!("the crawl failed: {why}")
        };
        let got = entity.collect(true).await.map_err(|e| failed(e.why))?;
        let (found, problems) = (got.entities.len(), got.problems.clone());
        let mut asked = sts_credentials::js::Object::new();
        asked.insert("action".to_string(), json!("crawl-collection"));
        let work = async {
            let done = entity
                .decide(&asked, &Prepared::Crawled(got))
                .map_err(|e| e.message)?;
            self.register.apply(&id, &done.changes)
        };
        let units = &self.shared.deps.units;
        match units.run("oidfed.crawl", work, Result::is_ok).await {
            Ended::Committed(Ok(())) => {}
            Ended::Committed(Err(why)) | Ended::RolledBack(Err(why)) => {
                return Err(failed(why));
            }
            Ended::RolledBack(Ok(())) => {
                return Err(failed("it was not kept".to_string()));
            }
            Ended::Refused(_, refusal) => return Err(failed(refusal.why)),
        }
        self.caches.collections.clear(&id);
        left_out(&problems);
        let left = match problems.len() {
            0 => String::new(),
            n => format!(", {n} left out"),
        };
        Ok(json!({ "summary": format!("{found} entities collected{left}") }))
    }
}
