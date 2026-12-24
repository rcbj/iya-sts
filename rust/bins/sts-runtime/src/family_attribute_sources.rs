// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! ATTRIBUTE SOURCES (`attribute-sources/`, #94): the operators' SQL
//! databases a realm reads its people's attributes from.
//!
//! * `opener.rs` connects to one, through the service's outbound door;
//! * `register.rs` is the sources and the people, as the directory has them;
//! * `refresh.rs` reads people from their sources: at a sign-in, for an
//!   administrator, and a page at a time on the scheduler;
//! * `admin.rs` is the page's operations.
//!
//! **EVERY READ IS THREE STEPS**: what is to be asked is read from the
//! directory; it is asked with nothing held; and what it answered is written
//! only where the source and the person's key are still what they were. The
//! steps that touch the directory are on the blocking pool, and the one in
//! the middle holds no thread at all.

mod admin;
mod opener;
mod refresh;
pub(crate) mod register;

use std::sync::{Arc, Weak};

use serde_json::{json, Value as Json};
use sts_attribute_sources::lookups::Lookups;
use sts_attribute_sources::pool::Pools;
use sts_attribute_sources::status::STORE;
use sts_authn_api::ports::{BoxFuture, SignInSources, SourceRefusal};
use sts_cache::Counter;
use sts_cluster::schedule::{JobSpec, Schedule, Scope};
use sts_core::realm_store::{RealmMap, Retain, StoreSpec};
use sts_mgmt_api::families::Asked;
use sts_mgmt_api::setup::Answered;
use tokio::runtime::Handle;

use crate::family::{Family, Shared};

/// The scheduled refresh.
const REFRESH_JOB: &str = "attribute-sources.refresh";

// A hot path, a clock's reading: no span.
fn now_ms() -> i64 {
    sts_core::time::now_ms_f64() as i64
}

/// The family.
pub struct AttributeSources {
    me: Weak<AttributeSources>,
    shared: Arc<Shared>,
    pools: Arc<Pools>,
    lookups: Arc<Lookups>,
    counter: Counter,
    /// What each source last did, and where its run is. Two rows a source,
    /// each asked for by its key.
    status: RealmMap<Json>,
}

impl AttributeSources {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn family(shared: Arc<Shared>) -> Arc<dyn Family> {
        let deps = &shared.deps;
        let pools =
            Arc::new(Pools::new(Arc::new(opener::Outbound::over(deps))));
        deps.lifecycle.forgotten_by(&pools);
        let swept = pools.clone();
        let lookups = Arc::new(Lookups::new(Box::new(move || swept.sweep())));
        let counter = deps.caches.register(lookups.clone());
        let spec = StoreSpec {
            retain: Retain::Age,
            ..StoreSpec::persisted(STORE)
        };
        let status = RealmMap::new(&deps.lifecycle, &deps.handles, spec);
        let signin = deps.signin.clone();
        let me = Arc::new_cyclic(|me| AttributeSources {
            me: me.clone(),
            shared,
            pools,
            lookups,
            counter,
            status,
        });
        let port: Arc<dyn SignInSources> = me.clone();
        if signin.sources.set(port).is_err() {
            tracing::warn!("the attribute sources were given twice");
        }
        me
    }
}

impl SignInSources for AttributeSources {
    fn at_sign_in<'a>(
        &'a self,
        username: &'a str,
        address: &'a str,
    ) -> BoxFuture<'a, Result<(), SourceRefusal>> {
        Box::pin(self.sign_in(username, address))
    }

    fn at_sign_in_here(
        &self,
        rt: &Handle,
        username: &str,
    ) -> Result<(), SourceRefusal> {
        self.sign_in_here(rt, username)
    }
}

impl Family for AttributeSources {
    fn name(&self) -> &'static str {
        "attribute-sources"
    }

    fn jobs(self: Arc<Self>) -> Vec<JobSpec> {
        let mut job = JobSpec::new(
            REFRESH_JOB,
            "Attribute sources: scheduled refresh",
            "Reads the next page of the realm's people from each attribute \
             source whose scheduled interval is due, onto their entries \
             (#94). attributeSources.refreshBatch people per source per run.",
            "attribute-sources/attribute_sources.ts",
            Schedule::Every(Arc::new(|| 60_000.0)),
        );
        job.scope = Scope::Realm;
        let me: Weak<AttributeSources> = Arc::downgrade(&self);
        job.run = Some(Arc::new(move |ctx| {
            let me = me.clone();
            Box::pin(async move {
                match me.upgrade() {
                    Some(me) => me.scheduled(&ctx).await,
                    None => Ok(json!({ "sources": [] })),
                }
            })
        }));
        vec![job]
    }

    fn admin(&self, asked: &Asked<'_>) -> Option<Answered> {
        self.administer(asked)
    }
}
