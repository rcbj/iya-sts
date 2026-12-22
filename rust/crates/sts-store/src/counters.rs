// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `cluster/cluster_counters.js`'s `advance()` over the store
//! (`sts_cluster_counters`): the port `sts_core::counters` names.
//!
//! The key is digested as [`crate::windows`] digests a window's, and for
//! its reason. A process whose store shares nothing (memory, ldif) counts in
//! its own memory, which is then every process there is. **A store that
//! could not be asked never falls back to that memory**: another node may
//! have accepted the code, so the answer is that nothing is proved.

use std::sync::{Arc, Weak};

use sts_core::counters::{Advance, CounterFuture, Counters, LocalCounters};
use sts_core::errors::codes;
use sts_core::log::tag;

use crate::persistence::Persistence;

/// The counters of one process's store.
pub struct StoreCounters {
    store: Weak<Persistence>,
    local: LocalCounters,
}

impl StoreCounters {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(persistence: &Arc<Persistence>) -> StoreCounters {
        StoreCounters {
            store: Arc::downgrade(persistence),
            local: LocalCounters::default(),
        }
    }
}

impl Counters for StoreCounters {
    fn advance<'a>(
        &'a self,
        scope: &'a str,
        key: &'a str,
        value: i64,
        realm: &'a str,
    ) -> CounterFuture<'a> {
        Box::pin(async move {
            if scope.is_empty() || key.is_empty() || value < 0 {
                return Advance::Unproved(
                    "a counter needs a scope, a key and a value of 0 or more"
                        .to_string(),
                );
            }
            let asked = match self.store.upgrade() {
                None => Err("the store is closed".to_string()),
                Some(p) => match p.driver().filter(|d| d.shares_counters()) {
                    None => {
                        return self
                            .local
                            .advance(scope, key, value, realm)
                            .await
                    }
                    Some(driver) => {
                        let digest =
                            p.shared_digest("cluster-counter", scope, key);
                        driver
                            .advance_counter(scope, realm, &digest, value)
                            .await
                            .map_err(|e| e.to_string())
                    }
                },
            };
            match asked {
                Ok(raised) => Advance::of(value, raised),
                Err(why) => {
                    tracing::error!(
                        "{}cluster counters: the store could not be asked to \
                         advance a \"{}\" counter: {}. The credential is \
                         refused.",
                        tag(codes::STS_CLUSTER_0022),
                        scope,
                        why
                    );
                    Advance::Unproved(why)
                }
            }
        })
    }
}
