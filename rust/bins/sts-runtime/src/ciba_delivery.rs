// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! CIBA's pings and pushes on the shared outbound queue.

use std::sync::{Arc, OnceLock};

use sts_cluster::schedule::JobSpec;
use sts_core::realm_store::RealmMap;
use sts_deliveries::{row, Deliveries};
use sts_oauth::ciba::CibaRequests;
use sts_oauth::ciba_notices::{
    CibaHooks, PushTokens, QueuedNotices, KIND, NOUN, STORE, SWEEP,
};
use sts_oauth::clients::Clients;
use sts_registers::applications::AppEffects;

use super::OAuthParts;

/// CIBA's queue, declared before the store opens.
pub struct CibaDelivery {
    queue: Arc<Deliveries>,
    notices: Arc<QueuedNotices>,
}

impl CibaDelivery {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn declare(
        parts: &OAuthParts,
        clients: Arc<dyn Clients>,
        effects: Arc<dyn AppEffects>,
        requests: Arc<CibaRequests>,
    ) -> CibaDelivery {
        let queue = Deliveries::new(
            KIND,
            RealmMap::new(&parts.lifecycle, &parts.handles, row::store(STORE)),
            Arc::new(CibaHooks {
                clients,
                effects,
                requests: requests.clone(),
            }),
            super::deliveries::ports(parts),
        );
        parts.lifecycle.forgotten_by(&queue);
        let notices = Arc::new(QueuedNotices {
            queue: queue.clone(),
            tokens: OnceLock::new(),
        });
        if requests.notices.set(notices.clone()).is_err() {
            tracing::debug!("ciba: something delivers its notices already.");
        }
        CibaDelivery { queue, notices }
    }

    /// The token endpoint is made last: it mints what a push carries.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn mints_through(&self, tokens: Arc<dyn PushTokens>) {
        if self.notices.tokens.set(tokens).is_err() {
            tracing::debug!("ciba: something mints its tokens already.");
        }
    }

    /// Its queue, as `/admin-api/deliveries` lists it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn listed(&self) -> crate::admin_families::deliveries::OutboundKind {
        crate::admin_families::deliveries::OutboundKind {
            id: "ciba",
            title: "CIBA pings and pushes",
            page: "/admin/deliveries",
            noun: NOUN,
            queue: self.queue.clone(),
        }
    }

    /// `oauth2.ciba-sweep`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn job(&self) -> JobSpec {
        self.queue.sweep_job(SWEEP)
    }
}
