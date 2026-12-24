// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `/report-api` over the runtime, and the reports' periodic work
//! (`report/`). The API, the jobs and the queries are `sts-report`; here is
//! what they read:
//!
//! * [`ports`]: the people, the roles and the policy a caller is judged by;
//! * [`sources`]: the rows of each source, off this service's registers;
//! * [`jobs`]: the scheduler's jobs, and the node that runs the reports;
//! * [`passkeys`]: the console's passkey report, and its daily count.
//!
//! The page at `/report` is one of the static surfaces (`sts-http`), whose
//! browser reads this API.

mod jobs;
mod passkeys;
#[cfg(test)]
mod passkeys_tests;
mod ports;
mod sources;

use std::path::PathBuf;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::Request;
use axum::response::Response;
use sts_core::settings::Settings;
use sts_mgmt_api::acts::ProcessCounter;
use sts_mgmt_api::families::Asked;
use sts_mgmt_api::setup::Answered;
use sts_report::api::{ApiParts, Arrived, ReportApi, BASE};
use sts_report::artifacts::Artifacts;
use sts_report::catalog::Catalog;
use sts_report::jobs::{Parts, Reports};
use sts_report::limits::Limits;
use sts_report::rights::Rights;
use sts_report::staging::Staging;
use sts_store::windows::StoreWindows;

use crate::family::{presented_certificate, Family, Opened, Shared};

/// The most of a body that is read.
const MOST_BODY: usize = 1 << 20;

/// The family.
pub struct ReportFamily {
    shared: Arc<Shared>,
    api: Arc<ReportApi>,
    reports: Arc<Reports>,
    reporter: Arc<jobs::Reporter>,
    passkeys: Arc<passkeys::Passkeys>,
}

/// Where a result is built before it is stored: `risk.uploadDirectory`, as
/// it is now.
fn staged_in(
    settings: Arc<Settings>,
) -> Arc<dyn Fn() -> PathBuf + Send + Sync> {
    Arc::new(move || {
        PathBuf::from(settings.value_of("risk.uploadDirectory").as_str())
    })
}

impl ReportFamily {
    /// # Errors
    /// No random bytes could be drawn for this process's name.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn family(shared: Arc<Shared>) -> Result<Arc<dyn Family>, String> {
        let deps = &shared.deps;
        let here = Arc::new(ports::Here::new(
            shared.clone(),
            ProcessCounter::default(),
            StoreWindows::new(&deps.persistence),
        ));
        let keys = deps.persistence.clone();
        let parts = Parts {
            limits: Limits::new(deps.settings.clone()),
            catalog: Catalog::every().clone(),
            rights: Rights::new(here.clone()),
            ports: here.clone(),
            artifacts: Artifacts::new(
                deps.persistence.driver(),
                Arc::new(move || keys.data_keys()),
            ),
            staging: Staging::new(staged_in(deps.settings.clone()))?,
            units: deps.units.clone(),
            claims: deps.claims.clone(),
            node: deps.cluster.node_id(),
        };
        let reports = Reports::declare(&deps.lifecycle, &deps.handles, parts);
        here.reads_jobs_of(&reports);
        let passkeys = passkeys::Passkeys::declare(shared.clone());
        here.reads_history_of(passkeys.clone());
        let dpop = deps.oauth.tokens.dpop.clone();
        let api = Arc::new(ReportApi::new(ApiParts {
            reports: reports.clone(),
            ports: here,
            settings: deps.settings.clone(),
            mode: deps.mode.clone(),
            registry: deps.registry.clone(),
            tokens: sts_oauth::jwt_access_token::JwtAccessTokens::new(
                deps.settings.clone(),
            ),
            keys: Arc::new(ports::Keys {
                persistence: deps.persistence.clone(),
                dpop: dpop.clone(),
            }),
            dpop,
            version: deps.surfaces.shells().surfaces.version.clone(),
            transactions: deps.transactions.clone(),
        }));
        let reporter = Arc::new(jobs::Reporter::new(deps.cluster.clone()));
        Ok(Arc::new(ReportFamily {
            shared,
            api,
            reports,
            reporter,
            passkeys,
        }))
    }

    async fn serve(self: Arc<Self>, request: Request) -> Response {
        let address = {
            let extensions = request.extensions();
            let peer = extensions.get::<sts_http::client_address::Peer>();
            let http = &self.shared.deps.http;
            http.client_address_of(request.headers(), peer)
        };
        let certificate = presented_certificate(request.extensions());
        let (parts, raw) = request.into_parts();
        let body = match axum::body::to_bytes(raw, MOST_BODY).await {
            Ok(body) => body,
            Err(e) => {
                tracing::debug!("report-api: a body was not read: {e}");
                Bytes::new()
            }
        };
        let arrived = Arc::new(Arrived {
            parts,
            body: body.to_vec(),
            certificate,
        });
        let (api, asked) = (self.api.clone(), arrived.clone());
        let admitted = self
            .shared
            .waiting(address.clone(), move || api.admit(&asked))
            .await;
        let admitted = match admitted {
            Ok(Ok(admitted)) => admitted,
            Ok(Err(answered)) => return *answered,
            Err(why) => return ReportApi::failed(&why),
        };
        // On the request's own task, which the registry's layer watches.
        if let Some(answered) = self.api.transactions(&arrived, &admitted).await
        {
            return answered;
        }
        let api = self.api.clone();
        let done = self
            .shared
            .waiting(address, move || api.act(&arrived, admitted));
        done.await.unwrap_or_else(|why| ReportApi::failed(&why))
    }
}

impl Family for ReportFamily {
    fn name(&self) -> &'static str {
        "report"
    }

    fn routes(self: Arc<Self>) -> axum::Router {
        let all = axum::routing::any(move |request: Request| {
            self.clone().serve(request)
        });
        axum::Router::new()
            .route(BASE, all.clone())
            .route(&format!("{BASE}/"), all.clone())
            .route(&format!("{BASE}/{{*rest}}"), all)
    }

    fn jobs(self: Arc<Self>) -> Vec<sts_cluster::schedule::JobSpec> {
        let mut all = jobs::every(&self);
        all.push(self.passkeys.job());
        all
    }

    fn opened(&self, services: &Opened) {
        self.reporter.offer();
        self.passkeys.scheduled_by(services.scheduler.clone());
    }

    fn administers(&self, name: &str) -> bool {
        name == "passkey-report"
    }

    fn admin(&self, asked: &Asked<'_>) -> Option<Answered> {
        self.passkeys.admin(asked)
    }
}
