// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `/admin-api/xacml` (`xacml/xacml_admin.ts`, #444): the policy repository,
//! its editor, the decision tester and the monitor, over `sts-pap`. An act
//! is written into the console's copy of the directory, one request at a
//! time, and is told as done once it is committed, as every act of the
//! console is.
//!
//! **NOT HERE YET**: the remote enforcement points and their clusters. Their
//! acts are not routed, and the monitor and `elsewhere` say there are none.

use std::sync::Arc;

use serde_json::{json, Map, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::mode::Mode;
use sts_core::realm::{self, RealmRegistry};
use sts_mgmt_api::families::Asked as AdminAsked;
use sts_mgmt_api::setup::{Answered, Setup};
use sts_pap::admin::{Applications, PolicyAdmin};
use sts_pap::monitor::Facts;
use sts_pap::surface;
use sts_pap::views::PolicyViews;
use sts_pdp::ports::{Asked, Fault};
use sts_registers::applications::ApplicationRegistry;

use super::views::text_of;
use super::{LiveDir, Registers};
use crate::family_gate::{no_realm, within, Engines};
use crate::policy_watch::{self, PolicyWatch};

/// The applications as the register has them.
struct Registered {
    apps: Arc<ApplicationRegistry>,
    registry: Arc<RealmRegistry>,
}

impl Applications for Registered {
    fn fga_state_of(&self, realm: &str, application: &str) -> Asked<Json> {
        within(&self.registry, realm, || {
            self.apps.fga_state_of(application)
        })
        .ok_or_else(|| no_realm(realm))
    }
}

/// The policies' pages and their operations.
pub struct ConsoleXacml {
    views: PolicyViews,
    admin: PolicyAdmin,
    dir: Arc<LiveDir>,
    registry: Arc<RealmRegistry>,
    mode: Arc<Mode>,
    watch: Arc<PolicyWatch>,
}

impl ConsoleXacml {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn new(
        engines: &Engines,
        registers: &Registers,
        registry: &Arc<RealmRegistry>,
        mode: &Arc<Mode>,
        watch: &Arc<PolicyWatch>,
    ) -> ConsoleXacml {
        let applications = Arc::new(Registered {
            apps: registers.apps.clone(),
            registry: registry.clone(),
        });
        ConsoleXacml {
            views: PolicyViews::new(
                engines.engine.clone(),
                applications.clone(),
            ),
            admin: PolicyAdmin::new(
                engines.store.clone(),
                engines.journal.clone(),
                applications,
            ),
            dir: registers.dir.clone(),
            registry: registry.clone(),
            mode: mode.clone(),
            watch: watch.clone(),
        }
    }

    /// One operation; `None` for one that is not here.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn answer(
        &self,
        asked: &AdminAsked<'_>,
        setup: &Setup<'_>,
        body: &Json,
    ) -> Option<Answered> {
        if !asked.path.ends_with("/:action") && !asked.operation_id.is_empty() {
            let query: Map<String, Json> = asked
                .query
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            let query = Json::Object(query);
            if let Some(view) = self.view(asked, setup, &query).transpose() {
                return Some(match view {
                    Ok(body) => Answered {
                        status: 200,
                        body: with_endpoints(body, asked),
                        code: None,
                    },
                    Err(fault) => self.failed("That could not be read", fault),
                });
            }
        }
        match self.admin.act(&realm::current_id(), body) {
            Ok(None) => None,
            Ok(Some(Ok(what))) => Some(Answered {
                status: 200,
                body: json!({ "ok": true, "what": what }),
                code: None,
            }),
            Ok(Some(Err(refused))) => Some(Answered {
                status: 400,
                body: json!({ "ok": false, "why": refused.why,
                              "errors": [refused.why] }),
                code: Some(refused.code),
            }),
            Err(fault) => Some(self.failed("That action failed", fault)),
        }
    }

    // The directory or a register could not answer: nothing was decided and
    // nothing is said to have been done.
    fn failed(&self, what: &str, fault: Fault) -> Answered {
        let code = codes::STS_XACML_0072;
        tracing::error!("{}xacml: {what}: {fault}", tag(code));
        let said = if self.mode.hides_failure_detail() {
            "The request could not be completed.".to_string()
        } else {
            format!("{what}: {fault}")
        };
        Answered {
            status: 500,
            body: json!({ "ok": false, "errors": [said] }),
            code: Some(code),
        }
    }

    // `Ok(None)` for an operation that is an act.
    fn view(
        &self,
        asked: &AdminAsked<'_>,
        setup: &Setup<'_>,
        query: &Json,
    ) -> Asked<Option<Json>> {
        let at = realm::current_id();
        Ok(Some(match asked.operation_id {
            "getXacml" => {
                let block =
                    setup.page_settings_only("/admin/xacml", &["XACML"]);
                self.views.overview(&at, block)?
            }
            "getXacmlPolicies" => {
                // The numbers are told as they are recorded, and what has
                // none yet has one the next time.
                self.watch.soon(&at);
                let revision = policy_watch::recorded(&self.dir, &at)
                    .and_then(|held| held.revision)
                    .unwrap_or(0);
                self.views.policies(&at, revision, query)?
            }
            "getXacmlEditor" => {
                self.views.editor(&at, &text_of(asked.query, "policy"))?
            }
            "getXacmlDecision" => self.views.decide(&at, query)?,
            "getXacmlMonitor" => self.monitor(&at)?,
            _ => return Ok(None),
        }))
    }

    fn monitor(&self, at: &str) -> Asked<Json> {
        let is_on = |key: &str| self.views.is_on(at, key);
        let name = self
            .registry
            .get(at)
            .map(|one| one.name.clone())
            .unwrap_or_default();
        let mut body = self.watch.monitor.snapshot(
            at,
            &Facts {
                policies: self.views.policy_counts(at)?,
                remote: &[],
                enabled: is_on("xacml.enabled"),
                remote_peps_enabled: is_on("xacml.remotePeps"),
                realm: json!({ "id": at, "name": name }),
            },
        );
        body["elsewhere"] = json!([]);
        Ok(body)
    }
}

/// `protocolEndpoints`, on an answer that mirrors one Protocols page.
fn with_endpoints(mut body: Json, asked: &AdminAsked<'_>) -> Json {
    let rows = surface::table("endpoints")[asked.operation_id].as_array();
    if let (Some(rows), Some(body)) = (rows, body.as_object_mut()) {
        let rows: Vec<Json> = rows
            .iter()
            .map(|one| {
                let mut row = one.clone();
                let path = one["url"].as_str().unwrap_or("");
                row["url"] = json!(format!("{}{path}", asked.base));
                row
            })
            .collect();
        body.insert("protocolEndpoints".into(), json!(rows));
    }
    body
}
