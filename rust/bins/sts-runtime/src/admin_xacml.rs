// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `/admin-api/xacml` (`xacml/xacml_admin.ts`, #444): the policy repository,
//! its editor, the decision tester and the monitor, over `sts-pap`. An act
//! is written into the console's copy of the directory, one request at a
//! time, and is told as done once it is committed, as every act of the
//! console is.
//! The remote enforcement points and their clusters are here too, over
//! [`crate::pep_ports`].

use std::sync::Arc;

use serde_json::{json, Map, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::mode::Mode;
use sts_core::realm::{self, RealmRegistry};
use sts_directory::{Directory, DirectoryModel, EntryExt};
use sts_mgmt_api::families::Asked as AdminAsked;
use sts_mgmt_api::paging::{Options, Paging};
use sts_mgmt_api::setup::{Answered, Setup};
use sts_pap::admin::{Applications, PolicyAdmin, CLUSTER_ACTIONS, PEP_ACTIONS};
use sts_pap::monitor::Facts;
use sts_pap::peps::acts::{Acted, PepAdmin};
use sts_pap::peps::clusters::owner_of;
use sts_pap::peps::proxy;
use sts_pap::peps::registry::PepRow;
use sts_pap::surface;
use sts_pap::views::PolicyViews;
use sts_pdp::ports::{Asked, Fault};
use sts_registers::applications::record::values_of;
use sts_registers::applications::ApplicationRegistry;
use sts_ssf::events::STS_PREFIX;
use sts_ssf::owner::{Receiver, ReceiverApp};

use super::views::text_of;
use super::{LiveDir, Registers};

use crate::family_gate::{no_realm, within, Engines};
use crate::pep_ports::{points_of, PepShared};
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
    points: Arc<PepAdmin>,
    dir: Arc<LiveDir>,
    registry: Arc<RealmRegistry>,
    mode: Arc<Mode>,
    watch: Arc<PolicyWatch>,
}

impl ConsoleXacml {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn new(
        shared: &Arc<PepShared>,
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
        let points = Arc::new(shared.over(registers, engines));
        let nudger = shared.nudger.clone();
        let clusters = Arc::downgrade(&points.clusters);
        watch.tell_points(Box::new(move |realm, what| {
            nudger.after(&clusters, realm, None, what);
        }));
        ConsoleXacml {
            points,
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
        let at = realm::current_id();
        if asked.operation_id == "reportPepDecisions" {
            return Some(self.reported(asked, &at, body));
        }
        match self.admin.act(&at, body) {
            Ok(None) => {
                let action = body["action"].as_str().unwrap_or("");
                if CLUSTER_ACTIONS.contains(&action) {
                    let acted = self.points.cluster_act(&at, action, body);
                    return Some(self.told(acted));
                }
                PEP_ACTIONS
                    .contains(&action)
                    .then(|| self.told(self.points.act(&at, action, body)))
            }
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

    // `/admin-api/xacml/pep-decisions`: the point is the token's subject,
    // and only where no token is asked for the one the body names.
    fn reported(
        &self,
        asked: &AdminAsked<'_>,
        at: &str,
        body: &Json,
    ) -> Answered {
        let name = match asked.caller {
            Some(caller) => caller.name.clone(),
            None if !self
                .mode
                .value_in_force("adminApi.authRequired")
                .as_bool() =>
            {
                sts_pdp::js::text(body.get("name"))
            }
            None => String::new(),
        };
        match self.points.report(at, &name, body) {
            Ok(Ok(body)) => Answered {
                status: 200,
                body,
                code: None,
            },
            Ok(Err(not)) => Answered {
                status: not.status,
                body: not.body,
                code: Some(not.code),
            },
            Err(fault) => self.failed("Those records were not taken", fault),
        }
    }

    fn told(&self, acted: Asked<Acted>) -> Answered {
        match acted {
            Ok(Ok(body)) => Answered {
                status: 200,
                body,
                code: None,
            },
            Ok(Err(rejected)) => {
                let why = rejected.refused.why;
                let mut body = Json::Object(*rejected.more);
                body["ok"] = json!(false);
                body["why"] = json!(why);
                body["errors"] = json!([why]);
                Answered {
                    status: 400,
                    body,
                    code: Some(rejected.refused.code),
                }
            }
            Err(fault) => self.failed("That action failed", fault),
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
            "getDirectoryPeps" => self.entries(asked, &at)?,
            "getXacmlPeps" => {
                let (pep, route) = shown(asked, "pep");
                self.points.peps(&at, &pep, &route)?
            }
            "getXacmlPepClusters" => {
                let (cluster, route) = shown(asked, "cluster");
                self.points.clusters_view(&at, &cluster, &route)?
            }
            _ => return Ok(None),
        }))
    }

    /// What an application's page says of the remote points: the routes of
    /// this realm that front it (`routesFronting()`), and the embedded ones
    /// bound to it (`boundTo()`).
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn of_application(&self, identifier: &str) -> Asked<Json> {
        let at = realm::current_id();
        let clusters = &self.points.clusters;
        let permits = clusters.permits(&at);
        let mut routes = Vec::new();
        for row in self.points.registry.all(&at)? {
            let row = clusters.effective(&at, row)?;
            if row.proxy.is_empty() {
                continue;
            }
            let owner = match &row.cluster {
                Some(cluster) => owner_of(cluster),
                None => row.name.clone(),
            };
            let document = Json::from(row.proxy.as_str());
            let Ok(read) = proxy::validate(&document, &owner, permits) else {
                continue;
            };
            for route in read["routes"].as_array().into_iter().flatten() {
                if !proxy::is_public(route)
                    && route["application"] == identifier
                {
                    routes.push(json!({
                        "pep": row.name, "route": route["id"],
                        "path": route["path"],
                        "mechanisms": route["mechanisms"],
                    }));
                }
            }
        }
        let bound = self.dir.with(|tree| {
            let r =
                LiveDir::realm_index(tree, &at).ok_or_else(|| no_realm(&at))?;
            let bound = points_of(tree, r, identifier).into_iter();
            Ok(bound.map(|(_, name)| name).collect::<Vec<_>>())
        })?;
        let excluded = self.not_told(&at, identifier, &bound)?;
        Ok(json!({ "pepRoutes": routes, "embeddedPeps": bound,
                   "pepEventsExcluded": excluded }))
    }

    // `pepEventsExcludedOf()`: those of them that hold policies and will not
    // hear over Shared Signals that one changed. The application's entry
    // leaves the event out, or the point says that its stream does.
    fn not_told(
        &self,
        at: &str,
        application: &str,
        bound: &[String],
    ) -> Asked<Vec<String>> {
        let registry = &self.points.registry;
        let fields = registry.registers().fields(at, application)?;
        let fields = fields.unwrap_or_default();
        let owner = Receiver {
            app: Some(ReceiverApp {
                allowed_events: values_of(fields.get("ssfAllowedEvents")),
                ..ReceiverApp::default()
            }),
            ..Receiver::default()
        };
        let event = format!("{STS_PREFIX}pep-policies-changed");
        let refused = owner.allowed().is_some_and(|all| !all.permits(&event));
        let mut out = Vec::new();
        for name in bound {
            let Some(row) = registry.read(at, name)? else {
                continue;
            };
            if row.kind == "embedded"
                && row.mode == "local"
                && (refused || row.policy_events == "excluded")
            {
                out.push(name.clone());
            }
        }
        Ok(out)
    }

    // `ldapPepsView()`: `ou=peps` as the directory has it, each point's last
    // word over its entry's.
    fn entries(&self, asked: &AdminAsked<'_>, at: &str) -> Asked<Json> {
        let rows = self.points.registry.all(at)?;
        let wanted = text_of(asked.query, "q").trim().to_string();
        let needle = wanted.to_lowercase();
        self.dir.with(|tree| {
            let r =
                LiveDir::realm_index(tree, at).ok_or_else(|| no_realm(at))?;
            let all: Vec<Json> = tree
                .in_container(r, "peps")
                .into_iter()
                .map(|entry| entry_shown(entry, &rows))
                .collect();
            let found: Vec<&Json> = all
                .iter()
                .filter(|row| needle.is_empty() || holds(row, &needle))
                .collect();
            let paging = Paging::of(
                asked.query,
                found.len(),
                Options {
                    noun: "peps",
                    ..Options::default()
                },
            );
            let shown: Vec<&Json> = paging.slice(&found);
            let enabled = |row: &&Json| {
                row["attributes"]["xacmlPepEnabled"][0] != "FALSE"
            };
            let base = &tree.realms()[r].base;
            Ok(json!({
                "baseDn": base, "container": format!("ou=peps,{base}"),
                "count": all.len(), "matched": found.len(),
                "shown": shown.len(),
                "max": self.points.registry.value(at, "xacml.maxPeps"),
                "filter": {
                    "q": if wanted.is_empty() { Json::Null }
                         else { json!(wanted) },
                },
                "page": paging.page, "pages": paging.pages,
                "perPage": paging.per_page,
                "firstRow": paging.first_row, "lastRow": paging.last_row,
                "sourceOfTruth": PEPS_ARE,
                "schema": DirectoryModel::schema_shown("xacmlPep"),
                "peps": shown,
                "paging": paging.to_json(),
                "enabledCount": all.iter().filter(enabled).count(),
            }))
        })
    }

    fn monitor(&self, at: &str) -> Asked<Json> {
        let is_on = |key: &str| self.views.is_on(at, key);
        let name = self
            .registry
            .get(at)
            .map(|one| one.name.clone())
            .unwrap_or_default();
        let remote = self.points.monitored(at)?;
        let mut body = self.watch.monitor.snapshot(
            at,
            &Facts {
                policies: self.views.policy_counts(at)?,
                remote: &remote,
                enabled: is_on("xacml.enabled"),
                remote_peps_enabled: is_on("xacml.remotePeps"),
                realm: json!({ "id": at, "name": name }),
            },
        );
        body["elsewhere"] = self.points.registry.elsewhere(at);
        Ok(body)
    }
}

const PEPS_ARE: &str =
    "Almost every attribute here is a RECORD this service wrote as a PEP \
     registered, pulled or reported. The two that are not are \
     xacmlPepEnabled, which an administrator sets and a reconnecting PEP \
     does not clear, and xacmlPepNotifyUrl, which is one of the three \
     addresses this service dials.";

// `entryObject()` with `withPepLiveness()`, its secrets withheld.
fn entry_shown(entry: &sts_directory::Entry, rows: &[PepRow]) -> Json {
    let mut out = super::views::directory_row_of(entry, true);
    let name = entry.first("cn").map(str::to_string);
    let name = name.unwrap_or_else(|| Directory::username_of_dn(&entry.dn));
    let mut say = |attribute: &str, value: String| {
        out["attributes"][attribute] = json!([value]);
    };
    say("entryDN", entry.dn.clone());
    let row = rows.iter().find(|r| r.name == name);
    if let Some(row) = row.filter(|row| !row.last_seen.is_empty()) {
        say("xacmlPepLastSeen", row.last_seen.clone());
        say("xacmlPepDecisions", row.decisions.to_string());
        say("xacmlPepAllowed", row.allowed.to_string());
        say("xacmlPepRefused", row.refused.to_string());
        say("xacmlPepUndischargeable", row.undischargeable.to_string());
        if !row.last_notify.is_empty() {
            say("xacmlPepLastNotify", row.last_notify.clone());
        }
        for (attribute, held) in [
            ("xacmlPepSignals", &row.signals),
            ("xacmlPepSettingsInUse", &row.settings_in_use),
            ("xacmlPepListenersInUse", &row.listeners_in_use),
        ] {
            if !held.is_null() {
                say(attribute, held.to_string());
            }
        }
    }
    let model = DirectoryModel::get();
    let operational: Vec<String> = sts_directory::directory::OPERATIONAL
        .iter()
        .map(|name| model.canonical_name(name))
        .collect();
    out["operational"] = json!(operational);
    out["name"] = json!(name);
    out["createdAt"] = json!(entry.created_at);
    out["modifiedAt"] = json!(entry.modified_at);
    out
}

// Whether a name, a DN or any value of an entry holds the text.
fn holds(row: &Json, needle: &str) -> bool {
    let has = |value: &Json| {
        let text = value.as_str().unwrap_or("");
        text.to_lowercase().contains(needle)
    };
    has(&row["name"])
        || has(&row["dn"])
        || row["attributes"].as_object().is_some_and(|all| {
            all.values()
                .filter_map(Json::as_array)
                .any(|values| values.iter().any(has))
        })
}

fn shown(asked: &AdminAsked<'_>, name: &str) -> (String, String) {
    (text_of(asked.query, name), text_of(asked.query, "route"))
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
