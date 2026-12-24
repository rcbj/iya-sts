// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! RISK ON THE MANAGEMENT API (`admin-ui/risk_admin.ts`): the datasets with
//! their versions and terms, what the realm's sign-ins were scored as, the
//! scoring measured, and the acts on a dataset.
//!
//! The realm shown is the one the request is in. A realm's own administrator
//! sees that realm's lists and people and nothing of the service's.
//!
//! **A LOAD IS NOBODY'S TURN**: a file arrives and a dataset is read for as
//! long as they take, so both are done with the registers' turn given up
//! ([`unit::waiting`]), on a task of their own that goes on where the client
//! goes away. The datasets are not the directory's: nothing here writes it.

use std::collections::HashMap;
use std::sync::{Arc, OnceLock};

use futures_util::StreamExt;
use serde_json::{json, Map, Value as Json};
use sts_authn::ports::People as _;
use sts_core::errors::{codes, ErrorCode};
use sts_core::{realm, unit};
use sts_mgmt_api::families::{Asked, Received, Receiving, Upload};
use sts_mgmt_api::gate::DEFAULT_REALM;
use sts_mgmt_api::paging::{Options, Paging};
use sts_mgmt_api::setup::Answered;
use sts_risk::catalogue::{dataset, DATASETS};
use sts_risk::engine::report::ViewAsk;
use sts_risk::import::{Content, Import};
use sts_risk::refusal::Refusal;
use sts_risk::terms::Accepting;
use sts_risk::upload::Sent;

use crate::admin_families::finish;
use crate::family::{Family, Shared};
use crate::risk::Risk;
use geo_map::Outlines;

mod geo_map;
mod geolocation;
#[cfg(test)]
mod geolocation_tests;

const PAGE: &str = "/admin/risk";
const VIA: &str = "the management API at /admin-api/risk";
const VIA_UPLOAD: &str = "the management API at /admin-api/risk/upload";
/// The management API authenticates a client; its own audit row names it.
const CLIENT: &str = "a management API client";
const NAMED: [&str; 7] = [
    "import",
    "activate",
    "rollback",
    "delete",
    "reload",
    "accept-terms",
    "upload",
];
const DAY_MS: i64 = 86_400_000;
const FAILURE_WINDOW_MS: i64 = 7 * DAY_MS;
const FAILURES: Options<'_> = Options {
    name: "failures",
    noun: "failures",
    default_per: Some(50),
    max_per: None,
};
const ASSESSMENTS: Options<'_> = Options {
    name: "assessments",
    noun: "assessments",
    default_per: None,
    max_per: None,
};
const SUBJECTS: Options<'_> = Options {
    name: "subjects",
    noun: "people",
    default_per: Some(25),
    max_per: None,
};
const WINDOWS: [(&str, i64); 4] = [
    ("1h", 3_600_000),
    ("24h", DAY_MS),
    ("7d", 7 * DAY_MS),
    ("30d", 30 * DAY_MS),
];

/// The family.
pub struct RiskAdmin {
    shared: Arc<Shared>,
    /// The country outlines, once they are read.
    // realm: Natural Earth's, the same for every realm.
    outlines: OnceLock<Outlines>,
}

fn ok(body: Json) -> Answered {
    Answered {
        status: 200,
        body,
        code: None,
    }
}

fn refused(status: u16, code: ErrorCode, why: &str) -> Answered {
    Answered {
        status,
        body: json!({ "ok": false, "errors": [why] }),
        code: Some(code),
    }
}

fn no(why: String) -> Answered {
    refused(400, codes::STS_RISK_0011, &why)
}

// What a dataset's own rules refused is the caller's; a store that did not
// answer is the service's.
fn handed_on(of: &Refusal) -> Answered {
    refused(if of.fault { 500 } else { 400 }, of.code, &of.why)
}

fn text(body: &Json, key: &str) -> String {
    match &body[key] {
        Json::Null | Json::Bool(false) => String::new(),
        Json::String(said) => said.trim().to_string(),
        other => other.to_string(),
    }
}

/// Whether whoever asks administers this realm only.
fn realm_only(asked: &Asked<'_>) -> bool {
    asked.caller.is_some_and(|c| c.realm != DEFAULT_REALM)
}

impl RiskAdmin {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn family(shared: Arc<Shared>) -> Arc<dyn Family> {
        Arc::new(RiskAdmin {
            shared,
            outlines: OnceLock::new(),
        })
    }

    fn risk(&self) -> &Arc<Risk> {
        &self.shared.deps.risk
    }

    // `nameSubjects()`: a row names its person by an identifier nobody can
    // read, so each gains the name, and where that name leads.
    fn name_subjects(&self, lists: [&mut Json; 3]) {
        let deps = &self.shared.deps;
        let prefix = deps.registry.current_prefix();
        let mut known: HashMap<String, String> = HashMap::new();
        for row in lists
            .into_iter()
            .filter_map(Json::as_array_mut)
            .flat_map(|rows| rows.iter_mut())
        {
            let sub = row["subject"].as_str().unwrap_or("").to_string();
            if sub.is_empty() {
                continue;
            }
            let name = known
                .entry(sub.clone())
                .or_insert_with(|| deps.people.name_for_subject(&sub));
            row["username"] = json!(name);
            if !name.is_empty() {
                let to = sts_authn::account_sets::encode_uri_component(name);
                row["userHref"] =
                    json!(format!("{prefix}/admin/users?user={to}"));
            }
        }
    }

    /// `riskView()`. A page past the end of a list is the last one, which
    /// is read once the total is known.
    async fn view(&self, asked: &Asked<'_>) -> Result<Json, Refusal> {
        let risk = self.risk();
        let (query, realm) = (asked.query, realm::current_id());
        let only = realm_only(asked);
        let said = |key: &str| {
            let given = query.get(key).and_then(Json::as_str);
            given.unwrap_or("").trim().to_string()
        };
        let mut registry = risk.datasets.registry(&realm).await?;
        let page = |total: i64, of: Options<'_>| {
            Paging::of(query, usize::try_from(total).unwrap_or(0), of)
        };
        let unbounded = i64::MAX / 2;

        let since = chrono::Utc::now().timestamp_millis() - FAILURE_WINDOW_MS;
        let first = page(unbounded, FAILURES);
        let list = |p: &Paging| risk.failures.list(since, p.per_page, p.offset);
        let (total, mut rows) = list(&first).await?;
        let failures = page(total, FAILURES);
        if failures.offset != first.offset {
            rows = list(&failures).await?.1;
        }
        let mut failed = Json::Array(rows);

        let ask = |a: &Paging, p: &Paging| ViewAsk {
            level: said("level"),
            subject: said("subject"),
            limit: a.per_page,
            offset: a.offset,
            subjects_limit: p.per_page,
            subjects_offset: p.offset,
        };
        let first =
            ask(&page(unbounded, ASSESSMENTS), &page(unbounded, SUBJECTS));
        let mut found = risk.engine.view(&first).await?;
        let count = |of: &Json| of.as_i64().unwrap_or(0);
        let assessments =
            page(count(&found["assessments"]["total"]), ASSESSMENTS);
        let subjects = page(count(&found["subjectsTotal"]), SUBJECTS);
        if (assessments.offset, subjects.offset)
            != (first.offset, first.subjects_offset)
        {
            found = risk.engine.view(&ask(&assessments, &subjects)).await?;
        }
        let mut assessed = found["assessments"].take();
        for row in assessed["rows"].as_array_mut().into_iter().flatten() {
            // What was decided is drawn; the code it was refused under is
            // the audit log's.
            if let Some(row) = row.as_object_mut() {
                row.shift_remove("errorCode");
            }
        }
        let mut people = found["subjects"].take();
        self.name_subjects([&mut assessed["rows"], &mut people, &mut failed]);

        let address = said("address");
        let lookup = match address.as_str() {
            "" => Json::Null,
            one => risk.datasets.lookup(one, &realm).await?.to_json(),
        };
        let authenticator = match said("authenticator").as_str() {
            "" => Json::Null,
            one => risk.datasets.describe_authenticator(one).await,
        };
        let service = |of: Json, none: Json| if only { none } else { of };
        let mut datasets = registry["datasets"].take();
        if only {
            if let Some(rows) = datasets.as_array_mut() {
                rows.retain(|d| {
                    d["perRealm"] == true && d["realm"] == realm.as_str()
                });
            }
        }
        let mut view = json!({
            "realm": realm, "realmOnly": only,
            "store": registry["store"].take(),
            "directory": service(registry["directory"].take(), json!("")),
            "datasets": datasets,
            "formats": registry["formats"].take(),
            "providers": service(registry["providers"].take(), json!([])),
            "acceptances": service(registry["acceptances"].take(), json!([])),
            "attributions": registry["attributions"].take(),
            "redistribution": registry["redistribution"].take(),
            "lookup": lookup, "authenticatorLookup": authenticator,
            "assessments": assessed,
            "assessmentsPaging": assessments.to_json(),
            "subjects": people, "subjectsPaging": subjects.to_json(),
            "signals": found["signals"].take(),
            "assessmentsInDatabase": found["inDatabase"].take(),
            "failures": {
                "store": risk.failures.describe(),
                "windowDays": FAILURE_WINDOW_MS / DAY_MS,
                "total": total, "offset": failures.offset,
                "limit": failures.per_page, "rows": failed },
            "failuresPaging": failures.to_json(),
        });
        // The `risk.` settings are the whole service's.
        if let Some(setup) = asked.setup.filter(|_| !only) {
            view["settings"] = setup.page_settings(PAGE);
        }
        Ok(view)
    }

    /// `metricsView()`.
    async fn metrics(&self, asked: &Asked<'_>) -> Result<Json, Refusal> {
        let given = asked.query.get("window").and_then(Json::as_str);
        let named = WINDOWS.iter().find(|(name, _)| Some(*name) == given);
        let (name, span) = named.copied().unwrap_or(WINDOWS[1]);
        let screened = self.shared.deps.breached.metrics();
        let measured = self.risk().engine.metrics(span, screened).await?;
        let names = WINDOWS.map(|(name, _)| name);
        let mut out = json!({
            "window": name, "windows": names, "realmOnly": realm_only(asked),
            "bands": sts_risk::engine::report::BANDS,
        });
        if let (Some(out), Json::Object(mut measured)) =
            (out.as_object_mut(), measured)
        {
            if realm_only(asked) {
                // This process's counts are every realm's.
                measured.shift_remove("process");
            }
            out.extend(measured);
        }
        Ok(out)
    }

    /// `riskAction()`.
    fn act(&self, asked: &Asked<'_>) -> Answered {
        let (action, body) = (asked.action, asked.body);
        if action == "upload" || !NAMED.contains(&action) {
            return no(format!(
                "Unknown action \"{action}\". The {} are: {}.",
                NAMED.len(),
                NAMED.join(", ")
            ));
        }
        if action == "accept-terms" {
            let provider = text(body, "provider");
            if provider.is_empty() {
                return no("Name the provider whose terms are accepted.".into());
            }
            return self.accept(provider);
        }
        let (id, realm) = (text(body, "dataset"), text(body, "realm"));
        if id.is_empty() {
            return no("Name the dataset.".into());
        }
        if action == "import" {
            return self.import(&id, &realm, body);
        }
        // Asked before the store is, and what was given is not said back.
        if dataset(&id).is_none() {
            let all: Vec<&str> = DATASETS.iter().map(|d| d.id).collect();
            return no(format!(
                "There is no dataset by that name. The {} are: {}.",
                all.len(),
                all.join(", ")
            ));
        }
        if !realm.is_empty() && self.shared.deps.registry.get(&realm).is_none()
        {
            return no("There is no realm by that name.".into());
        }
        let version = text(body, "version");
        if action != "rollback" && version.is_empty() {
            return no("Name the version.".into());
        }
        let datasets = self.risk().datasets.clone();
        let does = action.to_string();
        self.on_its_own(async move {
            let (all, by) = (datasets, CLIENT);
            if does == "reload" {
                let again = all.reload_version(&realm, &id, &version, by);
                return Ok(again.await?.to_json());
            }
            let removes = does == "delete";
            let moved = match does.as_str() {
                "activate" => {
                    all.activate_version(&realm, &id, &version, by).await?
                }
                "delete" => {
                    all.delete_version(&realm, &id, &version, by).await?
                }
                _ => all.rollback(&realm, &id, by).await?,
            };
            Ok(moved.to_json(removes))
        })
    }

    fn accept(&self, provider: String) -> Answered {
        let datasets = self.risk().datasets.clone();
        self.on_its_own(async move {
            let ask = Accepting {
                provider,
                by: CLIENT.into(),
                via: VIA.into(),
                ..Accepting::default()
            };
            let (row, message) = datasets.terms.accept(&ask).await?;
            Ok(json!({ "ok": true, "acceptance": row, "message": message }))
        })
    }

    fn import(&self, id: &str, realm: &str, body: &Json) -> Answered {
        let format = text(body, "format");
        let content = body["content"].as_str().unwrap_or("");
        if format.is_empty() || content.trim().is_empty() {
            return no(
                "An import needs a format and the file's content.".into()
            );
        }
        let on = |key: &str| matches!(text(body, key).as_str(), "true" | "on");
        let mut load =
            Import::new(id, &format, Content::Text(content.to_string()));
        load.realm = realm.to_string();
        load.version = text(body, "version");
        load.sha256 = text(body, "sha256");
        load.published_at = published(&text(body, "publishedAt"));
        load.provider = text(body, "provider");
        load.licence = text(body, "licence");
        load.attribution = body["attribution"].as_str().map(str::to_string);
        load.source = "upload".into();
        load.actor = CLIENT.into();
        load.activate =
            body["activate"] != false && text(body, "activate") != "false";
        load.accept_terms = on("acceptTerms");
        load.reload_deleted = true;
        let datasets = self.risk().datasets.clone();
        self.on_its_own(
            async move { Ok(datasets.import(load).await?.to_json()) },
        )
    }

    /// Runs an act to its end whoever goes away, with the turn given up.
    fn on_its_own(
        &self,
        work: impl std::future::Future<Output = Result<Json, Refusal>>
            + Send
            + 'static,
    ) -> Answered {
        let here = realm::current();
        let why = "an act on a dataset is the risk store's own, to its end";
        let task = unit::background(why, realm::run(here, Box::pin(work)));
        match finish(unit::waiting(task)) {
            Ok(Ok(body)) => ok(body),
            Ok(Err(why)) => handed_on(&why),
            Err(e) => {
                tracing::error!("risk: an act ended in the middle: {e}");
                refused(500, codes::STS_RISK_0011, "The action failed.")
            }
        }
    }

    fn read(
        &self,
        code: ErrorCode,
        work: impl std::future::Future<Output = Result<Json, Refusal>>,
    ) -> Answered {
        match finish(work) {
            Ok(body) => ok(body),
            Err(why) => refused(500, code, &why.why),
        }
    }

    /// `receiveUpload()`: the body is the file and the query is the form.
    async fn receive(shared: Arc<Shared>, upload: Upload) -> Received {
        let here = realm::current();
        let uploads = shared.deps.risk.uploads.clone();
        let why = "a file is kept and loaded whoever goes away";
        let task = unit::background(
            why,
            realm::run(here, async move {
                let id = realm::current_id();
                // The gate could not read the fields a realm administrator's
                // reach is asked of.
                let confined = upload
                    .caller
                    .as_ref()
                    .is_some_and(|c| c.realm != DEFAULT_REALM);
                let reach = move |fields: &Map<String, Json>| {
                    if !confined {
                        return None;
                    }
                    let fields = Json::Object(fields.clone());
                    sts_mgmt_api::admin_scope::refusal_for(
                        &id,
                        PAGE,
                        Some(&fields),
                        None,
                    )
                    .map(|refused| (refused.code, refused.detail))
                };
                let actor = upload
                    .caller
                    .as_ref()
                    .map(|c| c.name.clone())
                    .filter(|name| !name.is_empty());
                let query: Map<String, Json> =
                    upload.query.into_iter().collect();
                let sent = Sent {
                    content_type: &upload.content_type,
                    length: upload.length,
                    query: &query,
                    actor: actor.as_deref().unwrap_or(CLIENT),
                    source: VIA_UPLOAD,
                    reach: &reach,
                };
                let mut file = upload.file.into_data_stream();
                let answer = uploads.receive(sent, &mut file).await;
                (answer, file)
            }),
        );
        match unit::waiting(task).await {
            Ok((answer, file)) => {
                if answer.close {
                    linger(file);
                }
                let said = Answered {
                    status: answer.status,
                    body: answer.body,
                    code: answer.code,
                };
                Received {
                    answered: said,
                    close: answer.close,
                }
            }
            Err(e) => {
                tracing::error!("risk: an upload ended in the middle: {e}");
                let why = "The upload failed.";
                Received {
                    answered: refused(500, codes::STS_RISK_0037, why),
                    close: true,
                }
            }
        }
    }
}

/// `Date.parse(...) || 0`, of what a form sends.
fn published(said: &str) -> i64 {
    let at = sts_credentials::webauthn::metadata::date_parse(said);
    if at.is_finite() {
        at as i64
    } else {
        0
    }
}

/// A LINGERING CLOSE (`common/lingering_close.js`): a socket closed with
/// something unread in it is reset, and the reset takes the answer with it.
/// So what the client is still sending is read and thrown away until it
/// stops, for no longer than nginx would.
fn linger(mut file: axum::body::BodyDataStream) {
    use std::time::Duration;
    const IN_ALL: Duration = Duration::from_secs(30);
    const SILENT: Duration = Duration::from_secs(5);
    let rest = unit::background(
        "nobody waits for a closing connection",
        tokio::time::timeout(IN_ALL, async move {
            while let Ok(Some(Ok(_))) =
                tokio::time::timeout(SILENT, file.next()).await
            {}
        }),
    );
    drop(rest);
}

impl Family for RiskAdmin {
    fn name(&self) -> &'static str {
        "risk"
    }

    fn admin(&self, asked: &Asked<'_>) -> Option<Answered> {
        Some(match (asked.path, asked.action) {
            ("/admin-api/risk", _) => {
                self.read(codes::STS_RISK_0011, self.view(asked))
            }
            ("/admin-api/risk/metrics", _) => {
                self.read(codes::STS_RISK_0025, self.metrics(asked))
            }
            ("/admin-api/geolocation", _) => self.geolocation(asked),
            _ => self.act(asked),
        })
    }

    fn receive(&self, upload: Upload) -> Option<Receiving> {
        Some(Box::pin(RiskAdmin::receive(self.shared.clone(), upload)))
    }
}
