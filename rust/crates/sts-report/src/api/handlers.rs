// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The operations of `/report-api` (`reportRoute()` and what it calls).
//!
//! **THE POLICY IS ASKED ABOUT EACH ROW** (#1030), now and by the directory
//! as it is. A list asks once for the rows of one owner that are shared with
//! the same groups, which is all the question holds: a list of a thousand
//! jobs of one definition is one question.

use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::{Arc, PoisonError};

use axum::body::{Body, Bytes};
use axum::response::Response;
use jsonschema::error::ValidationErrorKind;
use jsonschema::paths::LocationSegment;
use serde_json::{json, Map, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::realm;
use sts_core::transactions::declared;
use sts_crypto::raw_sig::Sha256Digester;
use tokio::runtime::Handle;

use super::{
    file, headed, model, operation_named, refuse, refused, send, Admitted,
    Arrived, Out, ReportApi, BASE, DOC, OPERATIONS,
};
use crate::artifacts::Artifact;
use crate::catalog::{flag, Catalog};
use crate::executor;
use crate::formats::{media_of, Meta};
use crate::jobs::{Given, Reports, Save, Submit};
use crate::properties::{
    LIST_PER, LIST_PER_MAX, SCHEDULES_PER, SCHEDULES_PER_MAX,
    SCHEDULE_JOBS_SHOWN, SIGNALS_PER_PAGE,
};
use crate::refusal::Refusal;
use crate::rights::{Caller, Object, Rights};
use crate::runs::{self, Control, Halt, Owner};
use crate::{js, openapi};

type Members = Map<String, Json>;

/// Somebody whose name is asked for: the subject, and the realm it is of
/// where that is another ('' where it is this one).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnerAsked {
    pub subject: String,
    pub realm: String,
}

impl OwnerAsked {
    fn of(row: &Json) -> OwnerAsked {
        OwnerAsked {
            subject: text(row, "owner").into(),
            realm: text(row, "ownerRealm").into(),
        }
    }
}

/// What an operation answers.
enum Reply {
    Said(Out),
    File(Response),
}

impl From<Out> for Reply {
    fn from(out: Out) -> Reply {
        Reply::Said(out)
    }
}

type Answer = Result<Reply, Out>;

fn text<'a>(row: &'a Json, name: &str) -> &'a str {
    row[name].as_str().unwrap_or("")
}

/// `reportPosted()`: the object a body is; `None` for one that is not.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn object(body: &[u8]) -> Option<Json> {
    let one: Json = serde_json::from_slice(body).ok()?;
    one.is_object().then_some(one)
}

/// A body that may be none.
fn posted(body: &[u8]) -> Result<Option<Json>, ()> {
    if body.is_empty() {
        return Ok(None);
    }
    object(body).map(Some).ok_or(())
}

/// A page of a list, as the query asks for it.
struct Page {
    at: i64,
    pages: i64,
    per: i64,
    total: i64,
}

impl Page {
    fn of(query: &Members, per: i64, total: usize) -> Page {
        let total = total as i64;
        let pages = (total + per - 1).div_euclid(per).max(1);
        let at = number(query, "page").unwrap_or(1.0) as i64;
        Page {
            at: at.clamp(1, pages),
            pages,
            per,
            total,
        }
    }

    fn slice<'a, T>(&self, rows: &'a [T]) -> &'a [T] {
        let from = ((self.at - 1) * self.per) as usize;
        let to = (from + self.per as usize).min(rows.len());
        rows.get(from..to).unwrap_or(&[])
    }

    fn on(&self, mut view: Json) -> Json {
        view["page"] = json!(self.at);
        view["pages"] = json!(self.pages);
        view["per"] = json!(self.per);
        view["total"] = json!(self.total);
        view
    }
}

/// `Number(q.name)`: `None` where it is not there, is nothing or is no
/// number.
fn number(query: &Members, name: &str) -> Option<f64> {
    let said = match query.get(name)? {
        Json::String(said) => said.trim().parse::<f64>().ok(),
        other => other.as_f64(),
    };
    said.filter(|n| n.is_finite() && *n != 0.0)
}

fn said(query: &Members, name: &str) -> String {
    query.get(name).map(js::text).unwrap_or_default()
}

fn list_per(query: &Members) -> i64 {
    let given = |name| !said(query, name).is_empty();
    let asked = number(query, if given("per") { "per" } else { "limit" });
    let asked = asked.filter(|n| *n > 0.0).unwrap_or(LIST_PER as f64);
    (asked as i64).clamp(1, LIST_PER_MAX)
}

fn no_definition() -> Out {
    let said = "No such definition.";
    refuse(404, codes::STS_REPORT_0019, "not_found", said)
}

fn no_job() -> Out {
    refuse(404, codes::STS_REPORT_0020, "job_not_found", "No such job.")
}

fn id_ok(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn detail(source: &Json, fields: &Json, job: &Json) -> Json {
    let fields = if fields.is_array() {
        fields.clone()
    } else {
        json!([])
    };
    json!({ "source": source, "fields": fields, "job": job })
}

/// What is wrong with a posted object: where, by the first two members of
/// the path, and whether it is a member's name.
struct Wrong {
    path: Vec<String>,
    is_name: bool,
}

fn wrongs(name: &str, value: &Json) -> Vec<Wrong> {
    let Some(held) = model(name) else {
        // The model could not be read, so nothing holds to it.
        let path = Vec::new();
        return vec![Wrong {
            path,
            is_name: false,
        }];
    };
    let mut out = Vec::new();
    for error in held.iter_errors(value) {
        let mut path: Vec<String> = error
            .instance_path()
            .iter()
            .map(|one| match one {
                LocationSegment::Property(name) => name.to_string(),
                LocationSegment::Index(at) => at.to_string(),
            })
            .collect();
        let mut is_name = false;
        match error.kind() {
            // Zod names a missing member by its own path.
            ValidationErrorKind::Required { property } => {
                path.push(js::text(property));
            }
            ValidationErrorKind::PropertyNames { .. } => is_name = true,
            _ => {}
        }
        out.push(Wrong { path, is_name });
    }
    out
}

fn a_name_of_a_parameter(one: &Wrong) -> bool {
    one.is_name && one.path.first().is_some_and(|at| at == "parameters")
}

/// `reportDefinitionProblem()`: a query document's own problems are the
/// query's to name, and a parameter's name is refused when it is saved.
fn definition_problem(wrong: &[Wrong]) -> Option<&'static str> {
    let ours: Vec<&Wrong> = wrong
        .iter()
        .filter(|one| {
            let inside = one.path.len() > 1 && one.path[0] == "document";
            !inside && !a_name_of_a_parameter(one)
        })
        .collect();
    let at = |name: &str| {
        ours.iter()
            .any(|one| one.path.first().is_some_and(|at| at == name))
    };
    if ours.iter().any(|one| one.path.is_empty()) {
        return Some(
            "A definition is a name, a query document, parameters, a \
             schedule, scheduleEnabled and notify, and nothing else.",
        );
    }
    let said = [
        ("name", "A definition needs a name."),
        ("document", "A definition needs a query document."),
        ("schedule", "The schedule is not a UTC cron expression."),
        ("parameters", "Parameters are names and values."),
    ];
    let first = said.into_iter().find(|(name, _)| at(name));
    first.map(|(_, said)| said).or_else(|| {
        let said = "scheduleEnabled and notify are true or false.";
        (!ours.is_empty()).then_some(said)
    })
}

/// `reportMergedParameters()`: what a definition stores, and over it what
/// its run gives.
fn merged(stored: &Json, given: Option<&Json>) -> Option<Members> {
    let mut bag = stored.as_object().cloned().unwrap_or_default();
    let given = given.and_then(Json::as_object);
    bag.extend(given.into_iter().flatten().map(|(k, v)| {
        let (k, v) = (k.clone(), v.clone());
        (k, v)
    }));
    (!bag.is_empty()).then_some(bag)
}

/// The rights of one caller over the rows of a list.
struct Seen<'a> {
    rights: &'a Rights,
    who: &'a Caller,
    asked: RefCell<HashMap<(String, Vec<String>), bool>>,
}

impl<'a> Seen<'a> {
    fn new(rights: &'a Rights, who: &'a Caller) -> Seen<'a> {
        Seen {
            rights,
            who,
            asked: RefCell::default(),
        }
    }

    fn may(&self, object: &Object, ask: impl FnOnce() -> bool) -> bool {
        let key = (object.owner.clone(), object.groups.clone());
        if let Some(known) = self.asked.borrow().get(&key) {
            return *known;
        }
        let may = ask();
        self.asked.borrow_mut().insert(key, may);
        may
    }

    fn definition(&self, row: &Json) -> bool {
        self.may(&Object::definition(row), || {
            self.rights.can_see(self.who, row)
        })
    }

    fn job(&self, row: &Json, definition: Option<&Json>) -> bool {
        self.may(&Object::job(row, definition), || {
            self.rights.can_see_job(self.who, row, definition)
        })
    }
}

/// `reportPublicSource()`.
fn public_source(source: &Json, usable: bool) -> Json {
    let list = |value: &Json| {
        if value.is_array() {
            value.clone()
        } else {
            json!([])
        }
    };
    let fields = source["fields"].as_array().into_iter().flatten();
    let fields: Vec<Json> = fields
        .map(|field| {
            let operators = if flag(field, "filter") {
                Catalog::operators_for(text(field, "type"))
            } else {
                Vec::new()
            };
            let mut out = json!({
                "id": field["id"], "type": field["type"],
                "meaning": text(field, "meaning"),
                "filter": field["filter"], "sort": field["sort"],
                "group": field["group"],
                "operators": operators,
                "indexed": list(&field["indexed"]),
            });
            for name in ["values", "indexedValues"] {
                if field[name].is_array() {
                    out[name] = field[name].clone();
                }
            }
            out
        })
        .collect();
    let paging = match text(source, "paging") {
        "" => "limit",
        some => some,
    };
    let presets = source["presets"].as_array().into_iter().flatten();
    let presets: Vec<Json> = presets
        .map(|one| {
            json!({ "id": one["id"], "name": one["name"],
                    "document": one["document"] })
        })
        .collect();
    json!({
        "id": source["id"], "bounded": source["bounded"],
        "retention": source["retention"], "paging": paging,
        "relationships": list(&source["relationships"]),
        "anchored": flag(source, "anchored"),
        "adminOnly": flag(source, "adminOnly"),
        "usable": usable,
        "fields": fields, "presets": presets,
    })
}

impl ReportApi {
    fn reports(&self) -> &Reports {
        &self.parts.reports
    }

    fn rights(&self) -> &Rights {
        &self.reports().parts().rights
    }

    /// The operation of a request that nothing refused.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn act(&self, arrived: &Arrived, admitted: Admitted) -> Response {
        let operation = operation_named(admitted.id);
        let reply = self
            .operation(arrived, &admitted)
            .unwrap_or_else(Reply::Said);
        match reply {
            Reply::Said(out) => send(operation, out, false),
            Reply::File(response) => response,
        }
    }

    fn operation(&self, arrived: &Arrived, asked: &Admitted) -> Answer {
        let who = &asked.admission.who;
        let (named, query) = (asked.named.as_str(), &asked.query);
        let body = arrived.body.as_slice();
        let ports = &self.parts.ports;
        let said = match asked.id {
            "getIndex" => self.index(),
            "getOpenApi" => openapi::document().clone(),
            "getCatalog" => {
                let all = Catalog::every().list().iter();
                let all: Vec<Json> =
                    all.map(|one| self.source_for(who, one)).collect();
                json!({ "sources": all })
            }
            "getCatalogSource" => {
                let one = Catalog::every().source(named).ok_or_else(|| {
                    let code = codes::STS_REPORT_0001;
                    refuse(404, code, "unknown_source", "No such source.")
                })?;
                json!({ "source": self.source_for(who, one) })
            }
            "getRealms" => self.realms(),
            "getGroups" => {
                let page = number(query, "page").unwrap_or(1.0);
                ports.group_search(&said(query, "q"), page as i64)
            }
            "getSignals" => self.signals(who, query),
            "getAnnouncements" => {
                let since = number(query, "since").unwrap_or(0.0);
                ports.announcements(since as i64)
            }
            "getMe" => {
                let photo = if who.application {
                    String::new()
                } else {
                    ports.photo(&who.username)
                };
                json!({ "photo": photo })
            }
            "getSchedules" => self.schedules(who, query)?,
            "runQuery" => return self.query(who, body, false),
            "queueJob" => return self.query(who, body, true),
            "getDefinitions" => self.definitions(who, query),
            "createDefinition" => self.save(who, body, None)?,
            "replaceDefinition" => self.save(who, body, Some(named))?,
            "getDefinition" => {
                let row = self
                    .definition_named(named)
                    .filter(|row| self.rights().can_see(who, row))
                    .ok_or_else(no_definition)?;
                json!({ "definition": self.definition_view(who, &row) })
            }
            "deleteDefinition" => {
                self.editable(who, named)?;
                self.reports()
                    .remove(named, &who.subject)
                    .map_err(|why| refused(&why))?;
                json!({ "deleted": named })
            }
            "shareDefinition" => self.share(who, body, named)?,
            "runDefinition" => return self.run(who, body, named),
            "getJobs" => self.jobs(who, query),
            "getJob" => {
                let (job, _) = self.job_seen(who, named)?;
                let full = self.rights().can_edit_job(who, &job);
                json!({ "job": Reports::job_view(&job, full) })
            }
            "cancelJob" => {
                self.job_seen(who, named)?;
                let stopped =
                    self.reports().cancel(named, &who.subject).map_err(
                        |why| self.not_retrieved(who, &Json::Null, &why),
                    )?;
                json!({ "job": Reports::job_view(&stopped, false) })
            }
            "getJobResult" => return self.result(who, named),
            // Neither says more than that its identifier was redeemed, and
            // one the model no longer marks redeems none and says so.
            id @ ("postReportTransactionsProbe"
            | "postReportTransactionsProbeNavigation") => {
                if declared(DOC, id).is_none() {
                    return Err(refuse(
                        503,
                        codes::STS_TXN_0014,
                        "transaction_unavailable",
                        "The transaction registry could not be reached.",
                    ));
                }
                json!({ "ok": true })
            }
            other => {
                tracing::error!("report-api: nothing answers {other}");
                return Err(refuse(
                    500,
                    codes::STS_REPORT_0024,
                    "unavailable",
                    "The report could not be completed.",
                ));
            }
        };
        Ok(Out::ok(said).into())
    }

    /// `reportServeIndex()`: the build where it may be shown (#2142).
    fn index(&self) -> Json {
        let shown = self.parts.mode.publishes_build_detail();
        let version = &self.parts.version;
        let when = |said: String| if shown { said } else { String::new() };
        let operations: Vec<Json> = OPERATIONS
            .iter()
            .map(|one| {
                json!({
                    "method": one.verb, "path": one.template,
                    "operationId": one.id,
                    "transaction": declared(DOC, one.id)
                        .map(|kind| json!({ "type": kind })),
                })
            })
            .collect();
        json!({
            "service": "report",
            "catalog": format!("{BASE}/catalog"),
            "realms": format!("{BASE}/realms"),
            "version": {
                "version": when(version.version.clone()),
                "stamped": version.stamped,
                "buildInfo": when(sts_mgmt_api::console::build_info(version)),
            },
            "operations": operations,
        })
    }

    fn source_for(&self, who: &Caller, source: &Json) -> Json {
        let id = text(source, "id");
        let may = self.rights().source_allowed(who, "run", None, id);
        public_source(source, may.is_ok())
    }

    /// `reportRealmsView()`: the realms, for the application's own switch.
    fn realms(&self) -> Json {
        let registry = &self.parts.registry;
        let current = realm::current();
        let all: Option<Vec<Json>> = registry.active().then(|| {
            let all = registry.list();
            all.iter()
                .map(|one| {
                    json!({ "id": one.id, "name": one.name,
                            "prefix": registry.prefix_of(one) })
                })
                .collect()
        });
        json!({
            "current": { "id": current.id, "name": current.name,
                         "prefix": registry.current_prefix() },
            "realms": all,
        })
    }

    /// `reportServeSignals()` (#1042): every signal for a report
    /// administrator, a person's own for them, and none for an application.
    fn signals(&self, who: &Caller, query: &Members) -> Json {
        let everyone = Rights::is_admin(who);
        let nobody = who.application;
        let about = if nobody {
            Some(("", ""))
        } else {
            Some((who.username.as_str(), who.subject.as_str()))
        };
        let view = self.parts.ports.signals(about.filter(|_| !everyone));
        let none = Vec::new();
        let rows = match &view["received"] {
            Json::Array(rows) if everyone || !nobody => rows,
            _ => &none,
        };
        let per = number(query, "per").unwrap_or(SIGNALS_PER_PAGE as f64);
        let per = if per >= 1.0 {
            (per as i64).min(100)
        } else {
            SIGNALS_PER_PAGE
        };
        let page = Page::of(query, per, rows.len());
        let shown: Vec<Json> =
            page.slice(rows).iter().map(signal_row).collect();
        let why = view["why"].as_array().cloned().unwrap_or_default();
        page.on(json!({
            "scope": if everyone { "realm" } else { "own" },
            "receiving": why.is_empty(),
            "why": why,
            "rows": shown,
        }))
    }

    fn definition_named(&self, id: &str) -> Option<Json> {
        id_ok(id).then(|| self.reports().definition(id)).flatten()
    }

    /// A definition the caller may change.
    fn editable(&self, who: &Caller, id: &str) -> Result<Json, Out> {
        self.definition_named(id)
            .filter(|row| self.rights().can_edit(who, row))
            .ok_or_else(no_definition)
    }

    /// `reportStoredHolds()`: a definition stored before the model had one
    /// of its bounds is answered without its document. Its owner can still
    /// replace or delete it.
    fn stored_holds(&self, row: &Json) -> bool {
        let holds = wrongs("QueryDocument", &row["document"]).is_empty()
            && (row["parameters"].is_null()
                || wrongs("ParameterBag", &row["parameters"]).is_empty());
        if !holds {
            let mut stale =
                self.stale.lock().unwrap_or_else(PoisonError::into_inner);
            if stale.insert(text(row, "id").to_string()) {
                tracing::warn!(
                    "{}report: a stored definition no longer holds to the \
                     model, and is answered without its document.",
                    tag(codes::STS_REPORT_0060)
                );
            }
        }
        holds
    }

    fn definition_view(&self, who: &Caller, row: &Json) -> Json {
        let names = self.parts.ports.owner_names(&[OwnerAsked::of(row)]);
        let name = names.first().map_or("", String::as_str);
        self.definition_as(who, row, name)
    }

    /// `reportDefinitionView()`.
    fn definition_as(&self, who: &Caller, row: &Json, name: &str) -> Json {
        let editable = self.rights().can_edit(who, row);
        let at = crate::jobs::now();
        let (last, next) = Reports::schedule_times(row, at);
        let mut view = json!({
            "id": row["id"], "name": row["name"], "owner": row["owner"],
            "ownerName": name,
            "schedule": text(row, "schedule"),
            "scheduleEnabled": row["scheduleEnabled"] == true,
            "nextRunAt": next, "lastSlotAt": last,
            "notify": row["notify"] == true,
            "editable": editable,
            "createdAt": js::iso_or_null(row["createdAt"].as_f64()),
            "modifiedAt": js::iso_or_null(row["modifiedAt"].as_f64()),
        });
        if editable {
            if self.stored_holds(row) {
                view["document"] = row["document"].clone();
                view["parameters"] = row["parameters"].clone();
            }
            for name in ["groups", "failures"] {
                view[name] = json!(row[name].as_array());
                if view[name].is_null() {
                    view[name] = json!([]);
                }
            }
        }
        view
    }

    /// The definitions the caller may see, by name, that `wanted` picks.
    fn definitions_seen(
        &self,
        who: &Caller,
        wanted: impl Fn(&Json) -> bool,
    ) -> Vec<Json> {
        let mut rows = self.reports().definitions(wanted);
        let seen = Seen::new(self.rights(), who);
        rows.retain(|row| seen.definition(row));
        rows.sort_by(|a, b| {
            let name = |row| text(row, "name").to_string();
            sts_registers::js::locale_compare(&name(a), &name(b))
                .then_with(|| text(a, "id").cmp(text(b, "id")))
        });
        rows
    }

    /// `reportDefinitionsView()`.
    fn definitions(&self, who: &Caller, query: &Members) -> Json {
        let rows = self.definitions_seen(who, |_| true);
        let page = Page::of(query, list_per(query), rows.len());
        let rows = page.slice(&rows);
        let owners: Vec<_> = rows.iter().map(OwnerAsked::of).collect();
        let names = self.parts.ports.owner_names(&owners);
        let shown: Vec<Json> = rows
            .iter()
            .zip(&names)
            .map(|(row, name)| self.definition_as(who, row, name))
            .collect();
        page.on(json!({ "definitions": shown }))
    }

    /// `reportSchedulesView()` (#992).
    fn schedules(&self, who: &Caller, query: &Members) -> Result<Json, Out> {
        let asked = said(query, "owner");
        let asked = asked.trim();
        let owner = if asked.is_empty()
            || asked.to_lowercase().starts_with("urn:uuid:")
        {
            asked.to_string()
        } else {
            match self.parts.ports.subject_for_name(asked) {
                none if none.is_empty() => asked.to_string(),
                subject => subject,
            }
        };
        let admin = Rights::is_admin(who);
        // Refused, and not narrowed to the caller's own: the answer never
        // means something other than what was asked.
        if !owner.is_empty() && !admin && owner != who.subject {
            return Err(refuse(
                403,
                codes::STS_REPORT_0038,
                "forbidden",
                "Only a realm administrator may list another account's \
                 schedules.",
            ));
        }
        let rows = self.definitions_seen(who, |row| {
            !text(row, "schedule").is_empty()
                && (owner.is_empty() || text(row, "owner") == owner)
        });
        let per = number(query, "per").unwrap_or(SCHEDULES_PER as f64);
        let per = (per as i64).clamp(1, SCHEDULES_PER_MAX);
        let page = Page::of(query, per, rows.len());
        let rows = page.slice(&rows);
        let owners: Vec<_> = rows.iter().map(OwnerAsked::of).collect();
        let names = self.parts.ports.owner_names(&owners);
        let ids: Vec<&str> = rows.iter().map(|row| text(row, "id")).collect();
        let mut jobs = self.reports().jobs(|job| {
            job["queuedBecause"] == "schedule"
                && ids.contains(&text(job, "definitionId"))
        });
        jobs.sort_by_key(|job| {
            std::cmp::Reverse(job["submittedAt"].as_i64().unwrap_or(0))
        });
        let shown: Vec<Json> = rows
            .iter()
            .zip(&names)
            .map(|(row, name)| schedule_row(row, name, &jobs))
            .collect();
        Ok(page.on(json!({
            "scope": if admin { "realm" } else { "mine" },
            "owner": (!owner.is_empty()).then_some(owner),
            "schedules": shown,
        })))
    }

    /// `reportCreateDefinition()`.
    fn save(
        &self,
        who: &Caller,
        body: &[u8],
        id: Option<&str>,
    ) -> Result<Json, Out> {
        let no = |said: &str| {
            Err(refuse(400, codes::STS_REPORT_0030, "invalid_query", said))
        };
        let Some(given) = object(body) else {
            return no("A definition is a JSON object.");
        };
        let wrong = wrongs("DefinitionWrite", &given);
        if let Some(problem) = definition_problem(&wrong) {
            return no(problem);
        }
        let existing = id.map(|id| self.editable(who, id)).transpose()?;
        // THE SOURCE (#2126): a definition saved before the rule may be
        // given another source by its owner, and not be saved as it is.
        let object = existing.as_ref().map_or_else(
            || Object {
                kind: "definition",
                owner: who.subject.clone(),
                groups: Vec::new(),
            },
            Object::definition,
        );
        let source = text(&given["document"], "source");
        self.rights()
            .source_allowed(who, "write", Some(&object), source)
            .map_err(|why| refused(&why))?;
        let bag = given["parameters"].as_object();
        let parameters = if wrong.iter().any(a_name_of_a_parameter) {
            Given::Unusable(bag)
        } else {
            match (given.get("parameters"), bag) {
                (_, Some(bag)) => Given::Values(bag),
                (Some(_), None) => Given::Cleared,
                (None, None) => Given::Kept,
            }
        };
        let saved = self.reports().save(&Save {
            id,
            name: text(&given, "name"),
            owner: &who.subject,
            application: who.application,
            owner_realm: &who.realm,
            document: &given["document"],
            parameters,
            schedule: text(&given, "schedule"),
            schedule_enabled: given["scheduleEnabled"] == true,
            notify: given["notify"] == true,
        });
        let saved = saved.map_err(|why| refused(&why))?;
        Ok(json!({ "definition": self.definition_view(who, &saved) }))
    }

    /// `reportSharePosted()`.
    fn share(&self, who: &Caller, body: &[u8], id: &str) -> Result<Json, Out> {
        self.editable(who, id)?;
        let no = |said: &str| {
            Err(refuse(400, codes::STS_REPORT_0031, "invalid_query", said))
        };
        let given = object(body);
        let wrong = given.as_ref().map(|one| wrongs("ShareWrite", one));
        let unnamed = wrong
            .as_ref()
            .is_none_or(|all| all.iter().any(|one| one.path.len() < 2));
        let (Some(given), false) = (given, unnamed) else {
            return no("Name the groups to share this definition with.");
        };
        if wrong.is_some_and(|all| !all.is_empty()) {
            return no("A share names a group this realm does not have.");
        }
        let groups = given["groups"].as_array().into_iter().flatten();
        let groups: Vec<String> = groups.map(js::text).collect();
        let shared = self
            .reports()
            .share(id, &groups, &who.subject)
            .map_err(|why| refused(&why))?;
        Ok(json!({ "definition": self.definition_view(who, &shared) }))
    }

    /// `reportRunSaved()`.
    fn run(&self, who: &Caller, body: &[u8], id: &str) -> Answer {
        // `run`, the act a share grants beside reading (#1030).
        let row = self
            .definition_named(id)
            .filter(|row| self.rights().can_run(who, row))
            .ok_or_else(no_definition)?;
        let no =
            |said| refuse(400, codes::STS_REPORT_0004, "invalid_query", said);
        let given = posted(body)
            .map_err(|()| no("The query body is not a JSON object."))?;
        if let Some(given) = &given {
            if !wrongs("ParameterBag", given).is_empty() {
                return Err(no("Parameters are names and values."));
            }
        }
        let parameters = merged(&row["parameters"], given.as_ref());
        self.accept(who, &row["document"], parameters, Some(&row), true, "run")
    }

    /// An ad hoc body IS the query document: there is no wrapper, and so no
    /// parameter outside a definition's run.
    fn query(&self, who: &Caller, body: &[u8], as_job: bool) -> Answer {
        let no = |said| {
            self.not_accepted(who, None, codes::STS_REPORT_0004);
            refuse(400, codes::STS_REPORT_0004, "invalid_query", said)
        };
        let given = posted(body)
            .map_err(|()| no("The query body is not a JSON object."))?
            .ok_or_else(|| no("The query body does not name a source."))?;
        self.accept(who, &given, None, None, as_job, "")
    }

    fn not_accepted(
        &self,
        who: &Caller,
        plan: Option<&crate::query::Plan>,
        code: sts_core::errors::ErrorCode,
    ) {
        let (source, fields) = plan.map_or((Json::Null, json!([])), |plan| {
            (json!(plan.source), json!(plan.fields))
        });
        self.reports().record(json!({
            "action": "report.query", "outcome": "refused",
            "errorCode": code.as_str(), "actor": who.username,
            "summary": "report query refused",
            "detail": detail(&source, &fields, &Json::Null),
        }));
    }

    /// `reportAcceptQuery()`.
    fn accept(
        &self,
        who: &Caller,
        document: &Json,
        parameters: Option<Members>,
        definition: Option<&Json>,
        as_job: bool,
        because: &str,
    ) -> Answer {
        let mut document = document.clone();
        if as_job {
            document["mode"] = json!("async");
        }
        let reports = self.reports();
        let plan = reports.validate(&document, parameters.as_ref()).map_err(
            |why| {
                self.not_accepted(who, None, why.code);
                refused(&why)
            },
        )?;
        let no = |why: &Refusal| {
            self.not_accepted(who, Some(&plan), why.code);
            refused(why)
        };
        // THE SOURCE (#2126): a definition's question is its row's, an ad
        // hoc one the caller's own.
        let object = definition.map(Object::definition);
        self.rights()
            .source_allowed(who, "run", object.as_ref(), &plan.source)
            .map_err(|why| no(&why))?;
        let accepted = |job: &Json| {
            reports.audit(
                "report.query",
                &who.username,
                "report query accepted",
                detail(&json!(plan.source), &json!(plan.fields), job),
            );
        };
        if plan.sync && !as_job {
            return match self.answered_now(&plan) {
                Ok(made) => {
                    accepted(&Json::Null);
                    Ok(Reply::File(file(media_of(&plan.format), made)))
                }
                // `auto` means a job when it cannot be answered now (#985):
                // the same document is taken again, under a job's caps.
                Err(why) if why.unbounded && plan.mode == "auto" => {
                    tracing::info!(
                        "{}report: an auto-mode query would read every \
                         person synchronously; queued as a job instead.",
                        tag(why.code)
                    );
                    self.accept(
                        who,
                        &document,
                        parameters,
                        definition,
                        true,
                        "every-person",
                    )
                }
                Err(why) => Err(no(&why)),
            };
        }
        let source = Catalog::every().source(&plan.source);
        let unbounded =
            source.is_some_and(|one| one["bounded"] == json!(false));
        let because = match because {
            "" if plan.mode == "async" => "asked",
            "" if unbounded => "source",
            "" => "limit",
            said => said,
        };
        let job = reports.submit(&Submit {
            owner: &who.subject,
            owner_kind: crate::jobs::kind(who.application),
            owner_realm: &who.realm,
            document: &document,
            parameters: parameters.as_ref(),
            definition: definition
                .map(|row| (text(row, "id"), text(row, "name"))),
            notify: false,
            because,
            plan: &plan,
        });
        let job = job.map_err(|why| no(&why))?;
        accepted(&job["id"]);
        Ok(Out {
            status: 202,
            ..Out::ok(json!({ "job": Reports::job_view(&job, false) }))
        }
        .into())
    }

    /// A query answered in its own request. It is read as nobody, so a
    /// source that is read as the report's owner refuses it.
    fn answered_now(
        &self,
        plan: &crate::query::Plan,
    ) -> Result<Vec<u8>, Refusal> {
        let parts = self.reports().parts();
        let limits = &parts.limits;
        let control = Control::new(plan, limits, Owner::default(), &|| None);
        let read =
            runs::read(plan, &parts.catalog, parts.ports.as_ref(), &control);
        let rows = read.map_err(|why| match why {
            Halt::Refused(why) => why,
            Halt::Cancelled | Halt::Lost => Refusal::new(
                codes::STS_REPORT_0024,
                "unavailable",
                "The report could not be read.",
            ),
        })?;
        let meta = Meta {
            realm: realm::current_id(),
            when: js::iso(crate::jobs::now()).unwrap_or_default(),
        };
        executor::finish(plan, &rows, limits, meta)
    }

    /// `reportJobsView()`: the caller's jobs and those of the definitions
    /// shared with them, the newest first.
    fn jobs(&self, who: &Caller, query: &Members) -> Json {
        let reports = self.reports();
        let seen = Seen::new(self.rights(), who);
        // Only what the question and the order are about is held of each.
        let mut rows = reports.listed();
        let mut definitions: HashMap<String, Option<Json>> = HashMap::new();
        rows.retain(|row| {
            let id = text(row, "definitionId");
            let definition = if id.is_empty() {
                None
            } else {
                definitions
                    .entry(id.to_string())
                    .or_insert_with(|| reports.definition(id))
                    .as_ref()
            };
            seen.job(row, definition)
        });
        rows.sort_by(|a, b| {
            let at = |row: &Json| row["submittedAt"].as_i64().unwrap_or(0);
            at(b)
                .cmp(&at(a))
                .then_with(|| text(a, "id").cmp(text(b, "id")))
        });
        let views = |slice: &[Json]| -> Vec<Json> {
            slice
                .iter()
                .filter_map(|row| reports.job(text(row, "id")))
                .map(|job| Reports::job_view(&job, false))
                .collect()
        };
        let last = |slice: &[Json]| slice.last().map(|row| row["id"].clone());
        let after = said(query, "after");
        if !after.is_empty() {
            // THE CURSOR, kept for a caller that pages by id.
            let start = rows
                .iter()
                .position(|row| text(row, "id") == after)
                .map_or(0, |at| at + 1);
            let limit = number(query, "limit").filter(|n| *n >= 1.0);
            let limit = limit.map_or(LIST_PER, |n| (n as i64).min(200));
            let end = (start + limit as usize).min(rows.len());
            let slice = &rows[start..end];
            let next = last(slice).filter(|_| end < rows.len());
            return json!({ "jobs": views(slice), "next": next,
                           "total": rows.len() });
        }
        let page = Page::of(query, list_per(query), rows.len());
        let slice = page.slice(&rows);
        let next = last(slice).filter(|_| page.at < page.pages);
        page.on(json!({ "jobs": views(slice), "next": next }))
    }

    /// A job the caller may see, and the definition it ran.
    fn job_seen(
        &self,
        who: &Caller,
        id: &str,
    ) -> Result<(Json, Option<Json>), Out> {
        let job = id_ok(id).then(|| self.reports().job(id)).flatten();
        let ran = job.as_ref().map_or("", |job| text(job, "definitionId"));
        let definition = (!ran.is_empty())
            .then(|| self.reports().definition(ran))
            .flatten();
        let seen = job.as_ref().is_some_and(|job| {
            self.rights().can_see_job(who, job, definition.as_ref())
        });
        match job {
            Some(job) if seen => Ok((job, definition)),
            job => {
                let job = job.unwrap_or(Json::Null);
                self.retrieved(who, &job, Some(codes::STS_REPORT_0020));
                Err(no_job())
            }
        }
    }

    // `reportRetrieveOk()` and `reportRetrieveRefused()`.
    fn retrieved(
        &self,
        who: &Caller,
        job: &Json,
        no: Option<sts_core::errors::ErrorCode>,
    ) {
        let mut row = json!({
            "action": "report.job.retrieve", "actor": who.username,
            "summary": "report result retrieved",
            "detail": detail(&job["source"], &job["fields"], &job["id"]),
        });
        if let Some(code) = no {
            row["outcome"] = json!("refused");
            row["errorCode"] = json!(code.as_str());
            row["summary"] = json!("report result refused");
        }
        self.reports().record(row);
    }

    fn not_retrieved(&self, who: &Caller, job: &Json, why: &Refusal) -> Out {
        self.retrieved(who, job, Some(why.code));
        refused(why)
    }

    /// `reportServeResult()`.
    fn result(&self, who: &Caller, id: &str) -> Answer {
        let (job, definition) = self.job_seen(who, id)?;
        let no = |code, error: &str, said: &str| {
            self.not_retrieved(who, &job, &Refusal::new(code, error, said))
        };
        if job["status"] == "expired" {
            let said = "That result has expired.";
            return Err(no(codes::STS_REPORT_0022, "result_expired", said));
        }
        // THE SOURCE (#2126): a result read from an administrators' source
        // is REPORT_ADMIN's to download, whoever ran it.
        let object = Object::job(&job, definition.as_ref());
        let source = text(&job, "source");
        self.rights()
            .source_allowed(who, "read", Some(&object), source)
            .map_err(|why| self.not_retrieved(who, &job, &why))?;
        if job["status"] != "completed" {
            let said = "That result is not ready.";
            return Err(no(codes::STS_REPORT_0021, "job_not_ready", said));
        }
        let missing = || {
            let said = "That result is no longer available.";
            no(codes::STS_REPORT_0029, "result_expired", said)
        };
        let reports = &self.parts.reports;
        let artifacts = &reports.parts().artifacts;
        let rt = Handle::current();
        let here = realm::current_id();
        let artifact = rt
            .block_on(artifacts.open(&here, id))
            .map_err(|why| {
                tracing::error!(
                    "{}report: the result of {id} was not read: {why}",
                    tag(codes::STS_REPORT_0051)
                );
                missing()
            })?
            .filter(|one| job["sha256"] == json!(one.sha256))
            .ok_or_else(missing)?;
        // The first piece is read before a header goes out, so a result
        // that is gone is still refused.
        let first = rt
            .block_on(artifacts.piece(&artifact, 0))
            .map_err(|_| missing())?;
        self.retrieved(who, &job, None);
        let format = text(&job, "format");
        let media = match text(&job, "mediaType") {
            "" => media_of(format),
            said => said,
        };
        let extent = match format {
            "csv" | "pdf" => format,
            _ => "json",
        };
        let size = artifact.size.to_string();
        let body = pieces(reports.clone(), id.to_string(), artifact, first);
        let mut response = file(media, Vec::new());
        *response.body_mut() = body;
        headed(&mut response, "content-length", &size);
        headed(
            &mut response,
            "content-disposition",
            &format!("attachment; filename=\"report.{extent}\""),
        );
        Ok(Reply::File(response))
    }
}

/// `reportStreamPieces()` (#1045): a stored result, a piece at a time.
///
/// **THE LAST PIECE GOES OUT ONLY ONCE THE WHOLE IS WHAT WAS STORED.** A
/// piece that is missing, will not open, or makes another digest cuts the
/// connection short of the length it was given, so the client has a broken
/// transfer and never a short or changed file that looks whole.
fn pieces(
    reports: Arc<Reports>,
    id: String,
    artifact: Artifact,
    first: Vec<u8>,
) -> Body {
    struct Left {
        reports: Arc<Reports>,
        id: String,
        artifact: Artifact,
        ready: Option<Vec<u8>>,
        at: i32,
        sent: u64,
        digest: Option<Sha256Digester>,
    }
    async fn next(left: &mut Left) -> Result<Option<Vec<u8>>, String> {
        let Some(piece) = left.ready.take() else {
            return Ok(None);
        };
        left.sent += piece.len() as u64;
        let digest = left.digest.as_mut().ok_or("no digest")?;
        digest.update(&piece).map_err(|e| e.to_string())?;
        left.at += 1;
        if left.at < left.artifact.count {
            let artifacts = &left.reports.parts().artifacts;
            let more = artifacts.piece(&left.artifact, left.at).await;
            left.ready = Some(more.map_err(|why| why.description)?);
            return Ok(Some(piece));
        }
        let made = left.digest.take().ok_or("no digest")?;
        let made = made.hex().map_err(|e| e.to_string())?;
        if made != left.artifact.sha256 || left.sent != left.artifact.size {
            return Err("it is not what was stored".to_string());
        }
        Ok(Some(piece))
    }
    let left = Left {
        reports,
        id,
        artifact,
        ready: Some(first),
        at: 0,
        sent: 0,
        digest: Sha256Digester::new().ok(),
    };
    let all = futures_util::stream::try_unfold(left, |mut left| async move {
        match next(&mut left).await {
            Ok(Some(piece)) => Ok(Some((Bytes::from(piece), left))),
            Ok(None) => Ok(None),
            Err(why) => {
                tracing::error!(
                    "{}report: report {} failed part-way through its \
                     download, and the response was cut rather than \
                     completed: {why}",
                    tag(codes::STS_REPORT_0051),
                    left.id
                );
                Err(std::io::Error::other(why))
            }
        }
    });
    Body::from_stream(all)
}

fn signal_row(row: &Json) -> Json {
    let reactions = row["reactions"].as_array().into_iter().flatten();
    let reactions: Vec<Json> = reactions
        .map(|one| {
            json!({
                "failed": one["failed"] == true,
                "skipped": text(one, "skipped"),
                "observed": one["observed"] == true,
                "ended": one["ended"].as_i64().unwrap_or(0),
                "revoked": one["revoked"].as_i64().unwrap_or(0),
            })
        })
        .collect();
    json!({
        "at": row["at"], "name": row["name"],
        "vocabulary": row["vocabulary"],
        "type": row["types"][0].as_str().unwrap_or(""),
        "subject": row["subject"], "verified": row["verified"] == true,
        "reactions": reactions,
    })
}

/// A schedule, with the latest of its jobs; `jobs` is the newest first.
fn schedule_row(row: &Json, name: &str, jobs: &[Json]) -> Json {
    let (last, next) = Reports::schedule_times(row, crate::jobs::now());
    let failures = row["failures"].as_array().into_iter().flatten().rev();
    let notes: Vec<Json> = failures
        .take(3)
        .map(|note| {
            json!({ "at": js::iso_or_null(note["at"].as_f64()),
                    "description": text(note, "description") })
        })
        .collect();
    let own: Vec<&Json> = jobs
        .iter()
        .filter(|job| job["definitionId"] == row["id"])
        .collect();
    let shown = own.iter().take(SCHEDULE_JOBS_SHOWN);
    json!({
        "definition": {
            "id": row["id"], "name": row["name"], "owner": row["owner"],
            "ownerName": name, "schedule": row["schedule"],
            "scheduleEnabled": row["scheduleEnabled"] == true,
            "notify": row["notify"] == true,
            "nextRunAt": next, "lastSlotAt": last,
            "failures": notes,
        },
        "jobs": shown.map(|job| Reports::job_view(job, false))
            .collect::<Vec<_>>(),
        "jobCount": own.len(),
    })
}
