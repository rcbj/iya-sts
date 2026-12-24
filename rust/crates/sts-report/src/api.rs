// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `/report-api` (`report/report_api.ts`): the reports application's only
//! door, and a program's.
//!
//! A request is taken in three steps, as `/account-api`'s are.
//! [`ReportApi::admit`] and [`ReportApi::act`] may wait, and are for the
//! blocking pool; [`ReportApi::transactions`] asks the registry between them
//! on the request's own task, whose layer settles what was redeemed.
//!
//! In Node's order: a path the API does not have; the token
//! ([`gate`], and in it the access policy for the API itself); what the
//! query and the headers name (0056, 0057, 0058); the budget of the
//! expensive acts (0062); the transaction; the operation, which asks the
//! policy again about each definition, job and source it reaches
//! ([`handlers`]).
//!
//! Every JSON answer is held to the document (#1353); one that does not
//! match is a 500. A result is a file, and is sent as it was stored.

mod gate;
mod handlers;

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};

use axum::body::Body;
use axum::http::request::Parts;
use axum::http::{HeaderValue, Method, StatusCode};
use axum::response::Response;
use serde_json::{json, Map, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::mode::Mode;
use sts_core::realm::RealmRegistry;
use sts_core::settings::Settings;
use sts_core::transactions::declared;
use sts_core::version::VersionInfo;
use sts_http::method_refusal;
use sts_mgmt_api::request::{check_declared, check_headers, parse_query};
use sts_mgmt_api::router::KeySource;
use sts_oauth::dpop::ProofContext;
use sts_oauth::jwt_access_token::JwtAccessTokens;
use sts_transactions::{Ask, Caller as Redeemer, Refusal as Unredeemed};

use crate::jobs::Reports;
use crate::openapi;
use crate::refusal::Refusal;
use crate::rights::Caller;

pub use handlers::OwnerAsked;

/// The API's path.
pub const BASE: &str = "/report-api";
/// This document's name in the table of marked operations.
const DOC: &str = "report";

/// What the API reads outside this crate, each in the ambient realm.
pub trait ApiPorts: Send + Sync {
    /// `helpers.nameForSubject(sub)`, or ''.
    fn name_for_subject(&self, sub: &str) -> String;
    /// `helpers.subjectIsGone(sub)`: a `urn:uuid:` naming nobody now.
    fn subject_is_gone(&self, sub: &str) -> bool;
    /// The sign-on session a token was issued on, or ''.
    fn session_id_of(&self, jti: &str) -> String;
    /// Whether that session has ended; false for one the register forgot.
    fn session_ended(&self, sid: &str) -> bool;
    fn revoked(&self, jti: &str) -> bool;
    /// Whether a person's account is disabled.
    fn disabled(&self, name: &str) -> bool;
    /// A client's `token_endpoint_auth_method`.
    fn client_method(&self, client: &str) -> String;
    /// `scopePolicy.declares()`.
    fn declares(&self, client: &str, scope: &str) -> bool;
    /// Counts one act against `most` in the window: the seconds to wait
    /// where it is over.
    fn over_budget(
        &self,
        what: &str,
        subject: &str,
        most: i64,
        window_s: i64,
    ) -> Option<i64>;
    /// A sentence of the catalogs, in English.
    fn text(&self, key: &str, params: &[(&str, &str)]) -> String;
    /// `reportOwnerName()`: what each subject is called by, or '', read
    /// together.
    fn owner_names(&self, owners: &[OwnerAsked]) -> Vec<String>;
    /// `helpers.subjectForName(name)`, or ''.
    fn subject_for_name(&self, name: &str) -> String;
    /// `sources.groupSearch(q, page)`.
    fn group_search(&self, q: &str, page: i64) -> Json;
    /// `signals.view(signals.REPORT)`, as `{ why, received }`: every signal
    /// of the inbox, or those about one person, by username and subject.
    fn signals(&self, about: Option<(&str, &str)>) -> Json;
    /// `announcementsFor('report', since)`.
    fn announcements(&self, since: i64) -> Json;
    /// `ProfilePhoto.pathFor(name)`.
    fn photo(&self, name: &str) -> String;
}

/// What the API is built over.
pub struct ApiParts {
    pub reports: Arc<Reports>,
    pub ports: Arc<dyn ApiPorts>,
    pub settings: Arc<Settings>,
    pub mode: Arc<Mode>,
    pub registry: Arc<RealmRegistry>,
    pub tokens: JwtAccessTokens,
    pub keys: Arc<dyn KeySource>,
    pub dpop: Arc<dyn ProofContext + Send + Sync>,
    pub version: VersionInfo,
    pub transactions: Arc<sts_transactions::Transactions>,
}

/// The API.
pub struct ReportApi {
    parts: ApiParts,
    /// The stored definitions that no longer hold to the model, said once.
    // realm: only which log lines were said.
    stale: Mutex<HashSet<String>>,
}

/// A request, as the runtime hands it over.
pub struct Arrived {
    pub parts: Parts,
    pub body: Vec<u8>,
    /// The client certificate of its connection, as DER.
    pub certificate: Option<Vec<u8>>,
}

/// The caller, with what only the gate and the registry read of the token.
#[derive(Clone, Debug)]
pub(crate) struct Admission {
    who: Caller,
    jti: String,
}

/// A request nothing refused before the transaction it redeems.
pub struct Admitted {
    id: &'static str,
    /// The path's own parameter, or ''.
    named: String,
    admission: Admission,
    query: Map<String, Json>,
}

/// An answer, before it is sent.
pub(crate) struct Out {
    status: u16,
    body: Json,
    code: Option<ErrorCode>,
    headers: Vec<(&'static str, String)>,
}

impl Out {
    fn ok(body: Json) -> Out {
        Out {
            status: 200,
            body,
            code: None,
            headers: Vec::new(),
        }
    }
}

/// `reportHttpStatus()`.
fn status_of(code: ErrorCode) -> u16 {
    use sts_core::errors::codes as c;
    let is = |all: &[ErrorCode]| all.contains(&code);
    if is(&[c::STS_REPORT_0001, c::STS_REPORT_0019, c::STS_REPORT_0020]) {
        404
    } else if is(&[c::STS_REPORT_0021]) {
        409
    } else if is(&[c::STS_REPORT_0022, c::STS_REPORT_0029]) {
        410
    } else if is(&[c::STS_REPORT_0023, c::STS_REPORT_0063]) {
        429
    } else if is(&[
        c::STS_REPORT_0011,
        c::STS_REPORT_0017,
        c::STS_REPORT_0018,
        c::STS_REPORT_0038,
        c::STS_REPORT_0044,
        c::STS_REPORT_0045,
        c::STS_REPORT_0061,
    ]) {
        403
    } else if is(&[c::STS_REPORT_0024]) {
        // A source this service has nothing behind is no fault of the query.
        500
    } else {
        400
    }
}

/// `reportSend()`.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn refuse(
    status: u16,
    code: ErrorCode,
    error: &str,
    why: impl Into<String>,
) -> Out {
    let why = why.into();
    tracing::warn!("{}report: {why}", tag(code));
    Out {
        status,
        body: json!({ "error": error, "error_description": why }),
        code: Some(code),
        headers: Vec::new(),
    }
}

/// A refusal of the reports' own.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn refused(why: &Refusal) -> Out {
    refuse(
        status_of(why.code),
        why.code,
        &why.error,
        why.description.as_str(),
    )
}

fn unredeemed(refusal: &Unredeemed) -> Out {
    // `ReportTransactions.errorBody()`: this API's own shape.
    let body = refusal.body();
    let said: Vec<&str> = body["errors"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Json::as_str)
        .collect();
    Out {
        status: refusal.status,
        body: json!({ "error": body["error"],
                      "error_description": said.join(" ") }),
        code: Some(refusal.code),
        headers: refusal.headers(),
    }
}

/// One operation of the document.
struct Operation {
    /// Its path, a part each; a parameter in braces.
    path: Vec<&'static str>,
    template: &'static str,
    verb: String,
    id: &'static str,
    parameters: Vec<Json>,
    entry: &'static Json,
}

static OPERATIONS: LazyLock<Vec<Operation>> = LazyLock::new(|| {
    let paths = openapi::document()["paths"].as_object();
    let all = paths.into_iter().flatten().flat_map(|(path, verbs)| {
        verbs.as_object().into_iter().flatten().filter_map(
            move |(verb, entry)| {
                Some(Operation {
                    path: parts_of(path),
                    template: path.as_str(),
                    verb: verb.to_uppercase(),
                    id: entry["operationId"].as_str()?,
                    parameters: entry["parameters"]
                        .as_array()
                        .cloned()
                        .unwrap_or_default(),
                    entry,
                })
            },
        )
    });
    all.collect()
});

fn parts_of(path: &str) -> Vec<&str> {
    path.split('/').filter(|one| !one.is_empty()).collect()
}

/// The operations a path has, and the value of its parameter. A path that is
/// spelled out goes before one with a parameter.
fn operations_at(path: &str) -> (Vec<&'static Operation>, String) {
    let parts = parts_of(path);
    let exact: Vec<_> = OPERATIONS.iter().filter(|o| o.path == parts).collect();
    if !exact.is_empty() {
        return (exact, String::new());
    }
    let mut named = String::new();
    let fits = |one: &&Operation| {
        one.path.len() == parts.len()
            && one
                .path
                .iter()
                .zip(&parts)
                .all(|(own, said)| own.starts_with('{') || own == said)
    };
    let found: Vec<_> = OPERATIONS.iter().filter(fits).collect();
    if let Some(one) = found.first() {
        let at = one.path.iter().position(|own| own.starts_with('{'));
        named = at.map_or("", |at| parts[at]).to_string();
    }
    (found, named)
}

static VALIDATORS: LazyLock<
    Mutex<HashMap<String, Option<Arc<jsonschema::Validator>>>>,
> = LazyLock::new(Mutex::default);

fn validator(key: &str, schema: &Json) -> Option<Arc<jsonschema::Validator>> {
    let mut held = VALIDATORS.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(found) = held.get(key) {
        return found.clone();
    }
    let components = &openapi::document()["components"];
    let root = sts_core::model_schema::root_of(schema, components);
    let built = jsonschema::options()
        .with_draft(jsonschema::Draft::Draft7)
        .should_validate_formats(true)
        .build(&root)
        .map(Arc::new)
        .map_err(|e| tracing::error!("report: a model does not compile: {e}"))
        .ok();
    held.insert(key.to_string(), built.clone());
    built
}

/// One of the document's schemas, by its name.
fn model(name: &str) -> Option<Arc<jsonschema::Validator>> {
    validator(
        &format!("#{name}"),
        &openapi::document()["components"]["schemas"][name],
    )
}

/// What is wrong with an answer; `registry` where it is the transaction
/// registry's refusal, which is the operation's `default` one (#2491).
fn problem_of(
    operation: &Operation,
    status: u16,
    body: &Json,
    registry: bool,
) -> Option<String> {
    let responses = &operation.entry["responses"];
    let own = responses.get(status.to_string()).filter(|_| !registry);
    let id = operation.id;
    let Some(declared) = own.or_else(|| responses.get("default")) else {
        return Some(format!("{id} answered {status}: it declares none"));
    };
    let schema = &declared["content"]["application/json"]["schema"];
    let key = format!("{id} {status} {registry}");
    let Some(held) = validator(&key, schema) else {
        return Some(format!(
            "{id} answered {status}: its model is not usable"
        ));
    };
    let at: Vec<String> = held
        .iter_errors(body)
        .take(8)
        .map(|e| e.instance_path().to_string())
        .collect();
    (!at.is_empty())
        .then(|| format!("{id} answered {status}: {}", at.join(", ")))
}

fn headed(response: &mut Response, name: &'static str, value: &str) {
    if let Ok(value) = HeaderValue::from_str(value) {
        response.headers_mut().insert(name, value);
    }
}

/// `reportJson()` and `reportSend()`, held to the model.
fn send(operation: Option<&Operation>, out: Out, registry: bool) -> Response {
    let Out {
        mut status,
        mut body,
        mut code,
        headers,
    } = out;
    let problem =
        operation.and_then(|one| problem_of(one, status, &body, registry));
    if let Some(problem) = problem {
        code = Some(codes::STS_API_0139);
        tracing::error!(
            "{}report-api: an answer its model refuses: {problem}",
            tag(codes::STS_API_0139)
        );
        status = 500;
        body = serde_json::from_str(sts_mgmt_api::answer::FAILED_BODY)
            .unwrap_or(Json::Null);
    }
    let mut response = Response::new(Body::from(body.to_string()));
    *response.status_mut() = StatusCode::from_u16(status)
        .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    headed(
        &mut response,
        "content-type",
        "application/json; charset=utf-8",
    );
    headed(&mut response, "cache-control", "no-store");
    for (name, value) in headers {
        headed(&mut response, name, &value);
    }
    match code {
        Some(code) => sts_http::mark(response, code),
        None => response,
    }
}

/// Express's answer to a path there is none of.
fn unrouted(method: &Method, path: &str) -> Response {
    let mut response = sts_http::html(sts_http::express::error_document(
        &format!("Cannot {method} {}", sts_http::express::escape_html(path)),
    ));
    *response.status_mut() = StatusCode::NOT_FOUND;
    response
}

fn operation_named(id: &str) -> Option<&'static Operation> {
    OPERATIONS.iter().find(|one| one.id == id)
}

/// `reportExpensive()` (#2167): the acts that read a source or move a file.
const EXPENSIVE: [&str; 4] =
    ["runQuery", "queueJob", "runDefinition", "getJobResult"];

impl ReportApi {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(parts: ApiParts) -> ReportApi {
        ReportApi {
            parts,
            stale: Mutex::default(),
        }
    }

    /// Everything that may refuse a request before it redeems anything; an
    /// `Err` is the answer.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn admit(&self, arrived: &Arrived) -> Result<Admitted, Box<Response>> {
        let parts = &arrived.parts;
        let path = parts.uri.path();
        let (all, named) = operations_at(path);
        let has = |verb: &str| {
            let verb = if verb == "HEAD" { "GET" } else { verb };
            all.iter().find(|one| one.verb == verb).copied()
        };
        let listed = || -> Vec<&'static str> {
            let order = method_refusal::ORDER.into_iter();
            order.filter(|verb| has(verb).is_some()).collect()
        };
        let asked = parts.extensions.get::<method_refusal::MethodsAsked>();
        if asked.is_some() {
            return Err(Box::new(method_refusal::refused(&listed())));
        }
        let Some(operation) = has(parts.method.as_str()) else {
            return Err(Box::new(if all.is_empty() {
                unrouted(&parts.method, path)
            } else {
                method_refusal::refused(&listed())
            }));
        };
        self.passed(arrived, operation, named)
            .map_err(|out| Box::new(send(Some(operation), out, false)))
    }

    fn passed(
        &self,
        arrived: &Arrived,
        operation: &'static Operation,
        named: String,
    ) -> Result<Admitted, Out> {
        let parts = &arrived.parts;
        let admission = self.authenticate(arrived, operation.id)?;
        let raw = parse_query(parts.uri.query().unwrap_or(""));
        let shape =
            |code, why: String| Err(refuse(400, code, "invalid_query", why));
        if let Some((code, why)) = check_declared(&operation.parameters, &raw) {
            let code = if code == codes::STS_API_0143 {
                codes::STS_REPORT_0057
            } else {
                codes::STS_REPORT_0056
            };
            return shape(code, why);
        }
        let headers = parts.headers.keys().map(|one| one.as_str());
        if let Some(why) = check_headers(&operation.parameters, headers) {
            return shape(codes::STS_REPORT_0058, why);
        }
        if EXPENSIVE.contains(&operation.id) {
            self.within_the_budget(&admission.who)?;
        }
        Ok(Admitted {
            id: operation.id,
            named,
            admission,
            query: raw.into_iter().collect(),
        })
    }

    /// `reportOverActBudget()` (#2167, ASVS 5.0.0 2.4.2): counted by the
    /// token's subject in the realm that issued it, in a window and in a
    /// shorter one beside it. Of two refusals the later is said.
    fn within_the_budget(&self, who: &Caller) -> Result<(), Out> {
        let number = |key: &str| self.parts.settings.value_of(key).as_int();
        let most = number("report.actsPerSubject");
        if who.subject.is_empty() || most <= 0 {
            return Ok(());
        }
        let realm = if who.realm.is_empty() {
            sts_core::realm::current_id()
        } else {
            who.realm.clone()
        };
        let subject = format!("{realm}|{}", who.subject);
        let window = number("report.actWindowS").max(1);
        let ports = &self.parts.ports;
        let long = ports.over_budget("report-act", &subject, most, window);
        let quick_most = number("report.burstActsPerSubject");
        let quick = if quick_most > 0 {
            let window = number("report.burstWindowS").max(1).min(window);
            let what = "report-act-burst";
            ports.over_budget(what, &subject, quick_most, window)
        } else {
            None
        };
        let Some(wait) = long.max(quick) else {
            return Ok(());
        };
        const SAID: &str = "refusals.limits.tooManyActs";
        let wait = wait.max(1);
        let seconds = wait.to_string();
        let why = ports.text(SAID, &[("seconds", &seconds)]);
        let code = codes::STS_REPORT_0062;
        let mut out = refuse(429, code, "too_many_requests", why);
        out.body["messages"] =
            json!([{ "key": SAID, "params": { "seconds": wait } }]);
        out.headers.push(("retry-after", seconds));
        Err(out)
    }

    /// The registry's part (`reportRedeem()`, `ReportTransactions`, #2447):
    /// `None` and the operation may run, or the answer.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn transactions(
        &self,
        arrived: &Arrived,
        admitted: &Admitted,
    ) -> Option<Response> {
        let registry = &self.parts.transactions;
        let who = &admitted.admission.who;
        let redeemer = Redeemer {
            sub: who.subject.clone(),
            // The realm the request is in, for a caller of another as well.
            realm: sts_core::realm::current_id(),
            client_id: who.client_id.clone(),
            scopes: who.scope.split_whitespace().map(String::from).collect(),
            jti: admitted.admission.jti.clone(),
            sid: String::new(),
            // Node's door marks none: an application has no session and so
            // no identifier.
            program: false,
        };
        let redeemer = Some(&redeemer);
        let operation = operation_named(admitted.id);
        let body = || handlers::object(&arrived.body).unwrap_or(Json::Null);
        let answered = match admitted.id {
            // The gate asked for a report scope; naming both here would
            // refuse a token that carries one.
            "postReportTransactions" => {
                registry.create(DOC, redeemer, &body(), &[]).await
            }
            "postReportTransactionsStatus" => {
                registry.status(redeemer, &body()).await
            }
            "postReportTransactionsRevoke" => {
                registry.revoke(redeemer, &body()).await
            }
            id => {
                declared(DOC, id)?;
                let ask = Ask {
                    document: DOC,
                    operation: id,
                    method: arrived.parts.method.as_str(),
                    headers: &arrived.parts.headers,
                    caller: redeemer,
                };
                let refusal = registry.enforce(&ask).await.err()?;
                return Some(send(operation, unredeemed(&refusal), true));
            }
        };
        let out = match answered {
            Ok(body) => Out::ok(body),
            Err(refusal) => unredeemed(&refusal),
        };
        Some(send(operation, out, false))
    }

    /// `reportFailed()`: what is answered where the work ended badly.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn failed(why: &str) -> Response {
        tracing::error!("{}report: {why}", tag(codes::STS_REPORT_0024));
        let said = "The report could not be completed.";
        let code = codes::STS_REPORT_0024;
        send(None, refuse(500, code, "unavailable", said), false)
    }
}

/// `reportBytes()`: a result made now.
fn file(media: &str, bytes: Vec<u8>) -> Response {
    let mut response = Response::new(Body::from(bytes));
    let media = match media {
        "application/json" => "application/json; charset=utf-8",
        other => other,
    };
    headed(&mut response, "content-type", media);
    headed(&mut response, "cache-control", "no-store");
    response
}
