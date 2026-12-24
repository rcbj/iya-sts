// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `/admin-api` as an axum router the HTTP layer mounts
//! (`sts_http::HttpLayer::wrap`), with no listener of its own: the gate,
//! then the wrapper `registerRoutes()` puts in front of every handler, then
//! the handler, then `sendJson()` and the answer's check against its model
//! — the same steps, in the same order, for every operation.
//!
//! * `GET`: the console-twin drawing refused (STS-API-0129), the query held
//!   to what the operation declares (0124, 0142, 0143) and the headers
//!   (0144), the handler.
//! * `POST`: the query and headers, a form helper asked at its old address
//!   (0128), an unknown action where helpers left (0130), the body held to
//!   its schema (0009), the handler — which refuses an unknown action of
//!   its own family in its own words.
//! * The answer: the console's members left out of a management answer, an
//!   act's `errorCode`s stripped (#1355), pretty JSON with `no-store`, and
//!   then the model (#1353): a mismatch is a 500 marked STS-API-0139.
//!
//! An operation the model has and this crate does not yet port is not
//! answered here: the gate runs (a caller with no token is told it needs
//! one, as Node tells it) and the path then answers Express's 404, the
//! answer every unrouted path gives, and the miss is logged.

use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::Response;
use axum::routing::any;
use axum::Router;
use serde_json::{Map, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::mode::Mode;
use sts_core::realm::{self, RealmRegistry};
use sts_core::realm_lifecycle::RealmLifecycle;
use sts_core::settings::Settings;
use sts_core::version::VersionInfo;
use sts_directory::ProtectedFields;
use sts_oauth::dpop::ProofContext;
use sts_oauth::jwt_access_token::JwtAccessTokens;
use sts_store::key_sets::KeySet;
use sts_threads::crypto::CryptoPool;

use crate::answer;
use crate::config_view::ProcessFacts;
use crate::document;
use crate::gate::{
    self, AccessPolicy, Arrived, Caller, Gate, GatePorts, Outcome, BASE,
};
use crate::operations::{self, Kind, Operation, OperationRow};
use crate::request::{self, parse_query, Query};
use crate::routing::{handler_of, handler_of_route, Handler};
use crate::setup::{Answered, Later, Setup, SetupPorts};
use crate::tables::{self, tables};

/// The key sets and the DPoP nonce, which the store and `sts-oauth` hold.
pub trait KeySource: Send + Sync {
    /// A realm's signing key set.
    fn key_set(&self, realm: &str) -> Option<KeySet>;
    /// A fresh `DPoP-Nonce` for a proof that must carry one.
    fn issue_nonce(&self) -> String;
}

/// Everything the API reads, built by the composition root.
pub struct Services {
    pub settings: Arc<Settings>,
    pub mode: Arc<Mode>,
    pub lifecycle: Arc<RealmLifecycle>,
    pub registry: Arc<RealmRegistry>,
    pub tokens: Arc<JwtAccessTokens>,
    pub keys: Arc<dyn KeySource>,
    pub gate_ports: Arc<dyn GatePorts>,
    pub access: Arc<dyn AccessPolicy>,
    pub dpop: Arc<dyn ProofContext + Send + Sync>,
    pub setup_ports: Arc<dyn SetupPorts>,
    /// What the console's first screen reads (`console.rs`).
    pub console: Arc<dyn crate::console::ConsolePorts>,
    /// The families' own acts (`families.rs`).
    pub families: Arc<dyn crate::families::FamilyPorts>,
    /// What a caller's write budget is counted in (`acts.rs`).
    pub acts: Arc<dyn crate::acts::ActCounter>,
    /// The transaction registry (`transactions.rs`).
    pub transactions: Arc<sts_transactions::Transactions>,
    /// What certificate trust says of a connection (`tls_connection.rs`).
    pub connections: Arc<dyn crate::tls_connection::ConnectionReads>,
    pub facts: ProcessFacts,
    pub version: VersionInfo,
    pub eddsa_curve: String,
    /// Seconds since the epoch; a test fixes it.
    pub now: Arc<dyn Fn() -> i64 + Send + Sync>,
    /// The threads the operations that compute are answered on.
    pub crypto: Arc<CryptoPool>,
    /// The breached passwords, asked about one an administrator types.
    pub passwords: Arc<dyn PasswordScreen>,
}

/// What a request waits for, off the threads that compute.
pub type Waited<'a> =
    std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>>;

/// `breached_passwords.screen()`: the verdict is kept for the act that sets
/// the password.
pub trait PasswordScreen: Send + Sync {
    /// Whether passwords are screened in this realm.
    fn enabled(&self) -> bool;
    fn screen<'a>(&'a self, password: &'a str) -> Waited<'a>;
}

/// A service that screens nothing.
pub struct NoPasswordScreen;

impl PasswordScreen for NoPasswordScreen {
    // Hot path: a constant.
    fn enabled(&self) -> bool {
        false
    }
    // Hot path: nothing to do.
    fn screen<'a>(&'a self, _password: &'a str) -> Waited<'a> {
        Box::pin(std::future::ready(()))
    }
}

/// The router: every path under `/admin-api`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn router(services: Arc<Services>) -> Router {
    Router::new()
        .route(BASE, any(serve))
        .route(&format!("{}/{{*rest}}", BASE), any(serve))
        .with_state(services)
}

/// The caller the gate let in, on the response, for the audit row (#446:
/// the audit actor is the token's subject).
#[derive(Clone, Debug)]
pub struct ApiCaller(pub Option<Box<Caller>>);

fn header_text<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

/// `baseUrlOf()`: `global.publicBaseUrl` where pinned, otherwise the
/// scheme and host the request arrived on (the forwarded ones where
/// `global.trustProxy` believes them), and the ambient realm's prefix.
fn base_of(services: &Services, headers: &HeaderMap, over_tls: bool) -> String {
    let pinned = services
        .settings
        .value_of("global.publicBaseUrl")
        .as_str()
        .trim()
        .trim_end_matches('/')
        .to_string();
    if !pinned.is_empty() {
        return pinned;
    }
    let trust = services.settings.value_of("global.trustProxy").as_bool();
    let first = |v: &str| v.split(',').next().unwrap_or("").trim().to_string();
    let scheme = if trust {
        header_text(headers, "x-forwarded-proto")
            .map(first)
            .filter(|s| !s.is_empty())
    } else {
        None
    }
    .unwrap_or_else(|| {
        if over_tls {
            "https".into()
        } else {
            "http".into()
        }
    });
    let host = if trust {
        header_text(headers, "x-forwarded-host")
            .map(first)
            .filter(|s| !s.is_empty())
    } else {
        None
    }
    .or_else(|| header_text(headers, "host").map(str::to_string))
    .unwrap_or_else(|| "localhost".into());
    format!("{}://{}", scheme, host)
}

/// Whether a picture's operation was asked for the picture alone.
fn is_drawing(query: &Query, answered: &Answered) -> bool {
    query.get("format").and_then(Json::as_str) == Some("svg")
        && answered.status == 200
        && answered.body["svg"].is_string()
}

/// `sendPicture()`: the drawing of a picture's answer as a document.
#[tracing::instrument(level = "debug", skip_all)]
pub fn drawing(body: &Json) -> Response {
    let svg = body["svg"].as_str().unwrap_or("").to_string();
    if svg.is_empty() {
        answer::report("a drawing was asked for, and none was drawn");
        return failed();
    }
    let mut response = Response::new(Body::from(svg));
    let h = response.headers_mut();
    for (name, value) in [
        (header::CONTENT_TYPE, "image/svg+xml; charset=utf-8"),
        (header::CACHE_CONTROL, "no-store"),
        (header::VARY, "Accept-Language"),
    ] {
        h.insert(name, HeaderValue::from_static(value));
    }
    response
}

/// The operations whose answer is a file to keep, which their reading gives
/// as `filename`, `contentType` and `content`.
pub const FILES: [Operation; 2] = [
    Operation::ExportPasskeyReport,
    Operation::ExportPasskeyAttestationEvidence,
];

fn is_file(operation: Operation, answered: &Answered) -> bool {
    answered.status == 200 && FILES.contains(&operation)
}

/// The file: `filename`, `contentType` and `content`, and `truncated` where
/// a file may be cut.
///
/// A READING THAT GAVE NO FILE IS A FAILURE, never an empty 200: whoever
/// saved that would take it for a file with nothing in it.
#[tracing::instrument(level = "debug", skip_all)]
pub fn file(row: &OperationRow, answer: &Json) -> Response {
    let said = |name: &str| answer[name].as_str().unwrap_or("");
    let missing = ["filename", "contentType", "content"]
        .into_iter()
        .find(|name| said(name).is_empty());
    let (kind, content) = (said("contentType"), said("content"));
    let problem = match missing {
        Some(name) => Some(format!("{} answered no file: {name}", row.id)),
        None => answer::problem_of(
            row.method,
            row.path,
            200,
            kind,
            content.as_bytes(),
        ),
    };
    if let Some(problem) = problem {
        answer::report(&problem);
        return failed();
    }
    let mut response = Response::new(Body::from(content.to_string()));
    let named = format!("attachment; filename=\"{}\"", said("filename"));
    let cut = answer["truncated"].as_bool().map(|cut| cut.to_string());
    let mut lines = vec![
        (header::CONTENT_TYPE, kind),
        (header::CACHE_CONTROL, "no-store"),
        (header::CONTENT_DISPOSITION, named.as_str()),
    ];
    if let Some(cut) = &cut {
        let name = "x-passkey-report-truncated";
        lines.push((header::HeaderName::from_static(name), cut));
    }
    for (name, value) in lines {
        match HeaderValue::from_str(value) {
            Ok(value) => drop(response.headers_mut().insert(name, value)),
            Err(e) => {
                answer::report(&format!("{}: a file's {name}: {e}", row.id));
                return failed();
            }
        }
    }
    response
}

/// `sendJson()` and the model's check: the response, marked.
fn send(
    method: &Method,
    path: &str,
    row: Option<&OperationRow>,
    answered: Answered,
) -> Response {
    send_as(method, path, row, answered, false)
}

/// [`send`], for `registry` an answer that is the transaction registry's
/// refusal of a marked operation, and is held to the refusal every operation
/// declares.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn send_as(
    method: &Method,
    path: &str,
    row: Option<&OperationRow>,
    answered: Answered,
    registry: bool,
) -> Response {
    let mut body = answered.body;
    if answered.status == 200 && body.is_object() {
        if let Some(members) = row
            .and_then(|r| tables::row(r.id))
            .and_then(|r| r.console_members.as_ref())
        {
            if let Some(o) = body.as_object_mut() {
                for m in members {
                    o.shift_remove(m);
                }
            }
        }
    }
    if method == Method::POST {
        body = strip_codes(body);
    }
    let text = pretty(&body);
    let mut response = Response::new(Body::from(text.clone()));
    *response.status_mut() =
        StatusCode::from_u16(answered.status).unwrap_or(StatusCode::OK);
    let h = response.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(header::VARY, HeaderValue::from_static("Accept-Language"));
    let problem_of = if registry {
        answer::registry_problem_of
    } else {
        answer::problem_of
    };
    if let Some(problem) = problem_of(
        method.as_str(),
        path,
        answered.status,
        "application/json",
        text.as_bytes(),
    ) {
        answer::report(&problem);
        return failed();
    }
    match answered.code {
        Some(code) => sts_http::mark(response, code),
        None => response,
    }
}

fn failed() -> Response {
    let mut response = Response::new(Body::from(answer::FAILED_BODY));
    *response.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
    let h = response.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    sts_http::mark(response, codes::STS_API_0139)
}

/// `JSON.stringify(body, null, 2)`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn pretty(body: &Json) -> String {
    serde_json::to_string_pretty(body).unwrap_or_default()
}

/// `ResponseModelKit.stripCodes()`: every `errorCode`, at any depth.
#[tracing::instrument(level = "debug", skip_all)]
pub fn strip_codes(body: Json) -> Json {
    match body {
        Json::Array(list) => {
            Json::Array(list.into_iter().map(strip_codes).collect())
        }
        Json::Object(map) => Json::Object(
            map.into_iter()
                .filter(|(k, _)| k != "errorCode")
                .map(|(k, v)| (k, strip_codes(v)))
                .collect(),
        ),
        other => other,
    }
}

fn refusal(status: u16, code: ErrorCode, errors: Vec<String>) -> Answered {
    Answered {
        status,
        body: serde_json::json!({ "ok": false, "errors": errors }),
        code: Some(code),
    }
}

/// The body as `parseBody()` reads it: JSON, a form, or nothing.
fn parse_body(headers: &HeaderMap, text: &str) -> Json {
    let kind = header_text(headers, "content-type")
        .unwrap_or("")
        .to_ascii_lowercase();
    if text.trim().is_empty() {
        return Json::Object(Map::new());
    }
    if kind.contains("application/x-www-form-urlencoded") {
        let q = parse_query(text);
        return Json::Object(q.into_iter().collect());
    }
    match serde_json::from_str::<Json>(text) {
        Ok(Json::Object(o)) => Json::Object(o),
        Ok(Json::Array(list)) => Json::Object(
            list.into_iter()
                .enumerate()
                .map(|(i, v)| (i.to_string(), v))
                .collect(),
        ),
        _ => Json::Object(Map::new()),
    }
}

/// The operation summaries the index and the console's form table read
/// (`operationSummaries()`).
#[tracing::instrument(level = "debug")]
pub fn summaries(all: bool) -> Vec<Json> {
    tables()
        .rows
        .iter()
        .filter(|r| all || r.kind == "management")
        .map(|r| {
            let mut one = Map::new();
            one.insert("method".into(), Json::from(r.method.as_str()));
            one.insert("path".into(), Json::from(r.path.as_str()));
            one.insert(
                "operationId".into(),
                Json::from(r.operation_id.as_str()),
            );
            one.insert("mirrors".into(), Json::from(r.mirrors.as_str()));
            one.insert("kind".into(), Json::from(r.kind.as_str()));
            one.insert(
                "transaction".into(),
                sts_core::transactions::declared("management", &r.operation_id)
                    .map_or(Json::Null, |t| serde_json::json!({ "type": t })),
            );
            if r.route.is_none() {
                if let Some(d) = &r.drawn_on {
                    one.insert("drawnOn".into(), Json::from(d.clone()));
                }
                if all && r.method == "GET" {
                    let row = operations::by_id(&r.operation_id);
                    let names: Vec<Json> = row
                        .map(request::parameters_of)
                        .unwrap_or_default()
                        .into_iter()
                        .filter(|p| {
                            p.get("in").and_then(Json::as_str) == Some("query")
                        })
                        .filter_map(|p| p.get("name").cloned())
                        .collect();
                    one.insert("query".into(), Json::Array(names));
                }
            }
            Json::Object(one)
        })
        .collect()
}

/// `mtls.peerCertificate()`: the connection's client certificate, DER.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn certificate_of(
    extensions: &axum::http::Extensions,
) -> Option<&[u8]> {
    extensions
        .get::<sts_tls::ConnectionFacts>()?
        .tls
        .as_ref()?
        .peer_chain
        .first()
        .map(Vec::as_slice)
}

async fn serve(
    State(services): State<Arc<Services>>,
    request: Request,
) -> Response {
    use sts_http::method_refusal::{refused, MethodsAsked};
    let (parts, body) = request.into_parts();
    // A preflight wants the methods, which no gate stands before in Node.
    if parts.extensions.get::<MethodsAsked>().is_some() {
        let path = parts.uri.path();
        let bare = path.trim_end_matches('/');
        return refused(&methods_at(if bare.is_empty() { path } else { bare }));
    }
    // A dataset's file is as large as it is, and is read by who keeps it.
    let is_file =
        sts_http::body::is_streamed_upload(&parts.method, parts.uri.path());
    let (body, file) = if is_file {
        (Body::empty(), Some(body))
    } else {
        (body, None)
    };
    let mut given = None;
    let text = match parts.extensions.get::<sts_http::body::ParsedBody>() {
        Some(parsed) => {
            given = Some(parsed.bytes.clone());
            parsed.text.clone().unwrap_or_default()
        }
        None => match axum::body::to_bytes(body, sts_http::body::LIMIT).await {
            Ok(bytes) => {
                let text = String::from_utf8_lossy(&bytes).into_owned();
                given = Some(bytes);
                text
            }
            Err(e) => {
                tracing::debug!("the body could not be read: {}", e);
                String::new()
            }
        },
    };
    let over_tls = parts
        .extensions
        .get::<sts_http::cookie_wire::OverTls>()
        .is_some();
    let original = parts
        .extensions
        .get::<sts_http::OriginalPath>()
        .map(|p| p.0.clone())
        .unwrap_or_else(|| parts.uri.path().to_string());
    let query_text = parts.uri.query().unwrap_or("").to_string();
    let original_url = if query_text.is_empty() {
        original.clone()
    } else {
        format!("{}?{}", original, query_text)
    };
    let (method, path) = (parts.method.clone(), parts.uri.path().to_string());
    let asked = Asked {
        method: parts.method,
        path: path.clone(),
        query_text,
        original_url,
        headers: parts.headers,
        text,
        over_tls,
        certificate: certificate_of(&parts.extensions).map(<[u8]>::to_vec),
    };
    let admitted = match admit(&services, &asked) {
        Ok(admitted) => admitted,
        Err(refused) => return *refused,
    };
    // THE TRANSACTION IDENTIFIER, after everything that could still refuse
    // the request and right before the act, so a refused one spends none.
    if let Some(answered) =
        crate::transactions::step(&services, &asked, &admitted).await
    {
        return named(admitted.caller, answered);
    }
    if let Some(file) = file {
        return received(&services, &asked, admitted, file).await;
    }
    let on_crypto = computes(&method, &path);
    let crypto = services.crypto.clone();
    if !on_crypto {
        let response = act(&services, &asked, admitted);
        if let Some(later) = response.extensions().get::<Asking>() {
            let later = later.0.lock().ok().and_then(|mut one| one.take());
            let Some((row, mut later)) = later else {
                return response;
            };
            if method == Method::POST {
                later.bytes = given.unwrap_or_default();
            }
            let answered = services.setup_ports.later(later).await;
            let answered = Answered {
                body: in_callers_language(row, &asked.headers, answered.body),
                ..answered
            };
            let mut drawn = send(&method, &path, Some(row), answered);
            drawn.extensions_mut().extend(response.extensions().clone());
            return drawn;
        }
        let Some(ConnectionAsked { base }) =
            response.extensions().get::<ConnectionAsked>().cloned()
        else {
            return response;
        };
        let body = crate::tls_connection::view(
            &services.settings,
            &services.mode,
            services.connections.as_ref(),
            crate::tls_connection::Seen {
                headers: &asked.headers,
                extensions: &parts.extensions,
                over_tls,
                base: &base,
            },
        )
        .await;
        let row = operations::find("GET", "/admin-api/tls-connection");
        let body = match row {
            Some(row) => in_callers_language(row, &asked.headers, body),
            None => body,
        };
        let answered = Answered {
            status: 200,
            body,
            code: None,
        };
        let mut drawn = send(&method, &path, row, answered);
        drawn.extensions_mut().extend(response.extensions().clone());
        return drawn;
    }
    // The breached passwords are asked after the gate, so that nobody
    // unknown has a question asked for them, and before the act, on no
    // thread that computes and in nobody's turn.
    let typed = typed_password(&admitted);
    if let Some(typed) = typed.filter(|_| services.passwords.enabled()) {
        sts_core::unit::waiting(services.passwords.screen(&typed)).await;
    }
    let ports = services.setup_ports.clone();
    let headers = asked.headers.clone();
    match crypto.run(move || act(&services, &asked, admitted)).await {
        Ok(response) => {
            let retires = response.extensions().get::<RetireAsked>().cloned();
            let Some(RetireAsked { realm }) = retires else {
                return response;
            };
            let answered = retired(ports.as_ref(), realm).await;
            let row = operations::find("POST", "/admin-api/realms/remove");
            let answered = match row.filter(|_| answered.status == 200) {
                Some(row) => Answered {
                    body: in_callers_language(row, &headers, answered.body),
                    ..answered
                },
                None => answered,
            };
            let mut drawn = send(&method, &path, row, answered);
            drawn.extensions_mut().extend(response.extensions().clone());
            drawn
        }
        Err(e) => {
            let status = if e.is_refusal() { 503 } else { 500 };
            send(
                &method,
                &path,
                None,
                refusal(status, e.code(), vec![e.to_string()]),
            )
        }
    }
}

/// A file, admitted: handed on as it arrives.
async fn received(
    services: &Services,
    asked: &Asked,
    admitted: Admitted,
    file: Body,
) -> Response {
    let Admitted {
        caller,
        query,
        wanted,
        ..
    } = admitted;
    let said = |name| header_text(&asked.headers, name).unwrap_or("");
    let upload = crate::families::Upload {
        content_type: said("content-type").to_string(),
        length: said("content-length").parse().ok(),
        query,
        caller: caller.clone(),
        file,
    };
    let row = match wanted {
        Wanted::Operation(row) => Some(row),
        _ => None,
    };
    let Some(receiving) = row.and(services.families.receive(upload)) else {
        let path = original_url_path(&asked.original_url);
        return named(caller, express_404(&asked.method, &path));
    };
    let mut done = receiving.await;
    if let Some(row) =
        row.filter(|_| (200..300).contains(&done.answered.status))
    {
        let body = std::mem::take(&mut done.answered.body);
        done.answered.body = in_callers_language(row, &asked.headers, body);
    }
    let mut response = send(&asked.method, &asked.path, row, done.answered);
    if done.close {
        let close = HeaderValue::from_static("close");
        response.headers_mut().insert(header::CONNECTION, close);
    }
    named(caller, response)
}

/// A PASSWORD AN ADMINISTRATOR TYPES (#62 P6), which is asked about before
/// the act that sets it: `screenAll([request.password])`, and the one a
/// person's keytab is made from. One this service makes up is nobody's.
fn typed_password(admitted: &Admitted) -> Option<String> {
    let Wanted::Operation(row) = admitted.wanted else {
        return None;
    };
    let keytab = row.operation == Operation::ResetKerberosPersonKeytab;
    let users = matches!(handler_of(row.operation), Some(Handler::UsersAction));
    if !users && !keytab {
        return None;
    }
    let typed = admitted.body.get("password")?.as_str()?;
    (!typed.is_empty()).then(|| typed.to_string())
}

/// `POST /admin-api/realms/remove`, admitted: the removal tells other
/// parties and waits for them, so [`serve`] makes it once the gate has
/// answered.
#[derive(Clone)]
struct RetireAsked {
    realm: String,
}

/// The removal itself, outside the request's unit and its turn.
async fn retired(
    ports: &dyn crate::setup::SetupPorts,
    realm: String,
) -> Answered {
    let done = sts_core::unit::outside(ports.retire(realm)).await;
    done.unwrap_or_else(|refused| {
        refusal(503, refused.code, vec![refused.to_string()])
    })
}

/// A read that waits for the store, admitted: [`serve`] asks it and writes
/// the answer, which it takes out of here.
#[derive(Clone)]
struct Asking(Arc<Mutex<Option<(&'static OperationRow, Later)>>>);

/// `GET /admin-api/tls-connection`, admitted: its answer waits for a
/// revocation verdict, so [`serve`] writes it once the gate has answered.
#[derive(Clone)]
struct ConnectionAsked {
    base: String,
}

/// WHETHER AN OPERATION HASHES A PASSWORD, MAKES A KEY OR SIGNS: every act
/// on people (a password set as one is created), on realms (a key set and a
/// certificate authority) and of the certificate families. The whole
/// operation runs on the crypto thread, because the work is in the middle of
/// it and what is around it is short.
fn computes(method: &Method, path: &str) -> bool {
    // Two reads that work out every key of the people they are about.
    if matches!(
        path,
        "/admin-api/passkey-report" | "/admin-api/passkey-report/export"
    ) {
        return true;
    }
    if *method == Method::GET || *method == Method::HEAD {
        return false;
    }
    let path = if path.len() > 1 {
        path.trim_end_matches('/')
    } else {
        path
    };
    operations::find(method.as_str(), path)
        .and_then(|row| handler_of(row.operation))
        .is_some_and(|handler| match handler {
            Handler::UsersAction | Handler::RealmsAction => true,
            Handler::Family => crate::families::acts_on_crypto(
                crate::families::family_of(path),
            ),
            _ => false,
        })
}

/// One request, as it arrived.
pub(crate) struct Asked {
    pub method: Method,
    pub path: String,
    query_text: String,
    original_url: String,
    pub headers: HeaderMap,
    text: String,
    over_tls: bool,
    certificate: Option<Vec<u8>>,
}

/// A request nothing refused: who is asking, and what of.
pub(crate) struct Admitted {
    pub caller: Option<Box<Caller>>,
    pub body: Json,
    query: Query,
    root: String,
    pub wanted: Wanted,
}

/// What a request's path names.
pub(crate) enum Wanted {
    Operation(&'static OperationRow),
    /// An action its route does not have.
    Unknown(&'static tables::ActionRoute, String),
    Nothing,
}

/// The gate, and what a request is asked before it may act: everything that
/// refuses it without an act having begun.
#[tracing::instrument(level = "debug", skip_all)]
fn admit(
    services: &Services,
    asked: &Asked,
) -> Result<Admitted, Box<Response>> {
    let Asked {
        method,
        path,
        query_text,
        original_url,
        headers,
        text,
        over_tls,
        certificate,
    } = asked;
    let ambient = realm::current();
    let realm_id = ambient.id.clone();
    let root = base_of(services, headers, *over_tls);
    let prefix = services.registry.prefix_of(&ambient);
    let realm_base = format!("{}{}", root, prefix);
    let body = if *method == Method::GET || *method == Method::HEAD {
        Json::Null
    } else {
        parse_body(headers, text)
    };
    let under = path.strip_prefix(BASE).unwrap_or("");
    let htu = format!("{}{}", realm_base, path);
    let default_keys = services.keys.key_set(gate::DEFAULT_REALM);
    let realm_keys = if realm_id == gate::DEFAULT_REALM {
        None
    } else {
        services.keys.key_set(&realm_id)
    };
    let empty = KeySet {
        realm: gate::DEFAULT_REALM.into(),
        blob: Json::Null,
    };
    let g = Gate {
        settings: &services.settings,
        mode: &services.mode,
        keys: default_keys.as_ref().unwrap_or(&empty),
        realm_keys: realm_keys.as_ref(),
        tokens: &services.tokens,
        ports: services.gate_ports.as_ref(),
        access: services.access.as_ref(),
        dpop: services.dpop.as_ref(),
        eddsa_curve: &services.eddsa_curve,
    };
    let arrived = Arrived {
        method: method.as_str(),
        path: if under.is_empty() { "/" } else { under },
        original_url,
        authorization: header_text(headers, "authorization"),
        dpop: header_text(headers, "dpop"),
        htu: &htu,
        base: &root,
        realm_base: &realm_base,
        realm: &realm_id,
        body: if body.is_null() { None } else { Some(&body) },
        certificate: certificate.as_deref(),
        mtls_available: services.settings.value_of("global.https").as_bool(),
        now: (services.now)(),
    };
    let caller = match g.check(&arrived) {
        Outcome::Open => None,
        Outcome::Admitted(c) => Some(c),
        Outcome::Refused(r) => {
            let mut response = send(
                method,
                path,
                None,
                Answered {
                    status: r.status,
                    body: serde_json::json!({ "error": r.error, "errors": [r.message] }),
                    code: Some(r.code),
                },
            );
            if let Some(w) = r
                .www_authenticate
                .as_deref()
                .and_then(|w| HeaderValue::from_str(w).ok())
            {
                response.headers_mut().insert(header::WWW_AUTHENTICATE, w);
            }
            if r.nonce_wanted {
                if let Ok(v) =
                    HeaderValue::from_str(&services.keys.issue_nonce())
                {
                    response.headers_mut().insert("dpop-nonce", v);
                }
            }
            return Err(Box::new(response));
        }
    };
    let query = parse_query(query_text);
    let path = trimmed(path);
    let wanted = match (
        operations::find(method.as_str(), path),
        tables::action_route(method.as_str(), path),
    ) {
        (Some(row), _) => Wanted::Operation(row),
        (None, Some((route, action))) => Wanted::Unknown(route, action),
        (None, None) => Wanted::Nothing,
    };
    if let Wanted::Operation(row) = wanted {
        if let Some(refused) = refused(
            services,
            method,
            row,
            &query,
            headers,
            &body,
            caller.as_deref(),
        ) {
            return Err(Box::new(named(caller, refused)));
        }
    }
    Ok(Admitted {
        caller,
        body,
        query,
        root,
        wanted,
    })
}

/// `res.locals.apiCaller`: the call log's row names the token's subject.
fn named(caller: Option<Box<Caller>>, mut response: Response) -> Response {
    if let Some(c) = caller.as_deref() {
        sts_http::call_log::set_api_caller(&c.name, c.owner);
    }
    response.extensions_mut().insert(ApiCaller(caller));
    response
}

/// What was let in, carried out.
#[tracing::instrument(level = "debug", skip_all)]
fn act(services: &Services, asked: &Asked, admitted: Admitted) -> Response {
    let Asked {
        method,
        path,
        original_url,
        headers,
        ..
    } = asked;
    let Admitted {
        caller,
        body,
        query,
        root,
        wanted,
    } = admitted;
    // WHO IS WRITING (#2971), for every write the handler below makes. This
    // function does not suspend, so the thread's principal is its own.
    let read = *method == Method::GET || *method == Method::HEAD;
    let writing = ProtectedFields::enter(gate::write_principal(
        services.gate_ports.as_ref(),
        &realm::current_id(),
        read,
        caller.as_deref(),
    ));
    let mut response = match &wanted {
        Wanted::Operation(row) => run(
            services,
            method,
            row,
            &query,
            headers,
            &body,
            &root,
            caller.as_deref(),
        ),
        Wanted::Unknown(route, action) => unknown_action(
            services, method, route, action, &query, headers, &body,
        ),
        Wanted::Nothing => match methods_at(trimmed(path)) {
            listed if listed.is_empty() => {
                express_404(method, &original_url_path(original_url))
            }
            listed => sts_http::method_refusal::refused(&listed),
        },
    };
    // A PROTECTED FIELD THE DIRECTORY REFUSED (#2971): whatever answer the
    // action built around the refusal, the caller is told it was not
    // allowed, and why, as every other refusal of this gate is.
    if let Some(refused) = writing
        .refused()
        .filter(|_| response.status().is_client_error())
    {
        response = send(
            method,
            path,
            None,
            Answered {
                status: 403,
                body: serde_json::json!({
                    "error": "forbidden",
                    "errors": [format!(
                        "{} Ask with a token carrying admin:write whose \
                         subject holds ADMIN_WRITE (grant the console role \
                         on /admin/rbac, or make an application a member of \
                         ADMIN_WRITE on /admin/roles).",
                        refused.sentence
                    )],
                }),
                code: Some(codes::STS_API_0152),
            },
        );
    }
    drop(writing);
    named(caller, response)
}

/// A path without the slashes it may end in.
fn trimmed(path: &str) -> &str {
    if path.len() > 1 {
        path.trim_end_matches('/')
    } else {
        path
    }
}

/// The methods the operations at a path have (`methodsFor()`), an action's
/// catch-all among them.
fn methods_at(path: &str) -> Vec<&'static str> {
    sts_http::method_refusal::ORDER
        .into_iter()
        .filter(|verb| {
            operations::find(verb, path).is_some()
                || tables::action_route(verb, path).is_some()
        })
        .collect()
}

fn original_url_path(url: &str) -> String {
    url.split('?').next().unwrap_or(url).to_string()
}

fn express_404(method: &Method, path: &str) -> Response {
    let mut response = sts_http::html(sts_http::express::error_document(
        &format!("Cannot {} {}", method, sts_http::express::escape_html(path)),
    ));
    *response.status_mut() = StatusCode::NOT_FOUND;
    response
}

/// The setup operations of a realm.
#[tracing::instrument(level = "debug", skip(services))]
pub fn setup<'a>(services: &'a Services, realm: &'a str) -> Setup<'a> {
    Setup {
        settings: &services.settings,
        mode: &services.mode,
        lifecycle: &services.lifecycle,
        registry: &services.registry,
        facts: &services.facts,
        ports: services.setup_ports.as_ref(),
        realm,
    }
}

#[allow(clippy::too_many_arguments)]
fn unknown_action(
    services: &Services,
    method: &Method,
    route: &tables::ActionRoute,
    action: &str,
    query: &Query,
    headers: &HeaderMap,
    body: &Json,
) -> Response {
    let path = route.route.replace(":action", action);
    // The query and headers are the route's: an unknown action declares
    // nothing of its own, so the route's first action's parameters are
    // the ones it shares.
    let shared = route.actions.first().and_then(|a| {
        operations::find(&route.method, &route.route.replace(":action", a))
    });
    if let Some(row) = shared {
        if let Err(r) =
            request::check_shape(row, query, headers.keys().map(|k| k.as_str()))
        {
            return send(
                method,
                &path,
                None,
                refusal(r.status, r.code, r.errors),
            );
        }
    }
    if let Some(helpers) = &route.console_actions {
        if helpers.iter().any(|h| h == action) {
            return send(
                method,
                &path,
                None,
                refusal(404, codes::STS_API_0128, vec![format!(
                    "\"{}\" is a form helper of the admin console, at {}. It writes nothing; the act it leads to is \
                     an operation here.",
                    action,
                    route.route.replacen(BASE, &format!("{}/console", BASE), 1).replace(":action", action)
                )]),
            );
        }
        return send(
            method,
            &path,
            None,
            refusal(
                400,
                codes::STS_API_0130,
                vec![crate::setup::unknown_action(action, &route.actions)],
            ),
        );
    }
    let realm_id = realm::current_id();
    let answered = match handler_of_route(&route.route) {
        Some(Handler::Transactions) => refusal(
            400,
            codes::STS_TXN_0028,
            vec![crate::setup::unknown_action(action, &route.actions)],
        ),
        Some(Handler::ConfigAction) => {
            setup(services, &realm_id).config_action(action, body)
        }
        Some(Handler::RealmsAction) => {
            setup(services, &realm_id).realms_action(action, body)
        }
        Some(Handler::Family) => {
            let root = base_of(services, headers, false);
            let realm_base =
                format!("{}{}", root, services.registry.current_prefix());
            let asked = crate::families::Asked {
                operation_id: "",
                family: crate::families::family_of(&path),
                path: &path,
                action,
                query,
                body,
                caller: None,
                base: &realm_base,
                setup: None,
            };
            match services.families.answer(&asked) {
                Some(a) if is_drawing(query, &a) => return drawing(&a.body),
                Some(a) => a,
                None => return express_404(method, &path),
            }
        }
        Some(Handler::View) => {
            let s = setup(services, &realm_id);
            let root = base_of(services, headers, false);
            let realm_base =
                format!("{}{}", root, services.registry.current_prefix());
            let asked = crate::families::Asked {
                operation_id: "",
                family: crate::families::family_of(&path),
                path: &path,
                action,
                query,
                body,
                caller: None,
                base: &realm_base,
                setup: Some(&s),
            };
            match s.ports.view(&asked) {
                Some(a) => a,
                None => return express_404(method, &path),
            }
        }
        Some(Handler::UsersAction) => {
            match crate::setup::users_action(
                &setup(services, &realm_id),
                action,
                body,
                None,
            ) {
                Some(a) => a,
                None => return express_404(method, &path),
            }
        }
        Some(Handler::GroupsAction) => {
            match crate::setup::groups_action(
                &setup(services, &realm_id),
                action,
                body,
                None,
            ) {
                Some(a) => a,
                None => return express_404(method, &path),
            }
        }
        Some(Handler::ApplicationsAction) => {
            match crate::applications::action(
                &setup(services, &realm_id),
                action,
                body,
                None,
            ) {
                Some(a) => a,
                None => return express_404(method, &path),
            }
        }
        _ => {
            tracing::info!(
                "admin-api: {} {} is not ported to this runtime yet.",
                method,
                path
            );
            return express_404(method, &path);
        }
    };
    send(method, &path, None, answered)
}

/// Why an operation's request may not act, where something says so: the
/// query, the headers and the body its model declares, and then what
/// [`refused_before_acting`] asks.
fn refused(
    services: &Services,
    method: &Method,
    row: &'static OperationRow,
    query: &Query,
    headers: &HeaderMap,
    body: &Json,
    caller: Option<&Caller>,
) -> Option<Response> {
    let table_row = tables::row(row.id);
    if *method == Method::GET {
        if let Some(twin) = table_row.and_then(|r| r.console_twin.as_ref()) {
            if query.get("format").and_then(Json::as_str) == Some("svg") {
                return Some(send(
                    method,
                    row.path,
                    Some(row),
                    refusal(400, codes::STS_API_0129, vec![format!(
                        "The drawing is the admin console's: ask {}?format=svg. This operation answers the data alone.",
                        twin
                    )]),
                ));
            }
        }
    }
    if let Err(r) =
        request::check_shape(row, query, headers.keys().map(|k| k.as_str()))
    {
        return Some(send(
            method,
            row.path,
            Some(row),
            refusal(r.status, r.code, r.errors),
        ));
    }
    if *method != Method::GET {
        if let Some(r) = request::check_body(row, body) {
            return Some(send(
                method,
                row.path,
                Some(row),
                refusal(r.status, r.code, r.errors),
            ));
        }
        // THE BODY AS ITS MODEL TYPE (D15). A body the schema admitted may
        // still not read as the model's `Body` — Node enforces no
        // `required` at the door (`structureOnly()`), and the handler
        // refuses a missing member in its own words — so a miss is noted,
        // not answered.
        let mut typed = body.clone();
        if let Some(o) = typed.as_object_mut() {
            o.shift_remove("action");
        }
        let read = match row.kind {
            Kind::Management => {
                sts_model::api::management::read_body(row.id, &typed)
            }
            Kind::Console => sts_model::api::console::read_body(row.id, &typed),
        };
        if let Some(Err(e)) = read {
            tracing::debug!(
                "admin-api: {}'s body does not read as its model type: {}",
                row.id,
                e
            );
        }
    }
    if *method == Method::POST {
        if let Some(refused) = refused_before_acting(
            services, method, row, table_row, headers, caller,
        ) {
            return Some(refused);
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn run(
    services: &Services,
    method: &Method,
    row: &'static OperationRow,
    query: &Query,
    headers: &HeaderMap,
    body: &Json,
    root: &str,
    caller: Option<&Caller>,
) -> Response {
    let table_row = tables::row(row.id);
    let realm_id = realm::current_id();
    let Some(handler) = handler_of(row.operation) else {
        tracing::info!(
            "admin-api: {} {} ({}) is not ported to this runtime yet.",
            method,
            row.path,
            row.id
        );
        return express_404(method, row.path);
    };
    let action = table_row.and_then(|r| r.action.clone()).unwrap_or_default();
    let s = setup(services, &realm_id);
    let realm_base = format!("{}{}", root, services.registry.current_prefix());
    let answered = match handler {
        Handler::Index => Answered {
            status: 200,
            body: index(services, &realm_base),
            code: None,
        },
        Handler::OpenApi => Answered {
            status: 200,
            body: document::served(
                Kind::Management,
                &realm_base,
                &services.version.version,
                gate_required(services),
            ),
            code: None,
        },
        Handler::ConsoleOpenApi => Answered {
            status: 200,
            body: document::served(
                Kind::Console,
                &realm_base,
                &services.version.version,
                gate_required(services),
            ),
            code: None,
        },
        Handler::ConsoleOperations => Answered {
            status: 200,
            body: serde_json::json!({ "operations": summaries(true) }),
            code: None,
        },
        Handler::Config => s.config_json(),
        Handler::ConfigAction => s.config_action(&action, body),
        // `transactions.rs` answers every one of them before this, so
        // nothing here may say that one was redeemed.
        Handler::Transactions => {
            return express_404(method, row.path);
        }
        Handler::TlsConnection => {
            let mut asked = Response::new(Body::empty());
            asked
                .extensions_mut()
                .insert(ConnectionAsked { base: realm_base });
            return asked;
        }
        Handler::Mode => {
            let mut answered = s.mode_json();
            if let Some(o) = answered.body.as_object_mut() {
                o.insert(
                    "dualControl".into(),
                    crate::console::dual_control(services),
                );
                o.insert(
                    "databaseCredential".into(),
                    services.console.database_credential(),
                );
            }
            answered
        }
        Handler::Realms => s.realms_json(root, query),
        Handler::RealmsAction => {
            let answered = s.realms_action(&action, body);
            let retires = answered.body.get(crate::setup::RETIRES);
            if let Some(id) = retires.and_then(Json::as_str) {
                let mut asked = Response::new(Body::empty());
                asked.extensions_mut().insert(RetireAsked {
                    realm: id.to_string(),
                });
                return asked;
            }
            answered
        }
        Handler::Status => s.status_json(),
        Handler::Applications => {
            match crate::applications::list(&s, query, &realm_base) {
                Some(a) => a,
                None => {
                    tracing::info!(
                        "admin-api: {} {}?application= ({}) is not ported to \
                     this runtime yet.",
                        method,
                        row.path,
                        row.id
                    );
                    return express_404(method, row.path);
                }
            }
        }
        Handler::ApplicationsAction => {
            match crate::applications::action(&s, &action, body, caller) {
                Some(a) => a,
                None => return express_404(method, row.path),
            }
        }
        Handler::Family => {
            let asked = crate::families::Asked {
                operation_id: row.id,
                family: crate::families::family_of(row.path),
                path: row.path,
                action: &action,
                query,
                body,
                caller,
                base: &realm_base,
                setup: Some(&s),
            };
            match services.families.answer(&asked) {
                Some(a) if is_drawing(query, &a) => return drawing(&a.body),
                Some(a) if is_file(row.operation, &a) => {
                    return file(row, &a.body)
                }
                Some(a) => a,
                None => {
                    tracing::info!(
                        "admin-api: {} {} ({}) has no family to answer it \
                         in this process.",
                        method,
                        row.path,
                        row.id
                    );
                    return express_404(method, row.path);
                }
            }
        }
        Handler::UsersAction => {
            match crate::setup::users_action(&s, &action, body, caller) {
                Some(a) => a.with_links_below(&realm_base),
                None => return express_404(method, row.path),
            }
        }
        Handler::View => {
            let asked = crate::families::Asked {
                operation_id: row.id,
                family: crate::families::family_of(row.path),
                path: row.path,
                action: &action,
                query,
                body,
                caller,
                base: &realm_base,
                setup: Some(&s),
            };
            match s.ports.view(&asked) {
                Some(a) => a,
                None => {
                    tracing::info!(
                        "admin-api: {} {} ({}) has nothing to answer it in \
                         this process.",
                        method,
                        row.path,
                        row.id
                    );
                    return express_404(method, row.path);
                }
            }
        }
        Handler::Later => {
            let later = Later {
                operation_id: row.id,
                query: query.clone(),
                base: realm_base.clone(),
                actor: caller.map(|c| c.name.clone()).unwrap_or_default(),
                bytes: Default::default(),
            };
            let mut asked = Response::new(Body::empty());
            let held = Arc::new(Mutex::new(Some((row, later))));
            asked.extensions_mut().insert(Asking(held));
            return asked;
        }
        Handler::GroupsAction => {
            match crate::setup::groups_action(&s, &action, body, caller) {
                Some(a) => a,
                None => return express_404(method, row.path),
            }
        }
        Handler::Me => Answered {
            status: 200,
            body: crate::console::me_json(services, caller),
            code: None,
        },
        Handler::ConsoleShell => {
            let me = crate::console::me_json(services, caller);
            let gate = crate::console::console_gate_of(&me);
            let username = caller
                .filter(|c| c.kind == "person")
                .map(|c| c.name.clone())
                .unwrap_or_default();
            Answered {
                status: 200,
                body: crate::console::shell_json(
                    services,
                    &gate,
                    root,
                    headers,
                    &username,
                    query.get("catalogs").and_then(Json::as_str)
                        == Some("files"),
                ),
                code: None,
            }
        }
        Handler::ConsoleDashboard => {
            let status = s.status_json();
            let authority = caller.map(|c| {
                if c.realm == gate::DEFAULT_REALM {
                    "service"
                } else {
                    "realm"
                }
            });
            Answered {
                status: status.status,
                body: crate::console::dashboard_json(
                    services,
                    status.body,
                    &realm_base,
                    authority,
                ),
                code: status.code,
            }
        }
        Handler::Announcements => Answered {
            status: 200,
            body: services.console.announcements(
                "admin-console",
                query
                    .get("since")
                    .and_then(|v| match v {
                        Json::Number(n) => n.as_f64(),
                        Json::String(t) => t.trim().parse::<f64>().ok(),
                        _ => None,
                    })
                    .filter(|n| n.is_finite())
                    .map_or(0, |n| n as i64),
            ),
            code: None,
        },
    };
    // `res.locals.ownerProjection`: an owner's read is shown what its
    // kind's projection keeps of the answer.
    let mut answered = answered;
    if answered.status == 200 {
        if let Some(projected) =
            caller.and_then(|c| c.owned.as_ref()).and_then(|o| {
                crate::gate::owner_projection(&o.project, &answered.body)
            })
        {
            answered.body = projected;
        }
    }
    if (200..300).contains(&answered.status) {
        answered.body = in_callers_language(row, headers, answered.body);
    }
    // A console view asked for as a drawing alone (`sendPicture()`).
    if row.kind == Kind::Console && answered.status == 200 {
        if let Json::String(svg) = answered.body {
            return picture(svg);
        }
    }
    send(method, row.path, Some(row), answered)
}

/// A drawing, as a document of its own.
fn picture(svg: String) -> Response {
    let mut response = Response::new(Body::from(svg));
    let h = response.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("image/svg+xml; charset=utf-8"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(header::VARY, HeaderValue::from_static("Accept-Language"));
    response
}

/// THE PROSE THE SERVER WROTE INTO THE VIEW, IN THE CALLER'S LANGUAGE
/// (#543, `sendJson()`): only when the request names one in
/// `Accept-Language`, only for a success, and never in an OpenAPI document
/// (`translatesAnswer()`).
fn in_callers_language(
    row: &'static OperationRow,
    headers: &HeaderMap,
    body: Json,
) -> Json {
    let asked =
        header_text(headers, "accept-language").filter(|h| !h.is_empty());
    match asked {
        Some(header) if !row.path.ends_with("/openapi.json") => {
            crate::prose::Prose::shared().translate_view(
                body,
                header,
                &prose_route(row),
            )
        }
        _ => body,
    }
}

/// The recent sign-in (`refuseStaleSignIn()`, RFC 9470) and then the write
/// budget (`overWriteBudget()`), after the body is known to be well formed
/// and before anything acts, so a refused request spends no budget.
fn refused_before_acting(
    services: &Services,
    method: &Method,
    row: &'static OperationRow,
    table_row: Option<&tables::Row>,
    headers: &HeaderMap,
    caller: Option<&Caller>,
) -> Option<Response> {
    let now = (services.now)();
    let program = |c: &Caller| {
        c.kind == "application"
            || services.gate_ports.is_service_account(&c.realm, &c.name)
    };
    let stale = crate::acts::needs_recent_sign_in(
        row,
        table_row,
        caller.is_some_and(|c| c.security_change),
    )
    .then(|| {
        crate::acts::stale_sign_in(&services.settings, caller, program, now)
    })
    .flatten();
    if let Some(max_age) = stale {
        let dpop =
            gate::presented_token_of(header_text(headers, "authorization")).1
                == "dpop";
        let mut response = send(
            method,
            row.path,
            Some(row),
            Answered {
                status: 401,
                body: serde_json::json!({
                    "ok": false,
                    "error": "insufficient_user_authentication",
                    "errors": ["Sign in again to make this change."],
                }),
                code: Some(codes::STS_API_0145),
            },
        );
        if let Ok(v) = HeaderValue::from_str(&format!(
            "{} error=\"insufficient_user_authentication\", max_age={}",
            if dpop { "DPoP" } else { "Bearer" },
            max_age
        )) {
            response.headers_mut().insert(header::WWW_AUTHENTICATE, v);
        }
        return Some(response);
    }
    let seconds = crate::acts::over_write_budget(
        &services.settings,
        services.acts.as_ref(),
        row,
        table_row,
        caller,
        program,
        now,
    )?;
    let mut response = send(
        method,
        row.path,
        Some(row),
        refusal(
            429,
            codes::STS_API_0148,
            vec![crate::acts::over_budget_sentence(row, seconds)],
        ),
    );
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from(seconds));
    Some(response)
}

/// `res.locals.proseRoute`: the route an operation is registered under
/// (an `:action` route's pattern), or for a console twin the route of the
/// management operation it answers the prose of.
fn prose_route(row: &OperationRow) -> String {
    let of =
        |r: &tables::Row| r.route.clone().unwrap_or_else(|| r.path.clone());
    if row.kind == Kind::Console {
        if let Some(of_twin) = tables::tables()
            .rows
            .iter()
            .find(|r| r.console_twin.as_deref() == Some(row.path))
        {
            return of(of_twin);
        }
    }
    tables::row(row.id).map_or_else(|| row.path.to_string(), of)
}

fn gate_required(services: &Services) -> bool {
    services
        .mode
        .value_in_force("adminApi.authRequired")
        .as_bool()
}

/// `GET /admin-api`: what this API is and every operation it offers.
fn index(services: &Services, base: &str) -> Json {
    let v = &services.version;
    let mut out = Map::new();
    out.insert("name".into(), Json::from("IYA STS management API"));
    out.insert("version".into(), Json::from(v.version.as_str()));
    if !v.build.is_empty() {
        out.insert("build".into(), Json::from(v.build.as_str()));
    }
    out.insert("release".into(), Json::Bool(v.release));
    if !v.commit.is_empty() {
        out.insert("commit".into(), Json::from(v.commit.as_str()));
    }
    out.insert("builtAt".into(), Json::from(v.built_at.as_str()));
    out.insert("stamped".into(), Json::Bool(v.stamped));
    out.insert(
        "openapi".into(),
        Json::from(format!("{}{}/openapi.json", base, BASE)),
    );
    out.insert("protected".into(), Json::Bool(gate_required(services)));
    out.insert(
        "docs".into(),
        Json::from(format!("{}/admin/api-explorer", base)),
    );
    out.insert("console".into(), Json::from(format!("{}/admin", base)));
    out.insert("operations".into(), Json::Array(summaries(false)));
    Json::Object(out)
}
