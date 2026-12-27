// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The PEP's endpoints, decided by ONE handler whatever the transport — two
//! listeners that answered differently would be two enforcement points
//! sharing a process.
//!
//! ```text
//! GET  /              what this PEP is, what it holds, what it has enforced
//! GET  /protected     THE RESOURCE. 200 or 403, decided here
//! POST /notify        the PDP's nudge: pull now (HTTPS only)
//! GET  /healthcheck   liveness, never whether the policy is current
//! GET  /crl/<name>    this PEP's own credential's CRLs (#174)
//! POST /access/v1/evaluation, /access/v1/evaluations,
//! GET  /.well-known/authzen-configuration
//!                     the AuthZEN edge PDP (#1179), `authzen.rs`
//! ```
//!
//! `GET /protected` IS THE DEMONSTRATION PEP since #596: the service's own
//! `GET /xacml/protected` and its `xacml.pepBias` were deleted (the runtime
//! ships no demonstration code), and this is the same thing in the place a
//! PEP lives — the request built from `subject`, `resource` and `action`
//! through the one builder, the bias as this PEP's option (`PEP_BIAS`), and
//! section 7.2's obligation rule (`enforce.rs`).

use std::sync::{Arc, Mutex, OnceLock};

use axum::body::Body;
use axum::http::{header, HeaderValue, Method, Request, Response, StatusCode};
use indexmap::IndexMap;
use regex::Regex;
use serde_json::{json, Value};
use sts_core::log::tag;
use sts_core::version::VersionInfo;
use sts_xacml::builder::{vocabulary, AuthorizationRequest};
use sts_xacml::model::{attribute, category, types, Decision};
use sts_xacml::pdp::{AttributeResolver, EvaluationOptions, Pdp};
use sts_xacml::policy::PolicyNode;
use sts_xacml::request::{ResolvedObligation, Status};

/// THE PROCESS RUNTIME, for work a request starts and must outlive it
/// (2026-11-16). A listener worker owns a current-thread runtime and polls
/// it only while it serves a connection (`listener_pool.rs`), so a task
/// `tokio::spawn`ed from a handler there is frozen the moment that
/// connection's job returns. The nudge's pull was: `POST /notify` was
/// answered 204, the pull it spawned never ran to its end, and
/// `lastNudgeAt` stayed empty while the polls went on
/// (`sts_xacml_remote_pep.js` section 6, the first local run of that day).
/// Set once by `main.rs` from inside the process runtime.
static PROCESS_RUNTIME: OnceLock<tokio::runtime::Handle> = OnceLock::new();

/// Records the runtime this is called on as the process's own. Called once,
/// first thing in `start()`.
pub fn remember_process_runtime() {
    let _ = PROCESS_RUNTIME.set(tokio::runtime::Handle::current());
}

/// Spawns `work` on the process runtime, which is always driven, rather
/// than on whichever listener worker's runtime the caller is on; with none
/// remembered (a unit test) on the current one.
fn spawn_on_process<F>(work: F)
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    match PROCESS_RUNTIME.get() {
        Some(handle) => {
            handle.spawn(work);
        }
        None => {
            tokio::spawn(work);
        }
    }
}

use crate::agent_edge::{Actors, AgentRefusal};
use crate::audit::{self, Audit, Record};
use crate::authzen::{self, Reply};
use crate::enforce::{Enforcer, Outcome};
use crate::listener::{HttpsListener, Transport};
use crate::nudge_auth::NudgeAuth;
use crate::options::Options;
use crate::pip::RemotePip;
use crate::sync::{Policies, Sync};

/// The attribute prefix the service's PIP answers beside the bare name.
const PIP_PREFIX: &str = "urn:sts:xacml:attribute:";

/// A decision as `/protected` reports it.
struct Answer {
    decision: Decision,
    status: Status,
    obligations: Vec<ResolvedObligation>,
    advice: Vec<ResolvedObligation>,
    policy_identifiers: Vec<Value>,
    note: Option<&'static str>,
    pip: Option<Value>,
}

/// The PEP: what it holds, how it decides, and what it reports.
pub struct Pep {
    pub options: Options,
    pub version: VersionInfo,
    pub sync: Arc<Sync>,
    pub(crate) pip: RemotePip,
    pub(crate) pdp: Pdp,
    pub listener: Arc<HttpsListener>,
    /// The decision records' queue (#1827).
    pub audit: Arc<Audit>,
    last_pip_report: Mutex<Option<Value>>,
    crl_name: Option<Regex>,
    /// Whether a nudge is the PDP's (#2397): its key set and the `jti`s
    /// seen.
    nudge_auth: NudgeAuth,
}

fn json_response(status: StatusCode, body: &Value) -> Response<Body> {
    let text =
        serde_json::to_string_pretty(body).unwrap_or_else(|_| "{}".to_string());
    let mut response = Response::new(Body::from(text));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// An AuthZEN reply as a response: indented where the service indents.
fn reply_response(reply: &Reply) -> Response<Body> {
    let text = if reply.pretty {
        serde_json::to_string_pretty(&reply.body)
    } else {
        serde_json::to_string(&reply.body)
    }
    .unwrap_or_else(|_| "{}".to_string());
    let mut response = Response::new(Body::from(text));
    *response.status_mut() =
        StatusCode::from_u16(reply.status).unwrap_or(StatusCode::OK);
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn status_json(status: &Status) -> Value {
    match &status.message {
        Some(message) => json!({ "code": status.code.uri(),
                                 "message": message }),
        None => json!({ "code": status.code.uri() }),
    }
}

impl Pep {
    /// The realm's key set fetched ahead of the next nudge (#2559,
    /// `NudgeAuth::warm`), called from the poll. Nothing is fetched while
    /// this PEP is unregistered (the realm may not exist yet) or has no
    /// notify URL in force (nothing will nudge it).
    pub async fn warm_nudge_keys(&self) {
        let now = self.options.now();
        if now.notify_url.is_empty() || self.sync.registered_name().is_none() {
            return;
        }
        self.nudge_auth
            .warm(&self.options.pdp_url, now.poll_interval_ms)
            .await;
    }

    /// The enforcement rule with the bias in force now (#1760: the service
    /// may set it while this PEP runs).
    pub(crate) fn enforcer(&self) -> Enforcer {
        Enforcer::new(self.options.now().bias)
    }
}

impl Pep {
    pub fn new(
        options: Options,
        version: VersionInfo,
        sync: Arc<Sync>,
        pip: RemotePip,
        listener: Arc<HttpsListener>,
    ) -> Pep {
        // The decision records' queue (#1827), built from the same options
        // so it reads the same managed settings.
        let audit = Arc::new(Audit::new(&options));
        let nudge_auth = NudgeAuth::new(sync.client().clone());
        Pep {
            options,
            version,
            sync,
            pip,
            pdp: Pdp::new(),
            listener,
            audit,
            last_pip_report: Mutex::new(None),
            crl_name: Regex::new(r"(?i)^[a-z0-9-]+\.crl$").ok(),
            nudge_auth,
        }
    }

    /// ONE HANDLER FOR BOTH LISTENERS. No `instrument` on it: it is the hot
    /// path of the container and would drown its log.
    ///
    /// **HEAD IS GET WITHOUT THE BODY (#1830)** for `/`, `/healthcheck`,
    /// `/crl/<name>` and the AuthZEN metadata: the same status and headers,
    /// `Content-Length` the GET's, no body. **Not for `/protected`**, whose
    /// GET is a DECISION — the PIP asked at the PDP, the enforcement counted
    /// and reported on the heartbeat — and a HEAD is what a monitor or a
    /// link checker sends without meaning one; it stays the generic 404, as
    /// every other method this handler does not answer. **Not for the
    /// Search and Access Request paths either** (#1205): a GET of one of
    /// them is 403, and rewriting HEAD to GET would tell a monitor the edge
    /// answers a profile it does not hold. Those HEADs stay 404, and the
    /// body is still stripped.
    pub async fn handle(
        self: Arc<Self>,
        mut request: Request<Body>,
    ) -> Response<Body> {
        if request.method() != Method::HEAD {
            return self.answer(request).await;
        }
        let path = request.uri().path().to_string();
        if path != "/protected" && !authzen::head_is_absent(&path) {
            *request.method_mut() = Method::GET;
        }
        let response = self.answer(request).await;
        let (mut parts, body) = response.into_parts();
        // Every answer here is a small document already in memory (a CRL
        // file read whole), so it is measured rather than streamed.
        let length = axum::body::to_bytes(body, usize::MAX)
            .await
            .map(|b| b.len())
            .unwrap_or(0);
        if parts.status != StatusCode::NO_CONTENT {
            parts
                .headers
                .insert(header::CONTENT_LENGTH, HeaderValue::from(length));
        }
        Response::from_parts(parts, Body::empty())
    }

    /// Every method but HEAD, which [`Self::handle`] answers through this.
    async fn answer(self: Arc<Self>, request: Request<Body>) -> Response<Body> {
        let method = request.method().clone();
        let uri = request.uri().clone();
        let path = uri.path().to_string();
        let transport = request
            .extensions()
            .get::<Transport>()
            .cloned()
            .unwrap_or_default();
        if transport.crl_only
            && !(method == Method::GET && path.starts_with("/crl/"))
        {
            // THE CRL-ONLY LISTENER (2026-11-14) answers this PEP's own
            // credential's lists and nothing else: the decision API, the
            // nudge and the AuthZEN edge PDP are on HTTPS.
            tracing::info!(
                "{}xacml-pep: {} {} reached the CRL-only plain-HTTP \
                 listener, which serves GET /crl/<name> alone.",
                tag("STS-XPEP-0114"),
                method,
                path
            );
            return json_response(
                StatusCode::NOT_FOUND,
                &json!({
                    "error": "not_found",
                    "error_description": "This plain-HTTP port serves only \
                        this PEP's own credential's CRLs, GET /crl/<name>. \
                        The decision API, POST /notify and the AuthZEN edge \
                        PDP answer on the HTTPS listener."
                }),
            );
        }
        // Search and the Access Request profile, before admission and
        // before a body is read (#1205). A turned-off edge still says the
        // API is off. The CRL-only listener has already answered 404.
        if let Some(reply) = authzen::refused_here(method.as_str(), &path) {
            let catalogue = self.sync.catalogue();
            if let Some(off) = self.authzen_off(&catalogue) {
                return reply_response(&off);
            }
            return reply_response(&reply);
        }
        if method == Method::POST
            && (path == authzen::EVALUATION_PATH
                || path == authzen::EVALUATIONS_PATH)
        {
            // `X-Request-ID` ECHOED on every answer, a refusal included,
            // when it is a token this PDP will reflect (section 10.1).
            let id = authzen::request_id(
                request
                    .headers()
                    .get("x-request-id")
                    .and_then(|v| v.to_str().ok()),
            );
            let batch = path == authzen::EVALUATIONS_PATH;
            // Read before the body consumes the request (#936).
            let content_type = request
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .map(|v| v.to_string());
            let limit = if batch {
                self.options
                    .now()
                    .max_body_bytes
                    .max(self.sync.catalogue().settings.max_body_bytes + 1)
            } else {
                self.options.now().max_body_bytes
            };
            let body = axum::body::to_bytes(request.into_body(), limit)
                .await
                .map(|b| b.to_vec())
                .map_err(|_| ());
            let reply = self
                .authzen_post(
                    batch,
                    &transport,
                    content_type.as_deref(),
                    body,
                    id.as_deref().unwrap_or(""),
                )
                .await;
            let mut response = reply_response(&reply);
            if let Some(id) = id.and_then(|i| HeaderValue::from_str(&i).ok()) {
                response.headers_mut().insert("x-request-id", id);
            }
            return response;
        }
        if method == Method::GET && path == authzen::METADATA_PATH {
            // `Host`, else the URI's authority (#1830): an HTTP/2 client
            // sends `:authority` and no `Host`, and hyper puts it in the URI.
            let host = request
                .headers()
                .get(header::HOST)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string)
                .or_else(|| uri.authority().map(|a| a.as_str().to_string()));
            let reply = self.authzen_metadata(&transport, host.as_deref());
            return reply_response(&reply);
        }
        let mut query: IndexMap<String, String> = IndexMap::new();
        if let Some(raw) = uri.query() {
            let url = format!("http://localhost/?{}", raw);
            if let Ok(parsed) = reqwest::Url::parse(&url) {
                for (key, value) in parsed.query_pairs() {
                    query.insert(key.into_owned(), value.into_owned());
                }
            }
        }
        if method == Method::GET && path == "/healthcheck" {
            // LIVENESS ONLY: a stale PEP is working, and a healthcheck that
            // failed on staleness would turn a PDP outage into a restart
            // loop.
            return json_response(
                StatusCode::OK,
                &json!({ "message": "Success" }),
            );
        }
        if method == Method::GET && (path == "/" || path.is_empty()) {
            return json_response(StatusCode::OK, &self.overview());
        }
        if method == Method::GET && path == "/protected" {
            let (status, body) = self.protected_resource(&query).await;
            return json_response(status, &body);
        }
        if method == Method::GET {
            if let Some(name) = path.strip_prefix("/crl/") {
                return match self.crl_document(name) {
                    Some(document) => {
                        let mut response = Response::new(Body::from(document));
                        response.headers_mut().insert(
                            header::CONTENT_TYPE,
                            HeaderValue::from_static("application/pkix-crl"),
                        );
                        response
                    }
                    None => {
                        tracing::info!(
                            "{}xacml-pep: no such CRL: {}",
                            tag("STS-XPEP-0009"),
                            path
                        );
                        json_response(
                            StatusCode::NOT_FOUND,
                            &json!({ "error": "not_found" }),
                        )
                    }
                };
            }
        }
        if method == Method::POST && path == "/notify" && !transport.https {
            // THE NUDGE IS HTTPS ONLY (2026-11-14, rcbj: "Let's assume
            // always HTTPS"). The service never dials an http:// notify
            // URL, so a nudge over plain HTTP is not the PDP's; refused
            // where a PEP that still answered it would be answering anybody
            // on the network.
            tracing::info!(
                "{}xacml-pep: POST /notify over plain HTTP was refused; the \
                 nudge is answered on the HTTPS listener only.",
                tag("STS-XPEP-0112")
            );
            return json_response(
                StatusCode::NOT_FOUND,
                &json!({
                    "error": "not_found",
                    "error_description": "POST /notify is answered on this \
                        PEP's HTTPS listener only; the PDP nudges over https."
                }),
            );
        }
        if method == Method::POST && path == "/notify" {
            // THE NUDGE: answered 204 IMMEDIATELY and pulled after. The
            // signature check below makes no round trip to the PDP while
            // the key set is fresh, and the poll keeps it fresh
            // (`warm_nudge_keys`, #2559): a fetch here is inside the PDP's
            // own timeout, and a slow one had the PDP record a nudge this
            // PEP acted on as undelivered. What
            // changed is discovered by pulling from this PEP's own
            // configured PDP; the body tells this PEP nothing about policy.
            // SINCE #2397 (rcbj, 2026-12-01) ONLY A SIGNED NUDGE IS ACTED
            // ON: the body's `jws`, verified against the realm's key set
            // fetched from this PEP's own PDP, addressed to this PEP, from
            // its PDP's realm, fresh and never seen before
            // (`nudge_auth.rs`). Anything else is 401 and pulls nothing;
            // the poll converges as it always has. `full` (a Sync from the
            // console) is read from the verified claims alone, and a full
            // pull is still honoured at most once a poll interval.
            let body = axum::body::to_bytes(request.into_body(), 4096)
                .await
                .map(|b| b.to_vec())
                .unwrap_or_default();
            let mut names = vec![self.options.name.clone()];
            if let Some(registered) = self.sync.registered_name() {
                names.push(registered);
            }
            let admitted = self
                .nudge_auth
                .admit(&body, &self.options.pdp_url, &names)
                .await;
            let asked_full = match admitted {
                Ok(admitted) => admitted.full,
                Err(refused) => {
                    self.nudge_auth.say(&refused);
                    return json_response(
                        StatusCode::UNAUTHORIZED,
                        &json!({
                            "error": "invalid_nudge",
                            "error_description": "This PEP acts only on a \
                                nudge its PDP signed; this one was refused \
                                and nothing was pulled. The PEP converges \
                                by polling."
                        }),
                    );
                }
            };
            let full = asked_full && self.sync.claim_full_pull();
            if asked_full && !full {
                tracing::info!(
                    "{}xacml-pep: a full pull was asked for within a poll \
                     interval of the last one; pulling as usual instead.",
                    tag("STS-XPEP-0120")
                );
            }
            tracing::info!(
                "xacml-pep: nudged by the PDP; pulling {}now rather than \
                 waiting up to {}ms for the next poll.",
                if full { "every document whole " } else { "" },
                self.options.now().poll_interval_ms
            );
            let sync = self.sync.clone();
            spawn_on_process(async move {
                let pulled = if full {
                    sync.pull_full("nudge").await
                } else {
                    sync.pull("nudge").await
                };
                if !pulled {
                    tracing::warn!(
                        "{}xacml-pep: the nudged pull failed. The scheduled \
                         poll will try again.",
                        tag("STS-XPEP-0010")
                    );
                }
            });
            // NO CONTENT-TYPE ON A 204 (#1830): there is no content to
            // type. Cache-Control stays, as on every answer here.
            let mut response = Response::new(Body::empty());
            *response.status_mut() = StatusCode::NO_CONTENT;
            response.headers_mut().insert(
                header::CACHE_CONTROL,
                HeaderValue::from_static("no-store"),
            );
            return response;
        }
        tracing::info!(
            "{}xacml-pep: no such endpoint: {} {}",
            tag("STS-XPEP-0009"),
            method,
            path
        );
        json_response(
            StatusCode::NOT_FOUND,
            &json!({
                "error": "not_found",
                "error_description": "This PEP answers GET /, GET /protected, \
                    POST /notify, GET /healthcheck, GET /crl/<name> for its \
                    own credential's lists, and the AuthZEN edge PDP: POST \
                    /access/v1/evaluation, POST /access/v1/evaluations and \
                    GET /.well-known/authzen-configuration. The Search APIs, \
                    the Access Request profile and a token-exchange binding \
                    tuple are the service's. HEAD is answered for each GET \
                    but /protected and those service-only paths."
            }),
        )
    }

    /// The CRLs of this PEP's own credential: public signed documents, and
    /// only a name of the form `<word>.crl` is ever looked up.
    fn crl_document(&self, name: &str) -> Option<Vec<u8>> {
        let dir = self.options.crl_dir.as_ref()?;
        if !self.crl_name.as_ref().is_some_and(|re| re.is_match(name)) {
            return None;
        }
        std::fs::read(dir.join(name)).ok()
    }

    /// The subject, resource and action a `/protected` request names, the
    /// last two with their defaults — what the decision is about, and what
    /// its record says it was about.
    fn named(
        &self,
        query: &IndexMap<String, String>,
    ) -> (String, String, String) {
        let subject = query.get("subject").cloned().unwrap_or_default();
        let resource = query
            .get("resource")
            .filter(|r| !r.is_empty())
            .cloned()
            .or_else(|| {
                Some(self.options.now().resource).filter(|r| !r.is_empty())
            })
            .unwrap_or_else(|| "urn:xacml-pep:protected".to_string());
        let action = query
            .get("action")
            .filter(|a| !a.is_empty())
            .cloned()
            .unwrap_or_else(|| "GET".to_string());
        (subject, resource, action)
    }

    /// A decision here, with what was pulled — and the remote PIP asked
    /// BEFORE evaluation, because the engine's resolver is synchronous.
    async fn decide(&self, query: &IndexMap<String, String>) -> Answer {
        let (subject, resource, action) = self.named(query);
        // THROUGH THE ONE BUILDER (#306), the four categories named first
        // so an empty subject is still sent as the empty category it was.
        let mut req = AuthorizationRequest::default();
        for id in [
            category::ACCESS_SUBJECT,
            category::RESOURCE,
            category::ACTION,
            category::ENVIRONMENT,
        ] {
            req.category(id);
        }
        if !subject.is_empty() {
            req.subject(attribute::SUBJECT_ID, [subject.as_str()]);
        }
        if let Some(kind) = query.get("subjectKind") {
            let kind = if kind == "application" {
                "application"
            } else {
                "user"
            };
            req.subject(vocabulary::SUBJECT_KIND, [kind]);
        }
        // Every other parameter is a subject attribute under BOTH spellings,
        // because the service's PIP answers both from one directory
        // attribute and a policy may use either.
        for (key, value) in query {
            if matches!(
                key.as_str(),
                "subject" | "resource" | "action" | "subjectKind"
            ) {
                continue;
            }
            req.subject(key, [value.as_str()]);
            req.subject(&format!("{}{}", PIP_PREFIX, key), [value.as_str()]);
        }
        req.target(&resource, Some(types::ANYURI))
            .requested_action(&action);
        let request = req.build();
        self.evaluate(request).await
    }

    /// The reverse proxy's decision (#1760, D8): subject, resource and
    /// action through the ONE builder exactly as `/protected` builds its
    /// request — the four categories named first, the subject as
    /// `subject-id`, the resource typed anyURI, the action as `action-id` —
    /// evaluated by the same path (the PIP asked first), enforced by the
    /// same rule and counted with the same counters.
    ///
    /// **AGAINST THE POLICY THE ROUTE NAMES, NEVER THE ROOT** (rcbj's
    /// decision on #1760): `policy` is an entry's NAME in what this PEP
    /// last pulled, and the PIP walks that policy (the repository answering
    /// its references). `None` is "not held" — never pulled, withheld,
    /// disabled, renamed, failed to load, or a name two entries carry — and
    /// is NOT a NotApplicable for the bias to settle: a permit-biased PEP
    /// would otherwise open every route whose policy went missing. Nothing
    /// is counted then, there having been no decision. It does not ask
    /// whether a ROOT is held (`loaded`): a route needs only its own.
    ///
    /// An empty `subject` is the ANONYMOUS subject of a public route: the
    /// access-subject category is sent with no attribute in it, as
    /// `/protected` sends a request with no `subject`, so a policy matches
    /// it by `subject-id` being absent (`MustBePresent="false"`).
    ///
    /// What this policy permits is then asked of the service where an AI
    /// agent may be acting (`agent_edge.rs`, #3028): `asks` is who, and the
    /// route's application. The third member is why that was refused, and the
    /// outcome says so too, so it is counted as the refusal it is.
    pub(crate) async fn decide_proxy(
        &self,
        subject: &str,
        resource: &str,
        action: &str,
        policy: &str,
        asks: (&Actors, &str),
    ) -> Option<(Decision, Outcome, Option<AgentRefusal>)> {
        let (policies, _) = self.sync.current();
        let named = policies.by_name.get(policy)?;
        let mut req = AuthorizationRequest::default();
        for id in [
            category::ACCESS_SUBJECT,
            category::RESOURCE,
            category::ACTION,
            category::ENVIRONMENT,
        ] {
            req.category(id);
        }
        if !subject.is_empty() {
            req.subject(attribute::SUBJECT_ID, [subject]);
        }
        req.target(resource, Some(types::ANYURI))
            .requested_action(action);
        let answer = self.evaluate_against(named, &policies, req.build()).await;
        let mut outcome = self
            .enforcer()
            .enforce(answer.decision, &answer.obligations);
        let refused = self
            .refuse_agent(&mut outcome, asks.0, asks.1, resource, action)
            .await;
        self.sync.count_decision(&outcome);
        Some((answer.decision, outcome, refused))
    }

    /// Asks the service about an agent where the policy allowed, and turns
    /// the outcome into a refusal where the service does not permit it.
    async fn refuse_agent(
        &self,
        outcome: &mut Outcome,
        actors: &Actors,
        application: &str,
        resource: &str,
        action: &str,
    ) -> Option<AgentRefusal> {
        if !outcome.allowed {
            return None;
        }
        let refused = self
            .agent_refusal(actors, application, resource, action)
            .await?;
        outcome.allowed = false;
        outcome.why = refused.why.clone();
        Some(refused)
    }

    /// One built request evaluated against what was pulled, from the root.
    async fn evaluate(&self, request: sts_xacml::request::Request) -> Answer {
        let (policies, loaded) = self.sync.current();
        let Some(root) = policies.root.as_ref().filter(|_| loaded) else {
            tracing::warn!(
                "{}xacml-pep: a decision was asked for and this PEP holds no \
                 root policy, so it is NotApplicable and the {} bias settles \
                 it.",
                tag("STS-XPEP-0005"),
                self.options.now().bias.as_str()
            );
            return Answer {
                decision: Decision::NotApplicable,
                status: Status::ok(),
                obligations: Vec::new(),
                advice: Vec::new(),
                policy_identifiers: Vec::new(),
                note: Some(
                    "This PEP holds no root policy — it has never pulled one \
                     successfully, or what it pulled had no root. There is \
                     nothing to evaluate, so the decision is NotApplicable \
                     and the bias below is what actually decided.",
                ),
                pip: None,
            };
        };
        self.evaluate_against(root, &policies, request).await
    }

    /// One built request evaluated from `start` — the root, or a proxy
    /// route's own policy — with the PIP asked first and the repository
    /// answering references.
    async fn evaluate_against(
        &self,
        start: &PolicyNode,
        policies: &Policies,
        request: sts_xacml::request::Request,
    ) -> Answer {
        let resolution = self
            .pip
            .resolver_for(&request, start, &policies.repository)
            .await;
        if let Ok(mut last) = self.last_pip_report.lock() {
            *last = Some(resolution.report.clone());
        }
        let options = EvaluationOptions {
            resolver: resolution
                .resolver
                .as_ref()
                .map(|r| r as &dyn AttributeResolver),
            repository: Some(&policies.repository),
            now: None,
        };
        let response = self.pdp.evaluate(start, &request, &options);
        if response.decision == Decision::Indeterminate {
            tracing::warn!(
                "{}xacml-pep: the engine answered Indeterminate ({}{}), so \
                 the {} bias settles it.",
                tag("STS-XPEP-0006"),
                response.status.code.uri(),
                response
                    .status
                    .message
                    .as_ref()
                    .map(|m| format!(": {}", m))
                    .unwrap_or_default(),
                self.options.now().bias.as_str()
            );
        }
        let identifiers = response
            .policy_identifiers
            .iter()
            .map(|p| json!({
                "kind": if p.is_policy_set { "PolicySet" } else { "Policy" },
                "id": p.id,
                "version": p.version
            }))
            .collect();
        Answer {
            decision: response.decision,
            status: response.status,
            obligations: response.obligations,
            advice: response.advice,
            policy_identifiers: identifiers,
            note: None,
            pip: Some(resolution.report),
        }
    }

    async fn protected_resource(
        &self,
        query: &IndexMap<String, String>,
    ) -> (StatusCode, Value) {
        let answer = self.decide(query).await;
        let mut outcome = self
            .enforcer()
            .enforce(answer.decision, &answer.obligations);
        let (subject, resource, action) = self.named(query);
        // AN AI AGENT IS THE SERVICE'S TO DECIDE (#3028), here too. Who acts
        // is the caller's word, as the subject is, under the claims' names.
        let said = |name: &str| query.get(name).cloned().unwrap_or_default();
        let mut claims = json!({ "sub": subject,
            "sts_agent": said("sts_agent"),
            "relationshipId": said("relationshipId"),
            "sessionId": said("sessionId"),
            "client_id": said("client_id") });
        if !said("act").is_empty() {
            claims["act"] = json!({ "sub": said("act") });
        }
        if said("subjectKind") == "user" {
            claims["username"] = json!(subject);
        }
        let actors = Actors::of_claims(&claims);
        let asked = outcome.allowed && actors.to_ask(&self.sync.catalogue());
        let refused = self
            .refuse_agent(
                &mut outcome,
                &actors,
                &said("application"),
                &resource,
                &action,
            )
            .await;
        self.sync.count_decision(&outcome);
        if let Some(refused) = &refused {
            tracing::warn!(
                "{}xacml-pep: /protected refused a request the pulled policy \
                 allows: {}",
                tag(refused.code),
                refused.why
            );
        }
        if self.audit.enabled() {
            let policies = answer
                .policy_identifiers
                .iter()
                .map(|p| {
                    audit::policy_name(
                        p["id"].as_str().unwrap_or(""),
                        p["version"].as_str().unwrap_or(""),
                    )
                })
                .collect();
            self.audit.record(Record {
                at: sts_core::time::iso_now(),
                kind: "enforcement".into(),
                decision: answer.decision.as_str().to_string(),
                allowed: outcome.allowed,
                code: if let Some(refused) = &refused {
                    refused.code.into()
                } else if answer.decision == Decision::Indeterminate {
                    "STS-XPEP-0006".into()
                } else {
                    String::new()
                },
                subject,
                resource,
                action,
                bias: outcome.bias.as_str().to_string(),
                why: outcome.why.clone(),
                policies,
                discharged: outcome.discharged.clone(),
                undischargeable: outcome.undischargeable.clone(),
                ..Record::default()
            });
        }
        let obligations: Vec<Value> = answer
            .obligations
            .iter()
            .map(|o| {
                json!({ "id": o.id,
                             "discharged": outcome.discharged.contains(&o.id) })
            })
            .collect();
        let advice: Vec<Value> =
            answer.advice.iter().map(|a| json!(a.id)).collect();
        let (sync_token, policy_revision) = self.sync.held_version();
        let mut body = json!({
            "decision": answer.decision.as_str(),
            "allowed": outcome.allowed,
            "bias": outcome.bias.as_str(),
            "why": outcome.why,
            "status": status_json(&answer.status),
            "obligations": obligations,
            "advice": advice,
            "applicablePolicies": answer.policy_identifiers,
            "decidedBy": {
                "pep": self.options.name,
                "syncToken": sync_token,
                "policyRevision": policy_revision,
                "note": if refused.is_some() {
                    "The policy this PEP last pulled allows this request, \
                     and what an AI agent may do is the service's to decide."
                } else if asked {
                    "Decided against the policy this PEP last pulled, and the \
                     PDP was asked whether an AI agent acts and may."
                } else {
                    "Decided IN THIS PROCESS, against the policy this PEP \
                     last pulled. The PDP did not see this request."
                }
            },
            "pip": answer.pip.unwrap_or_else(
                || json!({ "used": false, "why": "nothing was asked." }))
        });
        if let (Some(note), Some(map)) = (answer.note, body.as_object_mut()) {
            map.insert("note".into(), json!(note));
        }
        let status = if outcome.allowed {
            StatusCode::OK
        } else {
            StatusCode::FORBIDDEN
        };
        (status, body)
    }

    /// `authzen` on `GET /` (#1179): what the edge PDP answers, to whom,
    /// with which catalogue, and what it cannot do that the service can.
    fn authzen_overview(&self) -> Value {
        let o = &self.options;
        let mut out = self.sync.authzen_json();
        if let Some(map) = out.as_object_mut() {
            // THE VALUES IN FORCE (#1830), the service's managed ones when
            // it set them — what the edge PDP actually does — and never the
            // environment's alone; `settings.values` says where each came
            // from.
            let now = o.now();
            map.insert("enabled".into(), json!(now.authzen));
            map.insert(
                "endpoints".into(),
                json!([
                    authzen::EVALUATION_PATH,
                    authzen::EVALUATIONS_PATH,
                    authzen::METADATA_PATH
                ]),
            );
            // THE LOCAL NARROWING, COUNTED (#1189): who may ask is the
            // service's list, pulled, and `pulledCallers` above counts it
            // without naming anybody, for the reason given there.
            map.insert(
                "localCallers".into(),
                json!({
                    "configured": o.authzen_callers_configured,
                    "certificates": o.authzen_callers.len(),
                    "role": if o.authzen_callers_configured {
                        "narrows the pulled list; decides alone until the \
                         first pull"
                    } else {
                        "not set: the pulled list alone decides"
                    }
                }),
            );
            map.insert(
                "clientCertificatesAsked".into(),
                json!(self.listener.asks_for_client_certificates()),
            );
            map.insert(
                "pdpIdentifier".into(),
                if now.authzen_pdp_identifier.is_empty() {
                    Value::Null
                } else {
                    json!(now.authzen_pdp_identifier)
                },
            );
            map.insert(
                "what".into(),
                json!(
                    "An AuthZEN edge PDP: the service's mapping contract \
                       — the catalogue and settings pulled beside the \
                       policies — decided here against the pulled root \
                       policy. Callers authenticate by mutual TLS only and \
                       are admitted by the caller list pulled from the \
                       service (who holds AUTHZEN_PEPS as its policy decides \
                       it, and each caller's application scope), narrowed by \
                       PEP_AUTHZEN_CALLERS when that is set; an outside \
                       authority's revocation is not checked. Each decision \
                       made here is a log line, and a record sent to the \
                       service's audit log (audit, below; #1827)."
                ),
            );
        }
        out
    }

    /// `GET /`. Staleness is computed HERE and separately from the PDP's
    /// verdict on purpose: this PEP counts missed polls and the PDP counts
    /// missed heartbeats, and the two can disagree.
    fn overview(&self) -> Value {
        let o = &self.options;
        let now = o.now();
        let stale_after_ms = now.poll_interval_ms * 3;
        let last_pull =
            chrono::DateTime::parse_from_rfc3339(&self.sync.last_pull_at());
        let stale = match last_pull {
            Ok(at) => {
                let age = chrono::Utc::now()
                    .signed_duration_since(at)
                    .num_milliseconds();
                age > stale_after_ms as i64
            }
            Err(_) => true,
        };
        let last_query = self
            .last_pip_report
            .lock()
            .ok()
            .and_then(|r| r.clone())
            .unwrap_or(Value::Null);
        let pip_what = if self.pip.enabled() {
            "This PEP resolves attribute designators the request did not \
             carry against the PDP's embedded directory, in ONE batched query \
             before each evaluation, in XACML's own XML both ways. So a \
             policy that reads employeeType off a person's entry decides HERE \
             the way it decides at the PDP. The endpoint requires a client \
             certificate whose subject holds the built-in REMOTE_PEPS role; \
             without one every query is refused and this PEP falls back to \
             deciding on what the request asserts."
        } else {
            "PEP_PIP is off, so this PEP has NO Policy Information Point: a \
             designator the request did not carry produces an empty bag. Pass \
             extra query parameters to /protected and each becomes a subject \
             attribute — asserted by the caller about itself, which no real \
             deployment would believe and which is exactly what a mock is for."
        };
        let v = &self.version;
        json!({
            "what": "A REMOTE XACML Policy Enforcement Point. It holds its \
                     own copy of the engine, PULLS the policy repository \
                     from the PDP below, and decides here. The PDP saw none \
                     of the decisions counted on this page, which is what a \
                     remote PEP is.",
            "pip": {
                "enabled": self.pip.enabled(),
                "endpoint": if self.pip.enabled() {
                    Value::from(format!("{}/xacml/pip", o.pdp_url))
                } else {
                    Value::Null
                },
                "credentialed": self.sync.client().credential().has_key(),
                "lastQuery": last_query,
                "what": pip_what
            },
            "version": v.version,
            "build": {
                "number": if v.build.is_empty() { Value::Null }
                          else { Value::from(v.build.clone()) },
                "release": v.release,
                "commit": if v.commit.is_empty() { Value::Null }
                          else { Value::from(v.commit.clone()) },
                "at": v.built_at,
                "stamped": v.stamped,
                "what": "The version is M.N.O.<build> (#1317): the release, \
                         read from the same VERSION file the PDP's is, and \
                         the build number. A difference in the RELEASE is \
                         a PEP left behind across a release. The build \
                         number is per IMAGE — the UTC instant it was \
                         built, unless it is a release build, which names \
                         its own — so two images of one tree differ there \
                         unless both were built as the same release."
            },
            "pdp": o.pdp_url,
            "bias": now.bias.as_str(),
            "protectedAt": "/protected",
            "https": self.listener.overview(),
            "authzen": self.authzen_overview(),
            "proxy": self.sync.proxy_json(),
            "audit": self.audit.overview(),
            "credential": self.sync.client().credential().overview(),
            "holding": self.sync.holding_json(),
            "stale": stale,
            "staleAfterMs": stale_after_ms,
            "registration": self.sync.registration_json(),
            "enforced": self.sync.counters_json(),
            "notify": match crate::options::advertised_notify_url(
                &now.notify_url) {
                url if url.is_empty() => Value::Null,
                url => Value::from(url),
            },
            "poll": { "intervalMs": now.poll_interval_ms,
                      "heartbeatMs": now.heartbeat_interval_ms },
            // EVERY SETTING IN FORCE AND WHERE IT CAME FROM (#1760): the
            // service, the environment or the default, and the settings
            // pull's own state.
            "settings": self.sync.settings_json(),
            "contract": "THE PULL IS THE CONTRACT. This PEP polls the PDP on \
                         its own interval and converges whether or not a \
                         nudge ever arrives. A PDP that is unreachable leaves \
                         this PEP enforcing what it last pulled rather than \
                         denying everything — which is a deliberate trade, \
                         and it means a policy change made during an outage \
                         is not enforced here until the next successful \
                         pull."
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::options::Bias;
    use crate::pdp_client::PdpClient;
    use crate::settings::Managed;

    /// A bias the service sets (#1760) is the one a decision is enforced
    /// with, from the next decision on, and clearing it puts the
    /// environment's back.
    #[test]
    fn the_bias_in_force_is_the_service_s() {
        let mut options = Options::from_env("0.0.0");
        options.pdp_url = "http://127.0.0.1:9".into();
        options.bias = Bias::DenyBiased;
        options.pip_enabled = false;
        let client = PdpClient::new(&options).unwrap();
        let sync = Arc::new(Sync::new(client.clone(), options.clone()));
        let pep = Pep::new(
            options.clone(),
            sts_core::version::load(std::path::Path::new(".")),
            sync,
            RemotePip::new(client, false).governed_by(options.clone()),
            Arc::new(HttpsListener::new("", "", 0, 1000, None)),
        );
        let na = Decision::NotApplicable;
        assert!(!pep.enforcer().enforce(na, &[]).allowed);
        assert!(!pep.pip.enabled());
        options.managed.apply(Managed::parse(
            "t",
            true,
            &serde_json::json!({ "bias": "permit-biased", "pip": true }),
        ));
        assert!(pep.enforcer().enforce(na, &[]).allowed);
        assert!(pep.pip.enabled());
        options.managed.apply(Managed::default());
        assert!(!pep.enforcer().enforce(na, &[]).allowed);
    }

    fn a_pep() -> Arc<Pep> {
        let mut options = Options::from_env("0.0.0");
        options.pdp_url = "http://127.0.0.1:9".into();
        options.pip_enabled = false;
        let client = PdpClient::new(&options).unwrap();
        let sync = Arc::new(Sync::new(client.clone(), options.clone()));
        Arc::new(Pep::new(
            options.clone(),
            sts_core::version::load(std::path::Path::new(".")),
            sync,
            RemotePip::new(client, false).governed_by(options.clone()),
            Arc::new(HttpsListener::new("", "", 0, 1000, None)),
        ))
    }

    fn ask(
        pep: &Arc<Pep>,
        method: Method,
        path: &str,
        transport: Transport,
    ) -> (StatusCode, String) {
        let (status, _, body) = answer(pep, method, path, transport, &[], "");
        (status, body)
    }

    /// One request with `headers`, answered whole: status, headers, body.
    fn answer(
        pep: &Arc<Pep>,
        method: Method,
        path: &str,
        transport: Transport,
        headers: &[(&str, &str)],
        body: &str,
    ) -> (StatusCode, axum::http::HeaderMap, String) {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(async {
            let mut builder = Request::builder().method(method).uri(path);
            for (name, value) in headers {
                builder = builder.header(*name, *value);
            }
            let mut request =
                builder.body(Body::from(body.to_string())).unwrap();
            request.extensions_mut().insert(transport);
            let response = pep.clone().handle(request).await;
            let status = response.status();
            let headers = response.headers().clone();
            let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
                .await
                .unwrap_or_default();
            (status, headers, String::from_utf8_lossy(&bytes).to_string())
        })
    }

    /// THE ANSWERS ARE THE MODEL'S (#1830): every JSON answer this handler
    /// gives is read by the type `models/pep/pep_service.tsp` generates into
    /// `sts-model-pep`, whose objects are closed, so a member the code adds,
    /// drops or retypes and the model does not fails here.
    #[test]
    fn the_answers_are_the_model_s() {
        use sts_model_pep::pep_service::{components, read_answer};
        let pep = a_pep();
        let https = Transport {
            https: true,
            ..Transport::default()
        };
        let json = |text: &str| -> serde_json::Value {
            serde_json::from_str(text).unwrap()
        };
        for (operation, path) in
            [("getOverview", "/"), ("getHealthcheck", "/healthcheck")]
        {
            let (status, body) = ask(&pep, Method::GET, path, https.clone());
            assert_eq!(status, StatusCode::OK, "{}", path);
            let read = read_answer(operation, 200, &json(&body));
            assert!(
                matches!(read, Some(Ok(()))),
                "{}: {:?}\n{}",
                path,
                read,
                body
            );
        }
        let (status, body) = ask(
            &pep,
            Method::GET,
            "/protected?subject=alice&employeeType=staff",
            https.clone(),
        );
        assert_eq!(status, StatusCode::FORBIDDEN, "no policy is held");
        let decision: components::Decision =
            serde_json::from_value(json(&body)).unwrap();
        assert!(!decision.allowed && decision.note.is_some());
        for (method, path, transport) in [
            (Method::GET, "/nowhere", https.clone()),
            (Method::GET, "/crl/root.crl", https.clone()),
            (Method::POST, "/notify", Transport::default()),
            (
                Method::GET,
                "/",
                Transport {
                    crl_only: true,
                    ..Transport::default()
                },
            ),
        ] {
            let (status, body) = ask(&pep, method, path, transport);
            assert_eq!(status, StatusCode::NOT_FOUND, "{}", path);
            let refusal: Result<components::NotFound, _> =
                serde_json::from_value(json(&body));
            assert!(refusal.is_ok(), "{}: {}", path, body);
        }
    }

    /// THE NUDGE IS HTTPS ONLY (2026-11-14): over plain HTTP it is refused
    /// with a sentence naming the HTTPS listener; over HTTPS an UNSIGNED
    /// one is 401 since #2397, its body the model's `NudgeRefused`.
    #[test]
    fn the_nudge_is_answered_on_https_only() {
        let pep = a_pep();
        let (plain, body) =
            ask(&pep, Method::POST, "/notify", Transport::default());
        assert_eq!(plain, StatusCode::NOT_FOUND);
        assert!(body.contains("HTTPS listener only"), "{}", body);
        let https = Transport {
            https: true,
            ..Transport::default()
        };
        // What an older service sends, `full` included (#1829): still the
        // model's `Nudge`, and refused, because it is not signed.
        let sent = r#"{"event":"policy-repository-changed","at":"2026-11-16T00:00:00.000Z","pdp":"","full":true}"#;
        let nudge: sts_model_pep::pep_service::components::Nudge =
            serde_json::from_str(sent).unwrap();
        assert_eq!(nudge.full, Some(true));
        let (refused, headers, body) =
            answer(&pep, Method::POST, "/notify", https, &[], sent);
        assert_eq!(refused, StatusCode::UNAUTHORIZED);
        let read: Result<
            sts_model_pep::pep_service::components::NudgeRefused,
            _,
        > = serde_json::from_str(&body);
        assert!(read.is_ok(), "{}", body);
        assert_eq!(
            headers.get(header::CACHE_CONTROL).map(|v| v.as_bytes()),
            Some(&b"no-store"[..])
        );
    }

    /// Every path asked of the mock PDP but its key set: the pulls.
    type Asked = Arc<Mutex<Vec<String>>>;

    /// A PDP on a loopback socket serving realm `r1`'s key set and
    /// answering anything else 503, recording the path: what a pull asks.
    async fn a_pdp(jwks: Value, asked: Asked) -> String {
        let socket =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = socket.local_addr().unwrap().port();
        let app = axum::Router::new()
            .route(
                "/realm/r1/oauth2/jwks",
                axum::routing::get(move || {
                    let jwks = jwks.clone();
                    async move { axum::Json(jwks) }
                }),
            )
            .fallback(move |uri: axum::http::Uri| {
                let asked = asked.clone();
                async move {
                    asked.lock().unwrap().push(uri.path().to_string());
                    (StatusCode::SERVICE_UNAVAILABLE, "")
                }
            });
        tokio::spawn(async move {
            axum::serve(socket, app).await.unwrap();
        });
        format!("http://127.0.0.1:{}/realm/r1", port)
    }

    fn a_pep_of(pdp_url: &str) -> Arc<Pep> {
        let mut options = Options::from_env("0.0.0");
        options.pdp_url = pdp_url.to_string();
        options.name = "pep-1".to_string();
        options.pip_enabled = false;
        options.timeout_ms = 2000;
        let client = PdpClient::new(&options).unwrap();
        let sync = Arc::new(Sync::new(client.clone(), options.clone()));
        Arc::new(Pep::new(
            options.clone(),
            sts_core::version::load(std::path::Path::new(".")),
            sync,
            RemotePip::new(client, false).governed_by(options.clone()),
            Arc::new(HttpsListener::new("", "", 0, 1000, None)),
        ))
    }

    async fn nudge(pep: &Arc<Pep>, body: &str) -> StatusCode {
        let mut request = Request::builder()
            .method(Method::POST)
            .uri("/notify")
            .body(Body::from(body.to_string()))
            .unwrap();
        request.extensions_mut().insert(Transport {
            https: true,
            ..Transport::default()
        });
        pep.clone().handle(request).await.status()
    }

    /// Whether anything but the key set was asked within `ms`.
    async fn pulled_within(asked: &Asked, ms: u64) -> bool {
        let until =
            std::time::Instant::now() + std::time::Duration::from_millis(ms);
        while std::time::Instant::now() < until {
            if !asked.lock().unwrap().is_empty() {
                return true;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        !asked.lock().unwrap().is_empty()
    }

    /// A SIGNED NUDGE PULLS, AND NOTHING ELSE DOES (#2397): unsigned, signed
    /// by another key, typed as another token, addressed to another PEP,
    /// from another realm, expired, or a copy of one already admitted —
    /// each 401 with nothing pulled; the PDP's own 204 and a pull.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn only_a_signed_nudge_pulls() {
        use crate::jwt::testing::{jwk_of, rsa_key, sign_header};
        use crate::nudge_auth::testing::{body, claims};
        let key = rsa_key();
        let asked: Asked = Arc::new(Mutex::new(Vec::new()));
        let base =
            a_pdp(json!({ "keys": [jwk_of(&key, "k1")] }), asked.clone()).await;
        let pep = a_pep_of(&base);
        let iss = "https://sts.example:8081/realm/r1";
        let refused = [
            ("unsigned", "{}".to_string()),
            ("an older service's", r#"{"event":"policy-repository-changed","at":"x","pdp":"","full":true}"#.to_string()),
            ("another key", body(&rsa_key(), "k1", &claims("pep-1", iss, "a", false))),
            ("an unknown kid", body(&key, "k9", &claims("pep-1", iss, "b", false))),
            ("another PEP", body(&key, "k1", &claims("pep-2", iss, "c", false))),
            ("another realm", body(&key, "k1", &claims("pep-1", "https://sts.example:8081/realm/r2", "d", false))),
            ("an expired one", {
                let mut c = claims("pep-1", iss, "e", false);
                c["iat"] = json!(c["iat"].as_i64().unwrap() - 300);
                c["exp"] = json!(c["exp"].as_i64().unwrap() - 300);
                body(&key, "k1", &c)
            }),
            ("another token's type", json!({ "jws": sign_header(
                &key, &json!({ "alg": "RS256", "kid": "k1", "typ": "JWT" }),
                &claims("pep-1", iss, "f", false)) }).to_string()),
        ];
        for (what, sent) in refused.iter() {
            assert_eq!(
                nudge(&pep, sent).await,
                StatusCode::UNAUTHORIZED,
                "{}",
                what
            );
        }
        assert!(!pulled_within(&asked, 300).await, "a refused nudge pulled");
        // `full` IS THE SIGNED CLAIMS' ALONE: a nudge signed without it,
        // carrying `"full": true` in the plain body beside it, is an
        // ordinary pull — the full pull's claim is left untaken.
        let mut plain_full: Value = serde_json::from_str(&body(
            &key,
            "k1",
            &claims("pep-1", iss, "plain-full", false),
        ))
        .unwrap();
        plain_full["full"] = json!(true);
        assert_eq!(
            nudge(&pep, &plain_full.to_string()).await,
            StatusCode::NO_CONTENT
        );
        assert!(
            pep.sync.claim_full_pull(),
            "the body's full was read: a full pull was claimed"
        );
        let good = body(&key, "k1", &claims("pep-1", iss, "g", true));
        assert_eq!(nudge(&pep, &good).await, StatusCode::NO_CONTENT);
        assert!(
            pulled_within(&asked, 3000).await,
            "the nudge pulled nothing"
        );
        // The same nudge again is a replay.
        assert_eq!(nudge(&pep, &good).await, StatusCode::UNAUTHORIZED);
    }

    /// A PDP whose key set answers `status`, counting the times it is
    /// asked; everything else 503.
    async fn a_counting_pdp(
        jwks: Value,
        status: u16,
    ) -> (String, Arc<std::sync::atomic::AtomicUsize>) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let hits = Arc::new(AtomicUsize::new(0));
        let counted = hits.clone();
        let socket =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = socket.local_addr().unwrap().port();
        let app = axum::Router::new()
            .route(
                "/realm/r1/oauth2/jwks",
                axum::routing::get(move || {
                    let (jwks, counted) = (jwks.clone(), counted.clone());
                    async move {
                        counted.fetch_add(1, Ordering::SeqCst);
                        // Slow enough that the callers overlap.
                        tokio::time::sleep(std::time::Duration::from_millis(
                            100,
                        ))
                        .await;
                        (
                            StatusCode::from_u16(status).unwrap(),
                            axum::Json(jwks),
                        )
                    }
                }),
            )
            .fallback(|| async { (StatusCode::SERVICE_UNAVAILABLE, "") });
        tokio::spawn(async move {
            axum::serve(socket, app).await.unwrap();
        });
        (format!("http://127.0.0.1:{}/realm/r1", port), hits)
    }

    /// Sends `body` from `n` tasks at once; every answer.
    async fn at_once(pep: &Arc<Pep>, body: &str, n: usize) -> Vec<StatusCode> {
        let barrier = Arc::new(tokio::sync::Barrier::new(n));
        let tasks: Vec<_> = (0..n)
            .map(|_| {
                let (pep, body, barrier) =
                    (pep.clone(), body.to_string(), barrier.clone());
                tokio::spawn(async move {
                    barrier.wait().await;
                    nudge(&pep, &body).await
                })
            })
            .collect();
        let mut out = Vec::new();
        for task in tasks {
            out.push(task.await.unwrap());
        }
        out
    }

    /// AN UNAUTHENTICATED CALLER CANNOT MAKE THIS PEP HAMMER ITS PDP
    /// (#2397's review). A nudge not addressed to this PEP fetches nothing;
    /// thirty-two at once naming an invented `kid` cost one fetch and the
    /// one rotation refetch, single flight, and thirty-two more nothing;
    /// a key set that cannot be fetched is asked once, not per nudge.
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn invented_nudges_cannot_hammer_the_key_set() {
        use crate::jwt::testing::{jwk_of, rsa_key};
        use crate::nudge_auth::testing::{body, claims};
        use std::sync::atomic::Ordering;
        let key = rsa_key();
        let jwks = json!({ "keys": [jwk_of(&key, "k1")] });
        let iss = "/realm/r1";
        let (base, hits) = a_counting_pdp(jwks.clone(), 200).await;
        let pep = a_pep_of(&base);
        // Unsigned, or addressed elsewhere: no fetch at all.
        let elsewhere = body(&key, "k1", &claims("pep-2", iss, "x", false));
        let stale = {
            let mut c = claims("pep-1", iss, "y", false);
            c["iat"] = json!(c["iat"].as_i64().unwrap() - 300);
            c["exp"] = json!(c["exp"].as_i64().unwrap() - 300);
            body(&key, "k1", &c)
        };
        for sent in ["{}", elsewhere.as_str(), stale.as_str()] {
            let answers = at_once(&pep, sent, 16).await;
            assert!(answers.iter().all(|s| *s == StatusCode::UNAUTHORIZED));
        }
        assert_eq!(hits.load(Ordering::SeqCst), 0, "a refused header fetched");
        // An invented kid, addressed here: one fetch, one refetch.
        let invented =
            body(&rsa_key(), "invented", &claims("pep-1", iss, "z", false));
        let answers = at_once(&pep, &invented, 32).await;
        assert!(answers.iter().all(|s| *s == StatusCode::UNAUTHORIZED));
        assert_eq!(hits.load(Ordering::SeqCst), 2, "not single flight");
        let answers = at_once(&pep, &invented, 32).await;
        assert!(answers.iter().all(|s| *s == StatusCode::UNAUTHORIZED));
        assert_eq!(
            hits.load(Ordering::SeqCst),
            2,
            "refetched within the floor"
        );
        // A key set that cannot be fetched is asked once in the window.
        let (base, hits) = a_counting_pdp(jwks, 500).await;
        let pep = a_pep_of(&base);
        let good = body(&key, "k1", &claims("pep-1", iss, "w", false));
        for _ in 0..2 {
            let answers = at_once(&pep, &good, 32).await;
            assert!(answers.iter().all(|s| *s == StatusCode::UNAUTHORIZED));
        }
        assert_eq!(hits.load(Ordering::SeqCst), 1, "a failing set hammered");
    }

    /// A NUDGE IS ANSWERED WITHOUT A ROUND TRIP TO THE PDP (#2559). The key
    /// set warmed by the poll is the one the nudge is verified with: the
    /// nudge fetches nothing, and a second warm of a fresh set fetches
    /// nothing either. A PEP that is not registered, or has no notify URL
    /// in force, warms nothing; a set that cannot be fetched is asked once
    /// in the floor, however often the poll warms it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_warmed_key_set_answers_a_nudge_without_a_fetch() {
        use crate::jwt::testing::{jwk_of, rsa_key};
        use crate::nudge_auth::testing::{body, claims};
        use std::sync::atomic::Ordering;
        let key = rsa_key();
        let jwks = json!({ "keys": [jwk_of(&key, "k1")] });
        let (base, hits) = a_counting_pdp(jwks.clone(), 200).await;
        let pep = a_pep_of(&base);
        pep.warm_nudge_keys().await;
        assert_eq!(hits.load(Ordering::SeqCst), 0, "unregistered, it fetched");
        pep.nudge_auth.warm(&base, 5000).await;
        assert_eq!(hits.load(Ordering::SeqCst), 1, "the warm did not fetch");
        pep.nudge_auth.warm(&base, 5000).await;
        assert_eq!(hits.load(Ordering::SeqCst), 1, "a fresh set was fetched");
        let good = body(&key, "k1", &claims("pep-1", "/realm/r1", "h", false));
        let started = std::time::Instant::now();
        assert_eq!(nudge(&pep, &good).await, StatusCode::NO_CONTENT);
        assert_eq!(hits.load(Ordering::SeqCst), 1, "the nudge fetched");
        assert!(
            started.elapsed() < std::time::Duration::from_millis(100),
            "the nudge waited {:?}, as long as a fetch",
            started.elapsed()
        );
        let (base, hits) = a_counting_pdp(jwks, 500).await;
        let pep = a_pep_of(&base);
        for _ in 0..3 {
            pep.nudge_auth.warm(&base, 5000).await;
        }
        assert_eq!(hits.load(Ordering::SeqCst), 1, "a failing set hammered");
    }

    /// COPIES OF ONE NUDGE ARRIVING TOGETHER ARE ONE (#2397): sixteen
    /// requests carrying the same signed nudge, at once; one is 204.
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn concurrent_copies_of_a_signed_nudge_are_admitted_once() {
        use crate::jwt::testing::{jwk_of, rsa_key};
        use crate::nudge_auth::testing::{body, claims};
        let key = rsa_key();
        let asked: Asked = Arc::new(Mutex::new(Vec::new()));
        let base =
            a_pdp(json!({ "keys": [jwk_of(&key, "k1")] }), asked.clone()).await;
        let pep = a_pep_of(&base);
        for round in 0..20 {
            let sent = body(
                &key,
                "k1",
                &claims("pep-1", "/realm/r1", &format!("r{}", round), false),
            );
            let barrier = Arc::new(tokio::sync::Barrier::new(16));
            let tasks: Vec<_> = (0..16)
                .map(|_| {
                    let (pep, sent, barrier) =
                        (pep.clone(), sent.clone(), barrier.clone());
                    tokio::spawn(async move {
                        barrier.wait().await;
                        nudge(&pep, &sent).await
                    })
                })
                .collect();
            let mut admitted = 0;
            for task in tasks {
                let status = task.await.unwrap();
                assert!(
                    status == StatusCode::NO_CONTENT
                        || status == StatusCode::UNAUTHORIZED,
                    "{}",
                    status
                );
                if status == StatusCode::NO_CONTENT {
                    admitted += 1;
                }
            }
            assert_eq!(admitted, 1, "round {}", round);
        }
    }

    /// A PEP that has pulled (no policies) and holds an AuthZEN catalogue,
    /// its env listener asking for no client certificate and no identifier
    /// set: the edge PDP reaches its admission and its metadata.
    fn a_ready_pep() -> Arc<Pep> {
        let mut options = Options::from_env("0.0.0");
        options.pdp_url = "http://127.0.0.1:9".into();
        options.pip_enabled = false;
        options.authzen_enabled = true;
        options.authzen_pdp_identifier = String::new();
        options.authzen_callers_configured = false;
        let client = PdpClient::new(&options).unwrap();
        let sync = Arc::new(Sync::new(client.clone(), options.clone()));
        sync.load_for_test(&json!({ "syncToken": "p1", "policies": [] }));
        sync.load_catalogue_for_test(&json!({
            "syncToken": "c1", "realm": "", "apiObject": "sts-authzen-api",
            "rows": [], "settings": { "enabled": true, "batchEnabled": true,
                                      "obligationsProfile": true }
        }));
        Arc::new(Pep::new(
            options.clone(),
            sts_core::version::load(std::path::Path::new(".")),
            sync,
            RemotePip::new(client, false).governed_by(options.clone()),
            Arc::new(HttpsListener::new("", "", 0, 1000, None)),
        ))
    }

    /// GET / REPORTS THE VALUES IN FORCE (#1830): the managed `authzen` and
    /// `authzenPdpIdentifier` once the service sets them, and the
    /// environment's again when it clears them.
    #[test]
    fn the_overview_reports_the_authzen_values_in_force() {
        let pep = a_pep();
        let https = Transport {
            https: true,
            ..Transport::default()
        };
        let env = pep.options.authzen_enabled;
        let overview = |pep: &Arc<Pep>| -> Value {
            let (_, body) = ask(pep, Method::GET, "/", https.clone());
            serde_json::from_str(&body).unwrap()
        };
        let before = overview(&pep);
        assert_eq!(before["authzen"]["enabled"], json!(env));
        pep.options.managed.apply(Managed::parse(
            "t",
            true,
            &json!({ "authzen": !env,
                     "authzenPdpIdentifier": "https://pdp.example" }),
        ));
        let after = overview(&pep);
        assert_eq!(after["authzen"]["enabled"], json!(!env));
        assert_eq!(after["authzen"]["pdpIdentifier"], "https://pdp.example");
        assert_eq!(
            after["settings"]["values"]["authzen"]["value"],
            json!(!env),
            "the same value settings.values reports"
        );
        pep.options.managed.apply(Managed::default());
        assert_eq!(overview(&pep)["authzen"]["enabled"], json!(env));
    }

    /// AN API SWITCHED OFF IS A 403, AND THE METADATA NAMES ONLY WHAT
    /// ANSWERS (#2208, rcbj: "Follow the spec, but return 403 otherwise").
    /// AuthZEN 1.0 prescribes no status for a switched-off API (section
    /// 10.1.2 defines 400, 401, 403 and 500) and only that an endpoint
    /// absent from the metadata is one the PDP "is not capable" of (section
    /// 9.1.1): the batch off is left out of the metadata and refused 403,
    /// the realm's API off and this container's switch off refuse every
    /// AuthZEN path 403, the metadata included, and no answer is a 5xx.
    #[test]
    fn a_switched_off_api_is_403_and_the_metadata_names_only_what_answers() {
        let pep = a_ready_pep();
        let https = Transport {
            https: true,
            ..Transport::default()
        };
        let host = [("host", "pep.example:9443")];
        let metadata = |pep: &Arc<Pep>| {
            let (status, _, body) = answer(
                pep,
                Method::GET,
                "/.well-known/authzen-configuration",
                https.clone(),
                &host,
                "",
            );
            (status, body)
        };
        let (status, body) = metadata(&pep);
        assert_eq!(status, StatusCode::OK, "{}", body);
        let on: Value = serde_json::from_str(&body).unwrap();
        assert!(on.get("access_evaluations_endpoint").is_some(), "{}", on);
        for absent in [
            "search_subject_endpoint",
            "search_resource_endpoint",
            "search_action_endpoint",
        ] {
            assert!(on.get(absent).is_none(), "{}: {}", absent, on);
        }
        // THE BATCH OFF: not named, and refused 403 (STS-AUTHZEN-0039).
        pep.sync.load_catalogue_for_test(&json!({
            "syncToken": "c2", "realm": "", "apiObject": "sts-authzen-api",
            "rows": [], "settings": { "enabled": true, "batchEnabled": false }
        }));
        let (status, body) = metadata(&pep);
        assert_eq!(status, StatusCode::OK, "{}", body);
        let off: Value = serde_json::from_str(&body).unwrap();
        assert!(off.get("access_evaluations_endpoint").is_none(), "{}", off);
        assert!(off.get("access_evaluation_endpoint").is_some(), "{}", off);
        let (status, _, said) = answer(
            &pep,
            Method::POST,
            "/access/v1/evaluations",
            https.clone(),
            &[("content-type", "application/json")],
            "{}",
        );
        assert_eq!(status, StatusCode::FORBIDDEN, "{}", said);
        assert!(!said.contains("STS-"), "a code is never sent: {}", said);
        assert!(said.contains("batch endpoint is turned off"), "{}", said);
        // THE REALM'S API OFF (STS-AUTHZEN-0013): every AuthZEN path 403.
        pep.sync.load_catalogue_for_test(&json!({
            "syncToken": "c3", "realm": "", "apiObject": "sts-authzen-api",
            "rows": [], "settings": { "enabled": false }
        }));
        let (status, _) = metadata(&pep);
        assert_eq!(status, StatusCode::FORBIDDEN);
        for (method, path) in [
            (Method::POST, "/access/v1/evaluation"),
            (Method::POST, "/access/v1/evaluations"),
            (Method::POST, "/access/v1/search/subject"),
            (Method::POST, "/access/v1/access-requests"),
        ] {
            let (status, body) = ask(&pep, method, path, https.clone());
            assert_eq!(status, StatusCode::FORBIDDEN, "{}: {}", path, body);
        }
        // THIS CONTAINER'S SWITCH OFF (PEP_AUTHZEN, STS-XPEP-0044): 403.
        pep.options.managed.apply(Managed::parse(
            "t",
            true,
            &json!({ "authzen": false }),
        ));
        let (status, _) = metadata(&pep);
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, _) =
            ask(&pep, Method::POST, "/access/v1/search/action", https);
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    /// AN AI AGENT AT /protected (#3028): with nobody to ask, a subject that
    /// may be one is refused, and a person is decided here as before.
    #[test]
    fn protected_never_decides_an_agent() {
        let pep = a_ready_pep();
        let ask = |query: &str| {
            let https = Transport {
                https: true,
                ..Transport::default()
            };
            let path = format!("/protected?{}", query);
            let (status, _, text) =
                answer(&pep, Method::GET, &path, https, &[], "");
            let body: Value = serde_json::from_str(&text).unwrap();
            (status, body["allowed"] == true, body["decision"].clone())
        };
        let held = json!({ "rows": [], "syncToken": "c",
            "agentSubjects": { "held": true, "personTypes": ["user"] } });
        pep.sync
            .load_for_test(&json!({ "syncToken": "p2", "policies": [{
            "policyId": "all", "name": "all", "isRoot": true, "document":
            "<Policy xmlns=\"urn:oasis:names:tc:xacml:3.0:core:schema:wd-17\" \
             PolicyId=\"all\" Version=\"1.0\" RuleCombiningAlgId=\"urn:oasis:\
             names:tc:xacml:1.0:rule-combining-algorithm:first-applicable\">\
             <Target/><Rule RuleId=\"all\" Effect=\"Permit\"/></Policy>" }] }));
        let permit = (StatusCode::OK, true, json!("Permit"));
        pep.sync.load_catalogue_for_test(&held);
        for agent in [
            "subject=bot&subjectKind=application",
            "subject=bot",
            "subject=alice&subjectKind=user&sts_agent=bot",
            "subject=alice&subjectKind=user&act=bot",
            "subject=urn:uuid:7&subjectKind=user",
        ] {
            assert_eq!(
                ask(agent),
                (StatusCode::FORBIDDEN, false, json!("Permit")),
                "{}",
                agent
            );
        }
        assert_eq!(ask("subject=alice&subjectKind=user"), permit);
        let none = json!({ "rows": [], "syncToken": "d" });
        pep.sync.load_catalogue_for_test(&none);
        assert_eq!(ask("subject=bot&subjectKind=application"), permit);
    }

    /// HEAD IS GET WITHOUT THE BODY (#1830) for every GET but /protected,
    /// whose GET is a decision; HEAD /protected is the generic 404.
    #[test]
    fn head_is_get_without_the_body() {
        let pep = a_ready_pep();
        let https = Transport {
            https: true,
            ..Transport::default()
        };
        for path in [
            "/",
            "/healthcheck",
            "/crl/root.crl",
            "/.well-known/authzen-configuration",
        ] {
            let (get, get_headers, body) = answer(
                &pep,
                Method::GET,
                path,
                https.clone(),
                &[("host", "pep.example:9443")],
                "",
            );
            let (head, headers, empty) = answer(
                &pep,
                Method::HEAD,
                path,
                https.clone(),
                &[("host", "pep.example:9443")],
                "",
            );
            assert_eq!(head, get, "{}", path);
            assert!(empty.is_empty(), "{}: {}", path, empty);
            assert_eq!(
                headers.get(header::CONTENT_TYPE),
                get_headers.get(header::CONTENT_TYPE),
                "{}",
                path
            );
            if path != "/" {
                // The overview's clock moves between the two requests.
                assert_eq!(
                    headers
                        .get(header::CONTENT_LENGTH)
                        .and_then(|v| v.to_str().ok()),
                    Some(body.len().to_string().as_str()),
                    "{}",
                    path
                );
            }
        }
        let (status, _, body) =
            answer(&pep, Method::HEAD, "/protected", https.clone(), &[], "");
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert!(body.is_empty());
        let (status, _) = ask(&pep, Method::HEAD, "/notify", https);
        assert_eq!(status, StatusCode::NOT_FOUND);
        // The CRL-only listener answers a HEAD of a CRL path as its GET.
        let crl = Transport {
            crl_only: true,
            ..Transport::default()
        };
        let (status, body) = ask(&pep, Method::HEAD, "/healthcheck", crl);
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert!(body.is_empty());
    }

    /// THE METADATA OVER HTTP/2 (#1830): no `Host`, the authority in the
    /// URI, as hyper hands an h2 request's `:authority` over; `Host` wins
    /// when both are there; neither is still STS-XPEP-0045's 404.
    #[test]
    fn the_metadata_names_the_authority_an_h2_client_sends() {
        use sts_model_pep::pep_authzen::read_answer;
        let pep = a_ready_pep();
        let https = Transport {
            https: true,
            ..Transport::default()
        };
        let url = "https://pep.example:9443/.well-known/authzen-configuration";
        let (status, _, body) =
            answer(&pep, Method::GET, url, https.clone(), &[], "");
        assert_eq!(status, StatusCode::OK, "{}", body);
        let said: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(said["policy_decision_point"], "https://pep.example:9443");
        assert_eq!(
            said["supported_obligations"],
            json!(["step-up", "notification", "session_termination", "custom"])
        );
        assert!(said.get("signed_metadata").is_none());
        assert!(said.get("access_request_endpoint").is_none());
        let read = read_answer("getAuthzenConfiguration", 200, &said);
        assert!(matches!(read, Some(Ok(()))), "{:?}", read);
        let (_, _, body) = answer(
            &pep,
            Method::GET,
            url,
            https.clone(),
            &[("host", "front.example")],
            "",
        );
        let said: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(said["policy_decision_point"], "https://front.example");
        let (status, _) = ask(
            &pep,
            Method::GET,
            "/.well-known/authzen-configuration",
            https,
        );
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    /// Search and the Access Request profile are the service's (#1205).
    /// A ready edge answers 403 without admission (#2208: AuthZEN 1.0
    /// prescribes no status for an API a PDP does not serve; 501 before). HEAD, and the methods
    /// the profile does not define, stay 404. A cold edge says it is not
    /// ready before it says the path is the service's.
    #[test]
    fn search_and_access_requests_are_the_services() {
        let pep = a_ready_pep();
        let https = Transport {
            https: true,
            ..Transport::default()
        };
        let searches = [
            "/access/v1/search/subject",
            "/access/v1/search/resource",
            "/access/v1/search/action",
        ];
        for path in searches {
            let (status, body) = ask(&pep, Method::POST, path, https.clone());
            assert_eq!(status, StatusCode::FORBIDDEN, "{}", path);
            assert!(body.contains("Search APIs"), "{}: {}", path, body);
            assert!(!body.contains("STS-XPEP"), "{}", body);
            let (status, _) = ask(&pep, Method::GET, path, https.clone());
            assert_eq!(status, StatusCode::NOT_FOUND, "GET {}", path);
            let (status, _) = ask(&pep, Method::HEAD, path, https.clone());
            assert_eq!(status, StatusCode::NOT_FOUND, "HEAD {}", path);
        }
        let access = [
            (Method::POST, "/access/v1/access-requests"),
            (Method::GET, "/access/v1/access-requests/schema"),
            (Method::GET, "/access/v1/access-requests/task-1"),
            (Method::POST, "/access/v1/access-requests/task-1/cancel"),
            (Method::DELETE, "/access/v1/access-requests/task-1/cancel"),
        ];
        for (method, path) in access {
            let (status, body) = ask(&pep, method.clone(), path, https.clone());
            assert_eq!(status, StatusCode::FORBIDDEN, "{} {}", method, path);
            assert!(body.contains("approval store"), "{}: {}", path, body);
            assert!(!body.contains("STS-XPEP"), "{}", body);
        }
        let absent = [
            (Method::GET, "/access/v1/access-requests"),
            (Method::POST, "/access/v1/access-requests/schema"),
            (Method::POST, "/access/v1/access-requests/task-1"),
            (Method::GET, "/access/v1/access-requests/task-1/cancel"),
            (Method::HEAD, "/access/v1/access-requests/task-1"),
            (Method::HEAD, "/access/v1/access-requests/schema"),
        ];
        for (method, path) in absent {
            let (status, _) = ask(&pep, method.clone(), path, https.clone());
            assert_eq!(status, StatusCode::NOT_FOUND, "{} {}", method, path);
        }
        let cold = a_pep();
        let (status, body) = ask(
            &cold,
            Method::POST,
            "/access/v1/search/subject",
            https.clone(),
        );
        // NOTHING PULLED YET IS A PEP FAILURE: 403, never 503 (#2208).
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(body.contains("not yet pulled"), "{}", body);
        let crl = Transport {
            crl_only: true,
            ..Transport::default()
        };
        let (status, body) =
            ask(&pep, Method::POST, "/access/v1/access-requests", crl);
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert!(body.contains("CRL"), "{}", body);
    }

    /// ADMISSION ASKS THE LISTENER THE REQUEST ARRIVED ON (#1830): the
    /// environment's listener here verifies nothing, and a request that
    /// came in on a listener that does is admitted past STS-XPEP-0039 (to
    /// 0050's 403, no caller list pulled yet); one on a listener that does not is
    /// 0039, and plain HTTP is answered by the environment's as before.
    #[test]
    fn admission_asks_the_listener_the_request_arrived_on() {
        let pep = a_ready_pep();
        let body = r#"{"subject":{"type":"user","id":"a"},"action":{"name":"r"},"resource":{"type":"t","id":"1"}}"#;
        let peer = Some(crate::listener::Peer {
            spiffe_ids: Vec::new(),
            sha256: "ab".repeat(32),
            subject: "CN=caller".into(),
            verified: true,
            why: String::new(),
        });
        let on = |verifies: bool| Transport {
            https: true,
            peer: peer.clone(),
            verifies_client_certificates: verifies,
            ..Transport::default()
        };
        let path = "/access/v1/evaluation";
        let (status, _, said) =
            answer(&pep, Method::POST, path, on(true), &[], body);
        assert_eq!(status, StatusCode::FORBIDDEN, "{}", said);
        assert!(said.contains("not yet pulled"), "{}", said);
        let (status, _, said) =
            answer(&pep, Method::POST, path, on(false), &[], body);
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(said.contains("arrived on asks"), "{}", said);
        let (status, _, said) =
            answer(&pep, Method::POST, path, Transport::default(), &[], body);
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(said.contains("arrived on asks"), "{}", said);
    }

    /// THE CRL-ONLY LISTENER answers GET /crl/<name> and nothing else.
    #[test]
    fn the_crl_only_listener_serves_crls_alone() {
        let pep = a_pep();
        let crl = Transport {
            crl_only: true,
            ..Transport::default()
        };
        for (method, path) in [
            (Method::GET, "/"),
            (Method::GET, "/protected"),
            (Method::GET, "/healthcheck"),
            (Method::POST, "/notify"),
        ] {
            let (status, body) = ask(&pep, method, path, crl.clone());
            assert_eq!(status, StatusCode::NOT_FOUND, "{}", path);
            assert!(
                body.contains("only this PEP's own credential's CRLs"),
                "{}: {}",
                path,
                body
            );
        }
        let (status, body) = ask(&pep, Method::GET, "/crl/root.crl", crl);
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert!(
            !body.contains("only this PEP's own credential's CRLs"),
            "a CRL path is the CRL lookup's to answer: {}",
            body
        );
    }
}
