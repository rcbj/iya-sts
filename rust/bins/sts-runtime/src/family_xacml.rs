// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! XACML'S OWN DOORS IN THE RUNTIME (`xacml/xacml.ts`): `/xacml`, its
//! decision point and its repository, for a caller holding `XACML_USER`;
//! and what a remote Policy Enforcement Point asks, `/xacml/pep/*` and
//! `POST /xacml/pip`, for one holding `REMOTE_PEPS`.
//!
//! Who is asking is worked out in [`caller`]; what a point registers, says
//! and pulls is in [`pep`]; what its proxy has validated is in
//! [`validation`].
//!
//! **A REQUEST RUNS ON THE BLOCKING POOL**, over the families' one copy of
//! the directory, and what it writes there is one [`Door::act`].
//!
//! [`Door::act`]: crate::family::Door::act
//!
//! NOT HERE: a PIP question sent on to another cell, there being one cell.

mod authzen;
pub(crate) mod caller;
mod pep;
mod told;
mod validation;

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError};

use axum::extract::Request as HttpRequest;
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::Response;
use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::realm;
use sts_core::realm_lifecycle::ForgetsRealm;
use sts_core::realm_store::{expiry_field, RealmMap, Retain, StoreSpec};
use sts_credentials::limits::Limit;
use sts_oauth::client_auth::PeerCertificate;
use sts_pap::peps::acts::PepAdmin;
use sts_pdp::pip::{subject_of, ATTRIBUTE_PREFIX};
use sts_pdp::pip_query;
use sts_pdp::ports::Fault;
use sts_pdp::store::Snapshot;
use sts_xacml::validate;
use tokio::runtime::Handle;

use crate::family::{prefers_json, Family, Shared};
use crate::family_saml::Saml;
use caller::Caller;

const JSON_TYPE: &str = "application/json; charset=utf-8";
const XML_TYPE: &str = "application/xml; charset=utf-8";
const REVISION: &str = "policy-revision";
/// How long a point waits before it asks again while a change is numbered.
const SOON_S: &str = "5";

/// A request that is answered already. Boxed: it is large, and rare.
type Refused = Box<Response>;
type Told = Result<Response, Refused>;

/// A request as it arrived, at one of these doors or at AuthZEN's.
pub(crate) struct Arrived {
    pub(crate) method: String,
    pub(crate) path: String,
    /// The realm's segment, taken off before the routes are matched.
    pub(crate) prefix: String,
    pub(crate) query: HashMap<String, String>,
    pub(crate) raw_query: String,
    pub(crate) base: String,
    pub(crate) headers: HeaderMap,
    pub(crate) address: String,
    pub(crate) body: String,
    pub(crate) over_tls: bool,
    pub(crate) certificate: Option<PeerCertificate>,
}

impl Arrived {
    /// What was sent, with the client certificate already judged.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn of(
        shared: &Shared,
        request: &HttpRequest,
        certificate: Option<PeerCertificate>,
    ) -> Arrived {
        let http = &shared.deps.http;
        let found = request.extensions();
        let over_tls = found.get::<sts_http::cookie_wire::OverTls>().is_some();
        let peer = found.get::<sts_http::client_address::Peer>().copied();
        let headers = request.headers().clone();
        let body = found.get::<sts_http::body::ParsedBody>();
        let raw_query = request.uri().query().unwrap_or("").to_string();
        // One said twice is read as `String()` reads the list of them.
        let mut query = HashMap::<String, String>::new();
        for (name, value) in sts_oauth::js::form_decode(&raw_query) {
            query
                .entry(name)
                .and_modify(|held| *held = format!("{held},{value}"))
                .or_insert(value);
        }
        let prefix = http.registry().current_prefix();
        Arrived {
            method: request.method().to_string(),
            path: request.uri().path().to_string(),
            query,
            raw_query,
            base: sts_authn_api::router::base_of(
                &shared.deps.settings,
                &headers,
                over_tls,
                &prefix,
            ),
            prefix,
            address: http.client_address_of(&headers, peer.as_ref()),
            headers,
            body: body.and_then(|b| b.text.clone()).unwrap_or_default(),
            over_tls,
            certificate,
        }
    }

    // A hot path, one look-up: no span.
    pub(crate) fn header(&self, name: &str) -> &str {
        self.headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
    }

    fn asked(&self, name: &str) -> &str {
        self.query.get(name).map_or("", String::as_str)
    }

    /// `req.originalUrl`.
    // A hot path, two pieces of text: no span.
    pub(crate) fn target(&self) -> String {
        let sent = format!("{}{}", self.prefix, self.path);
        match self.raw_query.as_str() {
            "" => sent,
            query => format!("{sent}?{query}"),
        }
    }

    // `parseBody()`: JSON by its content type, or a form.
    fn parsed(&self) -> Json {
        if self.header("content-type").to_lowercase().contains("json") {
            return match serde_json::from_str::<Json>(&self.body) {
                Ok(said) if said.is_object() || said.is_array() => said,
                Ok(_) => json!({}),
                Err(why) => {
                    if !self.body.is_empty() {
                        tracing::info!(
                            "{}the request body is not JSON: {why}",
                            tag(codes::STS_CORE_0026)
                        );
                    }
                    json!({})
                }
            };
        }
        let fields = sts_oauth::js::form_decode(&self.body);
        Json::Object(fields.into_iter().map(|(k, v)| (k, json!(v))).collect())
    }

    // Whether the caller holds what `token` names (`unchanged()`).
    fn holds(&self, token: &str) -> bool {
        let since = self.asked("since");
        let all = self.headers.get_all(header::IF_NONE_MATCH).iter();
        let said: Vec<&str> = all.filter_map(|v| v.to_str().ok()).collect();
        (!since.is_empty() && since == token)
            || etag_matches(&said.join(","), token)
    }
}

/// `XacmlSurface.etagMatches()`.
fn etag_matches(field: &str, token: &str) -> bool {
    let field = field.trim();
    if field.is_empty() || token.is_empty() {
        return false;
    }
    // Every other piece between quotation marks is a tag.
    field == "*" || field.split('"').skip(1).step_by(2).any(|one| one == token)
}

fn made(status: u16, kind: &'static str, body: String) -> Response {
    let mut headers = HeaderMap::new();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(kind));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    let status = StatusCode::from_u16(status)
        .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    sts_http::express::send(status, headers, body, true)
}

fn told(status: u16, body: &Json) -> Response {
    made(status, JSON_TYPE, format!("{body:#}"))
}

fn with(mut out: Response, name: &'static str, value: &str) -> Response {
    match HeaderValue::from_str(value) {
        Ok(value) => {
            out.headers_mut()
                .insert(HeaderName::from_static(name), value);
        }
        Err(why) => tracing::debug!("xacml: {name} was not sent: {why}"),
    }
    out
}

/// `fail()`.
fn fail(
    status: u16,
    code: ErrorCode,
    error: &str,
    description: &str,
) -> Response {
    let body = json!({ "error": error, "error_description": description });
    sts_http::mark(told(status, &body), code)
}

/// `pipFail()`.
fn pip_fail(
    status: u16,
    code: ErrorCode,
    error: &str,
    description: &str,
) -> Response {
    let body = pip_query::error_document(error, description);
    sts_http::mark(made(status, XML_TYPE, body), code)
}

/// What a door answers a refusal in: the PIP's is XML.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Speaks {
    Json,
    Xml,
}

impl Speaks {
    fn refuse(
        self,
        status: u16,
        code: ErrorCode,
        error: &str,
        description: &str,
    ) -> Response {
        match self {
            Speaks::Json => fail(status, code, error, description),
            Speaks::Xml => pip_fail(status, code, error, description),
        }
    }
}

/// The registers or the repository could not be read: nothing is answered
/// from them.
fn faulted(fault: &Fault) -> Refused {
    tracing::error!(
        "{}xacml: a request could not be answered: {fault}",
        tag(codes::STS_XACML_0351)
    );
    Box::new(fail(
        500,
        codes::STS_XACML_0351,
        "server_error",
        "The policy repository could not be read.",
    ))
}

fn unanswered(why: &str) -> Response {
    *faulted(&Fault(why.to_string()))
}

/// XACML.
pub struct Xacml {
    shared: Arc<Shared>,
    saml: Arc<Saml>,
    points: PepAdmin,
    /// `xacml.pepTickets`, by the digest of the ticket.
    tickets: RealmMap<Json>,
    /// `xacml.pepTokens`: what each embedded point was last sent or told
    /// of, by its name.
    told: RealmMap<Json>,
    /// The realms a point's certificate alone was refused in: said once.
    // realm: forgotten with it (`ForgetsRealm`).
    said: Mutex<HashSet<String>>,
}

impl ForgetsRealm for Xacml {
    #[tracing::instrument(level = "debug", skip(self))]
    fn forget_realm(&self, id: &str) {
        let mut said = self.said.lock().unwrap_or_else(PoisonError::into_inner);
        said.remove(id);
    }
}

impl Xacml {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn family(
        shared: Arc<Shared>,
        saml: Arc<Saml>,
    ) -> Arc<dyn Family> {
        let d = &shared.deps;
        let tickets = StoreSpec {
            expires_at: Some(expiry_field(Some("exp"), 1000.0)),
            retain: Retain::Age,
            ..StoreSpec::persisted("xacml.pepTickets")
        };
        let told = StoreSpec::persisted("xacml.pepTokens");
        let lifecycle = d.lifecycle.clone();
        let made = Arc::new(Xacml {
            points: d.points.over(&shared.registers, &shared.engines),
            tickets: RealmMap::new(&d.lifecycle, &d.handles, tickets),
            told: RealmMap::new(&d.lifecycle, &d.handles, told),
            said: Mutex::default(),
            saml,
            shared,
        });
        made.listens();
        lifecycle.forgotten_by(&made);
        made
    }

    fn value(&self, key: &str) -> Json {
        self.points.registry.value(&realm::current_id(), key)
    }

    // `config.value(key) !== false`.
    fn is_on(&self, key: &str) -> bool {
        self.value(key) != json!(false)
    }

    fn text(&self, key: &str) -> String {
        self.value(key).as_str().unwrap_or("").to_string()
    }

    fn audit(&self, row: Json) {
        self.shared.deps.audit.audit(&row);
    }

    fn snapshot(&self) -> Result<Arc<Snapshot>, Refused> {
        let engine = &self.shared.engines.engine;
        engine
            .snapshot(&realm::current_id())
            .map_err(|f| faulted(&f))
    }

    async fn serve(
        self: Arc<Self>,
        request: HttpRequest,
        work: fn(&Xacml, &Handle, &Arrived) -> Told,
    ) -> Response {
        let d = &self.shared.deps;
        d.oauth.reload_directory();
        d.oauth.ensure_keys().await;
        let found = request.extensions();
        let facts = found.get::<sts_tls::ConnectionFacts>().cloned();
        let certificate = d.trust.client_of(facts).await;
        let arrived = Arrived::of(&self.shared, &request, certificate);
        let runtime = Handle::current();
        let me = self.clone();
        self.shared
            .waiting(arrived.address.clone(), move || {
                work(&me, &runtime, &arrived).unwrap_or_else(|out| *out)
            })
            .await
            .unwrap_or_else(|why| unanswered(&why))
    }

    // `offCheck()`.
    fn is_enabled(&self, speaks: Speaks) -> Result<(), Refused> {
        if self.is_on("xacml.enabled") {
            return Ok(());
        }
        Err(Box::new(speaks.refuse(
            501,
            codes::STS_XACML_0001,
            "not_implemented",
            "XACML is turned off on this service (xacml.enabled). The routes \
             stay registered and answer 501 rather than 404, because the \
             feature being off and the URL being wrong are different \
             sentences to a client. The policy repository in ou=policies is \
             untouched.",
        )))
    }

    // `remotePepOffCheck()`.
    fn takes_points(&self, speaks: Speaks) -> Result<(), Refused> {
        self.is_enabled(speaks)?;
        if self.is_on("xacml.remotePeps") {
            return Ok(());
        }
        Err(Box::new(speaks.refuse(
            501,
            codes::STS_XACML_0002,
            "not_implemented",
            "XACML is on, but remote Policy Enforcement Points are turned \
             off on this service (xacml.remotePeps). The register in ou=peps \
             is untouched, so a PEP that was registered is still listed and \
             comes back the moment this is turned on again.",
        )))
    }

    // `afterRevisions()`: the revision of a repository whose every change is
    // numbered.
    fn revision(&self, rt: &Handle, what: &str) -> Result<u64, Refused> {
        let here = realm::current_id();
        let settled = rt.block_on(self.shared.deps.watch.settled(&here));
        // What was numbered meanwhile is read with its number.
        self.shared.door.refresh();
        match settled {
            Ok(settled) if settled.is_settled => Ok(settled.revision),
            Ok(_) => {
                tracing::info!(
                    "xacml: {what} answered 503: the policy repository's \
                     revision is not settled yet."
                );
                let out = fail(
                    503,
                    codes::STS_XACML_0352,
                    "temporarily_unavailable",
                    "The policy repository changed and its revision is still \
                     being assigned. Retry shortly.",
                );
                Err(Box::new(with(out, "retry-after", SOON_S)))
            }
            Err(fault) => Err(faulted(&fault)),
        }
    }

    // `POST /xacml/pdp`.
    fn decide(&self, _: &Handle, sent: &Arrived) -> Told {
        self.is_enabled(Speaks::Json)?;
        self.xacml_access(sent, "write", "a decision request")?;
        let mut asked = match sts_xacml::json::parse_request(&sent.body) {
            Ok(asked) => asked,
            Err(why) => {
                return Ok(fail(
                    400,
                    codes::STS_XACML_0011,
                    "invalid_request",
                    &why.to_string(),
                ));
            }
        };
        let here = realm::current_id();
        let engine = &self.shared.engines.engine;
        let decided =
            engine.decide(&here, &mut asked).map_err(|f| faulted(&f))?;
        let decision = decided.answer.decision.to_string();
        self.shared.deps.watch.monitor.record(
            &here,
            "pdp",
            &decision,
            decision == "Permit",
        );
        self.audit(json!({
            "action": "xacml.decision",
            "actor": subject_of(&asked).unwrap_or_default(),
            "protocol": "XACML",
            "detail": format!("POST /xacml/pdp decided {decision}."),
        }));
        let out = told(200, &sts_xacml::json::write_response(&decided.answer));
        Ok(match decided.code {
            Some(code) => sts_http::mark(out, code),
            None => out,
        })
    }

    // `GET /xacml/policies`.
    fn policies(&self, rt: &Handle, sent: &Arrived) -> Told {
        self.is_enabled(Speaks::Json)?;
        self.xacml_access(sent, "read", "a policy listing")?;
        let revision = self.revision(rt, "GET /xacml/policies")?;
        let now = self.snapshot()?;
        let root = now.root().map(|root| root.name.clone());
        let store = &self.shared.engines.store;
        let rows: Vec<Json> = now
            .rows
            .iter()
            .map(|row| {
                let problems = match store.parsed(&row.document) {
                    Ok(policy) => validate::problems_in(&policy),
                    Err(why) => vec![why],
                };
                json!({
                    "name": row.name, "policyId": row.id, "kind": row.kind,
                    "version": row.version, "revision": row.revision,
                    "combiningAlgId": row.combining_alg_id,
                    "enabled": row.enabled,
                    "isRoot": root.as_ref() == Some(&row.name),
                    "description": row.description,
                    "application": row.application,
                    "orphanedAt": row.orphaned_at,
                    "document": row.document, "problems": problems,
                })
            })
            .collect();
        let mut body = json!({ "root": root });
        if root.is_none() {
            body["rootNote"] = json!(
                "No policy is marked as the root, so every decision is \
                 NotApplicable. A PDP evaluates one document and reaches the \
                 rest through PolicyIdReference."
            );
        }
        body["revision"] = json!(revision);
        body["policies"] = json!(rows);
        Ok(told(200, &body))
    }

    // `description()`.
    fn description(&self, base: &str) -> Result<Json, Refused> {
        let here = realm::current_id();
        let now = self.snapshot()?;
        let registry = &self.points.registry;
        let points = registry.all(&here).map_err(|f| faulted(&f))?.len();
        let door = |method: &str, path: &str, what: &str, requires: &str| {
            json!({ "method": method, "path": path, "what": what,
                    "requires": requires })
        };
        let (user, point) = (caller::XACML_USER, caller::REMOTE_PEPS);
        Ok(json!({
            "enabled": self.is_on("xacml.enabled"),
            "specification": "OASIS XACML 3.0 (core), JSON Profile 1.1",
            "pdpEndpoint": format!("{base}/xacml/pdp"),
            "repository": {
                "container": "ou=policies in the embedded directory",
                "policies": now.rows.len(),
                "enabledPolicies":
                    now.rows.iter().filter(|one| one.enabled).count(),
                "root": now.root().map(|root| root.name.clone()),
            },
            "remotePeps": {
                "enabled": self.is_on("xacml.remotePeps"),
                "registerAt": format!("{base}/xacml/pep/register"),
                "policiesAt": format!("{base}/xacml/pep/policies"),
                "heartbeatAt": format!("{base}/xacml/pep/heartbeat"),
                "requiresCertificate":
                    self.is_on("xacml.pepRequireCertificate"),
                "syncToken": sts_pap::peps::registry::sync_token(&now),
                "registered": points,
                "notify": self.is_on("xacml.pepNotify"),
                "contract": "THE PULL IS THE CONTRACT. A PEP polls the \
                    policies endpoint on its own interval with \
                    ?since=<syncToken>; an unchanged repository answers 304. \
                    The nudge this service sends on a change is an \
                    optimisation over that interval and never a replacement \
                    for it.",
            },
            "pip": {
                "source": "the embedded directory, access-subject category \
                           only",
                "attributePrefix": ATTRIBUTE_PREFIX,
                "available": true,
            },
            "conformance": "454 of the 455 mandatory OASIS conformance \
                cases; see xacml/conformance/ and xacml/CLAUDE.md.",
            "endpoints": [
                door("GET", "/xacml", "this document", user),
                door("POST", "/xacml/pdp",
                     "a decision — JSON Profile request in, response out",
                     user),
                door("GET", "/xacml/policies",
                     "the repository as the PDP sees it, documents included",
                     user),
                door("POST", "/xacml/pep/register",
                     "a remote PEP registers, over mutual TLS", point),
                door("GET", "/xacml/pep/policies",
                     "the enabled policies for a remote PEP to LOAD and \
                      evaluate; ?since=<syncToken> answers 304 when nothing \
                      changed", point),
                door("POST", "/xacml/pep/heartbeat",
                     "what a remote PEP has enforced, and which repository \
                      it holds", point),
                door("POST", "/xacml/pip",
                     "the Policy Information Point, in XACML's own XML: POST \
                      a <PIPRequest> carrying the <Request> you are deciding \
                      and one <AttributeDesignator> per attribute, get \
                      <Attributes> back in the shape a <Request> carries \
                      them. For a remote PEP, whose engine has no directory \
                      of its own", point),
            ],
            "access": {
                "mechanism": format!(
                    "a client certificate this service verifies against an \
                     anchor in its own truststore ({}), whose subject DN \
                     resolves to a directory entry",
                    caller::ANCHOR_DOOR),
                "xacmlUserGroup": self.text("roles.xacmlUserGroup"),
                "remotePepGroup": self.text("roles.remotePepGroup"),
                "enforced": self.is_on("xacml.enforceAccess"),
                "note": "The group is the GRANT and the certificate is only \
                    the IDENTITY: a valid certificate for a common name that \
                    is in neither group is fully authenticated and still \
                    refused. xacml.enforceAccess turns the whole layer off.",
            },
            "notYetHere": [
                "AttributeSelector and the XPath functions — a policy using \
                 one is Indeterminate rather than silently empty",
            ],
        }))
    }

    // `GET /xacml`: the description page, or the document it draws.
    fn describe(&self, _: &Handle, sent: &Arrived) -> Told {
        self.xacml_access(sent, "read", "the XACML surface description")?;
        let info = self.description(&sent.base)?;
        let (format, bias) = (sent.asked("format"), sent.asked("bias"));
        let is_one =
            |said: &str, all: &[&str]| said.is_empty() || all.contains(&said);
        let lower = format.to_lowercase();
        let given = sts_oauth::js::form_decode(&sent.raw_query);
        let times = |name| given.iter().filter(|(k, _)| k == name).count();
        let repeated = ["format", "bias"]
            .into_iter()
            .map(|name| (name, times(name)))
            .find(|(_, times)| *times > 1);
        let problem = if let Some((name, times)) = repeated {
            Some(format!(
                "the parameter \"{name}\" was given {times} times and this \
                 endpoint takes it once. It is refused rather than resolved \
                 to one of them, because choosing silently is how two \
                 readers of the same request come to disagree.\n"
            ))
        } else if !is_one(&lower, &["json", "xml", "html"]) {
            Some("format: must be \"json\", \"xml\" or \"html\"\n".to_string())
        } else if !is_one(bias, &["deny-biased", "permit-biased"]) {
            Some(
                "the query parameter \"bias\" is not acceptable: Invalid \
                 input.\n"
                    .to_string(),
            )
        } else {
            None
        };
        if let Some(problem) = problem {
            let mut out = HeaderMap::new();
            out.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/plain; charset=utf-8"),
            );
            let status = StatusCode::BAD_REQUEST;
            let out = sts_http::express::send(status, out, problem, true);
            return Ok(sts_http::mark(out, codes::STS_XACML_0016));
        }
        let as_json = match lower.as_str() {
            "" => prefers_json(sent.header("accept")),
            said => said == "json",
        };
        if as_json {
            return Ok(made(200, JSON_TYPE, info.to_string()));
        }
        let view = json!({ "kind": "xacml", "document": info,
                           "trustAnchorDoor": caller::ANCHOR_DOOR });
        let shells = self.shared.deps.surfaces.shells();
        let shell =
            shells.description(&sent.headers, "", "/xacml", "XACML 3.0", &view);
        let options = sts_http::shell::ServeOptions {
            csp: vec![("style-src".into(), Some("'self'".into()))],
            ..Default::default()
        };
        Ok(sts_http::shell::serve(&sent.headers, shell, &options))
    }

    // `GET /xacml/description.js`.
    fn script(&self, _: &Handle, sent: &Arrived) -> Told {
        self.xacml_access(sent, "read", "the XACML surface description")?;
        let surfaces = &self.shared.deps.surfaces;
        surfaces.description_script(&sent.headers).ok_or_else(|| {
            faulted(&Fault("the description script was not built".into()))
        })
    }

    // `websecurity.attemptShared(door, req, who, xacml.pipMaxPerWindow)`:
    // what refused, where the caller has asked too often.
    fn too_often(
        &self,
        rt: &Handle,
        door: &str,
        sent: &Arrived,
        who: &Caller,
    ) -> Option<Json> {
        let limit = Limit::from_json(&self.value("xacml.pipMaxPerWindow"));
        let limits = &self.shared.deps.limits;
        let name = if who.is_verified() { &who.dn } else { "" };
        let within = rt.block_on(limits.attempt_shared(
            door,
            &sent.address,
            name,
            &limit,
        ));
        (!within.ok()).then_some(within.value)
    }

    // `POST /xacml/pip`.
    fn inform(&self, rt: &Handle, sent: &Arrived) -> Told {
        self.takes_points(Speaks::Xml)?;
        let who = self.pep_identity(rt, sent);
        if let Some(full) = self.too_often(rt, "xacml-pip", sent, &who) {
            let retry = full["retryAfterS"].to_string();
            let out = pip_fail(
                429,
                codes::STS_XACML_0022,
                "too_many_requests",
                &format!(
                    "Too many PIP queries. {} The limit is {} per {}s on the \
                     {} bucket (xacml.pipMaxPerWindow, over \
                     security.rateLimitWindowS). A remote PEP that meets \
                     this is querying per decision with no caching — and \
                     note that it treats a refusal as an empty bag and goes \
                     on deciding on less information, so raising the limit \
                     is a real change rather than a cosmetic one.",
                    full["detail"].as_str().unwrap_or(""),
                    full["limit"],
                    self.value("security.rateLimitWindowS"),
                    full["kind"].as_str().unwrap_or(""),
                ),
            );
            return Ok(with(out, "retry-after", &retry));
        }
        let asking = "a PIP attribute query";
        self.pep_access(sent, &who, "read", asking, Speaks::Xml)?;
        let most = self
            .value("xacml.pipMaxDesignators")
            .as_f64()
            .filter(|n| *n >= 1.0)
            .map_or(64, |n| n as usize);
        let engine = &self.shared.engines.engine;
        let here = realm::current_id();
        let answer = pip_query::answer(engine, &here, &sent.body, most)
            .map_err(|fault| {
                tracing::error!(
                    "{}xacml: a PIP query could not be answered: {fault}",
                    tag(codes::STS_XACML_0351)
                );
                Box::new(pip_fail(
                    500,
                    codes::STS_XACML_0351,
                    "server_error",
                    "The directory could not be read.",
                ))
            })?;
        let said = match answer {
            Ok(said) => said,
            Err(refused) => {
                return Ok(pip_fail(
                    400,
                    refused.code,
                    "invalid_request",
                    &refused.why,
                ));
            }
        };
        let subject = match said.subject.as_str() {
            "" => "(no subject named)",
            subject => subject,
        };
        self.audit(json!({
            "action": "xacml.pip.query", "actor": who.dn,
            "protocol": "XACML",
            "detail": format!(
                "A remote PEP resolved {} designator(s) about \"{subject}\"; \
                 {} answered with values. Attributes: {}.",
                said.asked.len(), said.answered, said.asked.join(", ")),
        }));
        Ok(made(200, XML_TYPE, said.document))
    }
}

impl Family for Xacml {
    // `/admin-api/xacml` is `admin_xacml`'s, so this is not its name.
    fn name(&self) -> &'static str {
        "xacml-doors"
    }

    fn routes(self: Arc<Self>) -> axum::Router {
        use axum::routing::{get, post};
        type Work = fn(&Xacml, &Handle, &Arrived) -> Told;
        let me = &self;
        let at = |work: Work| {
            let me = me.clone();
            move |request: HttpRequest| me.clone().serve(request, work)
        };
        let reads: [(&str, Work); 8] = [
            ("/xacml", Xacml::describe),
            ("/xacml/description.js", Xacml::script),
            ("/xacml/policies", Xacml::policies),
            ("/xacml/pep/policies", Xacml::pull_policies),
            ("/xacml/pep/authzen-callers", Xacml::pull_authzen_callers),
            (
                "/xacml/pep/authzen-catalogue",
                Xacml::pull_authzen_catalogue,
            ),
            ("/xacml/pep/proxy", Xacml::pull_proxy),
            ("/xacml/pep/settings", Xacml::pull_settings),
        ];
        let writes: [(&str, Work); 10] = [
            ("/xacml/pdp", Xacml::decide),
            ("/xacml/pip", Xacml::inform),
            ("/xacml/pep/register", Xacml::register),
            ("/xacml/pep/heartbeat", Xacml::heartbeat),
            (
                "/xacml/pep/listener-certificate",
                Xacml::listener_certificate,
            ),
            ("/xacml/pep/introspect", Xacml::introspect),
            ("/xacml/pep/basic", Xacml::basic),
            ("/xacml/pep/saml", Xacml::saml),
            ("/xacml/pep/session", Xacml::session),
            ("/xacml/pep/identity", Xacml::identity),
        ];
        let mut out = axum::Router::new();
        for (path, work) in reads {
            let door = get(at(work)).fallback(crate::oauth::unrouted);
            out = out.route(path, door);
        }
        for (path, work) in writes {
            let door = post(at(work)).fallback(crate::oauth::unrouted);
            out = out.route(path, door);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::etag_matches;

    #[test]
    fn a_tag_is_matched_as_node_matches_it() {
        for held in ["\"abc\"", "W/\"abc\"", "\"x\", \"abc\"", "*", " * "] {
            assert!(etag_matches(held, "abc"), "{held}");
        }
        for other in ["", "abc", "\"abcd\"", "\"x\"abc\"y\""] {
            assert!(!etag_matches(other, "abc"), "{other}");
        }
        assert!(!etag_matches("*", ""));
    }
}
