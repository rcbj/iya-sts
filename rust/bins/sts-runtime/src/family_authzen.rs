// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE AUTHZEN API'S DOORS IN THE RUNTIME (`authzen/authzen.ts`):
//! `/access/v1/evaluation`, `/evaluations` and `/search/*`, and the
//! configuration document. What is asked and answered is `sts-authzen`'s;
//! who asks is in [`admission`], and what the answers stand on in
//! [`world`].
//!
//! **A REQUEST RUNS ON THE BLOCKING POOL**, over the families' one copy of
//! the directory, and writes nothing there.
//!
//! The Access Request and Approval Profile, whose doors are under
//! `/access/v1/access-requests`, is in [`requests`].

mod admission;
mod edge;
mod requests;
mod world;

pub(crate) use edge::Edge;
pub(crate) use requests::{
    admin::FAMILY as REQUESTS, Act, Finished, FormRefused, FormSent, Requests,
    Stores,
};
pub(crate) use world::fga_state;

use std::sync::Arc;

use axum::extract::Request as HttpRequest;
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::Response;
use serde_json::{json, Map, Value as Json};
use sts_authzen::access_request::{CATALOGS_PATH, REQUESTS_PATH, SCHEMA_PATH};
use sts_authzen::caller::{Door, API_OBJECT};
use sts_authzen::map::SUPPORTED_OBLIGATION_TYPES;
use sts_authzen::model::{self, Refusal};
use sts_authzen::search::{Kind, KINDS};
use sts_authzen::service::{
    self, Evaluator, EVALUATIONS_PATH, EVALUATION_PATH, METADATA_PATH,
    SEARCH_PATH,
};
use sts_cluster::schedule::JobSpec;
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::realm;
use sts_mgmt_api::families::Asked;
use sts_mgmt_api::setup::Answered;
use sts_pap::peps::acts::PepAdmin;
use tokio::runtime::Handle;

use crate::family::{Family, Shared};
use crate::family_xacml::Arrived;

const JSON_TYPE: &str = "application/json; charset=utf-8";
const REQUEST_ID: &str = "x-request-id";
/// How long a signed configuration document is good for, in seconds.
const SIGNED_FOR_S: i64 = 3600;

/// A request that is answered already. Boxed: it is large, and rare.
type Refused = Box<Response>;
type Told = Result<Response, Refused>;

fn made(status: u16, body: String) -> Response {
    let mut headers = HeaderMap::new();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(JSON_TYPE));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    let status = StatusCode::from_u16(status)
        .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    sts_http::express::send(status, headers, body, true)
}

fn headed(mut out: Response, name: &'static str, value: &str) -> Response {
    match HeaderValue::from_str(value) {
        Ok(value) => {
            out.headers_mut()
                .insert(HeaderName::from_static(name), value);
        }
        Err(why) => tracing::debug!("authzen: {name} was not sent: {why}"),
    }
    out
}

/// `send()`: an error of the API, with its code recorded.
fn refuse(status: u16, code: ErrorCode, message: &str) -> Refused {
    let body = model::held(
        "error",
        json!({ "error": { "status": status, "message": message } }),
        "AuthZEN",
    );
    Box::new(sts_http::mark(made(status, format!("{body:#}")), code))
}

fn refused(refusal: &Refusal) -> Refused {
    refuse(refusal.status, refusal.code, &refusal.message)
}

/// `^[\x21-\x7e]{1,128}$`.
fn request_id(sent: &Arrived) -> &str {
    let id = sent.header(REQUEST_ID);
    let is_one = (1..=128).contains(&id.len())
        && id.bytes().all(|b| (0x21..=0x7e).contains(&b));
    if is_one {
        id
    } else {
        ""
    }
}

/// The AuthZEN API.
pub struct Authzen {
    shared: Arc<Shared>,
    points: PepAdmin,
}

impl Authzen {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn family(shared: Arc<Shared>) -> Arc<dyn Family> {
        Arc::new(Authzen::over(shared))
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn over(shared: Arc<Shared>) -> Authzen {
        let points = &shared.deps.points;
        Authzen {
            points: points.over(&shared.registers, &shared.engines),
            shared,
        }
    }

    // `config.value(key) !== false`.
    fn is_on(&self, key: &str) -> bool {
        self.shared.deps.settings.value_of(key).as_bool()
    }

    fn text(&self, key: &str) -> String {
        let value = self.shared.deps.settings.value_of(key);
        value.as_str().trim().to_string()
    }

    async fn serve(
        self: Arc<Self>,
        request: HttpRequest,
        work: impl FnOnce(&Authzen, &Handle, &Arrived) -> Told + Send + 'static,
    ) -> Response {
        let d = &self.shared.deps;
        d.oauth.reload_directory();
        d.oauth.ensure_keys().await;
        let facts = request.extensions().get::<sts_tls::ConnectionFacts>();
        let certificate = d.trust.client_of(facts.cloned()).await;
        let arrived = Arrived::of(&self.shared, &request, certificate);
        let runtime = Handle::current();
        let me = self.clone();
        self.shared
            .waiting(arrived.address.clone(), move || {
                let out = work(&me, &runtime, &arrived);
                let out = out.unwrap_or_else(|out| *out);
                match request_id(&arrived) {
                    "" => out,
                    id => headed(out, REQUEST_ID, id),
                }
            })
            .await
            .unwrap_or_else(|why| {
                tracing::error!(
                    "{}authzen: a request was not worked on: {why}",
                    tag(codes::STS_AUTHZEN_0028)
                );
                *refuse(
                    500,
                    codes::STS_AUTHZEN_0028,
                    "The PDP could not evaluate the request.",
                )
            })
    }

    // `offCheck()`.
    fn is_open(&self) -> Result<(), Refused> {
        if !self.is_on("authzen.enabled") || !self.is_on("xacml.enabled") {
            return Err(refuse(
                403,
                codes::STS_AUTHZEN_0013,
                "The AuthZEN API is turned off in this realm \
                 (authzen.enabled, or xacml.enabled, whose engine it decides \
                 with).",
            ));
        }
        if self.shared.registers.apps.get(API_OBJECT).is_none() {
            return Err(refuse(
                403,
                codes::STS_AUTHZEN_0014,
                &format!(
                    "This realm has no {API_OBJECT} application, the AuthZEN \
                     API's resource object, so the API is off here."
                ),
            ));
        }
        Ok(())
    }

    // `isJsonType()`.
    fn is_json(&self, sent: &Arrived) -> Result<(), ()> {
        let kind = sent.header("content-type").split(';').next();
        let is_one = kind.unwrap_or("").trim();
        if is_one.eq_ignore_ascii_case("application/json") {
            Ok(())
        } else {
            Err(())
        }
    }

    /// One question, from a caller who may ask it.
    fn ask(
        &self,
        rt: &Handle,
        sent: &Arrived,
        answer: impl FnOnce(&Evaluator<'_>, &str) -> Result<Json, Refusal>,
    ) -> Told {
        let caller = self.authenticate(rt, sent)?;
        self.may_ask(sent, &caller)?;
        self.is_json(sent).map_err(|()| {
            refuse(
                415,
                codes::STS_AUTHZEN_0117,
                "The request must carry Content-Type: application/json \
                 (AuthZEN 1.0 section 10.1).",
            )
        })?;
        let evaluator = Evaluator::new(self, &caller, &sent.base)
            .speaking(sent.header("accept-language"));
        let said = answer(&evaluator, request_id(sent));
        said.map(|body| made(200, body.to_string()))
            .map_err(|refusal| refused(&refusal))
    }

    // `POST /access/v1/evaluation`.
    fn evaluation(&self, rt: &Handle, sent: &Arrived) -> Told {
        self.is_open()?;
        self.ask(rt, sent, |evaluator, id| {
            evaluator.evaluation(&service::body_of(sent.body.as_bytes()), id)
        })
    }

    // `POST /access/v1/evaluations`.
    fn evaluations(&self, rt: &Handle, sent: &Arrived) -> Told {
        self.is_open()?;
        if !self.is_on("authzen.batchEnabled") {
            return Err(refuse(
                403,
                codes::STS_AUTHZEN_0039,
                &format!(
                    "The batch endpoint is turned off in this realm \
                     (authzen.batchEnabled); {EVALUATION_PATH} still answers."
                ),
            ));
        }
        self.ask(rt, sent, |evaluator, id| {
            evaluator.evaluations(sent.body.as_bytes(), id)
        })
    }

    // `POST /access/v1/search/{kind}`.
    fn search(&self, rt: &Handle, sent: &Arrived, kind: Kind) -> Told {
        self.is_open()?;
        if !self.is_on("authzen.searchEnabled") {
            return Err(refuse(
                403,
                codes::STS_AUTHZEN_0044,
                "The search endpoints are turned off in this realm \
                 (authzen.searchEnabled).",
            ));
        }
        self.ask(rt, sent, |evaluator, id| {
            let given = service::body_of(sent.body.as_bytes());
            evaluator.search(kind, &given, id)
        })
    }

    /// `unsignedMetadata()`.
    fn metadata(&self, base: &str) -> Map<String, Json> {
        let direct = self.text("global.mtlsBaseUrl");
        let direct = direct.trim_end_matches('/');
        // As Node reads it: a door nobody named is not `bearer`.
        let door = Door::of(&self.text("authzen.callerAuthentication"));
        let asked_at = if door != Door::Bearer && !direct.is_empty() {
            let prefix = self.shared.deps.registry.current_prefix();
            format!("{direct}{prefix}")
        } else {
            base.to_string()
        };
        let mut out = Map::new();
        let mut put = |name: &str, value: Json| {
            out.insert(name.to_string(), value);
        };
        put("policy_decision_point", json!(base));
        put(
            "access_evaluation_endpoint",
            json!(format!("{asked_at}{EVALUATION_PATH}")),
        );
        if self.is_on("authzen.batchEnabled") {
            put(
                "access_evaluations_endpoint",
                json!(format!("{asked_at}{EVALUATIONS_PATH}")),
            );
        }
        if self.is_on("authzen.searchEnabled") {
            for kind in ["subject", "resource", "action"] {
                put(
                    &format!("search_{kind}_endpoint"),
                    json!(format!("{asked_at}{SEARCH_PATH}{kind}")),
                );
            }
        }
        if self.is_on("authzen.obligationsProfile") {
            put("supported_obligations", json!(SUPPORTED_OBLIGATION_TYPES));
        }
        if self.is_on("authzen.tokenExchange") {
            put("capabilities", json!([sts_authzen::exchange::CAPABILITY]));
        }
        self.advertise(&mut out, base);
        out
    }

    // `sendMetadata()`.
    fn configuration(&self, rt: &Handle, sent: &Arrived) -> Told {
        self.is_open()?;
        let mut out = self.metadata(&sent.base);
        if self.is_on("authzen.signedMetadata") {
            match rt.block_on(self.signed(&out, &sent.base)) {
                Ok(signed) => {
                    out.insert("signed_metadata".into(), json!(signed));
                }
                Err(why) => tracing::error!(
                    "{}authzen: the metadata could not be signed: {why}",
                    tag(codes::STS_AUTHZEN_0040)
                ),
            }
        }
        let body = model::held("metadata", Json::Object(out), METADATA_PATH);
        Ok(made(200, format!("{body:#}")))
    }

    // `signPublishedDocument()`.
    async fn signed(
        &self,
        document: &Map<String, Json>,
        base: &str,
    ) -> Result<String, String> {
        let oauth = &self.shared.deps.oauth.tokens;
        let now = oauth.clock.now_s();
        let mut claims = document.clone();
        claims.insert("sub".into(), json!(base));
        claims.insert("iss".into(), json!(base));
        claims.insert("iat".into(), json!(now));
        claims.insert("exp".into(), json!(now + SIGNED_FOR_S));
        oauth.signer.sign(&claims, "JWT", "RS256").await
    }

    /// The configuration document at the path RFC 8615 derives for a realm,
    /// asked of the default realm: `…/realm/<id>`. Nothing else is there.
    async fn at_path(
        self: Arc<Self>,
        rest: String,
        request: HttpRequest,
    ) -> Response {
        let segments: Vec<&str> =
            rest.split('/').filter(|one| !one.is_empty()).collect();
        let registry = &self.shared.deps.registry;
        let named = match segments.as_slice() {
            ["realm", id]
                if realm::current().is_default()
                    && *id != realm::DEFAULT_ID =>
            {
                registry.get(id)
            }
            _ => None,
        };
        let Some(named) = named else {
            let out = crate::oauth::unrouted(request).await;
            return sts_http::mark(out, codes::STS_AUTHZEN_0035);
        };
        realm::run(named, self.serve(request, Authzen::configuration)).await
    }
}

impl Family for Authzen {
    // `/admin-api/xacml/authzen` is under the XACML console's name.
    fn name(&self) -> &'static str {
        "authzen-doors"
    }

    fn jobs(self: Arc<Self>) -> Vec<JobSpec> {
        vec![requests::job(&self.shared)]
    }

    fn administers(&self, name: &str) -> bool {
        name == REQUESTS
    }

    fn admin(&self, asked: &Asked<'_>) -> Option<Answered> {
        self.shared.door.refresh();
        self.requests().administered(asked)
    }

    fn routes(self: Arc<Self>) -> axum::Router {
        use axum::routing::{get, post, MethodRouter};
        type Work = fn(&Authzen, &Handle, &Arrived) -> Told;
        let me = &self;
        let at = |work: Work| {
            let me = me.clone();
            move |request: HttpRequest| me.clone().serve(request, work)
        };
        let only = |door: MethodRouter| door.fallback(crate::oauth::unrouted);
        let mut out = axum::Router::new()
            .route(EVALUATION_PATH, only(post(at(Authzen::evaluation))))
            .route(EVALUATIONS_PATH, only(post(at(Authzen::evaluations))))
            .route(METADATA_PATH, only(get(at(Authzen::configuration))));
        for kind in KINDS {
            let me = self.clone();
            let door = move |request: HttpRequest| {
                me.clone().serve(request, move |me, rt, sent| {
                    me.search(rt, sent, kind)
                })
            };
            let path = format!("{SEARCH_PATH}{}", kind.name());
            out = out.route(&path, only(post(door)));
        }
        type Under = fn(&Authzen, &Handle, &Arrived, &str) -> Told;
        // What is asked about one task, or one evaluation's denial.
        let about = |work: Under| {
            let me = me.clone();
            move |axum::extract::Path(id): axum::extract::Path<String>,
                  request: HttpRequest| {
                me.clone()
                    .serve(request, move |me, rt, sent| work(me, rt, sent, &id))
            }
        };
        let cancel = about(Authzen::cancel_request);
        out = out
            .route(REQUESTS_PATH, only(post(at(Authzen::submit_request))))
            .route(SCHEMA_PATH, only(get(at(Authzen::request_schema))))
            .route(
                &format!("{CATALOGS_PATH}/{{id}}"),
                only(get(about(|me, rt, sent, id| {
                    me.request_catalog(rt, sent, id, None)
                }))),
            )
            .route(
                &format!("{CATALOGS_PATH}/{{id}}/entitlements"),
                only(get(about(|me, rt, sent, id| {
                    me.request_catalog(rt, sent, id, Some(false))
                }))),
            )
            .route(
                &format!("{CATALOGS_PATH}/{{id}}/entitlement-scopes"),
                only(get(about(|me, rt, sent, id| {
                    me.request_catalog(rt, sent, id, Some(true))
                }))),
            )
            .route(
                &format!("{REQUESTS_PATH}/{{id}}"),
                only(get(about(Authzen::request_status))),
            )
            .route(
                &format!("{REQUESTS_PATH}/{{id}}/cancel"),
                only(post(cancel.clone()).delete(cancel)),
            );
        let me = self.clone();
        let named =
            move |axum::extract::Path(rest): axum::extract::Path<String>,
                  request: HttpRequest| {
                me.clone().at_path(rest, request)
            };
        out.route(&format!("{METADATA_PATH}/{{*rest}}"), only(get(named)))
    }
}
