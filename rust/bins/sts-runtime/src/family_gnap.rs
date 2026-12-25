// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! GNAP IN THE RUNTIME (`gnap/`; RFC 9635 and RFC 9767): the routes, and
//! `sts-gnap`'s ports over the runtime's stores, registers, sessions,
//! consent, policy and trust (`family_gnap/service.rs`).
//!
//! **A REQUEST RUNS ON THE BLOCKING POOL**, where it may wait for a write of
//! the directory, for a claim and for a signature. Its unit of work, its
//! realm and its address go with it.
//!
//! **WHAT IS SPENT ONCE IS A CLAIM** (`family_gnap/stores.rs`): of any number
//! of requests on any number of nodes, one is told it won, and it gives the
//! claim back when its unit does not commit.
//!
//! **A PUSHED FINISH IS SENT AFTER THE COMMIT**, through the one way out.
//!
//! NOT CONNECTED, and refused or left out meanwhile:
//!
//! * the biscuit and zcap formats: no engine, so neither is offered;
//! * a SAML assertion, released or presented;
//! * mail to a resource owner: the request waits on their portal;
//! * Shared Signals events, the device register and the account review.

// A refusal is the response it is answered with, and is the rare path.
#![allow(clippy::result_large_err)]

use std::future::Future;
use std::sync::{Arc, OnceLock, PoisonError};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::Request as HttpRequest;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::Response;
use serde_json::{json, Map, Value as Json};
use sts_authn::ports as authn;
use sts_cluster::schedule::{JobSpec, Schedule};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::realm as ambient;
use sts_core::unit;
use sts_gnap::grants::{Answer, Grants};
use sts_gnap::model;
use sts_gnap::proof::{IssuedIdentity, NotVouched, Revoked, TlsPeer};
use sts_gnap::push::{push_finish, Delivery, PushDoor};
use sts_gnap::refusal::Refusal;
use sts_gnap::service::{Finish, Incoming};
use sts_gnap::spend::SharedTotals;
use sts_http::express;
use sts_mgmt_api::families::Asked;
use sts_mgmt_api::setup::Answered;
use sts_oauth::client_auth::PeerCertificate;
use sts_trust::ports::Outbound as _;
use tokio::runtime::Handle;

use self::service::{Certificates, Owners, Parts, World};
use self::stores::Stores;
use self::tokens::{Door, Mint, NoEngine};
use crate::family::{Family, Shared};
use crate::family_kerberos::policy::{Policies, World as PolicyWorld};
use crate::family_kerberos::register::Register;

mod catalogue;
mod console;
#[cfg(test)]
mod gnap_tests;
mod pages;
mod seam;
mod service;
pub(crate) mod signals;
mod stores;
mod tokens;

pub use seam::{Carrying, Seam};

pub const PROTOCOL: &str = "GNAP";
const BISCUIT_REVOCATIONS: &str = "/gnap/biscuit/revocations";
const EXPIRY_JOB: &str = "gnap.grant-expiry";
const EXPIRY_EVERY_MS: f64 = 300_000.0;
const SPEND_PURGE_JOB: &str = "gnap.spend-purge";
const SPEND_PURGE_EVERY_MS: f64 = 3_600_000.0;
const JSON_TYPE: HeaderValue =
    HeaderValue::from_static("application/json; charset=utf-8");
const NO_STORE: HeaderValue = HeaderValue::from_static("no-store");
/// `RESERVED_AS_NAMES`: the first segments that are other surfaces'.
const RESERVED: [&str; 28] = [
    "admin",
    "admin-api",
    "realm",
    "realms",
    "portal",
    "authn",
    "oauth2",
    "gnap",
    "ssf",
    "scim",
    "xacml",
    "saml2",
    "saml11",
    "wsfed",
    "wstrust",
    "tls",
    "pki",
    "federation",
    "spiffe",
    "logout",
    "ldap",
    "krb5",
    "sts",
    ".well-known",
    "vci",
    "vp",
    "did",
    "dpop",
];
const RESERVED_TOO: [&str; 2] = ["home", "KdcProxy"];

/// GNAP.
pub struct Gnap {
    parts: Arc<Parts>,
    /// What the pages' CSRF tokens are made with.
    csrf_secret: String,
    issuers: sts_oauth::jwt_access_token::JwtAccessTokens,
    /// Where a finish is sent from by work that is no request's.
    runtime: OnceLock<Handle>,
}

/// A request, as far as the front of the service read it.
struct Arrived {
    method: String,
    path: String,
    query: String,
    /// The realm's segment, taken off before the routes are matched.
    prefix: String,
    base: String,
    headers: HeaderMap,
    address: String,
    /// The origins this service's own pages are loaded from.
    origins: Vec<String>,
    body: Bytes,
    peer: Option<TlsPeer>,
}

impl Arrived {
    // A header's bytes as Node reads them, one character each.
    fn header(&self, name: &str) -> String {
        self.headers.get(name).map_or_else(String::new, latin1)
    }

    fn target(&self) -> String {
        match self.query.as_str() {
            "" => self.path.clone(),
            query => format!("{}?{query}", self.path),
        }
    }

    fn session_request(&self) -> authn::Request {
        let request = authn::Request {
            cookie: self.header("cookie"),
            user_agent: self.header("user-agent"),
            skipped: self.header("secure-session-skipped"),
            address: self.address.clone(),
            url: self.target(),
            ..authn::Request::default()
        };
        request.accounts.lock().response_open = true;
        request
    }

    // The path's last segment; empty where it is not base64url,
    // which is what every identifier this family puts in an address is.
    fn named(&self) -> &str {
        let last = self.path.rsplit('/').next().unwrap_or("");
        let word = |b: u8| b.is_ascii_alphanumeric() || b"_-".contains(&b);
        if last.bytes().all(word) {
            last
        } else {
            ""
        }
    }
}

// A hot path (every request): no span.
fn spelled(headers: &HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(name, value)| (name.to_string(), latin1(value)))
        .collect()
}

// A hot path (every header of every request): no span.
fn latin1(value: &HeaderValue) -> String {
    value.as_bytes().iter().copied().map(char::from).collect()
}

/// One request at work, on a thread of the blocking pool.
struct Call<'a> {
    family: &'a Arc<Gnap>,
    runtime: &'a Handle,
    arrived: &'a Arrived,
    world: &'a World,
    grants: &'a Grants<'a, World, Mint<'a>>,
    /// The request as the session doors read it, and mark it.
    request: authn::Request,
}

impl Call<'_> {
    // Waits for what is asynchronous, on this thread.
    fn wait<T>(&self, work: impl Future<Output = T>) -> T {
        self.runtime.block_on(Box::pin(work))
    }

    // The request, as the engine reads it.
    fn incoming<T>(&self, act: impl FnOnce(&Incoming<'_>) -> T) -> T {
        let arrived = self.arrived;
        let headers = spelled(&arrived.headers);
        let target = format!("{}{}", arrived.base, arrived.target());
        let issuer = self.family.issuers.issuer_for(&arrived.base);
        act(&Incoming {
            request: sts_crypto::httpsig::Request {
                method: &arrived.method,
                target_uri: &target,
                headers: &headers,
            },
            raw: &arrived.body,
            peer: arrived.peer.as_ref(),
            base: &arrived.base,
            gnap_base: &arrived.base,
            issuer: &issuer,
        })
    }

    fn off(&self) -> Option<Response> {
        (!self.world.on("gnap.enabled")).then(|| {
            error(
                404,
                "request_denied",
                "GNAP is turned off in this trust realm (gnap.enabled).",
                codes::STS_GNAP_0161,
            )
        })
    }

    // The authorization server the path names, or the answer that ends it.
    fn server(&self, name: &str) -> Result<String, Response> {
        let bad = |said: &str| {
            error(400, "invalid_request", said, codes::STS_GNAP_0162)
        };
        const SPELLED: &str = "the params parameter \"as\" is not \
            acceptable: must be printable ASCII with no spaces.";
        let name = sts_http::cors::percent_decode_strict(name)
            .filter(|name| name.bytes().all(|b| (0x21..=0x7e).contains(&b)))
            .ok_or_else(|| bad(SPELLED))?;
        if RESERVED.contains(&name.as_str())
            || RESERVED_TOO.contains(&name.as_str())
        {
            return Err(self.nowhere());
        }
        if !sts_oauth::jwt_access_token::is_server_id(&name) {
            return Err(bad("as is not the name of an authorization server."));
        }
        let servers = &self.world.parts.shared.deps.oauth.servers;
        servers.ensure(&name, true, true);
        Ok(name)
    }

    // The answer of a path nobody routed.
    fn nowhere(&self) -> Response {
        let method = self.arrived.method.parse().unwrap_or_default();
        let uri = self.arrived.target().parse().unwrap_or_default();
        self.wait(sts_http::not_found(method, uri, None))
    }
}

/// `{ error: { code, description } }`, under the code it is recorded as.
fn error(status: u16, name: &str, why: &str, code: ErrorCode) -> Response {
    let body = json!({ "error": { "code": name, "description": why } });
    model::hold_error(name, "GNAP");
    sts_http::mark(document(status, &body, false), code)
}

fn document(status: u16, body: &Json, pretty: bool) -> Response {
    let mut headers = HeaderMap::new();
    headers.insert(header::CONTENT_TYPE, JSON_TYPE);
    headers.insert(header::CACHE_CONTROL, NO_STORE);
    let text = if pretty {
        serde_json::to_string_pretty(body).unwrap_or_default()
    } else {
        body.to_string()
    };
    express::send(status_of(status), headers, text, true)
}

fn status_of(status: u16) -> StatusCode {
    StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
}

/// A refusal, in GNAP's shape. The API of a resource server knows two
/// statuses: 404 and 400 (RFC 9767 section 3).
fn refused(refusal: &Refusal, resource_server: bool) -> Response {
    let status = match (resource_server, refusal.status) {
        // A defect is nobody's bad request, whoever asked.
        (_, Some(500)) => 500,
        (true, Some(404)) => 404,
        (true, _) => 400,
        (false, Some(status)) => status,
        (false, None) => match refusal.gnap_error {
            "invalid_client" => 401,
            "user_denied" | "request_denied" | "unknown_user" => 403,
            _ => 400,
        },
    };
    let why = if status == 500 {
        tracing::error!(
            "{}gnap: a request failed: {}",
            tag(refusal.code),
            refusal.why
        );
        "The authorization server could not process this request."
    } else {
        &refusal.why
    };
    let mut body = json!({
        "error": { "code": refusal.gnap_error, "description": why },
    });
    if let Some(member) = &refusal.keep_going {
        body["continue"] = member.0.clone();
    }
    model::hold_error(refusal.gnap_error, "GNAP");
    model::hold("error-response", &body, "GNAP error");
    sts_http::mark(document(status, &body, false), refusal.code)
}

fn answered(
    outcome: Result<Answer, Refusal>,
    set: &str,
    resource_server: bool,
) -> Response {
    match outcome {
        Err(refusal) => refused(&refusal, resource_server),
        Ok(answer) => match &answer.body {
            Some(body) => {
                model::hold(set, body, set);
                document(answer.status, body, false)
            }
            None => {
                let mut response = Response::default();
                *response.status_mut() = StatusCode::NO_CONTENT;
                response
                    .headers_mut()
                    .insert(header::CACHE_CONTROL, NO_STORE);
                response
            }
        },
    }
}

fn broken(why: &str) -> Response {
    refused(&Refusal::failed(why), false)
}

/// The push's own door: the one way out, for a GNAP client's finish URI.
struct Pushing(Arc<Parts>);

impl PushDoor for Pushing {
    type Vetted = ();

    fn outbound_allowed(&self) -> bool {
        let settings = &self.0.shared.deps.settings;
        settings.value_of("federation.outbound").as_bool()
    }

    async fn vet(&self, host: &str) -> Result<(), String> {
        let outbound = &self.0.shared.deps.trust.outbound;
        outbound.vet_host(host, false).await.map(|_| ())
    }

    // The way out looks the host up again and dials what it vetted.
    async fn post(
        &self,
        url: &url::Url,
        _vetted: (),
        body: Vec<u8>,
        timeout_ms: u64,
        max_bytes: usize,
    ) -> Delivery {
        use crate::outbound::{Ask, Effect, How};
        let asked = self.0.shared.deps.trust.outbound.send(Ask {
            family: &sts_trust::outbound::policy::GNAP,
            url: url.as_str(),
            effect: Effect::Changes,
            method: hyper::Method::POST,
            headers: vec![("content-type", "application/json".to_string())],
            body,
            agent: "gnap",
            timeout: Duration::from_millis(timeout_ms),
            cap: max_bytes,
            ca: Vec::new(),
            identity: None,
            exemption: Default::default(),
            signed_artifact: false,
        });
        match Box::pin(asked).await {
            Ok(answer) => Delivery::Answered(answer.status),
            Err(no) => match no.how {
                How::TimedOut => Delivery::TimedOut(no.why),
                How::Network | How::TooLarge => Delivery::Failed(no.why),
                _ => Delivery::Refused(
                    no.code.unwrap_or(codes::STS_GNAP_0606),
                    no.why,
                ),
            },
        }
    }
}

// The certificate of the connection, as the key proofs read it.
fn tls_peer(peer: PeerCertificate) -> TlsPeer {
    TlsPeer {
        verified: if peer.verified {
            Ok(())
        } else {
            Err(NotVouched {
                error: peer.error.clone(),
                why: "no authority this realm trusts vouches for it"
                    .to_string(),
            })
        },
        revoked: peer.revocation_refused.map(|(code, policy, why)| Revoked {
            code,
            policy,
            why,
        }),
        issued: peer.issued.filter(|one| one.issued_here).map(|one| {
            IssuedIdentity {
                accepted: one.accepted,
                kind: one.kind,
                username: one.username,
                serial_hex: one.serial_hex,
                held: one.held,
            }
        }),
        certificate: peer.der,
    }
}

impl Gnap {
    /// Declares the family's stores and builds what answers.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn family(shared: Arc<Shared>) -> Arc<dyn Family> {
        let seam = shared.deps.oauth.gnap.clone();
        let d = &shared.deps;
        let register = Arc::new(Register::new(
            d.settings.clone(),
            d.mode.clone(),
            d.registry.clone(),
            d.live.clone(),
            d.persistence.clone(),
            crate::solo::AuditedEffects::new(
                d.audit.clone(),
                d.trust.door.clone(),
                d.settings.clone(),
                d.mode.clone(),
                d.signals.clone(),
                // This family writes no GNAP member of an application.
                Default::default(),
            ),
        ));
        let policies = Policies::new(
            Arc::new(PolicyWorld {
                devices: d.devices.clone(),
                passkeys: d.passkeys.clone(),
                credentials: d.credentials.clone(),
                watch: d.watch.clone(),
                settings: d.settings.clone(),
                mode: d.mode.clone(),
                lifecycle: d.lifecycle.clone(),
                register,
                audit: d.audit.clone(),
                risk: d.risk.clone(),
            }),
            d.conditional.clone(),
            None,
        );
        let people = sts_authn_api::wiring::DirectoryPorts {
            directory: d.live.clone(),
            index: sts_directory::LiveIndex::new(d.live.clone()),
            persistence: d.persistence.clone(),
            registry: d.registry.clone(),
            settings: d.settings.clone(),
            mode: d.mode.clone(),
        };
        let parts = Arc::new(Parts {
            stores: Stores::new(
                d.settings.clone(),
                d.claims.clone(),
                &d.lifecycle,
                &d.handles,
            ),
            policies,
            people,
            rules: Certificates(d.trust.clone()),
            owners: Owners::default(),
            shared: shared.clone(),
        });
        let gone = Arc::downgrade(&parts);
        d.lifecycle.on_remove(Arc::new(move |id: &str| {
            if let Some(parts) = gone.upgrade() {
                parts.owners.forget(id);
            }
        }));
        let family = Arc::new(Gnap {
            csrf_secret: csrf_secret(),
            issuers: sts_oauth::jwt_access_token::JwtAccessTokens::new(
                d.settings.clone(),
            ),
            parts,
            runtime: OnceLock::new(),
        });
        seam.join(&family);
        family
    }

    fn shared(&self) -> &Arc<Shared> {
        &self.parts.shared
    }

    fn world(&self, bases: Vec<String>, runtime: Handle) -> World {
        let parts = self.parts.clone();
        let push = Arc::new(move |finish: Finish| {
            push_later(&parts, &runtime, finish);
        });
        World::new(self.parts.clone(), bases, push)
    }

    // Everything a request or an act decides with, for as long as it runs.
    fn with_grants<R>(
        &self,
        bases: Vec<String>,
        runtime: Handle,
        act: impl FnOnce(&World, &Grants<'_, World, Mint<'_>>) -> R,
    ) -> R {
        let world = self.world(bases, runtime);
        let door = Door(&world);
        let mint = mint_over(&door);
        act(&world, &Grants::new(&world, &mint))
    }

    // The two pages are where a browser that was never here arrives
    // (`ARRIVAL_PATHS`), and their acts are bound to its cookie.
    fn arrival(
        &self,
        arrived: &Arrived,
        request: &authn::Request,
    ) -> Vec<String> {
        let page = |at: &str| {
            let rest = arrived.path.strip_prefix(at);
            rest.is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        };
        if !page("/gnap/code") && !page("/gnap/approve") {
            return Vec::new();
        }
        let sessions = &self.shared().deps.sessions;
        sessions.touch_arrival_session(request);
        let mut cookies = authn::Response::default();
        let cookie = sts_authn::record::SESSION_COOKIE;
        if sessions.cookie_session(Some(request), cookie).is_none()
            && sessions
                .start_arrival_session(request, &mut cookies, "arrival")
                .is_none()
        {
            tracing::debug!("gnap: no arrival session was started.");
        }
        cookies.cookies
    }

    /// Work that is no request of the protocol's: a sign-out's, the
    /// register's, the console's. `None` before the service has started.
    #[tracing::instrument(level = "debug", skip_all)]
    fn apart<R>(
        &self,
        act: impl FnOnce(&World, &Grants<'_, World, Mint<'_>>) -> R,
    ) -> Option<R> {
        let runtime = self.runtime.get()?.clone();
        Some(self.with_grants(Vec::new(), runtime, act))
    }

    fn arrived(&self, request: &HttpRequest) -> Arrived {
        let d = &self.shared().deps;
        let found = request.extensions();
        let over_tls = found.get::<sts_http::cookie_wire::OverTls>().is_some();
        let peer = found.get::<sts_http::client_address::Peer>().copied();
        let headers = request.headers().clone();
        let prefix = d.registry.current_prefix();
        Arrived {
            method: request.method().to_string(),
            path: request.uri().path().to_string(),
            query: request.uri().query().unwrap_or("").to_string(),
            base: sts_authn_api::router::base_of(
                &d.settings,
                &headers,
                over_tls,
                &prefix,
            ),
            prefix,
            address: d.http.client_address_of(&headers, peer.as_ref()),
            origins: d.http.own_origins(&headers, peer.as_ref(), over_tls),
            headers,
            body: found
                .get::<sts_http::body::ParsedBody>()
                .map(|b| b.bytes.clone())
                .unwrap_or_default(),
            peer: None,
        }
    }

    async fn serve(
        self: Arc<Self>,
        request: HttpRequest,
        work: fn(&Call<'_>) -> Response,
    ) -> Response {
        let d = &self.shared().deps;
        d.oauth.reload_directory();
        d.oauth.ensure_keys().await;
        let mut arrived = self.arrived(&request);
        let connection = request
            .extensions()
            .get::<sts_tls::ConnectionFacts>()
            .cloned();
        drop(request);
        arrived.peer = d.trust.client_of(connection).await.map(tls_peer);
        let runtime = Handle::current();
        let me = self.clone();
        self.shared()
            .waiting(arrived.address.clone(), move || {
                let bases = vec![arrived.base.clone()];
                let request = arrived.session_request();
                me.with_grants(bases, runtime.clone(), |world, grants| {
                    let mut response = work(&Call {
                        family: &me,
                        runtime: &runtime,
                        arrived: &arrived,
                        world,
                        grants,
                        request: request.clone(),
                    });
                    let minted = me.arrival(&arrived, &request);
                    let more = request.accounts.take_appended();
                    for line in minted.into_iter().chain(more) {
                        if let Ok(line) = HeaderValue::from_str(&line) {
                            response
                                .headers_mut()
                                .append(header::SET_COOKIE, line);
                        }
                    }
                    response
                })
            })
            .await
            .unwrap_or_else(|why| broken(&why))
    }

    fn expiry_job(self: &Arc<Self>) -> JobSpec {
        let mut job = JobSpec::new(
            EXPIRY_JOB,
            "GNAP: expired grants",
            "Ends every GNAP grant whose time is up, revokes the tokens of \
             one that has ended, and deletes the instance records nothing \
             uses.",
            "gnap/gnap_grants.ts",
            Schedule::Every(Arc::new(|| EXPIRY_EVERY_MS)),
        );
        let family = Arc::downgrade(self);
        job.run = Some(Arc::new(move |_ctx| {
            let family = family.clone();
            Box::pin(async move {
                let Some(family) = family.upgrade() else {
                    return Ok(Json::Null);
                };
                let mut said = Vec::new();
                for realm in family.shared().deps.registry.list() {
                    let id = realm.id.clone();
                    let one = ambient::run(realm, family.expire());
                    let one = one.await?;
                    said.push(format!("{id}: {one}"));
                }
                Ok(json!({ "summary": said.join("; ") }))
            })
        }));
        job
    }

    /// Runs `work` on this realm's totals of what grants' limits have been
    /// used for, which every node spends in.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn with_totals<R>(
        &self,
        work: impl AsyncFnOnce(&SharedTotals<'_>) -> R,
    ) -> R {
        let deps = &self.shared().deps;
        let digest = |scope: &str, key: &str| {
            deps.persistence
                .shared_digest("cluster-counter", scope, key)
        };
        let totals = SharedTotals {
            tables: deps.risk.store.datasets(),
            realm: ambient::current_id(),
            digest: &digest,
        };
        work(&totals).await
    }

    fn spend_purge_job(self: &Arc<Self>) -> JobSpec {
        let mut job = JobSpec::new(
            SPEND_PURGE_JOB,
            "GNAP: limits of ended grants",
            "Deletes the running totals kept for each GNAP grant's limits \
             once the grant has ended, when no token of it can be presented \
             (#432).",
            "gnap/gnap_spend.ts",
            Schedule::Every(Arc::new(|| SPEND_PURGE_EVERY_MS)),
        );
        let family = Arc::downgrade(self);
        job.run = Some(Arc::new(move |_ctx| {
            let family = family.clone();
            Box::pin(async move {
                let Some(family) = family.upgrade() else {
                    return Ok(Json::Null);
                };
                let mut said = Vec::new();
                for realm in family.shared().deps.registry.list() {
                    let id = realm.id.clone();
                    let one = family.with_totals(async |t| t.purge().await);
                    let gone = ambient::run(realm, one).await;
                    let gone = gone.map_err(|e| e.to_string())?;
                    said.push(format!("{id}: {gone} total(s) deleted"));
                }
                Ok(json!({ "summary": said.join("; ") }))
            })
        }));
        job
    }

    // One realm's grants, in nobody's unit: a run that stops half way is
    // finished by the next, which ends what is still over.
    async fn expire(self: &Arc<Self>) -> Result<String, String> {
        let me = self.clone();
        let runtime = Handle::current();
        self.shared()
            .waiting(String::new(), move || {
                me.with_grants(Vec::new(), runtime, |_, grants| {
                    let (ended, purged, late) = grants.expire();
                    grants.store().prune();
                    let late = match late {
                        0 => String::new(),
                        n => format!(", {n} token(s) of ended grants revoked"),
                    };
                    format!(
                        "{ended} GNAP grant(s) finalized as expired, \
                         {purged} unused instance record(s) deleted{late}"
                    )
                })
            })
            .await
    }
}

impl Owners {
    fn forget(&self, realm: &str) {
        let mut held = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        held.retain(|(of, _, _), _| of != realm);
    }
}

// A hot path (every request): no span.
fn mint_over<'a>(door: &'a Door<'a>) -> Mint<'a> {
    Mint {
        door,
        biscuit: &NoEngine,
        zcap: &NoEngine,
    }
}

// Sends a finish once what it tells of is stored, and counts what became of
// it. The realm is the one it was decided in.
fn push_later(parts: &Arc<Parts>, runtime: &Handle, finish: Finish) {
    let parts = parts.clone();
    let work = async move {
        let settings = World::new(
            parts.clone(),
            Vec::new(),
            Arc::new(|_| tracing::error!("gnap: a push pushed another.")),
        )
        .push_settings();
        let held = unit::held_back("a GNAP push interaction finish");
        let sent = push_finish(
            &Pushing(parts.clone()),
            &settings,
            held.as_deref(),
            &finish.uri,
            &finish.message(),
        )
        .await
        .map_err(|e| (e.code, e.why));
        let world = World::new(
            parts,
            Vec::new(),
            Arc::new(|_| tracing::error!("gnap: a push pushed another.")),
        );
        let door = Door(&world);
        let mint = mint_over(&door);
        Grants::new(&world, &mint).pushed(&finish, sent);
    };
    let _here = runtime.enter();
    unit::background(
        "what became of a push is counted after the operation it tells of",
        ambient::run(ambient::current(), work),
    );
}

// A hot path (every token named): no span.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// Shared by every node where it is set, and otherwise this process's own.
fn csrf_secret() -> String {
    static OWN: OnceLock<String> = OnceLock::new();
    match std::env::var("STS_CSRF_SECRET") {
        Ok(text) if !text.is_empty() => text,
        _ => OWN
            .get_or_init(|| {
                let drawn = sts_crypto::random::random_bytes(32);
                drawn.map(|b| hex(&b)).unwrap_or_default()
            })
            .clone(),
    }
}

// ---------------------------------------------------------------------------
// THE PROTOCOL
// ---------------------------------------------------------------------------

fn grant_at(call: &Call<'_>, server: &str) -> Response {
    if let Some(off) = call.off() {
        return off;
    }
    let made = call.incoming(|i| call.wait(call.grants.create(i, server)));
    answered(made, "grant-response", false)
}

fn grant(call: &Call<'_>) -> Response {
    grant_at(call, "")
}

fn grant_named(call: &Call<'_>) -> Response {
    let first = call.arrived.path.split('/').nth(1).unwrap_or("");
    match call.server(first) {
        Ok(server) => grant_at(call, &server),
        Err(answer) => answer,
    }
}

fn discovery_at(call: &Call<'_>, server: &str) -> Response {
    if let Some(off) = call.off() {
        return off;
    }
    let document_ = capabilities(call, server);
    model::hold("discovery", &document_, "discovery");
    document(200, &document_, true)
}

// `capabilities(req, asId)`: the endpoint first, then what is offered.
fn capabilities(call: &Call<'_>, server: &str) -> Json {
    let named = if server.is_empty() { "default" } else { server };
    let held = call.grants.capabilities(named);
    let at = if server.is_empty() {
        format!("{}/gnap", call.arrived.base)
    } else {
        format!("{}/{server}/gnap", call.arrived.base)
    };
    let mut out = Map::new();
    out.insert("grant_request_endpoint".to_string(), json!(at));
    for (name, value) in held {
        out.entry(name).or_insert(value);
    }
    Json::Object(out)
}

fn discovery(call: &Call<'_>) -> Response {
    discovery_at(call, "")
}

fn discovery_named(call: &Call<'_>) -> Response {
    let first = call.arrived.path.split('/').nth(1).unwrap_or("");
    match call.server(first) {
        Ok(server) => discovery_at(call, &server),
        Err(answer) => answer,
    }
}

// RFC 9767 section 3.1, and where a resource server that checks a token
// itself learns that it was revoked.
fn rs_discovery_at(call: &Call<'_>, server: &str) -> Response {
    if let Some(off) = call.off() {
        return off;
    }
    let held = capabilities(call, server);
    let base = &call.arrived.base;
    let mut out = Map::new();
    let mut put = |name: &str, value: Json| {
        if !value.is_null() {
            out.insert(name.to_string(), value);
        }
    };
    let own = |setting: &str, path: &str| {
        if call.world.on(setting) {
            json!(format!("{base}{path}"))
        } else {
            Json::Null
        }
    };
    put(
        "grant_request_endpoint",
        held["grant_request_endpoint"].clone(),
    );
    put(
        "introspection_endpoint",
        own("gnap.introspection", "/gnap/introspect"),
    );
    put(
        "token_formats_supported",
        held["token_formats_supported"].clone(),
    );
    put(
        "resource_registration_endpoint",
        own("gnap.resourceRegistration", "/gnap/resource"),
    );
    put("key_proofs_supported", held["key_proofs_supported"].clone());
    put(
        "status_list_aggregation_endpoint",
        json!(format!("{base}/status-lists")),
    );
    put(
        "biscuit_revocation_endpoint",
        json!(format!("{base}{BISCUIT_REVOCATIONS}")),
    );
    let out = Json::Object(out);
    model::hold("rs-discovery", &out, "RS-facing discovery");
    document(200, &out, true)
}

fn rs_discovery(call: &Call<'_>) -> Response {
    rs_discovery_at(call, "")
}

fn rs_discovery_named(call: &Call<'_>) -> Response {
    let last = call.arrived.path.rsplit('/').next().unwrap_or("");
    match call.server(last) {
        Ok(server) => rs_discovery_at(call, &server),
        Err(answer) => answer,
    }
}

fn continuation(call: &Call<'_>) -> Response {
    if let Some(off) = call.off() {
        return off;
    }
    let id = call.arrived.named();
    if id.is_empty() {
        return error(
            401,
            "invalid_continuation",
            "The continuation URI does not identify a grant request.",
            codes::STS_GNAP_0164,
        );
    }
    let gone = call.incoming(|i| call.wait(call.grants.continue_grant(i, id)));
    answered(gone, "grant-response", false)
}

fn management(call: &Call<'_>) -> Response {
    if let Some(off) = call.off() {
        return off;
    }
    let handle = call.arrived.named();
    if handle.is_empty() {
        let name = if call.arrived.method == "DELETE" {
            "invalid_request"
        } else {
            "invalid_rotation"
        };
        return error(
            401,
            name,
            "The token management URI does not identify a token.",
            codes::STS_GNAP_0166,
        );
    }
    let managed = call.incoming(|i| call.wait(call.grants.manage(i, handle)));
    answered(managed, "grant-response", false)
}

fn introspection(call: &Call<'_>) -> Response {
    if let Some(off) = call.off() {
        return off;
    }
    let read = call.incoming(|i| call.wait(call.grants.introspect(i)));
    answered(read, "introspection-response", true)
}

fn registration(call: &Call<'_>) -> Response {
    if let Some(off) = call.off() {
        return off;
    }
    let held = call.incoming(|i| call.wait(call.grants.register_resources(i)));
    answered(held, "registration-response", true)
}

fn keys(call: &Call<'_>) -> Response {
    if let Some(off) = call.off() {
        return off;
    }
    match tokens::material(call.world, &call.arrived.base) {
        Ok(material) => {
            model::hold("keys", &material, "GET /gnap/keys");
            document(200, &material, true)
        }
        Err(why) => broken(&why),
    }
}

// No capability is delegated here, so no key is published for one.
fn zcap_controller(call: &Call<'_>) -> Response {
    if let Some(off) = call.off() {
        return off;
    }
    error(
        404,
        "request_denied",
        "This authorization server issues no zcap access token.",
        codes::STS_GNAP_0160,
    )
}

fn biscuit_revocations(call: &Call<'_>) -> Response {
    if let Some(off) = call.off() {
        return off;
    }
    let ids = call.grants.store().biscuit_revocation_ids();
    let ttl = match call.world.number("oauth2.accessTokenStatusListTtlS") {
        0 => 60,
        some => some,
    };
    let list = json!({ "revocation_ids": ids, "ttl": ttl });
    model::hold("biscuit-revocations", &list, BISCUIT_REVOCATIONS);
    let mut response = document(200, &list, true);
    if let Ok(value) = format!("max-age={ttl}").parse() {
        response.headers_mut().insert(header::CACHE_CONTROL, value);
    }
    response
}

impl Family for Gnap {
    fn name(&self) -> &'static str {
        "gnap"
    }

    fn opened(&self, _services: &crate::family::Opened) {
        // Asked for by the runtime's own start, which is on its threads.
        if let Ok(here) = Handle::try_current() {
            if self.runtime.set(here).is_err() {
                tracing::debug!("gnap: the runtime was named already.");
            }
        }
    }

    fn admin(&self, asked: &Asked<'_>) -> Option<Answered> {
        self.shared().door.refresh();
        self.apart(|world, grants| console::answer(world, grants, asked))?
    }

    fn routes(self: Arc<Self>) -> axum::Router {
        use axum::routing::{delete, get, options, patch, post, MethodRouter};
        let me = &self;
        let at = |work: fn(&Call<'_>) -> Response| {
            let me = me.clone();
            move |request: HttpRequest| me.clone().serve(request, work)
        };
        let only =
            |routes: MethodRouter| routes.fallback(crate::oauth::unrouted);
        let protocol = axum::Router::new()
            .route("/gnap", only(post(at(grant)).options(at(discovery))))
            .route(
                "/{as}/gnap",
                only(post(at(grant_named)).merge(options(at(discovery_named)))),
            )
            .route(
                "/gnap/continue/{grant}",
                only(
                    post(at(continuation))
                        .merge(patch(at(continuation)))
                        .merge(delete(at(continuation))),
                ),
            )
            .route(
                "/gnap/token/{handle}",
                only(post(at(management)).merge(delete(at(management)))),
            )
            .route("/.well-known/gnap-as-rs", only(get(at(rs_discovery))))
            .route(
                "/.well-known/gnap-as-rs/{as}",
                only(get(at(rs_discovery_named))),
            )
            .route("/gnap/introspect", only(post(at(introspection))))
            .route("/gnap/resource", only(post(at(registration))))
            .route("/gnap/keys", only(get(at(keys))))
            .route("/gnap/zcap/controller", only(get(at(zcap_controller))))
            .route(BISCUIT_REVOCATIONS, only(get(at(biscuit_revocations))));
        pages::routes().into_iter().fold(
            protocol,
            |all, (path, method, work)| {
                let routed = match method {
                    pages::Method::Get => get(at(work)),
                    pages::Method::Post => post(at(work)),
                    pages::Method::Both(posted) => {
                        get(at(work)).merge(post(at(posted)))
                    }
                };
                all.route(path, only(routed))
            },
        )
    }

    fn jobs(self: Arc<Self>) -> Vec<JobSpec> {
        vec![self.expiry_job(), self.spend_purge_job()]
    }
}
