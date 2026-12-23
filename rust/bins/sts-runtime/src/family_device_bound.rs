// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! DEVICE BOUND SESSION CREDENTIALS (#725) over HTTP: the registration and
//! the refresh endpoint ([`sts_authn::device_bound`]), and the header that
//! offers a binding on the answer of a sign-in ([`offer`]).
//!
//! A proof is verified on a crypto thread, its challenge is claimed for the
//! cluster, and only then is the session written, on the blocking pool.
//! Evidence that the cookie is in the wrong hands ends the session through
//! the protocol-independent sign-out, so the relying parties are told.

use std::sync::Arc;

use axum::extract::Request as HttpRequest;
use axum::http::{header, StatusCode};
use axum::middleware::Next;
use axum::response::Response;
use axum::routing::post;
use serde_json::Value as Json;
use sts_authn::device_bound::{
    self as bound, Act, Arrival, DeviceBound, Found, Reply, Spent, Step,
};
use sts_authn::ports as authn;
use sts_authn::Sessions;
use sts_cluster::scheduler::ClaimRefused;
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::mode::Mode;
use sts_core::realm::RealmRegistry;
use sts_core::settings::Settings;
use sts_http::express;
use sts_logout::logout::TerminateOptions;

use crate::family::{Family, Shared};
use crate::family_page::{put, Arrived};
use crate::oauth::unrouted;

const SESSION_COOKIE: &str = sts_authn::record::SESSION_COOKIE;

/// What [`declare`] is built over.
pub(crate) struct Parts {
    pub settings: Arc<Settings>,
    pub mode: Arc<Mode>,
    pub registry: Arc<RealmRegistry>,
    pub audit: Arc<sts_audit::AuditLog>,
    pub persistence: Arc<sts_store::persistence::Persistence>,
}

struct Audit(Arc<sts_audit::AuditLog>);

impl authn::AuditLog for Audit {
    fn audit(&self, row: &Json) {
        self.0.audit(row);
    }
}

/// The module itself, before the sign-in service, which asks it of every
/// session.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn declare(parts: Parts) -> Arc<DeviceBound> {
    let (settings, registry) = (parts.settings.clone(), parts.registry);
    let persistence = parts.persistence;
    Arc::new(DeviceBound::new(bound::Parts {
        settings: parts.settings,
        mode: parts.mode,
        audit: Arc::new(Audit(parts.audit)),
        secret: Arc::new(move || persistence.cluster_secrets().text("dbsc")),
        now_ms: Arc::new(|| chrono::Utc::now().timestamp_millis()),
        siblings: Arc::new(move || siblings(&settings, &registry)),
    }))
}

/// The hosts of the debugger and of every custom listener, which a session
/// of the whole site leaves out (`siteExclusions()`).
fn siblings(settings: &Settings, registry: &RealmRegistry) -> Vec<String> {
    let text = |key: &str| settings.value_of(key).as_str().to_string();
    let mut out = vec![text("debugger.publicBaseUrl")];
    let mut add = |raw: &str, owner: &str| {
        // One that is not JSON was refused where it was set.
        let (listeners, _) = sts_tls::definitions::parse_listeners(raw, owner);
        for one in listeners {
            out.push(one.host);
            out.push(one.public_base_url);
            out.extend(one.hostnames);
        }
    };
    add(&text("listeners.custom"), "default");
    for one in registry.list() {
        let raw =
            sts_core::realm::run_sync(one.clone(), || text("listeners.realm"));
        add(&raw, &one.id);
    }
    out
}

/// What the offer needs, before the families exist.
#[derive(Clone)]
pub(crate) struct Offering {
    pub binding: Arc<DeviceBound>,
    pub sessions: Arc<Sessions>,
    pub registry: Arc<RealmRegistry>,
}

/// THE OFFER (section 9.1), on the one way out of every door that signs a
/// person in: where the answer sets the cookie of a session that was signed
/// in while the request was answered, `Secure-Session-Registration` goes
/// with it. A cookie written for another reason (an account chosen among
/// several, #561) is not a sign-in and is offered nothing.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) async fn offer(
    offering: Offering,
    request: HttpRequest,
    next: Next,
) -> Response {
    if !offering.binding.enabled() {
        return next.run(request).await;
    }
    // An event's instant is in seconds.
    let asked = chrono::Utc::now().timestamp() as f64;
    let mut answer = next.run(request).await;
    let set = answer
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|line| line.to_str().ok())
        .filter_map(|line| line.split(';').next())
        .map(|pair| sts_authn::cookie::cookie_value(pair, SESSION_COOKIE))
        .filter(|value| !value.is_empty())
        .last();
    let session = set
        .and_then(|value| sts_authn::cookie::presented(&value))
        .and_then(|held| offering.sessions.session_by_id(&held.id))
        .filter(|session| {
            let last = session["events"].as_array().and_then(|e| e.last());
            last.and_then(|event| event["at"].as_f64())
                .is_some_and(|at| at >= asked)
        });
    let value = session.and_then(|session| {
        let prefix = offering.registry.current_prefix();
        offering.binding.registration(&session, &prefix)
    });
    if let Some(value) = value {
        let name = "Secure-Session-Registration";
        put(answer.headers_mut(), name, &value, false);
    }
    answer
}

/// The two endpoints.
pub struct DeviceBoundSessions {
    shared: Arc<Shared>,
}

impl DeviceBoundSessions {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn family(shared: Arc<Shared>) -> Arc<dyn Family> {
        Arc::new(DeviceBoundSessions { shared })
    }

    // `sessionFor()`: read without the bound cookie, whose absence is what
    // a refresh is about.
    fn find(
        &self,
        request: &authn::Request,
        pick: &dyn Fn(&Json) -> bool,
    ) -> Found {
        let sessions = &self.shared.deps.sessions;
        let signed_in =
            |one: &Json| one.get("authenticated") != Some(&Json::Bool(false));
        let among = sessions
            .binding_session_of(request, &|one| signed_in(one) && pick(one));
        if let Some(found) = among {
            return Found {
                session: Some(found["session"].clone())
                    .filter(|s| s.is_object()),
                others: found["others"] == true,
            };
        }
        Found {
            session: sessions.session_of(request, true).filter(signed_in),
            others: false,
        }
    }

    async fn answer(
        self: Arc<Self>,
        act: Act,
        request: HttpRequest,
    ) -> Response {
        let arrived = Arrived::of(&self.shared.deps, &request);
        let arrival = Arc::new(Arrival {
            request: arrived.session_request(),
            host: arrived.header("host"),
            prefix: arrived.prefix.clone(),
            response: arrived.header("secure-session-response"),
            id: arrived.header("sec-secure-session-id"),
        });
        match self.reply(act, &arrival).await {
            Ok(reply) => respond(reply),
            Err(why) => {
                tracing::error!(
                    "{}authn: a device-bound session's request was not \
                     answered: {why}",
                    tag(codes::STS_CORE_0143)
                );
                let failed = express::error_page(500);
                sts_http::mark(failed, codes::STS_CORE_0143)
            }
        }
    }

    // Each half that reads or writes the sessions, on the blocking pool.
    async fn waited<T: Send + 'static>(
        self: &Arc<Self>,
        arrival: &Arc<Arrival>,
        work: impl FnOnce(&DeviceBoundSessions, &Arrival) -> T + Send + 'static,
    ) -> Result<T, String> {
        let (me, arrival) = (self.clone(), arrival.clone());
        let address = arrival.request.address.clone();
        self.shared
            .waiting(address, move || work(&me, &arrival))
            .await
    }

    async fn reply(
        self: &Arc<Self>,
        act: Act,
        arrival: &Arc<Arrival>,
    ) -> Result<Reply, String> {
        let deps = &self.shared.deps;
        let mut step = self
            .waited(arrival, move |me, arrival| {
                let find = |pick: &dyn Fn(&Json) -> bool| {
                    me.find(&arrival.request, pick)
                };
                me.shared.deps.binding.begin(act, arrival, &find)
            })
            .await?;
        loop {
            step = match step {
                Step::Answer(reply) => {
                    return self
                        .waited(arrival, move |me, arrival| {
                            me.ended(reply, arrival)
                        })
                        .await
                }
                Step::Verify {
                    session,
                    proof,
                    jwk,
                    alg,
                } => {
                    let checked = proof.clone();
                    let verified = deps
                        .threads
                        .crypto
                        .run(move || checked.verified(&jwk, &alg))
                        .await
                        .map_err(|e| e.to_string())?;
                    self.waited(arrival, move |me, _| {
                        let binding = &me.shared.deps.binding;
                        binding.proved(act, session, proof, verified)
                    })
                    .await?
                }
                Step::Spend {
                    session,
                    proof,
                    challenge,
                    ttl_ms,
                } => {
                    let spent = self.spend(&challenge, ttl_ms).await;
                    self.waited(arrival, move |me, arrival| {
                        let deps = &me.shared.deps;
                        Step::Answer(deps.binding.spent(
                            act,
                            arrival,
                            session,
                            &proof,
                            spent,
                            &|sid, edit| keep(&deps.sessions, sid, edit),
                        ))
                    })
                    .await?
                }
            }
        }
    }

    // Once for the cluster.
    async fn spend(&self, challenge: &str, ttl_ms: f64) -> Spent {
        let realm = sts_core::realm::current_id();
        let claims = &self.shared.deps.claims;
        match claims
            .claim(bound::CLAIM_SCOPE, challenge, &realm, ttl_ms)
            .await
        {
            Ok(claim) => {
                sts_cluster::scheduler::release_unless_committed(
                    claims, &claim,
                );
                Spent::Ok
            }
            Err(ClaimRefused::Held) => Spent::Used,
            Err(ClaimRefused::Store(why)) => {
                tracing::warn!("authn: a challenge was not claimed: {why}");
                Spent::Store
            }
        }
    }

    // `endSession()`: every consequence a sign-out has, and the cookies.
    fn ended(&self, mut reply: Reply, arrival: &Arrival) -> Reply {
        let Some((session, by)) = reply.ends.take() else {
            return reply;
        };
        let deps = &self.shared.deps;
        let sid = sts_authn::js::or_empty(session.get("id"));
        // Read before the session goes: the default cookie is cleared only
        // where it is this session's (#561).
        let several = deps.settings.value_of("authn.multipleAccounts");
        let own = !several.as_bool()
            || deps.sessions.session_cookie_names(&arrival.request, &sid);
        let done = deps.logout.end_bound_session(
            &session,
            &TerminateOptions {
                by: by.clone(),
                initiating_entity: "policy".into(),
                channel: "http".into(),
                ..TerminateOptions::default()
            },
        );
        if let Err(why) = done {
            tracing::error!(
                "{}authn: the sign-out could not end device-bound session \
                 {sid} ({why}); it is ended here.",
                tag(codes::STS_AUTHN_0407)
            );
            let gone = deps.sessions.end_session_by_id(&sid, &by, "policy");
            tracing::debug!("authn: {} ended", gone.is_some());
        }
        if own {
            let mut cleared = authn::Response::default();
            deps.sessions.clear_session_cookie(&mut cleared, "");
            cleared.cookies.append(&mut reply.cookies);
            reply.cookies = cleared.cookies;
        }
        reply
    }
}

// The binding on the held row, as one act on it: of two requests that would
// bind a session, one does.
fn keep(
    sessions: &Sessions,
    sid: &str,
    edit: &dyn Fn(&sts_authn::js::Object) -> Option<Json>,
) -> Option<Json> {
    let mut kept = false;
    let found = sessions.note_session_changed(sid, |row| {
        if let Some(binding) = edit(row) {
            row.insert("dbsc".into(), binding);
            kept = true;
        }
    });
    if found && kept {
        sessions.session_by_id(sid)
    } else {
        None
    }
}

fn respond(reply: Reply) -> Response {
    let status = StatusCode::from_u16(reply.status)
        .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut out = Response::new(axum::body::Body::from(reply.body.to_string()));
    *out.status_mut() = status;
    let headers = out.headers_mut();
    let json = "application/json; charset=utf-8";
    put(headers, "Content-Type", json, true);
    put(headers, "Cache-Control", "no-store", true);
    for (name, value) in &reply.headers {
        put(headers, name, value, true);
    }
    for line in &reply.cookies {
        put(headers, "Set-Cookie", line, false);
    }
    match reply.code {
        Some(code) => sts_http::mark(out, code),
        None => out,
    }
}

impl Family for DeviceBoundSessions {
    fn name(&self) -> &'static str {
        "device-bound-sessions"
    }

    fn routes(self: Arc<Self>) -> axum::Router {
        let door = |act: Act| {
            let me = self.clone();
            post(move |request: HttpRequest| me.clone().answer(act, request))
                .fallback(unrouted)
        };
        axum::Router::new()
            .route(bound::REGISTER_PATH, door(Act::Register))
            .route(bound::REFRESH_PATH, door(Act::Refresh))
    }
}
