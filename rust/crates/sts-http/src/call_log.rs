// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE CALL LOG (`common/app.js`'s `recordTheCall()` and
//! `common/audit.js`'s `recordHttp()`): one audit row per answered request,
//! carrying the code the handler marked (`errorCodes.mark(res, …)`) or the
//! generic code of a failed status, written in the REQUEST'S realm.
//!
//! What replaced what (rust/DESIGN.md section 4):
//!
//! * `res[INCIDENT]` (the number `audit.reserveIncident(res)` put on the
//!   response) → a per-request [`CallState`] held in a task-local for the
//!   request and everything it awaits; [`reserve_incident`] hands a page
//!   something to print, and the row's number takes its place.
//! * `res.locals.apiCaller` → [`set_api_caller`], called by the management
//!   API's gate once it verified the token.
//! * `req.rawBody` for the one field read out of an admin body (`action`)
//!   → the parsed body's text, kept on the state by the body step.
//! * the actor resolver slot (`setActorResolver()`, filled by `authn.js`)
//!   → [`ActorResolver`] on the layer; with none, a row has no actor, which
//!   is Node's behaviour in a process that never loaded `authn.js`.
//! * `withSource({ req })` → the handler runs inside
//!   `AuditLog::scope_source(address)`, so every row a handler writes
//!   carries the client's address.
//!
//! `req.route.path` (the Express pattern) has no counterpart: `route` is
//! `''` on every row, and `matched` is whether the request reached a route
//! rather than the unrouted 404 ([`Unrouted`]).

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};

use axum::body::{Body, Bytes};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::Response;
use sts_audit::log::{ApiCaller, AuditLog};

/// Marks the unrouted 404 (`not_found()`): `matched` is false on its row.
#[derive(Clone, Copy, Debug)]
pub struct Unrouted;

/// `setActorResolver()` and `setActorSessionResolver()`: the signed-in
/// user a request carries, and the session, or `''`. Must not fail and
/// must have no side effect.
pub trait ActorResolver: Send + Sync {
    fn actor_of(&self, headers: &HeaderMap) -> (String, String);
}

/// Who a request says it is from: what the resolver is asked with, in the
/// realm the request is for.
pub(crate) struct Asker {
    pub resolver: Arc<dyn ActorResolver>,
    /// The request's headers, its cookies under this service's own names.
    pub headers: HeaderMap,
    pub realm: Option<Arc<sts_core::realm::Realm>>,
}

impl Asker {
    /// The person and the session, as they are now.
    // A hot path, asked once for every request's row: no span.
    pub(crate) fn who(&self) -> (String, String) {
        let ask = || self.resolver.actor_of(&self.headers);
        match &self.realm {
            Some(r) => sts_core::realm::run_sync(r.clone(), ask),
            None => ask(),
        }
    }
}

/// What one request's row is built from, beside the response.
pub struct CallState {
    pub(crate) asker: Option<Asker>,
    pub(crate) log: Option<Arc<AuditLog>>,
    pub(crate) incident: Mutex<i64>,
    pub(crate) body: Mutex<Option<(String, String)>>,
    pub(crate) caller: Mutex<Option<ApiCaller>>,
    pub(crate) received: Mutex<Option<Arc<Received>>>,
    pub(crate) reply: Mutex<Option<Arc<dyn ReplySigner>>>,
}

impl CallState {
    pub(crate) fn new(
        log: Option<Arc<AuditLog>>,
        asker: Option<Asker>,
    ) -> Arc<CallState> {
        Arc::new(CallState {
            asker,
            log,
            incident: Mutex::new(0),
            body: Mutex::new(None),
            caller: Mutex::new(None),
            received: Mutex::new(None),
            reply: Mutex::new(None),
        })
    }

    /// What a page printed for the number, taken so it is used once
    /// (`takeIncident()`).
    pub(crate) fn take_incident(&self) -> i64 {
        let mut n =
            self.incident.lock().unwrap_or_else(PoisonError::into_inner);
        std::mem::take(&mut *n)
    }
}

tokio::task_local! {
    pub(crate) static CALL: Arc<CallState>;
}

/// Runs work it is handed, once, inside something.
pub type Around = Box<dyn FnOnce(&mut dyn FnMut()) + Send>;

/// Takes this request's call-log state to work done for it on a thread of
/// its own, which is run inside what this returns: a row written there is
/// the request's as much as one written here. `None` outside a request.
// A hot path (every signature): no span.
pub fn carried() -> Option<Around> {
    let state = CALL.try_with(Arc::clone).ok()?;
    Some(Box::new(move |work| CALL.sync_scope(state, work)))
}

/// `audit.reserveIncident(res)`: the incident ID an error page prints
/// (#1326), which is the `seq` of this request's row; the same when asked
/// again; 0 outside a request, or with no audit log.
///
/// WHAT A PAGE IS GIVEN STANDS IN FOR THE NUMBER, which is drawn when the
/// row is written and put in its place then ([`numbered`]). In Node the
/// reservation and the row are one synchronous run, so nothing is recorded
/// between them. Here other requests' rows are: a number drawn for the page
/// would be behind theirs in the ring, and the export's cursor and the chain
/// of checksums both have `seq` rise from row to row. The stand-in is a
/// random number, so nothing a caller sends can be taken for it.
#[tracing::instrument(level = "debug")]
pub fn reserve_incident() -> i64 {
    CALL.try_with(|state| {
        if state.log.is_none() {
            return 0;
        }
        let mut n = state
            .incident
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if *n == 0 {
            let (from, to) = STAND_INS;
            let drawn = sts_crypto::random::random_int(from, to);
            *n = drawn.map_or(0, |n| i64::try_from(n).unwrap_or(0));
        }
        *n
    })
    .unwrap_or(0)
}

/// Eighteen digits: no `seq`, and what an `i64` holds.
const STAND_INS: (u64, u64) =
    (100_000_000_000_000_000, 999_999_999_999_999_999);

/// An answer that was drawn with the stand-in, with the row's own number.
#[tracing::instrument(level = "debug", skip(response))]
pub(crate) async fn numbered(
    response: Response,
    stand_in: i64,
    seq: i64,
) -> Response {
    let (mut parts, body) = response.into_parts();
    let Ok(bytes) = axum::body::to_bytes(body, usize::MAX).await else {
        return Response::from_parts(parts, Body::empty());
    };
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return Response::from_parts(parts, Body::from(bytes));
    };
    let text = text.replace(&stand_in.to_string(), &seq.to_string());
    if parts.headers.contains_key(header::CONTENT_LENGTH) {
        let length = HeaderValue::from(text.len());
        parts.headers.insert(header::CONTENT_LENGTH, length);
    }
    Response::from_parts(parts, Body::from(text))
}

/// `audit.sessionIdOf(audit.currentRequest())`: the session this request's
/// browser holds, by its stable sid and never its cookie's handle; empty
/// for none, and outside a request.
#[tracing::instrument(level = "debug")]
pub fn session_id() -> String {
    CALL.try_with(|state| state.asker.as_ref().map(|a| a.who().1))
        .ok()
        .flatten()
        .unwrap_or_default()
}

/// `res.locals.apiCaller = { name, owner }`: who the management API's
/// gate verified; the row names them rather than the cookie's user.
#[tracing::instrument(level = "debug")]
pub fn set_api_caller(name: &str, owner: bool) {
    let kept = CALL.try_with(|state| {
        *state.caller.lock().unwrap_or_else(PoisonError::into_inner) =
            Some(ApiCaller {
                name: name.to_string(),
                owner,
            });
    });
    if kept.is_err() {
        // Outside a request (a test calling the router directly): no row
        // to name the caller on.
        tracing::trace!("call log: no request to name {} on.", name);
    }
}

/// A request as it arrived, for a check of the whole message (RFC 9421).
/// Kept for a request that carries an `Authorization` header alone.
pub struct Received {
    pub method: String,
    /// The path and the query as they were sent, the realm's prefix in it.
    pub target: String,
    /// The realm's prefix, which a base URL ends in.
    pub prefix: String,
    pub headers: HeaderMap,
    /// The content as received (`req.rawBody`).
    pub body: Bytes,
}

/// The headers a signature adds, once it is made.
pub type Signing =
    Pin<Box<dyn Future<Output = Vec<(&'static str, String)>> + Send>>;

/// Signs an answer as it leaves (RFC 9421), a request of which armed it.
pub trait ReplySigner: Send + Sync {
    /// The headers to add to an answer of this status, headers and body.
    /// Answers none, and logs why, where it cannot be signed: an answer is
    /// always sent.
    fn sign(
        self: Arc<Self>,
        status: u16,
        headers: Vec<(String, String)>,
        body: Bytes,
    ) -> Signing;
}

/// Keeps the request [`received`] answers.
// A hot path: every request; no span.
pub(crate) fn keep_received(
    request: &axum::extract::Request,
    path: &str,
    prefix: String,
) {
    if !request.headers().contains_key(header::AUTHORIZATION) {
        return;
    }
    let query = request.uri().query();
    let one = Received {
        method: request.method().to_string(),
        target: match query {
            Some(query) => format!("{path}?{query}"),
            None => path.to_string(),
        },
        prefix,
        headers: request.headers().clone(),
        body: request
            .extensions()
            .get::<crate::body::ParsedBody>()
            .map(|p| p.bytes.clone())
            .unwrap_or_default(),
    };
    let kept = CALL.try_with(|state| {
        *state
            .received
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(Arc::new(one));
    });
    if kept.is_err() {
        tracing::trace!("call log: no request to keep the message of.");
    }
}

/// The `User-Agent` of the request being answered, for a row that says
/// which client it was (`audit.currentRequest()`); empty outside one.
#[tracing::instrument(level = "debug")]
pub fn user_agent() -> String {
    let said = CALL.try_with(|state| {
        let asker = state.asker.as_ref()?;
        let value = asker.headers.get(header::USER_AGENT)?;
        Some(String::from_utf8_lossy(value.as_bytes()).into_owned())
    });
    said.ok().flatten().unwrap_or_default()
}

/// The request being answered; `None` outside one.
#[tracing::instrument(level = "debug")]
pub fn received() -> Option<Arc<Received>> {
    let held = CALL.try_with(|state| {
        let held = state.received.lock();
        held.unwrap_or_else(PoisonError::into_inner).clone()
    });
    held.ok().flatten()
}

/// Has this request's answer signed as it leaves. `false` outside one.
#[tracing::instrument(level = "debug", skip_all)]
pub fn sign_reply(signer: Arc<dyn ReplySigner>) -> bool {
    CALL.try_with(|state| {
        *state.reply.lock().unwrap_or_else(PoisonError::into_inner) =
            Some(signer);
    })
    .is_ok()
}

/// The answer, signed where its request asked for that. The whole of it is
/// read first: a signature is over the digest of the content.
// A hot path: every answer; no span.
pub(crate) async fn signed(response: Response) -> Response {
    let armed = CALL.try_with(|state| {
        let mut held =
            state.reply.lock().unwrap_or_else(PoisonError::into_inner);
        held.take()
    });
    let Some(signer) = armed.ok().flatten() else {
        return response;
    };
    let (mut parts, body) = response.into_parts();
    let body = match axum::body::to_bytes(body, usize::MAX).await {
        Ok(body) => body,
        Err(e) => {
            tracing::error!(
                "{}an answer to be signed ended before its end: {e}",
                sts_core::log::tag(sts_core::errors::codes::STS_HTTP_0001)
            );
            let mut broken = Response::new(axum::body::Body::empty());
            *broken.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
            return broken;
        }
    };
    let headers = field_lines(&parts.headers);
    let status = parts.status.as_u16();
    for (name, value) in signer.sign(status, headers, body.clone()).await {
        match HeaderValue::from_str(&value) {
            Ok(value) => {
                parts.headers.insert(name, value);
            }
            Err(e) => tracing::error!("a signature's {name}: {e}"),
        }
    }
    Response::from_parts(parts, axum::body::Body::from(body))
}

/// The field lines of a message, each character the octet received.
// A hot path: every signed message; no span.
pub fn field_lines(headers: &HeaderMap) -> Vec<(String, String)> {
    let line = |value: &HeaderValue| {
        value.as_bytes().iter().map(|b| char::from(*b)).collect()
    };
    headers
        .iter()
        .map(|(name, value)| (name.to_string(), line(value)))
        .collect()
}

/// Keeps the body's text and type for the row's posted `action`.
// A hot path: every request with a body; no span.
pub(crate) fn keep_body(content_type: &str, text: &str) {
    let kept = CALL.try_with(|state| {
        *state.body.lock().unwrap_or_else(PoisonError::into_inner) =
            Some((content_type.to_string(), text.to_string()));
    });
    if kept.is_err() {
        // The layer without an audit log runs no call-log state.
        tracing::trace!("call log: no request to keep the body on.");
    }
}

/// `req.query` as Express's parser gives it for a flat query: each name
/// once, a repeated name an array of its values, in first-seen order.
// A hot path: every request; no span.
pub(crate) fn query_map(
    query: &str,
) -> serde_json::Map<String, serde_json::Value> {
    use serde_json::Value as Json;
    let mut out = serde_json::Map::new();
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        let name = crate::cors::form_decode(name);
        let value = Json::from(crate::cors::form_decode(value));
        match out.get_mut(&name) {
            Some(Json::Array(list)) => list.push(value),
            Some(first) => {
                let was = first.take();
                *first = Json::Array(vec![was, value]);
            }
            None => {
                out.insert(name, value);
            }
        }
    }
    out
}

/// `audit.record(event)` from inside a request: the row goes into the
/// ring the request's call log writes to, in the ambient realm. `false`
/// where there is none (outside a request, or no audit log), so a caller
/// can fall back to its log line.
#[tracing::instrument(level = "debug", skip_all)]
pub fn audit(event: &serde_json::Value) -> bool {
    CALL.try_with(|state| match &state.log {
        Some(log) => {
            log.audit(event);
            true
        }
        None => false,
    })
    .unwrap_or(false)
}
