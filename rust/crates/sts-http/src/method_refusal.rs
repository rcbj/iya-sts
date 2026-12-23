// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A METHOD THE MATCHED ROUTE DOES NOT IMPLEMENT IS 405 (ASVS 5.0.0 4.1.4):
//! `common/method_refusal.ts`.
//!
//! Node installs a middleware after every route and reads the methods of the
//! matching ones off the Express router. axum's router cannot be read, but
//! it says the same thing when asked: a method router that has no handler
//! for the request's method answers through its fallback and puts the
//! methods it does have in `Allow`. So [`settle`] reads the answer: an
//! unrouted 404 (or axum's own bare 405) that carries `Allow` is a path
//! somebody routed, and becomes Node's 405; one without it is a path nobody
//! routed, and stays the 404.
//!
//! A door that dispatches a whole prefix by its own table (`/admin-api`,
//! `/account-api`) answers [`refused`] with the methods of that table.
//!
//! **A preflight asks for the same list** ([`MethodsAsked`]): the request
//! carrying that extension wants the methods and nothing done. Its method
//! is TRACE, which no route implements, so an axum route is never run by
//! it; a door that takes every method looks for the extension first.

use crate::call_log::Unrouted;
use axum::http::{header, HeaderValue, Method, StatusCode};
use axum::response::Response;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use sts_core::errors::codes;

const BODY: &str = "The method is not allowed for this resource.\n";

/// The order an `Allow` header lists its methods in.
pub const ORDER: [&str; 7] =
    ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];

/// `CommonProperties.LOG_EVERY_MS`: the refusals in it are counted, and one
/// line says how many.
const LOG_EVERY: Duration = Duration::from_secs(60);

/// On a request that asks which methods its path has, and nothing else.
#[derive(Clone, Copy, Debug)]
pub struct MethodsAsked;

/// The line written at most once in [`LOG_EVERY`], one per layer.
#[derive(Default)]
pub struct Told(Mutex<(Option<Instant>, u64)>);

impl Told {
    /// `MethodRefusal.record()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn record(&self, method: &Method, path: &str, allow: &str) {
        let more = {
            let mut held = match self.0.lock() {
                Ok(held) => held,
                Err(poisoned) => poisoned.into_inner(),
            };
            if held.0.is_some_and(|at| at.elapsed() < LOG_EVERY) {
                held.1 += 1;
                return;
            }
            held.0 = Some(Instant::now());
            std::mem::take(&mut held.1)
        };
        let target: String = path.chars().take(200).collect();
        let since = match more {
            0 => String::new(),
            n => format!(" (and {n} more since the last such line)"),
        };
        tracing::info!(
            "{}http: {method} {target:?} was answered 405; Allow: \
             {allow}{since}.",
            sts_core::log::tag(codes::STS_HTTP_0037)
        );
    }
}

/// `methods` in [`ORDER`], each once, HEAD wherever GET is, and never TRACE
/// or CONNECT; what the order does not name goes last, sorted.
// A hot path (every preflight): no span.
pub fn ordered(methods: &[&str]) -> Vec<String> {
    let upper: Vec<String> = methods
        .iter()
        .map(|one| one.trim().to_ascii_uppercase())
        .filter(|one| !matches!(one.as_str(), "" | "TRACE" | "CONNECT"))
        .collect();
    let has = |verb: &str| upper.iter().any(|one| one == verb);
    let mut out: Vec<String> = ORDER
        .iter()
        .filter(|v| has(v) || (**v == "HEAD" && has("GET")))
        .map(ToString::to_string)
        .collect();
    let mut rest: Vec<String> = upper
        .iter()
        .filter(|one| !ORDER.contains(&one.as_str()))
        .cloned()
        .collect();
    rest.sort();
    rest.dedup();
    out.extend(rest);
    out
}

/// `MethodRefusal.answer()`: the 405, its `Allow` and the fixed sentence.
/// Neither the path nor the code is in it.
#[tracing::instrument(level = "debug")]
pub fn refused(methods: &[&str]) -> Response {
    let mut response = crate::text(BODY);
    *response.status_mut() = StatusCode::METHOD_NOT_ALLOWED;
    // Node writes this answer with `res.end()`, which owes no ETag.
    response.extensions_mut().remove::<crate::express::Sent>();
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    let policy = crate::csp::content_security_policy(&[
        ("style-src", None),
        ("img-src", None),
    ]);
    for (name, value) in [
        (header::ALLOW, ordered(methods).join(", ")),
        (header::CONTENT_SECURITY_POLICY, policy),
    ] {
        if let Ok(value) = HeaderValue::from_str(&value) {
            headers.insert(name, value);
        }
    }
    // No route ran, which is what the call log's row says of it.
    response.extensions_mut().insert(Unrouted);
    crate::mark(response, codes::STS_HTTP_0037)
}

/// The methods an answer says its path has: what its `Allow` holds.
// A hot path (every preflight): no span.
pub fn allowed_by(response: &Response) -> Vec<String> {
    let listed = response
        .headers()
        .get(header::ALLOW)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    ordered(&listed.split(',').collect::<Vec<_>>())
}

/// Whether no handler ran: the unrouted 404, or axum's own 405, which has
/// no body and no type.
fn nobody_answered(response: &Response) -> bool {
    response.extensions().get::<Unrouted>().is_some()
        || (response.status() == StatusCode::METHOD_NOT_ALLOWED
            && !response.headers().contains_key(header::CONTENT_TYPE))
}

/// `MethodRefusal.handle()`: the answer as it is, or the 405 where a route
/// matched the path and none of them has the method. `beside` are the
/// methods of the routes matched ahead of the axum router.
// A hot path (every answer): no span.
pub fn settle(
    response: Response,
    method: &Method,
    path: &str,
    beside: &[&str],
    told: &Told,
) -> Response {
    if !nobody_answered(&response) {
        return response;
    }
    let mut listed = allowed_by(&response);
    listed.extend(beside.iter().map(ToString::to_string));
    let listed: Vec<&str> = listed.iter().map(String::as_str).collect();
    let allow = ordered(&listed);
    if allow.is_empty() || allow.iter().any(|one| one == method.as_str()) {
        return response;
    }
    told.record(method, path, &allow.join(", "));
    refused(&listed)
}
