// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A request as it arrived, and an answer as express sends one.

use axum::extract::Request as HttpRequest;
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::Response;
use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_ssf::auth::AuthRefusal;
use sts_ssf::streams::StreamRefusal;

use crate::family::Shared;

const JSON_TYPE: &str = "application/json; charset=utf-8";

/// A request, taken off the wire.
pub(super) struct Arrived {
    pub method: String,
    /// In the realm's own terms.
    pub path: String,
    pub query: Vec<(String, String)>,
    /// The path and the query as they were sent, which a key proof is over.
    pub target: String,
    /// `baseUrlOf(req)`: with the realm's prefix.
    pub base: String,
    pub headers: HeaderMap,
    pub address: String,
    pub body: String,
    /// The connection's client certificate, DER.
    pub certificate: Option<Vec<u8>>,
    /// The connection itself, which says whether that certificate verified.
    pub connection: Option<sts_tls::ConnectionFacts>,
}

impl Arrived {
    // A hot path, so it carries no span.
    pub fn of(shared: &Shared, request: &HttpRequest) -> Arrived {
        let http = &shared.deps.http;
        let found = request.extensions();
        let over_tls = found.get::<sts_http::cookie_wire::OverTls>().is_some();
        let peer = found.get::<sts_http::client_address::Peer>().copied();
        let headers = request.headers().clone();
        let query = request.uri().query().unwrap_or("");
        Arrived {
            method: request.method().to_string(),
            path: request.uri().path().to_string(),
            query: sts_oauth::js::form_decode(query).into_iter().collect(),
            target: request
                .uri()
                .path_and_query()
                .map(|at| at.as_str().to_string())
                .unwrap_or_default(),
            base: sts_authn_api::router::base_of(
                &shared.deps.settings,
                &headers,
                over_tls,
                &http.registry().current_prefix(),
            ),
            address: http.client_address_of(&headers, peer.as_ref()),
            headers,
            body: found
                .get::<sts_http::body::ParsedBody>()
                .and_then(|b| b.text.clone())
                .unwrap_or_default(),
            certificate: crate::family::presented_certificate(found),
            connection: found.get::<sts_tls::ConnectionFacts>().cloned(),
        }
    }

    // A hot path, so it carries no span.
    pub fn maybe(&self, name: &str) -> Option<String> {
        self.headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    }

    /// '' where there is none, or it is not text.
    /// A hot path, so it carries no span.
    pub fn header(&self, name: &str) -> &str {
        self.headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
    }

    /// `String(req.query[name] || '')`: several are joined with a comma.
    /// A hot path, so it carries no span.
    pub fn asked(&self, name: &str) -> String {
        let all: Vec<&str> = self
            .query
            .iter()
            .filter(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
            .collect();
        all.join(",")
    }

    /// `DescriptionPages.asksForJson()`.
    /// A hot path, so it carries no span.
    pub fn wants_json(&self) -> bool {
        match self.asked("format").as_str() {
            "" => crate::family::prefers_json(self.header("accept")),
            format => format.eq_ignore_ascii_case("json"),
        }
    }

    /// `jsonBody(req)`: `None` for what is not JSON.
    /// A hot path, so it carries no span.
    pub fn json(&self) -> Option<Json> {
        if self.body.trim().is_empty() {
            return Some(json!({}));
        }
        match serde_json::from_str::<Json>(&self.body) {
            Ok(value @ (Json::Object(_) | Json::Array(_))) => Some(value),
            Ok(_) => Some(json!({})),
            Err(e) => {
                tracing::debug!("ssf: a body was not JSON: {e}");
                None
            }
        }
    }
}

/// A document, as `res.send()` sent it: with an ETag.
/// A hot path, so it carries no span.
pub(super) fn document(status: u16, body: &Json) -> Response {
    text(status, format!("{body:#}"))
}

/// The same, with nothing between its members (`res.json()`).
/// A hot path, so it carries no span.
pub(super) fn compact(status: u16, body: &Json) -> Response {
    text(status, body.to_string())
}

fn text(status: u16, text: String) -> Response {
    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static(JSON_TYPE));
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    let status = StatusCode::from_u16(status)
        .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    sts_http::express::send(status, headers, text, true)
}

/// No body.
/// A hot path, so it carries no span.
pub(super) fn empty(status: StatusCode) -> Response {
    let mut out = Response::new(axum::body::Body::empty());
    *out.status_mut() = status;
    out.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    out
}

/// `fail()`: RFC 8935 section 2.4's shape, on every endpoint.
/// A hot path, so it carries no span.
pub(super) fn refuse(
    code: ErrorCode,
    status: u16,
    err: &str,
    description: &str,
) -> Response {
    let body = json!({ "err": err, "description": description });
    sts_http::mark(document(status, &body), code)
}

/// A credential's refusal, one header for each challenge.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn not_allowed(no: &AuthRefusal) -> Response {
    let mut out = refuse(no.code, no.status, &no.err, &no.description);
    for (name, value) in &no.headers {
        let made = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_str(value),
        );
        if let (Ok(name), Ok(value)) = made {
            out.headers_mut().append(name, value);
        } else {
            tracing::warn!("ssf: a header {name} could not be sent.");
        }
    }
    out
}

/// A stream's refusal: who may not is 403, and the rest is 400.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn not_done(no: &StreamRefusal) -> Response {
    let (status, err) = match no.code {
        codes::STS_SSF_0101 | codes::STS_SSF_0131 | codes::STS_SSF_0164 => {
            (403, "access_denied")
        }
        codes::STS_SSF_0014 => (404, "invalid_request"),
        codes::STS_SSF_0168 => (503, "invalid_request"),
        _ => (400, "invalid_request"),
    };
    refuse(no.code, status, err, &no.errors.join(" "))
}

/// Something of the service's own failed; what it was is in the log.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn broken(why: &str) -> Response {
    tracing::error!(
        "{}ssf: a request could not be answered: {why}",
        tag(codes::STS_SSF_0168)
    );
    refuse(
        codes::STS_SSF_0168,
        500,
        "invalid_request",
        "The request could not be answered.",
    )
}
