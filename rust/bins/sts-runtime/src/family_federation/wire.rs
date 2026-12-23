// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A request as it arrived at one of federation's endpoints.

use std::sync::Arc;

use axum::extract::Request as HttpRequest;
use axum::http::{HeaderMap, Method};
use serde_json::Value as Json;
use sts_authn::ports as authn;
use sts_federation::relying::oauth::Sent;

use crate::family::FamilyDeps;

/// The cookie that carries a step's id where addresses do not.
const STEP_COOKIE: &str = "sts_signin_step";

/// A request, taken off the wire.
pub(super) struct Arrived {
    pub method: Method,
    pub headers: HeaderMap,
    /// In the realm's own terms.
    pub path: String,
    pub raw_query: String,
    pub query: Vec<(String, String)>,
    pub form: Vec<(String, String)>,
    /// The realm's base address, and its prefix.
    pub base: String,
    pub prefix: String,
    pub address: String,
}

fn pairs(text: &str) -> Vec<(String, String)> {
    url::form_urlencoded::parse(text.as_bytes())
        .into_owned()
        .collect()
}

// `parseBody()`: a form's fields, or the text members of a JSON object.
fn fields(headers: &HeaderMap, body: &str) -> Vec<(String, String)> {
    let kind = headers.get("content-type").map(|v| v.as_bytes());
    let kind = String::from_utf8_lossy(kind.unwrap_or_default());
    if !kind.to_lowercase().contains("json") {
        return pairs(body);
    }
    match serde_json::from_str(body) {
        Ok(serde_json::Value::Object(all)) => all
            .into_iter()
            .filter_map(|(name, value)| {
                value.as_str().map(|text| (name, text.to_string()))
            })
            .collect(),
        Ok(_) => Vec::new(),
        Err(e) => {
            tracing::info!(
                "{}the request body is not JSON: {e}",
                sts_core::log::tag(sts_core::errors::codes::STS_CORE_0026)
            );
            Vec::new()
        }
    }
}

impl Arrived {
    // A hot path: no span.
    pub fn of(deps: &FamilyDeps, request: &HttpRequest) -> Arrived {
        let found = request.extensions();
        let over_tls = found.get::<sts_http::cookie_wire::OverTls>().is_some();
        let peer = found.get::<sts_http::client_address::Peer>().copied();
        let headers = request.headers().clone();
        let prefix = deps.registry.current_prefix();
        let raw_query = request.uri().query().unwrap_or("").to_string();
        let body = found
            .get::<sts_http::body::ParsedBody>()
            .filter(|_| request.method() == Method::POST)
            .and_then(|b| b.text.as_deref())
            .unwrap_or("");
        Arrived {
            method: request.method().clone(),
            path: request.uri().path().to_string(),
            query: pairs(&raw_query),
            raw_query,
            form: fields(&headers, body),
            base: sts_authn_api::router::base_of(
                &deps.settings,
                &headers,
                over_tls,
                &prefix,
            ),
            address: deps.http.client_address_of(&headers, peer.as_ref()),
            prefix,
            headers,
        }
    }

    /// The request of work that is nobody's: a job's.
    // A hot path: no span.
    pub fn nobody() -> Arrived {
        Arrived {
            method: Method::GET,
            headers: HeaderMap::new(),
            path: String::new(),
            raw_query: String::new(),
            query: Vec::new(),
            form: Vec::new(),
            base: String::new(),
            prefix: String::new(),
            address: String::new(),
        }
    }

    /// A header's bytes as Node reads them, one character each.
    // A hot path: no span.
    pub fn header(&self, name: &str) -> String {
        self.headers.get(name).map_or_else(String::new, |value| {
            value.as_bytes().iter().copied().map(char::from).collect()
        })
    }

    /// The first value of a parameter of the address, or ''.
    // A hot path: no span.
    pub fn asked(&self, name: &str) -> &str {
        self.query
            .iter()
            .find(|(n, _)| n == name)
            .map_or("", |(_, value)| value.as_str())
    }

    /// The segment after an endpoint's path, decoded.
    // A hot path: no span.
    pub fn last_segment(&self) -> String {
        let path = self.path.strip_suffix('/').unwrap_or(&self.path);
        let last = path.rsplit('/').next().unwrap_or("");
        sts_http::cors::percent_decode_strict(last).unwrap_or_default()
    }

    /// The two segments after an endpoint's path, decoded.
    // A hot path: no span.
    pub fn last_two_segments(&self) -> (String, String) {
        let path = self.path.strip_suffix('/').unwrap_or(&self.path);
        let mut all = path.rsplit('/').map(|one| {
            sts_http::cors::percent_decode_strict(one).unwrap_or_default()
        });
        let last = all.next().unwrap_or_default();
        (all.next().unwrap_or_default(), last)
    }

    /// `ProtocolRepeats.merged()`: the address's values, and the body's
    /// over them.
    // A hot path: no span.
    pub fn params(&self) -> Sent {
        let all = self.query.iter().chain(&self.form);
        all.map(|(name, value)| (name.clone(), Json::from(value.as_str())))
            .collect()
    }

    /// `ProtocolRepeats.repeatedOf()`: a parameter given more than once.
    // A hot path: no span.
    pub fn repeated(&self) -> Option<&str> {
        let mut seen = std::collections::HashSet::new();
        self.query
            .iter()
            .chain(&self.form)
            .map(|(name, _)| name.as_str())
            .find(|name| !seen.insert(*name))
    }

    /// The cookies, in the order they came.
    // A hot path: no span.
    pub fn cookies(&self) -> Vec<(String, String)> {
        self.header("cookie")
            .split(';')
            .filter_map(|one| one.trim().split_once('='))
            .map(|(name, value)| (name.to_string(), value.to_string()))
            .collect()
    }

    /// One cookie's value, or ''.
    // A hot path: no span.
    pub fn cookie(&self, wanted: &str) -> String {
        self.cookies()
            .into_iter()
            .find(|(name, _)| name == wanted)
            .map(|(_, value)| value)
            .unwrap_or_default()
    }

    /// `StepAddress.stepOfCookie()`.
    // A hot path: no span.
    pub fn step(&self) -> String {
        sts_http::cors::percent_decode_strict(&self.cookie(STEP_COOKIE))
            .unwrap_or_default()
    }

    /// The address it was asked at, below the realm's prefix.
    // A hot path: no span.
    pub fn url(&self) -> String {
        match self.raw_query.as_str() {
            "" => self.path.clone(),
            query => format!("{}?{query}", self.path),
        }
    }

    /// The request, as the session store reads one.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn session_request(&self) -> Arc<authn::Request> {
        let request = authn::Request {
            cookie: self.header("cookie"),
            user_agent: self.header("user-agent"),
            skipped: self.header("secure-session-skipped"),
            address: self.address.clone(),
            url: self.url(),
            ..authn::Request::default()
        };
        request.accounts.lock().response_open = true;
        Arc::new(request)
    }
}
