// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Where a browser tells this service its Content Security Policy was
//! broken (#2164, ASVS 5.0.0 3.4.7) — a port of `common/csp_reports.ts`.
//!
//! Every page's policy names `<prefix>/web/csp-report` twice, at the flush:
//! `report-uri` (CSP Level 2) and `report-to` with `Reporting-Endpoints`
//! (Level 3). The realm's own path, because a realm's listener answers
//! nothing else.
//!
//! **THE ENDPOINT TRUSTS NOTHING IT IS SENT.** Anybody can post a report,
//! so a body is at most 16 KiB and is read here, ahead of the service's own
//! parsers; an address may send sixty a minute, counted in this process
//! only; nothing of the body is answered; and what is recorded is chosen,
//! never copied: the directive, the document's PATH (its query can carry a
//! code), the blocked resource's ORIGIN or keyword, the disposition.
//!
//! **NOT PORTED: the forward** to `cspReports.forwardUrl`, which needs the
//! outbound gate's dialler and the after-commit hook.

use std::collections::{HashMap, VecDeque};
use std::sync::{Mutex, PoisonError};

use axum::body::Body;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::Response;
use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::realm;

/// The path, below a realm's prefix, every page's policy reports to.
pub const PATH: &str = "/web/csp-report";
/// The Reporting API endpoint name `report-to` names.
const GROUP: &str = "csp-endpoint";
/// The largest body read. A browser's report is a few hundred bytes.
const MAX_BODY_BYTES: usize = 16 * 1024;
/// Reports one address may send in a window.
const PER_ADDRESS_PER_WINDOW: u32 = 60;
const WINDOW_MS: i64 = 60_000;
/// Rows in the limiter's table before the oldest are dropped.
const MAX_ADDRESSES: usize = 10_000;
/// Reports in one Reporting API batch that are looked at.
const MAX_BATCH: usize = 32;
/// Distinct directives counted a realm; the rest are `other`.
const MAX_DIRECTIVES: usize = 64;

/// The two directives a page's policy gains.
// A hot path: every page's flush; no span.
pub fn directives(prefix: &str) -> String {
    format!("report-uri {}{}; report-to {}", prefix, PATH, GROUP)
}

/// The `Reporting-Endpoints` value (Reporting API, section 3.2).
// A hot path: every page's flush; no span.
pub fn reporting_endpoints(prefix: &str) -> String {
    format!("{}=\"{}{}\"", GROUP, prefix, PATH)
}

/// The limiter's table. Every window is as long as every other, so the
/// order of insertion is the order of expiry, and `order` drops both the
/// expired rows and, at the cap, the oldest.
#[derive(Default)]
struct Limiter {
    rows: HashMap<String, (u32, i64)>,
    order: VecDeque<(String, i64)>,
}

impl Limiter {
    fn drop_oldest(&mut self) {
        if let Some((gone, _)) = self.order.pop_front() {
            self.rows.remove(&gone);
        }
    }

    fn allowed(&mut self, address: &str, now: i64) -> bool {
        while self.order.front().is_some_and(|(_, until)| *until <= now) {
            self.drop_oldest();
        }
        if let Some((count, _)) = self.rows.get_mut(address) {
            *count = count.saturating_add(1);
            return *count <= PER_ADDRESS_PER_WINDOW;
        }
        if self.rows.len() >= MAX_ADDRESSES {
            self.drop_oldest();
        }
        let until = now + WINDOW_MS;
        self.rows.insert(address.to_string(), (1, until));
        self.order.push_back((address.to_string(), until));
        true
    }
}

/// What is recorded of one report: chosen members, never the body.
#[derive(Clone, Debug, PartialEq)]
struct Recorded {
    directive: String,
    document_path: String,
    blocked: String,
    disposition: &'static str,
}

/// `^[a-z][a-z0-9-]{0,max-1}$`: a directive's name, or a CSP keyword.
fn word(text: &str, max: usize) -> bool {
    text.len() <= max
        && text.starts_with(|c: char| c.is_ascii_lowercase())
        && text
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

fn directive_of(raw: &str) -> String {
    let first = raw
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    if word(&first, 40) {
        first
    } else {
        "unknown".to_string()
    }
}

fn document_path_of(raw: &str) -> String {
    url::Url::parse(raw)
        .ok()
        .filter(|u| matches!(u.scheme(), "http" | "https"))
        .map(|u| u.path().chars().take(256).collect())
        .unwrap_or_default()
}

fn blocked_of(raw: &str) -> String {
    let text = raw.trim();
    if text.is_empty() {
        return "none".to_string();
    }
    if word(text, 32) {
        return text.to_string();
    }
    let Ok(url) = url::Url::parse(text) else {
        return "other".to_string();
    };
    let origin = url.origin();
    let named = if origin.is_tuple() {
        origin.ascii_serialization()
    } else if word(url.scheme(), 32) {
        // data:, blob:, … — the scheme alone.
        url.scheme().to_string()
    } else {
        "other".to_string()
    };
    named.chars().take(256).collect()
}

/// One CSP Level 2 object, or a Reporting API array's `csp-violation`
/// entries. Anything else is no report.
fn parse(text: &str) -> Vec<Recorded> {
    let first = |one: &Json, names: &[&str]| -> String {
        names
            .iter()
            .filter_map(|n| one.get(*n).and_then(Json::as_str))
            .find(|v| !v.is_empty())
            .unwrap_or("")
            .to_string()
    };
    let disposition = |one: &Json| {
        if one.get("disposition").and_then(Json::as_str) == Some("report") {
            "report"
        } else {
            "enforce"
        }
    };
    let Ok(parsed) = serde_json::from_str::<Json>(text) else {
        return Vec::new();
    };
    if let Some(list) = parsed.as_array() {
        return list
            .iter()
            .take(MAX_BATCH)
            .filter(|e| {
                e.get("type").and_then(Json::as_str) == Some("csp-violation")
            })
            .filter_map(|e| {
                let body = e.get("body").filter(|b| b.is_object())?;
                let mut at = first(body, &["documentURL"]);
                if at.is_empty() {
                    at = first(e, &["url"]);
                }
                Some(Recorded {
                    directive: directive_of(&first(
                        body,
                        &["effectiveDirective"],
                    )),
                    document_path: document_path_of(&at),
                    blocked: blocked_of(&first(body, &["blockedURL"])),
                    disposition: disposition(body),
                })
            })
            .collect();
    }
    parsed
        .get("csp-report")
        .filter(|one| one.is_object())
        .map(|one| Recorded {
            directive: directive_of(&first(
                one,
                &["effective-directive", "violated-directive"],
            )),
            document_path: document_path_of(&first(one, &["document-uri"])),
            blocked: blocked_of(&first(one, &["blocked-uri"])),
            disposition: disposition(one),
        })
        .into_iter()
        .collect()
}

/// A realm's counts: directive → how many, and when the last was.
type Counts = HashMap<String, (u64, i64)>;

/// The endpoint, its limiter and its counts, which are this process's.
pub struct CspReports {
    limiter: Mutex<Limiter>,
    // realm: forgotten with it.
    counts: Mutex<HashMap<String, Counts>>,
    since: i64,
}

fn iso(ms: i64) -> String {
    chrono::DateTime::from_timestamp_millis(ms)
        .unwrap_or_default()
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

fn answered(status: StatusCode, code: Option<ErrorCode>) -> Response {
    let mut response = Response::new(Body::empty());
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    match code {
        Some(code) => crate::mark(response, code),
        None => response,
    }
}

/// A refusal made before the body was read: the connection closes, since
/// what is left of the body is not taken.
fn refused(status: StatusCode, code: ErrorCode) -> Response {
    let mut response = answered(status, Some(code));
    response
        .headers_mut()
        .insert(header::CONNECTION, HeaderValue::from_static("close"));
    response
}

/// A content type a report arrives as; `application/json` for a polyfill.
fn report_type(headers: &HeaderMap) -> bool {
    let essence = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    matches!(
        essence.as_str(),
        "application/csp-report"
            | "application/reports+json"
            | "application/json"
    )
}

impl Default for CspReports {
    fn default() -> CspReports {
        CspReports {
            limiter: Mutex::default(),
            counts: Mutex::default(),
            since: chrono::Utc::now().timestamp_millis(),
        }
    }
}

impl CspReports {
    /// `intake()` and `receive()`: a POST to [`PATH`], in its realm.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn receive(
        &self,
        address: &str,
        headers: &HeaderMap,
        body: Body,
    ) -> Response {
        let now = chrono::Utc::now().timestamp_millis();
        let allowed = self
            .limiter
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .allowed(address, now);
        if !allowed {
            let mut r =
                refused(StatusCode::TOO_MANY_REQUESTS, codes::STS_HTTP_0029);
            r.headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
            return r;
        }
        let encoded = headers.get(header::CONTENT_ENCODING).is_some_and(|v| {
            !v.to_str()
                .is_ok_and(|v| v.trim().eq_ignore_ascii_case("identity"))
        });
        if encoded || !report_type(headers) {
            return refused(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                codes::STS_HTTP_0030,
            );
        }
        let Ok(bytes) = axum::body::to_bytes(body, MAX_BODY_BYTES).await else {
            return refused(
                StatusCode::PAYLOAD_TOO_LARGE,
                codes::STS_HTTP_0028,
            );
        };
        let reports = parse(&String::from_utf8_lossy(&bytes));
        if reports.is_empty() {
            return answered(
                StatusCode::BAD_REQUEST,
                Some(codes::STS_HTTP_0030),
            );
        }
        for one in &reports {
            self.record(one, now);
        }
        answered(StatusCode::NO_CONTENT, None)
    }

    fn record(&self, one: &Recorded, now: i64) {
        let realm = realm::current_id();
        tracing::warn!(
            "{}csp-report: realm={} directive={} document={} blocked={} \
             disposition={}",
            tag(codes::STS_HTTP_0027),
            realm,
            one.directive,
            json!(one.document_path),
            json!(one.blocked),
            one.disposition
        );
        let mut held =
            self.counts.lock().unwrap_or_else(PoisonError::into_inner);
        let table = held.entry(realm).or_default();
        let known =
            table.contains_key(&one.directive) || table.len() < MAX_DIRECTIVES;
        let key = if known {
            one.directive.as_str()
        } else {
            "other"
        };
        let row = table.entry(key.to_string()).or_default();
        *row = (row.0 + 1, now);
    }

    /// What `GET /admin-api/csp-reports` answers of this realm in this
    /// process (`view()`); the management API adds the page's settings.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn view(&self, prefix: &str) -> Json {
        let mut rows: Vec<(String, (u64, i64))> = self
            .counts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&realm::current_id())
            .map(|t| t.iter().map(|(k, v)| (k.clone(), *v)).collect())
            .unwrap_or_default();
        rows.sort_by(|a, b| b.1 .0.cmp(&a.1 .0).then(a.0.cmp(&b.0)));
        json!({
            "path": format!("{}{}", prefix, PATH),
            "since": iso(self.since),
            "total": rows.iter().map(|r| r.1 .0).sum::<u64>(),
            "directives": rows
                .iter()
                .map(|(d, (count, last))| {
                    json!({ "directive": d, "count": count,
                            "lastAt": iso(*last) })
                })
                .collect::<Vec<_>>(),
            "maxBodyBytes": MAX_BODY_BYTES,
            "perAddressPerMinute": PER_ADDRESS_PER_WINDOW,
            // Whatever `cspReports.forwardUrl` says: see the header.
            "forwarding": false,
            "notForwarded": 0,
        })
    }
}

impl sts_core::realm_lifecycle::ForgetsRealm for CspReports {
    #[tracing::instrument(level = "debug", skip(self))]
    fn forget_realm(&self, id: &str) {
        self.counts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_recorded_is_chosen() {
        let got = parse(
            r#"[{"type":"csp-violation","url":"https://s/x?a=1#f","body":{
                 "effectiveDirective":"IMG-SRC x","disposition":"report",
                 "blockedURL":"https://evil.example/p?token=1"}},
                {"type":"deprecation","body":{}},
                {"type":"csp-violation","body":{"blockedURL":"data:abc",
                 "effectiveDirective":"<b>"}}]"#,
        );
        assert_eq!(
            got,
            [
                Recorded {
                    directive: "img-src".into(),
                    document_path: "/x".into(),
                    blocked: "https://evil.example".into(),
                    disposition: "report",
                },
                Recorded {
                    directive: "unknown".into(),
                    document_path: String::new(),
                    blocked: "data".into(),
                    disposition: "enforce",
                }
            ]
        );
        assert!(parse("not json").is_empty());
        assert!(parse("[]").is_empty());
    }

    #[test]
    fn the_limiter_forgets_a_window_and_holds_its_size() {
        let mut l = Limiter::default();
        for _ in 0..60 {
            assert!(l.allowed("a", 0));
        }
        assert!(!l.allowed("a", WINDOW_MS - 1));
        assert!(l.allowed("a", WINDOW_MS));
        for i in 0..MAX_ADDRESSES + 50 {
            l.allowed(&format!("n{}", i), WINDOW_MS + 1);
        }
        assert!(l.rows.len() <= MAX_ADDRESSES);
        assert_eq!(l.rows.len(), l.order.len());
    }
}
