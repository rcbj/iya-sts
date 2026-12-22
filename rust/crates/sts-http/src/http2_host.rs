// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! AN HTTP/2 REQUEST'S HOST (`common/http2_express.ts`'s `hostProblem()`
//! and `refuseHostMismatch()`): HTTP/2 names the host in `:authority`, and
//! everything here that builds an address of this service reads `Host`. So
//! `Host` is set from `:authority` where there is none, and a request whose
//! two name different hosts is malformed (RFC 9113 section 8.3.1).
//!
//! Every function runs for every request: a hot path, so no span.

use axum::extract::Request;
use axum::http::{header, HeaderValue, StatusCode, Version};
use axum::response::Response;
use sts_core::errors::codes;

/// The two name different hosts.
#[derive(Debug, PartialEq, Eq)]
pub struct Mismatch;

// `normalise()`: lower case, the scheme's own port dropped.
fn comparable(authority: &str, scheme: &str) -> String {
    let out = authority.trim().to_lowercase();
    let port = if scheme.eq_ignore_ascii_case("http") {
        ":80"
    } else {
        ":443"
    };
    match out.strip_suffix(port) {
        Some(host) if !host.is_empty() => host.to_string(),
        _ => out,
    }
}

/// Brings `Host` into line with `:authority`. An HTTP/1.1 request is left
/// alone.
pub fn settle(request: &mut Request) -> Result<(), Mismatch> {
    if request.version() != Version::HTTP_2 {
        return Ok(());
    }
    let Some(authority) = request.uri().authority().cloned() else {
        return Ok(());
    };
    let host = request
        .headers()
        .get(header::HOST)
        .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned())
        .unwrap_or_default();
    if host.is_empty() {
        if let Ok(value) = HeaderValue::from_str(authority.as_str()) {
            request.headers_mut().insert(header::HOST, value);
        }
        return Ok(());
    }
    let scheme = request.uri().scheme_str().unwrap_or("https");
    if comparable(&host, scheme) == comparable(authority.as_str(), scheme) {
        Ok(())
    } else {
        Err(Mismatch)
    }
}

/// The refusal and its audit row.
pub fn refuse(
    log: Option<&sts_audit::AuditLog>,
    address: &str,
    path: &str,
) -> Response {
    if let Some(log) = log {
        log.failure(
            codes::STS_HTTP_0024.as_str(),
            &serde_json::json!({
                "protocol": "HTTP/2", "channel": "https",
                "address": address,
                "target": sts_audit::log::redacted_path(path),
                "summary": "An HTTP/2 request whose :authority and Host \
                            name different hosts was refused 400 (RFC 9113 \
                            section 8.3.1).",
                "outcome": "refused",
            }),
        );
    }
    let mut out = crate::text(
        "The request's :authority and Host name different hosts (RFC 9113 \
         section 8.3.1).\n",
    );
    *out.status_mut() = StatusCode::BAD_REQUEST;
    out.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    crate::mark(out, codes::STS_HTTP_0024)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;

    fn request(version: Version, uri: &str, host: Option<&str>) -> Request {
        let mut made = Request::new(Body::empty());
        *made.version_mut() = version;
        *made.uri_mut() = uri.parse().unwrap();
        if let Some(host) = host {
            made.headers_mut()
                .insert(header::HOST, host.parse().unwrap());
        }
        made
    }

    #[test]
    fn an_http2_request_has_the_host_its_authority_names() {
        let at = "https://sts.example:8443/x";
        let mut one = request(Version::HTTP_2, at, None);
        assert_eq!(settle(&mut one), Ok(()));
        assert_eq!(one.headers()[header::HOST], "sts.example:8443");
    }

    #[test]
    fn two_names_for_one_host_agree_and_two_hosts_do_not() {
        let at = "https://sts.example/x";
        let of = |host| settle(&mut request(Version::HTTP_2, at, Some(host)));
        assert_eq!(of("STS.example:443"), Ok(()));
        assert_eq!(of("other.example"), Err(Mismatch));
    }

    #[test]
    fn an_http1_request_is_left_alone() {
        let at = "https://sts.example/x";
        let mut one = request(Version::HTTP_11, at, Some("other.example"));
        assert_eq!(settle(&mut one), Ok(()));
        assert_eq!(one.headers()[header::HOST], "other.example");
    }
}
