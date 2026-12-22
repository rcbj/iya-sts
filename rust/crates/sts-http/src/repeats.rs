// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A SAML or WS-Federation parameter given more than once (ASVS 5.0.0
//! 15.3.7, #3041, #3077) — the prefix-wide half of
//! `common/protocol_repeats.ts`, whose header argues it: in product, every
//! path under `/saml2`, `/saml11` and `/wsfed` refuses a parameter
//! repeated in the query, in a form body, or across the two.
//!
//! **A DOOR THAT REFUSES IN ITS OWN SHAPE DECLARES ITSELF** ([`Doors`]) and
//! is stepped round. No Rust family judges its own repeats yet, so none is
//! declared and every path gets the plain refusal; a family declares its
//! doors in the change that makes it judge them, never before, or a repeat
//! would reach it unrefused.

use std::sync::{PoisonError, RwLock};

use axum::http::{HeaderMap, Method};
use regex::bytes::Regex;

use crate::cors::form_decode;

/// `CommonProperties.MULTIPART_MAX_PARTS`.
const MAX_PARTS: usize = 200;

struct Door {
    method: Method,
    segments: Vec<String>,
}

/// The doors that judge their own repeats.
#[derive(Default)]
pub struct Doors(RwLock<Vec<Door>>);

fn segments_of(path: &str) -> Vec<String> {
    let path = path.strip_suffix('/').unwrap_or(path);
    path.split('/').map(str::to_ascii_lowercase).collect()
}

impl Doors {
    /// `ProtocolRepeats.door()`: `route` an Express path, `:name` one
    /// segment. A GET door is a HEAD door too.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn declare(&self, method: Method, route: &str) {
        self.0
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .push(Door {
                method,
                segments: segments_of(route),
            });
    }

    /// `ProtocolRepeats.judgedByDoor()`.
    fn judges(&self, method: &Method, path: &str) -> bool {
        let asked = if *method == Method::HEAD {
            &Method::GET
        } else {
            method
        };
        let at = segments_of(path);
        self.0
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .any(|d| {
                d.method == *asked
                    && d.segments.len() == at.len()
                    && d.segments.iter().zip(&at).all(|(want, got)| {
                        want == got
                            || (want.starts_with(':') && !got.is_empty())
                    })
            })
    }
}

/// Whether a path is one of the three families', without regard to case,
/// as Express routes.
// A hot path: every request; no span.
pub fn is_family_path(path: &str) -> bool {
    let first = path
        .strip_prefix('/')
        .and_then(|p| p.split('/').next())
        .unwrap_or("");
    ["saml2", "saml11", "wsfed"]
        .iter()
        .any(|f| first.eq_ignore_ascii_case(f))
}

/// `namesIn()`: a form-encoded string's names, a repeat as often as it
/// occurs.
fn names_in(raw: &str) -> Vec<String> {
    raw.split('&')
        .filter(|p| !p.is_empty())
        .map(|p| form_decode(p.split('=').next().unwrap_or("")))
        .collect()
}

/// `multipartParts()`'s names (RFC 7578): a delimiter starts a line and is
/// followed by `--`, or by optional whitespace and a CRLF; a part with no
/// name, or never closed, yields nothing.
fn part_names(content_type: &str, body: &[u8]) -> Vec<String> {
    let boundary = Regex::new(r#"(?i);\s*boundary=(?:"([^"]+)"|([^;\s]+))"#)
        .ok()
        .and_then(|r| {
            let found = r.captures(content_type.as_bytes())?;
            found
                .get(1)
                .or_else(|| found.get(2))
                .map(|m| String::from_utf8_lossy(m.as_bytes()).into_owned())
        });
    let Some(boundary) = boundary else {
        return Vec::new();
    };
    // The delimiter, and what follows it on its line; the CRLF before it
    // belongs to it and not to the part.
    let delimiter = Regex::new(&format!(
        r"(?:\A|\r\n)--{}(?:(--)|[ \t]+--|[ \t]*(?:\r\n|\z))",
        regex::escape(&boundary)
    ));
    let name = Regex::new(
        r#"(?i)content-disposition:[^\r\n]*?(?-u:\b)name="([^"\r\n]*)""#,
    );
    let (Ok(delimiter), Ok(name)) = (delimiter, name) else {
        return Vec::new();
    };
    let mut names = Vec::new();
    let mut open: Option<usize> = None;
    let mut from = 0;
    let mut seen = 0;
    while let Some(found) = delimiter.captures_at(body, from) {
        let Some(whole) = found.get(0) else {
            break;
        };
        if let Some(start) = open {
            let part = body.get(start..whole.start()).unwrap_or(&[]);
            let head = part
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .map(|end| &part[..end]);
            if let Some(n) =
                head.and_then(|h| name.captures(h)).and_then(|c| c.get(1))
            {
                names.push(String::from_utf8_lossy(n.as_bytes()).into_owned());
                seen += 1;
            }
        }
        if found.get(1).is_some() || seen >= MAX_PARTS {
            break;
        }
        open = Some(whole.end());
        // The CRLF that ends this line may begin the next delimiter's.
        from = whole.end().saturating_sub(2).max(whole.start() + 2);
    }
    names
}

/// `formNamesOf()`: the names in a POST's form body, and nothing for any
/// other body.
fn form_names(
    method: &Method,
    headers: &HeaderMap,
    body: &[u8],
) -> Vec<String> {
    if *method != Method::POST {
        return Vec::new();
    }
    let content_type = headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .trim_start();
    let lower = content_type.to_ascii_lowercase();
    if lower.contains("json") {
        return Vec::new();
    }
    if lower.starts_with("multipart/form-data") {
        return part_names(content_type, body);
    }
    if lower.starts_with("application/x-www-form-urlencoded") {
        return names_in(&String::from_utf8_lossy(body));
    }
    Vec::new()
}

/// Whether the request gives a parameter twice on a path no door judges.
/// The caller has asked the mode.
// A hot path: every request in product; it stops at the path. No span.
pub fn refused(
    doors: &Doors,
    method: &Method,
    path: &str,
    query: &str,
    headers: &HeaderMap,
    body: &[u8],
) -> bool {
    if !is_family_path(path) || doors.judges(method, path) {
        return false;
    }
    let mut names = names_in(query);
    names.extend(form_names(method, headers, body));
    let mut seen = std::collections::HashSet::new();
    names.iter().any(|n| !seen.insert(n))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_door_judges_its_own_requests_and_no_others() {
        let doors = Doors::default();
        doors.declare(Method::GET, "/saml2/sso/:sp");
        let asks = |m: Method, p: &str| {
            refused(&doors, &m, p, "a=1&a=2", &HeaderMap::new(), b"")
        };
        assert!(!asks(Method::GET, "/saml2/SSO/app"));
        assert!(!asks(Method::HEAD, "/saml2/sso/app/"));
        assert!(asks(Method::POST, "/saml2/sso/app"));
        assert!(asks(Method::GET, "/saml2/sso"));
        assert!(asks(Method::GET, "/saml2/sso/a/b"));
        assert!(!asks(Method::GET, "/oauth2/token"));
    }

    #[test]
    fn a_line_beginning_with_the_boundary_is_content() {
        let body = b"--b\r\nContent-Disposition: form-data; \
            filename=\"n\"; name=\"a\"\r\n\r\n--bee\r\nname=\"a\"\r\n--b\r\n\
            Content-Disposition: form-data; name=\"\"\r\n\r\n\r\n--b--";
        assert_eq!(
            part_names("multipart/form-data; boundary=b", body),
            ["a", ""]
        );
        assert!(part_names("multipart/form-data", body).is_empty());
    }
}
