// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A SIGN-IN STEP'S ID LEAVES THE ADDRESS (#1454, `common/step_address.ts`).
//!
//! The id of a pending step is what continues it, and a query is written to
//! access logs, proxies and a browser's history. Where the mode hides step
//! ids, a redirect to one of this service's own screens carries it in the
//! fragment, which no request sends: the screen's script reads it there.
//! The SPNEGO door has no script and gets it in a short-lived HttpOnly
//! cookie (#1487). No protocol endpoint's own parameters are touched.
//!
//! It is done to every answer as it leaves, as Node's `writeHead` hook does,
//! so that a door cannot forget it.

use axum::http::{header, HeaderValue};
use axum::response::Response;

use crate::cors::percent_decode_strict;
use crate::HttpLayer;

/// The cookie that carries a step to the SPNEGO door.
pub const STEP_COOKIE: &str = "sts_signin_step";
/// Longer than a Negotiate exchange, no longer than a pending sign-in.
pub const STEP_COOKIE_S: u32 = 600;

/// `authn.stepApplication(name, id)`: which application a step is for, by
/// the parameter that names it; empty for none.
pub trait StepApplications: Send + Sync {
    fn application_of(&self, name: &str, id: &str) -> String;
}

/// A redirect that names a step in its query.
#[derive(Debug, PartialEq, Eq)]
struct Named<'a> {
    /// The address before the query.
    address: &'a str,
    /// The query, whole.
    query: &'a str,
    /// `authn`, `mfa`, `change` or `consent`.
    parameter: &'a str,
    /// As it stands in the address.
    id: &'a str,
}

/// The path of an address, its origin and its realm's prefix taken off.
fn own_path(address: &str) -> &str {
    let rest = ["https://", "http://"]
        .iter()
        .find_map(|scheme| address.strip_prefix(scheme))
        .map_or(address, |rest| {
            rest.find('/').map_or("", |slash| &rest[slash..])
        });
    rest.strip_prefix("/realm/")
        .and_then(|named| named.find('/').map(|slash| &named[slash..]))
        .unwrap_or(rest)
}

/// Reads an address with one of this service's steps in its query, the step
/// first; one with a fragment already is left alone.
// A hot path, asked of every redirect: no span.
fn named(location: &str) -> Option<Named<'_>> {
    let (address, query) = location.split_once('?')?;
    if query.contains('#') {
        return None;
    }
    let path = own_path(address);
    let screen = path.strip_prefix("/authn/").is_some_and(|rest| {
        !rest.is_empty()
            && rest
                .bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'/' | b'-'))
    });
    if !screen && path != "/oauth2/consent" {
        return None;
    }
    let first = query.split('&').next().unwrap_or("");
    let (parameter, id) = first.split_once('=')?;
    let steps = ["authn", "mfa", "change", "consent"];
    (steps.contains(&parameter) && !id.is_empty()).then_some(Named {
        address,
        query,
        parameter,
        id,
    })
}

/// Where the answer goes instead, and the step its cookie carries.
fn moved(
    location: &str,
    application_of: impl Fn(&str, &str) -> String,
) -> Option<(String, Option<String>)> {
    let step = named(location)?;
    if own_path(step.address).starts_with("/authn/spnego") {
        // Another parameter beside the step is not that door's address.
        let alone = own_path(step.address) == "/authn/spnego"
            && step.parameter == "authn"
            && !step.query.contains('&');
        return alone
            .then(|| (step.address.to_string(), Some(step.id.to_string())));
    }
    let id = percent_decode_strict(step.id)?;
    let application = application_of(step.parameter, &id);
    let shown = match application.is_empty() {
        true => String::new(),
        false => format!("?app={}", component(&application)),
    };
    Some((format!("{}{shown}#{}", step.address, step.query), None))
}

/// `encodeURIComponent()`.
fn component(text: &str) -> String {
    text.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' => char::from(b).into(),
            b'-' | b'_' | b'.' | b'!' | b'~' | b'*' | b'\'' | b'(' | b')' => {
                char::from(b).into()
            }
            other => format!("%{other:02X}"),
        })
        .collect()
}

impl HttpLayer {
    /// Moves the step of a redirect out of its query, in the ambient realm.
    // A hot path, asked of every answer: no span.
    pub(crate) fn hide_step(&self, response: &mut Response) {
        let Some(location) = response
            .headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .filter(|l| l.contains('?'))
        else {
            return;
        };
        if !self.mode.as_ref().is_some_and(|m| m.hides_step_ids()) {
            return;
        }
        let steps = self.steps.read().ok().and_then(|s| s.clone());
        let hidden = moved(location, |name, id| {
            steps
                .as_ref()
                .map(|s| s.application_of(name, id))
                .unwrap_or_default()
        });
        let Some((address, step)) = hidden else {
            return;
        };
        let Ok(address) = HeaderValue::from_str(&address) else {
            return;
        };
        if let Some(id) = step {
            let secure = match self.bool_of("global.https") {
                true => "; Secure",
                false => "",
            };
            let line = format!(
                "{STEP_COOKIE}={id}; Path=/; HttpOnly; SameSite=Lax; \
                 Max-Age={STEP_COOKIE_S}{secure}"
            );
            // A step the door could not read is not taken off the address.
            let Ok(line) = HeaderValue::from_str(&line) else {
                return;
            };
            response.headers_mut().append(header::SET_COOKIE, line);
        }
        response.headers_mut().insert(header::LOCATION, address);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(location: &str) -> Option<(String, Option<String>)> {
        moved(location, |name, id| match (name, id) {
            ("authn", "a b") => "urn:app/1".to_string(),
            _ => String::new(),
        })
    }

    fn to(location: &str) -> Option<(String, Option<String>)> {
        Some((location.to_string(), None))
    }

    #[test]
    fn a_step_is_moved_into_the_fragment() {
        assert_eq!(
            at("/realm/acme/authn/login?authn=a%20b&x=1"),
            to("/realm/acme/authn/login?app=urn%3Aapp%2F1#authn=a%20b&x=1")
        );
        assert_eq!(
            at("https://sts.example/authn/post-login?mfa=m1"),
            to("https://sts.example/authn/post-login#mfa=m1")
        );
        assert_eq!(
            at("/oauth2/consent?consent=c1"),
            to("/oauth2/consent#consent=c1")
        );
    }

    #[test]
    fn the_door_with_no_script_gets_a_cookie() {
        assert_eq!(
            at("/realm/acme/authn/spnego?authn=s1"),
            Some(("/realm/acme/authn/spnego".into(), Some("s1".into())))
        );
        assert_eq!(at("/authn/spnego?authn=s1&other=2"), None);
    }

    #[test]
    fn nothing_else_is_touched() {
        for location in [
            "/oauth2/authorize?authn=1",
            "https://sp.example/acs?code=1",
            "https://sp.example/callback/authn/login?state=1",
            "/authn/login?returnTo=%2F",
            "/authn/login?authn=1#here",
            "/authn/login?x=1&authn=1",
            "/authn/login",
            "/authn/login?authn=",
        ] {
            assert_eq!(at(location), None, "{location}");
        }
    }
}
