// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! No line the HTTP layer writes about a request carries the handle of a
//! step in progress (`common/audit.js`'s `redactedPath()`): whoever holds it
//! may go on with somebody else's sign-in, and a log is read by many.

#![allow(clippy::unwrap_used, clippy::panic)] // a test file

use std::collections::HashMap;
use std::io::Write;
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::Request;
use axum::routing::any;
use serde_json::Value as Json;
use sts_core::log::BunyanLayer;
use sts_core::mode::Mode;
use sts_core::realm::{RealmRegistry, SettingsEnvironment};
use sts_core::settings::Settings;
use sts_http::HttpLayer;
use tower::ServiceExt;
use tracing_subscriber::prelude::*;

const HANDLE: &str = "a-handle-nobody-may-read";

#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl Write for Captured {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// A request, and a word of the line that is written of it.
type Asked<'a> = (&'a str, &'a str, &'a [(&'a str, &'a str)], &'a str);

fn faults() -> &'static str {
    panic!("a fault of this test")
}

fn app() -> axum::Router {
    let settings = Arc::new(Settings::new(Json::Null, HashMap::new()));
    let mode = Arc::new(Mode::new(settings.clone()));
    let registry = Arc::new(RealmRegistry::new(Arc::new(
        SettingsEnvironment::new(settings.clone(), Vec::new()),
    )));
    let layer = HttpLayer::new(registry, settings, mode);
    layer.wrap(
        axum::Router::new()
            .route("/authn-api/pending/{id}", any(|| async { "answered" }))
            .route("/authn-api/consent/{id}", any(|| async { faults() })),
    )
}

#[tokio::test]
async fn a_logged_path_has_no_handle_in_it() {
    let captured = Captured::default();
    // Everything, `debug` included.
    let layer = BunyanLayer::with_writer("t", 10, Box::new(captured.clone()));
    let _log = tracing_subscriber::registry().with(layer).set_default();
    let app = app();
    let pending = format!("/authn-api/pending/{HANDLE}");
    let from_elsewhere = [("origin", "https://elsewhere.example")];
    // A character set nobody has: the body is refused before any endpoint.
    let unreadable = [
        ("content-type", "application/json; charset=no-such-set"),
        ("content-length", "1"),
    ];
    let preflight =
        [from_elsewhere[0], ("access-control-request-method", "POST")];
    let refused_value = format!("{pending}?a=%0d");
    let faulted = format!("/authn-api/consent/{HANDLE}");
    let asked: [Asked<'_>; 5] = [
        ("POST", &pending, &unreadable, "http: the request body of"),
        ("GET", &refused_value, &[], "validation: refused a request"),
        ("OPTIONS", &pending, &preflight, "cors: the preflight for"),
        ("GET", &pending, &from_elsewhere, "cors: GET"),
        ("GET", &faulted, &[], "fault_boundary: GET"),
    ];
    for (method, uri, headers, said) in asked {
        let mut request = Request::builder()
            .method(method)
            .uri(uri)
            .header("host", "h");
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let body = if method == "POST" { "{" } else { "" };
        let request = request.body(Body::from(body)).unwrap();
        app.clone().oneshot(request).await.unwrap();
        let text = captured.0.lock().unwrap().clone();
        let text = String::from_utf8(text).unwrap();
        let line = text.lines().find(|line| line.contains(said));
        let line = line.unwrap_or_else(|| panic!("no \"{said}\": {text}"));
        assert!(line.contains("/(redacted)"), "{line}");
        assert!(!text.contains(HANDLE), "{method} {uri}: {text}");
        captured.0.lock().unwrap().clear();
    }
}
