// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The security rules `common/app.js` applies to every request and answer,
//! as they stand in Node since 2026-11 and 2026-12: a repeated SAML or
//! WS-Federation parameter (#3041, #3077), a page's scripts named by hash
//! and nonce (#2402), the policy of a response that is not a page (#2236),
//! the cross-origin headers (#2181), `preload` (#2165), CSP violation
//! reports (#2164), and a file nobody serves under a static surface.

#![allow(clippy::unwrap_used)] // a test file

use std::collections::HashMap;
use std::sync::Arc;

use axum::body::{Body, Bytes};
use axum::http::{header, HeaderMap, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get};
use base64::Engine;
use serde_json::Value as Json;
use sts_core::errors::codes;
use sts_core::mode::Mode;
use sts_core::realm::{Realm, RealmRegistry, SettingsEnvironment};
use sts_core::settings::Settings;
use sts_http::cookie_wire::OverTls;
use sts_http::files::WebRoot;
use sts_http::surfaces::SurfaceHost;
use sts_http::HttpLayer;
use tower::ServiceExt;

fn typed(content_type: &'static str) -> Response {
    ([(header::CONTENT_TYPE, content_type)], "x").into_response()
}

fn stack(env: &[(&str, &str)]) -> axum::Router {
    let env: HashMap<String, String> = env
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    let settings = Arc::new(Settings::new(Json::Null, env));
    let mode = Arc::new(Mode::new(settings.clone()));
    let registry = Arc::new(RealmRegistry::new(Arc::new(
        SettingsEnvironment::new(settings.clone(), Vec::new()),
    )));
    registry.insert(Realm {
        id: "acme".into(),
        name: "Acme".into(),
        description: String::new(),
        builtin: false,
        created_at: Some(0),
        domain: "acme.example.net".into(),
    });
    let layer =
        HttpLayer::new(registry.clone(), settings.clone(), mode.clone());
    layer.add_routes(SurfaceHost::build(
        settings,
        mode,
        registry,
        WebRoot("/nonexistent".into()),
    ));
    let page = || async { sts_http::html("<p>page</p>") };
    layer.wrap(
        axum::Router::new()
            .route("/saml2/sso", any(|| async { "answered" }))
            .route("/saml2x", any(|| async { "answered" }))
            .route("/page", get(page))
            .route("/authn/page", get(page))
            .route("/crl", get(|| async { typed("application/pkix-crl") }))
            .route("/pkcs7", get(|| async { typed("application/pkcs7-mime") }))
            .route(
                "/mixed",
                get(|| async { typed("multipart/mixed; boundary=b") }),
            )
            .route(
                "/octets",
                get(|| async { typed("application/octet-stream") }),
            ),
    )
}

const PRODUCT: &[(&str, &str)] = &[("STS_MODE", "product")];

struct Got {
    status: StatusCode,
    code: Option<String>,
    headers: HeaderMap,
    body: String,
}

impl Got {
    fn header(&self, name: &str) -> &str {
        self.headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
    }
}

async fn send(app: &axum::Router, request: Request<Body>) -> Got {
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let code = sts_http::code_of(&response).map(|c| c.as_str().to_string());
    let headers = response.headers().clone();
    let bytes: Bytes = axum::body::to_bytes(response.into_body(), 1 << 22)
        .await
        .unwrap();
    Got {
        status,
        code,
        headers,
        body: String::from_utf8_lossy(&bytes).into_owned(),
    }
}

async fn fetch(app: &axum::Router, path: &str) -> Got {
    send(app, Request::get(path).body(Body::empty()).unwrap()).await
}

async fn post(app: &axum::Router, path: &str, kind: &str, body: &str) -> Got {
    send(
        app,
        Request::post(path)
            .header(header::CONTENT_TYPE, kind)
            .header(header::CONTENT_LENGTH, body.len())
            .body(Body::from(body.to_string()))
            .unwrap(),
    )
    .await
}

const FORM: &str = "application/x-www-form-urlencoded";

fn is_repeat(got: &Got) -> bool {
    got.status == StatusCode::BAD_REQUEST
        && got.code.as_deref() == Some(codes::STS_CORE_0173.as_str())
        && got.body == "A parameter may be given only once.\n"
}

#[tokio::test]
async fn a_repeated_protocol_parameter_is_refused_in_product() {
    let app = stack(PRODUCT);
    assert!(is_repeat(&fetch(&app, "/saml2/sso?a=1&a=2").await));
    assert!(is_repeat(
        &fetch(&app, "/realm/acme/saml2/sso?a=1&a=2").await
    ));
    assert!(is_repeat(&post(&app, "/saml2/sso?a=1", FORM, "a=2").await));
    assert!(is_repeat(
        &post(&app, "/saml2/sso", FORM, "a=1&%61=2").await
    ));
    // Express routes without regard to case, so the rule reads it so too.
    assert!(is_repeat(&fetch(&app, "/SAML2/sso?a=1&a=2").await));
    // The names of a multipart body's parts are its parameters.
    let part = |name: &str| {
        format!(
            "--b\r\nContent-Disposition: form-data; name=\"{}\"\r\n\r\n1\r\n",
            name
        )
    };
    let twice = format!("{}{}--b--\r\n", part("a"), part("a"));
    let once = format!("{}{}--b--\r\n", part("a"), part("c"));
    let kind = "multipart/form-data; boundary=b";
    assert!(is_repeat(&post(&app, "/saml2/sso", kind, &twice).await));
    assert_eq!(post(&app, "/saml2/sso", kind, &once).await.body, "answered");
    // A body that is not a form has no parameters (a SOAP envelope).
    let soap = post(&app, "/saml2/sso", "text/xml", "<a b='1'/>&x=1&x=2").await;
    assert_eq!(soap.body, "answered");
    assert_eq!(fetch(&app, "/saml2/sso?a=1&b=2").await.body, "answered");
    assert_eq!(fetch(&app, "/saml2x?a=1&a=2").await.body, "answered");
    // The validation guard answers first, as in Node.
    let both = fetch(&app, "/saml2/sso?constructor=1&constructor=2").await;
    assert_eq!(both.code.as_deref(), Some(codes::STS_HTTP_0010.as_str()));
    // Development merges them, as it always did.
    let dev = stack(&[]);
    assert_eq!(fetch(&dev, "/saml2/sso?a=1&a=2").await.body, "answered");
}

fn between<'a>(text: &'a str, from: &str, to: &str) -> &'a str {
    let start = text.find(from).map(|a| a + from.len()).unwrap();
    &text[start..start + text[start..].find(to).unwrap()]
}

#[tokio::test]
async fn a_shells_script_is_named_by_hash_and_nonce() {
    let app = stack(&[]);
    let mut nonces = Vec::new();
    for (path, script) in [
        ("/", "/home.js"),
        ("/admin/users", "/admin/console.js"),
        ("/portal", "/portal/portal.js"),
        ("/realm/acme/report", "/realm/acme/report/report.js"),
    ] {
        let shell = fetch(&app, path).await;
        let mut tags = shell.body.split("<script src=\"").skip(1);
        // The browser is checked before the surface's own script runs.
        let check = tags.next().unwrap();
        assert!(check.contains("/web/browser-check.js\""), "{}", check);
        let checked = between(check, "integrity=\"", "\"");
        let tag = tags.next().unwrap();
        assert!(tag.starts_with(script), "{}: {}", path, tag);
        let nonce = between(tag, "nonce=\"", "\"").to_string();
        let integrity = between(tag, "integrity=\"", "\"").to_string();
        let policy = shell.header("content-security-policy");
        assert_eq!(
            between(policy, "script-src ", ";"),
            format!("'nonce-{}' '{}' '{}'", nonce, checked, integrity),
            "{}",
            path
        );
        // The hash is of the bytes the script's own route serves.
        let served = fetch(&app, script).await;
        assert_eq!(served.status, StatusCode::OK, "{}", script);
        assert_eq!(
            integrity,
            format!(
                "sha384-{}",
                base64::engine::general_purpose::STANDARD.encode(
                    sts_crypto::jws_alg::Hash::Sha384
                        .digest(served.body.as_bytes())
                )
            ),
            "{}",
            script
        );
        assert!(!nonces.contains(&nonce), "a nonce is used once");
        nonces.push(nonce);
    }
}

#[tokio::test]
async fn a_certificate_or_a_crl_is_not_a_page() {
    let app = stack(&[]);
    for path in ["/crl", "/pkcs7", "/mixed"] {
        let got = fetch(&app, path).await;
        let policy = got.header("content-security-policy");
        assert!(!policy.contains("style-src"), "{}: {}", path, policy);
        assert!(!policy.contains("report-uri"), "{}: {}", path, policy);
        assert!(policy.contains("frame-ancestors 'none'"));
    }
    let octets = fetch(&app, "/octets").await;
    assert!(octets
        .header("content-security-policy")
        .contains("style-src"));
}

#[tokio::test]
async fn the_cross_origin_headers_are_nodes() {
    let app = stack(&[]);
    let corp = "cross-origin-resource-policy";
    let coop = "cross-origin-opener-policy";
    let page = fetch(&app, "/page").await;
    assert_eq!(page.header(corp), "same-site");
    assert_eq!(page.header(coop), "same-origin");
    // A document a relying party may open in a popup keeps its opener,
    // in a realm too.
    for path in ["/authn/page", "/realm/acme/authn/page"] {
        let popup = fetch(&app, path).await;
        assert_eq!(popup.header(corp), "same-site");
        assert_eq!(popup.header(coop), "", "{}", path);
    }
    let crl = fetch(&app, "/crl").await;
    assert_eq!((crl.header(corp), crl.header(coop)), ("same-site", ""));
    // What a surface set stands.
    let console = fetch(&app, "/admin").await;
    assert_eq!(console.header(corp), "same-origin");
    assert_eq!(console.header(coop), "same-origin-allow-popups");
}

#[tokio::test]
async fn preload_is_sent_only_with_the_subdomains() {
    let hsts = |env: Vec<(&'static str, &'static str)>| async move {
        let mut request = Request::get("/page").body(Body::empty()).unwrap();
        request.extensions_mut().insert(OverTls);
        let got = send(&stack(&env), request).await;
        got.header("strict-transport-security").to_string()
    };
    let product = ("STS_MODE", "product");
    let preload = ("STS_SECURITY_HSTS_PRELOAD", "true");
    let apart = ("STS_SECURITY_HSTS_INCLUDE_SUBDOMAINS", "false");
    assert_eq!(
        hsts(vec![product, preload]).await,
        "max-age=31536000; includeSubDomains; preload"
    );
    assert_eq!(
        hsts(vec![product]).await,
        "max-age=31536000; includeSubDomains"
    );
    assert_eq!(
        hsts(vec![product, preload, apart]).await,
        "max-age=31536000"
    );
}

#[tokio::test]
async fn a_page_reports_a_violation_and_the_report_is_taken() {
    let app = stack(&[]);
    let page = fetch(&app, "/realm/acme/page").await;
    assert!(page.header("content-security-policy").ends_with(
        "; report-uri /realm/acme/web/csp-report; report-to csp-endpoint"
    ));
    assert_eq!(
        page.header("reporting-endpoints"),
        "csp-endpoint=\"/realm/acme/web/csp-report\""
    );
    let at = "/realm/acme/web/csp-report";
    let kind = "application/csp-report";
    let report = "{\"csp-report\":{\"effective-directive\":\"script-src\",\
                  \"document-uri\":\"https://sts.example/a?code=1\",\
                  \"blocked-uri\":\"inline\"}}";
    let taken = post(&app, at, kind, report).await;
    assert_eq!(taken.status, StatusCode::NO_CONTENT);
    assert_eq!(taken.body, "");
    let marked = |got: &Got| got.code.clone().unwrap_or_default();
    let none = post(&app, at, kind, "{}").await;
    assert_eq!(none.status, StatusCode::BAD_REQUEST);
    assert_eq!(marked(&none), codes::STS_HTTP_0030.as_str());
    let form = post(&app, at, FORM, "a=1").await;
    assert_eq!(form.status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    let long = post(&app, at, kind, &"x".repeat(16 * 1024 + 1)).await;
    assert_eq!(long.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(marked(&long), codes::STS_HTTP_0028.as_str());
    // Sixty a minute from one address; four were counted above.
    for _ in 4..60 {
        assert_eq!(
            post(&app, at, kind, report).await.status,
            StatusCode::NO_CONTENT
        );
    }
    let over = post(&app, at, kind, report).await;
    assert_eq!(over.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(over.header("retry-after"), "60");
    assert_eq!(marked(&over), codes::STS_HTTP_0029.as_str());
}

#[tokio::test]
async fn a_file_no_surface_serves_is_a_404_and_never_the_shell() {
    let app = stack(&[]);
    for path in ["/admin/nope.js", "/portal/a/b.css", "/report/z.json"] {
        let got = fetch(&app, path).await;
        assert_eq!(got.status, StatusCode::NOT_FOUND, "{}", path);
        assert!(got.body.contains("Cannot GET"), "{}", path);
    }
    for path in ["/admin/users/", "/portal/a.b/devices", "/report"] {
        assert_eq!(fetch(&app, path).await.status, StatusCode::OK, "{}", path);
    }
}

/// `X-Forwarded-Host` decides the issuer of every token, so it is read only
/// where the peer is one the deployment vouches for (`forwardedBelieved()`).
#[tokio::test]
async fn a_forwarded_host_is_believed_from_a_trusted_peer_alone() {
    async fn seen(env: &[(&str, &str)], peer: [u8; 4]) -> (bool, bool) {
        let settings = Arc::new(Settings::new(
            Json::Null,
            env.iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        ));
        let mode = Arc::new(Mode::new(settings.clone()));
        let registry = Arc::new(RealmRegistry::new(Arc::new(
            SettingsEnvironment::new(settings.clone(), Vec::new()),
        )));
        let app = HttpLayer::new(registry, settings, mode).wrap(
            axum::Router::new().route(
                "/seen",
                get(|request: Request<Body>| async move {
                    let kept = request
                        .extensions()
                        .get::<sts_http::client_address::Unbelieved>()
                        .is_some_and(|u| u.0.len() == 2);
                    let read = ["x-forwarded-host", "x-forwarded-proto"]
                        .iter()
                        .all(|n| request.headers().contains_key(*n));
                    format!("{read} {kept}")
                }),
            ),
        );
        let mut request = Request::get("/seen")
            .header("x-forwarded-host", "elsewhere.example")
            .header("x-forwarded-proto", "https")
            .body(Body::empty())
            .unwrap();
        request
            .extensions_mut()
            .insert(sts_http::client_address::Peer(peer.into()));
        let got = send(&app, request).await.body;
        (got.starts_with("true"), got.ends_with("true"))
    }
    let on = ("STS_TRUST_PROXY", "true");
    let ranges = ("STS_TRUSTED_PROXIES", "10.0.0.0/8");
    let product = ("STS_MODE", "product");
    assert_eq!(seen(&[on, ranges], [10, 1, 1, 1]).await, (true, false));
    assert_eq!(seen(&[on, ranges], [192, 0, 2, 1]).await, (false, true));
    assert_eq!(seen(&[on], [192, 0, 2, 1]).await, (true, false));
    assert_eq!(seen(&[on, product], [192, 0, 2, 1]).await, (false, true));
    assert_eq!(seen(&[], [10, 1, 1, 1]).await, (false, true));
}

/// Realms of a mode of their own, as the realm layer answers them.
struct Modes(HashMap<&'static str, Arc<HashMap<String, Json>>>);

impl sts_core::settings::RealmLayer for Modes {
    fn ambient_overrides(&self) -> Option<Arc<HashMap<String, Json>>> {
        self.0
            .get(sts_core::realm::current_id().as_str())
            .map(Arc::clone)
    }
    fn ambient_id(&self) -> Option<String> {
        let id = sts_core::realm::current_id();
        self.0.contains_key(id.as_str()).then_some(id)
    }
    fn write_ambient(&self, _: &str, _: Option<Json>) -> Option<String> {
        None
    }
}

/// `prod` in product mode and `dev` in development, in one process.
fn two_modes(
    env: &[(&str, &str)],
) -> (axum::Router, impl Fn(&str) -> Vec<Json>) {
    let env = env.iter().map(|(k, v)| (k.to_string(), v.to_string()));
    let settings = Arc::new(Settings::new(Json::Null, env.collect()));
    let of = |mode: &str| {
        let held = [("global.mode".to_string(), Json::from(mode))];
        Arc::new(HashMap::from(held))
    };
    let modes = [("prod", of("product")), ("dev", of("development"))];
    settings.set_realm_layer(Arc::new(Modes(HashMap::from(modes))));
    let mode = Arc::new(Mode::new(settings.clone()));
    let registry = Arc::new(RealmRegistry::new(Arc::new(
        SettingsEnvironment::new(settings.clone(), Vec::new()),
    )));
    for id in ["prod", "dev"] {
        registry.insert(Realm {
            id: id.into(),
            name: id.into(),
            description: String::new(),
            builtin: false,
            created_at: Some(0),
            domain: format!("{id}.example.net"),
        });
    }
    let log = Arc::new(sts_audit::AuditLog::new(sts_audit::AuditPorts::local(
        settings.clone(),
    )));
    let layer = HttpLayer::new(registry.clone(), settings, mode);
    layer.set_audit(log.clone());
    let recorded = move |id: &str| {
        let realm = registry.get(id).unwrap();
        let rows = sts_core::realm::run_sync(realm, || log.list());
        let rows = rows.iter().map(|row| serde_json::to_value(row).unwrap());
        rows.collect()
    };
    // What the route reads, and a session set.
    let route = get(|request: Request<Body>| async move {
        let read = request.headers().get(header::COOKIE);
        let read = read.map_or("", |v| v.to_str().unwrap()).to_string();
        ([(header::SET_COOKIE, "sts_session=new; Path=/")], read)
    });
    (
        layer.wrap(axum::Router::new().route("/seen", route)),
        recorded,
    )
}

/// The session's name and HSTS are the realm's, whatever mode the process
/// is in, and requests to two realms at once keep each its own.
#[tokio::test]
async fn the_wire_rules_are_those_of_the_requests_realm() {
    const BOTH: &str = "__Host-sts_session=kept; sts_session=bare";
    let ask = |app: axum::Router, path: &'static str| async move {
        let mut request = Request::get(path)
            .header(header::COOKIE, BOTH)
            .body(Body::empty())
            .unwrap();
        request.extensions_mut().insert(OverTls);
        let got = send(&app, request).await;
        let hsts = !got.header("strict-transport-security").is_empty();
        (got.header("set-cookie").to_string(), hsts, got.body)
    };
    let product = |got: (String, bool, String)| {
        assert_eq!(got.0, "__Host-sts_session=new; Path=/; Secure");
        assert!(got.1);
        assert_eq!(got.2, "sts_session=kept", "a bare one is not believed");
    };
    let development = |got: (String, bool, String)| {
        assert_eq!(got.0, "sts_session=new; Path=/");
        assert!(!got.1);
        assert_eq!(got.2, BOTH);
    };
    let (app, _) = two_modes(&[]);
    product(ask(app.clone(), "/realm/prod/seen").await);
    development(ask(app.clone(), "/seen").await);
    let (one, two) = tokio::join!(
        ask(app.clone(), "/realm/prod/seen"),
        ask(app.clone(), "/realm/dev/seen")
    );
    product(one);
    development(two);
    let (app, _) = two_modes(PRODUCT);
    development(ask(app.clone(), "/realm/dev/seen").await);
    product(ask(app.clone(), "/seen").await);
    product(ask(app, "/realm/prod/seen").await);
}

/// The audit log's address is worked out by the realm's rules too: in
/// product mode a proxy no range names is not believed.
#[tokio::test]
async fn the_address_recorded_is_worked_out_in_the_requests_realm() {
    let (app, recorded) = two_modes(&[("STS_TRUST_PROXY", "true")]);
    for (id, address) in [("prod", "192.0.2.1"), ("dev", "203.0.113.9")] {
        let mut request = Request::get(format!("/realm/{id}/nowhere"))
            .header("x-forwarded-for", "203.0.113.9")
            .body(Body::empty())
            .unwrap();
        let peer = sts_http::client_address::Peer([192, 0, 2, 1].into());
        request.extensions_mut().insert(peer);
        send(&app, request).await;
        let rows = recorded(id);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["address"], address, "{rows:?}");
    }
}

/// What a process says that stores nothing any more.
struct Standing(std::sync::atomic::AtomicBool);

impl sts_http::surfaces::SurfaceGates for Standing {
    fn before_shell(&self, _: &str, _: &sts_http::Ask<'_>) -> Option<Response> {
        None
    }
    fn callback_refused(
        &self,
        _: &str,
        _: &sts_http::Ask<'_>,
    ) -> Option<String> {
        None
    }
    fn elsewhere(
        &self,
        _: &str,
        _: &sts_http::Ask<'_>,
    ) -> (String, String, String) {
        Default::default()
    }
    fn stands_still(&self) -> bool {
        self.0.load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// A service that goes on answering while nothing it writes is stored is
/// not a healthy one, and says so as long as it lasts.
#[tokio::test]
async fn a_service_that_stores_nothing_says_it() {
    let settings = Arc::new(Settings::new(Json::Null, HashMap::new()));
    let mode = Arc::new(Mode::new(settings.clone()));
    let registry = Arc::new(RealmRegistry::new(Arc::new(
        SettingsEnvironment::new(settings.clone(), Vec::new()),
    )));
    let layer =
        HttpLayer::new(registry.clone(), settings.clone(), mode.clone());
    let host = SurfaceHost::build(
        settings,
        mode,
        registry,
        WebRoot("/nonexistent".into()),
    );
    let gates = Arc::new(Standing(Default::default()));
    host.set_gates(gates.clone());
    layer.add_routes(host);
    let app = layer.wrap(axum::Router::new());
    for (still, status, body) in [
        (false, 200, r#"{"message":"Success"}"#),
        (true, 503, r#"{"message":"Storing nothing"}"#),
        (false, 200, r#"{"message":"Success"}"#),
    ] {
        gates.0.store(still, std::sync::atomic::Ordering::SeqCst);
        let got = fetch(&app, "/healthcheck").await;
        assert_eq!((got.status.as_u16(), got.body.as_str()), (status, body));
    }
}
