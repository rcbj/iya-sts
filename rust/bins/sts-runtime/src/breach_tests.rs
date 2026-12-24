// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The breached passwords through the running service, in product mode,
//! against a range API of the test's own.

#![allow(clippy::unwrap_used)] // tests

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::extract::Request;
use base64::Engine;
use serde_json::{json, Value as Json};
use sts_core::settings::Settings;
use sts_crypto::content_hash::pwned_password_digest;
use sts_pki::listener::{bootstrap, ListenerIdentity};
use sts_tls::policy::{policy_for, ListenerKind};
use tokio::sync::Semaphore;
use tower::ServiceExt;

use crate::admin_api::first_start::tests::{product, started_in, Scratch};
use crate::listener::{build_context, TlsListener};
use crate::stack::Stack;

const BASE: &str = "https://sts.example.org";
pub(crate) const SECRET: &str = "a secret of this test";

/// The service as this test plays it: what it knows, and what it was asked.
struct Peer {
    known: Mutex<Vec<(String, u32)>>,
    asked: Mutex<Vec<String>>,
    heard: tokio::sync::Notify,
    status: AtomicU16,
    /// An answer takes one, so a test can hold them back.
    let_by: Semaphore,
}

impl Peer {
    fn knows(&self, password: &str, times: u32) {
        let digest = pwned_password_digest(password);
        self.known.lock().unwrap().push((digest, times));
    }

    fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }
}

async fn ranges(peer: Arc<Peer>, asked: Request) -> (u16, String) {
    let target = asked.uri().to_string();
    peer.asked.lock().unwrap().push(target.clone());
    peer.heard.notify_waiters();
    let _one = peer.let_by.acquire().await.unwrap();
    let prefix = target.rsplit('/').next().unwrap().to_string();
    let known = peer.known.lock().unwrap();
    let mut lines = vec!["0000000000000000000000000000000000A:3".to_string()];
    for (digest, times) in known.iter() {
        if let Some(rest) = digest.strip_prefix(&prefix) {
            lines.push(format!("{rest}:{times}"));
        }
    }
    (peer.status.load(Ordering::SeqCst), lines.join("\r\n"))
}

pub(crate) struct World {
    pub(crate) stack: Stack,
    pub(crate) router: axum::Router,
    peer: Arc<Peer>,
    pub(crate) token: String,
    _tasks: tokio::task::JoinSet<()>,
    _place: Scratch,
}

async fn world(name: &str) -> World {
    world_with(name, json!({})).await
}

/// With more of the operator's settings than the test's own.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) async fn world_with(name: &str, more: Json) -> World {
    let place = Scratch::new(name);
    let own = bootstrap(
        &ListenerIdentity {
            hostnames: vec!["localhost".into()],
            ips: vec!["127.0.0.1".into()],
            organisation: "a test".into(),
            // Less is refused of a peer (`keys.peerRsaMinBits`).
            rsa_bits: 3072,
            self_signed_years: 1,
        },
        "rsa",
    )
    .unwrap();
    let ca = place.0.join("ranges.pem");
    std::fs::write(&ca, &own.cert_pem).unwrap();
    let peer = Arc::new(Peer {
        known: Mutex::default(),
        asked: Mutex::default(),
        heard: tokio::sync::Notify::new(),
        status: AtomicU16::new(200),
        let_by: Semaphore::new(100),
    });
    let settings = Settings::new(json!({}), std::collections::HashMap::new());
    let applied = build_context(
        "t",
        &policy_for(&settings, &ListenerKind::Main),
        std::slice::from_ref(&own),
        &[],
        Some(true),
    )
    .unwrap();
    let listener = TlsListener::new("t", "t", 0, applied);
    let tcp = listener.bind("127.0.0.1:0").await.unwrap();
    let port = tcp.local_addr().unwrap().port();
    let answering = peer.clone();
    let service = axum::Router::new().fallback(move |asked: Request| {
        let peer = answering.clone();
        async move {
            let (status, text) = ranges(peer, asked).await;
            (axum::http::StatusCode::from_u16(status).unwrap(), text)
        }
    });
    let mut tasks = tokio::task::JoinSet::new();
    tasks.spawn(async move {
        listener.serve(tcp, service).await;
    });
    let mut operator = product(&place.0);
    for (key, value) in more.as_object().unwrap() {
        operator[key] = value.clone();
    }
    operator["risk"] = json!({
        "breachApiUrl": format!("https://127.0.0.1:{port}/range/"),
    });
    operator["federation"] = json!({ "outboundCaFile": ca });
    operator["security"] = json!({ "outboundAllowedHosts": "127.0.0.1",
                                   "fileRoots": place.0 });
    operator["adminApi"] = json!({ "clientSecret": SECRET });
    // The one peer it asks is the test's own (`risk.breachApiUrl`).
    let mut env = crate::test_environment::dials_nobody();
    env.remove("STS_RISK_BREACH_CHECK");
    let stack = started_in(operator, env).await;
    let router = stack.router();
    let basic = base64::engine::general_purpose::STANDARD
        .encode(format!("sts-api-client:{SECRET}"));
    let form = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "client_credentials")
        .append_pair("scope", "admin:read admin:write admin:security")
        .append_pair("resource", &format!("{BASE}/admin-api"))
        .finish();
    let (status, answer, _) = sent(
        &router,
        "POST",
        "/oauth2/token",
        &[
            ("authorization", &format!("Basic {basic}")),
            ("content-type", "application/x-www-form-urlencoded"),
        ],
        form,
    )
    .await;
    assert_eq!(status, 200, "{answer}");
    let token = answer["access_token"].as_str().unwrap().to_string();
    World {
        stack,
        router,
        peer,
        token,
        _tasks: tasks,
        _place: place,
    }
}

#[tracing::instrument(level = "debug", skip_all)]
pub(crate) async fn sent(
    router: &axum::Router,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: String,
) -> (u16, Json, axum::http::HeaderMap) {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header("host", "sts.example.org")
        .header("content-length", body.len());
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let request = request.body(Body::from(body)).unwrap();
    let answer = router.clone().oneshot(request).await.unwrap();
    let (parts, body) = answer.into_parts();
    let body = axum::body::to_bytes(body, usize::MAX).await.unwrap();
    let answer = serde_json::from_slice(&body)
        .unwrap_or_else(|_| json!({ "text": String::from_utf8_lossy(&body) }));
    (parts.status.as_u16(), answer, parts.headers)
}

fn named(name: &str) -> Json {
    json!({ "cn": name, "sn": name, "givenName": name,
            "mail": format!("{}@example.org", name.to_lowercase()) })
}

impl World {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn act(&self, path: &str, body: Json) -> (u16, Json) {
        act(&self.router, &self.token, path, body).await
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn create(
        &self,
        name: &str,
        password: &str,
    ) -> (u16, Json) {
        let body = json!({ "username": name, "invent": false,
            "credential": "password", "password": password,
            "attributes": { "cn": name, "sn": name, "givenName": name,
                            "mail": format!("{name}@example.org") } });
        self.act("users/create", body).await
    }

    async fn sees(&self, path: &str) -> (u16, Json) {
        let bearer = format!("Bearer {}", self.token);
        let path = format!("/admin-api/{path}");
        let headers = [("authorization", bearer.as_str())];
        let said = sent(&self.router, "GET", &path, &headers, String::new());
        let (status, answer, _) = said.await;
        (status, answer)
    }

    /// `password`, typed twice with the link of somebody called emil.
    fn takes(
        &self,
        path: &'static str,
        link: &str,
        password: &str,
    ) -> impl Future<Output = (u16, Json)> + Send + 'static {
        let (_, token) = link.split_once("#token=").unwrap();
        let body = json!({ "user": "emil", "token": token,
                           "password": password, "confirm": password });
        let router = self.router.clone();
        async move {
            let json = [("content-type", "application/json")];
            let said = sent(&router, "POST", path, &json, body.to_string());
            let (status, answer, _) = said.await;
            (status, answer)
        }
    }

    /// The password is set with the link once the service has answered, and
    /// another request with that link is not refused for it meanwhile.
    async fn waits_for_the_service(
        &self,
        path: &'static str,
        link: &str,
        password: &str,
    ) {
        let all = self.peer.let_by.acquire_many(100).await.unwrap();
        let heard = self.peer.heard.notified();
        tokio::pin!(heard);
        heard.as_mut().enable();
        let slow = tokio::spawn(self.takes(path, link, password));
        let heard = tokio::time::timeout(Duration::from_secs(20), heard).await;
        heard.expect("the service is asked");
        // One this service lists itself, so nobody else is asked.
        let (status, no) = self.takes(path, link, "Unbelievable").await;
        assert_eq!(status, 400, "{path}: {no}");
        let no = no.to_string();
        assert!(no.contains("appeared in a data breach"), "{path}: {no}");
        assert!(!slow.is_finished());
        drop(all);
        let (status, yes) = slow.await.unwrap();
        assert_eq!(status, 200, "{path}: {yes}");
    }

    async fn set(&self, key: &str, value: Json) {
        let body = json!({ "key": key, "value": value });
        let (status, answer) = self.act("config/set", body).await;
        assert_eq!(status, 200, "{key}: {answer}");
    }
}

async fn act(
    router: &axum::Router,
    token: &str,
    path: &str,
    body: Json,
) -> (u16, Json) {
    let (status, answer, _) = sent(
        router,
        "POST",
        &format!("/admin-api/{path}"),
        &[
            ("authorization", &format!("Bearer {token}")),
            ("content-type", "application/json"),
        ],
        body.to_string(),
    )
    .await;
    (status, answer)
}

/// What a browser keeps between the requests of one sign-in, in the realm
/// whose prefix `at` is.
pub(crate) struct Browser<'a> {
    router: &'a axum::Router,
    at: &'a str,
    jar: BTreeMap<String, String>,
    csrf: String,
    /// The identifier the next request redeems.
    once: Option<String>,
    step: String,
}

impl<'a> Browser<'a> {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn new(router: &'a axum::Router, at: &'a str) -> Browser<'a> {
        Browser {
            router,
            at,
            jar: BTreeMap::new(),
            csrf: String::new(),
            once: None,
            step: String::new(),
        }
    }

    async fn asks(
        &mut self,
        method: &str,
        path: &str,
        step: &str,
        body: Json,
    ) -> (u16, Json, axum::http::HeaderMap) {
        let path = format!("{}{path}", self.at);
        let cookies: Vec<String> =
            self.jar.iter().map(|(k, v)| format!("{k}={v}")).collect();
        let (cookies, csrf) = (cookies.join("; "), self.csrf.clone());
        let mut headers = vec![("cookie", cookies.as_str())];
        let once = self.once.take();
        if let Some(once) = &once {
            headers.push(("iya-transaction-id", once));
        }
        if !step.is_empty() {
            headers.push(("x-step-id", step));
        }
        let body = if method == "POST" {
            headers.push(("origin", BASE));
            headers.push(("x-csrf-token", &csrf));
            headers.push(("content-type", "application/json"));
            body.to_string()
        } else {
            String::new()
        };
        let (status, answer, got) =
            sent(self.router, method, &path, &headers, body).await;
        for line in got.get_all("set-cookie") {
            let pair = line.to_str().unwrap().split(';').next().unwrap();
            let (name, value) = pair.split_once('=').unwrap();
            self.jar.insert(name.into(), value.into());
        }
        if let Some(csrf) = answer["csrf"].as_str() {
            self.csrf = csrf.to_string();
        }
        (status, answer, got)
    }

    /// The password step of a sign-in begun as the portal begins one, or
    /// what the service said instead of beginning it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn signs_in(
        &mut self,
        name: &str,
        password: &str,
    ) -> (u16, Json) {
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("response_type", "code")
            .append_pair("client_id", "sts-user-portal")
            .append_pair(
                "redirect_uri",
                &format!("{BASE}{}/portal/callback", self.at),
            )
            .append_pair("scope", "openid account:manage")
            .append_pair("state", "s1")
            .append_pair("nonce", "n1")
            .append_pair(
                "code_challenge",
                "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
            )
            .append_pair("code_challenge_method", "S256")
            .append_pair("resource", &format!("{BASE}{}/account-api", self.at))
            .finish();
        let path = format!("/oauth2/authorize?{query}");
        let (status, answer, headers) =
            self.asks("GET", &path, "", json!({})).await;
        let at = headers.get("location").map(|v| v.to_str().unwrap());
        let Some(id) = at.and_then(|at| at.split("authn=").nth(1)) else {
            return (status, answer);
        };
        let id = id.split('&').next().unwrap().to_string();
        self.step.clone_from(&id);
        self.asks("GET", "/authn/login", "", json!({})).await;
        let step = "/authn-api/pending/-";
        self.asks("GET", step, &id, json!({})).await;
        let body = json!({ "username": name, "password": password });
        let path = format!("{step}/password");
        self.asks_for_one("signInWithPassword").await;
        let (status, answer, _) = self.asks("POST", &path, &id, body).await;
        (status, answer)
    }

    /// What the browser holds that nobody else may: its cookies, its CSRF
    /// token and the last step's handle.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn held(&self) -> Vec<(&'static str, String)> {
        let cookies = self.jar.values().map(|v| ("cookie", v.clone()));
        let mut out: Vec<_> = cookies.collect();
        out.push(("csrf token", self.csrf.clone()));
        out.push(("handle", self.step.clone()));
        out
    }

    // The identifier of one act, as the page asks for one before it. A
    // service that gives none here asks for none either.
    async fn asks_for_one(&mut self, operation: &str) {
        let body = json!({ "operation": operation, "type": "api" });
        let path = "/authn-api/transactions";
        let (_, made, _) = self.asks("POST", path, "", body).await;
        self.once = made["transactionId"].as_str().map(str::to_string);
    }
}

/// A password only the service knows is refused wherever one is set, and
/// five characters of its hash are all the service is told.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_password_only_the_service_knows_is_refused_where_it_is_set() {
    const KNOWN: &str = "Only-The-Service-Knows-9!";
    let w = world("breach-set").await;
    w.peer.knows(KNOWN, 42);
    // The person is made and the password is not set, as Node answers.
    let (status, no) = w.create("wes", KNOWN).await;
    assert_eq!(status, 200, "{no}");
    let why = no["credentialError"].as_str().unwrap_or("");
    assert!(why.contains("appeared in a data breach"), "{no}");
    let digest = pwned_password_digest(KNOWN);
    assert_eq!(w.peer.asked(), [format!("/range/{}", &digest[..5])]);
    // The list in the service is asked before anybody else is.
    let (status, no) = w.create("joe", "Unbelievable").await;
    assert_eq!(status, 200, "{no}");
    let why = no["credentialError"].as_str().unwrap_or("");
    assert!(why.contains("appeared in a data breach"), "{no}");
    assert_eq!(w.peer.asked().len(), 1);

    // One the service lists with a count of zero, a decoy, is not breached.
    const DECOY: &str = "A-Decoy-Of-The-Padding-9!";
    w.peer.knows(DECOY, 0);
    let (status, made) = w.create("dora", DECOY).await;
    assert_eq!(status, 200, "{made}");
    assert!(made["credentialError"].is_null(), "{made}");
    // A program has no session, and so no identifier to act with.
    w.set("transactions.enforce", json!("warn")).await;
    let set = |password: &str| json!({ "user": "dora", "password": password });
    let path = "users/set-password";
    let (status, no) = w.act(path, set(KNOWN)).await;
    assert_eq!(status, 400, "{no}");
    assert!(no.to_string().contains("appeared in a data breach"), "{no}");
    // Both prefixes were asked once and are kept.
    assert_eq!(w.peer.asked().len(), 2);

    // A person's own door, with no token of an administrator's.
    let (status, made) = w
        .act(
            "users/create",
            json!({ "username": "emil", "invent": false,
                    "credential": "activation",
                    "attributes": named("Emil") }),
        )
        .await;
    assert_eq!(status, 200, "{made}");
    let link = made["activationUrl"].as_str().unwrap();
    let token = link.split_once("#token=").unwrap().1.to_string();
    let takes = |password: &str| {
        let body = json!({ "user": "emil", "token": token,
                           "password": password, "confirm": password });
        let router = w.router.clone();
        async move {
            let json = [("content-type", "application/json")];
            let path = "/account-api/activation";
            sent(&router, "POST", path, &json, body.to_string()).await
        }
    };
    let (status, no, _) = takes(KNOWN).await;
    assert_eq!(status, 400, "{no}");
    assert!(no.to_string().contains("appeared in a data breach"), "{no}");
    let (status, yes, _) = takes("Correct-Horse-Battery-7!").await;
    assert_eq!(status, 200, "{yes}");
    // The one a keytab is made from is typed too. It is made for somebody who
    // chose their own password.
    let reset = json!({ "username": "emil", "password": KNOWN });
    let path = "kerberos/principals/reset-person-keytab";
    let (status, no) = w.act(path, reset).await;
    assert_eq!(status, 400, "{no}");
    assert!(no.to_string().contains("appeared in a data breach"), "{no}");

    // Each screened, and how it was answered, is counted.
    let (status, seen) = w.sees("risk/metrics").await;
    assert_eq!(status, 200, "{seen}");
    let mut counted = seen["process"]["breachedPasswords"].clone();
    counted.as_object_mut().unwrap().remove("since").unwrap();
    let asked = w.peer.asked().len();
    assert_eq!(asked, 3);
    assert_eq!(
        counted,
        json!({ "enabled": true, "screened": 7, "breached": 5,
                "unanswered": 0, "fromCache": 3 })
    );
    w.stack.stop().await;
}

/// With the service away a password is set, unless the operator says that
/// what cannot be checked is refused; and one that is on its way for a while
/// keeps nobody else waiting.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_service_that_does_not_answer_decides_what_the_operator_said() {
    let w = world("breach-away").await;
    w.peer.status.store(503, Ordering::SeqCst);
    let (status, made) = w.create("dora", "Nobody-Answered-12!").await;
    assert_eq!(status, 200, "{made}");
    assert!(made["credentialError"].is_null(), "{made}");
    w.set("risk.breachCheckFailClosed", json!(true)).await;
    let (status, no) = w.create("wes", "Nobody-Answered-13!").await;
    assert_eq!(status, 200, "{no}");
    let why = no["credentialError"].as_str().unwrap_or("");
    assert!(why.contains("just now"), "{no}");
    // One this service makes itself is nobody's to have stolen.
    let body = json!({ "username": "eve", "invent": false,
        "credential": "generate",
        "attributes": named("Eve") });
    let (status, made) = w.act("users/create", body).await;
    assert_eq!(status, 200, "{made}");

    // Answers again, and slowly: the next request is not in its queue.
    w.peer.status.store(200, Ordering::SeqCst);
    w.set("risk.breachTimeoutMs", json!(30_000)).await;
    let all = w.peer.let_by.acquire_many(100).await.unwrap();
    let heard = w.peer.heard.notified();
    tokio::pin!(heard);
    heard.as_mut().enable();
    let (router, token) = (w.router.clone(), w.token.clone());
    let slow = tokio::spawn(async move {
        let body = json!({ "username": "emil", "invent": false,
            "credential": "password", "password": "Slowly-Answered-14!",
            "attributes": named("Emil") });
        act(&router, &token, "users/create", body).await
    });
    let heard = tokio::time::timeout(Duration::from_secs(20), heard).await;
    heard.expect("the service is asked");
    let body = json!({ "username": "rae", "invent": false,
        "credential": "generate",
        "attributes": named("Rae") });
    let other = w.act("users/create", body);
    let other = tokio::time::timeout(Duration::from_secs(20), other).await;
    let (status, made) = other.unwrap();
    assert_eq!(status, 200, "{made}");
    assert!(!slow.is_finished());
    drop(all);
    let (status, made) = slow.await.unwrap();
    assert_eq!(status, 200, "{made}");
    assert!(made["credentialError"].is_null(), "{made}");
    // Neither was lost to the other's copy of the directory.
    for name in ["emil", "rae"] {
        let (status, no) = w.create(name, "Correct-Horse-Battery-8!").await;
        assert_eq!(status, 400, "{name}: {no}");
    }
    w.stack.stop().await;
}

/// A password chosen with a link is asked about before the link is claimed:
/// while the service takes its time, the link is as free as it was.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_link_is_nobodys_while_the_service_is_asked() {
    const KNOWN: &str = "Only-The-Service-Knows-9!";
    let w = world("breach-link").await;
    w.set("transactions.enforce", json!("warn")).await;
    w.set("risk.breachTimeoutMs", json!(30_000)).await;
    w.peer.knows(KNOWN, 42);
    let body = json!({ "username": "emil", "invent": false,
        "credential": "activation", "attributes": named("Emil") });
    let (status, made) = w.act("users/create", body).await;
    assert_eq!(status, 200, "{made}");
    let link = made["activationUrl"].as_str().unwrap().to_string();
    let path = "/account-api/activation";
    w.waits_for_the_service(path, &link, "Slowly-Answered-14!")
        .await;

    let asked = json!({ "username": "emil" });
    let (status, made) = w.act("users/issue-password-reset", asked).await;
    assert_eq!(status, 200, "{made}");
    let link = made["resetUrl"].as_str().unwrap().to_string();
    let path = "/account-api/reset-password";
    let (status, no) = w.takes(path, &link, KNOWN).await;
    assert_eq!(status, 400, "{no}");
    assert!(no.to_string().contains("appeared in a data breach"), "{no}");
    w.waits_for_the_service(path, &link, "Slowly-Answered-15!")
        .await;
    w.stack.stop().await;
}

/// A password that verifies and is a breached one is changed before the
/// sign-in goes on, and for another that is not one either.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_breached_password_is_changed_at_the_sign_in() {
    const OLD: &str = "Stolen-Since-It-Was-Set-9!";
    const ALSO: &str = "Stolen-As-Well-10!";
    let w = world("breach-sign-in").await;
    w.peer.knows(OLD, 7);
    w.peer.knows(ALSO, 7);
    w.set("risk.breachCheck", json!("off")).await;
    for name in ["dora", "emil"] {
        let (status, made) = w.create(name, OLD).await;
        assert_eq!(status, 200, "{made}");
        assert!(made["credentialError"].is_null(), "{made}");
    }
    assert!(w.peer.asked().is_empty());
    w.set("risk.breachCheck", json!("on")).await;
    let who = |browser: &Json| browser["next"].clone();

    let mut browser = Browser::new(&w.router, "");
    let (status, asked) = browser.signs_in("dora", OLD).await;
    assert_eq!(status, 200, "{asked}");
    assert_eq!(who(&asked), json!("password-change"), "{asked}");
    let id = asked["id"].as_str().unwrap().to_string();
    let step = "/authn-api/password-change/-";
    let (_, view, _) = browser.asks("GET", step, &id, json!({})).await;
    let said = &view["view"]["noticeRefusal"]["messages"][0]["key"];
    assert_eq!(said, "refusals.password.breachedAtSignIn", "{view}");
    let choose = |password: &str| json!({ "new_password": password, "confirm_password": password });
    browser.asks_for_one("changePassword").await;
    let (status, no, _) = browser.asks("POST", step, &id, choose(ALSO)).await;
    assert_eq!(status, 400, "{no}");
    assert!(no.to_string().contains("appeared in a data breach"), "{no}");
    browser.asks_for_one("changePassword").await;
    let (status, yes, _) = browser
        .asks("POST", step, &id, choose("Correct-Horse-Battery-9!"))
        .await;
    assert_eq!(status, 200, "{yes}");
    assert_ne!(who(&yes), json!("password-change"), "{yes}");

    // Off, a password that verifies is not asked about at the sign-in.
    w.set("risk.breachCheckAtSignIn", json!(false)).await;
    let before = w.peer.asked().len();
    let mut browser = Browser::new(&w.router, "");
    let (status, on) = browser.signs_in("emil", OLD).await;
    assert_eq!(status, 200, "{on}");
    // It is changed all the same, being one an administrator chose; nothing
    // is said of a breach.
    assert_eq!(who(&on), json!("password-change"), "{on}");
    let id = on["id"].as_str().unwrap().to_string();
    let (_, view, _) = browser.asks("GET", step, &id, json!({})).await;
    assert_eq!(view["view"]["username"], "emil", "{view}");
    assert_eq!(view["view"]["notice"], "", "{view}");
    assert_eq!(w.peer.asked().len(), before);
    w.stack.stop().await;
}
