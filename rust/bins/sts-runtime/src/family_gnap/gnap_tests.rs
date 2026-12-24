// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

#![allow(clippy::unwrap_used)] // tests

//! The running family, asked over HTTP by a client written here.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::Request as HttpRequest;
use axum::middleware::Next;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::{json, Map, Value as Json};
use sts_core::settings::Settings;
use sts_core::unit::{Committer, Later, Refusal, Work};
use sts_crypto::b64;
use sts_crypto::jws::{generate_key, sign_input};
use sts_crypto::jws_alg::Hash;
use sts_crypto::keys::JwsKey;
use sts_guards::databases::Database;
use sts_store::unit_commit::{Commits, UnitCommits};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::stack::Stack;

mod own_grants_tests;
mod owner_answers_tests;
mod transaction_tests;

/// The header the test's connection says its certificate in: what the TLS
/// listener would have told of a handshake.
const SHOWN: &str = "x-shown-certificate";
/// The stores a value a client was given could be left in.
const HELD: [&str; 9] = [
    "gnap.grants",
    "gnap.continuations",
    "gnap.interactions",
    "gnap.userCodes",
    "gnap.tokens",
    "gnap.tokenValues",
    "gnap.manageValues",
    "gnap.manageHandles",
    "gnap.instances",
];
const FINISH: &str = "https://client.gnap.test/callback";

struct Answer {
    status: u16,
    headers: Vec<(String, String)>,
    text: String,
}

impl Answer {
    fn json(&self) -> Json {
        serde_json::from_str(&self.text)
            .unwrap_or_else(|e| panic!("{e}: {} {}", self.status, self.text))
    }
    fn header(&self, name: &str) -> &str {
        let found = self.headers.iter().find(|(n, _)| n == name);
        found.map_or("", |(_, value)| value)
    }
    /// GNAP's own name of a refusal (RFC 9635 section 3.6), or ''.
    fn error(&self) -> String {
        let said: Json = serde_json::from_str(&self.text).unwrap_or_default();
        said["error"]["code"].as_str().unwrap_or("").to_string()
    }
    fn ok(self) -> Json {
        assert_eq!(self.status, 200, "{}", self.text);
        self.json()
    }
    fn is_refused(&self, status: u16, error: &str, what: &str) {
        let got = (self.status, self.error());
        assert_eq!(got, (status, error.into()), "{what}: {}", self.text);
    }
}

struct Service {
    stack: Stack,
    base: String,
    serving: tokio::task::JoinHandle<()>,
}

fn plain(atomic: bool) -> Json {
    json!({
        "persistence": { "mode": "memory", "atomicUnits": atomic },
        "adminApi": { "authRequired": false },
        "gnap": { "continueWaitS": 0, "pushAllowHttp": true },
        "federation": { "outboundAllowHttp": true },
        "risk": { "assessSignIns": false },
    })
}

/// `plain()` with one more setting.
fn with(atomic: bool, group: &str, name: &str, value: Json) -> Json {
    let mut out = plain(atomic);
    out[group][name] = value;
    out
}

// A connection's facts from the certificate the test's client shows.
async fn shown(
    mut request: HttpRequest,
    next: Next,
) -> axum::response::Response {
    if let Some(der) = request.headers_mut().remove(SHOWN) {
        let der = b64::decode_loose(der.to_str().unwrap()).unwrap();
        request.extensions_mut().insert(sts_tls::ConnectionFacts {
            tls: Some(sts_tls::TlsFacts {
                peer_chain: vec![der],
                authorized: false,
                ..sts_tls::TlsFacts::default()
            }),
            ..sts_tls::ConnectionFacts::default()
        });
    }
    next.run(request).await
}

impl Service {
    /// A stack answering on a port of its own, with a second realm, `acme`.
    async fn start(operator: Json) -> Service {
        let settings = Arc::new(Settings::new(
            operator,
            crate::test_environment::dials_nobody(),
        ));
        let stack = Stack::build(settings).unwrap();
        stack.start().await.unwrap();
        // Another node may have made it.
        if !stack.registry.list().iter().any(|realm| realm.id == "acme") {
            stack
                .lifecycle
                .create("acme", "", "", "", &Map::new(), false)
                .unwrap();
        }
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let router = stack.router().layer(axum::middleware::from_fn(shown));
        let serving = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        Service {
            stack,
            base,
            serving,
        }
    }

    async fn stop(self) {
        self.serving.abort();
        self.stack.stop().await;
    }

    async fn send(&self, ask: &Ask) -> Answer {
        let at = self.base.strip_prefix("http://").unwrap();
        let mut tcp = TcpStream::connect(at).await.unwrap();
        let url = url::Url::parse(&ask.url).unwrap();
        let mut head = format!(
            "{} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\
             Content-Length: {}\r\n",
            ask.method,
            &url[url::Position::BeforePath..],
            &url[url::Position::BeforeHost..url::Position::AfterPort],
            ask.body.len()
        );
        for (name, value) in &ask.headers {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
        head.push_str("\r\n");
        let mut bytes = head.into_bytes();
        bytes.extend_from_slice(&ask.body);
        tcp.write_all(&bytes).await.unwrap();
        let mut out = Vec::new();
        tcp.read_to_end(&mut out).await.unwrap();
        let out = String::from_utf8(out).unwrap();
        let (head, text) = out.split_once("\r\n\r\n").unwrap();
        Answer {
            status: head.split(' ').nth(1).unwrap().parse().unwrap(),
            headers: head
                .lines()
                .skip(1)
                .filter_map(|line| line.split_once(": "))
                .map(|(n, v)| (n.to_lowercase(), v.to_string()))
                .collect(),
            text: if head.to_lowercase().contains("chunked") {
                unchunked(text)
            } else {
                text.to_string()
            },
        }
    }

    async fn manage(&self, realm: &str, path: &str, body: Json) -> Json {
        let url = format!("{}{realm}/admin-api/{path}", self.base);
        let done = self.send(&Ask::json("POST", &url, &body)).await;
        assert!(done.status < 300, "{path}: {} {}", done.status, done.text);
        done.json()
    }

    /// An application of a realm, `client`'s key on it.
    async fn entry(
        &self,
        realm: &str,
        id: &str,
        kind: &str,
        client: &Client,
        more: Json,
    ) {
        let mut fields = more;
        fields["gnapKey"] = json!(client.key_object().to_string());
        let body = json!({ "identifier": id, "name": id, "kind": kind,
                           "protocols": ["gnap"], "fields": fields });
        self.manage(realm, "applications/create", body).await;
    }

    /// A client trusted to be answered with no interaction, and the
    /// resource server that declares the type it asks for.
    async fn trusting(&self, realm: &str, client: &Client) {
        let skips = json!({ "gnapSkipInteraction": "TRUE",
                            "gnapFinishUri": [FINISH] });
        let id = format!("trusted-{}", client.kid);
        self.entry(realm, &id, "gnap-client", client, skips).await;
    }

    /// The realm's resource server.
    async fn guarded(&self, realm: &str) -> Client {
        let rs = Client::new("httpsig");
        let at = json!({ "gnapResourceServerUri": "https://rs.gnap.test/api" });
        let id = format!("rs-{}", rs.kid);
        self.entry(realm, &id, "gnap-resource-server", &rs, at)
            .await;
        let kind = json!({ "application": id, "type": "photo",
                           "actions": ["read", "write"] });
        self.manage(realm, "applications/set-access-type", kind)
            .await;
        rs
    }

    fn grant(&self, realm: &str) -> String {
        format!("{}{realm}/gnap", self.base)
    }

    async fn direct(&self, realm: &str, client: &Client) -> Answer {
        let ask = client.ask("POST", &self.grant(realm), &wanting(client));
        self.send(&client.proved(ask, None)).await
    }

    /// Whether a resource server is told a token is active.
    async fn active(&self, realm: &str, rs: &Client, token: &str) -> bool {
        let url = format!("{}{realm}/gnap/introspect", self.base);
        let body = json!({ "access_token": token, "proof": "httpsig",
                           "resource_server": { "key": rs.key_object() } });
        let ask = rs.ask("POST", &url, &body);
        let said = self.send(&rs.proved(ask, None)).await.ok();
        said["active"].as_bool().unwrap()
    }

    async fn run_expiry(&self) {
        let jobs = self.stack.families.jobs();
        let job = jobs
            .into_iter()
            .find(|job| job.id == super::EXPIRY_JOB)
            .unwrap();
        let context = sts_cluster::schedule::RunContext {
            realm: "default".into(),
            run_id: "one".into(),
            trigger: "test".into(),
            params: Json::Null,
            still_owner: Arc::new(|| true),
            now_ms: Arc::new(sts_core::time::now_ms_f64),
        };
        job.run.unwrap()(context).await.unwrap();
    }

    /// Every row of a realm's, as it is stored.
    fn rows(&self, realm: &str) -> String {
        let mut out = String::new();
        for name in HELD {
            let held = self.stack.handles.handle_for(name).unwrap();
            for (key, row) in held.access.dump(realm) {
                out.push_str(&format!("{key} {row}\n"));
            }
        }
        out
    }
}

fn unchunked(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some((size, after)) = rest.split_once("\r\n") {
        let size = usize::from_str_radix(size.trim(), 16).unwrap();
        if size == 0 {
            break;
        }
        out.push_str(&after[..size]);
        rest = after[size..].trim_start_matches("\r\n");
    }
    out
}

#[derive(Clone)]
struct Ask {
    method: String,
    url: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Ask {
    fn get(url: &str) -> Ask {
        Ask {
            method: "GET".into(),
            url: url.into(),
            headers: Vec::new(),
            body: Vec::new(),
        }
    }
    fn json(method: &str, url: &str, body: &Json) -> Ask {
        Ask {
            method: method.into(),
            url: url.into(),
            headers: vec![("Content-Type".into(), "application/json".into())],
            body: match body {
                Json::Null => Vec::new(),
                body => body.to_string().into_bytes(),
            },
        }
    }
    fn set(&mut self, name: &str, value: &str) {
        self.headers.retain(|(n, _)| !n.eq_ignore_ascii_case(name));
        self.headers.push((name.into(), value.into()));
    }
}

/// A client instance: its key and how it proves it.
struct Client {
    key: JwsKey,
    jwk: Json,
    kid: String,
    proof: &'static str,
    certificate: Option<Vec<u8>>,
}

fn now() -> i64 {
    sts_core::time::now_ms_f64() as i64 / 1000
}

fn sha256(bytes: &[u8]) -> Vec<u8> {
    Hash::Sha256.digest(bytes)
}

fn drawn() -> String {
    sts_crypto::random::random_uuid().unwrap()
}

fn certificate() -> Vec<u8> {
    let own = sts_pki::listener::bootstrap(
        &sts_pki::listener::ListenerIdentity {
            hostnames: vec!["client.example".into()],
            ips: vec![],
            organisation: "a test".into(),
            rsa_bits: 2048,
            self_signed_years: 1,
        },
        "rsa",
    )
    .unwrap();
    sts_pki::x509::keys::pem_to_der(&own.cert_pem).unwrap()
}

impl Client {
    fn new(proof: &'static str) -> Client {
        let key = generate_key("ES256").unwrap();
        let mut jwk = key.public_jwk().unwrap().unwrap();
        let kid = format!("k-{}", &drawn()[..8]);
        jwk["kid"] = json!(kid);
        jwk["alg"] = json!("ES256");
        Client {
            key,
            jwk,
            kid,
            proof,
            certificate: (proof == "mtls").then(certificate),
        }
    }

    fn key_object(&self) -> Json {
        match &self.certificate {
            Some(der) => json!({ "proof": "mtls",
                                 "cert": STANDARD.encode(der) }),
            None => json!({ "proof": self.proof, "jwk": self.jwk }),
        }
    }

    fn ask(&self, method: &str, url: &str, body: &Json) -> Ask {
        Ask::json(method, url, body)
    }

    fn sign(&self, input: &[u8]) -> Vec<u8> {
        sign_input("ES256", &self.key, input).unwrap()
    }

    fn compact(
        &self,
        typ: &str,
        ask: &Ask,
        token: Option<&str>,
        of: &[u8],
    ) -> String {
        let mut header = json!({
            "alg": "ES256", "kid": self.kid, "typ": typ, "htm": ask.method,
            "uri": ask.url, "created": now(),
        });
        if let Some(token) = token {
            header["ath"] = json!(b64::encode(&sha256(token.as_bytes())));
        }
        let header = b64::encode(header.to_string().as_bytes());
        let input = format!("{header}.{}", b64::encode(of));
        let signature = b64::encode(&self.sign(input.as_bytes()));
        format!("{input}.{signature}")
    }

    fn proved(&self, ask: Ask, token: Option<&str>) -> Ask {
        self.proved_at(ask, token, now())
    }

    /// The request with the proof this client makes, and the token it is
    /// presented with.
    fn proved_at(&self, mut ask: Ask, token: Option<&str>, at: i64) -> Ask {
        if let Some(token) = token {
            ask.set("Authorization", &format!("GNAP {token}"));
        }
        let of = match ask.body.is_empty() {
            true => Vec::new(),
            false => sha256(&ask.body),
        };
        match self.proof {
            "mtls" => {
                let der = self.certificate.as_ref().unwrap();
                ask.set(SHOWN, &b64::encode(der));
            }
            "jwsd" => {
                let made = self.compact("gnap-binding-jwsd", &ask, token, &of);
                ask.set("Detached-JWS", &made);
            }
            "jws" if ask.body.is_empty() => {
                let made = self.compact("gnap-binding-jws", &ask, token, &of);
                ask.set("Detached-JWS", &made);
            }
            "jws" => {
                let body = ask.body.clone();
                let made = self.compact("gnap-binding-jws", &ask, token, &body);
                ask.body = made.into_bytes();
                ask.set("Content-Type", "application/jose");
            }
            _ => self.httpsig(&mut ask, at),
        }
        ask
    }

    fn httpsig(&self, ask: &mut Ask, at: i64) {
        let mut lines = vec![
            ("\"@method\"", ask.method.clone()),
            ("\"@target-uri\"", ask.url.clone()),
        ];
        if !ask.body.is_empty() {
            let digest = STANDARD.encode(sha256(&ask.body));
            let digest = format!("sha-256=:{digest}:");
            ask.set("Content-Digest", &digest);
            lines.push(("\"content-digest\"", digest));
        }
        let token = ask.headers.iter().find(|(n, _)| n == "Authorization");
        if let Some((_, value)) = token {
            lines.push(("\"authorization\"", value.clone()));
        }
        let names: Vec<&str> = lines.iter().map(|(name, _)| *name).collect();
        let params = format!(
            "({});created={at};nonce=\"{}\";keyid=\"{}\";tag=\"gnap\"",
            names.join(" "),
            drawn(),
            self.kid
        );
        let mut base = String::new();
        for (name, value) in &lines {
            base.push_str(&format!("{name}: {value}\n"));
        }
        base.push_str(&format!("\"@signature-params\": {params}"));
        let made = STANDARD.encode(self.sign(base.as_bytes()));
        ask.set("Signature-Input", &format!("sig1={params}"));
        ask.set("Signature", &format!("sig1=:{made}:"));
    }
}

/// A request for one token to read photos.
fn wanting(client: &Client) -> Json {
    json!({ "access_token": { "access": [
                { "type": "photo", "actions": ["read"] }] },
            "client": { "key": client.key_object() } })
}

/// The same, with an owner to be asked.
fn asking(client: &Client, start: &[&str], finish: Option<Json>) -> Json {
    let mut body = wanting(client);
    body["interact"] = json!({ "start": start });
    if let Some(finish) = finish {
        body["interact"]["finish"] = finish;
    }
    body
}

fn token_of(granted: &Json) -> String {
    let value = granted["access_token"]["value"].as_str();
    value.unwrap_or_else(|| panic!("{granted}")).to_string()
}

fn continuing(granted: &Json) -> (String, String) {
    let on = &granted["continue"];
    let token = on["access_token"]["value"].as_str();
    (
        on["uri"]
            .as_str()
            .unwrap_or_else(|| panic!("{granted}"))
            .into(),
        token.unwrap().into(),
    )
}

/// A browser: its cookies.
#[derive(Default)]
struct Browser(Mutex<BTreeMap<String, String>>);

impl Browser {
    fn cookie(&self) -> String {
        let jar = self.0.lock().unwrap();
        let all: Vec<String> =
            jar.iter().map(|(n, v)| format!("{n}={v}")).collect();
        all.join("; ")
    }

    async fn go(&self, on: &Service, mut ask: Ask) -> Answer {
        let cookie = self.cookie();
        if !cookie.is_empty() {
            ask.set("Cookie", &cookie);
        }
        let got = on.send(&ask).await;
        let mut jar = self.0.lock().unwrap();
        for (name, value) in &got.headers {
            if name == "set-cookie" {
                let pair = value.split(';').next().unwrap();
                let (name, value) = pair.split_once('=').unwrap();
                jar.insert(name.into(), value.into());
            }
        }
        got
    }

    async fn get(&self, on: &Service, url: &str) -> Answer {
        let url = match url.starts_with('/') {
            true => format!("{}{url}", on.base),
            false => url.to_string(),
        };
        self.go(on, Ask::get(&url)).await
    }

    /// An act of a page: this service's origin, and the view's token.
    fn act(&self, on: &Service, path: &str, csrf: &str, body: &Json) -> Ask {
        let url = format!("{}{path}", on.base);
        let mut ask = Ask::json("POST", &url, body);
        ask.set("Origin", &on.base);
        ask.set("X-CSRF-Token", csrf);
        ask.set("Cookie", &self.cookie());
        ask
    }

    /// From where a page sends the browser to the approval page, signed in
    /// on the way.
    async fn approval(&self, on: &Service, realm: &str, start: &str) -> String {
        let begun = self.get(on, start).await;
        assert_eq!(begun.status, 303, "{}", begun.text);
        let page = begun.header("location").to_string();
        assert!(page.contains("/gnap/approve/"), "{page}");
        self.sign_in(on, realm, &page).await;
        page
    }

    async fn sign_in(&self, on: &Service, realm: &str, page: &str) {
        self.sign_in_as(on, realm, page, "olive").await;
    }

    async fn sign_in_as(
        &self,
        on: &Service,
        realm: &str,
        page: &str,
        who: &str,
    ) {
        let asked = self.get(on, page).await;
        assert!([302, 303].contains(&asked.status), "{}", asked.text);
        let login = asked.header("location").to_string();
        let id = login.split("authn=").nth(1);
        let id = id.unwrap_or_else(|| panic!("no sign-in: {login}"));
        let id = id.split(['&', '#']).next().unwrap().to_string();
        assert_eq!(self.get(on, &login).await.status, 200, "{login}");
        let pending = format!("{realm}/authn-api/pending/{id}");
        let view = self.get(on, &pending).await.ok();
        let csrf = view["csrf"].as_str().unwrap();
        let ask = json!({ "operation": "signInWithPassword", "type": "api" });
        let made = format!("{realm}/authn-api/transactions");
        let made = on.send(&self.act(on, &made, csrf, &ask)).await.ok();
        let mut act = self.act(
            on,
            &format!("{pending}/password"),
            csrf,
            &json!({ "username": who, "password": "a password" }),
        );
        let id = made["transactionId"].as_str().unwrap();
        act.set("Iya-Transaction-ID", id);
        let signed = self.go(on, act).await;
        assert_eq!(signed.status, 200, "{}", signed.text);
    }

    /// The owner's answer to the approval page, ready to be sent.
    async fn answering(&self, on: &Service, page: &str, how: &str) -> Ask {
        let path = page.strip_prefix(&on.base).unwrap_or(page);
        assert_eq!(self.get(on, page).await.status, 200, "{page}");
        let api = path.replace("/gnap/approve/", "/gnap-api/approve/");
        let said = self.get(on, &api).await.ok();
        let view = &said["view"];
        assert_eq!(view["kind"], "approve", "{said}");
        let mut rights = Vec::new();
        for token in view["tokens"].as_array().unwrap() {
            for right in token["rights"].as_array().unwrap() {
                rights.push(right["field"].clone());
            }
        }
        let mut body = json!({ "action": how, "right": rights });
        if how == "allow" {
            body["shown"] = view["shown"].clone();
        }
        let csrf = said["csrf"].as_str().unwrap();
        self.act(on, &api, csrf, &body)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_type_that_cannot_be_declared_is_said_as_node_says_it() {
    let on = Service::start(plain(false)).await;
    on.guarded("").await;
    let apps = on.manage(
        "",
        "applications/create",
        json!({
        "identifier": "files", "name": "files", "kind": "gnap-resource-server",
        "protocols": ["gnap"], "fields": {
            "gnapResourceServerUri": "https://files.gnap.test/" } }),
    );
    apps.await;
    let url = format!("{}/admin-api/applications/set-access-type", on.base);
    let kind = json!({ "application": "files", "type": "file",
                       "maxLifetimeS": "x" });
    let got = on.send(&Ask::json("POST", &url, &kind)).await;
    assert_eq!(got.status, 400, "{}", got.text);
    let said = "The access type was not saved: maxLifetimeS must be a whole \
                number of seconds from 1 to 31536000.";
    assert_eq!(got.json()["errors"], json!([said]));
    on.stop().await;
}

/// Where the portal of `base` sends a browser to sign in.
fn authorization(base: &str, verifier: &str) -> String {
    let challenge = b64::encode(&sha256(verifier.as_bytes()));
    let at = format!("{base}/oauth2/authorize");
    let mut at = url::Url::parse(&at).unwrap();
    at.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", "sts-user-portal")
        .append_pair("redirect_uri", &format!("{base}/portal/callback"))
        .append_pair("scope", "openid account:manage")
        .append_pair("state", "s1")
        .append_pair("nonce", "n1")
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256")
        .append_pair("resource", &format!("{base}/account-api"));
    at.into()
}

/// A service at the plain address its portal is reached at, with a realm an
/// administrator made: the portal's own applications are in it.
async fn with_portal(atomic: bool) -> Service {
    let plainly = with(atomic, "global", "https", json!(false));
    let on = Service::start(plainly).await;
    on.manage("", "realms/create", json!({ "id": "own" })).await;
    on
}

/// The rows of a realm's audit log that `of` picks.
fn told(
    on: &Service,
    realm: &str,
    of: impl Fn(&sts_audit::AuditRow) -> bool,
) -> usize {
    let id = realm.strip_prefix("/realm/").unwrap_or("default");
    let realm = on.stack.registry.get(id).unwrap();
    let audit = &on.stack.audit;
    let rows = sts_core::realm::run_sync(realm, || audit.local_events());
    rows.iter().filter(|row| of(row)).count()
}

/// The members a finish sends the browser back with.
fn finished(at: &str) -> HashMap<String, String> {
    assert!(at.starts_with(FINISH), "{at}");
    let url = url::Url::parse(at).unwrap();
    url.query_pairs().into_owned().collect()
}

/// Sends one request many times at once.
async fn many(on: &Arc<Service>, asks: Vec<Ask>) -> Vec<Answer> {
    let gate = Arc::new(tokio::sync::Barrier::new(asks.len()));
    let mut sent = Vec::new();
    for ask in asks {
        let (on, gate) = (on.clone(), gate.clone());
        sent.push(tokio::spawn(async move {
            gate.wait().await;
            on.send(&ask).await
        }));
    }
    let mut out = Vec::new();
    for one in sent {
        out.push(one.await.unwrap());
    }
    out
}

async fn over(on: Arc<Service>) {
    Arc::into_inner(on).unwrap().stop().await;
}

// ---------------------------------------------------------------------------
// The proofs.
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_is_proved_by_each_method_and_by_nothing_less() {
    for atomic in [false, true] {
        let on = Service::start(plain(atomic)).await;
        on.guarded("").await;
        for method in ["httpsig", "jwsd", "jws", "mtls"] {
            let client = Client::new(method);
            on.trusting("", &client).await;
            let url = on.grant("");
            let ask = client.ask("POST", &url, &wanting(&client));

            let good = client.proved(ask.clone(), None);
            token_of(&on.send(&good).await.ok());
            // The same bytes again. A certificate is proved by the
            // handshake, which cannot be sent twice.
            let again = on.send(&good).await;
            if method == "mtls" {
                again.ok();
            } else {
                again.is_refused(401, "invalid_client", method);
            }

            let bare = on.send(&ask).await;
            bare.is_refused(401, "invalid_client", method);

            // The key of the request, proved by somebody else.
            let mut other = Client::new(method);
            other.kid.clone_from(&client.kid);
            let theirs = on.send(&other.proved(ask.clone(), None)).await;
            theirs.is_refused(401, "invalid_client", method);
            if method == "mtls" {
                continue;
            }

            // Signed for another address, and for other content.
            let mut moved = client.proved(ask.clone(), None);
            moved.url = on.grant("/realm/acme");
            let moved = on.send(&moved).await;
            assert!(moved.status == 401, "{method}: {}", moved.text);
            let mut altered = client.proved(ask.clone(), None);
            let text = String::from_utf8(altered.body).unwrap();
            altered.body = match method {
                "jws" => {
                    let parts: Vec<&str> = text.split('.').collect();
                    let body = String::from_utf8(ask.body.clone()).unwrap();
                    let body = body.replace("read", "write");
                    let body = b64::encode(body.as_bytes());
                    format!("{}.{body}.{}", parts[0], parts[2]).into_bytes()
                }
                _ => text.replace("read", "write").into_bytes(),
            };
            let altered = on.send(&altered).await;
            assert!((400..=401).contains(&altered.status), "{method}");
            assert!(!altered.text.contains("access_token"), "{method}");
        }
        let late = Client::new("httpsig");
        on.trusting("", &late).await;
        for at in [now() - 3600, now() + 3600] {
            let ask = late.ask("POST", &on.grant(""), &wanting(&late));
            let got = on.send(&late.proved_at(ask, None, at)).await;
            got.is_refused(401, "invalid_client", "its time");
        }
        on.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_proof_is_taken_once_however_many_send_it() {
    for atomic in [false, true] {
        let on = Arc::new(Service::start(plain(atomic)).await);
        on.guarded("").await;
        for method in ["httpsig", "jwsd"] {
            let client = Client::new(method);
            on.trusting("", &client).await;
            let ask = client.ask("POST", &on.grant(""), &wanting(&client));
            let ask = client.proved(ask, None);
            let got = many(&on, vec![ask; 16]).await;
            let taken = got.iter().filter(|a| a.status == 200).count();
            assert_eq!(taken, 1, "{method}");
            assert!(got.iter().all(|a| [200, 401].contains(&a.status)));
        }
        over(on).await;
    }
}

// ---------------------------------------------------------------------------
// Realms.
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_one_realm_granted_is_nothing_in_another() {
    let on = Service::start(plain(false)).await;
    let acme = "/realm/acme";
    let (here, there) = (on.guarded("").await, on.guarded(acme).await);
    let client = Client::new("httpsig");
    on.trusting("", &client).await;
    let granted = on.direct("", &client).await.ok();
    let token = token_of(&granted);
    assert!(on.active("", &here, &token).await);
    assert!(!on.active(acme, &there, &token).await);

    // The client is trusted in one realm, and nobody in the other.
    let got = on.direct(acme, &client).await;
    assert!(!got.text.contains("\"access_token\""), "{}", got.text);

    // Continued under the other realm's address, it is no grant.
    let (uri, value) = continuing(&granted);
    let moved = uri.replace("/gnap/", "/realm/acme/gnap/");
    let ask = client.ask("POST", &moved, &Json::Null);
    let got = on.send(&client.proved(ask, Some(&value))).await;
    assert!(got.status >= 400, "{}", got.text);
    // And nothing was spent by the try.
    let ask = client.ask("DELETE", &uri, &Json::Null);
    let gone = on.send(&client.proved(ask, Some(&value))).await;
    assert_eq!(gone.status, 204, "{}", gone.text);
    assert!(!on.active("", &here, &token).await);

    for name in ["a%20b", "%ff", "%C3%A9", "a%2Fb"] {
        let ask = Ask {
            method: "OPTIONS".into(),
            ..Ask::get(&format!("{}/{name}/gnap", on.base))
        };
        let got = on.send(&ask).await.status;
        assert_eq!(got, 400, "{name}");
    }
    let said = on
        .send(&Ask::get(&format!(
            "{}{acme}/.well-known/gnap-as-rs",
            on.base
        )))
        .await
        .ok();
    assert_eq!(said["grant_request_endpoint"], on.grant(acme));
    on.stop().await;
}

// ---------------------------------------------------------------------------
// What is used once.
// ---------------------------------------------------------------------------

/// A whole redirect interaction, every one-time step of it taken by many
/// at once.
async fn each_step_happens_once(atomic: bool) {
    let on = Arc::new(Service::start(plain(atomic)).await);
    let rs = on.guarded("").await;
    let client = Client::new("httpsig");
    let finish = json!({ "gnapFinishUri": [FINISH] });
    on.entry("", "web", "gnap-client", &client, finish).await;
    let url = on.grant("");
    let body = asking(
        &client,
        &["redirect", "user_code"],
        Some(json!({ "method": "redirect", "uri": FINISH, "nonce": "n0" })),
    );
    let ask = client.ask("POST", &url, &body);
    let pending = on.send(&client.proved(ask, None)).await.ok();
    let start = pending["interact"]["redirect"].as_str().unwrap();
    let (uri, token) = continuing(&pending);

    // The link of the interaction: it starts once.
    let begun = many(&on, vec![Ask::get(start); 12]).await;
    let begun: Vec<&Answer> =
        begun.iter().filter(|a| a.status == 303).collect();
    assert_eq!(begun.len(), 1);
    let page = begun[0].header("location").to_string();

    let owner = Browser::default();
    owner.sign_in(&on, "", &page).await;
    let answer = owner.answering(&on, &page, "allow").await;
    let answered = many(&on, vec![answer; 12]).await;
    let sent: HashSet<String> = answered
        .iter()
        .filter(|a| a.status == 200)
        .filter_map(|a| a.json()["location"].as_str().map(str::to_string))
        .filter(|at| at.starts_with(FINISH))
        .collect();
    assert_eq!(sent.len(), 1, "{sent:?}");
    let back = finished(sent.iter().next().unwrap());
    let nonce = pending["interact"]["finish"].as_str().unwrap();
    let whole = ["n0", nonce, &back["interact_ref"], &url].join("\n");
    assert_eq!(back["hash"], b64::encode(&sha256(whole.as_bytes())));

    // A continuation: one of the many has the token.
    let with = json!({ "interact_ref": back["interact_ref"] });
    let asks = (0..12)
        .map(|_| {
            let ask = client.ask("POST", &uri, &with);
            client.proved(ask, Some(&token))
        })
        .collect();
    let got = many(&on, asks).await;
    let mut given: Vec<Json> = got
        .iter()
        .filter(|a| a.status == 200)
        .map(Answer::json)
        .collect();
    assert_eq!(given.len(), 1);
    let granted = given.remove(0);
    let access = token_of(&granted);
    assert!(on.active("", &rs, &access).await);

    // What is held is digests: none of what was given out can be read back.
    let held = on.rows("default");
    assert!(!held.is_empty());
    let (_, next) = continuing(&granted);
    for secret in [&access, &token, &next, &back["interact_ref"]] {
        assert!(!held.contains(secret.as_str()), "a value is stored");
    }
    over(on).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_step_of_an_interaction_is_taken_once() {
    for atomic in [false, true] {
        each_step_happens_once(atomic).await;
    }
}

async fn a_code_is_typed_once(atomic: bool) {
    let on = Arc::new(Service::start(plain(atomic)).await);
    on.guarded("").await;
    let client = Client::new("jwsd");
    on.entry("", "tv", "gnap-client", &client, json!({})).await;
    let body = asking(&client, &["user_code"], None);
    let ask = client.ask("POST", &on.grant(""), &body);
    let pending = on.send(&client.proved(ask, None)).await.ok();
    let code = pending["interact"]["user_code"].as_str().unwrap();

    let owner = Browser::default();
    let shell = format!("{}/gnap/code", on.base);
    assert_eq!(owner.get(&on, &shell).await.status, 200);
    let view = owner.get(&on, "/gnap-api/code").await.ok();
    let csrf = view["csrf"].as_str().unwrap().to_string();
    let typed = |code: &str, csrf: &str| {
        owner.act(&on, "/gnap-api/code", csrf, &json!({ "code": code }))
    };
    // A page of another origin, one with no token, and a wrong code.
    let mut elsewhere = typed(code, &csrf);
    elsewhere.set("Origin", "https://elsewhere.example");
    assert_eq!(on.send(&elsewhere).await.status, 403);
    assert_eq!(on.send(&typed(code, "")).await.status, 403);
    assert_eq!(on.send(&typed("WRONGONE", &csrf)).await.status, 400);

    let got = many(&on, vec![typed(code, &csrf); 12]).await;
    let went: Vec<String> = got
        .iter()
        .filter(|a| a.status == 200)
        .filter_map(|a| a.json()["location"].as_str().map(str::to_string))
        .collect();
    assert_eq!(went.len(), 1, "{went:?}");

    // The client asks meanwhile, and is told to go on asking.
    let (uri, token) = continuing(&pending);
    let ask = client.ask("POST", &uri, &Json::Null);
    let waiting = on.send(&client.proved(ask, Some(&token))).await.ok();
    assert!(waiting.get("access_token").is_none());
    let (uri, next) = continuing(&waiting);
    assert_ne!(token, next);

    owner.sign_in(&on, "", &went[0]).await;
    let no = owner.answering(&on, &went[0], "deny").await;
    assert_eq!(on.send(&no).await.status, 200);
    let ask = client.ask("POST", &uri, &Json::Null);
    let told = on.send(&client.proved(ask, Some(&next))).await;
    told.is_refused(403, "user_denied", "a refusal by the owner");
    over(on).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_user_code_is_typed_once_and_bound_to_its_page() {
    for atomic in [false, true] {
        a_code_is_typed_once(atomic).await;
    }
}

// ---------------------------------------------------------------------------
// The push of a finish.
// ---------------------------------------------------------------------------

async fn a_finish_is_pushed(atomic: bool) {
    let got: Arc<Mutex<Vec<Json>>> = Arc::default();
    let came = Arc::new(tokio::sync::Notify::new());
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let there = format!("http://{}/done", listener.local_addr().unwrap());
    let (into, tell) = (got.clone(), came.clone());
    let peer = axum::Router::new().route(
        "/done",
        axum::routing::post(move |body: axum::Json<Json>| async move {
            into.lock().unwrap().push(body.0);
            tell.notify_one();
            axum::http::StatusCode::NO_CONTENT
        }),
    );
    let peer = tokio::spawn(async move {
        axum::serve(listener, peer).await.unwrap();
    });
    let on = Service::start(plain(atomic)).await;
    on.guarded("").await;
    let client = Client::new("httpsig");
    let finish = json!({ "gnapFinishUri": [there] });
    on.entry("", "pushed", "gnap-client", &client, finish).await;
    let finish = json!({ "method": "push", "uri": there, "nonce": "n1" });
    let body = asking(&client, &["redirect"], Some(finish));
    let ask = client.ask("POST", &on.grant(""), &body);
    let pending = on.send(&client.proved(ask, None)).await.ok();
    let owner = Browser::default();
    let start = pending["interact"]["redirect"].as_str().unwrap();
    let page = owner.approval(&on, "", start).await;
    let yes = owner.answering(&on, &page, "allow").await;
    let done = on.send(&yes).await;
    assert_eq!(done.status, 200, "{}", done.text);
    tokio::time::timeout(Duration::from_secs(20), came.notified())
        .await
        .unwrap();
    let told = got.lock().unwrap().clone();
    assert_eq!(told.len(), 1, "{told:?}");
    let (uri, token) = continuing(&pending);
    let with = json!({ "interact_ref": told[0]["interact_ref"] });
    let ask = client.ask("POST", &uri, &with);
    token_of(&on.send(&client.proved(ask, Some(&token))).await.ok());
    on.stop().await;
    peer.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_push_finish_is_sent_once_the_answer_is_kept() {
    for atomic in [false, true] {
        a_finish_is_pushed(atomic).await;
    }
}

// ---------------------------------------------------------------------------
// Time, and what cannot be read.
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_is_over_is_no_longer_good() {
    let short = with(false, "gnap", "accessTokenLifetimeS", json!(30));
    let on = Service::start(short).await;
    let rs = on.guarded("").await;
    let client = Client::new("httpsig");
    on.trusting("", &client).await;
    let asker = Client::new("httpsig");
    on.entry("", "tv", "gnap-client", &asker, json!({})).await;
    let granted = on.direct("", &client).await.ok();
    let access = token_of(&granted);
    assert!(on.active("", &rs, &access).await);
    let mut pending = Vec::new();
    for _ in 0..2 {
        let body = asking(&asker, &["user_code"], None);
        let ask = asker.ask("POST", &on.grant(""), &body);
        pending.push(on.send(&asker.proved(ask, None)).await.ok());
    }
    // The rows as a store holds them once their time has gone by.
    let aged = |name: &str, members: &[&str]| {
        let held = on.stack.handles.handle_for(name).unwrap();
        for (key, mut row) in held.access.dump("default") {
            for member in members {
                if row[*member].is_number() {
                    row[*member] = json!(now() - 5);
                }
            }
            held.access.restore("default", &key, row);
        }
    };
    aged("gnap.tokens", &["expiresAt", "exp"]);
    assert!(!on.active("", &rs, &access).await);
    aged("gnap.grants", &["expiresAt"]);
    // The time to answer in is a pending grant's, which the client asks
    // about too late; the job finds the one nobody asks about again.
    let (uri, token) = continuing(&pending[0]);
    let ask = asker.ask("POST", &uri, &Json::Null);
    let got = on.send(&asker.proved(ask, Some(&token))).await;
    assert!((400..500).contains(&got.status), "{}", got.text);
    on.run_expiry().await;
    let grants = on.stack.handles.handle_for("gnap.grants").unwrap();
    let rows = grants.access.dump("default");
    let over = rows.iter().filter(|(_, g)| g["state"] == "finalized");
    assert_eq!((over.count(), rows.len()), (2, 3));
    on.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_cannot_be_read_is_a_refusal_and_never_a_failure() {
    let on = Service::start(plain(false)).await;
    let client = Client::new("httpsig");
    on.trusting("", &client).await;
    let key = json!({ "key": client.key_object() });
    let deep = format!("{}{}", "[".repeat(5_000), "]".repeat(5_000));
    let bodies = [
        "".to_string(),
        "{".to_string(),
        "null".to_string(),
        "[]".to_string(),
        "\"text\"".to_string(),
        deep,
        json!({}).to_string(),
        json!({ "client": 7 }).to_string(),
        json!({ "client": "nobody" }).to_string(),
        json!({ "client": { "key": { "proof": "none" } } }).to_string(),
        json!({ "client": { "key": { "proof": "httpsig", "jwk": {} } } })
            .to_string(),
        json!({ "client": key, "access_token": 1 }).to_string(),
        json!({ "client": key, "access_token": [] }).to_string(),
        json!({ "client": key, "access_token": { "access": [[]] } })
            .to_string(),
        json!({ "client": key, "access_token": { "access": ["x"] },
                "interact": { "start": "redirect" } })
        .to_string(),
        json!({ "client": key, "subject": { "sub_id_formats": 3 } })
            .to_string(),
    ];
    for at in ["/gnap", "/gnap/introspect", "/gnap/resource"] {
        for body in &bodies {
            let url = format!("{}{at}", on.base);
            let mut ask = client.ask("POST", &url, &Json::Null);
            ask.body = body.clone().into_bytes();
            let ask = client.proved(ask, None);
            let got = on.send(&ask).await;
            assert!(
                (400..500).contains(&got.status),
                "{at} {}: {} {}",
                &body[..body.len().min(80)],
                got.status,
                got.text
            );
        }
    }
    for header in ["Signature", "Signature-Input", "Content-Digest"] {
        for value in ["", "sig1", "sig1=(", "sig1=:!:", "\u{e9}", "a=1, a"] {
            let ask = client.ask("POST", &on.grant(""), &wanting(&client));
            let mut ask = client.proved(ask, None);
            ask.set(header, value);
            let got = on.send(&ask).await;
            assert!((400..500).contains(&got.status), "{header}: {value}");
        }
    }
    for path in ["gnap/continue/nobody", "gnap/token/nobody"] {
        let url = format!("{}/{path}", on.base);
        let ask = client.ask("POST", &url, &Json::Null);
        let got = on.send(&client.proved(ask, Some("nothing"))).await;
        assert!((400..500).contains(&got.status), "{path}: {}", got.text);
    }
    on.stop().await;
}

// ---------------------------------------------------------------------------
// A GNAP token at another family's endpoint.
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_shared_signals_endpoint_takes_a_gnap_token_and_its_proof() {
    let on = Arc::new(Service::start(plain(false)).await);
    let rs = on.guarded("").await;
    let client = Client::new("httpsig");
    let id = format!("trusted-{}", client.kid);
    on.trusting("", &client).await;
    let declared = json!({ "application": id, "attribute": "oauthAllowedScope",
                           "value": "ssf.manage" });
    on.manage("", "applications/add", declared).await;
    let granted = |access: Json| {
        let mut body = wanting(&client);
        body["access_token"]["access"] = access;
        let ask = client.ask("POST", &on.grant(""), &body);
        client.proved(ask, None)
    };
    let of = |answer: Answer| token_of(&answer.ok());
    let manages = of(on.send(&granted(json!(["ssf.manage"]))).await);
    let photos = json!([{ "type": "photo", "actions": ["read"] }]);
    let reads = of(on.send(&granted(photos)).await);

    let at = format!("{}/ssf/stream", on.base);
    let stream = json!({
        "delivery": { "method": "urn:ietf:rfc:8936" },
        "events_requested": [
            "https://schemas.openid.net/secevent/risc/event-type/\
             account-disabled"],
    });
    let making = |by: &Client, token: &str| {
        by.proved(by.ask("POST", &at, &stream), Some(token))
    };
    // Another key, another token's access, and a proof of another body.
    assert_eq!(on.send(&making(&rs, &manages)).await.status, 401);
    let mut altered = making(&client, &manages);
    altered.body.push(b' ');
    assert_eq!(on.send(&altered).await.status, 401);
    let no = on.send(&making(&client, &reads)).await;
    assert!([401, 403].contains(&no.status), "{}", no.text);

    // One proof is one request.
    let got = many(&on, vec![making(&client, &manages); 8]).await;
    let made: Vec<&Answer> = got.iter().filter(|a| a.status == 201).collect();
    assert_eq!(made.len(), 1);
    let id = made[0].json()["stream_id"].as_str().unwrap().to_string();
    // With a query, which the proof covers.
    let read = format!("{at}?stream_id={id}");
    let ask = client.ask("GET", &read, &Json::Null);
    on.send(&client.proved(ask, Some(&manages))).await.ok();
    over(on).await;
}

const CAEP: &str = "https://schemas.openid.net/secevent/caep/event-type/";

impl Service {
    /// A stream an application collects from, which asks for GNAP's events.
    async fn stream_of(&self, application: &str) -> (String, String) {
        let pair = format!("{application}:pw");
        let credential = format!("Basic {}", STANDARD.encode(pair));
        let kinds = ["session-revoked", "token-claims-change"];
        let body = json!({
            "delivery": { "method": "urn:ietf:rfc:8936" },
            "events_requested": kinds.map(|kind| format!("{CAEP}{kind}")),
        });
        let url = format!("{}/ssf/stream", self.base);
        let mut ask = Ask::json("POST", &url, &body);
        ask.set("Authorization", &credential);
        let made = self.send(&ask).await;
        assert_eq!(made.status, 201, "{}", made.text);
        let id = made.json()["stream_id"].as_str().unwrap().to_string();
        // The application's own, and no person's of its name.
        let held = self.stack.handles.handle_for("ssf_streams.streams");
        let held = &held.unwrap().access;
        let mut record = held.read("default", &id).unwrap();
        record["createdBy"] = json!(application);
        record.as_object_mut().unwrap().remove("ownerPerson");
        held.restore("default", &id, record);
        (id, credential)
    }

    /// What was sent there: each event's type and session.
    async fn heard(&self, of: &(String, String)) -> Vec<(String, String)> {
        let url = format!("{}/ssf/poll?stream_id={}", self.base, of.0);
        let body = json!({ "returnImmediately": true, "maxEvents": 100 });
        let mut ask = Ask::json("POST", &url, &body);
        ask.set("Authorization", &of.1);
        let said = self.send(&ask).await.ok();
        let mut out = Vec::new();
        for set in said["sets"].as_object().unwrap().values() {
            let read = sts_crypto::jws::decode_jws(set.as_str().unwrap());
            let claims = read.unwrap().payload;
            let session = &claims["sub_id"]["session"]["id"];
            let session = session.as_str().unwrap_or("").to_string();
            for kind in claims["events"].as_object().unwrap().keys() {
                let kind = kind.trim_start_matches(CAEP).to_string();
                out.push((kind, session.clone()));
            }
        }
        out.retain(|(_, session)| session.starts_with("gnap-"));
        out
    }
}

async fn an_ended_grant_is_told(atomic: bool) {
    let on = Service::start(plain(atomic)).await;
    let rs = on.guarded("").await;
    let other = Client::new("httpsig");
    let at = json!({ "gnapResourceServerUri": "https://other.gnap.test/" });
    on.entry("", "other-rs", "gnap-resource-server", &other, at)
        .await;
    let client = Client::new("httpsig");
    let finish = || json!({ "gnapFinishUri": [FINISH] });
    on.entry("", "web", "gnap-client", &client, finish()).await;
    let stranger = Client::new("httpsig");
    on.entry("", "stranger", "gnap-client", &stranger, finish())
        .await;
    let web = on.stream_of("web").await;
    let server = on.stream_of(&format!("rs-{}", rs.kid)).await;
    let not_theirs = [
        on.stream_of("stranger").await,
        on.stream_of("other-rs").await,
    ];

    let finish = json!({ "method": "redirect", "uri": FINISH, "nonce": "n" });
    let body = asking(&client, &["redirect"], Some(finish));
    let ask = client.ask("POST", &on.grant(""), &body);
    let pending = on.send(&client.proved(ask, None)).await.ok();
    let owner = Browser::default();
    let start = pending["interact"]["redirect"].as_str().unwrap();
    let page = owner.approval(&on, "", start).await;
    let yes = owner.answering(&on, &page, "allow").await;
    let done = on.send(&yes).await.ok();
    let back = finished(done["location"].as_str().unwrap());
    let (uri, token) = continuing(&pending);
    let with = json!({ "interact_ref": back["interact_ref"] });
    let ask = client.ask("POST", &uri, &with);
    let granted = on.send(&client.proved(ask, Some(&token))).await.ok();
    assert!(on.heard(&web).await.is_empty());

    // The client gives its token back, and then the grant.
    let manage = &granted["access_token"]["manage"];
    let token = manage["access_token"]["value"].as_str().unwrap();
    let ask =
        client.ask("DELETE", manage["uri"].as_str().unwrap(), &Json::Null);
    let gone = on.send(&client.proved(ask, Some(token))).await;
    assert_eq!(gone.status, 204, "{}", gone.text);
    let (uri, token) = continuing(&granted);
    let ask = client.ask("DELETE", &uri, &Json::Null);
    let gone = on.send(&client.proved(ask, Some(&token))).await;
    assert_eq!(gone.status, 204, "{}", gone.text);

    // An event is sent after the answer that raised it.
    tokio::time::sleep(Duration::from_secs(3)).await;
    for of in [&web, &server] {
        let mut heard = on.heard(of).await;
        heard.sort_by(|a, b| b.1.cmp(&a.1));
        let kinds: Vec<&str> = heard.iter().map(|one| &*one.0).collect();
        assert_eq!(kinds, ["session-revoked"; 2], "{heard:?}");
        assert!(heard[0].1.starts_with("gnap-token:"), "{heard:?}");
        assert!(heard[1].1.starts_with("gnap-grant:"), "{heard:?}");
    }
    for of in &not_theirs {
        assert!(on.heard(of).await.is_empty());
    }
    on.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ended_grant_is_told_to_those_it_concerns_and_to_nobody_else() {
    for atomic in [false, true] {
        an_ended_grant_is_told(atomic).await;
    }
}

// ---------------------------------------------------------------------------
// Units of work.
// ---------------------------------------------------------------------------

/// The runtime's own committer, which can be made to fail.
struct Failing {
    inner: Commits,
    fails: AtomicBool,
}

impl Committer for Failing {
    fn commit(&self, work: Work) -> Later<Result<(), Refusal>> {
        if self.fails.load(Ordering::SeqCst) {
            return Box::pin(async {
                Err(Refusal::not_stored("the test took the store away"))
            });
        }
        self.inner.commit(work)
    }
}

/// An operation that is not kept leaves nothing, and gives back what it had
/// used up: the client's next try is answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_operation_that_is_not_kept_uses_nothing_up() {
    let on = Service::start(plain(true)).await;
    on.guarded("").await;
    let store = Arc::new(Failing {
        inner: Commits(UnitCommits::new(&on.stack.persistence)),
        fails: AtomicBool::new(false),
    });
    on.stack.units.commit_through(store.clone());
    let client = Client::new("httpsig");
    on.entry("", "tv", "gnap-client", &client, json!({})).await;
    let body = asking(&client, &["user_code"], None);
    let start = || {
        let ask = client.ask("POST", &on.grant(""), &body);
        client.proved(ask, None)
    };
    let pending = on.send(&start()).await.ok();
    let (uri, token) = continuing(&pending);
    let grants = on.stack.handles.handle_for("gnap.grants").unwrap();
    let held = grants.access.dump("default").len();

    store.fails.store(true, Ordering::SeqCst);
    assert_eq!(on.send(&start()).await.status, 503);
    let go_on = || {
        let ask = client.ask("POST", &uri, &Json::Null);
        client.proved(ask, Some(&token))
    };
    assert_eq!(on.send(&go_on()).await.status, 503);
    store.fails.store(false, Ordering::SeqCst);
    assert_eq!(grants.access.dump("default").len(), held);
    let went = on.send(&go_on()).await.ok();
    assert_ne!(continuing(&went).1, token);
    on.stop().await;
}

// ---------------------------------------------------------------------------
// Two nodes.
/// Who approved an application is forgotten with the person SCIM deletes, in
/// their realm, and nobody else is: somebody made again under the name
/// approved nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deleted_person_approved_nothing() {
    for atomic in [false, true] {
        for (prefix, realm) in [("", "default"), ("/realm/acme", "acme")] {
            let on = Service::start(plain(atomic)).await;
            let handle = on.stack.handles.handle_for("gnap.approvers").unwrap();
            let approvers = |realm: &str| handle.access.read(realm, "app");
            let all = json!(["ann", "bea"]);
            for one in ["default", "acme"] {
                handle.access.write(one, "app", Some(all.clone())).unwrap();
            }
            let users = format!("{}{prefix}/scim/v2/Users", on.base);
            let scim = |method: &str, url: &str, body: &Json| {
                let mut ask = Ask::json(method, url, body);
                let basic = STANDARD.encode("admin:password!");
                ask.headers
                    .push(("authorization".into(), format!("Basic {basic}")));
                ask
            };
            let body = json!({ "userName": "Ann", "schemas":
                ["urn:ietf:params:scim:schemas:core:2.0:User"] });
            let made = on.send(&scim("POST", &users, &body)).await;
            assert_eq!(made.status, 201, "{}", made.text);
            let one =
                format!("{users}/{}", made.json()["id"].as_str().unwrap());
            let gone = on.send(&scim("DELETE", &one, &Json::Null)).await;
            assert_eq!(gone.status, 204, "{}", gone.text);
            assert_eq!(approvers(realm), Some(json!(["bea"])));
            let other = if realm == "acme" { "default" } else { "acme" };
            assert_eq!(approvers(other), Some(all));
            on.stop().await;
        }
    }
}

// ---------------------------------------------------------------------------

/// One client's requests at two nodes of one cluster at the same time, on
/// the PostgreSQL store that `STS_TEST_GNAP_DATABASE_URL` names (unset: this
/// says so and passes): a database of this test's own, built from
/// `postgres/schema.sql`.
async fn once_between_two_nodes(atomic: bool) {
    let Some(url) = Database::Gnap.address() else {
        return;
    };
    let kek = std::env::temp_dir().join(format!("sts-gnap-kek-{}", drawn()));
    // The same at every run: the store keeps what it sealed.
    std::fs::write(&kek, "00".repeat(32)).unwrap();
    let more = |name: &str| {
        let mut out = plain(atomic);
        out["persistence"]["mode"] = json!("postgres");
        out["persistence"]["databaseUrl"] = json!(url);
        out["persistence"]["databaseTlsRejectUnauthorized"] = json!(false);
        out["cluster"] = json!({ "mode": "active-active", "nodeName": name });
        out["keys"] = json!({ "source": "persisted", "kekProvider": "file",
                              "kekFile": kek.to_str().unwrap() });
        // One service, wherever a request of it arrives.
        out["global"] = json!({ "publicBaseUrl": "http://sts.example" });
        out
    };
    let first = Service::start(more("one")).await;
    let client = Client::new("httpsig");
    first.guarded("").await;
    first
        .entry("", &client.kid, "gnap-client", &client, json!({}))
        .await;
    let one = &first.stack.persistence;
    one.directory_through(one.generation()).await;
    let nodes = [Arc::new(first), Arc::new(Service::start(more("two")).await)];
    let grant = "http://sts.example/gnap";
    let body = asking(&client, &["user_code"], None);
    // The two, asked at once for the same thing.
    let both = |asks: Vec<Ask>| {
        let nodes = nodes.clone();
        async move {
            let gate = Arc::new(tokio::sync::Barrier::new(asks.len()));
            let mut sent = Vec::new();
            for (n, ask) in asks.into_iter().enumerate() {
                let (on, gate) = (nodes[n % 2].clone(), gate.clone());
                sent.push(tokio::spawn(async move {
                    gate.wait().await;
                    on.send(&ask).await
                }));
            }
            let mut out = Vec::new();
            for one in sent {
                out.push(one.await.unwrap());
            }
            out
        }
    };
    for _ in 0..4 {
        let ask = client.ask("POST", grant, &body);
        let ask = client.proved(ask, None);
        let got = both(vec![ask; 8]).await;
        let taken: Vec<&Answer> =
            got.iter().filter(|a| a.status == 200).collect();
        let said: Vec<&String> = got.iter().map(|a| &a.text).collect();
        assert_eq!(taken.len(), 1, "a proof: {said:?}");
        // The other node reads the grant from the store.
        let (uri, token) = continuing(&taken[0].json());
        let asks = (0..8)
            .map(|_| {
                let ask = client.ask("POST", &uri, &Json::Null);
                client.proved(ask, Some(&token))
            })
            .collect();
        let got = both(asks).await;
        let taken = got.iter().filter(|a| a.status == 200).count();
        let said: Vec<&String> = got.iter().map(|a| &a.text).collect();
        assert_eq!(taken, 1, "a continuation: {said:?}");
    }
    for on in nodes {
        over(on).await;
    }
    std::fs::remove_file(kek).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_is_used_at_one_node_is_used_at_the_other() {
    for atomic in [false, true] {
        once_between_two_nodes(atomic).await;
    }
}
