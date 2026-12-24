// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

#![allow(clippy::unwrap_used)] // tests

//! A sign-in through a partner, over HTTP on both sides: a running stack,
//! and a partner on a loopback port of its own.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::extract::State;
use axum::http::HeaderMap;
use axum::routing::{get, post};
use axum::Json as Body;
use serde_json::{json, Map, Value as Json};
use sts_core::settings::Settings;
use sts_crypto::jws::{sign_jws, SignOptions};
use sts_store::model::StoredEntry;
use sts_store::persistence::LiveDirectory as _;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::stack::Stack;

mod client_tests;
mod connected_tests;
mod console_tests;
mod consumer_tests;
mod fapi_tests;
mod key_tests;
mod people_tests;
mod profile_tests;
mod saml_tests;
mod slo_tests;
mod step_up_tests;
mod told_tests;
mod two_tests;

const FED: &str = "partner";
/// The realm whose keys the partner signs with.
const THEIRS: &str = "theirs";

/// What the partner answers a code with.
#[derive(Default)]
struct Partner {
    tokens: Mutex<HashMap<String, Json>>,
    userinfo: Mutex<Json>,
    /// A profile in a JWT.
    signed: Mutex<String>,
    keys: Mutex<Json>,
    redeemed: AtomicUsize,
    fapi: fapi_tests::Seen,
    /// The last token request, as it was sent.
    asked: Mutex<(String, String)>,
}

type Told = (axum::http::StatusCode, Body<Json>);

async fn token(
    State(partner): State<Arc<Partner>>,
    headers: HeaderMap,
    form: String,
) -> Told {
    partner.redeemed.fetch_add(1, Ordering::SeqCst);
    let by = headers.get("authorization").map(|v| v.to_str().unwrap());
    *partner.asked.lock().unwrap() =
        (by.unwrap_or("").to_string(), form.clone());
    let sent: HashMap<String, String> =
        url::form_urlencoded::parse(form.as_bytes())
            .into_owned()
            .collect();
    let code = sent.get("code").cloned().unwrap_or_default();
    match partner.tokens.lock().unwrap().get(&code) {
        Some(tokens) => (axum::http::StatusCode::OK, Body(tokens.clone())),
        None => (
            axum::http::StatusCode::BAD_REQUEST,
            Body(json!({ "error": "invalid_grant" })),
        ),
    }
}

/// Steam's own answer about an assertion.
async fn openid(form: String) -> String {
    let ours = form.contains("openid.mode=check_authentication")
        && form.contains("openid.sig=good");
    format!("ns:http://specs.openid.net/auth/2.0\nis_valid:{ours}\n")
}

/// A profile that is compressed whatever was asked for.
async fn packed(
    axum::extract::Query(asked): axum::extract::Query<HashMap<String, String>>,
) -> Vec<u8> {
    use std::io::Write as _;
    assert_eq!(asked["access_token"], "a&b");
    let mut out = flate2::write::GzEncoder::new(
        Vec::new(),
        flate2::Compression::default(),
    );
    let said = json!({ "items": [{ "account_id": 77, "display_name": "Q" }] });
    out.write_all(said.to_string().as_bytes()).unwrap();
    out.finish().unwrap()
}

struct Run {
    stack: Stack,
    port: u16,
    partner: Arc<Partner>,
    /// Its address, which is its issuer.
    peer: String,
    serving: Vec<tokio::task::JoinHandle<()>>,
}

struct Answer {
    status: u16,
    head: String,
    text: String,
}

impl Answer {
    fn location(&self) -> &str {
        self.head
            .lines()
            .find_map(|l| {
                let (name, value) = l.split_once(": ")?;
                name.eq_ignore_ascii_case("location").then_some(value)
            })
            .unwrap_or("")
    }
    fn set(&self) -> Vec<&str> {
        self.head
            .lines()
            .filter_map(|l| l.split_once(": "))
            .filter(|(n, _)| n.eq_ignore_ascii_case("set-cookie"))
            .map(|(_, v)| v)
            .collect()
    }
    /// The session's cookie, where one was started.
    fn session(&self) -> Option<&str> {
        let mut all = self.set().into_iter();
        all.find(|c| c.contains("session=") && !c.contains("Max-Age=0"))
    }
}

/// A browser: its cookies.
#[derive(Clone, Default)]
struct Browser(BTreeMap<String, String>);

impl Browser {
    async fn ask(&mut self, run: &Run, method: &str, to: &str) -> Answer {
        self.send(run, method, to, "").await
    }

    async fn send(
        &mut self,
        run: &Run,
        method: &str,
        to: &str,
        form: &str,
    ) -> Answer {
        self.send_with(run, method, to, form, &[]).await
    }

    async fn send_with(
        &mut self,
        run: &Run,
        method: &str,
        to: &str,
        form: &str,
        more: &[(&str, &str)],
    ) -> Answer {
        let more: String =
            more.iter().map(|(n, v)| format!("{n}: {v}\r\n")).collect();
        let cookies: Vec<String> =
            self.0.iter().map(|(n, v)| format!("{n}={v}")).collect();
        let text = format!(
            "{method} {to} HTTP/1.1\r\nHost: sts.example\r\nConnection: \
             close\r\nCookie: {}\r\nContent-Type: \
             application/{}\r\n{more}Content-Length: {}\r\n\r\n{form}",
            cookies.join("; "),
            match form.starts_with('{') {
                true => "json",
                false => "x-www-form-urlencoded",
            },
            form.len()
        );
        let mut tcp =
            TcpStream::connect(("127.0.0.1", run.port)).await.unwrap();
        tcp.write_all(text.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        tcp.read_to_end(&mut out).await.unwrap();
        let out = String::from_utf8_lossy(&out).into_owned();
        let (head, text) = out.split_once("\r\n\r\n").unwrap();
        let answer = Answer {
            status: head.split(' ').nth(1).unwrap().parse().unwrap(),
            head: head.to_string(),
            text: text.to_string(),
        };
        for line in answer.set() {
            let (name, rest) = line.split_once('=').unwrap();
            let value = rest.split(';').next().unwrap();
            if line.contains("Max-Age=0") {
                self.0.remove(name);
            } else {
                self.0.insert(name.to_string(), value.to_string());
            }
        }
        answer
    }
}

/// A flow that was started: what the partner was sent.
struct Sent(HashMap<String, String>);

impl std::ops::Index<&str> for Sent {
    type Output = String;
    fn index(&self, name: &str) -> &String {
        &self.0[name]
    }
}

impl Run {
    async fn start(units: bool, more: Json) -> Run {
        let partner = Arc::new(Partner::default());
        let keys = |State(p): State<Arc<Partner>>| async move {
            Body(p.keys.lock().unwrap().clone())
        };
        let userinfo = |State(p): State<Arc<Partner>>| async move {
            Body(p.userinfo.lock().unwrap().clone())
        };
        let signed = |State(p): State<Arc<Partner>>| async move {
            p.signed.lock().unwrap().clone()
        };
        let theirs = axum::Router::new()
            .route("/signed", get(signed))
            .route("/token", post(token))
            .route("/jwks", get(keys))
            .route("/userinfo", get(userinfo))
            .route("/openid", post(openid))
            .route("/packed", get(packed))
            .merge(fapi_tests::routes())
            .with_state(partner.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer = format!("http://{}", listener.local_addr().unwrap());
        let one = tokio::spawn(async move {
            axum::serve(listener, theirs).await.unwrap();
        });
        let mut operator = json!({
            "persistence": { "mode": "memory", "atomicUnits": units },
            "federation": { "outboundAllowHttp": true },
            "global": { "https": false,
                        "publicBaseUrl": "http://sts.example" },
            // A test runs a job itself and says what that run did: one of
            // the scheduler's, in between, would have done it already.
            "scheduler": { "disabledJobs": [
                "federation.encryption-key-retire",
                "federation.client-certificate-renew",
                "federation.partner-refresh",
                "federation.provision-idle",
            ] },
        });
        for (group, values) in more.as_object().unwrap() {
            let Some(values) = values.as_object() else {
                operator[group] = values.clone();
                continue;
            };
            for (name, value) in values {
                operator[group][name] = value.clone();
            }
        }
        let settings = Arc::new(Settings::new(
            operator,
            crate::test_environment::dials_nobody(),
        ));
        let stack = Stack::build(settings).unwrap();
        stack.start().await.unwrap();
        for id in [THEIRS, "acme"] {
            // One the store kept, or another node made.
            if stack.registry.get(id).is_some() {
                continue;
            }
            let none = Map::new();
            let made = stack.lifecycle.create(id, "", "", "", &none, false);
            assert!(made.is_ok(), "{:?}", made.err());
        }
        let keys = stack.persistence.key_sets().unwrap();
        let set = keys.open_or_make(THEIRS).await.unwrap();
        *partner.keys.lock().unwrap() =
            sts_store::key_sets::jwks_document(&set, None).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let router = stack.router();
        let two = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        let run = Run {
            stack,
            port,
            partner,
            peer,
            serving: vec![one, two],
        };
        run.relationship("default", json!({}));
        run
    }

    // The sessions there are once what a write is followed by has been done.
    async fn sessions_come_to(&self, wanted: usize) {
        for _ in 0..200 {
            if self.live() == wanted {
                return;
            }
            a_moment().await;
        }
        assert_eq!(self.live(), wanted);
    }

    /// How many sessions somebody is signed in to.
    fn live(&self) -> usize {
        let store = self.stack.signin.sessions.store().in_realm("default");
        store.pick(|_, row| row["authenticated"] == true).len()
    }

    async fn stop(self) {
        for one in &self.serving {
            one.abort();
        }
        self.stack.stop().await;
    }

    /// A relationship, as another node wrote it.
    fn relationship(&self, realm: &str, more: Json) {
        let mut all = json!({
            "cn": FED, "fedId": FED, "fedName": "The Partner",
            "fedRole": "service-provider", "fedProtocol": "oidc",
            "fedEnabled": "TRUE", "fedPeer": self.peer,
            "fedSsoUrl": format!("{}/authorize", self.peer),
            "fedTokenUrl": format!("{}/token", self.peer),
            "fedJwksUri": format!("{}/jwks", self.peer),
            "fedClientId": "us", "fedClientSecret": "s e:cret",
            "fedSubjectPolicy": "jit-namespaced",
            "fedAutocreateUsers": "TRUE",
        });
        for (name, value) in more.as_object().unwrap() {
            all[name] = value.clone();
        }
        let id = all["fedId"].as_str().unwrap().to_string();
        let record = sts_federation::record::Record::from_json(&all);
        self.put(
            realm,
            &format!("cn={id},ou=federations"),
            record.attributes(),
        );
    }

    fn put(&self, id: &str, at: &str, all: Vec<(String, Vec<String>)>) {
        let registry = &self.stack.registry;
        let realm = registry.get(id).unwrap();
        let mut entry = StoredEntry {
            dn: format!("{at},{}", registry.base_dn_of(&realm)),
            ..Default::default()
        };
        for (name, values) in all {
            entry.attributes.insert(name.to_lowercase(), values);
        }
        let key = entry.dn.to_lowercase();
        self.stack.directory.apply_entry(id, &key, Some(entry));
    }

    fn entries(&self, realm: &str) -> Vec<StoredEntry> {
        let all = self.stack.directory.realm_entries(realm);
        all.into_values().collect()
    }

    /// The people the partner's link is on.
    fn linked(&self, realm: &str) -> Vec<StoredEntry> {
        let all = self.entries(realm).into_iter();
        all.filter(|e| e.attributes.contains_key("federationlink"))
            .collect()
    }

    fn noted(&self, name: &str) -> String {
        let at = format!("cn={FED},ou=federations,");
        let all = self.entries("default");
        let found = all.iter().find(|e| e.dn.starts_with(&at)).unwrap();
        let held = found.attributes.get(&name.to_lowercase());
        held.and_then(|v| v.first().cloned()).unwrap_or_default()
    }

    /// What an attribute of the relationship holds, as JSON.
    fn rows(&self, name: &str) -> Vec<Json> {
        let at = format!("cn={FED},ou=federations,");
        let all = self.entries("default");
        let found = all.iter().find(|e| e.dn.starts_with(&at)).unwrap();
        let held = found.attributes.get(&name.to_lowercase());
        let held = held.into_iter().flatten();
        held.map(|row| serde_json::from_str(row).unwrap()).collect()
    }

    async fn begun(&self, browser: &mut Browser, prefix: &str) -> Sent {
        let to =
            format!("{prefix}/federation/login/{FED}?returnTo=%2Fportal%3Fa");
        let went = browser.ask(self, "GET", &to).await;
        assert_eq!(went.status, 302, "{}", went.text);
        let to = url::Url::parse(went.location()).unwrap();
        assert!(to.as_str().starts_with(&self.peer), "{to}");
        Sent(to.query_pairs().into_owned().collect())
    }

    /// An ID Token for a flow, with these claims over the good ones.
    async fn id_token(&self, sent: &Sent, more: &Json) -> String {
        self.signed(THEIRS, sent, more).await
    }

    async fn signed(&self, by: &str, sent: &Sent, more: &Json) -> String {
        let now = (sts_core::time::now_ms_f64() / 1000.0) as i64;
        let mut claims = json!({
            "iss": self.peer, "aud": "us", "sub": "s-1", "iat": now,
            "exp": now + 300, "nonce": sent["nonce"],
            "email": "ann@partner.example", "given_name": "Ann",
        });
        for (name, value) in more.as_object().unwrap() {
            claims[name] = value.clone();
        }
        let claims = claims.as_object_mut().unwrap();
        claims.retain(|_, v| !v.is_null());
        let keys = self.stack.persistence.key_sets().unwrap();
        let set = keys.open_or_make(by).await.unwrap();
        let (key, kid) = set.signer_for("ES256", "Ed25519").unwrap();
        let options = SignOptions {
            algorithm: Some("ES256".into()),
            keyid: Some(kid),
            // Signing gives a token an instant of its own where it has none.
            no_timestamp: !claims.contains_key("iat"),
            ..Default::default()
        };
        sign_jws(claims, &key, &options).unwrap()
    }

    /// The code that stands for these tokens.
    fn code(&self, name: &str, tokens: Json) {
        let mut all = self.partner.tokens.lock().unwrap();
        all.insert(name.to_string(), tokens);
    }

    /// The one flow there is, as the mode that binds a sign-in to its
    /// browser would have it, begun in another.
    fn bind_to_another_browser(&self) {
        let rows = self.stack.handles.handle_for("federation_sp.contexts");
        let rows = &rows.unwrap().access;
        for (key, mut row) in rows.dump("default") {
            row["browserCookie"] = json!("sts_fed_flow_other");
            row["browserBinding"] =
                json!(sts_crypto::secrets::credential_digest("x").unwrap());
            rows.restore("default", &key, row);
        }
    }

    fn back(&self, prefix: &str, sent: &Sent, code: &str) -> String {
        format!(
            "{prefix}/federation/acs/{FED}?code={code}&state={}",
            sent["state"]
        )
    }

    /// A whole sign-in, with these claims.
    async fn signs_in(&self, browser: &mut Browser, more: Json) -> Answer {
        let sent = self.begun(browser, "").await;
        let token = self.id_token(&sent, &more).await;
        self.code("c", json!({ "id_token": token }));
        browser.ask(self, "GET", &self.back("", &sent, "c")).await
    }
}

async fn a_moment() {
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
}

async fn signs_in_and_once(units: bool) {
    let run = Run::start(units, json!({})).await;
    let mut browser = Browser::default();
    let sent = run.begun(&mut browser, "").await;
    assert_eq!(sent["client_id"], "us");
    assert_eq!(sent["code_challenge_method"], "S256");
    assert_eq!(
        sent["redirect_uri"],
        format!("http://sts.example/federation/acs/{FED}")
    );
    let held = browser.clone();
    let token = run.id_token(&sent, &json!({})).await;
    run.code("c", json!({ "id_token": token, "access_token": "a" }));
    let back = run.back("", &sent, "c");
    let done = browser.ask(&run, "GET", &back).await;
    assert_eq!(done.status, 303, "{}", done.text);
    assert!(done.location().contains("/portal?a"), "{}", done.location());
    assert!(done.session().is_some(), "{}", done.head);

    // The secret went in a header, each half encoded; the code with the
    // verifier of the challenge.
    let (by, form) = run.partner.asked.lock().unwrap().clone();
    use base64::Engine as _;
    let plain = base64::engine::general_purpose::STANDARD
        .decode(by.strip_prefix("Basic ").unwrap())
        .unwrap();
    assert_eq!(plain, b"us:s+e%3Acret");
    let form: HashMap<String, String> =
        url::form_urlencoded::parse(form.as_bytes())
            .into_owned()
            .collect();
    assert_eq!(
        sts_crypto::secrets::credential_digest(&form["code_verifier"]).unwrap(),
        sent["code_challenge"]
    );

    // One person, with the partner's link and word.
    let people = run.linked("default");
    assert_eq!(people.len(), 1);
    let ann = &people[0].attributes;
    assert_eq!(ann["mail"], ["ann@partner.example"]);
    assert_eq!(ann["federationrelationship"], [FED]);
    assert!(ann["federationlink"][0].ends_with(" s-1"));
    assert_eq!(ann["stsprovisionedby"], [format!("federation:{FED}")]);
    assert_eq!(run.noted("fedAuthentications"), "1");

    // The answer is good for one sign-in, in the same browser too.
    let again = held.clone().ask(&run, "GET", &back).await;
    assert_eq!(again.status, 401, "{}", again.text);
    assert!(again.session().is_none());
    assert_eq!(run.partner.redeemed.load(Ordering::SeqCst), 1);

    // The same person comes back as themselves.
    let mut other = Browser::default();
    let done = run.signs_in(&mut other, json!({ "email": "b@p" })).await;
    assert_eq!(done.status, 303, "{}", done.text);
    let people = run.linked("default");
    assert_eq!(people.len(), 1);
    assert_eq!(people[0].attributes["mail"], ["b@p"]);
    assert_eq!(run.noted("fedAuthentications"), "2");
    run.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_partner_signs_somebody_in_and_an_answer_is_good_once() {
    signs_in_and_once(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_partner_signs_somebody_in_and_an_answer_is_good_once_in_units() {
    signs_in_and_once(true).await;
}

async fn refuses(units: bool) {
    let run = Run::start(units, json!({})).await;
    let past = 1_000_000_000;
    let cases = [
        ("another audience", json!({ "aud": "somebody" })),
        ("another issuer", json!({ "iss": "https://evil.example" })),
        ("another sign-in's nonce", json!({ "nonce": "n-else" })),
        ("no nonce", json!({ "nonce": null })),
        ("an expired token", json!({ "exp": past, "iat": past - 60 })),
        ("no expiry", json!({ "exp": null })),
        ("no issue time", json!({ "iat": null })),
        ("nobody", json!({ "sub": null })),
        ("a subject that is no string", json!({ "sub": 7 })),
        ("another party", json!({ "aud": ["us", "x"], "azp": "x" })),
    ];
    for (what, claims) in cases {
        let mut browser = Browser::default();
        let no = run.signs_in(&mut browser, claims).await;
        assert!((400..500).contains(&no.status), "{what}: {}", no.status);
        assert!(no.session().is_none(), "{what}");
        assert!(!run.noted("fedLastError").is_empty(), "{what}");
    }

    // A token of another signer, one altered, and one nobody signed.
    let mut browser = Browser::default();
    let sent = run.begun(&mut browser, "").await;
    let good = run.id_token(&sent, &json!({})).await;
    let parts: Vec<&str> = good.split('.').collect();
    let none = sts_crypto::b64::encode(br#"{"alg":"none"}"#);
    let other = run.id_token(&sent, &json!({ "sub": "root" })).await;
    let theirs = other.split('.').nth(1).unwrap();
    let tokens = [
        run.signed("acme", &sent, &json!({})).await,
        format!("{}.{theirs}.{}", parts[0], parts[2]),
        format!("{none}.{}.", parts[1]),
        "not.a.token".to_string(),
        String::new(),
    ];
    for (n, token) in tokens.iter().enumerate() {
        let mut browser = Browser::default();
        let sent = run.begun(&mut browser, "").await;
        run.code("c", json!({ "id_token": token }));
        let back = run.back("", &sent, "c");
        let no = browser.ask(&run, "GET", &back).await;
        assert!(no.status >= 400, "token {n}: {}", no.status);
        assert!(no.session().is_none(), "token {n}");
    }

    // An answer in another browser, one to no request, and one that says
    // the partner refused.
    let mut browser = Browser::default();
    let sent = run.begun(&mut browser, "").await;
    let token = run.id_token(&sent, &json!({})).await;
    run.code("c", json!({ "id_token": token }));
    let before = run.partner.redeemed.load(Ordering::SeqCst);
    let back = run.back("", &sent, "c");
    run.bind_to_another_browser();
    let no = browser.clone().ask(&run, "GET", &back).await;
    assert_eq!(no.status, 401, "{}", no.text);
    let to = format!("/federation/acs/{FED}?code=c&state=fed-nothing");
    assert_eq!(browser.ask(&run, "GET", &to).await.status, 401);
    let to = format!("/federation/acs/{FED}?error=access_denied&state=x");
    let no = browser.ask(&run, "GET", &to).await;
    assert!((400..500).contains(&no.status), "{}", no.status);
    assert_eq!(run.partner.redeemed.load(Ordering::SeqCst), before);

    // A code the partner does not know: its refusal is written down though
    // the answer is one of the 500s.
    let mut browser = Browser::default();
    let sent = run.begun(&mut browser, "").await;
    let back = run.back("", &sent, "never");
    let no = browser.ask(&run, "GET", &back).await;
    assert_eq!(no.status, 502, "{}", no.text);
    let wait = std::time::Duration::from_secs(20);
    let noted = tokio::time::timeout(wait, async {
        while !run.noted("fedLastError").contains("could not be redeemed") {
            tokio::task::yield_now().await;
        }
        run.noted("fedLastError")
    });
    let noted = noted.await.unwrap();
    assert!(noted.contains("invalid_grant"), "{noted}");

    assert!(run.linked("default").is_empty());
    assert_eq!(run.noted("fedAuthentications"), "");
    run.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_that_is_not_what_was_asked_for_signs_nobody_in() {
    refuses(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_that_is_not_what_was_asked_for_signs_nobody_in_in_units() {
    refuses(true).await;
}

async fn at_once(units: bool) {
    const SENT: usize = 12;
    let run = Arc::new(Run::start(units, json!({})).await);
    let mut browser = Browser::default();
    let sent = run.begun(&mut browser, "").await;
    let token = run.id_token(&sent, &json!({})).await;
    run.code("c", json!({ "id_token": token }));
    let back = run.back("", &sent, "c");
    let one = |mut browser: Browser, back: String| {
        let run = run.clone();
        tokio::spawn(async move {
            let done = browser.ask(&run, "GET", &back).await;
            (done.status, done.session().is_some(), done.text)
        })
    };
    let all: Vec<_> = (0..SENT)
        .map(|_| one(browser.clone(), back.clone()))
        .collect();
    let mut signed_in = 0;
    for done in all {
        let (status, session, _) = done.await.unwrap();
        assert_eq!(status == 303, session, "{status}");
        signed_in += usize::from(session);
    }
    assert_eq!(signed_in, 1);
    assert_eq!(run.partner.redeemed.load(Ordering::SeqCst), 1);

    // Many sign-ins of one person who is not here yet: one person.
    let mut all = Vec::new();
    for n in 0..SENT {
        let mut browser = Browser::default();
        let sent = run.begun(&mut browser, "").await;
        let token = run.id_token(&sent, &json!({ "sub": "s-2" })).await;
        let code = format!("c-{n}");
        run.code(&code, json!({ "id_token": token }));
        all.push(one(browser, run.back("", &sent, &code)));
    }
    for done in all {
        let (status, session, text) = done.await.unwrap();
        assert_eq!((status, session), (303, true), "{text}");
    }
    assert_eq!(run.linked("default").len(), 2);
    assert_eq!(run.noted("fedAuthentications"), (SENT + 1).to_string());
    Arc::into_inner(run).unwrap().stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_answer_many_times_at_once_signs_in_once() {
    at_once(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_answer_many_times_at_once_signs_in_once_in_units() {
    at_once(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_realms_relationship_and_its_sign_ins_are_its_own() {
    let run = Run::start(false, json!({})).await;
    run.relationship("acme", json!({}));
    let mut browser = Browser::default();
    let sent = run.begun(&mut browser, "/realm/acme").await;
    assert_eq!(
        sent["redirect_uri"],
        format!("http://sts.example/realm/acme/federation/acs/{FED}")
    );
    let token = run.id_token(&sent, &json!({})).await;
    run.code("c", json!({ "id_token": token }));
    // Taken to the other realm, it is an answer nobody there asked for.
    let elsewhere = run.back("", &sent, "c");
    let no = browser.clone().ask(&run, "GET", &elsewhere).await;
    assert_eq!(no.status, 401);
    let back = run.back("/realm/acme", &sent, "c");
    let done = browser.ask(&run, "GET", &back).await;
    assert_eq!(done.status, 303, "{}", done.text);
    assert_eq!(run.linked("acme").len(), 1);
    assert!(run.linked("default").is_empty());
    run.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_is_not_served_sends_nobody_anywhere() {
    let run = Run::start(false, json!({})).await;
    let mut browser = Browser::default();
    let login = format!("/federation/login/{FED}");
    let index = browser.ask(&run, "GET", "/federation").await;
    assert_eq!(index.status, 200, "{}", index.text);
    for more in [
        json!({ "fedFapi": "2-security" }),
        json!({ "fedTrustAnchor": "https://anchor.example" }),
        json!({ "fedProtocol": "saml2" }),
        json!({ "fedEnabled": "FALSE" }),
    ] {
        run.relationship("default", more.clone());
        let no = browser.ask(&run, "GET", &login).await;
        assert!(no.status > 400, "{more}: {}", no.status);
        assert_ne!(no.status, 404, "{more}");
        assert_eq!(no.location(), "", "{more}");
        let to = format!("/federation/acs/{FED}?code=c&state=fed-x");
        let no = browser.ask(&run, "GET", &to).await;
        assert!(no.status > 400 && no.status != 404, "{more}");
    }
    let none = browser.ask(&run, "GET", "/federation/login/none").await;
    assert_eq!(none.status, 404);
    run.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_account_here_is_linked_only_by_its_own_sign_in_here() {
    let run = Run::start(false, json!({})).await;
    run.relationship(
        "default",
        json!({ "fedSubjectPolicy": "link-at-first-sign-in",
                "fedUsernameSource": "preferred_username" }),
    );
    let ann = [
        ("objectClass", vec!["top", "person", "inetOrgPerson"]),
        ("uid", vec!["ann"]),
        ("cn", vec!["Ann"]),
        ("sn", vec!["Ann"]),
        ("entryUUID", vec!["11111111-2222-4333-8444-555555555555"]),
    ];
    let ann = ann.map(|(n, v)| {
        (n.to_string(), v.into_iter().map(String::from).collect())
    });
    run.put("default", "uid=ann,ou=users", ann.to_vec());
    let claims = json!({ "preferred_username": "ann" });
    let held = |went: &Answer| {
        assert_eq!(went.status, 303, "{}", went.text);
        assert!(went.session().is_none(), "{}", went.head);
        assert!(went.location().contains("/authn"), "{}", went.location());
        let rows = run.stack.handles.handle_for("authn.pending").unwrap();
        let rows = rows.access.dump("default");
        let last = rows.into_iter().map(|(_, row)| row).next_back();
        last.unwrap()["returnTo"].as_str().unwrap().to_string()
    };
    // Whoever has not signed in here is not let past, and the answer that
    // was held is spent.
    let mut browser = Browser::default();
    let went = run.signs_in(&mut browser, claims.clone()).await;
    let link = held(&went);
    assert!(link.starts_with("/federation/link/fed-"), "{link}");
    let no = browser.ask(&run, "GET", &link).await;
    assert_eq!(no.status, 403, "{}", no.text);
    assert_eq!(browser.ask(&run, "GET", &link).await.status, 400);
    assert!(run.linked("default").is_empty());
    run.stop().await;
}
