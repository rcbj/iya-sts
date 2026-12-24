// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Shared Signals over HTTP, from a running stack on a loopback port the
//! system chose.

#![allow(clippy::unwrap_used)] // tests

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use serde_json::{json, Map, Value as Json};
use sts_core::settings::Settings;
use sts_crypto::jws::{sign_jws, SignOptions};
use sts_store::model::StoredEntry;
use sts_store::persistence::LiveDirectory as _;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::stack::Stack;

const POLL: &str = "urn:ietf:rfc:8936";
const VERIFICATION: &str =
    "https://schemas.openid.net/secevent/ssf/event-type/verification";
const DISABLED: &str =
    "https://schemas.openid.net/secevent/risc/event-type/account-disabled";
const SET: &str = "application/secevent+jwt";

pub(crate) struct Answer {
    pub(crate) status: u16,
    head: String,
    /// As it was sent.
    raw_head: String,
    pub(crate) text: String,
}

impl Answer {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn json(&self) -> Json {
        serde_json::from_str(&self.text)
            .unwrap_or_else(|e| panic!("{e}: {} {}", self.status, self.text))
    }
    /// A header's value, or ''.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn header(&self, name: &str) -> String {
        self.raw_head
            .lines()
            .filter_map(|line| line.split_once(": "))
            .find(|(held, _)| held.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.to_string())
            .unwrap_or_default()
    }
    fn err(&self) -> String {
        self.json()["err"].as_str().unwrap().to_string()
    }
    /// The `sets` of a poll, by jti.
    fn sets(&self) -> Map<String, Json> {
        assert_eq!(self.status, 200, "{}", self.text);
        self.json()["sets"].as_object().unwrap().clone()
    }
}

pub(crate) struct Service {
    pub(crate) stack: Stack,
    port: u16,
    serving: tokio::task::JoinHandle<()>,
    refusals: refusals::Answered5xx,
}

impl Service {
    /// A stack answering on a port of its own, with a second realm, `acme`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn start(more: Json) -> Service {
        Service::start_over(more, sts_tls::ConnectionFacts::default()).await
    }

    /// One whose every connection is as `facts` says.
    async fn start_over(
        more: Json,
        facts: sts_tls::ConnectionFacts,
    ) -> Service {
        let mut operator = json!({ "persistence": { "mode": "memory" } });
        for (key, value) in more.as_object().unwrap() {
            operator[key] = value.clone();
        }
        if operator["persistence"]["mode"] != "memory" {
            // Such a store keeps the people of every run before this one.
            operator["ldap"]["maxEntries"] = json!(1_000_000);
        }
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
        let port = listener.local_addr().unwrap().port();
        let router = stack.router().layer(axum::Extension(facts));
        let refusals = refusals::Answered5xx::default();
        let router = refusals.heard_from(router);
        let serving = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        Service {
            stack,
            port,
            serving,
            refusals,
        }
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn stop(self) {
        self.serving.abort();
        self.stack.stop().await;
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn send(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &str,
    ) -> Answer {
        let mut tcp =
            TcpStream::connect(("127.0.0.1", self.port)).await.unwrap();
        let mut text = format!(
            "{method} {path} HTTP/1.1\r\nHost: sts.example\r\n\
             Connection: close\r\nContent-Length: {}\r\n",
            body.len()
        );
        for (name, value) in headers {
            text.push_str(&format!("{name}: {value}\r\n"));
        }
        text.push_str("\r\n");
        text.push_str(body);
        tcp.write_all(text.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        tcp.read_to_end(&mut out).await.unwrap();
        let out = String::from_utf8(out).unwrap();
        let (head, text) = out.split_once("\r\n\r\n").unwrap();
        let status = head.split(' ').nth(1).unwrap().parse().unwrap();
        if status >= 500 {
            self.refusals.tell();
        }
        Answer {
            status,
            text: if head.to_lowercase().contains("chunked") {
                unchunked(text)
            } else {
                text.to_string()
            },
            head: head.to_lowercase(),
            raw_head: head.to_string(),
        }
    }

    async fn ask(
        &self,
        method: &str,
        path: &str,
        credential: &str,
        body: &Json,
    ) -> Answer {
        let headers = [
            ("Authorization", credential),
            ("Content-Type", "application/json"),
        ];
        self.send(method, path, &headers, &body.to_string()).await
    }

    async fn stream(&self, prefix: &str, credential: &str) -> String {
        let asked = json!({ "delivery": { "method": POLL },
                            "events_requested": [VERIFICATION, DISABLED] });
        let path = format!("{prefix}/ssf/stream");
        let made = self.ask("POST", &path, credential, &asked).await;
        assert_eq!(made.status, 201, "{}", made.text);
        made.json()["stream_id"].as_str().unwrap().to_string()
    }

    /// The console's stream made a push stream at another address, as a row
    /// another node wrote: the one kind its receive path takes. What a push
    /// presents there, and the issuer of the stream.
    async fn console_takes_pushes(&self, realm: &str) -> (String, String) {
        // The stream is seeded before the first request is worked on.
        let path = format!("/realm/{realm}/ssf");
        let path = if realm == "default" { "/ssf" } else { &path };
        assert_eq!(self.send("GET", path, &[], "").await.status, 200);
        let streams = self.stack.handles.handle_for("ssf_streams.streams");
        let streams = &streams.unwrap().access;
        let id = format!("ssf-internal-{realm}-admin-console");
        let mut record = streams.read(realm, &id).unwrap();
        let credential = format!("Bearer of-{realm}");
        record["delivery"] = json!({
            "method": "urn:ietf:rfc:8935",
            "endpoint_url": "https://elsewhere.example/admin/signals/receive",
            "authorization_header": credential,
        });
        let issuer = record["iss"].as_str().unwrap().to_string();
        streams.restore(realm, &id, record);
        (credential, issuer)
    }

    /// A SET the realm signed, to one of its own surfaces.
    async fn signed(&self, realm_id: &str, typ: &str, claims: Json) -> String {
        let keys = self.stack.persistence.key_sets().unwrap();
        let set = keys.open_or_make(realm_id).await.unwrap();
        let (key, kid) = set.signer_for("ES256", "Ed25519").unwrap();
        let mut header = Map::new();
        header.insert("typ".into(), json!(typ));
        let options = SignOptions {
            algorithm: Some("ES256".into()),
            header,
            keyid: Some(kid),
            ..Default::default()
        };
        sign_jws(claims.as_object().unwrap(), &key, &options).unwrap()
    }

    /// An entry of the default realm's, as another node wrote it.
    fn put(&self, ou: &str, name: &str, attributes: &[(&str, &str)]) {
        let stack = &self.stack;
        let base = stack.registry.base_dn_of(&stack.registry.default_realm());
        let mut entry = StoredEntry {
            dn: format!("{name},ou={ou},{base}"),
            ..Default::default()
        };
        for (name, value) in attributes {
            entry
                .attributes
                .insert((*name).into(), vec![(*value).into()]);
        }
        let key = entry.dn.to_lowercase();
        stack.directory.apply_entry("default", &key, Some(entry));
    }

    async fn push(&self, path: &str, credential: &str, set: &str) -> Answer {
        let headers = [("Authorization", credential), ("Content-Type", SET)];
        self.send("POST", path, &headers, set).await
    }
}

/// The settings, with the units of work set on or left unset.
fn in_units(units: bool, mut more: Json) -> Json {
    more["persistence"] = json!({ "mode": "memory", "atomicUnits": units });
    more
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

fn basic(user: &str) -> String {
    let text = sts_crypto::b64::encode(format!("{user}:pw").as_bytes());
    format!("Basic {text}")
}

fn to_console(issuer: &str, jti: &str) -> Json {
    json!({
        "iss": issuer, "jti": jti, "aud": "sts-admin-console",
        "iat": chrono::Utc::now().timestamp(),
        "events": { VERIFICATION: { "state": "x" } },
        "sub_id": { "format": "opaque", "id": "x" },
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stream_is_one_realms_and_one_receivers() {
    let on = Service::start(json!({})).await;
    let (ann, bob) = (basic("ann"), basic("bob"));
    let id = on.stream("", &ann).await;
    let there = on.stream("/realm/acme", &ann).await;
    let at =
        |prefix: &str, id: &str| format!("{prefix}/ssf/stream?stream_id={id}");
    let none = json!({});
    for (path, credential, status) in [
        (at("", &id), &ann, 200),
        (at("", &id), &bob, 404),
        (at("", &there), &ann, 404),
        (at("/realm/acme", &there), &ann, 200),
        (at("/realm/acme", &id), &ann, 404),
    ] {
        let read = on.ask("GET", &path, credential, &none).await;
        assert_eq!(read.status, status, "{path}: {}", read.text);
    }
    let said = on
        .ask("GET", &at("/realm/acme", &there), &ann, &none)
        .await
        .json();
    assert_eq!(said["iss"], "http://sts.example/realm/acme");
    // Another receiver neither changes it nor deletes it.
    let gone = on.ask("DELETE", &at("", &id), &bob, &none).await;
    assert_eq!(gone.status, 404);
    let gone = on.ask("DELETE", &at("", &id), &ann, &none).await;
    assert_eq!((gone.status, gone.text.as_str()), (204, ""));
    let gone = on.ask("DELETE", &at("", &id), &ann, &none).await;
    assert_eq!(gone.status, 404);
    on.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_credential_is_asked_for_and_judged() {
    let on = Service::start(json!({})).await;
    let none = json!({});
    let open = on
        .send("GET", "/.well-known/ssf-configuration", &[], "")
        .await;
    assert_eq!(open.status, 200);
    let missing = on.send("GET", "/ssf/stream", &[], "").await;
    assert_eq!(missing.status, 401);
    assert_eq!(missing.err(), "authentication_failed");
    assert!(missing.head.contains("www-authenticate:"));
    let refused = sts_crypto::b64::encode(b"ann:invalid");
    // One that ended an hour ago, the other realm's, and one for a resource
    // server that is not this: none is a Shared Signals credential.
    let now = chrono::Utc::now().timestamp();
    let token = |iss: &str, exp: i64| {
        json!({ "iss": iss, "sub": "ann", "client_id": "app",
                "aud": format!("{iss}/ssf"), "scope": "ssf.manage",
                "iat": now - 7200, "exp": exp, "jti": "one" })
    };
    let here = "http://sts.example";
    let elsewhere = "http://sts.example/realm/acme";
    let old = on
        .signed("default", "at+jwt", token(here, now - 3600))
        .await;
    let theirs = on
        .signed("acme", "at+jwt", token(elsewhere, now + 600))
        .await;
    let another = on.signed("default", "at+jwt", token(here, now + 600)).await;
    for (credential, status) in [
        (format!("Basic {refused}"), 401),
        // `:`, which names nobody.
        ("Basic Og==".to_string(), 401),
        ("Basic".to_string(), 401),
        ("Basic ".to_string(), 401),
        ("Bearer a.b.c".to_string(), 401),
        (format!("Bearer {old}"), 401),
        (format!("Bearer {theirs}"), 401),
        // Signed here and unexpired, for a resource server that is not this.
        (format!("Bearer {another}"), 401),
        ("GNAP abc".to_string(), 401),
    ] {
        let no = on.ask("GET", "/ssf/stream", &credential, &none).await;
        assert_eq!(no.status, status, "{credential}: {}", no.text);
    }
    on.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_polls_and_acknowledgements_lose_nothing() {
    for units in [false, true] {
        nothing_is_lost(units).await;
    }
}

async fn nothing_is_lost(units: bool) {
    const SENT: usize = 24;
    let more = json!({ "ssf": { "minVerificationInterval": 0,
                                "pollMaxEvents": 5 } });
    let on = Arc::new(Service::start(in_units(units, more)).await);
    let ann = basic("ann");
    let id = on.stream("", &ann).await;
    let asks = (0..SENT).map(|n| {
        let (on, ann, id) = (on.clone(), ann.clone(), id.clone());
        tokio::spawn(async move {
            let asked = json!({ "stream_id": id, "state": n.to_string() });
            on.ask("POST", "/ssf/verify", &ann, &asked).await.status
        })
    });
    for one in asks.collect::<Vec<_>>() {
        assert_eq!(one.await.unwrap(), 204);
    }
    // Eight collectors at once, each acknowledging what it was given.
    let path = format!("/ssf/poll?stream_id={id}");
    let collectors = (0..8).map(|_| {
        let (on, ann, path) = (on.clone(), ann.clone(), path.clone());
        tokio::spawn(async move {
            let (mut states, mut acks) = (HashSet::new(), Vec::new());
            loop {
                let asked = json!({ "returnImmediately": true, "ack": acks });
                let sets = on.ask("POST", &path, &ann, &asked).await.sets();
                if sets.is_empty() {
                    return states;
                }
                acks = sets.keys().cloned().collect();
                for set in sets.values() {
                    let part = set.as_str().unwrap().split('.').nth(1);
                    let claims =
                        sts_crypto::b64::decode_loose(part.unwrap()).unwrap();
                    let claims: Json = serde_json::from_slice(&claims).unwrap();
                    let state = &claims["events"][VERIFICATION]["state"];
                    states.insert(state.as_str().unwrap().to_string());
                }
            }
        })
    });
    let mut seen = HashSet::new();
    for one in collectors.collect::<Vec<_>>() {
        seen.extend(one.await.unwrap());
    }
    assert_eq!(seen.len(), SENT);
    let none = json!({});
    let said = on.ask("GET", "/ssf?format=json", &ann, &none).await.json();
    let row = said["streams"].as_array().unwrap().iter();
    let row = row
        .clone()
        .find(|row| row["stream_id"] == json!(id))
        .unwrap();
    assert_eq!(row["queued"], 0);
    assert_eq!(row["counters"]["acknowledged"], SENT);
    assert_eq!(row["counters"]["delivered"], SENT);
    Arc::into_inner(on).unwrap().stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_surface_takes_its_own_sets_and_says_why_it_takes_no_other() {
    for units in [false, true] {
        a_surface_takes(units).await;
    }
}

async fn a_surface_takes(units: bool) {
    let on = Service::start(in_units(units, json!({}))).await;
    let at = "/admin/signals/receive";
    let (mine, issuer) = on.console_takes_pushes("default").await;
    let good = on
        .signed("default", "secevent+jwt", to_console(&issuer, "good"))
        .await;
    for wrong in ["", "Bearer wrong", &on.console_takes_pushes("acme").await.0]
    {
        let no = on.push(at, wrong, &good).await;
        assert_eq!(no.status, 401, "{wrong}: {}", no.text);
    }
    let not_typed = on
        .signed("default", "JWT", to_console(&issuer, "typ"))
        .await;
    let other_issuer = on
        .signed(
            "default",
            "secevent+jwt",
            to_console("https://other.example", "iss"),
        )
        .await;
    let mut claims = to_console(&issuer, "aud");
    claims["aud"] = json!("somebody-else");
    let other_audience = on.signed("default", "secevent+jwt", claims).await;
    for (body, err) in [
        ("", "invalid_request"),
        ("not a token", "invalid_request"),
        ("e30.e30", "invalid_request"),
        ("!!.!!.!!", "invalid_request"),
        (not_typed.as_str(), "invalid_request"),
        (other_issuer.as_str(), "invalid_issuer"),
        (other_audience.as_str(), "invalid_audience"),
    ] {
        let no = on.push(at, &mine, body).await;
        assert_eq!(no.status, 400, "{body}: {}", no.text);
        assert_eq!(no.err(), err, "{body}");
    }
    // The portal's stream is polled, so nothing is pushed to it.
    let no = on.push("/portal/signals/receive", &mine, &good).await;
    assert_eq!((no.status, no.err().as_str()), (400, "invalid_request"));
    let taken = on.push(at, &mine, &good).await;
    assert_eq!((taken.status, taken.text.as_str()), (202, ""));
    on.stop().await;
}

/// One SET, many times at once: every delivery is taken (RFC 8935 section
/// 2.2 has a duplicate answered as the first was) and it is held once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_set_many_times_at_once_is_one_arrival() {
    for units in [false, true] {
        one_arrival(units).await;
    }
}

async fn one_arrival(units: bool) {
    let on = Arc::new(Service::start(in_units(units, json!({}))).await);
    let (mine, issuer) = on.console_takes_pushes("default").await;
    let set = on
        .signed("default", "secevent+jwt", to_console(&issuer, "again"))
        .await;
    let sent = (0..32).map(|_| {
        let (on, mine, set) = (on.clone(), mine.clone(), set.clone());
        tokio::spawn(async move {
            on.push("/admin/signals/receive", &mine, &set).await.status
        })
    });
    for one in sent.collect::<Vec<_>>() {
        assert_eq!(one.await.unwrap(), 202);
    }
    let rows = on.stack.audit.list();
    let of_it = rows.iter().map(|row| serde_json::to_value(row).unwrap());
    let of_it = of_it.filter(|row| {
        row["action"] == "ssf.event.receive" && row["target"] == "again"
    });
    assert_eq!(of_it.count(), 32);
    let inbox = on.stack.handles.handle_for("ssf_receivers.inbox").unwrap();
    let held = inbox.access.dump("default");
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].1["verified"], true, "{}", held[0].1);
    Arc::into_inner(on).unwrap().stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_partners_door_is_shut_until_a_stream_is_registered() {
    let on = Service::start(json!({})).await;
    let no = on
        .push("/federation/signals/nobody", "Bearer x", "a.b.c")
        .await;
    assert_eq!((no.status, no.err().as_str()), (404, "invalid_request"));
    on.stop().await;
}

impl Service {
    /// An operation of `/admin-api`, on a service that asks for no token.
    async fn admin(&self, path: &str, body: Option<Json>) -> (u16, Json) {
        let method = if body.is_some() { "POST" } else { "GET" };
        let body = body.map_or(String::new(), |body| body.to_string());
        let headers = [("Content-Type", "application/json")];
        let said = self.send(method, path, &headers, &body).await;
        // Which of the two refusals of a busy store it was, where it was one.
        assert!(
            said.status < 500,
            "{path}: {} {}; {:?}; {}",
            said.status,
            said.text,
            self.stack.barrier.stats(),
            self.stack.persistence.status()
        );
        (said.status, said.json())
    }
}

fn without_a_token() -> Json {
    json!({ "adminApi": { "authRequired": false } })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_administrator_reads_and_runs_a_stream() {
    for units in [false, true] {
        runs_a_stream(units).await;
    }
}

async fn runs_a_stream(units: bool) {
    let on = Service::start(in_units(units, without_a_token())).await;
    let ann = basic("ann");
    let id = on.stream("/realm/acme", &ann).await;
    // One realm's streams are not another's.
    let status = json!({ "stream_id": id, "status": "paused" });
    let (code, _) = on
        .admin("/admin-api/ssf/status", Some(status.clone()))
        .await;
    assert_eq!(code, 400);
    let at = "/realm/acme/admin-api/ssf";
    let (code, said) = on.admin(&format!("{at}/status"), Some(status)).await;
    assert_eq!((code, &said["ok"]), (200, &json!(true)), "{said}");
    let act = |name: &'static str| {
        on.admin_act(format!("{at}/{name}"), json!({ "stream_id": id }))
    };
    assert_eq!(act("verify").await.0, 200);
    // It is a poll stream: nothing of it is dead.
    assert_eq!(act("revive").await.0, 400);
    let (_, view) = on.admin(&format!("{at}?stream={id}"), None).await;
    let row = &view["streamDetail"][0];
    assert_eq!(row["status"], "paused");
    // The announcement, and the verification held while it is paused.
    assert_eq!(row["queue"].as_array().unwrap().len(), 2, "{row}");
    assert_eq!(act("delete").await.0, 200);
    assert_eq!(act("delete").await.0, 400);
    let (code, said) = act("nonsense").await;
    assert_eq!(code, 400);
    assert!(said["errors"][0].as_str().unwrap().contains("six are"));
    on.stop().await;
}

impl Service {
    async fn admin_act(&self, path: String, body: Json) -> (u16, Json) {
        self.admin(&path, Some(body)).await
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn acts_at_once_are_all_kept_in_their_own_realm() {
    for units in [false, true] {
        acts_are_kept(units).await;
    }
}

async fn acts_are_kept(units: bool) {
    const SENT: usize = 12;
    let on = Arc::new(Service::start(in_units(units, without_a_token())).await);
    let acts = (0..SENT).map(|n| {
        let on = on.clone();
        tokio::spawn(async move {
            let asked = json!({
                "type": "account-disabled", "payload": "{}",
                "account_id": format!("person-{n}"),
            });
            let path = "/realm/acme/admin-api/risc/emit".to_string();
            on.admin_act(path, asked).await
        })
    });
    for one in acts.collect::<Vec<_>>() {
        let (code, said) = one.await.unwrap();
        assert_eq!(code, 200, "{said}");
    }
    let (_, there) = on.admin("/realm/acme/admin-api/risc", None).await;
    assert_eq!(there["tracked"], SENT, "{there}");
    let (_, here) = on.admin("/admin-api/risc", None).await;
    assert_eq!(here["tracked"], 0);
    let gone = "/realm/acme/admin-api/risc/clear".to_string();
    assert_eq!(on.admin_act(gone, json!({})).await.0, 200);
    let one = "/realm/acme/admin-api/risc/accounts?account=person-1";
    let (_, said) = on.admin(one, None).await;
    assert_eq!(said["account"], Json::Null);
    Arc::into_inner(on).unwrap().stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_admin_operations_ask_for_a_token() {
    let on = Service::start(json!({})).await;
    let paths = ["ssf", "ssf/dead-letters", "caep", "risc", "signals"];
    for path in paths {
        let path = format!("/admin-api/{path}");
        let no = on.ask("GET", &path, &basic("ann"), &json!({})).await;
        assert_eq!(no.status, 401, "{path}: {}", no.text);
    }
    let body = r#"{"stream_id":"x"}"#;
    let no = on.send("POST", "/admin-api/ssf/delete", &[], body);
    assert_eq!(no.await.status, 401);
    on.stop().await;
}

/// A token of a Shared Signals permission is issued while its application
/// is a member of the role that authorizes the permission, and is taken for
/// as long as it lives: Node asks for the role where a token is issued, and
/// at the door only whether the application still declares the scope.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_permission_is_asked_for_where_its_token_is_issued() {
    let on = Service::start(json!({})).await;
    let app = |scope: &str| {
        on.put(
            "applications",
            "cn=reader",
            &[
                ("cn", "reader"),
                ("appidentifier", "reader"),
                ("oauthclientid", "reader"),
                ("oauthallowedscope", scope),
                ("oauthgranttype", "client_credentials"),
                ("stsapplicationkind", "oauth2-client"),
            ],
        );
    };
    let role = |applications: &str| {
        let role =
            [("cn", "SSF_READ"), ("rolememberapplication", applications)];
        on.put("roles", "cn=SSF_READ", &role);
    };
    let issue = async || {
        let kind = "application/x-www-form-urlencoded";
        let form = "grant_type=client_credentials&client_id=reader\
                    &client_secret=any&scope=ssf.read";
        let headers = [("Content-Type", kind)];
        on.send("POST", "/oauth2/token", &headers, form).await
    };
    let ask = async |token: &str| {
        let credential = format!("Bearer {token}");
        on.ask("GET", "/ssf/stream", &credential, &json!({})).await
    };
    // The resource server a token that names none is for.
    let own = [("cn", "sts-resource"), ("appidentifier", "sts-resource")];
    on.put("applications", "cn=sts-resource", &own);
    app("ssf.read");
    role("somebody-else");
    let no = issue().await;
    assert_eq!(no.status, 400, "{}", no.text);
    assert_eq!(no.json()["error"], "invalid_scope", "{}", no.text);
    role("reader");
    let done = issue().await;
    assert_eq!(done.status, 200, "{}", done.text);
    let token = done.json()["access_token"].as_str().unwrap().to_string();
    let read = ask(&token).await;
    assert_eq!(read.status, 200, "{}", read.text);
    role("somebody-else");
    assert_eq!(issue().await.status, 400);
    assert_eq!(ask(&token).await.status, 200);
    app("openid");
    assert_eq!(ask(&token).await.status, 403);
    on.stop().await;
}

mod account_tests;
mod change_tests;
pub(crate) mod claim_tests;
mod device_tests;
mod door_tests;
mod partner_act_tests;
mod refusals;
mod role_tests;
