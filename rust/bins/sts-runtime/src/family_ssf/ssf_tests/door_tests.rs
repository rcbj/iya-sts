// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What Shared Signals sends and collects through the one door out, with the
//! units of work off and on: a receiver, and a federation partner, each a
//! server on a loopback port the system chose. The partner signs with the
//! keys of the service's other realm, published where that realm publishes
//! them.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::Request;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use futures_util::FutureExt;
use tokio::sync::Notify;

use super::change_tests::until;
use super::*;
use sts_guards::databases::Database;

const PUSH: &str = "urn:ietf:rfc:8935";
const ISSUER: &str = "https://partner.example";
const FED: &str = "partner";

/// One request a server here was sent.
#[derive(Clone, Debug)]
struct Got {
    path: String,
    authorization: String,
    kind: String,
    body: String,
}

/// A server that keeps what it is sent and answers what it is told to.
struct Peer {
    url: String,
    got: Arc<Mutex<Vec<Got>>>,
    came: Arc<Notify>,
    serving: tokio::task::JoinHandle<()>,
}

impl Peer {
    async fn start<F>(
        answer: impl Fn(Got) -> F + Clone + Send + Sync + 'static,
    ) -> Peer
    where
        F: std::future::Future<Output = Response> + Send + 'static,
    {
        let got = Arc::new(Mutex::new(Vec::new()));
        let came = Arc::new(Notify::new());
        let (kept, told) = (got.clone(), came.clone());
        let router = axum::Router::new().fallback(move |asked: Request| {
            let (kept, answer) = (kept.clone(), answer.clone());
            let told = told.clone();
            async move {
                let (head, body) = asked.into_parts();
                let header = |name: &str| {
                    let held = head.headers.get(name);
                    held.map_or("", |v| v.to_str().unwrap()).to_string()
                };
                let (path, authorization, kind) = (
                    head.uri.path().to_string(),
                    header("authorization"),
                    header("content-type"),
                );
                let body: Bytes =
                    axum::body::to_bytes(body, 1 << 20).await.unwrap();
                let one = Got {
                    path,
                    authorization,
                    kind,
                    body: String::from_utf8(body.to_vec()).unwrap(),
                };
                kept.lock().unwrap().push(one.clone());
                told.notify_one();
                answer(one).await
            }
        });
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let serving = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        Peer {
            url,
            got,
            came,
            serving,
        }
    }

    fn at(&self, path: &str) -> Vec<Got> {
        let got = self.got.lock().unwrap();
        got.iter().filter(|one| one.path == path).cloned().collect()
    }

    /// The requests at `path`, once there are `many` of them.
    async fn until(&self, path: &str, many: usize) -> Vec<Got> {
        let all = async {
            while self.at(path).len() < many {
                self.came.notified().await;
            }
        };
        tokio::time::timeout(Duration::from_secs(20), all)
            .await
            .unwrap();
        self.at(path)
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        self.serving.abort();
    }
}

#[tracing::instrument(level = "debug")]
pub(super) fn plain(atomic: bool) -> Json {
    let mut out = json!({
        "persistence": { "mode": "memory" },
        // The machine may be busy: a request is given all the time there is,
        // and no partner is polled but where a test asks for it.
        "ssf": { "pushAllowHttp": true, "minVerificationInterval": 0,
                 "pushTimeoutMs": 60_000, "foreignTimeoutMs": 60_000,
                 "foreignPollS": 86_400 },
        "federation": { "outboundAllowHttp": true },
        "adminApi": { "authRequired": false },
    });
    if atomic {
        out["persistence"]["atomicUnits"] = json!(true);
    }
    out
}

fn claims_of(token: &str) -> Json {
    let part = token.split('.').nth(1).unwrap();
    serde_json::from_slice(&sts_crypto::b64::decode_loose(part).unwrap())
        .unwrap()
}

impl Service {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn rows(&self, handle: &str) -> Vec<(String, Json)> {
        self.stack
            .handles
            .handle_for(handle)
            .unwrap()
            .access
            .dump("default")
    }

    /// Runs a job here and now. The scheduler runs none from then on: it runs
    /// every job once soon after a start, and that run would be beside this
    /// one, which no claim keeps apart.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn run_job(&self, name: &str) -> Json {
        self.stack.scheduler.stop();
        let ssf = self.stack.families.jobs();
        let job = ssf.into_iter().find(|job| job.id == name).unwrap();
        let context = sts_cluster::schedule::RunContext {
            realm: "default".into(),
            run_id: "one".into(),
            trigger: "test".into(),
            params: Json::Null,
            still_owner: Arc::new(|| true),
            now_ms: Arc::new(|| chrono::Utc::now().timestamp_millis() as f64),
        };
        job.run.unwrap()(context).await.unwrap()
    }
}

impl Service {
    /// Once the stream's one push was counted as delivered or as failed.
    async fn settled(&self, id: &str) {
        let counted = || {
            let rows = self.rows("ssf_streams.streams");
            let row = rows.into_iter().find(|(one, _)| one == id).unwrap();
            ["delivered", "failed"]
                .iter()
                .any(|n| row.1["counters"][n].as_u64().unwrap_or(0) > 0)
        };
        let settled = async {
            while !counted() {
                tokio::task::yield_now().await;
            }
        };
        tokio::time::timeout(Duration::from_secs(20), settled)
            .await
            .unwrap();
    }
}

async fn pushed_once_it_is_kept(atomic: bool) {
    let on = Service::start(plain(atomic)).await;
    let ann = basic("ann");
    // `/slow` answers nobody until it is told to.
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let shut = gate.clone();
    let to = Peer::start(move |got: Got| {
        let shut = shut.clone();
        async move {
            if got.path == "/slow" {
                shut.acquire().await.unwrap().forget();
            }
            StatusCode::ACCEPTED.into_response()
        }
    })
    .await;
    let mut ids = Vec::new();
    for path in ["/quick", "/slow"] {
        let asked = json!({
            "delivery": { "method": PUSH,
                          "endpoint_url": format!("{}{path}", to.url),
                          "authorization_header": "Bearer theirs" },
            "events_requested": [VERIFICATION, DISABLED] });
        let made = on.ask("POST", "/ssf/stream", &ann, &asked).await;
        assert_eq!(made.status, 201, "{}", made.text);
        ids.push(made.json()["stream_id"].as_str().unwrap().to_string());
    }
    let asked = json!({ "stream_id": ids[0], "state": "s" });
    let done = on.ask("POST", "/ssf/verify", &ann, &asked).await;
    assert_eq!(done.status, 204);
    let got = to.until("/quick", 1).await;
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(got[0].authorization, "Bearer theirs");
    assert_eq!(got[0].kind, SET);
    let said = claims_of(&got[0].body);
    assert_eq!(said["events"][VERIFICATION]["state"], "s");
    let counted = |what: &str| {
        let rows = on.rows("ssf_streams.streams");
        let row = rows.into_iter().find(|(id, _)| *id == ids[1]).unwrap();
        row.1["counters"][what].as_u64().unwrap_or(0)
    };
    // An act is answered with what its receiver said, and holds nothing
    // while that one takes its time: both pushes are under way at once, and
    // an act about another stream is answered before either has ended.
    let act = |id: &str| {
        let path = "/admin-api/ssf/verify".to_string();
        on.admin_act(path, json!({ "stream_id": id }))
    };
    let meanwhile = async {
        assert_eq!(to.until("/slow", 2).await.len(), 2);
        let other = act(&ids[0]).await;
        let ended = (counted("delivered"), counted("failed"));
        gate.add_permits(2);
        (other, ended)
    };
    let (first, second, (other, ended)) =
        tokio::join!(act(&ids[1]), act(&ids[1]), meanwhile);
    assert_eq!(ended, (0, 0));
    for (code, said) in [first, second, other] {
        assert_eq!(code, 200, "{said}");
        assert_eq!(said["report"]["delivered"], json!(true), "{said}");
        assert_eq!(said["report"]["status"], json!(202), "{said}");
    }
    // Every push is settled: each was counted, and nothing is queued.
    let settled = async {
        while counted("delivered") != 2 {
            tokio::task::yield_now().await;
        }
    };
    tokio::time::timeout(Duration::from_secs(20), settled)
        .await
        .unwrap();
    assert!(on.rows("ssf_streams.queued").is_empty());
    on.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_event_is_pushed_once_it_is_kept() {
    pushed_once_it_is_kept(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_event_is_pushed_once_it_is_kept_in_units() {
    pushed_once_it_is_kept(true).await;
}

/// One of the two switches off: whether a push reaches its receiver, and
/// whether a partner is polled.
async fn one_switch_off(group: &str, name: &str) -> (bool, bool) {
    let mut settings = plain(false);
    settings[group][name] = json!(false);
    let on = Service::start(settings).await;
    let ann = basic("ann");
    let there = Peer::start(|got: Got| async move {
        let kind = [("content-type", "application/json")];
        match got.path.as_str() {
            "/token" => (kind, r#"{"access_token":"t"}"#).into_response(),
            "/poll" => (kind, r#"{"sets":{}}"#).into_response(),
            _ => StatusCode::ACCEPTED.into_response(),
        }
    })
    .await;
    let asked = json!({
        "delivery": { "method": PUSH,
                      "endpoint_url": format!("{}/push", there.url) },
        "events_requested": [VERIFICATION] });
    let made = on.ask("POST", "/ssf/stream", &ann, &asked).await;
    assert_eq!(made.status, 201, "{}", made.text);
    let id = made.json()["stream_id"].clone();
    let asked = json!({ "stream_id": id, "state": "s" });
    on.ask("POST", "/ssf/verify", &ann, &asked).await;
    // Whatever became of the push, it has when none is under way.
    on.settled(id.as_str().unwrap()).await;
    on.partner(
        &there.url,
        json!({ "delivery": "poll",
                "pollEndpoint": format!("{}/poll", there.url) }),
    );
    on.run_job("ssf.foreign-poll").await;
    let came = |path: &str| !there.at(path).is_empty();
    let out = (came("/push"), came("/poll"));
    on.stop().await;
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_partners_switch_stops_no_push() {
    let (pushed, polled) = one_switch_off("federation", "outbound").await;
    assert!(pushed && !polled, "pushed {pushed}, polled {polled}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_push_switch_stops_every_push_and_no_partner() {
    let (pushed, polled) = one_switch_off("ssf", "pushDelivery").await;
    assert!(!pushed && polled, "pushed {pushed}, polled {polled}");
}

/// The store, taken away.
pub(super) struct Gone;

impl sts_core::unit::Committer for Gone {
    fn commit(
        &self,
        _: sts_core::unit::Work,
    ) -> sts_core::unit::Later<Result<(), sts_core::unit::Refusal>> {
        Box::pin(async {
            Err(sts_core::unit::Refusal::not_stored("the test took it"))
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_event_that_was_not_kept_is_pushed_to_nobody() {
    let on = Service::start(plain(true)).await;
    let ann = basic("ann");
    let to = Peer::start(|_| async { StatusCode::ACCEPTED.into_response() });
    let to = to.await;
    let asked = json!({
        "delivery": { "method": PUSH, "endpoint_url": to.url },
        "events_requested": [VERIFICATION] });
    let made = on.ask("POST", "/ssf/stream", &ann, &asked).await;
    assert_eq!(made.status, 201, "{}", made.text);
    let id = made.json()["stream_id"].as_str().unwrap().to_string();
    on.stack.units.commit_through(Arc::new(Gone));
    let asked = json!({ "stream_id": id, "state": "s" });
    let done = on.ask("POST", "/ssf/verify", &ann, &asked).await;
    assert_eq!(done.status, 503, "{}", done.text);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(to.at("/").is_empty());
    assert!(on.rows("ssf_streams.queued").is_empty());
    on.stop().await;
}

// ---- a federation partner -------------------------------------------------

impl Service {
    /// The relationship, and what it agreed with the partner at `url`.
    fn partner(&self, url: &str, more: Json) {
        self.partner_of(FED, "ssf", url, more);
    }

    /// `protocol` is how a person signs in through it, `ssf` for one that
    /// only sends signals.
    fn partner_of(&self, id: &str, protocol: &str, url: &str, more: Json) {
        self.put(
            "federations",
            &format!("cn={id}"),
            &[
                ("cn", id),
                ("fedprotocol", protocol),
                ("fedsignalsenabled", "TRUE"),
                ("fedrole", "service-provider"),
                ("fedenabled", "TRUE"),
                ("fedpeer", ISSUER),
                ("fedsignalstokenurl", &format!("{url}/token")),
                ("fedsignalsclientid", "us"),
                ("fedsignalsclientsecret", "a secret & more"),
            ],
        );
        self.known(id, "dora", "d-1");
        let port = self.port;
        let keys = format!("http://127.0.0.1:{port}/realm/acme/oauth2/jwks");
        let mut row = json!({
            "fedId": id, "state": "streaming", "streamId": "st-1",
            "streamAud": ["us"],
            "config": { "issuer": ISSUER, "jwks_uri": keys },
        });
        for (name, value) in more.as_object().unwrap() {
            row[name] = value.clone();
        }
        let handle = "ssf.relationshipStreams";
        let rows = self.stack.handles.handle_for(handle).unwrap();
        rows.access.restore("default", id, row);
    }

    /// A person here, and who they are at the partner.
    fn known(&self, id: &str, name: &str, there: &str) {
        self.put(
            "users",
            &format!("uid={name}"),
            &[
                ("objectclass", "inetOrgPerson"),
                ("uid", name),
                ("cn", name),
                ("entryuuid", &format!("of-{name}")),
                ("federationlink", &format!("{id} {ISSUER} {there}")),
            ],
        );
    }

    async fn of_partner(&self, jti: &str) -> String {
        self.about(jti, "d-1").await
    }

    /// The partner's SET that `there`, a person of theirs, was disabled.
    async fn about(&self, jti: &str, there: &str) -> String {
        let claims = json!({
            "iss": ISSUER, "jti": jti, "aud": "us",
            "iat": chrono::Utc::now().timestamp(),
            "sub_id": { "format": "iss_sub", "iss": ISSUER, "sub": there },
            "events": { DISABLED: { "reason": "hijacking" } },
        });
        self.signed("acme", "secevent+jwt", claims).await
    }

    fn relationship_row(&self) -> Json {
        self.rows("ssf.relationshipStreams").remove(0).1
    }
}

async fn polled_and_acknowledged(atomic: bool) {
    let on = Service::start(plain(atomic)).await;
    on.stack.scheduler.stop();
    let good = [on.of_partner("one").await, on.of_partner("two").await];
    let forged = {
        let (head, _) = good[0].rsplit_once('.').unwrap();
        let (_, other) = good[1].rsplit_once('.').unwrap();
        // The claims of a third, under a signature of another.
        let third = on.of_partner("three").await;
        let (named, _) = third.rsplit_once('.').unwrap();
        assert_ne!(head, named);
        format!("{named}.{other}")
    };
    let sets = json!({ "one": good[0], "two": good[1], "three": forged });
    let tokens = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let partner = Peer::start(move |got: Got| {
        let (sets, tokens) = (sets.clone(), tokens.clone());
        async move {
            let say = |body: Json| {
                let kind = [("content-type", "application/json")];
                (kind, body.to_string()).into_response()
            };
            if got.path == "/token" {
                let n =
                    tokens.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                return say(json!({ "access_token": format!("t{n}"),
                                   "expires_in": 600 }));
            }
            // It has forgotten the first token it gave.
            if got.authorization != "Bearer t1" {
                return StatusCode::UNAUTHORIZED.into_response();
            }
            let asked: Json = serde_json::from_str(&got.body).unwrap();
            if asked["ack"].is_null() && asked["setErrs"].is_null() {
                say(json!({ "sets": sets, "moreAvailable": false }))
            } else {
                say(json!({ "sets": {} }))
            }
        }
    })
    .await;
    on.partner(
        &partner.url,
        json!({ "delivery": "poll",
                "pollEndpoint": format!("{}/poll", partner.url) }),
    );
    let done = on.run_job("ssf.foreign-poll").await;
    assert_eq!(done["relationships"], 1, "{done}");
    assert_eq!(done["received"], 3, "{done}");
    let asked = partner.at("/token");
    assert_eq!(asked.len(), 2);
    assert_eq!(
        asked[0].body,
        "grant_type=client_credentials&client_id=us&\
         client_secret=a+secret+%26+more&scope=ssf.read+ssf.manage"
    );
    let polls = partner.at("/poll");
    let said: Json = serde_json::from_str(&polls[2].body).unwrap();
    let mut acks: Vec<&str> = said["ack"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(Json::as_str)
        .collect();
    acks.sort_unstable();
    // Development takes one it cannot verify, and acts on none of it.
    assert_eq!(acks, ["one", "three", "two"], "{said}");
    let row = on.relationship_row();
    assert_eq!(row["lastPollResult"], "3 received, 0 refused", "{row}");
    assert_eq!(row["pollingBy"], "");
    assert_eq!(row["counts"]["received"], 3, "{row}");
    assert_eq!(row["counts"]["verified"], 2, "{row}");
    let held = on.rows("ssf.relationshipInbox");
    assert_eq!(held.len(), 3);
    for (key, row) in &held {
        let own = !key.ends_with("|three");
        assert_eq!(row["verified"], own, "{row}");
        assert_eq!(row["person"], if own { "dora" } else { "" }, "{row}");
    }
    // The token is kept for the next poll, and neither it nor the secret
    // is in a store.
    on.run_job("ssf.foreign-poll").await;
    assert_eq!(partner.at("/token").len(), 2);
    for handle in ["ssf.relationshipStreams", "ssf.relationshipInbox"] {
        let text = json!(on.rows(handle)).to_string();
        assert!(!text.contains("Bearer") && !text.contains("\"t1\""));
    }
    on.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_partners_stream_is_polled_and_acknowledged() {
    polled_and_acknowledged(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_partners_stream_is_polled_and_acknowledged_in_units() {
    polled_and_acknowledged(true).await;
}

async fn one_partner_set_at_once(atomic: bool) {
    const SENT: usize = 12;
    let on = Arc::new(Service::start(plain(atomic)).await);
    let digest = sts_crypto::secrets::credential_digest("Bearer theirs");
    let agreed = json!({ "delivery": "push",
                         "pushSecretDigest": digest.unwrap() });
    on.partner("http://127.0.0.1:1", agreed);
    let at = format!("/federation/signals/{FED}");
    let set = on.of_partner("again").await;
    let no = on.push(&at, "Bearer wrong", &set).await;
    assert_eq!(no.status, 401, "{}", no.text);
    let others = {
        let mut all = Vec::new();
        for n in 0..SENT {
            all.push(on.of_partner(&format!("other-{n}")).await);
        }
        all
    };
    let sent = (0..SENT).map(|_| set.clone()).chain(others).map(|set| {
        let (on, at) = (on.clone(), at.clone());
        tokio::spawn(async move {
            let done = on.push(&at, "Bearer theirs", &set).await;
            (done.status, done.text)
        })
    });
    for one in sent.collect::<Vec<_>>() {
        let (status, text) = one.await.unwrap();
        assert_eq!(status, 202, "{text}");
    }
    assert_eq!(on.rows("ssf.relationshipInbox").len(), SENT + 1);
    // Each was counted once, though many units counted at a time.
    let row = on.relationship_row();
    assert_eq!(row["counts"]["received"], SENT + 1, "{row}");
    assert_eq!(row["counts"]["verified"], SENT + 1, "{row}");
    Arc::into_inner(on).unwrap().stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_partners_set_many_times_at_once_is_taken_once() {
    one_partner_set_at_once(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_partners_set_many_times_at_once_is_taken_once_in_units() {
    one_partner_set_at_once(true).await;
}

/// Each time an account event of a partner was acted on, on either node.
fn acted_on(nodes: &[Arc<Service>], partner: &str) -> HashSet<String> {
    let rows = nodes.iter().flat_map(|on| on.stack.audit.list());
    rows.map(|row| serde_json::to_value(row).unwrap())
        .filter(|row| row["action"] == "federation.signal-block")
        .filter(|row| row["detail"]["relationship"] == partner)
        .map(|row| format!("{} {}", row["origin"], row["seq"]))
        .collect()
}

/// The arrivals one node holds, for a count that is not as it should be:
/// how many of each relationship, and when the first and the last came.
fn whose_rows(on: &Service) -> BTreeMap<String, (usize, f64, f64)> {
    let mut out = BTreeMap::new();
    for (key, row) in on.rows("ssf.relationshipInbox") {
        let whose = key.split('|').next().unwrap_or("").to_string();
        let at = row["receivedAt"].as_f64().unwrap_or(0.0);
        let one = out.entry(whose).or_insert((0, at, at));
        *one = (one.0 + 1, at.min(one.1), at.max(one.2));
    }
    out
}

/// Two nodes of one cluster, each sent the same SETs at the same time, on
/// the PostgreSQL store that `STS_TEST_SSF_DATABASE_URL` names (unset: this
/// says so and passes). It is a database of this test's own, built from
/// `postgres/schema.sql`: a store opens only for the key-encryption key it
/// was sealed under, and the other crates' tests have theirs.
async fn one_partner_set_at_two_nodes(atomic: bool) {
    const SENT: usize = 12;
    const ROOM: usize = 100;
    let Some(url) = Database::Services.address() else {
        return;
    };
    let run = sts_crypto::random::random_uuid().unwrap();
    let kek = std::env::temp_dir().join(format!("sts-ssf-kek-{run}"));
    // A partner of this run's own: the store keeps the last one's rows.
    let partner = format!("partner-{run}");
    // The same at every run: the store keeps what it sealed.
    std::fs::write(&kek, "00".repeat(32)).unwrap();
    let more = |name: &str| {
        // Another test's node of the same name would hold its place.
        let node = format!("{name}-{run}");
        let mut out = plain(atomic);
        out["persistence"]["mode"] = json!("postgres");
        out["persistence"]["databaseUrl"] = json!(url);
        out["persistence"]["databaseTlsRejectUnauthorized"] = json!(false);
        out["ssf"]["actOnSignalsInDevelopment"] = json!(true);
        out["ssf"]["foreignInboxMax"] = json!(ROOM);
        out["cluster"] = json!({ "mode": "active-active", "nodeName": node });
        out["keys"] = json!({ "source": "persisted", "kekProvider": "file",
                              "kekFile": kek.to_str().unwrap() });
        out["global"] = json!({ "publicBaseUrl": "http://sts.example" });
        out
    };
    let first = Arc::new(Service::start(more("one")).await);
    // Full already, so that every arrival has the same oldest rows to let go.
    let inbox = first.stack.handles.handle_for("ssf.relationshipInbox");
    let inbox = inbox.unwrap();
    for n in 0..ROOM {
        let old = json!({ "relationship": "old", "verified": true });
        inbox
            .access
            .write("default", &format!("old-{run}|{n}"), Some(old))
            .unwrap();
    }
    let one = &first.stack.persistence;
    one.directory_through(one.generation()).await;
    let nodes = [first, Arc::new(Service::start(more("two")).await)];
    let digest = sts_crypto::secrets::credential_digest("Bearer theirs");
    let agreed = json!({ "delivery": "push",
                         "pushSecretDigest": digest.unwrap() });
    for on in &nodes {
        on.partner_of(&partner, "oidc", "http://127.0.0.1:1", agreed.clone());
    }
    let mut sent = Vec::new();
    for n in 0..SENT {
        // Each about a person of its own: two events about one person are
        // two changes of one record.
        let there = format!("of-{n}");
        for on in &nodes {
            on.known(&partner, &format!("person-{n}"), &there);
        }
        let set = nodes[0].about(&format!("{run}-{n}"), &there).await;
        for on in &nodes {
            let (on, set) = (on.clone(), set.clone());
            let at = format!("/federation/signals/{partner}");
            sent.push(tokio::spawn(async move {
                // One that is asked to send it again does.
                for _ in 0..20 {
                    let done = on.push(&at, "Bearer theirs", &set).await;
                    if done.status == 202 {
                        return;
                    }
                    assert!(done.status >= 500, "{}", done.text);
                }
                panic!("it was never taken");
            }));
        }
    }
    for one in sent {
        one.await.unwrap();
    }
    assert_eq!(acted_on(&nodes, &partner).len(), SENT);
    // Room was made. Two nodes making it at once may leave a few rows over,
    // which the next arrival lets go. Each makes it in its own copy, so a
    // node that took none of them has to hear of it from the other.
    let held = |on: &Service| on.rows("ssf.relationshipInbox").len();
    let room = until("room", || nodes.iter().all(|n| held(n) < ROOM + SENT));
    let made = std::panic::AssertUnwindSafe(room).catch_unwind().await;
    let whose = [whose_rows(&nodes[0]), whose_rows(&nodes[1])];
    assert!(made.is_ok(), "{partner}, old-{run}, by node: {whose:#?}");
    for on in nodes {
        Arc::into_inner(on).unwrap().stop().await;
    }
    std::fs::remove_file(kek).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_partners_set_at_two_nodes_at_once_is_acted_on_once() {
    for atomic in [false, true] {
        one_partner_set_at_two_nodes(atomic).await;
    }
}
