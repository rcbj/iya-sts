// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What the outbound queue promises: a delivery leaves after the commit and
//! never without one, once whoever attempts it, again only where that may
//! help, and what was sent is not kept.

#![allow(clippy::unwrap_used, clippy::expect_used)] // a test file

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value as Json};
use sts_cluster::schedule::{BoxFuture, RunContext};
use sts_cluster::scheduler::{Claim, ClaimRefused, Claims};
use sts_core::errors::{codes, ErrorCode};
use sts_core::mode::Mode;
use sts_core::realm::{RealmRegistry, SettingsEnvironment};
use sts_core::realm_lifecycle::RealmLifecycle;
use sts_core::realm_store::{RealmMap, StoreHandles};
use sts_core::settings::Settings;
use sts_core::unit::{Ended, Units};
use sts_deliveries::{
    row, Attempted, Codes, Commits, Deliveries, Door, Failed, Hooks, How, Kind,
    Listed, Ports, Posted, Prepared, SettingKeys, Unprepared,
};

const KIND: Kind = Kind {
    label: "CIBA notification",
    attempt_scope: "oauth.ciba-notify",
    settings: SettingKeys {
        attempts: "oauth2.cibaNotifyAttempts",
        timeout_ms: "oauth2.cibaNotifyTimeoutMs",
        backoff_ms: "oauth2.cibaNotifyBackoffMs",
        lease_ms: None,
        retention_s: "oauth2.cibaNotifyRetentionS",
        max_rows: "oauth2.cibaNotifyMaxRows",
        concurrency: "oauth2.cibaNotifyConcurrency",
        summary_s: "oauth2.cibaNotifySummaryS",
    },
    codes: Codes {
        outbound_off: codes::STS_OAUTH_0708,
        url: codes::STS_OAUTH_0709,
        internal: codes::STS_OAUTH_0710,
        unresolved: codes::STS_OAUTH_0711,
        redirect: codes::STS_OAUTH_0712,
        build: codes::STS_OAUTH_0713,
        timeout: codes::STS_OAUTH_0714,
        network: codes::STS_OAUTH_0715,
        status_400: codes::STS_OAUTH_0716,
        status: codes::STS_OAUTH_0636,
        deferred: codes::STS_OAUTH_0717,
        stale: codes::STS_OAUTH_0718,
        summary: codes::STS_OAUTH_0719,
        sweep_failed: codes::STS_OAUTH_0752,
        retry: codes::STS_OAUTH_0753,
    },
    dead_letter_hint: "Dead letters are listed.",
};

/// Everything outside the queue, shared by the nodes of a test.
#[derive(Default)]
struct World {
    now: AtomicU64,
    ids: AtomicU64,
    /// A claim and when its lease ends.
    claims: Mutex<HashMap<String, f64>>,
    claims_down: Mutex<bool>,
    /// What each request is answered, the last for good.
    answers: Mutex<VecDeque<Posted>>,
    sent: Mutex<Vec<String>>,
    ended: Mutex<Vec<(String, Option<ErrorCode>)>>,
    /// The other end took the request and has not answered.
    unanswered: AtomicBool,
}

impl World {
    fn now(&self) -> f64 {
        self.now.load(Ordering::SeqCst) as f64
    }
    fn later(&self, ms: u64) {
        self.now.fetch_add(ms, Ordering::SeqCst);
    }
    fn sent(&self) -> usize {
        self.sent.lock().unwrap().len()
    }
}

struct Out(Arc<World>);

impl Claims for Out {
    fn claim(
        &self,
        scope: &str,
        value: &str,
        realm: &str,
        ttl_ms: f64,
    ) -> BoxFuture<'_, Result<Claim, ClaimRefused>> {
        let key = format!("{realm} {scope} {value}");
        Box::pin(async move {
            if *self.0.claims_down.lock().unwrap() {
                return Err(ClaimRefused::Store("down".into()));
            }
            let now = self.0.now();
            let mut held = self.0.claims.lock().unwrap();
            if held.get(&key).is_some_and(|until| *until > now) {
                return Err(ClaimRefused::Held);
            }
            held.insert(key.clone(), now + ttl_ms);
            Ok(Claim {
                claimed_at: now,
                handle: json!(key),
            })
        })
    }
    fn release(&self, _: &Json) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }
}

impl Door for Out {
    fn post<'a>(
        &'a self,
        url: &'a str,
        request: &'a Prepared,
        _: Duration,
    ) -> BoxFuture<'a, Posted> {
        Box::pin(async move {
            // Long enough for another node to come by.
            tokio::task::yield_now().await;
            let body = String::from_utf8_lossy(&request.body).to_string();
            self.0.sent.lock().unwrap().push(format!("{url} {body}"));
            while self.0.unanswered.load(Ordering::SeqCst) {
                tokio::task::yield_now().await;
            }
            let mut answers = self.0.answers.lock().unwrap();
            if answers.len() > 1 {
                answers.pop_front().unwrap()
            } else {
                answers.front().cloned().unwrap_or(Ok(204))
            }
        })
    }
}

impl Commits for Out {
    fn stored(&self) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async { Ok(()) })
    }
}

impl Hooks for Out {
    fn prepare<'a>(
        &'a self,
        row: &'a Json,
    ) -> BoxFuture<'a, Result<Prepared, Unprepared>> {
        Box::pin(async move {
            // As a Logout Token: made once, and kept on the row.
            let jti = match row["jti"].as_str() {
                Some(kept) => kept.to_string(),
                None => {
                    let n = self.0.ids.fetch_add(1, Ordering::SeqCst);
                    format!("jti-{n}")
                }
            };
            Ok(Prepared {
                content_type: "application/json",
                body: format!("{} {jti}", row["body"]).into_bytes(),
                headers: Vec::new(),
                patch: json!({ "jti": jti }),
            })
        })
    }
    fn on_retry(&self, _: &Json) -> Result<Json, String> {
        Ok(json!({}))
    }
    fn view(&self, _: &Json) -> Json {
        json!({})
    }
    fn search_text(&self, _: &Json) -> String {
        String::new()
    }
    fn finished(
        &self,
        _: &Json,
        state: &str,
        code: Option<ErrorCode>,
        _: &str,
    ) {
        let mut ended = self.0.ended.lock().unwrap();
        ended.push((state.to_string(), code));
    }
}

struct Bench {
    world: Arc<World>,
    rows: RealmMap<Json>,
    settings: Arc<Settings>,
    realms: Arc<RealmRegistry>,
}

impl Bench {
    fn new() -> Bench {
        let settings = Arc::new(Settings::new(
            json!({ "persistence": { "atomicUnits": true } }),
            HashMap::new(),
        ));
        let world = Arc::new(World::default());
        world.later(1_797_000_000_000);
        let realms = Arc::new(RealmRegistry::new(Arc::new(
            SettingsEnvironment::new(settings.clone(), Vec::new()),
        )));
        let lifecycle = RealmLifecycle::new(
            realms.clone(),
            settings.clone(),
            Mode::shared(settings.clone()),
        );
        Bench {
            world,
            rows: RealmMap::new(
                &lifecycle,
                &StoreHandles::new(),
                row::store("oauth2.cibaDeliveries"),
            ),
            realms,
            settings,
        }
    }

    fn node(&self, name: &str) -> Arc<Deliveries> {
        let (out, clock) = (Arc::new(Out(self.world.clone())), &self.world);
        let (clock, ids) = (clock.clone(), clock.clone());
        Deliveries::new(
            KIND,
            self.rows.clone(),
            out.clone(),
            Ports {
                settings: self.settings.clone(),
                claims: out.clone(),
                realms: self.realms.clone(),
                door: out.clone(),
                commits: out,
                now_ms: Arc::new(move || clock.now()),
                random_id: Arc::new(move || {
                    let n = ids.ids.fetch_add(1, Ordering::SeqCst);
                    Ok(format!("delivery-{n}"))
                }),
                holder: name.to_string(),
            },
        )
    }

    fn answers(&self, all: &[Posted]) {
        *self.world.answers.lock().unwrap() = all.iter().cloned().collect();
    }
}

fn ping() -> Json {
    json!({ "clientId": "till", "uri": "https://client.example/ping",
            "token": "a-notification-token", "mode": "ping",
            "body": { "auth_req_id": "an-id" } })
}

fn run() -> RunContext {
    RunContext {
        realm: String::new(),
        run_id: "a-run".into(),
        trigger: "schedule".into(),
        params: json!({}),
        still_owner: Arc::new(|| true),
        now_ms: Arc::new(|| 0.0),
    }
}

async fn settled() {
    for _ in 0..200 {
        tokio::task::yield_now().await;
    }
}

#[tokio::test]
async fn it_leaves_after_the_commit_and_never_without_one() {
    for (kept, sent) in [(true, 1), (false, 0)] {
        let b = Bench::new();
        let q = b.node("a");
        let units = Units::new(b.settings.clone());
        assert!(units.on());
        let work = async {
            let row = q.queue(&ping()).unwrap();
            q.dispatch(row["id"].as_str().unwrap());
            settled().await;
            assert_eq!(b.world.sent(), 0, "the operation is still open");
        };
        let ended = units.run("an answer", work, |()| kept).await;
        assert_eq!(matches!(ended, Ended::Committed(())), kept);
        settled().await;
        assert_eq!((b.world.sent(), b.rows.len()), (sent, sent));
    }
}

#[tokio::test]
async fn two_nodes_send_one_attempt_and_what_was_sent_is_not_kept() {
    let b = Bench::new();
    let (one, two) = (b.node("a"), b.node("b"));
    let id = one.queue(&ping()).unwrap()["id"].clone();
    let id = id.as_str().unwrap();
    let (x, y) = tokio::join!(one.attempt(id), two.attempt(id));
    assert_eq!(b.world.sent(), 1);
    assert!([x, y].contains(&Attempted::Sent), "{x:?} {y:?}");
    let row = b.rows.get(id).unwrap();
    assert_eq!(row["state"], "sent");
    assert_eq!(row["status"], 204);
    assert!(row.get("token").is_none() && row.get("body").is_none());
    assert!(row["tokenDigest"].is_string() && row["bodyDigest"].is_string());
    assert_eq!(*b.world.ended.lock().unwrap(), [("sent".into(), None)]);
}

#[tokio::test]
async fn a_failure_that_may_pass_is_tried_again_and_then_a_dead_letter() {
    let b = Bench::new();
    let q = b.node("a");
    b.answers(&[Ok(503)]);
    let id = q.queue(&ping()).unwrap()["id"].clone();
    let id = id.as_str().unwrap();
    let most = b.settings.value_of(KIND.settings.attempts).as_int();
    let backoff = b.settings.value_of(KIND.settings.backoff_ms).as_int();
    assert!(most > 1, "the default tries again");
    for n in 1..most {
        let due = b.world.now() + (backoff << (n - 1)) as f64;
        assert_eq!(q.attempt(id).await, Attempted::Retry(due));
        assert_eq!(q.attempt(id).await, Attempted::NotDue(due));
        b.world.later((backoff << (n - 1)) as u64);
    }
    assert_eq!(q.attempt(id).await, Attempted::Dead);
    assert_eq!(b.world.sent() as i64, most);
    let row = b.rows.get(id).unwrap();
    assert_eq!(row["errorCode"], codes::STS_OAUTH_0636.as_str());
    assert_eq!(row["token"], "a-notification-token", "kept for a retry");
    assert!(q.view(&row).get("token").is_none(), "and never shown");
    let line = q.summarise(true);
    assert!(
        line.contains("1 dead-lettered (STS-OAUTH-0636 1)"),
        "{line}"
    );

    // An operator's retry is a new generation of it.
    b.answers(&[Ok(200)]);
    let again = q.retry(id, "dora", "CIBA notification").unwrap();
    assert_eq!(again["generation"], 2);
    settled().await;
    assert_eq!(b.rows.get(id).unwrap()["state"], "sent");
    let refused = q.retry(id, "dora", "CIBA notification").unwrap_err();
    assert_eq!(refused.code, codes::STS_OAUTH_0753);
    assert_eq!(q.counts(), json!({ "pending": 0, "sent": 1, "dead": 0 }));
}

#[tokio::test]
async fn a_failure_that_will_not_pass_is_final_at_once() {
    let failed = |how| {
        Err(Failed {
            how,
            why: "no".into(),
        })
    };
    for (came, code) in [
        (Ok(302), codes::STS_OAUTH_0712),
        (Ok(400), codes::STS_OAUTH_0716),
        (Ok(404), codes::STS_OAUTH_0636),
        (failed(How::Off), codes::STS_OAUTH_0708),
        (failed(How::Host), codes::STS_OAUTH_0710),
    ] {
        let b = Bench::new();
        let q = b.node("a");
        b.answers(&[came]);
        let id = q.queue(&ping()).unwrap()["id"].clone();
        let came = q.attempt(id.as_str().unwrap()).await;
        assert_eq!(came, Attempted::Dead);
        let ended = b.world.ended.lock().unwrap().clone();
        assert_eq!(ended, [("dead".to_string(), Some(code))]);
    }
}

#[tokio::test]
async fn the_sweep_takes_up_what_a_process_left() {
    let b = Bench::new();
    let q = b.node("a");
    let id = q.queue(&ping()).unwrap()["id"].clone();
    let id = id.as_str().unwrap();
    // A claim store that cannot be asked: nothing leaves.
    *b.world.claims_down.lock().unwrap() = true;
    assert_eq!(q.attempt(id).await, Attempted::Deferred);
    *b.world.claims_down.lock().unwrap() = false;
    // A process that claimed the attempt and died.
    let taken = Out(b.world.clone());
    let value = format!("{id}:1:1");
    let realm = sts_core::realm::current_id();
    let lease = taken
        .claim(KIND.attempt_scope, &value, &realm, 9000.0)
        .await;
    assert!(lease.is_ok());
    assert_eq!(q.sweep(&run()).await["attempted"], 1);
    assert_eq!(b.world.sent(), 0, "its lease stands");
    b.world.later(9001);
    q.sweep(&run()).await;
    assert_eq!(b.world.sent(), 1);
    // What ended long ago goes, and what nobody could send in time ends.
    let late = q.queue(&ping()).unwrap()["id"].clone();
    let kept = b.settings.value_of(KIND.settings.retention_s).as_int();
    b.world.later(kept as u64 * 1000 + 1);
    let swept = q.sweep(&run()).await;
    assert_eq!((&swept["dead"], &swept["removed"]), (&json!(1), &json!(1)));
    let rows = q.rows(&Listed::default());
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["id"], late);
    assert_eq!(rows[0]["errorCode"], codes::STS_OAUTH_0718.as_str());
}

/// A process that stopped after it sent and before it recorded what came of
/// it: the next sweep, on another node, sends the same thing again.
#[tokio::test]
async fn what_a_dead_process_sent_is_sent_again_the_same() {
    let b = Bench::new();
    let (one, two) = (b.node("a"), b.node("b"));
    let id = one.queue(&ping()).unwrap()["id"].clone();
    let id = id.as_str().unwrap();
    b.world.unanswered.store(true, Ordering::SeqCst);
    tokio::select! {
        biased;
        came = one.attempt(id) => panic!("it was answered: {came:?}"),
        () = settled() => {}
    }
    // The process is gone: its attempt was dropped where it waited.
    assert_eq!(b.world.sent(), 1);
    b.world.unanswered.store(false, Ordering::SeqCst);
    two.sweep(&run()).await;
    assert_eq!(b.world.sent(), 1, "the lease stands");
    b.world.later(3_600_000);
    two.sweep(&run()).await;
    let sent = b.world.sent.lock().unwrap().clone();
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0], sent[1], "with its jti");
    assert_eq!(*b.world.ended.lock().unwrap(), [("sent".into(), None)]);
}

/// An outcome that comes back after another node took the attempt over is
/// not recorded: the row is that node's.
#[tokio::test]
async fn an_outcome_whose_fence_is_gone_is_not_recorded() {
    let b = Bench::new();
    let (one, two) = (b.node("a"), b.node("b"));
    let id = one.queue(&ping()).unwrap()["id"].clone();
    let id = id.as_str().unwrap().to_string();
    // The late one was accepted, the second is told to try again.
    b.answers(&[Ok(503), Ok(204)]);
    b.world.unanswered.store(true, Ordering::SeqCst);
    let late = tokio::spawn({
        let (one, id) = (one.clone(), id.clone());
        async move { one.attempt(&id).await }
    });
    settled().await;
    assert_eq!(b.world.sent(), 1);
    b.world.later(3_600_000);
    // The other end answers the second first.
    let hold = b.world.clone();
    let taken = tokio::spawn({
        let (two, id) = (two.clone(), id.clone());
        async move { two.attempt(&id).await }
    });
    settled().await;
    assert_eq!(hold.sent(), 2);
    let fence = b.rows.get(&id).unwrap()["fenceAt"].clone();
    hold.unanswered.store(false, Ordering::SeqCst);
    let (late, taken) = (late.await.unwrap(), taken.await.unwrap());
    assert_eq!(late, Attempted::Elsewhere);
    assert_ne!(taken, Attempted::Elsewhere);
    // One outcome, the second node's, whichever answer it got.
    if let Some(row) = b.rows.get(&id) {
        assert_eq!((&row["fenceAt"], &row["attempts"]), (&fence, &json!(1)));
        assert_eq!(row["holder"], "b");
    }
}
