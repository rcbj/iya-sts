// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A change of a person's risk whose reactions cannot be decided: it is
//! owed, across a restart, and answered once by several nodes. On this
//! process's own rows and on each database.

#![allow(clippy::unwrap_used)] // a test file

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value as Json};
use sts_core::realm::{self, Realm};
use sts_core::settings::Settings;
use sts_guards::databases::Database;
use sts_risk::catalogue::Download;
use sts_risk::datasets::Datasets;
use sts_risk::engine::{
    Change, ClonedKey, Decided, Engine, EnginePorts, LiveSession, Risk,
};
use sts_risk::ports::{AccessReview, DatasetPorts, MdsVerdict, PortFuture};
use sts_risk::store::RiskStore;
use sts_store::mariadb::MariadbDriver;
use sts_store::postgres::PostgresDriver;
use sts_store::Driver;
use sts_threads::blocking::BlockingThreads;

/// The service every node of a test is part of.
struct World {
    realm: Arc<Realm>,
    /// How far this world's clock is ahead.
    ahead: AtomicI64,
    /// A reaction that is being taken does not come to its end.
    slow: AtomicBool,
    /// The policy cannot be asked.
    policy_down: AtomicBool,
    /// Conditional access cannot be asked.
    access_down: AtomicBool,
    /// What is not decided although the policy is there.
    half: Mutex<String>,
    asked: AtomicU64,
    looked: AtomicU64,
    called: AtomicU64,
    /// How often each reaction was taken.
    taken: Mutex<BTreeMap<String, u64>>,
    audited: Mutex<Vec<Json>>,
}

struct Ports(Arc<World>);

impl EnginePorts for Ports {
    fn now_ms(&self) -> i64 {
        let ahead = self.0.ahead.load(Ordering::SeqCst);
        chrono::Utc::now().timestamp_millis() + ahead
    }
    fn sealed(&self) -> bool {
        true
    }
    fn keyed_digest(&self, _: &str, text: &str) -> Option<String> {
        Some(text.to_string())
    }
    fn seal_address(&self, _: &str) -> String {
        String::new()
    }
    fn observes_risk_only(&self) -> bool {
        false
    }
    fn is_internal(&self, _: &str) -> bool {
        false
    }
    fn holds_device(&self, _: &str) -> bool {
        false
    }
    fn set_device_level(
        &self,
        _: &str,
        _: &str,
        _: &str,
    ) -> Result<(), String> {
        Ok(())
    }
    fn held_by(&self, _: &str) -> Option<Vec<String>> {
        None
    }
    fn held_before(&self, _: &str, _: i64) -> Result<Vec<String>, String> {
        Err("no change here spares a session".into())
    }
    fn decide(&self, change: &Change) -> Result<Decided, String> {
        assert_eq!(realm::current_id(), self.0.realm.id);
        assert_eq!((&*change.username, &*change.level), ("ann", "HIGH"));
        self.0.asked.fetch_add(1, Ordering::SeqCst);
        if self.0.policy_down.load(Ordering::SeqCst) {
            return Err("the store does not answer".into());
        }
        Ok(Decided {
            reactions: vec!["risk-announce".into(), "risk-end-sessions".into()],
            policy: "risk-response".into(),
            undecided: self.0.half.lock().unwrap().clone(),
        })
    }
    fn stays_owed(&self) {
        self.0.called.fetch_add(1, Ordering::SeqCst);
    }
    fn realm(&self, id: &str) -> Option<Arc<Realm>> {
        (id == self.0.realm.id).then(|| self.0.realm.clone())
    }
    fn take<'a>(
        &'a self,
        reaction: &'a str,
        _: &'a Change,
    ) -> PortFuture<'a, Result<(), String>> {
        let mut taken = self.0.taken.lock().unwrap();
        *taken.entry(reaction.to_string()).or_default() += 1;
        Box::pin(async {
            while self.0.slow.load(Ordering::SeqCst) {
                tokio::task::yield_now().await;
            }
            Ok(())
        })
    }
    fn audit(&self, event: Json) {
        self.0.audited.lock().unwrap().push(event);
    }
    fn live_sessions(&self) -> Vec<LiveSession> {
        Vec::new()
    }
    fn adopt(&self, _: &str, _: &Risk) -> bool {
        false
    }
}

impl AccessReview for Ports {
    fn reevaluate(&self, username: &str, _: &str) -> Result<(), String> {
        assert_eq!(username, "ann");
        self.0.looked.fetch_add(1, Ordering::SeqCst);
        if self.0.access_down.load(Ordering::SeqCst) {
            return Err("the store does not answer".into());
        }
        Ok(())
    }
}

impl DatasetPorts for Ports {
    fn now_ms(&self) -> i64 {
        EnginePorts::now_ms(self)
    }
    fn host(&self) -> String {
        "a-host".into()
    }
    fn realm_exists(&self, _: &str) -> bool {
        true
    }
    fn audit(&self, _: Json) {}
    fn fetch<'a>(
        &'a self,
        _: &'static Download,
        _: &'a str,
        _: u64,
    ) -> PortFuture<'a, Result<Vec<u8>, String>> {
        Box::pin(async { Err("nothing is fetched here".into()) })
    }
    fn verify_mds<'a>(
        &'a self,
        _: &'a str,
        _: bool,
    ) -> PortFuture<'a, MdsVerdict> {
        Box::pin(async { MdsVerdict::default() })
    }
    fn android_list_activated(&self, _: &str) {}
}

impl World {
    fn new() -> Arc<World> {
        let id = sts_crypto::random::random_uuid().unwrap();
        Arc::new(World {
            realm: Arc::new(Realm {
                id: format!("r{}", &id[..18]),
                ..Realm::default_realm()
            }),
            ahead: AtomicI64::new(0),
            slow: AtomicBool::new(false),
            policy_down: AtomicBool::new(true),
            access_down: AtomicBool::new(false),
            half: Mutex::default(),
            asked: AtomicU64::new(0),
            looked: AtomicU64::new(0),
            called: AtomicU64::new(0),
            taken: Mutex::default(),
            audited: Mutex::default(),
        })
    }

    /// A node of it that has just started.
    fn node(self: &Arc<World>, store: Arc<RiskStore>) -> Arc<Engine> {
        let on = json!({ "risk": { "assessSignIns": true } });
        let settings = Arc::new(Settings::new(on, HashMap::new()));
        let ports = Arc::new(Ports(self.clone()));
        let threads = BlockingThreads::new(2);
        let datasets = Datasets::new(
            settings.clone(),
            store.clone(),
            ports.clone(),
            threads,
            None,
        );
        let followed: Arc<dyn AccessReview> = ports.clone();
        Engine::new(
            settings,
            store,
            datasets,
            ports,
            (None, Some(followed)),
            None,
        )
    }

    /// Somebody's security key is a clone: the level is HIGH.
    async fn endangered(&self, node: &Arc<Engine>, subject: &str) {
        let found = ClonedKey {
            subject: subject.to_string(),
            username: "ann".into(),
            evidence: String::new(),
            announced: false,
        };
        let done = node.authenticator_compromised(found);
        assert!(realm::run(self.realm.clone(), done).await);
    }

    /// Whoever made a change has had the time to answer it.
    fn later(&self) {
        self.ahead.fetch_add(10_000, Ordering::SeqCst);
    }

    fn times(&self, reaction: &str) -> u64 {
        let taken = self.taken.lock().unwrap();
        taken.get(reaction).copied().unwrap_or(0)
    }
}

async fn until(what: &str, so: impl Fn() -> bool) {
    let wait = async {
        while !so() {
            tokio::task::yield_now().await;
        }
    };
    let done = tokio::time::timeout(Duration::from_secs(30), wait).await;
    assert!(done.is_ok(), "{what}");
}

/// Two nodes' stores, opened anew each time it is asked.
async fn stores(
    of: Option<Database>,
    own: &Arc<RiskStore>,
) -> [Arc<RiskStore>; 2] {
    let Some(of) = of else {
        return [own.clone(), own.clone()];
    };
    let url = of.address().unwrap();
    let mut out = Vec::new();
    for _ in 0..2 {
        let (driver, name): (Arc<dyn Driver>, _) = if of == Database::Mariadb {
            let driver = MariadbDriver::new(&url, false, "", 4).unwrap();
            (Arc::new(driver), "mariadb")
        } else {
            let driver = PostgresDriver::new(&url, false, 4).unwrap();
            (Arc::new(driver), "postgres")
        };
        driver.open().await.unwrap();
        out.push(Arc::new(RiskStore::new(Some(driver), name)));
    }
    out.try_into().ok().unwrap()
}

/// Every store there is, one test at a time: a look at what is owed is at
/// the whole table.
async fn on_every_store(
    work: impl AsyncFn(&str, Option<Database>, Arc<RiskStore>),
) {
    static ONE_AT_A_TIME: tokio::sync::Mutex<()> =
        tokio::sync::Mutex::const_new(());
    let _turn = ONE_AT_A_TIME.lock().await;
    let own = || Arc::new(RiskStore::new(None, "memory"));
    work("memory", None, own()).await;
    for of in [Database::Postgres, Database::Mariadb] {
        if of.address().is_some() {
            work(&format!("{of:?}"), Some(of), own()).await;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reaction_nobody_could_decide_is_taken_once_when_somebody_can() {
    on_every_store(async |what, of, own| {
        let world = World::new();
        let [first, _] = stores(of, &own).await;
        let node = world.node(first);
        world.endangered(&node, "s1").await;
        until("the failed question asks for the job", || {
            world.called.load(Ordering::SeqCst) == 1
        })
        .await;
        assert_eq!(world.asked.load(Ordering::SeqCst), 1, "{what}");
        assert_eq!(world.looked.load(Ordering::SeqCst), 1, "{what}: asked too");
        assert!(world.taken.lock().unwrap().is_empty(), "{what}");
        assert!(world.audited.lock().unwrap().is_empty(), "{what}");
        let here = world.realm.clone();
        let row = realm::run(here, node.standing_for("s1")).await;
        assert_eq!(row["level"], "HIGH", "{what}: the level is stored");
        drop(node);

        // Both nodes start again, and the policy is still not there.
        let [a, b] = stores(of, &own).await;
        let (a, b) = (world.node(a), world.node(b));
        world.later();
        let minute = a.owed_every_ms();
        for times in [2, 4, 8, 8] {
            let run = a.answer_all_owed().await.unwrap();
            assert_eq!((run.answered, run.owed), (0, 1), "{what}");
            assert_eq!(a.owed_every_ms(), times * minute, "{what}");
        }
        assert!(world.taken.lock().unwrap().is_empty(), "{what}");

        world.policy_down.store(false, Ordering::SeqCst);
        let (x, y) = tokio::join!(a.answer_all_owed(), b.answer_all_owed());
        assert_eq!((x.unwrap().owed, y.unwrap().owed), (0, 0), "{what}");
        for reaction in ["risk-announce", "risk-end-sessions"] {
            assert_eq!(world.times(reaction), 1, "{what}: {reaction}");
        }
        let told = world.audited.lock().unwrap().clone();
        assert!((1..=2).contains(&told.len()), "{what}: {told:?}");
        let run = b.answer_all_owed().await.unwrap();
        assert_eq!((run.answered, run.owed), (0, 0), "{what}");
        assert_eq!(b.owed_every_ms(), 15 * minute, "{what}");
        assert_eq!(world.times("risk-end-sessions"), 1, "{what}");
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_is_owed_is_answered_at_the_persons_next_standing() {
    on_every_store(async |what, of, own| {
        let world = World::new();
        let [a, b] = stores(of, &own).await;
        let (a, b) = (world.node(a), world.node(b));
        world.endangered(&a, "s1").await;
        until("the job is asked for", || {
            world.called.load(Ordering::SeqCst) == 1
        })
        .await;
        // The same level again, at the other node: no change of its own.
        world.policy_down.store(false, Ordering::SeqCst);
        world.later();
        world.endangered(&b, "s1").await;
        until("the sessions are ended", || {
            world.times("risk-end-sessions") == 1
        })
        .await;
        until("nothing is owed", || {
            world.looked.load(Ordering::SeqCst) == 2
        })
        .await;
        assert_eq!(world.times("risk-announce"), 1, "{what}");
        assert_eq!(world.audited.lock().unwrap().len(), 1, "{what}");
    })
    .await;
}

/// Conditional access is asked apart from the reactions, and what was taken
/// is not taken again for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_review_that_failed_is_owed_and_the_reactions_are_not() {
    on_every_store(async |what, of, own| {
        let world = World::new();
        world.policy_down.store(false, Ordering::SeqCst);
        world.access_down.store(true, Ordering::SeqCst);
        let [a, b] = stores(of, &own).await;
        let (a, b) = (world.node(a), world.node(b));
        world.endangered(&a, "s1").await;
        until("the job is asked for", || {
            world.called.load(Ordering::SeqCst) == 1
        })
        .await;
        assert_eq!(world.times("risk-end-sessions"), 1, "{what}");
        world.later();
        let run = b.answer_all_owed().await.unwrap();
        assert_eq!((run.answered, run.owed), (0, 1), "{what}");
        world.access_down.store(false, Ordering::SeqCst);
        let run = b.answer_all_owed().await.unwrap();
        assert_eq!((run.answered, run.owed), (1, 0), "{what}");
        assert_eq!(world.looked.load(Ordering::SeqCst), 3, "{what}");
        assert_eq!(world.asked.load(Ordering::SeqCst), 1, "{what}: decided");
        assert_eq!(world.times("risk-end-sessions"), 1, "{what}");
        assert_eq!(world.audited.lock().unwrap().len(), 1, "{what}");
    })
    .await;
}

/// A policy that says something of one reaction and nothing of another:
/// what it permits is taken, once, and the rest is asked again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_decision_made_in_part_is_owed_and_repeats_nothing() {
    on_every_store(async |what, of, own| {
        let world = World::new();
        world.policy_down.store(false, Ordering::SeqCst);
        *world.half.lock().unwrap() = "the score is not known".into();
        let [a, _] = stores(of, &own).await;
        let a = world.node(a);
        world.endangered(&a, "s1").await;
        until("the job is asked for", || {
            world.called.load(Ordering::SeqCst) == 1
        })
        .await;
        assert_eq!(world.times("risk-end-sessions"), 1, "{what}");
        world.later();
        assert_eq!(a.answer_all_owed().await.unwrap().owed, 1, "{what}");
        world.half.lock().unwrap().clear();
        assert_eq!(a.answer_all_owed().await.unwrap().answered, 1, "{what}");
        assert_eq!(world.times("risk-end-sessions"), 1, "{what}");
    })
    .await;
}

/// A change is left to whoever made it for as long as answering it takes:
/// the job and another node's standing find it, and take no part of it. What
/// was not answered by then is theirs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_change_is_left_to_its_first_attempt() {
    on_every_store(async |what, of, own| {
        let world = World::new();
        world.policy_down.store(false, Ordering::SeqCst);
        world.slow.store(true, Ordering::SeqCst);
        let [a, b] = stores(of, &own).await;
        let (a, b) = (world.node(a), world.node(b));
        let minute = b.owed_every_ms();
        world.endangered(&a, "s1").await;
        until("the first reaction is being taken", || {
            world.times("risk-announce") == 1
        })
        .await;
        for _ in 0..2 {
            let run = b.answer_all_owed();
            let run = tokio::time::timeout(Duration::from_secs(20), run);
            let run = run.await.expect("the job waits for nobody").unwrap();
            assert_eq!((run.answered, run.owed), (0, 1), "{what}");
            assert_eq!(b.owed_every_ms(), minute, "{what}: looked at soon");
        }
        // The same level again, at the other node.
        world.endangered(&b, "s1").await;
        until("the job is asked for", || {
            world.called.load(Ordering::SeqCst) == 1
        })
        .await;
        assert_eq!(world.asked.load(Ordering::SeqCst), 1, "{what}");
        assert_eq!(world.times("risk-end-sessions"), 0, "{what}");

        world.slow.store(false, Ordering::SeqCst);
        until("the first attempt answers all of it", || {
            world.looked.load(Ordering::SeqCst) == 1
        })
        .await;
        let told = world.audited.lock().unwrap().clone();
        assert_eq!(told.len(), 1, "{what}: {told:?}");
        let said = told[0]["summary"].as_str().unwrap();
        let both = "taken: risk-announce, risk-end-sessions";
        assert!(said.contains(both), "{what}: {said}");

        // It is done when it has said so to the store, which is after what
        // is seen here: until then the job would take it up below.
        let said_so = async {
            while b.answer_all_owed().await.unwrap().owed > 0 {
                tokio::task::yield_now().await;
            }
        };
        let done = tokio::time::timeout(Duration::from_secs(30), said_so).await;
        assert!(done.is_ok(), "{what}: nothing is owed any more");

        // Another person's, which nobody comes back to.
        world.policy_down.store(true, Ordering::SeqCst);
        world.endangered(&a, "s2").await;
        until("the job is asked for", || {
            world.called.load(Ordering::SeqCst) == 2
        })
        .await;
        world.policy_down.store(false, Ordering::SeqCst);
        world.later();
        let run = b.answer_all_owed().await.unwrap();
        assert_eq!((run.answered, run.owed), (1, 0), "{what}");
        assert_eq!(world.times("risk-end-sessions"), 2, "{what}");
    })
    .await;
}
