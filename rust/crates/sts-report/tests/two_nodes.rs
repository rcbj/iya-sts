// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! TWO NODES RUN THE REPORTS OF ONE REALM, on both engines, with units of
//! work and without: a job runs once wherever it is drained, a schedule's
//! occurrence is queued once, a run that is somebody's is left alone and one
//! that is nobody's is failed and not run again, and a result is there whole
//! or not at all.

#![allow(clippy::unwrap_used)] // a test file

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Map, Value as Json};
use sts_cluster::membership::{ClusterStore, StoreClaims};
use sts_cluster::scheduler::Claims;
use sts_core::mode::Mode;
use sts_core::realm::{RealmRegistry, SettingsEnvironment};
use sts_core::realm_lifecycle::RealmLifecycle;
use sts_core::realm_store::StoreHandles;
use sts_core::settings::Settings;
use sts_core::unit::{Ended, Units};
use sts_guards::databases::Database;
use sts_report::artifacts::Artifacts;
use sts_report::catalog::Catalog;
use sts_report::jobs::{Given, Parts, Reports, Save, Submit};
use sts_report::limits::Limits;
use sts_report::query::Plan;
use sts_report::rights::{Rights, RightsPorts};
use sts_report::rows::Rows;
use sts_report::runs::{Control, Group, Halt, Pass, Ports, Sent};
use sts_report::staging::Staging;
use sts_store::mariadb::MariadbDriver;
use sts_store::persistence::{MemoryDirectory, Persistence, StoreMode};
use sts_store::postgres::PostgresDriver;
use sts_store::unit_commit::{Commits, UnitCommits};
use sts_store::Driver;
use tokio::runtime::Handle;

const KEK: &str =
    "abababababababababababababababababababababababababababababababab";
const OWNER: &str = "urn:uuid:0b7bd1f4-64f4-4f0e-9a4e-6b0f6b0f6b0f";

/// The tests share two databases.
static TURN: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// What the two nodes did, together.
#[derive(Default)]
struct Seen {
    /// How often a source was read.
    reads: AtomicUsize,
    rows: AtomicUsize,
    audited: Mutex<Vec<Json>>,
    /// While set, a read goes on until it is stopped.
    long: AtomicBool,
}

impl Seen {
    fn audited(&self, action: &str) -> usize {
        let all = self.audited.lock().unwrap();
        all.iter().filter(|row| row["action"] == action).count()
    }
}

struct Everybody;

impl RightsPorts for Everybody {
    fn effective_roles(&self, _: &Json, _: &[String]) -> Json {
        json!({})
    }
    fn held_roles(&self, _: &str, _: bool, _: &str) -> Vec<String> {
        vec!["REPORT_USE".into()]
    }
    fn name_for_subject(&self, _: &str, _: &str) -> String {
        "ann".into()
    }
    fn realm_exists(&self, _: &str) -> bool {
        true
    }
    fn group_exists(&self, _: &str) -> bool {
        true
    }
    fn check(&self, _: &Json) -> Result<(), String> {
        Ok(())
    }
}

struct Reads(Arc<Seen>);

impl Ports for Reads {
    fn record(&self, row: &Json) {
        self.0.audited.lock().unwrap().push(row.clone());
    }
    fn read(
        &self,
        _: &Plan,
        rows: &mut Rows<'_>,
        control: &Control<'_>,
    ) -> Result<(), Halt> {
        self.0.reads.fetch_add(1, Ordering::SeqCst);
        while self.0.long.load(Ordering::SeqCst) {
            control.check()?;
            std::thread::sleep(Duration::from_millis(5));
        }
        for n in 0..self.0.rows.load(Ordering::SeqCst) {
            let mut row = Map::new();
            row.insert("username".into(), json!(format!("person-{n:06}")));
            rows.take(&row);
        }
        Ok(())
    }
    fn realm_name(&self) -> String {
        "Default".into()
    }
    fn prefix(&self) -> String {
        String::new()
    }
    fn owner_disabled(&self, _: &str, _: &str) -> bool {
        false
    }
    fn groups(&self, _: &[String]) -> Vec<Group> {
        Vec::new()
    }
    fn send(&self, _: &str, _: &Json) -> Sent {
        Sent::NotSetUp
    }
}

struct Node {
    persistence: Arc<Persistence>,
    reports: Arc<Reports>,
}

fn kek_file() -> String {
    use std::os::unix::fs::PermissionsExt;
    static PATH: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    PATH.get_or_init(|| {
        let name = format!("sts-report-kek-{}", std::process::id());
        let path = std::env::temp_dir().join(name);
        std::fs::write(&path, KEK).unwrap();
        let mode = std::fs::Permissions::from_mode(0o600);
        std::fs::set_permissions(&path, mode).unwrap();
        path.to_str().unwrap().to_string()
    })
    .clone()
}

async fn node(
    engine: StoreMode,
    url: &str,
    on: bool,
    seen: &Arc<Seen>,
) -> Node {
    let settings = Arc::new(Settings::new(
        json!({ "mode": "product", "keys": { "kekFile": kek_file() },
                "secrets": { "allowLocalSecrets": true },
                "persistence": { "writeDelay": 0, "coordinate": true,
                                 "atomicUnits": on } }),
        HashMap::new(),
    ));
    let environment = SettingsEnvironment::new(settings.clone(), Vec::new());
    let lifecycle = RealmLifecycle::new(
        Arc::new(RealmRegistry::new(Arc::new(environment))),
        settings.clone(),
        Arc::new(Mode::new(settings.clone())),
    );
    let (driver, cluster): (Arc<dyn Driver>, Arc<dyn ClusterStore>) =
        match engine {
            StoreMode::Postgres => {
                let one = Arc::new(PostgresDriver::new(url, false, 6).unwrap());
                (one.clone(), one)
            }
            _ => {
                let one = MariadbDriver::new(url, false, "", 6).unwrap();
                let one = Arc::new(one);
                (one.clone(), one)
            }
        };
    let handles = StoreHandles::new();
    let persistence = Persistence::new(
        engine,
        Some(driver.clone()),
        settings.clone(),
        lifecycle.clone(),
        Arc::new(MemoryDirectory::default()),
    );
    persistence.attach_minted(handles.clone());
    let units = Units::new(settings.clone());
    units.commit_through(Arc::new(Commits(UnitCommits::new(&persistence))));
    let origin = sts_crypto::random::random_uuid().unwrap();
    let keys = persistence.clone();
    let builds = std::env::temp_dir().join(format!("reports-{origin}"));
    let claims: Arc<dyn Claims> = StoreClaims::new(cluster, &origin);
    let parts = Parts {
        limits: Limits::fixed(json!({ "maxConcurrentPerSubject": 8,
                                      "maxConcurrentPerRealm": 8,
                                      "artifactsPerPerson": 1000 })),
        catalog: Catalog::every().clone(),
        rights: Rights::new(Arc::new(Everybody)),
        ports: Arc::new(Reads(seen.clone())),
        artifacts: Artifacts::new(
            Some(driver),
            Arc::new(move || keys.data_keys()),
        ),
        staging: Staging::new(Arc::new(move || builds.clone())).unwrap(),
        units,
        claims,
        node: origin,
    };
    let reports = Reports::declare(&lifecycle, &handles, parts);
    persistence.start().await.unwrap();
    Node {
        persistence,
        reports,
    }
}

fn query() -> Json {
    json!({ "source": "users", "select": ["username"], "limit": 100_000,
            "format": "csv", "mode": "async" })
}

impl Node {
    fn submit(&self) -> String {
        let document = query();
        let plan = self.reports.validate(&document, None).unwrap();
        let job = self.reports.submit(&Submit {
            owner: OWNER,
            owner_kind: "user",
            owner_realm: "",
            document: &document,
            parameters: None,
            definition: None,
            notify: false,
            because: "asked",
            plan: &plan,
        });
        job.unwrap()["id"].as_str().unwrap().to_string()
    }

    /// What this node did is everybody's.
    async fn told(&self, other: &Node) {
        self.persistence.flush().await.unwrap();
        other.persistence.pull_changes().await.unwrap();
    }

    /// A pass of the scheduler's.
    async fn pass(
        &self,
        at: i64,
        work: impl FnOnce(&Reports, &Pass<'_>) -> Json + Send + 'static,
    ) -> Json {
        let (reports, rt) = (self.reports.clone(), Handle::current());
        let done = tokio::task::spawn_blocking(move || {
            let pass = Pass {
                rt: &rt,
                now: at,
                still_owner: &|| true,
            };
            work(&reports, &pass)
        });
        done.await.unwrap()
    }

    fn status(&self, id: &str) -> String {
        let job = self.reports.job(id).unwrap();
        job["status"].as_str().unwrap().to_string()
    }

    async fn whole(&self, id: &str) -> Option<Vec<u8>> {
        let artifacts = &self.reports.parts().artifacts;
        let one = artifacts.open("default", id).await.unwrap()?;
        let mut out = Vec::new();
        for seq in 0..one.count {
            out.extend(artifacts.piece(&one, seq).await.unwrap());
        }
        assert_eq!(out.len() as u64, one.size);
        assert_eq!(sts_crypto::content_hash::sha256_hex(&out), one.sha256);
        Some(out)
    }
}

fn now() -> i64 {
    sts_core::time::now_ms_f64() as i64
}

async fn two(
    engine: StoreMode,
    on: bool,
) -> Option<(Arc<Node>, Arc<Node>, Arc<Seen>)> {
    let database = match engine {
        StoreMode::Postgres => Database::Postgres,
        _ => Database::Mariadb,
    };
    let url = database.address()?;
    let seen = Arc::new(Seen::default());
    seen.rows.store(3, Ordering::SeqCst);
    let a = Arc::new(node(engine, &url, on, &seen).await);
    // What a run before this one left.
    for map in [a.reports.jobs(|_| true), a.reports.definitions(|_| true)] {
        for row in map {
            let id = row["id"].as_str().unwrap();
            if row["status"].is_string() {
                a.reports.cancel(id, "").unwrap();
            } else {
                let gone = || a.reports.remove(id, "").unwrap();
                tokio::task::block_in_place(gone);
            }
        }
    }
    let year = 366 * 24 * 60 * 60 * 1000;
    a.pass(now() + year, |r, pass| r.retain(pass)).await;
    a.persistence.flush().await.unwrap();
    let b = Arc::new(node(engine, &url, on, &seen).await);
    seen.audited.lock().unwrap().clear();
    Some((a, b, seen))
}

/// Pulls what each does into the other, as the change-log job does.
fn joined(a: &Arc<Node>, b: &Arc<Node>) -> tokio::task::JoinHandle<()> {
    let (a, b) = (a.clone(), b.clone());
    tokio::spawn(async move {
        loop {
            a.told(&b).await;
            b.told(&a).await;
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
}

async fn eventually(what: &str, holds: impl Fn() -> bool) {
    for _ in 0..500 {
        if holds() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("{what}: not in ten seconds");
}

async fn each_job_once(engine: StoreMode, on: bool) {
    let Some((a, b, seen)) = two(engine, on).await else {
        return;
    };
    let ids: Vec<String> = (0..6).map(|_| a.submit()).collect();
    a.told(&b).await;
    let (one, other) = tokio::join!(
        a.pass(now(), |r, pass| r.drain(pass)),
        b.pass(now(), |r, pass| r.drain(pass)),
    );
    a.told(&b).await;
    b.told(&a).await;
    let started = |n: &Json| n["started"].as_i64().unwrap();
    assert_eq!(started(&one) + started(&other), 6, "{one} {other}");
    assert_eq!(seen.reads.load(Ordering::SeqCst), 6);
    assert_eq!(seen.audited("report.job.complete"), 6);
    let mut first = None;
    for id in &ids {
        for node in [&a, &b] {
            assert_eq!(node.status(id), "completed");
            let bytes = node.whole(id).await.unwrap();
            assert_eq!(first.get_or_insert(bytes.clone()), &bytes);
        }
    }
    // The tallies are the two nodes' together, by the next pass.
    a.pass(now(), |r, pass| r.retain(pass)).await;
    assert_eq!(a.reports.held_by(OWNER).0, 6);
}

async fn a_large_result(engine: StoreMode, on: bool) {
    let Some((a, b, seen)) = two(engine, on).await else {
        return;
    };
    seen.rows.store(100_000, Ordering::SeqCst);
    let id = a.submit();
    a.pass(now(), |r, pass| r.drain(pass)).await;
    a.told(&b).await;
    let one = b.reports.parts().artifacts.open("default", &id).await;
    assert_eq!(one.unwrap().unwrap().count, 2);
    let bytes = b.whole(&id).await.unwrap();
    assert!(bytes.ends_with(b"person-099999\r\n"), "{engine:?}");
    // Past its time it is gone for both, and its job says so.
    let later = now() + 86_400_000 + 60_000;
    let done = b.pass(later, |r, pass| r.retain(pass)).await;
    assert_eq!(done["expired"], 1);
    b.told(&a).await;
    assert_eq!(a.status(&id), "expired");
    assert!(a.whole(&id).await.is_none());
    assert_eq!(b.reports.held_by(OWNER), (0, 0));
}

async fn stopped_from_the_other_node(engine: StoreMode, on: bool) {
    let Some((a, b, seen)) = two(engine, on).await else {
        return;
    };
    seen.long.store(true, Ordering::SeqCst);
    let id = a.submit();
    let joins = joined(&a, &b);
    let runs = {
        let a = a.clone();
        tokio::spawn(
            async move { a.pass(now(), |r, pass| r.drain(pass)).await },
        )
    };
    eventually("b hears that it runs", || {
        b.reports
            .job(&id)
            .is_some_and(|job| job["status"] == "running")
    })
    .await;
    // Somebody's: b neither runs it again nor calls it lost.
    let drained = b.pass(now(), |r, pass| r.drain(pass)).await;
    assert_eq!(drained["started"], 0);
    assert_eq!(b.status(&id), "running");
    let asked = b.reports.cancel(&id, OWNER).unwrap();
    assert_eq!(asked["status"], "running");
    assert_eq!(runs.await.unwrap()["started"], 1);
    eventually("both know that it was stopped", || {
        a.status(&id) == "cancelled" && b.status(&id) == "cancelled"
    })
    .await;
    joins.abort();
    assert!(a.whole(&id).await.is_none());
    assert_eq!(seen.reads.load(Ordering::SeqCst), 1);
}

async fn one_that_nobody_runs(engine: StoreMode, on: bool) {
    let Some((a, b, seen)) = two(engine, on).await else {
        return;
    };
    // A run that never answers, as of a process that was stopped: its
    // claim is there, and lapses.
    seen.long.store(true, Ordering::SeqCst);
    let id = a.submit();
    let runs = {
        let a = a.clone();
        tokio::spawn(
            async move { a.pass(now(), |r, pass| r.drain(pass)).await },
        )
    };
    eventually("it runs", || a.status(&id) == "running").await;
    a.told(&b).await;
    let held = b.pass(now(), |r, pass| r.retain(pass)).await;
    assert_eq!(held["failed"], 0);
    let claims = &b.reports.parts().claims;
    assert!(claims
        .is_claimed("report.run", &id, "default")
        .await
        .unwrap());
    // What a stopped process's lapses into: nobody holds it.
    let url = match engine {
        StoreMode::Postgres => Database::Postgres,
        _ => Database::Mariadb,
    };
    lapse(engine, &url.address().unwrap()).await;
    let failed = b.pass(now(), |r, pass| r.retain(pass)).await;
    assert_eq!(failed["failed"], 1);
    let drained = b.pass(now(), |r, pass| r.drain(pass)).await;
    assert_eq!(drained["started"], 0, "it is not run a second time");
    b.told(&a).await;
    seen.long.store(false, Ordering::SeqCst);
    runs.await.unwrap();
    a.told(&b).await;
    for node in [&a, &b] {
        assert_eq!(node.status(&id), "failed");
        assert!(node.whole(&id).await.is_none());
    }
    assert_eq!(seen.audited("report.job.complete"), 0);
}

/// Every claim is past its time.
async fn lapse(engine: StoreMode, url: &str) {
    let sql = "UPDATE sts_cluster_claims SET expires_at = 1 \
               WHERE scope = 'report.run'";
    if engine == StoreMode::Postgres {
        use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
        let mut tls = SslConnector::builder(SslMethod::tls()).unwrap();
        tls.set_verify(SslVerifyMode::NONE);
        let tls = postgres_openssl::MakeTlsConnector::new(tls.build());
        let (client, connection) =
            tokio_postgres::connect(url, tls).await.unwrap();
        tokio::spawn(connection);
        assert!(client.execute(sql, &[]).await.unwrap() > 0);
    } else {
        use mysql_async::prelude::Queryable;
        let ssl = mysql_async::SslOpts::default()
            .with_danger_accept_invalid_certs(true)
            .with_danger_skip_domain_validation(true);
        let opts = mysql_async::OptsBuilder::from_opts(
            mysql_async::Opts::from_url(url).unwrap(),
        )
        .prefer_socket(false)
        .ssl_opts(Some(ssl));
        let mut conn = mysql_async::Conn::new(opts).await.unwrap();
        conn.query_drop(sql).await.unwrap();
        assert!(conn.affected_rows() > 0);
    }
}

async fn an_occurrence_once(engine: StoreMode, on: bool) {
    let Some((a, b, _)) = two(engine, on).await else {
        return;
    };
    let saved = a.reports.save(&Save {
        id: None,
        name: "every minute",
        owner: OWNER,
        application: false,
        owner_realm: "",
        document: &query(),
        parameters: Given::Kept,
        schedule: "* * * * *",
        schedule_enabled: true,
        notify: false,
    });
    let id = saved.unwrap()["id"].as_str().unwrap().to_string();
    a.told(&b).await;
    let at = now();
    let (one, other) = tokio::join!(
        a.pass(at, |r, pass| r.schedule(pass)),
        b.pass(at, |r, pass| r.schedule(pass)),
    );
    let queued = |n: &Json| n["enqueued"].as_i64().unwrap();
    assert_eq!(queued(&one) + queued(&other), 1, "{one} {other}");
    a.told(&b).await;
    b.told(&a).await;
    for node in [&a, &b] {
        let jobs = node.reports.jobs(|job| job["definitionId"] == id);
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0]["queuedBecause"], "schedule");
    }
    // The next one finds the last still waiting, and is spent by it.
    let next = b.pass(at + 60_000, |r, pass| r.schedule(pass)).await;
    assert_eq!(next["enqueued"], 0);
    let row = b.reports.definition(&id).unwrap();
    assert!(row["lastSlot"].as_i64().unwrap() > at);
}

/// A person edits a definition while its occurrence is queued: neither is
/// refused, and what each wrote is held.
async fn an_edit_and_an_occurrence(engine: StoreMode, on: bool) {
    let Some((a, _, _)) = two(engine, on).await else {
        return;
    };
    let save = |id: Option<&str>, name: &str| {
        let ask = Save {
            id,
            name,
            owner: OWNER,
            application: false,
            owner_realm: "",
            document: &query(),
            parameters: Given::Kept,
            schedule: "* * * * *",
            schedule_enabled: true,
            notify: false,
        };
        tokio::task::block_in_place(|| a.reports.save(&ask)).unwrap()
    };
    let id = save(None, "first")["id"].as_str().unwrap().to_string();
    let (edited, wait) = tokio::sync::oneshot::channel();
    let edit = async {
        save(Some(&id), "second");
        edited.send(()).unwrap();
        // In which the schedule would write it, and end first.
        tokio::time::sleep(Duration::from_millis(300)).await;
    };
    let at = now();
    let units = &a.reports.parts().units;
    let (ended, queued) =
        tokio::join!(units.run("an edit", edit, |()| true), async {
            wait.await.unwrap();
            a.pass(at, |r, pass| r.schedule(pass)).await
        });
    assert!(matches!(ended, Ended::Committed(())), "{ended:?}");
    assert_eq!(queued["enqueued"], 1);
    let row = a.reports.definition(&id).unwrap();
    assert_eq!(row["name"], "second");
    assert!(row["lastSlot"].as_i64().is_some(), "{row}");
}

macro_rules! on_both {
    ($($name:ident)*) => { $(
        mod $name {
            use super::*;

            async fn all(engine: StoreMode) {
                let _turn = TURN.lock().await;
                for on in [true, false] {
                    super::$name(engine, on).await;
                }
            }

            #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
            async fn postgres() {
                all(StoreMode::Postgres).await;
            }

            #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
            async fn mariadb() {
                all(StoreMode::Mariadb).await;
            }
        }
    )* };
}

on_both! {
    each_job_once
    a_large_result
    stopped_from_the_other_node
    one_that_nobody_runs
    an_occurrence_once
    an_edit_and_an_occurrence
}
