// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The two sweeps of the shared tables (`cluster.claims-purge` and
//! `cluster.rate-window-purge`, #49 P5), on both engines: what has passed
//! goes, what has not stays, a lapsed ORIGIN claim is kept for a day, and
//! claims and counts made while a sweep runs are neither lost nor refused.

#![allow(clippy::unwrap_used)] // a test file

mod support;

use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_cluster::schedule::{JobSpec, Kind, RunContext, Schedule};
use sts_store::clean_up::{jobs, CLAIMS_JOB, WINDOWS_JOB};
use sts_store::memory::MemoryDriver;
use support::{Engine, Owner, TURN};

async fn run(job: &JobSpec) -> Result<Json, String> {
    let run = job.run.clone().unwrap();
    run(RunContext {
        realm: String::new(),
        run_id: "r".to_string(),
        trigger: "schedule".to_string(),
        params: Json::Null,
        still_owner: Arc::new(|| true),
        now_ms: Arc::new(|| 0.0),
    })
    .await
}

fn off(job: &JobSpec) -> String {
    (job.off.clone().unwrap())("default").unwrap()
}

#[test]
fn both_are_cluster_jobs_of_a_minute_listed_by_every_process() {
    let listed = jobs(None);
    let ids: Vec<&str> = listed.iter().map(|j| j.id.as_str()).collect();
    assert_eq!(ids, [CLAIMS_JOB, WINDOWS_JOB]);
    for job in &listed {
        assert!(matches!(job.kind, Kind::Cluster));
        let Schedule::Every(every) = &job.schedule else {
            panic!("{} is not periodic", job.id);
        };
        assert_eq!(every(), 60_000.0);
    }
    assert_eq!(off(&listed[0]), "no shared claims table in this process");
    assert_eq!(
        off(&listed[1]),
        "no shared rate-limit windows in this process"
    );
    let memory = jobs(Some(Arc::new(MemoryDriver)));
    assert!(!off(&memory[0]).is_empty() && !off(&memory[1]).is_empty());
}

async fn sweeps(engine: Engine) {
    let Some(url) = engine.url() else {
        return;
    };
    let _turn = TURN.lock().await;
    let owner = Owner::new(engine, &url).await;
    owner.clean().await;
    owner.run("DELETE FROM sts_cluster_windows").await;
    let key = match engine {
        Engine::Postgres => "key",
        Engine::Mariadb => "`key`",
    };
    let now = sts_core::time::now_ms_f64() as i64;
    let hour = 60 * 60 * 1000;
    for (scope, name, expires) in [
        ("oauth.code", "past", now - 1000),
        ("oauth.code", "live", now + hour),
        ("persistence.origin", "lapsed", now - hour),
        ("persistence.origin", "old", now - 25 * hour),
    ] {
        owner
            .run(&format!(
                "INSERT INTO sts_cluster_claims (scope, realm, {key}, \
                 reservation, origin, claimed_at, expires_at) VALUES \
                 ('{scope}', '', '{name}', 'r', '', 1, {expires})"
            ))
            .await;
    }
    let driver = engine.driver(&url);
    let [claims, windows] = jobs(Some(driver.clone()));
    assert_eq!((off(&claims), off(&windows)), Default::default());
    // Counted while the sweeps run: every count is counted.
    let mut counting = Vec::new();
    for i in 0..40 {
        let driver = driver.clone();
        counting.push(tokio::spawn(async move {
            driver
                .count_window("test", "", &format!("k{}", i % 4), 600_000)
                .await
                .unwrap();
        }));
    }
    driver.count_window("test", "", "done", 1).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    let (a, b) = tokio::join!(run(&claims), run(&windows));
    assert_eq!(a, Ok(json!({ "removed": 2 })), "{engine:?}");
    assert_eq!(b, Ok(json!({ "removed": 1 })), "{engine:?}");
    for one in counting {
        one.await.unwrap();
    }
    let mut left = owner
        .texts(&format!("SELECT {key} FROM sts_cluster_claims"))
        .await;
    left.sort();
    assert_eq!(left, ["lapsed", "live"], "{engine:?}");
    assert_eq!(owner.count("sts_cluster_windows").await, 4);
    owner.run("DELETE FROM sts_cluster_windows").await;
    owner.clean().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_sweeps_what_has_passed() {
    sweeps(Engine::Postgres).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mariadb_sweeps_what_has_passed() {
    sweeps(Engine::Mariadb).await;
}
