// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `/admin-api/scheduler` over a started runtime.

#![allow(clippy::unwrap_used)] // tests

use std::collections::HashSet;

use serde_json::{json, Value as Json};
use sts_cluster::schedule::{JobSpec, Schedule};
use sts_cluster::scheduler::By;
use sts_core::errors::codes;
use sts_core::realm;
use sts_guards::databases::Database;
use sts_mgmt_api::families::Asked;
use sts_mgmt_api::gate::{Caller, ConsoleOperation};
use sts_mgmt_api::request::Query;
use sts_mgmt_api::setup::Answered;
use sts_store::mariadb::MariadbDriver;
use sts_store::postgres::PostgresDriver;

use super::super::first_start::tests::{product, started, Scratch};
use super::refused_to_a_realm;
use crate::stack::Stack;

/// A service job that may be run by hand and one of each realm's.
const OF_THE_SERVICE: &str = "scheduler.history";
const OF_A_REALM: &str = "ldap.back-link-repair";

async fn service(units: bool) -> Stack {
    started(json!({
        "persistence": { "atomicUnits": units },
        "adminApi": { "authRequired": false },
    }))
    .await
}

/// One operation, for a caller of `of`, `''` for no caller.
fn ask(stack: &Stack, id: &str, sent: Json, of: &str) -> Answered {
    let services = &stack.admin.services;
    let setup = sts_mgmt_api::router::setup(services, realm::DEFAULT_ID);
    let caller = Caller {
        name: "ann".into(),
        realm: of.into(),
        ..Caller::default()
    };
    let query: Query = sent.as_object().unwrap().clone().into_iter().collect();
    let asked = Asked {
        path: "/admin-api/scheduler",
        operation_id: id,
        family: "scheduler",
        action: "nosuch",
        query: &query,
        body: &sent,
        caller: (!of.is_empty()).then_some(&caller),
        base: "https://sts.example.org",
        setup: Some(&setup),
    };
    services.setup_ports.view(&asked).unwrap()
}

/// The answer holds to the model the API checks it against.
fn as_the_model_says(method: &str, path: &str, answer: &Answered) {
    let problem = sts_mgmt_api::answer::problem_of(
        method,
        path,
        answer.status,
        "application/json",
        answer.body.to_string().as_bytes(),
    );
    assert_eq!(problem, None, "{path}: {}", answer.body);
}

fn row<'a>(report: &'a Json, id: &str) -> &'a Json {
    let jobs = report["jobs"].as_array().unwrap();
    jobs.iter().find(|job| job["id"] == id).unwrap()
}

async fn pause(ms: u64) {
    tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
}

/// Ticks until the run has ended, and answers it.
async fn ended(stack: &Stack, run: &str) -> Json {
    for _ in 0..400 {
        stack.scheduler.tick().await;
        let one = ask(stack, "getScheduler", json!({ "run": run }), "").body;
        if !one["detail"]["endedAt"].is_null() {
            return one;
        }
        pause(25).await;
    }
    panic!("{run} did not end");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_job_is_run_by_hand_and_the_report_says_so() {
    for units in [false, true] {
        let stack = service(units).await;
        let every = json!({ "per": "300" });
        let whole = ask(&stack, "getScheduler", every.clone(), "");
        assert_eq!(whole.status, 200);
        as_the_model_says("GET", "/admin-api/scheduler", &whole);
        assert_eq!(whole.body["confinedToRealm"], Json::Null);
        assert!(whole.body["settings"].is_object());
        let ids = whole.body["jobIds"].as_array().unwrap().len();
        assert!(ids > 5 && row(&whole.body, OF_A_REALM)["manual"] == true);

        let queued =
            ask(&stack, "runSchedulerJob", json!({ "job": OF_A_REALM }), "");
        assert_eq!(queued.status, 202, "{}", queued.body);
        // The router takes every code out of an act's answer.
        let mut sent = queued.clone();
        let run = sent.body["run"].as_object_mut().unwrap();
        assert_eq!(run.remove("errorCode"), Some(json!("")));
        as_the_model_says("POST", "/admin-api/scheduler/run", &sent);
        let run = queued.body["runId"].as_str().unwrap().to_string();
        assert_eq!(queued.body["run"]["state"], "queued");
        let one = ended(&stack, &run).await;
        assert_eq!(one["detail"]["state"], "succeeded", "{one}");
        assert_eq!(one["detail"]["trigger"], "manual");
        let after = ask(&stack, "getScheduler", every, "").body;
        let job = row(&after, OF_A_REALM);
        assert!(!job["lastRun"]["endedAt"].is_null(), "{job}");
        // It ran in this slot: the next is the next one's, not overdue.
        assert_eq!(job["nextRunState"], "scheduled", "{job}");

        let page = json!({ "per": "2", "jobsPage": "2", "job": OF_A_REALM });
        let page = ask(&stack, "getScheduler", page, "").body;
        assert_eq!(page["jobs"].as_array().unwrap().len(), 2);
        assert_eq!(page["jobs"][0]["id"], after["jobs"][2]["id"]);
        assert_eq!(page["jobsPaging"]["total"], after["jobsPaging"]["total"]);
        assert_eq!(page["jobIds"], after["jobIds"]);
        let runs = page["runs"].as_array().unwrap();
        assert!(!runs.is_empty());
        assert!(runs.iter().all(|run| run["jobId"] == OF_A_REALM));

        let none = ask(&stack, "runSchedulerJob", json!({ "job": "no" }), "");
        assert_eq!(none.status, 404);
        assert_eq!(none.code, Some(codes::STS_SCHED_0004));
        let alone = ask(&stack, "stepDownScheduler", json!({}), "");
        assert_eq!(alone.status, 400);
        assert_eq!(alone.code, Some(codes::STS_SCHED_0010));
        let unknown = ask(&stack, "", json!({}), "");
        assert_eq!(unknown.code, Some(codes::STS_ADMIN_0012));
        stack.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_realms_own_caller_starts_its_own_jobs_only() {
    let stack = service(false).await;
    let none = serde_json::Map::new();
    let made = stack.lifecycle.create("acme", "", "", "", &none, false);
    made.unwrap();
    for (job, realm, code) in [
        (OF_THE_SERVICE, "acme", codes::STS_SCHED_0007),
        (OF_A_REALM, "default", codes::STS_SCHED_0007),
    ] {
        let sent = json!({ "job": job, "realm": realm });
        let no = ask(&stack, "runSchedulerJob", sent, "acme");
        assert_eq!((no.status, no.code), (400, Some(code)), "{}", no.body);
    }
    let no = ask(&stack, "stepDownScheduler", json!({}), "acme");
    assert_eq!(no.code, Some(codes::STS_SCHED_0007));
    let sent = json!({ "job": OF_A_REALM, "realm": "acme" });
    assert_eq!(ask(&stack, "runSchedulerJob", sent, "acme").status, 202);
    // The gate's own refusal, which comes first.
    let run = ConsoleOperation {
        path: "/admin/scheduler".into(),
        action: "run".into(),
    };
    let asked = |job: &str| {
        let body = json!({ "job": job });
        refused_to_a_realm(&stack.scheduler, &run, Some(&body))
    };
    assert!(asked(OF_THE_SERVICE).is_some());
    assert_eq!(asked(OF_A_REALM), None);

    let sent = json!({ "per": "300" });
    let seen = ask(&stack, "getScheduler", sent, "acme").body;
    assert_eq!(seen["confinedToRealm"], "acme");
    assert!(seen.get("settings").is_none());
    for job in seen["jobs"].as_array().unwrap() {
        let of_the_service = job["scope"] == "service";
        assert!(of_the_service || job["realm"] == "acme", "{job}");
        assert_eq!(job["readOnly"], json!(of_the_service), "{job}");
    }
    stack.stop().await;
}

/// The leader ticks while a request that asked for a run is not at its end:
/// the run is started once the request is stored, and never if it is not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_run_asked_for_in_a_unit_is_started_after_it() {
    let stack = service(true).await;
    for kept in [true, false] {
        let mut run = String::new();
        let act = async {
            let sent = json!({ "job": OF_THE_SERVICE });
            let queued = ask(&stack, "runSchedulerJob", sent, "").body;
            run = queued["runId"].as_str().unwrap().to_string();
            // In a task of its own, as the scheduler's is.
            let jobs = stack.scheduler.clone();
            tokio::spawn(async move { jobs.tick().await })
                .await
                .unwrap();
        };
        stack.units.run("ask", act, |()| kept).await;
        if kept {
            let one = ended(&stack, &run).await;
            assert_eq!(one["detail"]["state"], "succeeded");
        } else {
            stack.scheduler.tick().await;
            assert!(stack.scheduler.find_run(&run).await.is_none());
        }
    }
    stack.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_run_however_many_ask_at_once() {
    let stack = service(false).await;
    // A run that a tick has started waits no more, and the next is another.
    stack.scheduler.stop();
    let go = std::sync::Barrier::new(16);
    let ids: HashSet<String> = std::thread::scope(|all| {
        let asks: Vec<_> = (0..16)
            .map(|_| {
                all.spawn(|| {
                    go.wait();
                    let by = By::default();
                    let params = json!({ "at": "once" });
                    let jobs = &stack.scheduler;
                    jobs.request_run(OF_THE_SERVICE, None, params, &by)
                        .unwrap()
                        .run_id
                })
            })
            .collect();
        asks.into_iter().map(|one| one.join().unwrap()).collect()
    });
    assert_eq!(ids.len(), 1);
    stack.stop().await;
}

fn mode_of(database: Database) -> &'static str {
    match database {
        Database::ServicesMariadb => "mariadb",
        _ => "postgres",
    }
}

/// The key rows of a store that no service has open.
async fn keys_stored(
    files: &std::path::Path,
    over: Option<Database>,
) -> String {
    let Some(database) = over else {
        return std::fs::read_to_string(files.join("data/keys.json")).unwrap();
    };
    let url = database.address().unwrap();
    let driver: std::sync::Arc<dyn sts_store::driver::Driver> =
        if mode_of(database) == "mariadb" {
            let made = MariadbDriver::new(&url, false, "", 2);
            std::sync::Arc::new(made.unwrap())
        } else {
            std::sync::Arc::new(PostgresDriver::new(&url, false, 2).unwrap())
        };
    let held = driver.load_keys().await.unwrap();
    driver.close().await.unwrap();
    format!("{held:?}")
}

/// A run that stores one row when it is let go, over the files of a service
/// that is being stopped. Answers how it is let go, and `keys.json` as it
/// was when the stop returned and as it is once the run has ended.
async fn stopped_during_a_run(
    let_go_first: bool,
    over: Option<Database>,
) -> (String, String) {
    const LATE: &str = "a-late-run";
    let at = Scratch::new(if let_go_first { "ends" } else { "stays" });
    let operator = match over {
        None => product(&at.0),
        Some(database) => {
            // The same at every run: the store keeps what it sealed.
            let kek = at.0.join("kek");
            std::fs::write(&kek, "00".repeat(32)).unwrap();
            json!({ "persistence": {
                        "mode": mode_of(database),
                        "databaseUrl": database.address(),
                        "databaseTlsRejectUnauthorized": false },
                    "keys": { "source": "persisted", "kekProvider": "file",
                              "kekFile": kek } })
        }
    };
    let stack = started(operator).await;
    let (begun, begins) = tokio::sync::oneshot::channel::<()>();
    let (let_go, gone) = tokio::sync::oneshot::channel::<()>();
    let (tell, told) = tokio::sync::oneshot::channel::<()>();
    let once = std::sync::Mutex::new(Some((begun, gone, tell)));
    let driver = stack.persistence.driver().unwrap();
    let mut job =
        JobSpec::new(LATE, "Late", "Stores late.", "a", Schedule::ManualOnly);
    job.run = Some(std::sync::Arc::new(move |_| {
        let (begun, gone, tell) = once.lock().unwrap().take().unwrap();
        let driver = driver.clone();
        Box::pin(async move {
            begun.send(()).unwrap();
            gone.await.unwrap();
            pause(200).await;
            let done = driver.save_keys("late", "of a run").await;
            tell.send(()).unwrap();
            done.map(|()| json!({})).map_err(|e| e.to_string())
        })
    }));
    stack.scheduler.register(job).unwrap();
    let jobs = &stack.scheduler;
    jobs.request_run(LATE, None, json!({}), &By::default())
        .unwrap();
    jobs.tick().await;
    begins.await.unwrap();
    let mut let_go = Some(let_go);
    if let_go_first {
        let_go.take().unwrap().send(()).unwrap();
    }
    stack.stop().await;
    let at_the_stop = keys_stored(&at.0, over).await;
    if let Some(let_go) = let_go {
        let_go.send(()).unwrap();
    }
    told.await.unwrap();
    pause(50).await;
    (at_the_stop, keys_stored(&at.0, over).await)
}

/// What a service writes, it writes before its stop returns: over files, a
/// later write would stand over what the next start has stored.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stop_waits_for_a_run_and_then_nothing_is_stored() {
    let (then, now) = stopped_during_a_run(true, None).await;
    assert!(
        then.contains("of a run"),
        "the stop did not wait for the run"
    );
    assert_eq!(then, now);
    // One that stays longer than a stop waits.
    let (then, now) = stopped_during_a_run(false, None).await;
    assert!(!then.contains("of a run"));
    assert_eq!(then, now, "a run stored after the stop had returned");
    for database in [Database::Services, Database::ServicesMariadb] {
        if database.address().is_none() {
            continue;
        }
        let over = Some(database);
        let (then, now) = stopped_during_a_run(false, over).await;
        assert!(!then.contains("of a run"));
        assert_eq!(then, now, "a run stored after the stop had returned");
    }
}
