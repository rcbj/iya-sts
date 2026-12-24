// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What a job over HTTP cannot show: a clock that is not today's, and the
//! index beside each write.

use sts_core::realm_store::StoreHandles;
use sts_core::settings::Settings;
use sts_store::persistence::{LiveDirectory as _, MemoryDirectory};

use super::*;
use crate::admin_api::{Database, Engine};
use crate::stack::Stack;

const NOW: i64 = 1_830_000_000_000; // 2027-12-28

fn due(days: i64) -> Due {
    due_over(days, Arc::default())
}

fn due_over(days: i64, live: Arc<MemoryDirectory>) -> Due {
    let handles = StoreHandles::new();
    let lifecycle = crate::devices::tests_lifecycle();
    let settings = Settings::new(json!({ SETTING: days }), Default::default());
    Due {
        rows: RealmMap::new(&lifecycle, &handles, StoreSpec::memory()),
        people: LiveIndex::new(live),
        settings: Arc::new(settings),
        owed: Arc::new(|_| {}),
    }
}

fn record(id: &str, time: &str) -> Json {
    json!({ "id": id, "recorded": "2027-01-01T00:00:00Z", "claims": {},
            "verification": { "trust_framework": "f", "time": time,
                              "evidence": [{ "type": "vouch" }] } })
}

fn entry(raw: &[Json]) -> Option<Arc<StoredEntry>> {
    let held = [
        ("uid", "ann".to_string()),
        ("entryuuid", "u-1".to_string()),
        ("stsidaverification", json!(raw).to_string()),
    ];
    Some(Arc::new(StoredEntry {
        dn: "uid=ann,ou=users,dc=x".into(),
        attributes: held
            .into_iter()
            .map(|(name, value)| (name.to_string(), vec![value]))
            .collect(),
        origin: None,
        created_at: None,
        modified_at: None,
    }))
}

fn wrote(
    (due, live): &(Due, Arc<MemoryDirectory>),
    before: Option<Arc<StoredEntry>>,
    after: Option<Arc<StoredEntry>>,
) {
    let key = "uid=ann,ou=users,dc=x".to_string();
    live.apply_entry("default", &key, after.as_deref().cloned());
    due.wrote("default", &[EntryWrite { key, before, after }]);
}

#[test]
fn a_row_follows_the_entry_and_goes_with_it() {
    let live = Arc::<MemoryDirectory>::default();
    let both_of = (due_over(0, live.clone()), live);
    let due = &both_of.0;
    let rows = due.rows.in_realm("default");
    let both = entry(&[
        record("a", "2027-05-06T00:00:00Z"),
        record("b", "2027-03-04T00:00:00Z"),
    ]);
    wrote(&both_of, None, both.clone());
    let row = rows.get("urn:uuid:u-1").unwrap();
    assert_eq!(row["day"], "2027-03-04", "the oldest of the two");
    let shard = row["shard"].as_u64().unwrap();
    assert_eq!(
        filed_under(&row, "urn:uuid:u-1"),
        [format!("v:2027-03-04:{shard:02}")]
    );
    let of_month = rows.get("$dm$2027-03").unwrap();
    assert_eq!(filed_under(&of_month, "$dm$2027-03"), ["h:m"]);
    let of_day = rows.get("$dd$2027-03-04").unwrap();
    let filed = filed_under(&of_day, "$dd$2027-03-04");
    assert_eq!(filed, ["hd:2027-03"]);
    // A rename: the entry gone under one name and there under another.
    let key = String::new();
    due.wrote(
        "default",
        &[
            EntryWrite {
                key: key.clone(),
                before: None,
                after: both.clone(),
            },
            EntryWrite {
                key,
                before: both.clone(),
                after: None,
            },
        ],
    );
    assert!(rows.has("urn:uuid:u-1"));
    wrote(&both_of, both, None);
    assert!(!rows.has("urn:uuid:u-1"));
}

#[test]
fn a_run_reads_what_is_due_and_no_more_than_its_share() {
    let due = due(30);
    let rows = due.rows.in_realm("default");
    let row = |day: &str| json!({ "day": day, "shard": 1, "username": "x" });
    for at in 0..PEOPLE_PER_RUN {
        rows.set(&format!("a{at}"), row("2027-01-01"));
    }
    rows.set("later", row("2027-02-01"));
    rows.set("not-due", row("2027-12-01"));
    let first = due.due(&rows, "2027-11-28");
    assert_eq!(
        (first.rows.len(), first.is_complete),
        (PEOPLE_PER_RUN, false)
    );
    assert_eq!(first.stopped, "2027-02-01");
    rows.set(CURSOR_KEY, json!({ "day": first.stopped }));
    let second = due.due(&rows, "2027-11-28");
    assert_eq!(second.rows.len(), 1);
    assert_eq!(
        (second.stopped.as_str(), second.is_complete),
        ("2027-11-28", true)
    );
}

#[test]
fn nothing_is_filed_where_no_run_will_look() {
    let due = due(30);
    let rows = due.rows.in_realm("default");
    let old = [record("a", "2026-02-03T00:00:00Z")];
    let held = Holder {
        username: "ann".into(),
        oldest: ida::oldest_evidence(&old),
    };
    due.file(&rows, "s", &held, NOW);
    assert_eq!(rows.get("s").unwrap()["day"], day_of(NOW - 30 * DAY_MS));
    assert_eq!(
        rows.get("s").unwrap()["verified"],
        json!(chrono::DateTime::parse_from_rfc3339("2026-02-03T00:00:00Z")
            .unwrap()
            .timestamp_millis())
    );
}

#[test]
fn evidence_goes_and_what_a_claim_stands_on_stays() {
    let cutoff = ida::verified_at(&record("x", "2027-03-01T00:00:00Z"));
    let held = [
        record("old", "2027-03-01T00:00:00Z"),
        record("new", "2027-03-01T00:00:01Z"),
        record("odd", "no time"),
    ];
    let (removed, after) = ida::without_evidence(&held, cutoff, NOW);
    // One whose time does not read goes by when it was recorded.
    assert_eq!(removed, ["old", "odd"]);
    assert_eq!(after[0]["verification"].get("evidence"), None);
    assert_eq!(after[0]["verification"]["trust_framework"], "f");
    assert!(after[0]["evidenceRemoved"].is_string());
    assert_eq!(after[1], held[1]);
}

/// One run of the job in the default realm.
async fn run(stack: &Stack) -> Json {
    let mut jobs = stack.families.jobs().into_iter();
    let job = jobs.find(|job| job.id == JOB).unwrap();
    let context = RunContext {
        realm: "default".into(),
        run_id: "one".into(),
        trigger: "test".into(),
        params: Json::Null,
        still_owner: Arc::new(|| true),
        now_ms: Arc::new(|| chrono::Utc::now().timestamp_millis() as f64),
    };
    job.run.unwrap()(context).await.unwrap()
}

/// Whoever was written while nobody followed the entries (a store read back,
/// a service from before the index) is filed by the realm's first run.
#[tokio::test(flavor = "multi_thread")]
async fn who_was_written_before_anybody_followed_is_filed_by_the_first_run() {
    let operator = json!({ "persistence": { "mode": "memory" } });
    let stack = crate::admin_api::first_start::tests::started(operator).await;
    stack.scheduler.stop();
    let base = stack.registry.base_dn_of(&stack.registry.default_realm());
    let dn = format!("uid=ann,ou=users,{base}");
    let one = entry(&[record("a", "2026-06-01T00:00:00Z")]).unwrap();
    let one = StoredEntry {
        dn: dn.clone(),
        ..(*one).clone()
    };
    // Settled, not written: the follower is not told of it.
    stack
        .directory
        .settle_entry("default", &dn, &mut |_| Some(Some(one.clone())));
    stack.admin.dir.reload();
    let store = stack.handles.handle_for(HANDLE).unwrap();
    let row = || store.access.read("default", "urn:uuid:u-1");
    assert_eq!(row(), None);
    let first = run(&stack).await;
    assert_eq!(first["backfilled"], 1);
    assert_eq!(row().unwrap()["username"], "ann");
    assert_eq!(run(&stack).await["backfilled"], 0);
    stack.stop().await;
}

const PEOPLE: usize = 300;

fn dn_of(stack: &Stack, n: usize) -> String {
    let base = stack.registry.base_dn_of(&stack.registry.default_realm());
    format!("uid=held{n},ou=users,{base}")
}

/// A person whose oldest evidence is of this time.
fn person(stack: &Stack, n: usize, time: &str) -> StoredEntry {
    let mut one = (*entry(&[record("a", time)]).unwrap()).clone();
    one.dn = dn_of(stack, n);
    for (name, value) in [
        ("objectclass", "inetOrgPerson".to_string()),
        ("uid", format!("held{n}")),
        ("entryuuid", format!("0000-{n}")),
    ] {
        one.attributes.insert(name.to_string(), vec![value]);
    }
    one
}

/// One entry written as a door writes it: an operation of its own, told to
/// whoever follows the entries.
async fn write(at: &Stack, one: StoredEntry) {
    let key = one.dn.to_lowercase();
    let work = async {
        at.directory
            .update_entry("default", &key, &mut |_| Some(Some(one.clone())));
        at.persistence.directory_changed(Some(&key));
    };
    let ended = at.units.run("a person", work, |()| true).await;
    assert!(matches!(ended, Ended::Committed(())), "{key}");
}

/// The job files everybody at `runs` while `writes` writes some of them,
/// each once and at any moment of the run; then each row is of the entry
/// that stands, at both.
async fn filed_while_written(runs: &Stack, writes: &Stack) {
    let settle = || async {
        for _ in 0..2 {
            for at in [runs, writes] {
                at.persistence.flush().await.unwrap();
                let read = at.persistence.caught_up(unit::time()).await;
                read.unwrap();
            }
        }
    };
    for n in 0..PEOPLE {
        let one = person(writes, n, "2027-06-01T00:00:00Z");
        write(writes, one).await;
    }
    settle().await;
    let store = runs.handles.handle_for(HANDLE).unwrap();
    for round in 0..8 {
        // The realm's first run again, with nobody filed.
        for (key, _) in store.access.dump("default") {
            store.access.write("default", &key, None).unwrap();
        }
        settle().await;
        let month = round + 1;
        let time = format!("2027-0{month}-02T00:00:00Z");
        let writing = async {
            for n in (0..PEOPLE).step_by(7).rev() {
                let one = person(writes, n, &time);
                write(writes, one).await;
                if n % 3 == 0 {
                    writes.persistence.flush().await.unwrap();
                }
                tokio::task::yield_now().await;
            }
            writes.persistence.flush().await.unwrap();
        };
        let (ran, ()) = tokio::join!(run(runs), writing);
        settle().await;
        assert_eq!(ran["backfilled"], PEOPLE, "round {round}");
        for (node, at) in [("runs", runs), ("writes", writes)] {
            let store = at.handles.handle_for(HANDLE).unwrap();
            for n in 0..PEOPLE {
                let key = dn_of(at, n).to_lowercase();
                let held = at.directory.row("default", &key).unwrap();
                let subject = format!("urn:uuid:0000-{n}");
                let row = store.access.read("default", &subject);
                let row = row.unwrap_or(Json::Null);
                let records = &held.attributes["stsidaverification"][0];
                let records = ida::records_of(records, "");
                let oldest = ida::oldest_evidence(&records);
                let told = format!("at {node}, round {round}, person {n}");
                assert_eq!(row["verified"], json!(oldest), "{told}");
            }
        }
    }
}

/// Stored in the moment between an entry's write and whoever wrote it
/// saying so: the other node has the entry wherever it has the row.
async fn a_row_brings_its_entry(runs: &Stack, writes: &Stack) {
    let time = "2027-03-04T00:00:00Z";
    let one = person(writes, PEOPLE, time);
    let key = one.dn.to_lowercase();
    writes
        .directory
        .update_entry("default", &key, &mut |_| Some(Some(one.clone())));
    writes.persistence.flush().await.unwrap();
    let read = runs.persistence.caught_up(unit::time()).await;
    read.unwrap();
    let store = runs.handles.handle_for(HANDLE).unwrap();
    let subject = format!("urn:uuid:0000-{PEOPLE}");
    assert!(store.access.read("default", &subject).is_some());
    assert!(runs.directory.row("default", &key).is_some());
    // Nobody the job is asked to count.
    writes
        .directory
        .update_entry("default", &key, &mut |_| Some(None));
    writes.persistence.directory_changed(Some(&key));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_person_written_while_the_job_files_them_has_the_later_row() {
    for atomic in [false, true] {
        let stack = crate::admin_api::first_start::tests::started(json!({
            "persistence": { "mode": "memory", "atomicUnits": atomic },
        }))
        .await;
        stack.scheduler.stop();
        filed_while_written(&stack, &stack).await;
        stack.stop().await;
    }
}

/// People are deleted, and written to, while the job takes their evidence
/// off: no request is refused for the job's sake.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_about_a_person_does_not_lose_to_the_job() {
    const SOME: usize = 40;
    let stack = crate::admin_api::first_start::tests::started(json!({
        "persistence": { "mode": "memory", "atomicUnits": true },
        "adminApi": { "authRequired": false },
        "oauth2": { "idaEvidenceRetentionDays": 30 },
        "global": { "publicBaseUrl": "https://sts.example" },
    }))
    .await;
    stack.scheduler.stop();
    for n in 0..SOME {
        write(&stack, person(&stack, n, "2026-06-01T00:00:00Z")).await;
    }
    let is_deleted = |n: usize| n % 2 == 0;
    let asking = async {
        for n in 0..SOME {
            let who = format!("held{n}");
            let (act, body) = if is_deleted(n) {
                ("delete", json!({ "user": who }))
            } else {
                let mail = format!("{who}@sts.example");
                ("set-mail", json!({ "user": who, "mail": mail }))
            };
            let path = format!("/admin-api/users/{act}");
            let ask = axum::http::Request::post(path)
                .header("host", "sts.example")
                .header("content-type", "application/json")
                .body(axum::body::Body::from(body.to_string()));
            let sent = tower::ServiceExt::oneshot(stack.router(), ask.unwrap());
            let answer = sent.await.unwrap();
            let status = answer.status();
            let said = axum::body::to_bytes(answer.into_body(), 1 << 20);
            let said = said.await.unwrap();
            let said = String::from_utf8_lossy(&said);
            assert_eq!(status, 200, "{act} {n}: {said}");
        }
    };
    let (ran, ()) = tokio::join!(run(&stack), asking);
    assert_eq!(ran["failed"], 0, "{ran}");
    let again = run(&stack).await;
    assert_eq!(again["failed"], 0, "{again}");
    for n in 0..SOME {
        let key = dn_of(&stack, n).to_lowercase();
        let held = stack.directory.row("default", &key);
        assert_eq!(held.is_none(), is_deleted(n), "{n}");
        if let Some(held) = held {
            let records = &held.attributes["stsidaverification"][0];
            let records = ida::records_of(records, "");
            assert_eq!(ida::oldest_evidence(&records), None, "{n}");
        }
    }
    stack.stop().await;
}

/// The same with the job at one node and the writer at another, of one
/// database.
#[tokio::test(flavor = "multi_thread")]
async fn a_person_written_at_another_node_has_the_later_row() {
    let drawn = sts_crypto::random::random_uuid().unwrap();
    let kek = std::env::temp_dir().join(format!("sts-ida-kek-{drawn}"));
    std::fs::write(&kek, "00".repeat(32)).unwrap();
    for (engine, mode) in
        [(Engine::Postgres, "postgres"), (Engine::Mariadb, "mariadb")]
    {
        for atomic in [false, true] {
            let Some(own) = Database::new(engine).await else {
                continue;
            };
            let node = |name: &str| {
                crate::admin_api::first_start::tests::started(json!({
                    "persistence": { "mode": mode, "databaseUrl": own.url,
                        "atomicUnits": atomic,
                        "databaseTlsRejectUnauthorized": false },
                    "global": { "publicBaseUrl": "https://sts.example" },
                    "cluster": { "mode": "active-active", "nodeName": name },
                    "keys": { "source": "persisted", "kekProvider": "file",
                              "kekFile": kek.to_str().unwrap() },
                }))
            };
            let one = node("one").await;
            let two = node("two").await;
            one.scheduler.stop();
            two.scheduler.stop();
            eprintln!("{mode}, units {atomic}");
            if !atomic {
                a_row_brings_its_entry(&one, &two).await;
            }
            filed_while_written(&one, &two).await;
            one.stop().await;
            two.stop().await;
        }
    }
    std::fs::remove_file(kek).unwrap();
}
