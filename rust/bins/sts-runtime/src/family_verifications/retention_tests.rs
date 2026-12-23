// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What a job over HTTP cannot show: a clock that is not today's, and the
//! index beside each write.

use sts_core::realm_store::StoreHandles;
use sts_core::settings::Settings;

use super::*;

const NOW: i64 = 1_830_000_000_000; // 2027-12-28

fn due(days: i64) -> Due {
    let handles = StoreHandles::new();
    let lifecycle = crate::devices::tests_lifecycle();
    let settings = Settings::new(json!({ SETTING: days }), Default::default());
    Due {
        rows: RealmMap::new(&lifecycle, &handles, StoreSpec::memory()),
        settings: Arc::new(settings),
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
    due: &Due,
    before: Option<Arc<StoredEntry>>,
    after: Option<Arc<StoredEntry>>,
) {
    let key = "uid=ann,ou=users,dc=x".to_string();
    due.wrote("default", &[EntryWrite { key, before, after }]);
}

#[test]
fn a_row_follows_the_entry_and_goes_with_it() {
    let due = due(0);
    let rows = due.rows.in_realm("default");
    let both = entry(&[
        record("a", "2027-05-06T00:00:00Z"),
        record("b", "2027-03-04T00:00:00Z"),
    ]);
    wrote(&due, None, both.clone());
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
    wrote(&due, both, None);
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
    due.file(&rows, "s", "ann", &old, NOW);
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

/// Whoever was written while nobody followed the entries (a store read back,
/// a service from before the index) is filed by the realm's first run.
#[tokio::test(flavor = "multi_thread")]
async fn who_was_written_before_anybody_followed_is_filed_by_the_first_run() {
    use sts_store::persistence::LiveDirectory as _;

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
    let run = || async {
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
    };
    let first = run().await;
    assert_eq!(first["backfilled"], 1);
    assert_eq!(row().unwrap()["username"], "ann");
    assert_eq!(run().await["backfilled"], 0);
    stack.stop().await;
}
