// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What another node changed, applied while threads of this process write the
//! same things: a setting, an entry and a realm's name set here are kept,
//! here and in the store. And a stored setting this process refuses
//! (`STS-CORE-0008`) stays in the store, whatever is written after.

#![allow(clippy::unwrap_used)] // a test file

mod support;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{json, Value as Json};
use sts_store::persistence::{MemoryDirectory, StoreMode, Through};
use sts_store::shadow::EntryLookup;
use support::{entry, process, Engine, Owner, Process, ORG, TURN};

const NAME: &str = "saml.organizationDisplayName";
const DN: &str = "uid=one,dc=example,dc=com";

/// The entry both sides write: large enough that merging it takes a while.
fn written(mine: &str, theirs: &str) -> sts_store::StoredEntry {
    let mut one = entry(DN, &[("mine", mine), ("theirs", theirs)]);
    let many = (0..3000).map(|i| format!("value {i}")).collect();
    one.attributes.insert("many".to_string(), many);
    one
}

fn mine_of(dir: &MemoryDirectory) -> (String, String) {
    let held = dir.entry_at("r1", DN).unwrap();
    (
        held.attributes["mine"][0].clone(),
        held.attributes["theirs"][0].clone(),
    )
}

/// A thread that writes `n = 1, 2, …` until it is told to stop, and answers
/// the last one. Nobody else writes that value, so after each write it is
/// read back for a while: one that was undone would otherwise be hidden by
/// the next.
fn writing(
    stop: &Arc<AtomicBool>,
    mut one: impl FnMut(u64) + Send + 'static,
    read: impl Fn() -> String + Send + 'static,
) -> tokio::task::JoinHandle<Result<String, String>> {
    let stop = stop.clone();
    tokio::task::spawn_blocking(move || {
        let mut n = 0;
        while !stop.load(Ordering::SeqCst) {
            n += 1;
            one(n);
            let since = Instant::now();
            while since.elapsed() < Duration::from_micros(400) {
                let now = read();
                if now != n.to_string() {
                    return Err(format!("{n} was undone: {now}"));
                }
            }
        }
        Ok(n.to_string())
    })
}

async fn written_here_is_kept(engine: Engine) {
    let Some(url) = engine.url() else {
        return;
    };
    let _turn = TURN.lock().await;
    let owner = Owner::new(engine, &url).await;
    owner.clean().await;
    let start = || async {
        let p = process(engine.mode(), engine.driver(&url));
        p.persistence.start().await.unwrap();
        p
    };
    let a = start().await;
    a.change("1");
    a.directory.put("r1", written("0", "0"));
    a.persistence.directory_changed(Some(DN));
    assert_eq!(a.through().await, Through::Written);
    let b = start().await;
    for round in 0..2 {
        let stop = Arc::new(AtomicBool::new(false));
        let (settings, marks) = (b.settings.clone(), b.persistence.clone());
        let read = b.settings.clone();
        let setting = writing(
            &stop,
            move |n| {
                settings.set_override(ORG, json!(n.to_string())).unwrap();
                marks.config_changed(None);
            },
            move || read.runtime_overrides()[ORG].as_str().unwrap().to_string(),
        );
        let (life, read) = (b.lifecycle.clone(), b.lifecycle.clone());
        let renamed = writing(
            &stop,
            move |n| {
                let name = n.to_string();
                life.update("r1", Some(&name), None, None, None, false, None)
                    .unwrap();
            },
            move || read.registry().get("r1").unwrap().name.clone(),
        );
        let (dir, marks) = (b.directory.clone(), b.persistence.clone());
        let read = b.directory.clone();
        let entered = writing(
            &stop,
            move |n| {
                // What it writes beside its own value is what it last read:
                // a write is judged whole where units of work are.
                let (_, theirs) = mine_of(&dir);
                dir.put("r1", written(&n.to_string(), &theirs));
                marks.directory_changed(Some(DN));
            },
            move || mine_of(&read).0,
        );
        for i in 0..15 {
            let v = format!("{round}.{i}");
            a.settings.set_override(NAME, json!(v)).unwrap();
            a.persistence.config_changed(None);
            a.lifecycle
                .update("r1", None, Some(&v), None, None, false, None)
                .unwrap();
            let held = a.directory.entry_at("r1", DN).unwrap();
            let mine = held.attributes["mine"][0].clone();
            a.directory.put("r1", written(&mine, &v));
            a.persistence.directory_changed(Some(DN));
            a.persistence.flush().await.unwrap();
            b.persistence.pull_changes().await.unwrap();
        }
        stop.store(true, Ordering::SeqCst);
        let want = (
            setting.await.unwrap().unwrap(),
            renamed.await.unwrap().unwrap(),
            entered.await.unwrap().unwrap(),
        );
        assert_eq!(held(&b), want, "{engine:?}, round {round}: held here");
        assert_eq!(b.through().await, Through::Written);
        b.persistence.pull_changes().await.unwrap();
        assert_eq!(held(&b), want, "{engine:?}, round {round}: and after");
        let c = start().await;
        assert_eq!(held(&c), want, "{engine:?}, round {round}: stored");
        a.persistence.pull_changes().await.unwrap();
        a.persistence.flush().await.unwrap();
    }
    owner.clean().await;
}

/// The setting, the realm's name and the entry's value written by `b`.
fn held(p: &Process) -> (String, String, String) {
    let setting = p.settings.runtime_overrides()[ORG].clone();
    (
        setting.as_str().unwrap().to_string(),
        p.lifecycle.registry().get("r1").unwrap().name.clone(),
        mine_of(&p.directory).0,
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn postgres_what_is_written_here_is_kept() {
    written_here_is_kept(Engine::Postgres).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn mariadb_what_is_written_here_is_kept() {
    written_here_is_kept(Engine::Mariadb).await;
}

/// A row another node wrote, and the same row written here once that one is
/// stored: the write made here is the later one, whenever it falls between
/// the read of the other's row and its application.
async fn a_row_written_here_is_kept(engine: Engine) {
    let Some(url) = engine.url() else {
        return;
    };
    let _turn = TURN.lock().await;
    let owner = Owner::new(engine, &url).await;
    owner.clean().await;
    let start = || async {
        let p = process(engine.mode(), engine.driver(&url));
        p.persistence.start().await.unwrap();
        p
    };
    let a = start().await;
    a.change("1");
    assert_eq!(a.through().await, Through::Written);
    let b = start().await;
    // Large enough that opening it takes a while.
    let row = |of: &str| json!({ "of": of, "many": "x".repeat(2_000_000) });
    let of = |p: &Process, key: &str| {
        let held = p.minted.in_realm("r1").get(key).unwrap();
        held["of"].as_str().unwrap().to_string()
    };
    let mut undone = Vec::new();
    for round in 0..40_u64 {
        let key = format!("k{round}");
        a.minted.in_realm("r1").set(&key, row("a"));
        a.persistence.flush().await.unwrap();
        let (mine, at, one) = (b.minted.clone(), key.clone(), row("b"));
        let writer = tokio::task::spawn_blocking(move || {
            std::thread::sleep(Duration::from_millis(round));
            mine.in_realm("r1").set(&at, one);
        });
        b.persistence.pull_changes().await.unwrap();
        writer.await.unwrap();
        b.persistence.flush().await.unwrap();
        a.persistence.pull_changes().await.unwrap();
        if (of(&b, &key), of(&a, &key)) != ("b".into(), "b".into()) {
            undone.push(round);
        }
    }
    assert!(undone.is_empty(), "{engine:?}: undone in rounds {undone:?}");
    owner.clean().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn postgres_a_row_written_here_is_kept() {
    a_row_written_here_is_kept(Engine::Postgres).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn mariadb_a_row_written_here_is_kept() {
    a_row_written_here_is_kept(Engine::Mariadb).await;
}

/// A setting no version of this service knows, and one with a value no
/// longer valid.
const REFUSED: [(&str, &str); 2] =
    [("some.setting", "x"), ("saml2.assertionLifetimeMin", "0")];

fn set(p: &Process, key: &str, value: Json) {
    p.settings.set_override(key, value).unwrap();
    p.persistence.config_changed(None);
}

async fn a_refused_setting_stays(engine: Engine) {
    let Some(url) = engine.url() else {
        return;
    };
    let _turn = TURN.lock().await;
    let owner = Owner::new(engine, &url).await;
    owner.clean().await;
    let start = || async {
        let p = process(engine.mode(), engine.driver(&url));
        p.persistence.start().await.unwrap();
        p
    };
    let value = match engine {
        Engine::Postgres => "value->>'raw'",
        Engine::Mariadb => "JSON_VALUE(value, '$.raw')",
    };
    let key = match engine {
        Engine::Postgres => "key",
        Engine::Mariadb => "`key`",
    };
    let bin = match engine {
        Engine::Postgres => "",
        Engine::Mariadb => " COLLATE utf8mb4_bin",
    };
    let stored = format!(
        "SELECT CONCAT({key}{bin}, '=', {value}{bin}) FROM sts_appconfig ORDER BY 1"
    );
    for (name, raw) in REFUSED {
        owner
            .run(&format!(
                "INSERT INTO sts_appconfig ({key}, value) VALUES \
                 ('{name}', '{{\"raw\": \"{raw}\"}}')"
            ))
            .await;
    }
    let sorted = |mut v: Vec<String>| {
        v.sort();
        v
    };
    let both = |more: &[&str]| {
        let mut out: Vec<String> =
            REFUSED.iter().map(|(k, v)| format!("{k}={v}")).collect();
        out.extend(more.iter().map(|s| s.to_string()));
        sorted(out)
    };
    // Refused at a start, and a settings flush after it.
    let a = start().await;
    let b = start().await;
    set(&a, ORG, json!("a"));
    a.persistence.flush().await.unwrap();
    let org = format!("{ORG}=a");
    assert_eq!(sorted(owner.texts(&stored).await), both(&[&org]));
    // Refused when another node's change is applied, and a flush after it.
    b.persistence.pull_changes().await.unwrap();
    set(&b, NAME, json!("b"));
    b.persistence.flush().await.unwrap();
    let name = format!("{NAME}=b");
    assert_eq!(sorted(owner.texts(&stored).await), both(&[&org, &name]));
    // Clearing another setting deletes that one alone.
    a.persistence.pull_changes().await.unwrap();
    a.settings.reset_override(ORG).unwrap();
    a.persistence.config_changed(None);
    a.persistence.flush().await.unwrap();
    assert_eq!(sorted(owner.texts(&stored).await), both(&[&name]));
    // One set here to a valid value replaces it, and cleared it is gone.
    set(&a, REFUSED[1].0, json!("7"));
    a.persistence.flush().await.unwrap();
    let now = owner.texts(&stored).await;
    assert!(now.contains(&format!("{}=7", REFUSED[1].0)), "{now:?}");
    a.settings.reset_override(REFUSED[1].0).unwrap();
    a.persistence.config_changed(None);
    a.persistence.flush().await.unwrap();
    let left = sorted(vec!["some.setting=x".to_string(), name]);
    assert_eq!(sorted(owner.texts(&stored).await), left);
    owner.clean().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_a_refused_setting_stays_in_the_store() {
    a_refused_setting_stays(Engine::Postgres).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mariadb_a_refused_setting_stays_in_the_store() {
    a_refused_setting_stays(Engine::Mariadb).await;
}

/// The files are written whole, so what was refused is written with them: a
/// setting of the process, and one of a realm.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_setting_stays_in_the_files() {
    let dir = std::env::temp_dir()
        .join(format!("sts-refused-{}", std::process::id()));
    let start = || async {
        let driver = Arc::new(sts_store::ldif_driver::LdifDriver::new(&dir));
        let p = process(StoreMode::Ldif, driver);
        p.persistence.start().await.unwrap();
        p
    };
    let first = start().await;
    first.change("1");
    first.persistence.flush().await.unwrap();
    let read = |file: &str| -> Json {
        let text = std::fs::read_to_string(dir.join(file)).unwrap();
        serde_json::from_str(&text).unwrap()
    };
    let (key, raw) = REFUSED[1];
    let mut config = read("appconfig.json");
    config["overrides"][key] = json!(raw);
    std::fs::write(dir.join("appconfig.json"), config.to_string()).unwrap();
    let mut realms = read("realms.json");
    realms["realms"][0]["overrides"][key] = json!(raw);
    std::fs::write(dir.join("realms.json"), realms.to_string()).unwrap();
    let second = start().await;
    second.change("2");
    second.persistence.flush().await.unwrap();
    let config = read("appconfig.json");
    assert_eq!(config["overrides"][ORG], "2");
    assert_eq!(config["overrides"][key], raw);
    let realms = read("realms.json");
    assert_eq!(realms["realms"].as_array().unwrap().len(), 2);
    assert_eq!(realms["realms"][0]["overrides"][key], raw);
    // Set here and cleared, it is gone.
    set(&second, key, json!("7"));
    second.persistence.flush().await.unwrap();
    assert_eq!(read("appconfig.json")["overrides"][key], "7");
    second.settings.reset_override(key).unwrap();
    second.persistence.config_changed(None);
    second.persistence.flush().await.unwrap();
    assert!(read("appconfig.json")["overrides"].get(key).is_none());
    std::fs::remove_dir_all(&dir).unwrap();
}
