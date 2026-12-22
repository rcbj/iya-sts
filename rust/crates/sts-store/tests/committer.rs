// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE COMMITTER'S STORE HALF (`committer.rs`), on both engines: one batch of
//! all five parts goes in, and the answer is what became of it.
//!
//! * a failure at any part, the key rows' included: nothing is stored;
//! * a COMMIT whose answer is lost (#1590 P5): found in the store it is
//!   stored, not found and its server process gone it is not, and in doubt
//!   when the store cannot be asked — then written again without harm;
//! * a transaction the engine undoes over a deadlock is run again;
//! * a value the store can never hold refuses a unit whole, and is all that
//!   writer 0 loses; the flush it is met in says so once;
//! * key rows written by many callers at once, beside flushes that fail and
//!   callers that go away, all land.

#![allow(clippy::unwrap_used)] // a test file

mod support;

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Map, Value as Json};
use sts_store::batch::{
    Dropped, FlushBatch, KeyRow, OverridesPart, RealmsPart,
};
use sts_store::commit::CommitOutcomes;
use sts_store::committer::{Committer, Fate, Poison};
use sts_store::driver::{KeyMerge, MintedWrite};
use sts_store::mariadb::MariadbDriver;
use sts_store::model::{DirectoryChange, DirectoryUpsert};
use sts_store::persistence::Through;
use sts_store::postgres::PostgresDriver;
use sts_store::shadow::{realm_change_of, AppconfigDelta, RealmsDelta};
use sts_store::Driver;
use support::{entry, process, Engine, Owner, FLUSHED, ORG, TURN};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

fn minted(realm: &str, key: &str, body: &str) -> MintedWrite {
    MintedWrite {
        handle: "test.flush".to_string(),
        realm: realm.to_string(),
        key: key.to_string(),
        key_sealed: String::new(),
        journal_key: key.to_string(),
        body: body.to_string(),
        expires_at: None,
        own: false,
        tombstone: false,
        merge: None,
        session_index: None,
        lookups: None,
        sort_at: None,
        indexed: false,
    }
}

fn upsert(realm: &str, dn: &str, n: &str) -> DirectoryUpsert {
    DirectoryUpsert {
        realm: realm.to_string(),
        key: dn.to_string(),
        entry: entry(dn, &[("description", n)]),
        base: None,
    }
}

/// `n` in each of the five parts.
fn batch(n: &str) -> FlushBatch {
    let realm = format!("r{n}");
    let row = json!({ "id": realm, "name": realm, "description": n,
                      "domain": format!("{realm}.example"),
                      "createdAt": 1, "overrides": {} });
    let material = format!("material {n}");
    FlushBatch {
        realms: Some(RealmsPart {
            rows: Vec::new(),
            delta: RealmsDelta {
                upserts: realm_change_of(&row, None).into_iter().collect(),
                ..RealmsDelta::default()
            },
            whole: false,
        }),
        overrides: Some(OverridesPart {
            live: Map::new(),
            delta: setting(ORG, json!(n)),
        }),
        keys: vec![KeyRow {
            realm: format!("test-key-{n}"),
            merge: Arc::new(move |_| Ok(Some(material.clone()))),
        }],
        directory: Some(DirectoryChange {
            upserts: vec![upsert(&realm, &format!("uid={n}"), n)],
            ..DirectoryChange::default()
        }),
        upserts: vec![minted(&realm, "row", n)],
        deletes: Vec::new(),
    }
}

fn setting(key: &str, value: Json) -> AppconfigDelta {
    let mut set = Map::new();
    set.insert(key.to_string(), value);
    AppconfigDelta {
        set,
        cleared: Vec::new(),
    }
}

/// Which parts of `batch(n)` are in the store.
async fn parts(owner: &Owner, n: &str) -> Vec<&'static str> {
    let all = owner.everything().await;
    let has = |text: String| all.iter().any(|r| r.contains(&text));
    [
        ("realm", has(format!("sts_realms|r{n}|"))),
        (
            "setting",
            has(format!("sts_appconfig|{ORG}|{{\"raw\": \"{n}\"}}"))
                || has(format!("sts_appconfig|{ORG}|{{\"raw\":\"{n}\"}}")),
        ),
        ("key", has(format!("sts_keys|test-key-{n}|material {n}"))),
        ("entry", has(format!("sts_ldap_entries|r{n}|uid={n}|"))),
        ("minted", has(format!("sts_minted|test.flush|r{n}|row|{n}"))),
    ]
    .iter()
    .filter(|(_, held)| *held)
    .map(|(name, _)| *name)
    .collect()
}

const ALL: [&str; 5] = ["realm", "setting", "key", "entry", "minted"];

async fn a_failure_at_each_part(engine: Engine) {
    let Some(url) = engine.url() else {
        return;
    };
    let _turn = TURN.lock().await;
    let owner = Owner::new(engine, &url).await;
    owner.clean().await;
    let committer = Committer::new(engine.driver(&url));
    for (i, (table, _)) in FLUSHED.iter().enumerate() {
        let n = i.to_string();
        let before = owner.everything().await;
        owner.refuse(table).await;
        let fate = committer.commit(batch(&n), Poison::Drop).await;
        owner.release(table).await;
        assert!(matches!(fate, Fate::NotStored(_)), "{table}: {fate:?}");
        assert_eq!(owner.everything().await, before, "{engine:?}, {table}");
        let fate = committer.commit(batch(&n), Poison::Refuse).await;
        let Fate::Stored(answer) = fate else {
            panic!("{table}: {fate:?}");
        };
        assert_eq!(answer.keys, vec![Ok(Some(format!("material {n}")))]);
        assert_eq!(parts(&owner, &n).await, ALL, "{engine:?}, {table}");
    }
    owner.clean().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_a_failure_at_each_part() {
    a_failure_at_each_part(Engine::Postgres).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mariadb_a_failure_at_each_part() {
    a_failure_at_each_part(Engine::Mariadb).await;
}

// ---------------------------------------------------------------------------
// A COMMIT whose answer is lost.
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Cut {
    /// The server gets the COMMIT, and its answer goes nowhere.
    After,
    /// The server never gets it.
    Before,
    /// As `After`, and the store cannot be reached from then on.
    AfterAndGone,
}

/// A TCP proxy in front of a database that acts on one COMMIT. The sessions
/// are TLS, so the COMMIT is known by its record's length: nothing else a
/// flush sends is that short but for what the two protocols fix.
struct Proxy {
    port: u16,
    armed: Mutex<Option<Cut>>,
    gone: AtomicBool,
    cuts: watch::Sender<u64>,
    seen: AtomicU64,
}

impl Proxy {
    async fn new(engine: Engine, to: String) -> Arc<Proxy> {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let me = Arc::new(Proxy {
            port: listener.local_addr().unwrap().port(),
            armed: Mutex::new(None),
            gone: AtomicBool::new(false),
            cuts: watch::channel(0).0,
            seen: AtomicU64::new(0),
        });
        let proxy = me.clone();
        tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                if proxy.gone.load(Ordering::SeqCst) {
                    continue;
                }
                let server = TcpStream::connect(&to).await.unwrap();
                tokio::spawn(proxy.clone().carry(engine, client, server));
            }
        });
        me
    }

    fn cut_all(&self) {
        self.cuts.send_modify(|n| *n += 1);
    }

    async fn carry(
        self: Arc<Proxy>,
        engine: Engine,
        client: TcpStream,
        server: TcpStream,
    ) {
        let mut cut = self.cuts.subscribe();
        cut.mark_unchanged();
        let (mut from_client, mut to_client) = client.into_split();
        let (mut from_server, mut to_server) = server.into_split();
        let silent = Arc::new(AtomicBool::new(false));
        let (me, quiet) = (self.clone(), silent.clone());
        let up = async move {
            // What is said before TLS: PostgreSQL's SSLRequest, MariaDB's.
            let mut head = [0u8; 4];
            from_client.read_exact(&mut head).await?;
            let rest = match engine {
                Engine::Postgres => 4,
                Engine::Mariadb => {
                    u32::from_le_bytes([head[0], head[1], head[2], 0]) as usize
                }
            };
            let mut first = vec![0u8; rest];
            from_client.read_exact(&mut first).await?;
            to_server.write_all(&head).await?;
            to_server.write_all(&first).await?;
            // `COMMIT` as a simple query, and the 17 octets TLS 1.3 adds.
            // PostgreSQL's client sends the Close and Sync of the last
            // statement it dropped (`s0` to `s9999`) in the same record.
            let commits = match engine {
                Engine::Postgres => {
                    let plain = 1 + 4 + 7;
                    let close = |digits: usize| 1 + 4 + 1 + 1 + digits + 1 + 5;
                    let mut out = vec![plain];
                    out.extend((1..=4).map(|d| plain + close(d)));
                    out
                }
                Engine::Mariadb => vec![4 + 1 + 6],
            };
            loop {
                let mut record = [0u8; 5];
                from_client.read_exact(&mut record).await?;
                let n = u16::from_be_bytes([record[3], record[4]]) as usize;
                let mut body = vec![0u8; n];
                from_client.read_exact(&mut body).await?;
                let is_commit =
                    record[0] == 23 && commits.iter().any(|c| c + 17 == n);
                let act = if is_commit {
                    me.armed.lock().unwrap().take()
                } else {
                    None
                };
                if act.is_some() {
                    me.seen.fetch_add(1, Ordering::SeqCst);
                }
                match act {
                    Some(Cut::Before) => {
                        me.cut_all();
                        return Ok::<(), std::io::Error>(());
                    }
                    Some(what) => {
                        if what == Cut::AfterAndGone {
                            me.gone.store(true, Ordering::SeqCst);
                        }
                        quiet.store(true, Ordering::SeqCst);
                    }
                    None => {}
                }
                to_server.write_all(&record).await?;
                to_server.write_all(&body).await?;
            }
        };
        let me = self.clone();
        let down = async move {
            let mut buffer = vec![0u8; 65536];
            loop {
                let n = from_server.read(&mut buffer).await?;
                if n == 0 {
                    return Ok::<(), std::io::Error>(());
                }
                if silent.load(Ordering::SeqCst) {
                    // The server answered: it has committed.
                    me.cut_all();
                    return Ok(());
                }
                to_client.write_all(&buffer[..n]).await?;
            }
        };
        tokio::select! {
            _ = up => {}
            _ = down => {}
            _ = cut.changed() => {}
        }
    }
}

/// A driver whose counts of lost COMMITs can be read.
type Counts = Box<dyn Fn() -> CommitOutcomes + Send + Sync>;

fn counted(engine: Engine, url: &str) -> (Arc<dyn Driver>, Counts) {
    match engine {
        Engine::Postgres => {
            let d = Arc::new(PostgresDriver::new(url, false, 6).unwrap());
            (d.clone(), Box::new(move || d.commit_outcomes()))
        }
        Engine::Mariadb => {
            let d = Arc::new(MariadbDriver::new(url, false, "", 6).unwrap());
            (d.clone(), Box::new(move || d.commit_outcomes()))
        }
    }
}

async fn a_lost_commit(engine: Engine) {
    let Some(url) = engine.url() else {
        return;
    };
    let _turn = TURN.lock().await;
    let owner = Owner::new(engine, &url).await;
    owner.clean().await;
    let at = url.rfind('@').unwrap() + 1;
    let slash = at + url[at..].find('/').unwrap();
    let proxy = Proxy::new(engine, url[at..slash].to_string()).await;
    let through =
        format!("{}127.0.0.1:{}{}", &url[..at], proxy.port, &url[slash..]);
    let (driver, counts) = counted(engine, &through);
    let committer = Committer::new(driver);
    let fate = committer.commit(batch("0"), Poison::Refuse).await;
    assert!(matches!(fate, Fate::Stored(_)), "{fate:?}");
    assert_eq!(counts(), CommitOutcomes::default());

    // It committed: settled as committed.
    *proxy.armed.lock().unwrap() = Some(Cut::After);
    let fate = committer.commit(batch("1"), Poison::Refuse).await;
    assert_eq!(proxy.seen.load(Ordering::SeqCst), 1, "a COMMIT was cut");
    assert!(matches!(fate, Fate::Stored(_)), "{engine:?}: {fate:?}");
    assert_eq!(parts(&owner, "1").await, ALL);
    let now = counts();
    assert_eq!((now.asked, now.committed), (1, 1), "{engine:?}: {now:?}");

    // It did not: nothing is stored, and that is known.
    *proxy.armed.lock().unwrap() = Some(Cut::Before);
    let fate = committer.commit(batch("2"), Poison::Refuse).await;
    assert_eq!(proxy.seen.load(Ordering::SeqCst), 2, "a COMMIT was cut");
    assert!(matches!(fate, Fate::NotStored(_)), "{engine:?}: {fate:?}");
    assert!(parts(&owner, "2").await.is_empty());
    let now = counts();
    assert_eq!((now.asked, now.rolled_back), (2, 1), "{engine:?}: {now:?}");
    let fate = committer.commit(batch("2"), Poison::Refuse).await;
    assert!(matches!(fate, Fate::Stored(_)), "{fate:?}");

    // Nobody can be asked: in doubt, and written again it is stored once.
    *proxy.armed.lock().unwrap() = Some(Cut::AfterAndGone);
    let fate = committer.commit(batch("3"), Poison::Refuse).await;
    assert_eq!(proxy.seen.load(Ordering::SeqCst), 3, "a COMMIT was cut");
    assert!(matches!(fate, Fate::InDoubt(_)), "{engine:?}: {fate:?}");
    assert_eq!(counts().in_doubt, 1, "{engine:?}");
    proxy.gone.store(false, Ordering::SeqCst);
    let fate = committer.commit(batch("3"), Poison::Refuse).await;
    assert!(matches!(fate, Fate::Stored(_)), "{fate:?}");
    assert_eq!(parts(&owner, "3").await, ALL);
    owner.clean().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_a_commit_whose_answer_is_lost() {
    a_lost_commit(Engine::Postgres).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mariadb_a_commit_whose_answer_is_lost() {
    a_lost_commit(Engine::Mariadb).await;
}

// ---------------------------------------------------------------------------
// A deadlock.
// ---------------------------------------------------------------------------

/// Another transaction holds what the batch writes last and then asks for
/// what it wrote first. The other one has written more, so the engine undoes
/// the batch.
async fn a_deadlock(engine: Engine) {
    let Some(url) = engine.url() else {
        return;
    };
    let _turn = TURN.lock().await;
    let owner = Owner::new(engine, &url).await;
    owner.clean().await;
    let committer = Committer::new(engine.driver(&url));
    let fate = committer.commit(batch("1"), Poison::Refuse).await;
    assert!(matches!(fate, Fate::Stored(_)), "{fate:?}");
    let other = Owner::new(engine, &url).await;
    for i in 0..200 {
        other
            .run(&format!(
                "INSERT INTO sts_changes (origin, kind, realm) VALUES \
                 ('other', 'none', '{i}')"
            ))
            .await;
    }
    other.run("BEGIN").await;
    other
        .run("UPDATE sts_changes SET kind = 'none ' WHERE origin = 'other'")
        .await;
    other
        .run("UPDATE sts_minted SET body = 'other' WHERE realm = 'r1'")
        .await;
    // The batch's last row, and its first.
    let mut again = batch("1");
    if let Some(part) = again.realms.as_mut() {
        part.delta.upserts[0].row["description"] = json!("again");
    }
    let writing = tokio::spawn({
        let committer = committer.clone();
        async move { committer.commit(again, Poison::Refuse).await }
    });
    // It has the realm's row and waits for the minted one.
    tokio::time::sleep(Duration::from_millis(400)).await;
    let mine = other
        .try_run("UPDATE sts_realms SET name = 'other' WHERE id = 'r1'")
        .await;
    assert_eq!(mine, Ok(()), "{engine:?}: the batch is the one undone");
    other.run("COMMIT").await;
    let fate = writing.await.unwrap();
    assert!(matches!(fate, Fate::Stored(_)), "{engine:?}: {fate:?}");
    let rows = owner
        .texts("SELECT description FROM sts_realms WHERE id = 'r1'")
        .await;
    assert_eq!(rows, vec!["again".to_string()]);
    owner.clean().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_a_deadlocked_batch_is_run_again() {
    a_deadlock(Engine::Postgres).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mariadb_a_deadlocked_batch_is_run_again() {
    a_deadlock(Engine::Mariadb).await;
}

// ---------------------------------------------------------------------------
// What the store can never hold.
// ---------------------------------------------------------------------------

/// A key only one of the two engines refuses, or both: MariaDB's directory
/// key is 352 characters, and PostgreSQL's text holds no NUL.
fn never(engine: Engine) -> (String, String) {
    match engine {
        Engine::Postgres => ("uid=bad".into(), "a\u{0}b".into()),
        Engine::Mariadb => (format!("uid={}", "x".repeat(400)), "b".into()),
    }
}

async fn never_storable(engine: Engine) {
    let Some(url) = engine.url() else {
        return;
    };
    let _turn = TURN.lock().await;
    let owner = Owner::new(engine, &url).await;
    owner.clean().await;
    let committer = Committer::new(engine.driver(&url));
    let (dn, value) = never(engine);
    let long = match engine {
        Engine::Postgres => minted("r1", "bad", &value),
        Engine::Mariadb => minted("r1", &"k".repeat(600), "b"),
    };
    let poisoned = |n: &str| {
        let mut b = batch(n);
        if let Some(d) = b.directory.as_mut() {
            d.upserts.insert(0, upsert(&format!("r{n}"), &dn, &value));
            d.upserts.push(upsert(&format!("r{n}"), "uid=after", n));
        }
        b.upserts.insert(0, long.clone());
        b
    };

    // Its owner is told, and nothing of it is stored.
    let before = owner.everything().await;
    let fate = committer.commit(poisoned("1"), Poison::Refuse).await;
    assert!(matches!(fate, Fate::Refused(_)), "{engine:?}: {fate:?}");
    assert_eq!(owner.everything().await, before);

    // Writer 0: everything else is.
    let fate = committer.commit(poisoned("1"), Poison::Drop).await;
    let Fate::Partly(answer, dropped) = fate else {
        panic!("{engine:?}: {fate:?}");
    };
    assert_eq!(
        dropped,
        vec![
            Dropped::Entry {
                realm: "r1".into(),
                key: dn.clone()
            },
            Dropped::Minted {
                handle: "test.flush".into(),
                realm: "r1".into(),
                key: long.journal_key.clone()
            }
        ]
    );
    assert_eq!(answer.keys.len(), 1);
    assert_eq!(parts(&owner, "1").await, ALL);
    let after = "SELECT dn_key FROM sts_ldap_entries WHERE dn_key = \
                 'uid=after'";
    assert_eq!(owner.texts(after).await.len(), 1);

    // A realm whose row can never be stored takes its settings with it: they
    // are not stored as a realm with no name.
    if engine == Engine::Postgres {
        let row = json!({ "id": "r9", "name": "a\u{0}b", "description": "",
                          "domain": "r9.example", "createdAt": 1,
                          "overrides": { ORG: "nine" } });
        let mut b = batch("2");
        if let Some(part) = b.realms.as_mut() {
            part.delta.upserts.extend(realm_change_of(&row, None));
        }
        let fate = committer.commit(b, Poison::Drop).await;
        let Fate::Partly(_, dropped) = fate else {
            panic!("{fate:?}");
        };
        assert_eq!(
            dropped,
            vec![Dropped::Realm {
                id: "r9".into(),
                setting: None
            }]
        );
        assert_eq!(parts(&owner, "2").await, ALL);
        let r9 = "SELECT id FROM sts_realms WHERE id = 'r9'";
        assert!(owner.texts(r9).await.is_empty());
    }
    owner.clean().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_a_value_it_can_never_hold() {
    never_storable(Engine::Postgres).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mariadb_a_value_it_can_never_hold() {
    never_storable(Engine::Mariadb).await;
}

/// The flush that meets such a value answers that something was lost; no
/// later one does, not even one that walks the whole directory, until the
/// value is another.
async fn the_flush_says_it_once(engine: Engine) {
    let Some(url) = engine.url() else {
        return;
    };
    let _turn = TURN.lock().await;
    let owner = Owner::new(engine, &url).await;
    owner.clean().await;
    let p = process(engine.mode(), engine.driver(&url));
    p.persistence.start().await.unwrap();
    p.persistence.flush().await.unwrap();
    // A DN neither engine holds: the key column itself has no room for it
    // on one, and no NUL on the other.
    let dn = match engine {
        Engine::Postgres => "uid=a\u{0}b".to_string(),
        Engine::Mariadb => never(engine).0,
    };
    p.directory.put("default", entry(&dn, &[]));
    p.directory.put("default", entry("uid=good", &[]));
    p.persistence.directory_changed(Some(&dn));
    p.persistence.directory_changed(Some("uid=good"));
    let answer = p.through().await;
    assert!(
        matches!(answer, Through::Failed(_)),
        "{engine:?}: {answer:?}"
    );
    assert_eq!(owner.count("sts_ldap_entries").await, 1);
    // Nothing of it blocks what follows.
    p.change("1");
    assert_eq!(p.through().await, Through::Written, "{engine:?}");
    p.persistence.directory_changed(None);
    assert_eq!(p.through().await, Through::Written, "{engine:?}");
    assert_eq!(owner.count("sts_ldap_entries").await, 2);
    assert!(!p.persistence.commit_backlog());
    owner.clean().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_a_flush_says_a_lost_value_once() {
    the_flush_says_it_once(Engine::Postgres).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mariadb_a_flush_says_a_lost_value_once() {
    the_flush_says_it_once(Engine::Mariadb).await;
}

// ---------------------------------------------------------------------------
// Key rows.
// ---------------------------------------------------------------------------

/// A merge that adds one name to a row, as two processes making data keys
/// of one class do.
fn adding(name: String) -> KeyMerge {
    Arc::new(move |stored: Option<&str>| {
        let mut held: Vec<String> = stored
            .map(|s| serde_json::from_str(s).unwrap())
            .unwrap_or_default();
        if !held.contains(&name) {
            held.push(name.clone());
        }
        Ok(Some(json!(held).to_string()))
    })
}

async fn key_rows_beside_flushes(engine: Engine) {
    let Some(url) = engine.url() else {
        return;
    };
    let _turn = TURN.lock().await;
    let owner = Owner::new(engine, &url).await;
    owner.clean().await;
    let driver = engine.driver(&url);
    let mut callers = Vec::new();
    for i in 0..60 {
        let store = driver.clone();
        callers.push(tokio::spawn(async move {
            let row = format!("test-row-{}", i % 3);
            store.merge_keys(&row, adding(format!("k{i}"))).await
        }));
        if i % 10 == 3 {
            // A caller that goes away: a request whose client did.
            let driver = driver.clone();
            let gone = tokio::spawn(async move {
                driver.merge_keys("test-gone", adding("gone".into())).await
            });
            tokio::time::sleep(Duration::from_micros(300)).await;
            gone.abort();
        }
    }
    // Flushes beside them, every other one failing after it took the key
    // rows that waited.
    let committer = Committer::new(driver.clone());
    for i in 0..10 {
        let mut b = batch(&i.to_string());
        if i % 2 == 0 {
            b.upserts[0].handle = "h".repeat(70_000);
            b.upserts[0].body = match engine {
                Engine::Postgres => "a\u{0}b".into(),
                Engine::Mariadb => "b".into(),
            };
        }
        let fate = committer.commit(b, Poison::Refuse).await;
        assert_eq!(
            matches!(fate, Fate::Stored(_)),
            i % 2 == 1,
            "{engine:?}: {fate:?}"
        );
    }
    for one in callers {
        one.await.unwrap().unwrap();
    }
    let mut held = Vec::new();
    for row in driver.load_keys().await.unwrap() {
        if row.0.starts_with("test-row-") {
            let names: Vec<String> = serde_json::from_str(&row.1).unwrap();
            held.extend(names);
        }
    }
    held.sort();
    let mut all: Vec<String> = (0..60).map(|i| format!("k{i}")).collect();
    all.sort();
    assert_eq!(held, all, "{engine:?}: every key made is stored");
    owner.clean().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_key_rows_beside_flushes() {
    key_rows_beside_flushes(Engine::Postgres).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mariadb_key_rows_beside_flushes() {
    key_rows_beside_flushes(Engine::Mariadb).await;
}
