// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `tests/realm_replicated_overrides.js`'s part B, over two persistence
//! instances on one real PostgreSQL database (`STS_TEST_DATABASE_URL`; unset,
//! the test says so and passes): a realm another node changed is taken as
//! it was written, and what this process could not take is never written
//! back over the store (STS-STORE-0174, STS-CORE-0008). The rule between
//! settings here is this file's own, standing for the signature policy's.

#![allow(clippy::unwrap_used)] // a test file

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use indexmap::IndexMap;
use serde_json::{json, Map, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::mode::Mode;
use sts_core::realm::{RealmRegistry, SettingsEnvironment};
use sts_core::realm_lifecycle::RealmLifecycle;
use sts_core::settings::{SettingValue, Settings, WriteRule};
use sts_guards::databases::Database;
use sts_store::driver::{ChangeLog, ChangeRow, Directory, Driver, StoreFuture};
use sts_store::model::{DirectoryChange, DirectoryOutcome};
use sts_store::persistence::{
    MemoryDirectory, Persistence, StoreMode, Through,
};
use sts_store::postgres::PostgresDriver;
use sts_store::replication::{Applier, Replication};
use sts_store::shadow::{EntryLookup, RealmsDelta};
use sts_store::StoredEntry;

const ALG: &str = "oauth2.accessTokenSigningAlg";
const LIST: &str = "keys.signingAlgorithms";
const OTHER: &str = "saml2.publishAlgorithmSupport";

/// The chosen algorithm must be in the list beside it, whoever's list the
/// ambient realm reads.
struct Listed(std::sync::Weak<Settings>);

impl WriteRule for Listed {
    fn problem(
        &self,
        key: &str,
        parsed: &SettingValue,
        _in_realm: bool,
    ) -> Option<(String, ErrorCode)> {
        let settings = self.0.upgrade()?;
        let listed = settings.beside(LIST).as_list().to_vec();
        (key == ALG
            && !parsed.as_str().is_empty()
            && !listed.iter().any(|a| a == parsed.as_str()))
        .then(|| ("is not in the list.".to_string(), codes::STS_KEYS_0192))
    }
}

struct Node {
    persistence: Arc<Persistence>,
    lifecycle: Arc<RealmLifecycle>,
    dir: Arc<MemoryDirectory>,
}

impl Node {
    async fn start(url: &str) -> Node {
        let driver = Arc::new(PostgresDriver::new(url, false, 4).unwrap());
        Node::over(StoreMode::Postgres, driver).await
    }

    async fn over(mode: StoreMode, driver: Arc<dyn Driver>) -> Node {
        let settings = Arc::new(Settings::new(
            json!({ "persistence": { "writeDelay": 0, "coordinate": true } }),
            HashMap::new(),
        ));
        settings.add_write_rule(Arc::new(Listed(Arc::downgrade(&settings))));
        let registry = Arc::new(RealmRegistry::new(Arc::new(
            SettingsEnvironment::new(settings.clone(), Vec::new()),
        )));
        let lifecycle = RealmLifecycle::new(
            registry,
            settings.clone(),
            Arc::new(Mode::new(settings.clone())),
        );
        let dir = Arc::new(MemoryDirectory::default());
        let persistence = Persistence::new(
            mode,
            Some(driver),
            settings,
            lifecycle.clone(),
            dir.clone(),
        );
        persistence.start().await.unwrap();
        Node {
            persistence,
            lifecycle,
            dir,
        }
    }

    async fn flush(&self) {
        let through = self
            .persistence
            .directory_through(self.persistence.generation())
            .await;
        assert_ne!(through, Through::Failed(String::new()));
        assert!(!matches!(through, Through::Failed(_)), "{:?}", through);
    }

    async fn pull(&self) {
        self.persistence.pull_changes().await.unwrap();
    }

    fn set(&self, id: &str, key: &str, value: &str) {
        self.lifecycle.set_override(id, key, json!(value)).unwrap();
    }

    fn held(&self, id: &str) -> Map<String, Json> {
        self.lifecycle.overrides(id).unwrap()
    }
}

async fn client(url: &str) -> tokio_postgres::Client {
    use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
    let mut tls = SslConnector::builder(SslMethod::tls()).unwrap();
    tls.set_verify(SslVerifyMode::NONE);
    let (client, connection) = tokio_postgres::connect(
        url,
        postgres_openssl::MakeTlsConnector::new(tls.build()),
    )
    .await
    .unwrap();
    tokio::spawn(async move {
        let _closed = connection.await.is_ok();
    });
    client
}

/// Another node's write: the row's overrides, and its change row.
async fn elsewhere(db: &tokio_postgres::Client, id: &str, set: Json) {
    db.execute(
        "UPDATE sts_realms SET overrides = overrides || $2 WHERE id = $1",
        &[&id, &set],
    )
    .await
    .unwrap();
    changed(db).await;
}

async fn changed(db: &tokio_postgres::Client) {
    db.execute(
        "INSERT INTO sts_changes (origin, kind, realm, key) \
         VALUES ('node-c', 'realms', '', '')",
        &[],
    )
    .await
    .unwrap();
}

async fn stored(db: &tokio_postgres::Client, id: &str) -> Json {
    db.query_one("SELECT overrides FROM sts_realms WHERE id = $1", &[&id])
        .await
        .unwrap()
        .get(0)
}

fn person(dn: &str) -> StoredEntry {
    let mut attributes = IndexMap::new();
    attributes.insert("cn".to_string(), vec![dn.to_string()]);
    StoredEntry {
        dn: dn.to_string(),
        attributes,
        ..StoredEntry::default()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replicated_realm_is_taken_as_written() {
    let Some(url) = Database::Postgres.address() else {
        return;
    };
    let db = client(&url).await;
    for table in ["sts_ldap_entries", "sts_realms", "sts_appconfig"] {
        db.execute(&format!("DELETE FROM {}", table), &[])
            .await
            .unwrap();
    }
    let a = Node::start(&url).await;
    let b = Node::start(&url).await;
    let mut wrong: Vec<String> = Vec::new();
    let mut note = |ok: bool, what: &str, detail: String| {
        if !ok {
            wrong.push(format!("{} [{}]", what, detail));
        }
    };

    // B1, B2. A pair the writer takes one setting at a time, which is
    // refused judged together.
    a.lifecycle
        .create("rro", "rro", "", "", &Map::new(), false)
        .unwrap();
    a.set("rro", LIST, "ES256,RS256");
    a.set("rro", ALG, "ES256");
    a.set("rro", LIST, "PS256,RS256");
    a.flush().await;
    b.pull().await;
    let held = b.held("rro");
    note(
        held.get(ALG) == Some(&json!("ES256"))
            && held.get(LIST) == Some(&json!("PS256,RS256")),
        "B1. the pair is held whole on the other node",
        json!(held).to_string(),
    );
    b.set("rro", OTHER, "false");
    b.flush().await;
    let row = stored(&db, "rro").await;
    note(
        row[ALG] == "ES256"
            && row[LIST] == "PS256,RS256"
            && row[OTHER] == "false",
        "B2. a flush of an unrelated change there leaves both stored",
        row.to_string(),
    );
    a.pull().await;

    // B4. A stored value this process leaves out stays in the store.
    elsewhere(&db, "rro", json!({ "saml2.assertionLifetimeMin": "0" })).await;
    b.pull().await;
    note(
        !b.held("rro").contains_key("saml2.assertionLifetimeMin"),
        "B4a. a value no longer valid is left out",
        String::new(),
    );
    b.set("rro", OTHER, "true");
    b.flush().await;
    let row = stored(&db, "rro").await;
    note(
        row["saml2.assertionLifetimeMin"] == "0" && row[OTHER] == "true",
        "B4b. and stays stored after a flush",
        row.to_string(),
    );
    // And across a start, whose shadow is primed from the same row.
    let again = Node::start(&url).await;
    again.set("rro", OTHER, "false");
    again.flush().await;
    let row = stored(&db, "rro").await;
    note(
        row["saml2.assertionLifetimeMin"] == "0" && row[ALG] == "ES256",
        "B4c. and after a flush of a process started since",
        row.to_string(),
    );
    a.pull().await;
    b.pull().await;

    // B5. A change to one realm is an update of that realm alone.
    a.lifecycle
        .create("quiet", "quiet", "", "", &Map::new(), false)
        .unwrap();
    a.flush().await;
    b.pull().await;
    let updated: Arc<Mutex<Vec<String>>> = Arc::default();
    let log = updated.clone();
    b.lifecycle.on_change(Arc::new(move |e| {
        if e.what == "update" {
            log.lock().unwrap().push(e.id.clone());
        }
    }));
    a.pull().await;
    a.set("rro", OTHER, "true");
    a.flush().await;
    b.pull().await;
    let seen = updated.lock().unwrap().clone();
    note(
        seen == vec!["rro".to_string()]
            && b.held("rro").get(OTHER) == Some(&json!("true")),
        "B5. one realm's change updates that realm and no other",
        format!("{:?}", seen),
    );

    // A realm removed and defined again before B saw the id missing.
    let put = |n: &Node, dn: &str| {
        n.dir.put("quiet", person(dn));
        n.persistence.directory_changed(Some(dn));
    };
    put(&a, "uid=old,dc=quiet");
    a.flush().await;
    b.pull().await;
    let removed: Arc<Mutex<Vec<String>>> = Arc::default();
    let log = removed.clone();
    b.lifecycle.on_remove(Arc::new(move |id| {
        log.lock().unwrap().push(id.to_string());
    }));
    a.lifecycle.remove("quiet").unwrap();
    a.dir_clear("quiet");
    a.flush().await;
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    a.lifecycle
        .create("quiet", "quiet again", "", "", &Map::new(), false)
        .unwrap();
    put(&a, "uid=new,dc=quiet");
    a.flush().await;
    b.pull().await;
    let at = |n: &Node| n.lifecycle.registry().get("quiet").unwrap().created_at;
    note(
        *removed.lock().unwrap() == vec!["quiet".to_string()]
            && at(&a) == at(&b)
            && b.dir.entry_at("quiet", "uid=old,dc=quiet").is_none()
            && b.dir.entry_at("quiet", "uid=new,dc=quiet").is_some(),
        "a realm defined again elsewhere is replaced, people and all",
        format!("{:?} {:?} {:?}", removed.lock().unwrap(), at(&a), at(&b)),
    );
    b.set("quiet", OTHER, "false");
    b.flush().await;
    let left: i64 = db
        .query_one(
            "SELECT COUNT(*) FROM sts_ldap_entries WHERE realm = 'quiet'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    note(
        left == 1,
        "and nothing of the predecessor is written back",
        left.to_string(),
    );

    // Settings set on this node while another node's changes are applied:
    // none is lost, here or in the store. Another thread sets them, so a
    // flag of the process that silenced the marks would drop some.
    let stop = Arc::new(AtomicBool::new(false));
    let life = b.lifecycle.clone();
    let done = stop.clone();
    let writer = tokio::task::spawn_blocking(move || {
        let mut n = 600;
        while !done.load(Ordering::SeqCst) {
            n = if n > 3000 { 600 } else { n + 30 };
            for key in ["oauth2.accessTokenTtlS", "oauth2.refreshTokenTtlS"] {
                life.set_override("rro", key, json!(n.to_string())).unwrap();
            }
            std::thread::sleep(std::time::Duration::from_micros(200));
        }
        n
    });
    for i in 0..60 {
        let v = if i % 2 == 0 { "true" } else { "false" };
        elsewhere(&db, "rro", json!({ OTHER: v })).await;
        b.pull().await;
    }
    stop.store(true, Ordering::SeqCst);
    let n = writer.await.unwrap();
    let want = json!(n.to_string());
    let held = b.held("rro");
    b.flush().await;
    let row = stored(&db, "rro").await;
    for key in ["oauth2.accessTokenTtlS", "oauth2.refreshTokenTtlS"] {
        note(
            held.get(key) == Some(&want) && row[key] == want,
            "a setting set while a change was applied is kept",
            format!("{} {:?} {}", key, held.get(key), row[key]),
        );
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

impl Node {
    fn dir_clear(&self, realm: &str) {
        use sts_store::persistence::LiveDirectory;
        self.dir.replace_realm(realm, Vec::new());
    }
}

/// A store whose realm row is given, for the one refusal a replicated
/// update has left (a NUL in the name), which PostgreSQL cannot hold.
#[derive(Default)]
struct Given {
    rows: Mutex<Vec<Json>>,
    seq: std::sync::atomic::AtomicI64,
    asked: std::sync::atomic::AtomicU64,
    written: Mutex<Vec<RealmsDelta>>,
    /// How long a read takes beside, in ms, and how many are refused.
    slow: std::sync::atomic::AtomicU64,
    refused: std::sync::atomic::AtomicU64,
}

impl ChangeLog for Given {
    fn origin(&self) -> String {
        "node-b".to_string()
    }
    fn latest_change_seq(&self) -> StoreFuture<'_, i64> {
        Box::pin(async { Ok(self.seq.load(Ordering::SeqCst)) })
    }
    fn changes_since(
        &self,
        after: i64,
        _limit: i64,
    ) -> StoreFuture<'_, Vec<ChangeRow>> {
        Box::pin(async move {
            self.asked.fetch_add(1, Ordering::SeqCst);
            let slow = 5 + self.slow.load(Ordering::SeqCst);
            tokio::time::sleep(std::time::Duration::from_millis(slow)).await;
            let one_less = |n: u64| n.checked_sub(1);
            let refused = &self.refused;
            if refused
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, one_less)
                .is_ok()
            {
                return Err(sts_store::driver::StoreError::new("restarted"));
            }
            Ok((after + 1..=self.seq.load(Ordering::SeqCst))
                .map(|seq| ChangeRow {
                    seq,
                    origin: "node-a".to_string(),
                    kind: "realms".to_string(),
                    realm: String::new(),
                    key: String::new(),
                })
                .collect())
        })
    }
    fn changes_at(&self, _seqs: Vec<i64>) -> StoreFuture<'_, Vec<ChangeRow>> {
        Box::pin(async { Ok(Vec::new()) })
    }
    fn read_entry<'a>(
        &'a self,
        _realm: &'a str,
        _key: &'a str,
    ) -> StoreFuture<'a, Option<StoredEntry>> {
        Box::pin(async { Ok(None) })
    }
}

impl Driver for Given {
    fn change_log(&self) -> Option<&dyn ChangeLog> {
        Some(self)
    }
    fn name(&self) -> &'static str {
        "given"
    }

    fn follow_realms(&self, _: sts_store::realm_rows::RealmsOf) {}
    fn open(&self) -> StoreFuture<'_, ()> {
        Box::pin(async { Ok(()) })
    }
    fn close(&self) -> StoreFuture<'_, ()> {
        Box::pin(async { Ok(()) })
    }
    fn load_directory(&self) -> StoreFuture<'_, Option<Directory>> {
        Box::pin(async { Ok(Some(Directory::new())) })
    }
    fn load_realms(&self) -> StoreFuture<'_, Option<Vec<Json>>> {
        Box::pin(async { Ok(Some(self.rows.lock().unwrap().clone())) })
    }
    fn load_overrides(&self) -> StoreFuture<'_, Option<Map<String, Json>>> {
        Box::pin(async { Ok(Some(Map::new())) })
    }
    fn save_directory<'a>(
        &'a self,
        _change: &'a DirectoryChange,
    ) -> StoreFuture<'a, Vec<DirectoryOutcome>> {
        Box::pin(async { Ok(Vec::new()) })
    }
    fn save_realms<'a>(&'a self, _rows: &'a [Json]) -> StoreFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }
    fn save_overrides<'a>(
        &'a self,
        _overrides: &'a Map<String, Json>,
    ) -> StoreFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }
    fn save_realms_delta<'a>(
        &'a self,
        _rows: &'a [Json],
        delta: &'a RealmsDelta,
    ) -> StoreFuture<'a, ()> {
        self.written.lock().unwrap().push(delta.clone());
        Box::pin(async { Ok(()) })
    }
}

/// B3. A replicated update refused as a whole keeps the realm as it was,
/// and the next flush clears nothing it never applied.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_update_is_not_written_back() {
    let row = |name: &str, overrides: Json| {
        json!({ "id": "bad", "name": name, "description": "", "domain": "",
                "createdAt": 1_700_000_000_000_i64, "overrides": overrides })
    };
    let given = Arc::new(Given::default());
    *given.rows.lock().unwrap() = vec![row("bad", json!({ LIST: "RS256" }))];
    let b = Node::over(StoreMode::Postgres, given.clone()).await;
    assert_eq!(b.held("bad").get(LIST), Some(&json!("RS256")));
    // The family settings a realm is given at its start are written first.
    b.flush().await;
    *given.rows.lock().unwrap() =
        vec![row("b\0ad", json!({ LIST: "ES256", ALG: "ES256" }))];
    given.seq.fetch_add(1, Ordering::SeqCst);
    b.pull().await;
    assert_eq!(b.held("bad").get(ALG), None, "B3a. the realm is as it was");
    b.set("bad", OTHER, "false");
    b.flush().await;
    let written = given.written.lock().unwrap();
    let change = &written.last().unwrap().upserts[0];
    assert_eq!(
        (json!(change.set), change.cleared.clone(), change.name),
        (json!({ OTHER: "false" }), Vec::<String>::new(), false),
        "B3b. the flush writes this process's change and nothing else"
    );
}

struct Nobody;

impl Applier for Nobody {
    fn run_of(&self, _kind: &str) -> Option<&'static str> {
        None
    }
    fn apply<'a>(&'a self, _row: &'a ChangeRow) -> StoreFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }
}

/// Every unit that asks who may act reads the log before its commit, so a
/// hundred of them at once are one or two reads, not a hundred in a row.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn readers_that_wait_together_share_a_pull() {
    let log = Arc::new(Given::default());
    let nobody: Arc<dyn Applier> = Arc::new(Nobody);
    let r = Replication::new(log.clone(), Arc::downgrade(&nobody), 0);
    let all = (0..100).map(|_| {
        let r = r.clone();
        tokio::spawn(async move { r.sync_now().await.caught_up })
    });
    for one in all.collect::<Vec<_>>() {
        assert!(one.await.unwrap());
    }
    let asked = log.asked.load(Ordering::SeqCst);
    assert!(asked <= 10, "{asked} reads");
}

/// A read that takes longer than a request waits is not begun again and
/// again: the start waits for it. One that fails is asked again, and a
/// database that answers nothing ends the start.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_start_waits_for_a_slow_database_and_not_for_a_dead_one() {
    let log = Arc::new(Given::default());
    let nobody: Arc<dyn Applier> = Arc::new(Nobody);
    let r = Replication::new(log.clone(), Arc::downgrade(&nobody), 0);
    log.seq.store(3, Ordering::SeqCst);
    log.slow.store(5_000, Ordering::SeqCst);
    assert!(r.catch_up().await);
    assert_eq!(log.asked.load(Ordering::SeqCst), 1);
    log.slow.store(0, Ordering::SeqCst);
    log.refused.store(2, Ordering::SeqCst);
    assert!(r.catch_up().await);
    log.refused.store(1_000, Ordering::SeqCst);
    assert!(!r.catch_up().await);
}
