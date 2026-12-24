// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A NODE THAT TAKES IN WHAT THE OTHERS WRITE MORE SLOWLY THAN USUAL, over a
//! store that is given and answers after a while:
//!
//! * a request that waits for what was committed before it is answered by
//!   the first pull begun after it, however long a pull takes;
//! * minted rows and entries are taken in a run at a time, so a node that
//!   writes all the while does not wait for a flush of its own, and a
//!   question of the store, at each row;
//! * a run that cannot be read is read row by row, and none is passed over;
//! * what this node writes between the reading of a run and its application
//!   is not undone by it.

#![allow(clippy::unwrap_used)] // a test file

mod support;

use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::{json, Map, Value as Json};
use sts_cluster::coordination::ReadBarrier;
use sts_store::batch::{FlushAnswer, FlushBatch};
use sts_store::driver::{
    ChangeLog, ChangeRow, Directory, Driver, EntriesRead, MintedRow,
    StoreError, StoreFuture,
};
use sts_store::model::{DirectoryChange, DirectoryOutcome};
use sts_store::persistence::{LiveDirectory as _, StoreMode};
use sts_store::reader_pull::ReaderPull;
use sts_store::replication::Applier as _;
use sts_store::shadow::EntryLookup as _;
use sts_store::StoredEntry;
use tokio::time::Instant;

/// The store: each question takes `each`, and the others write `writes` rows
/// of `kind` before every read of the log.
struct Given {
    kind: &'static str,
    each: Duration,
    writes: i64,
    last: AtomicI64,
    /// The numbers of the entries read, and the questions about rows.
    read: Mutex<Vec<i64>>,
    questions: AtomicU64,
    /// A question about more than one minted row is refused.
    one_by_one: AtomicBool,
    keys: Mutex<Vec<(String, String)>>,
    /// What every row asked for holds, a minted one as it is stored; gone
    /// where nothing is said.
    holds: Mutex<Option<String>>,
    /// The rows of the log name the first five keys over and over.
    again: AtomicBool,
    /// Done once, when the store has read the rows and before it answers.
    meanwhile: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// The entries a flush brought.
    sent: Mutex<Vec<DirectoryChange>>,
}

impl Given {
    fn new(kind: &'static str, each: u64, writes: i64) -> Arc<Given> {
        Arc::new(Given {
            kind,
            each: Duration::from_millis(each),
            writes,
            last: AtomicI64::new(0),
            read: Mutex::default(),
            questions: AtomicU64::new(0),
            one_by_one: AtomicBool::new(false),
            keys: Mutex::default(),
            holds: Mutex::default(),
            again: AtomicBool::new(false),
            meanwhile: Mutex::default(),
            sent: Mutex::default(),
        })
    }

    fn meanwhile(&self) {
        let work = self.meanwhile.lock().unwrap().take();
        if let Some(work) = work {
            work();
        }
    }
}

impl ChangeLog for Given {
    fn origin(&self) -> String {
        "here".to_string()
    }
    fn latest_change_seq(&self) -> StoreFuture<'_, i64> {
        Box::pin(async { Ok(self.last.load(Ordering::SeqCst)) })
    }
    fn changes_since(
        &self,
        after: i64,
        limit: i64,
    ) -> StoreFuture<'_, Vec<ChangeRow>> {
        Box::pin(async move {
            let last = self.last.fetch_add(self.writes, Ordering::SeqCst)
                + self.writes;
            let row = |seq: i64| {
                let name = |of: &str| URL_SAFE_NO_PAD.encode(of);
                let key = match self.kind {
                    "minted" => {
                        let one = format!("row-{seq}");
                        format!("{}.{}", name("test.flush"), name(&one))
                    }
                    _ if self.again.load(Ordering::SeqCst) => {
                        ((seq - 1) % 5 + 1).to_string()
                    }
                    _ => seq.to_string(),
                };
                ChangeRow {
                    seq,
                    origin: "elsewhere".to_string(),
                    kind: self.kind.to_string(),
                    realm: "default".to_string(),
                    key,
                }
            };
            let page = after + 1..=last.min(after + limit);
            Ok(page.map(row).collect())
        })
    }
    fn changes_at(&self, _seqs: Vec<i64>) -> StoreFuture<'_, Vec<ChangeRow>> {
        Box::pin(async { Ok(Vec::new()) })
    }
    fn read_entry<'a>(
        &'a self,
        _realm: &'a str,
        key: &'a str,
    ) -> StoreFuture<'a, Option<StoredEntry>> {
        Box::pin(async move {
            tokio::time::sleep(self.each).await;
            self.read.lock().unwrap().push(key.parse().unwrap());
            Ok(None)
        })
    }
    fn read_entries(
        &self,
        refs: Vec<(String, String)>,
    ) -> StoreFuture<'_, EntriesRead> {
        Box::pin(async move {
            self.questions.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(self.each).await;
            if refs.len() > 1 && self.one_by_one.load(Ordering::SeqCst) {
                return Err(StoreError::new("too many rows"));
            }
            let mut read = self.read.lock().unwrap();
            read.extend(refs.iter().map(|r| r.1.parse::<i64>().unwrap()));
            drop(read);
            let holds = self.holds.lock().unwrap().clone();
            let mut found = EntriesRead::new();
            for at in refs {
                if let Some(holds) = &holds {
                    let one = support::entry(&at.1, &[("theirs", holds)]);
                    found.insert(at, Ok(one));
                }
            }
            self.meanwhile();
            Ok(found)
        })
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
        Box::pin(async { Ok(None) })
    }
    fn load_realms(&self) -> StoreFuture<'_, Option<Vec<Json>>> {
        Box::pin(async { Ok(None) })
    }
    fn load_overrides(&self) -> StoreFuture<'_, Option<Map<String, Json>>> {
        Box::pin(async { Ok(None) })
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
    fn load_keys(&self) -> StoreFuture<'_, Vec<(String, String)>> {
        Box::pin(async { Ok(self.keys.lock().unwrap().clone()) })
    }
    fn save_keys<'a>(
        &'a self,
        realm: &'a str,
        material: &'a str,
    ) -> StoreFuture<'a, ()> {
        Box::pin(async move {
            let row = (realm.to_string(), material.to_string());
            self.keys.lock().unwrap().push(row);
            Ok(())
        })
    }
    fn mints(&self) -> bool {
        self.kind == "minted"
    }
    fn save_together<'a>(
        &'a self,
        batch: &'a FlushBatch,
    ) -> StoreFuture<'a, FlushAnswer> {
        Box::pin(async {
            self.sent.lock().unwrap().extend(batch.directory.clone());
            tokio::time::sleep(self.each).await;
            Ok(FlushAnswer::default())
        })
    }
    fn read_minted_many(
        &self,
        refs: Vec<(String, String, String)>,
    ) -> StoreFuture<'_, Vec<MintedRow>> {
        Box::pin(async move {
            self.questions.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(self.each).await;
            if refs.len() > 1 && self.one_by_one.load(Ordering::SeqCst) {
                return Err(StoreError::new("too many rows"));
            }
            let holds = self.holds.lock().unwrap().clone();
            let row = |(handle, realm, key): (String, String, String)| {
                let body = holds.clone()?;
                Some(MintedRow {
                    handle,
                    realm,
                    key,
                    key_sealed: String::new(),
                    body,
                    written_at: 0,
                    expires_at: None,
                })
            };
            let found = refs.into_iter().filter_map(row).collect();
            self.meanwhile();
            Ok(found)
        })
    }
}

/// Each pull takes ten seconds and the others never stop writing. The
/// request may wait for thirty.
#[tokio::test(start_paused = true)]
async fn a_request_is_answered_by_the_first_pull_begun_after_it() {
    let store = Given::new("directory", 10_000, 20);
    let p = support::process(StoreMode::Postgres, store.clone());
    p.persistence.start().await.unwrap();
    let barrier = ReadBarrier::new(
        Arc::new(ReaderPull(Arc::downgrade(&p.persistence))),
        Arc::new(|| 30_000.0),
    );
    // One is under way, and proves nothing about what comes after it.
    let timed = p.persistence.clone();
    let early = tokio::spawn(async move { timed.pull_changes().await });
    tokio::time::sleep(Duration::from_secs(1)).await;
    let committed = store.last.fetch_add(1, Ordering::SeqCst) + 1;
    let began = Instant::now();
    let answer = barrier.wait().await;
    assert!(answer.is_ok(), "{answer:?} {:?}", barrier.stats());
    let took = began.elapsed();
    assert!(took < Duration::from_secs(22), "{took:?}");
    assert!(store.read.lock().unwrap().contains(&committed));
    assert!(early.await.unwrap().is_ok());
}

/// Two hundred rows of another node, while this one writes without a pause
/// and a question of the store takes a tenth of a second.
async fn while_it_writes(kind: &'static str) {
    let store = Given::new(kind, 100, 200);
    let p = support::process(StoreMode::Postgres, store.clone());
    p.persistence.start().await.unwrap();
    let done = Arc::new(AtomicBool::new(false));
    let (over, minted) = (done.clone(), p.minted.clone());
    let (persistence, directory) = (p.persistence.clone(), p.directory.clone());
    let writes = tokio::spawn(async move {
        let mut n = 0;
        while !over.load(Ordering::SeqCst) {
            n += 1;
            minted.set("mine", json!({ "n": n }));
            let dn = "uid=mine,dc=example,dc=com";
            let said = n.to_string();
            directory.put("default", support::entry(dn, &[("n", &said)]));
            persistence.directory_changed(Some(dn));
            persistence.flush().await.unwrap();
        }
        n
    });
    tokio::time::sleep(Duration::from_secs(1)).await;
    let began = Instant::now();
    p.persistence.pull_changes().await.unwrap();
    let took = began.elapsed();
    done.store(true, Ordering::SeqCst);
    let flushes = writes.await.unwrap();
    assert!(flushes > 5, "it wrote {flushes} times");
    let questions = store.questions.load(Ordering::SeqCst);
    assert!(
        took < Duration::from_secs(4),
        "{took:?}, {questions} questions"
    );
    assert!(questions < 20, "{questions} questions for 200 rows");
}

#[tokio::test(start_paused = true)]
async fn a_node_that_writes_all_the_while_takes_in_minted_rows() {
    while_it_writes("minted").await;
}

#[tokio::test(start_paused = true)]
async fn a_node_that_writes_all_the_while_takes_in_entries() {
    while_it_writes("directory").await;
}

/// The others ended three rows this node holds.
#[tokio::test(start_paused = true)]
async fn a_run_that_cannot_be_read_is_read_row_by_row() {
    let store = Given::new("minted", 1, 3);
    let p = support::process(StoreMode::Postgres, store.clone());
    p.persistence.start().await.unwrap();
    let names = ["row-1", "row-2", "row-3"];
    for name in names {
        p.minted.set(name, json!({ "held": name }));
    }
    p.persistence.flush().await.unwrap();
    store.one_by_one.store(true, Ordering::SeqCst);
    p.persistence.pull_changes().await.unwrap();
    for name in names {
        assert_eq!(p.minted.get(name), None, "{name}");
    }
}

/// The same of entries: each of the three is asked for, by itself.
#[tokio::test(start_paused = true)]
async fn entries_that_cannot_be_read_together_are_read_one_by_one() {
    let store = Given::new("directory", 1, 3);
    let p = support::process(StoreMode::Postgres, store.clone());
    p.persistence.start().await.unwrap();
    store.one_by_one.store(true, Ordering::SeqCst);
    p.persistence.pull_changes().await.unwrap();
    assert_eq!(*store.read.lock().unwrap(), [1, 2, 3]);
}

/// Five entries of another node are read together, and before they are
/// applied this node changes one of them and deletes another.
#[tokio::test(start_paused = true)]
async fn entries_written_here_since_the_run_was_read_are_kept() {
    let store = Given::new("directory", 1, 5);
    let p = support::process(StoreMode::Postgres, store.clone());
    p.persistence.start().await.unwrap();
    // What both nodes held before.
    *store.holds.lock().unwrap() = Some("one".to_string());
    p.persistence.pull_changes().await.unwrap();
    let held = |p: &support::Process, n: i64, name: &str| {
        let entry = p.directory.entry_at("default", &n.to_string())?;
        entry.attributes.get(name).map(|v| v[0].clone())
    };
    let said = |text: &str| Some(text.to_string());
    assert_eq!(held(&p, 2, "theirs"), said("one"));

    // The same five, read again.
    *store.holds.lock().unwrap() = Some("two".to_string());
    store.again.store(true, Ordering::SeqCst);
    let (dir, marks) = (p.directory.clone(), p.persistence.clone());
    *store.meanwhile.lock().unwrap() = Some(Box::new(move || {
        let mine = support::entry("2", &[("theirs", "one"), ("mine", "here")]);
        dir.put("default", mine);
        dir.apply_entry("default", "3", None);
        marks.directory_changed(Some("2"));
        marks.directory_changed(Some("3"));
    }));
    p.persistence.pull_changes().await.unwrap();
    assert!(store.meanwhile.lock().unwrap().is_none());
    for n in [1, 4, 5] {
        assert_eq!(held(&p, n, "theirs"), said("two"), "{n}");
    }
    assert_eq!(held(&p, 2, "mine"), said("here"));
    assert_eq!(held(&p, 2, "theirs"), said("two"));
    assert_eq!(held(&p, 3, "theirs"), None);

    // And both are owed to the store.
    p.persistence.flush().await.unwrap();
    let sent = store.sent.lock().unwrap();
    let written: Vec<&str> = sent
        .iter()
        .flat_map(|c| c.upserts.iter().map(|u| u.key.as_str()))
        .collect();
    let deleted: Vec<&str> = sent
        .iter()
        .flat_map(|c| c.deletes.iter().map(|d| d.key.as_str()))
        .collect();
    assert_eq!((written, deleted), (vec!["2"], vec!["3"]));
}

/// The same of minted rows, once for the page that is read ahead and once
/// for the question a run asks by itself.
#[tokio::test(start_paused = true)]
async fn rows_written_here_since_the_run_was_read_are_kept() {
    for ahead in [true, false] {
        let store = Given::new("minted", 1, 5);
        let p = support::process(StoreMode::Postgres, store.clone());
        p.persistence.start().await.unwrap();
        for n in 1..=5 {
            p.minted.set(&format!("row-{n}"), json!({ "was": n }));
        }
        p.persistence.flush().await.unwrap();
        let theirs = json!({ "theirs": "two" });
        let keys = p.persistence.data_keys();
        let body = keys.seal(&theirs.to_string(), "minted-rows", "").unwrap();
        *store.holds.lock().unwrap() = Some(body);
        let minted = p.minted.clone();
        *store.meanwhile.lock().unwrap() = Some(Box::new(move || {
            minted.set("row-2", json!({ "mine": "here" }));
            minted.delete("row-3");
        }));
        if ahead {
            p.persistence.pull_changes().await.unwrap();
        } else {
            let rows = store.changes_since(0, 500).await.unwrap();
            let run: Vec<&ChangeRow> = rows.iter().collect();
            let answers = p.persistence.apply_run(&run).await.unwrap();
            assert!(answers.iter().all(Result::is_ok), "{answers:?}");
        }
        assert!(store.meanwhile.lock().unwrap().is_none(), "{ahead}");
        for n in [1, 4, 5] {
            let held = p.minted.get(&format!("row-{n}"));
            assert_eq!(held.as_ref(), Some(&theirs), "{ahead} {n}");
        }
        let mine = Some(json!({ "mine": "here" }));
        assert_eq!(p.minted.get("row-2"), mine, "{ahead}");
        assert_eq!(p.minted.get("row-3"), None, "{ahead}");
    }
}
