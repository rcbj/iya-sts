// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A SESSION THAT ENDED STAYS ENDED, whatever else was being done with it:
//! by a door that had read it before, in the same unit of work or in
//! another request, by another node, and with units of work on and off.

#![allow(clippy::unwrap_used, clippy::expect_used)] // a test file

mod plain;

use std::collections::HashMap;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::{Arc, Mutex};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use plain::{sign_in, Jar, Plain};
use serde_json::{json, Value};
use sts_authn::ports::Response;
use sts_authn::Sessions;
use sts_core::mode::Mode;
use sts_core::realm::{RealmRegistry, SettingsEnvironment};
use sts_core::realm_lifecycle::RealmLifecycle;
use sts_core::realm_store::StoreHandles;
use sts_core::settings::Settings;
use sts_core::unit::{Ended, InMemory, Units};
use sts_guards::databases::Database;
use sts_store::mariadb::MariadbDriver;
use sts_store::persistence::{MemoryDirectory, Persistence, StoreMode};
use sts_store::postgres::PostgresDriver;
use sts_store::unit_commit::{Commits, UnitCommits};
use sts_store::Driver;

const NOW: f64 = 1_766_000_000_000.0;
const IDLE_S: f64 = 600.0;

fn id_of(session: &Value) -> String {
    session["id"].as_str().unwrap().to_string()
}

/// Every request writes the time it used the session.
fn idle_timeout(p: &Plain) {
    let mut settings = p.settings.lock().unwrap();
    settings.insert("authn.sessionIdleTimeoutS".into(), json!(IDLE_S));
}

fn later(p: &Plain, ms: f64) {
    *p.now.lock().unwrap() += ms;
}

fn in_memory(on: bool) -> Arc<Units> {
    let units = Units::new(Arc::new(Settings::new(
        json!({ "persistence": { "atomicUnits": on } }),
        HashMap::new(),
    )));
    units.commit_through(Arc::new(InMemory::default()));
    units
}

/// Ends `id` when the door that is running next asks one of its ports.
fn end_meanwhile(p: &Plain, s: &Arc<Sessions>, id: &str) {
    let (s, id) = (s.clone(), id.to_string());
    *p.meanwhile.lock().unwrap() = Some(Box::new(move || {
        assert!(s.end_session_by_id(&id, "a sign-out", "user").is_some());
    }));
}

#[tokio::test]
async fn a_door_that_had_read_a_session_does_not_put_it_back() {
    for on in [false, true] {
        let units = in_memory(on);

        // A request that uses it.
        let p = Plain::new(NOW, false);
        idle_timeout(&p);
        let (s, _life) = plain::service(&p, &StoreHandles::new(), None);
        let mut jar = Jar::default();
        let id = id_of(&sign_in(&s, &mut jar, "dora").unwrap());
        later(&p, 5000.0);
        end_meanwhile(&p, &s, &id);
        let asked = async { s.session_of(&jar.request(), false) };
        let ended = units.run("a request", asked, |_| true).await;
        assert!(!matches!(ended, Ended::Committed(Some(_))), "units {on}");
        assert!(s.session_by_id(&id).is_none(), "units {on}: put back");

        // The same person authenticating again in the browser that has it:
        // they are signed in, on another session.
        let mut jar = Jar::default();
        let id = id_of(&sign_in(&s, &mut jar, "dora").unwrap());
        later(&p, 5000.0);
        end_meanwhile(&p, &s, &id);
        let again = async { sign_in(&s, &mut jar, "dora").unwrap() };
        let Ended::Committed(new) = units.run("again", again, |_| true).await
        else {
            panic!("units {on}: the sign-in was refused");
        };
        assert!(p.meanwhile.lock().unwrap().is_none(), "nothing ended it");
        assert!(s.session_by_id(&id).is_none(), "units {on}: put back");
        assert_ne!(id_of(&new), id);
        let now = s.session_of(&jar.request(), false).unwrap();
        assert_eq!(id_of(&now), id_of(&new));

        // An account chosen in a browser that holds two.
        let p = Plain::new(NOW, true);
        let (s, _life) = plain::service(&p, &StoreHandles::new(), None);
        let mut jar = Jar::default();
        let first = id_of(&sign_in(&s, &mut jar, "dora").unwrap());
        sign_in(&s, &mut jar, "emil").unwrap();
        // It becomes the browser's own when the other is signed out of.
        let out = async {
            let mut response = Response::default();
            s.end_session(&jar.request(), &mut response);
            jar.take(&response);
        };
        units.run("a sign-out", out, |_| true).await;
        s.end_session_by_id(&first, "a sign-out", "user").unwrap();
        s.after_account_sign_out(&jar.request(), &mut Response::default());
        assert!(s.store().is_empty(), "units {on}: put back");
    }
}

/// A browser with dora and emil signed in, and the set that holds them.
struct Browser {
    plain: Arc<Plain>,
    sessions: Arc<Sessions>,
    jar: Jar,
    emil: String,
    set: String,
    _life: Arc<RealmLifecycle>,
}

impl Browser {
    fn new() -> Browser {
        let plain = Plain::new(NOW, true);
        let (sessions, life) =
            plain::service(&plain, &StoreHandles::new(), None);
        let mut jar = Jar::default();
        sign_in(&sessions, &mut jar, "dora").unwrap();
        let emil = id_of(&sign_in(&sessions, &mut jar, "emil").unwrap());
        let sets = sessions.account_sets().store().entries();
        assert_eq!(sets.len(), 1);
        later(&plain, 5000.0);
        Browser {
            plain,
            sessions,
            jar,
            emil,
            set: sets[0].0.clone(),
            _life: life,
        }
    }

    /// Another request, done by another thread when `door` reads the clock
    /// or a setting for the `at`-th time; whether it came to that.
    async fn during<T>(
        &mut self,
        on: bool,
        at: usize,
        other: impl FnOnce(&Sessions) + Send + 'static,
        door: impl FnOnce(&Sessions, &mut Jar) -> T,
    ) -> (bool, Option<T>) {
        let there = self.sessions.clone();
        *self.plain.reads.lock().unwrap() = Some(at);
        *self.plain.meanwhile.lock().unwrap() = Some(Box::new(move || {
            std::thread::spawn(move || other(&there)).join().unwrap();
        }));
        let work = async { door(&self.sessions, &mut self.jar) };
        let ended = in_memory(on).run("a request", work, |_| true).await;
        let answer = match ended {
            Ended::Committed(answer) => Some(answer),
            _ => None,
        };
        (
            self.plain.meanwhile.lock().unwrap().take().is_none(),
            answer,
        )
    }

    fn held(&self) -> Option<Value> {
        self.sessions.account_sets().store().get(&self.set)
    }

    /// The picker shows them as signed in, in the set the cookie opens or, with
    /// none, in the one it begins.
    fn lists(&self, name: &str) -> bool {
        let asked = self.jar.request();
        asked.accounts.lock().response_open = true;
        let shown = self.sessions.browser_accounts(&asked);
        let all = shown["accounts"].as_array().unwrap();
        all.iter()
            .any(|one| one["username"] == name && !one["signedInAt"].is_null())
    }
}

type Door = fn(&Sessions, &mut Jar);

fn fay_signs_in(s: &Sessions, jar: &mut Jar) {
    sign_in(s, jar, "fay").unwrap();
}

fn the_picker_is_drawn(s: &Sessions, jar: &mut Jar) {
    s.browser_accounts(&jar.request());
}

fn dora_is_chosen(s: &Sessions, jar: &mut Jar) {
    let shown = s.browser_accounts(&jar.request());
    let all = shown["accounts"].as_array().unwrap();
    let dora = all.iter().find(|one| one["username"] == "dora");
    let Some(dora) = dora else {
        return;
    };
    let mut response = Response::default();
    s.accounts_act(
        &jar.request(),
        &mut response,
        &json!({ "id": "one", "returnTo": "/oauth2/authorize" }),
        &json!({ "action": "select", "account": dora["key"] }),
        &|to| to.to_string(),
    );
    jar.take(&response);
}

const DOORS: [(&str, Door); 3] = [
    ("a sign-in", fay_signs_in),
    ("the picker", the_picker_is_drawn),
    ("a choice", dora_is_chosen),
];

/// Whatever moment of a request another one signs somebody out at, the
/// browser's set does not list them as signed in again.
#[tokio::test]
async fn an_account_signed_out_of_is_not_put_back_into_the_set() {
    for on in [false, true] {
        for (name, door) in DOORS {
            let mut at = 0;
            loop {
                let mut b = Browser::new();
                let emil = b.emil.clone();
                let out = move |s: &Sessions| {
                    assert!(s
                        .end_session_by_id(&emil, "a sign-out", "user")
                        .is_some());
                };
                let (met, done) = b.during(on, at, out, door).await;
                if !met {
                    break;
                }
                let said = format!("{name}, units {on}, reading {at}");
                let set = b.held().unwrap();
                assert!(set["sessions"].get(&b.emil).is_none(), "{said}");
                if name == "a sign-in" && done.is_some() {
                    assert!(b.lists("fay"), "{said}: {set}");
                }
                at += 1;
            }
            assert!(at > 3, "{name}, units {on}: read {at} times");
        }
    }
}

/// A set that is deleted while a request has it in hand stays deleted, and
/// whoever signs in is in one that the browser's cookie opens.
#[tokio::test]
async fn a_set_that_went_is_not_put_back() {
    for on in [false, true] {
        for (name, door) in DOORS {
            let mut at = 0;
            loop {
                let mut b = Browser::new();
                let id = b.set.clone();
                let goes = move |s: &Sessions| {
                    s.account_sets().store().delete(&id);
                };
                let (met, done) = b.during(on, at, goes, door).await;
                if !met {
                    break;
                }
                let said = format!("{name}, units {on}, reading {at}");
                assert!(b.held().is_none(), "{said}");
                if name == "a sign-in" && done.is_some() {
                    assert!(b.lists("fay"), "{said}");
                }
                at += 1;
            }
            assert!(at > 3, "{name}, units {on}: read {at} times");
        }
    }
}

/// The expiry job deletes an empty set, and not one somebody has signed in
/// with since it looked.
#[tokio::test]
async fn a_set_somebody_signs_in_with_is_not_swept() {
    let (mut at, mut kept) = (0, 0);
    loop {
        let mut b = Browser::new();
        let sessions = b.held().unwrap()["sessions"].clone();
        for id in sessions.as_object().unwrap().keys() {
            let out = b.sessions.end_session_by_id(id, "a sign-out", "user");
            assert!(out.is_some());
        }
        // Past the time it remembers them.
        later(&b.plain, 31.0 * 24.0 * 3_600_000.0);
        let browser = Arc::new(Mutex::new(b.jar.clone()));
        let its = browser.clone();
        let comes = move |s: &Sessions| {
            sign_in(s, &mut its.lock().unwrap(), "fay").unwrap();
        };
        let sweeps = |s: &Sessions, _: &mut Jar| {
            s.account_sets()
                .sweep(&mut |sid| s.session_by_id(sid).is_some())
        };
        let (met, counts) = b.during(false, at, comes, sweeps).await;
        let counts = counts.unwrap();
        if !met {
            assert_eq!((counts.sets, counts.deleted), (1, 1));
            assert!(b.held().is_none());
            break;
        }
        b.jar = browser.lock().unwrap().clone();
        assert!(b.lists("fay"), "reading {at}: {counts:?}");
        kept += u64::from(b.held().is_some());
        at += 1;
    }
    assert!(kept > 0, "nobody came while it was looked at");
}

/// One node over a database, whose sessions are stored.
struct Node {
    sessions: Arc<Sessions>,
    plain: Arc<Plain>,
    persistence: Arc<Persistence>,
    units: Arc<Units>,
}

impl Node {
    async fn start(url: &str, kek: &Path, on: bool) -> Node {
        let env = [
            ("STS_MODE", "product"),
            ("STS_KEYS_SOURCE", "persisted"),
            ("STS_KEYS_KEK_PROVIDER", "file"),
            ("STS_SECRETS_ALLOW_LOCAL_SECRETS", "true"),
            ("STS_KEYS_KEK_FILE", kek.to_str().unwrap()),
        ];
        let env = env.map(|(k, v)| (k.to_string(), v.to_string()));
        let settings = Arc::new(Settings::new(
            json!({"persistence": {"writeDelay": 0, "atomicUnits": on}}),
            env.into_iter().collect(),
        ));
        let registry = Arc::new(RealmRegistry::new(Arc::new(
            SettingsEnvironment::new(settings.clone(), Vec::new()),
        )));
        let lifecycle = RealmLifecycle::new(
            registry,
            settings.clone(),
            Arc::new(Mode::new(settings.clone())),
        );
        let handles = StoreHandles::new();
        let plain = Plain::new(NOW, false);
        idle_timeout(&plain);
        let (sessions, _) =
            plain::service(&plain, &handles, Some(lifecycle.clone()));
        let maria = url.starts_with("mysql") || url.starts_with("mariadb");
        let (mode, driver): (_, Arc<dyn Driver>) = if maria {
            let driver = MariadbDriver::new(url, false, "", 4).unwrap();
            (StoreMode::Mariadb, Arc::new(driver))
        } else {
            let driver = PostgresDriver::new(url, false, 4).unwrap();
            (StoreMode::Postgres, Arc::new(driver))
        };
        let units = Units::new(settings.clone());
        let persistence = Persistence::new(
            mode,
            Some(driver),
            settings,
            lifecycle,
            Arc::new(MemoryDirectory::default()),
        );
        persistence.attach_minted(handles);
        let commits = UnitCommits::new(&persistence);
        units.commit_through(Arc::new(Commits(commits)));
        persistence.start().await.unwrap();
        Node {
            sessions,
            plain,
            persistence,
            units,
        }
    }

    /// One request, and what it wrote stored where no unit stores it.
    async fn request<T>(&self, work: impl FnOnce() -> T) -> Ended<T> {
        let ended = self.units.run("test", async { work() }, |_| true).await;
        self.persistence.flush().await.unwrap();
        ended
    }

    async fn settle(&self) {
        self.persistence.flush().await.unwrap();
        self.persistence.pull_changes().await.unwrap();
    }
}

async fn two_nodes(database: Database) {
    let Some(url) = database.address() else {
        return;
    };
    // One key for a database, which opens for no other.
    let name = format!("sts-ended-{database:?}-{}", std::process::id());
    let kek = std::env::temp_dir().join(name);
    let key = sts_crypto::random::random_bytes(32).unwrap();
    std::fs::write(&kek, STANDARD.encode(key)).unwrap();
    let mine = std::fs::Permissions::from_mode(0o600);
    std::fs::set_permissions(&kek, mine).unwrap();
    for on in [false, true] {
        ended_on_one(&url, &kek, on).await;
        one_set_at_two(&url, &kek, on).await;
    }
    std::fs::remove_file(&kek).unwrap();
}

async fn ended_on_one(url: &str, kek: &Path, on: bool) {
    let one = Arc::new(Node::start(url, kek, on).await);
    let two = Arc::new(Node::start(url, kek, on).await);
    let mut all = Vec::new();
    for round in 0..30 {
        let mut jar = Jar::default();
        let signing = || sign_in(&one.sessions, &mut jar, "dora").unwrap();
        let Ended::Committed(session) = one.request(signing).await else {
            panic!("the sign-in was refused");
        };
        let id = id_of(&session);
        two.settle().await;
        assert!(two.sessions.session_by_id(&id).is_some(), "not there yet");
        for node in [&one, &two] {
            later(&node.plain, 5000.0);
        }
        // Signed out of on one node while both are asked with its cookie.
        let mut asked = Vec::new();
        for node in [&one, &two, &two] {
            let (node, jar) = (node.clone(), jar.clone());
            asked.push(tokio::spawn(async move {
                let of = || node.sessions.session_of(&jar.request(), false);
                node.request(of).await;
            }));
        }
        let gone = || {
            one.sessions
                .end_session_by_id(&id, "a sign-out", "user")
                .is_some()
        };
        let signed_out = one.request(gone).await;
        assert!(matches!(signed_out, Ended::Committed(true)));
        // From here the node it ended on never answers it.
        assert!(one.sessions.session_by_id(&id).is_none(), "round {round}");
        for one in asked {
            one.await.unwrap();
        }
        assert!(one.sessions.session_by_id(&id).is_none(), "round {round}");
        two.settle().await;
        one.settle().await;
        two.settle().await;
        assert!(two.sessions.session_by_id(&id).is_none(), "round {round}");
        assert!(one.sessions.session_by_id(&id).is_none(), "round {round}");
        all.push(id);
    }
    // And a node that starts now finds none of them.
    let three = Node::start(url, kek, on).await;
    let back = |id: &String| three.sessions.session_by_id(id).is_some();
    assert!(!all.iter().any(back), "units {on}: stored again");
    for node in [&one, &two, &Arc::new(three)] {
        node.persistence.stop().await.unwrap();
    }
}

/// One browser at two nodes: emil is signed out of at one while fay signs in
/// at the other, and both nodes draw the picker.
async fn one_set_at_two(url: &str, kek: &Path, on: bool) {
    let one = Arc::new(Node::start(url, kek, on).await);
    let two = Arc::new(Node::start(url, kek, on).await);
    for node in [&one, &two] {
        let mut settings = node.plain.settings.lock().unwrap();
        settings.insert("authn.multipleAccounts".into(), json!(true));
    }
    let mut joined = 0;
    for round in 0..30 {
        let said = format!("units {on}, round {round}");
        let mut jar = Jar::default();
        let both = || {
            sign_in(&one.sessions, &mut jar, "dora").unwrap();
            sign_in(&one.sessions, &mut jar, "emil").unwrap()
        };
        let Ended::Committed(emil) = one.request(both).await else {
            panic!("{said}: the sign-ins were refused");
        };
        let emil = id_of(&emil);
        let row = one.sessions.session_by_id(&emil).unwrap();
        let set = row["accountSetId"].as_str().unwrap().to_string();
        two.settle().await;
        let mut asked = Vec::new();
        for node in [&one, &one, &two] {
            let (node, jar) = (node.clone(), jar.clone());
            asked.push(tokio::spawn(async move {
                let draws = || node.sessions.browser_accounts(&jar.request());
                node.request(draws).await;
            }));
        }
        let (at_two, mut its) = (two.clone(), jar.clone());
        let fay = tokio::spawn(async move {
            let comes = || sign_in(&at_two.sessions, &mut its, "fay").unwrap();
            match at_two.request(comes).await {
                Ended::Committed(fay) => Some(id_of(&fay)),
                _ => None,
            }
        });
        let out = || {
            one.sessions
                .end_session_by_id(&emil, "a sign-out", "user")
                .is_some()
        };
        let out = one.request(out).await;
        for one in asked {
            one.await.unwrap();
        }
        let fay = fay.await.unwrap();
        two.settle().await;
        one.settle().await;
        two.settle().await;
        for node in [&one, &two] {
            let held = node.sessions.account_sets().store().get(&set).unwrap();
            let lists = |id: &str| held["sessions"].get(id).is_some();
            if matches!(out, Ended::Committed(true)) {
                assert!(!lists(&emil), "{said}: put back: {held}");
            }
            if let Some(fay) = &fay {
                assert!(lists(fay), "{said}: lost: {held}");
                joined += 1;
            }
        }
    }
    assert!(joined > 0, "units {on}: she was refused every time");
    for node in [&one, &two] {
        node.persistence.stop().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn two_nodes_keep_a_session_ended_on_postgres() {
    two_nodes(Database::Postgres).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn two_nodes_keep_a_session_ended_on_mariadb() {
    two_nodes(Database::Mariadb).await;
}
