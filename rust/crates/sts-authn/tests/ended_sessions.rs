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
use std::sync::Arc;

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

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn two_nodes_keep_a_session_ended_on_postgres() {
    two_nodes(Database::Postgres).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn two_nodes_keep_a_session_ended_on_mariadb() {
    two_nodes(Database::Mariadb).await;
}
