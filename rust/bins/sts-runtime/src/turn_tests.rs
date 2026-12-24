// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Requests that work on one copy of the directory at once: what one waits
//! for outside this process keeps no other waiting, and what one has written
//! and not committed no other reads, with units of work off and on.

#![allow(clippy::unwrap_used)] // tests

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::json;
use sts_core::settings::Settings;
use sts_core::unit;
use sts_directory::EntryExt;
use sts_store::shadow::EntryLookup;
use sts_store::StoredEntry;
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;
use tokio::sync::Notify;
use tower::ServiceExt;

use crate::admin_api::LiveDir;
use crate::outbound::{Destination, Effect};
use crate::stack::Stack;

const REALM: &str = "default";

/// Long enough for a request that need not wait on a busy machine.
const SOON: Duration = Duration::from_secs(20);

async fn stack(atomic: bool) -> Arc<Stack> {
    let settings = Settings::new(
        json!({ "persistence": { "mode": "memory", "atomicUnits": atomic },
                "federation": { "outboundConnectTimeoutMs": 600_000,
                                "outboundAllowHttp": true } }),
        crate::test_environment::dials_nobody(),
    );
    let stack = Stack::build(Arc::new(settings)).unwrap();
    stack.start().await.unwrap();
    Arc::new(stack)
}

/// An entry of `ou=roles`, whose `description` lists who wrote it.
fn role(stack: &Stack, name: &str) -> (String, StoredEntry) {
    let base = stack.registry.base_dn_of(&stack.registry.default_realm());
    let mut entry = StoredEntry {
        dn: format!("cn={name},ou=roles,{base}"),
        ..Default::default()
    };
    for (k, v) in [("cn", name), ("entryuuid", name), ("description", "0")] {
        entry.attributes.insert(k.into(), vec![v.into()]);
    }
    (entry.dn.to_lowercase(), entry)
}

/// The entry in the caller's view of the copy: its last writer.
fn read(dir: &LiveDir, key: &str) -> Option<String> {
    let tree = dir.tree();
    let r = LiveDir::realm_index(&tree, REALM).unwrap();
    let e = tree.get(r, key)?;
    Some(e.first("sn").unwrap_or("nobody").to_string())
}

/// Adds `who` to the entry's writers, reading what is there.
fn write(dir: &LiveDir, key: &str, who: &str) {
    let mut tree = dir.tree();
    let r = LiveDir::realm_index(&tree, REALM).unwrap();
    let mut mine = tree.get(r, key).unwrap().clone();
    mine.attributes.insert("sn".into(), vec![who.into()]);
    let count: usize = mine.first("description").unwrap().parse().unwrap();
    let count = vec![(count + 1).to_string()];
    mine.attributes.insert("description".into(), count);
    let pairs: Vec<_> = mine.attributes.into_iter().collect();
    tree.put_entry(r, &mine.dn, &pairs, None, None).unwrap();
}

/// What is waited for, by name: a test that hangs says where.
async fn soon<T>(what: &str, work: impl Future<Output = T>) -> T {
    let done = tokio::time::timeout(SOON, work).await;
    done.unwrap_or_else(|_| panic!("{what}: not after {SOON:?}"))
}

/// A server that takes a connection and says nothing, until it is let.
async fn silent() -> (Destination, Arc<Notify>, Arc<Notify>) {
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = tcp.local_addr().unwrap().port();
    let (asked, speak) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    let (heard, may) = (asked.clone(), speak.clone());
    tokio::spawn(async move {
        let (held, _) = tcp.accept().await.unwrap();
        heard.notify_one();
        may.notified().await;
        drop(held);
    });
    let to = Destination {
        host: "127.0.0.1".into(),
        port,
        address: None,
        path: None,
        tls: None,
    };
    (to, asked, speak)
}

/// `/write/{key}/{who}/{status}` writes an entry; `/ask/{key}/{who}/{how}`
/// asks the silent server in between: `before` it wrote, `after`, or
/// `never` writing.
fn routes(stack: &Arc<Stack>, to: Destination) -> axum::Router {
    type At = axum::extract::Path<(String, String, String)>;
    let one = stack.clone();
    let writes = move |axum::extract::Path((key, who, status)): At| {
        let one = one.clone();
        async move {
            write(&one.admin.dir, &key, &who);
            // Others come by before it is committed.
            tokio::task::yield_now().await;
            StatusCode::from_bytes(status.as_bytes()).unwrap()
        }
    };
    let (two, to) = (stack.clone(), Arc::new(to));
    let asks = move |axum::extract::Path((key, who, how)): At| {
        let (one, to) = (two.clone(), to.clone());
        async move {
            let dir = &one.admin.dir;
            if how == "before" {
                write(dir, &key, &who);
            }
            let door = &one.trust.outbound;
            unit::waiting(async {
                let mut peer = door.connect(&to, Effect::Asks).await.unwrap();
                // Nothing more than the end of it ever comes.
                peer.read_to_end(&mut Vec::new()).await.unwrap();
            })
            .await;
            if how == "after" {
                write(dir, &key, &who);
            }
            read(dir, &key).unwrap_or_default()
        }
    };
    let routes = axum::Router::new()
        .route("/write/{key}/{who}/{status}", axum::routing::post(writes))
        .route("/ask/{key}/{who}/{how}", axum::routing::post(asks));
    stack.guard(stack.admin.one_at_a_time(routes))
}

async fn send(router: &axum::Router, path: String) -> (u16, String) {
    let path = path.replace(',', "%2C").replace('=', "%3D");
    let ask = Request::post(path).body(Body::empty()).unwrap();
    let answer = router.clone().oneshot(ask).await.unwrap();
    let status = answer.status().as_u16();
    let body = axum::body::to_bytes(answer.into_body(), 1 << 20).await;
    (status, String::from_utf8(body.unwrap().to_vec()).unwrap())
}

fn held(stack: &Stack, key: &str, name: &str) -> String {
    let e = stack.directory.entry_at(REALM, key).unwrap();
    e.first(name).unwrap_or("nobody").to_string()
}

/// One request waits for a peer that says nothing. Everybody else is
/// answered meanwhile, their writes to the one entry it is about are all
/// kept, and it finds them when it goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_that_waits_outside_keeps_nobody_waiting() {
    for atomic in [false, true] {
        let stack = stack(atomic).await;
        let (key, entry) = role(&stack, "one");
        stack.directory.put(REALM, entry);
        let (to, asked, speak) = silent().await;
        let router = routes(&stack, to);
        let (r, path) = (router.clone(), format!("/ask/{key}/slow/after"));
        let slow = tokio::spawn(async move { send(&r, path).await });
        soon("the peer is asked", asked.notified()).await;
        let many = (0..30).map(|i| {
            let (r, key) = (router.clone(), key.clone());
            tokio::spawn(async move {
                let write = send(&r, format!("/write/{key}/w{i}/200"));
                let done = tokio::time::timeout(SOON, write).await;
                done.expect("it waited for somebody else's peer")
            })
        });
        for one in many.collect::<Vec<_>>() {
            assert_eq!(one.await.unwrap().0, 200);
        }
        assert_eq!(held(&stack, &key, "description"), "30");
        speak.notify_one();
        assert_eq!(
            soon("the request that waited", slow).await.unwrap(),
            (200, "slow".into())
        );
        assert_eq!(held(&stack, &key, "description"), "31", "one was lost");
        soon("the stop", stack.stop()).await;
    }
}

/// What it wrote before it waited, and has not committed: nobody else sees
/// it, and it is not put over what somebody else committed meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_is_not_committed_during_a_wait_is_put_over_nobodys_write() {
    for overtaken in [false, true] {
        let stack = stack(true).await;
        let (key, entry) = role(&stack, "one");
        let (second, other) = role(&stack, "two");
        stack.directory.put(REALM, entry);
        stack.directory.put(REALM, other);
        let (to, asked, speak) = silent().await;
        let router = routes(&stack, to);
        let (r, path) = (router.clone(), format!("/ask/{key}/slow/before"));
        let slow = tokio::spawn(async move { send(&r, path).await });
        soon("the peer is asked", asked.notified()).await;
        let wrote = if overtaken { &key } else { &second };
        let write = send(&router, format!("/write/{wrote}/fast/200"));
        let write = tokio::time::timeout(SOON, write).await.unwrap();
        assert_eq!(write.0, 200);
        assert_eq!(held(&stack, wrote, "sn"), "fast");
        assert_eq!(held(&stack, wrote, "description"), "1", "it was read");
        speak.notify_one();
        let (status, _) = soon("the request that waited", slow).await.unwrap();
        if overtaken {
            assert_eq!(status, 503);
            assert_eq!(held(&stack, &key, "sn"), "fast");
            assert_eq!(held(&stack, &key, "description"), "1");
        } else {
            assert_eq!(status, 200);
            assert_eq!(held(&stack, &key, "sn"), "slow");
        }
        // The turn is let go of, and the copy is as the directory is.
        let next = send(&router, format!("/write/{key}/next/200"));
        assert_eq!(tokio::time::timeout(SOON, next).await.unwrap().0, 200);
        assert_eq!(held(&stack, &key, "description"), "2");
        soon("the stop", stack.stop()).await;
    }
}

/// Without units a write is everybody's before the wait, as it is in Node.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_units_what_was_written_before_a_wait_is_everybodys() {
    let stack = stack(false).await;
    let (key, entry) = role(&stack, "one");
    stack.directory.put(REALM, entry);
    let (to, asked, speak) = silent().await;
    let router = routes(&stack, to);
    let (r, path) = (router.clone(), format!("/ask/{key}/slow/before"));
    let slow = tokio::spawn(async move { send(&r, path).await });
    soon("the peer is asked", asked.notified()).await;
    assert_eq!(held(&stack, &key, "sn"), "slow");
    let write = send(&router, format!("/write/{key}/fast/200"));
    let write = tokio::time::timeout(SOON, write).await.unwrap();
    assert_eq!(write.0, 200);
    speak.notify_one();
    assert_eq!(
        soon("the request that waited", slow).await.unwrap(),
        (200, "fast".into())
    );
    assert_eq!(held(&stack, &key, "description"), "2");
    soon("the stop", stack.stop()).await;
}

/// A request given up by its client while it waits leaves the turn to the
/// others, and nothing of its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_dropped_while_it_waits_leaves_no_turn_taken() {
    for atomic in [false, true] {
        let stack = stack(atomic).await;
        let (key, entry) = role(&stack, "one");
        stack.directory.put(REALM, entry);
        let (to, asked, _speak) = silent().await;
        let router = routes(&stack, to);
        let (r, path) = (router.clone(), format!("/ask/{key}/slow/before"));
        let slow = tokio::spawn(async move { send(&r, path).await });
        soon("the peer is asked", asked.notified()).await;
        slow.abort();
        assert!(soon("the request that waited", slow)
            .await
            .unwrap_err()
            .is_cancelled());
        for i in 0..3 {
            // Of the family's jobs and requests, which have no turn.
            stack.admin.dir.refresh();
            let next = send(&router, format!("/write/{key}/w{i}/200"));
            let next = tokio::time::timeout(SOON, next).await.unwrap();
            assert_eq!(next.0, 200);
        }
        let all = if atomic { "3" } else { "4" };
        assert_eq!(held(&stack, &key, "description"), all);
        soon("the stop", stack.stop()).await;
    }
}

/// WHO HAS NO TURN REFILLS THE COPY AS WELL, a sweep or another door's
/// request: it takes nothing away that is written there and not taken back
/// yet, not even where others changed the same entry, or a realm was made,
/// meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refill_beside_a_request_takes_nothing_of_it_away() {
    let stack = stack(false).await;
    let (key, entry) = role(&stack, "one");
    stack.directory.put(REALM, entry);
    let dir = &stack.admin.dir;
    for realm_made in [false, true] {
        // As a request has it: the scheduler's first jobs write here too.
        let _turn = stack.admin.serial.lock().await;
        let before: u32 = held(&stack, &key, "description").parse().unwrap();
        dir.reload();
        write(dir, &key, "mine");
        let mut theirs = stack.directory.entry_at(REALM, &key).unwrap();
        let said = format!("theirs {realm_made}");
        theirs.attributes.insert("l".into(), vec![said.clone()]);
        stack.directory.put(REALM, theirs);
        if realm_made {
            let none = serde_json::Map::new();
            let made = stack.lifecycle.create("acme", "", "", "", &none, false);
            made.unwrap();
        }
        dir.refresh();
        assert_eq!(read(dir, &key).as_deref(), Some("mine"));
        dir.write_back();
        let now = held(&stack, &key, "description");
        assert_eq!(now, (before + 1).to_string(), "it was taken away");
        assert_eq!(held(&stack, &key, "l"), said, "somebody's was undone");
        // And one that nobody takes back is not in the way of theirs.
        write(dir, &key, "given up");
        let mut theirs = stack.directory.entry_at(REALM, &key).unwrap();
        theirs.attributes.insert("sn".into(), vec!["theirs".into()]);
        stack.directory.put(REALM, theirs);
        dir.refresh();
        dir.drop_unwritten();
        assert_eq!(read(dir, &key).as_deref(), Some("theirs"));
    }
    soon("the stop", stack.stop()).await;
}

/// The two at once, as often as they can: neither waits for the other for
/// ever, and no write is lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refills_and_writes_at_once_end_and_lose_nothing() {
    const WRITES: usize = 3000;
    let stack = stack(false).await;
    let (key, entry) = role(&stack, "one");
    stack.directory.put(REALM, entry);
    let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let beside = (0..3).map(|_| {
        let (stack, done) = (stack.clone(), done.clone());
        std::thread::spawn(move || {
            while !done.load(std::sync::atomic::Ordering::SeqCst) {
                stack.admin.dir.refresh();
            }
        })
    });
    let beside: Vec<_> = beside.collect();
    let (tell, told) = tokio::sync::oneshot::channel();
    let (one, at) = (stack.clone(), key.clone());
    // Threads of the test's own: one that hangs does not keep it.
    std::thread::spawn(move || {
        for _ in 0..WRITES {
            let _turn = one.admin.serial.blocking_lock();
            one.admin.dir.reload();
            write(&one.admin.dir, &at, "mine");
            one.admin.dir.write_back();
        }
        tell.send(()).unwrap();
    });
    let ended = tokio::time::timeout(4 * SOON, told).await;
    ended.expect("they wait for each other").unwrap();
    done.store(true, std::sync::atomic::Ordering::SeqCst);
    beside.into_iter().for_each(|t| t.join().unwrap());
    let held = held(&stack, &key, "description");
    assert_eq!(held, WRITES.to_string());
    soon("the stop", stack.stop()).await;
}

/// A client that sends its body slowly has no turn yet.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_body_that_does_not_come_keeps_nobody_waiting() {
    let stack = stack(false).await;
    let (key, entry) = role(&stack, "one");
    stack.directory.put(REALM, entry);
    let (to, _, _) = silent().await;
    let router = routes(&stack, to);
    let read = Arc::new(Notify::new());
    let began = read.clone();
    let body = futures_util::stream::poll_fn(move |_| {
        began.notify_one();
        std::task::Poll::<Option<Result<&'static [u8], String>>>::Pending
    });
    let path = "/admin-api/access-policies";
    let ask = Request::post(path).body(Body::from_stream(body)).unwrap();
    let slow = tokio::spawn(stack.admin.router().oneshot(ask));
    let begun = tokio::time::timeout(SOON, read.notified()).await;
    begun.expect("the body was not asked for");
    let write = send(&router, format!("/write/{key}/fast/200"));
    let write = tokio::time::timeout(SOON, write).await;
    assert_eq!(write.expect("it waited for a body").0, 200);
    slow.abort();
    soon("the stop", stack.stop()).await;
}

/// WHAT ONE OPERATION WROTE AND HAS NOT COMMITTED is read by no other one
/// and by nobody outside every operation, whatever became of the entry:
/// changed, made or deleted, still in the copy or taken back from it. The
/// operation itself reads it throughout.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nobody_reads_what_another_has_not_committed() {
    for kept in [false, true] {
        let stack = stack(true).await;
        let dir = stack.admin.dir.clone();
        let (changed, entry) = role(&stack, "changed");
        let (deleted, gone) = role(&stack, "deleted");
        let (made, new) = role(&stack, "made");
        stack.directory.put(REALM, entry);
        stack.directory.put(REALM, gone);
        dir.reload();
        let names = |dir: &LiveDir| {
            let (at, held) = dir.container(REALM, "roles").unwrap();
            let one = |e: &StoredEntry| {
                let who = e.first("sn").unwrap_or("nobody");
                format!("{}:{who}", e.first("cn").unwrap())
            };
            let mut names: Vec<_> = held.iter().map(one).collect();
            names.retain(|n| {
                let ours = ["changed:", "deleted:", "made:"];
                ours.iter().any(|o| n.starts_with(o))
            });
            names.sort();
            (at.is_some(), names)
        };
        let before = vec!["changed:nobody", "deleted:nobody"];
        let after = vec!["changed:me", "made:nobody"];
        // Another operation, on a thread of its own, and nobody's.
        let units = stack.units.clone();
        let others = |refreshes: bool| {
            let (dir, units) = (dir.clone(), units.clone());
            let runtime = tokio::runtime::Handle::current();
            let look = move || {
                if refreshes {
                    dir.reload();
                }
                names(&dir)
            };
            std::thread::spawn(move || {
                let nobodys = look();
                let run = units.run("another", async { look() }, |_| true);
                match runtime.block_on(run) {
                    unit::Ended::Committed(theirs) => (nobodys, theirs),
                    _ => panic!("the other operation"),
                }
            })
            .join()
            .unwrap()
        };
        let see = |refreshes: bool, step: &str| {
            let (nobodys, theirs) = others(refreshes);
            assert_eq!(nobodys.1, before, "{step}: shown to nobody");
            assert_eq!(theirs.1, before, "{step}: shown to another");
            // What is kept for the next reader is what is committed.
            assert!(nobodys.0 && theirs.0, "{step}");
            assert_eq!(names(&dir), (false, vec_of(&after)), "{step}: lost");
        };
        let act = async {
            write(&dir, &changed, "me");
            {
                let mut tree = dir.tree();
                let r = LiveDir::realm_index(&tree, REALM).unwrap();
                tree.remove_entry(r, &deleted, "a test").unwrap();
                let pairs: Vec<_> =
                    new.attributes.clone().into_iter().collect();
                tree.put_entry(r, &new.dn, &pairs, None, None).unwrap();
            }
            see(false, "in the copy");
            see(true, "in the copy, refilled by the others");
            {
                let _turn = stack.admin.a_turn();
                dir.write_back();
            }
            see(false, "taken back");
            see(true, "taken back, refilled by the others");
            dir.reload();
            see(true, "refilled by itself");
        };
        stack.units.run("one", act, |()| kept).await;
        let now = if kept { &after } else { &before };
        let (nobodys, theirs) = others(true);
        assert_eq!((&nobodys.1, &theirs.1), (&vec_of(now), &vec_of(now)));
        assert_eq!(read(&dir, &made).is_some(), kept);
        soon("the stop", stack.stop()).await;
    }
}

/// The KDC's copy is another one, written in one step an act: the same
/// holds of it, and nothing of an operation that failed stays in it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nobody_reads_an_uncommitted_kerberos_write() {
    for kept in [false, true] {
        let stack = stack(true).await;
        let register =
            Arc::new(crate::family_kerberos::register::Register::new(
                stack.settings.clone(),
                stack.mode.clone(),
                stack.registry.clone(),
                stack.directory.clone(),
                stack.persistence.clone(),
                crate::solo::AuditedEffects::new(
                    stack.audit.clone(),
                    stack.trust.door.clone(),
                    stack.settings.clone(),
                    stack.mode.clone(),
                    Default::default(),
                    Default::default(),
                ),
            ));
        let (key, entry) = role(&stack, "one");
        stack.directory.put(REALM, entry);
        let look = |r: &crate::family_kerberos::register::Register| {
            let key = key.clone();
            r.with(move |v| {
                let tree = v.entries().lock().unwrap();
                let r = LiveDir::realm_index(&tree, REALM).unwrap();
                let e = tree.get(r, &key).unwrap();
                e.first("sn").unwrap_or("nobody").to_string()
            })
        };
        let others = || {
            let (register, units) = (register.clone(), stack.units.clone());
            let runtime = tokio::runtime::Handle::current();
            let look = |r: &_| look(r);
            std::thread::scope(|s| {
                let theirs = s.spawn(move || {
                    let nobodys = look(&register);
                    let act = async { look(&register) };
                    let run = units.run("another", act, |_| true);
                    match runtime.block_on(run) {
                        unit::Ended::Committed(theirs) => (nobodys, theirs),
                        _ => panic!("the other operation"),
                    }
                });
                theirs.join().unwrap()
            })
        };
        let is = |who: &str| (who.to_string(), who.to_string());
        let act = async {
            register.with(|v| {
                let mut tree = v.entries().lock().unwrap();
                let r = LiveDir::realm_index(&tree, REALM).unwrap();
                let mut e = tree.get(r, &key).unwrap().clone();
                e.attributes.insert("sn".into(), vec!["me".into()]);
                let pairs: Vec<_> = e.attributes.into_iter().collect();
                tree.put_entry(r, &e.dn, &pairs, None, None).unwrap();
            });
            assert_eq!(others(), is("nobody"));
            assert_eq!(look(&register), "me", "its own write was lost");
            assert_eq!(others(), is("nobody"));
        };
        stack.units.run("one", act, |()| kept).await;
        let now = if kept { "me" } else { "nobody" };
        assert_eq!(others(), is(now));
        assert_eq!(held(&stack, &key, "sn"), now);
        soon("the stop", stack.stop()).await;
    }
}

/// A copy that was refilled still goes by the service's settings: the
/// configured bootstrap administrator cannot be deleted through it.
#[tokio::test]
async fn a_refilled_copy_keeps_the_settings() {
    use sts_directory::directory::{Operation, Request};
    let settings = Settings::new(
        json!({ "persistence": { "mode": "memory" },
                "admin": { "bootstrapUsername": "keeper" } }),
        crate::test_environment::dials_nobody(),
    );
    let stack = Stack::build(Arc::new(settings)).unwrap();
    stack.start().await.unwrap();
    let base = stack.registry.base_dn_of(&stack.registry.default_realm());
    let mut keeper = StoredEntry {
        dn: format!("uid=keeper,ou=users,{base}"),
        ..Default::default()
    };
    for (k, v) in [("uid", "keeper"), ("objectclass", "inetOrgPerson")] {
        keeper.attributes.insert(k.into(), vec![v.into()]);
    }
    let dn = keeper.dn.clone();
    stack.directory.put(REALM, keeper);
    stack.admin.dir.reload();
    stack.admin.dir.reload();
    let mut tree = stack.admin.dir.tree();
    let answer = tree.perform(&Request {
        dn: dn.clone(),
        bound_dn: dn,
        encrypted: true,
        operation: Operation::Delete,
    });
    let why = answer
        .error
        .expect("the bootstrap administrator was deleted");
    assert_eq!(why.code, Some(sts_core::errors::codes::STS_LDAP_0077));
}

fn vec_of(names: &[&str]) -> Vec<String> {
    names.iter().map(ToString::to_string).collect()
}

/// Many readers while many operations write, some of which fail: a reader
/// sees a pair of entries as one operation left them, never half of one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn readers_see_whole_operations_while_others_write() {
    let stack = stack(true).await;
    let (one, first) = role(&stack, "one");
    let (two, second) = role(&stack, "two");
    stack.directory.put(REALM, first);
    stack.directory.put(REALM, second);
    let dir = stack.admin.dir.clone();
    dir.reload();
    let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let readers: Vec<_> = (0..3)
        .map(|_| {
            let (dir, done) = (dir.clone(), done.clone());
            let (one, two) = (one.clone(), two.clone());
            std::thread::spawn(move || {
                let mut seen = 0;
                while !done.load(std::sync::atomic::Ordering::SeqCst) {
                    dir.reload();
                    let tree = dir.tree();
                    let r = LiveDir::realm_index(&tree, REALM).unwrap();
                    let of = |key: &str| {
                        let e = tree.get(r, key).unwrap();
                        e.first("sn").unwrap_or("nobody").to_string()
                    };
                    let (a, b) = (of(&one), of(&two));
                    assert_eq!(a, b, "half an operation");
                    assert!(!a.starts_with("bad"), "one that failed");
                    seen += 1;
                }
                seen
            })
        })
        .collect();
    let mut kept = 0;
    for i in 0..200 {
        let good = i % 3 != 0;
        let who = format!("{}{i}", if good { "w" } else { "bad" });
        let act = async {
            let serial = stack.admin.serial.clone().lock_owned().await;
            unit::hold(serial);
            dir.reload();
            write(&dir, &one, &who);
            tokio::task::yield_now().await;
            dir.write_back();
            tokio::task::yield_now().await;
            write(&dir, &two, &who);
            dir.write_back();
        };
        stack.units.run("a writer", act, |()| good).await;
        kept += usize::from(good);
    }
    done.store(true, std::sync::atomic::Ordering::SeqCst);
    for one in readers {
        assert!(one.join().unwrap() > 0);
    }
    assert_eq!(held(&stack, &two, "description"), kept.to_string());
    soon("the stop", stack.stop()).await;
}
