// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE TWO SWEEPS OF THE SESSION CORE ARE BULK OPERATIONS IN STEPS
//! (`rust/UNITS_OF_WORK.md`, 5.7): each step is a unit of work, what a step
//! did is reported once it is stored, and a store that fails half way
//! leaves whole steps and the rest for the next run.
//!
//! With the switch off (`persistence.atomicUnits`) a sweep is what it was
//! before units, and the first test shows what that leaves.

#![allow(clippy::unwrap_used, clippy::expect_used)] // a test file

mod plain;

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use plain::{sign_in, Jar, Plain};
use serde_json::json;
use sts_authn::account_sets::SWEEP_STEP as SETS_A_STEP;
use sts_authn::sessions::SWEEP_STEP;
use sts_authn::Sessions;
use sts_core::realm_store::StoreHandles;
use sts_core::settings::Settings;
use sts_core::unit::{Committer, InMemory, Later, Refusal, Units, Work};

const NOW: f64 = 1_766_000_000_000.0;
const HOUR: f64 = 3_600_000.0;

type Before = Box<dyn Fn(u64) + Send + Sync>;

/// A store that takes the commits it is told to, and lets a test act
/// between two of them.
struct Store {
    inner: InMemory,
    turn: AtomicU64,
    /// The commits refused, by their number, from 1.
    refused: Mutex<HashSet<u64>>,
    before: Before,
}

impl Store {
    fn new(refused: &[u64], before: Before) -> Arc<Store> {
        Arc::new(Store {
            inner: InMemory::default(),
            turn: AtomicU64::new(0),
            refused: Mutex::new(refused.iter().copied().collect()),
            before,
        })
    }
}

impl Committer for Store {
    fn commit(&self, work: Work) -> Later<Result<(), Refusal>> {
        let n = self.turn.fetch_add(1, Ordering::SeqCst) + 1;
        (self.before)(n);
        if self.refused.lock().unwrap().contains(&n) {
            return Box::pin(async {
                Err(Refusal::not_stored("the test took the store away"))
            });
        }
        self.inner.commit(work)
    }
}

fn units(on: bool, store: Arc<Store>) -> Arc<Units> {
    let units = Units::new(Arc::new(Settings::new(
        json!({ "persistence": { "atomicUnits": on } }),
        HashMap::new(),
    )));
    units.commit_through(store);
    units
}

fn quiet() -> Before {
    Box::new(|_| {})
}

/// `n` people signed in, each in a browser of their own, and the ids.
fn signed_in(p: &Arc<Plain>, s: &Sessions, n: usize) -> Vec<String> {
    p.settings
        .lock()
        .unwrap()
        .insert("authn.maxSessionsPerSubject".into(), json!(100_000));
    (0..n)
        .map(|_| {
            let one = sign_in(s, &mut Jar::default(), "dora").unwrap();
            one["id"].as_str().unwrap().to_string()
        })
        .collect()
}

fn live(s: &Sessions, ids: &[String]) -> usize {
    ids.iter()
        .filter(|id| s.session_by_id(id).is_some())
        .count()
}

/// The sessions whose end was recorded, one for each record.
fn reported(p: &Plain) -> Vec<String> {
    p.audited
        .lock()
        .unwrap()
        .iter()
        .filter(|r| r["action"] == "session.end")
        .map(|r| r["target"].as_str().unwrap().to_string())
        .collect()
}

/// What is left live, and what was reported, after a sweep whose second
/// commit the store refused; and whether the sweep said so.
async fn half_way(on: bool) -> (usize, usize, bool) {
    let p = Plain::new(NOW, false);
    let (s, _life) = plain::service(&p, &StoreHandles::new(), None);
    let ids = signed_in(&p, &s, 2 * SWEEP_STEP + 50);
    *p.now.lock().unwrap() = NOW + 2.0 * HOUR;
    let units = units(on, Store::new(&[2], quiet()));
    let failed = s.sweep_expired_sessions(&units).await.is_err();
    let (left, told) = (live(&s, &ids), reported(&p).len());
    // The next run ends the rest, and nobody is told of one twice.
    let rest = s.sweep_expired_sessions(&units).await.unwrap();
    assert_eq!(rest as usize, left);
    let all: HashSet<String> = reported(&p).into_iter().collect();
    assert_eq!((all.len(), reported(&p).len()), (ids.len(), ids.len()));
    assert_eq!(live(&s, &ids), 0);
    (left, told, failed)
}

#[tokio::test]
async fn a_sweep_the_store_stopped_ends_and_reports_whole_steps() {
    let step = SWEEP_STEP;
    assert_eq!(half_way(true).await, (step + 50, step, true));
    // Before units every session was ended and reported whatever the store
    // said, so the refusal is nowhere.
    assert_eq!(half_way(false).await, (0, 2 * step + 50, false));
}

#[tokio::test]
async fn a_session_used_after_the_list_was_made_is_spared() {
    let p = Plain::new(NOW, false);
    p.settings
        .lock()
        .unwrap()
        .insert("authn.sessionIdleTimeoutS".into(), json!(60));
    let (s, _life) = plain::service(&p, &StoreHandles::new(), None);
    let ids = signed_in(&p, &s, 2 * SWEEP_STEP);
    let later = NOW + 120_000.0;
    *p.now.lock().unwrap() = later;
    // Every session is used while the first step commits. Those of the
    // first step end with it; the others are in use.
    let (used, all) = (s.clone(), ids.clone());
    let touch: Before = Box::new(move |n| {
        for id in all.iter().filter(|_| n == 1) {
            used.note_session_changed(id, |row| {
                row.insert("lastSeenAt".into(), json!(later));
            });
        }
    });
    let ended = s
        .sweep_expired_sessions(&units(true, Store::new(&[], touch)))
        .await
        .unwrap();
    assert_eq!(ended as usize, SWEEP_STEP);
    assert_eq!(live(&s, &ids), SWEEP_STEP);
    assert_eq!(reported(&p).len(), SWEEP_STEP);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn sweeps_and_sign_ins_at_once_end_each_expired_session_once() {
    let p = Plain::new(NOW, false);
    let (s, _life) = plain::service(&p, &StoreHandles::new(), None);
    let old = signed_in(&p, &s, 3 * SWEEP_STEP);
    *p.now.lock().unwrap() = NOW + 2.0 * HOUR;
    let units = units(true, Store::new(&[], quiet()));
    let browsers: Vec<_> = (0..4)
        .map(|_| {
            let (s, units) = (s.clone(), units.clone());
            tokio::spawn(async move {
                let mut mine = Vec::new();
                for _ in 0..60 {
                    let signing = async {
                        sign_in(&s, &mut Jar::default(), "emil").unwrap()
                    };
                    match units.run("sign in", signing, |_| true).await {
                        sts_core::unit::Ended::Committed(one) => {
                            mine.push(one["id"].as_str().unwrap().to_string())
                        }
                        _ => panic!("a sign-in was refused by the sweep"),
                    }
                    tokio::task::yield_now().await;
                }
                mine
            })
        })
        .collect();
    let ended = s.sweep_expired_sessions(&units).await.unwrap();
    let mut new = Vec::new();
    for b in browsers {
        new.extend(b.await.unwrap());
    }
    assert_eq!(ended as usize, old.len());
    assert_eq!(live(&s, &old), 0);
    assert_eq!(live(&s, &new), 240, "a live session was ended");
    let told: HashSet<String> = reported(&p).into_iter().collect();
    assert_eq!((told.len(), reported(&p).len()), (old.len(), old.len()));
}

#[tokio::test]
async fn an_account_set_sweep_begins_again_at_the_step_not_stored() {
    let p = Plain::new(NOW, true);
    let (s, _life) = plain::service(&p, &StoreHandles::new(), None);
    let n = 2 * SETS_A_STEP + 30;
    signed_in(&p, &s, n);
    // The sessions end, and then nobody signs in for longer than an account
    // is remembered: every set is deleted.
    *p.now.lock().unwrap() = NOW + 2.0 * HOUR;
    let plain = units(false, Store::new(&[], quiet()));
    assert_eq!(s.sweep_expired_sessions(&plain).await, Ok(n as u64));
    *p.now.lock().unwrap() = NOW + 60.0 * 24.0 * HOUR;
    let units = units(true, Store::new(&[2], quiet()));
    s.sweep_account_sets_budgeted(&units).await.unwrap_err();
    let counts = async { s.sweep_account_sets_budgeted(&units).await.unwrap() };
    let rest = counts.await;
    assert_eq!(rest["sets"], json!(n - SETS_A_STEP), "{rest}");
    assert_eq!(rest["at"], json!(n));
    // Nothing is left for a pass that starts again.
    let again = s.sweep_account_sets_budgeted(&units).await.unwrap();
    assert_eq!(again["of"], json!(0), "{again}");
}
