// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What the crate's tests share: the vector file, a tally of differences
//! and a world whose settings, clock and names a case chooses.

#![allow(dead_code, clippy::unwrap_used)] // a test file

use std::sync::Mutex;

use serde_json::{json, Value as Json};
use sts_ssf::ports::{Audit, AuditRow, Clock, People, Random, Settings, World};

pub fn s(v: &Json) -> &str {
    v.as_str().unwrap_or("")
}

pub fn b(v: &Json) -> bool {
    v.as_bool().unwrap_or(false)
}

pub fn list(v: &Json) -> &[Json] {
    v.as_array().map_or(&[], Vec::as_slice)
}

pub fn strings(v: &Json) -> Vec<String> {
    list(v).iter().map(|x| s(x).to_string()).collect()
}

pub fn count_of(v: &Json) -> i64 {
    v.as_f64().unwrap_or(0.0) as i64
}

pub fn vectors() -> Option<Json> {
    let Ok(dir) = std::env::var("STS_CRYPTO_VECTORS") else {
        eprintln!("STS_CRYPTO_VECTORS is unset; nothing compared");
        return None;
    };
    let path = std::path::Path::new(&dir).join("ssf-node.json");
    Some(serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap())
}

/// Numbers as JavaScript has them, so `1` and `1.0` are one value.
fn numbers(v: &Json) -> Json {
    match v {
        Json::Number(n) => json!(n.as_f64()),
        Json::Array(all) => all.iter().map(numbers).collect(),
        Json::Object(map) => map
            .iter()
            .map(|(k, one)| (k.clone(), numbers(one)))
            .collect::<serde_json::Map<String, Json>>()
            .into(),
        other => other.clone(),
    }
}

fn sorted(v: &Json) -> Json {
    match v {
        Json::Array(all) => all.iter().map(sorted).collect(),
        Json::Object(map) => {
            let mut all: Vec<_> = map
                .iter()
                .map(|(k, one)| (k.clone(), sorted(one)))
                .collect();
            all.sort_by(|a, b| a.0.cmp(&b.0));
            Json::Object(all.into_iter().collect())
        }
        other => other.clone(),
    }
}

/// The failures of a set, printed a few at a time.
#[derive(Default)]
pub struct Tally {
    pub cases: usize,
    wrong: Vec<String>,
}

impl Tally {
    pub fn same(&mut self, what: &str, ours: &str, node: &str) {
        self.cases += 1;
        if ours == node {
            return;
        }
        let at = ours
            .chars()
            .zip(node.chars())
            .position(|(x, y)| x != y)
            .unwrap_or(0);
        let cut = |t: &str| {
            t.chars()
                .skip(at.saturating_sub(80))
                .take(240)
                .collect::<String>()
        };
        let what: String = what.chars().take(400).collect();
        self.wrong.push(format!(
            "{what}\n  ours: {}\n  node: {}",
            cut(ours),
            cut(node)
        ));
    }

    /// The same members in the same order, and the same values.
    pub fn json(&mut self, what: &str, ours: &Json, node: &Json) {
        let text = |v: &Json| numbers(v).to_string();
        self.same(what, &text(ours), &text(node));
    }

    /// The same values, whatever order the members are in.
    pub fn value(&mut self, what: &str, ours: &Json, node: &Json) {
        self.json(what, &sorted(ours), &sorted(node));
    }

    pub fn done(self, what: &str) {
        println!("{what}: {} compared", self.cases);
        let shown: Vec<&String> = self.wrong.iter().take(8).collect();
        assert!(
            self.wrong.is_empty(),
            "{what}: {} of {} differ\n{}",
            self.wrong.len(),
            self.cases,
            shown
                .iter()
                .map(|one| one.as_str())
                .collect::<Vec<&str>>()
                .join("\n")
        );
        assert!(self.cases > 0, "{what}: nothing was compared");
    }
}

/// The ports, over what a case says.
pub struct TestWorld {
    pub settings: Json,
    pub over: Json,
    pub in_force: Json,
    pub invents: bool,
    pub now_ms: i64,
    pub random: String,
    /// What a step drew, in order, before `random`.
    pub draws: Mutex<std::collections::VecDeque<String>>,
    pub names: Json,
    pub audit: Mutex<Vec<AuditRow>>,
}

impl TestWorld {
    pub fn new(all: &Json, how: &Json, invents: bool) -> TestWorld {
        TestWorld {
            settings: all["settings"].clone(),
            over: how["over"].clone(),
            in_force: how["inForce"].clone(),
            invents: invents || b(&how["invents"]),
            now_ms: count_of(&all["now"]),
            random: "random".to_string(),
            draws: Mutex::default(),
            names: all["names"].clone(),
            audit: Mutex::new(Vec::new()),
        }
    }

    pub fn of_step(all: &Json, step: &Json) -> TestWorld {
        let mut world = TestWorld::new(all, &step["how"], false);
        world.now_ms = count_of(&step["now"]);
        world
    }

    pub fn world(&self) -> World<'_> {
        World {
            settings: self,
            clock: self,
            random: self,
            people: self,
            audit: self,
        }
    }

    pub fn audited(&self) -> Json {
        self.audit
            .lock()
            .unwrap()
            .iter()
            .map(|row| {
                json!({ "action": row.action, "protocol": row.protocol,
                        "target": row.target, "summary": row.summary,
                        "detail": row.detail,
                        "code": row.code.map_or("", |c| c.as_str()) })
            })
            .collect()
    }
}

impl Settings for TestWorld {
    fn value(&self, key: &str) -> Json {
        self.over
            .get(key)
            .or_else(|| self.settings.get(key))
            .unwrap_or_else(|| panic!("no setting {key}"))
            .clone()
    }

    fn in_force(&self, key: &str) -> Json {
        self.in_force.get(key).cloned().unwrap_or(json!(false))
    }

    fn invents_claim_values(&self) -> bool {
        self.invents
    }
}

impl Clock for TestWorld {
    fn now_ms(&self) -> i64 {
        self.now_ms
    }
}

impl Random for TestWorld {
    fn id(&self, _bytes: usize) -> String {
        let next = self.draws.lock().unwrap().pop_front();
        next.unwrap_or_else(|| self.random.clone())
    }
}

impl People for TestWorld {
    fn subject_for_name(&self, name: &str) -> String {
        s(&self.names[name]).to_string()
    }

    fn name_for_subject(&self, sub: &str) -> String {
        let sub = sub.to_lowercase();
        self.names
            .as_object()
            .and_then(|all| all.iter().find(|(_, one)| s(one) == sub))
            .map(|(name, _)| name.clone())
            .unwrap_or_default()
    }

    fn invented_mail_of(&self, name: &str) -> String {
        format!("{name}@invented.example")
    }
}

impl Audit for TestWorld {
    fn record(&self, row: AuditRow) {
        self.audit.lock().unwrap().push(row);
    }
}

/// A store several threads change at once, as the database answers it: a
/// change works on a copy, and is stored only where nobody stored another
/// in between; else it runs again.
pub struct Optimistic<T> {
    held: Mutex<(u64, T)>,
    pub conflicts: std::sync::atomic::AtomicUsize,
}

impl<T: Clone> Optimistic<T> {
    pub fn new(value: T) -> Optimistic<T> {
        Optimistic {
            held: Mutex::new((0, value)),
            conflicts: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    pub fn read(&self) -> T {
        self.held.lock().unwrap().1.clone()
    }

    pub fn change(&self, work: &mut dyn FnMut(&mut T)) {
        loop {
            let (version, mut mine) = self.held.lock().unwrap().clone();
            work(&mut mine);
            std::thread::yield_now();
            let mut held = self.held.lock().unwrap();
            if held.0 == version {
                *held = (version + 1, mine);
                return;
            }
            self.conflicts
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }
}

/// `work` run by `n` threads which all start together.
pub fn together<R: Send>(n: usize, work: impl Fn(usize) -> R + Sync) -> Vec<R> {
    let barrier = std::sync::Barrier::new(n);
    std::thread::scope(|scope| {
        let all: Vec<_> = (0..n)
            .map(|i| {
                let (barrier, work) = (&barrier, &work);
                scope.spawn(move || {
                    barrier.wait();
                    work(i)
                })
            })
            .collect();
        all.into_iter().map(|one| one.join().unwrap()).collect()
    })
}

/// The settings a test without vectors runs under.
pub fn plain_world(settings: Json) -> TestWorld {
    let all = json!({ "settings": settings, "names": {},
                      "now": 1_796_126_400_000_i64 });
    TestWorld::new(&all, &json!({}), false)
}
