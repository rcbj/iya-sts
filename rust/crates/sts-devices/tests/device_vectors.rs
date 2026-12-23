// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE REGISTER OF DEVICES, HELD TO NODE (#444).
//!
//! `tests/tools/device-vectors.js` tells Node's register one story and
//! records, at each step, what it answered, what it told the receivers and
//! what it wrote in the audit log (`devices-node.json`). The same story is
//! told here and each step must be Node's, member for member. What a
//! register draws at random is named by when it was first seen.
//!
//! The directory is `STS_CRYPTO_VECTORS`, never committed; unset, the test
//! says so and passes, unless `STS_TEST_REQUIRE_VECTORS` is set.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::cell::{Cell, RefCell};
use std::collections::HashMap;

use serde_json::{json, Value};
use sts_core::errors::ErrorCode;
use sts_core::settings::DefaultValue;
use sts_devices::admin::{self, Registration, Reported};
use sts_devices::follow::{self, Bound, Follower, Signal, Step};
use sts_devices::model::{Device, Object};
use sts_devices::recognition::{recognize, Evidence};
use sts_devices::register::{
    By, Field, Find, InTree, Reader, Refused, Register, World,
};
use sts_directory::{Directory, EntryExt as _};

const BASE: &str = "dc=example,dc=com";

fn vectors() -> Option<Value> {
    let read = || {
        let dir = std::env::var("STS_CRYPTO_VECTORS").ok()?;
        let path = std::path::Path::new(&dir).join("devices-node.json");
        serde_json::from_str(&std::fs::read_to_string(path).ok()?).ok()
    };
    // A run that requires them fails in `sts-guards`, once for every file.
    let found = read();
    if found.is_none() {
        eprintln!("devices-node.json is not there: not checked");
    }
    found
}

/// The settings a step may change, and a clock that never stands still, so
/// that no two uses of a device are at one instant.
struct Around {
    set: RefCell<HashMap<String, Value>>,
    now: Cell<i64>,
}

impl World for Around {
    fn setting(&self, key: &str) -> Value {
        if let Some(value) = self.set.borrow().get(key) {
            return value.clone();
        }
        let row = sts_core::settings::row(key).expect(key);
        match row.default {
            DefaultValue::Text(text) => json!(text),
            DefaultValue::Int(n) => json!(n),
            DefaultValue::Bool(b) => json!(b),
            DefaultValue::List(list) => json!(list),
            DefaultValue::Derived => Value::Null,
        }
    }
    fn now_ms(&self) -> i64 {
        self.now.set(self.now.get() + 1);
        self.now.get()
    }
    fn security_keys(&self, _username: &str) -> Vec<Value> {
        Vec::new()
    }
}

/// The devices as they were when the step began.
struct Held(Vec<(String, String, String)>);

impl Held {
    fn of(directory: &Directory) -> Held {
        let mut out = Vec::new();
        for (key, entry) in directory.realms()[0].entries.iter() {
            for field in Field::ALL {
                for value in entry.values(field.attribute()) {
                    out.push((
                        field.attribute().to_string(),
                        value.clone(),
                        key.to_string(),
                    ));
                }
            }
        }
        Held(out)
    }
}

impl Find for Held {
    fn holding(&self, field: Field, value: &str) -> Vec<String> {
        self.0
            .iter()
            .filter(|(a, v, _)| a == field.attribute() && v == value)
            .map(|(_, _, key)| key.clone())
            .collect()
    }
}

/// What followed from a step.
#[derive(Default)]
struct Told {
    said: RefCell<Vec<Value>>,
    rows: RefCell<Vec<Value>>,
    events: RefCell<Vec<Value>>,
}

impl Follower for Told {
    fn event(&self, row: &Value) {
        self.events.borrow_mut().push(row.clone());
    }
    fn audit(&self, row: &Value) {
        self.rows.borrow_mut().push(row.clone());
    }
    fn signal(&self, signal: Signal, notice: &Object) {
        let name = match signal {
            Signal::Device => "deviceEvent",
            Signal::CredentialCompromised => "credentialCompromised",
            Signal::SessionsRevoked => "sessionsRevoked",
        };
        let said = json!({ "signal": name, "notice": notice });
        self.said.borrow_mut().push(said);
    }
    fn end_sessions(&self, _: &str, _: &str, _: &str) -> usize {
        0
    }
    fn revoke_certificates(
        &self,
        _: &str,
        _: &[Value],
        _: &str,
        _: &str,
    ) -> usize {
        0
    }
    fn end_grants(
        &self,
        _: &str,
        _: &Bound,
        _: &str,
        _: &str,
        _: &str,
    ) -> (usize, usize) {
        (0, 0)
    }
    fn android_registered(&self, _: &str) {}
}

/// `Seen` of the recorder: what is random, named by when it was first seen.
struct Seen {
    names: HashMap<String, String>,
    instant: regex::Regex,
    millis: regex::Regex,
    random: regex::Regex,
}

impl Seen {
    fn new() -> Seen {
        let of = |text: &str| regex::Regex::new(text).unwrap();
        Seen {
            names: HashMap::new(),
            instant: of(
                r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z|\b\d{14}Z\b|<at>",
            ),
            millis: of(r#""at":\d{13}"#),
            random: of("[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}|\
                        k-[A-Za-z0-9_-]{6,}"),
        }
    }

    fn settle(&mut self, value: &Value) -> Value {
        // Node's members in Node's order, so that a name is given at the
        // same place on both sides.
        let text = value.to_string();
        let text = self.instant.replace_all(&text, "<at>");
        let text = self.millis.replace_all(&text, "\"at\":0");
        let names = &mut self.names;
        let text = self.random.replace_all(&text, |one: &regex::Captures| {
            let next = format!("<{}>", names.len() + 1);
            names.entry(one[0].to_string()).or_insert(next).clone()
        });
        serde_json::from_str(&text).unwrap()
    }
}

struct Story {
    around: Around,
    directory: Directory,
    told: Told,
    /// What a `$name` stands for.
    named: HashMap<String, String>,
}

type Answer = (Value, Option<ErrorCode>);

fn put(d: &mut Directory, dn: &str, attributes: &[(&str, &str)]) {
    let attributes: Vec<(String, Vec<String>)> = attributes
        .iter()
        .map(|(name, value)| (name.to_string(), vec![value.to_string()]))
        .collect();
    d.put_entry(0, dn, &attributes, None, None).unwrap();
}

impl Story {
    fn new(v: &Value) -> Story {
        let mut directory = Directory::new(BASE);
        for one in v["people"].as_array().unwrap() {
            let uid = one.as_str().unwrap();
            put(
                &mut directory,
                &format!("uid={uid},ou=users,{BASE}"),
                &[("objectClass", "inetOrgPerson"), ("uid", uid), ("cn", uid)],
            );
        }
        for one in v["applications"].as_array().unwrap() {
            let id = one.as_str().unwrap();
            put(
                &mut directory,
                &format!("cn={id},ou=applications,{BASE}"),
                &[
                    ("objectClass", "applicationProcess"),
                    ("cn", id),
                    ("appIdentifier", id),
                    ("oauthClientId", id),
                ],
            );
        }
        Story {
            around: Around {
                set: RefCell::default(),
                now: Cell::new(chrono::Utc::now().timestamp_millis()),
            },
            directory,
            told: Told::default(),
            named: HashMap::new(),
        }
    }

    fn named(&self, value: &Value) -> Value {
        match value {
            Value::String(s) if s.starts_with('$') => {
                json!(self.named.get(&s[1..]).unwrap_or(s))
            }
            Value::Array(list) => {
                list.iter().map(|one| self.named(one)).collect()
            }
            Value::Object(map) => Value::Object(
                map.iter()
                    .map(|(k, v)| (k.clone(), self.named(v)))
                    .collect(),
            ),
            other => other.clone(),
        }
    }

    fn read<R>(&mut self, f: impl FnOnce(&Reader<'_>, &Told) -> R) -> R {
        let held = Held::of(&self.directory);
        let tree = InTree {
            directory: &mut self.directory,
            realm: 0,
        };
        f(
            &Reader {
                tree: &tree,
                find: &held,
            },
            &self.told,
        )
    }

    fn act<R>(&mut self, f: impl FnOnce(&mut Register<'_>) -> R) -> R {
        let held = Held::of(&self.directory);
        f(&mut Register {
            world: &self.around,
            tree: InTree {
                directory: &mut self.directory,
                realm: 0,
            },
            find: &held,
        })
    }

    fn row(&mut self, device: &Device) -> Value {
        self.read(|reader, _| admin::row(reader, device, &|_, _| false))
    }

    fn follow(&self, steps: &[Step]) -> follow::Ended {
        follow::take(steps, &self.told)
    }

    fn list(&mut self, query: &Value) -> Answer {
        let vocabulary = admin::vocabulary();
        if let Some(id) = query.get("device") {
            let found =
                self.read(|reader, _| reader.by_id(id.as_str().unwrap()));
            let row = found.map(|device| self.row(&device));
            let answer = json!({
                "found": row.is_some(), "id": id, "device": row,
                "vocabulary": vocabulary,
            });
            return (answer, None);
        }
        let filter = admin::filter_of(query);
        let (total, found) =
            self.read(|reader, _| (reader.count(), reader.list(&filter)));
        let matched = found.len();
        // The page is the management API's; what is on it is the register's.
        let asked = |name: &str, otherwise: usize| {
            query[name]
                .as_str()
                .map_or(otherwise, |n| n.parse().unwrap())
        };
        let per = asked("per", 50);
        let pages = matched.div_ceil(per).max(1);
        let page = asked("page", 1).min(pages);
        let rows: Vec<Value> = found
            .iter()
            .skip((page - 1) * per)
            .take(per)
            .map(|device| self.row(device))
            .collect();
        let answer = json!({
            "total": total, "matched": matched, "filter": filter,
            "devices": rows, "page": page, "pages": pages, "perPage": per,
            "vocabulary": vocabulary,
        });
        (answer, None)
    }

    fn action(&mut self, body: &Value) -> Answer {
        match self.act(|r| admin::act(r, body, "the vectors")) {
            Err(no) => refused(&no),
            Ok(done) => {
                let ended = self.follow(&done.done.steps);
                let mut row = Value::Null;
                if body["action"] != "remove" {
                    row = self.row(&done.done.device);
                }
                (done.answer(&ended, |_| row), None)
            }
        }
    }

    fn feed(&mut self, args: &Value) -> Answer {
        let client = args[1].as_str().unwrap();
        let reports = match admin::reports(&self.around, &args[0]) {
            Err(no) => return refused(&no),
            Ok(reports) => reports,
        };
        let mut taken: Vec<Reported> = Vec::new();
        for (index, one) in reports.iter().enumerate() {
            let done = self.act(|r| admin::report(r, one, index, client));
            self.follow(&done.steps);
            taken.push(done);
        }
        admin::feed_answer(&taken)
    }

    fn step(&mut self, door: &str, args: &Value) -> Answer {
        let text = |value: &Value| value.as_str().unwrap_or("").to_string();
        match door {
            "list" => self.list(args),
            "action" => self.action(args),
            "feed" => self.feed(args),
            "monitor" => {
                let days = text(&args["days"]).parse().unwrap_or(30.0);
                let now = chrono::Utc::now().timestamp_millis();
                let view = self.read(|reader, told| {
                    let events = told.events.borrow();
                    let live = |_: &str, _: &str| false;
                    admin::monitor_view(
                        reader,
                        &live,
                        &events,
                        days,
                        Value::Null,
                        now,
                    )
                });
                (view, None)
            }
            "new" => (admin::new_view(Value::Null), None),
            "set" => {
                for (key, value) in args.as_object().unwrap() {
                    let mut set = self.around.set.borrow_mut();
                    if value.is_null() {
                        set.remove(key);
                    } else {
                        set.insert(key.clone(), value.clone());
                    }
                }
                (Value::Null, None)
            }
            "held" => {
                let who = text(args);
                let held = self.read(|reader, _| {
                    let held = reader.list_for(&who);
                    held.iter().map(|d| d.view(|_| false)).collect()
                });
                (held, None)
            }
            "recognise" => {
                let (jkt, subject) =
                    (text(&args["dpopJkt"]), text(&args["subject"]));
                let client = text(&args["clientId"]);
                let evidence = Evidence {
                    dpop_jkt: &jkt,
                    subject: Some(&subject),
                    client_id: &client,
                    ..Evidence::default()
                };
                let now = chrono::Utc::now().timestamp_millis();
                let found =
                    self.read(|reader, _| recognize(reader, &evidence, now));
                (found.map_or(Value::Null, |found| found.fact), None)
            }
            "risk" => {
                let (id, level, why) =
                    (text(&args[0]), text(&args[1]), text(&args[2]));
                let by = By::default();
                match self.act(|r| {
                    r.set_risk_level(&id, &level, &why, "risk", "", &by)
                }) {
                    Err(no) => refused(&no),
                    Ok(done) => {
                        self.follow(&done.steps);
                        let mut out = json!({
                            "ok": true, "previous": done.previous,
                            "level": done.status, "changed": done.moved,
                        });
                        if done.held {
                            out["held"] = json!(true);
                        }
                        (out, None)
                    }
                }
            }
            "forget" => {
                let dn = format!("cn={},ou=applications,{BASE}", text(args));
                let (removed, failed, steps) =
                    self.act(|r| r.forget_owner(&dn, "the vectors"));
                let ended = self.follow(&steps);
                let out = json!({
                    "removed": removed, "revoked": ended.certificates,
                    "failed": failed,
                });
                (out, None)
            }
            other => panic!("no such door: {other}"),
        }
    }
}

// The register's refusal says it twice; the page's two say it once.
fn refused(no: &Refused) -> Answer {
    let page = no.why == admin::NAME_IT
        || no.code == sts_core::errors::codes::STS_DEVICE_0013
        || no.code == sts_core::errors::codes::STS_DEVICE_0034;
    let mut out = json!({ "ok": false });
    if !page {
        out["error"] = json!(no.why);
    }
    out["errors"] = json!([no.why]);
    (out, Some(no.code))
}

fn differences(at: &str, node: &Value, rust: &Value, bad: &mut Vec<String>) {
    match (node, rust) {
        (Value::Object(n), Value::Object(r)) => {
            for (key, value) in n {
                let here = format!("{at}.{key}");
                match r.get(key) {
                    Some(other) => differences(&here, value, other, bad),
                    None => bad.push(format!("{here}: absent, Node {value}")),
                }
            }
            for key in r.keys().filter(|key| !n.contains_key(*key)) {
                bad.push(format!("{at}.{key}: Rust {}, not Node's", r[key]));
            }
        }
        (Value::Array(n), Value::Array(r)) if n.len() == r.len() => {
            for (i, (n, r)) in n.iter().zip(r).enumerate() {
                differences(&format!("{at}[{i}]"), n, r, bad);
            }
        }
        // 1 and 1.0 are one number to Node.
        (Value::Number(n), Value::Number(r)) if n.as_f64() == r.as_f64() => {}
        (n, r) if n == r => {}
        (n, r) => bad.push(format!("{at}: Rust {r}, Node {n}")),
    }
}

// What the process around the register answers, and not the register.
fn without(mut answer: Value, names: &[&str]) -> Value {
    if let Some(members) = answer.as_object_mut() {
        for name in names {
            members.remove(*name);
        }
    }
    answer
}

#[test]
fn the_register_answers_as_node_does() {
    let Some(v) = vectors() else {
        eprintln!("devices-node.json was not found: skipped");
        return;
    };
    let mut story = Story::new(&v);
    let mut seen = Seen::new();
    let mut bad = Vec::new();
    for (i, step) in v["steps"].as_array().unwrap().iter().enumerate() {
        let door = step["door"].as_str().unwrap();
        let at = format!("step {i} ({door} {})", step["args"]["action"]);
        story.told.said.borrow_mut().clear();
        story.told.rows.borrow_mut().clear();
        let args = story.named(&step["args"]);
        let (answer, code) = story.step(door, &args);
        let name = step["name"].as_str().unwrap();
        if !name.is_empty() {
            let text = |of: &str| answer[of].as_str().unwrap_or("").into();
            story.named.insert(name.into(), text("id"));
            story.named.insert(format!("{name}.key"), text("key"));
        }
        let code = code.map(|c| c.to_string()).unwrap_or_default();
        if step["code"] != code {
            bad.push(format!("{at}: Rust {code:?}, Node {}", step["code"]));
        }
        let mut rust = seen.settle(&answer);
        let mut node = seen.settle(&step["answer"]);
        if door == "monitor" {
            rust = without(rust, &["activity"]);
            if let Some(rows) = rust["timeline"]["rows"].as_array_mut() {
                for row in rows {
                    *row = without(row.take(), &["day"]);
                }
            }
        }
        if door == "list" {
            node = without(node, &["devicesPaging"]);
        }
        if door == "new" {
            rust = without(rust, &["createFields"]);
            node = without(node, &["createFields"]);
        }
        differences(&at, &node, &rust, &mut bad);
        let said = seen.settle(&json!(*story.told.said.borrow()));
        let node = seen.settle(&step["told"]);
        differences(&format!("{at} told"), &node, &said, &mut bad);
        let rows = seen.settle(&json!(*story.told.rows.borrow()));
        let node = seen.settle(&step["audit"]);
        differences(&format!("{at} audit"), &node, &rows, &mut bad);
    }
    assert!(
        bad.is_empty(),
        "{} difference(s):\n{}",
        bad.len(),
        bad.join("\n")
    );
}

/// The register's own part of the registration page; the anchors, the
/// challenges and the requirement are asked of the runtime.
#[test]
fn the_registration_page_says_what_node_says() {
    let Some(v) = vectors() else {
        eprintln!("devices-node.json was not found: skipped");
        return;
    };
    let story = Story::new(&v);
    let node = &v["registration"];
    let theirs = |name: &str| node[name].clone();
    let rust = admin::registration_view(
        &story.around,
        Registration {
            admin_device: node["decisions"]["adminDevice"].clone(),
            accepts_unattested: true,
            requires_fresh: false,
            trust_anchors: theirs("trustAnchors"),
            challenges: theirs("challenges"),
            settings: Value::Null,
            android_status: Value::Null,
        },
    );
    let mut bad = Vec::new();
    let rust = without(rust, &["settings", "androidStatus"]);
    let node = without(node.clone(), &["androidStatus"]);
    differences("registration", &node, &rust, &mut bad);
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}
