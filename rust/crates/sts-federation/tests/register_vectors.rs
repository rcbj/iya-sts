// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The register and its rules against Node: `federation-node.json`, which
//! `tests/tools/federation-vectors.js` writes. Every act comes to the same
//! answer, code, record and entry; every relationship reads the same; every
//! subject is the same person or the same refusal.
//!
//! The directory is `STS_CRYPTO_VECTORS`, never committed. With it unset
//! this says so and passes; with it set and the file missing it fails.

#![allow(clippy::unwrap_used)] // a test file

use std::cell::RefCell;
use std::sync::Mutex;

use serde_json::{json, Map, Value as Json};
use sts_core::errors::ErrorCode;
use sts_federation::drawing;
use sts_federation::graph::{self, Realm, Wanted};
use sts_federation::links::{self, Asserted};
use sts_federation::map::{map_incoming, Unmapped};
use sts_federation::providers::{self, Issuers};
use sts_federation::record::Record;
use sts_federation::register::{Certificates, How, Register, Tree};
use sts_federation::rules::{self, Facts};
use sts_federation::secrets::Vault;
use sts_federation::subject::{self, Block, People, Person};
use sts_federation::{pattern, unmapped, usage};
use sts_registers::port::Audit;

fn vectors() -> Option<Json> {
    let Ok(dir) = std::env::var("STS_CRYPTO_VECTORS") else {
        eprintln!("STS_CRYPTO_VECTORS is unset; nothing compared");
        return None;
    };
    let path = std::path::Path::new(&dir).join("federation-node.json");
    Some(serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap())
}

fn s(v: &Json) -> &str {
    v.as_str().unwrap_or("")
}

fn list(v: &Json) -> &[Json] {
    v.as_array().map(Vec::as_slice).unwrap_or(&[])
}

fn strings(v: &Json) -> Vec<String> {
    list(v).iter().map(|one| s(one).to_string()).collect()
}

struct World {
    mode: Mutex<String>,
    consumers: Mutex<bool>,
}

impl World {
    fn new(mode: &str, consumers: bool) -> World {
        World {
            mode: Mutex::new(mode.to_string()),
            consumers: Mutex::new(consumers),
        }
    }
}

impl Facts for World {
    fn setting(&self, key: &str) -> Json {
        match key {
            "federation.consumerProviders" => {
                json!(*self.consumers.lock().unwrap())
            }
            "federation.consumerProvisionCap" => json!(10000),
            other => panic!("{other} is not known here"),
        }
    }
    // Every predicate the register asks is one of development's.
    fn mode(&self, _: &str) -> bool {
        *self.mode.lock().unwrap() == "development"
    }
}

/// A process with no key-encryption key: product seals nothing under it.
struct Unkeyed(bool);
impl Vault for Unkeyed {
    fn persists(&self) -> bool {
        self.0
    }
    fn sealed(&self) -> bool {
        false
    }
    fn ephemeral(&self) -> bool {
        false
    }
    fn seal(&self, _: &str, _: &str) -> Option<String> {
        None
    }
    fn open(&self, _: &str, _: &str) -> Option<String> {
        None
    }
}

struct AnyCertificate;
impl Certificates for AnyCertificate {
    fn problem(&self, _: &str, _: &str) -> Option<(ErrorCode, String)> {
        None
    }
}

#[derive(Default)]
struct Rows(RefCell<Vec<Record>>);
impl Tree for Rows {
    fn read(&self, id: &str) -> Option<Record> {
        self.0.borrow().iter().find(|r| r.id() == id).cloned()
    }
    fn all(&self) -> Vec<Record> {
        self.0.borrow().clone()
    }
    fn write(&self, record: &Record) -> bool {
        let mut all = self.0.borrow_mut();
        let mut record = record.clone();
        record.dn = format!("cn={},ou=federations,dc=v", record.id());
        match all.iter().position(|r| r.id() == record.id()) {
            Some(at) => all[at] = record,
            None if all.len() >= self.most() => return false,
            None => all.push(record),
        }
        true
    }
    fn delete(&self, id: &str) -> bool {
        let mut all = self.0.borrow_mut();
        let before = all.len();
        all.retain(|r| r.id() != id);
        all.len() < before
    }
    fn most(&self) -> usize {
        9
    }
}

#[derive(Default)]
struct Told(Mutex<Vec<Json>>);
impl Audit for Told {
    fn audit(&self, row: &Json) {
        self.0.lock().unwrap().push(row.clone());
    }
    fn record(&self, row: &Json) {
        self.audit(row);
    }
    fn failure(&self, code: ErrorCode, row: &Json) {
        let mut all = json!({ "failure": code.as_str() });
        for (k, v) in row.as_object().unwrap() {
            all[k] = v.clone();
        }
        self.audit(&all);
    }
}

fn entry(record: Option<Record>) -> Json {
    let Some(record) = record else {
        return Json::Null;
    };
    Json::Object(
        record
            .attributes()
            .into_iter()
            .map(|(k, v)| (k, json!(v)))
            .collect(),
    )
}

/// The words of an engine's own error are its own.
fn worded(text: &str) -> String {
    match text.find("it does not compile: ") {
        Some(at) => format!("{}it does not compile", &text[..at]),
        None => text.to_string(),
    }
}

#[test]
fn every_act_comes_to_the_same() {
    let Some(v) = vectors() else { return };
    let mut compared = 0;
    for run in list(&v["acts"]) {
        let mode = s(&run["mode"]);
        let world = World::new(mode, false);
        let (tree, told) = (Rows::default(), Told::default());
        let register = Register {
            tree: &tree,
            facts: &world,
            vault: &Unkeyed(mode == "product"),
            certificates: &AnyCertificate,
            audit: &told,
        };
        for step in list(&run["steps"]) {
            let act = &step["act"];
            told.0.lock().unwrap().clear();
            let (answer, id) = match s(&act[0]) {
                "setting" => {
                    *world.consumers.lock().unwrap() = act[2] == true;
                    continue;
                }
                "create" => {
                    let id = match s(&act[1]["fedId"]) {
                        "" => s(&act[1]["id"]),
                        id => id,
                    };
                    (register.create(&act[1]), id)
                }
                "update" => {
                    let change = &act[2];
                    let how = match s(&change["mode"]) {
                        "remove" => How::Remove,
                        _ => How::Set,
                    };
                    let done = register.update(
                        s(&act[1]),
                        s(&change["field"]),
                        s(&change["value"]),
                        how,
                    );
                    (done, s(&act[1]))
                }
                _ => (register.remove(s(&act[1])), s(&act[1])),
            };
            let at = format!("{mode}: {act}");
            match answer {
                Ok(done) => {
                    assert_eq!(step["ok"], true, "{at}: {}", step["errors"]);
                    assert_eq!(done.message, s(&step["message"]), "{at}");
                    assert_eq!(json!(done.missing), step["missing"], "{at}");
                }
                Err(no) => {
                    assert_eq!(step["ok"], false, "{at}: {no:?}");
                    let theirs: Vec<String> = strings(&step["errors"])
                        .iter()
                        .map(|e| worded(e))
                        .collect();
                    let ours: Vec<String> =
                        no.errors.iter().map(|e| worded(e)).collect();
                    assert_eq!(ours, theirs, "{at}");
                    if !s(&step["code"]).is_empty() {
                        assert_eq!(no.code.as_str(), s(&step["code"]), "{at}");
                    }
                }
            }
            let recorded = told.0.lock().unwrap().clone();
            assert_eq!(json!(recorded), step["recorded"], "{at}");
            let ours = entry(tree.read(id));
            if let Some(theirs) = step["entry"].as_object() {
                for (name, value) in theirs {
                    assert_eq!(&ours[name], value, "{at}: {name}");
                }
            }
            assert_eq!(ours, step["entry"], "{at}");
            compared += 1;
        }
    }
    assert!(compared > 150, "{compared}");
}

#[test]
fn every_relationship_reads_the_same() {
    let Some(v) = vectors() else { return };
    assert_eq!(json!(providers::catalogue()), v["catalogue"]);
    for one in list(&v["records"]) {
        let world = World::new(s(&one["mode"]), true);
        let r = Record::from_json(&one["fields"]);
        let at = format!("{} {}", one["mode"], one["fields"]);
        assert_eq!(json!(rules::missing(&world, &r)), one["missing"], "{at}");
        assert_eq!(rules::usable(&world, &r), one["usable"], "{at}");
        let p = rules::encryption_policy(&r);
        let policy = json!({
            "family": if p.jose { "jose" } else { "xml" },
            "keyType": p.key_type, "management": p.management,
            "content": p.content,
        });
        assert_eq!(policy, one["policy"], "{at}");
        assert_eq!(r.encrypts(), one["encrypts"], "{at}");
        assert_eq!(
            rules::encryption_required(&world, &r),
            one["required"],
            "{at}"
        );
        assert_eq!(rules::encryption_keys(&r).len(), one["keys"], "{at}");
        let parts = r.parts();
        assert_eq!(
            json!({ "code": parts.code, "idToken": parts.id_token,
                    "token": parts.token }),
            one["parts"],
            "{at}"
        );
        assert_eq!(r.discovers(), one["discovers"], "{at}");
        assert_eq!(r.registers(), one["registers"], "{at}");
        assert_eq!(r.web_fingers(), one["webFingers"], "{at}");
        assert_eq!(r.refreshes_tokens(), one["refreshes"], "{at}");
        assert_eq!(
            json!([
                r.refresh_after_seconds(Some(100.0)) as i64,
                r.refresh_after_seconds(None) as i64
            ]),
            one["refreshAfter"],
            "{at}"
        );
        assert_eq!(r.asks_userinfo(), one["asksUserinfo"], "{at}");
        assert_eq!(
            json!([
                r.signals_enabled(),
                r.signals_issuer(),
                rules::signals_missing(&r)
            ]),
            one["signals"],
            "{at}"
        );
        assert_eq!(rules::provision_cap(&world, &r) as i64, one["cap"], "{at}");
        assert_eq!(r.provision_idle_minutes() as i64, one["idle"], "{at}");
        assert_eq!(rules::SubjectPolicy::of(&r).id(), one["subjectPolicy"]);
        assert_eq!(rules::option(&r), one["option"], "{at}");
    }
}

#[test]
fn the_same_partner_may_be_signed_in_through() {
    let Some(v) = vectors() else { return };
    let world = World::new("development", true);
    let named = &v["named"];
    let get = |id: &str| {
        let row = named["register"].get(id)?;
        let mut r = Record::from_json(row);
        r.set("fedId", id);
        Some(r)
    };
    for one in list(&named["asked"]) {
        let id = s(&one["id"]);
        let got =
            rules::usable_partner(&world, id, get(id).as_ref(), "The thing");
        assert_eq!(got.is_ok(), one["usable"], "{id}");
        assert_eq!(got.err().unwrap_or_default(), s(&one["problem"]));
    }
    for one in list(&named["brokers"]) {
        let r = Record::from_json(&one["fields"]);
        let got = rules::authentication_for(&world, &r, &get).map(|b| {
            json!({ "via": b.via, "mechanism": b.mechanism,
                    "label": b.label, "onward": b.onward,
                    "usable": b.relationship.is_some(),
                    "problem": b.problem })
        });
        assert_eq!(got.unwrap_or(Json::Null), one["answer"]);
    }
    let mut p = Record::default();
    p.set("fedId", "p");
    p.set("fedPeer", "https://p.example");
    for one in list(&v["links"]["subjects"]) {
        let subject = s(&one["subject"]);
        let asserted = Asserted {
            subject: subject.to_string(),
            ..Asserted::default()
        };
        let got = links::stable_subject(&p, &asserted);
        assert_eq!(
            json!({ "ok": !got.link.is_empty(), "issuer": got.issuer,
                    "subject": got.subject, "value": got.link,
                    "why": got.why }),
            one["stable"],
            "{subject}"
        );
        let name = links::provisioned_name("p", subject);
        assert_eq!(name, one["name"]);
        assert_eq!(links::name_fits_directory(&name), one["fits"]);
        let parsed = links::parse(subject).map(|l| {
            json!({ "relationship": l.relationship, "issuer": l.issuer,
                    "subject": l.subject, "value": subject })
        });
        assert_eq!(parsed.unwrap_or(Json::Null), one["parsed"]);
    }
    for one in list(&v["links"]["asked"]) {
        match links::resolve_request(&one["asked"], &get) {
            Ok(got) => {
                assert_eq!(one["ok"], true, "{one}");
                assert_eq!(got.value, one["value"]);
                assert_eq!(got.link.issuer, one["issuer"]);
                assert_eq!(got.link.subject, one["subject"]);
            }
            Err((code, why)) => {
                assert_eq!(code.as_str(), one["code"], "{one}");
                assert_eq!(why, one["why"]);
            }
        }
    }
}

/// `identityKeyOf()`, where nobody holds the subject: a principal by its
/// part before the last `@`, a URN whole.
fn identity_key(name: &str) -> String {
    let name = name.trim();
    if name.to_lowercase().starts_with("urn:uuid:") {
        return name.to_string();
    }
    match name.rsplit_once('@') {
        Some((before, _)) if !before.is_empty() => before.to_string(),
        _ => name.to_string(),
    }
}

#[test]
fn what_a_partner_sent_is_mapped_the_same() {
    let Some(v) = vectors() else { return };
    for one in list(&v["maps"]) {
        let mut fields = one["fields"].clone();
        fields["fedId"] = json!("p");
        let r = Record::from_json(&fields);
        let bag = one["bag"].as_object().unwrap();
        let got = map_incoming(
            &r,
            bag,
            s(&one["subject"]),
            s(&one["prefix"]),
            &identity_key,
        );
        assert_eq!(got.json(), one["answer"], "{one}");
        assert_eq!(json!(got.group_names("groups")), one["groups"], "{one}");
    }
    let u = &v["unmapped"];
    for one in list(&u["merges"]) {
        let some = |x: &Json| (!x.is_null()).then(|| x.clone());
        let got = unmapped::merge(
            some(&one["mine"]).as_ref(),
            some(&one["theirs"]).as_ref(),
        );
        assert_eq!(got.unwrap_or(Json::Null), one["merged"], "{one}");
    }
    let sent = |all: &[(&str, &str)]| -> Vec<Unmapped> {
        all.iter()
            .map(|(name, refused)| Unmapped {
                incoming: name.to_string(),
                values: Vec::new(),
                refused: refused.to_string(),
            })
            .collect()
    };
    let now = v["now"].as_i64().unwrap();
    let first = sent(&[(" Shoe ", ""), ("", ""), ("X", "kept")]);
    let row = unmapped::recorded(None, &first, now).unwrap();
    assert!(unmapped::recorded(Some(&row), &first, now).is_none());
    let row =
        unmapped::recorded(Some(&row), &sent(&[("shoe", "now")]), now).unwrap();
    assert_eq!(json!(unmapped::listed(Some(&row))), u["listed"]);
}

struct Staff<'a>(&'a Json);
impl Staff<'_> {
    fn found(&self, name: &str) -> Option<&Json> {
        list(self.0)
            .iter()
            .find(|p| s(&p["username"]).eq_ignore_ascii_case(name))
    }
    fn holds(&self, wanted: impl Fn(&str) -> bool) -> Vec<String> {
        list(self.0)
            .iter()
            .filter(|p| list(&p["links"]).iter().any(|l| wanted(s(l))))
            .map(|p| s(&p["username"]).to_string())
            .collect()
    }
}
impl People for Staff<'_> {
    fn person(&self, name: &str) -> Option<Person> {
        self.found(name).map(|p| Person {
            username: s(&p["username"]).to_string(),
            dn: s(&p["dn"]).to_string(),
            mail: strings(&p["mail"]),
            groups: list(&p["groups"])
                .iter()
                .map(|g| (s(&g["cn"]).to_string(), s(&g["dn"]).to_string()))
                .collect(),
        })
    }
    fn linked_by(&self, link: &str) -> Vec<String> {
        self.holds(|held| held == link)
    }
    fn planned_dn(&self, name: &str) -> String {
        format!("uid={name},ou=users,dc=v")
    }
    fn provisioned(&self, id: &str) -> usize {
        self.holds(|held| held.starts_with(&format!("{id} "))).len()
    }
    fn block(&self, id: &str, username: &str) -> Option<Block> {
        let event = match (id, username.to_lowercase().as_str()) {
            ("p", "cut") => "account-disabled",
            ("p", "p~newcomer2") => "",
            _ => return None,
        };
        Some(Block {
            username: username.to_string(),
            event: event.to_string(),
            at_ms: 1_796_126_400_000,
        })
    }
    fn administrator_role(&self, username: &str) -> String {
        match username {
            "root" => "a place on the console roster (admin)",
            "pep" => "the REMOTE_PEPS role",
            _ => "",
        }
        .to_string()
    }
}

#[test]
fn a_subject_is_the_same_person() {
    let Some(v) = vectors() else { return };
    let staff = Staff(&v["people"]);
    let (mut taken, mut refused) = (0, 0);
    for one in list(&v["decisions"]) {
        let world = World::new(s(&one["mode"]), true);
        let r = Record::from_json(&one["fields"]);
        let who = &one["asserted"];
        let empty = Map::new();
        let bag = who["bag"].as_object().unwrap_or(&empty);
        let subject_text = s(&who["subject"]);
        let incoming = map_incoming(&r, bag, subject_text, "", &identity_key);
        let asserted = Asserted {
            subject: subject_text.to_string(),
            issuer: s(&who["issuer"]).to_string(),
            name_format: s(&who["nameFormat"]).to_string(),
            name_qualifier: s(&who["nameQualifier"]).to_string(),
        };
        let theirs = &one["answer"];
        let at = format!("{} {} {who}", one["mode"], one["fields"]);
        match subject::decide(&world, &staff, &r, &asserted, &incoming) {
            Ok(d) => {
                taken += 1;
                let ours = json!({
                    "ok": true, "policy": d.policy.id(), "how": d.how.id(),
                    "username": d.username, "link": d.link,
                    "subject": d.subject, "issuer": d.issuer,
                    "create": d.create,
                    "confirm": d.how == subject::How::Confirm,
                });
                assert_eq!(&ours, theirs, "{at}");
            }
            Err(no) => {
                refused += 1;
                let ours = json!({
                    "ok": false, "code": no.code.as_str(), "status": 403,
                    "rule": no.rule, "what": no.what, "why": no.why,
                });
                assert_eq!(&ours, theirs, "{at}");
            }
        }
    }
    assert!(taken > 300 && refused > 500, "{taken} {refused}");
}

#[test]
fn providers_patterns_and_counts_are_the_same() {
    let Some(v) = vectors() else { return };
    for one in list(&v["provided"]) {
        let profile = providers::profile(s(&one["provider"])).unwrap();
        let got = providers::extract(
            profile,
            one["sources"].as_object().unwrap(),
            one["bag"].as_object().unwrap(),
        );
        assert_eq!(got.subject, one["answer"]["subject"], "{one}");
        assert_eq!(Json::Object(got.bag), one["answer"]["bag"], "{one}");
    }
    for one in list(&v["issuers"]) {
        let r = Record::from_json(&one["fields"]);
        let got = match providers::issuers_for(&r, s(&one["token"])) {
            Issuers::Unnamed => Json::Null,
            Issuers::Of(all) => json!(all),
        };
        assert_eq!(got, one["issuers"], "{one}");
    }
    for one in list(&v["patterns"]) {
        let (p, value) = (s(&one["pattern"]), s(&one["value"]));
        assert_eq!(
            worded(&pattern::problem(p)),
            worded(s(&one["problem"])),
            "{one}"
        );
        assert_eq!(pattern::matches(p, value), one["matches"], "{one}");
    }
    let first = &list(&v["uses"])[0]["entry"];
    let mut r = Record::from_json(&json!({
        "fedId": "p", "cn": "p", "fedEnabled": "TRUE",
        "fedRole": "service-provider", "fedPeer": first["fedPeer"],
        "fedProtocol": "oidc",
    }));
    let now = "20261201120000Z";
    for one in list(&v["uses"]) {
        usage::signed_in(
            &mut r,
            s(&one["user"]),
            s(&one["application"]),
            500,
            now,
        );
        assert_eq!(entry(Some(r.clone())), one["entry"], "{one}");
        let listed: Vec<Json> = usage::by_application(&r)
            .iter()
            .map(|u| {
                json!({ "application": u.application,
                        "authentications": u.authentications,
                        "users": u.users, "lastUser": u.last_user,
                        "lastSeen": u.last_seen })
            })
            .collect();
        assert_eq!(json!(listed), one["listed"]);
    }
    usage::refused(&mut r, "", now);
    assert_eq!(entry(Some(r)), v["failed"]);
}

/// What an SVG says, and how its lines are drawn. Where each stands is this
/// service's own.
fn read_of(svg: &str) -> (Vec<String>, Vec<String>) {
    let of = |shape: &str| {
        let shape = regex::Regex::new(shape).unwrap();
        let mut all: Vec<String> =
            shape.captures_iter(svg).map(|c| c[1].to_string()).collect();
        all.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
        all
    };
    let stroke = "(stroke=\"[^\"]*\" stroke-width=\"[^\"]*\"\
                  (?: stroke-dasharray=\"[^\"]*\")?)";
    (of("<(?:title|text)\\b[^>]*>([^<]*)"), of(stroke))
}

#[test]
fn a_realms_picture_says_the_same() {
    let Some(v) = vectors() else { return };
    let v = &v["pictures"];
    let mut held: Vec<Record> =
        list(&v["register"]).iter().map(Record::from_json).collect();
    held.sort_by(|a, b| sts_registers::js::locale_compare(a.id(), b.id()));
    for (at, one) in list(&v["drawn"]).iter().enumerate() {
        let world = World::new(s(&one["mode"]), true);
        let asked = |name: &str| s(&one["asked"][name]).to_string();
        let wanted = Wanted {
            role: asked("role"),
            protocol: asked("protocol"),
            text: asked("q"),
        };
        let realm = Realm {
            id: s(&one["realm"]["id"]).to_string(),
            name: s(&one["realm"]["name"]).to_string(),
            is_default: one["realm"]["isDefault"] == true,
        };
        let all = if at == 0 { &[] } else { held.as_slice() };
        let mut got = graph::graph(
            &world,
            &realm,
            all,
            list(&v["applications"]),
            &wanted,
        );
        for row in &mut got.relationships {
            row["dn"] =
                json!(format!("cn={},ou=federations,dc=v", s(&row["id"])));
        }
        let edges: Vec<Json> = got
            .edges
            .iter()
            .map(|e| {
                json!({ "id": e.id, "from": e.from, "to": e.to,
                        "relation": e.relation,
                        "relationship": got.relationships[e.row]["id"],
                        "brokeredTo": e.brokered_to, "use": e.usage })
            })
            .collect();
        for (name, ours) in [
            ("relationships", json!(got.relationships)),
            ("nodes", json!(got.nodes)),
            ("edges", json!(edges)),
            ("counts", got.counts.clone()),
            ("realm", got.realm.clone()),
            ("empty", json!(got.empty)),
            ("filtered", json!(got.filtered)),
        ] {
            assert_eq!(ours, one[name], "{at}: {name}");
        }
        let drawn = drawing::draw(
            &got,
            &drawing::Options {
                label: "L",
                links: None,
                verifies_credentials: s(&one["mode"]) == "product",
            },
        );
        let (words, strokes) = read_of(&drawn.svg);
        assert_eq!(words, strings(&one["words"]), "{at}");
        assert_eq!(strokes, strings(&one["strokes"]), "{at}");
    }
}
