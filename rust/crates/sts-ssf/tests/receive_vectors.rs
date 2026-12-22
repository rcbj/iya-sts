// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A Security Event Token received, against Node's
//! (`tests/tools/ssf-receive-vectors.js`): from a federation partner and by
//! this service's own receivers. Compares nothing without
//! `STS_CRYPTO_VECTORS`.

#![allow(clippy::unwrap_used)] // a test file

mod common;

use std::sync::Mutex;

use common::{b, count_of, list, s, strings, vectors, Tally, TestWorld};
use indexmap::IndexMap;
use serde_json::{json, Value as Json};
use sts_credentials::js::Object;
use sts_ssf::received::About;
use sts_ssf::receivers::{
    self, Arrived, Delivery, Surface, SurfaceDesk, SurfaceRealm,
    SurfaceSession, SurfaceToken, Which,
};
use sts_ssf::register::StoreError;
use sts_ssf::set::OwnKeys;
use sts_ssf::transmitters::{
    self, Cause, PartnerDesk, PartnerKeys, PartnerRealm, PartnerSession,
    Question, Relationship, RevokedGrants, SignalMode, Taken,
};

fn object(v: &Json) -> Object {
    v.as_object().cloned().unwrap_or_default()
}

fn number(v: &Json) -> f64 {
    v.as_f64().unwrap_or(0.0)
}

fn asked(question: &Question) -> Json {
    let mut out = json!({ "event": question.event,
        "family": question.family, "surface": question.surface,
        "level": question.level });
    if !question.kind.is_empty() {
        out["kind"] = question.kind.into();
    }
    out
}

// ---- a federation partner ------------------------------------------------

#[derive(Default)]
struct Held {
    row: Object,
    inbox: IndexMap<String, Object>,
    ended: Vec<String>,
    disabled: IndexMap<String, bool>,
    blocked: Vec<String>,
    lock: IndexMap<String, String>,
    did: Vec<Json>,
    decided: Vec<Json>,
    step: Json,
}

struct Partner<'a> {
    all: &'a Json,
    held: Mutex<Held>,
}

impl Partner<'_> {
    fn did(&self, what: Json) {
        self.held.lock().unwrap().did.push(what);
    }

    fn names(&self, of: &str, key: &str) -> Vec<String> {
        strings(&self.all["people"][of][key])
    }
}

type Answer<T> = Result<T, StoreError>;

impl PartnerRealm for Partner<'_> {
    fn stream(&self, _: &str, work: &mut dyn FnMut(&mut Object)) -> Answer<()> {
        work(&mut self.held.lock().unwrap().row);
        Ok(())
    }

    fn arrival(
        &self,
        key: &str,
        work: &mut dyn FnMut(&mut Option<Object>),
    ) -> Answer<()> {
        let mut held = self.held.lock().unwrap();
        let mut row = held.inbox.get(key).cloned();
        work(&mut row);
        if let Some(row) = row {
            held.inbox.insert(key.to_string(), row);
        }
        Ok(())
    }

    fn keep_arrivals(&self, keep: usize) -> Answer<()> {
        let mut held = self.held.lock().unwrap();
        while held.inbox.len() > keep {
            held.inbox.shift_remove_index(0);
        }
        Ok(())
    }

    fn permitted(&self, question: &Question) -> Answer<Vec<String>> {
        let mut held = self.held.lock().unwrap();
        held.decided.push(asked(question));
        Ok(strings(&held.step["permitted"]))
    }

    fn linked(
        &self,
        _: &str,
        issuer: Option<&str>,
        subject: &str,
    ) -> Answer<Vec<String>> {
        let key = format!("{}|{subject}", issuer.unwrap_or("*"));
        Ok(self.names("linked", &key))
    }

    fn people_by_mail(&self, mail: &str) -> Answer<Vec<String>> {
        Ok(self.names("mail", mail))
    }

    fn partner_sessions(&self, _: &str) -> Answer<Vec<PartnerSession>> {
        let held = self.held.lock().unwrap();
        Ok(list(&self.all["sessions"])
            .iter()
            .map(|one| PartnerSession {
                id: s(&one["id"]).into(),
                username: s(&one["username"]).into(),
                partner_sid: s(&one["sid"]).into(),
                ended: held.ended.contains(&s(&one["id"]).to_string()),
            })
            .collect())
    }

    fn end_partner_session(&self, id: &str, cause: &Cause) -> Answer<bool> {
        self.held.lock().unwrap().ended.push(id.to_string());
        self.did(json!(["end", id, cause.by]));
        Ok(true)
    }

    fn end_person_sessions(&self, name: &str, cause: &Cause) -> Answer<usize> {
        self.did(json!(["terminate", name, cause.by, cause.actor]));
        Ok(2)
    }

    fn revoke_grants(
        &self,
        name: &str,
        sessions: Option<&[String]>,
        cause: &Cause,
    ) -> Answer<RevokedGrants> {
        self.did(json!(["grants", name, sessions, cause.by, cause.actor]));
        Ok(RevokedGrants {
            all: 6,
            gnap_grants: 1,
            oauth_grants: 1,
            tokens: 2,
            codes: 1,
        })
    }

    fn block(&self, _: &str, name: &str, cause: &Cause) -> Answer<bool> {
        self.did(json!(["block", name, cause.event, cause.jti, cause.by]));
        let mut held = self.held.lock().unwrap();
        let fresh = !held.blocked.contains(&name.to_string());
        if fresh {
            held.blocked.push(name.to_string());
        }
        Ok(fresh)
    }

    fn unblock(&self, _: &str, name: &str) -> Answer<bool> {
        self.did(json!(["unblock", name]));
        let mut held = self.held.lock().unwrap();
        let before = held.blocked.len();
        held.blocked.retain(|one| one != name);
        Ok(held.blocked.len() < before)
    }

    fn is_disabled(&self, name: &str) -> Answer<bool> {
        let held = self.held.lock().unwrap();
        Ok(held.disabled.get(name) == Some(&true))
    }

    fn set_disabled(
        &self,
        name: &str,
        disabled: bool,
        cause: &Cause,
    ) -> Answer<Result<(), String>> {
        let mut held = self.held.lock().unwrap();
        if b(&held.step["refuseDisable"]) {
            return Ok(Err("it may not be".into()));
        }
        held.disabled.insert(name.to_string(), disabled);
        let row = json!(["disabled", name, disabled, cause.by, cause.actor]);
        held.did.push(row);
        Ok(Ok(()))
    }

    fn lock_of(&self, name: &str) -> Answer<Option<String>> {
        Ok(self.held.lock().unwrap().lock.get(name).cloned())
    }

    fn set_lock(&self, name: &str, fed: Option<&str>) -> Answer<()> {
        let lock = &mut self.held.lock().unwrap().lock;
        match fed {
            Some(fed) => lock.insert(name.to_string(), fed.to_string()),
            None => lock.shift_remove(name),
        };
        Ok(())
    }

    fn device(&self, id: &str, thumbprint: &str) -> Answer<Option<String>> {
        Ok(match (id, thumbprint) {
            ("d-1", _) => Some("d-1".into()),
            (_, "thumb") => Some("d-2".into()),
            _ => None,
        })
    }

    fn set_compliance(
        &self,
        device: &str,
        status: &str,
        reason: &str,
        cause: &Cause,
    ) -> Answer<()> {
        self.did(json!(["compliance", device, status, cause.actor, reason]));
        Ok(())
    }

    fn note_signal(&self, name: &str, event: &str) -> Answer<()> {
        self.did(json!(["signal", name, event]));
        Ok(())
    }
}

struct Published(Vec<Json>);

impl PartnerKeys for Published {
    async fn keys(
        &self,
        _: &str,
        _: &str,
        _: &str,
    ) -> Result<Vec<Json>, String> {
        Ok(self.0.clone())
    }
}

/// An answer with the words of the crypto library cut off.
fn cut(text: &str) -> String {
    for lead in ["against the partner's keys: ", "unverified: "] {
        if let Some(at) = text.find(lead) {
            let rest = &text[at + lead.len()..];
            if !rest.starts_with("no key") {
                return text[..at + lead.len()].to_string();
            }
        }
    }
    text.to_string()
}

fn cut_why(row: &Json) -> Json {
    let mut row = row.clone();
    if row["why"].is_string() {
        row["why"] = cut(s(&row["why"])).into();
    }
    row
}

#[tokio::test]
async fn from_a_partner() {
    let Some(all) = vectors() else { return };
    let v = &all["receive"]["partner"];
    let mut t = Tally::default();
    for (at, run) in list(&v["runs"]).iter().enumerate() {
        let how = &run["rel"];
        let relationship = Relationship {
            fed_id: "fed-1".into(),
            peer: s(&v["peer"]).into(),
            signals_issuer: s(&v["signals"]).into(),
            signs_in: b(&how["signsIn"]),
            email_match: b(&how["email"]),
            receives: true,
        };
        let realm = Partner {
            all: v,
            held: Mutex::new(Held {
                row: object(&run["start"]),
                ..Held::default()
            }),
        };
        let keys = Published(list(&v["keys"]).to_vec());
        for (i, step) in list(&run["steps"]).iter().enumerate() {
            {
                let mut held = realm.held.lock().unwrap();
                held.step = step.clone();
                held.did.clear();
                held.decided.clear();
            }
            let mut world = TestWorld::new(&all, run, false);
            world.now_ms = count_of(&step["now"]);
            let desk = PartnerDesk {
                world: world.world(),
                realm: &realm,
                relationship: &relationship,
                mode: SignalMode {
                    refuses_unverified: b(&how["refuses"]),
                    observes_only: b(&how["observes"]),
                },
            };
            let what = format!("run {at} step {i} {}", step["answer"]);
            let token = s(&step["token"]);
            let taken = transmitters::receive(&desk, &keys, token, "push")
                .await
                .unwrap();
            let ours = match &taken {
                Taken::Acted(n) => json!({ "ok": true, "acted": n }),
                Taken::Duplicate => {
                    json!({ "ok": true, "acted": 0, "duplicate": true })
                }
                Taken::Refused(no) => {
                    assert_eq!(no.status, 400);
                    json!({ "ok": false, "code": no.code.as_str(),
                            "err": no.err,
                            "description": cut(&no.description) })
                }
            };
            let mut node = step["answer"].clone();
            if node["description"].is_string() {
                node["description"] = cut(s(&node["description"])).into();
            }
            t.value(&what, &ours, &node);
            let held = realm.held.lock().unwrap();
            let key = format!("fed-1|{}", s(&step["jti"]));
            let arrival = held.inbox.get(&key).cloned();
            t.value(
                &what,
                &cut_why(&json!(arrival)),
                &cut_why(&step["arrival"]),
            );
            let keys: Vec<&String> = held.inbox.keys().collect();
            t.json(&what, &json!(keys), &step["keys"]);
            let row = &held.row;
            let stream = json!({
                "counts": row["counts"],
                "verifiedAt": row.get("verifiedAt").unwrap_or(&json!(0)),
                "verifyState": row["verifyState"],
                "streamStatus": row.get("streamStatus")
                    .unwrap_or(&json!("")),
            });
            t.value(&what, &stream, &step["stream"]);
            t.value(&what, &json!(held.did), &step["did"]);
            t.value(&what, &json!(held.decided), &step["decided"]);
            t.same(
                &what,
                held.lock.get("alice").map_or("", String::as_str),
                s(&step["lock"]["relationship"]),
            );
            t.value(&what, &world.audited(), &step["audit"]);
        }
    }
    t.done("from a partner");
}

#[test]
fn a_partner_is_read() {
    let Some(all) = vectors() else { return };
    let v = &all["receive"]["discovery"];
    let mut t = Tally::default();
    for one in list(&v["addresses"]) {
        let ours = transmitters::discovery_url(s(&one["issuer"])).ok();
        t.json(&one.to_string(), &json!(ours), &one["url"]);
    }
    for one in list(&v["adopt"]) {
        let mut row = object(&json!({ "fedId": "fed-1",
            "streamId": "before", "delivery": one["delivery"],
            "pollEndpoint": "https://before.example/" }));
        transmitters::adopt_stream(&mut row, &one["stream"]);
        t.value(&one.to_string(), &json!(row), &one["state"]);
    }
    t.done("partners read");
}

// ---- this service's own receivers ----------------------------------------

struct Keys<'a>(&'a Json);

impl OwnKeys for Keys<'_> {
    fn key_for(
        &self,
        kid: &str,
        alg: &str,
    ) -> Option<sts_crypto::keys::JwsKey> {
        let row = list(&self.0["signed"]).iter().find(|one| {
            if kid.is_empty() {
                s(&one["header"]["alg"]) == alg
            } else {
                s(&one["header"]["kid"]) == kid
            }
        })?;
        sts_crypto::keys::JwsKey::from_pem(s(&row["key"])).ok()
    }
}

#[derive(Default)]
struct OwnHeld {
    inbox: IndexMap<String, Object>,
    announcements: IndexMap<String, Object>,
    did: Vec<Json>,
    decided: Vec<Json>,
    step: Json,
}

#[derive(Default)]
struct Own {
    held: Mutex<OwnHeld>,
}

impl SurfaceRealm for Own {
    fn arrival(
        &self,
        key: &str,
        work: &mut dyn FnMut(&mut Option<Object>),
    ) -> Answer<()> {
        let mut held = self.held.lock().unwrap();
        let mut row = held.inbox.get(key).cloned();
        work(&mut row);
        if let Some(row) = row {
            held.inbox.insert(key.to_string(), row);
        }
        Ok(())
    }

    fn keep_arrivals(&self, _: &str, keep: usize) -> Answer<()> {
        let mut held = self.held.lock().unwrap();
        while held.inbox.len() > keep {
            held.inbox.shift_remove_index(0);
        }
        Ok(())
    }

    fn put_announcement(&self, key: &str, row: Object) -> Answer<()> {
        let mut held = self.held.lock().unwrap();
        held.announcements.insert(key.to_string(), row);
        Ok(())
    }

    fn permitted(&self, question: &Question) -> Answer<Vec<String>> {
        let mut held = self.held.lock().unwrap();
        held.decided.push(asked(question));
        Ok(strings(&held.step["permitted"]))
    }

    fn own_act(&self, _: &Json, _: &str) -> Answer<bool> {
        Ok(b(&self.held.lock().unwrap().step["ownAct"]))
    }

    fn is_disabled(&self, name: &str) -> Answer<bool> {
        let disabled = b(&self.held.lock().unwrap().step["disabled"]);
        Ok(disabled && name.to_lowercase() == "alice")
    }

    fn people_by_mail(&self, mail: &str) -> Answer<Vec<String>> {
        let known = mail.to_lowercase() == "alice@example.com";
        Ok(known.then(|| "Alice".to_string()).into_iter().collect())
    }

    fn end_sessions(
        &self,
        surface: &Surface,
        why: &str,
        which: Which<'_, SurfaceSession>,
    ) -> Answer<usize> {
        let step = self.held.lock().unwrap().step.clone();
        let mut said = Vec::new();
        for one in list(&step["world"]["sessions"]) {
            let (user, session) = (&one["user"], &one["session"]);
            said.push(which(&SurfaceSession {
                who: About {
                    username: s(&user["username"]).into(),
                    sub: s(&user["sub"]).into(),
                    mail: s(&user["email"]).into(),
                },
                derived_from: s(&session["derivedFrom"]).into(),
                auth_time: number(&session["authTime"]),
            })?);
        }
        let row = json!(["sessions", surface.rp_surface, why, said]);
        self.held.lock().unwrap().did.push(row);
        Ok(said.iter().filter(|one| **one).count())
    }

    fn revoke_tokens(
        &self,
        surface: &Surface,
        keys: &[String],
        why: &str,
        which: Which<'_, SurfaceToken>,
    ) -> Answer<usize> {
        let step = self.held.lock().unwrap().step.clone();
        let mut said = Vec::new();
        for one in list(&step["world"]["tokens"]) {
            let goes = s(&one["client_id"]) == surface.audience
                && which(&SurfaceToken {
                    username: s(&one["username"]).into(),
                    sub: s(&one["sub"]).into(),
                    session_id: s(&one["sessionId"]).into(),
                    issued_at_ms: number(&one["issuedAt"]),
                })?;
            said.push(goes);
        }
        let row = json!(["tokens", why, keys, said]);
        self.held.lock().unwrap().did.push(row);
        Ok(said.iter().filter(|one| **one).count())
    }
}

#[test]
fn by_this_services_own() {
    let Some(all) = vectors() else { return };
    let (mut nameless_ones, mut repeated) = (0, 0);
    let v = &all["receive"]["own"];
    let mut t = Tally::default();
    for (at, run) in list(&v["runs"]).iter().enumerate() {
        let how = &run["mode"];
        let surface = receivers::surface_of(s(&run["surface"])).unwrap();
        let realm = Own::default();
        let record = object(&run["record"]);
        for (i, step) in list(&run["steps"]).iter().enumerate() {
            {
                let mut held = realm.held.lock().unwrap();
                held.step = step.clone();
                held.did.clear();
                held.decided.clear();
            }
            let over = json!({ "over": { "ssf.maxReceivedEvents": 5 } });
            let mut world = TestWorld::new(&all, &over, b(&how["invents"]));
            world.now_ms = count_of(&step["now"]);
            world.random = s(&step["random"]).into();
            let desk = SurfaceDesk {
                world: world.world(),
                realm: &realm,
                keys: &Keys(&all["sets"]),
                realm_id: "default",
                surface,
                mode: SignalMode {
                    refuses_unverified: b(&how["refuses"]),
                    observes_only: b(&how["observes"]),
                },
            };
            let delivery = Delivery {
                via: if s(&step["how"]["via"]) == "poll" {
                    "poll"
                } else {
                    "push"
                },
                content_type: s(&step["how"]["contentType"]).into(),
            };
            let token = s(&step["token"]);
            let Arrived {
                entry,
                duplicate,
                refusal,
            } = receivers::take(&desk, &record, token, &delivery).unwrap();
            assert!(!duplicate);
            let nameless = s(&step["entry"]["jti"]).starts_with("no-jti-");
            if nameless && step["status"] == json!(202) {
                // One with no jti is recorded here and refused.
                assert_eq!(refusal.unwrap().code.as_str(), "STS-SSF-0069");
                assert!(realm.held.lock().unwrap().did.is_empty());
                nameless_ones += 1;
                continue;
            }
            let what = format!("run {at} step {i} {}", step["entry"]);
            let ours = match &refusal {
                None => json!([202, null]),
                Some(no) => json!([no.status, { "err": no.err,
                    "description": worded(&no.description) }]),
            };
            let mut node = step["body"].clone();
            if node.is_object() {
                node["description"] = worded(s(&node["description"])).into();
            }
            t.value(&what, &ours, &json!([step["status"], node]));
            t.value(
                &what,
                &entry_cut(&json!(entry)),
                &entry_cut(&step["entry"]),
            );
            let held = realm.held.lock().unwrap();
            let mut keys: Vec<&String> = held.inbox.keys().collect();
            keys.sort();
            t.json(&what, &json!(keys), &step["keys"]);
            t.value(&what, &json!(held.did), &step["did"]);
            t.value(&what, &json!(held.decided), &step["decided"]);
            let shown: Vec<Json> = held
                .announcements
                .iter()
                .map(|(key, row)| json!([key, row]))
                .collect();
            let node: Vec<&Json> = list(&step["announcements"])
                .iter()
                .filter(|row| !s(&row[1]["jti"]).starts_with("no-jti-"))
                .collect();
            t.value(&what, &json!(shown), &json!(node));
            let mut node = step["audit"].clone();
            if refusal.is_some_and(|no| no.code.as_str() == "STS-SSF-0071") {
                // The row names the refusal here.
                node[0]["code"] = "STS-SSF-0071".into();
            }
            t.value(&what, &world.audited(), &node);
            drop(held);
            if b(&step["entry"]["verified"]) && step["status"] == json!(202) {
                // The same one again is acknowledged and does nothing.
                realm.held.lock().unwrap().did.clear();
                let again =
                    receivers::take(&desk, &record, token, &delivery).unwrap();
                assert!(again.duplicate && again.refusal.is_none());
                assert!(realm.held.lock().unwrap().did.is_empty());
                repeated += 1;
            }
        }
    }
    assert!(repeated > 100);
    println!("by this service's own: {nameless_ones} with no jti refused");
    assert!(nameless_ones > 0);
    t.done("by this service's own");
}

/// A sentence with the words of a library cut off.
fn worded(text: &str) -> String {
    for lead in [
        "decode as base64url JSON: ",
        "against this service's own key: ",
    ] {
        if let Some(at) = text.find(lead) {
            return text[..at].to_string();
        }
    }
    text.to_string()
}

fn entry_cut(entry: &Json) -> Json {
    let mut entry = entry.clone();
    for name in ["problem", "verificationNote"] {
        entry[name] = worded(s(&entry[name])).into();
    }
    // Node leaves out what it could not describe.
    if entry["summary"].is_object() && entry["summary"]["subject"].is_null() {
        entry["summary"]["subject"] = "".into();
    }
    entry
}

#[test]
fn their_streams_and_announcements() {
    let Some(all) = vectors() else { return };
    let v = &all["receive"]["streams"];
    let mut t = Tally::default();
    let mut world = TestWorld::new(&all, &json!({ "over": {} }), false);
    world.now_ms = count_of(&v["now"]);
    let surface = |one: &Json| receivers::surface_of(s(one)).unwrap();
    for one in list(&v["moved"]) {
        let mut row = object(&one["before"]);
        row.insert("log".into(), json!([]));
        let world = world.world();
        let of = surface(&one["surface"]);
        let endpoint = s(&one["endpoint"]);
        let moved = receivers::move_to_poll(world, of, endpoint, &mut row);
        let asked = receivers::ask_for_announcements(world, of, &mut row);
        row.shift_remove("marks");
        row.shift_remove("updatedAt");
        t.value(
            &one.to_string(),
            &json!([moved, asked, row]),
            &json!([one["moved"], one["asked"], one["after"]]),
        );
    }
    for one in list(&v["stray"]) {
        let row = object(&json!({ "stream_id": one["id"] }));
        let of = surface(&one["surface"]);
        let ours =
            receivers::is_stray("default", of, s(&one["endpoint"]), &row);
        t.json(&one.to_string(), &json!(ours), &one["stray"]);
    }
    for one in list(&v["seeded"]) {
        let (asker, body) =
            receivers::seed("default", surface(&one["surface"]));
        let own = asker.internal.unwrap();
        let ours = json!({ "body": body, "context": {
            "streamId": own.stream_id, "audience": own.audience,
            "surface": own.surface } });
        t.value(&one.to_string(), &ours, &one["asked"]);
    }
    for one in list(&v["admitted"]) {
        let world = TestWorld::new(&all, one, false);
        let record = one["record"].as_object();
        let ours = receivers::admit_push(
            world.world(),
            "default",
            s(&one["id"]),
            record,
            s(&one["authorization"]),
            s(&one["body"]),
        );
        let ours = match ours {
            Ok((_, token)) => json!([202, null, token]),
            Err(no) => json!([no.status, { "err": no.err,
                "description": no.description }, null]),
        };
        let what = one.to_string();
        let node = json!([one["status"], one["answer"], one["token"]]);
        t.value(&what, &ours, &node);
        t.value(&what, &world.audited(), &one["audit"]);
    }
    let own = &all["receive"]["own"];
    world.now_ms = count_of(&own["now"]);
    let rows: Vec<(String, Object)> = list(&own["rows"])
        .iter()
        .map(|row| (s(&row[0]).to_string(), object(&row[1])))
        .collect();
    for one in list(&own["shown"]) {
        let (answer, stale) = receivers::announcements_for(
            world.world(),
            &rows,
            s(&one["surface"]),
            number(&one["since"]),
        );
        let kept: Vec<&String> = rows
            .iter()
            .map(|(key, _)| key)
            .filter(|key| !stale.contains(key))
            .collect();
        t.value(
            &one.to_string(),
            &json!([answer, kept]),
            &json!([one["answer"], one["kept"]]),
        );
    }
    t.done("their streams and announcements");
}
