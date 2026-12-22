// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The registry and the pattern settings held to Node: scripts of
//! operations run over a directory in memory, each step's answer and what
//! was audited and signalled, and the directory they leave.

#![allow(clippy::unwrap_used)] // a test file

mod common;

use std::sync::atomic::{AtomicI64, AtomicU8, Ordering::SeqCst};
use std::sync::Mutex;

use common::{rows, s, vectors, Tally};
use serde_json::{json, Map, Value as Json};
use sts_spiffe::patterns::{self, JsPattern, PatternSetting};
use sts_spiffe::ports::{Clock, Mode, Random, Settings};
use sts_spiffe::registry::{
    agent_cn_for, generalized_time, Agent, Attestation, AuditNote,
    EntryRemoved, HeldEntry, Recorded, Refused, Registration, Registry,
    RegistryObserver, RegistryStore, Selector, REGISTRATION_CREDENTIAL_TYPE,
};

#[derive(Default)]
struct World {
    product: bool,
    max_entries: i64,
    max_agents: i64,
    now: AtomicI64,
    made: AtomicU8,
    entries: Mutex<Vec<(String, HeldEntry)>>,
    agents: Mutex<Vec<(String, HeldEntry)>>,
    events: Mutex<Vec<Json>>,
}

type Rows = Mutex<Vec<(String, HeldEntry)>>;

fn all(rows: &Rows) -> Vec<HeldEntry> {
    rows.lock().unwrap().iter().map(|r| r.1.clone()).collect()
}

fn read(rows: &Rows, id: &str) -> Option<HeldEntry> {
    let rows = rows.lock().unwrap();
    rows.iter().find(|r| r.0 == id).map(|r| r.1.clone())
}

fn write(
    rows: &Rows,
    ou: &str,
    id: &str,
    attributes: Map<String, Json>,
) -> HeldEntry {
    let held = HeldEntry {
        dn: format!("cn={id},ou={ou}"),
        attributes,
        created_at: "C".into(),
        modified_at: "M".into(),
    };
    let mut rows = rows.lock().unwrap();
    match rows.iter_mut().find(|r| r.0 == id) {
        Some(row) => row.1 = held.clone(),
        None => rows.push((id.to_string(), held.clone())),
    }
    held
}

fn remove(rows: &Rows, id: &str) {
    rows.lock().unwrap().retain(|r| r.0 != id);
}

impl RegistryStore for World {
    fn all_entries(&self) -> Result<Vec<HeldEntry>, String> {
        Ok(all(&self.entries))
    }
    fn read_entry(&self, id: &str) -> Result<Option<HeldEntry>, String> {
        Ok(read(&self.entries, id))
    }
    fn write_entry(
        &self,
        id: &str,
        attributes: Map<String, Json>,
    ) -> Result<HeldEntry, String> {
        Ok(write(&self.entries, "entries", id, attributes))
    }
    fn delete_entry(&self, id: &str) -> Result<(), String> {
        remove(&self.entries, id);
        Ok(())
    }
    fn count_entries(&self) -> Result<usize, String> {
        Ok(all(&self.entries).len())
    }
    fn all_agents(&self) -> Result<Vec<HeldEntry>, String> {
        Ok(all(&self.agents))
    }
    fn read_agent(&self, id: &str) -> Result<Option<HeldEntry>, String> {
        Ok(read(&self.agents, id))
    }
    fn write_agent(
        &self,
        id: &str,
        attributes: Map<String, Json>,
    ) -> Result<HeldEntry, String> {
        Ok(write(&self.agents, "agents", id, attributes))
    }
    fn delete_agent(&self, id: &str) -> Result<(), String> {
        remove(&self.agents, id);
        Ok(())
    }
    fn count_agents(&self) -> Result<usize, String> {
        Ok(all(&self.agents).len())
    }
}

impl World {
    fn event(&self, event: Json) {
        self.events.lock().unwrap().push(event);
    }
}

impl RegistryObserver for World {
    fn audit(&self, n: AuditNote) {
        self.event(json!({ "audit": { "action": n.action, "actor": n.actor,
            "protocol": "SPIFFE", "channel": n.channel, "target": n.target,
            "summary": n.summary, "detail": n.detail } }));
    }
    fn credential_status(&self, id: &str, status: &str, reason: &str) {
        self.event(json!({ "status": status, "id": id, "reason": reason }));
    }
    fn entry_removed(&self, r: EntryRemoved) -> Result<(), String> {
        self.event(json!({ "signal": { "workload": r.workload,
            "username": "", "credentialType": REGISTRATION_CREDENTIAL_TYPE,
            "changeType": r.change_type, "friendlyName": r.friendly_name,
            "initiatingEntity": r.initiating_entity,
            "via": "the SPIFFE registry", "reasonAdmin": r.reason_admin,
            "reasonUser": r.reason_user } }));
        Ok(())
    }
}

impl Settings for World {
    fn value(&self, key: &str) -> Json {
        json!(match key {
            "spiffe.maxEntries" => self.max_entries,
            _ => self.max_agents,
        })
    }
}

impl Mode for World {
    fn registers_unidentifying_entries(&self) -> bool {
        !self.product
    }
    fn seeds_demo_data(&self) -> bool {
        !self.product
    }
}

impl Clock for World {
    fn now_ms(&self) -> i64 {
        self.now.load(SeqCst)
    }
}

impl Random for World {
    fn bytes(&self, n: usize) -> Result<Vec<u8>, String> {
        Ok(vec![self.made.fetch_add(1, SeqCst) + 1; n])
    }
    fn string(&self, _: &str, _: usize) -> Result<String, String> {
        Err("the registry draws no text".into())
    }
}

fn selectors(v: &Json) -> Vec<Selector> {
    v.as_array()
        .into_iter()
        .flatten()
        .map(|one| match one.as_str() {
            Some(text) => Selector::parse(text).unwrap(),
            None => Selector::new(
                one["type"].as_str().unwrap_or(""),
                one["value"].as_str().unwrap_or(""),
            ),
        })
        .collect()
}

fn selectors_json(list: &[Selector]) -> Json {
    list.iter()
        .map(|one| json!({ "type": one.kind, "value": one.value }))
        .collect()
}

fn apply(r: &mut Registration, v: &Json) {
    let text = |name: &str, at: &mut String| {
        if let Some(t) = v[name].as_str() {
            *at = t.to_string();
        }
    };
    text("id", &mut r.id);
    text("spiffeId", &mut r.spiffe_id);
    text("parentId", &mut r.parent_id);
    text("hint", &mut r.hint);
    text("origin", &mut r.origin);
    text("lastSvidAt", &mut r.last_svid_at);
    let n = |name: &str, at: &mut i64| {
        *at = v[name].as_i64().unwrap_or(*at);
    };
    n("x509SvidTtl", &mut r.x509_svid_ttl);
    n("jwtSvidTtl", &mut r.jwt_svid_ttl);
    n("expiresAt", &mut r.expires_at);
    n("revisionNumber", &mut r.revision_number);
    n("svidsIssued", &mut r.svids_issued);
    let b = |name: &str, at: &mut bool| {
        *at = v[name].as_bool().unwrap_or(*at);
    };
    b("admin", &mut r.admin);
    b("downstream", &mut r.downstream);
    b("storeSvid", &mut r.store_svid);
    let l = |name: &str, at: &mut Vec<String>| {
        if let Some(list) = v[name].as_array() {
            *at = list.iter().map(|t| s(t).to_string()).collect();
        }
    };
    l("dnsNames", &mut r.dns_names);
    l("federatesWith", &mut r.federates_with);
    if v["selectors"].is_array() {
        r.selectors = selectors(&v["selectors"]);
    }
}

fn entry_json(r: &Registration) -> Json {
    json!({ "id": r.id, "dn": r.dn, "spiffeId": r.spiffe_id,
        "parentId": r.parent_id, "selectors": selectors_json(&r.selectors),
        "x509SvidTtl": r.x509_svid_ttl, "jwtSvidTtl": r.jwt_svid_ttl,
        "dnsNames": r.dns_names, "federatesWith": r.federates_with,
        "hint": r.hint, "admin": r.admin, "downstream": r.downstream,
        "storeSvid": r.store_svid, "expiresAt": r.expires_at,
        "revisionNumber": r.revision_number, "origin": r.origin,
        "svidsIssued": r.svids_issued, "lastSvidAt": r.last_svid_at,
        "createdAt": r.created_at, "modifiedAt": r.modified_at,
        "attributes": r.attributes, "expired": r.expired })
}

fn agent_json(a: &Agent) -> Json {
    json!({ "id": a.id, "dn": a.dn, "attestationType": a.attestation_type,
        "selectors": selectors_json(&a.selectors), "banned": a.banned,
        "canReattest": a.can_reattest, "svidHash": a.svid_hash,
        "expiresAt": a.expires_at, "firstSeen": a.first_seen,
        "lastSeen": a.last_seen, "attestations": a.attestations,
        "attributes": a.attributes })
}

fn answer(id: &str, got: Result<Option<(&str, Json)>, Refused>) -> Json {
    match got {
        Err(r) => json!({ "ok": false, "errors": r.errors,
            "code": r.code.map(|c| c.as_str()).unwrap_or("") }),
        Ok(more) => {
            let mut o =
                json!({ "ok": true, "errors": [], "id": id, "code": "" });
            if let Some((name, value)) = more {
                o[name] = value;
            }
            o
        }
    }
}

fn step(r: &Registry, w: &World, v: &Json) -> Json {
    let id = v["id"].as_str().unwrap_or("");
    let actor = v["actor"].as_str().unwrap_or("");
    let td = "example.org";
    let list = |rows: Vec<Registration>| -> Json {
        rows.iter().map(entry_json).collect()
    };
    match s(&v["op"]) {
        "create" => {
            let mut record = Registration::default();
            apply(&mut record, &v["record"]);
            let got = r.create_entry(&record, s(&v["origin"]), td, actor);
            let id = got.as_ref().map(|e| e.id.clone()).unwrap_or_default();
            answer(&id, got.map(|e| Some(("entry", entry_json(&e)))))
        }
        "update" => {
            let change = |e: &mut Registration| apply(e, &v["changes"]);
            let got = r.update_entry(id, &change, td, actor);
            answer(id, got.map(|e| Some(("entry", entry_json(&e)))))
        }
        "delete" => answer(id, r.delete_entry(id, actor).map(|()| None)),
        "gone" => {
            // Told while the entry is still to be seen, as a unit of work
            // may leave it.
            let held = read(&w.entries, id).unwrap();
            r.note_entry_removed_outside(&held, actor).unwrap();
            remove(&w.entries, id);
            Json::Null
        }
        "putEntry" => {
            let held = v["attributes"].as_object().unwrap().clone();
            write(&w.entries, "entries", id, held);
            Json::Null
        }
        "issued" => {
            r.note_svid_issued(id).unwrap();
            Json::Null
        }
        "entry" => json!(r.entry(id).unwrap().as_ref().map(entry_json)),
        "entries" => list(r.all_entries().unwrap()),
        "for" => list(r.entries_for_spiffe_id(id).unwrap()),
        "workload" => list(
            r.entries_for_workload(
                &selectors(&v["selectors"]),
                s(&v["parent"]),
            )
            .unwrap(),
        ),
        "authorized" => r
            .entries_authorized_for(id, td)
            .unwrap()
            .iter()
            .map(|e| json!(e.id))
            .collect(),
        "answers" => {
            json!(r.answers_workloads(&r.entry(id).unwrap().unwrap()))
        }
        "attest" => {
            let i = &v["info"];
            let text = |n: &str| i[n].as_str().unwrap_or("").to_string();
            let info = Attestation {
                attestation_type: text("attestationType"),
                selectors: selectors(&i["selectors"]),
                can_reattest: i["canReattest"].as_bool().unwrap_or(false),
                svid_hash: text("svidHash"),
                expires_at: i["expiresAt"].as_i64().unwrap_or(0),
            };
            match r.record_attestation(id, &info).unwrap() {
                Recorded::Banned(a) => {
                    json!({ "banned": true, "agent": agent_json(&a) })
                }
                Recorded::Agent { agent, created } => json!({
                    "banned": false, "agent": agent_json(&agent),
                    "created": created }),
            }
        }
        "ban" => {
            let got = r.set_agent_banned(id, v["banned"] == true, actor);
            answer(id, got.map(|a| Some(("agent", agent_json(&a)))))
        }
        "removeAgent" => answer(id, r.delete_agent(id, actor).map(|()| None)),
        "agents" => r.all_agents().unwrap().iter().map(agent_json).collect(),
        "agent" => json!(r.agent(id).unwrap().as_ref().map(agent_json)),
        "seed" => json!(r.seed(td).unwrap()),
        other => panic!("{other}"),
    }
}

fn held_json(rows: &Rows) -> Json {
    all(rows)
        .iter()
        .map(|h| {
            json!({ "dn": h.dn, "attributes": h.attributes,
                    "createdAt": h.created_at, "modifiedAt": h.modified_at })
        })
        .collect()
}

#[test]
fn the_registry_answers_as_nodes() {
    let Some(v) = vectors() else { return };
    let mut t = Tally::new("registry");
    for script in rows(&v["registry"]["scripts"]) {
        let now = script["now"].as_i64().unwrap();
        let w = World {
            product: script["product"] == true,
            max_entries: script["maxEntries"].as_i64().unwrap(),
            max_agents: script["maxAgents"].as_i64().unwrap(),
            ..World::default()
        };
        let r = Registry {
            store: &w,
            observer: &w,
            settings: &w,
            mode: &w,
            clock: &w,
            random: &w,
        };
        for (i, one) in rows(&script["steps"]).iter().enumerate() {
            w.now.store(now + (i as i64 + 1) * 1000, SeqCst);
            let name = format!("{} {i} {}", script["name"], one["step"]["op"]);
            let got = step(&r, &w, &one["step"]);
            t.same(&name, &got, &one["answer"]);
            let events = std::mem::take(&mut *w.events.lock().unwrap());
            t.same(&name, &json!(events), &one["events"]);
        }
        t.same("the entries", &held_json(&w.entries), &script["entries"]);
        t.same("the agents", &held_json(&w.agents), &script["agents"]);
    }
    for one in rows(&v["registry"]["selectors"]) {
        let text = s(&one["text"]);
        let parsed = Selector::parse(text);
        let written = parsed.as_ref().map(Selector::text).unwrap_or_default();
        let parsed =
            parsed.map(|p| json!({ "type": p.kind, "value": p.value }));
        t.same(text, &json!(parsed), &one["parsed"]);
        t.same(text, &json!(written), &one["written"]);
    }
    assert_eq!(generalized_time(1_798_000_830_123), "20261223044030Z");
    for one in rows(&v["registry"]["names"]) {
        let id = s(&one["id"]);
        t.same(id, &json!(agent_cn_for(id).unwrap()), &one["cn"]);
    }
    t.finish(180);
}

/// Patterns Node compiles and this crate does not: each is refused, which
/// admits nobody.
const NOT_TRANSLATED: [&str; 2] = ["(a)\\1", "\\k<x>"];

#[test]
fn the_pattern_settings_refuse_as_nodes() {
    let Some(v) = vectors() else { return };
    let v = &v["patterns"];
    let mut t = Tally::new("patterns");
    for one in rows(&v["saves"]) {
        let key = s(&one["key"]);
        let got =
            patterns::problem_of(PatternSetting::of(key).unwrap(), &one["raw"])
                .map(|why| format!("\"{key}\" {why}."));
        // The parser's own words are each runtime's.
        let cut = |text: &str| {
            let at = text.find("it does not compile");
            text[..at.unwrap_or(text.len())].to_string()
        };
        let got = got.map(|why| cut(&why));
        let node = one["problem"].as_str().map(cut);
        t.same(&one["raw"].to_string(), &json!(got), &json!(node));
    }
    for one in rows(&v["matches"]) {
        let text = s(&one["text"]);
        let got = JsPattern::new(text).ok().map(|p| {
            rows(&v["subjects"])
                .iter()
                .filter(|subject| p.is_match(s(subject)))
                .cloned()
                .collect::<Vec<_>>()
        });
        if NOT_TRANSLATED.contains(&text) {
            assert!(got.is_none() && !one["matched"].is_null());
            continue;
        }
        t.same(text, &json!(got), &one["matched"]);
    }
    assert!(PatternSetting::of("spiffe.trustDomain").is_none());
    t.finish(400);
}
