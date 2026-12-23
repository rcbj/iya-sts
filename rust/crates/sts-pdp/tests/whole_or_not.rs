// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
#![allow(clippy::unwrap_used)] // a test file

//! What Node has for nothing, being one thread: a policy that changes while
//! decisions are made is seen whole or not at all, and no write is lost.
//! And what cannot be decided is refused. No vectors are needed here.

mod worlds;

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use serde_json::{json, Value};
use sts_core::errors::codes;
use sts_pdp::ca::service::{CaService, Outcome};
use sts_pdp::ca::store::CaStore;
use sts_pdp::engine::Engine;
use sts_pdp::issuance::{IssuanceGate, Kind, Known};
use sts_pdp::js::Object;
use sts_pdp::ports::{Asked, Fault, PolicyDirectory, StoredPolicy};
use sts_pdp::revisions::{Claimed, Numbers, Recorded, Revisions, Stamps};
use sts_pdp::role_pep::RolePep;
use sts_pdp::store::{PolicyStore, WriteOptions};

use worlds::people::Town;
use worlds::{World, REALM};

const CORE: &str = "urn:oasis:names:tc:xacml:3.0:core:schema:wd-17";
const DECIDERS: usize = 6;
const CHANGES: usize = 300;

/// `ou=policies` in memory: the rows and their generation change together.
#[derive(Default)]
struct Shelf {
    rows: RwLock<(u64, Vec<StoredPolicy>)>,
    is_broken: AtomicBool,
    record: Mutex<Recorded>,
}

impl Shelf {
    fn put(&self, rows: Vec<StoredPolicy>) {
        let mut held = self.rows.write().unwrap();
        *held = (held.0 + 1, rows);
    }

    fn may(&self) -> Asked<()> {
        if self.is_broken.load(Ordering::SeqCst) {
            return Err(Fault("the directory is gone".to_string()));
        }
        Ok(())
    }
}

fn entry(name: &str, attributes: Value) -> StoredPolicy {
    StoredPolicy {
        name: name.to_string(),
        dn: format!("cn={name},ou=policies"),
        attributes: attributes.as_object().unwrap().clone(),
    }
}

impl PolicyDirectory for Shelf {
    fn all(&self, _: &str) -> Asked<Vec<StoredPolicy>> {
        self.may()?;
        Ok(self.rows.read().unwrap().1.clone())
    }

    fn generation(&self, _: &str) -> Asked<Option<String>> {
        self.may()?;
        Ok(Some(self.rows.read().unwrap().0.to_string()))
    }

    fn write(&self, _: &str, name: &str, with: &Object) -> Asked<bool> {
        self.may()?;
        let mut held = self.rows.write().unwrap();
        held.0 += 1;
        held.1.retain(|row| row.name != name);
        held.1.push(entry(name, json!(with)));
        Ok(true)
    }

    fn delete(&self, _: &str, name: &str) -> Asked<bool> {
        self.may()?;
        let mut held = self.rows.write().unwrap();
        held.0 += 1;
        let before = held.1.len();
        held.1.retain(|row| row.name != name);
        Ok(held.1.len() < before)
    }
}

fn policy(id: &str, effect: &str) -> String {
    format!(
        "<Policy xmlns=\"{CORE}\" PolicyId=\"{id}\" Version=\"1.0\" \
         RuleCombiningAlgId=\"urn:oasis:names:tc:xacml:3.0:rule-combining-\
         algorithm:deny-overrides\"><Target/><Rule RuleId=\"r\" \
         Effect=\"{effect}\"/></Policy>"
    )
}

fn refers_to(id: &str) -> String {
    format!(
        "<PolicySet xmlns=\"{CORE}\" PolicySetId=\"urn:test:root\" \
         Version=\"1.0\" PolicyCombiningAlgId=\"urn:oasis:names:tc:xacml:\
         3.0:policy-combining-algorithm:deny-overrides\"><Target/>\
         <PolicyIdReference>{id}</PolicyIdReference></PolicySet>"
    )
}

fn stored(name: &str, id: &str, document: &str) -> StoredPolicy {
    let row = json!({ "cn": [name], "xacmlPolicyId": [id],
                      "xacmlPolicyDocument": [document],
                      "xacmlEnabled": ["TRUE"] });
    entry(name, row)
}

/// The issuance policy, and the one it refers to: useless without each
/// other.
fn pair(effect: &str) -> Vec<StoredPolicy> {
    let id = format!("urn:test:{effect}");
    vec![
        stored("role-issuance", "urn:test:root", &refers_to(&id)),
        stored("part", &id, &policy(&id, effect)),
    ]
}

/// A world in which everything is as an ordinary issuance needs it.
fn plain_world() -> Arc<World> {
    let node = json!({ "decisions": { "fault": "gone", "settings": {
        "xacml.enabled": true, "xacml.enforceAccess": true,
        "xacml.issuancePolicy": "role-issuance",
        "xacml.accessPolicy": "access-control",
        "roles.enforceIssuance": true,
        "devices.refuseCompromised": true,
    } } });
    let of = json!({
        "mode": "product", "policies": [], "entries": {},
        "required": ["EVERYBODY"], "held": ["EVERYBODY"],
        "applications": ["shop"], "faults": [],
    });
    Arc::new(World::new(&node, &of))
}

fn pep_over(shelf: &Arc<Shelf>, world: &Arc<World>) -> (Arc<Engine>, RolePep) {
    let store = Arc::new(PolicyStore::new(shelf.clone(), None, None));
    let engine =
        Engine::new(store, world.clone(), world.clone(), world.clone());
    let engine = Arc::new(engine);
    let pep = RolePep::new(engine.clone(), world.clone(), world.clone());
    (engine, pep)
}

fn question() -> Value {
    json!({ "kind": "issue-access-token", "application": "shop",
            "subject": { "kind": "user", "name": "ada",
                         "authenticated": true },
            "scopes": ["read"] })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_policy_that_changes_is_seen_whole() {
    let shelf = Arc::new(Shelf::default());
    shelf.put(pair("Permit"));
    let world = plain_world();
    let pep = Arc::new(pep_over(&shelf, &world).1);
    let is_over = Arc::new(AtomicBool::new(false));
    let deciders: Vec<_> = (0..DECIDERS)
        .map(|_| {
            let (pep, is_over) = (pep.clone(), is_over.clone());
            tokio::task::spawn_blocking(move || {
                let mut seen = BTreeSet::new();
                let mut made = 0;
                while !is_over.load(Ordering::SeqCst) || made == 0 {
                    let answer = pep.decide(REALM, &question()).unwrap();
                    assert_eq!(answer.allowed, answer.decision == "Permit");
                    seen.insert(answer.decision);
                    made += 1;
                }
                seen
            })
        })
        .collect();
    let writer = tokio::task::spawn_blocking(move || {
        for i in 0..CHANGES {
            let effect = if i % 2 == 0 { "Deny" } else { "Permit" };
            shelf.put(pair(effect));
            std::thread::yield_now();
        }
        is_over.store(true, Ordering::SeqCst);
    });
    writer.await.unwrap();
    let mut seen = BTreeSet::new();
    for one in deciders {
        seen.extend(one.await.unwrap());
    }
    // Half of a change refers to a policy that is not there, which is
    // Indeterminate.
    let either = BTreeSet::from(["Deny".to_string(), "Permit".to_string()]);
    assert!(seen.is_subset(&either), "{seen:?}");
}

#[test]
fn a_change_is_the_next_decisions() {
    let shelf = Arc::new(Shelf::default());
    let world = plain_world();
    let pep = pep_over(&shelf, &world).1;
    let decide = || pep.decide(REALM, &question()).unwrap().decision;
    assert_eq!(decide(), "Permit");
    shelf.put(pair("Deny"));
    assert_eq!(decide(), "Deny");
    shelf.put(vec![pair("Deny").remove(0)]);
    assert_eq!(decide(), "Indeterminate");
    shelf.put(Vec::new());
    assert_eq!(decide(), "Permit");
}

#[test]
fn a_repository_that_cannot_be_read_refuses() {
    let shelf = Arc::new(Shelf::default());
    let world = plain_world();
    let (engine, pep) = pep_over(&shelf, &world);
    let gate = IssuanceGate::new(
        engine,
        world.clone(),
        world.clone(),
        Some(Arc::new(pep)),
        None,
    );
    assert!(gate.check(REALM, Kind::AccessToken, &question()).allowed);
    shelf.is_broken.store(true, Ordering::SeqCst);
    let answer = gate.check(REALM, Kind::AccessToken, &question());
    assert!(!answer.allowed);
    assert_eq!(answer.code, Some(codes::STS_XACML_0183));
    // And nothing was remembered of the failure.
    shelf.is_broken.store(false, Ordering::SeqCst);
    assert!(gate.check(REALM, Kind::AccessToken, &question()).allowed);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn two_saves_make_one_root() {
    let shelf = Arc::new(Shelf::default());
    let store = Arc::new(PolicyStore::new(shelf.clone(), None, None));
    let saves: Vec<_> = (0..12)
        .map(|i| {
            let store = store.clone();
            tokio::task::spawn_blocking(move || {
                let options = WriteOptions {
                    is_root: true,
                    ..Default::default()
                };
                let id = format!("urn:test:{i}");
                let name = format!("policy-{i}");
                let document = policy(&id, "Permit");
                store.write(REALM, &name, &document, &options).unwrap()
            })
        })
        .collect();
    let mut written = 0;
    for save in saves {
        written += usize::from(save.await.unwrap().is_ok());
    }
    let snapshot = store.snapshot(REALM).unwrap();
    let roots = snapshot.rows.iter().filter(|row| row.is_root).count();
    assert_eq!((written, roots), (1, 1));
}

// ---- Conditional access ---------------------------------------------------

fn service(town: &Arc<Town>) -> Arc<CaService> {
    Arc::new(CaService::new(
        town.clone(),
        town.clone(),
        town.clone(),
        town.clone(),
        None,
    ))
}

fn risky(id: &str, mode: &str) -> Value {
    json!({ "id": id, "name": id, "mode": mode, "conditions": [
        { "type": "risk.level", "op": "eq", "values": ["high"] }] })
}

fn sign_in(level: &str) -> Value {
    json!({ "kind": "start-session", "application": "shop",
            "subject": { "kind": "user", "name": "ada" },
            "risk": { "level": level } })
}

fn is_done(outcome: &Asked<Outcome>) -> bool {
    matches!(outcome, Ok(Outcome::Done(_)))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_set_of_documents_is_replaced_whole() {
    let town = Arc::new(Town::plain());
    let service = service(&town);
    let set = |n: usize| {
        let docs = ["a", "b", "c"]
            .map(|one| risky(&format!("{one}{n}"), "report-only"));
        json!({ "replace": true, "policies": docs })
    };
    assert!(is_done(&service.import_set(REALM, &set(0), "root")));
    let is_over = Arc::new(AtomicBool::new(false));
    let deciders: Vec<_> = (0..DECIDERS)
        .map(|_| {
            let (service, is_over) = (service.clone(), is_over.clone());
            tokio::task::spawn_blocking(move || {
                let mut made = 0;
                while !is_over.load(Ordering::SeqCst) || made == 0 {
                    let said =
                        service.decide_context(REALM, &sign_in("high"), true);
                    let rows = said.unwrap().detail["policies"].clone();
                    let ids = rows.as_array().unwrap().iter();
                    let ids: Vec<_> = ids
                        .map(|row| row["id"].as_str().unwrap().to_string())
                        .collect();
                    let of =
                        |n: usize| ["a", "b", "c"].map(|s| format!("{s}{n}"));
                    assert!(ids == of(0) || ids == of(1), "{ids:?}");
                    made += 1;
                }
            })
        })
        .collect();
    let writer = tokio::task::spawn_blocking(move || {
        for i in 0..CHANGES {
            let done = service.import_set(REALM, &set(i % 2), "root");
            assert!(is_done(&done));
        }
        is_over.store(true, Ordering::SeqCst);
    });
    writer.await.unwrap();
    for one in deciders {
        one.await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn the_limit_holds_and_no_signal_is_lost() {
    let town = Arc::new(Town::plain());
    let service = service(&town);
    let acts: Vec<_> = (0..16)
        .map(|i| {
            let service = service.clone();
            tokio::task::spawn_blocking(move || {
                let kind = format!("kind-{i:02}");
                assert!(service.note_signal(REALM, "ada", &kind).unwrap());
                let doc = risky(&format!("doc-{i}"), "enforce");
                is_done(&service.save(REALM, Some(&doc), "root"))
            })
        })
        .collect();
    let mut saved = 0;
    for act in acts {
        saved += usize::from(act.await.unwrap());
    }
    // Four is the setting.
    assert_eq!(saved, 4);
    let store = CaStore::new(town.clone());
    assert_eq!(store.policies(REALM).unwrap().len(), 4);
    let now = town.state.lock().unwrap().now;
    let held = store.signals(REALM, "a-uuid", now, 60_000.0).unwrap();
    assert_eq!(held.types.len(), 16);
}

#[test]
fn conditional_access_that_cannot_tell_refuses() {
    for store in ["policies", "history", "signals", "restrictions"] {
        for mode in ["product", "development"] {
            let town = Arc::new(Town::plain());
            let service = service(&town);
            let cap = json!({ "id": "cap", "name": "Cap", "effect": "permit",
                "conditions": [{ "type": "risk.level", "op": "eq",
                                 "values": ["low"] }],
                "actions": [{ "type": "restrict-session",
                              "maxAgeSeconds": 60 }] });
            assert!(is_done(&service.save(REALM, Some(&cap), "root")));
            let said = service.decide_context(REALM, &sign_in("low"), true);
            assert!(said.unwrap().allowed);
            {
                let mut state = town.state.lock().unwrap();
                state.broken = vec![store.to_string()];
                state.mode = mode.to_string();
            }
            let said = service.decide_context(REALM, &sign_in("low"), true);
            if mode == "development" {
                assert!(said.is_none(), "{store}");
                continue;
            }
            let said = said.unwrap();
            assert!(!said.allowed && said.enforced, "{store}");
            assert_eq!(said.code, Some(codes::STS_CA_0002), "{store}");
        }
    }
}

#[test]
fn the_gate_refuses_what_conditional_access_refuses() {
    let shelf = Arc::new(Shelf::default());
    let world = plain_world();
    let town = Arc::new(Town::plain());
    let service = service(&town);
    let (engine, pep) = pep_over(&shelf, &world);
    let gate = IssuanceGate::new(
        engine,
        world.clone(),
        world.clone(),
        Some(Arc::new(pep)),
        Some(service.clone()),
    );
    assert!(gate.check(REALM, Kind::Session, &question()).allowed);
    // Nobody assessed a risk, so whether it is high is not known.
    let doc = risky("risky", "enforce");
    assert!(is_done(&service.save(REALM, Some(&doc), "root")));
    let answer = gate.check(REALM, Kind::Session, &question());
    assert!(!answer.allowed);
    assert_eq!(answer.code, Some(codes::STS_CA_0007));
    // A document that only reports refuses nothing.
    let doc = risky("risky", "report-only");
    assert!(is_done(&service.save(REALM, Some(&doc), "root")));
    assert!(gate.check(REALM, Kind::Session, &question()).allowed);
    // Documents that cannot be read do.
    town.state.lock().unwrap().broken = vec!["policies".to_string()];
    let answer = gate.check(REALM, Kind::Session, &question());
    assert!(!answer.allowed);
    assert_eq!(answer.code, Some(codes::STS_CA_0002));
}

#[test]
fn a_signal_about_somebody_elsewhere_is_sent_home() {
    let town = Arc::new(Town::plain());
    let service = service(&town);
    assert!(!service.note_signal(REALM, " eve ", "x").unwrap());
    let sent = town.state.lock().unwrap().sent_home.clone();
    assert_eq!(sent, vec![json!([REALM, "eve", "x"])]);
}

#[test]
fn a_question_nobody_can_place_is_a_refusal() {
    let town = Arc::new(Town::plain());
    let service = service(&town);
    let asked = json!({ "kind": "start-session",
                        "subject": { "kind": "user", "name": "burning" } });
    let known = Known::default();
    let said = service.decide(REALM, &asked, true, &known).unwrap();
    assert!(!said.allowed && said.enforced);
    assert_eq!(said.code, Some(codes::STS_CA_0002));
}

// ---- The repository's revision --------------------------------------------

/// The counter and the claims two processes share.
#[derive(Default)]
struct Shared {
    highest: AtomicU64,
    claims: Mutex<BTreeSet<String>>,
    is_broken: AtomicBool,
}

#[async_trait::async_trait]
impl Numbers for Shared {
    async fn highest(&self, _: &str) -> Asked<u64> {
        if self.is_broken.load(Ordering::SeqCst) {
            return Err(Fault("the counter is gone".to_string()));
        }
        Ok(self.highest.load(Ordering::SeqCst))
    }

    async fn next(&self, realm: &str, floor: u64) -> Asked<u64> {
        self.highest(realm).await?;
        self.highest.fetch_max(floor, Ordering::SeqCst);
        Ok(self.highest.fetch_add(1, Ordering::SeqCst) + 1)
    }

    async fn claim(&self, realm: &str, value: &str) -> Asked<Claimed> {
        self.highest(realm).await?;
        let mut claims = self.claims.lock().unwrap();
        Ok(if claims.insert(value.to_string()) {
            Claimed::Taken(value.to_string())
        } else {
            Claimed::Held
        })
    }

    async fn release(&self, handle: &str) {
        self.claims.lock().unwrap().remove(handle);
    }

    async fn wait(&self, _: &str, _: &str) {
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
}

#[async_trait::async_trait]
impl Stamps for Shelf {
    fn recorded(&self, _: &str) -> Asked<Option<Recorded>> {
        self.may()?;
        Ok(Some(self.record.lock().unwrap().clone()))
    }

    async fn stamp(
        &self,
        _: &str,
        name: &str,
        revision: u64,
        digest: &str,
    ) -> Asked<bool> {
        let mut held = self.rows.write().unwrap();
        held.0 += 1;
        let row = held.1.iter_mut().find(|row| row.name == name);
        let Some(row) = row else { return Ok(false) };
        let mut set = |name: &str, value: String| {
            row.attributes.insert(name.to_string(), json!([value]));
        };
        set("xacmlRevision", revision.to_string());
        set("xacmlRevisionDigest", digest.to_string());
        Ok(true)
    }

    async fn record(&self, _: &str, to: &Recorded) -> Asked<bool> {
        *self.record.lock().unwrap() = to.clone();
        Ok(true)
    }
}

/// One process over the shared directory and counter.
fn process(shelf: &Arc<Shelf>, shared: &Arc<Shared>) -> Arc<Revisions> {
    let store = Arc::new(PolicyStore::new(shelf.clone(), None, None));
    Arc::new(Revisions::new(store, shelf.clone(), shared.clone()))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_change_is_numbered_once() {
    let (shelf, shared) = (Arc::default(), Arc::default());
    let both = [process(&shelf, &shared), process(&shelf, &shared)];
    for round in 1..=20_u64 {
        let id = format!("urn:test:{round}");
        let document = policy(&id, "Permit");
        shelf.put(vec![stored("one", &id, &document)]);
        let asked = (0..12).map(|i| {
            let process = both[i % 2].clone();
            tokio::spawn(async move { process.settle(REALM, None).await })
        });
        for one in asked.collect::<Vec<_>>() {
            let settled = one.await.unwrap().unwrap();
            assert!(settled.is_settled, "round {round}");
            assert_eq!(settled.revision, round);
        }
    }
    assert_eq!(shared.highest.load(Ordering::SeqCst), 20);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_repository_put_back_is_numbered_again() {
    let shelf: Arc<Shelf> = Arc::default();
    let shared: Arc<Shared> = Arc::default();
    shelf.put(vec![stored(
        "one",
        "urn:test:1",
        &policy("urn:test:1", "Deny"),
    )]);
    let first = process(&shelf, &shared);
    assert_eq!(first.settle(REALM, None).await.unwrap().revision, 1);
    let backup = shelf.rows.read().unwrap().1.clone();
    let recorded = shelf.record.lock().unwrap().clone();
    let again = policy("urn:test:1", "Permit");
    shelf.put(vec![stored("one", "urn:test:1", &again)]);
    assert_eq!(first.settle(REALM, None).await.unwrap().revision, 2);
    // All of it as it was, which agrees with itself.
    shelf.put(backup);
    *shelf.record.lock().unwrap() = recorded;
    let second = process(&shelf, &shared);
    assert!(!second.state(REALM).unwrap().is_pending);
    let settled = second.settle(REALM, None).await.unwrap();
    assert_eq!((settled.revision, settled.is_settled), (3, true));
    let rows = shelf.rows.read().unwrap().1.clone();
    assert_eq!(rows[0].attributes["xacmlRevision"], json!(["3"]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_counter_that_is_gone_settles_nothing_new() {
    let shelf: Arc<Shelf> = Arc::default();
    let shared: Arc<Shared> = Arc::default();
    let one = |effect: &str| {
        vec![stored("one", "urn:test:1", &policy("urn:test:1", effect))]
    };
    shelf.put(one("Deny"));
    let process = process(&shelf, &shared);
    shared.is_broken.store(true, Ordering::SeqCst);
    let settled = process.settle(REALM, None).await.unwrap();
    assert!(!settled.is_settled);
    shared.is_broken.store(false, Ordering::SeqCst);
    let settled = process.settle(REALM, None).await.unwrap();
    assert_eq!((settled.revision, settled.is_settled), (1, true));
    shared.is_broken.store(true, Ordering::SeqCst);
    // What was checked is served; a change is not called settled.
    let settled = process.settle(REALM, None).await.unwrap();
    assert_eq!((settled.revision, settled.is_settled), (1, true));
    shelf.put(one("Permit"));
    let settled = process.settle(REALM, None).await.unwrap();
    assert_eq!((settled.revision, settled.is_settled), (1, false));
}

#[test]
fn a_kind_is_named_one_way_only() {
    for kind in Kind::ALL {
        assert_eq!(Kind::named(kind.name()), Some(kind));
    }
    assert_eq!(Kind::named("saml-assertion"), None);
    assert_eq!(Kind::named(""), None);
}
