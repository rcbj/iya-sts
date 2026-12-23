// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
#![allow(clippy::unwrap_used)] // a test file

//! Every decision against Node's own (`tests/tools/pdp-vectors.js`, which
//! says what each part of the file is). The file is not in git: run with
//! `STS_CRYPTO_VECTORS` naming its directory; without it the tests say so
//! and pass.

mod vectors;
mod worlds;

use std::sync::{Arc, Mutex};

use serde_json::{json, Map, Value};
use sts_pdp::access::{self, AccessDecider, AccessGate, AccessPep};
use sts_pdp::answer::Answer;
use sts_pdp::builtin::BuiltIn;
use sts_pdp::eligibility::{
    self, name_for, Eligibility, Question, RoleEligibility, RoleRow, Stage,
};
use sts_pdp::engine::Engine;
use sts_pdp::issuance::{
    Condition, ConditionalAccess, IssuanceDecider, IssuanceGate, Kind, Known,
};
use sts_pdp::js::Object;
use sts_pdp::passkey_rules;
use sts_pdp::ports::{Asked, Fault, PolicyDirectory, StoredPolicy};
use sts_pdp::reactions::{risk_request, signal_request, ReactionPep};
use sts_pdp::revisions::{
    content_digest, Claimed, Numbers, Recorded, Revisions, Stamps,
};
use sts_pdp::role_pep::RolePep;
use sts_pdp::say::Sentence;
use sts_pdp::store::{seed_document, PolicyStore};
use sts_pdp::verdicts::{self, Panel};
use sts_pdp::vocabulary::TABLES;
use sts_xacml::xml::{parse_policy, write_policy};

use vectors::{request_json, rows, text, vectors, Differences};
use worlds::{engine_of, World, REALM};

#[test]
fn the_vocabulary_is_nodes() {
    let Some(node) = vectors() else { return };
    let mut d = Differences::default();
    for (table, key, value) in TABLES {
        let theirs = &node["tables"][table][key];
        d.check(&format!("{table}.{key}"), &json!(value), theirs);
    }
    d.done(150);
}

#[test]
fn every_sentence_is_nodes() {
    let Some(node) = vectors() else { return };
    let mut d = Differences::default();
    for row in rows(&node["sentences"]) {
        let key: &'static str = text(&row["key"]).leak();
        let params = row["params"].as_object().unwrap();
        let params: Vec<(&'static str, String)> = params
            .iter()
            .map(|(k, v)| {
                let name: &'static str = k.clone().leak();
                (name, text(v))
            })
            .collect();
        let ours = Sentence::with(key, params).text();
        d.check(key, &json!(ours), &row["text"]);
    }
    d.done(20);
}

#[test]
fn the_built_in_documents_are_nodes() {
    let Some(node) = vectors() else { return };
    let mut d = Differences::default();
    for row in rows(&node["documents"]) {
        let id = text(&row["id"]);
        let kind = BuiltIn::ALL.into_iter().find(|k| k.template() == id);
        let ours = kind.unwrap().document(&text(&row["name"]));
        d.check(&id, &json!(ours), &row["xml"]);
        // And it is the document after a reading and a writing.
        let again = write_policy(&parse_policy(&ours).unwrap());
        d.check(&id, &json!(again), &row["xml"]);
    }
    d.check("the seed", &json!(seed_document()), &node["seed"]);
    d.done(25);
}

#[test]
fn every_verdict_is_nodes() {
    let Some(node) = vectors() else { return };
    let mut d = Differences::default();
    let questions = &node["questions"];
    let bare = World::new(&node, &json!({ "faults": [] }));
    let alone = engine_of(&bare);
    for (i, row) in rows(&questions["rows"]).iter().enumerate() {
        let (set, q) = (text(&row["set"]), &row["question"]);
        let what = format!("{set} {i}");
        let ask = |panel: &Panel<'_>| match set.as_str() {
            "scope" => {
                let all = verdicts::scopes(panel, q);
                json!(all.iter().map(|v| v.to_json()).collect::<Vec<_>>())
            }
            "exchange" => verdicts::exchange(panel, q).to_json(),
            "transfer" => verdicts::transfer(panel, q).to_json(),
            "gnap" => {
                let all = verdicts::gnap_rights(panel, q);
                json!(all.iter().map(|v| v.to_json()).collect::<Vec<_>>())
            }
            _ => verdicts::passkey(panel, q).to_json(),
        };
        let name = "role-issuance";
        let engine = &alone;
        let ours = ask(&Panel::BuiltInAlone { engine, name });
        d.check(&format!("{what} built in"), &ours, &row["builtIn"]);
        for which in ["silent", "strange"] {
            let document = &questions["stored"][which];
            let world = World::new(
                &node,
                &json!({ "faults": [], "policies": [{
                    "name": name,
                    "attributes": { "xacmlPolicyDocument": [document] },
                }] }),
            );
            let engine = engine_of(&world);
            let snapshot = engine.snapshot(REALM).unwrap();
            let policy = engine.in_force(REALM, BuiltIn::Issuance, &snapshot);
            let ours = ask(&Panel::InForce {
                engine: &engine,
                realm: REALM,
                policy: Some(&policy),
                name,
                snapshot: &snapshot,
            });
            d.check(&format!("{what} {which}"), &ours, &row[which]);
        }
        let request = match set.as_str() {
            "scope" => {
                let facts = q["facts"].as_array().unwrap().iter();
                let each = facts.map(|fact| {
                    request_json(&verdicts::scope_request(q, fact))
                });
                json!(each.collect::<Vec<_>>())
            }
            "exchange" => {
                let action = q["action"].as_str().unwrap_or("exchange-token");
                let request =
                    verdicts::exchange_request(q, action, &q["facts"]);
                request_json(&request)
            }
            "transfer" => request_json(&verdicts::transfer_request(q)),
            "gnap" => {
                let rights = q["rights"].as_array().unwrap().iter();
                let each = rights.map(|facts| {
                    request_json(&verdicts::gnap_right_request(q, facts))
                });
                json!(each.collect::<Vec<_>>())
            }
            _ => request_json(&verdicts::passkey_request(q)),
        };
        d.check(&format!("{what} request"), &request, &row["request"]);
        // What is answered where no policy answers at all.
        match set.as_str() {
            "transfer" => {
                let ours = verdicts::strict_transfer(q).verdict;
                d.check(
                    &format!("{what} strict"),
                    &json!(ours),
                    &row["strict"],
                );
            }
            "passkey" => {
                let mut ours = passkey_rules::strict_reading(q).to_json();
                ours.as_object_mut().unwrap().remove("decidedBy");
                d.check(&format!("{what} strict"), &ours, &row["strict"]);
            }
            _ => {}
        }
    }
    d.done(1000);
}

/// A decider that answers nothing, or fails.
struct Broken(Option<Fault>);

impl IssuanceDecider for Broken {
    fn decide(&self, _: &str, _: &Value) -> Asked<Option<Answer>> {
        self.0.clone().map_or(Ok(None), Err)
    }
}

impl AccessDecider for Broken {
    fn decide(&self, _: &str, _: &Value) -> Asked<Option<Answer>> {
        self.0.clone().map_or(Ok(None), Err)
    }
}

/// The enforcement point, with the question it was put kept.
struct Watched(Mutex<Value>, Arc<RolePep>);

impl IssuanceDecider for Watched {
    fn decide(&self, realm: &str, asked: &Value) -> Asked<Option<Answer>> {
        *self.0.lock().unwrap() = asked.clone();
        self.1.decide(realm, asked).map(Some)
    }
}

/// Conditional access that answers what the case says.
struct Said {
    world: Arc<World>,
    case: Value,
    fault: Fault,
}

impl ConditionalAccess for Said {
    fn enabled(&self, _: &str) -> Asked<bool> {
        match self.case.as_str() {
            Some("unknown") => Err(self.fault.clone()),
            Some("off") => Ok(false),
            _ => Ok(true),
        }
    }

    fn decide(
        &self,
        _: &str,
        _: &Value,
        _: &Answer,
        known: &Known,
    ) -> Asked<Option<Condition>> {
        self.world.saw(json!({ "known": {
            "risk": known.risk, "deferred": known.device.is_none(),
            "device": known.device.clone().flatten(),
        } }));
        let Some(case) = self.case.as_object() else {
            return if self.case == "throws" {
                Err(self.fault.clone())
            } else {
                Ok(None)
            };
        };
        let on = |name: &str| case.get(name) == Some(&json!(true));
        let mut detail = Map::new();
        for name in ["action", "explanation"] {
            if let Some(value) = case.get(name) {
                detail.insert(name.to_string(), value.clone());
            }
        }
        let code = case.contains_key("code");
        Ok(Some(Condition {
            applied: on("applied"),
            allowed: on("allowed"),
            enforced: on("enforced"),
            why: case.get("why").map(|why| text(why).into()),
            code: code.then_some(sts_core::errors::codes::STS_CA_0003),
            detail,
        }))
    }
}

#[test]
fn every_issuance_decision_is_nodes() {
    let Some(node) = vectors() else { return };
    let mut d = Differences::default();
    let fault = Fault(text(&node["decisions"]["fault"]));
    for row in rows(&node["decisions"]["issuance"]) {
        let name = text(&row["name"]);
        let world = Arc::new(World::new(&node, &row["world"]));
        let engine = Arc::new(engine_of(&world));
        let pep = Arc::new(RolePep::new(
            engine.clone(),
            world.clone(),
            world.clone(),
        ));
        let watched = Arc::new(Watched(Mutex::default(), pep.clone()));
        let decider: Option<Arc<dyn IssuanceDecider>> =
            match row["decider"].as_str().unwrap() {
                "pep" => Some(watched.clone()),
                "none" => None,
                "nothing" => Some(Arc::new(Broken(None))),
                _ => Some(Arc::new(Broken(Some(fault.clone())))),
            };
        let conditional = (!row["conditional"].is_null()).then(|| {
            let said = Said {
                world: world.clone(),
                case: row["conditional"].clone(),
                fault: fault.clone(),
            };
            Arc::new(said) as Arc<dyn ConditionalAccess>
        });
        let gate = IssuanceGate::new(
            engine,
            world.clone(),
            world.clone(),
            decider,
            conditional,
        );
        let kind = Kind::named(&text(&row["asked"]["kind"])).unwrap();
        let ours = gate.check(REALM, kind, &row["asked"]);
        // What the gate itself refuses names no role there, and none here.
        let mut theirs = row["answer"].clone();
        for list in ["roles", "required"] {
            if theirs[list].is_null() {
                theirs[list] = json!([]);
            }
        }
        if theirs["policy"].is_null() {
            theirs["policy"] = Value::Null;
        }
        d.check(&name, &ours.to_json(), &theirs);
        let code = ours.code.map(|c| c.to_string());
        d.check(&format!("{name}: code"), &json!(code), &row["code"]);
        d.check(&format!("{name}: rows"), &world.seen(), &row["seen"]);
        if !row["request"].is_null() {
            // The request the point makes of the question the gate put.
            let question = watched.0.lock().unwrap().clone();
            let waived = question["rolesWaived"] == true;
            let required = if waived {
                Vec::new()
            } else {
                world.list("required")
            };
            let request = pep.build_request(
                REALM,
                &question,
                &world.list("held"),
                &world.list("fromToken"),
                &required,
            );
            let request = request_json(&request);
            d.check(&format!("{name}: request"), &request, &row["request"]);
        }
    }
    d.done(700);
}

#[test]
fn every_access_decision_is_nodes() {
    let Some(node) = vectors() else { return };
    let mut d = Differences::default();
    let fault = Fault(text(&node["decisions"]["fault"]));
    for row in rows(&node["decisions"]["access"]) {
        let name = text(&row["name"]);
        let world = Arc::new(World::new(&node, &row["world"]));
        let engine = Arc::new(engine_of(&world));
        let decider: Option<Arc<dyn AccessDecider>> =
            match row["decider"].as_str().unwrap() {
                "pep" => Some(Arc::new(AccessPep::new(engine, world.clone()))),
                "none" => None,
                "nothing" => Some(Arc::new(Broken(None))),
                _ => Some(Arc::new(Broken(Some(fault.clone())))),
            };
        let gate = AccessGate::new(decider, world.clone());
        let ours = gate.check(REALM, &row["asked"]).to_json();
        let mut ours = ours.as_object().unwrap().clone();
        // The access answers name no roles and no requirement.
        let theirs = row["answer"].as_object().unwrap();
        for extra in ["roles", "required", "policy"] {
            if !theirs.contains_key(extra) {
                ours.remove(extra);
            }
        }
        d.check(&name, &Value::Object(ours), &row["answer"]);
        d.check(&format!("{name}: rows"), &world.seen(), &row["seen"]);
        let request = access::build_request(
            &row["asked"],
            &world.list("held"),
            &world.list("required"),
        );
        let request = request_json(&request);
        d.check(&format!("{name}: request"), &request, &row["request"]);
    }
    d.done(100);
}

#[test]
fn every_reaction_is_nodes() {
    let Some(node) = vectors() else { return };
    let mut d = Differences::default();
    for row in rows(&node["decisions"]["reactions"]) {
        let name = format!("{} {}", row["set"], row["name"]);
        let world = Arc::new(World::new(&node, &row["world"]));
        let pep = ReactionPep::new(Arc::new(engine_of(&world)));
        let change = &row["change"];
        let (ours, request) = if row["set"] == "risk" {
            let request = risk_request(change, "an-action");
            (pep.on_risk(REALM, change).unwrap(), request)
        } else {
            let request = signal_request(change, "an-action");
            (pep.on_signal(REALM, change).unwrap(), request)
        };
        d.check(&name, &ours.to_json(), &row["answer"]);
        let request = request_json(&request);
        d.check(&format!("{name}: request"), &request, &row["request"]);
    }
    d.done(700);
}

/// A directory of rows that never change, and what it records of them.
struct Still {
    rows: Vec<StoredPolicy>,
    recorded: Option<Recorded>,
}

impl PolicyDirectory for Still {
    fn all(&self, _: &str) -> Asked<Vec<StoredPolicy>> {
        Ok(self.rows.clone())
    }

    fn generation(&self, _: &str) -> Asked<Option<String>> {
        Ok(None)
    }

    fn write(&self, _: &str, _: &str, _: &Object) -> Asked<bool> {
        Ok(false)
    }

    fn delete(&self, _: &str, _: &str) -> Asked<bool> {
        Ok(false)
    }
}

#[async_trait::async_trait]
impl Stamps for Still {
    fn recorded(&self, _: &str) -> Asked<Option<Recorded>> {
        Ok(self.recorded.clone())
    }

    async fn stamp(&self, _: &str, _: &str, _: u64, _: &str) -> Asked<bool> {
        Ok(false)
    }

    async fn record(&self, _: &str, _: &Recorded) -> Asked<bool> {
        Ok(false)
    }
}

struct NoNumbers;

#[async_trait::async_trait]
impl Numbers for NoNumbers {
    async fn wait(&self, _: &str, _: &str) {}

    async fn highest(&self, _: &str) -> Asked<u64> {
        Ok(0)
    }

    async fn next(&self, _: &str, floor: u64) -> Asked<u64> {
        Ok(floor + 1)
    }

    async fn claim(&self, _: &str, _: &str) -> Asked<Claimed> {
        Ok(Claimed::Held)
    }

    async fn release(&self, _: &str) {}
}

#[test]
fn every_revision_state_is_nodes() {
    let Some(node) = vectors() else { return };
    let mut d = Differences::default();
    let all = rows(&node["decisions"]["revisions"]);
    for (i, row) in all.iter().enumerate() {
        let entries = row["rows"].as_array().unwrap().iter();
        let entries = entries.map(|entry| StoredPolicy {
            name: text(&entry["name"]),
            dn: text(&entry["dn"]),
            attributes: entry["attributes"].as_object().unwrap().clone(),
        });
        let first = |name: &str| row["recorded"][name][0].as_str();
        let still = Arc::new(Still {
            rows: entries.collect(),
            recorded: row["recorded"].is_object().then(|| Recorded {
                revision: first("xacmlRepositoryRevision")
                    .map(|n| n.parse().unwrap()),
                digest: first("xacmlRepositoryDigest")
                    .unwrap_or_default()
                    .to_string(),
            }),
        });
        let store = Arc::new(PolicyStore::new(still.clone(), None, None));
        let digests = store.snapshot(REALM).unwrap();
        let digests: Vec<_> = digests.rows.iter().map(content_digest).collect();
        let what = format!("revisions {i}");
        d.check(&what, &json!(digests), &row["digests"]);
        let revisions = Revisions::new(store, still, Arc::new(NoNumbers));
        let state = revisions.state(REALM).unwrap();
        let ours = json!({
            "revision": state.revision, "digest": state.digest,
            "fingerprint": state.fingerprint, "pending": state.is_pending,
            "key": "", "rollback": state.is_rollback,
            "forged": state.forged,
        });
        d.check(&what, &ours, &row["state"]);
    }
    d.done(26);
}

fn question(of: &Value) -> Question {
    let of_text = |name: &str| text(&of[name]);
    let amr = of["amr"].as_array().into_iter().flatten();
    Question {
        role: of_text("role"),
        username: of_text("username"),
        application: of_text("application"),
        client_id: of_text("clientId"),
        stage: match of["stage"].as_str() {
            Some("offer") => Stage::Offer,
            Some("issue") => Stage::Issue,
            _ => Stage::Test,
        },
        protocol: of_text("protocol"),
        acr: of_text("acr"),
        amr: amr.map(text).collect(),
        actor: of_text("actor"),
    }
}

/// An answer as `decide()` has it.
fn decided(of: &Eligibility) -> Value {
    let mut out = json!({ "eligible": of.is_eligible, "why": of.why,
        "code": of.code.map(|c| c.to_string()).unwrap_or_default() });
    if !of.decision.is_empty() {
        out["decision"] = json!(of.decision);
        out["status"] = json!(of.status);
        out["policyId"] = json!(of.policy_id);
        out["policies"] = json!(of.policies);
    }
    out["policy"] = json!(of.policy);
    out
}

/// An answer as `test()` has it. The engine names no missing attribute.
fn tested(asked: &Question, of: &Eligibility) -> Value {
    let some = |text: &str| (!text.is_empty()).then(|| text.to_string());
    let status = of.status.as_ref().map(|status| {
        json!({ "code": status["code"], "message": text(&status["message"]),
                "missing": null })
    });
    json!({
        "role": asked.role, "username": asked.username,
        "application": some(&asked.application),
        "eligible": of.is_eligible, "why": of.why,
        "code": of.code.map(|c| c.to_string()),
        "decision": some(&of.decision), "policy": some(&of.policy),
        "policyId": some(&of.policy_id), "status": status,
        "applicable": of.policies,
        "asked": { "stage": "test", "acr": some(&asked.acr),
                   "amr": asked.amr },
    })
}

#[test]
fn every_eligibility_is_nodes() {
    let Some(node) = vectors() else { return };
    let mut d = Differences::default();
    let all = &node["decisions"]["eligibility"];
    for row in rows(&all["rows"]) {
        let of = json!({ "mode": "product", "roles": all["roles"],
                         "policies": all["policies"], "entries": {},
                         "faults": row["faults"] });
        let world = Arc::new(World::new(&node, &of));
        let store = PolicyStore::new(world.clone(), None, None);
        let store = Arc::new(store);
        let engine = Engine::new(
            store.clone(),
            world.clone(),
            world.clone(),
            world.clone(),
        );
        let decider = RoleEligibility::new(
            Arc::new(engine),
            store,
            world.clone(),
            world.clone(),
        );
        let asked = question(&row["asked"]);
        let threw = |fault: Fault| json!({ "threw": fault.0 });
        let mut theirs = row["answer"].clone();
        let ours = match row["act"].as_str().unwrap() {
            "decide" => {
                // Absent and '' are the same to who reads it.
                if theirs["policy"].is_null() {
                    theirs["policy"] = json!("");
                }
                decided(&decider.decide(REALM, &asked))
            }
            "test" => {
                if theirs["status"].is_object() {
                    theirs["status"]["missing"] = Value::Null;
                }
                tested(&asked, &decider.test(REALM, &asked))
            }
            "offer" => {
                let names = |all: Vec<Value>| {
                    let all = all.iter().map(|one| one["name"].clone());
                    Value::Array(all.collect())
                };
                if let Some(all) = theirs.as_array() {
                    theirs = names(all.clone());
                }
                let offered = decider.offer(REALM, &asked).map(|all| {
                    json!(all.iter().map(|r| &r.name).collect::<Vec<_>>())
                });
                offered.unwrap_or_else(threw)
            }
            _ => {
                let required = decider.required_for(REALM, &asked);
                let required = required.map(|of| {
                    json!({ "required": !of.roles.is_empty(),
                            "application": of.application,
                            "roles": of.roles })
                });
                required.unwrap_or_else(threw)
            }
        };
        let what = format!("{} {} {}", row["act"], row["asked"], row["faults"]);
        d.check(&what, &ours, &theirs);
        d.check(&format!("{what}: rows"), &world.seen(), &row["seen"]);
    }
    for row in rows(&all["names"]) {
        let name = name_for(&text(&row["role"]));
        d.check("a name", &json!(name), &row["name"]);
    }
    let role = |name: &str, application: &str| RoleRow {
        name: name.to_string(),
        application: application.to_string(),
        ..Default::default()
    };
    let asked = question(&json!({
        "username": "ada", "clientId": "c", "stage": "offer",
        "protocol": "saml2", "acr": "phr", "amr": ["pwd", "", "otp"],
    }));
    let full = eligibility::build_request(
        REALM,
        &role("shop", "shop"),
        "shop",
        &asked,
    );
    d.check("the request", &request_json(&full), &all["full"]);
    let asked = question(&json!({ "username": "ada" }));
    let bare =
        eligibility::build_request(REALM, &role("permitted", ""), "", &asked);
    d.check("the bare request", &request_json(&bare), &all["bare"]);
    d.done(150);
}
