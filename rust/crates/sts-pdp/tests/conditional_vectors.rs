// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
#![allow(clippy::unwrap_used)] // a test file

//! Conditional access against Node's own
//! (`tests/tools/pdp-conditional-vectors.js`, which says what each part of
//! the file is), read as `tests/pdp_vectors.rs` reads its part.

mod vectors;
mod worlds;

use std::sync::Arc;

use chrono::DateTime;
use serde_json::{json, Value};
use sts_pdp::ca::evaluate::Evaluator;
use sts_pdp::ca::facts::Facts;
use sts_pdp::ca::service::{CaService, Outcome};
use sts_pdp::ca::store::{self, CaStore, Signals};
use sts_pdp::ca::{compile, context, document};
use sts_pdp::issuance::{Condition, Known};
use sts_pdp::ports::Asked;
use sts_xacml::xml::write_policy;

use vectors::{request_json, rows, text, vectors, Differences};
use worlds::people::Town;
use worlds::REALM;

fn conditional() -> Option<Value> {
    vectors().map(|mut node| node["conditional"].take())
}

/// The documents that were accepted from a list of good ones, which is the
/// order the compiled ones and the findings count in.
fn kept(node: &Value) -> Vec<Value> {
    let many = rows(&node["compiled"]).len();
    let kept = rows(&node["documents"]).iter().take(many);
    kept.map(|row| row["policy"].clone()).collect()
}

fn signals(of: &Value) -> Option<Signals> {
    let types = of["types"].as_array()?;
    let types = types.iter().map(text).collect();
    Some(Signals { types })
}

#[test]
fn every_document_is_read_as_node_reads_it() {
    let Some(node) = conditional() else { return };
    let mut d = Differences::default();
    for row in rows(&node["documents"]) {
        let name: String = row["raw"].to_string().chars().take(200).collect();
        let (policy, errors) = match document::check(Some(&row["raw"])) {
            Ok(policy) => (policy, Vec::new()),
            Err(errors) => (Value::Null, errors),
        };
        d.check(&name, &json!(errors), &row["errors"]);
        d.check(&name, &policy, &row["policy"]);
    }
    d.done(400);
}

#[test]
fn every_document_compiles_as_nodes_does() {
    let Some(node) = conditional() else { return };
    let mut d = Differences::default();
    for (doc, row) in kept(&node).iter().zip(rows(&node["compiled"])) {
        let id = text(&row["id"]);
        let ours = compile::prepare(doc);
        d.check(&id, &json!(write_policy(&ours.policy)), &row["policy"]);
        let report = ours.report.as_ref().map(write_policy);
        d.check(&format!("{id} report"), &json!(report), &row["report"]);
        let atoms = ours.atoms.iter().map(|atom| {
            json!({ "type": atom.kind, "label": atom.label,
                    "synthetic": atom.synthetic,
                    "policy": write_policy(&atom.policy) })
        });
        let atoms: Vec<Value> = atoms.collect();
        d.check(&format!("{id} atoms"), &json!(atoms), &row["atoms"]);
    }
    d.done(400);
}

#[test]
fn every_context_makes_nodes_request() {
    let Some(node) = conditional() else { return };
    let mut d = Differences::default();
    let docs = kept(&node);
    let now = DateTime::from_timestamp_millis(0).unwrap();
    for row in rows(&node["requests"]) {
        let name = text(&row["context"]);
        let signals = signals(&row["signals"]);
        let given = &node["contexts"][&name];
        let ours = context::prepare(given, now, &docs, signals.as_ref());
        let what = format!("{name}, {}", row["signals"]);
        d.check(&what, &request_json(&ours.request), &row["request"]);
    }
    d.done(39);
}

#[test]
fn every_document_finds_what_nodes_does() {
    let Some(node) = conditional() else { return };
    let mut d = Differences::default();
    let docs = kept(&node);
    let evaluator = Evaluator::new(None);
    let now = DateTime::from_timestamp_millis(0).unwrap();
    for row in rows(&node["findings"]) {
        let which = row["which"].as_array().unwrap().iter();
        let which = which.map(|i| i.as_u64().unwrap() as usize);
        let docs: Vec<Value> = which.map(|i| docs[i].clone()).collect();
        let given = &node["contexts"][text(&row["context"])];
        let nobody = Signals::default();
        let asked = context::prepare(given, now, &docs, Some(&nobody));
        let ours = evaluator.assess(&asked, &docs).to_json();
        let ids: Vec<String> = docs.iter().map(|d| text(&d["id"])).collect();
        let what = format!("{} of {}", ids.join("+"), row["context"]);
        d.check(&what, &ours, &row["finding"]);
    }
    d.done(2000);
}

#[test]
fn every_question_makes_nodes_context() {
    let Some(node) = conditional() else { return };
    let mut d = Differences::default();
    let town = Town::new(&node, "product");
    let now = node["now"].as_i64().unwrap();
    for row in rows(&node["facts"]) {
        let facts = Facts {
            people: &town,
            registers: &town,
            realm: REALM,
            now: DateTime::from_timestamp_millis(now).unwrap(),
        };
        let mut ours = facts.build(&row["asked"], &known(row)).unwrap();
        assert_eq!(ours["now"], now);
        // Node's is the same instant as a date.
        ours["now"] = row["context"]["now"].clone();
        d.check(&row["asked"].to_string(), &ours, &row["context"]);
    }
    d.done(14);
}

/// What the gate knew, where a member that is absent was not asked about.
fn known(row: &Value) -> Known {
    let of = &row["known"];
    let given = |v: &Value| (!v.is_null()).then(|| v.clone());
    Known {
        risk: given(&of["risk"]),
        device: of.get("device").map(given),
    }
}

#[test]
fn two_cells_copies_merge_as_nodes_do() {
    let Some(node) = conditional() else { return };
    let mut d = Differences::default();
    type Merge = fn(Option<&Value>, Option<&Value>) -> Value;
    let kinds: [(&str, Merge); 2] = [
        ("signals", store::merge_signals),
        ("restrictions", store::merge_restrictions),
    ];
    for (kind, merge) in kinds {
        for row in rows(&node["merges"][kind]) {
            let ours = merge(Some(&row["mine"]), Some(&row["theirs"]));
            let what = format!("{kind} {} {}", row["mine"], row["theirs"]);
            d.check(&what, &ours, &row["merged"]);
        }
    }
    d.done(180);
}

fn outcome(outcome: Outcome) -> Value {
    match outcome {
        Outcome::Done(value) => value,
        Outcome::Refused { code, errors } => {
            json!({ "ok": false, "errors": errors,
                    "marked": code.to_string() })
        }
    }
}

fn finding(said: Option<Condition>) -> Value {
    let Some(said) = said else { return Value::Null };
    let mut out = said.detail;
    out.insert("applied".to_string(), json!(said.applied));
    out.insert("allowed".to_string(), json!(said.allowed));
    out.insert("enforced".to_string(), json!(said.enforced));
    out.insert("why".to_string(), json!(said.why.map(|w| w.text())));
    out.insert("code".to_string(), json!(said.code.map(|c| c.to_string())));
    Value::Object(out)
}

#[test]
fn every_flow_goes_as_nodes_does() {
    let Some(node) = conditional() else { return };
    let mut d = Differences::default();
    for flow in rows(&node["flows"]) {
        let town = Arc::new(Town::new(&node, &text(&flow["mode"])));
        town.state.lock().unwrap().is_off = flow["off"] == true;
        let service = CaService::new(
            town.clone(),
            town.clone(),
            town.clone(),
            town.clone(),
            None,
        );
        let store = CaStore::new(town.clone());
        for (i, row) in rows(&flow["steps"]).iter().enumerate() {
            let step = &row["step"];
            {
                let mut state = town.state.lock().unwrap();
                state.seen.clear();
                state.risk = step["risk"].clone();
                state.ends = step.get("ends").unwrap_or(&json!(true)).clone();
            }
            let ours = run(&service, &store, &town, &node, step)
                .unwrap_or_else(|fault| json!({ "threw": fault.0 }));
            let what = format!(
                "{} in {}, step {i} {step}",
                flow["name"], flow["mode"]
            );
            let mut theirs = row["answer"].clone();
            if let Some(cap) = step["cap"].as_str() {
                assert!(cap.starts_with("ada"));
            }
            let is_answer = !theirs["endedSessions"].is_null();
            if step["reevaluate"].is_array() && is_answer {
                theirs = theirs["endedSessions"].clone();
            }
            // Documents come by id here, and as they were written there.
            let mut ours = ours;
            for answer in [&mut ours, &mut theirs] {
                let all = answer.get_mut("policies");
                if let Some(all) = all.and_then(Value::as_array_mut) {
                    all.sort_by_key(|one| text(&one["id"]));
                }
            }
            d.check(&what, &ours, &theirs);
            let seen = json!(town.state.lock().unwrap().seen);
            d.check(&format!("{what}: rows"), &seen, &row["seen"]);
        }
    }
    d.done(650);
}

fn run(
    service: &CaService,
    store: &CaStore,
    town: &Town,
    node: &Value,
    step: &Value,
) -> Asked<Value> {
    if let Some(minutes) = step["wait"].as_i64() {
        town.state.lock().unwrap().now += minutes * 60_000;
        return Ok(Value::Null);
    }
    if let Some(act) = step["act"].as_str() {
        let done = service.act(REALM, act, &step["body"], "root");
        return done.map(outcome);
    }
    if step["decide"].is_object() {
        let prior = step["prior"].as_bool().unwrap_or(true);
        let said = service.decide_context(REALM, &step["decide"], prior);
        return Ok(finding(said));
    }
    if step["ask"].is_object() {
        let known = known(step);
        let said = service.decide(REALM, &step["ask"], true, &known);
        return Ok(finding(said));
    }
    if let Some(signal) = step["signal"].as_array() {
        let (name, kind) = (text(&signal[0]), text(&signal[1]));
        return Ok(json!(service.note_signal(REALM, &name, &kind)?));
    }
    if step.get("received").is_some() {
        return service.receive_signal(&step["received"]);
    }
    if let Some(person) = step["reevaluate"].as_array() {
        let (name, why) = (text(&person[0]), text(&person[1]));
        let said = service.reevaluate(REALM, &name, &why);
        // Node answers that no session was ended where the risk was not
        // read or the end failed. Here that is an error, so that it is
        // asked again; that nothing was ended is true of both.
        if step["risk"] == "fails" || step["ends"] == "fails" {
            assert!(said.is_err(), "{step}");
            return Ok(json!(false));
        }
        return Ok(json!(said?));
    }
    if step["sweep"] == true {
        let swept = service.sweep(REALM)?;
        return Ok(json!({ "signals": swept.signals,
                       "restrictions": swept.restrictions,
                       "history": swept.history }));
    }
    let ada = text(&node["people"]["ada"]);
    let key = text(&step["cap"]).replace("ada", &ada);
    Ok(json!(store.restriction(REALM, &key)?))
}
