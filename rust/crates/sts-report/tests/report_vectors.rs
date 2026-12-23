// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What Node made of query documents, rows and results
//! (`tests/tools/report-vectors.js`), made here of the same ones.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::{Arc, Mutex};

use serde_json::{json, Value};
use sts_crypto::secrets::node_base64;
use sts_report::catalog::Catalog;
use sts_report::formats::{csv_parts, json_parts, pdf_parts, Meta, Pieces};
use sts_report::js::date_parse;
use sts_report::limits::Limits;
use sts_report::query::{Plan, Query};
use sts_report::refusal::Refusal;
use sts_report::rights::{Caller, Object, Rights, RightsPorts};
use sts_report::rows::{Row, Rows};

fn vectors() -> Option<Value> {
    let read = || {
        let dir = std::env::var("STS_CRYPTO_VECTORS").ok()?;
        let path = std::path::Path::new(&dir).join("report-node.json");
        serde_json::from_str(&std::fs::read_to_string(path).ok()?).ok()
    };
    // A run that requires them fails in `sts-guards`, once for every file.
    let found = read();
    if found.is_none() {
        eprintln!("report-node.json is not there: not checked");
    }
    found
}

fn list<'v>(vectors: &'v Value, name: &str) -> &'v Vec<Value> {
    let all = vectors[name].as_array().expect(name);
    assert!(!all.is_empty(), "{name}");
    all
}

fn catalog(vectors: &Value) -> Catalog {
    let mut sources = Catalog::every().list().to_vec();
    sources.push(vectors["extra"].clone());
    Catalog::of(sources)
}

fn plan(catalog: &Catalog, document: &Value) -> Plan {
    let limits = Limits::fixed(json!({}));
    let query = Query {
        catalog,
        limits: &limits,
    };
    query.validate(document, None).expect("a plan")
}

fn rows(value: &Value) -> Vec<Row> {
    let all = value.as_array().unwrap().iter();
    all.map(|one| one.as_object().unwrap().clone()).collect()
}

/// Two values alike as JavaScript has them: 5 and 5.0 are one number.
fn text(value: &Value) -> String {
    sts_report::js::stringify(value)
}

#[test]
fn a_timestamp_is_the_instant_node_reads() {
    let Some(vectors) = vectors() else { return };
    let mut wrong = Vec::new();
    for one in list(&vectors, "stamps") {
        let (said, at) = (one[0].as_str().unwrap(), one[1].as_i64());
        let here = date_parse(said);
        if here != at {
            wrong.push(format!("{said:?}: Node {at:?}, here {here:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn a_document_is_accepted_or_refused_as_node_does() {
    let Some(vectors) = vectors() else { return };
    let catalog = catalog(&vectors);
    let limits = Limits::fixed(json!({}));
    let query = Query {
        catalog: &catalog,
        limits: &limits,
    };
    let mut wrong = Vec::new();
    for one in list(&vectors, "documents") {
        let parameters = one["parameters"].as_object();
        let here = match query.validate(&one["document"], parameters) {
            Ok(plan) => json!({ "plan": plan.to_json() }),
            Err(why) => json!({ "code": why.code.as_str(), "error": why.error,
                                "description": why.description }),
        };
        if text(&here) != text(&one["answer"]) {
            wrong.push(format!(
                "{} with {}\n  Node {}\n  here {here}",
                one["document"], one["parameters"], one["answer"]
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn the_rows_kept_are_nodes_in_nodes_order() {
    let Some(vectors) = vectors() else { return };
    let catalog = catalog(&vectors);
    let offered = rows(&vectors["offered"]);
    for one in list(&vectors, "kept") {
        let plan = plan(&catalog, &one["document"]);
        let mut held = Rows::new(&plan, &catalog);
        let mut stopped = -1;
        for (at, row) in offered.iter().enumerate() {
            if !held.take(row) && stopped < 0 {
                stopped = at as i64;
            }
        }
        if plan.counted {
            let alike = json!({ "status": "locked", "username": "ann" });
            held.take_counted(alike.as_object().unwrap(), 1000);
        }
        let kept: Vec<Value> =
            held.finish().into_iter().map(Value::Object).collect();
        let said = &one["document"];
        assert_eq!(stopped, one["stoppedAt"].as_i64().unwrap(), "{said}");
        assert_eq!(text(&json!(kept)), text(&one["rows"]), "{said}");
    }
}

#[test]
fn a_result_is_nodes_byte_for_byte() {
    let Some(vectors) = vectors() else { return };
    let catalog = catalog(&vectors);
    let whole = |pieces: Pieces<'_>| pieces.collect::<String>().into_bytes();
    let bytes = |value: &Value| node_base64(value.as_str().unwrap());
    for one in list(&vectors, "written") {
        let plan = plan(&catalog, &one["document"]);
        let rows = rows(&one["rows"]);
        let said = &one["document"];
        assert!(
            whole(json_parts(&plan, &rows)) == bytes(&one["json"]),
            "json: {said}"
        );
        assert!(
            whole(csv_parts(&plan, &rows)) == bytes(&one["csv"]),
            "csv: {said}"
        );
        let meta = Meta {
            realm: one["meta"]["realm"].as_str().unwrap().into(),
            when: one["meta"]["when"].as_str().unwrap().into(),
        };
        let most = one["most"].as_i64().unwrap();
        let pdf = pdf_parts(&plan, &rows, meta, most).map(whole);
        let node = one["pdf"].is_string().then(|| bytes(&one["pdf"]));
        assert_eq!(pdf.is_some(), node.is_some(), "pdf: {said}");
        assert!(pdf == node, "pdf: {said}");
    }
}

#[test]
fn a_refusal_names_the_indexed_fields_node_names() {
    let Some(vectors) = vectors() else { return };
    let catalog = catalog(&vectors);
    for one in list(&vectors, "phrases") {
        let id = one[0].as_str().unwrap();
        assert_eq!(json!(catalog.indexed_phrases(id)), one[1], "{id}");
        assert_eq!(json!(catalog.admin_only(id)), one[2], "{id}");
    }
}

/// The registers and the policy, answering as the recording says.
struct Told {
    held: Value,
    permits: bool,
    asked: Mutex<Vec<Value>>,
}

fn strings(value: &Value) -> Vec<String> {
    let all = value.as_array().into_iter().flatten();
    all.map(|one| one.as_str().unwrap().to_string()).collect()
}

impl RightsPorts for Told {
    fn effective_roles(&self, _: &Value, _: &[String]) -> Value {
        self.held.clone()
    }
    fn held_roles(&self, realm: &str, _: bool, _: &str) -> Vec<String> {
        strings(&self.held["byRealm"][realm])
    }
    fn name_for_subject(&self, _: &str, subject: &str) -> String {
        if subject == "urn:uuid:1" { "ann" } else { "" }.to_string()
    }
    fn realm_exists(&self, realm: &str) -> bool {
        realm == "default"
    }
    fn group_exists(&self, _: &str) -> bool {
        false
    }
    fn check(&self, question: &Value) -> Result<(), String> {
        let question = question.clone();
        self.asked.lock().unwrap().push(question);
        self.permits.then_some(()).ok_or_else(|| "refused".into())
    }
}

fn caller(who: &Value) -> Caller {
    let says = |key: &str| who[key].as_str().unwrap().to_string();
    Caller {
        subject: says("subject"),
        username: says("username"),
        application: who["kind"] == "application",
        roles: strings(&who["roles"]),
        scope: says("scope"),
        client_id: says("clientId"),
        realm: says("realm"),
    }
}

fn refusal(why: &Refusal) -> Value {
    json!({ "ok": false, "code": why.code.as_str(), "error": why.error,
            "description": why.description })
}

/// A question without the members that say nothing: Node leaves the
/// sources off a question about a definition, and this one says none.
fn meaning(question: &Value) -> Value {
    let mut question = question.clone();
    if let Some(row) = question["reportObject"].as_object_mut() {
        row.retain(|_, value| value != &json!([]) && !value.is_null());
    }
    question
}

#[test]
fn the_rights_ask_the_policy_what_node_asks_it() {
    let Some(vectors) = vectors() else { return };
    for one in list(&vectors, "rights") {
        let told = Arc::new(Told {
            held: one["held"].clone(),
            permits: one["permits"] == true,
            asked: Mutex::default(),
        });
        let rights = Rights::new(told.clone());
        let given = &one["given"];
        let who = || caller(&given["who"]);
        let definition = given.get("definition").filter(|d| !d.is_null());
        let here = match one["act"].as_str().unwrap() {
            "admin" => json!(Rights::is_admin(&who())),
            "reach" => {
                let method = given["method"].as_str().unwrap();
                json!(rights.may_reach(&who(), method).is_ok())
            }
            "see" => json!(rights.can_see(&who(), &given["row"])),
            "run" => json!(rights.can_run(&who(), &given["row"])),
            "edit" => json!(rights.can_edit(&who(), &given["row"])),
            "editJob" => json!(rights.can_edit_job(&who(), &given["job"])),
            "seeJob" => {
                json!(rights.can_see_job(&who(), &given["job"], definition))
            }
            "source" => {
                let object = &given["object"];
                let object =
                    object.is_object().then(|| Object::definition(object));
                let action = given["action"].as_str().unwrap();
                let source = given["source"].as_str().unwrap();
                let who = who();
                match rights.source_allowed(
                    &who,
                    action,
                    object.as_ref(),
                    source,
                ) {
                    Ok(()) => Value::Null,
                    Err(why) => refusal(&why),
                }
            }
            "caller" => {
                let carried = strings(&given["carried"]);
                match rights.caller_of(&given["claims"], &carried) {
                    Ok(who) => json!({ "ok": true, "who": {
                        "subject": who.subject, "username": who.username,
                        "kind": if who.application { "application" }
                                else { "user" },
                        "roles": who.roles, "scope": who.scope,
                        "clientId": who.client_id, "realm": who.realm,
                    } }),
                    Err(why) => refusal(&why),
                }
            }
            "owner" => match rights.owner_may_run(definition.unwrap()) {
                Ok(name) => json!({ "ok": true, "username": name }),
                Err(why) => refusal(&why),
            },
            "service" => {
                let name = given["name"].as_str().unwrap();
                json!(rights.service_administrator(name))
            }
            other => panic!("an act this does not know: {other}"),
        };
        let said = format!("{} of {given}", one["act"]);
        assert_eq!(here, one["answer"], "{said}");
        let asked = told.asked.lock().unwrap();
        let asked: Vec<Value> = asked.iter().map(meaning).collect();
        let node = one["asked"].as_array().unwrap();
        let node: Vec<Value> = node.iter().map(meaning).collect();
        assert_eq!(asked, node, "{said}");
    }
}
