// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! AuthZEN's reading of a request against Node: `authzen-node.json`, which
//! `tests/tools/authzen-vectors.js` writes. Every request, catalogue row,
//! evaluation, exchange context, batch and external answer is read, or
//! refused under the same code in the same words, as Node did.
//!
//! The directory is `STS_CRYPTO_VECTORS`, never committed. With it unset
//! this test says so and passes; with it set, a missing file fails.

#![allow(clippy::unwrap_used)] // a test file

use serde_json::{json, Value as Json};
use sts_authzen::catalogue;
use sts_authzen::exchange::{
    read_context, DetailDecision, DetailQuestion, ExchangeDecision,
    ExchangeQuestion, ExchangeWorld, Party, PartyFacts, ScopeRefused,
    ScopeStage, TokenExchange,
};
use sts_authzen::external::{batch_of, outcome_of, url_problem, Question};
use sts_authzen::model::Refusal;
use sts_authzen::{map, model};

fn vectors() -> Option<Json> {
    let Ok(dir) = std::env::var("STS_CRYPTO_VECTORS") else {
        eprintln!("STS_CRYPTO_VECTORS is unset; nothing compared");
        return None;
    };
    let path = std::path::Path::new(&dir).join("authzen-node.json");
    Some(serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap())
}

fn all(value: &Json) -> &[Json] {
    let held = value.as_array().unwrap();
    assert!(!held.is_empty());
    held
}

fn text(value: &Json) -> String {
    value.as_str().unwrap_or("").to_string()
}

fn texts(value: &Json) -> Vec<String> {
    value.as_array().into_iter().flatten().map(text).collect()
}

fn refusal(one: &Refusal) -> Json {
    json!({ "status": one.status, "code": one.code.as_str(),
            "message": one.message })
}

/// Every difference, the first few of them drawn.
#[derive(Default)]
struct Tally {
    compared: usize,
    wrong: Vec<String>,
}

impl Tally {
    fn hold(&mut self, asked: &Json, node: &Json, own: &Json) {
        self.compared += 1;
        if node != own {
            let asked: String = asked.to_string().chars().take(600).collect();
            self.wrong
                .push(format!("{asked}\n  node {node}\n  own  {own}"));
        }
    }

    fn done(self, what: &str) {
        eprintln!("{what}: {} compared", self.compared);
        let first: Vec<_> = self.wrong.iter().take(8).cloned().collect();
        assert!(
            first.is_empty(),
            "{what}: {} of {} differ\n{}",
            self.wrong.len(),
            self.compared,
            first.join("\n")
        );
    }
}

#[test]
fn a_request_is_read_or_refused_as_node_does() {
    let Some(node) = vectors() else { return };
    let mut tally = Tally::default();
    for one in all(&node["reads"]) {
        let own = model::read(one["id"].as_str().unwrap(), &one["body"]);
        let own = own.map_or_else(|e| refusal(&e), |()| Json::Null);
        tally.hold(one, &one["refusal"], &own);
    }
    tally.done("reads");
}

#[test]
fn a_catalogue_row_is_the_same_row() {
    let Some(node) = vectors() else { return };
    let mut tally = Tally::default();
    for one in all(&node["rows"]) {
        let own = match catalogue::parse(&one["value"]) {
            Ok(row) => json!({ "row": row.json() }),
            Err(e) => json!({ "code": e.code, "problem": e.problem }),
        };
        let mut said = one["parsed"].clone();
        if let Some(Json::Object(row)) = said.get_mut("row") {
            row.entry("description").or_insert(json!(""));
        }
        tally.hold(&one["value"], &said, &own);
    }
    tally.done("rows");
}

#[test]
fn an_evaluation_is_mapped_as_node_maps_it() {
    let Some(node) = vectors() else { return };
    let (rows, problems) = catalogue::rows_of(all(&node["maps"]["rows"]));
    assert!(problems.is_empty(), "{problems:?}");
    let mut tally = Tally::default();
    for one in all(&node["maps"]["cases"]) {
        let own = match map::read(&one["body"], &rows) {
            Err(e) => json!({ "refusal": refusal(&e) }),
            Ok(read) => {
                let attributes = read.attributes.iter().map(|a| {
                    json!({ "category": a.category,
                        "attributeId": a.attribute_id,
                        "dataType": a.data_type, "values": a.values })
                });
                let attributes: Vec<Json> = attributes.collect();
                json!({ "evaluation": {
                    "subject": { "type": read.subject_type,
                                 "id": read.subject_id },
                    "action": { "name": read.action_name },
                    "resource": { "type": read.resource_type,
                                  "id": read.resource_id },
                    "application": read.application,
                    "supportedObligations": read.supported_obligations,
                    "approval": read.approval,
                    "attributes": attributes,
                    "supplied": read.supplied,
                } })
            }
        };
        tally.hold(&one["body"], &one["read"], &own);
    }
    tally.done("maps");
}

/// A service with one declared detail type, where nothing is decided.
struct Planned;

impl ExchangeWorld for Planned {
    fn now_s(&self) -> i64 {
        0
    }
    fn declared_types(&self) -> Result<Json, String> {
        Ok(json!({ "payment": { "type": "payment" } }))
    }
    fn may_act_names(&self, _: &Json, _: &str, _: &[String]) -> bool {
        false
    }
    fn decide_exchange(&self, _: &ExchangeQuestion) -> ExchangeDecision {
        ExchangeDecision::default()
    }
    fn party_facts(&self, _: &str) -> PartyFacts {
        PartyFacts::default()
    }
    fn access_token_ttl_s(&self, _: &str) -> i64 {
        0
    }
    fn scopes_refused(&self, _: &ScopeStage<'_>) -> Vec<ScopeRefused> {
        Vec::new()
    }
    fn undeclared_scopes(&self, _: &str, _: &[String]) -> Vec<String> {
        Vec::new()
    }
    fn unauthorized_scopes(
        &self,
        _: &PartyFacts,
        _: &str,
        _: &[String],
    ) -> (Vec<String>, String) {
        Default::default()
    }
    fn own_issuer(&self, _: &str) -> String {
        String::new()
    }
    fn enforces_fga(&self, _: &str) -> Result<bool, String> {
        Ok(false)
    }
    fn is_covered(&self, _: &Json, _: Option<&Json>) -> bool {
        false
    }
    fn decide_detail(&self, _: &DetailQuestion<'_>) -> DetailDecision {
        DetailDecision::Denied
    }
}

#[test]
fn the_exchange_binding_reads_and_sorts_as_node_does() {
    let Some(node) = vectors() else { return };
    let binding = TokenExchange::new(&Planned, true);
    let mut tally = Tally::default();
    for one in all(&node["contexts"]) {
        let own = match read_context(&one["body"]) {
            Err(e) => json!({ "refusal": e.message }),
            Ok((fixed, rest)) => json!({
                "fixed": {
                    "clientId": fixed.client_id,
                    "subjectTokenType": fixed.subject_token_type,
                    "actorTokenType": fixed.actor_token_type,
                    "subjectToken": fixed.subject_token,
                    "actDepth": fixed.act_depth,
                    "mayAct": fixed.may_act,
                    "supplied": fixed.supplied,
                },
                "rest": rest,
            }),
        };
        let mut said = one["read"].clone();
        if let Some(Json::Object(fixed)) = said.get_mut("fixed") {
            // Only its depth is read of it.
            fixed.remove("act");
        }
        tally.hold(&one["body"], &said, &own);
        let stray = binding.stray_context(&one["body"]).unwrap_or_default();
        tally.hold(&one["body"], &one["stray"], &json!(stray));
    }
    tally.done("contexts");
    let mut tally = Tally::default();
    for one in all(&node["plans"]) {
        let plan = binding.plan(all(&one["bodies"]), "");
        let entries = plan.entries.iter().map(|entry| {
            json!({ "kind": entry.kind.name(),
                    "tokenType": entry.token_type })
        });
        let entries: Vec<Json> = entries.collect();
        tally.hold(&one["bodies"], &one["entries"], &json!(entries));
    }
    tally.done("plans");
}

fn party(value: &Json) -> Option<Party> {
    value.is_object().then(|| Party {
        kind: text(&value["type"]),
        id: text(&value["id"]),
    })
}

fn question(input: &Json) -> Question {
    Question {
        subject: party(&input["subject"]).unwrap_or(Party {
            kind: "user".into(),
            id: String::new(),
        }),
        party: party(&input["party"]),
        audiences: texts(&input["audiences"]),
        default_target: text(&input["defaultTarget"]),
        scopes: texts(&input["scopes"]),
        client_id: text(&input["clientId"]),
        subject_token_type: text(&input["subjectTokenType"]),
        actor_token_type: text(&input["actorTokenType"]),
        subject_claims: input["subjectClaims"].clone(),
        act: input["act"].clone(),
        may_act: input["mayAct"].clone(),
    }
}

#[test]
fn the_external_pdp_is_asked_and_believed_as_node_does() {
    let Some(node) = vectors() else { return };
    let mut tally = Tally::default();
    for one in all(&node["urls"]) {
        let own = url_problem(one["url"].as_str().unwrap()).unwrap_or("");
        tally.hold(&one["url"], &one["problem"], &json!(own));
    }
    for one in all(&node["batches"]) {
        let (body, _) = batch_of(&question(&one["input"]));
        tally.hold(&one["input"], &one["body"], &body);
    }
    for one in all(&node["answers"]) {
        let (_, items) = batch_of(&question(&one["input"]));
        let sent = one["text"].as_str().unwrap();
        let own = match outcome_of(sent.as_bytes(), &items) {
            Ok(left) => json!({
                "ok": true, "code": "", "status": 0, "error": "",
                "description": "", "scope": left.scope,
                "lifetimeCapS": left.lifetime_cap_s,
            }),
            Err(stop) => json!({
                "ok": false, "code": stop.code.as_str(),
                "status": stop.status, "error": stop.error,
                "description": stop.description, "scope": null,
                "lifetimeCapS": null,
            }),
        };
        tally.hold(&one["text"], &one["outcome"], &own);
    }
    tally.done("external");
}
