// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE FEDERATION'S DOCUMENTS AGAINST NODE'S
//! (`tests/tools/oidfed-vectors.js`): the metadata policy, the shapes,
//! signed statements, Trust Chains presented and resolved, Trust Marks, the
//! key table and the page pointers.
//!
//! `STS_CRYPTO_VECTORS` names the directory the recording is in; it holds
//! test keys and is never committed. Unset, the test says that it compared
//! nothing; set, a missing recording fails.

#![allow(clippy::unwrap_used)] // a test file

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use serde_json::{json, Map, Value as Json};
use sts_oidfed::entity_statement::{self as es, Checks, Signer};
use sts_oidfed::federation_keys as keys;
use sts_oidfed::metadata_policy as policy;
use sts_oidfed::page_pointer::Listing;
use sts_oidfed::refused::Refused;
use sts_oidfed::trust_chain::{
    self as tc, Broken, Chain, Clock, Fetched, Given, Limits, LocalEntity,
    MarkContext, Resolver, Sources, Step, TrustAnchor, Walk,
};

fn recorded() -> Option<Json> {
    let Some(dir) = std::env::var_os("STS_CRYPTO_VECTORS") else {
        eprintln!(
            "STS_CRYPTO_VECTORS is unset: nothing was compared with Node"
        );
        return None;
    };
    let path = PathBuf::from(dir).join("oidfed-node.json");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    Some(serde_json::from_str(&text).unwrap())
}

/// Every number as a double, which is all JavaScript has.
fn plain(value: &Json) -> Json {
    match value {
        Json::Number(n) => json!(n.as_f64().unwrap()),
        Json::Array(list) => list.iter().map(plain).collect(),
        Json::Object(held) => Json::Object(
            held.iter().map(|(k, v)| (k.clone(), plain(v))).collect(),
        ),
        other => other.clone(),
    }
}

/// What differed, all of it, so that one run shows every case.
#[derive(Default)]
struct Differences {
    looked: usize,
    found: Vec<String>,
}

impl Differences {
    fn same(&mut self, what: &str, ours: &Json, node: &Json) {
        self.looked += 1;
        if plain(ours) != plain(node) {
            self.found
                .push(format!("{what}\n   ours {ours}\n   node {node}"));
        }
    }

    fn close(self, what: &str) {
        eprintln!("{what}: {} compared with Node", self.looked);
        assert!(self.looked > 0, "{what}: no case");
        let shown: Vec<&String> = self.found.iter().take(30).collect();
        assert!(
            self.found.is_empty(),
            "{what}: {} of {} differ\n{}",
            self.found.len(),
            self.looked,
            shown
                .iter()
                .map(|s| s.chars().take(1200).collect::<String>())
                .collect::<Vec<_>>()
                .join("\n")
        );
    }
}

fn list(value: &Json) -> &Vec<Json> {
    value.as_array().unwrap()
}

fn text(value: &Json) -> &str {
    value.as_str().unwrap()
}

fn texts(value: &Json) -> Vec<String> {
    list(value).iter().map(|s| text(s).to_string()).collect()
}

fn object(value: &Json) -> Map<String, Json> {
    value.as_object().cloned().unwrap_or_default()
}

fn refused(r: &Refused) -> Json {
    json!({"ok": false, "code": r.code.to_string(), "why": r.why})
}

#[test]
fn the_metadata_policy_is_nodes() {
    let Some(v) = recorded() else { return };
    let v = &v["policy"];
    let mut d = Differences::default();
    for one in list(&v["values"]) {
        d.same(
            &format!("{} {}", one["op"], one["value"]),
            &json!(policy::operator_value_problem(
                text(&one["op"]),
                &one["value"]
            )),
            &one["problem"],
        );
    }
    for one in list(&v["merges"]) {
        let ours =
            policy::merge_operator(text(&one["op"]), &one["a"], &one["b"]);
        let ok = one["out"]["ok"] == true;
        d.same(
            &format!("merge {} {} {}", one["op"], one["a"], one["b"]),
            &ours.clone().unwrap_or_else(Json::String),
            if ok {
                &one["out"]["value"]
            } else {
                &one["out"]["why"]
            },
        );
        assert_eq!(ours.is_ok(), ok);
    }
    for one in list(&v["drawn"]).iter().chain(list(&v["written"])) {
        let what = format!("{} {}", one["policies"], one["metadata"]);
        let critical = texts(&one["critical"]);
        for (asked, node) in
            list(&one["policies"]).iter().zip(list(&one["each"]))
        {
            let ours = match policy::validate(asked, &critical) {
                Ok(policy) => json!({"ok": true, "policy": policy}),
                Err(e) => refused(&e),
            };
            d.same(&format!("validate {asked}"), &ours, node);
        }
        let statements: Vec<&Json> = list(&one["statements"]).iter().collect();
        let merged = policy::resolve(&statements);
        let ours = match &merged {
            Ok(policy) => json!({"ok": true, "policy": policy}),
            Err(e) => refused(e),
        };
        d.same(&format!("resolve {what}"), &ours, &one["merged"]);
        if let Ok(merged) = merged {
            let ours = match policy::apply(&object(&one["metadata"]), &merged) {
                Ok(metadata) => json!({"ok": true, "metadata": metadata}),
                Err(e) => refused(&e),
            };
            d.same(&format!("apply {what}"), &ours, &one["applied"]);
        }
    }
    for one in list(&v["overlaid"]) {
        d.same(
            "overlay",
            &Json::Object(policy::overlay(
                &object(&one["metadata"]),
                &object(&one["superior"]),
            )),
            &one["out"],
        );
    }
    d.close("the metadata policy");
}

#[test]
fn the_shapes_are_nodes() {
    let Some(v) = recorded() else { return };
    let now = v["now"].as_f64().unwrap();
    let v = &v["shapes"];
    let mut d = Differences::default();
    for one in list(&v["names"]) {
        let name = text(&one["name"]);
        let entity = es::is_entity_id(name);
        let ours = json!({
            "name": name,
            "entity": entity,
            "endpoint": es::is_endpoint_url(Some(&one["name"])),
            "host": policy::host_of(name),
            "configuration": entity.then(|| es::configuration_url_of(name)),
        });
        d.same("name", &ours, one);
    }
    for one in list(&v["jwks"]) {
        d.same(
            &format!("jwks {one}"),
            &json!(es::jwks_problem(one.get("set"))),
            &one["problem"],
        );
    }
    type Judge = fn(&Json) -> String;
    let judges: [(&str, Judge); 3] = [
        ("constraints", policy::constraints_problem),
        ("metadata", es::metadata_problem),
        ("marks", es::trust_marks_problem),
    ];
    for (which, judge) in judges {
        for one in list(&v[which]) {
            d.same(
                &format!("{which} {one}"),
                &json!(judge(&one["value"])),
                &one["problem"],
            );
        }
    }
    for one in list(&v["times"]) {
        d.same(
            &format!("time {one}"),
            &json!(es::time_problem(
                &one["claims"],
                now,
                one["skew"].as_f64().unwrap(),
                one["optional"] == true,
            )),
            &one["problem"],
        );
    }
    for one in list(&v["hosts"]) {
        d.same(
            &format!("host {one}"),
            &json!(policy::host_matches(text(&one[0]), text(&one[1]))),
            &one[2],
        );
    }
    for one in list(&v["pathed"]) {
        let chain = list(&one["chain"]);
        let ours = match policy::check_constraints(chain) {
            Ok(()) => json!({"ok": true}),
            Err(e) => refused(&e),
        };
        d.same(&format!("constraints {}", one["chain"]), &ours, &one["out"]);
        let stripped =
            policy::strip_entity_types(object(&chain[0]["metadata"]), chain);
        d.same(
            &format!("types {}", one["chain"]),
            &Json::Object(stripped),
            &one["resolved"]["metadata"],
        );
    }
    d.close("the shapes");
}

#[test]
fn statements_are_read_as_node_reads_them() {
    let Some(v) = recorded() else { return };
    let now = v["now"].as_f64().unwrap();
    let v = &v["statements"];
    let mut d = Differences::default();
    let read = |got: Result<es::Read, Refused>| match got {
        Ok(r) => json!({"ok": true, "header": r.header, "claims": r.claims}),
        Err(e) => refused(&e),
    };
    let of_node = |one: &Json| {
        let mut out = object(one);
        out.retain(|k, _| {
            ["ok", "code", "why", "header", "claims"].contains(&k.as_str())
        });
        Json::Object(out)
    };
    for one in list(&v["read"]) {
        let jwt = text(&one["jwt"]);
        d.same(
            &format!("decode {jwt}"),
            &read(es::decode(jwt)),
            &of_node(&one["decoded"]),
        );
        d.same(
            &format!("verify {jwt} {}", one["jwks"]),
            &read(es::verify(jwt, one.get("jwks"), text(&one["typ"]))),
            &of_node(&one["verified"]),
        );
    }
    for one in list(&v["claims"]) {
        let options = &one["options"];
        let understood = options["understood"]
            .as_array()
            .map(|l| l.iter().map(text).collect::<Vec<_>>())
            .unwrap_or_default();
        let checks = Checks {
            now_s: now,
            skew_s: options["skewSec"].as_f64().unwrap(),
            understood: &understood,
            audience: options["audience"].as_str(),
        };
        let ours = match es::validate_claims(&one["claims"], &checks) {
            Ok(()) => json!({"ok": true}),
            Err(e) => refused(&e),
        };
        let mut node = object(&one["out"]);
        node.retain(|k, _| ["ok", "code", "why"].contains(&k.as_str()));
        d.same(
            &format!("claims {} {options}", one["claims"]),
            &ours,
            &Json::Object(node),
        );
    }
    d.close("the statements");
}

/// Ed25519 signs the same bytes the same way, so a statement made here is
/// the statement Node made.
#[tokio::test]
async fn a_statement_is_signed_byte_for_byte() {
    let Some(v) = recorded() else { return };
    let mut d = Differences::default();
    for one in list(&v["statements"]["signed"]) {
        let key =
            sts_crypto::keys::JwsKey::from_pem(text(&one["pem"])).unwrap();
        let signer = Signer {
            key: Arc::new(sts_crypto::signer::SoftwareKey::new(
                key,
                Arc::new(sts_crypto::signer::InPlace),
            )),
            alg: "EdDSA".to_string(),
            kid: text(&one["kid"]).to_string(),
        };
        let jwt = es::sign(&object(&one["claims"]), text(&one["typ"]), &signer)
            .await
            .unwrap();
        d.same("signed", &json!(jwt), &one["jwt"]);
    }
    d.close("the signatures");
}

/// The documents of a recording, and what was asked for.
struct Net {
    docs: Json,
    dialled: Mutex<Vec<String>>,
    limits: Limits,
    now: f64,
}

impl Sources for Net {
    fn fetch(&self, url: String, _accept: &'static str) -> Step<'_, Fetched> {
        Box::pin(async move {
            let doc = &self.docs[url.as_str()];
            self.dialled.lock().unwrap().push(url);
            if doc.is_null() {
                return Fetched {
                    ok: true,
                    status: 404,
                    body: String::new(),
                    content_type: "text/plain".to_string(),
                    why: String::new(),
                };
            }
            Fetched {
                ok: doc["ok"] == true,
                status: u16::try_from(doc["status"].as_u64().unwrap()).unwrap(),
                body: text(&doc["body"]).to_string(),
                content_type: doc["contentType"]
                    .as_str()
                    .unwrap_or("")
                    .to_string(),
                why: doc["why"].as_str().unwrap_or("").to_string(),
            }
        })
    }

    fn local<'a>(
        &'a self,
        _entity_id: &'a str,
    ) -> Step<'a, Option<Arc<dyn LocalEntity>>> {
        Box::pin(async { None })
    }

    fn work(
        &self,
        job: Box<dyn FnOnce() + Send>,
    ) -> Step<'_, Result<(), String>> {
        Box::pin(async move {
            job();
            Ok(())
        })
    }

    fn limits(&self) -> Limits {
        self.limits
    }

    fn now_s(&self) -> f64 {
        self.now
    }

    fn skew_s(&self) -> f64 {
        60.0
    }
}

fn anchors(value: &Json) -> Vec<TrustAnchor> {
    list(value)
        .iter()
        .map(|a| TrustAnchor {
            entity_id: text(&a["entityId"]).to_string(),
            jwks: a["jwks"].clone(),
        })
        .collect()
}

fn chained(out: &Result<Chain, Broken>) -> Json {
    match out {
        Ok(c) => json!({"ok": true, "jwts": c.jwts, "chain": c.claims,
            "subject": c.subject, "anchor": c.anchor, "exp": c.exp,
            "metadata": c.metadata, "policy": c.policy}),
        Err(e) => json!({"ok": false, "code": e.code.to_string(),
            "why": e.why, "error": e.error}),
    }
}

fn whole(value: &Json) -> usize {
    usize::try_from(value.as_u64().unwrap()).unwrap()
}

#[tokio::test]
async fn trust_chains_are_nodes() {
    let Some(v) = recorded() else { return };
    let now_s = v["now"].as_f64().unwrap();
    let clock = Clock {
        now_s,
        skew_s: 60.0,
    };
    let v = &v["chains"];
    let mut d = Differences::default();
    for one in list(&v["presented"]) {
        let ours = tc::validate(
            &texts(&one["jwts"]),
            &anchors(&one["anchors"]),
            clock,
            one["options"]["audience"].as_str(),
        );
        d.same(
            &format!("presented: {}", one["label"]),
            &chained(&ours),
            &one["out"],
        );
    }
    for one in list(&v["resolved"]) {
        let limits = &one["limits"];
        let net = Net {
            docs: one["docs"].clone(),
            dialled: Mutex::default(),
            limits: Limits {
                hints: whole(&limits["maxHints"]),
                depth: whole(&limits["maxDepth"]),
                fetches: whole(&limits["maxFetches"]),
            },
            now: now_s,
        };
        let given = Given {
            configuration: one["options"]["configuration"].as_str(),
            audience: one["options"]["audience"].as_str(),
        };
        let ours = Resolver { sources: &net }
            .resolve(
                text(&one["subject"]),
                &anchors(&one["anchors"]),
                given,
                &mut Walk::default(),
            )
            .await;
        let what = format!("resolved: {}", one["label"]);
        d.same(&what, &chained(&ours), &one["out"]);
        let dialled = net.dialled.lock().unwrap().clone();
        d.same(
            &format!("{what}, dialled"),
            &json!(dialled),
            &one["dialled"],
        );
    }
    d.close("the chains");
}

#[test]
fn trust_marks_are_judged_as_node_judges_them() {
    let Some(v) = recorded() else { return };
    let clock = Clock {
        now_s: v["now"].as_f64().unwrap(),
        skew_s: 60.0,
    };
    let mut d = Differences::default();
    for one in list(&v["marks"]) {
        let context = MarkContext {
            subject: text(&one["subject"]),
            anchor_claims: &one["anchor"],
            issuer_jwks: &one["jwks"],
            federation_trusted: one["trusted"] == true,
        };
        let ours =
            match tc::validate_trust_mark(text(&one["jwt"]), &context, clock) {
                Ok(_) => json!({"ok": true}),
                Err(e) => refused(&e),
            };
        let mut node = object(&one["out"]);
        node.retain(|k, _| ["ok", "code", "why"].contains(&k.as_str()));
        d.same(
            &format!("mark {}", one["label"]),
            &ours,
            &Json::Object(node),
        );
    }
    d.close("the Trust Marks");
}

const DAY_MS: f64 = 86_400_000.0;

/// The rows of Node's keys that a step made, by their `kid`, so that the
/// step can be taken again with the same keys.
fn made_by(step: &Json) -> Vec<Json> {
    list(&step["made"])
        .iter()
        .map(|kid| {
            list(&step["after"])
                .iter()
                .find(|row| row["kid"] == *kid)
                .unwrap()
                .clone()
        })
        .collect()
}

#[test]
fn the_key_table_takes_nodes_steps() {
    let Some(v) = recorded() else { return };
    let v = &v["keys"];
    let days = v["settings"]["oidfed.keyRotationDays"].as_f64().unwrap();
    let overlap = keys::overlap_ms(
        v["settings"]["oidfed.keyOverlapDays"].as_f64().unwrap(),
    );
    assert!((overlap - 7.0 * DAY_MS).abs() < 1.0);
    let mut d = Differences::default();
    for step in list(&v["steps"]) {
        let label = text(&step["label"]);
        let now = step["now"].as_f64().unwrap();
        let mut table = keys::Table::of(list(&step["before"]));
        let made = made_by(step);
        let mut out = Json::Null;
        match label.split(' ').next().unwrap() {
            "ensure" => table.add(made[0].clone()),
            "scheduled" => match table.due(days, overlap, now) {
                keys::Due::Nothing => out = json!({"due": false}),
                keys::Due::MintNext => {
                    out = json!({"minted": made[0]["kid"]});
                    table.add(made[0].clone());
                }
                keys::Due::Rotate => {
                    out = rotated(&mut table, false, overlap, now, &made);
                }
            },
            "rotate" => {
                out = rotated(&mut table, false, overlap, now, &made);
            }
            "emergency" => {
                out = rotated(&mut table, true, overlap, now, &made);
            }
            "revoke" => {
                let asked = list(&step["revoke"]);
                out = match table.revoke(text(&asked[0]), text(&asked[1]), now)
                {
                    Ok(reason) => json!({"ok": true, "kid": asked[0],
                        "reason": reason}),
                    Err(e) => json!({"ok": false, "code": e.code.to_string(),
                        "status": e.status, "why": e.why}),
                };
            }
            _ => {}
        }
        d.same(&format!("{label}: the answer"), &out, &step["out"]);
        if label != "strange rows" {
            d.same(
                &format!("{label}: the rows"),
                &json!(table.rows()),
                &step["after"],
            );
        }
        d.same(
            &format!("{label}: what is published"),
            &table.jwks(now),
            &step["jwks"],
        );
        d.same(
            &format!("{label}: what was"),
            &json!(table.historical()),
            &step["historical"],
        );
        d.same(
            &format!("{label}: what is shown"),
            &json!(table.view()),
            &step["view"],
        );
    }
    d.close("the key table");
}

fn rotated(
    table: &mut keys::Table,
    emergency: bool,
    overlap: f64,
    now: f64,
    made: &[Json],
) -> Json {
    assert_eq!(
        table.needs(emergency),
        made.len(),
        "as many keys as Node made"
    );
    let done = table.rotate(emergency, overlap, now, made).unwrap();
    json!({"ok": true, "from": done.from, "to": done.to, "next": done.next,
        "emergency": emergency})
}

/// A key Node made and kept is one this service signs with, whatever its
/// algorithm; and one made here is of the same kind.
#[tokio::test]
async fn a_key_node_made_signs_here() {
    let Some(v) = recorded() else { return };
    let mut looked = BTreeMap::new();
    for one in list(&v["keys"]["alone"]) {
        let alg = text(&one["alg"]);
        assert!(keys::is_offered(alg), "{alg} is offered");
        let row = json!({"alg": alg, "kid": one["publicJwk"]["kid"],
            "publicJwk": one["publicJwk"]});
        let ours = keys::make(alg).unwrap();
        for (jwk, private) in [
            (&one["publicJwk"], text(&one["privateText"])),
            (&ours.public_jwk, ours.private_text.as_str()),
        ] {
            let key = keys::opened(
                &json!({"alg": alg, "kid": jwk["kid"], "publicJwk": jwk}),
                private,
            )
            .unwrap_or_else(|e| panic!("{alg}: {e}"));
            let signer = Signer {
                key: Arc::new(sts_crypto::signer::SoftwareKey::new(
                    key,
                    Arc::new(sts_crypto::signer::InPlace),
                )),
                alg: alg.to_string(),
                kid: text(&jwk["kid"]).to_string(),
            };
            let claims = object(&json!({"iss": "https://a.test"}));
            let jwt = es::sign(&claims, "jwk-set+jwt", &signer).await.unwrap();
            es::verify(&jwt, Some(&json!({"keys": [jwk]})), "jwk-set+jwt")
                .unwrap_or_else(|e| panic!("{alg}: {}", e.why));
        }
        let members = |jwk: &Json| {
            let mut m: Vec<String> = object(jwk).keys().cloned().collect();
            m.sort();
            m
        };
        assert_eq!(members(&ours.public_jwk), members(&one["publicJwk"]));
        assert_eq!(row["alg"], alg);
        looked.insert(alg.to_string(), ());
    }
    eprintln!("keys Node made: {} algorithms", looked.len());
    assert!(looked.len() >= 14, "every algorithm Node offers");
}

#[test]
fn a_page_pointer_is_nodes() {
    let Some(v) = recorded() else { return };
    let v = &v["pages"];
    let secrets = texts(&v["secrets"]);
    let items = texts(&v["items"]);
    let listing = Listing {
        secrets: &secrets,
        realm: "default",
        endpoint: "x",
    };
    let mut d = Differences::default();
    for one in list(&v["pages"]) {
        let from = one["from"].as_str().unwrap_or("");
        let ours = listing
            .page(&items, |s| s.as_str(), from, whole(&one["limit"]))
            .unwrap();
        let ours = match ours {
            None => json!({"ok": false}),
            Some(page) => {
                let mut out = json!({"ok": true, "page": page.items});
                if let Some(next) = page.next {
                    out["next"] = json!(next);
                }
                out
            }
        };
        let short: String = from.chars().take(60).collect();
        d.same(&format!("page from {short}"), &ours, &one["out"]);
    }
    d.close("the pages");
}
