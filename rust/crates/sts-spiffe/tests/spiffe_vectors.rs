// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! SPIFFE held to Node: `spiffe-node.json`, written by
//! `tests/tools/spiffe-vectors.js` in the image that compiles the service.
//! The directory is `STS_CRYPTO_VECTORS`, never committed; with it unset
//! each test says so and passes.

#![allow(clippy::unwrap_used)] // a test file

mod common;

use common::{rows, s, strings, vectors, Tally};
use serde_json::{json, Value as Json};
use sts_spiffe::agent_path::AgentPathTemplate;
use sts_spiffe::id::{self, ProtoId, SpiffeId};
use sts_spiffe::model;

fn attempted(got: Result<SpiffeId, String>) -> Json {
    match got {
        Ok(id) => json!({ "value": id.id }),
        Err(why) => json!({ "error": why }),
    }
}

#[test]
fn ids_read_as_nodes() {
    let Some(v) = vectors() else { return };
    let v = &v["ids"];
    let mut t = Tally::new("ids");
    for one in rows(&v["parsed"]) {
        let text = s(&one["id"]);
        let parsed = SpiffeId::parse(text);
        let said = match &parsed {
            Ok(p) => json!({ "ok": true, "id": p.id,
                "trustDomain": p.trust_domain, "path": p.path,
                "segments": p.segments }),
            Err(why) => json!({ "ok": false, "reason": why }),
        };
        t.same(text, &said, &one["parsed"]);
        let is = |f: fn(&SpiffeId) -> bool| parsed.as_ref().is_ok_and(f);
        t.same(text, &json!(is(SpiffeId::is_reserved)), &one["reserved"]);
        t.same(text, &json!(is(SpiffeId::is_agent)), &one["agent"]);
        t.same(text, &json!(is(SpiffeId::is_server)), &one["server"]);
        t.same(
            text,
            &json!(parsed
                .as_ref()
                .is_ok_and(|p| p.is_member_of(" EXAMPLE.org "))),
            &one["member"],
        );
        let proto = parsed
            .ok()
            .map(|p| p.to_proto())
            .map(|p| json!({ "trust_domain": p.trust_domain, "path": p.path }));
        t.same(text, &json!(proto), &one["proto"]);
    }
    for one in rows(&v["pairs"]) {
        let (d, p) = (s(&one["domain"]), s(&one["path"]));
        let name = format!("{d} + {p}");
        t.same(&name, &attempted(SpiffeId::make(d, p)), &one["made"]);
        let attestor = p.replace('/', "");
        t.same(
            &name,
            &attempted(SpiffeId::agent(d, &attestor, p)),
            &one["agent"],
        );
        let proto = SpiffeId::from_proto(&ProtoId {
            trust_domain: d.to_string(),
            path: p.to_string(),
        });
        t.same(
            &name,
            &json!(proto.map(|p| p.id).unwrap_or_default()),
            &one["proto"],
        );
    }
    for one in rows(&v["domains"]) {
        let d = s(&one["domain"]);
        t.same(d, &json!(id::trust_domain_id(d)), &one["id"]);
        t.same(d, &attempted(SpiffeId::server(d)), &one["server"]);
    }
    t.finish(300);
}

#[test]
fn the_model_reads_as_nodes() {
    let Some(v) = vectors() else { return };
    let v = &v["model"];
    let mut t = Tally::new("model");
    for one in rows(&v["refusals"]) {
        let got = model::refusal(
            s(&one["message"]),
            s(&one["field"]),
            s(&one["when"]),
            one["method"].as_str(),
            "a {reason} & more",
        );
        let said = match got {
            Err(why) => json!({ "error": why }),
            Ok(r) => {
                let mut o = json!({ "status": r.status,
                    "statusName": r.status_name, "code": r.code.as_str(),
                    "message": r.message });
                if let Some(info) = r.error_info {
                    o["errorInfo"] = info.clone();
                }
                o
            }
        };
        t.same("refusal", &said, &one["answer"]);
    }
    for one in rows(&v["statuses"]) {
        let (surface, name) = (s(&one["surface"]), s(&one["name"]));
        let undeclared: Vec<u32> = (0..18)
            .filter(|c| model::hold_status(surface, name, *c))
            .collect();
        t.same(name, &json!(undeclared), &one["undeclared"]);
    }
    for one in rows(&v["replies"]) {
        let (surface, name) = (s(&one["surface"]), s(&one["name"]));
        let got = model::hold_reply(surface, name, &one["reply"]);
        t.same(name, &json!(got), &one["problems"]);
    }
    for (i, one) in rows(&v["documents"]).iter().enumerate() {
        let id = s(&one["id"]);
        let at = if i % 15 < 5 { id } else { "at" };
        let got = model::members(id, &one["doc"], at);
        t.same(id, &json!(got.unwrap()), &one["problems"]);
    }
    t.same(
        "unimplemented",
        &json!(model::not_implemented()),
        &v["unimplemented"],
    );
    for one in rows(&v["registries"]) {
        let got = model::registry(s(&one["id"])).unwrap();
        assert_eq!(got, strings(&one["values"]));
    }
    assert!(model::registry("no-such").is_err());
    assert!(model::members("no-such", &json!({}), "x").is_err());
    assert_eq!(model::gaps().len(), 100);
    t.finish(300);
}

#[test]
fn templates_render_as_nodes() {
    let Some(v) = vectors() else { return };
    let v = &v["templates"];
    let mut t = Tally::new("templates");
    for one in rows(&v["cases"]) {
        let text = s(&one["text"]);
        let said = match AgentPathTemplate::parse(text) {
            Err(why) => json!({ "text": text, "refused": why }),
            Ok(parsed) => match parsed.execute(&v["data"]) {
                Ok(out) => json!({ "text": text, "rendered": out }),
                Err(why) => json!({ "text": text, "failed": why }),
            },
        };
        // A string literal JSON refuses is refused in the parser's own
        // words, which are each runtime's.
        if text.contains("\\q") {
            assert!(said["refused"].is_string());
            assert!(one["refused"].is_string());
            continue;
        }
        t.same(text, &said, one);
    }
    t.finish(80);
}
