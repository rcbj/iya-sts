// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! XACML's administration against Node: `xacml-admin-node.json`, which
//! `tests/tools/xacml-admin-vectors.js` writes and describes.
//!
//! What is not compared is the XML parser's own words about a document that
//! is no XML, and an edit Node's writer throws on: that is refused here, and
//! what was stored stays as it was.
//!
//! The directory is `STS_CRYPTO_VECTORS`, never committed. With it unset
//! this test says so and passes; with the file missing from it, it fails.

#![allow(clippy::unwrap_used)] // a test file

mod support;

use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_pap::admin::{PolicyAdmin, EDITOR_ACTIONS, POLICY_ACTIONS};
use sts_pap::views::PolicyViews;
use sts_pap::{alfa, editor, templates, tree};
use sts_pdp::engine::Engine;
use sts_pdp::store::PolicyStore;
use sts_xacml::xml::{parse_policy, write_policy};

use support::{list, s, vectors, Differences, World, REALM};

#[test]
fn the_actions_the_menus_and_the_catalogue_are_nodes() {
    let Some(node) = vectors() else { return };
    let mut d = Differences::default();
    let actions = &node["actions"];
    d.check("policy", &json!(POLICY_ACTIONS), &actions["policy"]);
    d.check("editor", &json!(EDITOR_ACTIONS[..]), &actions["editor"]);
    d.check("catalogue", &templates::catalogue(), &node["catalogue"]);
    d.check("menus", &sts_pap::views::menus(), &node["menus"]);
    d.done(4);
}

#[test]
fn every_template_makes_nodes_document() {
    let Some(node) = vectors() else { return };
    let mut d = Differences::default();
    for (i, case) in list(&node["templates"]).iter().enumerate() {
        let (template, name) = (s(&case["template"]), s(&case["name"]));
        let made = templates::build(&template, &case["answers"], &name);
        let (document, why) = match made {
            Ok(policy) => (json!(write_policy(&policy)), Json::Null),
            Err(why) => (Json::Null, json!(why)),
        };
        let what = format!("{i} {template} {}", case["answers"]);
        d.check(&what, &document, &case["document"]);
        d.check(&what, &why, &case["why"]);
    }
    d.done(1_200);
}

#[test]
fn every_document_is_drawn_as_node_draws_it() {
    let Some(node) = vectors() else { return };
    let mut d = Differences::default();
    for case in list(&node["documents"]) {
        let name = s(&case["name"]);
        let parsed = parse_policy(&s(&case["document"]));
        d.check(&name, &json!(parsed.is_ok()), &case["loads"]);
        let Ok(parsed) = parsed else { continue };
        d.check(&name, &json!(write_policy(&parsed)), &case["written"]);
        d.check(&name, &json!(alfa::write(&parsed)), &case["alfa"]);
        let whole = tree::to_json(&parsed);
        let back = tree::from_json(&whole).map(|p| write_policy(&p));
        d.check(&name, &json!(back.unwrap()), &case["written"]);
        d.check(&name, &sts_pap::views::rows_of(&whole), &case["tree"]);
        let gaps = json!(editor::xpath_version_gaps(&whole));
        d.check(&name, &gaps, &case["gaps"]);
    }
    d.done(2_000);
}

#[test]
fn alfa_is_read_as_node_reads_it() {
    let Some(node) = vectors() else { return };
    let mut d = Differences::default();
    for case in list(&node["alfa"]) {
        let text = s(&case["alfa"]);
        let read = alfa::parse(&text);
        // What Node throws without meaning to is a refusal here too, in
        // other words.
        if case["why"].is_string() && case["kind"] != "refused" {
            d.check(&text, &json!(read.is_err()), &json!(true));
            continue;
        }
        let (document, why) = match read {
            Ok(policy) => (json!(write_policy(&policy)), Json::Null),
            Err(why) => (Json::Null, json!(why)),
        };
        d.check(&text, &document, &case["document"]);
        d.check(&text, &why, &case["why"]);
    }
    d.done(1_500);
}

#[test]
fn every_edit_leaves_nodes_document() {
    let Some(node) = vectors() else { return };
    let mut d = Differences::default();
    let documents = list(&node["documents"]);
    let mut unwritable = 0;
    for case in list(&node["edits"]) {
        let at = case["document"].as_u64().unwrap() as usize;
        let parsed = parse_policy(&s(&documents[at]["document"])).unwrap();
        let mut policy = tree::to_json(&parsed);
        let (path, action) = (s(&case["path"]), s(&case["action"]));
        let done =
            editor::apply_edit(&mut policy, &path, &action, &case["body"]);
        let what = format!("{at} {path} {action} {}", case["body"]);
        let after = done.clone().ok().map(|_| {
            let written = tree::from_json(&policy).map(|p| write_policy(&p));
            written.ok().filter(|w| parse_policy(w).is_ok())
        });
        if case["threw"].is_string() {
            // Nothing is saved, whichever way it is said.
            unwritable += 1;
            d.check(&what, &json!(after.flatten()), &Json::Null);
            continue;
        }
        d.check(&what, &json!(done.is_ok()), &case["ok"]);
        let said = done.unwrap_or_else(|why| why);
        d.check(&what, &json!(said), &case["said"]);
        d.check(&what, &json!(after.flatten()), &case["after"]);
    }
    println!("{unwritable} edits Node's writer throws on");
    d.done(10_000);
}

#[test]
fn acts_and_views_over_a_repository_are_nodes() {
    let Some(node) = vectors() else { return };
    let mut d = Differences::default();
    let held = &node["repository"];
    for (w, case) in list(&held["worlds"]).iter().enumerate() {
        let world = Arc::new(World::new(case, &held["states"]));
        let store = Arc::new(PolicyStore::new(world.clone(), None, None));
        let admin =
            PolicyAdmin::new(store.clone(), world.clone(), world.clone());
        for (i, step) in list(&case["steps"]).iter().enumerate() {
            let body = &step["body"];
            let what = format!("world {w} step {i} {body}");
            let action = s(&body["action"]);
            let done = if EDITOR_ACTIONS.contains(&action.as_str()) {
                admin.editor_action(REALM, body)
            } else {
                admin.policy_action(REALM, body)
            };
            let done = done.unwrap();
            d.check(&what, &world.rows(), &step["rows"]);
            d.check(&what, &world.take_audits(), &step["audits"]);
            let answer = &step["answer"];
            if answer["threw"].is_string() {
                d.check(&what, &json!(done.is_err()), &json!(true));
                continue;
            }
            d.check(&what, &json!(done.is_ok()), &answer["ok"]);
            match done {
                Ok(said) => d.check(&what, &json!(said), &answer["what"]),
                Err(refused) => {
                    d.check(&what, &json!(refused.why), &answer["why"]);
                    let code = json!(refused.code.as_str());
                    d.check(&what, &code, &step["code"]);
                }
            }
        }
        let engine = Arc::new(Engine::new(
            store,
            world.clone(),
            world.clone(),
            world.clone(),
        ));
        let views = PolicyViews::new(engine, world.clone());
        for one in list(&case["policies"]) {
            let what = format!("world {w} policies {}", one["query"]);
            let mut ours = views.policies(REALM, 0, &one["query"]).unwrap();
            ours.as_object_mut().unwrap().remove("templates");
            d.check(&what, &ours, &one["answer"]);
        }
        for one in list(&case["editors"]) {
            let what = format!("world {w} editor {}", one["name"]);
            let mut ours = views.editor(REALM, &s(&one["name"])).unwrap();
            ours.as_object_mut().unwrap().remove("menus");
            d.check(&what, &ours, &one["answer"]);
        }
        for one in list(&case["decisions"]) {
            let what = format!("world {w} decide {}", one["query"]);
            let ours = views.decide(REALM, &one["query"]).unwrap();
            d.check(&what, &ours, &one["answer"]);
        }
    }
    d.done(4_000);
}
