// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What the acts hold to whatever Node was recorded doing: a refusal leaves
//! the repository as it was, two administrators at once lose nothing, and a
//! document nested without end is refused.

#![allow(clippy::unwrap_used)] // a test file

mod support;

use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_core::mode::Mode;
use sts_core::realm::{RealmEnvironment, RealmRegistry};
use sts_core::realm_lifecycle::RealmLifecycle;
use sts_core::realm_store::StoreHandles;
use sts_core::settings::Settings;
use sts_pap::admin::PolicyAdmin;
use sts_pap::monitor::{Facts, Monitor};
use sts_pap::{alfa, templates};
use sts_pdp::store::{PolicyStore, WriteOptions};
use sts_xacml::xml::{parse_policy, write_policy};

use support::{World, REALM};

struct Bench {
    world: Arc<World>,
    store: Arc<PolicyStore>,
    admin: PolicyAdmin,
}

fn bench() -> Bench {
    let empty = json!({ "start": [], "isFull": false });
    let world = Arc::new(World::new(&empty, &json!({})));
    let store = Arc::new(PolicyStore::new(world.clone(), None, None));
    let admin = PolicyAdmin::new(store.clone(), world.clone(), world.clone());
    Bench {
        world,
        store,
        admin,
    }
}

fn document() -> String {
    write_policy(&templates::build("rbac", &json!({}), "").unwrap())
}

impl Bench {
    fn hold(&self, name: &str, options: WriteOptions) {
        self.store
            .write(REALM, name, &document(), &options)
            .unwrap()
            .unwrap();
    }

    fn act(&self, body: Json) -> sts_pap::admin::Done {
        self.admin.policy_action(REALM, &body).unwrap()
    }
}

#[test]
fn a_refused_root_leaves_the_repository_as_it_was() {
    let b = bench();
    b.hold(
        "main",
        WriteOptions {
            is_root: true,
            ..WriteOptions::default()
        },
    );
    for (name, options, code) in [
        (
            "of-role",
            WriteOptions {
                role: Some("editors".into()),
                ..WriteOptions::default()
            },
            codes::STS_XACML_0310,
        ),
        (
            "of-route",
            WriteOptions {
                pep_route: Some("pep/route".into()),
                ..WriteOptions::default()
            },
            codes::STS_XACML_0267,
        ),
        (
            "of-application",
            WriteOptions {
                application: Some("app".into()),
                ..WriteOptions::default()
            },
            codes::STS_FGA_0002,
        ),
    ] {
        b.hold(name, options);
        let before = b.world.rows();
        let refused = b
            .act(json!({ "action": "set-root", "name": name }))
            .unwrap_err();
        assert_eq!(refused.code, code);
        assert_eq!(b.world.rows(), before);
        let now = b.store.snapshot(REALM).unwrap();
        assert_eq!(now.root().unwrap().name, "main");
    }
    b.hold("other", WriteOptions::default());
    b.act(json!({ "action": "set-root", "name": "other" }))
        .unwrap();
    let now = b.store.snapshot(REALM).unwrap();
    assert_eq!(now.root().unwrap().name, "other");
    assert_eq!(now.rows.iter().filter(|row| row.is_root).count(), 1);
}

#[test]
fn edits_at_once_are_all_kept_and_one_policy_is_the_root() {
    let b = bench();
    b.hold("one", WriteOptions::default());
    let rules = || {
        let now = b.store.snapshot(REALM).unwrap();
        now.read("one").unwrap().document.matches("<Rule ").count()
    };
    let before = rules();
    std::thread::scope(|scope| {
        for i in 0..8 {
            let b = &b;
            scope.spawn(move || {
                for j in 0..5 {
                    let body = json!({ "policy": "one", "path": "",
                                       "action": "add-rule",
                                       "id": format!("urn:r:{i}:{j}"),
                                       "effect": "Permit" });
                    b.admin.editor_action(REALM, &body).unwrap().unwrap();
                }
                let made = json!({ "action": "create-from-template",
                                   "name": format!("made-{i}"),
                                   "template": "blank" });
                b.act(made).unwrap();
                let root = json!({ "action": "set-root",
                                   "name": format!("made-{i}") });
                b.act(root).unwrap();
            });
        }
    });
    assert_eq!(rules(), before + 40);
    let now = b.store.snapshot(REALM).unwrap();
    assert_eq!(now.rows.iter().filter(|row| row.is_root).count(), 1);
    assert!(now.root().is_some());
}

// On a stack of the size a worker thread has.
fn on_a_worker<T: Send>(f: impl FnOnce() -> T + Send) -> T {
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .stack_size(2 * 1024 * 1024)
            .spawn_scoped(scope, f)
            .unwrap()
            .join()
            .unwrap()
    })
}

#[test]
fn a_document_nested_without_end_is_refused() {
    let deep = 200_000;
    let not = "urn:oasis:names:tc:xacml:1.0:function:not";
    let nested = |deep: usize| {
        document().replace(
            "</Policy>",
            &format!(
                "<Rule RuleId=\"d\" Effect=\"Permit\"><Condition>{}\
                 <AttributeValue DataType=\"{}\">true</AttributeValue>{}\
                 </Condition></Rule></Policy>",
                format!("<Apply FunctionId=\"{not}\">").repeat(deep),
                sts_xacml::model::types::BOOLEAN,
                "</Apply>".repeat(deep)
            ),
        )
    };
    assert!(on_a_worker(|| parse_policy(&nested(deep)).is_err()));
    // The deepest that is read is also decided from, written and drawn.
    let most = sts_xacml::xml::MAX_ELEMENT_DEPTH - 4;
    assert!(parse_policy(&nested(most + 1)).is_err());
    on_a_worker(|| {
        let policy = parse_policy(&nested(most)).unwrap();
        let request = sts_xacml::builder::AuthorizationRequest::default();
        sts_xacml::pdp::Pdp::new().evaluate(
            &policy,
            &request.build(),
            &Default::default(),
        );
        assert_eq!(parse_policy(&write_policy(&policy)).unwrap(), policy);
        assert!(!alfa::write(&policy).is_empty());
        assert!(sts_pap::views::rows_of(&sts_pap::tree::to_json(&policy))
            .is_array());
    });
    let sets = format!(
        "{}{}",
        "policyset s { apply denyOverrides ".repeat(deep),
        "}".repeat(deep)
    );
    assert!(on_a_worker(|| alfa::parse(&sets).is_err()));
    let parens = format!(
        "policy p {{ apply denyOverrides rule {{ permit condition {}true{} \
         }} }}",
        "(".repeat(deep),
        ")".repeat(deep)
    );
    assert!(on_a_worker(|| alfa::parse(&parens).is_err()));
}

struct Env;

impl RealmEnvironment for Env {
    fn enabled(&self) -> bool {
        true
    }
    fn path_segment(&self) -> String {
        "realm".to_string()
    }
    fn global_domain(&self) -> String {
        "example.com".to_string()
    }
    fn reserved(&self) -> Vec<String> {
        Vec::new()
    }
    fn est_labels(&self) -> Vec<String> {
        Vec::new()
    }
}

fn monitor(others: Vec<Json>) -> Monitor {
    let settings = Arc::new(Settings::new(Json::Null, Default::default()));
    let lifecycle = RealmLifecycle::new(
        Arc::new(RealmRegistry::new(Arc::new(Env))),
        settings.clone(),
        Arc::new(Mode::new(settings)),
    );
    let others = move |_: &str, id: &str| match id {
        "access" => others.clone(),
        _ => Vec::new(),
    };
    Monitor::declare(&lifecycle, &StoreHandles::new(), Arc::new(others))
}

fn no_facts(remote: &[Json]) -> Facts<'_> {
    Facts {
        policies: json!({}),
        remote,
        enabled: true,
        remote_peps_enabled: true,
        realm: json!({}),
    }
}

#[test]
fn counts_made_at_once_and_at_other_nodes_are_all_counted() {
    let elsewhere = json!({ "decisions": 5, "allowed": 5, "permit": 5,
                            "lastAt": "2999-01-01T00:00:00.000Z",
                            "lastDecision": "Permit", "lastAllowed": true });
    let monitor = monitor(vec![elsewhere, Json::Null]);
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                for _ in 0..100 {
                    monitor.record(REALM, "access", "Deny", false);
                }
            });
        }
    });
    let of = monitor.snapshot(REALM, &no_facts(&[]));
    let rows = of["rows"].as_array().unwrap();
    let access = rows.iter().find(|row| row["id"] == "access").unwrap();
    assert_eq!(access["decisions"], 805);
    assert_eq!(access["refused"], 800);
    assert_eq!(access["lastDecision"], "Permit");
}

#[test]
fn every_total_adds_up() {
    let monitor = monitor(Vec::new());
    for (asker, decision, allowed) in [
        ("access", "Permit", true),
        ("access", "Deny", false),
        ("issuance", "Indeterminate", false),
        ("pdp", "Permit", true),
        ("nobody", "Permit", true),
    ] {
        monitor.record(REALM, asker, decision, allowed);
    }
    let remote = [json!({ "name": "pep-1", "decisions": 5, "allowed": 3,
                          "refused": 2, "enabled": true })];
    let of = monitor.snapshot(REALM, &no_facts(&remote));
    assert_eq!(
        of["decisions"]["here"],
        json!({ "decisions": 4, "allowed": 1, "refused": 2, "unenforced": 1,
                "undischargeable": 0 })
    );
    assert_eq!(of["decisions"]["combined"]["decisions"], 9);
    let pdp = of["rows"].as_array().unwrap();
    let pdp = pdp.iter().find(|row| row["id"] == "pdp").unwrap();
    assert_eq!(pdp["decisions"], 1);
    assert_eq!(pdp["allowed"], Json::Null);
    assert_eq!(of["peps"]["remote"], 1);
}
