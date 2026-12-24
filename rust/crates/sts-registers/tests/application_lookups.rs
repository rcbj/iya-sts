// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! An application found by a value of its entry, without reading the others
//! (`applications/read.rs`): what the index answers is what a walk of the
//! whole register would, after any change, and costs the same however many
//! applications there are.

#![allow(clippy::unwrap_used)] // tests

use std::collections::HashMap;
use std::sync::Arc;

use serde_json::{json, Value};
use sts_core::mode::Mode;
use sts_core::settings::Settings;
use sts_directory::shared::SharedDirectory;
use sts_directory::Directory;
use sts_registers::applications::env::{CoreEnv, NoEffects};
use sts_registers::applications::ApplicationRegistry;
use sts_registers::ownership::dn_key;

fn register() -> (Arc<SharedDirectory>, ApplicationRegistry) {
    let settings = Arc::new(Settings::new(
        Value::Null,
        HashMap::from([("STS_MODE".into(), "development".into())]),
    ));
    let tree: Arc<SharedDirectory> =
        Arc::new(Directory::new("dc=example,dc=com").into());
    let apps = ApplicationRegistry::new(
        Some(tree.clone()),
        Arc::new(CoreEnv {
            settings: settings.clone(),
            mode: Mode::shared(settings),
        }),
        Arc::new(NoEffects),
    );
    (tree, apps)
}

fn values(row: &Value, attribute: &str) -> Vec<String> {
    match &row["fields"][attribute] {
        Value::Array(all) => {
            all.iter().map(|v| v.as_str().unwrap().into()).collect()
        }
        Value::String(one) => vec![one.clone()],
        _ => Vec::new(),
    }
}

/// The identifiers a walk finds, in the listing's order.
fn walked(all: &[Value], is: &dyn Fn(&Value) -> bool) -> Vec<Value> {
    let rows = all.iter().filter(|row| is(row));
    rows.map(|row| row["identifier"].clone()).collect()
}

fn names(rows: &[Value]) -> Vec<Value> {
    rows.iter().map(|row| row["identifier"].clone()).collect()
}

fn base_of(row: &Value) -> String {
    let held = values(row, "oauthPermissionBaseUri");
    let base = held.first().map_or("", |b| b.trim());
    if base.is_empty() || base.ends_with(['/', '#', ':']) {
        base.to_string()
    } else {
        format!("{base}/")
    }
}

/// Every lookup against the walk that would answer it.
fn compare(apps: &ApplicationRegistry, at: usize) {
    let all = apps.list();
    let one = |found: Option<Value>| found.map(|r| r["identifier"].clone());
    for n in 0..4 {
        let value = format!("https://v{n}.example");
        let with = |attribute: &'static str| {
            let value = value.clone();
            walked(&all, &move |row| values(row, attribute).contains(&value))
        };
        let clients = with("oauthClientId");
        assert_eq!(names(&apps.every_for_client_id(&value)), clients, "{at}");
        let first = clients.first().cloned();
        assert_eq!(one(apps.for_client_id(&value)), first, "{at}");
        let first = with("oauthAudience").first().cloned();
        assert_eq!(one(apps.for_audience(&value)), first, "{at}");
        let first = with("krb5ServicePrincipalName").first().cloned();
        assert_eq!(one(apps.for_service_principal(&value)), first, "{at}");
        let applies: Vec<Value> = with("wstrustAppliesTo")
            .into_iter()
            .chain(with("samlEntityId"))
            .filter(|id| *id != json!(value))
            .collect();
        let first = applies.first().cloned();
        assert_eq!(one(apps.for_applies_to(&value)), first, "{at}");

        let base = format!("{value}/");
        let bases = walked(&all, &|row| base_of(row) == base);
        let found = one(apps.for_permission_base(&value));
        assert_eq!(found, bases.first().cloned(), "{at}");
        for word in ["read", "a/b"] {
            let defines = walked(&all, &|row| {
                base_of(row) == base
                    && values(row, "oauthPermission")
                        .iter()
                        .any(|p| p.split('|').next() == Some(word))
            });
            let found = one(apps.for_permission(&format!("{base}{word}")));
            assert_eq!(found, defines.first().cloned(), "{at} {word}");
        }

        let owner = format!("uid=p{n}, ou=people,dc=example,dc=com");
        let key = dn_key(&owner);
        let owned = walked(&all, &|row| {
            values(row, "appOwner").iter().any(|dn| dn_key(dn) == key)
        });
        let answer = apps.owned_by_any(std::slice::from_ref(&key));
        assert_eq!(answer, !owned.is_empty(), "{at}");
    }
    for row in &all {
        let dn = row["dn"].as_str().unwrap();
        assert_eq!(one(apps.at_dn(dn)), Some(row["identifier"].clone()));
    }
}

/// A small generator with a fixed start, so a failure can be run again.
struct Rolls(u64);

impl Rolls {
    fn below(&mut self, n: u64) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) % n
    }
}

#[test]
fn the_index_answers_what_a_walk_would_after_any_change() {
    let (tree, apps) = register();
    let mut rolls = Rolls(444);
    let attributes = [
        "oauthClientId",
        "oauthAudience",
        "wstrustAppliesTo",
        "samlEntityId",
        "krb5ServicePrincipalName",
        "oauthPermissionBaseUri",
        "oauthPermission",
        "appOwner",
    ];
    let mut found = 0;
    for at in 0..200 {
        let id = format!("app-{}", rolls.below(12));
        let dn = {
            let tree = tree.lock().unwrap();
            format!("cn={id},ou=applications,{}", tree.realms()[0].base)
        };
        let mut tree_now = tree.lock().unwrap();
        if rolls.below(5) == 0 {
            tree_now.remove_entry(0, &dn, "a test");
        } else {
            let mut held = vec![
                ("objectClass".to_string(), vec!["stsApplication".into()]),
                ("cn".to_string(), vec![id.clone()]),
                ("appIdentifier".to_string(), vec![id.clone()]),
            ];
            for attribute in attributes {
                let n = rolls.below(4);
                let value = match attribute {
                    "oauthPermission" => {
                        ["read|Read|", "a/b|Both|"][(n % 2) as usize].into()
                    }
                    "appOwner" => {
                        format!("UID=p{n},OU=people, dc=example,dc=com")
                    }
                    "oauthPermissionBaseUri" if n == 1 => {
                        " https://v1.example ".into()
                    }
                    "oauthPermissionBaseUri" if n == 2 => {
                        "https://v2.example/".into()
                    }
                    _ => format!("https://v{n}.example"),
                };
                if rolls.below(3) > 0 {
                    held.push((attribute.to_string(), vec![value]));
                }
            }
            tree_now.put_entry(0, &dn, &held, None, None).unwrap();
        }
        drop(tree_now);
        compare(&apps, at);
        found += apps.every_for_client_id("https://v1.example").len();
    }
    assert!(found > 50, "the lookups found {found}");
}

#[test]
fn a_lookup_costs_the_same_among_ten_and_five_hundred() {
    let cost = |many: usize| {
        let (tree, apps) = register();
        for n in 0..many {
            let made = apps.create_application(&json!({
                "identifier": format!("app-{n}"),
                "fields": {
                    "oauthClientId": format!("client-{n}"),
                    "oauthAudience": format!("https://a{n}.example"),
                    "oauthPermissionBaseUri": format!("https://p{n}.example/"),
                    "oauthPermission": ["read|Read|"],
                },
            }));
            assert_eq!(made.answer["ok"], json!(true), "{}", made.answer);
        }
        let before = tree.records_built();
        assert!(apps.for_client_id("client-3").is_some());
        assert!(apps.for_client_id("no-such-client").is_none());
        assert!(apps.for_audience("https://a3.example").is_some());
        assert!(apps.for_permission("https://p3.example/read").is_some());
        assert!(apps.for_permission_base("https://p3.example").is_some());
        assert!(!apps.owned_by_any(&["uid=nobody,dc=example".to_string()]));
        assert!(!apps.holds_permission("client-3", "https://p4.example/read"));
        tree.records_built() - before
    };
    let few = cost(10);
    assert!((1..=10).contains(&few), "{few}");
    assert_eq!(cost(500), few);
}
