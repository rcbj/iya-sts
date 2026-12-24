// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Rows found under a value besides their key ([`RealmMap::filed`], Node's
//! `indexBy`): after any writes at all it answers what a walk of the rows
//! would, a unit's own writes laid over it and nobody else's, and it copies
//! the rows it answers and no other.

#![allow(clippy::unwrap_used)] // a test file

use std::cell::Cell;
use std::collections::HashMap;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::json;
use sts_core::mode::Mode;
use sts_core::realm::{RealmRegistry, SettingsEnvironment};
use sts_core::realm_lifecycle::RealmLifecycle;
use sts_core::realm_store::{RealmMap, StoreHandles, StoreSpec};
use sts_core::settings::Settings;
use sts_core::unit::{Ended, Units};

thread_local! {
    /// A test's own: each runs on its own thread.
    static COPIED: Cell<usize> = const { Cell::new(0) };
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct Held {
    tags: Vec<String>,
}

impl Clone for Held {
    fn clone(&self) -> Held {
        COPIED.set(COPIED.get() + 1);
        Held {
            tags: self.tags.clone(),
        }
    }
}

fn held(tags: &[&str]) -> Held {
    Held {
        tags: tags.iter().map(|t| (*t).to_string()).collect(),
    }
}

fn world() -> (Arc<Units>, RealmMap<Held>, Arc<StoreHandles>) {
    let config = json!({ "persistence": { "atomicUnits": true } });
    let settings = Arc::new(Settings::new(config, HashMap::new()));
    let registry = Arc::new(RealmRegistry::new(Arc::new(
        SettingsEnvironment::new(settings.clone(), Vec::new()),
    )));
    let life = RealmLifecycle::new(
        registry,
        settings.clone(),
        Arc::new(Mode::new(settings.clone())),
    );
    let handles = StoreHandles::new();
    let map = RealmMap::filed(
        &life,
        &handles,
        StoreSpec::persisted("a.filed"),
        Arc::new(|row: &Held| row.tags.clone()),
    );
    (Units::new(settings), map, handles)
}

const TAGS: [&str; 5] = ["a", "b", "c", "d", "e"];

/// What a walk of every row finds, against what the index answers.
fn agrees(map: &RealmMap<Held>) {
    for tag in TAGS {
        let mut walked = map.entries();
        walked.retain(|(_, row)| row.tags.iter().any(|t| t == tag));
        let mut found = map.under(tag);
        walked.sort_by(|a, b| a.0.cmp(&b.0));
        found.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(found, walked, "{tag}");
    }
}

/// Some writes, decided by a seed.
fn writes(map: &RealmMap<Held>, mut seed: u32, many: usize) {
    let mut next = |below: u32| {
        seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        (seed >> 16) % below
    };
    for _ in 0..many {
        let key = format!("k{}", next(23));
        let tag = |n: u32| TAGS[n as usize].to_string();
        let (one, two) = (tag(next(5)), tag(next(5)));
        match next(5) {
            0 => {
                map.delete(&key);
            }
            1 | 2 => {
                map.update(&key, |row| row.tags = vec![one]);
            }
            _ => map.set(&key, held(&[&one, &two])),
        }
    }
}

#[tokio::test]
async fn it_answers_what_a_walk_would() {
    let (units, map, _) = world();
    for round in 0..40 {
        writes(&map, round, 30);
        agrees(&map);
        // The same in a unit, kept or not.
        let keep = round % 2 == 0;
        let inner = map.clone();
        let work = async move {
            writes(&inner, round + 1000, 12);
            agrees(&inner);
        };
        let ended = units.run("a round", work, move |()| keep).await;
        assert_eq!(matches!(ended, Ended::Committed(())), keep);
        agrees(&map);
    }
    map.clear();
    assert!(TAGS.iter().all(|tag| map.under(tag).is_empty()));
}

#[tokio::test]
async fn a_units_writes_are_found_by_itself_alone() {
    let (units, map, _) = world();
    map.set("shared", held(&["a"]));
    let inner = map.clone();
    let outside = map.clone();
    let work = async move {
        inner.set("mine", held(&["a"]));
        inner.update("shared", |row| row.tags = vec!["b".into()]);
        let keys = |found: Vec<(String, Held)>| -> Vec<String> {
            found.into_iter().map(|(key, _)| key).collect()
        };
        assert_eq!(keys(inner.under("a")), ["mine"]);
        assert_eq!(keys(inner.under("b")), ["shared"]);
        // Somebody with no unit.
        let seen = tokio::spawn(async move { outside.under("a") }).await;
        assert_eq!(keys(seen.unwrap()), ["shared"]);
    };
    units.run("mine alone", work, |()| false).await;
    assert_eq!(map.under("a").len(), 1);
    assert!(map.under("b").is_empty());
}

#[test]
fn a_row_another_node_sent_is_filed_too() {
    let (_, map, handles) = world();
    let access = handles.handle_for("a.filed").unwrap().access.clone();
    access.restore("default", "sent", json!({ "tags": ["a"] }));
    assert_eq!(map.under("a").len(), 1);
    access.restore("default", "sent", json!({ "tags": ["b"] }));
    assert!(map.under("a").is_empty());
    assert_eq!(map.under("b").len(), 1);
    access.remove("default", "sent");
    assert!(map.under("b").is_empty());
}

#[test]
fn the_rows_of_nobody_else_are_copied() {
    let (_, map, _) = world();
    let mut asked = Vec::new();
    for size in [10, 1000] {
        for n in 0..size {
            map.set(&format!("k{n}"), held(&["many"]));
        }
        map.set("one", held(&["a"]));
        let before = COPIED.get();
        assert_eq!(map.under("a").len(), 1);
        asked.push(COPIED.get() - before);
    }
    assert_eq!(asked[0], asked[1]);
}
