// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The delegation register's writer: every mechanism Node has, one row for
//! each act that stands, and tallies that say what became of the rows.

#![allow(clippy::unwrap_used)] // tests

use std::collections::HashMap;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;

use regex::Regex;
use serde_json::{json, Value as Json};
use sts_core::mode::Mode;
use sts_core::realm::{self, RealmRegistry, SettingsEnvironment};
use sts_core::realm_lifecycle::RealmLifecycle;
use sts_core::realm_store::StoreHandles;
use sts_core::settings::Settings;
use sts_core::unit::{Ended, Units};
use sts_oauth::delegation_acts::{table, Act, DelegationActs, Tally};

/// The value of a JavaScript literal's member: adjacent strings joined.
fn member(row: &str, name: &str) -> String {
    let at = Regex::new(&format!(r"\b{name}: *")).unwrap();
    let rest = &row[at.find(row).unwrap().end()..];
    let piece = Regex::new(r"^\s*(?:\+\s*)?'((?:[^'\\]|\\.)*)'").unwrap();
    let (mut out, mut rest) = (String::new(), rest);
    while let Some(c) = piece.captures(rest) {
        out.push_str(&c[1].replace("\\'", "'"));
        rest = &rest[c[0].len()..];
    }
    out
}

/// Node's own source, row by row: a mechanism added there is missing here
/// until it has an [`Act`], whether or not the table was exported again.
#[test]
fn every_mechanism_of_nodes_table_is_an_act_with_the_same_row() {
    let file = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../common/delegation.js");
    let source = std::fs::read_to_string(&file)
        .unwrap_or_else(|e| panic!("{}: {e}", file.display()));
    let from = source.find("\nconst TYPES = [").unwrap();
    let to = from + source[from..].find("\n];").unwrap();
    let comment = Regex::new(r"(?m)^\s*//.*$").unwrap();
    let block = comment.replace_all(&source[from..to], "").to_string();
    let rows: Vec<&str> = block.split("{ type:").skip(1).collect();
    assert_eq!(rows.len(), Act::ALL.len(), "one act for each row");
    for (row, act) in rows.iter().zip(Act::ALL) {
        let row = format!("type:{row}");
        let mine = act.row();
        assert_eq!(member(&row, "type"), act.id());
        for name in ["protocol", "mode", "label", "spec", "what"] {
            let theirs = member(&row, name);
            assert!(!theirs.is_empty(), "{} has a {name}", act.id());
            assert_eq!(mine[name], theirs, "{} {name}", act.id());
        }
        assert_eq!(
            mine["policed"].as_bool(),
            Some(row.contains("policed: true")),
            "{}",
            act.id()
        );
    }
    let listed: Vec<&str> = table("types")
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["type"].as_str().unwrap())
        .collect();
    assert_eq!(listed, Act::ALL.map(Act::id));
}

fn register(settings: Json) -> (Arc<DelegationActs>, Arc<Units>) {
    let settings = Arc::new(Settings::new(settings, HashMap::new()));
    let environment = SettingsEnvironment::new(settings.clone(), Vec::new());
    let registry = Arc::new(RealmRegistry::new(Arc::new(environment)));
    let mode = Mode::shared(settings.clone());
    let lifecycle = RealmLifecycle::new(registry, settings.clone(), mode);
    let handles = StoreHandles::new();
    let next = AtomicI64::new(1);
    let acts = DelegationActs {
        settings: settings.clone(),
        acts: DelegationActs::declare(&lifecycle, &handles),
        tally: DelegationActs::declare_tally(&lifecycle, &handles),
        seq: Arc::new(move || next.fetch_add(1, Ordering::SeqCst)),
        origin: Arc::new(|| "here".to_string()),
        identity_key: Arc::new(str::to_string),
        now_ms: Arc::new(|| 7),
    };
    (Arc::new(acts), Units::new(settings))
}

fn act(outcome: &str) -> Json {
    json!({ "outcome": outcome, "initial": { "presented": "ann" } })
}

#[test]
fn no_act_is_stored_without_its_mode() {
    let (acts, _) = register(json!({}));
    for one in Act::ALL {
        let row = acts.record(one, &act("issued"));
        for name in ["protocol", "type", "typeLabel", "mode", "spec"] {
            assert_ne!(row[name].as_str().unwrap(), "", "{one:?} {name}");
        }
        assert_eq!(row["policed"], true);
    }
    assert_eq!(acts.acts.len(), Act::ALL.len());
}

#[test]
fn a_realms_tally_is_its_own_and_counts_what_the_cap_drops() {
    let (acts, _) = register(json!({ "delegation": { "maxRecords": 2 } }));
    for _ in 0..5 {
        acts.record(Act::WstrustActas, &act("issued"));
    }
    assert_eq!(acts.acts.len(), 2);
    let held = Tally {
        recorded: 5,
        dropped: 3,
    };
    assert_eq!(acts.tally.get(), held);
    assert_eq!(acts.tally.get_in("other"), Tally::default());
}

/// An operation that is undone issued nothing, and one that is kept is
/// listed once. A refusal was made whatever became of the request.
#[tokio::test]
async fn an_act_undone_is_neither_listed_nor_counted() {
    let (acts, units) =
        register(json!({ "persistence": { "atomicUnits": true } }));
    assert!(units.on());
    for (keep, outcome, listed) in [
        (false, "issued", 0),
        (true, "issued", 1),
        (false, "refused", 2),
        (true, "refused", 3),
    ] {
        let ended = units
            .run(
                "act",
                async { acts.record(Act::WstrustOnbehalfof, &act(outcome)) },
                |_| keep,
            )
            .await;
        assert_eq!(matches!(ended, Ended::RolledBack(_)), !keep);
        assert_eq!(acts.acts.len(), listed, "{outcome}, kept: {keep}");
        assert_eq!(acts.tally.get().recorded, listed as u64);
    }
    assert_eq!(realm::current_id(), realm::DEFAULT_ID);
}

/// Acts recorded at once are all counted, and the cap holds.
#[test]
fn acts_at_once_are_each_counted() {
    let (acts, _) = register(json!({ "delegation": { "maxRecords": 50 } }));
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                for _ in 0..25 {
                    acts.record(Act::OauthDelegation, &act("issued"));
                }
            });
        }
    });
    let tally = acts.tally.get();
    assert_eq!(
        (acts.acts.len(), tally.recorded, tally.dropped),
        (50, 200, 150)
    );
}
