// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE SCORING, HELD TO NODE (#444).
//!
//! `tests/tools/risk-vectors.js` asks Node's model, its reading of a
//! User-Agent and of `risk.signalFactors`, its counts and its calibration,
//! and records what each answered (`risk-node.json`). The same is asked here
//! and must be Node's, to the last bit of a score.
//!
//! The directory is `STS_CRYPTO_VECTORS`, never committed; unset, the tests
//! say so and pass, unless `STS_TEST_REQUIRE_VECTORS` is set.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashMap;

use serde_json::{json, Map, Value as Json};
use sts_risk::engine::report::Counted;
use sts_risk::engine::satisfied_by;
use sts_risk::engine::signals::Factors;
use sts_risk::model::{Attempt, History, Scored, FEATURES};
use sts_risk::useragent::Device;
use sts_store::risk::{Bucket, Grouped, Metrics, Totals};

/// The rows of one part, or none where the file is not there.
fn vectors(part: &str) -> Vec<Json> {
    let read = || {
        let dir = std::env::var("STS_CRYPTO_VECTORS").ok()?;
        let path = std::path::Path::new(&dir).join("risk-node.json");
        let text = std::fs::read_to_string(path).ok()?;
        serde_json::from_str::<Json>(&text).ok()
    };
    // A run that requires them fails in `sts-guards`, once for every file.
    let Some(mut found) = read() else {
        eprintln!("risk-node.json is not there: not checked");
        return Vec::new();
    };
    let rows = found[part].take();
    let rows = rows.as_array().unwrap().clone();
    assert!(!rows.is_empty(), "{part}");
    rows
}

fn text(of: &Json) -> String {
    of.as_str().unwrap_or("").to_string()
}

fn texts(of: &Json) -> Vec<String> {
    of.as_array().unwrap().iter().map(text).collect()
}

fn number(of: &Json) -> f64 {
    of.as_f64().unwrap_or(0.0)
}

fn whole(of: &Json) -> i64 {
    number(of) as i64
}

/// Two answers with the same numbers in them, whichever way each writes one.
fn same(ours: &Json, nodes: &Json) -> bool {
    match (ours, nodes) {
        (Json::Number(a), Json::Number(b)) => a.as_f64() == b.as_f64(),
        (Json::Array(a), Json::Array(b)) => {
            a.len() == b.len() && a.iter().zip(b).all(|(a, b)| same(a, b))
        }
        (Json::Object(a), Json::Object(b)) => {
            a.len() == b.len()
                && a.iter().all(|(k, a)| b.get(k).is_some_and(|b| same(a, b)))
        }
        _ => ours == nodes,
    }
}

/// What is not Node's, a few of it, and how many there are.
fn none_differs(part: &str, asked: usize, differs: &[String]) {
    let few = &differs[..differs.len().min(12)];
    assert!(
        differs.is_empty(),
        "{part}: {} of {asked} differ:\n{}",
        differs.len(),
        few.join("\n")
    );
}

fn history(of: &Json) -> History {
    let by = |part: &str| -> HashMap<&'static str, i64> {
        let levels = FEATURES.iter().flat_map(|f| f.levels.iter());
        let found = levels.filter_map(|(level, _)| {
            Some((*level, of[part].get(level).map(whole)?))
        });
        found.collect()
    };
    History {
        n: whole(&of["n"]),
        users: whole(&of["users"]),
        counts: by("counts"),
        distinct: by("distinct"),
        within: by("within"),
    }
}

#[test]
fn a_sign_in_scores_what_node_scores_it() {
    let rows = vectors("scores");
    let mut differs = Vec::new();
    for row in &rows {
        let level = |name: &str| text(&row["attempt"][name]);
        let attempt = Attempt {
            ip: level("ip"),
            asn: level("asn"),
            country: level("country"),
            ua: level("ua"),
            browser: level("browser"),
            os: level("os"),
            device: level("device"),
        };
        let (user, all) = (history(&row["user"]), history(&row["population"]));
        let made = Scored::of(&attempt, &user, &all);
        let mut ours = json!({ "score": made.score,
                               "unknown": attempt.unknown() });
        if made.score.is_some() {
            ours["factors"] =
                json!({ "ip": made.ip, "ua": made.ua, "user": made.user });
            ours["terms"] = json!({ "users": made.users, "signIns": made.sign_ins,
                        "userSignIns": made.user_sign_ins });
        } else {
            ours["why"] = json!(made.why);
        }
        if !same(&ours, &row["scored"]) {
            differs.push(format!("{ours}\n  Node: {}", row["scored"]));
        }
    }
    none_differs("scores", rows.len(), &differs);
}

#[test]
fn a_user_agent_is_read_as_node_reads_it() {
    let rows = vectors("agents");
    let mut differs = Vec::new();
    for row in &rows {
        let asked = text(&row["text"]);
        let read = Device::of(&asked);
        let ours = json!({ "browser": read.browser, "os": read.os,
                           "device": read.device, "bot": read.bot,
                           "present": !asked.is_empty() });
        if ours != row["device"] {
            differs
                .push(format!("{asked}\n  {ours}\n  Node: {}", row["device"]));
        }
    }
    none_differs("agents", rows.len(), &differs);
}

#[test]
fn the_factors_set_are_read_as_node_reads_them() {
    for row in vectors("factors") {
        let read = Factors::read(&texts(&row["list"]));
        let ours = json!({ "list": row["list"], "factors": read.factors,
                           "invalid": read.invalid,
                           "relationships": read.relationships });
        assert!(same(&ours, &row), "{ours}\n  Node: {row}");
    }
}

#[test]
fn a_window_is_counted_and_calibrated_as_nodes() {
    for row in vectors("metrics") {
        let grouped = &row["grouped"];
        let of = &grouped["totals"];
        let pair = |of: &Json| (number(&of["medium"]), number(&of["high"]));
        let targets = pair(&row["targets"]);
        let fractions: Vec<f64> = [1.0 - targets.0, 1.0 - targets.1]
            .into_iter()
            .filter(|f| *f > 0.0 && *f <= 1.0)
            .collect();
        // Node keeps the scores by the fraction, as text.
        let held: HashMap<String, Option<f64>> = grouped["quantiles"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(f, score)| (f.clone(), score.as_f64()))
            .collect();
        let score = |f: &f64| {
            let of = held.iter().find(|(k, _)| k.parse() == Ok(*f));
            of.and_then(|(_, score)| *score)
        };
        let each = |name: &str| grouped[name].as_array().unwrap().iter();
        let metrics = Metrics {
            totals: Totals {
                total: whole(&of["total"]),
                subjects: whole(&of["subjects"]),
                bots: whole(&of["bots"]),
                mean_score: number(&of["meanScore"]),
                max_score: number(&of["maxScore"]),
            },
            groups: each("groups")
                .map(|g| Grouped {
                    k: text(&g["k"]),
                    v: text(&g["v"]),
                    n: whole(&g["n"]),
                })
                .collect(),
            series: each("series")
                .map(|b| Bucket {
                    bucket: whole(&b["bucket"]),
                    level: text(&b["level"]),
                    n: whole(&b["n"]),
                })
                .collect(),
            quantiles: fractions.iter().map(score).collect(),
        };
        let counted = Counted::of(metrics, &fractions);
        let mut nodes = row["counted"].clone();
        // A share of nothing is null there and left out here.
        let scores: Map<String, Json> = nodes["scoreQuantiles"]
            .as_object()
            .unwrap()
            .clone()
            .into_iter()
            .filter(|(_, score)| !score.is_null())
            .collect();
        nodes["scoreQuantiles"] = Json::Object(scores);
        let ours = counted.to_json();
        assert!(same(&ours, &nodes), "{ours}\n  Node: {nodes}");

        let factors = Factors::read(&texts(&row["factors"]));
        let lines = pair(&row["thresholds"]);
        let ours = counted.calibrate(lines, targets, &factors);
        let nodes = &row["calibration"];
        assert!(same(&ours, nodes), "{ours}\n  Node: {nodes}");
    }
}

#[test]
fn an_authentication_meets_the_step_ups_node_says() {
    for row in vectors("met") {
        let met = satisfied_by(
            &texts(&row["amr"]),
            &text(&row["acr"]),
            &texts(&row["kinds"]),
        );
        assert_eq!(json!(met), row["met"], "{row}");
    }
}
