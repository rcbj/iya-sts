// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The rows Node's sources made of people's entries, audit events and
//! stored days, and what its passkey report counted
//! (`tests/tools/report-source-vectors.js`), made here of the same.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use serde_json::{json, Value};
use sts_credentials::credentials::Credentials;
use sts_directory::entry::Attributes;
use sts_directory::Entry;
use sts_report::js::stringify;
use sts_report::passkeys::{self, Counts, List, Names};
use sts_report::people::{holder, user, Facts, Issued, MECHANISMS};
use sts_report::projections;
use sts_report::rows::Row;

fn vectors() -> Option<Value> {
    let read = || {
        let dir = std::env::var("STS_CRYPTO_VECTORS").ok()?;
        let path = std::path::Path::new(&dir).join("report-node.json");
        let text = std::fs::read_to_string(path).ok()?;
        let mut all: Value = serde_json::from_str(&text).ok()?;
        all.get_mut("sources").map(Value::take)
    };
    // A run that requires them fails in `sts-guards`, once for every file.
    let found = read();
    if found.is_none() {
        eprintln!("report-node.json has no sources: not checked");
    }
    found
}

fn list(value: &Value) -> &Vec<Value> {
    let all = value.as_array().expect("a list");
    assert!(!all.is_empty());
    all
}

fn strings(value: &Value) -> Vec<String> {
    let all = value.as_array().into_iter().flatten();
    all.map(|one| one.as_str().unwrap().to_string()).collect()
}

/// 5 and 5.0 are one number, and members are in no order.
fn plain(value: &Value) -> Value {
    match value {
        Value::Object(all) => {
            let mut names: Vec<&String> = all.keys().collect();
            names.sort();
            let of = |name: &String| (name.clone(), plain(&all[name]));
            Value::Object(names.into_iter().map(of).collect())
        }
        Value::Array(all) => Value::Array(all.iter().map(plain).collect()),
        Value::Number(_) => json!({ "number": stringify(value) }),
        other => other.clone(),
    }
}

fn same_rows(here: &[Row], node: &Value, what: &str) {
    let node = list(node);
    assert_eq!(here.len(), node.len(), "{what}");
    for (here, node) in here.iter().zip(node) {
        assert_eq!(plain(&json!(here)), plain(node), "{what}");
    }
}

fn entry(one: &Value) -> Entry {
    let mut attributes = Attributes::default();
    for (name, values) in one["attributes"].as_object().unwrap() {
        attributes.insert(name.to_lowercase(), strings(values));
    }
    Entry {
        dn: one["dn"].as_str().unwrap().to_string(),
        attributes,
        ..Entry::default()
    }
}

/// What the runtime asks its registers. No key of the vectors is one a
/// certificate or a DID spells.
struct Here<'v>(&'v Value);

impl Facts for Here<'_> {
    fn passkey_algorithm(&self, key: &Value) -> (String, String) {
        let of = Credentials::key_algorithm(key);
        let said = |name: &str| of[name].as_str().unwrap().to_string();
        (said("name"), said("lane"))
    }

    fn did_algorithm(&self, _did: &str) -> String {
        String::new()
    }

    fn certificate(&self, _pem: &str) -> (String, Option<i64>) {
        (String::new(), None)
    }

    fn is_valid(&self, pair: &Value) -> bool {
        pair.get("withdrawnAt").is_none()
    }

    fn issued(&self, subject: &str) -> Vec<Issued> {
        let mut out = Vec::new();
        for row in list(&self.0["issued"]) {
            let text = |of: &Value, name: &str| {
                of[name].as_str().unwrap_or("").to_string()
            };
            for one in list(&row["credentials"]) {
                if row["subject"] == subject && one["removedAt"].is_null() {
                    out.push(Issued {
                        config_id: text(row, "configId"),
                        format: text(row, "format"),
                        algorithm: text(one, "holderAlg"),
                        channel: text(one, "channel"),
                        issued_at: one["issuedAt"].as_i64().unwrap_or(0),
                        wallet_event_at: one["walletEventAt"]
                            .as_i64()
                            .unwrap_or(0),
                    });
                }
            }
        }
        out
    }
}

#[test]
fn a_person_is_the_rows_node_makes_of_them() {
    let Some(vectors) = vectors() else { return };
    let (mut users, mut holders) = (Vec::new(), Vec::new());
    for one in list(&vectors["entries"]) {
        let entry = entry(one);
        let name = one["attributes"]["uid"][0].as_str().unwrap();
        let groups = strings(&vectors["groups"][name]);
        users.push(user(&entry, &groups));
        for mechanism in &MECHANISMS {
            let facts = Here(&vectors);
            holders.extend(holder(&entry, mechanism, &groups, &facts));
        }
    }
    same_rows(&users, &vectors["users"], "users");
    let node = &vectors["credentialHolders"];
    same_rows(&holders, node, "credentialHolders");
    let is_wallets = |row: &Row| row["mechanism"] == "verifiableCredential";
    assert!(holders.iter().any(is_wallets), "none was issued");
}

#[test]
fn an_event_and_a_day_are_the_rows_node_makes_of_them() {
    let Some(vectors) = vectors() else { return };
    let is_pq = sts_credentials::webauthn::policy::is_post_quantum;
    let events = list(&vectors["events"]);
    let made: Vec<Row> =
        events.iter().filter_map(projections::activity).collect();
    same_rows(&made, &vectors["authActivity"], "authActivity");
    let made: Vec<Row> = events
        .iter()
        .filter_map(|one| projections::ceremony(one, &is_pq))
        .collect();
    same_rows(&made, &vectors["passkeyCeremonies"], "passkeyCeremonies");
    let days = list(&vectors["days"]);
    let made: Vec<Row> =
        days.iter().flat_map(projections::passkey_day).collect();
    same_rows(&made, &vectors["passkeyHistory"], "passkeyHistory");
    let of = &vectors["mechanisms"];
    let made = projections::realm_mechanisms(&of["policy"]);
    same_rows(&made, &of["rows"], "authMechanisms");
}

#[test]
fn an_attribute_source_is_the_row_node_makes_of_it() {
    let Some(vectors) = vectors() else { return };
    let of = &vectors["attributeSources"];
    if of.is_null() {
        eprintln!("report-node.json has no attribute sources: not checked");
        return;
    }
    let made: Vec<Row> = list(&of["definitions"])
        .iter()
        .map(projections::attribute_source)
        .collect();
    same_rows(&made, &of["rows"], "attributeSources");
}

#[test]
fn a_persons_progress_is_the_row_node_makes_of_it() {
    let Some(vectors) = vectors() else { return };
    let of = &vectors["postLoginProgress"];
    if of.is_null() {
        eprintln!("report-node.json has no progress: not checked");
        return;
    }
    let now = of["now"].as_f64().unwrap();
    let days = of["profile"]["graceDays"].as_f64().unwrap();
    let made: Vec<Row> = list(&of["entries"])
        .iter()
        .map(|one| {
            projections::post_login_progress(
                one["username"].as_str().unwrap(),
                one["activity"].as_str().unwrap(),
                &one["row"],
                now,
                || (of["profile"]["name"].as_str().unwrap().into(), days),
            )
        })
        .collect();
    assert!(made.len() > 10);
    same_rows(&made, &of["rows"], "postLoginProgress");
}

fn counts(value: &Value) -> Counts {
    let all = value.as_object().unwrap().iter();
    all.map(|(facet, n)| (facet.clone(), n.as_i64().unwrap()))
        .collect()
}

fn names(value: &Value) -> Names {
    let all = value.as_object().unwrap().iter();
    all.map(|(id, name)| (id.clone(), name.as_str().unwrap().into()))
        .collect()
}

#[test]
fn passkeys_are_counted_as_node_counts_them() {
    let Some(vectors) = vectors() else { return };
    let report = &vectors["passkeyReport"];
    let mut sum = passkeys::counts_in(&json!({ "counts": {
        "k|ES256|-7|classical": 2, "k|ES256|-7|primary": 1 } }));
    let mut known = Names::new();
    let mut every = Vec::new();
    for one in list(&report["facets"]) {
        let of = passkeys::facets_of(&strings(&one["values"]));
        let node = &one["facets"];
        assert_eq!(of.kind, node["kind"], "{one}");
        assert_eq!(of.counts, counts(&node["counts"]), "{one}");
        assert_eq!(of.names, names(&node["names"]), "{one}");
        assert_eq!(plain(&json!(of.keys)), plain(&node["keys"]), "{one}");
        passkeys::add(&mut sum, &of.counts, 1);
        passkeys::add_names(&mut known, &of.names);
        every.push(of);
    }
    assert_eq!(sum, counts(&report["sum"]));
    assert_eq!(known, names(&report["names"]));
    let mut less = sum.clone();
    passkeys::add(&mut less, &every[0].counts, -1);
    assert_eq!(less, counts(&report["less"]));

    for one in list(&report["tables"]) {
        let people = one["people"].as_i64();
        let (of, named) = (counts(&one["counts"]), names(&one["names"]));
        let mut here = json!(passkeys::tables(&of, &named, people));
        let mut node = one["answer"].clone();
        // The attestations are in no order in Node.
        for side in [&mut here, &mut node] {
            let rows = side["attestation"]["rows"].as_array_mut().unwrap();
            rows.sort_by_key(ToString::to_string);
            rows.sort_by_key(|row| row["algorithm"].to_string());
        }
        assert_eq!(plain(&here), plain(&node));
    }

    for one in list(&report["lists"]) {
        let (query, node) = (&one["query"], &one["want"]);
        let want = List::of(query);
        let here = json!({
            "list": want.list, "algorithm": want.algorithm,
            "lane": want.lane, "aaguid": want.aaguid, "page": want.page,
            "per": want.per, "from": want.from,
        });
        assert_eq!(plain(&here), plain(node), "{query}");
        let on: Vec<bool> = every.iter().map(|of| want.matches(of)).collect();
        assert_eq!(json!(on), one["matches"], "{query}");
    }

    let rows: Vec<Value> = every
        .into_iter()
        .enumerate()
        .map(|(i, of)| {
            let dn = format!("uid=p{i},\"x\"");
            passkeys::person(&format!("p{i}"), &dn, of)
        })
        .collect();
    assert_eq!(plain(&json!(rows)), plain(&report["rows"]));
    assert_eq!(passkeys::csv(&rows), report["csv"]);
}
