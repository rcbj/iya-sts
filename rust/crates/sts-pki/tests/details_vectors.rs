// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A certificate described whole, the path it builds and its post-quantum
//! key, against Node: `certificate-details-node.json`, which
//! `tests/tools/crypto-vectors.js` writes over every certificate of
//! `x509-node.json`.
//!
//! The directory is `STS_CRYPTO_VECTORS`, never committed; with it unset
//! this test says so and passes.

#![allow(clippy::unwrap_used)] // a test file

use std::collections::HashMap;

use chrono::DateTime;
use serde_json::Value as Json;
use sts_pki::x509::details;

/// id-RSASSA-PSS (RFC 8017 appendix A.2.3).
const RSASSA_PSS: &str = "1.2.840.113549.1.1.10";

/// Where two answers differ, by member.
///
/// One difference is meant: `algorithmOf()` in Node does not read the hash
/// out of an RSASSA-PSS identifier's parameters and answers no name for it,
/// and here the name says the hash. Only that name, and only for that OID.
fn differences(at: &str, mine: &Json, theirs: &Json, out: &mut Vec<String>) {
    match (mine, theirs) {
        (Json::Object(a), Json::Object(b))
            if a.get("oid").is_some_and(|oid| oid == RSASSA_PSS)
                && b.get("name").is_some_and(|name| name == "") =>
        {
            let named = a["name"].as_str().unwrap_or("");
            if !named.starts_with("RSASSA-PSS with SHA-")
                || a.get("oid") != b.get("oid")
                || a.get("parameters") != b.get("parameters")
            {
                out.push(format!("{at}: {mine} | {theirs}"));
            }
        }
        (Json::Object(a), Json::Object(b)) => {
            for name in a.keys().chain(b.keys().filter(|k| !a.contains_key(*k)))
            {
                let none = Json::String("(absent)".into());
                differences(
                    &format!("{at}.{name}"),
                    a.get(name).unwrap_or(&none),
                    b.get(name).unwrap_or(&none),
                    out,
                );
            }
        }
        (Json::Array(a), Json::Array(b)) if a.len() == b.len() => {
            for (i, (one, other)) in a.iter().zip(b).enumerate() {
                differences(&format!("{at}[{i}]"), one, other, out);
            }
        }
        _ if mine == theirs => {}
        _ => {
            let short = |v: &Json| -> String {
                v.to_string().chars().take(160).collect()
            };
            out.push(format!("{at}: {} | {}", short(mine), short(theirs)));
        }
    }
}

#[test]
fn certificate_details_match_node() {
    let Ok(dir) = std::env::var("STS_CRYPTO_VECTORS") else {
        eprintln!("STS_CRYPTO_VECTORS is not set: nothing is checked");
        return;
    };
    let path = std::path::Path::new(&dir).join("certificate-details-node.json");
    let v: Json =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let now =
        DateTime::from_timestamp_millis(v["now"].as_i64().unwrap()).unwrap();
    let rows = v["rows"].as_array().unwrap();
    let anchors: HashMap<String, String> =
        serde_json::from_value(v["anchors"].clone()).unwrap();
    let pem = |row: &Json| row["pem"].as_str().unwrap().to_string();
    let candidates: Vec<String> = rows.iter().map(pem).collect();
    let mut wrong = Vec::new();
    for row in rows {
        let name = row["name"].as_str().unwrap();
        let own = pem(row);
        let marked = details::pqc_of(&own);
        differences(&format!("{name} pqc"), &marked, &row["pqc"], &mut wrong);
        match details::details_for(&own, &candidates, &anchors, now) {
            Ok(mine) => differences(name, &mine, &row["details"], &mut wrong),
            Err(_) if row["refused"] == true => {}
            Err(e) => wrong.push(format!("{name}: refused: {e}")),
        }
    }
    assert!(rows.len() > 60, "{} certificates", rows.len());
    let count = wrong.len();
    wrong.truncate(60);
    assert!(wrong.is_empty(), "{count} differ:\n{}", wrong.join("\n"));
}
