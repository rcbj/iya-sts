// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The relying side's rules against Node: where an identifier is asked
//! about, which issuer lies within a partner's, whose session a sign-out
//! names, and which proofs a server reads. The recording is the register's
//! (`register_vectors.rs`).

#![allow(clippy::unwrap_used)] // a test file

use serde_json::{json, Value as Json};
use sts_federation::record::Record;
use sts_federation::relying::atproto;
use sts_federation::relying::client;
use sts_federation::relying::signout::Told;

fn vectors() -> Option<Json> {
    let Ok(dir) = std::env::var("STS_CRYPTO_VECTORS") else {
        eprintln!("STS_CRYPTO_VECTORS is unset; nothing compared");
        return None;
    };
    let path = std::path::Path::new(&dir).join("federation-node.json");
    let all: Json =
        serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    assert!(all["relying"].is_object(), "an old recording");
    Some(all["relying"].clone())
}

fn rows<'a>(all: &'a Json, name: &str) -> &'a Vec<Json> {
    let rows = all[name].as_array().unwrap();
    assert!(!rows.is_empty(), "{name}");
    rows
}

#[test]
fn an_identifier_and_its_issuer_are_read_the_same() {
    let Some(all) = vectors() else { return };
    for row in rows(&all, "typed") {
        let typed = row["typed"].as_str().unwrap();
        let got = client::webfinger_target(typed).map(
            |t| json!({ "resource": t.resource, "host": t.host, "url": t.url }),
        );
        assert_eq!(got.unwrap_or(Json::Null), row["target"], "{typed:?}");
    }
    for row in rows(&all, "within") {
        let of = |name: &str| row[name].as_str().unwrap();
        let got = client::issuer_within(of("issuer"), of("peer"));
        assert_eq!(json!(got), row["within"], "{row}");
    }
}

#[test]
fn a_sign_out_names_the_same_sessions() {
    let Some(all) = vectors() else { return };
    for row in rows(&all, "signedOut") {
        let of = |name: &str| row[name].as_str().unwrap().to_string();
        let told = Told {
            sid: of("sid"),
            sub: of("sub"),
            jti: "j".into(),
            expires_ms: 0.0,
        };
        for held in rows(row, "held") {
            let got = told.names("p", &held["row"]);
            assert_eq!(json!(got), held["is"], "{row} {held}");
        }
    }
}

#[test]
fn a_server_reads_the_same_proofs() {
    let Some(all) = vectors() else { return };
    for row in rows(&all, "proofs") {
        let document = json!({
            "issuer": "https://a", "token_endpoint": "t",
            "authorization_endpoint": "z",
            "pushed_authorization_request_endpoint": "p",
            "dpop_signing_alg_values_supported": row["listed"],
        });
        let server = atproto::server(&document, "https://a").unwrap();
        for one in rows(row, "problems") {
            let record = Record::from_json(&json!({
                "fedProvider": "bluesky", "fedDpopAlg": one["alg"],
            }));
            let got = atproto::proofs_problem(&server, &record);
            assert_eq!(got.unwrap_or_default(), one["problem"], "{row}");
        }
    }
}
