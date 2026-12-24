// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! That the rows this runtime writes are filed as Node files them.

#![allow(clippy::unwrap_used)] // tests

use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_core::settings::Settings;
use sts_oauth::grant_signals::Act;

use crate::minted_index::FILED;

/// The text of each `realms.map({ … })` of Node's sources.
fn declarations() -> Vec<String> {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../");
    let mut out = Vec::new();
    for dir in std::fs::read_dir(root).unwrap() {
        let dir = dir.unwrap().path();
        // The tests' stores are nobody's.
        if !dir.is_dir() || dir.ends_with("tests") {
            continue;
        }
        for file in std::fs::read_dir(dir).unwrap() {
            let path = file.unwrap().path();
            let name = path.to_string_lossy();
            if !(name.ends_with(".js") || name.ends_with(".ts")) {
                continue;
            }
            let source = std::fs::read_to_string(&path).unwrap();
            for (at, open) in source.match_indices("realms.map({") {
                let rest = &source[at + open.len()..];
                let mut depth = 1;
                let end = rest.find(|c| {
                    match c {
                        '{' => depth += 1,
                        '}' => depth -= 1,
                        _ => {}
                    }
                    depth == 0
                });
                out.push(rest[..end.unwrap()].to_string());
            }
        }
    }
    out
}

/// A store Node reads on demand is found by its index alone, once its mark
/// is written: each one this runtime writes has to file its rows.
#[tokio::test]
async fn every_store_node_looks_up_is_filed() {
    let settings =
        Settings::new(json!({}), crate::test_environment::dials_nobody());
    let stack = crate::stack::Stack::build(Arc::new(settings)).unwrap();
    let ours: Vec<String> = stack
        .handles
        .handles()
        .iter()
        .map(|h| h.handle.clone())
        .collect();
    let mut asked = Vec::new();
    for one in declarations() {
        let Some((_, rest)) = one.split_once("persist: '") else {
            continue;
        };
        let handle = rest.split('\'').next().unwrap().to_string();
        let looked_up = one.contains("onDemand:") && one.contains("indexBy");
        let sorted = one.contains("sortBy:");
        if !(looked_up || sorted) || !ours.contains(&handle) {
            continue;
        }
        if handle != crate::store::RUNS_HANDLE {
            let filed = FILED.iter().find(|(h, ..)| *h == handle);
            let (_, _, sort) = filed.unwrap_or_else(|| {
                panic!("Node looks {handle} up in the store")
            });
            assert_eq!(sort.is_some(), sorted, "{handle}");
        }
        asked.push(handle);
    }
    for (handle, ..) in FILED {
        assert!(asked.iter().any(|h| h == handle), "{handle}: not Node's");
    }
    assert_eq!(asked.len(), FILED.len() + 1, "{asked:?}");
}

/// The three registers of hardware tokens, by their sources' `indexBy`.
#[test]
fn a_hardware_token_is_filed_as_node_files_it() {
    let filed = |handle: &str, row: &Json| {
        let (_, by, sort) = FILED.iter().find(|(h, ..)| *h == handle).unwrap();
        (by(row, "k"), sort.and_then(|sort| sort(row, "k")))
    };
    let at = "2026-12-23T00:00:00.000Z";
    let when = Some(json!(1_797_984_000_000.0));
    let token = json!({
        "holder": "u-1", "serial": "SN-1", "registeredAt": at,
        "entrySync": "pending", "credentials": [
            { "kind": "webauthn", "ref": "K0", "holder": "u-1" },
            { "kind": "piv", "ref": "K1", "holder": "u-2" },
            { "kind": "piv" },
        ],
    });
    let (under, sort) = filed("hardware_tokens.register", &token);
    let all = ["h:u-1", "s:SN-1", "c:webauthn:K0", "c:piv:K1", "h:u-2"];
    assert_eq!(under, [&all[..], &["e:pending"]].concat());
    assert_eq!(sort, when);
    let seed = json!({ "serial": "SN-1", "holder": "u-1",
                       "status": "assigned", "importedAt": at });
    let (under, sort) = filed("oath_tokens.inventory", &seed);
    assert_eq!(under, ["s:SN-1", "h:u-1", "st:assigned"]);
    assert_eq!(sort, when);
    let key = json!({ "publicId": "ccb", "holder": "ann",
                      "status": "unassigned", "importedAt": at });
    let (under, sort) = filed("yubiotp.inventory", &key);
    assert_eq!(under, ["p:ccb", "st:unassigned"]);
    assert_eq!(sort, when);
}

/// What `admin_stats.js`'s `indexBy` and `sortBy` answered for these, run in
/// node.
#[test]
fn a_token_is_filed_as_node_files_it() {
    let (_, by, sort) = FILED[0];
    let cases = [
        (
            json!({
                "username": "alice", "sub": "urn:uuid:1", "sessionId": "s1",
                "client_id": "c1", "jkt": "J", "x5t": "X", "x5tSpki": "P",
                "kid": "k9", "setId": "g", "roles": ["Admin ", " B", ""],
                "scope": " openid  email ",
                "detailTypes": ["pay ", "acct", "pay"],
                "issuedAt": 1760000000123_i64, "iat": 1 }),
            vec![
                "u:alice",
                "s:urn:uuid:1",
                "sid:s1",
                "c:c1",
                "jkt:J",
                "x5t:X",
                "spki:P",
                "k:k9",
                "set:g",
                "cr:c1 admin",
                "cr:c1 b",
                "cr:c1 ",
                "cs:c1 openid",
                "cs:c1 email",
                "r:admin",
                "r:b",
                "r:",
                "ad:pay",
                "ad:acct",
            ],
            Some(1_760_000_000_123.0),
        ),
        (
            json!({
                "username": "", "sub": 0, "client_id": "", "roles": ["R"],
                "authorizationDetails": [
                    { "type": "a" }, { "type": "" }, { "type": "a" },
                    { "type": 5 }, { "type": "b" }],
                "iat": 1760000000 }),
            vec!["r:r", "ad:a", "ad:b"],
            Some(1_760_000_000_000.0),
        ),
        (
            json!({ "sub": "x", "client_id": "c2", "scope": "",
                    "authorization_details": [{ "type": "z" }] }),
            vec!["s:x", "c:c2", "ad:z"],
            None,
        ),
    ];
    for (row, wanted, at) in cases {
        assert_eq!(by(&row, "jti"), wanted);
        let sorted = sort.unwrap()(&row, "jti");
        assert_eq!(sorted.as_ref().and_then(Json::as_f64), at);
    }
}

/// The whole runtime over the database and in the directory the proof's other
/// half uses (`tests/tools/index-interop.js`), sealed under that directory's
/// `interop-kek.txt`; or nothing, where the proof is not run. It is run by
/// hand, because the other half needs Node's image.
async fn beside_node() -> Option<(crate::stack::Stack, String)> {
    let named = |name| std::env::var(name).ok();
    let (url, dir) = sts_guards::databases::interop()?;
    let dir = dir.to_str().unwrap().to_string();
    let kek = format!("{dir}/interop-kek.txt");
    let engine = if url.starts_with("postgres") {
        "postgres"
    } else {
        "mariadb"
    };
    let atomic = named("STS_INTEROP_UNITS").is_some_and(|v| v == "true");
    let settings = Settings::new(
        // Development mode dials a throwaway database whose certificate
        // nobody signed; a node of a cluster stores what it mints in it.
        json!({ "cluster": { "mode": "active-active", "nodeName": "proof" },
                "global": { "publicBaseUrl": "https://sts.example" },
                "keys": { "source": "persisted", "kekProvider": "file",
                          "kekFile": kek },
                "persistence": { "mode": engine, "databaseUrl": url,
                                 "databaseTlsRejectUnauthorized": false,
                                 "atomicUnits": atomic, "dataDir": dir } }),
        crate::test_environment::dials_nobody(),
    );
    let stack = crate::stack::Stack::build(Arc::new(settings)).unwrap();
    stack.start().await.unwrap();
    Some((stack, dir))
}

/// Tokens written by the whole runtime for Node to look up.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rust_writes_tokens_node_looks_up() {
    use sts_oauth::minted::IssuedUnder;
    let Some((stack, dir)) = beside_node().await else {
        return;
    };
    let realm = sts_core::realm::DEFAULT_ID;
    let now = chrono::Utc::now().timestamp();
    let grants = &stack.oauth.tokens.grants;
    let register = &stack.oauth.tokens.register;
    let work = async {
        let mut tokens = Vec::new();
        let mut members = Vec::new();
        for n in 0..3 {
            for typ in ["Bearer", "Refresh"] {
                let jti = format!("jti-{typ}-{n}");
                let claims = json!({
                    "typ": typ, "jti": jti, "sub": "urn:uuid:of-alice",
                    "username": "alice", "client_id": "app-one",
                    "iat": now, "exp": now + 3600, "scope": "openid" });
                let under = IssuedUnder {
                    session_id: "sid-alice".to_string(),
                    ..IssuedUnder::default()
                };
                let at = now * 1000 + n;
                register.record_jwt(realm, &claims, "x.y.z", &under, at);
                tokens.push(jti.clone());
                members.push(jti);
            }
            // A chain that rotates, and a refresh token that does not.
            let (access, refresh) =
                (format!("jti-Bearer-{n}"), format!("jti-Refresh-{n}"));
            let (exp, at) = ((now + 3600) as f64, (now * 1000) as f64);
            if n < 2 {
                grants.note_refresh_issued(
                    true, &refresh, "", "app-one", "family-1", &access, exp, at,
                );
            } else {
                grants.note_grant_tokens(
                    false, "family-1", &refresh, &access, "app-one", exp, at,
                );
            }
        }
        // Somebody else's, which neither question may answer.
        let claims = json!({ "typ": "Bearer", "jti": "jti-other",
                             "username": "bob", "exp": now + 3600 });
        let under = IssuedUnder {
            session_id: "sid-bob".to_string(),
            ..IssuedUnder::default()
        };
        register.record_jwt(realm, &claims, "x.y.z", &under, now * 1000);
        json!({ "realm": realm, "session": "sid-alice", "tokens": tokens,
                "family": "family-1", "members": members })
    };
    let ended = stack.units.run("tokens", work, |_| true).await;
    let sts_core::unit::Ended::Committed(wrote) = ended else {
        panic!("not stored");
    };
    stack.persistence.flush().await.unwrap();
    stack.stop().await;
    let out = json!({ "realms": [wrote] }).to_string();
    std::fs::write(format!("{dir}/index-interop-rust.json"), out).unwrap();
}

/// What `ssh_issued.ts`'s `indexBy` and `sortBy` answer for these.
#[test]
fn an_ssh_certificate_is_filed_as_node_files_it() {
    let filed = FILED.iter().find(|(h, ..)| *h == "ssh_user_ca.issued");
    let (_, by, sort) = filed.unwrap();
    let mut row = json!({ "ownerSubject": "urn:uuid:1", "keyFingerprint": "F",
                          "issuedAt": "2026-12-23T00:00:00.000Z",
                          "revokedAt": "", "entry": "held" });
    assert_eq!(by(&row, "7"), ["o:urn:uuid:1", "k:F", "e:1"]);
    assert_eq!(sort.unwrap()(&row, "7"), Some(json!(1_797_984_000_000.0)));
    row["revokedAt"] = json!("2026-12-23T01:00:00.000Z");
    row["entry"] = json!("gone");
    row["issuedAt"] = json!("");
    assert_eq!(by(&row, "7"), ["o:urn:uuid:1", "k:F", "r:1"]);
    assert_eq!(sort.unwrap()(&row, "7"), None);
}

/// What Node wrote (`index-interop.js write`), revoked here by its session
/// and by its family; `index-interop.js revoked` asks Node afterwards.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rust_revokes_what_node_wrote() {
    let Some((stack, dir)) = beside_node().await else {
        return;
    };
    let file = format!("{dir}/index-interop-node.json");
    let Ok(wrote) = std::fs::read_to_string(file) else {
        // The proof's other direction is being run.
        stack.stop().await;
        return;
    };
    let wrote: Json = serde_json::from_str(&wrote).unwrap();
    let named = |name: &str| -> Vec<String> {
        let list = wrote[name].as_array().unwrap().iter();
        let mut list: Vec<String> =
            list.map(|v| v.as_str().unwrap().to_string()).collect();
        list.sort();
        list
    };
    // Node wrote it in the default realm, which is this task's.
    let realm = wrote["realm"].as_str().unwrap();
    assert_eq!(realm, sts_core::realm::current_id());
    let session = wrote["session"].as_str().unwrap();
    let family = wrote["family"].as_str().unwrap();
    let register = &stack.oauth.tokens.register;
    let work = async {
        let now = chrono::Utc::now().timestamp_millis();
        let of_session = |r: &Json| r["sessionId"] == session;
        let ended = register.revoke_where(
            realm,
            &of_session,
            "the proof",
            Act::default(),
            now,
        );
        let mut members =
            stack.oauth.tokens.grants.grant_members_of(family, "");
        members.sort();
        for jti in &members {
            register.revoke(realm, jti, "the proof", Act::default(), now);
        }
        (ended, members)
    };
    let work = sts_core::realm::run(sts_core::realm::current(), work);
    let ended = stack.units.run("revoked", work, |_| true).await;
    let sts_core::unit::Ended::Committed((ended, members)) = ended else {
        panic!("not stored");
    };
    assert_eq!(ended, named("tokens").len());
    assert_eq!(members, named("members"));
    stack.persistence.flush().await.unwrap();
    stack.stop().await;
}
