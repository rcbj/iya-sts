// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! OpenID Connect Session Management against Node:
//! `session-management-node.json`, which
//! `tests/tools/session-management-vectors.js` records. The OP iframe's two
//! pages and the hash each script is admitted by are Node's bytes, as are the
//! cookie, the browser state and the origin of each redirect URI; a
//! `session_state` is made again over the salt Node drew.
//!
//! The directory is `STS_CRYPTO_VECTORS`, never committed; with it unset
//! this test says so and passes.

#![allow(clippy::unwrap_used)] // a test file

use std::sync::{Arc, Mutex};

use serde_json::Value as Json;
use sts_authn::ports::Request;
use sts_core::settings::Settings;
use sts_oauth::session_management::{
    browser_state_of, browser_states_value, cookie_line, BrowserAccounts,
    Iframe, SessionStates, COOKIE, IFRAME_PATH,
};

fn s(v: &Json) -> &str {
    v.as_str().unwrap()
}

fn rows<'a>(v: &'a Json, name: &str) -> &'a Vec<Json> {
    v[name].as_array().unwrap()
}

/// The browser's accounts, or `None` with the setting off.
#[derive(Default)]
struct Accounts(Mutex<Option<Vec<Json>>>);

impl BrowserAccounts for Accounts {
    fn multiple_accounts(&self) -> bool {
        self.0.lock().unwrap().is_some()
    }

    fn account_sessions_of(&self, _request: &Request) -> Vec<Json> {
        self.0.lock().unwrap().clone().unwrap_or_default()
    }
}

fn settings(on: bool) -> Arc<Settings> {
    Arc::new(Settings::new(
        serde_json::json!({ "oauth2": { "sessionManagement": on } }),
        std::collections::HashMap::new(),
    ))
}

#[test]
fn session_management_matches_node() {
    let Ok(dir) = std::env::var("STS_CRYPTO_VECTORS") else {
        eprintln!(
            "STS_CRYPTO_VECTORS is not set: session-management-node.json is \
             not checked"
        );
        return;
    };
    let path = std::path::Path::new(&dir).join("session-management-node.json");
    let v: Json =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    assert_eq!((COOKIE, IFRAME_PATH), (s(&v["cookie"]), s(&v["path"])));
    for one in rows(&v, "pages") {
        let ours = Iframe::of(one["accounts"].as_bool().unwrap());
        assert_eq!(ours.page, s(&one["page"]));
        assert_eq!(ours.script_source, s(&one["scriptSource"]));
    }
    for one in rows(&v, "states") {
        let session = Some(&one["session"]).filter(|j| !j.is_null());
        assert_eq!(browser_state_of(session), s(&one["out"]), "{one}");
    }
    for one in rows(&v, "lists") {
        let states: Vec<String> = rows(one, "states")
            .iter()
            .map(|x| s(x).to_string())
            .collect();
        assert_eq!(browser_states_value(&states), s(&one["out"]), "{one}");
    }
    for one in rows(&v, "origins") {
        assert_eq!(
            sts_registers::applications::web_origin_of(s(&one["address"])),
            s(&one["out"]),
            "{one}"
        );
    }
    for one in rows(&v, "cookies") {
        assert_eq!(
            cookie_line(s(&one["state"]), "", one["secure"].as_bool().unwrap()),
            s(&one["out"]),
            "{one}"
        );
    }
    for (name, on) in [("off", false), ("on", true)] {
        let states = SessionStates {
            settings: settings(on),
            accounts: Arc::new(Accounts::default()),
        };
        for one in rows(&v, name) {
            let request = Request::default();
            let args = rows(one, "args");
            let session = Some(one["session"].clone()).filter(|j| !j.is_null());
            let (client, uri) = (s(&args[0]), s(&args[1]));
            let got = states.respond(
                &request,
                || session.clone(),
                client,
                uri,
                s(&args[2]),
            );
            let node = s(&one["out"]);
            assert_eq!(got.is_some(), !node.is_empty(), "{name} {one}");
            // Written beside a value, and never without one.
            let cookies = request.accounts.take_appended();
            assert_eq!(cookies.len(), usize::from(got.is_some()), "{one}");
            let Some(got) = got else {
                continue;
            };
            let state = browser_state_of(session.as_ref());
            let again = |value: &str| {
                sts_crypto::krb5_prf::session_state_hash(
                    client,
                    &sts_registers::applications::web_origin_of(uri),
                    &state,
                    value.rsplit_once('.').map(|(_, salt)| salt),
                )
                .unwrap()
            };
            assert_eq!(again(node), node, "{one}");
            assert_eq!(again(&got), got, "{one}");
            assert_ne!(got, node, "a salt of its own");
            assert!(
                cookies[0].starts_with(&format!("{COOKIE}={state};")),
                "{one}"
            );
        }
    }
}

/// `authn.multipleAccounts`: the answer's own session first, every other
/// account once, and a value over the answer's own alone (#561).
#[test]
fn the_cookie_lists_every_account_signed_in_here() {
    let session = |state: &str| serde_json::json!({ "browserState": state });
    let states = SessionStates {
        settings: settings(true),
        accounts: Arc::new(Accounts(Mutex::new(Some(vec![
            session("alice"),
            session("bob"),
            session("carol"),
        ])))),
    };
    let request = Request::default();
    let value = states
        .respond(
            &request,
            || Some(session("bob")),
            "client",
            "https://rp.example/cb",
            "openid",
        )
        .unwrap();
    let cookies = request.accounts.take_appended();
    assert!(
        cookies[0].starts_with(&format!("{COOKIE}=bob.alice.carol;")),
        "{cookies:?}"
    );
    let salt = value.rsplit_once('.').unwrap().1;
    assert_eq!(
        value,
        sts_crypto::krb5_prf::session_state_hash(
            "client",
            "https://rp.example",
            "bob",
            Some(salt)
        )
        .unwrap()
    );
}
