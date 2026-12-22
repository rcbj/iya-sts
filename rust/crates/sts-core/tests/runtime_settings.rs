// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The settings only this runtime reads, and Node's it retired (D22,
//! rust/DESIGN.md 4.6.1).

use std::collections::HashMap;
use std::path::Path;

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_core::settings::{
    keys, node_rows, retired, retired_row, row, rows, SettingType, Settings,
};
use sts_core::startup::{check_settings, note_retired, retired_and_set, Files};

fn settings(operator: Json, env: &[(&str, &str)]) -> Settings {
    let env: HashMap<String, String> = env
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    Settings::new(operator, env)
}

fn files() -> Files {
    Files::new(Some("env/local.js".into()), Path::new("/usr/src/sts"))
}

#[test]
fn this_runtimes_rows_follow_nodes_and_need_a_restart() {
    let own: Vec<&str> =
        rows()[node_rows().len()..].iter().map(|r| r.key).collect();
    assert_eq!(
        own,
        [
            "threads.request",
            "threads.crypto",
            "threads.blocking",
            "threads.cryptoQueueLimit"
        ]
    );
    let s = settings(Json::Null, &[("STS_THREADS_CRYPTO", "3")]);
    assert_eq!(s.value(keys::THREADS_REQUEST).as_int(), 0);
    assert_eq!(s.value(keys::THREADS_CRYPTO).as_int(), 3);
    assert_eq!(s.value(keys::THREADS_BLOCKING).as_int(), 64);
    for key in own {
        let refused = s.set_override(key, json!(2)).err();
        assert_eq!(refused.map(|r| r.code), Some(codes::STS_CORE_0005));
    }
}

/// D11: every retired setting, set in the file or the environment, to a
/// value of its type or to nonsense, still starts.
#[test]
fn an_installation_that_sets_a_retired_setting_starts() {
    assert!(!retired().is_empty());
    for one in retired() {
        let r = row(one.key).unwrap();
        let env = r.env.unwrap();
        let value = match r.kind {
            SettingType::Int => "7",
            _ => "off",
        };
        for given in [value, "nonsense"] {
            let s = settings(Json::Null, &[(env, given)]);
            check_settings(&s, &files()).unwrap();
        }
        let s = settings(Json::Null, &[(env, value)]);
        assert_eq!(retired_and_set(&s), [one.key], "{env}={value}");
        let (group, leaf) = one.key.split_once('.').unwrap();
        let s = settings(json!({ group: { leaf: value } }), &[]);
        check_settings(&s, &files()).unwrap();
        assert_eq!(retired_and_set(&s), [one.key]);
    }
}

#[test]
fn it_is_said_once_and_only_where_something_was_set() {
    let quiet = settings(
        json!({ "workers": { "requestCount": 1, "dispatch": "*" } }),
        &[("STS_WORKERS_SURFACE_COUNT", "0")],
    );
    assert_eq!(note_retired(&quiet), None);
    let set = settings(
        json!({ "workers": { "requestCount": 4 } }),
        &[
            ("STS_WORKERS_REQUEST_COUNT", "8"),
            ("STS_WORKERS_DISPATCH", ""),
        ],
    );
    let line = note_retired(&set).unwrap();
    assert!(line.contains(codes::STS_WORKER_0064.as_str()));
    assert_eq!(line.matches("workers.requestCount").count(), 1);
}

/// What this runtime still reads of `workers.*`.
#[test]
fn the_batch_limits_and_the_read_barrier_are_not_retired() {
    for r in rows().iter().filter(|r| r.key.starts_with("workers.")) {
        let live = r.key.starts_with("workers.batch")
            || r.key == "workers.readBarrierTimeoutMs";
        assert_eq!(retired_row(r.key).is_none(), live, "{}", r.key);
    }
}
