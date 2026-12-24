// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A scheduled run that is another node's by the time the directory is its
//! own to write, which no client can bring about: it writes nobody. And the
//! page of the sources directly after an act on one of them, with units on.

#![allow(clippy::unwrap_used)] // tests

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serde_json::json;
use sts_core::settings::Settings;

use super::*;
use crate::stack::Stack;

const PEOPLE: [&str; 2] = ["ada", "bea"];

fn cost_centre(door: &Door, name: &str) -> Option<String> {
    door.read(|tree, r| {
        let one = person_in(tree, r, name).unwrap();
        one.first("costcenter").map(str::to_string)
    })
    .unwrap()
}

fn seeded(door: &Door, source: &Source) {
    let done = door.act(
        |dir| {
            let mut tree = dir.tree();
            let r = LiveDir::realm_index(&tree, &realm::current_id()).unwrap();
            assert!(write_source(&mut tree, r, source));
            for name in PEOPLE {
                let dn = format!("uid={name},{}", tree.users_dn(r));
                let one = |k: &str, v: &str| (k.to_string(), vec![v.into()]);
                let all = [
                    one("objectClass", "inetOrgPerson"),
                    one("uid", name),
                    one("cn", name),
                    one("sn", name),
                ];
                tree.put_entry(r, &dn, &all, None, None).unwrap();
            }
            Ok::<_, String>(())
        },
        || "contended".to_string(),
    );
    done.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_run_that_is_no_longer_its_own_writes_nobody() {
    let settings = json!({ "persistence": { "mode": "memory" } });
    let settings =
        Settings::new(settings, crate::test_environment::dials_nobody());
    let stack = Stack::build(Arc::new(settings)).unwrap();
    stack.start().await.unwrap();
    let (dir, serial) = (stack.admin.dir.clone(), stack.admin.serial.clone());
    let door = Arc::new(Door::new(dir, serial.clone()));
    let body = json!({ "id": "hr", "keyAttribute": "uid",
                       "columns": { "cc": "costCenter" } });
    let source = Source::from_body(&body, None);
    let readings = || {
        let of = |name: &str| Reading {
            username: name.to_string(),
            source: Source::from_body(&body, None),
            key: name.to_string(),
            row: vec![("cc".to_string(), vec!["R7".to_string()])],
        };
        PEOPLE.map(of)
    };
    let there = door.clone();
    let seed = move || seeded(&there, &source);
    tokio::task::spawn_blocking(seed).await.unwrap();

    // It is the run's own as it begins to wait for the directory, and not as
    // it gets it.
    let held = serial.clone().lock_owned().await;
    let mine = Arc::new(AtomicBool::new(true));
    let (there, still, asked) = (door.clone(), mine.clone(), readings());
    let waits = tokio::task::spawn_blocking(move || {
        let mine = || still.load(Ordering::SeqCst);
        write(&there, Turns::Taken, &asked, &mine)
    });
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!waits.is_finished());
    mine.store(false, Ordering::SeqCst);
    drop(held);
    assert!(waits.await.unwrap().is_none());
    assert_eq!(PEOPLE.map(|one| cost_centre(&door, one)), [None, None]);

    // And one that is still its own writes them all.
    let (there, asked) = (door.clone(), readings());
    let written = tokio::task::spawn_blocking(move || {
        write(&there, Turns::Taken, &asked, &|| true)
    });
    let written = written.await.unwrap().unwrap();
    assert!(written.iter().all(|one| one.as_ref().unwrap().len() == 1));
    let both = [Some("R7".to_string()), Some("R7".to_string())];
    assert_eq!(PEOPLE.map(|one| cost_centre(&door, one)), both);
}

/// What an act of the console wrote is in the next request's list.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_list_shows_what_the_request_before_it_changed() {
    let stack = Stack::build(Arc::new(Settings::new(
        json!({ "persistence": { "mode": "memory", "atomicUnits": true },
                "adminApi": { "authRequired": false },
                "global": { "publicBaseUrl": "https://sts.example" } }),
        crate::test_environment::dials_nobody(),
    )))
    .unwrap();
    stack.start().await.unwrap();
    let sent = |path: &str, body: Option<serde_json::Value>| {
        let ask = axum::http::Request::builder()
            .method(if body.is_some() { "POST" } else { "GET" })
            .uri(format!("/admin-api/attribute-sources{path}"))
            .header("host", "sts.example")
            .header("content-type", "application/json")
            .body(body.map_or_else(axum::body::Body::empty, |body| {
                axum::body::Body::from(body.to_string())
            }));
        let router = stack.router();
        async move {
            let sent = tower::ServiceExt::oneshot(router, ask.unwrap());
            let answer = sent.await.unwrap();
            let status = answer.status();
            let said = axum::body::to_bytes(answer.into_body(), 1 << 24);
            let said = said.await.unwrap();
            assert_eq!(status, 200, "{}", String::from_utf8_lossy(&said));
            serde_json::from_slice::<serde_json::Value>(&said).unwrap()
        }
    };
    let one = json!({ "id": "hr", "dialect": "postgres",
        "host": "db.example.com", "port": 1, "database": "d", "user": "u",
        "passwordProvider": "file", "passwordRef": "/nowhere/password",
        "table": "people", "keyColumn": "login", "keyAttribute": "uid",
        "columns": { "cost_center": "departmentNumber" },
        "refresh": ["sign-in"] });
    sent("/add-source", Some(one)).await;
    for port in 2..6 {
        let act = json!({ "id": "hr", "port": port });
        sent("/update-source", Some(act)).await;
        let held = sent("?per=100", None).await;
        assert_eq!(held["sources"][0]["port"], json!(port));
    }
    stack.stop().await;
}
