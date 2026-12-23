// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The review of dormant and disabled accounts over the running service:
//! its pages, what a unit put back leaves, and the backfill.

#![allow(clippy::unwrap_used)] // tests

use axum::body::Body;
use axum::extract::Request;
use tower::ServiceExt;

use super::*;
use crate::admin_api::first_start::tests::started;
use crate::stack::Stack;

/// The review over a directory and nothing else.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn review_of(
    settings: &Arc<Settings>,
    registry: &Arc<RealmRegistry>,
    directory: &Arc<MemoryDirectory>,
) -> Arc<AccountReview> {
    let lifecycle = sts_core::realm_lifecycle::RealmLifecycle::new(
        registry.clone(),
        settings.clone(),
        sts_core::mode::Mode::shared(settings.clone()),
    );
    AccountReview::declare(
        &lifecycle,
        &sts_core::realm_store::StoreHandles::new(),
        settings.clone(),
        registry.clone(),
        directory.clone(),
        LiveIndex::new(directory.clone()),
    )
}

struct World {
    stack: Stack,
    router: axum::Router,
}

impl World {
    async fn new(account: Json) -> World {
        let stack = started(
            json!({ "adminApi": { "authRequired": false }, "account": account,
            "persistence": { "mode": "memory", "atomicUnits": true },
            "scheduler": { "disabledJobs": [BACKFILL_JOB] } }),
        )
        .await;
        let router = stack.router();
        World { stack, router }
    }

    async fn ask(&self, method: &str, path: &str, body: Json) -> (u16, Json) {
        let request = Request::builder()
            .method(method)
            .uri(format!("/admin-api/{path}"))
            .header("content-type", "application/json")
            .body(if body.is_null() {
                Body::empty()
            } else {
                Body::from(body.to_string())
            })
            .unwrap();
        let answer = self.router.clone().oneshot(request).await.unwrap();
        let status = answer.status().as_u16();
        let body = axum::body::to_bytes(answer.into_body(), 1 << 22);
        let said = serde_json::from_slice(&body.await.unwrap());
        (status, said.unwrap_or(Json::Null))
    }

    async fn ok(&self, path: &str, body: Json) {
        let (status, said) = self.ask("POST", path, body).await;
        assert_eq!(status, 200, "{path}: {said}");
    }

    async fn create(&self, name: &str) {
        let body = json!({ "username": name, "invent": false,
            "credential": "none",
            "attributes": { "cn": name, "sn": name, "givenName": name,
                            "mail": format!("{name}@example.org") } });
        self.ok("users/create", body).await;
    }

    fn subject(&self, name: &str) -> String {
        let review = &self.stack.review;
        review.person("default", name, name).unwrap().0
    }

    fn row(&self, name: &str) -> Json {
        let rows = self.stack.review.rows.in_realm("default");
        rows.get(&self.subject(name)).unwrap_or(Json::Null)
    }

    /// Their row as it would be had they last been active days ago.
    fn idle(&self, name: &str, days: i64) {
        let mut row = self.row(name);
        row["last"] = json!(now_ms() - days * DAY_MS);
        row["tracked"] = row["last"].clone();
        row["basis"] = json!("sign-in");
        if num(&row, "disabledAt") > 0 {
            row["disabledAt"] = row["last"].clone();
        }
        let subject = self.subject(name);
        let rows = self.stack.review.rows.in_realm("default");
        rows.set(&subject, row);
        let refile = Filing {
            username: name.to_string(),
            ..Filing::default()
        };
        self.stack.review.file(&subject, &refile);
    }

    /// The people who were here before the index, all read.
    fn backfill(&self) {
        while self.stack.review.backfill()["done"] != true {}
    }

    async fn page(&self, query: &str) -> (Vec<String>, Json) {
        let path = format!("account-review?{query}");
        let (status, said) = self.ask("GET", &path, Json::Null).await;
        assert_eq!(status, 200, "{said}");
        let rows = said["rows"].as_array().unwrap().iter();
        let names = rows.map(|r| text(r, "username").to_string()).collect();
        (names, said)
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_list_is_read_a_page_at_a_time_and_follows_the_people() {
    let w = World::new(json!({ "dormantAfterDays": 30 })).await;
    for n in 0..5 {
        let name = format!("p{n}");
        w.create(&name).await;
        assert_eq!(w.row(&name)["basis"], "created", "filed when made");
        w.idle(&name, 100 - n);
    }
    w.create("dora").await;
    let (mut after, mut seen) = (String::new(), Vec::new());
    for _ in 0..3 {
        let (names, said) = w.page(&format!("per=2&after={after}")).await;
        seen.extend(names);
        after = text(&said, "next").replace('|', "%7C");
        assert_eq!(said["complete"], after.is_empty());
    }
    assert_eq!(seen, ["p0", "p1", "p2", "p3", "p4"], "the oldest first");
    assert!(after.is_empty());
    let (status, _) = w
        .ask("GET", "account-review?after=nothing", Json::Null)
        .await;
    assert_eq!(status, 400, "a cursor no page gave");
    let (status, _) =
        w.ask("GET", "account-review?list=nobody", Json::Null).await;
    assert_eq!(status, 400, "a list there is not");

    // One who is active again leaves the list, one disabled changes it, one
    // deleted leaves both.
    w.stack.review.note_activity("p0", "");
    w.ok("users/disable", json!({ "user": "p1" })).await;
    let gone = w.subject("p2");
    w.ok("users/delete", json!({ "user": "p2" })).await;
    assert_eq!(w.page("").await.0, ["p3", "p4"]);
    let rows = w.stack.review.rows.in_realm("default");
    assert!(!rows.has(&gone));
    assert!(num(&w.row("p1"), "disabledAt") > 0);
    w.idle("p1", 200);
    assert_eq!(w.page("list=disabled").await.0, ["p1"]);
    w.ok("users/enable", json!({ "user": "p1" })).await;
    assert!(w.page("list=disabled").await.0.is_empty());
    w.stack.stop().await;
}

/// What is put back with its unit is not remembered as noted.
#[tokio::test(flavor = "multi_thread")]
async fn activity_put_back_with_its_unit_is_noted_by_the_next_request() {
    let w = World::new(json!({})).await;
    w.create("dora").await;
    w.idle("dora", 50);
    let before = w.row("dora");
    for kept in [false, true] {
        let review = w.stack.review.clone();
        let act = async move { review.note_activity("dora", "") };
        w.stack.units.run("a sign-in", act, |()| kept).await;
        assert_eq!(w.row("dora") != before, kept);
    }
    // The second time that day nothing is written.
    let noted = w.row("dora");
    w.stack.review.note_activity("dora", "");
    w.stack.review.note_activity("nobody", "");
    assert_eq!(w.row("dora"), noted);
    w.stack.stop().await;
}

/// The sign-on session tells the review of its person through everything the
/// runtime puts between the two: when it starts, and when it is used.
#[tokio::test(flavor = "multi_thread")]
async fn a_sign_in_and_a_session_in_use_are_activity() {
    let w = World::new(json!({})).await;
    w.create("dora").await;
    w.idle("dora", 50);
    let idle = w.row("dora")["last"].clone();
    let sessions = w.stack.signin.sessions.clone();
    let cookie = tokio::task::spawn_blocking(move || {
        let mut response = sts_authn::ports::Response::default();
        let made = sessions.start_session(
            &mut response,
            "dora",
            &["pwd".to_string()],
            "1",
            "a test",
            &mut serde_json::Map::new(),
            None,
        );
        assert!(made.is_some());
        let pair = |line: &String| line.split(';').next().unwrap().to_string();
        let cookies: Vec<_> = response.cookies.iter().map(pair).collect();
        cookies.join("; ")
    });
    let cookie = cookie.await.unwrap();
    let signed_in = w.row("dora")["last"].clone();
    assert!(signed_in.as_i64() > idle.as_i64(), "{signed_in} {idle}");
    w.idle("dora", 50);
    let sessions = w.stack.signin.sessions.clone();
    let used = tokio::task::spawn_blocking(move || {
        let request = sts_authn::ports::Request {
            cookie,
            ..Default::default()
        };
        sessions.session_of(&request, false).is_some()
    });
    assert!(used.await.unwrap());
    let used = w.row("dora")["last"].clone();
    assert!(used.as_i64() > idle.as_i64(), "{used} {idle}");
    w.stack.stop().await;
}

/// People no row says anything of are filed by the backfill, once.
#[tokio::test(flavor = "multi_thread")]
async fn the_backfill_files_whoever_has_no_row() {
    let w = World::new(json!({})).await;
    w.create("dora").await;
    w.stack.review.forget(&w.subject("dora"));
    assert!(w.row("dora").is_null());
    w.backfill();
    assert_eq!(w.row("dora")["basis"], "created");
    assert_eq!(w.stack.review.backfill()["read"], 0, "done");
    w.stack.stop().await;
}

/// The settings of a delete that is not here are shown, and said not to do
/// anything.
#[tokio::test(flavor = "multi_thread")]
async fn a_delete_that_is_not_here_is_said_not_to_be() {
    let w = World::new(json!({ "deleteDormantAfterDays": 10 })).await;
    let (_, said) = w.page("").await;
    assert_eq!(said["deleteDormantAfterDays"], 10, "{said}");
    assert_eq!(said["deleting"], false, "{said}");
    let groups = said["settings"]["groups"].as_array().unwrap();
    let rows = groups
        .iter()
        .flat_map(|g| g["settings"].as_array().unwrap());
    let rows: Vec<&Json> = rows.collect();
    for (key, here) in [
        ("account.dormantAfterDays", true),
        ("account.deleteDormantAfterDays", false),
        ("account.deleteIncludes", false),
    ] {
        let row = rows.iter().find(|row| row["key"] == key).unwrap();
        let described = row["description"].as_str().unwrap();
        assert_eq!(!described.starts_with(NOT_HERE), here, "{described}");
    }
    w.stack.stop().await;
}

#[test]
fn two_copies_of_a_row_come_to_the_same_one() {
    let row = |last: i64, basis: &str, locked: i64, counted: i64| {
        json!({ "subject": "urn:uuid:a", "username": "dora", "last": last,
            "basis": basis, "tracked": last, "disabledAt": locked,
            "service": false, "shard": 1,
            "at": { "disabledAt": counted } })
    };
    let (mine, theirs) = (row(5, "created", 9, 1), row(8, "sign-in", 0, 2));
    let out = merge_activity(&mine, &theirs);
    assert_eq!(out, merge_activity(&theirs, &mine));
    assert_eq!(
        (&out["last"], &out["basis"]),
        (&json!(8), &json!("sign-in"))
    );
    assert_eq!(out["tracked"], 5, "the earlier");
    assert_eq!(out["disabledAt"], 0, "the lift was counted more");
    let tie = merge_activity(&row(5, "mfa", 9, 1), &row(5, "mfa", 0, 1));
    assert_eq!(tie["disabledAt"], 0, "a tie stands unlocked");
}
