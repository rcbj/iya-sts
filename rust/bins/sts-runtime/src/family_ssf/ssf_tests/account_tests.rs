// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A person's own security events, and their choice of whether RISC events
//! of their account are shared, at `/account-api/signals`.

use super::claim_tests::Browser;
use super::*;

const PUBLIC: &str = "http://sts.example";

fn public(units: bool, mut more: Json) -> Json {
    more["global"] = json!({ "publicBaseUrl": PUBLIC });
    more["adminApi"] = json!({ "authRequired": false });
    in_units(units, more)
}

fn audited(on: &Service, action: &str) -> Vec<Json> {
    let rows = on.stack.audit.list();
    rows.iter()
        .map(|row| serde_json::to_value(row).unwrap())
        .filter(|row| row["action"] == action)
        .collect()
}

async fn the_choice(units: bool) {
    let on = Service::start(public(units, json!({}))).await;
    let ann = Browser::portal(&on, "default", "ann").await;
    let (status, shown) = ann.ask("GET", "/signals", None).await;
    assert_eq!(status, 200, "{shown}");
    let chosen = &shown["participation"];
    assert_eq!(chosen["state"], "opt-in", "{shown}");
    assert_eq!(chosen["moves"], json!(["optOutInitiated"]));
    assert_eq!((&shown["page"], &shown["pages"]), (&json!(1), &json!(1)));
    // Not a move from here, and nothing is written of it.
    let asked = |act: &str| Some(json!({ "move": act }));
    let (status, no) = ann.ask("POST", "/signals", asked("optIn")).await;
    assert_eq!(status, 409, "{no}");
    let (status, no) = ann.ask("POST", "/signals", asked("optOut")).await;
    assert_eq!(status, 400, "{no}");
    let mut said = Vec::new();
    for (act, state, next) in [
        ("optOutInitiated", "opt-out-initiated", "optOutCancelled"),
        ("optOutCancelled", "opt-in", "optOutInitiated"),
    ] {
        let (status, done) = ann.ask("POST", "/signals", asked(act)).await;
        assert_eq!(status, 200, "{done}");
        assert_eq!(done["ok"], true);
        said.push(done["message"].as_str().unwrap().to_string());
        let (_, shown) = ann.ask("GET", "/signals", None).await;
        assert_eq!(shown["participation"]["state"], state, "{shown}");
        assert_eq!(shown["participation"]["moves"], json!([next]));
        let rows = audited(&on, &format!("portal.risc.{act}"));
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert_eq!(rows[0]["actor"], "ann", "{}", rows[0]);
        assert_eq!(rows[0]["category"], "signals");
    }
    assert_ne!(said[0], said[1]);
    // It is that account's choice and nobody else's.
    let ben = Browser::portal(&on, "default", "ben").await;
    let (_, shown) = ben.ask("GET", "/signals", None).await;
    assert_eq!(shown["participation"]["state"], "opt-in", "{shown}");
    on.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_person_chooses_whether_events_of_them_are_shared() {
    the_choice(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_person_chooses_so_in_one_unit_of_work() {
    the_choice(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_choice_nothing_records_is_said_to_be_none() {
    let more = json!({ "ssf": { "enabled": false } });
    let on = Service::start(public(false, more)).await;
    let ann = Browser::portal(&on, "default", "ann").await;
    let (_, shown) = ann.ask("GET", "/signals", None).await;
    assert_eq!(shown["incomplete"], true, "{shown}");
    let body = Some(json!({ "move": "optOutInitiated" }));
    let (status, no) = ann.ask("POST", "/signals", body).await;
    assert_eq!((status, &no["ok"]), (503, &json!(false)), "{no}");
    on.stop().await;

    let more = json!({ "risc": { "enabled": false } });
    let on = Service::start(public(false, more)).await;
    let ann = Browser::portal(&on, "default", "ann").await;
    let (_, shown) = ann.ask("GET", "/signals", None).await;
    assert_eq!(shown["participation"], Json::Null, "{shown}");
    let body = Some(json!({ "move": "optOutInitiated" }));
    let (status, no) = ann.ask("POST", "/signals", body).await;
    assert_eq!(status, 409, "{no}");
    on.stop().await;
}

/// The portal's receiver takes every event of the realm; a person is shown
/// those that name them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_person_is_shown_the_events_about_them_alone() {
    let on = Service::start(public(false, json!({}))).await;
    let ann = Browser::portal(&on, "default", "ann").await;
    let ben = Browser::portal(&on, "default", "ben").await;
    let inbox = on.stack.handles.handle_for("ssf_receivers.inbox").unwrap();
    for (at, who) in [(1, "ann"), (2, "ben"), (3, "ann")] {
        let jti = format!("event-{at}");
        let entry = json!({
            "jti": jti, "at": format!("2026-12-23T00:00:0{at}.000Z"),
            "surface": "user-portal", "stream": "s", "verified": true,
            "claims": {
                "jti": jti, "iss": PUBLIC, "aud": "sts-user-portal",
                "sub_id": { "format": "email",
                            "email": format!("{who}@example.com") },
                "events": { (DISABLED): { "reason": "hijacking" } },
            },
            "reactions": [{ "event": "account-disabled", "observed": true }],
        });
        inbox
            .access
            .restore("default", &format!("user-portal|{jti}"), entry);
    }
    // Their signing in is an event about them too, and may be there.
    let disabled = |shown: &Json| -> Vec<Json> {
        let rows = shown["rows"].as_array().unwrap().iter();
        rows.filter(|row| row["type"] == DISABLED)
            .cloned()
            .collect()
    };
    let names = |shown: &Json| -> Vec<String> {
        let rows = disabled(shown);
        rows.iter()
            .map(|row| row["at"].as_str().unwrap()[17..19].to_string())
            .collect()
    };
    let (_, mine) = ann.ask("GET", "/signals?page=9", None).await;
    assert_eq!(names(&mine), ["03", "01"], "{mine}");
    let row = &disabled(&mine)[0];
    assert_eq!(row["vocabulary"], "RISC", "{row}");
    let reaction = json!({ "failed": false, "skipped": "",
                           "observed": true, "ended": 0 });
    assert_eq!(row["reactions"], json!([reaction]));
    let (_, theirs) = ben.ask("GET", "/signals", None).await;
    assert_eq!(names(&theirs), ["02"], "{theirs}");
    on.stop().await;
}
