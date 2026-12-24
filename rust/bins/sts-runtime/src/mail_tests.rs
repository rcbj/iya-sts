// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The mail channel over a started runtime: what a person is sent, in whose
//! words, and what is not sent (#444).

#![allow(clippy::unwrap_used)] // tests

use std::time::Duration;

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_core::realm;

use super::first_start::tests::{product, started, Scratch};
use super::operation_tests::{request, users, values, view};
use super::LiveDir;
use crate::stack::Stack;

fn development(mail: Json) -> Json {
    json!({
        "global": { "publicBaseUrl": "https://sts.example.org" },
        "persistence": { "mode": "memory", "atomicUnits": true },
        "mail": mail,
    })
}

fn made(stack: &Stack, name: &str, more: Json) {
    let mut attributes = json!({ "cn": name, "sn": name, "givenName": name,
                                 "mail": format!("{name}@example.org") });
    for (key, value) in more.as_object().into_iter().flatten() {
        attributes[key] = value.clone();
    }
    let (done, code) = users(
        stack,
        json!({ "action": "create", "username": name, "invent": false,
                "credential": "none", "attributes": attributes }),
    );
    assert_eq!(done["ok"], true, "{done} {code:?}");
}

/// How a person said they are to be written to.
fn chose(stack: &Stack, name: &str, how: &str) {
    wrote(stack, name, "stsMailEncryption", vec![how.to_string()]);
}

fn wrote(stack: &Stack, name: &str, attribute: &str, values: Vec<String>) {
    let _turn = stack.admin.a_turn();
    {
        let mut tree = stack.admin.dir.tree();
        let r = LiveDir::realm_index(&tree, realm::DEFAULT_ID).unwrap();
        let dn = tree.locate(r, name).unwrap().dn.clone();
        let chosen = [(attribute.to_string(), values)];
        assert!(tree.write_person_attributes(r, &dn, &chosen).unwrap());
    }
    // The next request reads the directory again, and what is only in this
    // copy of it goes.
    stack.admin.dir.write_back();
}

/// The messages to a person made of a template, once none is pending, with
/// what was captured of them.
async fn outbox(stack: &Stack, name: &str, template: &str) -> Vec<Json> {
    let settled = async {
        loop {
            tokio::task::yield_now().await;
            let all = view(stack, "getMailOutbox", "", &json!({ "q": name }));
            let rows = all.body["rows"].as_array().unwrap().clone();
            let ours: Vec<Json> = rows
                .into_iter()
                .filter(|row| row["template"] == template)
                .collect();
            if !ours.is_empty() && ours.iter().all(|r| r["state"] != "pending")
            {
                return ours;
            }
        }
    };
    let ours = tokio::time::timeout(Duration::from_secs(10), settled).await;
    let ours = ours.unwrap_or_else(|_| {
        let all = view(stack, "getMailOutbox", "", &json!({}));
        panic!("no {template} for {name}: {}", all.body)
    });
    let whole = |row: &Json| {
        let id = json!({ "message": row["id"] });
        view(stack, "getMailOutbox", "", &id).body["message"].clone()
    };
    ours.iter().map(whole).collect()
}

fn said(message: &Json) -> &str {
    message["text"].as_str().unwrap_or("")
}

#[tokio::test(flavor = "multi_thread")]
async fn a_message_is_in_the_words_of_who_reads_it() {
    let stack = started(development(json!({}))).await;
    made(&stack, "dora", json!({ "preferredLanguage": "es" }));
    made(&stack, "emil", json!({}));
    for name in ["dora", "emil"] {
        let sent = view(
            &stack,
            "sendMailTestMessage",
            "test",
            &json!({ "user": name }),
        );
        assert_eq!(sent.status, 200, "{}", sent.body);
    }
    let dora = outbox(&stack, "dora", "test-message").await;
    let emil = outbox(&stack, "emil", "test-message").await;
    assert_eq!((dora.len(), emil.len()), (1, 1));
    assert_eq!(dora[0]["state"], "captured", "{}", dora[0]);
    assert_eq!(dora[0]["to"], "dora@example.org");
    assert_eq!(
        (&dora[0]["lang"], &emil[0]["lang"]),
        (&json!("es"), &json!("en"))
    );
    for message in [&dora[0], &emil[0]] {
        assert!(said(message).contains("UTC"), "{message}");
        assert!(!said(message).contains("{"), "{message}");
    }

    let nobody = json!({ "user": "nobody-here" });
    let none = view(&stack, "sendMailTestMessage", "test", &nobody);
    assert_eq!(none.code, Some(codes::STS_MAIL_0027));
    let address = json!({ "user": "somebody@elsewhere.example" });
    let none = view(&stack, "sendMailTestMessage", "test", &address);
    assert_eq!(none.code, Some(codes::STS_MAIL_0027));
    stack.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn one_act_on_ones_credentials_is_one_message() {
    use crate::account_events::Change;
    let stack = started(development(json!({}))).await;
    made(&stack, "opal", json!({}));
    let change = |kind: &str| {
        Change::Credential(json!({
            "username": "opal", "credentialType": kind,
            "changeType": "delete", "initiatingEntity": "admin",
            "friendlyName": "<b>the blue one</b>" }))
    };
    let signals = stack.signals.clone();
    for kind in ["app", "fido2-roaming", "app"] {
        signals.say(change(kind));
    }
    let told = outbox(&stack, "opal", "credential-changed").await;
    assert_eq!(told.len(), 1, "{told:?}");
    let name = "<b>the blue one</b>";
    assert_eq!(said(&told[0]).matches(name).count(), 2, "{}", told[0]);
    let html = told[0]["html"].as_str().unwrap();
    assert!(!html.contains("<b>the blue"), "{html}");

    // What is taken back is not told, and what the service did is not.
    let units = stack.units.clone();
    let undone = async {
        signals.say(change("yubiotp"));
        signals.say(change("app"));
    };
    let undone = units.run("a test", undone, |()| false).await;
    assert!(!matches!(undone, sts_core::unit::Ended::Committed(())));
    tokio::time::sleep(Duration::from_millis(400)).await;
    let told = outbox(&stack, "opal", "credential-changed").await;
    assert_eq!(told.len(), 1, "{told:?}");
    stack.stop().await;
}

// A notice that could not be made does not stand in the way of the next.
#[tokio::test(flavor = "multi_thread")]
async fn a_notice_nobody_could_make_does_not_silence_the_next() {
    use crate::account_events::Change;
    let stack = started(development(json!({}))).await;
    made(&stack, "opal", json!({}));
    let change = |kind: &str| {
        Change::Credential(json!({
            "username": "opal", "credentialType": kind,
            "changeType": "delete", "initiatingEntity": "admin" }))
    };
    // A thread of its own has no runtime to tell it on.
    let (signals, lost) = (stack.signals.clone(), change("app"));
    std::thread::spawn(move || signals.say(lost))
        .join()
        .unwrap();
    stack.signals.say(change("fido2-roaming"));
    let told = outbox(&stack, "opal", "credential-changed").await;
    assert_eq!(told.len(), 1, "{told:?}");
    stack.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_administrators_link_is_mailed_and_not_shown() {
    let stack = started(development(json!({}))).await;
    made(&stack, "rae", json!({}));
    let (done, code) = users(
        &stack,
        json!({ "action": "issue-activation", "user": "rae",
                "deliver": "mail" }),
    );
    assert_eq!(done["ok"], true, "{done} {code:?}");
    let mailed = outbox(&stack, "rae", "account-activation").await;
    let link = said(&mailed[0]).split("#token=").nth(1);
    let link = link.unwrap_or_else(|| panic!("{}", mailed[0]));
    let token = link.split_whitespace().next().unwrap();
    assert!(token.len() > 20, "{link}");
    assert!(!done.to_string().contains(token), "{done}");

    // An address an administrator gave counts as verified, until it does not.
    let body = json!({ "user": "rae" });
    let asked = view(&stack, "sendMailVerificationLink", "verify", &body);
    assert_eq!(asked.body["verified"], true, "{}", asked.body);
    wrote(&stack, "rae", "stsMailVerified", Vec::new());
    let asked = view(&stack, "sendMailVerificationLink", "verify", &body);
    assert_eq!(asked.status, 200, "{}", asked.body);
    let mailed = outbox(&stack, "rae", "address-verification").await;
    let text = said(&mailed[0]);
    assert!(text.contains(sts_mail::uses::VERIFY_PATH), "{text}");
    let token = text.split("#token=").nth(1).unwrap();
    let token = token.split_whitespace().next().unwrap();
    let held = values(&stack, "rae", "stsMailVerifyToken");
    assert!(held.len() == 1 && !held[0].contains(token), "{held:?}");
    let bound = format!("{token}\nrae@example.org");
    assert!(sts_crypto::secrets::verify_secret(&bound, &held[0]));
    stack.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_address_that_moved_is_told_to_the_one_before() {
    let stack = started(development(json!({}))).await;
    made(&stack, "vic", json!({}));
    let body = json!({ "user": "vic", "mail": "vic@new.example" });
    let ports = &stack.admin.services.setup_ports;
    let set = request(&stack, || ports.person_act("set-mail", &body, None));
    assert_eq!(set.unwrap().status, 200);
    let told = outbox(&stack, "vic", "address-changed").await;
    assert_eq!(told.len(), 1, "{told:?}");
    assert_eq!(told[0]["to"], "vic@example.org");
    assert!(said(&told[0]).contains("vic@new.example"), "{}", told[0]);
    stack.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_relay_is_given_the_message_once() {
    let scratch = Scratch::new("mail-relay");
    let peer = crate::smtp::tests::peer();
    let (port, _tasks) = crate::smtp::tests::listening(&peer).await;
    let ca = scratch.0.join("ca.pem");
    std::fs::write(&ca, &peer.certificate.cert_pem).unwrap();
    let stack = started(development(json!({
        "transport": "smtp", "from": "sts@example.org",
        "smtpHost": "127.0.0.1", "smtpPort": port, "smtpAuth": "none",
        "smtpServerName": "localhost", "smtpCaFile": ca })))
    .await;
    made(&stack, "sol", json!({ "preferredLanguage": "ar" }));
    made(&stack, "tam", json!({}));
    request(&stack, || chose(&stack, "tam", "openpgp"));
    let to = |name| json!({ "user": name });
    let sent = view(&stack, "sendMailTestMessage", "test", &to("sol"));
    assert_eq!(sent.status, 200, "{}", sent.body);
    let sent = outbox(&stack, "sol", "test-message").await;
    assert_eq!(sent[0]["state"], "sent", "{}", sent[0]);
    // Its words are gone from here once it is.
    assert!(said(&sent[0]).is_empty(), "{}", sent[0]);
    let told = peer.told.lock().unwrap().clone();
    let count = |line: &str| told.iter().filter(|l| *l == line).count();
    assert_eq!(count("RCPT TO:<sol@example.org>"), 1, "{told:?}");
    assert_eq!(count("DATA"), 1);

    // Who chose to be written to under a key is not written to without one.
    let no = view(&stack, "sendMailTestMessage", "test", &to("tam"));
    assert_eq!(no.status, 400, "{}", no.body);
    assert!(!peer.told.lock().unwrap().iter().any(|l| l.contains("tam@")));
    stack.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_product_service_with_no_transport_says_so() {
    let scratch = Scratch::new("mail-none");
    let stack = started(product(&scratch.0)).await;
    made(&stack, "uma", json!({}));
    let uma = json!({ "user": "uma" });
    let shown = view(&stack, "getMail", "", &json!({}));
    assert_eq!(shown.body["available"], false, "{}", shown.body);
    let no = view(&stack, "sendMailTestMessage", "test", &uma);
    assert_eq!(no.code, Some(codes::STS_MAIL_0001), "{}", no.body);
    let no = view(&stack, "sendMailVerificationLink", "verify", &uma);
    assert_eq!(no.code, Some(codes::STS_MAIL_0032), "{}", no.body);

    let none = json!({ "template": "no-such-message" });
    let none = view(&stack, "getMail", "", &none);
    assert_eq!(none.status, 404);
    let own = json!({ "template": "test-message", "lang": "en",
        "subject": "{{username}}", "text": "At {{when}}: {{secret}}",
        "html": "<p>{{when}}</p>" });
    let no = view(&stack, "saveMailTemplate", "save-template", &own);
    assert_eq!(no.status, 400, "{}", no.body);
    let own = json!({ "template": "test-message", "lang": "en",
        "subject": "To {{username}}", "text": "At {{when}}",
        "html": "<p>{{when}}</p>" });
    let saved = view(&stack, "saveMailTemplate", "save-template", &own);
    assert_eq!(saved.status, 200, "{}", saved.body);
    let named = json!({ "template": "test-message", "lang": "en" });
    let back = view(&stack, "resetMailTemplate", "reset-template", &named);
    assert_eq!(back.status, 200, "{}", back.body);
    let twice = view(&stack, "resetMailTemplate", "reset-template", &named);
    assert_eq!(twice.code, Some(codes::STS_MAIL_0017));
    stack.stop().await;
}
