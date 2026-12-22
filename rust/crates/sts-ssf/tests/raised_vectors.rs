// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Which act raises which event to whom, against Node's
//! (`tests/tools/ssf-raised-vectors.js`). Compares nothing without
//! `STS_CRYPTO_VECTORS`.

#![allow(clippy::unwrap_used)] // a test file

mod common;

use std::sync::{Barrier, Mutex};

use common::{b, count_of, list, s, strings, vectors, Tally, TestWorld};
use indexmap::IndexMap;
use serde_json::{json, Value as Json};
use sts_credentials::js::Object;
use sts_ssf::account_signals::{self as account, CertificateNames, Raised};
use sts_ssf::application_sessions::{
    self as sessions, GrantBy, HeldSession, Scope, SessionsHeld,
};
use sts_ssf::owner::{ReceiverApp, Receivers};
use sts_ssf::register::StoreError;
use sts_ssf::service_signals::{
    self as service, Became, Because, CertificateNotice, Hierarchy, Holder,
    KeyEvent,
};

type Answer<T> = Result<T, StoreError>;

fn object(v: &Json) -> Object {
    v.as_object().cloned().unwrap_or_default()
}

// ---- who an application's stream is about --------------------------------

struct Apps<'a>(&'a Json);

impl Receivers for Apps<'_> {
    fn application(&self, principal: &str) -> Answer<Option<ReceiverApp>> {
        if principal == "unreadable" {
            return Err(StoreError("the register is away".into()));
        }
        Ok(self.0.get(principal).map(|app| ReceiverApp {
            identifier: s(&app["identifier"]).into(),
            names: strings(&app["names"]),
            kinds: strings(&app["kinds"]),
            ..ReceiverApp::default()
        }))
    }
}

#[derive(Default)]
struct Sessions {
    world: Json,
    ended: Mutex<IndexMap<String, Object>>,
    unreadable: bool,
}

fn session_of(row: &Json) -> HeldSession {
    HeldSession {
        id: s(&row["id"]).into(),
        username: s(&row["user"]["username"]).into(),
        subject_id: s(&row["subjectId"]).into(),
        chosen: row["chosen"] != json!(false),
        expires_ms: row["expires"].as_f64().unwrap_or(0.0),
        row: object(row),
    }
}

impl SessionsHeld for Sessions {
    fn held_under(&self, name: &str, id: &str) -> Answer<Vec<HeldSession>> {
        if self.unreadable {
            return Err(StoreError("the sessions are away".into()));
        }
        Ok(list(&self.world["live"])
            .iter()
            .map(session_of)
            .filter(|one| one.username == name || one.subject_id == id)
            .collect())
    }

    fn by_id(&self, id: &str) -> Answer<Option<HeldSession>> {
        let mut all = list(&self.world["live"]).iter().map(session_of);
        Ok(all.find(|one| one.id == id))
    }

    fn grant_client(&self, by: GrantBy<'_>) -> Answer<Option<String>> {
        let id = match by {
            GrantBy::Id(id) => id,
            GrantBy::TokenJti("t1") => "g1",
            GrantBy::TokenJti(_) => return Ok(None),
        };
        let found = list(&self.world["grants"])
            .iter()
            .find(|one| s(&one["id"]) == id);
        Ok(found.map(|one| s(&one["identifier"]).to_string()))
    }

    fn has_live_grant(&self, client: &str, name: &str) -> Answer<bool> {
        Ok(list(&self.world["grants"]).iter().any(|one| {
            s(&one["identifier"]) == client
                && s(&one["username"]) == name
                && b(&one["live"])
        }))
    }

    fn account_of(&self, subject: &Json) -> Answer<String> {
        let phone = s(&subject["phone_number"]);
        let uri = s(&subject["uri"]);
        Ok(if phone.is_empty() {
            uri.strip_prefix("acct:").unwrap_or(uri).to_string()
        } else {
            phone.to_string()
        })
    }

    fn person_by_mail(&self, mail: &str) -> Answer<String> {
        let known = mail == "alice@example.com";
        Ok(if known { "alice" } else { "" }.to_string())
    }

    fn ended(&self, id: &str) -> Answer<Option<Object>> {
        Ok(self.ended.lock().unwrap().get(id).cloned())
    }

    fn ended_under(&self, key: &str) -> Answer<Vec<Object>> {
        let ended = self.ended.lock().unwrap();
        Ok(ended
            .values()
            .filter(|row| {
                sessions::person_keys(s(&row["username"]), s(&row["subjectId"]))
                    .iter()
                    .any(|one| one == key)
            })
            .cloned()
            .collect())
    }

    fn change_ended(
        &self,
        id: &str,
        work: &mut dyn FnMut(&mut Option<Object>),
    ) -> Answer<()> {
        let mut ended = self.ended.lock().unwrap();
        let mut row = ended.get(id).cloned();
        work(&mut row);
        if let Some(row) = row {
            ended.insert(id.to_string(), row);
        }
        Ok(())
    }

    fn keep_ended(&self, keep: usize) -> Answer<()> {
        let mut ended = self.ended.lock().unwrap();
        while ended.len() > keep {
            ended.shift_remove_index(0);
        }
        Ok(())
    }
}

fn world_of(all: &Json, how: &Json) -> TestWorld {
    let mut world = TestWorld::new(all, how, false);
    world.names = all["raised"]["scoped"]["people"].clone();
    world
}

#[test]
fn an_applications_stream_is_about_its_own() {
    let Some(all) = vectors() else { return };
    let v = &all["raised"]["scoped"];
    let mut t = Tally::default();
    let apps = Apps(&v["apps"]);
    let mut held = Sessions::default();
    let mut run = 0;
    for one in list(&v["noted"]) {
        if count_of(&one["run"]) != run {
            run = count_of(&one["run"]);
            held = Sessions::default();
        }
        let mut world = world_of(&all, one);
        world.now_ms = count_of(&one["now"]);
        let session = session_of(&one["session"]);
        sessions::note_ended(world.world(), &held, &session).unwrap();
        let row = held.ended(&session.id).unwrap();
        t.value(&one.to_string(), &json!(row), &one["row"]);
    }
    for case in list(&v["cases"]) {
        let mut world = world_of(&all, case);
        world.now_ms = count_of(&case["now"]);
        let held = Sessions {
            world: case["world"].clone(),
            ended: Mutex::new(
                list(&case["world"]["ended"])
                    .iter()
                    .map(|row| (s(&row[0]).into(), object(&row[1])))
                    .collect(),
            ),
            unreadable: false,
        };
        for one in list(&case["asked"]) {
            let ours = match sessions::scope(
                world.world(),
                &apps,
                &held,
                &object(&one["record"]),
                Some(&one["subject"]),
            ) {
                Scope::NotScoped => json!("none"),
                Scope::In => json!(true),
                Scope::Out => json!(false),
            };
            let what = format!("{one} in {}", case["world"]);
            t.json(&what, &ours, &one["scope"]);
        }
    }
    t.done("who a stream is about");
}

#[test]
fn what_cannot_be_read_is_withheld() {
    let apps = json!({ "rp-1": { "identifier": "rp-1" } });
    let over = json!({ "over": {
        "ssf.applicationStreamScope": "active-sessions" } });
    let world = TestWorld::new(&json!({}), &over, false);
    let subject = json!({ "format": "iss_sub", "iss": "x",
        "sub": "urn:uuid:00000000-0000-4000-8000-00000000000a" });
    for by in ["unreadable", "rp-1"] {
        let held = Sessions {
            unreadable: true,
            ..Sessions::default()
        };
        let record = object(&json!({ "createdBy": by }));
        let said = sessions::scope(
            world.world(),
            &Apps(&apps),
            &held,
            &record,
            Some(&subject),
        );
        assert_eq!(said, Scope::Out, "{by}");
    }
}

#[test]
fn a_session_ended_twice_at_once_keeps_every_party() {
    let held = Sessions::default();
    let gate = Barrier::new(16);
    std::thread::scope(|scope| {
        for i in 0..16 {
            let (held, gate) = (&held, &gate);
            scope.spawn(move || {
                let world = TestWorld::new(&json!({}), &json!({}), false);
                let mut clients = Object::new();
                clients.insert(format!("rp-{i}"), json!({}));
                let session = HeldSession {
                    id: "s".into(),
                    username: "alice".into(),
                    row: object(&json!({ "oidcClients": clients })),
                    ..HeldSession::default()
                };
                gate.wait();
                sessions::note_ended(world.world(), held, &session).unwrap();
            });
        }
    });
    let row = held.ended("s").unwrap().unwrap();
    assert_eq!(list(&row["parties"]).len(), 16);
}

// ---- the acts on an account ----------------------------------------------

fn raised_of(act: &str, notice: &Object, names: &CertificateNames) -> Raised {
    match act {
        "credentialChanged" => account::credential_changed(notice),
        "certificateChanged" => account::certificate_changed(notice, names),
        "credentialChangeRequired" => {
            account::credential_change_required(notice)
        }
        "recoveryActivated" => account::recovery_activated(notice),
        "credentialCompromised" => account::credential_compromised(notice),
        "optOutMoved" => account::opt_out_moved(notice),
        "deviceEvent" => account::device_event(notice),
        "sessionsRevoked" => account::sessions_revoked(notice),
        "claimsChanged" => account::claims_changed(notice),
        "claimsFanOut" => account::claims_fan_out(notice),
        "assuranceChanged" => account::assurance_changed(notice),
        "applicationPurged" => account::application_purged(notice),
        "recoveryInformationChanged" => {
            account::recovery_information_changed(notice)
        }
        other => panic!("{other}"),
    }
}

#[test]
fn an_act_raises_what_node_raises() {
    let Some(all) = vectors() else { return };
    let v = &all["raised"]["account"];
    let mut t = Tally::default();
    for one in list(&v["acts"]) {
        let names = CertificateNames {
            issuer: s(&one["names"]["issuer"]).into(),
            serial: s(&one["names"]["serial"]).into(),
            subject: String::new(),
        };
        let raised = raised_of(s(&one["act"]), &object(&one["notice"]), &names);
        let what = one.to_string();
        let ours = json!([[raised.signal.emitter(), raised.notice]]);
        t.value(&what, &ours, &one["raised"]);
        let mail: Vec<Json> = raised
            .mail
            .iter()
            .map(|mail| json!([mail.act, mail.notice]))
            .collect();
        t.value(&what, &json!(mail), &one["mailed"]);
    }
    use account::credential_type as kind;
    let types = json!({
        "KEY_CREDENTIAL_TYPE": account::key_credential_type(""),
        "PLATFORM_KEY_CREDENTIAL_TYPE":
            account::key_credential_type("platform"),
        "TOTP_CREDENTIAL_TYPE": kind::TOTP,
        "EMAIL_OTP_CREDENTIAL_TYPE": kind::EMAIL_OTP,
        "HOTP_CREDENTIAL_TYPE": kind::HOTP,
        "YUBIOTP_CREDENTIAL_TYPE": kind::YUBIOTP,
        "SELF_ISSUED_KEY_CREDENTIAL_TYPE": kind::SELF_ISSUED_KEY,
        "ACME_EAB_KEY_CREDENTIAL_TYPE": kind::ACME_EAB_KEY,
        "HOBA_KEY_CREDENTIAL_TYPE": kind::HOBA_KEY,
        "KERBEROS_KEY_CREDENTIAL_TYPE": kind::KERBEROS_KEY,
        "CLIENT_SECRET_CREDENTIAL_TYPE": kind::CLIENT_SECRET,
        "JWK_CREDENTIAL_TYPE": kind::JWK,
        "SPIFFE_REGISTRATION_CREDENTIAL_TYPE": kind::SPIFFE_REGISTRATION,
    });
    t.value("types", &types, &v["types"]);
    t.done("acts on an account");
}

// ---- the service's own acts ----------------------------------------------

struct Pki<'a> {
    rows: &'a Json,
    root: String,
    revoked: Vec<String>,
}

impl Hierarchy for Pki<'_> {
    fn root_serial(&self) -> Answer<String> {
        Ok(self.root.clone())
    }

    fn row(&self, scope: &str) -> Answer<Object> {
        Ok(self.rows.get(scope).map(object).unwrap_or_default())
    }

    fn scopes(&self) -> Answer<Vec<String>> {
        Ok(object(self.rows).keys().cloned().collect())
    }

    fn is_revoked(
        &self,
        scope: &str,
        use_case: &str,
        serial: &str,
    ) -> Answer<bool> {
        let serial = service::normal_serial(serial);
        Ok(self
            .revoked
            .contains(&format!("{scope}|{use_case}|{serial}")))
    }

    fn names_in(&self, pem: &str) -> CertificateNames {
        CertificateNames {
            subject: if pem.starts_with("named ") {
                format!("CN={pem}")
            } else {
                String::new()
            },
            ..CertificateNames::default()
        }
    }

    fn slot_holder(&self, slot: &Json) -> Option<Holder> {
        match s(slot).split_once(':')? {
            ("person", id) => Some(Holder::Person(id.into())),
            (_, id) => Some(Holder::Application(id.into())),
        }
    }

    fn realm_of(&self, scope: &str) -> Option<String> {
        match scope {
            "" => Some("default".into()),
            "acme" => Some("acme".into()),
            _ => None,
        }
    }

    fn name_in(&self, realm: &str, subject: &str) -> Answer<String> {
        let known = subject == "sub-alice";
        Ok(if known {
            format!("alice@{realm}")
        } else {
            String::new()
        })
    }
}

fn because_of(v: &Json) -> Because {
    Because {
        via: s(&v["via"]).into(),
        reason: s(&v["reason"]).into(),
        reason_admin: s(&v["reasonAdmin"]).into(),
    }
}

fn told(
    pki: &Pki<'_>,
    notices: &[CertificateNotice],
    because: &Because,
) -> Json {
    let mut out = Vec::new();
    for notice in notices {
        let Some((realm, raised)) = service::told_of(pki, notice, because)
        else {
            continue;
        };
        assert_eq!(
            raised.len() > 1,
            notice.became == Became::Revoked { compromised: true }
        );
        for one in raised {
            let act = match one.notice.get("act") {
                None => "credentialChanged",
                Some(_) => "credentialCompromised",
            };
            let mut said = one.notice;
            said.shift_remove("act");
            said.shift_remove("values");
            out.push(json!({ "realm": realm, "act": act, "notice": said }));
        }
    }
    out.into()
}

fn keys_of(events: &[KeyEvent]) -> Json {
    events
        .iter()
        .map(|one| {
            json!({ "realm": one.realm, "kind": one.kind,
                    "notice": one.notice })
        })
        .collect()
}

#[test]
fn an_authority_tells_those_under_it() {
    let Some(all) = vectors() else { return };
    let v = &all["raised"]["service"];
    let mut t = Tally::default();
    for (at, run) in list(&v["runs"]).iter().enumerate() {
        let now = count_of(&run["now"]);
        let mut pki = Pki {
            rows: &run["before"],
            root: "01".into(),
            revoked: strings(&run["revoked"]),
        };
        for one in list(&run["holdings"]) {
            let held = service::holdings_of(
                &pki,
                s(&one["scope"]),
                one["use"].as_str(),
                now,
            );
            let ours: Vec<Json> = held
                .unwrap()
                .iter()
                .map(|h| {
                    let mut row = json!({ "scope": h.scope,
                        "useCase": h.use_case, "username": h.username,
                        "kind": if h.slot.is_some() { "slot" }
                            else { "pair" },
                        "slotKey": h.slot.clone().unwrap_or_default(),
                        "serialHex": h.serial, "issuer": h.issuer,
                        "chain": h.chain });
                    if let Some(id) = &h.application {
                        row["application"] = id.as_str().into();
                    }
                    row
                })
                .collect();
            t.value(&format!("run {at} {one}"), &json!(ours), &one["held"]);
        }
        for one in list(&run["revocations"]) {
            let reason = s(&one["reason"]);
            let (tier, notices) = service::ca_revoked(
                &pki,
                s(&one["scope"]),
                s(&one["ca"]),
                s(&one["serial"]),
                reason,
                now,
            )
            .unwrap();
            let because = Because {
                reason: reason.into(),
                ..because_of(&one["because"])
            };
            let what = format!("run {at} {one}");
            let ours = json!({ "tier": tier, "people": notices.len() });
            t.value(&what, &ours, &one["answer"]);
            t.value(&what, &told(&pki, &notices, &because), &one["told"]);
        }
        let scopes = strings(&run["scopes"]);
        let before =
            service::snapshot(&pki, &scopes, run["use"].as_str(), now).unwrap();
        pki.rows = &run["after"];
        pki.root = s(&run["root"]).into();
        let changed = service::hierarchy_changed(&pki, &before).unwrap();
        let node = &run["changed"];
        let what = format!("run {at} {node}");
        t.json(
            &what,
            &json!([changed.updated, changed.revoked]),
            &json!([node["answer"]["updated"], node["answer"]["revoked"]]),
        );
        let because = because_of(&run["because"]);
        let ours = told(&pki, &changed.notices, &because);
        t.value(&what, &ours, &node["told"]);
        t.value(&what, &keys_of(&changed.spiffe), &node["keys"]);
    }
    let realms = ["default".to_string(), "acme".to_string()];
    for one in list(&v["keyed"]) {
        let ours = service::key_changed(
            &realms,
            "default",
            "jose",
            s(&one["realm"]),
            &object(&one["notice"]),
        );
        t.value(&one.to_string(), &keys_of(&ours), &one["keys"]);
    }
    t.done("acts of the service's own");
}
