// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Shared Signals, CAEP and RISC against Node: `ssf-node.json`, which
//! `tests/tools/ssf-vectors.js` writes.
//!
//! * every subject held, keyed and described the same, and every person in
//!   every format;
//! * every event's payload written and held the same;
//! * a SET's claims the same, and one Node signed verified here;
//! * every document held to the model the same;
//! * every run of the two registers the same at every step: the answer, the
//!   audit rows, and the whole register after it;
//! * every pair of rows merged the same, whichever is asked.
//!
//! The directory is `STS_CRYPTO_VECTORS`, never committed. With it unset
//! this test says so and passes.

#![allow(clippy::unwrap_used)] // a test file

mod common;

use common::{b, count_of, list, s, strings, vectors, Tally, TestWorld};
use serde_json::{json, Value as Json};
use sts_credentials::js::Object;
use sts_ssf::caep::{
    self, AttributeClaim, ClaimFacts, ClaimSource, ClaimsMoved, EntryFacts,
    Principal, SessionNotice,
};
use sts_ssf::events;
use sts_ssf::model::{self, Holding};
use sts_ssf::register::Rows;
use sts_ssf::risc::{
    self, AccountDue, AccountNotice, ActContext, EntryNotice, EntryReader,
    Gate, Risc, Write,
};
use sts_ssf::set::{self, OwnKeys, SetSigner, Signing, Statement};
use sts_ssf::subjects::{self, PersonFacts};

fn object(v: &Json) -> Object {
    v.as_object().cloned().unwrap_or_default()
}

// ---- subjects ------------------------------------------------------------

#[test]
fn subjects_match_node() {
    let Some(all) = vectors() else { return };
    let v = &all["subjects"];
    let mut t = Tally::default();
    let names: Vec<&str> =
        subjects::formats().iter().map(|f| f.format).collect();
    t.json("formats", &json!(names), &v["formats"]);
    t.json("person", &json!(subjects::person_formats()), &v["person"]);
    let critical = ["user".to_string(), "tenant".to_string()];
    for one in list(&v["held"]) {
        let subject = &one["subject"];
        let what = subject.to_string();
        let whole = subjects::validate_subject_id(subject, "sub_id", &[]);
        t.json(&what, &json!(whole.errors), &one["errors"]);
        t.json(&what, &json!(whole.ok()), &one["ok"]);
        t.json(&what, &json!(whole.complex), &one["complex"]);
        t.json(&what, &json!(whole.format), &one["format"]);
        let strict = subjects::validate_subject_id(subject, "x", &critical);
        t.json(&what, &json!(strict.errors), &one["critical"]);
        let simple = subjects::validate_subject(subject, "subject");
        t.json(&what, &json!(simple.errors), &one["simple"]);
        t.json(&what, &json!(simple.format), &one["simpleFormat"]);
        t.json(&what, &json!(subjects::subject_key(subject)), &one["key"]);
        let said = subjects::describe_subject(subject);
        t.json(&what, &json!(said), &one["described"]);
        let id = subjects::application_id_of(subject);
        t.json(&what, &json!(id), &one["application"]);
    }
    for one in list(&v["users"]) {
        let world = TestWorld::new(&all, &json!({}), b(&one["invents"]));
        let facts = PersonFacts {
            mail: s(&one["facts"]["mail"]).into(),
            phone: s(&one["facts"]["phone"]).into(),
            did: s(&one["facts"]["did"]).into(),
            subject: s(&one["facts"]["subject"]).into(),
        };
        let ours = subjects::subject_for_user(
            world.world(),
            s(&one["name"]),
            s(&one["format"]),
            s(&all["issuer"]),
            &facts,
        );
        t.json(&one.to_string(), &ours, &one["subject"]);
    }
    for one in list(&v["applications"]) {
        let (id, session) = (s(&one["id"]), s(&one["session"]));
        let ours = subjects::application_subject(id, session);
        t.json(id, &json!(ours), &one["application"]);
        let ours = subjects::workload_subject(id, session);
        t.json(id, &json!(ours), &one["workload"]);
    }
    t.done("subjects");
}

// ---- events --------------------------------------------------------------

#[test]
fn events_match_node() {
    let Some(all) = vectors() else { return };
    let v = &all["events"];
    let mut t = Tally::default();
    let ours: Vec<Json> = events::all()
        .iter()
        .map(|e| {
            json!({ "uri": e.uri, "name": e.name, "family": e.family,
                    "subject": e.subject })
        })
        .collect();
    t.json("catalogue", &json!(ours), &v["catalogue"]);
    for one in list(&v["generated"]) {
        let world = TestWorld::new(&all, one, false);
        let ours =
            events::generate(world.world(), s(&one["uri"]), &one["values"]);
        t.json(&one.to_string(), &Json::Object(ours), &one["payload"]);
    }
    for one in list(&v["held"]) {
        let ours = events::validate_event(s(&one["uri"]), &one["payload"]);
        let what = one.to_string();
        t.json(&what, &json!(ours.errors), &one["errors"]);
        t.json(&what, &json!(ours.warnings), &one["warnings"]);
        t.json(&what, &json!(ours.ok()), &one["ok"]);
    }
    for one in list(&v["offered"]) {
        let world = TestWorld::new(&all, one, false);
        let ours = events::supported_event_uris(world.world());
        t.json(&one["over"].to_string(), &json!(ours), &one["uris"]);
    }
    for one in list(&v["advice"]) {
        let ours =
            events::subject_advice(s(&one["uri"]), Some(&one["subject"]));
        t.json(&one.to_string(), &json!(ours), &one["advice"]);
    }
    t.done("events");
}

// ---- SETs ----------------------------------------------------------------

struct Keys<'a>(&'a Json);

impl OwnKeys for Keys<'_> {
    fn key_for(
        &self,
        kid: &str,
        alg: &str,
    ) -> Option<sts_crypto::keys::JwsKey> {
        let row = list(&self.0["signed"]).iter().find(|one| {
            if kid.is_empty() {
                s(&one["header"]["alg"]) == alg
            } else {
                s(&one["header"]["kid"]) == kid
            }
        })?;
        sts_crypto::keys::JwsKey::from_pem(s(&row["key"])).ok()
    }
}

struct Ready(String);

impl SetSigner for Ready {
    fn usable_algorithm(&self, asked: &str) -> String {
        asked.to_string()
    }

    fn sign<'a>(&'a self, _claims: &'a Object, alg: &'a str) -> Signing<'a> {
        let held = self.0.clone();
        Box::pin(async move {
            match alg {
                "RS256" => Ok(held),
                other => Err(format!("asked for {other}")),
            }
        })
    }
}

#[tokio::test]
async fn sets_match_node() {
    let Some(all) = vectors() else { return };
    let v = &all["sets"];
    let mut t = Tally::default();
    for one in list(&v["built"]) {
        let said = &one["said"];
        let mut world = TestWorld::new(&all, one, false);
        world.random = s(&one["claims"]["jti"]).to_string();
        world.now_ms = count_of(&one["claims"]["iat"]) * 1000 + 7;
        let ours = set::build_set(
            world.world(),
            &Statement {
                issuer: s(&said["issuer"]).into(),
                audience: said["audience"].clone(),
                uri: s(&said["uri"]).into(),
                payload: object(&said["payload"]),
                subject: said.get("subject").cloned(),
                txn: s(&said["txn"]).into(),
                toe: said.get("toe").and_then(Json::as_f64),
            },
        );
        t.json(&said.to_string(), &Json::Object(ours), &one["claims"]);
        let ours = set::describe_set(&one["claims"]);
        t.json("described", &ours, &one["described"]);
    }
    for one in list(&v["described"]) {
        let ours = set::describe_set(&one["claims"]);
        t.json(&one["claims"].to_string(), &ours, &one["described"]);
    }
    let keys = Keys(v);
    let verified =
        |t: &mut Tally, token: &str, header: Option<&Json>, node: &Json| {
            let (ok, note) = set::verify_own_set(&keys, token, header);
            t.json(token, &json!(ok), &node["verified"]);
            // The library's own words follow the colon.
            let cut = |text: &str| {
                let at = text.find("own key: ").map(|at| at + 9);
                text[..at.unwrap_or(text.len())].to_string()
            };
            t.same(token, &cut(&note), &cut(s(&node["note"])));
        };
    for one in list(&v["signed"]) {
        let token = s(&one["token"]);
        verified(&mut t, token, Some(&one["header"]), &one["verified"]);
    }
    for one in list(&v["broken"]) {
        let how = json!({ "inForce": { "ssf.breakSetSignature": true } });
        let signer = Ready(s(&one["token"]).to_string());
        for (how, expected) in
            [(&how, &one["broken"]), (&json!({}), &one["token"])]
        {
            let world = TestWorld::new(&all, how, false);
            let claims = Object::new();
            let ours = set::sign_set(world.world(), &signer, &claims, None);
            t.same("signed", &ours.await.unwrap(), s(expected));
        }
        let world = TestWorld::new(&all, &json!({}), false);
        let claims = Object::new();
        let ours =
            set::sign_set(world.world(), &signer, &claims, Some("ES256"));
        assert_eq!(ours.await, Err("asked for ES256".to_string()));
        let token = s(&one["broken"]);
        let header = set::read_set(token).header;
        verified(&mut t, token, header.as_ref(), &one["verified"]);
    }
    for one in list(&v["reads"]) {
        let token = s(&one["token"]);
        let ours = set::read_set(token);
        t.json(token, &json!(ours.header), &one["header"]);
        t.json(token, &json!(ours.claims), &one["claims"]);
        let cut = |text: &str| {
            let at = text.find("JSON: ").map(|at| at + 6);
            text[..at.unwrap_or(text.len())].to_string()
        };
        t.same(token, &cut(&ours.problem), &cut(s(&one["problem"])));
        let header = ours.header.as_ref();
        verified(&mut t, token, header, &one["verified"]);
    }
    t.done("sets");
}

#[test]
fn documents_match_node() {
    let Some(all) = vectors() else { return };
    let v = &all["documents"];
    let mut t = Tally::default();
    for one in list(&v["held"]) {
        let how = Holding {
            open: b(&one["how"]["open"]),
            partial: b(&one["how"]["partial"]),
            supplier: one["how"]["supplier"].as_str(),
        };
        let ours = model::undeclared(s(&one["id"]), &one["value"], how);
        t.json(&one.to_string(), &json!(ours), &one["problems"]);
    }
    for party in ["transmitter", "receiver"] {
        let ours = json!(model::supplied(party));
        t.json(party, &ours, &v["supplied"][party]);
    }
    for one in list(&v["errors"]) {
        let ours = model::unknown_error(s(&one["code"]));
        t.json(s(&one["code"]), &json!(ours), &one["unknown"]);
    }
    t.done("documents");
}

// ---- the registers -------------------------------------------------------

/// A row as both sides hold it: a marker that carries a choice reads as a
/// row, and only Node's reader takes its mark off.
fn read_row(row: &Json) -> Json {
    let mut row = object(row);
    if !matches!(row.get("optOut").map(s), None | Some("" | "opt-in")) {
        row.shift_remove("dropped");
    }
    Json::Object(row)
}

fn rows_json(rows: &Rows) -> Json {
    rows.iter()
        .map(|(id, row)| json!([id, read_row(&Json::Object(row.clone()))]))
        .collect()
}

fn node_rows(step: &Json) -> Json {
    list(&step["rows"])
        .iter()
        .map(|row| json!([row[0], read_row(&row[1])]))
        .collect()
}

fn classify(username: &str, _sub: &str) -> Option<Principal> {
    match username {
        "svc" => Some(Principal::Application("app-1".into())),
        "wl" => Some(Principal::Workload("spiffe://x/y".into())),
        _ => None,
    }
}

#[test]
fn the_session_register_matches_node() {
    let Some(all) = vectors() else { return };
    let mut t = Tally::default();
    for (n, run) in list(&all["caep"]).iter().enumerate() {
        let mut rows = Rows::new();
        for (at, step) in list(run).iter().enumerate() {
            let world = TestWorld::of_step(&all, step);
            let args = &step["args"];
            let answer = match s(&step["op"]) {
                "observe" => {
                    let notice = SessionNotice {
                        kind: s(&args["kind"]),
                        session_id: s(&args["id"]),
                        sub: s(&args["sub"]),
                        username: s(&args["username"]),
                        acr: s(&args["acr"]),
                        amr: args["amr"].clone(),
                        device_id: s(&args["device"]),
                        previous_acr: s(&args["previousAcr"]),
                        issuer: s(&args["issuer"]),
                        via: s(&args["via"]),
                        user_agent: s(&args["userAgent"]),
                        by_admin: b(&args["byAdmin"]),
                        expired: b(&args["expired"]),
                        initiating_entity: s(&args["initiatingEntity"]),
                        reason: s(&args["reason"]),
                        classify: Some(&classify),
                    };
                    caep::observe(world.world(), &mut rows, &notice).map_or(
                        Json::Null,
                        |due| {
                            json!({ "uri": due.uri,
                                    "payload": due.payload.body,
                                    "subject": due.subject,
                                    "sessionId": due.session_id })
                        },
                    )
                }
                "transmitted" => caep::note_transmitted(
                    world.world(),
                    &mut rows,
                    s(&args["stream"]),
                    &args["claims"],
                )
                .map_or(Json::Null, |v| json!({ "warnings": v.warnings })),
                "reset" => {
                    let id = s(&args["id"]);
                    json!(caep::reset(world.world(), &mut rows, id))
                }
                "clear" => json!(caep::clear(world.world(), &mut rows)),
                other => panic!("no such step: {other}"),
            };
            let what = format!("caep {n}.{at} {}", step["args"]);
            t.json(&what, &answer, &step["answer"]);
            t.json(&what, &world.audited(), &step["audit"]);
            t.json(&what, &rows_json(&rows), &node_rows(step));
        }
    }
    t.done("caep");
}

struct Entries<'a>(&'a Json);

impl Entries<'_> {
    fn row(&self, attributes: &Object) -> &Json {
        let wanted = Json::Object(attributes.clone());
        list(self.0)
            .iter()
            .find(|row| row["attributes"] == wanted)
            .unwrap()
    }
}

impl EntryReader for Entries<'_> {
    fn entry_uuid(&self, attributes: &Object) -> String {
        s(&self.row(attributes)["uuid"]).to_string()
    }

    fn locked(&self, attributes: &Object) -> bool {
        b(&self.row(attributes)["locked"])
    }

    fn service_account(&self, attributes: &Object) -> bool {
        b(&self.row(attributes)["service"])
    }
}

fn context_of(args: &Json) -> ActContext<'_> {
    ActContext {
        reason: s(&args["reason"]),
        reason_admin: s(&args["reasonAdmin"]),
        initiating_entity: s(&args["initiatingEntity"]),
        device_subject: Some(args["deviceSubject"].clone())
            .filter(|one| !one.is_null()),
    }
}

fn due_json(due: &[AccountDue]) -> Json {
    due.iter()
        .map(|due| {
            json!({ "uri": due.uri, "payload": due.payload.body,
                    "subject": due.subject, "act": due.act,
                    "account": due.account_id,
                    "entity": due.initiating_entity })
        })
        .collect()
}

fn read_answers(risc: &Risc<'_>, world: &TestWorld, step: &Json) -> Json {
    let wanted = list(&step["args"]["subjects"]);
    let node = &step["answer"];
    let ids: Vec<String> =
        wanted.iter().map(|one| risc.account_id_of(one)).collect();
    let opt_out: Vec<Json> = list(&node["optOut"])
        .iter()
        .map(|one| {
            let id = s(&one["id"]);
            let ours = risc.opt_out_of(id);
            json!({ "id": id, "state": ours.state, "since": ours.since,
                    "next": ours.next, "why": ours.why,
                    "allowed": risc.opt_out_move_allowed(id, "optIn") })
        })
        .collect();
    let gates: Vec<Json> = risc
        .list()
        .iter()
        .zip(list(&node["gates"]))
        .map(|(row, one)| {
            let uri = s(&one["uri"]);
            let (send, why, exempt) = match risc::gate(world.world(), row, uri)
            {
                Gate::Send => (true, "", ""),
                Gate::NotApplicable(why) => (true, "", why),
                Gate::Suppressed(why) => (false, why, ""),
            };
            let refused: Vec<&str> =
                risc::refusal(row, uri).into_iter().collect();
            json!({ "id": row["accountId"], "uri": uri, "send": send,
                    "why": why, "notApplicable": exempt, "refused": refused,
                    "subject": risc::subject_for(world.world(), row, uri) })
        })
        .collect();
    assert_eq!(gates.len(), list(&node["gates"]).len());
    json!({ "ids": ids, "own": node["own"], "optOut": opt_out,
            "gates": gates })
}

#[test]
fn the_account_register_matches_node() {
    let Some(all) = vectors() else { return };
    let mut t = Tally::default();
    let entries = Entries(&all["entries"]);
    let mut kept = 0;
    for (n, run) in list(&all["risc"]).iter().enumerate() {
        let mut rows = Rows::new();
        let mut last: Vec<AccountDue> = Vec::new();
        for (at, step) in list(run).iter().enumerate() {
            let world = TestWorld::of_step(&all, step);
            let args = &step["args"];
            let mut risc = Risc::new(world.world(), &mut rows);
            let what = format!("risc {n}.{at} {} {args}", s(&step["op"]));
            let answer = match s(&step["op"]) {
                "observe" => {
                    last = risc.observe(
                        &entries,
                        &EntryNotice {
                            write: match s(&args["kind"]) {
                                "created" => Write::Created,
                                "updated" => Write::Updated,
                                _ => Write::Deleted,
                            },
                            username: s(&args["username"]),
                            dn: s(&args["dn"]),
                            realm: s(&args["realm"]),
                            issuer: s(&args["issuer"]),
                            before: object(&args["before"]),
                            after: object(&args["after"]),
                            context: context_of(args),
                        },
                    );
                    due_json(&last)
                }
                "act" => {
                    last = risc.observe_act(&AccountNotice {
                        act: s(&args["act"]),
                        username: s(&args["username"]),
                        application: s(&args["application"]),
                        dn: s(&args["dn"]),
                        realm: s(&args["realm"]),
                        issuer: s(&args["issuer"]),
                        email: s(&args["email"]),
                        phone: s(&args["phone"]),
                        service_account: args["serviceAccount"].as_bool(),
                        values: args["values"].clone(),
                        context: context_of(args),
                    });
                    due_json(&last)
                }
                "count" => {
                    for due in &mut last {
                        risc.count_opt_move(due);
                        assert_eq!(
                            due.payload.opt_move_counted,
                            due.act.starts_with("opt")
                                && risc.get(&due.account_id).is_some()
                        );
                    }
                    Json::Null
                }
                "apply" => {
                    for due in &last {
                        risc.apply_due(due);
                    }
                    Json::Null
                }
                "transmitted" => {
                    let claims = &args["claims"];
                    let body = claims["events"]
                        .as_object()
                        .and_then(|all| all.values().next())
                        .map(object)
                        .unwrap_or_default();
                    let payload = sts_ssf::register::Payload {
                        body,
                        ..Default::default()
                    };
                    let stream = s(&args["stream"]);
                    risc.note_transmitted(stream, claims, &payload).map_or(
                        Json::Null,
                        |v| json!({ "warnings": v.warnings }),
                    )
                }
                "due" => json!(risc.opt_outs_due()),
                "purge" => json!(risc.purge_markers()),
                "reset" => json!(risc.reset(s(&args["id"]))),
                "clear" => json!(risc.clear()),
                "own" => {
                    risc.note_own_act(s(&args["id"]), s(&args["txn"]));
                    Json::Null
                }
                "read" => read_answers(&risc, &world, step),
                other => panic!("no such step: {other}"),
            };
            let ours = rows_json(&rows);
            // The row an act just made is never the one the cap takes here,
            // even where a marker had kept its place: the run ends there.
            let id = match s(&args["application"]) {
                "" => s(&args["username"]).to_string(),
                app => risc::application_account_id(app),
            };
            let marker = |rows: &Json| {
                list(rows).iter().any(|row| {
                    row[0] == id.as_str() && !s(&row[1]["dropped"]).is_empty()
                })
            };
            let marked = marker(&step["rows"])
                || (at > 0 && marker(&run[at - 1]["rows"]));
            if marked && ours != node_rows(step) {
                assert!(rows[&id].get("dropped").is_none());
                kept += 1;
                break;
            }
            t.json(&what, &answer, &step["answer"]);
            t.json(&what, &world.audited(), &step["audit"]);
            t.json(&what, &ours, &node_rows(step));
        }
    }
    println!("risc: {kept} run(s) ended where a new row was kept");
    assert!(kept <= 16, "only the sixteen runs with a small cap may");
    t.done("risc");
}

#[test]
fn an_own_act_is_known_by_its_txn() {
    let Some(all) = vectors() else { return };
    let world = TestWorld::new(&all, &json!({}), false);
    let mut rows = Rows::new();
    let mut risc = Risc::new(world.world(), &mut rows);
    risc.observe_act(&AccountNotice {
        act: "sessionsRevoked",
        username: "alice",
        ..AccountNotice::default()
    });
    risc.note_own_act("alice", "t1");
    let alice = json!({ "format": "opaque", "id": "alice" });
    assert!(risc.own_act(&alice, "t1"));
    assert!(!risc.own_act(&alice, "t2"));
    assert!(!risc.own_act(&alice, ""));
    assert!(!risc.own_act(&json!({ "format": "opaque", "id": "bob" }), "t1"));
}

#[test]
fn rows_are_merged_as_node_merges_them() {
    let Some(all) = vectors() else { return };
    let mut t = Tally::default();
    for one in list(&all["merges"]) {
        let (mine, theirs) = (object(&one["mine"]), object(&one["theirs"]));
        let ours = risc::merge_rows(&mine, &theirs);
        t.json("merge", &Json::Object(ours.clone()), &one["merged"]);
        let other = risc::merge_rows(&theirs, &mine);
        assert_eq!(ours, other, "a merge depends on who asks");
    }
    t.done("merges");
}

// ---- token-claims-change -------------------------------------------------

struct Facts<'a> {
    v: &'a Json,
    one: &'a Json,
}

impl ClaimFacts for Facts<'_> {
    fn rows_in_realm(&self) -> Vec<ClaimSource> {
        list(&self.v["catalogue"])
            .iter()
            .map(|row| ClaimSource {
                attribute: s(&row["ldap"]).into(),
                path: strings(&row["claim"]),
            })
            .collect()
    }

    fn attribute_claims(&self) -> Vec<AttributeClaim> {
        list(&self.v["configured"])
            .iter()
            .map(|row| AttributeClaim {
                attribute: s(&row["attribute"]).into(),
                name: s(&row["name"]).into(),
                multi: b(&row["multi"]),
            })
            .collect()
    }

    fn entry(&self, attributes: &Object) -> EntryFacts {
        let wanted = Json::Object(attributes.clone());
        let row = list(&self.v["facts"])
            .iter()
            .find(|row| row["attributes"] == wanted)
            .unwrap();
        EntryFacts {
            member_of: strings(&row["memberOf"]),
            email: row["email"].as_str().map(str::to_string),
            mail_verified: s(&row["verified"]).into(),
        }
    }

    fn groups_of(&self, _username: &str) -> Option<(String, Vec<String>)> {
        let held = &self.one["groups"];
        (b(&held["enabled"]) && !s(&held["claim"]).is_empty())
            .then(|| (s(&held["claim"]).into(), strings(&held["values"])))
    }

    fn roles_of(&self, _username: &str) -> Option<Vec<String>> {
        self.one["roles"]
            .is_array()
            .then(|| strings(&self.one["roles"]))
    }
}

#[test]
fn the_claims_that_changed_match_node() {
    let Some(all) = vectors() else { return };
    let v = &all["claims"];
    let mut t = Tally::default();
    for one in list(&v["cases"]) {
        let world = TestWorld::new(&all, &one["how"], false);
        let notice = &one["notice"];
        let (before, after) =
            (object(&notice["before"]), object(&notice["after"]));
        let moved = match s(&notice["kind"]) {
            "claims" => ClaimsMoved::Claims(object(&notice["claims"])),
            "membership" => ClaimsMoved::Membership {
                roles_moved: b(&notice["rolesMoved"]),
            },
            "roles" => ClaimsMoved::Roles,
            _ => ClaimsMoved::Entry {
                before: &before,
                after: &after,
            },
        };
        let ours = caep::claims_change_for(
            world.world(),
            &Facts { v, one },
            s(&one["username"]),
            &moved,
        );
        t.json(&one.to_string(), &json!(ours), &one["claims"]);
    }
    t.done("claims");
}
