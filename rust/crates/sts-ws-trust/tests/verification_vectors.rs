// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Who a WS-Trust requester is, held to Node: the `credentials` member of
//! `wstrust-node.json`, written by
//! `tests/tools/wstrust-credential-vectors.js` in the image that compiles
//! the service. The directory is `STS_CRYPTO_VECTORS`, never committed; with
//! it unset the test says so and passes.
//!
//! The signatures of the messages, the assertions and the tickets' keys are
//! checked for real here. The stores answer from the world the vectors name.

#![allow(clippy::unwrap_used)] // a test file

use std::collections::HashSet;
use std::sync::{Barrier, Mutex};

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_ws_trust::encryption::Arrival;
use sts_ws_trust::protection::CryptoPolicy;
use sts_ws_trust::soap::Refusal;
use sts_ws_trust::verification::{
    requester, signed_request, ConnectionCertificate, KerberosAcceptor, Kind,
    NotSpent, OneTimeValue, OneTimeValues, Pending, Requester, Tickets,
};
use sts_xml::dom::Document;

mod world;
use world::{keys, now, rows, s, service, vectors, Connection, World};

fn accepted(r: &Requester) -> Json {
    let kind = match r.kind {
        Kind::Password => "password",
        Kind::Assertion => "assertion",
        Kind::Signature => "signature",
        Kind::Certificate => "certificate",
        Kind::Kerberos => "kerberos",
    };
    json!({ "ok": true, "subject": r.subject, "kind": kind,
            "isClient": r.is_client, "method": r.method, "note": r.note,
            "tokenId": r.token_id, "issuer": r.issuer,
            "serial": r.certificate_serial, "amr": r.amr() })
}

/// OpenSSL's own words for a failure name its build and are left out.
fn sentence(reason: &str) -> String {
    let Some((before, rest)) = reason.split_once("private key (") else {
        return reason.to_string();
    };
    let after = rest.split_once("). It was").map_or("", |(_, after)| after);
    format!("{before}private key. It was{after}")
}

fn refused(r: &Refusal) -> Json {
    assert_eq!(r.status, 500);
    json!({ "ok": false, "code": r.code.as_str(), "fault": r.fault.name(),
            "reason": sentence(&r.reason) })
}

/// A history that records and answers in one operation.
#[derive(Default)]
struct History(Mutex<HashSet<(String, String)>>);

impl OneTimeValues for History {
    fn spend<'a>(
        &'a self,
        value: &'a OneTimeValue,
    ) -> Pending<'a, Result<(), NotSpent>> {
        let key = (value.issuer.clone(), value.identifier.clone());
        let new = self.0.lock().unwrap().insert(key);
        let out = if new { Ok(()) } else { Err(NotSpent::Replay) };
        Box::pin(std::future::ready(out))
    }

    fn release<'a>(&'a self, value: &'a OneTimeValue) -> Pending<'a, ()> {
        let key = (value.issuer.clone(), value.identifier.clone());
        self.0.lock().unwrap().remove(&key);
        Box::pin(std::future::ready(()))
    }
}

/// One signed message sent many times at once is one request, and the value
/// it spent, given back, may be spent again once.
#[test]
fn a_signed_message_sent_at_once_is_accepted_once() {
    let Some(all) = &vectors("credentials") else {
        return;
    };
    let keys = keys(all);
    let crypto = CryptoPolicy::default();
    let named = |name: &str| {
        let found = rows(&all["cases"]).iter().find(|case| {
            case["name"] == json!(name) && case["development"] == json!(false)
        });
        found.unwrap()
    };
    for name in [
        "signature of a person",
        "signature before the Body was \
         encrypted",
    ] {
        let world = World::new(all, named(name), &keys);
        let history = History::default();
        let service = service(&world, &history, &crypto);
        let senders = 16;
        let round = || {
            let barrier = Barrier::new(senders);
            std::thread::scope(|scope| {
                let all: Vec<_> = (0..senders)
                    .map(|_| {
                        scope.spawn(|| {
                            let doc =
                                Document::parse(s(&world.case["xml"])).unwrap();
                            let mut request = Arrival::new(doc);
                            let tickets = Tickets::default();
                            barrier.wait();
                            now(signed_request(
                                &mut request,
                                &service,
                                &tickets,
                                &world,
                            ))
                            .map_err(|one| {
                                (one.refusal.code, one.spent.is_some())
                            })
                        })
                    })
                    .collect();
                let all = all.into_iter().map(|one| one.join().unwrap());
                let (good, bad): (Vec<_>, Vec<_>) =
                    all.partition(Result::is_ok);
                for one in bad {
                    let (code, spent) = one.unwrap_err();
                    assert_eq!(code, codes::STS_WSTRUST_0050);
                    assert!(!spent);
                }
                assert_eq!(good.len(), 1);
                good.into_iter().next().unwrap().unwrap().unwrap()
            })
        };
        let first = round();
        now(history.release(&first.spent.unwrap()));
        round();
    }
}

#[test]
fn a_requester_is_who_node_says() {
    let Some(all) = &vectors("credentials") else {
        return;
    };
    let keys = keys(all);
    let crypto = CryptoPolicy::default();
    let mut wrong = Vec::new();
    let cases = rows(&all["cases"]);
    for case in cases {
        let world = World::new(all, case, &keys);
        let service = service(&world, &world, &crypto);
        let node = &case["node"];
        let name = format!("{} ({})", s(&case["name"]), service.verifies);
        let mut differs = |what: &str, ours: Json, theirs: &Json| {
            if ours != *theirs {
                wrong.push(format!(
                    "{name}: {what}\n  rust {ours}\n  node {theirs}"
                ));
            }
        };
        let doc = Document::parse(s(&case["xml"])).unwrap();
        let acceptor = (case["kerberosOff"] != json!(true))
            .then_some(&world as &dyn KerberosAcceptor);
        let tickets = now(Tickets::accept(&doc, acceptor));
        let mut arrival = Arrival::new(doc);
        let signed =
            now(signed_request(&mut arrival, &service, &tickets, &world));
        let summary = match &signed {
            Ok(None) => Json::Null,
            Ok(Some(one)) => accepted(&one.requester),
            Err(one) => refused(&one.refusal),
        };
        let mut theirs = node["signed"].clone();
        if let Some(reason) = theirs.get_mut("reason") {
            *reason = json!(sentence(s(reason)));
        }
        differs("signature", summary, &theirs);
        differs(
            "tickets accepted",
            json!(*world.accepted.lock().unwrap()),
            &node["accepted"],
        );
        // A certificate refused on revocation is refused before its message
        // is spent.
        let spent: Vec<Json> = world
            .spent
            .lock()
            .unwrap()
            .iter()
            .map(|v| {
                json!({ "format": v.format, "use": v.used_for,
                        "identifier": v.identifier,
                        "expiresAt": v.expires_at_ms, "subject": v.subject })
            })
            .collect();
        let mut theirs = node["spent"].clone();
        for one in theirs.as_array_mut().unwrap() {
            assert!(s(&one["issuer"]).starts_with("sha256:"));
            one.as_object_mut().unwrap().remove("issuer");
        }
        if node["signed"]["code"] == codes::STS_WSTRUST_0049.as_str() {
            theirs = json!([]);
        }
        differs("spent", json!(spent), &theirs);
        let Ok(signed) = signed else {
            continue;
        };
        let view = if arrival.has_ciphertext() {
            arrival.opened_copy(&world, &crypto).ok()
        } else {
            Some(arrival)
        };
        let Some(view) = view else {
            differs("not opened", Json::Null, &node["requester"]);
            continue;
        };
        let connection =
            case["gate"].is_object().then(|| Connection(&case["gate"]));
        let got = now(requester(
            view.document(),
            &service,
            &tickets,
            signed.as_ref(),
            connection.as_ref().map(|c| c as &dyn ConnectionCertificate),
        ));
        let (summary, claimed) = match &got {
            Ok(None) => (Json::Null, None),
            Ok(Some(one)) => (accepted(one), None),
            Err(one) => (refused(&one.refusal), one.claimed_name.clone()),
        };
        differs("requester", summary, &node["requester"]);
        let theirs = rows(&node["recorded"]).first();
        let theirs = theirs.map_or(&Json::Null, |row| &row["presented"]);
        differs("refused attempt", json!(claimed), theirs);
    }
    assert!(
        wrong.is_empty(),
        "{} of {} disagree:\n{}",
        wrong.len(),
        cases.len(),
        wrong[..wrong.len().min(25)].join("\n")
    );
    eprintln!("{} requesters agree", cases.len());
}
