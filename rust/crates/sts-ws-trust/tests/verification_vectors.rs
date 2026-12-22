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

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Barrier, Mutex, OnceLock};
use std::task::{Context, Poll, Waker};

use chrono::{DateTime, Utc};
use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_crypto::wss_keys::wss_certificate_handles;
use sts_crypto::xmldsig::{verify_xml_signature, KeyReference, VerifyOptions};
use sts_crypto::xmlenc::DecryptionKey;
use sts_saml::binding::node_base64;
use sts_ws_trust::decryption_key::DecryptionKeys;
use sts_ws_trust::encryption::Arrival;
use sts_ws_trust::protection::CryptoPolicy;
use sts_ws_trust::soap::Refusal;
use sts_ws_trust::verification::{
    requester, signed_request, Application, ConnectionCertificate, Directory,
    GateAnswer, Holder, KerberosAcceptor, Kind, NoHolder, NotOurs, NotSpent,
    OneTimeValue, OneTimeValues, OwnKeys, PasswordVerdict, Passwords, Pending,
    Requester, Service, Signers, Ticket, TicketShape, Tickets,
};
use sts_xml::dom::Document;

fn vectors() -> Option<&'static Json> {
    static READ: OnceLock<Option<Json>> = OnceLock::new();
    READ.get_or_init(|| {
        let dir = std::env::var_os("STS_CRYPTO_VECTORS")?;
        let file = std::path::Path::new(&dir).join("wstrust-node.json");
        let mut read: Json =
            serde_json::from_slice(&std::fs::read(file).ok()?).unwrap();
        Some(read["credentials"].take()).filter(|p| !p.is_null())
    })
    .as_ref()
    .or_else(|| {
        eprintln!("no WS-Trust credential vectors");
        None
    })
}

fn s(v: &Json) -> &str {
    v.as_str().unwrap_or_default()
}

fn rows(v: &Json) -> &[Json] {
    v.as_array().map_or(&[], Vec::as_slice)
}

fn strings(v: &Json) -> Vec<String> {
    rows(v).iter().map(|one| s(one).to_string()).collect()
}

/// A future whose stores answer in place.
fn now<T>(future: impl std::future::Future<Output = T> + Send) -> T {
    let mut future = Box::pin(future);
    let mut context = Context::from_waker(Waker::noop());
    match future.as_mut().poll(&mut context) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("the stores answer in place"),
    }
}

/// The stores and gates, answering for one case.
struct World<'a> {
    all: &'a Json,
    case: &'a Json,
    keys: &'a HashMap<String, Arc<DecryptionKey>>,
    spent: Mutex<Vec<OneTimeValue>>,
    accepted: Mutex<Vec<Json>>,
}

impl World<'_> {
    fn world(&self) -> &Json {
        &self.all["world"]
    }

    fn development(&self) -> bool {
        self.case["development"] == json!(true)
    }

    fn cert_of(&self, name: &str) -> &str {
        s(&self.all["keys"][name]["cert"])
    }

    /// The key a certificate, PEM or base64 DER, is of.
    fn key_of_certificate(&self, certificate: &str) -> String {
        let handles = wss_certificate_handles(certificate);
        assert!(!handles.is_empty());
        self.keys
            .keys()
            .find(|name| wss_certificate_handles(self.cert_of(name)) == handles)
            .cloned()
            .unwrap()
    }

    fn app(&self, id: &str) -> Application {
        let one = &self.world()["applications"][id];
        Application {
            identifier: id.to_string(),
            client_id: s(&one["clientId"]).to_string(),
            ..Application::default()
        }
    }

    fn app_where(&self, test: impl Fn(&Json) -> bool) -> Option<String> {
        self.world()["applications"]
            .as_object()
            .unwrap()
            .iter()
            .find(|(_, one)| test(one))
            .map(|(id, _)| id.clone())
    }
}

fn holder(v: &Json) -> Holder {
    Holder {
        name: s(&v["username"]).to_string(),
        is_application: v["kind"] == json!("application"),
        stored: v["stored"] == json!(true),
        dn: s(&v["dn"]).to_string(),
        authority: s(&v["authority"]["ca"]).to_string(),
        serial_hex: s(&v["serialHex"]).to_string(),
    }
}

impl Directory for World<'_> {
    fn answers(&self) -> bool {
        self.case["noDirectory"] != json!(true)
    }

    fn subject_of(&self, name: &str) -> Option<String> {
        let sub = self.world()["people"][name].as_str()?;
        self.answers().then(|| sub.to_string())
    }

    fn name_of(&self, subject: &str) -> Option<String> {
        let people = self.world()["people"].as_object().unwrap();
        let found = people.iter().find(|(_, sub)| *sub == subject);
        found.map(|(name, _)| name.clone())
    }

    fn application(&self, name: &str) -> Option<Application> {
        if self.world()["applications"][name].is_object() {
            return Some(self.app(name));
        }
        self.app_where(|one| one["clientId"] == json!(name))
            .map(|id| self.app(&id))
    }

    fn application_at(&self, address: &str) -> Option<String> {
        self.app_where(|one| rows(&one["addresses"]).contains(&json!(address)))
    }

    fn account_disabled(&self, name: &str) -> bool {
        rows(&self.world()["disabled"]).contains(&json!(name))
            || self.case["disabled"] == json!(name)
    }
}

impl Passwords for World<'_> {
    fn person<'a>(
        &'a self,
        name: &'a str,
        password: &'a str,
    ) -> Pending<'a, PasswordVerdict> {
        let held = &self.world()["passwords"][name];
        let checked = !self.development();
        let wrong = held["password"] != json!(password);
        let out = if held["blocked"] == json!(true) {
            PasswordVerdict::Blocked
        } else if password == "invalid" || (checked && wrong) {
            PasswordVerdict::Refused
        } else if checked && held["factor"] == json!(true) {
            PasswordVerdict::SecondFactorRequired
        } else if let Some(app) = held["app"].as_str() {
            PasswordVerdict::AppPassword(app.to_string())
        } else {
            PasswordVerdict::Accepted
        };
        Box::pin(std::future::ready(out))
    }

    fn client_secret<'a>(
        &'a self,
        application: &'a Application,
        secret: &'a str,
    ) -> Pending<'a, bool> {
        let app = &self.world()["applications"][&application.identifier];
        let good = rows(&app["secrets"]).contains(&json!(secret));
        Box::pin(std::future::ready(good))
    }
}

impl OwnKeys for World<'_> {
    fn vouch_for_assertion(&self, xml: &str) -> Result<(), String> {
        let policy = CryptoPolicy::default();
        let verdict = verify_xml_signature(
            xml,
            &VerifyOptions {
                cert_pem: Some(self.cert_of("realm")),
                element: "Assertion",
                rfc_rsa_floor: true,
                policy: policy.signatures,
                ..VerifyOptions::default()
            },
        );
        if verdict.ok {
            Ok(())
        } else {
            Err(verdict.why)
        }
    }

    fn claims_of(
        &self,
        jwt: &str,
        _now: DateTime<Utc>,
    ) -> Result<Json, NotOurs> {
        let asked = rows(&self.case["node"]["jwts"]);
        let one = asked.iter().find(|one| one["jwt"] == json!(jwt)).unwrap();
        match one["why"].as_str() {
            None => Ok(one["claims"].clone()),
            Some(why) => Err(NotOurs {
                expired: why.contains("expired"),
                why: why.to_string(),
            }),
        }
    }
}

impl Signers for World<'_> {
    fn issued(&self, _reference: &KeyReference) -> Option<String> {
        self.case["issued"]
            .as_str()
            .map(|name| self.cert_of(name).to_string())
    }

    fn holder(&self, certificate: &str) -> Result<Holder, (NoHolder, String)> {
        let name = self.key_of_certificate(certificate);
        let held = &self.world()["holders"][&name];
        if held.is_object() {
            return Ok(holder(held));
        }
        let error = match self.case["unheld"].as_str() {
            None => NoHolder::NotStored,
            Some("STORED_TWICE") => NoHolder::StoredTwice,
            Some(_) => NoHolder::Other,
        };
        Err((error, "nobody holds it".to_string()))
    }

    fn ticket_identifier(&self, token: &[u8]) -> String {
        let all = self.all["identifiers"].as_object().unwrap();
        let found = all.iter().find(|(text, _)| node_base64(text) == token);
        found.map(|(_, id)| s(id).to_string()).unwrap_or_default()
    }

    fn thumbprint(&self, certificate: &str) -> String {
        self.key_of_certificate(certificate)
    }

    fn stated_name(&self, certificate: &str) -> Option<(String, bool)> {
        let name = self.key_of_certificate(certificate);
        let stated = &self.world()["stated"][&name];
        Some((
            stated["name"].as_str()?.to_string(),
            stated["isClient"] == json!(true),
        ))
    }

    fn untrusted(
        &self,
        _certificate: &str,
        named: bool,
    ) -> Option<(ErrorCode, String)> {
        let paranoid = self.case["paranoid"].as_str()?;
        (paranoid == "all" || !named)
            .then(|| (codes::STS_PKI_0188, "its path is unknown".to_string()))
    }

    fn revoked<'a>(
        &'a self,
        _certificate: &'a str,
        _holder: &'a Holder,
    ) -> Pending<'a, Option<String>> {
        let why = self.case["revoked"].as_str().map(str::to_string);
        Box::pin(std::future::ready(why))
    }
}

impl OneTimeValues for World<'_> {
    fn spend<'a>(
        &'a self,
        value: &'a OneTimeValue,
    ) -> Pending<'a, Result<(), NotSpent>> {
        self.spent.lock().unwrap().push(value.clone());
        let out = match self.case["history"].as_str() {
            None => Ok(()),
            Some("replay") => Err(NotSpent::Replay),
            Some(why) => Err(NotSpent::Store(why.to_string())),
        };
        Box::pin(std::future::ready(out))
    }

    fn release<'a>(&'a self, _value: &'a OneTimeValue) -> Pending<'a, ()> {
        Box::pin(std::future::ready(()))
    }
}

impl KerberosAcceptor for World<'_> {
    fn accept<'a>(
        &'a self,
        token: &'a str,
        value_type: &'a str,
        via: &'static str,
    ) -> Pending<'a, Result<Ticket, String>> {
        self.accepted.lock().unwrap().push(json!({
            "token": token, "type": value_type, "via": via }));
        let name = s(&self.all["ticketTexts"][token]);
        let one = &self.world()["tickets"][name];
        let out = if one["ok"] == json!(true) {
            Ok(Ticket {
                name: s(&one["name"]).to_string(),
                components: strings(&one["components"]),
                realm: s(&one["realm"]).to_string(),
                is_service: one["isService"] == json!(true),
                own_realm: one["ownRealm"] == json!(true),
                key_identifier: s(&self.all["identifiers"][token]).into(),
                amr: strings(&one["amr"]),
                method: s(&one["method"]).to_string(),
                shape: TicketShape::Own,
                transited: Vec::new(),
                pac: None,
                signing_key: node_base64(s(&one["key"])),
            })
        } else {
            Err(s(&one["reason"]).to_string())
        };
        Box::pin(std::future::ready(out))
    }
}

impl DecryptionKeys for World<'_> {
    fn holder_of(&self, _handle: &str) -> Option<String> {
        None
    }

    fn key_of(&self, _id: &str) -> Option<Arc<DecryptionKey>> {
        None
    }

    fn realm_keys(&self) -> Vec<Arc<DecryptionKey>> {
        vec![self.keys["realm"].clone()]
    }
}

struct Connection<'a>(&'a Json);

impl ConnectionCertificate for Connection<'_> {
    fn revoked(&self) -> Option<String> {
        self.0["revoked"].as_str().map(str::to_string)
    }

    fn gate(&self) -> GateAnswer {
        let answer = &self.0["answer"];
        if answer["ok"] != json!(true) {
            let why = s(&answer["why"]).to_string();
            return match s(&answer["error"]) {
                "NOT_STORED" => GateAnswer::NotStored(why),
                "STORED_TWICE" => GateAnswer::StoredTwice(why),
                _ => GateAnswer::NotAnIdentity(why),
            };
        }
        let one = &answer["identity"];
        if one["issuedHere"] == json!(true) || one["accepted"] == json!(true) {
            GateAnswer::Holder(holder(one))
        } else {
            GateAnswer::NotACredential
        }
    }

    fn still_held(&self, _holder: &Holder) -> bool {
        self.0["gone"] != json!(true)
    }
}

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

fn keys(all: &Json) -> HashMap<String, Arc<DecryptionKey>> {
    let keys = all["keys"].as_object().unwrap().iter();
    keys.map(|(name, one)| {
        let key = DecryptionKey::from_pem(s(&one["key"]));
        (name.clone(), Arc::new(key))
    })
    .collect()
}

fn service<'a>(
    world: &'a World<'_>,
    one_time: &'a dyn OneTimeValues,
    crypto: &'a CryptoPolicy,
) -> Service<'a> {
    let at = world.all["now"].as_i64().unwrap();
    Service {
        verifies: !world.development(),
        clock_skew_s: 60,
        now: DateTime::from_timestamp_millis(at).unwrap(),
        issuer: s(&world.world()["issuer"]),
        endpoint: s(&world.world()["endpoint"]),
        crypto,
        directory: world,
        passwords: world,
        own_keys: world,
        signers: world,
        one_time,
    }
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
    let Some(all) = vectors() else {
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
        let world = World {
            all,
            case: named(name),
            keys: &keys,
            spent: Mutex::default(),
            accepted: Mutex::default(),
        };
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
    let Some(all) = vectors() else {
        return;
    };
    let keys = keys(all);
    let crypto = CryptoPolicy::default();
    let mut wrong = Vec::new();
    let cases = rows(&all["cases"]);
    for case in cases {
        let world = World {
            all,
            case,
            keys: &keys,
            spent: Mutex::default(),
            accepted: Mutex::default(),
        };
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
