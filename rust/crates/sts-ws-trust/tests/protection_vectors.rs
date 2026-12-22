// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WS-Trust's message protection held to Node: the `protection` member of
//! `wstrust-node.json`, written by `tests/tools/wstrust-protection-vectors.js`
//! in the image that compiles the service. The directory is
//! `STS_CRYPTO_VECTORS`, never committed; with it unset each test says so and
//! passes.
//!
//! A ciphertext, an ephemeral key and a digest over either differ on every
//! run, so two answers are compared with those left out, and then opened and
//! compared whole.

#![allow(clippy::unwrap_used)] // a test file

use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll, Waker};

use chrono::{DateTime, Utc};
use openssl::pkey::PKey;
use serde_json::{json, Value as Json};
use sts_crypto::signer::{InPlace, SoftwareKey};
use sts_crypto::wss_keys::wss_certificate_handles;
use sts_crypto::xmldsig::{verify_ws_security_signature, XmlPolicy};
use sts_crypto::xmlenc::DecryptionKey;
use sts_ws_trust::decryption_key::{
    Actor, CertificateFacts, DecryptionKeys, Desk, IssuedPair, KeyAudit,
    KeyEvent, KeyRegistry, KeySource, NewKeyPair, NotWritten,
};
use sts_ws_trust::encryption::{beyond_policy, Arrival, RecipientTrust};
use sts_ws_trust::integrity::{hold_request, protect, AnswerSigner};
use sts_ws_trust::protection::{
    applies_to_address, signature_required, Applications, CryptoPolicy,
    Protection,
};
use sts_ws_trust::soap::Refusal;
use sts_ws_trust::xpath::select;
use sts_xml::dom::Document;

fn vectors() -> Option<&'static Json> {
    static READ: OnceLock<Option<Json>> = OnceLock::new();
    READ.get_or_init(|| {
        let dir = std::env::var_os("STS_CRYPTO_VECTORS")?;
        let file = std::path::Path::new(&dir).join("wstrust-node.json");
        let mut read: Json =
            serde_json::from_slice(&std::fs::read(file).ok()?).unwrap();
        Some(read["protection"].take()).filter(|p| !p.is_null())
    })
    .as_ref()
    .or_else(|| {
        eprintln!("no WS-Trust protection vectors");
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
    rows(v)
        .iter()
        .map(|one| s(one).trim().to_string())
        .filter(|one| !one.is_empty())
        .collect()
}

/// A future whose signer signs in place.
fn now<T>(future: impl Future<Output = T> + Send) -> T {
    let mut future = Box::pin(future);
    match future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("the signer signs in place"),
    }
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
    json!({ "ok": false, "code": r.code.as_str(), "fault": r.fault.name(),
            "reason": sentence(&r.reason) })
}

/// Node's outcome in the same words.
fn outcome(v: &Json) -> Json {
    if v["ok"] == json!(true) {
        return json!({ "ok": true });
    }
    json!({ "ok": false, "code": v["code"], "fault": v["fault"],
            "reason": sentence(s(&v["reason"])) })
}

fn told<T>(got: &Result<T, Refusal>) -> Json {
    match got {
        Ok(_) => json!({ "ok": true }),
        Err(r) => refused(r),
    }
}

type Keys = HashMap<String, (String, String, Arc<DecryptionKey>)>;

fn keys(v: &Json) -> Keys {
    v["keys"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(name, one)| {
            let key = Arc::new(DecryptionKey::from_pem(s(&one["key"])));
            let pems = (s(&one["key"]).into(), s(&one["cert"]).into(), key);
            (name.clone(), pems)
        })
        .collect()
}

/// The service a case is asked of.
struct Stage<'a> {
    case: &'a Json,
    keys: &'a Keys,
    asked: Mutex<Vec<Json>>,
}

impl Stage<'_> {
    fn protection(&self, id: &str) -> Protection {
        let app = &self.case["apps"][id];
        let setting = |name: &str| {
            let own = &app["settings"][name];
            if own.is_null() {
                &self.case["service"][name]
            } else {
                own
            }
        };
        let on = |name: &str| setting(name) == &json!(true);
        let field = |name: &str| strings(&app["fields"][name]);
        let one = |name: &str| field(name).into_iter().next();
        Protection {
            application: id.to_string(),
            accept_encrypted_elements: on("acceptEncryptedElements"),
            encrypt_request: on("encryptRequest"),
            request_elements: field("wstrustEncryptRequestElements"),
            encrypt_response: on("encryptResponse"),
            response_elements: field("wstrustEncryptResponseElements"),
            recipient_ignores_key_usage: on("recipientIgnoresKeyUsage"),
            encryption_certificate: one("wstrustEncryptionCertificate")
                .unwrap_or_default(),
            response_recipient_xpath: one("wstrustResponseRecipientXPath")
                .unwrap_or_default(),
            encryption_algorithm: s(setting("encryptionAlgorithm")).into(),
            key_transport_algorithm: s(setting("keyTransportAlgorithm")).into(),
            sign_request: signature_required(None, None, on("signRequest")),
            sign_request_elements: field("wstrustSignRequestElements"),
            sign_response: on("signResponse"),
            sign_response_elements: field("wstrustSignResponseElements"),
            encrypt_before_signing: s(setting("responseProtectionOrder"))
                == "encrypt-then-sign",
            encrypt_signature: on("encryptSignature"),
            holds_decryption_key: app["holds"].is_string(),
        }
    }

    fn application(&self, wanted: impl Fn(&str, &Json) -> bool) -> String {
        let apps = self.case["apps"].as_object().unwrap();
        let found = apps.iter().find(|(id, app)| wanted(id, app));
        found.map(|(id, _)| id.clone()).unwrap_or_default()
    }
}

impl Applications for Stage<'_> {
    fn protection_of(&self, address: &str) -> Protection {
        let id = self.application(|id, app| {
            !address.is_empty()
                && (s(&app["address"]) == address || id == address)
        });
        self.protection(&id)
    }
}

impl DecryptionKeys for Stage<'_> {
    fn holder_of(&self, handle: &str) -> Option<String> {
        let id = self.application(|_, app| {
            app["holds"].as_str().is_some_and(|name| {
                wss_certificate_handles(&self.keys[name].1)
                    .iter()
                    .any(|h| h == handle)
            })
        });
        (!id.is_empty()).then_some(id)
    }

    fn key_of(&self, id: &str) -> Option<Arc<DecryptionKey>> {
        let app = &self.case["apps"][id];
        (app["sealed"] != json!(true))
            .then(|| self.keys[s(&app["holds"])].2.clone())
    }

    fn realm_keys(&self) -> Vec<Arc<DecryptionKey>> {
        let named = strings(&self.case["realm"]);
        if named.is_empty() {
            return vec![self.keys["realm"].2.clone()];
        }
        named.iter().map(|n| self.keys[n].2.clone()).collect()
    }
}

impl RecipientTrust for Stage<'_> {
    fn encryption_recipient(
        &self,
        pem: &str,
        ignore_key_usage: bool,
        named: bool,
    ) -> Result<(), String> {
        self.asked.lock().unwrap().push(json!({
            "door": "encryption-recipient", "pem": pem,
            "ignoreKeyUsage": ignore_key_usage, "named": named }));
        match self.case["refuses"].as_str() {
            Some(why) => Err(why.to_string()),
            None => Ok(()),
        }
    }
}

/// Opens an answer with one key, whoever it is for.
struct Holds(Arc<DecryptionKey>);

impl DecryptionKeys for Holds {
    fn holder_of(&self, _handle: &str) -> Option<String> {
        None
    }
    fn key_of(&self, _application: &str) -> Option<Arc<DecryptionKey>> {
        None
    }
    fn realm_keys(&self) -> Vec<Arc<DecryptionKey>> {
        vec![self.0.clone()]
    }
}

fn text(doc: &Document) -> String {
    doc.serialize()
}

/// The text of these elements left out, whatever their prefix.
fn without(xml: &str, names: &[&str]) -> String {
    let mut out = String::with_capacity(xml.len());
    let mut rest = xml;
    while let Some(at) = rest.find('>') {
        let (head, tail) = rest.split_at(at + 1);
        out.push_str(head);
        rest = tail;
        let tag = head.rsplit('<').next().unwrap_or_default();
        let name = tag.split([' ', '>']).next().unwrap_or_default();
        let local = name.rsplit(':').next().unwrap_or_default();
        if !tag.starts_with('/') && names.contains(&local) {
            rest = &rest[rest.find('<').unwrap_or(0)..];
        }
    }
    out + rest
}

const RANDOM: [&str; 2] = ["CipherValue", "PublicKey"];

fn check(case: &Json, keys: &Keys, at: DateTime<Utc>) -> Vec<String> {
    let node = &case["node"];
    let strict = case["strict"] == json!(true);
    let crypto = CryptoPolicy {
        signatures: XmlPolicy {
            broken_algorithms: !strict,
            ..XmlPolicy::default()
        },
        broken_algorithms: !strict,
        allows_legacy_hashes: !strict,
        ..CryptoPolicy::default()
    };
    let stage = Stage {
        case,
        keys,
        asked: Mutex::new(Vec::new()),
    };
    let mut wrong = Vec::new();
    let mut same = |what: &str, got: Json, want: Json| {
        if got != want {
            wrong.push(format!("{what}\n  Rust {got}\n  Node {want}"));
        }
    };
    let arrived = Document::parse(s(&case["xml"])).unwrap();
    let mut request = Arrival::new(arrived);
    let ciphertext = request.has_ciphertext();
    same("ciphertext", json!(ciphertext), node["ciphertext"].clone());
    let before = request.decrypts_before_verifying();
    same("before", json!(before), node["before"].clone());
    if ciphertext {
        let copy = request.opened_copy(&stage, &crypto);
        same("copy", told(&copy), outcome(&node["copy"]));
        if let Ok(copy) = copy {
            let xml = json!(text(copy.document()));
            same("the copy", xml, node["copy"]["xml"].clone());
        }
    }
    if let Some(over) = case["signed"].as_str().filter(|v| !v.is_empty()) {
        request.mark_signed(over == "opened", &crypto);
    }
    let mut consulted = 0;
    let opened = request.open(&stage, &stage, &crypto, |_| {
        consulted += 1;
        None
    });
    same("consulted", json!(consulted), node["consulted"].clone());
    same("open", told(&opened), outcome(&node["open"]));
    let Ok(app) = opened else { return wrong };
    let xml = json!(text(request.document()));
    same("the request", xml, node["open"]["xml"].clone());
    same(
        "application",
        json!(app.application),
        node["application"].clone(),
    );
    let again = applies_to_address(request.document());
    assert_eq!(app, stage.protection_of(&again));
    let held = hold_request(&request, &app, &crypto);
    same("hold", told(&held), outcome(&node["hold"]));
    let asked = beyond_policy(request.document(), &app, &crypto);
    same("algorithms", told(&asked), outcome(&node["algorithms"]));

    let (key, certificate, _) = &keys["realm"];
    let key = PKey::private_key_from_pem(key.as_bytes()).unwrap();
    let key = SoftwareKey::of(key, Arc::new(InPlace));
    let signer = AnswerSigner {
        key: &key,
        certificate_pem: if case["uncertified"] == json!(true) {
            ""
        } else {
            certificate
        },
        algorithm: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
    };
    let answer = s(&case["answer"]).to_string();
    let answer = now(protect(
        answer, &request, &app, &signer, &stage, &crypto, at,
    ));
    same("protect", told(&answer), outcome(&node["protect"]));
    let asked = json!(*stage.asked.lock().unwrap());
    same("the certificate check", asked, node["asked"].clone());
    let Ok(answer) = answer else { return wrong };
    let theirs = s(&node["protect"]["xml"]);
    // A signature over ciphertext differs with it.
    let mut names = RANDOM.to_vec();
    if app.encrypt_before_signing && app.encrypt_response {
        names.extend(["DigestValue", "SignatureValue"]);
    }
    same(
        "the answer",
        json!(without(&answer, &names)),
        json!(without(theirs, &names)),
    );
    if let Some(to) = case["opens"].as_str() {
        let holds = Holds(keys[to].2.clone());
        let open = |xml: &str| {
            Arrival::new(Document::parse(xml).unwrap())
                .opened_copy(&holds, &crypto)
                .map(|copy| text(copy.document()))
                .map_err(|r| r.reason)
        };
        let verified = |xml: &str| {
            let read = verify_ws_security_signature(
                xml,
                Some(certificate),
                &crypto.signatures,
            );
            json!([read.ok, read.why])
        };
        let (ours, other) = (open(&answer), open(theirs));
        // What is opened still carries the random parts of its keys.
        let same_plain = |ours: &Result<String, String>| {
            json!(ours.as_deref().map(|xml| without(xml, &names)))
        };
        same("opened", same_plain(&ours), same_plain(&other));
        if app.sign_response {
            let signed = if app.encrypt_before_signing {
                same("Node's, verified", verified(theirs), json!([true, ""]));
                answer
            } else {
                ours.unwrap_or_default()
            };
            same("verified", verified(&signed), json!([true, ""]));
        }
    }
    wrong
}

#[test]
fn an_exchange_is_protected_as_nodes() {
    let Some(v) = vectors() else { return };
    let keys = keys(v);
    let at = DateTime::from_timestamp_millis(v["now"].as_i64().unwrap());
    let all = rows(&v["exchanges"]);
    // Independent cases, a thread each few of them.
    let part = all.len().div_ceil(8).max(1);
    let wrong: Vec<String> = std::thread::scope(|scope| {
        let threads: Vec<_> = all
            .chunks(part)
            .map(|some| {
                scope.spawn(|| {
                    some.iter()
                        .flat_map(|case| {
                            let name = s(&case["name"]).to_string();
                            check(case, &keys, at.unwrap())
                                .into_iter()
                                .map(move |w| format!("{name}: {w}"))
                        })
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        threads
            .into_iter()
            .flat_map(|t| t.join().unwrap())
            .collect()
    });
    eprintln!("{} exchanges, {} disagree", all.len(), wrong.len());
    assert!(all.len() > 1000);
    assert!(
        wrong.is_empty(),
        "{}",
        wrong[..wrong.len().min(8)]
            .join("\n")
            .chars()
            .take(9000)
            .collect::<String>()
    );
}

#[test]
fn an_expression_selects_what_nodes_selects() {
    let Some(v) = vectors() else { return };
    let documents: Vec<Document> = strings(&v["xpath"]["documents"])
        .iter()
        .map(|xml| Document::parse(xml).unwrap())
        .collect();
    let all = rows(&v["xpath"]["cases"]);
    let mut wrong = Vec::new();
    for one in all {
        let at = one["document"].as_u64().unwrap() as usize;
        let doc = &documents[at];
        let elements = doc.descendants(Document::ROOT);
        let got = match select(doc, s(&one["expression"])) {
            Ok(found) => {
                let places: Vec<_> = found
                    .iter()
                    .map(|n| elements.iter().position(|e| e == n))
                    .collect();
                json!({ "document": at, "expression": one["expression"],
                        "selected": places })
            }
            Err(r) => json!({ "document": at,
                "expression": one["expression"], "code": r.code.as_str(),
                "fault": r.fault.name(), "reason": r.reason }),
        };
        if got != *one {
            wrong.push(format!("Rust {got}\nNode {one}"));
        }
    }
    eprintln!("{} expressions, {} disagree", all.len(), wrong.len());
    assert!(all.len() > 100);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The registry, the authority and the audit log of one act.
struct Office<'a> {
    case: &'a Json,
    written: Mutex<Vec<Json>>,
    audited: Mutex<Vec<Json>>,
}

impl Office<'_> {
    fn refusal(&self) -> Result<(), NotWritten> {
        let Some(refusal) = self.case["refusal"].as_array() else {
            return Ok(());
        };
        let code = [
            sts_core::errors::codes::STS_REG_0371,
            sts_core::errors::codes::STS_REG_0372,
        ]
        .into_iter()
        .find(|c| c.as_str() == s(&refusal[0]))
        .unwrap();
        let errors = vec![s(&refusal[1]).to_string()];
        Err(NotWritten::Refused { code, errors })
    }

    fn wrote(&self, application: &str, actor: &str, pair: Json) {
        self.written.lock().unwrap().push(json!({
            "application": application, "actor": actor, "pair": pair }));
    }
}

impl KeyRegistry for Office<'_> {
    fn application(&self, identifier: &str) -> Option<String> {
        (self.case["known"] != json!(false)
            && identifier.eq_ignore_ascii_case("app"))
        .then(|| "app".to_string())
    }

    fn replace(
        &self,
        application: &str,
        pair: &NewKeyPair,
        handles: &[String],
        actor: &str,
    ) -> Result<(), NotWritten> {
        if let Some(holder) = self.case["holder"].as_str() {
            let facts = &self.case["facts"];
            let theirs =
                s(&facts["subject"]).contains("own") && !handles.is_empty();
            if theirs && holder != application {
                return Err(NotWritten::HeldBy(holder.to_string()));
            }
        }
        self.wrote(
            application,
            actor,
            json!({ "certificate": pair.certificate_pem,
                    "chain": pair.chain_pem,
                    "privateKey": pair.private_key_pem,
                    "source": pair.source.as_str() }),
        );
        self.refusal()
    }

    fn clear(
        &self,
        application: &str,
        actor: &str,
    ) -> Result<bool, NotWritten> {
        if self.case["held"] == json!(false) {
            return Ok(false);
        }
        self.wrote(application, actor, Json::Null);
        self.refusal().map(|()| true)
    }
}

impl KeyAudit for Office<'_> {
    fn record(&self, event: KeyEvent) {
        assert!(!format!("{event:?}").contains("PRIVATE KEY"));
        let mut detail =
            json!({ "identifier": event.application, "via": event.via });
        if let Some((facts, alg)) = event.detail {
            detail["serialHex"] = json!(facts.serial_hex);
            detail["keyAlg"] = json!(alg);
            detail["subject"] = json!(facts.subject);
        }
        self.audited.lock().unwrap().push(json!({
            "action": event.action, "actor": event.actor,
            "target": event.application, "summary": event.summary,
            "detail": detail }));
    }
}

#[test]
fn an_application_page_acts_as_nodes() {
    let Some(v) = vectors() else { return };
    let all = rows(&v["acts"]);
    let mut wrong = Vec::new();
    for case in all {
        let office = Office {
            case,
            written: Mutex::new(Vec::new()),
            audited: Mutex::new(Vec::new()),
        };
        let actor = Actor {
            name: s(&case["ctx"]["actor"]).into(),
            via: s(&case["ctx"]["via"]).into(),
        };
        let desk = Desk {
            registry: &office,
            audit: &office,
            actor: &actor,
        };
        let body = &case["body"];
        let answer = match s(&case["act"]) {
            "issue" => {
                let days = body["days"].as_f64().map(|d| d as u32);
                let asked = desk.issue_request("APP", s(&body["keyAlg"]), days);
                asked.and_then(|asked| {
                    let mut o = json!({ "identifier": asked.application,
                        "encryptionHolder": "application",
                        "keyAlg": asked.key_alg,
                        "commonName": asked.common_name });
                    if let Some(days) = asked.days {
                        o["days"] = json!(days);
                    }
                    office.written.lock().unwrap().push(json!({ "asked": o }));
                    let made = if case["unissued"].is_array() {
                        Err(strings(&case["unissued"]))
                    } else {
                        Ok(IssuedPair {
                            pair: NewKeyPair {
                                certificate_pem: s(&v["keys"]["own"]["cert"])
                                    .into(),
                                chain_pem: s(&v["keys"]["realm"]["cert"])
                                    .into(),
                                private_key_pem: s(&v["keys"]["own"]["key"])
                                    .into(),
                                source: KeySource::Issued,
                            },
                            key_alg: asked.key_alg.clone(),
                            facts: CertificateFacts {
                                subject: "CN=app-encrypt".into(),
                                serial_hex: "0a1b".into(),
                            },
                            not_after: "2027-12-22T00:00:00.000Z".into(),
                        })
                    };
                    desk.record_issued(&asked, made)
                })
            }
            "upload" => desk.upload(
                "APP",
                s(&body["certificate"]),
                s(&body["privateKey"]),
                |_| CertificateFacts {
                    subject: s(&case["facts"]["subject"]).into(),
                    serial_hex: s(&case["facts"]["serialHex"]).into(),
                },
                DateTime::from_timestamp_millis(v["now"].as_i64().unwrap())
                    .unwrap(),
            ),
            _ => desk.remove("APP"),
        };
        let answer = match answer {
            Ok(done) => json!({ "ok": true, "message": done.message,
                                "application": done.application }),
            Err(r) => json!({ "ok": false, "code": r.code.as_str(),
                              "errors": r.errors }),
        };
        let written = json!(*office.written.lock().unwrap());
        let audited = json!(*office.audited.lock().unwrap());
        for (what, got) in [
            ("answer", answer),
            ("written", written),
            ("audited", audited),
        ] {
            if got != case[what] {
                wrong.push(format!(
                    "{} {what}\n  Rust {got}\n  Node {}",
                    case["act"], case[what]
                ));
            }
        }
    }
    eprintln!("{} acts, {} disagree", all.len(), wrong.len());
    assert!(all.len() > 30);
    assert!(
        wrong.is_empty(),
        "{}",
        wrong[..wrong.len().min(5)]
            .join("\n")
            .chars()
            .take(6000)
            .collect::<String>()
    );
}
