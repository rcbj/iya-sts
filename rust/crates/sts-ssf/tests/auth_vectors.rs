// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Who may read and change a stream, against Node's
//! (`tests/tools/ssf-auth-vectors.js`): one request under each setting,
//! mode and need, the whole decision compared. Compares nothing without
//! `STS_CRYPTO_VECTORS`.

#![allow(clippy::unwrap_used)] // a test file

mod common;

use std::sync::Mutex;

use common::{b, count_of, list, s, strings, vectors, Tally, TestWorld};
use serde_json::{json, Value as Json};
use sts_core::errors::ErrorCode;
use sts_ssf::auth::{
    self, need_of_poll, AuthMode, Caller, CertificateAnswer, CertificateHolder,
    Credentials, Gate, GnapAnswer, GnapToken, Need, PasswordAnswer, Request,
    TokenAnswer,
};
use sts_ssf::owner::Principal;

/// The realm's verifiers, answering what the case says.
struct Facts<'a> {
    all: &'a Json,
    case: &'a Json,
    door: Mutex<Vec<Json>>,
}

fn code_of(value: &Json) -> Option<ErrorCode> {
    let text = value["code"].as_str()?;
    Some(sts_core::errors::known(text).unwrap())
}

impl Credentials for Facts<'_> {
    async fn access_token(&self) -> TokenAnswer {
        let token = &self.case["token"];
        if let Some(how) = token.get("refused") {
            return TokenAnswer::Refused {
                code: code_of(how),
                status: count_of(&how["status"]) as u16,
                description: s(&how["description"]).into(),
                headers: how["headers"]
                    .as_object()
                    .into_iter()
                    .flatten()
                    .map(|(k, v)| (k.clone(), s(v).to_string()))
                    .collect(),
            };
        }
        if !b(&token["verified"]) {
            return TokenAnswer::Unverified;
        }
        TokenAnswer::Verified {
            claims: token["claims"].as_object().unwrap().clone(),
            dpop: b(&token["dpop"]),
        }
    }

    async fn gnap_token(&self) -> GnapAnswer {
        let gnap = &self.case["gnap"];
        if b(&gnap["unjudged"]) {
            return GnapAnswer::Unjudged;
        }
        if b(&gnap["shared"]) {
            return GnapAnswer::Unspent;
        }
        let presented = &gnap["presented"];
        if presented.is_null() {
            return GnapAnswer::Missing;
        }
        if !b(&presented["ok"]) {
            return GnapAnswer::Refused {
                code: code_of(presented),
                why: s(&presented["why"]).into(),
                err: s(&presented["gnapError"]).into(),
            };
        }
        if let Some(spent) = gnap.get("spent") {
            return GnapAnswer::ProofRefused {
                code: code_of(spent),
                why: s(&spent["why"]).into(),
            };
        }
        let record = &presented["record"];
        GnapAnswer::Accepted(GnapToken {
            instance_id: s(&record["instanceId"]).into(),
            format: s(&record["format"]).into(),
            method: s(&presented["method"]).into(),
            rs_identifiers: strings(&record["rsIdentifiers"]),
            access: record["access"].clone(),
        })
    }

    fn gnap_covers(&self, access: &Json, wanted: &Json) -> bool {
        let row = list(&self.all["covers"])
            .iter()
            .find(|row| &row[0] == access && &row[1] == wanted)
            .unwrap_or_else(|| panic!("not in the table: {access} {wanted}"));
        b(&row[2])
    }

    async fn door_blocked(&self, _user: &str) -> bool {
        b(&self.case["blocked"])
    }

    async fn password(&self, _user: &str, _password: &str) -> PasswordAnswer {
        match s(&self.case["password"]) {
            "ok" => PasswordAnswer::Accepted { app_password: None },
            "app-password" => PasswordAnswer::Accepted {
                app_password: Some("phone".into()),
            },
            "reserved-refusal" => PasswordAnswer::Reserved,
            "second-factor-required" => PasswordAnswer::SecondFactor,
            _ => PasswordAnswer::Refused,
        }
    }

    async fn door_result(&self, user: &str, accepted: bool) {
        self.door.lock().unwrap().push(json!([user, accepted]));
    }

    async fn admin_write(&self, _user: &str) -> bool {
        b(&self.case["admin"])
    }

    async fn certificate(&self) -> CertificateAnswer {
        let revoked = &self.case["revocation"];
        if b(&revoked["refused"]) {
            return CertificateAnswer::Revoked {
                code: code_of(revoked),
                why: s(&revoked["why"]).into(),
            };
        }
        let gate = &self.case["certificate"];
        let identity = &gate["identity"];
        if gate.is_null() {
            return CertificateAnswer::Absent;
        }
        let ok = b(&gate["ok"]);
        match s(&gate["error"]) {
            "NOT_STORED" => return CertificateAnswer::NotStored,
            "STORED_TWICE" => return CertificateAnswer::StoredTwice,
            _ => {}
        }
        let accepted = b(&identity["accepted"]);
        if ok && !accepted && !b(&identity["issuedHere"]) {
            return CertificateAnswer::Absent;
        }
        if !ok {
            let why = [&gate["why"], &identity["why"]]
                .into_iter()
                .map(s)
                .find(|one| !one.is_empty());
            return CertificateAnswer::Refused {
                why: why.unwrap_or("").into(),
            };
        }
        if !accepted {
            // Node words this one as the holder's kind.
            return CertificateAnswer::Refused {
                why: format!(
                    "it was issued to the {} \"{}\", and a receiver \
                     authenticated by its certificate is an application",
                    s(&identity["kind"]),
                    s(&identity["username"])
                ),
            };
        }
        CertificateAnswer::Held(CertificateHolder {
            kind: s(&identity["kind"]).into(),
            name: s(&identity["username"]).into(),
            serial_hex: s(&identity["serialHex"]).into(),
            fingerprint: s(&identity["fingerprint"]).into(),
            stored: b(&identity["stored"]),
            still_held: self.case["held"] != json!(false),
            why: s(&identity["why"]).into(),
        })
    }

    async fn still_held(&self, _holder: &CertificateHolder) -> bool {
        self.case["held"] != json!(false)
    }

    async fn declared_scopes(&self, client: &str) -> Option<Vec<String>> {
        self.all["declared"].get(client).map(strings)
    }

    async fn narrow_scope(&self, scopes: &[String], _: &str) -> Vec<String> {
        let mut held = scopes.to_vec();
        if self.case["roles"].is_array() {
            let roles = strings(&self.case["roles"]);
            held.retain(|one| roles.contains(one));
        }
        held
    }
}

/// The owner as Node writes it, which names the kind of a client too.
fn owner_of(caller: &Caller) -> Json {
    match &caller.who {
        Principal::Person { sub, client } => {
            json!({ "kind": "person", "sub": sub, "client": client })
        }
        Principal::Basic { name } => json!({ "kind": "basic", "name": name }),
        Principal::Software => json!("software"),
    }
}

fn node_owner(owner: &Json) -> Json {
    match s(&owner["kind"]) {
        "person" | "basic" => owner.clone(),
        _ => json!("software"),
    }
}

fn node_headers(headers: &Json) -> Json {
    let mut out = Vec::new();
    for (name, value) in headers.as_object().into_iter().flatten() {
        match value {
            Json::Array(all) => {
                out.extend(all.iter().map(|one| json!([name, one])));
            }
            one => out.push(json!([name, one])),
        }
    }
    Json::Array(out)
}

fn words(text: &str) -> Vec<&str> {
    let mut out: Vec<&str> = Vec::new();
    for one in text.split_whitespace() {
        if !out.contains(&one) {
            out.push(one);
        }
    }
    out
}

#[tokio::test]
async fn decisions() {
    let Some(all) = vectors() else {
        return;
    };
    let v = &all["auth"];
    let mut t = Tally::default();
    for run in list(&v["runs"]) {
        let case = &v["cases"][count_of(&run[0]) as usize];
        let over = json!({ "over": v["settings"][count_of(&run[1]) as usize] });
        let how = &v["modes"][count_of(&run[2]) as usize];
        let need = match s(&run[3]) {
            "none" => Need::Open,
            "read" => Need::Read,
            _ => Need::Write,
        };
        let world = TestWorld::new(&all, &over, false);
        let facts = Facts {
            all: v,
            case,
            door: Mutex::default(),
        };
        let gate = Gate {
            world: world.world(),
            mode: AuthMode {
                gates_shared_signals: b(&how["gates"]),
                verifies_credentials: b(&how["verifies"]),
                restricts_unscoped_people: b(&how["restricts"]),
            },
            credentials: &facts,
        };
        let request = Request {
            authorization: s(&case["authorization"]).into(),
            base_url: s(&v["base"]).into(),
            target: "/ssf/stream".into(),
        };
        let node = &run[4];
        let what = format!("{case} {over} {how} {}", run[3]);
        let (ours, node) = match gate.authenticate(&request, need).await {
            Ok(caller) => (
                json!({ "ok": true, "scheme": caller.scheme.as_str(),
                        "principal": caller.principal,
                        "scopes": words(&caller.scopes.join(" ")),
                        "owner": owner_of(&caller), "note": caller.note }),
                json!({ "ok": node["ok"], "scheme": node["scheme"],
                        "principal": node["principal"],
                        "scopes": words(s(&node["scopes"])),
                        "owner": node_owner(&node["owner"]),
                        "note": s(&node["note"]) }),
            ),
            Err(no) => (
                json!({ "ok": false, "code": no.code.as_str(),
                        "status": no.status, "err": no.err,
                        "description": no.description,
                        "headers": no.headers }),
                json!({ "ok": node["ok"], "code": node["errorCode"],
                        "status": node["status"], "err": node["err"],
                        "description": node["description"],
                        "headers": node_headers(&node["headers"]) }),
            ),
        };
        t.value(&what, &ours, &node);
        let door = Json::Array(facts.door.into_inner().unwrap());
        t.value(&what, &door, &run[5]);
        t.value(&what, &world.audited(), &run[6]);
    }
    t.done("who may");
    let mut t = Tally::default();
    for (over, node) in list(&v["settings"]).iter().zip(list(&v["schemes"])) {
        let world = TestWorld::new(&all, &json!({ "over": over }), false);
        let ours = auth::schemes_for_metadata(world.world());
        t.value(&over.to_string(), &ours, node);
    }
    t.done("schemes");
}

#[test]
fn a_poll_that_acknowledges_is_a_write() {
    for (body, need) in [
        (json!({}), Need::Read),
        (json!({ "ack": [], "setErrs": {} }), Need::Read),
        (json!({ "ack": "x", "setErrs": "x" }), Need::Read),
        (json!({ "ack": ["a"] }), Need::Write),
        (json!({ "setErrs": { "a": {} } }), Need::Write),
        (Json::Null, Need::Read),
    ] {
        assert_eq!(need_of_poll(&body), need, "{body}");
    }
}

#[test]
fn a_credential_is_not_printed() {
    let request = Request {
        authorization: "Basic c2VjcmV0".into(),
        ..Request::default()
    };
    assert!(!format!("{request:?}").contains("c2VjcmV0"));
}

#[test]
fn a_pep_name_is_one_token() {
    let long = "x".repeat(128);
    for good in ["pep-1", "..", "a_B.9", long.as_str()] {
        assert_eq!(auth::pep_member(Some(good)).as_deref(), Ok(good));
    }
    assert_eq!(auth::pep_member(None).as_deref(), Ok(""));
    let too_long = "x".repeat(129);
    for bad in ["", "a b", "a,b", "a\n", "p\u{e9}p", too_long.as_str()] {
        let refused = auth::pep_member(Some(bad)).unwrap_err();
        assert_eq!(refused.status, 400, "{bad:?}");
    }
}
