// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The world the vectors of `tests/tools/wstrust-credential-vectors.js` are
//! asked of: its people, applications, passwords, certificates and tickets,
//! behind the traits the service reads them through. The signatures of the
//! assertions are checked for real.

#![allow(clippy::unwrap_used, dead_code)] // for tests, each using a part

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use chrono::{DateTime, Utc};
use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_crypto::wss_keys::wss_certificate_handles;
use sts_crypto::xmldsig::{verify_xml_signature, KeyReference, VerifyOptions};
use sts_crypto::xmlenc::DecryptionKey;
use sts_saml::binding::node_base64;
use sts_ws_trust::decryption_key::DecryptionKeys;
use sts_ws_trust::protection::CryptoPolicy;
use sts_ws_trust::verification::{
    Application, ConnectionCertificate, Directory, GateAnswer, Holder,
    KerberosAcceptor, NoHolder, NotOurs, NotSpent, OneTimeValue, OneTimeValues,
    OwnKeys, PasswordVerdict, Passwords, Pending, RegisteredFor, Service,
    Signers, Ticket, TicketShape,
};

/// The keys of the vectors, by name.
pub type Keys = HashMap<String, Arc<DecryptionKey>>;

/// A member of the vectors; `None`, said out loud, without them.
pub fn vectors(member: &str) -> Option<Json> {
    let dir = std::env::var_os("STS_CRYPTO_VECTORS")?;
    let file = std::path::Path::new(&dir).join("wstrust-node.json");
    let read = std::fs::read(file).ok()?;
    let mut read: Json = serde_json::from_slice(&read).unwrap();
    let found = Some(read[member].take()).filter(|p| !p.is_null());
    if found.is_none() {
        eprintln!("no WS-Trust {member} vectors");
    }
    found
}

pub fn s(v: &Json) -> &str {
    v.as_str().unwrap_or_default()
}

pub fn rows(v: &Json) -> &[Json] {
    v.as_array().map_or(&[], Vec::as_slice)
}

pub fn strings(v: &Json) -> Vec<String> {
    rows(v).iter().map(|one| s(one).to_string()).collect()
}

/// A future whose stores answer in place.
pub fn now<T>(future: impl std::future::Future<Output = T> + Send) -> T {
    let mut future = Box::pin(future);
    let mut context = Context::from_waker(Waker::noop());
    match future.as_mut().poll(&mut context) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("the stores answer in place"),
    }
}

/// The stores and gates, answering for one case.
pub struct World<'a> {
    pub all: &'a Json,
    pub case: &'a Json,
    pub keys: &'a Keys,
    pub spent: Mutex<Vec<OneTimeValue>>,
    pub accepted: Mutex<Vec<Json>>,
}

impl<'a> World<'a> {
    pub fn new(all: &'a Json, case: &'a Json, keys: &'a Keys) -> World<'a> {
        World {
            all,
            case,
            keys,
            spent: Mutex::default(),
            accepted: Mutex::default(),
        }
    }

    pub fn world(&self) -> &Json {
        &self.all["world"]
    }

    pub fn development(&self) -> bool {
        self.case["development"] == json!(true)
    }

    pub fn cert_of(&self, name: &str) -> &str {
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
            service_principal: rows(&one["principal"])
                .first()
                .map(|spn| (s(spn).into(), s(&one["principal"][1]).into())),
            trusted_for_delegation: rows(&self.case["facts"]["trusted"])
                .contains(&json!(id)),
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

pub fn holder(v: &Json) -> Holder {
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
            .or_else(|| {
                let known = &self.world()["applications"][address];
                known.is_object().then(|| address.to_string())
            })
    }

    fn registered_for(&self, address: &str) -> Option<RegisteredFor> {
        self.app_where(|one| rows(&one["addresses"]).contains(&json!(address)))
            .map(|identifier| RegisteredFor {
                identifier,
                attribute: "wstrustAppliesTo".to_string(),
            })
    }

    fn application_of_transited(&self, service: &str) -> Option<String> {
        let known = &self.world()["applications"][service];
        known.is_object().then(|| service.to_string())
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

    // Every token of a case is bound to what it names, or to nothing.
    fn unshown_binding(&self, _: &str, _: &Json) -> Option<String> {
        self.case["unshown"].as_str().map(str::to_string)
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
                shape: match s(&one["shape"]) {
                    "s4u2proxy" => TicketShape::S4u2Proxy,
                    "forwarded" => TicketShape::Forwarded,
                    _ => TicketShape::Own,
                },
                transited: strings(&one["transited"]),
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

pub struct Connection<'a>(pub &'a Json);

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

pub fn keys(all: &Json) -> Keys {
    let keys = all["keys"].as_object().unwrap().iter();
    keys.map(|(name, one)| {
        let key = DecryptionKey::from_pem(s(&one["key"]));
        (name.clone(), Arc::new(key))
    })
    .collect()
}

pub fn service<'a>(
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
