// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `POST /sts` held to Node, whole requests to whole answers: the
//! `operations` member of `wstrust-node.json`, written by
//! `tests/tools/wstrust-operation-vectors.js` in the image that compiles the
//! service. The directory is `STS_CRYPTO_VECTORS`, never committed; with it
//! unset each test says so and passes.
//!
//! An identifier is random and a signature follows it, so both answers are
//! compared with those masked, a JWT by its header and claims; and every
//! token and answer signed here is verified.

#![allow(clippy::unwrap_used)] // a test file

use std::collections::HashSet;
use std::sync::{Arc, Barrier, Mutex};

use regex::Regex;
use serde_json::{json, Map, Value as Json};
use sts_core::errors::codes;
use sts_crypto::signer::{InPlace, SoftwareKey};
use sts_crypto::xmldsig::{verify_xml_signature, VerifyOptions};
use sts_saml::assertion::{AttributeRow, Instants};
use sts_saml::binding::node_base64;
use sts_saml::saml11::Attribute11;
use sts_ws_trust::credential::DelegationElement;
use sts_ws_trust::delegation::{
    Act, ActorNames, Artifact, DelegationDecision, DelegationPolicy,
    DelegationQuestion, FailedRule,
};
use sts_ws_trust::encryption::RecipientTrust;
use sts_ws_trust::operation::{
    answer, Exchange, IssuancePolicy, IssueQuestion, IssueSettings, NotAllowed,
    Outcome, Record,
};
use sts_ws_trust::protection::{Applications, CryptoPolicy, Protection};
use sts_ws_trust::soap::SoapVersion;
use sts_ws_trust::ticket::{Kdc, MintedTicket, TicketOrder};
use sts_ws_trust::token::{ClaimQuestion, Claims, JwtSigner, RealmSigner};
use sts_ws_trust::verification::{
    ConnectionCertificate, Directory, KerberosAcceptor, NotSpent, OneTimeValue,
    OneTimeValues, Pending,
};

mod world;
use world::{keys, now, rows, s, service, strings, vectors, Connection, World};

const RSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";

/// The policies, the claims and the KDC of one case.
struct Facts<'a> {
    world: &'a World<'a>,
    asked: Mutex<Vec<Json>>,
    minted: Mutex<Vec<Json>>,
    decided: Mutex<Vec<Json>>,
}

impl DelegationPolicy for Facts<'_> {
    fn may_act_names(&self, may_act: &Json, actor: &ActorNames) -> bool {
        let sub = s(&may_act["sub"]).to_string();
        let names = !sub.is_empty()
            && (actor.sub == sub || actor.aliases.contains(&sub));
        let iss = s(&may_act["iss"]);
        names && (iss.is_empty() || iss == actor.iss)
    }

    fn decide(&self, q: &DelegationQuestion<'_>) -> DelegationDecision {
        let targets: Vec<&str> = Some(q.target)
            .filter(|t| !t.is_empty())
            .into_iter()
            .collect();
        let acts = q.requested == DelegationElement::ActAs;
        let asked = if acts { "delegation" } else { "impersonation" };
        self.decided.lock().unwrap().push(json!({
            "protocol": "WS-Trust", "requested": asked, "actor": q.actor,
            "subject": q.subject, "source": q.source, "targets": targets,
            "targetKind": "appliesTo", "mayActPresent": q.may_act_present,
            "mayActNamesActor": q.may_act_names_actor }));
        let told = self.of("decision");
        let refused = (told["allowed"] == json!(false)).then(|| {
            let rule = match s(&told["refusal"]) {
                "may-act" => FailedRule::MayAct,
                "intermediary" => FailedRule::Intermediary,
                "policy" => FailedRule::Policy,
                "semantics" => FailedRule::Semantics,
                "authority" => FailedRule::Authority,
                "other" => FailedRule::Other,
                _ => FailedRule::Target,
            };
            (rule, s(&told["why"]).to_string())
        });
        let known = &self.world.world()["applications"][q.actor];
        let target = self.world.registered_for(q.target);
        DelegationDecision {
            refused,
            enforced: !self.world.development(),
            names_the_actor: told["semantics"].as_str().unwrap_or(asked)
                == "delegation",
            intermediary: if known.is_object() { q.actor } else { "" }
                .to_string(),
            target: target
                .map_or_else(|| q.target.to_string(), |app| app.identifier),
            authorized_by: "a rule".to_string(),
        }
    }
}

/// An act, as Node hands it to its register.
fn act(one: &Act) -> Json {
    let acts = one.element == DelegationElement::ActAs;
    let artifacts = |all: &[Artifact]| -> Json {
        all.iter()
            .map(|a| {
                let mut out = json!({ "kind": a.kind, "note": a.note });
                if a.kind == "JWT" {
                    out["identifier"] = json!(a.identifier.len());
                } else if !a.identifier.is_empty() {
                    out["identifier"] = json!(a.identifier);
                }
                out
            })
            .collect()
    };
    let mut out = json!({ "protocol": "WS-Trust",
        "type": if acts { "wstrust-actas" } else { "wstrust-onbehalfof" },
        "outcome": if one.issued { "issued" } else { "refused" },
        "initial": { "presented": one.initial.presented,
                     "what": one.initial.what },
        "intermediary": { "presented": one.intermediary.presented,
                          "application": one.intermediary.application,
                          "what": one.intermediary.what },
        "target": { "application": one.target.application,
                    "what": one.target.what },
        "authorizedBy": one.authorized_by,
        "consumed": artifacts(&one.consumed),
        "produced": artifacts(&one.produced) });
    if one.issued {
        out["note"] = json!(one.note);
    } else {
        out["reason"] = json!(one.reason);
    }
    json!({ "act": out })
}

/// What was recorded, without what is random.
fn unnamed(records: &Json) -> Json {
    let mut records: Json =
        serde_json::from_str(&masked(&records.to_string())).unwrap();
    for one in records.as_array_mut().unwrap() {
        let Some(made) = one.pointer_mut("/act/produced/0") else {
            continue;
        };
        if made["kind"] == json!("JWT") && made["identifier"].is_string() {
            made["identifier"] = json!(s(&made["identifier"]).len());
        }
    }
    records
}

impl Facts<'_> {
    fn of(&self, name: &str) -> &Json {
        &self.world.case["facts"][name]
    }
}

impl IssuancePolicy for Facts<'_> {
    fn registered(&self, identifier: &str) -> bool {
        identifier == "mid"
            || self.world.world()["service"] == json!(identifier)
    }

    fn may_issue(&self, q: &IssueQuestion<'_>) -> Result<(), NotAllowed> {
        self.asked.lock().unwrap().push(json!({
            "application": q.application, "subject": q.subject,
            "authenticated": q.authenticated,
            "actor": q.actor.unwrap_or("") }));
        let no = &self.of("refuse")[q.subject];
        if no.is_null() {
            return Ok(());
        }
        Err(NotAllowed {
            why: s(&no["why"]).to_string(),
            retiring: no["retiring"] == json!(true),
        })
    }

    fn needs_a_role(&self, subject: &str, _app: &str) -> Option<String> {
        self.of("roles")[subject].as_str().map(str::to_string)
    }
}

impl Claims for Facts<'_> {
    fn access_token(&self, q: &ClaimQuestion<'_>) -> Map<String, Json> {
        let who = if q.username == "anonymous" {
            ""
        } else {
            q.username
        };
        let mut out = Map::new();
        let asked = [
            "access_token",
            who,
            q.sub,
            q.client_id,
            q.audience,
            q.application,
        ];
        out.insert("asked".into(), asked.join(" ").into());
        if let Some(own) = self.of("claims").as_object() {
            out.extend(own.clone());
        }
        out
    }

    fn scope(&self, application: &str) -> String {
        let held = strings(&self.of("scopes")[application]).join(" ");
        let held: Vec<&str> = held.split_whitespace().collect();
        if held.is_empty() || held == ["none"] {
            return String::new();
        }
        let app = &self.world.world()["applications"][application];
        format!("{} {} wstrust", held.join(" "), s(&app["clientId"]))
    }

    fn issued(&self, _: &str, _: &Instants, _: &str, _: &str) {}
    fn may_act(&self, sub: &str) -> Option<Json> {
        Some(self.of("mayAct")[sub].clone()).filter(|v| !v.is_null())
    }

    fn saml2(&self, name: &str, to: &str, app: &str) -> Vec<AttributeRow> {
        let row = |one: &Json| AttributeRow {
            name: s(&one["name"]).to_string(),
            name_format: s(&one["nameFormat"]).to_string(),
            friendly_name: s(&one["friendlyName"]).to_string(),
            values: values(one),
        };
        let asked = format!("saml2 {name} {to} {app}");
        let configured = rows(self.of("attributes")).iter().map(row);
        configured
            .chain([AttributeRow::one("asked", &asked)])
            .collect()
    }

    fn saml11(&self, name: &str, to: &str, app: &str) -> Vec<Attribute11> {
        let rows = self.saml2(name, to, app).into_iter();
        rows.map(|one| Attribute11 {
            values: if one.name == "asked" {
                vec![format!("saml11 {name} {to} {app}")]
            } else {
                one.values
            },
            name: one.name,
            ..Attribute11::default()
        })
        .collect()
    }
}

fn values(one: &Json) -> Vec<String> {
    if one["values"].is_array() {
        strings(&one["values"])
    } else {
        vec![s(&one["value"]).to_string()]
    }
}

impl Kdc for Facts<'_> {
    fn protected(&self, components: &[&str], _realm: &str) -> bool {
        !self.of("protected")[components.join("/")].is_null()
    }

    fn issue<'a>(
        &'a self,
        o: TicketOrder<'a>,
    ) -> Pending<'a, Result<MintedTicket, String>> {
        self.minted.lock().unwrap().push(json!({
            "type": o.token_type, "subject": o.subject,
            "realm": o.subject_realm.unwrap_or_default(),
            "target": { "spn": o.target.spn, "realm": o.target.realm },
            "transited": o.transited, "forwardable": o.forwardable,
            "forwardTgt": o.forward_tgt,
            "pac": o.carried_pac.map_or("", |_| "a PAC"),
            "seconds": o.lifetime_seconds }));
        let now = self.world.all["now"].as_i64().unwrap();
        let at =
            |ms| chrono::DateTime::from_timestamp_millis(now + ms).unwrap();
        let out = match self.of("kdc")["refuses"].as_str() {
            Some(why) => Err(why.to_string()),
            None => Ok(MintedTicket {
                token: "QVAtUkVR".to_string(),
                key_identifier: "a2V5+/8=".to_string(),
                proof_key: b"proof key".to_vec(),
                etype: 18,
                created: at(-1000),
                expires: at(299_000),
                service_principal: format!(
                    "{}@{}",
                    o.target.spn, o.target.realm
                ),
            }),
        };
        Box::pin(std::future::ready(out))
    }
}

impl Applications for Facts<'_> {
    fn protection_of(&self, address: &str) -> Protection {
        let app = &self.world.case["protected"]["mid"];
        let own = app["address"] == json!(address);
        Protection {
            accept_encrypted_elements: true,
            sign_request: own && app["settings"]["signRequest"] == json!(true),
            sign_response: own
                && app["settings"]["signResponse"] == json!(true),
            encryption_algorithm: "aes256-gcm".to_string(),
            key_transport_algorithm: "rsa-oaep".to_string(),
            ..Protection::default()
        }
    }
}

impl RecipientTrust for Facts<'_> {
    fn encryption_recipient(
        &self,
        _pem: &str,
        _ignore_key_usage: bool,
        _named: bool,
    ) -> Result<(), String> {
        Ok(())
    }
}

/// What is random, and what follows it, left out.
fn masked(body: &str) -> String {
    let text = |pattern: &str, with: &str, body: String| {
        let found = Regex::new(pattern).unwrap();
        found.replace_all(&body, with).into_owned()
    };
    let body = text("_[0-9a-f]{32}", "_ID", body.to_string());
    let body = text("krb5-[A-Za-z0-9_-]+", "krb5-ID", body);
    let body = text("<ds:(DigestValue|SignatureValue)>[^<]*", "<ds:$1>", body);
    let jwt = Regex::new(r">([\w-]+)\.([\w-]+)\.[\w-]+<").unwrap();
    jwt.replace_all(&body, |found: &regex::Captures| {
        let read = |part: &str| -> Json {
            serde_json::from_slice(&node_base64(part)).unwrap()
        };
        let mut claims = read(&found[2]);
        claims["jti"] = json!(s(&claims["jti"]).len());
        // By name, because the order of members is nobody's.
        let sorted = |of: &Json| -> Json {
            let by_name: std::collections::BTreeMap<_, _> =
                of.as_object().unwrap().iter().collect();
            json!(by_name)
        };
        format!(">{} {}<", sorted(&read(&found[1])), sorted(&claims))
    })
    .into_owned()
}

/// Every token this answer carries is signed by the realm.
fn signed_tokens(body: &str, world: &World) {
    let cert = world.cert_of("realm");
    if let (Some(from), Some(to)) =
        (body.find("<saml:Assertion"), body.find("</saml:Assertion>"))
    {
        let policy = CryptoPolicy::default();
        let verdict = verify_xml_signature(
            &body[from..to + "</saml:Assertion>".len()],
            &VerifyOptions {
                cert_pem: Some(cert),
                element: "Assertion",
                rfc_rsa_floor: true,
                policy: policy.signatures,
                ..VerifyOptions::default()
            },
        );
        assert!(verdict.ok, "{}", verdict.why);
    }
    let jwt = Regex::new(r">([\w-]+\.[\w-]+)\.([\w-]+)<").unwrap();
    if let Some(found) = jwt.captures(body) {
        let key = openssl::x509::X509::from_pem(cert.as_bytes()).unwrap();
        let key = key.public_key().unwrap();
        let sha256 = openssl::hash::MessageDigest::sha256();
        let mut check = openssl::sign::Verifier::new(sha256, &key).unwrap();
        let good =
            check.verify_oneshot(&node_base64(&found[2]), found[1].as_bytes());
        assert!(good.unwrap());
    }
}

fn is_assertion(one: &&Record) -> bool {
    matches!(one, Record::Assertion { .. })
}

/// What the vectors hold. They do not hold the assertions, which Node's
/// builders record: [`assertions_are_recorded`] asks for those.
fn recorded(all: &[Record]) -> Json {
    all.iter()
        .filter(|one| !is_assertion(one))
        .map(|one| match one {
            Record::Authenticated {
                name,
                is_client,
                method,
                note,
                application,
            } => {
                let mut row = json!({ "presented": name,
                    "protocol": "WS-Trust", "method": method, "note": note,
                    "application": application });
                if *is_client {
                    row["isClient"] = json!(true);
                }
                row
            }
            Record::Refused {
                name,
                code,
                fault,
                application,
            } => json!({ "refused": true, "presented": name,
                "protocol": "WS-Trust",
                "method": "WS-Security UsernameToken",
                "errorCode": code.as_str(), "codedElsewhere": true,
                "application": application, "note": fault.name() }),
            Record::Act(one) => act(one),
            Record::Assertion { .. } => Json::Null,
            Record::Sighting {
                applies_to,
                saml2,
                subject,
            } => json!({ "seen": { "identifier": applies_to,
                "kind": if *saml2 {
                    json!(["wstrust-relying-party", "saml2-service-provider"])
                } else {
                    json!("wstrust-relying-party")
                },
                "protocol": "WS-Trust", "user": subject,
                "note": "a token was issued for this AppliesTo",
                "fields": { "wstrustAppliesTo": applies_to,
                            "samlEntityId": applies_to } } }),
        })
        .collect()
}

/// An assertion in the answer is in the records, under its own identifier.
fn assertions_are_recorded(got: &Outcome) {
    let made: Vec<_> = got.records.iter().filter(is_assertion).collect();
    let answered = got.code.is_none() && got.body.contains("<saml:Assertion ");
    assert!(
        made.len() <= 1 && (!answered || made.len() == 1),
        "{made:?}"
    );
    if let (true, Some(Record::Assertion { id, .. })) = (answered, made.first())
    {
        assert!(got.body.contains(id.as_str()), "{id}");
    }
}

/// The answer to a case, with these one-time values.
fn answered(
    world: &World,
    facts: &Facts,
    key: &SoftwareKey,
    one_time: &dyn OneTimeValues,
) -> Outcome {
    let crypto = CryptoPolicy::default();
    let case = world.case;
    let connection =
        case["gate"].is_object().then(|| Connection(&case["gate"]));
    let none = Map::new();
    let exchange = Exchange {
        service: service(world, one_time, &crypto),
        settings: IssueSettings {
            issues_to_unregistered: world.development(),
            token_lifetime_min: 60,
            max_token_lifetime_min: 480,
            assertion_skew_s: facts.of("skew").as_f64().unwrap_or(0.0),
            client_subjects_namespaced: !world.development(),
            hides_failure_detail: !world.development(),
        },
        applications: facts,
        decryption_keys: world,
        recipient_trust: facts,
        policy: facts,
        delegation: facts,
        claims: facts,
        signer: RealmSigner {
            key,
            certificate_pem: world.cert_of("realm"),
            chain_pem: &[],
            algorithm: RSA_SHA256,
            canonicalization: "",
        },
        jwt: JwtSigner {
            key,
            algorithm: "RS256",
            key_id: "k1",
            certificate_header: &none,
        },
        acceptor: (case["kerberosOff"] != json!(true))
            .then_some(world as &dyn KerberosAcceptor),
        kdc: (case["issueOff"] != json!(true)).then_some(facts as &dyn Kdc),
        connection: connection
            .as_ref()
            .map(|one| one as &dyn ConnectionCertificate),
        over_tls: case["clear"] != json!(true),
    };
    now(sendable(answer(
        s(&case["xml"]),
        s(&case["type"]),
        &exchange,
    )))
}

/// The work moves to a CPU pool's thread (D22), so it has to be able to.
fn sendable<T: Send>(work: T) -> T {
    work
}

fn realm_key(all: &Json) -> SoftwareKey {
    let pem = s(&all["keys"]["realm"]["key"]);
    let key = openssl::pkey::PKey::private_key_from_pem(pem.as_bytes());
    SoftwareKey::of(key.unwrap(), Arc::new(InPlace))
}

fn facts<'a>(world: &'a World<'a>) -> Facts<'a> {
    Facts {
        world,
        asked: Mutex::default(),
        minted: Mutex::default(),
        decided: Mutex::default(),
    }
}

/// Two values from a little before where they part.
fn apart(ours: &Json, theirs: &Json) -> (String, String) {
    let (ours, theirs) = (ours.to_string(), theirs.to_string());
    let same = ours.chars().zip(theirs.chars()).take_while(|(a, b)| a == b);
    let from = same.count().saturating_sub(60);
    let part = |text: &str| text.chars().skip(from).take(240).collect();
    (part(&ours), part(&theirs))
}

/// What this service and Node answer differently to a case.
fn disagreements(
    all: &Json,
    case: &Json,
    keys: &world::Keys,
    key: &SoftwareKey,
) -> Vec<String> {
    let mut wrong = Vec::new();
    let world = World::new(all, case, keys);
    let facts = facts(&world);
    let got = answered(&world, &facts, key, &world);
    let node = &case["node"];
    let mut differs = |what: &str, ours: Json, theirs: &Json| {
        if ours != *theirs {
            let (ours, theirs) = apart(&ours, theirs);
            wrong.push(format!(
                "{} ({}): {what}\n  rust {ours}\n  node {theirs}",
                s(&case["name"]),
                !world.development()
            ));
        }
    };
    differs("status", json!(got.status), &node["status"]);
    let code = got.code.map_or("", |c| c.as_str());
    differs("code", json!(code), &node["code"]);
    let version = match got.version {
        SoapVersion::V11 => "1.1",
        SoapVersion::V12 => "1.2",
    };
    differs("version", json!(version), &node["version"]);
    // The parser's own words are not compared.
    if got.code != Some(codes::STS_WSTRUST_0001) {
        let theirs = json!(masked(s(&node["body"])));
        differs("body", json!(masked(&got.body)), &theirs);
    }
    signed_tokens(&got.body, &world);
    assertions_are_recorded(&got);
    let client = got.records.iter().any(|one| {
        matches!(
            one,
            Record::Authenticated {
                is_client: true,
                ..
            }
        )
    });
    let sign_in = got.sign_in.as_ref().map(|one| {
        json!({ "username": one.username, "via": one.via,
                "amr": one.amr })
    });
    // An application is signed in nowhere.
    let theirs = if client { &Json::Null } else { &node["signIn"] };
    differs("sign-in", json!(sign_in), theirs);
    let ours = unnamed(&recorded(&got.records));
    differs("records", ours, &unnamed(&node["recorded"]));
    let asked = json!(*facts.asked.lock().unwrap());
    differs("policy", asked, &node["asked"]);
    let decided = json!(*facts.decided.lock().unwrap());
    differs("delegations asked", decided, &node["decided"]);
    let minted = json!(*facts.minted.lock().unwrap());
    differs("tickets minted", minted, &node["minted"]);
    wrong
}

#[test]
fn an_answer_is_what_node_answers() {
    let Some(all) = &vectors("operations") else {
        return;
    };
    let keys = keys(all);
    let key = realm_key(all);
    let cases = rows(&all["cases"]);
    let wrong: Vec<String> = std::thread::scope(|scope| {
        let (keys, key) = (&keys, &key);
        let parts: Vec<_> = cases
            .chunks(cases.len().div_ceil(16))
            .map(|part| {
                scope.spawn(move || -> Vec<String> {
                    part.iter()
                        .flat_map(|one| disagreements(all, one, keys, key))
                        .collect()
                })
            })
            .collect();
        parts.into_iter().flat_map(|p| p.join().unwrap()).collect()
    });
    assert!(
        wrong.is_empty(),
        "{} disagreements in {} requests:\n{}",
        wrong.len(),
        cases.len(),
        wrong[..wrong.len().min(20)].join("\n")
    );
    eprintln!("{} requests answered alike", cases.len());
}

/// A history that records, answers and gives back, each in one operation.
#[derive(Default)]
struct History(Mutex<HashSet<String>>);

impl OneTimeValues for History {
    fn spend<'a>(
        &'a self,
        value: &'a OneTimeValue,
    ) -> Pending<'a, Result<(), NotSpent>> {
        let new = self.0.lock().unwrap().insert(value.identifier.clone());
        let out = if new { Ok(()) } else { Err(NotSpent::Replay) };
        Box::pin(std::future::ready(out))
    }

    fn release<'a>(&'a self, value: &'a OneTimeValue) -> Pending<'a, ()> {
        self.0.lock().unwrap().remove(&value.identifier);
        Box::pin(std::future::ready(()))
    }
}

fn case<'a>(all: &'a Json, name: &str) -> &'a Json {
    let found = rows(&all["cases"]).iter().find(|case| {
        case["name"] == json!(name) && case["development"] == json!(false)
    });
    found.unwrap_or_else(|| panic!("no case {name}"))
}

/// One signed request sent many times at once is answered with one token,
/// and one refused by policy is not spent.
#[test]
fn a_signed_request_sent_at_once_is_answered_once() {
    let Some(all) = &vectors("operations") else {
        return;
    };
    let keys = keys(all);
    let key = realm_key(all);
    let history = History::default();
    let refused =
        World::new(all, case(all, "a signed request refused by policy"), &keys);
    for _ in 0..2 {
        let got = answered(&refused, &facts(&refused), &key, &history);
        assert_eq!(got.code, Some(codes::STS_WSTRUST_0011));
    }
    assert!(history.0.lock().unwrap().is_empty());
    let case = case(all, "issue saml2 to a signature by alice");
    let senders = 16;
    let barrier = Barrier::new(senders);
    let answers: Vec<Outcome> = std::thread::scope(|scope| {
        let all: Vec<_> = (0..senders)
            .map(|_| {
                scope.spawn(|| {
                    let world = World::new(all, case, &keys);
                    let facts = facts(&world);
                    barrier.wait();
                    answered(&world, &facts, &key, &history)
                })
            })
            .collect();
        all.into_iter().map(|one| one.join().unwrap()).collect()
    });
    let issued = answers.iter().filter(|one| one.status == 200).count();
    assert_eq!(issued, 1);
    for one in answers.iter().filter(|one| one.status != 200) {
        assert_eq!(one.code, Some(codes::STS_WSTRUST_0050));
        assert!(one.sign_in.is_none() && one.records.is_empty());
        assert!(!one.body.contains("Assertion"));
    }
    assert_eq!(history.0.lock().unwrap().len(), 1);
}

/// Whom a delegation is about, whom it is addressed to and who acted before
/// are what its assertion says, whatever else its element holds.
#[test]
fn a_delegation_is_what_its_assertion_says() {
    const BESIDE: &str = "<saml:NameID xmlns:saml=\"urn:oasis:names:tc:SAML:\
        2.0:assertion\">zed</saml:NameID><Audience>urn:beside</Audience>\
        <d:Delegate xmlns:d=\"urn:oasis:names:tc:SAML:2.0:conditions:\
        delegation\"><NameID>zed</NameID></d:Delegate>\
        <wsse:KeyIdentifier>_beside</wsse:KeyIdentifier>";
    let Some(all) = &vectors("operations") else {
        return;
    };
    let keys = keys(all);
    let key = realm_key(all);
    let mut asked = 0;
    for one in rows(&all["cases"]) {
        let named = s(&one["name"]);
        if !named.starts_with("ActAs an assertion")
            || !named.ends_with("by the application for jwt")
        {
            continue;
        }
        let mut beside = one.clone();
        let xml = s(&one["xml"])
            .replace("<wst:ActAs>", &format!("<wst:ActAs>{BESIDE}"))
            .replace("</wst:ActAs>", &format!("{BESIDE}</wst:ActAs>"));
        assert_ne!(xml, s(&one["xml"]));
        beside["xml"] = json!(xml);
        let decided = |case: &Json| {
            let world = World::new(all, case, &keys);
            let facts = facts(&world);
            let got = answered(&world, &facts, &key, &world);
            let decided = facts.decided.lock().unwrap().clone();
            let records = unnamed(&recorded(&got.records));
            (got.status, masked(&got.body), records, decided)
        };
        let alone = decided(one);
        asked += alone.3.len();
        assert_eq!(alone, decided(&beside), "{named}");
    }
    assert!(asked >= 6, "{asked}");
}

/// A JWT bound to something its sender does not show is not the sender's
/// credential in product mode, which development does not ask: it verifies
/// no credential. Inside `OnBehalfOf` and `ActAs` it is evidence, brought by
/// a requester who is not its holder, and is read in both.
#[test]
fn a_bound_jwt_is_evidence_and_no_credential() {
    let Some(all) = &vectors("operations") else {
        return;
    };
    let keys = keys(all);
    let key = realm_key(all);
    // By OnBehalfOf or ActAs, by the requester, and by the mode.
    let mut asked = std::collections::BTreeMap::new();
    for one in rows(&all["cases"]) {
        let named = s(&one["name"]);
        let element = named.split(' ').next().unwrap_or_default();
        let presented = named.contains(" by a JWT ");
        let delegated = named.starts_with("OnBehalfOf a JWT ")
            || named.starts_with("ActAs a JWT ");
        let good = one["node"]["status"] == json!(200)
            && rows(&one["node"]["jwts"])
                .iter()
                .all(|jwt| jwt["why"].is_null());
        if !good || !(presented || delegated) {
            continue;
        }
        let mut bound = one.clone();
        bound["unshown"] = json!("it is bound to what was not shown");
        let got = |case: &Json| {
            let world = World::new(all, case, &keys);
            let facts = facts(&world);
            let got = answered(&world, &facts, &key, &world);
            let records = unnamed(&recorded(&got.records));
            (got.status, masked(&got.body), records)
        };
        let development = one["development"] == json!(true);
        *asked
            .entry((element.to_string(), presented, development))
            .or_insert(0) += 1;
        let (plain, bound) = (got(one), got(&bound));
        assert_eq!(plain.0, 200, "{named}");
        if presented && !development {
            assert_eq!(bound.0, 500, "{named}");
            assert!(bound.1.contains("FailedAuthentication"), "{named}");
        } else {
            assert_eq!(plain, bound, "{named}");
        }
    }
    for element in ["OnBehalfOf", "ActAs"] {
        for presented in [false, true] {
            for development in [false, true] {
                let kind = (element.to_string(), presented, development);
                assert!(asked.contains_key(&kind), "{kind:?}: {asked:?}");
            }
        }
    }
}
