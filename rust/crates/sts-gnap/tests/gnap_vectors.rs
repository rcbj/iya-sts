// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! GNAP held to Node: `gnap-node.json`, written by
//! `tests/tools/gnap-vectors.js` in the image that compiles the service.
//! The directory is `STS_CRYPTO_VECTORS`, never committed; with it unset
//! each test says so and passes.

#![allow(clippy::unwrap_used)] // a test file

use std::collections::HashSet;
use std::sync::{Arc, LazyLock, Mutex};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_crypto::algorithms::{AcceptAll, Cause, SignaturePolicy, Surface};
use sts_crypto::httpsig::{self, Request};
use sts_crypto::keys::KeyPolicy;
use sts_crypto::structured_fields as sf;
use sts_gnap::access::{self, Confirmation, Narrowed, Presentation};
use sts_gnap::keys::{self, CertificateRules, Format, Held, Resolved};
use sts_gnap::proof::{self, Claimed, MtlsTrust, ProofHistory, Proving};
use sts_gnap::push::{self, Delivery, PushDoor, PushSettings};
use sts_gnap::refusal::Refusal;
use sts_gnap::rights::{
    self, Client, Context, Interaction, LeftOut, Nonconformance, Question,
    Rights, RightsPorts, Ruling, Stage, Verdict,
};
use sts_gnap::{js, limits, merge, model, request};

static VECTORS: LazyLock<Option<Json>> = LazyLock::new(|| {
    let Some(dir) = std::env::var_os("STS_CRYPTO_VECTORS") else {
        eprintln!("STS_CRYPTO_VECTORS is not set; no GNAP vectors");
        return None;
    };
    let file = std::path::Path::new(&dir).join("gnap-node.json");
    if !file.exists() {
        eprintln!("{} is missing; no GNAP vectors", file.display());
        return None;
    }
    Some(serde_json::from_str(&std::fs::read_to_string(file).unwrap()).unwrap())
});

fn vectors() -> Option<&'static Json> {
    VECTORS.as_ref()
}

fn rows(v: &Json) -> &[Json] {
    v.as_array().unwrap()
}

fn s(v: &Json) -> &str {
    v.as_str().unwrap()
}

fn strings(v: &Json) -> Vec<String> {
    rows(v).iter().map(|one| s(one).to_string()).collect()
}

fn short(v: &Json) -> String {
    v.to_string().chars().take(900).collect()
}

/// Counts what disagrees and shows the first few, so one run says how far
/// apart the two are.
struct Tally {
    name: &'static str,
    checked: usize,
    wrong: usize,
}

impl Tally {
    fn new(name: &'static str) -> Tally {
        Tally {
            name,
            checked: 0,
            wrong: 0,
        }
    }

    fn same(&mut self, ours: &Json, node: &Json, about: &Json) {
        self.checked += 1;
        if !js::same(ours, node) {
            self.wrong += 1;
            if self.wrong <= 6 {
                eprintln!(
                    "{}: rust {}\n  node {}\n  of {}",
                    self.name,
                    short(ours),
                    short(node),
                    short(about)
                );
            }
        }
    }

    fn done(self) {
        println!("{}: {} checked", self.name, self.checked);
        assert!(self.checked > 0, "{}: nothing checked", self.name);
        assert_eq!(self.wrong, 0, "{} of {}", self.wrong, self.checked);
    }
}

fn answered(got: Result<Json, Refusal>) -> Json {
    match got {
        Ok(value) => json!({ "value": value }),
        Err(r) => {
            json!({ "code": r.code.as_str(), "why": r.why,
                    "error": r.gnap_error })
        }
    }
}

#[test]
fn the_model_reads_as_nodes() {
    let Some(v) = vectors() else { return };
    let m = &v["model"];
    let mut t = Tally::new("model");
    for one in rows(&m["undeclared"]) {
        let ours = model::undeclared(s(&one["id"]), &one["value"], None);
        t.same(&json!(ours), &one["problems"], one);
    }
    for one in rows(&m["registries"]) {
        let ours = model::registry_values(s(&one["id"]));
        t.same(&json!(ours), &one["values"], one);
    }
    for code in rows(&m["errors"]) {
        t.same(&json!(model::hold_error(s(code), "x")), &json!(false), code);
    }
    assert!(model::hold_error("made_up", "x"));
    t.done();
}

#[test]
fn every_document_is_read_as_node_reads_it() {
    let Some(v) = vectors() else { return };
    let r = &v["requests"];
    let mut t = Tally::new("requests");
    for one in rows(&r["cases"]) {
        let body = &one["body"];
        let wrap = |got: Result<Json, Refusal>, name: &str| {
            answered(got.map(|value| json!({ "ok": true, name: value })))
        };
        let ours = match s(&one["parse"]) {
            "parseGrantRequest" => {
                wrap(request::grant_request(body), "request")
            }
            "parseModification" => wrap(request::modification(body), "request"),
            "parseIntrospection" => {
                wrap(request::introspection(body), "request")
            }
            "parseRegistration" => wrap(request::registration(body), "request"),
            "parseContinuation" => wrap(
                request::continuation(Some(body)).map(|x| json!(x)),
                "interactRef",
            ),
            "parseRotation" => {
                wrap(request::rotation(Some(body)).map(|x| json!(x)), "key")
            }
            other => panic!("{other}"),
        };
        t.same(&ours, &one["answer"], body);
    }
    for one in rows(&r["acr"]) {
        let value = (one["missing"] == false).then_some(&one["value"]);
        let ours = request::interact_acr_demand(value);
        let ours = json!({ "tokens": ours.tokens, "eap": ours.eap,
                           "forceKey": ours.force_key,
                           "phishingClass": ours.phishing_class });
        t.same(&ours, &one["answer"], one);
    }
    let methods: serde_json::Map<String, Json> = request::HASH_METHODS
        .iter()
        .map(|m| (m.0.to_string(), json!({ "node": m.1, "bits": m.2 })))
        .collect();
    t.same(&Json::Object(methods), &r["hashMethods"], &json!("methods"));
    assert!(request::continuation(None).unwrap().is_none());
    assert!(request::rotation(None).unwrap().is_none());
    t.done();
}

#[test]
fn access_rights_and_token_models_compare_as_nodes() {
    let Some(v) = vectors() else { return };
    let a = &v["access"];
    let mut t = Tally::new("token models");
    for one in rows(&a["models"]) {
        let ours = answered(
            access::validate_model(&one["model"])
                .map(|m| json!({ "ok": true, "model": m })),
        );
        let mut ours = ours;
        if let Some(map) = ours.as_object_mut() {
            map.remove("error");
        }
        t.same(&ours, &one["answer"], &one["model"]);
    }
    t.done();
    let mut t = Tally::new("access");
    for one in rows(&a["covers"]) {
        let granted = rows(&one["granted"]);
        let ours =
            access::covers_value(&one["granted"], Some(&one["required"]));
        t.same(&json!(ours), &one["covers"], one);
        if one["union"].is_array() {
            let required = rows(&one["required"]);
            t.same(
                &json!(access::union(granted, required)),
                &one["union"],
                one,
            );
            t.same(
                &json!(access::intersect(granted, required)),
                &one["intersect"],
                one,
            );
        }
    }
    for one in rows(&a["cnf"]) {
        let ours = Confirmation::from_text(s(&one["text"]));
        let back = ours.as_ref().map(Confirmation::to_text);
        t.same(&json!(ours.map(|c| c.to_json())), &one["cnf"], one);
        t.same(&json!(back), &one["back"], one);
    }
    t.done();
    let mut t = Tally::new("presentations");
    for one in rows(&a["presentations"]) {
        let (c, l) = (&one["context"], &one["lists"]);
        let with = Presentation {
            now: c["now"].as_i64().unwrap(),
            audience: c["audience"].as_str().map(str::to_string),
            key: Some(&c["presentedKey"])
                .filter(|k| k.is_object())
                .map(|k| Confirmation::from_json(k).unwrap()),
            required_access: c.get("requiredAccess").cloned(),
        };
        let narrowed = Narrowed {
            exp: l["exp"].as_i64(),
            nbf: l["nbf"].as_i64(),
            audience: l["audience"]
                .as_array()
                .map(|all| all.iter().map(strings).collect()),
            access: l["access"].as_array().cloned(),
        };
        let mut ours = answered(
            access::check_presentation(&one["model"], &with, &narrowed)
                .map(|()| Json::Null),
        );
        ours.as_object_mut().unwrap().remove("error");
        t.same(&ours, &one["answer"], one);
    }
    t.done();
}

#[test]
fn limits_are_read_and_compared_as_nodes() {
    let Some(v) = vectors() else { return };
    let l = &v["limits"];
    let mut t = Tally::new("limits");
    for one in rows(&l["units"]) {
        let ours = limits::units(&one["value"]);
        t.same(&json!(ours.map(|u| u.to_string())), &one["units"], one);
        let both = ours.map(|u| [limits::decimal(u), limits::decimal(-u)]);
        t.same(&json!(both), &one["decimal"], one);
    }
    for one in rows(&l["times"]) {
        t.same(&json!(limits::time_of(s(&one["text"]))), &one["time"], one);
    }
    for one in rows(&l["durations"]) {
        let ours = limits::duration_of(s(&one["text"]))
            .map(|d| json!({ "months": d.months, "seconds": d.seconds }));
        t.same(&json!(ours), &one["duration"], one);
    }
    for one in rows(&l["periods"]) {
        let now = one["now"].as_i64().unwrap();
        let ours = match limits::interval_of(s(&one["interval"]))
            .map(|i| limits::period_at(&i, now))
        {
            None => json!({ "outside": "malformed" }),
            Some(limits::Period::Before) => json!({ "outside": "before" }),
            Some(limits::Period::After) => json!({ "outside": "after" }),
            Some(limits::Period::Within { index, start, end }) => {
                json!({ "index": index, "start": start, "end": end })
            }
        };
        t.same(&ours, &one["answer"], one);
    }
    for one in rows(&l["shapes"]) {
        let of = &one["limits"];
        let ours = limits::problem(of).unwrap_or_default();
        t.same(&json!(ours), &one["problem"], of);
        // A page is only drawn of limits that are an object.
        if of.is_object() {
            t.same(&json!(limits::rows(of)), &one["rows"], of);
        }
    }
    for one in rows(&l["raised"]) {
        let ours =
            limits::raised(one.get("was"), one.get("now")).unwrap_or_default();
        t.same(&json!(ours), &one["raised"], one);
    }
    t.done();
}

struct Stand<'a> {
    catalogue: &'a Json,
    ssf: &'a Json,
    row: &'a Json,
    question: Mutex<Option<Json>>,
    left_out: Mutex<Vec<Json>>,
}

impl RightsPorts for Stand<'_> {
    fn type_of(&self, name: &str) -> Option<Json> {
        self.catalogue.get(name).cloned()
    }
    fn conformance(
        &self,
        right: &Json,
        _definition: &Json,
        at: &str,
    ) -> Option<(Nonconformance, String)> {
        let kind = match s(&self.row["broken"]) {
            _ if right["type"] != "photo" => return None,
            "" => return None,
            "definition" => Nonconformance::Definition,
            "location" => Nonconformance::Location,
            "limits-undeclared" => Nonconformance::LimitsUndeclared,
            "limits" => Nonconformance::Limits,
            "limits-value" => Nonconformance::LimitsValue,
            other => panic!("{other}"),
        };
        Some((kind, format!("{at} {}", js::stringify(right))))
    }
    fn derivable_from(&self, _: &str, _: &[String]) -> Option<String> {
        None
    }
    fn introspection_view(&self, _: &Json, _: &str, _: &str) -> Json {
        Json::Null
    }
    fn is_protected(&self, name: &str) -> bool {
        name == "dolphin" || name == "pay"
    }
    fn declares(&self, _: &str, scope: &str) -> bool {
        scope == "pay"
    }
    fn ssf_scopes(&self) -> (String, String) {
        let one = |name: &str| s(&self.ssf[name]).to_string();
        (one("read"), one("write"))
    }
    fn reference_registered(&self, reference: &str) -> bool {
        reference == "whale"
    }
    fn owner_facts(
        &self,
        right: &Json,
        targets: &[String],
        ctx: &Context,
    ) -> Json {
        json!({ "known": true, "type": right["type"], "targets": targets,
                "approver": ctx.approver })
    }
    fn targets_of(&self, access: &[Json]) -> Vec<String> {
        vec![format!("rs-{}", access.len())]
    }
    fn format_of(&self, access: &[Json], targets: &[String]) -> String {
        format!("{}{}", access.len(), targets[0])
    }
    fn judge(&self, question: &Question) -> Vec<Verdict> {
        *self.question.lock().unwrap() = Some(json!({
            "subject": { "kind": question.subject_kind,
                         "name": question.subject },
            "stage": question.stage.as_str(),
            "rights": question.rights,
        }));
        rows(&self.row["verdicts"])
            .iter()
            .map(|one| Verdict {
                ruling: match s(&one["verdict"]) {
                    "grant" => Ruling::Grant,
                    "narrow" => Ruling::Narrow,
                    _ => Ruling::Refuse,
                },
                code: sts_core::errors::known(s(&one["code"])),
                drop: one["drop"].clone(),
                interaction: match s(&one["interaction"]) {
                    "none" => Interaction::None,
                    "always" => Interaction::Always,
                    _ => Interaction::Skippable,
                },
                acr: strings(&one["acr"]),
                max_lifetime_s: one["maxLifetimeS"].as_f64(),
            })
            .collect()
    }
    fn meets(&self, acr: &str, session: &Json) -> bool {
        session["acr"] == acr
    }
    fn left_out(&self, what: &LeftOut) {
        let detail = match &what.why {
            Some(why) => json!({ "right": what.right, "why": why }),
            None => json!({ "right": what.right, "approval": what.approval,
                            "acr": what.acr }),
        };
        self.left_out.lock().unwrap().push(json!({
            "code": what.code.as_str(), "target": what.client,
            "summary": what.summary, "detail": detail,
        }));
    }
}

#[test]
fn the_policy_is_asked_and_obeyed_as_nodes_is() {
    let Some(v) = vectors() else { return };
    let r = &v["rights"];
    let mut t = Tally::new("rights");
    for row in rows(&r["judged"]) {
        let stand = Stand {
            catalogue: &r["catalogue"],
            ssf: &r["ssf"],
            row,
            question: Mutex::new(None),
            left_out: Mutex::new(Vec::new()),
        };
        let c = &row["context"];
        let text = |v: &Json| v.as_str().map(str::to_string);
        let ctx = Context {
            client: Client {
                identifier: s(&c["app"]["identifier"]).to_string(),
                allowed_access: strings(&row["client"]["allowed"]),
                class_id: s(&row["client"]["classId"]).to_string(),
                bearer_refused: row["client"]["bearerRefused"] == true,
            },
            approver: text(&c["approver"]),
            approval: text(&c["approval"]),
            session: c.get("session").cloned(),
            device: c.get("device").cloned(),
            risk: c.get("risk").cloned(),
            owners: Json::Null,
        };
        let rights = Rights::new(&stand);
        let tokens = rows(&row["tokens"]);
        let refused = |r: Refusal| {
            json!({ "code": r.code.as_str(), "why": r.why,
                    "error": r.gnap_error, "status": r.status })
        };
        let conforms = rights.conforms(tokens).map_err(refused).err();
        t.same(&json!(conforms), &row["conforms"], row);
        let stage = if row["stage"] == "issue" {
            Stage::Issue
        } else {
            Stage::Request
        };
        let ours = match rights.judge(tokens, &ctx, stage) {
            Ok(j) => json!({ "value": {
                "tokens": j.tokens, "narrowed": j.narrowed,
                "dropped": j.dropped, "requirement": j.requirement } }),
            Err(r) => refused(r),
        };
        t.same(&ours, &row["answer"], row);
        let asked = stand.question.lock().unwrap().take().unwrap();
        t.same(&asked, &row["question"], row);
        let left = json!(*stand.left_out.lock().unwrap());
        t.same(&left, &row["leftOut"], row);
    }
    for one in rows(&r["raised"]) {
        let ours = rights::limits_raised(
            rows(&one["granted"]),
            rows(&one["requested"]),
        );
        t.same(&json!(ours.unwrap_or_default()), &one["raised"], one);
    }
    t.done();
}

#[test]
fn two_copies_of_a_grant_become_the_same_one() {
    let Some(v) = vectors() else { return };
    let mut t = Tally::new("merge");
    for one in rows(&v["merge"]) {
        let ours = merge::merge(&one["mine"], &one["theirs"]);
        t.same(&ours, &one["merged"], one);
        if one["mine"].is_object() && one["theirs"].is_object() {
            let back = merge::merge(&one["theirs"], &one["mine"]);
            t.same(&back, &ours, one);
        }
    }
    t.done();
}

// ---------------------------------------------------------------------------
// Client keys and their proofs.
// ---------------------------------------------------------------------------

fn bytes(v: &Json) -> Vec<u8> {
    STANDARD.decode(s(v)).unwrap()
}

#[test]
fn a_structured_field_reads_and_writes_as_nodes() {
    let Some(v) = vectors() else { return };
    let mut t = Tally::new("fields");
    for one in rows(&v["fields"]) {
        let input = s(&one["input"]);
        let got = match s(&one["kind"]) {
            "list" => sf::parse_list(input).map(|l| sf::list_text(&l)),
            "dictionary" => {
                sf::parse_dictionary(input).map(|d| sf::dictionary_text(&d))
            }
            _ => sf::parse_item(input).map(|i| sf::item_text(&i)),
        };
        let ours = match got {
            Ok(text) => json!({ "text": text }),
            Err(e) => json!({ "why": e.to_string() }),
        };
        let node = match one.get("why") {
            Some(why) => json!({ "why": why }),
            None => json!({ "text": one["text"] }),
        };
        t.same(&ours, &node, one);
    }
    t.done();
}

#[test]
fn a_content_digest_is_checked_as_nodes() {
    let Some(v) = vectors() else { return };
    let mut t = Tally::new("digests");
    for one in rows(&v["digests"]) {
        let accepted = strings(&one["accepted"]);
        let accepted: Vec<&str> = accepted.iter().map(String::as_str).collect();
        let got = httpsig::verify_content_digest(
            one.get("value").and_then(Json::as_str),
            s(&one["body"]).as_bytes(),
            &accepted,
        );
        let ours = match got {
            Ok(_) => json!({ "ok": true }),
            Err(e) => json!({ "code": e.code.as_str(), "why": e.why }),
        };
        t.same(&ours, &one["out"], one);
    }
    t.done();
}

/// Rules that refuse no certificate, and answer a subject as the row says.
struct Rules<'a>(&'a [Json]);

impl CertificateRules for Rules<'_> {
    fn registration_problem(&self, _der: &[u8]) -> Option<Held> {
        None
    }
    fn pinned_problem(&self, _der: &[u8]) -> Option<Held> {
        None
    }
    fn subject_matches(
        &self,
        member: &str,
        _value: &str,
        _der: &[u8],
    ) -> Result<(), Vec<String>> {
        let row = self.0.iter().find(|r| r["member"] == member).unwrap();
        if row["ok"] == json!(true) {
            return Ok(());
        }
        Err(strings(&row["presented"]))
    }
}

fn resolved(v: Option<&Json>, secret: Option<&Json>) -> Option<Resolved> {
    let v = v.filter(|v| v.is_object())?;
    let text = |name: &str| v.get(name)?.as_str().map(str::to_string);
    if v.get("secret").is_none() && secret.is_none() {
        return Some(Resolved::Key(v["key"].clone()));
    }
    Some(Resolved::Secret {
        secret: match secret {
            Some(secret) => bytes(secret),
            None => text("secret").unwrap().into_bytes(),
        },
        alg: text("alg"),
        proof: v.get("proof").cloned(),
    })
}

/// A sentence that ends in what the cryptographic library said is compared
/// as far as this service wrote it.
fn without_library_text(mut answer: Json) -> Json {
    const OWN: &str = "the JWK does not import as a public key: ";
    let library = answer.get("why").and_then(Json::as_str).is_some_and(|w| {
        w.starts_with(OWN) && !w[OWN.len()..].starts_with("it is ")
    });
    if library {
        answer["why"] = json!(OWN);
    }
    answer
}

#[test]
fn a_named_key_is_described_as_nodes() {
    let Some(v) = vectors() else { return };
    let mut t = Tally::new("keys");
    let mut early = 0;
    for one in rows(&v["keys"]) {
        let known = resolved(one.get("resolved"), None);
        let got = keys::describe(&one["key"], known, &Rules(&[]));
        let ours = answered(got.map(|k| {
            let params = match &k.proof.params {
                Some(p) => json!({ "alg": p.alg,
                                   "contentDigestAlg": p.content_digest_alg }),
                None => json!({}),
            };
            json!({ "method": k.proof.method.name(), "params": params,
                "format": match k.format {
                    Format::Jwk => "jwk",
                    Format::Cert => "cert",
                    Format::CertThumbprint => "cert#S256",
                    Format::Reference => "reference",
                },
                "identity": k.identity, "thumbprint": k.thumbprint,
                "alg": k.alg, "reference": k.reference,
                "confirmation": k.confirmation().to_json() })
        }));
        let mut node = one["out"].clone();
        if let Some(map) = node.as_object_mut() {
            map.remove("status");
        }
        // An RSA key whose modulus or exponent makes no key is refused here
        // when it is named, before anything is verified with it.
        if ours["code"] == "STS-GNAP-0014"
            && node.get("value").is_some()
            && one["key"]["jwk"]["kty"] == "RSA"
        {
            early += 1;
            continue;
        }
        t.same(
            &without_library_text(ours),
            &without_library_text(node),
            &one["key"],
        );
    }
    println!("keys refused when named: {early}");
    assert!(early < 30, "{early} keys refused early");
    t.done();
}

/// A development realm's policy, as the vectors were made under.
struct Development;

impl SignaturePolicy for Development {
    fn accept_cause(&self, _on: Surface, _alg: &str) -> Option<Cause> {
        None
    }
    fn key_policy(&self) -> Option<KeyPolicy> {
        Some(KeyPolicy {
            weak_rsa_allowed: true,
            short_hmac_allowed: true,
        })
    }
}

fn peer_of(v: &Json) -> Option<proof::TlsPeer> {
    let v = v.as_object()?;
    let text = |name: &str| {
        v.get(name).and_then(Json::as_str).unwrap_or("").to_string()
    };
    Some(proof::TlsPeer {
        certificate: bytes(&v["der"]),
        revoked: None,
        verified: if v["verified"] == json!(true) {
            Ok(())
        } else {
            Err(proof::NotVouched {
                error: text("error"),
                why: text("why"),
            })
        },
        issued: None,
    })
}

#[test]
fn a_request_is_proved_as_nodes() {
    let Some(v) = vectors() else { return };
    let (mut t, mut read, mut tokens) = (
        Tally::new("proofs"),
        Tally::new("bodies"),
        Tally::new("tokens"),
    );
    let mut good = 0;
    let rules = Rules(&[]);
    for one in rows(&v["proofs"]) {
        let sent = &one["request"];
        let target = format!("{}{}", s(&v["base"]), s(&sent["url"]));
        let headers: Vec<(String, String)> = sent["headers"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(name, value)| (name.clone(), s(value).to_string()))
            .collect();
        let request = Request {
            method: s(&sent["method"]),
            target_uri: &target,
            headers: &headers,
        };
        tokens.same(
            &json!(proof::presented_token(&request)),
            &one["token"],
            sent,
        );
        let body = proof::read_body(&request, bytes(&sent["body"]));
        let body = match body {
            Ok(body) => body,
            Err(e) => {
                read.same(&answered(Err(e)), &one["read"], sent);
                continue;
            }
        };
        read.same(
            &json!({ "json": body.json, "jose": body.jose }),
            &one["read"],
            sent,
        );
        let peer = one.get("peer").and_then(peer_of);
        let proving = Proving {
            request,
            body: &body,
            peer: peer.as_ref(),
            access_token: one.get("accessToken").and_then(Json::as_str),
            mtls_trust: match one.get("trust").and_then(Json::as_str) {
                Some("self-signed") => MtlsTrust::SelfSigned,
                _ => MtlsTrust::Pki,
            },
            now: v["now"].as_i64().unwrap(),
            max_age_s: 300,
            policy: &Development,
            rules: &rules,
        };
        let named = |member: &Json| {
            let known = resolved(one.get("resolved"), Some(&v["secret"]));
            keys::describe(member, known, &rules).unwrap()
        };
        let got = match one.get("next") {
            Some(next) => proof::verify_rotation(
                &proving,
                named(&one["key"]),
                named(next),
            )
            .map(|_| ()),
            None => proof::verify(&proving, named(&one["key"])).map(|_| ()),
        };
        let ours = match got {
            Ok(()) => {
                good += 1;
                json!({ "ok": true })
            }
            Err(e) => answered(Err(e)),
        };
        t.same(&ours, &one["out"], &json!([one["key"], sent["headers"]]));
    }
    println!("proofs accepted: {good}");
    assert!(good > 200, "{good} proofs verified");
    tokens.done();
    read.done();
    t.done();
}

#[test]
fn a_certificate_is_bound_as_nodes() {
    let Some(v) = vectors() else { return };
    let mut t = Tally::new("bindings");
    for one in rows(&v["bindings"]) {
        let subjects = rows(&one["subjects"]);
        let named: Vec<(String, String)> = subjects
            .iter()
            .map(|r| (s(&r["member"]).into(), s(&r["value"]).into()))
            .collect();
        let peer = one.get("der").map(|der| proof::TlsPeer {
            certificate: bytes(der),
            revoked: None,
            verified: Ok(()),
            issued: one
                .get("issued")
                .filter(|i| i["identity"]["issuedHere"] == json!(true))
                .map(|i| {
                    let who = &i["identity"];
                    proof::IssuedIdentity {
                        accepted: who["accepted"] == json!(true),
                        kind: s(&who["kind"]).into(),
                        username: s(&who["username"]).into(),
                        serial_hex: s(&who["serialHex"]).into(),
                        held: i["held"] == json!(true),
                    }
                }),
        });
        let got = proof::certificate_binding(
            peer.as_ref(),
            one["application"].as_str(),
            &named,
            &Rules(subjects),
        );
        let ours = answered(got.map(|m| match m {
            proof::Mapping::Issued { .. } => json!("issued"),
            proof::Mapping::Subject { .. } => json!("subject"),
        }));
        t.same(&ours, &one["out"], one);
    }
    t.done();
}

#[test]
fn a_push_address_is_judged_as_nodes() {
    let Some(v) = vectors() else { return };
    let mut t = Tally::new("pushes");
    for one in rows(&v["pushes"]) {
        let settings = PushSettings {
            enabled: true,
            allow_http: one["allowHttp"] == json!(true),
            allowed_hosts: s(&one["hosts"])
                .split(',')
                .map(str::to_string)
                .collect(),
            plain_http_mode: true,
            timeout_ms: 0,
        };
        let why = match push::url_verdict(s(&one["url"]), &settings) {
            Ok(_) => String::new(),
            Err(e) => e.why,
        };
        t.same(&json!(why), &one["why"], one);
    }
    t.done();
}

/// A history in memory: one insert under one lock.
#[derive(Default)]
struct History {
    seen: Mutex<HashSet<String>>,
    instead: Option<Claimed>,
}

impl ProofHistory for History {
    async fn claim(&self, digest: &str, lifetime_s: i64) -> Claimed {
        assert_eq!(lifetime_s, 600);
        assert!(!digest.contains('|'), "a replay key is kept as a digest");
        if let Some(instead) = self.instead {
            return instead;
        }
        if self.seen.lock().unwrap().insert(digest.to_string()) {
            Claimed::New
        } else {
            Claimed::Used
        }
    }
}

/// A request proved by a shared secret, with the nonce given.
fn proved(nonce: &str) -> proof::Unspent<proof::VerifiedKey> {
    let secret = b"0123456789abcdef0123456789abcdef".to_vec();
    let input = format!(
        "(\"@method\" \"@target-uri\");created=1000;nonce=\"{nonce}\";\
         tag=\"gnap\""
    );
    let mut headers = vec![("Host".to_string(), "as.example".to_string())];
    fn request(headers: &[(String, String)]) -> Request<'_> {
        Request {
            method: "GET",
            target_uri: "https://as.example/gnap/c",
            headers,
        }
    }
    let list = sf::parse_dictionary(&format!("a={input}")).unwrap();
    let Some(sf::Member::InnerList(covered)) = list.get("a") else {
        panic!("not an inner list");
    };
    let base = httpsig::signature_base(&request(&headers), covered).unwrap();
    let signature = sts_crypto::jws::sign_input(
        "HS256",
        &sts_crypto::keys::JwsKey::secret(secret.clone()),
        base.as_bytes(),
    )
    .unwrap();
    headers.push(("Signature-Input".into(), format!("a={input}")));
    headers.push((
        "Signature".into(),
        format!("a=:{}:", STANDARD.encode(signature)),
    ));
    let key = keys::describe(
        &json!("known"),
        Some(Resolved::Secret {
            secret,
            alg: None,
            proof: None,
        }),
        &Rules(&[]),
    )
    .unwrap();
    let proving = Proving {
        request: request(&headers),
        body: &proof::Body::default(),
        peer: None,
        access_token: None,
        mtls_trust: MtlsTrust::Pki,
        now: 1000,
        max_age_s: proof::max_age_s(0),
        policy: &AcceptAll,
        rules: &Rules(&[]),
    };
    proof::verify(&proving, key).map_err(|e| e.why).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn one_proof_is_spent_once_however_many_arrive() {
    let history = Arc::new(History::default());
    let start = Arc::new(tokio::sync::Barrier::new(32));
    let tasks: Vec<_> = (0..32)
        .map(|i| {
            let (history, start) = (history.clone(), start.clone());
            let one = proved(if i % 2 == 0 { "even" } else { "odd" });
            tokio::spawn(async move {
                start.wait().await;
                one.spend(history.as_ref()).await
            })
        })
        .collect();
    let mut won = 0;
    for task in tasks {
        match task.await.unwrap() {
            Ok(key) => {
                won += 1;
                assert_eq!(key.key().identity, "ref:known");
            }
            Err(e) => assert_eq!(e.code, codes::STS_GNAP_0276),
        }
    }
    assert_eq!(won, 2, "one of each nonce");
}

#[tokio::test]
async fn a_proof_that_cannot_be_remembered_is_not_verified() {
    for (instead, code, error) in [
        (Claimed::Full, codes::STS_GNAP_0718, "invalid_request"),
        (Claimed::Unavailable, codes::STS_GNAP_0716, "invalid_client"),
    ] {
        let history = History {
            instead: Some(instead),
            ..History::default()
        };
        let refused = proved("n").spend(&history).await.unwrap_err();
        assert_eq!((refused.code, refused.gnap_error), (code, error));
    }
}

#[test]
fn a_secret_is_never_in_what_a_key_shows() {
    let shown = format!(
        "{:?}",
        keys::describe(
            &json!("known"),
            Some(Resolved::Secret {
                secret: b"hush-hush".to_vec(),
                alg: None,
                proof: None,
            }),
            &Rules(&[]),
        )
    );
    assert!(shown.contains("Reference") && !shown.contains("hush"));
    assert!(!shown.contains(&format!("{:?}", b"hush-hush")));
}

/// A door that answers what it is told and counts what it was asked.
struct Door {
    allowed: bool,
    vetted: Result<(), String>,
    answer: Delivery,
    posts: Mutex<usize>,
}

impl PushDoor for Door {
    type Vetted = ();
    fn outbound_allowed(&self) -> bool {
        self.allowed
    }
    async fn vet(&self, _host: &str) -> Result<(), String> {
        self.vetted.clone()
    }
    async fn post(
        &self,
        _url: &url::Url,
        _vetted: (),
        body: Vec<u8>,
        timeout_ms: u64,
        max_bytes: usize,
    ) -> Delivery {
        *self.posts.lock().unwrap() += 1;
        assert_eq!(body, br#"{"hash":"h"}"#);
        assert_eq!((timeout_ms, max_bytes), (5000, 65536));
        self.answer.clone()
    }
}

#[tokio::test]
async fn a_push_is_made_only_when_everything_allows_it() {
    let on = PushSettings {
        enabled: true,
        ..PushSettings::default()
    };
    let off = PushSettings::default();
    let no = |why: &str| Err(why.to_string());
    let answered = Delivery::Answered;
    let https = "https://c.example/p";
    let cases = [
        (&on, None, https, true, Ok(()), answered(204), None, 1),
        (
            &on,
            Some("open"),
            https,
            true,
            Ok(()),
            answered(204),
            Some(codes::STS_STORE_0212),
            0,
        ),
        (
            &off,
            None,
            https,
            true,
            Ok(()),
            answered(204),
            Some(codes::STS_GNAP_0600),
            0,
        ),
        (
            &on,
            None,
            "http://c.example/p",
            true,
            Ok(()),
            answered(204),
            Some(codes::STS_GNAP_0601),
            0,
        ),
        (
            &on,
            None,
            https,
            false,
            Ok(()),
            answered(204),
            Some(codes::STS_GNAP_0606),
            0,
        ),
        (
            &on,
            None,
            https,
            true,
            no("private."),
            answered(204),
            Some(codes::STS_GNAP_0606),
            0,
        ),
        (
            &on,
            None,
            https,
            true,
            Ok(()),
            answered(302),
            Some(codes::STS_GNAP_0602),
            1,
        ),
        (
            &on,
            None,
            https,
            true,
            Ok(()),
            answered(500),
            Some(codes::STS_GNAP_0603),
            1,
        ),
        (
            &on,
            None,
            https,
            true,
            Ok(()),
            Delivery::TimedOut("timed out".into()),
            Some(codes::STS_GNAP_0605),
            1,
        ),
        (
            &on,
            None,
            https,
            true,
            Ok(()),
            Delivery::Failed("reset".into()),
            Some(codes::STS_GNAP_0604),
            1,
        ),
    ];
    for (settings, unit, url, allowed, vetted, answer, code, posts) in cases {
        let door = Door {
            allowed,
            vetted,
            answer,
            posts: Mutex::new(0),
        };
        let message = json!({ "hash": "h" });
        let got = push::push_finish(&door, settings, unit, url, &message).await;
        assert_eq!(got.err().map(|e| e.code), code);
        assert_eq!(*door.posts.lock().unwrap(), posts);
    }
    // Product mode: over https, or to this machine.
    let product = PushSettings {
        enabled: true,
        allow_http: true,
        ..PushSettings::default()
    };
    let verdict = |url: &str| push::url_verdict(url, &product);
    assert!(verdict("http://localhost:1/").is_ok());
    assert_eq!(
        verdict("http://c.example/").unwrap_err().code,
        codes::STS_GNAP_0103
    );
}
