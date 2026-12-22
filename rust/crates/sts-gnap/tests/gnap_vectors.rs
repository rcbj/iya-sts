// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! GNAP held to Node: `gnap-node.json`, written by
//! `tests/tools/gnap-vectors.js` in the image that compiles the service.
//! The directory is `STS_CRYPTO_VECTORS`, never committed; with it unset
//! each test says so and passes.

#![allow(clippy::unwrap_used)] // a test file

use std::sync::{LazyLock, Mutex};

use serde_json::{json, Value as Json};
use sts_gnap::access::{self, Confirmation, Narrowed, Presentation};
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
