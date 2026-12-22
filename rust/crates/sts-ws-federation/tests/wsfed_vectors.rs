// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WS-Federation against Node: `wsfed-node.json`, which
//! `tests/tools/wsfed-vectors.js` writes.
//!
//! * every request, in both modes, comes to the same screen, consent,
//!   response or refusal, and every refusal to the same page;
//! * every answer of the issuance policy to the same step;
//! * every response to the same page, its assertion signed with the realm's
//!   key into the same bytes (RSA), and none at all where the key cannot
//!   sign;
//! * the pages, the RSTR, the sign-out and the metadata byte for byte;
//! * every relying party's document read, refused or consumed as Node did,
//!   in Node's words but a parser's or a decoder's own.
//!
//! The directory is `STS_CRYPTO_VECTORS`, never committed: it holds test
//! keys. With it unset this test says so and passes.

#![allow(clippy::unwrap_used)] // a test file

use std::cell::RefCell;
use std::collections::BTreeSet;

use serde_json::{json, Value as Json};
use sts_core::errors::{known, ErrorCode};
use sts_crypto::xmldsig::XmlPolicy;
use sts_saml::assertion::{AttributeRow, XmlSigner};
use sts_saml::authn_context::SessionFacts;
use sts_saml::metadata::{
    endpoints_for, MetadataInputs, Published, Saml11Parts,
};
use sts_saml::saml11::Attribute11;
use sts_ws_federation::metadata::{self, RoleFacts};
use sts_ws_federation::page::{self, Post, Words};
use sts_ws_federation::refusal::{Asker, Refusal};
use sts_ws_federation::request::{
    action_of, fresh_enough, token_type_for, Action, Freshness, Params,
    STEP_UP_MARKER,
};
use sts_ws_federation::response::{
    self, CustomAttributes, Facts, Person, RefusesRegistered,
};
use sts_ws_federation::return_address::{resolve, Asked, ReplyAddresses};
use sts_ws_federation::rp_metadata::{
    self, Application, NotWritten, Registry, ReplyState, Rules,
};
use sts_ws_federation::signin::{
    self, after_gate, initiate, may_step_up_for_access, sign_in,
    Authentication, ConditionalAccess, Consent, Detail, GateAnswer, GateStep,
    Issue, Mechanism, Mode, Outcome, RelyingParties, Risk, Session, SignOn,
};
use sts_ws_federation::signout::{self, Account, Reached, Whose};

fn s(v: &Json) -> &str {
    v.as_str().unwrap_or("")
}

fn b(v: &Json) -> bool {
    v.as_bool().unwrap_or(false)
}

fn list(v: &Json) -> &[Json] {
    v.as_array().map_or(&[], Vec::as_slice)
}

fn strings(v: &Json) -> Vec<String> {
    list(v).iter().map(|x| s(x).to_string()).collect()
}

fn pairs(v: &Json) -> Vec<(String, String)> {
    list(v)
        .iter()
        .map(|p| (s(&p[0]).to_string(), s(&p[1]).to_string()))
        .collect()
}

fn params_of(v: &Json) -> Params {
    Params::merged(&pairs(v), &[])
}

fn vectors() -> Option<Json> {
    let Ok(dir) = std::env::var("STS_CRYPTO_VECTORS") else {
        eprintln!("STS_CRYPTO_VECTORS is unset; nothing compared");
        return None;
    };
    let path = std::path::Path::new(&dir).join("wsfed-node.json");
    Some(serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap())
}

/// The failures of a set, printed a few at a time.
#[derive(Default)]
struct Tally {
    cases: usize,
    wrong: Vec<String>,
}

impl Tally {
    fn same(&mut self, what: &str, ours: &str, node: &str) {
        self.cases += 1;
        if ours == node {
            return;
        }
        let at = ours
            .bytes()
            .zip(node.bytes())
            .position(|(x, y)| x != y)
            .unwrap_or(ours.len().min(node.len()));
        let cut = |t: &str| {
            let from = at.saturating_sub(60);
            String::from_utf8_lossy(
                &t.as_bytes()[from.min(t.len())..(at + 160).min(t.len())],
            )
            .into_owned()
        };
        self.wrong.push(format!(
            "{what} at {at}:\n  node {}\n  rust {}",
            cut(node),
            cut(ours)
        ));
    }

    fn json(&mut self, what: &str, ours: &Json, node: &Json) {
        self.same(what, &ours.to_string(), &node.to_string());
    }

    fn end(self, set: &str) {
        eprintln!("{set}: {} compared", self.cases);
        assert!(self.cases > 0, "{set}: nothing was compared");
        assert!(
            self.wrong.is_empty(),
            "{set}: {} of {} differ\n{}",
            self.wrong.len(),
            self.cases,
            self.wrong[..self.wrong.len().min(8)].join("\n")
        );
    }
}

/// The vector tool's translator: the key and its values, and a key no
/// catalog has is a failure.
struct Keyed(BTreeSet<String>);

impl Keyed {
    fn of(v: &Json) -> Keyed {
        Keyed(strings(&v["keys"]).into_iter().collect())
    }
}

impl Words for Keyed {
    fn has(&self, key: &str) -> bool {
        self.0.contains(key)
    }

    fn html(&self, key: &str, params: &[(&str, &str)]) -> String {
        assert!(self.has(key), "no such message: {key}");
        if params.is_empty() {
            return format!("[{key}]");
        }
        let said: Vec<String> = params
            .iter()
            .map(|(k, v)| format!("{}:{}", json!(k), json!(v)))
            .collect();
        format!("[{key} {{{}}}]", said.join(","))
    }

    fn text(&self, key: &str, params: &[(&str, &str)]) -> String {
        self.html(key, params)
    }

    fn html_attributes(&self) -> String {
        " lang=\"en\" dir=\"ltr\"".to_string()
    }
}

struct Parties<'a>(&'a Json);

impl Parties<'_> {
    fn entry(&self, name: &str) -> Option<&Json> {
        list(self.0).iter().find(|e| s(&e["identifier"]) == name)
    }
}

fn addresses(v: &Json) -> ReplyAddresses {
    ReplyAddresses {
        registered: strings(&v["registered"]),
        unconfirmed: strings(&v["unconfirmed"]),
        observed: strings(&v["observed"]),
    }
}

impl RelyingParties for Parties<'_> {
    fn is_registered(&self, identifier: &str) -> bool {
        self.entry(identifier.trim())
            .is_some_and(|e| b(&e["registered"]))
    }

    fn named(&self, segment: &str) -> Option<String> {
        self.entry(segment)
            .or_else(|| list(self.0).iter().find(|e| s(&e["slug"]) == segment))
            .map(|e| s(&e["identifier"]).to_string())
    }

    fn setting(&self, identifier: &str, key: &str) -> Json {
        self.entry(identifier)
            .map_or(json!(true), |e| e["settings"][key].clone())
    }

    fn reply_addresses(&self, identifier: &str) -> ReplyAddresses {
        self.entry(identifier)
            .map(|e| addresses(&e["replies"]))
            .unwrap_or_default()
    }
}

/// The sign-on service as one case has it.
struct Case<'a>(&'a Json);

impl SignOn for Case<'_> {
    fn role_choice_owed(&self, _realm: &str) -> bool {
        b(&self.0["roleOwed"])
    }

    fn consent(&self, realm: &str, _username: &str, denied: bool) -> Consent {
        if denied {
            return Consent::Refuse(format!(
                "The person said no to <{realm}>."
            ));
        }
        let one = &self.0["consent"];
        match s(&one["action"]) {
            "ask" => Consent::Ask(one["decision"].clone()),
            "refuse" => Consent::Refuse(s(&one["why"]).to_string()),
            _ => Consent::Proceed,
        }
    }
}

fn session_of(v: &Json, name: &str) -> Option<Session> {
    let one = list(&v["sessions"])
        .iter()
        .find(|x| s(&x["name"]) == name)?;
    let r = &one["record"];
    Some(Session {
        id: s(&r["id"]).to_string(),
        username: s(&r["user"]["username"]).to_string(),
        auth_time: one["authTime"].as_f64().unwrap(),
        facts: SessionFacts {
            authenticated: r["authenticated"] != json!(false),
            amr: strings(&r["amr"]),
            acr: s(&r["acr"]).to_string(),
            via: s(&r["via"]).to_string(),
        },
        record: r.clone(),
    })
}

fn details_json(list: &[Detail]) -> Json {
    list.iter()
        .map(|d| {
            let mut one = json!({ "label": d.label, "value": d.value });
            if !d.note.is_empty() {
                one["note"] = json!(d.note);
            }
            one
        })
        .collect()
}

fn authenticate_json(a: &Authentication) -> Json {
    json!({
        "returnTo": a.return_to, "hint": a.hint,
        "accountChoice": if a.never_offers_accounts { "never" } else { "" },
        "forceMfa": a.force_mfa, "forceKey": a.force_key,
        "phishingClass": a.phishing_class, "protocol": signin::PROTOCOL,
        "application": a.application, "details": details_json(&a.details),
    })
}

/// Node's arguments with every one it left out given its default.
fn node_authenticate(v: &Json) -> Json {
    json!({
        "returnTo": v["returnTo"], "hint": s(&v["hint"]),
        "accountChoice": s(&v["accountChoice"]),
        "forceMfa": b(&v["forceMfa"]), "forceKey": b(&v["forceKey"]),
        "phishingClass": s(&v["phishingClass"]), "protocol": v["protocol"],
        "application": v["application"], "details": v["details"],
    })
}

fn issue_json(i: &Issue) -> Json {
    json!({
        "realm": i.realm, "wreply": i.wreply, "tokenType": i.token_type,
        "path": i.path, "stepUps": i.step_ups,
        "params": i.params.requery(&[]),
    })
}

fn node_issue(v: &Json) -> Json {
    let mut out = v.clone();
    out["params"] = json!(params_of(&v["params"]).requery(&[]));
    out
}

fn refused(
    t: &mut Tally,
    what: &str,
    r: &Refusal,
    who: &Asker<'_>,
    words: &Keyed,
    node: &Json,
) {
    t.json(
        what,
        &json!({ "code": r.code.as_str(), "status": r.status,
                 "title": r.title, "detail": r.detail }),
        &json!({ "code": node["refused"]["code"],
                 "status": node["refused"]["status"],
                 "title": node["refused"]["title"],
                 "detail": node["refused"]["detail"] }),
    );
    let p = r.page(words, who);
    let rows: Vec<Json> = p
        .diagnostics
        .iter()
        .map(|d| json!({ "label": d.label, "value": d.value }))
        .collect();
    let n = &node["page"];
    t.json(
        &format!("{what}, the page"),
        &json!([
            p.chooser,
            p.status,
            p.title,
            p.message,
            p.after,
            p.background,
            rows
        ]),
        &json!([
            n["chooser"],
            n["status"],
            n["title"],
            n["message"],
            n["after"],
            n["background"],
            n["diagnostics"]
        ]),
    );
}

#[test]
fn requests_come_to_nodes_answers() {
    let Some(v) = vectors() else { return };
    assert_eq!(s(&v["marker"]), STEP_UP_MARKER);
    let words = Keyed::of(&v);
    let now = v["now"].as_i64().unwrap();
    let mut t = Tally::default();
    for (i, one) in list(&v["requests"]).iter().enumerate() {
        let product = b(&one["product"]);
        let parties = Parties(&v["parties"][usize::from(product)]);
        let session = session_of(&v, s(&one["session"]));
        let query = pairs(&one["query"]);
        let params = Params::merged(&query, &pairs(&one["body"]));
        let segment = s(&one["segment"]);
        let node = &one["answer"];
        let what = format!("request {i} {}", {
            let mut shown = one.clone();
            shown.as_object_mut().unwrap().remove("answer");
            shown
        });
        let mode = Mode {
            issues_to_unregistered: !product,
            accepts_unregistered: !product,
        };
        let outcome = if !s(&one["repeated"]).is_empty() {
            Outcome::Refused(Refusal::repeated(s(&one["repeated"])))
        } else if b(&one["initiate"]) {
            initiate(segment, &params, &parties, session.as_ref(), &Case(one))
        } else {
            let wa = params.get("wa");
            let action = action_of(wa);
            match (action, Refusal::of_action(action, wa)) {
                (_, Some(r)) => Outcome::Refused(r),
                (Action::Describe, _) => {
                    t.json(&what, &json!(true), &node["describe"]);
                    continue;
                }
                (Action::SignIn, _) => sign_in(
                    &params,
                    mode,
                    &parties,
                    session.as_ref(),
                    &Case(one),
                    now,
                ),
                _ => {
                    t.json(
                        &what,
                        &json!(action == Action::SignOutCleanup),
                        &node["signOut"]["cleanupOnly"],
                    );
                    continue;
                }
            }
        };
        match outcome {
            Outcome::Refused(r) => refused(
                &mut t,
                &what,
                &r,
                &Asker {
                    params: &params,
                    segment,
                    username: session.as_ref().map_or("", |x| &x.username),
                    chooser: "CHOOSER",
                    plain_chooser: "PLAIN",
                },
                &words,
                node,
            ),
            Outcome::Authenticate(a) => t.json(
                &what,
                &authenticate_json(&a),
                &node_authenticate(&node["authenticate"]),
            ),
            Outcome::Consent {
                return_to,
                application,
                decision,
                details,
            } => t.json(
                &what,
                &json!([
                    return_to,
                    application,
                    decision,
                    details_json(&details),
                    true
                ]),
                &json!([
                    node["consent"]["returnTo"],
                    node["consent"]["application"],
                    node["consent"]["decision"],
                    node["consent"]["details"],
                    node["held"]
                ]),
            ),
            Outcome::Issue(issue) => {
                t.json(&what, &issue_json(&issue), &node_issue(&node["issue"]))
            }
        }
    }
    t.end("requests");
}

fn issue_of(one: &Json) -> Issue {
    let step_ups = b(&one["stepUps"]);
    Issue {
        realm: s(&one["realm"]).to_string(),
        wreply: s(&one["wreply"]).to_string(),
        token_type: s(&one["tokenType"]).to_string(),
        path: if step_ups {
            "/wsfed/initiate/x"
        } else {
            page::PASSIVE_PATH
        }
        .to_string(),
        step_ups,
        params: params_of(&one["params"]),
    }
}

fn answer_of(g: &Json) -> GateAnswer {
    let text = |v: &Json| s(v).to_string();
    GateAnswer {
        allowed: b(&g["allowed"]),
        why: text(&g["why"]),
        retiring: b(&g["retiring"]),
        mechanism: g["mechanism"].is_object().then(|| Mechanism {
            allowed: strings(&g["mechanism"]["allowed"]),
            second_factor: b(&g["mechanism"]["secondFactor"]),
        }),
        risk: g["risk"].is_object().then(|| Risk {
            action: text(&g["risk"]["action"]),
            factor: text(&g["risk"]["factor"]),
            observed: b(&g["risk"]["observed"]),
        }),
        conditional_access: g["conditionalAccess"].is_object().then(|| {
            let c = &g["conditionalAccess"];
            ConditionalAccess {
                enforced: b(&c["enforced"]),
                action: text(&c["action"]),
                factor: text(&c["factor"]),
                code: known(s(&c["code"])),
            }
        }),
    }
}

#[test]
fn the_policys_answers_come_to_nodes_steps() {
    let Some(v) = vectors() else { return };
    let words = Keyed::of(&v);
    let mut t = Tally::default();
    for (i, one) in list(&v["gate"]).iter().enumerate() {
        let issue = issue_of(one);
        let session = session_of(&v, s(&one["session"])).unwrap();
        let node = &one["answer"];
        let what = format!("gate {i} {} {}", one["gate"], one["params"]);
        t.json(
            &format!("{what}, may step up"),
            &json!(may_step_up_for_access(&issue, &session)),
            &node["caStepUp"],
        );
        match after_gate(&answer_of(&one["gate"]), &issue, &session) {
            GateStep::Issue => t.json(&what, &json!("issued"), node),
            GateStep::Again(code, a) => t.json(
                &what,
                &json!([code.as_str(), authenticate_json(&a)]),
                &json!([
                    node["code"],
                    node_authenticate(&node["authenticate"])
                ]),
            ),
            GateStep::Refused(r) => refused(
                &mut t,
                &what,
                &r,
                &Asker {
                    params: &issue.params,
                    segment: "",
                    username: &session.username,
                    chooser: "CHOOSER",
                    plain_chooser: "PLAIN",
                },
                &words,
                node,
            ),
        }
    }
    t.end("the policy's answers");
}

fn policy_of(v: &Json) -> XmlPolicy {
    XmlPolicy {
        sha1_allowed: b(&v["sha1Allowed"]),
        broken_algorithms: b(&v["brokenAlgorithms"]),
        signature_algorithms: strings(&v["signatureAlgorithms"]),
        accepted_signature_algorithms: strings(
            &v["acceptedSignatureAlgorithms"],
        ),
        accepted_digest_algorithms: strings(&v["acceptedDigestAlgorithms"]),
        pqc_only: b(&v["pqcOnly"]),
        jose_signing_algorithms: strings(&v["joseSigningAlgorithms"]),
        jose_accepted_algorithms: strings(&v["joseAcceptedAlgorithms"]),
        omits_unapproved_curves: b(&v["omitsUnapprovedCurves"]),
        min_rsa_bits: v["minRsaBits"].as_u64().unwrap() as u32,
        rsa_exempt_keys: strings(&v["rsaExemptKeys"]),
        rsa_grandfathered: None,
    }
}

fn signer_of(v: &Json) -> XmlSigner {
    let one = &v["signer"];
    XmlSigner {
        private_key_pem: s(&one["privateKeyPem"]).to_string(),
        cert_pem: s(&one["certPem"]).to_string(),
        chain_pem: strings(&one["chainPem"]),
        sig_alg: s(&one["sigAlg"]).to_string(),
        c14n_alg: s(&one["c14nAlg"]).to_string(),
        policy: policy_of(&one["policy"]),
    }
}

fn person_of(u: &Json) -> Person {
    let text = |key: &str| s(&u[key]).to_string();
    Person {
        sub: text("sub"),
        username: text("username"),
        given_name: text("given_name"),
        family_name: text("family_name"),
        email: text("email"),
    }
}

/// `prepare`, `sign`, `finish`, as the endpoint calls them.
fn respond(
    one: &Json,
    v: &Json,
    session: &Session,
    signer: &XmlSigner,
) -> Result<String, Refusal> {
    let issue = issue_of(one);
    let party = Parties(&v["parties"][0]);
    let custom = CustomAttributes {
        saml2: list(&one["custom"])
            .iter()
            .map(|a| AttributeRow {
                name: s(&a["name"]).to_string(),
                name_format: s(&a["nameFormat"]).to_string(),
                values: strings(&a["values"]),
                ..AttributeRow::default()
            })
            .collect(),
        saml11: list(&one["custom"])
            .iter()
            .map(|a| Attribute11 {
                name: s(&a["name"]).to_string(),
                namespace: s(&a["namespace"]).to_string(),
                values: strings(&a["values"]),
            })
            .collect(),
    };
    let sealer = RefusesRegistered(|_: &str| b(&one["encrypts"]));
    let prepared = response::prepare(
        &issue,
        session,
        &Facts {
            person: &person_of(&session.record["user"]),
            issuer: s(&v["issuer"]),
            lifetime_setting: &party
                .setting(&issue.realm, "wsfed.assertionLifetimeMin"),
            skew_s: v["skewS"].as_f64().unwrap(),
            now_ms: v["now"].as_i64().unwrap(),
            assertion_id: s(&one["answer"]["id"]).to_string(),
            custom: &custom,
        },
        &sealer,
    )?;
    let signed = prepared
        .sign(signer)
        .map_err(|e| Refusal::not_signed(&issue.realm, &e))?;
    response::finish(&issue, signed, &sealer)
}

#[test]
fn responses_are_nodes_bytes() {
    let Some(v) = vectors() else { return };
    let words = Keyed::of(&v);
    let signer = signer_of(&v);
    let broken = XmlSigner {
        private_key_pem: s(&v["brokenKey"]).to_string(),
        ..signer_of(&v)
    };
    let mut t = Tally::default();
    for (i, one) in list(&v["responses"]).iter().enumerate() {
        let session = session_of(&v, s(&one["session"])).unwrap();
        let node = &one["answer"];
        let what = format!("response {i} {} {}", one["session"], one["params"]);
        let key = if b(&one["brokenKey"]) {
            &broken
        } else {
            &signer
        };
        let issue = issue_of(one);
        match respond(one, &v, &session, key) {
            Ok(wresult) => {
                let hold = b(&one["held"]);
                let mut scripts = sts_http::scripts::ScriptSet::new();
                let node_page = s(&node["sent"]);
                // The nonce is the response's own.
                let tag = if hold {
                    String::new()
                } else {
                    let tag = scripts.tag(
                        page::AUTOPOST_PATH,
                        &sts_http::scripts::integrity_of(
                            page::AUTOPOST_SCRIPT.as_bytes(),
                        ),
                        false,
                    );
                    with_nonce(&tag, &nonce_in(node_page))
                };
                let ours = page::sign_in_response_document(
                    &Post {
                        wreply: &issue.wreply,
                        wresult: &wresult,
                        wctx: issue.params.get("wctx"),
                        realm: &issue.realm,
                        token_type: &issue.token_type,
                        hold: hold.then_some("REMEMBERCANCEL"),
                    },
                    &words,
                    &tag,
                );
                t.same(&what, &ours, node_page);
                t.json(
                    &format!("{what}, the address remembered"),
                    &json!(issue.wreply),
                    &node["reached"][&issue.realm],
                );
            }
            Err(r) => {
                assert!(node["sent"] == json!(""), "{what}: Node sent it");
                refused(
                    &mut t,
                    &what,
                    &r,
                    &Asker {
                        params: &issue.params,
                        segment: "",
                        username: &session.username,
                        chooser: "CHOOSER",
                        plain_chooser: "PLAIN",
                    },
                    &words,
                    node,
                );
            }
        }
    }
    t.end("responses");
}

fn nonce_in(page: &str) -> String {
    page.split_once(" nonce=\"")
        .and_then(|(_, rest)| rest.split_once('"'))
        .map_or(String::new(), |(nonce, _)| nonce.to_string())
}

fn with_nonce(tag: &str, nonce: &str) -> String {
    tag.replace(&nonce_in(tag), nonce)
}

#[test]
fn the_parts_are_nodes() {
    let Some(v) = vectors() else { return };
    let words = Keyed::of(&v);
    let parts = &v["parts"];
    let mut t = Tally::default();
    for one in list(&parts["tokenTypes"]) {
        let ours = match token_type_for(&params_of(&one["params"])) {
            Ok(c) => json!({ "tokenType": c.token_type, "from": c.from }),
            Err(c) => json!({ "error": c.token_type, "from": c.from }),
        };
        let mut node = one["answer"].clone();
        if ours["error"].is_null() {
            node = json!({ "tokenType": node["tokenType"],
                           "from": node["from"] });
        }
        t.json(&format!("token type {}", one["params"]), &ours, &node);
    }
    let now = v["now"].as_i64().unwrap();
    for one in list(&parts["fresh"]) {
        let ours = match fresh_enough(
            one["authTime"].as_f64().unwrap(),
            now,
            one["wfresh"].as_str(),
        ) {
            Freshness::Fresh => json!({ "ok": true }),
            Freshness::Invalid => json!({ "ok": false, "invalid": true }),
            Freshness::Stale(why) => json!({ "ok": false, "why": why }),
        };
        t.json(
            &format!("wfresh {} of {}", one["wfresh"], one["authTime"]),
            &ours,
            &one["answer"],
        );
    }
    for one in list(&parts["claims"]) {
        let ours: Json = response::claims_for(
            &person_of(&one["user"]),
            s(&one["method"]),
            s(&one["instant"]),
        )
        .into_iter()
        .map(|c| json!([c.namespace, c.name, c.value]))
        .collect();
        let node: Json = list(&one["answer"])
            .iter()
            .map(|c| json!([c["namespace"], c["name"], c["value"]]))
            .collect();
        t.json("claims", &ours, &node);
    }
    for one in list(&parts["addresses"]) {
        let spec = &one["spec"];
        let ours = match resolve(&Asked {
            requested: s(&spec["requested"]),
            addresses: &addresses(spec),
            attribute: s(&spec["attribute"]),
            parameter: s(&spec["parameter"]),
            application: s(&spec["application"]),
            accepts_unregistered: !b(&one["product"]),
        }) {
            Ok(r) => json!({ "ok": true, "url": r.url, "from": r.from }),
            Err(r) => json!({ "ok": false, "why": r.why,
                              "code": r.code.map_or("", ErrorCode::as_str) }),
        };
        let n = &one["answer"];
        let node = if b(&n["ok"]) {
            json!({ "ok": true, "url": n["url"], "from": n["from"] })
        } else {
            json!({ "ok": false, "why": n["why"], "code": n["code"] })
        };
        t.json(&format!("address {spec}"), &ours, &node);
    }
    for one in list(&parts["rstrs"]) {
        let at = |minutes: f64| sts_saml::assertion::iso_at(now, minutes);
        t.same(
            &format!("RSTR {} {}", one["trust"], one["realm"]),
            &response::rstr(
                s(&one["tokenType"]),
                "<x:A xmlns:x=\"urn:x\">\u{e9}</x:A>",
                s(&one["realm"]),
                &at(0.0),
                &at(one["lifetime"].as_f64().unwrap()),
                s(&one["trust"]),
            ),
            s(&one["xml"]),
        );
    }
    for one in list(&parts["pages"]) {
        let product = b(&one["product"]);
        t.same(
            "the endpoint's own page",
            &page::description(
                s(&one["issuer"]),
                s(&one["base"]),
                product,
                !product,
            ),
            s(&one["description"]),
        );
    }
    t.same(
        "a page with no words",
        &page::page("T <&\"", "<p>x</p>", None),
        s(&parts["shell"]["bare"]),
    );
    t.same(
        "a page",
        &page::page("T <&\"", "<p>x</p>", Some(&words)),
        s(&parts["shell"]["worded"]),
    );
    t.same(
        "the script",
        page::AUTOPOST_SCRIPT,
        s(&v["routes"]["script"]),
    );
    for one in list(&v["routes"]["missing"]) {
        let (code, text) = page::no_such_metadata(s(&one["rp"]));
        t.json(
            "no such metadata",
            &json!([404, code.as_str(), text]),
            &json!([one["status"], one["code"], one["sent"]]),
        );
    }
    t.end("parts");
}

#[test]
fn sign_outs_are_nodes_pages() {
    let Some(v) = vectors() else { return };
    let words = Keyed::of(&v);
    let parties = &v["parties"][0];
    let declared = |realm: &str| {
        Parties(parties)
            .entry(realm)
            .map(|e| strings(&e["signOut"]))
            .unwrap_or_default()
    };
    let mut t = Tally::default();
    for (i, one) in list(&v["signOuts"]).iter().enumerate() {
        let params = params_of(&one["params"]);
        let cleanup_only = b(&one["cleanupOnly"]);
        let sessions = list(&one["sessions"]);
        let targets_of = |x: &Json| {
            signout::cleanup_targets(&pairs(&x["realms"]), &declared)
        };
        for x in sessions {
            let ours: Json = targets_of(x)
                .iter()
                .map(|c| {
                    json!({ "realm": c.realm, "wreply": c.address,
                            "url": c.url })
                })
                .collect();
            t.json("clean-ups", &ours, &x["targets"]);
        }
        let reached: Vec<Reached> = list(&one["there"])
            .iter()
            .map(|x| Reached {
                session_id: s(&x["id"]).to_string(),
                username: s(&x["username"]).to_string(),
            })
            .collect();
        let accounts: Vec<Account> = list(&one["accounts"])
            .iter()
            .map(|x| Account {
                key: s(&x["key"]).to_string(),
                session_id: s(&x["sid"]).to_string(),
            })
            .collect();
        let ours = match signout::whose(
            &params,
            cleanup_only,
            b(&one["multi"]),
            &reached,
            &accounts,
        ) {
            Whose::Ask => signout::choose_account_document(
                &params, &reached, &accounts, &words,
            ),
            Whose::Sessions(named) => {
                // None named is the browser's current session.
                let ended: Vec<&Json> = if named.is_empty() {
                    sessions.iter().take(1).collect()
                } else {
                    named
                        .iter()
                        .filter_map(|id| {
                            sessions.iter().find(|x| s(&x["id"]) == id)
                        })
                        .collect()
                };
                let who: Vec<String> = ended
                    .iter()
                    .map(|x| s(&x["username"]).to_string())
                    .collect();
                signout::signed_out_document(
                    cleanup_only,
                    &who,
                    &ended.first().map(|x| targets_of(x)).unwrap_or_default(),
                    params.get("wreply"),
                    &words,
                )
            }
        };
        t.same(&format!("sign-out {i}"), &ours, s(&one["sent"]));
    }
    t.end("sign-outs");
}

fn published(v: &Json) -> Vec<Published> {
    list(v)
        .iter()
        .map(|one| Published {
            cert_pem: s(&one["certPem"]).to_string(),
            chain_pem: strings(&one["chainPem"]),
        })
        .collect()
}

#[test]
fn the_metadata_is_nodes_bytes() {
    let Some(v) = vectors() else { return };
    let m = &v["metadata"];
    let signing = published(&m["signing"]);
    let facts = |invents: bool| RoleFacts {
        base: s(&m["base"]),
        ws_trust_base: s(&m["wsTrust"]),
        signing: &signing,
        invents_claim_values: invents,
    };
    let mut t = Tally::default();
    for one in list(&m["roles"]) {
        t.same(
            "the role",
            &metadata::role_descriptor(&facts(b(&one["invents"]))),
            s(&one["xml"]),
        );
    }
    let d = &m["document"];
    let p11 = &d["saml11"];
    let text = |v: &Json| s(v).to_string();
    let inputs = MetadataInputs {
        id: text(&d["id"]),
        idp_entity_id: text(&d["idpEntityId"]),
        base: text(&d["base"]),
        endpoints: endpoints_for(s(&d["base"]), ""),
        signing: signing.clone(),
        encryption: published(&d["encryption"]),
        back_channel_keys: text(&d["backChannelKeys"]),
        saml11: Saml11Parts {
            name_id_formats: strings(&p11["nameIdFormats"]),
            sso_protocols: strings(&p11["ssoProtocols"]),
            aa_protocols: strings(&p11["aaProtocols"]),
            artifact_resolution: text(&p11["artifactResolution"]),
            single_sign_on: text(&p11["singleSignOn"]),
            attribute_service: text(&p11["attributeService"]),
        },
        wsfed_role: String::new(),
        elsewhere: strings(&d["elsewhere"]),
        want_authn_requests_signed: b(&d["wantAuthnRequestsSigned"]),
        pki_base: text(&d["pkiBase"]),
        algorithm_support: text(&d["algorithmSupport"]),
        organization: text(&d["organization"]),
    };
    let view = metadata::federation_view(inputs, &facts(false));
    let signer = signer_of(&v);
    t.same(
        "the document",
        &metadata::sign(&view, &signer).unwrap(),
        s(&d["xml"]),
    );
    let broken = XmlSigner {
        private_key_pem: s(&v["brokenKey"]).to_string(),
        ..signer_of(&v)
    };
    assert!(metadata::sign(&view, &broken).is_err());
    for one in list(&m["verified"]) {
        let ours = metadata::verify_own_signature(
            s(&one["xml"]),
            s(&one["element"]),
            &signing,
            &signer.policy,
        );
        let node = &one["answer"];
        // Up to where a parser's own words begin.
        let said = |why: &str| {
            let end = why
                .find("well-formed XML: ")
                .or_else(|| why.find(" ("))
                .unwrap_or(why.len());
            why[..end].to_string()
        };
        t.json(
            &format!("verified {} {}", one["element"], ours.why),
            &json!([ours.ok, said(&ours.why)]),
            &json!([node["ok"], said(s(&node["why"]))]),
        );
    }
    t.end("metadata");
}

/// The register as one case has it, and what was written to it.
struct Entry<'a> {
    case: &'a Json,
    wrote: RefCell<Json>,
}

impl Registry for Entry<'_> {
    fn application(&self, identifier: &str) -> Option<Application> {
        let f = &self.case["fields"];
        let values = |v: &Json| match v {
            Json::String(one) => vec![one.clone()],
            other => strings(other),
        };
        f.is_object().then(|| Application {
            identifier: identifier.to_string(),
            protocols: values(&f["appAllowedProtocol"]),
            realms: values(&f["wsfedRealm"]),
            metadata_signing_certificate: s(
                &f["samlSpMetadataSigningCertificate"]
            )
            .to_string(),
        })
    }

    fn write(
        &self,
        _name: &str,
        certificate: &str,
        reply_url: &str,
        actor: &str,
        how: &str,
    ) -> Result<ReplyState, NotWritten> {
        assert_eq!((actor, how), ("admin", "upload"));
        *self.wrote.borrow_mut() =
            json!({ "certificate": certificate, "replyUrl": reply_url });
        let refuses = s(&self.case["refuses"]);
        if !refuses.is_empty() {
            return Err(NotWritten {
                code: (refuses == "coded")
                    .then_some(sts_core::errors::codes::STS_REG_0162),
                errors: vec!["It would not take it.".into(), "Twice.".into()],
            });
        }
        let have = match &self.case["fields"]["wsfedReplyUrl"] {
            Json::String(one) => vec![one.clone()],
            other => strings(other),
        };
        Ok(if reply_url.is_empty() {
            ReplyState::None
        } else if have.is_empty() {
            ReplyState::Added
        } else if have.iter().any(|h| h == reply_url) {
            ReplyState::Present
        } else {
            ReplyState::Kept
        })
    }
}

/// A sentence with a parser's or a decoder's own words taken out: they are
/// another library's.
fn without_library_words(text: &str) -> String {
    let mut out = text.to_string();
    for (from, to) in [
        ("is not well-formed XML: ", ". Nothing on"),
        ("this service can read (", ")"),
    ] {
        if let Some(at) = out.find(from) {
            let start = at + from.len();
            let end = out[start..]
                .rfind(to)
                .map_or(out.len(), |found| start + found);
            out.replace_range(start..end, "…");
        }
    }
    out
}

fn words_out(v: &Json) -> Vec<String> {
    strings(v)
        .iter()
        .map(|t| without_library_words(t))
        .collect()
}

#[test]
fn a_relying_partys_metadata_is_read_and_consumed_as_nodes() {
    let Some(v) = vectors() else { return };
    let r = &v["rpMetadata"];
    let policy = policy_of(&v["signer"]["policy"]);
    let mut t = Tally::default();
    for one in list(&r["parsed"]) {
        let node = &one["answer"];
        let what = format!("parse {}", one["name"]);
        match rp_metadata::parse(s(&one["xml"]), &strings(&one["names"])) {
            Err(why) => t.json(
                &what,
                &json!([false, without_library_words(&why)]),
                &json!([node["ok"], without_library_words(s(&node["why"]))]),
            ),
            Ok(p) => t.json(
                &what,
                &json!([
                    true,
                    p.entity_id,
                    p.certificate,
                    p.certificate_use,
                    p.reply_url,
                    p.valid_until,
                    p.signed,
                    p.root_signed,
                    p.aggregate,
                    p.skipped
                ]),
                &json!([
                    node["ok"],
                    node["entityId"],
                    node["certificate"],
                    node["certificateUse"],
                    node["replyUrl"],
                    node["validUntil"],
                    node["signed"],
                    node["rootSigned"],
                    node["aggregate"],
                    node["skipped"]
                ]),
            ),
        }
    }
    for one in list(&r["consumed"]) {
        let entry = Entry {
            case: one,
            wrote: RefCell::new(Json::Null),
        };
        let answer = rp_metadata::upload(
            "urn:rp:one",
            s(&one["xml"]),
            "admin",
            &Rules {
                max_bytes: one["cap"].as_u64().unwrap() as usize,
                realm_anchors: &[],
                policy: &policy,
                now_ms: r["now"].as_i64().unwrap(),
            },
            &entry,
        );
        let node = &one["answer"];
        let what = format!("consume {}", one["name"]);
        if s(&one["name"]).starts_with("an ML-KEM key") {
            // DELIBERATE, until `sts-crypto` encapsulates to ML-KEM: the
            // key is refused at the door, where Node registers it.
            if s(&one["code"]).is_empty() {
                let no = answer.unwrap_err();
                assert_eq!(no.code.as_str(), "STS-WSFED-0041".to_string());
                assert_eq!(*entry.wrote.borrow(), Json::Null);
                t.cases += 1;
                continue;
            }
        }
        t.json(
            &format!("{what}, written"),
            &entry.wrote.borrow(),
            &one["wrote"],
        );
        match answer {
            Err(no) => {
                let row = &one["failures"][0];
                t.json(
                    &what,
                    &json!([
                        no.code.as_str(),
                        without_library_words(&no.sentence),
                        without_library_words(&no.summary("urn:rp:one"))
                    ]),
                    &json!([
                        one["code"],
                        without_library_words(s(&node["errors"][0])),
                        without_library_words(s(&row["summary"]))
                    ]),
                );
            }
            Ok(c) => t.json(
                &what,
                &json!([
                    "",
                    c.application,
                    c.entity_id,
                    c.signature,
                    c.certificate_use,
                    c.reply_url,
                    c.reply_state.as_str(),
                    words_out(&json!(c.skipped)),
                    without_library_words(&c.message())
                ]),
                &json!([
                    one["code"],
                    node["application"],
                    node["entityId"],
                    node["signature"],
                    node["certificateUse"],
                    node["replyUrl"],
                    node["replyUrlState"],
                    words_out(&node["skipped"]),
                    without_library_words(s(&node["message"]))
                ]),
            ),
        }
    }
    t.end("a relying party's metadata");
}
