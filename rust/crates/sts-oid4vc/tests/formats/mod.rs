// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The credential formats against Node: the `formats` section, which
//! `tests/tools/oid4vc-format-vectors.js` writes. An ECDSA signature is
//! random, so what one is over is compared, and the credential verified; an
//! EdDSA one is compared whole.

use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::Map;
use sts_crypto::jws::sign_input;
use sts_oid4vc::data_integrity as integrity;
use sts_oid4vc::data_integrity::{Expectations, Expected, NewProof};
use sts_oid4vc::jose_cose::{self, Form, Kind, Verifier};
use sts_oid4vc::mdoc::{MdocContext, MdocReport, MdocVerifier};
use sts_oid4vc::mdoc_issue::{MdocIssuer, NewMdoc};
use sts_oid4vc::ports::{
    CertificatePaths, HeldKey, PathAnswer, Randomness, TrustedPath,
};
use sts_oid4vc::sd_jwt::{self, Holder, IssuerSignatures, NewSdJwtVc};

use super::*;

const NOW: i64 = 1_750_000_000;

struct JwkSigner {
    jwk: Json,
    alg: String,
    kid: String,
}

#[async_trait]
impl HeldKey for JwkSigner {
    fn alg(&self) -> &str {
        &self.alg
    }
    fn kid(&self) -> &str {
        &self.kid
    }
    async fn sign(&self, input: &[u8]) -> VcResult<Vec<u8>> {
        let key = JwsKey::from_jwk(&self.jwk)?;
        Ok(sign_input(&self.alg, &key, input)?)
    }
}

#[async_trait]
impl CoseSigner for JwkSigner {
    async fn sign(
        &self,
        cose_alg: i64,
        protected: &[u8],
        payload: &[u8],
    ) -> VcResult<Vec<u8>> {
        let message = Sign1 {
            protected,
            payload,
            external: &[],
        };
        let key = JwsKey::from_jwk(&self.jwk)?;
        let sts_crypto::keys::Material::Private(key) = &key.material else {
            panic!("not a private key");
        };
        let key = CoseSigningKey::Private(key);
        Ok(cose_sign1_sign(cose_alg, key, &message, &AcceptAll, None)?)
    }
}

fn signer(jwk: &Json, kid: &str) -> JwkSigner {
    JwkSigner {
        jwk: jwk.clone(),
        alg: jose_cose::alg_for(jwk),
        kid: kid.to_string(),
    }
}

/// The vectors' random values, which count up.
struct Counting(AtomicU64);

impl Counting {
    fn new() -> Counting {
        Counting(AtomicU64::new(0))
    }
    fn next(&self) -> u64 {
        self.0.fetch_add(1, Ordering::SeqCst) + 1
    }
}

impl Randomness for Counting {
    fn bytes(&self, count: usize) -> VcResult<Vec<u8>> {
        Ok((0..count).map(|_| self.next() as u8).collect())
    }
    fn integer(&self, min: u64, _: u64) -> VcResult<u64> {
        Ok(min + (self.next() * 7919) % 100_003)
    }
}

pub(super) fn formats(name: &str) -> Option<(&'static Json, &'static Json)> {
    let all = section("formats")?;
    Some((&all[name], &all["keys"]))
}

fn kind_of(v: &Json) -> Option<Kind> {
    match text(v) {
        "vc" => Some(Kind::Credential),
        "vp" => Some(Kind::Presentation),
        _ => None,
    }
}

fn form_of(v: &Json) -> Form {
    match text(v) {
        "jwt" => Form::Jwt,
        "sdjwt" => Form::SdJwt,
        _ => Form::Cose,
    }
}

/// The header and the payload of a JWS, whatever order they are written in.
fn unsigned(jws: &str) -> Vec<Json> {
    let parts = jws.split('.').take(2);
    parts
        .map(|part| sts_oauth::js::node_segment_json(part).unwrap())
        .collect()
}

fn verifier(method: Option<&Json>) -> Verifier<'_> {
    Verifier {
        post_quantum_on: true,
        policy: &AcceptAll,
        key_policy: KeyPolicy::STRICT,
        now_ms: NOW * 1000,
        clock_skew_s: 60,
        verification_method: method,
    }
}

fn jose_report(r: &jose_cose::Report) -> Json {
    json!({ "ok": r.ok(), "kind": r.kind.map_or("", Kind::as_str),
            "document": r.document, "errors": r.errors,
            "warnings": r.warnings })
}

/// Whether Node's refusal is JavaScript's own words, or a library's.
fn thrown(errors: &Json) -> bool {
    list(errors).iter().any(|one| {
        let words = ["Cannot read", "JSON", "Unexpected", "could not be read"];
        words.iter().any(|word| text(one).contains(word))
    })
}

/// Two reports, but for the words of a refusal that JavaScript wrote.
fn same_report(t: &mut Tally, what: &str, ours: &Json, theirs: &Json) {
    let (mut ours, mut theirs) = (numbers(ours), numbers(theirs));
    if theirs.get("kind").is_none() {
        theirs["kind"] = json!("");
    }
    let same_count =
        list(&ours["errors"]).len() == list(&theirs["errors"]).len();
    if same_count && thrown(&theirs["errors"]) {
        ours["errors"] = Json::Null;
        theirs["errors"] = Json::Null;
    }
    t.same(what, ours, theirs);
}

#[tokio::test]
async fn documents_are_secured_as_node_secures_them() {
    let Some((v, keys)) = formats("jose") else {
        return;
    };
    let mut t = Tally::default();
    for one in list(&v["issued"]) {
        let key = &keys[one["key"].as_u64().unwrap() as usize];
        let held = signer(key, text(&one["kid"]));
        let kind = kind_of(&one["kind"]).unwrap();
        let random = Counting::new();
        let form = form_of(&one["form"]);
        let made = match form {
            Form::Jwt => {
                jose_cose::secure_jwt(
                    &one["document"],
                    kind,
                    &held,
                    &AcceptAll,
                    NOW,
                )
                .await
            }
            Form::SdJwt => {
                let paths: Vec<&str> =
                    list(&one["paths"]).iter().map(text).collect();
                jose_cose::secure_sd_jwt(
                    &one["document"],
                    kind,
                    &held,
                    &paths,
                    &AcceptAll,
                    &random,
                    NOW,
                )
                .await
            }
            Form::Cose => jose_cose::secure_cose(
                &one["document"],
                kind,
                &held.alg,
                &held.kid,
                &held,
            )
            .await
            .map(|bytes| sts_crypto::b64::encode(&bytes)),
        };
        let what = format!("{} {}", one["form"], one["paths"]);
        let node = &one["answer"];
        let (Ok(made), Some(theirs)) = (&made, node["ok"].as_str()) else {
            t.answer(&what, made.map(Json::from), node, "");
            continue;
        };
        if held.alg == "EdDSA" {
            let theirs = if form == Form::Cose {
                theirs.replace('+', "-").replace('/', "_").replace('=', "")
            } else {
                theirs.to_string()
            };
            t.same(&what, made.as_str(), theirs.as_str());
        } else if form == Form::Jwt {
            t.same(&what, unsigned(made), unsigned(theirs));
            let read = verifier(None).verify(form, made, Some(kind));
            t.same(&what, read.errors.join(";"), String::new());
        } else {
            let bytes = sts_oauth::js::node_base64url(made);
            let read = verifier(None).verify_cose(&bytes, Some(kind));
            t.same(&what, read.errors.join(";"), String::new());
        }
    }
    for one in list(&v["wraps"]) {
        let id = text(&one["id"]);
        let (head, body) = id.split_once(',').unwrap();
        let (form, body) = if head.contains("cose") {
            (Form::Cose, sts_oauth::js::node_base64url(body))
        } else {
            (Form::Jwt, body.as_bytes().to_vec())
        };
        t.same(
            "envelope",
            jose_cose::envelope(form, Kind::Credential, &body),
            one.clone(),
        );
    }
    t.done("documents secured");
}

#[test]
fn secured_documents_verify_as_nodes() {
    let Some((v, _)) = formats("jose") else {
        return;
    };
    let mut t = Tally::default();
    for one in list(&v["verified"]) {
        let read = verifier(None).verify(
            form_of(&one["form"]),
            text(&one["text"]),
            kind_of(&one["expected"]),
        );
        same_report(
            &mut t,
            &format!("{} as {}", one["form"], one["expected"]),
            &jose_report(&read),
            &one["answer"],
        );
    }
    let token = text(&list(&v["verified"])[0]["text"]);
    for one in list(&v["named"]) {
        let read = verifier(Some(&one["method"])).verify(
            Form::Jwt,
            token,
            Some(Kind::Credential),
        );
        same_report(
            &mut t,
            &format!("{}", one["method"]),
            &jose_report(&read),
            &one["answer"],
        );
    }
    for one in list(&v["envelopes"]) {
        let read = verifier(None)
            .verify_envelope(&one["envelope"], kind_of(&one["kind"]).unwrap());
        let what = format!("{}", one["envelope"]);
        match one["answer"].get("ok") {
            Some(node) => {
                same_report(&mut t, &what, &jose_report(&read), node);
            }
            // Thrown there, refused here.
            None => t.same(&what, read.ok(), false),
        }
    }
    t.done("secured documents");
}

fn member<'a>(v: &'a Json, name: &str) -> Option<&'a str> {
    v.get(name).and_then(Json::as_str)
}

fn new_proof(o: &Json) -> NewProof<'_> {
    let previous = match &o["previousProof"] {
        Json::Array(list) => list.iter().map(text).collect(),
        Json::String(one) => vec![one.as_str()],
        _ => Vec::new(),
    };
    NewProof {
        cryptosuite: member(o, "cryptosuite"),
        created: member(o, "created").or(Some("2025-06-15T15:06:40Z")),
        verification_method: member(o, "verificationMethod"),
        purpose: member(o, "proofPurpose"),
        challenge: member(o, "challenge"),
        domain: member(o, "domain"),
        expires: member(o, "expires"),
        id: member(o, "id"),
        previous,
        members: o["proofMembers"].as_object().cloned().unwrap_or_default(),
        mandatory: &[],
    }
}

fn proof_report(r: &integrity::ProofReport) -> Json {
    json!({ "ok": r.ok(), "checks": r.checks.to_json(), "jwk": r.jwk,
            "verificationMethod": r.verification_method,
            "controller": r.controller, "cryptosuite": r.cryptosuite })
}

/// What Node's answer says of one proof, in the members that are here.
fn node_proof(v: &Json) -> Json {
    let or_empty = |name: &str| member(v, name).unwrap_or("");
    json!({ "ok": v["ok"], "checks": v["checks"], "jwk": v["jwk"],
            "verificationMethod": or_empty("verificationMethod"),
            "controller": or_empty("controller"),
            "cryptosuite": or_empty("cryptosuite") })
}

fn expected(v: &Json) -> Expected<'_> {
    v.as_str().map_or(Expected::NotAskedFor, Expected::Is)
}

#[tokio::test]
async fn data_integrity_proofs_are_nodes() {
    let Some((v, keys)) = formats("integrity") else {
        return;
    };
    let mut t = Tally::default();
    let ed = &keys[2];
    let held = signer(ed, "");
    for one in list(&v["signed"]) {
        let made = integrity::sign_document(
            &one["document"],
            ed,
            &held,
            &new_proof(&one["options"]),
            &AcceptAll,
            NOW * 1000,
        )
        .await;
        t.answer(&format!("{}", one["options"]), made, &one["answer"], "");
    }
    for one in list(&v["reasons"]) {
        let suite = integrity::suite_for(&one["jwk"]);
        t.same(
            "suite",
            suite.map_or("", |suite| suite.id),
            one["suite"].as_str().unwrap_or(""),
        );
        t.same(
            "reason",
            integrity::unsupported_reason(&one["jwk"]).as_str(),
            text(&one["why"]),
        );
    }
    let expectations =
        |o: &'static Json, suites: Option<&'static [&str]>| Expectations {
            purpose: member(o, "expectedPurpose").unwrap_or("authentication"),
            challenge: expected(&o["expectedChallenge"]),
            domain: expected(&o["expectedDomain"]),
            cryptosuites: suites,
            created_required: o["createdRequired"] != false,
            max_age_s: o["maxAgeS"].as_i64(),
            clock_skew_s: 60,
            now_ms: o["now"].as_i64().unwrap_or(NOW * 1000),
            resolve: None,
            policy: &AcceptAll,
        };
    for one in list(&v["verified"]) {
        let o = &one["options"];
        let suites: Option<&'static [&str]> = o["allowedCryptosuites"]
            .as_array()
            .map(|list| -> &'static [&str] {
                if list.is_empty() {
                    &[]
                } else {
                    &["ecdsa-jcs-2019"]
                }
            });
        let how = expectations(o, suites);
        let read = integrity::verify_proof(&one["document"], &how);
        t.same(
            &format!("{} {}", one["document"]["proof"], o),
            numbers(&proof_report(&read)),
            numbers(&node_proof(&one["answer"])),
        );
        t.same("verified", read.ok(), read.verified().is_some());
    }
    static NONE: Json = Json::Null;
    for one in list(&v["all"]) {
        let how = expectations(&NONE, None);
        let read = integrity::verify_all_proofs(&one["document"], &how);
        let node = &one["answer"];
        let theirs: Vec<Json> =
            list(&node["results"]).iter().map(node_proof).collect();
        let ours: Vec<Json> = read.results.iter().map(proof_report).collect();
        t.same("all proofs", numbers(&json!(ours)), numbers(&json!(theirs)));
        t.same("all proofs", read.ok(), node["ok"] == true);
        t.same("all proofs", read.reason, text(&node["reason"]));
    }
    t.done("data integrity");
}

/// The path a certificate authority would have answered.
struct Path(String, &'static Json);

#[async_trait]
impl CertificatePaths for Path {
    async fn path(
        &self,
        chain: &[Vec<u8>],
        _: &str,
        _: i64,
        _: Option<&str>,
    ) -> PathAnswer {
        let signer = self.1;
        if self.0 == "none" {
            return PathAnswer::NoAnchors;
        }
        if self.0 == "no" || chain[0] != unhex(&signer["der"]) {
            return PathAnswer::Refused("no path was found".to_string());
        }
        PathAnswer::Trusted(TrustedPath {
            leaf_pem: text(&signer["pem"]).to_string(),
            leaf_subject: text(&signer["subject"]).to_string(),
            leaf_valid_from: text(&signer["validFrom"]).to_string(),
            leaf_valid_to: text(&signer["validTo"]).to_string(),
            leaf_valid_from_ms: signer["validFromMs"].as_i64().unwrap(),
            leaf_valid_to_ms: signer["validToMs"].as_i64().unwrap(),
            anchor_pem: "anchor".to_string(),
        })
    }
}

fn algorithms_of(v: &Json) -> Algorithms {
    Algorithms::new(
        Arc::new(NodeSettings(v["settings"].clone())),
        Arc::new(NodePolicy(v["policy"].clone())),
    )
}

fn cose_options() -> CoseOptions {
    CoseOptions {
        ecdsa_p1363: true,
        ..CoseOptions::default()
    }
}

pub(super) fn mdoc_verifier(v: &'static Json, trust: &str) -> MdocVerifier {
    MdocVerifier::new(
        algorithms_of(&v["issues"][0]),
        Arc::new(AcceptAll),
        cose_options(),
        Arc::new(Path(trust.to_string(), &v["signer"])),
    )
}

pub(super) fn mdoc_context(
    v: &'static Json,
    more: &'static Json,
) -> MdocContext<'static> {
    let get = |name: &str| match more.get(name) {
        Some(value) => value,
        None => &v["context"][name],
    };
    MdocContext {
        client_id: text(get("clientId")),
        nonce: text(get("nonce")),
        response_uri: text(get("responseUri")),
        jwk_thumbprint: None,
        doctype: text(get("doctype")),
        namespace: text(get("namespace")),
        elements: texts(get("elements")),
        anchors_pem: "a",
        now_ms: NOW * 1000,
    }
}

fn mdoc_report(r: &MdocReport) -> Json {
    let c = &r.contents;
    json!({ "ok": r.ok(), "checks": r.checks.to_json(), "claims": c.claims,
            "disclosed": c.disclosed, "extra": c.extra_disclosed,
            "doctype": c.doctype, "holder": c.holder_jwk,
            "certificate": c.issuer_certificate_pem,
            "anchor": c.anchor_certificate_pem, "object": c.signed_object,
            "status": c.status.as_ref().map(|s| json!([s.idx(), s.uri()])) })
}

fn node_mdoc(v: &Json) -> Json {
    let or = |name: &str, otherwise: Json| match v.get(name) {
        None | Some(Json::Null) => otherwise,
        Some(value) => value.clone(),
    };
    let status = v.get("statusReference").filter(|one| !one.is_null());
    json!({ "ok": v["ok"], "checks": v["checks"], "claims": v["claims"],
            "disclosed": v["disclosed"],
            "extra": or("extraDisclosed", json!([])),
            "doctype": v["doctype"], "holder": or("holderJwk", Json::Null),
            "certificate": or("issuerCertificatePem", json!("")),
            "anchor": or("anchorCertificatePem", json!("")),
            "object": or("credentialJwt", json!("")),
            "status": status.map(|s| json!([s["idx"], s["uri"]])) })
}

/// Whether two answers are one, a decoder's or a library's words apart.
fn same_but_for_details(ours: &Json, theirs: &Json) -> bool {
    let strip = |v: &Json| {
        let mut v = v.clone();
        for check in v["checks"].as_array_mut().unwrap() {
            if check["ok"] == false {
                check["detail"] = Json::Null;
            }
        }
        v
    };
    strip(ours) == strip(theirs)
}

#[tokio::test]
async fn mdocs_are_verified_as_node_verifies_them() {
    let Some((v, _)) = formats("mdocs") else {
        return;
    };
    let mut t = Tally::default();
    let algs = mdoc_verifier(v, "yes").cose_algs();
    t.same("algorithms", json!(algs), v["algs"].clone());
    let mut reworded = 0;
    for (i, one) in list(&v["verified"]).iter().enumerate() {
        let context = mdoc_context(v, &one["more"]);
        let read = mdoc_verifier(v, text(&one["trust"]))
            .verify(text(&one["token"]), &context)
            .await;
        let ours = numbers(&mdoc_report(&read));
        let what = format!("presentation {}", i);
        let Some(node) = one["answer"].get("ok") else {
            // Thrown there, refused here.
            t.same(&what, read.ok(), false);
            continue;
        };
        let theirs = numbers(&node_mdoc(node));
        if ours != theirs && same_but_for_details(&ours, &theirs) {
            reworded += 1;
            if std::env::var("STS_SHOW_REWORDED").is_ok() {
                eprintln!("{}\n{}\n{}", what, ours["checks"], theirs["checks"]);
            }
        } else {
            t.same(&what, ours, theirs);
        }
        t.same("verified", read.ok(), read.verified().is_some());
    }
    eprintln!("mdocs refused in other words: {}", reworded);
    t.done("mdocs verified");
}

fn mdoc_issuer<'a>(
    algorithms: &'a Algorithms,
    random: &'a Counting,
) -> MdocIssuer<'a> {
    MdocIssuer {
        algorithms,
        policy: &AcceptAll,
        random,
    }
}

/// Signs as the vectors' stand-in does.
struct Nines;

#[async_trait]
impl CoseSigner for Nines {
    async fn sign(&self, _: i64, _: &[u8], _: &[u8]) -> VcResult<Vec<u8>> {
        Ok(vec![9; 64])
    }
}

#[tokio::test]
async fn mdocs_are_issued_as_node_issues_them() {
    let Some((v, keys)) = formats("mdocs") else {
        return;
    };
    let mut t = Tally::default();
    let (from, until) = ((NOW - 60) * 1000, (NOW + 86_400 * 365) * 1000);
    for case in list(&v["issues"]) {
        let algorithms = algorithms_of(case);
        let random = Counting::new();
        let made = mdoc_issuer(&algorithms, &random);
        t.same("names", json!(made.element_names()), case["names"].clone());
        t.same("paths", made.claim_paths(), case["paths"].clone());
        let elements = |claims: &Json| {
            mdoc_issuer(&algorithms, &random).elements_of(
                claims,
                from,
                until,
                NOW * 1000,
            )
        };
        for one in list(&case["elements"]) {
            let ours: Vec<Json> = elements(&one["claims"])
                .iter()
                .map(|(name, value)| {
                    json!([name, hex(&cbor::encode(value).unwrap())])
                })
                .collect();
            let what = format!("{}", one["claims"]);
            t.same(&what, json!(ours), one["elements"].clone());
        }
        for one in list(&case["issued"]) {
            let more = &one["more"];
            let or = |name: &str, otherwise: &'static str| {
                member(more, name).unwrap_or(otherwise).to_string()
            };
            let (doctype, namespace, signer_alg) = (
                or("doctype", text(&v["context"]["doctype"])),
                or("namespace", text(&v["context"]["namespace"])),
                or("dsAlg", "ES256"),
            );
            let random = Counting::new();
            let public = without_private(&keys[0]);
            let made = mdoc_issuer(&algorithms, &random)
                .issue(
                    NewMdoc {
                        holder_jwk: more.get("holderJwk").unwrap_or(&public),
                        elements: if more["none"] == true {
                            Vec::new()
                        } else {
                            elements(&case["elements"][0]["claims"])
                        },
                        doctype: &doctype,
                        namespace: &namespace,
                        signed_ms: NOW * 1000 + 123,
                        valid_from_ms: from,
                        valid_until_ms: until,
                        cose_alg: more["coseAlg"].as_i64().unwrap_or(-7),
                        signer_der: unhex(&v["signer"]["der"]),
                        signer_alg: &signer_alg,
                        status: member(&more["status"], "uri")
                            .map(|uri| (5, uri)),
                    },
                    &Nines,
                )
                .await;
            let code = made.as_ref().err().and_then(|e| e.code);
            let what = format!("issued {}", more);
            if one["answer"].get("error").is_some() {
                let code = code.map_or("", |code| code.as_str());
                t.same(&what, code, text(&one["answer"]["code"]));
            }
            let node = match one["answer"].get("ok") {
                Some(ok) => json!({ "ok": [ok["credential"],
                    ok["recordCredential"], ok["deviceKeyJwk"]] }),
                None => one["answer"].clone(),
            };
            let ours = made.map(|made| {
                json!([
                    made.credential,
                    made.signed_object,
                    made.device_key_jwk
                ])
            });
            t.answer(&what, ours, &node, "");
        }
    }
    t.done("mdocs issued");
}

fn without_private(jwk: &Json) -> Json {
    let mut out = jwk.clone();
    out.as_object_mut().unwrap().shift_remove("d");
    out
}

struct Issuers(&'static Json);

#[async_trait]
impl IssuerSignatures for Issuers {
    async fn verify(&self, jwt: &str) -> VcResult<Option<String>> {
        if jwt.split('.').count() != 3 {
            return Err(VcError::new("not one of ours"));
        }
        verify_compact(
            jwt,
            &JwsKey::from_jwk(&self.0["issuerKey"])?,
            &VerifyOptions {
                algorithms: &["EdDSA"],
                empty_payload: false,
                policy: KeyPolicy::STRICT,
            },
        )?;
        Ok(Some("cert".to_string()))
    }
    fn hosted_key(&self, kid: &str) -> Option<Json> {
        kid.starts_with("did:web:mine")
            .then(|| self.0["hosted"].clone())
    }
}

fn sd_report(r: &sd_jwt::SdJwtReport) -> Json {
    let c = &r.contents;
    json!({ "ok": r.ok(), "checks": r.checks.to_json(), "claims": c.claims,
            "disclosed": c.disclosed, "extra": c.extra_disclosed,
            "vct": c.vct, "sub": c.sub, "holder": c.holder_jwk,
            "certificate": c.issuer_certificate_pem.as_deref().unwrap_or(""),
            "jwt": c.issuer_jwt })
}

#[tokio::test]
async fn sd_jwt_vcs_are_nodes() {
    let Some((v, keys)) = formats("sdjwtvc") else {
        return;
    };
    let mut t = Tally::default();
    let mut held = signer(&keys[2], "k");
    held.alg = "EdDSA".to_string();
    let holder = without_private(&keys[0]);
    for one in list(&v["issued"]) {
        let status = Some(&one["status"])
            .filter(|one| one.is_object())
            .and_then(|one| codec::reference_of(one).unwrap());
        let kid = text(&one["kid"]);
        let random = Counting::new();
        let made = sd_jwt::issue(
            NewSdJwtVc {
                issuer: "https://i.test",
                vct: text(&one["vct"]),
                sub: text(&one["claims"]["sub"]),
                claims: one["claims"].as_object().unwrap(),
                holder: if kid.is_empty() {
                    Holder::Jwk(&holder)
                } else {
                    Holder::Kid(kid)
                },
                nbf: one["nbf"].as_i64().unwrap(),
                exp: one["exp"].as_i64().unwrap(),
                status: status.as_ref(),
                certificate_header: Map::from_iter([(
                    "x5c".to_string(),
                    json!(["AA"]),
                )]),
            },
            &held,
            &random,
        )
        .await
        .unwrap();
        t.same(
            "an issued SD-JWT VC",
            made.credential.as_str(),
            text(&one["credential"]),
        );
    }
    let algorithms = algorithms_of(v);
    let issuers = Issuers(v);
    let verifier = sd_jwt::SdJwtVerifier {
        algorithms: &algorithms,
        policy: &AcceptAll,
        key_policy: KeyPolicy::STRICT,
        issuers: &issuers,
    };
    let mut reworded = 0;
    for (i, one) in list(&v["verified"]).iter().enumerate() {
        let asked = &one["asked"];
        let requested = texts(&asked["requested"]);
        let read = verifier
            .verify(
                text(&one["text"]),
                &sd_jwt::Request {
                    nonce: "n",
                    audience: member(asked, "aud").unwrap_or("v"),
                    by_origin: asked.get("aud").is_some(),
                    vct: member(asked, "signIn").unwrap_or("v"),
                    own_vct: asked.get("signIn").is_some(),
                    requested: &requested,
                    binding_max_age_s: 300,
                    now_s: NOW,
                },
            )
            .await;
        let what = format!("presentation {} of {}", i, asked);
        let Some(node) = one["answer"].get("ok") else {
            t.same(&what, read.ok(), false);
            continue;
        };
        let or = |name: &str, otherwise: Json| match node.get(name) {
            None | Some(Json::Null) => otherwise,
            Some(value) => value.clone(),
        };
        let theirs = numbers(&json!({
            "ok": node["ok"], "checks": node["checks"],
            "claims": node["claims"], "disclosed": node["disclosed"],
            "extra": or("extraDisclosed", json!([])),
            "vct": node["vct"], "sub": node["sub"],
            "holder": or("holderJwk", Json::Null),
            "certificate": or("issuerCertificatePem", json!("")),
            "jwt": or("credentialJwt", json!("")) }));
        let ours = numbers(&sd_report(&read));
        if ours != theirs && same_but_for_details(&ours, &theirs) {
            reworded += 1;
            if std::env::var("STS_SHOW_REWORDED").is_ok() {
                eprintln!("{}\n{}\n{}", what, ours["checks"], theirs["checks"]);
            }
        } else {
            t.same(&what, ours, theirs);
        }
        t.same("verified", read.ok(), read.verified().is_some());
    }
    eprintln!("SD-JWT VCs refused in other words: {}", reworded);
    t.done("SD-JWT VCs");
}
