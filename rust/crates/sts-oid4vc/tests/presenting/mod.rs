// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! OpenID4VP's and SIOP's rules against Node: the `presenting` section,
//! which `tests/tools/oid4vc-presenting-vectors.js` writes. And what no
//! vector can show: of many answers at once to one request, one is taken.

use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use serde_json::Map;
use sts_oid4vc::checks::Checks;
use sts_oid4vc::configs::Format;
use sts_oid4vc::credential_request::{Enrolment as Named, People};
use sts_oid4vc::dcql::{
    self, format_by_id, parse_names, Chosen, Requestable, VerifierConfig,
};
use sts_oid4vc::issued::{IssuedCredential, IssuedRow};
use sts_oid4vc::mdoc::MdocVerifier;
use sts_oid4vc::offers::key_of;
use sts_oid4vc::ports::{
    CertificatePaths, Claimed, OneTimeValues, PathAnswer, Randomness,
};
use sts_oid4vc::sd_jwt::{IssuerSignatures, SdJwtVerifier};
use sts_oid4vc::siop::{
    self, Enrolled, Enrolment, Expected, IdTokenReport, NewSubject, Pinning,
    PinningRegister, Proof, Siop, SubjectRegister, WebDids,
};
use sts_oid4vc::vp_answer::{
    self, Answers, Disowned, Facts, IssuedRegister, Later, LdpPresentations,
    Outcome, Refused, Returned, Returning, Standing, TransactionStore,
};
use sts_oid4vc::vp_jwt::VpRequest;
use sts_oid4vc::vp_request::{
    self, DcApi, MdocQuestion, NewRequest, NewSignIn, Requests, ResponseKeys,
    ResponseMode, ResponseType, SignIn, SignedClient, Transaction, Verdict,
    Wallet,
};

use super::*;

const T: i64 = 1_750_000_000_000;
const NOW: i64 = T / 1000;
const BASE: &str = "https://sts.example.com";

fn presenting(name: &str) -> Option<&'static Json> {
    section("presenting").map(|all| &all[name])
}

fn or_text(v: &Json) -> String {
    v.as_str().unwrap_or("").to_string()
}

fn leaked(name: &str) -> &'static str {
    Box::leak(name.to_string().into_boxed_str())
}

fn algorithms_of(v: &Json) -> Algorithms {
    Algorithms::new(
        Arc::new(NodeSettings(v["settings"].clone())),
        Arc::new(NodePolicy(v["policy"].clone())),
    )
}

/// Every one-time value there is, or a store that cannot be asked.
#[derive(Default)]
struct Once {
    used: Mutex<HashSet<String>>,
    down: bool,
}

#[async_trait]
impl OneTimeValues for Once {
    async fn claim(&self, scope: &str, value: &str, ttl_ms: i64) -> Claimed {
        assert!(ttl_ms > 0);
        if self.down {
            return Claimed::Unavailable("down".to_string());
        }
        let mut used = self.used.lock().unwrap();
        if used.insert(format!("{}|{}", scope, value)) {
            Claimed::First
        } else {
            Claimed::Used
        }
    }
}

#[derive(Default)]
struct Counting(AtomicU64);

impl Randomness for Counting {
    fn bytes(&self, count: usize) -> VcResult<Vec<u8>> {
        let next = || self.0.fetch_add(1, Ordering::SeqCst) as u8;
        Ok((0..count).map(|_| next().wrapping_add(1)).collect())
    }
    fn integer(&self, _: u64, _: u64) -> VcResult<u64> {
        Err(VcError::new("not asked for"))
    }
}

/// Keys that are made and opened as the vector tool's are.
struct Keys;

#[async_trait]
impl ResponseKeys for Keys {
    async fn make(&self, kid_base: &str) -> VcResult<Vec<Json>> {
        let digest =
            |text: String| sts_crypto::b64::encode(&hash(text.as_bytes()));
        Ok([".a", ".b"]
            .iter()
            .map(|suffix| {
                json!({ "kty": "EC", "crv": "P-256", "use": "enc",
                        "kid": format!("{}{}", kid_base, suffix),
                        "x": digest(format!("x{}", suffix)),
                        "y": digest(format!("y{}", suffix)) })
            })
            .collect())
    }
    async fn open(&self, _: &str, compact: &str) -> VcResult<String> {
        let body = compact.split('.').nth(1).unwrap();
        if body == "bad" {
            return Err(VcError::new("it would not open"));
        }
        let read = sts_oauth::js::node_segment_json(body);
        Ok(read.map_err(VcError::new)?.to_string())
    }
}

fn hash(bytes: &[u8]) -> Vec<u8> {
    Hash::Sha256.digest(bytes)
}

fn unstamped(value: String) -> String {
    value
}

fn catalogue() -> Option<Vec<Requestable>> {
    let rows = &presenting("queries")?["catalogue"];
    let rows = list(rows).iter().map(|row| Requestable {
        claim: text(&row["claim"]).to_string(),
        ldp_terms: texts(&row["ldpTerms"]),
    });
    Some(rows.collect())
}

#[test]
fn claims_and_queries_are_nodes() {
    let Some(catalogue) = catalogue() else { return };
    let mut t = Tally::default();
    for case in list(&presenting("queries").unwrap()["cases"]) {
        let settings = NodeSettings(case["settings"].clone());
        for one in list(&case["asked"]) {
            let names = match &one["names"] {
                Json::Array(names) => names
                    .iter()
                    .map(|name| match name {
                        Json::Null => String::new(),
                        Json::String(name) => name.clone(),
                        other => other.to_string(),
                    })
                    .collect(),
                other => parse_names(other.as_str().unwrap_or("")),
            };
            let none = Chosen {
                requested: Vec::new(),
                format: Format::JwtVcJson,
            };
            let config = |chosen| VerifierConfig {
                settings: &settings,
                catalogue: &catalogue,
                chosen,
            };
            let set = config(&none).requested(&names);
            let what = one["names"].to_string();
            let ours = match &set {
                Ok(requested) => json!({ "ok": true, "requested": requested }),
                Err(errors) => json!({ "ok": false, "errors": errors }),
            };
            let mut theirs = one["set"].clone();
            let row = theirs.as_object_mut().unwrap();
            row.shift_remove("added");
            row.shift_remove("removed");
            t.same(&what, ours, theirs);
            let chosen = Chosen {
                requested: set.unwrap_or_default(),
                format: Format::JwtVcJson,
            };
            for asked in list(&one["queries"]) {
                let format = config(&chosen).format_of(text(&asked["format"]));
                let what = format!("{} {}", what, asked["format"]);
                t.same(&what, format.as_str(), text(&asked["of"]));
                let query = config(&chosen).query(format);
                t.same(&what, query.to_string(), asked["query"].to_string());
            }
        }
    }
    t.done("claims and queries");
}

fn response_type(v: &Json) -> ResponseType {
    match v.as_str().unwrap_or("") {
        "id_token" => ResponseType::IdToken,
        "vp_token id_token" => ResponseType::Both,
        _ => ResponseType::VpToken,
    }
}

/// A transaction the vector tool wrote.
fn transaction_of(v: &Json) -> Transaction {
    let queries = v["queries"].as_object().unwrap();
    let sign_in = Some(&v["signIn"]).filter(|one| one.is_object());
    Transaction {
        completion_uri: String::new(),
        id: or_text(&v["id"]),
        state: or_text(&v["state"]),
        nonce: or_text(&v["nonce"]),
        client_id: or_text(&v["clientId"]),
        response_type: response_type(&v["responseType"]),
        response_mode: ResponseMode::of(text(&v["responseMode"])),
        response_uri: or_text(&v["responseUri"]),
        request: v["request"].clone(),
        by_reference: v["byReference"] == true,
        requested: texts(&v["requested"]),
        queries: queries
            .iter()
            .map(|(id, format)| {
                (id.clone(), format_by_id(text(format)).unwrap())
            })
            .collect(),
        expected_vct: or_text(&v["expectedVct"]),
        mdoc: Some(&v["mdoc"]).filter(|one| one.is_object()).map(|one| {
            MdocQuestion {
                doctype: or_text(&one["doctype"]),
                namespace: or_text(&one["namespace"]),
                elements: texts(&one["elements"]),
            }
        }),
        expires_ms: v["expires"].as_i64().unwrap(),
        verdict: None,
        sign_in: sign_in.map(|one| SignIn {
            issuers: Vec::new(),
            authn_id: or_text(&one["authnId"]),
            mfa_id: or_text(&one["mfaId"]),
            binding_digest: or_text(&one["bindingHash"]),
            complete_path: or_text(&one["completePath"]),
            enrol: or_text(&one["enrol"]),
            did_act: String::new(),
            dc_api: Some(&one["dcApi"]).filter(|one| one.is_object()).map(
                |one| DcApi {
                    origin: or_text(&one["origin"]),
                    encrypted: one["encrypted"] == true,
                    kids: texts(&one["kids"]),
                    request: String::new(),
                },
            ),
            response_code_digest: String::new(),
            outcome: None,
            completed: false,
            wallet: Wallet::default(),
            fetched_by: None,
            via_dc_api: false,
        }),
    }
}

#[tokio::test]
async fn requests_are_built_as_nodes_are() {
    let Some(catalogue) = catalogue() else { return };
    let mut t = Tally::default();
    for under in list(presenting("requests").unwrap()) {
        let settings = NodeSettings(under["settings"].clone());
        let algorithms = algorithms_of(under);
        let chosen = Chosen {
            requested: vec!["given_name".into(), "birthdate".into()],
            format: Format::SdJwtVc,
        };
        for case in list(&under["cases"]) {
            // What an mdoc may be signed with is the mdoc vectors'.
            let supported = &case["tx"]["request"]["client_metadata"];
            let cose = &supported["vp_formats_supported"]["mso_mdoc"];
            let cose: Vec<i64> = cose["issuerauth_alg_values"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|alg| alg.as_i64().unwrap())
                .collect();
            let random = Counting::default();
            let asymmetric =
                sts_crypto::algorithms::Registry::get().asymmetric_jose_names();
            let requests = Requests {
                settings: &settings,
                config: VerifierConfig {
                    settings: &settings,
                    catalogue: &catalogue,
                    chosen: &chosen,
                },
                formats_supported: dcql::formats_supported(&algorithms, &cose),
                id_token_algs: algorithms.offered(&asymmetric),
                keys: &Keys,
                random: &random,
                stamp: &unstamped,
            };
            let asked = &case["asked"];
            let sign_in = asked.get("signIn");
            let client = SignedClient {
                client_id: "x509_hash:abc".to_string(),
                header: Map::from_iter([("x5c".to_string(), json!(["AA"]))]),
            };
            let by_reference = asked["byReference"] == true;
            let what = format!("{} {}", under["settings"], asked);
            let mode = or_text(&asked["responseMode"]);
            let built = requests
                .build(NewRequest {
                    base: BASE,
                    response_type: response_type(&asked["responseType"]),
                    response_mode: ResponseMode::of(&mode),
                    format: &or_text(&asked["format"]),
                    sign_in: sign_in.map(|one| NewSignIn {
                        authn_id: or_text(&one["authnId"]),
                        binding_digest: or_text(&one["bindingHash"]),
                        complete_path: or_text(&one["completePath"]),
                        formats: one
                            .get("formats")
                            .map(texts)
                            .unwrap_or_default(),
                        response_mode: or_text(&one["responseMode"]),
                        ttl_ms: one["ttlMs"].as_i64().unwrap_or(0),
                        issuer_dids: texts(&one["issuerDids"]),
                        ..NewSignIn::default()
                    }),
                    signed: (by_reference || sign_in.is_some())
                        .then(|| client.clone()),
                    now_ms: T,
                })
                .await
                .unwrap();
            let mut tx = built.transaction;
            let mut signed: Vec<_> = built.request_object.into_iter().collect();
            let origin = sign_in.and_then(|one| one["dcApiOrigin"].as_str());
            if let Some(origin) = origin {
                let mode = or_text(&sign_in.unwrap()["dcApiResponseMode"]);
                signed.push(
                    requests
                        .dc_api(&mut tx, client, origin, &mode, T)
                        .await
                        .unwrap(),
                );
            }
            let objects: Json = signed
                .into_iter()
                .map(|(mut header, payload)| {
                    let typ = header.shift_remove("typ");
                    assert_eq!(typ, Some(json!("oauth-authz-req+jwt")));
                    json!({ "payload": payload, "header": header })
                })
                .collect();
            t.same(&what, objects.to_string(), case["signed"].to_string());
            let mut theirs = transaction_of(&case["tx"]);
            // `[base].concat(signIn.issuerDids)`, which the vectors leave
            // out of what they keep of a sign-in.
            if let (Some(ours), Some(one)) = (&mut theirs.sign_in, sign_in) {
                ours.issuers = vec![BASE.to_string()];
                ours.issuers.extend(texts(&one["issuerDids"]));
            }
            t.same(&what, tx.request.to_string(), theirs.request.to_string());
            t.same(&what, &tx, &theirs);
            let query = |web| vp_request::request_query(BASE, &tx, web);
            t.same(&what, query(false), or_text(&case["query"]));
            t.same(&what, query(true), or_text(&case["web"]));
            let scheme = vp_request::wallet_scheme(&settings, tx.response_type);
            t.same(&what, scheme, text(&case["scheme"]));
        }
    }
    t.done("requests");
}

#[test]
fn names_and_addresses_are_nodes() {
    let Some(all) = presenting("names") else {
        return;
    };
    let mut t = Tally::default();
    let settings_of = |one: &Json| NodeSettings(one["settings"].clone());
    for one in list(&all["names"]) {
        let read = vp_request::x509_dns_name(
            &settings_of(one),
            text(&one["base"]),
            text(&one["pinned"]),
            one["certifies"] == true,
        );
        let ours = match read {
            Ok(name) => json!({ "name": name, "code": "", "problem": "" }),
            Err(e) => json!({ "name": "", "problem": e.message,
                              "code": e.code.unwrap().as_str() }),
        };
        let node = &one["answer"];
        let theirs = json!({ "name": node["name"], "problem": node["problem"],
                             "code": node["code"] });
        let what = format!("{} {}", one["base"], one["pinned"]);
        t.same(&what, numbers(&ours), numbers(&theirs));
    }
    for one in list(&all["wallets"]) {
        let asked = text(&one["asked"]);
        let accepts = one["accepts"] == true;
        let read =
            vp_request::wallet_address(&settings_of(one), asked, accepts);
        let ours = json!({ "refused": read.is_err(),
                           "url": read.unwrap_or_default() });
        t.same(asked, numbers(&ours), numbers(&one["answer"]));
    }
    for one in list(&all["returns"]) {
        let registered = texts(&one["registered"]);
        let read = vp_request::completion_uri(
            text(&one["asked"]),
            text(&one["client"]),
            &registered,
            one["accepts"] == true,
        );
        let ours = match read {
            Ok(uri) => json!({ "uri": uri }),
            Err(why) => json!({ "error": why }),
        };
        t.same(&one["asked"].to_string(), ours, one["answer"].clone());
    }
    for one in list(&all["prefixes"]) {
        let settings = settings_of(one);
        let sign_in = vp_request::sign_in_client_id_prefix(&settings);
        t.same("a sign-in's prefix", sign_in, or_text(&one["signIn"]));
        for pair in list(&one["asked"]) {
            let ours = vp_request::client_id_prefix(&settings, text(&pair[0]));
            t.same(text(&pair[0]), ours, or_text(&pair[1]));
        }
    }
    for one in list(&all["attestations"]) {
        let read = vp_request::configured_attestation(
            text(&one["text"]),
            &one["key"],
            NOW,
        );
        let ours = match read {
            Ok(sub) => json!({ "ok": sub }),
            Err(e) => json!({ "error": e.message,
                              "code": e.code.unwrap().as_str() }),
        };
        t.same(text(&one["text"]), ours, one["answer"].clone());
    }
    t.done("names and addresses");
}

/// The issuer's key, and whether it is another issuer's.
struct Issuers(Json, bool);

#[async_trait]
impl IssuerSignatures for Issuers {
    async fn verify(&self, jwt: &str) -> VcResult<Option<String>> {
        if jwt.split('.').count() != 3 {
            return Err(VcError::new("not one of ours"));
        }
        verify_compact(
            jwt,
            &JwsKey::from_jwk(&self.0)?,
            &VerifyOptions {
                algorithms: &["EdDSA"],
                empty_payload: false,
                policy: KeyPolicy::STRICT,
            },
        )?;
        Ok(self.1.then(|| "cert".to_string()))
    }
    fn hosted_key(&self, _: &str) -> Option<Json> {
        None
    }
}

/// Whether two lists of checks are one, a library's words apart.
fn same_checks(t: &mut Tally, what: &str, ours: &Json, theirs: &Json) {
    let strip = |checks: &Json| -> Json {
        let quiet = ["signature", "Signature", "Holder binding", "subject key"];
        list(checks)
            .iter()
            .map(|check| {
                let mut check = check.clone();
                let name = text(&check["name"]).to_string();
                let detail = text(&check["detail"]);
                let library = quiet.iter().any(|one| name.contains(one))
                    || detail.contains("cannot be decoded");
                if check["ok"] == false && library {
                    check["detail"] = Json::Null;
                }
                check
            })
            .collect()
    };
    t.same(what, strip(ours), strip(theirs));
}

fn decoded(jwt: &str) -> Json {
    let payload = jwt.split('.').nth(1).unwrap_or("");
    sts_oauth::js::node_segment_json(payload).unwrap_or_default()
}

#[tokio::test]
async fn vp_jwts_are_verified_as_node_verifies_them() {
    let Some(all) = presenting("vpjwt") else {
        return;
    };
    let algorithms = algorithms_of(all);
    let issuers = Issuers(all["issuerKey"].clone(), false);
    let verifier = SdJwtVerifier {
        algorithms: &algorithms,
        policy: &AcceptAll,
        key_policy: KeyPolicy::STRICT,
        issuers: &issuers,
    };
    let mut t = Tally::default();
    for (i, one) in list(&all["cases"]).iter().enumerate() {
        let requested = texts(&one["requested"]);
        let read = verifier
            .verify_vp_jwt(
                text(&one["text"]),
                &VpRequest {
                    nonce: "n",
                    audience: "v",
                    requested: &requested,
                    binding_max_age_s: 300,
                    now_s: NOW,
                },
            )
            .await;
        let what = format!("presentation {} of {}", i, one["requested"]);
        t.same(&what, read.ok(), read.clone().verified().is_some());
        let Some(node) = one["answer"].get("ok") else {
            // Thrown there, refused here.
            t.same(&what, read.ok(), false);
            continue;
        };
        t.same(&what, json!(read.ok()), node["ok"].clone());
        let ours = read.checks.to_json();
        if text(&one["text"]).starts_with("bnVsbA.") {
            // A null header: undecodable here, a payload with no `vp` there.
            t.same(&what, ours[0]["name"].clone(), json!("Format"));
        } else {
            same_checks(&mut t, &what, &ours, &node["checks"]);
        }
        let held = &read.contents;
        let subject =
            decoded(&held.credential)["vc"]["credentialSubject"].is_string();
        if subject {
            // Node reads the characters of a text as its claims.
            assert!(!read.ok() && held.claims.is_empty());
            continue;
        }
        let ours = json!({ "claims": held.claims, "disclosed": held.disclosed,
                           "sub": held.sub, "holder": held.holder_jwk });
        let or = |name: &str, otherwise: Json| match node.get(name) {
            None | Some(Json::Null) => otherwise,
            Some(value) => value.clone(),
        };
        let theirs = json!({ "claims": or("claims", json!({})),
                             "disclosed": or("disclosed", json!([])),
                             "sub": or("sub", json!("")),
                             "holder": or("holderJwk", Json::Null) });
        t.same(&what, numbers(&ours), numbers(&theirs));
        let jwt = or_text(&node["credentialJwt"]);
        t.same(&what, held.credential.as_str(), jwt.as_str());
    }
    t.done("VP JWTs");
}

#[derive(Default)]
struct Shelf(Mutex<HashMap<String, Transaction>>);

impl TransactionStore for Shelf {
    fn put(&self, transaction: &Transaction) {
        let mut held = self.0.lock().unwrap();
        held.insert(transaction.state.clone(), transaction.clone());
    }
    fn get(&self, state: &str) -> Option<Transaction> {
        self.0.lock().unwrap().get(state).cloned()
    }
}

/// What a case says of everything outside its presentation.
struct World(Json);

fn row_of(v: &Json) -> IssuedRow {
    let credentials = list(&v["credentials"]).iter();
    let listed = |one: &Json| {
        let values = one.as_array().into_iter().flatten();
        values.map(|value| text(value).to_string()).collect()
    };
    IssuedRow {
        subject: or_text(&v["subject"]),
        jkt: or_text(&v["jkt"]),
        credentials: credentials
            .map(|one| IssuedCredential {
                holder_did: or_text(&one["holderDid"]),
                key_storage: listed(&one["keyStorage"]),
                user_authentication: listed(&one["userAuthentication"]),
                valid_from: or_text(&one["validFrom"]),
                valid_until: or_text(&one["validUntil"]),
                ..IssuedCredential::default()
            })
            .collect(),
        ..IssuedRow::default()
    }
}

impl World {
    fn rows(&self) -> &Vec<Json> {
        list(&self.0["rows"])
    }
}

impl IssuedRegister for World {
    fn lookup(&self, credential_digest: &str) -> Option<IssuedRow> {
        let credential = text(&self.0["credential"]);
        let known = self.0["unknown"] == false
            && credential_digest == key_of(credential).unwrap();
        known.then(|| self.rows().first().map(row_of)).flatten()
    }
    fn lookup_holder(&self, jkt: &str) -> Vec<IssuedRow> {
        let held = self.rows().iter().filter(|one| one["jkt"] == jkt);
        held.map(row_of).collect()
    }
    fn disowned(
        &self,
        _: &IssuedRow,
        _: &[IssuedCredential],
    ) -> Option<Disowned> {
        let why = self.rows().first()?.get("disowned")?;
        Some(Disowned {
            reason: or_text(&why["reason"]),
            reissue: why["reissue"] == true,
        })
    }
}

impl People for World {
    fn name_for_subject(&self, subject: &str) -> String {
        let name = match subject {
            _ if self.0["gone"] == true => "",
            "urn:uuid:1" => "ada",
            "urn:uuid:2" => "bob",
            _ => "",
        };
        name.to_string()
    }
    fn subject_for_name(&self, name: &str) -> String {
        match name {
            "ada" => "urn:uuid:1".to_string(),
            "bob" => "urn:uuid:2".to_string(),
            _ => String::new(),
        }
    }
    fn account_disabled(&self, _: &str) -> bool {
        false
    }
    fn proven(&self, _: &str) -> Vec<String> {
        Vec::new()
    }
    fn enrolled(&self, _: &str) -> Vec<(String, Named)> {
        Vec::new()
    }
    fn owner_of(&self, _: &str) -> String {
        String::new()
    }
}

#[async_trait]
impl Standing for World {
    async fn issuer_certificate(&self, pem: &str) -> Later {
        assert!(!pem.is_empty());
        Later {
            ok: self.0["certificateRevoked"] == false,
            detail: "it was asked".to_string(),
            code: None,
        }
    }
    async fn status(&self, _: &Facts) -> Later {
        let status = &self.0["status"];
        if status.is_null() {
            return Later {
                ok: true,
                detail: "it is good".to_string(),
                code: None,
            };
        }
        Later {
            ok: status["ok"] == true,
            detail: or_text(&status["detail"]),
            code: known(text(&status["errorCode"])),
        }
    }
}

#[async_trait]
impl LdpPresentations for World {
    async fn verify(
        &self,
        _: &Json,
        _: &Transaction,
        _: &str,
    ) -> (Checks, Facts) {
        let ldp = &self.0["ldp"];
        let mut checks = Checks::default();
        for one in list(&ldp["checks"]) {
            let name = leaked(text(&one["name"]));
            checks.add(name, one["ok"] == true, text(&one["detail"]));
        }
        let mut facts = Facts::empty(Format::LdpVc);
        facts.vct = or_text(&ldp["vct"]);
        facts.sub = or_text(&ldp["sub"]);
        facts.holder_jwk =
            Some(ldp["holderJwk"].clone()).filter(|one| !one.is_null());
        facts.credential_status = list(&ldp["credentialStatus"]).clone();
        facts.valid_from = or_text(&ldp["validFrom"]);
        facts.valid_until = or_text(&ldp["validUntil"]);
        (checks, facts)
    }
}

struct NoAnchors;

#[async_trait]
impl CertificatePaths for NoAnchors {
    async fn path(
        &self,
        _: &[Vec<u8>],
        _: &str,
        _: i64,
        _: Option<&str>,
    ) -> PathAnswer {
        PathAnswer::NoAnchors
    }
}

fn message_of(refused: &Refused) -> Json {
    if refused.key.is_empty() {
        return Json::Null;
    }
    let mut out = json!({ "key": refused.key });
    if !refused.params.is_empty() {
        let params = refused.params.iter();
        out["params"] = params
            .map(|(name, value)| (name.to_string(), json!(value)))
            .collect::<Map<_, _>>()
            .into();
    }
    out
}

fn outcome_json(outcome: &Outcome) -> Json {
    match outcome.person() {
        Ok(one) => json!({ "ok": true, "errorCode": "",
            "username": one.username, "subject": one.subject, "message": null,
            "amr": one.amr, "acr": one.acr, "keyStorage": one.key_storage }),
        Err(refused) => json!({ "ok": false,
            "errorCode": refused.code.as_str(), "username": "", "subject": "",
            "message": message_of(refused), "amr": null, "acr": "",
            "keyStorage": "" }),
    }
}

/// The endpoint, as a route is to compose it: the code it is recorded
/// under, and what the caller was told of a refusal.
async fn answered(
    answers: &Answers<'_>,
    world: &World,
    case: &Json,
) -> (String, String) {
    let origin = text(&case["origin"]);
    let state = text(&case["tx"]["state"]);
    let admitted = if origin.is_empty() {
        answers.admit(&case["body"]).await
    } else {
        answers.admit_dc_api(state, origin, &case["body"]).await
    };
    let admitted = match admitted {
        Ok(admitted) => admitted,
        Err(e) => return (e.code.as_str().to_string(), e.description),
    };
    let signs_in = admitted.transaction().sign_in.is_some();
    if let Some(error) = admitted.refused() {
        let outcome = Outcome::declined(&error);
        let verdict = Verdict {
            refused: error,
            ..Verdict::default()
        };
        let outcome = signs_in.then_some(outcome);
        let code = answers.record(admitted, verdict, outcome).unwrap();
        assert_eq!(code, None);
        return ("STS-VC-0037".to_string(), String::new());
    }
    let audience = admitted.transaction().client_id.clone();
    let read = if origin.is_empty() {
        answers.verify(&admitted, &audience, false).await
    } else {
        answers.verify_dc_api(&admitted).await
    };
    let read = read.unwrap();
    let outcome = signs_in
        .then(|| vp_answer::sign_in_outcome(read.as_ref().ok(), world, world));
    let refused = outcome.as_ref().and_then(|one| one.person().err());
    let refused = refused.map(|one| one.code.as_str().to_string());
    let (verdict, mut told) = match &read {
        Ok(presented) => (
            vp_answer::verdict_of(presented, T),
            if presented.verified() {
                (String::new(), String::new())
            } else {
                let code = presented.refusal_code().as_str();
                (code.to_string(), String::new())
            },
        ),
        Err(why) => {
            let mut checks = Checks::default();
            checks.add("vp_token", false, why.clone());
            let told = format!(
                "vp_token is not the JSON object OID4VP section 8.1 defines: \
                 {}",
                why
            );
            let verdict = Verdict {
                checks,
                ..Verdict::default()
            };
            (verdict, ("STS-VC-0038".to_string(), told))
        }
    };
    if !origin.is_empty() {
        // The page is told of the outcome, not of the presentation.
        told = (refused.unwrap_or_default(), String::new());
    }
    let person = outcome.as_ref().is_some_and(|one| one.person().is_ok());
    let code = answers.record(admitted, verdict, outcome).unwrap();
    assert_eq!(code.is_some(), person);
    told
}

/// Node says *is this origin* of every audience the endpoint checks. Here
/// that is said only of an origin.
fn for_the_client(checks: &Json, origin: &Json) -> Json {
    let mut checks = checks.clone();
    for check in checks.as_array_mut().unwrap() {
        if check["name"] == "KB-JWT audience"
            && check["ok"] == true
            && origin == ""
        {
            check["detail"] = json!("is this Verifier's Client Identifier.");
        }
    }
    checks
}

#[tokio::test]
async fn answers_are_taken_as_node_takes_them() {
    let Some(all) = presenting("answers") else {
        return;
    };
    let mut t = Tally::default();
    for under in list(&all["all"]) {
        let settings = NodeSettings(under["settings"].clone());
        let algorithms = algorithms_of(under);
        let mdoc = MdocVerifier::new(
            algorithms_of(under),
            Arc::new(AcceptAll),
            CoseOptions::default(),
            Arc::new(NoAnchors),
        );
        for case in list(&under["cases"]) {
            let world = World(case["world"].clone());
            let issuers = Issuers(
                all["issuerKey"].clone(),
                world.0["anotherIssuer"] == true,
            );
            let jose = SdJwtVerifier {
                algorithms: &algorithms,
                policy: &AcceptAll,
                key_policy: KeyPolicy::STRICT,
                issuers: &issuers,
            };
            let (shelf, once) = (Shelf::default(), Once::default());
            let tx = transaction_of(&case["tx"]);
            shelf.put(&tx);
            let random = Counting::default();
            let answers = Answers {
                settings: &settings,
                store: &shelf,
                once: &once,
                keys: &Keys,
                random: &random,
                jose: &jose,
                mdoc: &mdoc,
                mdoc_anchors_pem: "",
                ldp: &world,
                standing: &world,
                register: &world,
                now_ms: T,
            };
            let what = text(&case["name"]);
            for node in list(&case["answers"]) {
                let (code, why) = answered(&answers, &world, case).await;
                t.same(what, code.as_str(), text(&node["code"]));
                let body = &node["body"]["error_description"];
                let theirs = body.as_str().or(node["why"].as_str());
                let theirs = theirs.unwrap_or("");
                if !theirs.starts_with("The presentation was refused") {
                    t.same(what, why.as_str(), theirs);
                }
            }
            let left = shelf.get(&tx.state).unwrap();
            let verdict = case.get("verdict").filter(|one| !one.is_null());
            t.same(what, left.verdict.is_some(), verdict.is_some());
            if let (Some(ours), Some(node)) = (&left.verdict, verdict) {
                t.same(what, json!(ours.ok), node["ok"].clone());
                let checks = ours.checks.to_json();
                let theirs = for_the_client(&node["checks"], &case["origin"]);
                same_checks(&mut t, what, &checks, &theirs);
                let refused = or_text(&node["error"]);
                t.same(what, ours.refused.clone(), refused);
                let digest = or_text(&node["presentationDigest"]);
                t.same(what, ours.presentation_digest.clone(), digest);
                t.same(what, ours.sub.clone(), or_text(&node["sub"]));
            }
            let sign_in = left.sign_in.as_ref();
            let outcome = sign_in.and_then(|one| one.outcome.as_ref());
            let theirs = case.get("outcome").filter(|one| one.is_object());
            let theirs = theirs.map(|one| {
                let mut one = one.clone();
                one.as_object_mut().unwrap().shift_remove("disowned");
                one
            });
            t.same(what, outcome.map(outcome_json), theirs);
        }
    }
    t.done("answers");
}

/// The subjects a realm holds, as the directory keeps them.
struct Subjects {
    held: Mutex<HashMap<String, Vec<String>>>,
}

impl Subjects {
    fn of(v: &Json) -> Subjects {
        let held = v.as_object().unwrap().iter();
        Subjects {
            held: Mutex::new(
                held.map(|(name, values)| (name.clone(), texts(values)))
                    .collect(),
            ),
        }
    }
}

impl SubjectRegister for Subjects {
    fn owner_of(&self, subject: &str) -> String {
        let held = self.held.lock().unwrap();
        let mut names: Vec<&String> = held.keys().collect();
        names.sort();
        let owner = names.into_iter().find(|name| {
            let values = held[*name].iter();
            let mut read = values.filter_map(|one| Enrolled::read(one));
            read.any(|one| one.subject == subject)
        });
        owner.cloned().unwrap_or_default()
    }
    fn list(&self, username: &str) -> Option<Vec<Enrolled>> {
        let held = self.held.lock().unwrap();
        let values = held.get(&username.to_lowercase())?;
        Some(
            values
                .iter()
                .filter_map(|one| Enrolled::read(one))
                .collect(),
        )
    }
}

impl PinningRegister for Subjects {
    fn pin(&self, username: &str, subject: &str, thumbprint: &str) -> Pinning {
        let mut held = self.held.lock().unwrap();
        let values = held.get_mut(username).unwrap();
        for value in values.iter_mut() {
            let Some(mut one) = Enrolled::read(value) else {
                continue;
            };
            if one.subject == subject {
                if !one.pinned_keys.is_empty() {
                    return Pinning::Held(one.pinned_keys);
                }
                one.pinned_keys.push(thumbprint.to_string());
                *value = one.value();
                return Pinning::Pinned;
            }
        }
        Pinning::NotStored
    }
}

struct Web {
    documents: Json,
    hosted: Json,
    fetched: Mutex<Vec<String>>,
}

#[async_trait]
impl WebDids for Web {
    fn hosted_key(&self, did_url: &str) -> Option<Result<Json, String>> {
        did_url.strip_prefix("did:web:mine#").map(|key| match key {
            "k" => Ok(self.hosted.clone()),
            _ => Err("no such key".to_string()),
        })
    }
    async fn fetch(&self, url: &str) -> VcResult<Json> {
        self.fetched.lock().unwrap().push(url.to_string());
        let found = self.documents.get(url).cloned();
        found.ok_or_else(|| VcError::new("HTTP 404"))
    }
}

#[tokio::test]
async fn id_tokens_are_verified_as_node_verifies_them() {
    let Some(all) = presenting("idtokens") else {
        return;
    };
    let mut settings = all["settings"].clone();
    settings["oid4vp.siopIdTokenMaxAgeS"] = json!(300);
    let settings = NodeSettings(settings);
    let mut t = Tally::default();
    for (i, one) in list(&all["cases"]).iter().enumerate() {
        let subjects = Subjects::of(&all["held"]);
        let before = subjects.held.lock().unwrap().clone();
        let web = Web {
            documents: all["documents"].clone(),
            hosted: all["hosted"].clone(),
            fetched: Mutex::default(),
        };
        let once = Once::default();
        let siop = Siop {
            settings: &settings,
            policy: &AcceptAll,
            key_policy: KeyPolicy::STRICT,
            register: &subjects,
            dids: &web,
            once: &once,
            pins_on_first_use: one["pins"] == true,
            now_ms: T,
        };
        let expected = Expected {
            client_id: "v",
            nonce: "n",
            enrolment: (one["enrolling"] == true).then_some(Enrolment {
                username: "ada",
                state: "s",
                expires_ms: T + 1000,
            }),
        };
        let token = or_text(&one["text"]);
        let read = siop.verify(&token, &expected).await;
        let node = &one["report"];
        let what = format!("token {} {} {}", i, one["enrolling"], token);
        let ok = read.verified().is_some();
        t.same(&what, json!(ok), node["ok"].clone());
        same_checks(&mut t, &what, &read.checks.to_json(), &node["checks"]);
        t.same(&what, read.subject(), text(&node["subject"]));
        if let Some(held) = read.verified() {
            let print = held.key_thumbprint();
            t.same(&what, print, text(&node["keyThumbprint"]));
            t.same(&what, held.alg(), text(&node["alg"]));
            t.same(&what, held.claims(), &node["claims"]);
            t.same(&what, numbers(held.jwk()), numbers(&node["jwk"]));
        }
        if one["again"].is_object() {
            let read = siop.verify(&token, &expected).await;
            let node = &one["again"];
            let code = read.refused.as_ref().map(|(code, _)| code.as_str());
            t.same(&what, code.unwrap_or(""), text(&node["code"]));
            same_checks(&mut t, &what, &read.checks.to_json(), &node["checks"]);
        }
        let fetched = json!(*web.fetched.lock().unwrap());
        t.same(&what, fetched, one["fetched"].clone());
        let pinned = *subjects.held.lock().unwrap() != before;
        t.same(&what, json!(pinned), one["pinned"].clone());
        let outcome = siop::sign_in_outcome(&read, &subjects);
        let mut ours = outcome_json(&outcome);
        ours.as_object_mut().unwrap().shift_remove("keyStorage");
        let mut theirs = one["outcome"].clone();
        let reason = theirs.as_object_mut().unwrap().shift_remove("reason");
        if let Err(refused) = outcome.person() {
            if refused.key.is_empty() {
                let said = json!(refused.params[0].1);
                t.same(&what, Some(said), reason);
                theirs["message"] = Json::Null;
            }
        }
        t.same(&what, ours, theirs);
        let enrolls = siop::enrolment_outcome(&read, "ada");
        t.same(&what, enrolls.person().is_ok(), ok);
    }
    t.done("ID Tokens");
}

#[test]
fn subjects_are_enrolled_as_nodes_are() {
    let Some(all) = presenting("subjects") else {
        return;
    };
    let mut t = Tally::default();
    for pair in list(&all["normalised"]) {
        let ours = siop::normalise(text(&pair[0]));
        t.same(text(&pair[0]), ours, or_text(&pair[1]));
    }
    let read = |values: &Json| -> Vec<Option<Enrolled>> {
        let values = values.as_array().into_iter().flatten();
        values.map(|one| Enrolled::read(text(one))).collect()
    };
    let stored = |held: Vec<Enrolled>| -> Vec<Option<Enrolled>> {
        held.iter()
            .map(|one| Enrolled::read(&one.value()))
            .collect()
    };
    for one in list(&all["enrolled"]) {
        let subjects = Subjects::of(&all["held"]);
        let options = &one["options"];
        let pins = options.get("pinnedKeys").map(texts).unwrap_or_default();
        let answer = siop::enrol(
            &NewSubject {
                username: text(&one["name"]),
                subject: text(&one["subject"]),
                label: text(&one["label"]),
                by: text(&one["by"]),
                proof: match text(&options["proof"]) {
                    "wallet" => Proof::Wallet,
                    "realm" => Proof::Realm,
                    "issued" => Proof::Issued,
                    _ => Proof::Admin,
                },
                pinned_keys: &pins,
                location: options.get("location").cloned(),
                key_alg: &or_text(&options["keyAlg"]),
            },
            &subjects,
            &texts(&one["published"]),
            T,
        );
        let what = format!("{} {} {}", one["name"], one["subject"], options);
        match answer {
            Ok(held) => {
                t.same(&what, json!(true), one["answer"]["ok"].clone());
                t.same(&what, stored(held), read(&one["stored"]));
            }
            Err(e) => {
                let code = e.code.map_or("", |code| code.as_str());
                let ours =
                    json!({ "ok": false, "error": e.message, "code": code });
                t.same(&what, ours, one["answer"].clone());
            }
        }
    }
    for one in list(&all["changed"]) {
        let subjects = Subjects::of(&all["held"]);
        let (name, subject) = (text(&one["name"]), text(&one["subject"]));
        let answer = if one["act"] == "remove" {
            siop::remove(name, subject, &subjects)
        } else {
            siop::set_preferred(name, subject, &subjects)
        };
        let what = format!("{} {} {}", one["act"], name, subject);
        match answer {
            Ok(held) => {
                t.same(&what, json!(true), one["answer"]["ok"].clone());
                t.same(&what, stored(held), read(&one["stored"]));
            }
            Err(e) => {
                let ours = json!({ "ok": false, "error": e.message });
                t.same(&what, ours, one["answer"].clone());
            }
        }
    }
    let plain = |answer: VcResult<Json>| match answer {
        Ok(value) => json!({ "ok": value }),
        Err(e) => json!({ "error": e.message, "code": "" }),
    };
    for pair in list(&all["urls"]) {
        let ours = plain(siop::did_web_url(text(&pair[0])).map(Json::from));
        t.same(text(&pair[0]), ours, pair[1].clone());
    }
    for pair in list(&all["documents"]) {
        let keys = siop::authentication_keys(&pair[0], "did:web:w");
        let ours = plain(keys.map(Json::from));
        t.same(&pair[0].to_string(), ours, pair[1].clone());
    }
    t.done("subjects");
}

// What follows needs no vector: a credential whose verification is given.

/// A Verifier over one world, whose claims are `once`'s.
struct Desk {
    world: World,
    settings: NodeSettings,
    algorithms: Algorithms,
    issuers: Issuers,
    mdoc: MdocVerifier,
    random: Counting,
}

impl Desk {
    fn new(world: Json) -> Desk {
        let none = json!({ "settings": {}, "policy": { "causes": {},
                                                       "defaultAlg": "" } });
        Desk {
            world: World(world),
            settings: NodeSettings(json!({})),
            algorithms: algorithms_of(&none),
            issuers: Issuers(Json::Null, false),
            mdoc: MdocVerifier::new(
                algorithms_of(&none),
                Arc::new(AcceptAll),
                CoseOptions::default(),
                Arc::new(NoAnchors),
            ),
            random: Counting::default(),
        }
    }

    fn jose(&self) -> SdJwtVerifier<'_> {
        SdJwtVerifier {
            algorithms: &self.algorithms,
            policy: &AcceptAll,
            key_policy: KeyPolicy::STRICT,
            issuers: &self.issuers,
        }
    }

    fn answers<'a>(
        &'a self,
        jose: &'a SdJwtVerifier<'a>,
        store: &'a dyn TransactionStore,
        once: &'a dyn OneTimeValues,
    ) -> Answers<'a> {
        Answers {
            settings: &self.settings,
            store,
            once,
            keys: &Keys,
            random: &self.random,
            jose,
            mdoc: &self.mdoc,
            mdoc_anchors_pem: "",
            ldp: &self.world,
            standing: &self.world,
            register: &self.world,
            now_ms: T,
        }
    }
}

/// A holder whose presentation verifies, and whom it was issued to.
fn issued_world(rows: bool) -> Json {
    let holder = json!({ "kty": "EC", "crv": "P-256",
                         "x": "a".repeat(43), "y": "b".repeat(43) });
    let row = json!({ "subject": "urn:uuid:1",
                      "jkt": sts_oauth::dpop::thumbprint(&holder).unwrap(),
                      "credentials": [{ "validFrom": "f",
                                        "validUntil": "u" }] });
    json!({ "rows": if rows { json!([row]) } else { json!([]) },
            "unknown": false, "gone": false, "status": null,
            "credential": "", "certificateRevoked": false,
            "ldp": { "checks": [{ "name": "Format", "ok": true,
                                  "detail": "d" }],
                     "vct": "", "sub": "", "holderJwk": holder,
                     "credentialStatus": [{ "id": "s" }],
                     "validFrom": "f", "validUntil": "u" } })
}

fn sign_in_transaction() -> Transaction {
    Transaction {
        id: "id".to_string(),
        state: "s".to_string(),
        nonce: "n".to_string(),
        client_id: "x509_hash:abc".to_string(),
        response_type: ResponseType::VpToken,
        response_mode: ResponseMode::DirectPost,
        response_uri: format!("{}/oid4vp/response", BASE),
        request: json!({}),
        by_reference: true,
        requested: Vec::new(),
        queries: vec![("q".to_string(), Format::LdpVc)],
        expected_vct: String::new(),
        mdoc: None,
        expires_ms: T + 60_000,
        verdict: None,
        sign_in: Some(SignIn {
            issuers: Vec::new(),
            authn_id: "a".to_string(),
            mfa_id: String::new(),
            binding_digest: key_of("b").unwrap(),
            complete_path: "/w?x=1".to_string(),
            enrol: String::new(),
            did_act: String::new(),
            dc_api: None,
            response_code_digest: String::new(),
            outcome: None,
            completed: false,
            wallet: Wallet::default(),
            fetched_by: None,
            via_dc_api: false,
        }),
        completion_uri: String::new(),
    }
}

fn body() -> Json {
    json!({ "state": "s", "vp_token": { "q": [{ "proof": 1 }] } })
}

/// Whom an answer that verified signs in, or that it signs nobody in.
async fn outcome_of(rows: bool) -> Outcome {
    let desk = Desk::new(issued_world(rows));
    let (shelf, once) = (Shelf::default(), Once::default());
    shelf.put(&sign_in_transaction());
    let jose = desk.jose();
    let answers = desk.answers(&jose, &shelf, &once);
    let admitted = answers.admit(&body()).await.unwrap();
    let read = answers.verify(&admitted, "v", false).await;
    let read = read.unwrap().unwrap();
    assert!(read.verified());
    vp_answer::sign_in_outcome(Some(&read), &desk.world, &desk.world)
}

// Node's cases give an enrolment the subject alone; here it is the key that
// was proved, without which nothing is enrolled.
fn proven(outcome: &Outcome, enrol: &Json) -> Outcome {
    let mut held = serde_json::to_value(outcome).unwrap();
    if enrol.is_object() {
        held["Ok"]["proved"] = json!({
            "subject": held["Ok"]["subject"], "jwk": {}, "thumbprint": "t",
            "alg": "ES256",
        });
    }
    // As the store gives it back.
    serde_json::from_value(held).unwrap()
}

#[tokio::test]
async fn browsers_come_back_as_nodes_do() {
    let Some(all) = presenting("returns") else {
        return;
    };
    let mut t = Tally::default();
    let (good, bad) = (outcome_of(true).await, outcome_of(false).await);
    for one in list(all) {
        let node = &one["tx"];
        let mut tx = sign_in_transaction();
        tx.expires_ms = node["expires"].as_i64().unwrap();
        let answered = node["verdict"].is_object();
        tx.verdict = answered.then(Verdict::default);
        let held = Some(&node["signIn"]).filter(|one| one.is_object());
        tx.sign_in = held.map(|held| SignIn {
            issuers: Vec::new(),
            authn_id: or_text(&held["authnId"]),
            mfa_id: or_text(&held["mfaId"]),
            binding_digest: or_text(&held["bindingHash"]),
            complete_path: String::new(),
            enrol: or_text(&held["enrol"]["username"]),
            did_act: String::new(),
            dc_api: None,
            response_code_digest: or_text(&held["responseCodeHash"]),
            outcome: match held["outcome"]["ok"].as_bool() {
                None => None,
                Some(true) => Some(proven(&good, &held["enrol"])),
                Some(false) => Some(bad.clone()),
            },
            completed: held["completed"] == true,
            wallet: Default::default(),
            fetched_by: None,
            via_dc_api: false,
        });
        let shelf = Shelf::default();
        shelf.put(&tx);
        let once = Once {
            down: one["down"] == true,
            ..Once::default()
        };
        let asked = &one["body"];
        let enrols = asked["enrol"] == "1";
        let returning = Returning {
            authn_id: text(&asked["authn"]),
            mfa_id: asked["mfa"].as_str().unwrap_or(""),
            binding: text(&one["binding"]),
            response_code: asked["response_code"].as_str(),
            enrolling: enrols.then(|| text(&one["person"])),
        };
        let what = one.to_string();
        for node in list(&one["answers"]) {
            let state = text(&one["state"]);
            let told = vp_answer::complete(state, &returning, &shelf, &once, T)
                .await
                .unwrap();
            let ours = match &told {
                Ok(Returned::Wait) => ("wait", ""),
                Ok(Returned::SignedIn(done)) => {
                    assert!(!enrols);
                    assert_eq!(done.person().username, "ada");
                    ("finished", "")
                }
                Ok(Returned::Proved(done)) => {
                    assert!(enrols);
                    assert_eq!(done.username(), "ada");
                    assert_eq!(done.subject(), "urn:uuid:1");
                    ("finished", "")
                }
                Err(refused) => ("refused", refused.code.as_str()),
            };
            t.same(&what, ours, (text(&node["next"]), text(&node["code"])));
            let message = &node["message"][0];
            if let (Err(refused), true) = (&told, message.is_object()) {
                t.same(&what, message_of(refused), message.clone());
            }
        }
    }
    t.done("browsers that came back");
}

/// Claims that are answered only once every caller has asked: each has by
/// then read the transaction as unused.
struct Gate(Once, tokio::sync::Barrier);

#[async_trait]
impl OneTimeValues for Gate {
    async fn claim(&self, scope: &str, value: &str, ttl_ms: i64) -> Claimed {
        self.1.wait().await;
        self.0.claim(scope, value, ttl_ms).await
    }
}

const AT_ONCE: usize = 32;

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn of_many_answers_at_once_one_is_taken() {
    for signs_in in [true, false] {
        let mut tx = sign_in_transaction();
        if !signs_in {
            tx.sign_in = None;
        }
        let shelf = Arc::new(Shelf::default());
        shelf.put(&tx);
        let once =
            Arc::new(Gate(Once::default(), tokio::sync::Barrier::new(AT_ONCE)));
        let desk = Arc::new(Desk::new(issued_world(true)));
        let tasks: Vec<_> = (0..AT_ONCE)
            .map(|_| {
                let (shelf, once) = (shelf.clone(), once.clone());
                let desk = desk.clone();
                tokio::spawn(async move {
                    let jose = desk.jose();
                    let answers = desk.answers(&jose, &*shelf, &*once);
                    let admitted = match answers.admit(&body()).await {
                        Ok(admitted) => admitted,
                        Err(e) => return Err(e.code),
                    };
                    let read = answers.verify(&admitted, "v", false).await;
                    let read = read.unwrap().unwrap();
                    let world = &desk.world;
                    let outcome = signs_in.then(|| {
                        vp_answer::sign_in_outcome(Some(&read), world, world)
                    });
                    let verdict = vp_answer::verdict_of(&read, T);
                    let code = answers.record(admitted, verdict, outcome);
                    Ok(code.unwrap())
                })
            })
            .collect();
        let mut taken = 0;
        for task in tasks {
            match task.await.unwrap() {
                Ok(code) => {
                    taken += 1;
                    assert_eq!(code.is_some(), signs_in);
                }
                Err(code) => {
                    assert_eq!(code, sts_core::errors::codes::STS_VC_0057)
                }
            }
        }
        assert_eq!(taken, 1);
        assert!(shelf.get("s").unwrap().verdict.is_some());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn of_many_returns_at_once_one_signs_in() {
    let mut tx = sign_in_transaction();
    tx.verdict = Some(Verdict::default());
    let outcome = outcome_of(true).await;
    if let Some(sign_in) = &mut tx.sign_in {
        sign_in.outcome = Some(outcome);
        sign_in.response_code_digest = key_of("c").unwrap();
    }
    let shelf = Arc::new(Shelf::default());
    shelf.put(&tx);
    let once =
        Arc::new(Gate(Once::default(), tokio::sync::Barrier::new(AT_ONCE)));
    let tasks: Vec<_> = (0..AT_ONCE)
        .map(|_| {
            let (shelf, once) = (shelf.clone(), once.clone());
            tokio::spawn(async move {
                let returning = Returning {
                    authn_id: "a",
                    mfa_id: "",
                    binding: "b",
                    response_code: Some("c"),
                    enrolling: None,
                };
                vp_answer::complete("s", &returning, &*shelf, &*once, T)
                    .await
                    .unwrap()
            })
        })
        .collect();
    let mut signed_in = 0;
    for task in tasks {
        match task.await.unwrap() {
            Ok(Returned::SignedIn(_)) => signed_in += 1,
            Err(refused) => {
                assert_eq!(refused.code, sts_core::errors::codes::STS_VC_0062)
            }
            other => panic!("{:?}", other),
        }
    }
    assert_eq!(signed_in, 1);
}

#[tokio::test]
async fn an_answer_that_cannot_be_claimed_is_not_verified() {
    let desk = Desk::new(issued_world(true));
    let shelf = Shelf::default();
    shelf.put(&sign_in_transaction());
    let once = Once {
        down: true,
        ..Once::default()
    };
    let jose = desk.jose();
    let refused = desk.answers(&jose, &shelf, &once).admit(&body()).await;
    let code = refused.unwrap_err().code;
    assert_eq!(code, sts_core::errors::codes::STS_VC_0063);
    // A verification whose time is over is not answered either.
    let mut tx = sign_in_transaction();
    tx.sign_in = None;
    tx.expires_ms = T - 1;
    shelf.put(&tx);
    let once = Once::default();
    let refused = desk.answers(&jose, &shelf, &once).admit(&body()).await;
    let code = refused.unwrap_err().code;
    assert_eq!(code, sts_core::errors::codes::STS_VC_0036);
}

#[tokio::test]
async fn an_encrypted_answer_is_for_its_own_request() {
    let desk = Desk::new(issued_world(true));
    let (shelf, once) = (Shelf::default(), Once::default());
    for state in ["s", "other"] {
        let mut tx = sign_in_transaction();
        tx.state = state.to_string();
        tx.response_mode = ResponseMode::DirectPostJwt;
        let keys = Keys.make(&format!("dpj-{}", state)).await.unwrap();
        tx.request = json!({ "client_metadata": { "jwks": { "keys": keys } } });
        shelf.put(&tx);
    }
    let segment =
        |value: Json| sts_crypto::b64::encode(value.to_string().as_bytes());
    let sealed = |state: &str| {
        let head = segment(json!({ "kid": "dpj-s.a" }));
        let plain = segment(json!({ "state": state, "vp_token": {} }));
        json!({ "response": format!("{}.{}...", head, plain) })
    };
    let jose = desk.jose();
    let answers = desk.answers(&jose, &shelf, &once);
    let refused = answers.admit(&sealed("other")).await.unwrap_err();
    assert_eq!(refused.code, sts_core::errors::codes::STS_VC_0096);
    assert!(answers.admit(&sealed("s")).await.is_ok());
}

/// An mdoc through the endpoint: the vectors' own, for its own request.
#[tokio::test]
async fn an_mdoc_is_answered_with() {
    let Some((v, _)) = formats::formats("mdocs") else {
        return;
    };
    let good = list(&v["verified"]).iter().find(|one| {
        one["answer"]["ok"]["ok"] == true
            && one["trust"] == "yes"
            && one["more"].as_object().unwrap().is_empty()
    });
    let good = good.unwrap();
    let asked = formats::mdoc_context(v, &good["more"]);
    let mut desk = Desk::new(issued_world(true));
    desk.mdoc = formats::mdoc_verifier(v, "yes");
    let mut tx = sign_in_transaction();
    tx.client_id = asked.client_id.to_string();
    tx.nonce = asked.nonce.to_string();
    tx.response_uri = asked.response_uri.to_string();
    tx.queries = vec![("q".to_string(), Format::MsoMdoc)];
    tx.mdoc = Some(MdocQuestion {
        doctype: asked.doctype.to_string(),
        namespace: asked.namespace.to_string(),
        elements: asked.elements.clone(),
    });
    tx.expires_ms = asked.now_ms + 1000;
    let node = &good["answer"]["ok"];
    let credential = text(&node["credentialJwt"]);
    let holder = &node["holderJwk"];
    desk.world.0["credential"] = json!(credential);
    desk.world.0["rows"][0]["jkt"] =
        json!(sts_oauth::dpop::thumbprint(holder).unwrap());
    let shelf = Shelf::default();
    let jose = desk.jose();
    let token = json!({ "state": "s", "vp_token": { "q": [good["token"]] } });
    for encrypted in [false, true] {
        if encrypted {
            tx.response_mode = ResponseMode::DirectPostJwt;
        }
        shelf.put(&tx);
        let once = Once::default();
        let mut answers = desk.answers(&jose, &shelf, &once);
        answers.now_ms = asked.now_ms;
        answers.mdoc_anchors_pem = "a";
        if encrypted {
            // Its request offered no key, so nothing can be encrypted to it.
            let refused = answers.admit(&token).await.unwrap_err();
            assert_eq!(refused.code, sts_core::errors::codes::STS_VC_0096);
            continue;
        }
        let admitted = answers.admit(&token).await.unwrap();
        let read = answers.verify(&admitted, "", false).await;
        let read = read.unwrap().unwrap();
        assert!(read.verified(), "{:?}", read.checks());
        let digest = key_of(credential).unwrap();
        assert_eq!(read.facts().credential_digest, digest);
        let world = &desk.world;
        let outcome = vp_answer::sign_in_outcome(Some(&read), world, world);
        assert_eq!(outcome.person().unwrap().username, "ada");
    }
}

#[tokio::test]
async fn both_kinds_of_answer_are_one_holders() {
    let Some(all) = presenting("idtokens") else {
        return;
    };
    let mut settings = all["settings"].clone();
    settings["oid4vp.siopIdTokenMaxAgeS"] = json!(300);
    let settings = NodeSettings(settings);
    let subjects = Subjects::of(&all["held"]);
    let web = Web {
        documents: json!({}),
        hosted: Json::Null,
        fetched: Mutex::default(),
    };
    let once = Once::default();
    let siop = Siop {
        settings: &settings,
        policy: &AcceptAll,
        key_policy: KeyPolicy::STRICT,
        register: &subjects,
        dids: &web,
        once: &once,
        pins_on_first_use: false,
        now_ms: T,
    };
    let expected = Expected {
        client_id: "v",
        nonce: "n",
        enrolment: None,
    };
    let token = text(&list(&all["cases"])[0]["text"]);
    let good = siop.verify(token, &expected).await;
    let forged = siop.verify("a.b.c", &expected).await;
    assert!(good.verified().is_some());
    for (holder, expects) in [(&all["hosted"], true), (&Json::Null, false)] {
        let mut world = issued_world(true);
        if expects {
            world["ldp"]["holderJwk"] = holder.clone();
        }
        let desk = Desk::new(world);
        let (shelf, once) = (Shelf::default(), Once::default());
        shelf.put(&sign_in_transaction());
        let jose = desk.jose();
        let answers = desk.answers(&jose, &shelf, &once);
        let admitted = answers.admit(&body()).await.unwrap();
        let read = answers.verify(&admitted, "v", false).await;
        let read = read.unwrap().unwrap();
        let one = |token: &IdTokenReport| {
            vp_answer::one_holder(token, &read, &mut Checks::default())
        };
        assert_eq!(one(&good), expects);
        assert!(!one(&forged));
    }
}
