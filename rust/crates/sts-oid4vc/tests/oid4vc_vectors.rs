// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `oid4vc/` against Node: `oid4vc-node.json`, which
//! `tests/tools/oid4vc-vectors.js` writes. Every answer is compared, and
//! every refusal in Node's own words, except where a decompressor or a
//! parser writes the end of the sentence.
//!
//! The directory is `STS_CRYPTO_VECTORS`, never committed; with it unset
//! these tests say so and pass.

#![allow(clippy::unwrap_used)] // a test file

use std::collections::HashMap;
use std::sync::{Arc, OnceLock};

use async_trait::async_trait;
use serde_json::{json, Value as Json};
use sts_core::errors::known;
use sts_crypto::algorithms::{AcceptAll, Cause};
use sts_crypto::cose::{cose_sign1_sign, CoseSigningKey, Sign1};
use sts_crypto::jws::{verify_compact, VerifyOptions};
use sts_crypto::jws_alg::Hash;
use sts_crypto::keys::{private_key_from_pem, JwsKey, KeyPolicy};
use sts_crypto::webauthn::{CoseKey, CoseOptions};
use sts_oid4vc::algorithms::{alg_of, Algorithms};
use sts_oid4vc::cbor::{self, Cbor};
use sts_oid4vc::configs;
use sts_oid4vc::cose_sign1::{self, Check};
use sts_oid4vc::data_model::{version_of, DataModel, Report, Version};
use sts_oid4vc::did;
use sts_oid4vc::did_resolver;
use sts_oid4vc::multikey;
use sts_oid4vc::ports::{
    CoseSigner, DidApplication, DidApplications, DidKeys, HeldResources,
    HostedDid, JosePolicy, RealmDids, RsaPublished, Settings, StandbyKey,
    VersionAsked,
};
use sts_oid4vc::status_codec as codec;
use sts_oid4vc::{VcError, VcResult};

mod formats;
mod issuing;
mod presenting;

static VECTORS: OnceLock<Option<Json>> = OnceLock::new();

/// The named section, or `None` with a word about why.
fn section(name: &str) -> Option<&'static Json> {
    let all = VECTORS.get_or_init(|| {
        let dir = std::env::var("STS_CRYPTO_VECTORS").ok()?;
        let file = std::path::Path::new(&dir).join("oid4vc-node.json");
        let text = std::fs::read_to_string(file).ok()?;
        Some(serde_json::from_str(&text).unwrap())
    });
    if all.is_none() {
        eprintln!("oid4vc-node.json is not in STS_CRYPTO_VECTORS: skipped");
    }
    all.as_ref().map(|v| &v[name])
}

fn list(v: &Json) -> &Vec<Json> {
    v.as_array().unwrap()
}

fn text(v: &Json) -> &str {
    v.as_str().unwrap()
}

fn unhex(v: &Json) -> Vec<u8> {
    let t = v.as_str().unwrap();
    (0..t.len() / 2)
        .map(|i| u8::from_str_radix(&t[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

/// What disagreed, and how many were asked.
#[derive(Default)]
struct Tally {
    asked: usize,
    wrong: Vec<String>,
}

impl Tally {
    fn same<T: PartialEq + std::fmt::Debug>(
        &mut self,
        what: &str,
        rust: T,
        node: T,
    ) {
        self.asked += 1;
        if rust != node {
            self.wrong.push(format!(
                "{}\n  rust {:?}\n  node {:?}",
                what, rust, node
            ));
        }
    }

    /// A result against `{ok}` or `{error}`; `up_to` cuts a sentence whose
    /// end is a library's.
    fn answer(
        &mut self,
        what: &str,
        rust: VcResult<Json>,
        node: &Json,
        up_to: &str,
    ) {
        let cut = |t: &str| {
            if up_to.is_empty() {
                t.to_string()
            } else {
                t.split(up_to).next().unwrap().to_string()
            }
        };
        let rust = match rust {
            Ok(value) => json!({ "ok": numbers(&value) }),
            Err(e) => json!({ "error": cut(&e.message) }),
        };
        let node = match node.get("error") {
            Some(e) => json!({ "error": cut(text(e)) }),
            None => json!({ "ok": numbers(&node["ok"]) }),
        };
        self.same(what, rust, node);
    }

    fn done(self, what: &str) {
        eprintln!("{}: {} compared", what, self.asked);
        let short = |one: &String| one.chars().take(700).collect::<String>();
        let shown: Vec<_> = self.wrong.iter().take(8).map(short).collect();
        assert!(
            self.wrong.is_empty(),
            "{} of {} disagree:\n{:#?}",
            self.wrong.len(),
            self.asked,
            shown
        );
        assert!(self.asked > 0, "nothing was compared");
    }
}

/// `5.0` and `5` are one number.
fn numbers(v: &Json) -> Json {
    match v {
        Json::Number(n) => sts_oauth::js::number(n.as_f64().unwrap()),
        Json::Array(a) => a.iter().map(numbers).collect(),
        Json::Object(o) => {
            o.iter().map(|(k, v)| (k.clone(), numbers(v))).collect()
        }
        other => other.clone(),
    }
}

struct NodeSettings(Json);

impl Settings for NodeSettings {
    fn text(&self, key: &str) -> String {
        self.0[key].as_str().unwrap_or("").to_string()
    }
    fn flag(&self, key: &str) -> bool {
        self.0[key] == true
    }
    fn number(&self, key: &str) -> i64 {
        self.0[key].as_i64().unwrap_or(0)
    }
    fn list(&self, key: &str) -> Vec<String> {
        self.0[key]
            .as_array()
            .map(|a| a.iter().map(|x| text(x).to_string()).collect())
            .unwrap_or_default()
    }
}

struct NodePolicy(Json);

impl JosePolicy for NodePolicy {
    fn post_quantum_on(&self) -> bool {
        self.0["postQuantumOn"] == true
    }
    fn eddsa_on(&self) -> bool {
        self.0["eddsaOn"] == true
    }
    fn sign_cause(&self, alg: &str) -> Option<Cause> {
        let cause = self.0["causes"].get(alg)?;
        Some(Cause {
            code: known(cause["code"].as_str()?).unwrap(),
            message: text(&cause["message"]).to_string(),
        })
    }
    fn default_alg(&self) -> String {
        text(&self.0["defaultAlg"]).to_string()
    }
}

fn refusal(e: Option<VcError>) -> Json {
    e.map_or(Json::Null, |e| {
        json!({ "message": e.message,
                "code": e.code.map_or("", |c| c.as_str()),
                "denied": e.credential_request_denied })
    })
}

#[test]
fn algorithms_and_configurations() {
    let Some(v) = section("algorithms") else {
        return;
    };
    let mut t = Tally::default();
    for (i, case) in list(&v["cases"]).iter().enumerate() {
        let a = Algorithms::new(
            Arc::new(NodeSettings(case["settings"].clone())),
            Arc::new(NodePolicy(case["policy"].clone())),
        );
        let at = |what: &str| format!("case {} {}", i, what);
        t.same(
            &at("credentialAlg"),
            json!(a.credential_alg()),
            case["credentialAlg"].clone(),
        );
        let names: Vec<&str> = list(&case["byAlg"])
            .iter()
            .map(|one| text(&one["alg"]))
            .collect();
        t.same(
            &at("offered"),
            json!(a.offered(&names)),
            case["offered"].clone(),
        );
        for one in list(&case["byAlg"]) {
            let alg = text(&one["alg"]);
            let accepted = a.acceptance_refusal(alg, "the proof");
            let rust = json!({ "alg": alg, "turnedOff": a.turned_off(alg),
                "signing": refusal(a.signing_refusal(alg, "a.b")),
                "credential": refusal(a.credential_refusal(alg, "a.b")),
                "acceptance": refusal(accepted) });
            t.same(&at(alg), rust, one.clone());
        }
        for one in list(&case["configs"]) {
            let id = text(&one["id"]);
            let c = configs::config(id);
            let rust = json!({ "id": id, "algs": configs::signing_algs(&a, id),
                "format": c.map_or("", |c| c.format.as_str()),
                "issuerDid": c.is_some_and(|c| c.issuer_did),
                "binding": configs::holder_binding(&a, id).as_str() });
            t.same(&at(id), rust, one.clone());
        }
    }
    let order: Vec<&str> = configs::CONFIGS.iter().map(|c| c.id).collect();
    t.same("order", json!(order), v["order"].clone());
    for c in &configs::CONFIGS {
        let node = &v["table"][c.id];
        t.same("scope", Some(c.scope), node["scope"].as_str());
        t.same("basedOn", c.based_on, node["basedOn"].as_str());
    }
    for one in list(&v["algOf"]) {
        let token = text(&one["token"]);
        t.same(token, alg_of(token).as_str(), text(&one["alg"]));
    }
    for one in list(&v["identifiers"]) {
        let id = text(&one["id"]);
        let rust = configs::config_of_identifier(id).map_or("", |c| c.id);
        t.same(id, rust, text(&one["config"]));
    }
    t.done("algorithms");
}

fn described(value: &Cbor) -> Json {
    match value {
        Cbor::Undefined => json!({ "u": true }),
        Cbor::Null => Json::Null,
        Cbor::Bool(b) => json!(b),
        Cbor::Text(t) => json!(t),
        Cbor::Int(n) => json!({ "n": n.to_string() }),
        Cbor::Float(f) if f.is_nan() => json!({ "f": "nan" }),
        Cbor::Float(f) => json!({ "f": hex(&f.to_be_bytes()) }),
        Cbor::Bytes(b) => json!({ "b": hex(b) }),
        Cbor::Array(a) => {
            json!({ "a": a.iter().map(described).collect::<Vec<_>>() })
        }
        Cbor::Map(m) => json!({ "m": m.iter()
            .map(|(k, v)| json!([described(k), described(v)]))
            .collect::<Vec<_>>() }),
        Cbor::Tag(t) => json!({ "g": t.tag, "v": described(&t.value),
                                "raw": t.raw().map(hex) }),
    }
}

#[test]
fn cbor_reads_writes_and_refuses_as_node_does() {
    let Some(v) = section("cbor") else {
        return;
    };
    let mut t = Tally::default();
    for one in list(v) {
        let input = text(&one["input"]);
        let read = cbor::decode(&unhex(&one["input"]));
        match (&read, one.get("error")) {
            (Err(e), Some(node)) => t.same(input, e.0.as_str(), text(node)),
            (Ok(value), None) => {
                let rust = described(value).to_string();
                t.same(input, rust.as_str(), text(&one["value"]));
                t.answer(
                    &format!("{} written", input),
                    cbor::encode(value)
                        .map(|b| json!(hex(&b)))
                        .map_err(VcError::from),
                    &one["encoded"],
                    "",
                );
            }
            (rust, node) => t.same(
                input,
                format!("{:?}", rust.as_ref().map(described)),
                format!("{:?}", node),
            ),
        }
    }
    t.done("cbor");
}

fn pairs(v: &Json) -> Vec<(u64, u64)> {
    // A JavaScript Map keeps the last value of a repeated index.
    let mut out: Vec<(u64, u64)> = Vec::new();
    for one in list(v) {
        let (k, n) = (one[0].as_u64().unwrap(), one[1].as_u64().unwrap());
        match out.iter_mut().find(|(at, _)| *at == k) {
            Some(slot) => slot.1 = n,
            None => out.push((k, n)),
        }
    }
    out
}

fn sha256(bytes: &[u8]) -> String {
    hex(&Hash::Sha256.digest(bytes))
}

fn read_list(l: codec::ReadList) -> Json {
    json!({ "bits": l.bits, "bytes": hex(&l.bytes),
            "aggregationUri": l.aggregation_uri })
}

#[test]
fn status_lists_pack_and_expand_as_nodes_do() {
    let Some(v) = section("lists") else {
        return;
    };
    let mut t = Tally::default();
    for one in list(&v["packs"]) {
        let (bits, size) =
            (one["bits"].as_u64().unwrap(), one["size"].as_u64().unwrap());
        let rust = codec::pack_tsl(&pairs(&one["values"]), bits as u8, size);
        let rust = rust.map(|b| json!(hex(&b)));
        t.answer(&one.to_string(), rust, &one["answer"], "");
    }
    let sample = unhex(&v["sample"]);
    for one in list(&v["unpacks"]) {
        let (bits, idx) =
            (one["bits"].as_u64().unwrap(), one["idx"].as_u64().unwrap());
        let rust = codec::unpack_tsl_value(&sample, bits as u8, idx);
        t.answer(&one.to_string(), rust.map(Json::from), &one["answer"], "");
    }
    for one in list(&v["bitstrings"]) {
        let (size, width) = (
            one["size"].as_u64().unwrap(),
            one["width"].as_u64().unwrap(),
        );
        let packed =
            codec::pack_bitstring(&pairs(&one["values"]), size, width as u8);
        for read in list(&one["read"]) {
            let bytes = packed.as_ref().unwrap();
            let idx = read["idx"].as_u64().unwrap();
            let rust = codec::bitstring_value(bytes, idx, width);
            t.answer("bit", rust.map(Json::from), &read["answer"], "");
        }
        let rust = packed.map(|b| json!(sha256(&b)));
        t.answer("bitstring", rust, &one["answer"], "");
    }
    for one in list(&v["inflate"]) {
        let limit = one["limit"].as_u64().map(|n| n as usize);
        let rust = codec::decompress(&unhex(&one["bytes"]), limit);
        let rust = rust.map(|b| json!(sha256(&b)));
        t.answer(&one.to_string(), rust, &one["answer"], " (");
    }
    for one in list(&v["gunzip"]) {
        let limit = one["limit"].as_u64().map(|n| n as usize);
        let encoded = sts_crypto::b64::encode(&unhex(&one["bytes"]));
        let rust = codec::decode_encoded_list(&format!("u{}", encoded), limit);
        let rust = rust.map(|b| json!(sha256(&b)));
        t.answer(&one.to_string(), rust, &one["answer"], " (");
    }
    for one in list(&v["encoded"]) {
        let rust = codec::decode_encoded_list(text(&one["text"]), None)
            .map(|b| json!(hex(&b[..b.len().min(20)])));
        t.answer(&one.to_string(), rust, &one["answer"], " (this");
    }
    for one in list(&v["json"]) {
        let rust = codec::tsl_from_json(Some(&one["value"]), None);
        t.answer(
            &one.to_string(),
            rust.map(read_list),
            &one["answer"],
            " (inc",
        );
    }
    let body = b"status".repeat(900);
    let zipped = codec::encoded_list(&body).unwrap();
    assert_eq!(codec::decode_encoded_list(&zipped, None).unwrap(), body);
    let packed = codec::compress(&body).unwrap();
    assert_eq!(codec::decompress(&packed, None).unwrap(), body);
    t.done("lists");
}

/// Signs with a PEM key, as the composition root's signer will.
struct PemSigner(String);

#[async_trait]
impl CoseSigner for PemSigner {
    async fn sign(
        &self,
        cose_alg: i64,
        protected: &[u8],
        payload: &[u8],
    ) -> VcResult<Vec<u8>> {
        let key = private_key_from_pem(&self.0)?;
        let message = Sign1 {
            protected,
            payload,
            external: &[],
        };
        let key = CoseSigningKey::Private(&key);
        Ok(cose_sign1_sign(cose_alg, key, &message, &AcceptAll, None)?)
    }
}

fn claims_json(c: codec::TokenClaims) -> Json {
    json!({ "sub": c.sub, "iat": c.iat, "exp": c.exp, "ttl": c.ttl,
            "bits": c.list.bits, "bytes": hex(&c.list.bytes) })
}

#[tokio::test]
async fn cose_sign1_and_status_list_tokens() {
    let Some(v) = section("cose") else {
        return;
    };
    let mut t = Tally::default();
    let now = v["now"].as_i64().unwrap();
    t.same(
        "names",
        json!(cose_sign1::algorithm_names()),
        v["names"].clone(),
    );
    let options = CoseOptions::default();
    for one in list(&v["cases"]) {
        let allowed: Vec<&str> =
            list(&one["allowed"]).iter().map(text).collect();
        let check = Check {
            key: CoseKey::Jwk(&v["keys"][text(&one["key"])]),
            algorithms: &allowed,
            options: &options,
            policy: &AcceptAll,
        };
        let bytes = unhex(&one["bytes"]);
        let rust = codec::read_status_list_cwt(&bytes, check, now, None);
        let rust = rust.map(|(claims, alg)| {
            let uri = claims.list.aggregation_uri.clone();
            let mut out = claims_json(claims);
            out["alg"] = json!(alg);
            out["aggregationUri"] = json!(uri);
            out
        });
        t.answer(text(&one["what"]), rust, &one["answer"], "");
    }
    let signer = PemSigner(text(&v["rsaPrivatePem"]).to_string());
    for one in list(&v["unsigned"]) {
        let i = &one["input"];
        let (bytes, compressed) = (unhex(&i["bytes"]), unhex(&i["compressed"]));
        let token = codec::StatusListToken {
            sub: text(&i["sub"]),
            iat: i["iat"].as_i64().unwrap(),
            exp: i["exp"].as_i64(),
            ttl: i["ttl"].as_i64(),
            list: codec::StatusList {
                bits: i["bits"].as_u64().unwrap() as u8,
                bytes: &bytes,
                compressed: Some(&compressed),
                aggregation_uri: i["aggregationUri"].as_str(),
            },
        };
        let chain = i["x5chain"].is_string().then(|| unhex(&i["x5chain"]));
        // RSASSA-PKCS1-v1_5 is deterministic: the same bytes.
        let cwt = token
            .sign_cwt("RS256", chain.as_deref(), text(&i["kid"]), &signer)
            .await;
        let what = i.to_string();
        t.answer(&what, cwt.map(|b| json!(hex(&b))), &one["cwt"], "");
        t.answer(&what, token.jwt_payload(), &one["jwt"], "");
    }
    for one in list(&v["jwts"]) {
        let rust = codec::read_status_list_jwt_payload(
            &one["header"],
            &one["claims"],
            now,
            None,
        );
        t.answer(&one.to_string(), rust.map(claims_json), &one["answer"], "");
    }
    t.done("cose");
}

fn reference(r: Option<codec::Reference>) -> Json {
    r.map_or(Json::Null, |r| json!({ "idx": r.idx(), "uri": r.uri() }))
}

#[test]
fn references_and_entries() {
    let Some(v) = section("references") else {
        return;
    };
    let mut t = Tally::default();
    for one in list(&v["refs"]) {
        let rust = codec::reference_of(&one["payload"]).map(reference);
        t.answer(&one.to_string(), rust, &one["answer"], "");
    }
    for one in list(&v["cose"]) {
        let map = cbor::decode(&unhex(&one["bytes"])).unwrap();
        let rust = codec::reference_of_cose(Some(&map)).map(reference);
        t.answer(&one.to_string(), rust, &one["answer"], "");
    }
    let made = codec::Reference::new(7, "https://sts.example/status/1");
    let made = cbor::encode(&made.unwrap().to_cbor()).unwrap();
    t.same("coseStatus", hex(&made).as_str(), text(&v["coseStatus"]));
    for one in list(&v["entries"]) {
        let rust = codec::read_bitstring_entry(&one["entry"]).map(|e| {
            json!({ "statusPurpose": e.purpose, "index": e.index,
                    "credential": e.credential, "statusSize": e.size,
                    "statusMessage": e.messages })
        });
        t.answer(&one.to_string(), rust, &one["answer"], "");
    }
    for one in list(&v["written"]) {
        let i = &one["input"];
        let rust = codec::bitstring_entry(&codec::NewEntry {
            id: i["id"].as_str().unwrap_or(""),
            purpose: text(&i["statusPurpose"]),
            index: i["statusListIndex"].as_u64().unwrap(),
            credential: text(&i["statusListCredential"]),
            size: i["statusSize"].as_u64(),
            messages: i.get("statusMessage").cloned(),
        });
        t.answer(&one.to_string(), rust, &one["answer"], "");
    }
    for one in list(&v["subjects"]) {
        let id = "https://a.example/3#list";
        let ttl = one["ttl"].as_i64();
        let rust = codec::bitstring_subject(id, "revocation", "uAAAA", ttl);
        t.same("subject", rust.to_string(), one["answer"].to_string());
    }
    t.done("references");
}

struct Held(HashMap<String, Vec<u8>>);

impl HeldResources for Held {
    fn bytes(&self, url: &str) -> Option<Vec<u8>> {
        self.0.get(url).cloned()
    }
}

fn report(r: Report) -> Json {
    let problems: Vec<Json> = r
        .problems
        .iter()
        .map(|p| json!({ "where": p.member, "message": p.message }))
        .collect();
    json!({ "ok": r.ok(), "problems": problems, "warnings": r.warnings })
}

#[test]
fn the_credential_data_model() {
    let Some(v) = section("model") else {
        return;
    };
    let mut t = Tally::default();
    let model = DataModel::new(Arc::new(Held(HashMap::from([(
        text(&v["resourceUrl"]).to_string(),
        unhex(&v["resource"]),
    )]))));
    for one in list(&v["credentials"]) {
        let rust = model.check_credential(&one["document"], one["at"].as_i64());
        t.same(
            &one["document"].to_string(),
            report(rust),
            one["answer"].clone(),
        );
    }
    for one in list(&v["presentations"]) {
        let rust = model.check_presentation(&one["document"], v["at"].as_i64());
        t.same(
            &one["document"].to_string(),
            report(rust),
            one["answer"].clone(),
        );
    }
    for one in list(&v["versions"]) {
        let rust = match version_of(&one["document"]) {
            Some(Version::V2_0) => "2.0",
            Some(Version::V1_1) => "1.1",
            None => "",
        };
        t.same("version", rust, text(&one["version"]));
    }
    t.done("model");
}

/// A result against an `attempt()`: the value, or the refusal in Node's
/// words.
fn attempted(t: &mut Tally, what: &str, rust: VcResult<Json>, node: &Json) {
    t.answer(what, rust, node, "");
}

struct Applications<'a> {
    view: &'a Json,
    refused: &'a Json,
}

fn texts(v: &Json) -> Vec<String> {
    v.as_array()
        .map(|a| a.iter().map(|x| text(x).to_string()).collect())
        .unwrap_or_default()
}

impl DidApplications for Applications<'_> {
    fn get(&self, _: &str) -> Option<DidApplication> {
        let fields = self.view.as_object()?.get("fields")?;
        Some(DidApplication {
            declared: self.view.get("declared") != Some(&json!(false)),
            public_keys: texts(&fields["didPublicKeyJwk"]),
            also_known_as: texts(&fields["didAlsoKnownAs"]),
            services: texts(&fields["didService"]),
            private_keys: fields["didPrivateKeys"]
                .as_str()
                .unwrap_or("[]")
                .to_string(),
        })
    }
    fn value_ok(&self, attribute: &str, value: &str) -> bool {
        !texts(&self.refused[attribute])
            .iter()
            .any(|one| one == value)
    }
}

struct Keys(&'static Json);

#[async_trait]
impl DidKeys for Keys {
    fn rsa(&self) -> RsaPublished {
        let rsa = &self.0["rsa"];
        RsaPublished {
            kid: text(&rsa["kid"]).to_string(),
            n: text(&rsa["n"]).to_string(),
            e: text(&rsa["e"]).to_string(),
        }
    }
    fn other_rsa(&self) -> Vec<RsaPublished> {
        vec![RsaPublished {
            kid: "rsa-2".to_string(),
            ..self.rsa()
        }]
    }
    async fn credential_kid(&self, alg: &str) -> VcResult<String> {
        let kid = match alg {
            "ML-DSA-65" => "pq".to_string(),
            other => other.to_lowercase(),
        };
        Ok(kid)
    }
    fn held(&self) -> Vec<(String, Json)> {
        list(&self.0["held"])
            .iter()
            .map(|one| (text(&one["alg"]).into(), one["publicJwk"].clone()))
            .collect()
    }
    fn standby(&self) -> Vec<StandbyKey> {
        list(&self.0["standby"])
            .iter()
            .map(|one| StandbyKey {
                rsa: one["kind"] == "rsa",
                alg: text(&one["alg"]).to_string(),
                crv: text(&one["crv"]).to_string(),
                kid: text(&one["kid"]).to_string(),
                next: one["role"] == "next",
                retired_until_ms: one["retiredUntil"].as_i64().unwrap(),
                public_jwk: one["publicJwk"].clone(),
            })
            .collect()
    }
    fn verification_keys(&self) -> Vec<Json> {
        list(&self.0["verify"]).clone()
    }
    async fn request_object_key(&self, alg: &str) -> VcResult<(String, Json)> {
        if self.0["requestFails"] == true {
            return Err(VcError::new("no such key"));
        }
        let kid = format!("vp-{}", alg);
        let mut jwk = self.0["requestKey"].clone();
        jwk["kid"] = json!(kid);
        jwk["alg"] = json!(alg);
        Ok((kid, jwk))
    }
    async fn bbs(&self) -> VcResult<Vec<(String, Vec<u8>)>> {
        Ok(list(&self.0["bbs"])
            .iter()
            .map(|one| (text(&one["kid"]).into(), unhex(&one["hex"])))
            .collect())
    }
}

fn realm_did_of(case: &'static Json) -> did::RealmDid {
    did::RealmDid::new(
        Algorithms::new(
            Arc::new(NodeSettings(case["settings"].clone())),
            Arc::new(NodePolicy(case["policy"].clone())),
        ),
        Arc::new(Keys(case)),
    )
}

#[test]
fn identifiers_that_are_keys_are_read_as_node_reads_them() {
    let Some(v) = section("dids") else { return };
    let v = &v["identifiers"];
    let mut t = Tally::default();
    for one in list(&v["base58"]) {
        let bytes = unhex(&one["hex"]);
        let written = multikey::base58_encode(&bytes);
        t.same("base58", written.as_str(), text(&one["base58"]));
        t.same(
            "base58 back",
            multikey::base58_decode(&written).unwrap(),
            bytes,
        );
    }
    let string = |made: VcResult<String>| made.map(Json::from);
    for one in list(&v["made"]) {
        let jwk = &one["jwk"];
        let at = |what: &str| format!("{} of {}", what, jwk);
        let public = multikey::public_jwk_of(jwk);
        attempted(&mut t, &at("public"), public, &one["public"]);
        let made = string(multikey::multikey_of(jwk));
        attempted(&mut t, &at("multikey"), made, &one["multikey"]);
        let made = string(multikey::did_key_of(jwk));
        attempted(&mut t, &at("did:key"), made, &one["didKey"]);
        let made = string(multikey::did_jwk_of(jwk));
        attempted(&mut t, &at("did:jwk"), made, &one["didJwk"]);
    }
    for one in list(&v["methods"]) {
        let method = text(&one["method"]);
        let read = multikey::resolve_verification_method(method)
            .map(|m| json!({ "jwk": m.jwk, "controller": m.controller }));
        if one["answer"]["error"] == "Failed to read asymmetric key" {
            // OpenSSL's words for a point that is not on its curve.
            let said = read.unwrap_err().message;
            t.same(method, said.contains("is not a point on"), true);
            continue;
        }
        // A JSON parser writes the end of that one sentence.
        t.answer(method, read, &one["answer"], "to a JSON JWK:");
    }
    t.done("identifiers");
}

#[test]
fn did_web_names_are_nodes() {
    let Some(v) = section("dids") else { return };
    let mut t = Tally::default();
    for one in list(&v["names"]) {
        let base = text(&one["base"]);
        if let Some(node) = one["did"].as_str() {
            t.same(base, did::realm_did(base).as_str(), node);
        }
        let parts = did::did_web_parts(base);
        let parts = json!({ "host": parts.host, "segments": parts.segments });
        t.same(base, parts, one["parts"].clone());
        t.same(base, json!(did::has_path(base)), one["path"].clone());
        let application = did::application_did(base, "a'b/c");
        t.same(base, application.as_str(), text(&one["application"]));
    }
    let case = &v["documents"][0];
    for one in list(&v["issuers"]) {
        let id = text(&one["id"]);
        let made = realm_did_of(case).issuer_did(id, "https://sts.example.com");
        t.same(id, made.as_deref().unwrap_or(""), text(&one["did"]));
    }
    t.done("did:web names");
}

#[test]
fn an_applications_did_document_and_linkage_are_nodes() {
    let Some(v) = section("dids") else { return };
    let mut t = Tally::default();
    let documents = &v["documents"][0];
    for case in list(&v["applications"]) {
        let mut whole = documents.clone();
        whole["settings"] = case["settings"].clone();
        whole["policy"] = case["policy"].clone();
        let realm = realm_did_of(Box::leak(Box::new(whole)));
        for one in list(&case["views"]) {
            let held = Applications {
                view: &one["view"],
                refused: &one["refused"],
            };
            for asked in list(&one["documents"]) {
                let (base, id) = (text(&asked["base"]), text(&asked["id"]));
                let made = did::application_document(&held, base, id);
                let rust = match made {
                    Ok(made) => json!({ "ok": true, "did": made.did,
                        "document": made.document }),
                    Err(e) => json!({ "ok": false, "why": e.message,
                        "code": e.code.map_or("", |c| c.as_str()) }),
                };
                t.same(&one["view"].to_string(), rust, asked["answer"].clone());
            }
            for asked in list(&one["linkages"]) {
                let origin = text(&asked["origin"]);
                let made = realm.application_linkage(
                    &held,
                    "https://sts.example.com",
                    "app",
                    origin,
                    NOW,
                );
                linkage_is_nodes(&mut t, one, made, asked);
            }
        }
    }
    t.done("applications");
}

const NOW: i64 = 1_750_000_000;

fn linkage_is_nodes(
    t: &mut Tally,
    view: &Json,
    made: VcResult<did::DomainLinkage>,
    asked: &Json,
) {
    let what = format!("{} for {}", asked["origin"], view["view"]);
    let node = &asked["answer"]["ok"];
    let made = match made {
        Ok(made) => made,
        Err(e) if asked["answer"].get("error").is_some() => {
            // Node threw as it signed; the sentence is the signer's.
            t.same(&what, e.code.is_none(), true);
            return;
        }
        Err(e) => {
            let code = e.code.map_or("", |c| c.as_str());
            t.same(&what, &json!([e.message]), &node["errors"]);
            t.same(&what, code, text(&asked["code"]));
            return;
        }
    };
    let (rust, kept) = linkage_parts(
        &made.did_configuration,
        json!([made.did, made.origin, made.kid, made.filename, made.host_at]),
    );
    let (told, _) = linkage_parts(
        &node["didConfiguration"],
        json!([
            node["did"],
            node["origin"],
            node["kid"],
            node["filename"],
            node["hostAt"]
        ]),
    );
    t.same(&what, rust, told);
    let methods = view["documents"].clone();
    let public = list(&methods[4]["answer"]["document"]["verificationMethod"])
        .iter()
        .map(|m| m["publicKeyJwk"].clone())
        .any(|jwk| {
            let key = JwsKey::from_jwk(&jwk).unwrap();
            let algorithms = &["ES256", "ES384", "EdDSA"];
            verify_compact(
                &kept,
                &key,
                &VerifyOptions {
                    algorithms,
                    empty_payload: false,
                    policy: KeyPolicy::STRICT,
                },
            )
            .is_ok()
        });
    t.same(&what, public, true);
}

/// A DID Configuration with its token's signed half, and the token.
fn linkage_parts(configuration: &Json, rest: Json) -> (Json, String) {
    let token = text(&configuration["linked_dids"][0]).to_string();
    let signed = token.rsplit_once('.').unwrap().0;
    let parts = json!([configuration["@context"], signed, rest]);
    (parts, token)
}

#[tokio::test]
async fn the_realms_did_document_is_nodes() {
    let Some(v) = section("dids") else { return };
    let mut t = Tally::default();
    for case in list(&v["documents"]) {
        for one in list(&case["documents"]) {
            let base = text(&one["base"]);
            let made = realm_did_of(case).document(base, NOW * 1000).await;
            let rust = made.unwrap().to_string();
            t.same(base, rust, one["answer"].to_string());
        }
    }
    t.done("documents");
}

struct Hosted(&'static Json, std::sync::Mutex<Option<VersionAsked>>);

#[async_trait]
impl RealmDids for Hosted {
    fn own(&self) -> String {
        text(&self.0["own"]).to_string()
    }
    async fn own_document(&self) -> VcResult<Json> {
        Ok(self.0["ownDocument"].clone())
    }
    async fn hosted(
        &self,
        did: &str,
        asked: &VersionAsked,
    ) -> Option<HostedDid> {
        *self.1.lock().unwrap() = Some(asked.clone());
        let held = self.0["hosted"].get(did)?;
        if let Some(error) = held["error"].as_str() {
            return Some(HostedDid::Error {
                error: error.to_string(),
                message: text(&held["message"]).to_string(),
            });
        }
        let document = &held["didDocument"];
        Some(HostedDid::Document {
            document: (!document.is_null()).then(|| document.clone()),
            metadata: held["didDocumentMetadata"].clone(),
        })
    }
}

fn did_error(e: &did_resolver::DidError) -> Json {
    json!({ "error": e.error, "errorMessage": e.message })
}

#[tokio::test]
async fn dids_resolve_and_dereference_as_node_does() {
    let Some(v) = section("dids") else { return };
    let v = &v["resolver"];
    let realm = Hosted(v, Default::default());
    let resolver = did_resolver::Resolver::new(&realm);
    let mut t = Tally::default();
    let none = VersionAsked::default();
    let about = |s: &did_resolver::Stream| match &s.error {
        Some(e) => did_error(e),
        None => json!({ "contentType": s.content_type }),
    };
    for one in list(&v["resolved"]) {
        let (did, accept) = (text(&one["did"]), one["accept"].as_str());
        let got = resolver.resolve(did, accept, &none).await.unwrap();
        let rust = json!({
            "didDocument": got.document,
            "didResolutionMetadata":
                got.error.as_ref().map_or_else(|| json!({}), did_error),
            "didDocumentMetadata": got.metadata,
        });
        t.same(did, rust, one["resolve"].clone());
        let got = resolver.resolve_representation(did, accept, &none).await;
        let got = got.unwrap();
        let rust = json!({
            "didDocumentStream": got.content,
            "didResolutionMetadata": about(&got),
            "didDocumentMetadata": got.metadata,
        });
        t.same(did, rust, one["representation"].clone());
    }
    for one in list(&v["dereferenced"]) {
        let (url, accept) = (text(&one["url"]), one["accept"].as_str());
        *realm.1.lock().unwrap() = None;
        let got = resolver.dereference(url, accept).await.unwrap();
        let rust = json!({
            "dereferencingMetadata": about(&got),
            "contentStream": got.content,
            "contentMetadata": got.metadata,
        });
        t.same(url, rust, one["answer"].clone());
        let asked = realm.1.lock().unwrap().clone().map(|asked| {
            let mut out = json!({});
            if let Some(id) = asked.version_id {
                out["versionId"] = json!(id);
            }
            if let Some(time) = asked.version_time {
                out["versionTime"] = json!(time);
            }
            out
        });
        t.same(url, asked.unwrap_or_default(), one["asked"].clone());
    }
    t.done("resolver");
}
