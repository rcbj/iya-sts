// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! GNAP's access tokens held to Node: the `tokens` part of
//! `gnap-node.json`, written by `tests/tools/gnap-token-vectors.js`. The
//! biscuit and capability engines answer what Node's were recorded
//! answering. With `STS_CRYPTO_VECTORS` unset each test says so and passes.

#![allow(clippy::unwrap_used)] // a test file

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::{json, Map, Value as Json};
use sts_core::errors::codes;
use sts_crypto::algorithms::AcceptAll;
use sts_crypto::jwe::JwePolicy;
use sts_crypto::jws::{verify_compact_under, VerifyOptions};
use sts_crypto::keys::{JwsKey, KeyPolicy};
use sts_gnap::access::{Confirmation, Presentation};
use sts_gnap::refusal::Refusal;
use sts_gnap::token_biscuit::{
    self, Answers, BiscuitEngine, BiscuitMinted, Denied, EngineError, Program,
    RunLimits, Term,
};
use sts_gnap::token_zcap::{self, ZcapEngine, ZcapKey};
use sts_gnap::tokens::{
    self, MintContext, MintError, Minted, OwnJws, ResourceServer, StatusRef,
    TokenDoor, TokenSettings, Tokens, Verified, VerifyContext,
};
use sts_gnap::{js, token_macaroon};

static VECTORS: LazyLock<Option<Json>> = LazyLock::new(|| {
    let dir = std::env::var_os("STS_CRYPTO_VECTORS")?;
    let file = std::path::Path::new(&dir).join("gnap-node.json");
    let text = std::fs::read_to_string(file).ok()?;
    let mut read: Json = serde_json::from_str(&text).unwrap();
    Some(read["tokens"].take())
});

fn vectors(part: &str) -> Option<&'static Json> {
    let found = VECTORS.as_ref().map(|v| &v[part]);
    if found.is_none() {
        eprintln!("no GNAP vectors (STS_CRYPTO_VECTORS); {part} not checked");
    }
    found
}

fn rows(v: &Json) -> &[Json] {
    v.as_array().unwrap()
}

fn s(v: &Json) -> &str {
    v.as_str().unwrap()
}

fn short(v: &Json) -> String {
    v.to_string().chars().take(700).collect()
}

struct Tally {
    name: &'static str,
    checked: usize,
    passed: usize,
    wrong: usize,
}

impl Tally {
    fn new(name: &'static str) -> Tally {
        Tally {
            name,
            checked: 0,
            passed: 0,
            wrong: 0,
        }
    }

    fn same(&mut self, ours: &Json, node: &Json, about: &Json) {
        self.checked += 1;
        self.passed += usize::from(!node["value"].is_null());
        if !js::same(ours, node) {
            self.wrong += 1;
            if self.wrong <= 5 {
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
        println!(
            "{}: {} checked, {} of them granted",
            self.name, self.checked, self.passed
        );
        assert!(self.checked > 0, "{}: nothing checked", self.name);
        assert_eq!(self.wrong, 0, "{} of {}", self.wrong, self.checked);
    }
}

fn refused(r: &Refusal) -> Json {
    json!({ "code": r.code.as_str(), "why": r.why })
}

fn judged(got: Result<Verified, Refusal>) -> Json {
    match got {
        Ok(v) => json!({ "value": { "model": v.model,
                                    "attenuated": v.attenuated } }),
        Err(r) => refused(&r),
    }
}

fn valued(got: Result<String, Refusal>) -> Json {
    match got {
        Ok(value) => json!({ "value": value }),
        Err(r) => refused(&r),
    }
}

/// Only the code, where the sentence quotes a library's own words.
fn code_only(answer: &Json, codes: &[&str]) -> Json {
    match answer["code"].as_str() {
        Some(code) if codes.contains(&code) => json!({ "code": code }),
        _ => answer.clone(),
    }
}

fn presentation(c: &Json) -> Presentation {
    Presentation {
        now: c["now"].as_i64().unwrap(),
        audience: c["audience"].as_str().map(str::to_string),
        key: Some(&c["presentedKey"])
            .filter(|k| k.is_object())
            .map(|k| Confirmation::from_json(k).unwrap()),
        required_access: c.get("requiredAccess").cloned(),
    }
}

#[test]
fn macaroons_are_nodes() {
    let Some(v) = vectors("macaroon") else { return };
    let key = STANDARD.decode(s(&v["key"])).unwrap();
    let mut t = Tally::new("macaroon mints");
    for row in rows(&v["mints"]) {
        let got =
            token_macaroon::mint(&row["model"], &key, row["location"].as_str());
        t.same(&valued(got.map(|m| m.value)), &row["out"], row);
    }
    t.done();
    let mut t = Tally::new("macaroon verifications");
    for row in rows(&v["verifies"]) {
        let key = STANDARD.decode(s(&row["key"])).unwrap();
        let got = token_macaroon::verify(
            s(&row["value"]),
            &key,
            &presentation(&row["context"]),
        );
        // The decoder's own words end the sentence of a malformed one.
        let loose = |a: &Json| code_only(a, &["STS-GNAP-0311"]);
        t.same(&loose(&judged(got)), &loose(&row["out"]), row);
    }
    t.done();
    let mut t = Tally::new("macaroon attenuations");
    for row in rows(&v["attenuations"]) {
        let got =
            token_macaroon::attenuate(s(&row["value"]), rows(&row["caveats"]));
        t.same(&valued(got), &row["out"], row);
    }
    t.done();
    let mut t = Tally::new("caveats");
    for row in rows(&v["caveats"]) {
        let got = token_macaroon::parse_caveat(s(&row["text"]));
        let ours = json!({
            "text": row["text"],
            "kind": got.as_ref().map(|c| c.kind),
            "value": got.as_ref().map(|c| c.value.clone()),
        });
        t.same(&ours, row, row);
    }
    t.done();
}

fn term(v: &Json) -> Term {
    match v {
        Json::String(text) => Term::String(text.clone()),
        Json::Bool(b) => Term::Boolean(*b),
        Json::Number(n) => Term::Integer(n.as_i64().unwrap()),
        _ => match v["date"].as_i64() {
            Some(at) => Term::Date(at),
            None => Term::Other,
        },
    }
}

fn denied(v: &Json) -> Option<Denied> {
    if v.is_null() {
        return None;
    }
    Some(if let Some(limit) = v["limit"].as_str() {
        Denied::RunLimit(limit.to_string())
    } else if let Some(checks) = v["checks"].as_array() {
        Denied::Checks(checks.iter().map(|c| s(c).to_string()).collect())
    } else {
        Denied::Other(s(&v["other"]).to_string())
    })
}

/// The recorded answers of one row; the programs it is asked are compared.
#[derive(Default)]
struct Recorded {
    made: Option<BiscuitMinted>,
    program: Json,
    answer: Json,
    queries: Json,
    zcap: Json,
    root: Json,
}

fn program_of(p: &Program) -> Json {
    json!({ "source": p.source(), "params": p.params_json() })
}

impl BiscuitEngine for Recorded {
    async fn mint(
        &self,
        program: &Program,
    ) -> Result<BiscuitMinted, EngineError> {
        assert!(
            js::same(&program_of(program), &self.program),
            "rust {}\nnode {}",
            program_of(program),
            self.program
        );
        self.made.clone().ok_or(EngineError::Key)
    }

    async fn authorize(
        &self,
        _value: &str,
        _public_key: &[u8],
        authorizer: &Program,
        queries: &[&str],
        limits: RunLimits,
    ) -> Result<Answers, EngineError> {
        assert!(
            js::same(&program_of(authorizer), &self.program),
            "rust {}\nnode {}",
            program_of(authorizer),
            self.program
        );
        assert_eq!(json!(queries), self.queries);
        assert_eq!(limits, token_biscuit::LIMITS);
        let a = &self.answer;
        let error = || a["error"].as_str().unwrap_or("").to_string();
        match a["stage"].as_str() {
            Some("key") => return Err(EngineError::Key),
            Some("load") => return Err(EngineError::Load(error())),
            Some("parse") => return Err(EngineError::Parse(error())),
            Some(_) => return Err(EngineError::Refused(error())),
            None => {}
        }
        Ok(Answers {
            rows: rows(&a["rows"])
                .iter()
                .map(|facts| {
                    rows(facts)
                        .iter()
                        .map(|row| rows(row).iter().map(term).collect())
                        .collect()
                })
                .collect(),
            query_error: denied(&a["queryError"]),
            denied: denied(&a["denied"]),
            blocks: a["blocks"].as_u64().unwrap() as u32,
        })
    }

    async fn attenuate(
        &self,
        _value: &str,
        _public_key: &[u8],
        source: &str,
        _params: &[(String, Term)],
    ) -> Result<String, EngineError> {
        Ok(source.to_string())
    }
}

#[tokio::test]
async fn biscuits_are_nodes() {
    let Some(v) = vectors("biscuit") else { return };
    let limits = &v["limits"];
    assert_eq!(limits["max_facts"], json!(token_biscuit::LIMITS.max_facts));
    assert_eq!(
        limits["max_iterations"],
        json!(token_biscuit::LIMITS.max_iterations)
    );
    assert_eq!(
        limits["max_time_micro"],
        json!(token_biscuit::LIMITS.max_time_micro)
    );
    let mut t = Tally::new("biscuit mints");
    for row in rows(&v["mints"]) {
        let engine = Recorded {
            made: row["made"].as_str().map(|value| BiscuitMinted {
                value: value.to_string(),
                revocation_ids: rows(&row["revocations"])
                    .iter()
                    .map(|id| s(id).to_string())
                    .collect(),
            }),
            program: row["program"].clone(),
            ..Default::default()
        };
        let got = token_biscuit::mint(&row["model"], &engine).await;
        t.same(&valued(got.map(|m| m.value)), &row["out"], row);
    }
    t.done();
    let mut t = Tally::new("biscuit verifications");
    let not_before = token_biscuit::MODEL_QUERIES
        .iter()
        .position(|q| q.contains("not_before"))
        .unwrap();
    let mut undated = 0;
    for row in rows(&v["verifies"]) {
        let engine = Recorded {
            program: row["authorizer"].clone(),
            answer: row["answer"].clone(),
            queries: v["queries"].clone(),
            ..Default::default()
        };
        let got = token_biscuit::verify(
            s(&row["value"]),
            &[0; 32],
            &presentation(&row["context"]),
            &engine,
        )
        .await;
        // A not-before that is not a date is refused, never left out.
        if row["answer"]["rows"][not_before]
            .as_array()
            .is_some_and(|r| r.iter().any(|f| !f[0]["date"].is_i64()))
        {
            assert_eq!(got.unwrap_err().code, codes::STS_GNAP_0323);
            undated += 1;
            continue;
        }
        // A read that failed names its part in words of its own.
        let loose = |a: &Json| code_only(a, &["STS-GNAP-0323"]);
        t.same(&loose(&judged(got)), &loose(&row["out"]), row);
    }
    println!("{undated} with a not-before that is no date, refused");
    t.done();
}

impl ZcapEngine for Recorded {
    async fn delegate(
        &self,
        capability: &Json,
        _key: &ZcapKey,
        _created: &str,
    ) -> Result<Json, String> {
        assert!(
            js::same(capability, &self.program),
            "rust {capability}\nnode {}",
            self.program
        );
        Ok(self.zcap.clone())
    }

    async fn verify(
        &self,
        _capability: &Json,
        _key: &ZcapKey,
        expected_root: &str,
        _now: i64,
    ) -> Result<(), String> {
        assert_eq!(json!(expected_root), self.root);
        if self.answer["verified"] == true {
            Ok(())
        } else {
            Err(s(&self.answer["why"]).to_string())
        }
    }

    fn method(&self, key: &ZcapKey) -> Result<Json, String> {
        let found = rows(&self.zcap["verificationMethod"])
            .iter()
            .find(|m| m["id"] == json!(key.key_id));
        found.cloned().ok_or_else(|| "no such key".to_string())
    }
}

fn zcap_key(v: &Json) -> ZcapKey {
    ZcapKey {
        cryptosuite: s(&v["cryptosuite"]).to_string(),
        controller: s(&v["controller"]).to_string(),
        key_id: s(&v["keyId"]).to_string(),
        public_jwk: v["publicJwk"].clone(),
    }
}

#[tokio::test]
async fn capabilities_are_nodes() {
    let Some(v) = vectors("zcap") else { return };
    let mut t = Tally::new("zcap mints");
    for row in rows(&v["mints"]) {
        let signed = row["made"].as_str().map(|value| {
            serde_json::from_slice(&sts_pki::foreign::node_base64(value))
                .unwrap()
        });
        let engine = Recorded {
            program: row["capability"].clone(),
            zcap: signed.unwrap_or(Json::Null),
            ..Default::default()
        };
        let got =
            token_zcap::mint(&row["model"], &zcap_key(&row["keys"]), &engine)
                .await;
        // The members' order is not a capability's meaning.
        let open = |a: Json| match a["value"].as_str() {
            Some(value) => json!({ "value":
                serde_json::from_slice::<Json>(
                    &sts_pki::foreign::node_base64(value)).unwrap() }),
            None => a,
        };
        t.same(
            &open(valued(got.map(|m| m.value))),
            &open(row["out"].clone()),
            row,
        );
    }
    t.done();
    let mut t = Tally::new("zcap verifications");
    for row in rows(&v["verifies"]) {
        let engine = Recorded {
            answer: row["answer"].clone(),
            root: row["root"].clone(),
            ..Default::default()
        };
        let got = token_zcap::verify(
            s(&row["value"]),
            &zcap_key(&row["keys"]),
            &presentation(&row["context"]),
            &engine,
        )
        .await;
        // An expiry that is no date-time is refused as the model's own.
        let undated = js::or_empty(row["out"].get("why"))
            .contains("\"expires\" is not the value");
        let codes: &[&str] = if undated { &["STS-GNAP-0334"] } else { &[] };
        let loose = |a: &Json| code_only(a, codes);
        t.same(&loose(&judged(got)), &loose(&row["out"]), row);
    }
    t.done();
    let mut t = Tally::new("controller documents");
    for row in rows(&v["documents"]) {
        let engine = Recorded {
            zcap: row["value"].clone(),
            ..Default::default()
        };
        let got =
            token_zcap::controller_document(&[zcap_key(&row["keys"])], &engine);
        t.same(&got.unwrap(), &row["value"], row);
    }
    t.done();
}

// ---------------------------------------------------------------------------
// The five over the realm's keys.
// ---------------------------------------------------------------------------

const ALGS: [&str; 6] =
    ["RS256", "PS256", "ES256", "EdDSA", "ML-DSA-65", "ES384"];

#[derive(Default)]
struct Door {
    secrets: Vec<Vec<u8>>,
    signers: Json,
    claims: Map<String, Json>,
    no_claims: bool,
    signed: String,
    places: AtomicU64,
}

impl TokenDoor for Door {
    fn settings(&self) -> TokenSettings {
        TokenSettings {
            signing_alg: None,
            jwe_enc: "A256GCM".to_string(),
            jwe_policy: JwePolicy::PRODUCT,
        }
    }

    fn realm_secrets(&self) -> Vec<Vec<u8>> {
        self.secrets.clone()
    }

    async fn sign_jwt(
        &self,
        header: &Map<String, Json>,
        claims: &Map<String, Json>,
        _alg: Option<&str>,
        _context: &MintContext,
    ) -> Result<String, String> {
        if !self.signed.is_empty() {
            return Ok(self.signed.clone());
        }
        let part = |v: &Map<String, Json>| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(json!(v).to_string())
        };
        Ok(format!("{}.{}.c2ln", part(header), part(claims)))
    }

    async fn verify_own_jws(&self, jws: &str) -> Result<OwnJws, String> {
        let decoded = sts_crypto::jws::decode_jws(jws).ok_or("not a JWS")?;
        let alg = decoded.header["alg"].as_str().unwrap_or("");
        let key =
            JwsKey::from_jwk(&self.signers[alg]).map_err(|e| e.to_string())?;
        let read = verify_compact_under(
            jws,
            &key,
            &VerifyOptions {
                algorithms: &ALGS,
                empty_payload: false,
                policy: KeyPolicy::STRICT,
            },
            &AcceptAll,
        )
        .map_err(|e| e.to_string())?;
        let claims = read.claims.unwrap_or(Json::Null);
        Ok(OwnJws {
            header: read.header,
            claims: claims.as_object().cloned().ok_or("no claims")?,
        })
    }

    async fn allocate_status(
        &self,
        _jti: &str,
        _base: &str,
        _expires_at_ms: i64,
    ) -> Result<StatusRef, String> {
        Ok(StatusRef {
            idx: self.places.fetch_add(1, Ordering::SeqCst),
            uri: "u".to_string(),
        })
    }

    fn configured_claims(
        &self,
        _application: &str,
        _username: &str,
    ) -> Result<Map<String, Json>, String> {
        if self.no_claims {
            return Err("the store is away".to_string());
        }
        Ok(self.claims.clone())
    }

    fn ed25519_public_keys(&self) -> Result<Vec<Vec<u8>>, String> {
        Ok(vec![vec![0; 32]])
    }

    async fn zcap_keys(
        &self,
        _controller: &str,
    ) -> Result<Vec<ZcapKey>, String> {
        Ok(Vec::new())
    }

    async fn ensure_macaroon_key(&self, _: &str) -> Result<(), String> {
        Err("away".to_string())
    }
}

fn door_of(v: &Json) -> Door {
    Door {
        secrets: rows(&v["secrets"])
            .iter()
            .map(|one| s(one).as_bytes().to_vec())
            .collect(),
        signers: v["signers"].clone(),
        claims: v["configured"].as_object().unwrap().clone(),
        ..Default::default()
    }
}

#[tokio::test]
async fn jwts_and_the_choice_of_format_are_nodes() {
    let Some(v) = vectors("jwt") else { return };
    let door = door_of(v);
    let engine = Recorded::default();
    let all = Tokens {
        door: &door,
        biscuit: &engine,
        zcap: &engine,
    };
    let mut t = Tally::new("claims");
    for row in rows(&v["claims"]) {
        let at = StatusRef {
            idx: 1,
            uri: "u".to_string(),
        };
        let ours =
            tokens::claims_of(&row["model"], Some(&at), door.claims.clone());
        let back = tokens::model_of_claims(&ours);
        t.same(&json!(ours), &row["claims"], row);
        t.same(&back, &row["back"], row);
    }
    t.done();
    let mut t = Tally::new("formats");
    for row in rows(&v["formats"]) {
        let ours = tokens::format_of(s(&row["value"]));
        t.same(&json!(ours), &row["format"], row);
    }
    t.done();
    let mut t = Tally::new("derived root keys");
    for row in rows(&v["keys"]) {
        let ours: Vec<String> =
            tokens::macaroon_keys_for(&door, s(&row["identity"]))
                .unwrap()
                .iter()
                .map(|key| STANDARD.encode(key))
                .collect();
        t.same(&json!(ours), &row["keys"], row);
    }
    t.done();
    let mut t = Tally::new("token verifications");
    for row in rows(&v["verifies"]) {
        let with = VerifyContext {
            base: String::new(),
            rs_identity: js::or_empty(row["context"].get("rsIdentity")),
            presentation: presentation(&row["context"]),
        };
        let got = all.verify(s(&row["format"]), s(&row["value"]), &with).await;
        // A cryptographic library's own words end these two.
        let loose =
            |a: &Json| code_only(a, &["STS-GNAP-0341", "STS-GNAP-0342"]);
        t.same(&loose(&judged(got)), &loose(&row["out"]), row);
    }
    t.done();
}

fn model() -> Json {
    json!({ "jti": "j-1", "iss": "https://as.example", "aud": ["rs-1"],
            "instanceId": "i-1", "access": ["dolphin"], "flags": ["bearer"],
            "iat": 1000, "exp": 2000 })
}

fn at(now: i64) -> VerifyContext {
    VerifyContext {
        presentation: Presentation {
            now,
            ..Default::default()
        },
        ..Default::default()
    }
}

fn made_door() -> Door {
    let mut claims = Map::new();
    for name in ["sub", "aud", "cnf", "act", "nbf", "label", "team"] {
        claims.insert(name.to_string(), json!("mallory"));
    }
    Door {
        secrets: vec![b"now".to_vec(), b"before".to_vec()],
        claims,
        ..Default::default()
    }
}

async fn mint(
    door: &Door,
    format: &str,
    with: &MintContext,
) -> Result<Minted, MintError> {
    let engine = Recorded::default();
    let all = Tokens {
        door,
        biscuit: &engine,
        zcap: &engine,
    };
    all.mint(format, &model(), with).await
}

#[tokio::test]
async fn a_configured_claim_never_speaks_for_the_protocol() {
    let door = made_door();
    let got = mint(&door, "jwt-signed", &MintContext::default()).await;
    let minted = got.unwrap();
    let read = sts_crypto::jws::decode_jws(&minted.value).unwrap();
    assert_eq!(read.header["typ"], "gnap-at+jwt");
    assert_eq!(read.payload["team"], "mallory");
    assert_eq!(read.payload["aud"], "rs-1");
    for name in ["sub", "cnf", "act", "nbf", "label"] {
        assert!(read.payload.get(name).is_none(), "{name}");
    }
    assert!(!format!("{minted:?}").contains(&minted.value));
    // Claims that cannot be read cost the token nothing but themselves.
    let door = Door {
        no_claims: true,
        ..made_door()
    };
    let got = mint(&door, "jwt-signed", &MintContext::default()).await;
    let read = sts_crypto::jws::decode_jws(&got.unwrap().value).unwrap();
    assert!(read.payload.get("team").is_none());
}

#[tokio::test]
async fn an_encrypted_token_is_read_by_who_it_is_for() {
    let door = made_door();
    let engine = Recorded::default();
    let all = Tokens {
        door: &door,
        biscuit: &engine,
        zcap: &engine,
    };
    let own = mint(&door, "jwt-encrypted", &MintContext::default()).await;
    let own = own.unwrap();
    assert_eq!(own.encrypted_to, Some("authorization-server"));
    assert_eq!(tokens::format_of(&own.value), "jwt-encrypted");
    // Opened, and then its made signature is not this realm's.
    let got = all.verify("jwt-encrypted", &own.value, &at(1500)).await;
    assert_eq!(got.unwrap_err().code, codes::STS_GNAP_0342);
    let pair = sts_crypto::jws::generate_key("ES256").unwrap();
    let key = pair.public_jwk().unwrap().unwrap();
    let with = MintContext {
        resource_server: Some(ResourceServer {
            identity: "rs-1".to_string(),
            jwe_key: Some(json!({ "kty": key["kty"], "crv": key["crv"],
                                  "x": key["x"], "y": key["y"] })),
        }),
        ..Default::default()
    };
    let theirs = mint(&door, "jwt-encrypted", &with).await.unwrap();
    assert_eq!(theirs.encrypted_to, Some("resource-server"));
    let got = all.verify("jwt-encrypted", &theirs.value, &at(1500)).await;
    assert_eq!(got.unwrap_err().code, codes::STS_GNAP_0340);
}

#[tokio::test]
async fn a_macaroon_is_one_resource_servers() {
    let door = made_door();
    let engine = Recorded::default();
    let all = Tokens {
        door: &door,
        biscuit: &engine,
        zcap: &engine,
    };
    let with = MintContext {
        resource_server: Some(ResourceServer {
            identity: "rs-1".to_string(),
            jwe_key: None,
        }),
        ..Default::default()
    };
    // The sealed copy of its key could not be written, and it is minted.
    let minted = mint(&door, "macaroon", &with).await.unwrap();
    let mut context = at(1500);
    context.rs_identity = "rs-1".to_string();
    let got = all.verify("macaroon", &minted.value, &context).await;
    assert_eq!(got.unwrap().model["jti"], "j-1");
    context.rs_identity = "rs-2".to_string();
    let got = all.verify("macaroon", &minted.value, &context).await;
    assert_eq!(got.unwrap_err().code, codes::STS_GNAP_0314);
    // A realm that holds no secret mints nothing and reads nothing.
    let bare = Door::default();
    let got = mint(&bare, "macaroon", &with).await;
    assert!(matches!(got, Err(MintError::Failed(_))));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn tokens_minted_together_take_a_status_place_each() {
    let door = Arc::new(made_door());
    let barrier = Arc::new(tokio::sync::Barrier::new(32));
    let mut tasks = Vec::new();
    for _ in 0..32 {
        let (door, barrier) = (door.clone(), barrier.clone());
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            let got = mint(&door, "jwt-signed", &MintContext::default()).await;
            got.unwrap().status_idx.unwrap()
        }));
    }
    let mut places = std::collections::HashSet::new();
    for task in tasks {
        assert!(places.insert(task.await.unwrap()));
    }
    assert_eq!(places.len(), 32);
}

#[test]
fn an_audience_that_cannot_be_read_names_nobody() {
    use sts_gnap::access::{check_presentation, Narrowed};
    let mut with = at(1500).presentation;
    let judge = |aud: Json, with: &Presentation| {
        let mut model = model();
        model["aud"] = aud;
        check_presentation(&model, with, &Narrowed::default()).is_ok()
    };
    with.audience = Some("rs-1".to_string());
    for aud in [json!([null]), json!([7]), json!("rs-1"), json!({})] {
        assert!(!judge(aud, &with));
    }
    for aud in [json!([]), json!(null), json!(["rs-1"])] {
        assert!(judge(aud, &with));
    }
}
