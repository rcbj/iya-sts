// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! OpenID4VCI's rules against Node: the `issuing` section, which
//! `tests/tools/oid4vc-issuing-vectors.js` writes. And what no vector can
//! show: of many requests at once with one value, one is served.

use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use serde_json::Map;
use sts_core::errors::codes;
use sts_crypto::jws::sign_input;
use sts_oid4vc::configs::{holder_binding, Format, HolderBinding, CONFIGS};
use sts_oid4vc::credential_request::{self as request, *};
use sts_oid4vc::issuer_metadata::{metadata, IssuerFacts, IssuerRules};
use sts_oid4vc::jwt_vc::{self, NewJwtVc};
use sts_oid4vc::mdoc_issue::MdocIssuer;
use sts_oid4vc::offers::{self, key_of, Ask, Grant, Mode, Offers};
use sts_oid4vc::offers::{IssuerState, OfferRecord, OfferStore, PreAuthorized};
use sts_oid4vc::ports::{Claimed, HeldKey, OneTimeValues, Randomness};
use sts_oid4vc::proofs::{
    AttesterKey, AttesterKeys, Attesters, HolderKey, HostedKeys, NamedKey,
    NonceStore, Nonces, ProofVerifier, VciRefusal,
};
use sts_oid4vc::sd_jwt::Holder;

use super::*;

const T: i64 = 1_750_000_000_000;
const BASE: &str = "https://sts.example.com";

fn issuing(name: &str) -> Option<&'static Json> {
    section("issuing").map(|all| &all[name])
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

struct Counting(AtomicU64);

impl Counting {
    fn next(&self) -> u64 {
        self.0.fetch_add(1, Ordering::SeqCst) + 1
    }
}

impl Randomness for Counting {
    fn bytes(&self, count: usize) -> VcResult<Vec<u8>> {
        Ok((0..count).map(|_| self.next() as u8).collect())
    }
    fn integer(&self, min: u64, _: u64) -> VcResult<u64> {
        Ok(min + self.next())
    }
}

#[derive(Default)]
struct Shelf {
    offers: Mutex<HashMap<String, OfferRecord>>,
    states: Mutex<HashMap<String, IssuerState>>,
    codes: Mutex<HashMap<String, PreAuthorized>>,
}

impl OfferStore for Shelf {
    fn put_offer(&self, key: &str, record: OfferRecord) {
        self.offers.lock().unwrap().insert(key.to_string(), record);
    }
    fn offer(&self, key: &str) -> Option<OfferRecord> {
        self.offers.lock().unwrap().get(key).cloned()
    }
    fn put_issuer_state(&self, key: &str, record: IssuerState) {
        self.states.lock().unwrap().insert(key.to_string(), record);
    }
    fn put_code(&self, key: &str, record: PreAuthorized) {
        self.codes.lock().unwrap().insert(key.to_string(), record);
    }
    fn code(&self, key: &str) -> Option<PreAuthorized> {
        self.codes.lock().unwrap().get(key).cloned()
    }
    fn remove_code(&self, key: &str) {
        self.codes.lock().unwrap().remove(key);
    }
    fn expire_code(&self, key: &str) {
        self.remove_code(key);
    }
}

fn unstamped(value: String) -> String {
    value
}

fn link_json(link: &offers::Link) -> Json {
    json!({ "query": link.query, "offerUri": link.offer_uri,
            "walletUrl": link.wallet_url })
}

fn only(value: &Json, names: &[&str]) -> Json {
    let named = names.iter();
    named
        .map(|name| (name.to_string(), value[*name].clone()))
        .collect::<Map<_, _>>()
        .into()
}

#[test]
fn offers_are_made_as_nodes_are() {
    let Some(all) = issuing("offers") else { return };
    let mut t = Tally::default();
    for case in list(&all["made"]) {
        let settings = NodeSettings(case["settings"].clone());
        let (shelf, once) = (Shelf::default(), Once::default());
        let random = Counting(AtomicU64::new(0));
        let offers = Offers {
            settings: &settings,
            store: &shelf,
            once: &once,
            random: &random,
            stamp: &unstamped,
            verifies_credentials: true,
            now_ms: T,
        };
        let by_reference = case["byReference"] == true;
        let mode = match text(&case["mode"]) {
            "same-device" => Mode::SameDevice,
            "deferred" => Mode::Deferred,
            _ => Mode::CrossDevice,
        };
        let ids = ["IdentityCredential".to_string(), "x\"\u{e9}".to_string()];
        let ask = Ask {
            configuration_ids: &ids,
            mode,
            user: json!({ "username": "ada" }),
            signing_alg: "ES256",
            session_id: "",
        };
        let wallet = if by_reference {
            "https://wallet.test/w"
        } else {
            ""
        };
        let made = offers.make(BASE, &ask, wallet, by_reference).unwrap();
        let what = format!("{} {}", case["settings"], case["mode"]);
        let node = &case["answer"];
        let (state, code, tx) = match &made.built.grant {
            Grant::AuthorizationCode { issuer_state } => {
                let key = key_of(issuer_state).unwrap();
                assert!(shelf.states.lock().unwrap().contains_key(&key));
                (issuer_state.as_str(), "", "")
            }
            Grant::PreAuthorized { code, tx_code } => {
                let held = shelf.code(&key_of(code).unwrap()).unwrap();
                assert_eq!(held.deferred, mode == Mode::Deferred);
                assert_eq!(held.signing_alg, "ES256");
                ("", code.as_str(), tx_code.as_str())
            }
        };
        let built = json!({ "offer": made.built.offer, "issuerState": state,
                            "preAuthorizedCode": code, "txCode": tx,
                            "expires": made.built.expires_ms });
        let names = [
            "offer",
            "issuerState",
            "preAuthorizedCode",
            "txCode",
            "expires",
        ];
        let theirs = only(&node["built"], &names);
        t.same(&what, built.to_string(), theirs.to_string());
        let names = ["query", "offerUri", "walletUrl"];
        t.same(
            &what,
            link_json(&made.by_value),
            only(&node["byValue"], &names),
        );
        if let Some((link, uri)) = &made.by_reference {
            t.same(&what, link_json(link), only(&node["byReference"], &names));
            let id = uri.rsplit('/').next().unwrap();
            assert_eq!(offers.by_id(id).unwrap(), Some(made.built.offer));
            assert_eq!(offers.by_id("other").unwrap(), None);
        }
    }
    t.done("offers made");
}

/// The two redemptions Node answers otherwise, by their turns: the second
/// `right` one, while the claims' store is down (`rust/DESIGN.md`, 11.4).
/// Nobody has won the code, so Rust keeps it and gives the same answer
/// again; Node has removed it by then.
const KEPT_WHILE_DOWN: [&[&str]; 2] =
    [&["right", "right"], &["none", "right", "right"]];

#[tokio::test]
async fn offers_are_redeemed_as_nodes_are() {
    let Some(all) = issuing("offers") else { return };
    let settings = NodeSettings(json!({
        "oid4vci.offerTtlS": 600, "oid4vci.txCodeLength": 5,
        "oid4vci.txCodeMaxAttempts": 3 }));
    let mut t = Tally::default();
    let mut kept = 0;
    for case in list(&all["redeemed"]) {
        let turns: Vec<_> = list(&case["steps"])
            .iter()
            .map(|s| text(&s["turn"]))
            .collect();
        let keeps = case["product"] == true
            && case["down"] == true
            && KEPT_WHILE_DOWN.contains(&turns.as_slice());
        let random = Counting(AtomicU64::new(0));
        let shelf = Shelf::default();
        let once = Once {
            down: case["down"] == true,
            ..Once::default()
        };
        let at = |now_ms| Offers {
            settings: &settings,
            store: &shelf,
            once: &once,
            random: &random,
            stamp: &unstamped,
            verifies_credentials: case["product"] == true,
            now_ms,
        };
        let ids = ["IdentityCredential".to_string()];
        let ask = Ask {
            configuration_ids: &ids,
            mode: Mode::CrossDevice,
            user: json!({ "username": "ada" }),
            signing_alg: "",
            session_id: "",
        };
        let built = at(T).build(BASE, &ask).unwrap();
        let Grant::PreAuthorized { code, tx_code } = &built.grant else {
            panic!("no code");
        };
        for (n, step) in list(&case["steps"]).iter().enumerate() {
            let turn = text(&step["turn"]);
            let offers = at(if turn == "late" { T + 600_001 } else { T });
            let given = match turn {
                "none" => None,
                "wrong" => Some("00000"),
                _ => Some(tx_code.as_str()),
            };
            let checked = offers.check_tx_code(code, given).await.unwrap();
            let answer = match checked {
                Ok(checked) => offers.spend(checked).await.unwrap().map(|_| ()),
                Err(refusal) => Err(refusal),
            };
            let answer = match answer {
                Ok(()) => "ok".to_string(),
                Err(e) => {
                    let mut said = e.code.as_str().to_string();
                    let remain = " attempt(s) remain";
                    if let Some((before, _)) = e.description.split_once(remain)
                    {
                        if case["product"] == true {
                            said.push(' ');
                            said.push_str(before.rsplit(' ').next().unwrap());
                        }
                    }
                    said
                }
            };
            let mut node = text(&step["answer"]);
            if keeps && n + 1 == turns.len() {
                assert_eq!(node, codes::STS_OAUTH_0207.as_str());
                node = codes::STS_VC_0051.as_str();
                kept += 1;
            }
            t.same(&case.to_string(), answer, node.into());
        }
    }
    assert_eq!(kept, KEPT_WHILE_DOWN.len());
    t.done("offers redeemed");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_pre_authorized_code_is_redeemed_once() {
    let settings = Arc::new(NodeSettings(json!({})));
    let once = Arc::new(Once::default());
    let shelf = Arc::new(Shelf::default());
    let code = "the-code";
    let record = PreAuthorized {
        configuration_ids: vec!["IdentityCredential".to_string()],
        tx_code_digest: key_of("12345").unwrap(),
        tx_code_failures: 0,
        user: Json::Null,
        deferred: false,
        signing_alg: String::new(),
        session_id: String::new(),
        expires_ms: T + 1000,
    };
    shelf.put_code(&key_of(code).unwrap(), record);
    let barrier = Arc::new(tokio::sync::Barrier::new(32));
    let mut tasks = Vec::new();
    for _ in 0..32 {
        let (settings, once) = (settings.clone(), once.clone());
        let (shelf, barrier) = (shelf.clone(), barrier.clone());
        tasks.push(tokio::spawn(async move {
            let offers = Offers {
                settings: &*settings,
                store: &*shelf,
                once: &*once,
                random: &Counting(AtomicU64::new(0)),
                stamp: &unstamped,
                verifies_credentials: true,
                now_ms: T,
            };
            let checked = offers.check_tx_code(code, Some("12345")).await;
            let checked = checked.unwrap().unwrap();
            // Every one of them has seen the code unused.
            barrier.wait().await;
            offers.spend(checked).await.unwrap()
        }));
    }
    let mut redeemed = 0;
    for task in tasks {
        match task.await.unwrap() {
            Ok(_) => redeemed += 1,
            Err(refusal) => assert_eq!(refusal.code.as_str(), concat_code()),
        }
    }
    assert_eq!(redeemed, 1);
}

fn concat_code() -> &'static str {
    codes::STS_VC_0049.as_str()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn guesses_at_once_are_each_counted() {
    let settings =
        Arc::new(NodeSettings(json!({ "oid4vci.txCodeMaxAttempts": 5 })));
    let once = Arc::new(Once::default());
    let shelf = Arc::new(Shelf::default());
    let record = PreAuthorized {
        configuration_ids: Vec::new(),
        tx_code_digest: key_of("12345").unwrap(),
        tx_code_failures: 0,
        user: Json::Null,
        deferred: false,
        signing_alg: String::new(),
        session_id: String::new(),
        expires_ms: T + 1000,
    };
    shelf.put_code(&key_of("c").unwrap(), record);
    let barrier = Arc::new(tokio::sync::Barrier::new(5));
    let mut tasks = Vec::new();
    for _ in 0..5 {
        let (settings, once) = (settings.clone(), once.clone());
        let (shelf, barrier) = (shelf.clone(), barrier.clone());
        tasks.push(tokio::spawn(async move {
            let offers = Offers {
                settings: &*settings,
                store: &*shelf,
                once: &*once,
                random: &Counting(AtomicU64::new(0)),
                stamp: &unstamped,
                verifies_credentials: true,
                now_ms: T,
            };
            barrier.wait().await;
            offers.check_tx_code("c", Some("1")).await.unwrap().is_err()
        }));
    }
    for task in tasks {
        assert!(task.await.unwrap());
    }
    let offers = Offers {
        settings: &*settings,
        store: &*shelf,
        once: &*once,
        random: &Counting(AtomicU64::new(0)),
        stamp: &unstamped,
        verifies_credentials: true,
        now_ms: T,
    };
    // Five guesses were five, however they interleaved.
    match offers.check_tx_code("c", Some("12345")).await.unwrap() {
        Err(_) => {}
        Ok(checked) => assert!(offers.spend(checked).await.unwrap().is_err()),
    }
}

#[derive(Default)]
struct NonceShelf(Mutex<HashMap<String, i64>>);

impl NonceStore for NonceShelf {
    fn put(&self, key: &str, expires_ms: i64) {
        self.0.lock().unwrap().insert(key.to_string(), expires_ms);
    }
    fn expires_ms(&self, key: &str) -> Option<i64> {
        self.0.lock().unwrap().get(key).copied()
    }
    fn remove(&self, key: &str) {
        self.0.lock().unwrap().remove(key);
    }
}

fn nonces() -> NonceShelf {
    let shelf = NonceShelf::default();
    for (nonce, at) in [("live", T + 300_000), ("expired", T - 1), ("7", T + 1)]
    {
        shelf.put(&key_of(nonce).unwrap(), at);
    }
    shelf
}

struct OneAttester(Json);

#[async_trait]
impl Attesters for OneAttester {
    fn post_quantum_algs(&self) -> Vec<String> {
        Vec::new()
    }
    async fn keys(&self, _: &[Vec<u8>]) -> AttesterKeys {
        let keys = if self.0.is_null() {
            Vec::new()
        } else {
            vec![AttesterKey {
                label: "trusted key attester 1".to_string(),
                key: JwsKey::from_jwk(&self.0).unwrap(),
                algorithms: vec!["ES256".to_string()],
            }]
        };
        AttesterKeys {
            keys,
            refused_x5c: String::new(),
        }
    }
}

struct Mine(Json);

impl HostedKeys for Mine {
    fn publishing(&self) -> bool {
        true
    }
    fn proof_key(&self, kid: &str) -> Option<Result<NamedKey, String>> {
        kid.starts_with("did:web:mine").then(|| {
            if kid == "did:web:mine#k" {
                Ok(NamedKey {
                    jwk: self.0.clone(),
                    kid: "did:web:mine?versionId=1#k".to_string(),
                    did: "did:web:mine".to_string(),
                })
            } else {
                Err("no such key".to_string())
            }
        })
    }
}

struct NoDids;

#[async_trait]
impl RealmDids for NoDids {
    fn own(&self) -> String {
        "did:web:sts.example.com".to_string()
    }
    async fn own_document(&self) -> VcResult<Json> {
        Ok(json!({}))
    }
    async fn hosted(&self, _: &str, _: &VersionAsked) -> Option<HostedDid> {
        None
    }
}

struct NoKem;

impl KemRecipients for NoKem {
    fn offered(&self) -> Vec<String> {
        Vec::new()
    }
    fn fits(&self, _: &str, _: &Json) -> bool {
        false
    }
    fn need(&self, _: &str) -> String {
        String::new()
    }
}

struct Ada<'a> {
    who: &'a Json,
    did: String,
}

impl People for Ada<'_> {
    fn name_for_subject(&self, subject: &str) -> String {
        let named = self.who["name"].is_null()
            && subject.eq_ignore_ascii_case("urn:uuid:1");
        if named { "ada" } else { "" }.to_string()
    }
    fn subject_for_name(&self, _: &str) -> String {
        "urn:uuid:1".to_string()
    }
    fn account_disabled(&self, _: &str) -> bool {
        self.who["disabled"] == true
    }
    fn proven(&self, _: &str) -> Vec<String> {
        if self.who["proven"] == false {
            Vec::new()
        } else {
            vec![self.did.clone(), "did:web:mine".to_string()]
        }
    }
    fn enrolled(&self, _: &str) -> Vec<(String, Enrolment)> {
        let how = match self.who["enrolled"].as_str() {
            None => return Vec::new(),
            Some("realm") => Enrolment::RealmKept,
            Some("issued") => Enrolment::HandedOver,
            Some(_) => Enrolment::Other,
        };
        vec![(self.did.clone(), how)]
    }
    fn owner_of(&self, _: &str) -> String {
        self.who["owner"].as_str().unwrap_or("").to_string()
    }
}

/// The credential endpoint's rules, in its order.
async fn asked(
    case: &Json,
    settings: &NodeSettings,
    algorithms: &Algorithms,
    all: &Json,
    shelf: &NonceShelf,
    once: &Once,
) -> Result<(String, Vec<HolderKey>), VciRefusal> {
    let body = &case["body"];
    let token = PresentedToken {
        claims: case["claims"].clone(),
        own: case["own"] == true,
    };
    let config = authorize(body, &token, case["product"] != true)?.config();
    response_encryption(body, settings, &NoKem)?;
    let batch = settings.number("oid4vci.batchSize") as usize;
    let proofs = request::proofs(body, batch)?;
    let nonces = Nonces {
        settings,
        store: shelf,
        once,
        now_ms: T,
    };
    let resolver = did_resolver::Resolver::new(&NoDids);
    let verifier = ProofVerifier {
        algorithms,
        policy: &AcceptAll,
        key_policy: KeyPolicy::STRICT,
        issuer: BASE,
        nonces: &nonces,
        attesters: &OneAttester(all["attester"].clone()),
        hosted: &Mine(all["holder"].clone()),
        resolver: &resolver,
    };
    let proven = verifier.verify(&proofs, batch).await?;
    if holder_binding(algorithms, config.id) == HolderBinding::Did {
        let people = Ada {
            who: &case["person"],
            did: multikey::did_jwk_of(&all["holder"]).unwrap(),
        };
        let person = sign_in_subject(
            &token,
            case["unverified"] != true,
            case["revoked"] == true,
            &people,
        );
        let kids: Vec<&str> =
            proven.keys().iter().map(HolderKey::kid).collect();
        did_binding(&person, &kids, config.format, &people)?;
    }
    let keys = nonces.spend(proven).await?;
    fit_for(config, &keys)?;
    Ok((config.id.to_string(), keys.keys().to_vec()))
}

/// Where a sentence ends in a library's own words.
fn cut(sentence: &str) -> &str {
    for end in [
        "is not a readable JWT: ",
        "in its own header: ",
        "attestation does not verify: ",
    ] {
        if let Some(at) = sentence.find(end) {
            return &sentence[..at + end.len()];
        }
    }
    sentence
}

#[tokio::test]
async fn credential_requests_are_answered_as_nodes_are() {
    let Some(all) = issuing("requests") else {
        return;
    };
    let mut t = Tally::default();
    for group in list(&all["groups"]) {
        let settings = NodeSettings(group["settings"].clone());
        let algorithms = Algorithms::new(
            Arc::new(NodeSettings(group["settings"].clone())),
            Arc::new(NodePolicy(group["policy"].clone())),
        );
        for case in list(&group["requests"]) {
            let once = Once {
                down: case["down"] == true,
                ..Once::default()
            };
            let shelf = nonces();
            let mut answer =
                asked(case, &settings, &algorithms, all, &shelf, &once).await;
            if case["again"] == true {
                // Another node, which still holds the nonce.
                shelf.put(&key_of("live").unwrap(), T + 300_000);
                answer =
                    asked(case, &settings, &algorithms, all, &shelf, &once)
                        .await;
            }
            if case["body"]["credential_configuration_id"].is_array() {
                // JavaScript reads a list of one name as the name. It is no
                // configuration's id, so it is refused here.
                assert!(answer.is_err());
                continue;
            }
            let node = &case["answer"];
            let what = format!(
                "{} {} {}",
                case["body"], case["claims"], case["person"]
            );
            let bound = !list(&group["settings"]["oid4vci.didHolderBinding"])
                .is_empty();
            let rust = match answer {
                Ok((id, keys)) => keys
                    .iter()
                    .map(|key| {
                        let kid = if bound { key.kid() } else { "" };
                        json!({ "config": id, "jwk": key.jwk(), "kid": kid })
                    })
                    .collect(),
                Err(e) => {
                    json!([e.error, e.code.as_str(), cut(&e.description)])
                }
            };
            let theirs = if node["status"] == 200 {
                node["issued"].clone()
            } else {
                let body = &node["body"];
                json!([
                    body["error"],
                    node["code"],
                    cut(text(&body["error_description"]))
                ])
            };
            t.same(&what, rust, theirs);
        }
    }
    t.done("credential requests");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_nonce_is_spent_once() {
    let Some(all) = issuing("requests") else {
        return;
    };
    let group = &all["groups"][0];
    let case = list(&group["requests"])
        .iter()
        .find(|case| case["answer"]["status"] == 200)
        .unwrap();
    let algorithms = Arc::new(Algorithms::new(
        Arc::new(NodeSettings(group["settings"].clone())),
        Arc::new(NodePolicy(group["policy"].clone())),
    ));
    let once = Arc::new(Once::default());
    let barrier = Arc::new(tokio::sync::Barrier::new(32));
    let mut tasks = Vec::new();
    for _ in 0..32 {
        let (algorithms, once) = (algorithms.clone(), once.clone());
        let barrier = barrier.clone();
        tasks.push(tokio::spawn(async move {
            // Each its own copy of the store, as nodes have.
            let settings = NodeSettings(group["settings"].clone());
            let shelf = nonces();
            barrier.wait().await;
            asked(case, &settings, &algorithms, all, &shelf, &once).await
        }));
    }
    let mut served = 0;
    for task in tasks {
        match task.await.unwrap() {
            Ok(_) => served += 1,
            Err(refusal) => assert_eq!(refusal.error, "invalid_nonce"),
        }
    }
    assert_eq!(served, 1);
}

#[test]
fn a_new_nonce_is_live_and_kept_as_its_digest() {
    let settings = NodeSettings(json!({ "oid4vci.cNonceTtlS": 90 }));
    let (shelf, once) = (NonceShelf::default(), Once::default());
    let nonces = Nonces {
        settings: &settings,
        store: &shelf,
        once: &once,
        now_ms: T,
    };
    let new = nonces.issue(&Counting(AtomicU64::new(0))).unwrap();
    assert_eq!(new.expires_in_s, 90);
    assert_eq!(shelf.expires_ms(&new.c_nonce), None);
    let key = key_of(&new.c_nonce).unwrap();
    assert_eq!(shelf.expires_ms(&key), Some(T + 90_000));
}

#[test]
fn the_issuer_metadata_is_nodes() {
    let Some(all) = issuing("metadata") else {
        return;
    };
    let mut t = Tally::default();
    for case in list(all) {
        let algorithms = Algorithms::new(
            Arc::new(NodeSettings(case["settings"].clone())),
            Arc::new(NodePolicy(case["policy"].clone())),
        );
        let random = Counting(AtomicU64::new(0));
        let mdoc = MdocIssuer {
            algorithms: &algorithms,
            policy: &AcceptAll,
            random: &random,
        };
        let rules = IssuerRules {
            algorithms: &algorithms,
            policy: &AcceptAll,
            kem: &NoKem,
            attesters: &OneAttester(Json::Null),
            mdoc: &mdoc,
        };
        let facts = IssuerFacts {
            base: BASE,
            did: "did:web:sts.example.com",
            issuer_did: &|id| {
                let named = id.ends_with("Did");
                named.then(|| "did:web:sts.example.com".to_string())
            },
            claims: &|format| json!([{ "path": [format.as_str()] }]),
            request_keys: vec![json!({ "kty": "RSA" })],
            publishes_people: case["people"] == true,
        };
        let rust = metadata(&rules, &facts);
        let node = &case["metadata"];
        let what = case["settings"].to_string();
        for name in node.as_object().unwrap().keys() {
            if name == "credential_configurations_supported" {
                continue;
            }
            t.same(&what, &rust[name], &node[name]);
        }
        assert_eq!(
            rust.as_object().unwrap().len(),
            node.as_object().unwrap().len()
        );
        let all = "credential_configurations_supported";
        for one in CONFIGS.iter() {
            let (ours, theirs) = (&rust[all][one.id], &node[all][one.id]);
            let members = theirs.as_object().unwrap();
            assert_eq!(ours.as_object().unwrap().len(), members.len());
            for name in members.keys() {
                let what = format!("{} {} {}", what, one.id, name);
                t.same(&what, &ours[name], &theirs[name]);
            }
        }
    }
    t.done("issuer metadata");
}

#[derive(Default)]
struct Waiting(Mutex<HashMap<String, Deferred>>);

impl DeferredStore for Waiting {
    fn put(&self, key: &str, record: Deferred) {
        self.0.lock().unwrap().insert(key.to_string(), record);
    }
    fn get(&self, key: &str) -> Option<Deferred> {
        self.0.lock().unwrap().get(key).cloned()
    }
    fn remove(&self, key: &str) {
        self.0.lock().unwrap().remove(key);
    }
}

fn later(store: &Waiting) -> String {
    let record = Deferred {
        config_id: "IdentityCredential".to_string(),
        claims: json!({}),
        holder_name: String::new(),
        holder_jwks: vec![json!({})],
        holder_kids: Vec::new(),
        sign_in_subject: String::new(),
        signing_alg: String::new(),
        encryption: None,
        ready_at_ms: T + 5000,
        expires_ms: T + 600_000,
    };
    defer(store, &Counting(AtomicU64::new(0)), record).unwrap()
}

#[tokio::test]
async fn deferred_credentials_and_notifications_are_nodes() {
    let Some(all) = issuing("later") else { return };
    let mut t = Tally::default();
    let cases = list(&all["deferred"]);
    for turns in cases.chunks(3) {
        let store = Waiting::default();
        let once = Once::default();
        let id = later(&store);
        for case in turns {
            let asked = if case["id"] == "tx" { &id } else { "other" };
            let at = case["at"].as_i64().unwrap();
            let rust = match collect(&store, &once, asked, at).await {
                Ok(Collected::Pending) => (202, String::new()),
                Ok(Collected::Ready(_)) => (200, String::new()),
                Err(e) => (400, e.code.as_str().to_string()),
            };
            let node = (
                case["status"].as_i64().unwrap(),
                text(&case["code"]).to_string(),
            );
            t.same(&case.to_string(), rust, node);
        }
    }
    let live = |id: &str| match id {
        "live" => Some(T),
        "old" => Some(T - 1),
        _ => None,
    };
    for case in list(&all["notified"]) {
        let node = &case["answer"];
        let rust = match notification(&case["body"], &live, T) {
            Ok((_, event, _)) => {
                t.same("event", case["body"]["event"] == event, true);
                json!({ "status": 204, "body": null, "code": "" })
            }
            Err(e) => json!({ "status": 400, "code": e.code.as_str(),
                "body": { "error": e.error,
                          "error_description": e.description } }),
        };
        t.same(&case["body"].to_string(), rust, node.clone());
    }
    for group in list(&all["times"]) {
        let settings = NodeSettings(group["settings"].clone());
        for row in list(&group["rows"]) {
            let at = row["at"].as_i64().unwrap();
            let (nbf, exp) = unlinkable_times(&settings, at / 1000);
            let node = &row["times"];
            t.same("nbf", Json::from(nbf), node["nbf"].clone());
            t.same("exp", Json::from(exp), node["exp"].clone());
            let status: Json = [
                Format::SdJwtVc,
                Format::JwtVcJson,
                Format::LdpVc,
                Format::MsoMdoc,
            ]
            .iter()
            .map(|format| Json::from(status_expiry_ms(&settings, *format, at)))
            .collect();
            t.same("status", status, row["status"].clone());
        }
    }
    t.done("deferred, notified and times");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_deferred_credential_is_collected_once() {
    let store = Arc::new(Waiting::default());
    let once = Arc::new(Once::default());
    let id = later(&store);
    let barrier = Arc::new(tokio::sync::Barrier::new(32));
    let mut tasks = Vec::new();
    for _ in 0..32 {
        let (store, id, barrier) = (store.clone(), id.clone(), barrier.clone());
        let once = once.clone();
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            collect(&*store, &*once, &id, T + 5000).await.is_ok()
        }));
    }
    let mut collected = 0;
    for task in tasks {
        collected += usize::from(task.await.unwrap());
    }
    assert_eq!(collected, 1);
}

struct Ed(Json);

#[async_trait]
impl HeldKey for Ed {
    fn alg(&self) -> &str {
        "EdDSA"
    }
    fn kid(&self) -> &str {
        "k"
    }
    async fn sign(&self, input: &[u8]) -> VcResult<Vec<u8>> {
        Ok(sign_input("EdDSA", &JwsKey::from_jwk(&self.0)?, input)?)
    }
}

#[tokio::test]
async fn a_jwt_vc_is_nodes() {
    let Some(all) = issuing("later") else { return };
    let mut t = Tally::default();
    let settings =
        NodeSettings(json!({ "oid4vci.credentialLifetimeS": 2_592_000 }));
    let (nbf, exp) = unlinkable_times(&settings, T / 1000);
    let claims = json!({ "sub": "urn:uuid:1", "b": 1, "a": { "c": [null] } });
    for case in list(&all["jwtvc"]) {
        let holder = json!({ "kty": "EC" });
        let kid = text(&case["kid"]);
        let status = (!case["status"].is_null())
            .then(|| codec::Reference::new(7, "https://s.test/1").unwrap());
        let new = NewJwtVc {
            issuer: BASE,
            sub: "urn:uuid:1",
            claims: claims.as_object().unwrap(),
            holder: if kid.is_empty() {
                Holder::Jwk(&holder)
            } else {
                Holder::Kid(kid)
            },
            nbf,
            exp,
            status: status.as_ref(),
            credential_status: case["status"].get("credentialStatus"),
            certificate_header: json!({ "x5c": ["AA"] })
                .as_object()
                .unwrap()
                .clone(),
        };
        let key = Ed(all["ed"].clone());
        let random = Counting(AtomicU64::new(0));
        let made = jwt_vc::issue(new, &key, &random).await.unwrap();
        let mut payload = made.payload.clone();
        payload["jti"] = case["payload"]["jti"].clone();
        t.same(kid, payload.to_string(), case["payload"].to_string());
        let header = made.credential.split('.').next().unwrap();
        let header = sts_oauth::js::node_segment_json(header).unwrap();
        t.same(kid, header.to_string(), case["header"].to_string());
        let id = text(&made.payload["jti"]);
        assert_eq!(id.len(), "urn:uuid:".len() + 36);
        assert_eq!(id.as_bytes()["urn:uuid:".len() + 14], b'4');
    }
    t.done("JWT VCs");
}

#[test]
fn nothing_outside_the_tokens_grant_is_authorized() {
    let body = json!({ "credential_configuration_id": "IdentityCredential" });
    for claims in [json!(null), json!([]), json!({ "scope": {} }), json!(7)] {
        let token = PresentedToken { claims, own: true };
        assert!(authorize(&body, &token, false).is_err());
        for odd in [json!(null), json!([]), json!("x")] {
            assert!(authorize(&odd, &token, true).is_err());
            assert!(request::proofs(&odd, 4).is_err());
        }
    }
}
