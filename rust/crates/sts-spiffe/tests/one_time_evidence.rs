// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Join tokens minted, attested with and spent once — held to Node's
//! attestor, and to many agents presenting one token at once — and the
//! cloud attestors' caches.

#![allow(clippy::unwrap_used)] // a test file

mod common;

use std::collections::{BTreeMap, HashSet};
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use common::{rows, s, vectors, Tally};
use serde_json::{json, Map, Value as Json};
use sts_spiffe::attest::aws_iid::{Account, AwsApi, AwsCall, AwsIid, Instance};
use sts_spiffe::attest::join_token::{
    agent_id_for, token_key, Claim, ClaimHandle, HeldToken, JoinToken,
    JoinTokens, OneTimeValues, TokenAsk, TokenStore, CLAIM_SCOPE,
};
use sts_spiffe::attest::{
    Attested, Context, Conversation, NodeAttestor, Refusal,
};
use sts_spiffe::ports::{
    Clock, Mode, PathAsk, Random, Settings, SshAuthorities, Trust,
};
use sts_spiffe::registry::{
    AuditNote, EntryRemoved, HeldEntry, Registry, RegistryObserver,
    RegistryStore,
};

#[derive(Default)]
struct World {
    now: AtomicI64,
    drawn: AtomicUsize,
    settings: Mutex<BTreeMap<String, Json>>,
    tokens: Mutex<BTreeMap<String, HeldToken>>,
    claimed: Mutex<BTreeMap<String, usize>>,
    asked: Mutex<Vec<Json>>,
    claim: String,
    entries: Mutex<Vec<HeldEntry>>,
    audited: Mutex<Vec<AuditNote>>,
    certificate: Vec<u8>,
    accounts: Mutex<Vec<Account>>,
    listed: AtomicUsize,
}

impl Settings for World {
    fn value(&self, key: &str) -> Json {
        let held = self.settings.lock().unwrap().get(key).cloned();
        held.unwrap_or(match key {
            "spiffe.joinTokenTtl" => json!(600),
            "spiffe.maxJoinTokens" => json!(2),
            "spiffe.maxEntries" => json!(100),
            "spiffe.awsIidPartition" => json!("aws"),
            _ => json!(""),
        })
    }
}

impl Mode for World {
    fn registers_unidentifying_entries(&self) -> bool {
        false
    }
    fn seeds_demo_data(&self) -> bool {
        false
    }
}

impl Clock for World {
    fn now_ms(&self) -> i64 {
        self.now.load(SeqCst)
    }
}

impl Random for World {
    fn bytes(&self, n: usize) -> Result<Vec<u8>, String> {
        Ok(vec![self.drawn.fetch_add(1, SeqCst) as u8 + 1; n])
    }
    fn string(&self, _: &str, n: usize) -> Result<String, String> {
        Ok("a".repeat(n))
    }
}

impl TokenStore for World {
    fn get(&self, key: &str) -> Result<Option<HeldToken>, String> {
        Ok(self.tokens.lock().unwrap().get(key).cloned())
    }
    fn put(&self, key: &str, token: HeldToken) -> Result<(), String> {
        self.tokens.lock().unwrap().insert(key.into(), token);
        Ok(())
    }
    fn remove(&self, key: &str) -> Result<(), String> {
        self.tokens.lock().unwrap().remove(key);
        Ok(())
    }
    fn count_unexpired(&self, now: i64) -> Result<usize, String> {
        let mut held = self.tokens.lock().unwrap();
        held.retain(|_, t| t.expires_at == 0 || t.expires_at > now);
        Ok(held.len())
    }
}

#[async_trait]
impl OneTimeValues for World {
    async fn claim(&self, scope: &str, value: &str, ttl: i64) -> Claim {
        self.asked.lock().unwrap().push(json!([scope, value, ttl]));
        match self.claim.as_str() {
            "" => {}
            "used" => return Claim::Used,
            why => return Claim::Unavailable(why.into()),
        }
        let mut held = self.claimed.lock().unwrap();
        if held.contains_key(value) {
            return Claim::Used;
        }
        held.insert(value.into(), 1);
        Claim::Taken(ClaimHandle(value.into()))
    }
    async fn release(&self, handle: &ClaimHandle) {
        self.asked.lock().unwrap().push(json!(["release"]));
        self.claimed.lock().unwrap().remove(&handle.0);
    }
}

impl RegistryStore for World {
    fn all_entries(&self) -> Result<Vec<HeldEntry>, String> {
        Ok(self.entries.lock().unwrap().clone())
    }
    fn read_entry(&self, _: &str) -> Result<Option<HeldEntry>, String> {
        Ok(None)
    }
    fn write_entry(
        &self,
        id: &str,
        attributes: Map<String, Json>,
    ) -> Result<HeldEntry, String> {
        let held = HeldEntry {
            dn: format!("cn={id}"),
            attributes,
            ..HeldEntry::default()
        };
        self.entries.lock().unwrap().push(held.clone());
        Ok(held)
    }
    fn delete_entry(&self, _: &str) -> Result<(), String> {
        Ok(())
    }
    fn count_entries(&self) -> Result<usize, String> {
        Ok(self.entries.lock().unwrap().len())
    }
    fn all_agents(&self) -> Result<Vec<HeldEntry>, String> {
        Ok(Vec::new())
    }
    fn read_agent(&self, _: &str) -> Result<Option<HeldEntry>, String> {
        Ok(None)
    }
    fn write_agent(
        &self,
        _: &str,
        _: Map<String, Json>,
    ) -> Result<HeldEntry, String> {
        Err("no agent is written here".into())
    }
    fn delete_agent(&self, _: &str) -> Result<(), String> {
        Ok(())
    }
    fn count_agents(&self) -> Result<usize, String> {
        Ok(0)
    }
}

impl RegistryObserver for World {
    fn audit(&self, note: AuditNote) {
        self.audited.lock().unwrap().push(note);
    }
    fn credential_status(&self, _: &str, _: &str, _: &str) {}
    fn entry_removed(&self, _: EntryRemoved) -> Result<(), String> {
        Ok(())
    }
}

struct Silent;

#[async_trait]
impl Conversation for Silent {
    async fn challenge(&self, _: Vec<u8>) -> Result<Vec<u8>, Refusal> {
        panic!("no challenge is sent here")
    }
}

fn context(payload: &[u8]) -> Context<'_> {
    Context {
        payload,
        trust_domain: "example.org",
        client_ip: "",
        conversation: &Silent,
    }
}

fn attestor(w: &Arc<World>) -> JoinToken {
    JoinToken {
        tokens: w.clone(),
        claims: w.clone(),
        clock: w.clone(),
    }
}

fn holding(token: &str) -> Arc<World> {
    let w = World::default();
    let held = HeldToken {
        expires_at: 60,
        ..HeldToken::default()
    };
    w.tokens.lock().unwrap().insert(token_key(token), held);
    Arc::new(w)
}

fn result_json(got: &Result<Attested, Refusal>) -> Json {
    match got {
        Ok(a) => {
            let selectors: Vec<String> =
                a.selectors.iter().map(|s| s.text()).collect();
            json!({ "ok": true, "agentId": a.agent_id,
                    "selectors": selectors, "canReattest": a.can_reattest,
                    "method": a.method, "note": a.note })
        }
        Err(e) => json!({ "ok": false, "code": e.code.as_str(),
                          "status": e.status, "message": e.message }),
    }
}

#[tokio::test]
async fn a_join_token_attests_as_nodes() {
    let Some(v) = vectors() else { return };
    let mut t = Tally::new("join tokens");
    for row in rows(&v["attestation"]["tokens"]) {
        let name = s(&row["name"]);
        let mut w = World {
            claim: s(&row["claim"]).to_string(),
            ..World::default()
        };
        w.now = AtomicI64::new(row["now"].as_i64().unwrap() * 1000);
        for (key, at) in row["held"].as_object().unwrap() {
            let held = HeldToken {
                expires_at: at.as_i64().unwrap(),
                ..HeldToken::default()
            };
            w.tokens.lock().unwrap().insert(key.clone(), held);
        }
        let w = Arc::new(w);
        let payload = STANDARD.decode(s(&row["payload"])).unwrap();
        let got = attestor(&w).attest(&context(&payload)).await;
        t.same(name, &result_json(&got), &row["result"]);
        let asked = w.asked.lock().unwrap().clone();
        t.same(name, &json!(asked), &row["asked"]);
        let left: Vec<String> =
            w.tokens.lock().unwrap().keys().cloned().collect();
        let mut node: Vec<&str> = common::strings(&row["left"]);
        node.sort_unstable();
        t.same(name, &json!(left), &json!(node));
    }
    t.finish(39);
}

/// Of sixteen agents presenting one token at once, one is attested.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn one_of_many_agents_spends_a_token() {
    for _ in 0..50 {
        let w = holding("a-token");
        let start = Arc::new(tokio::sync::Barrier::new(16));
        let agents: Vec<_> = (0..16)
            .map(|_| {
                let (w, start) = (w.clone(), start.clone());
                tokio::spawn(async move {
                    start.wait().await;
                    let got = attestor(&w).attest(&context(b"a-token")).await;
                    match got {
                        Ok(a) => {
                            a.evidence.unwrap().commit().await.unwrap();
                            true
                        }
                        Err(e) => {
                            assert_eq!(e.code.as_str(), "STS-SPIFFE-0055");
                            false
                        }
                    }
                })
            })
            .collect();
        let mut won = 0;
        for one in agents {
            won += usize::from(one.await.unwrap());
        }
        assert_eq!(won, 1);
        assert!(w.tokens.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn a_token_goes_back_only_when_nothing_came_of_it() {
    let w = holding("a-token");
    let attest = || async {
        let got = attestor(&w).attest(&context(b"a-token")).await;
        got.map(|a| a.evidence.unwrap())
            .map_err(|e| e.code.as_str())
    };
    let first = attest().await.unwrap();
    assert_eq!(attest().await.err(), Some("STS-SPIFFE-0055"));
    first.release().await;
    first.release().await;
    // Released, it may be used again, and a late commit spends nothing.
    first.commit().await.unwrap();
    let second = attest().await.unwrap();
    first.release().await;
    assert_eq!(attest().await.err(), Some("STS-SPIFFE-0055"));
    second.commit().await.unwrap();
    second.release().await;
    assert_eq!(attest().await.err(), Some("STS-SPIFFE-0055"));
    // Spent by an operation that was undone, so its token is there again.
    let w = holding("a-token");
    let undone = attestor(&w).attest(&context(b"a-token")).await;
    let undone = undone.ok().unwrap().evidence.unwrap();
    let before = w.tokens.lock().unwrap().clone();
    undone.commit().await.unwrap();
    *w.tokens.lock().unwrap() = before;
    undone.release().await;
    assert!(attestor(&w).attest(&context(b"a-token")).await.is_ok());
}

#[test]
fn a_token_is_minted_once_and_kept_as_a_digest() {
    let w = World::default();
    w.now.store(1_000_000, SeqCst);
    let mint = JoinTokens {
        tokens: &w,
        registry: Registry {
            store: &w,
            observer: &w,
            settings: &w,
            mode: &w,
            clock: &w,
            random: &w,
        },
    };
    let td = "example.org";
    let ask = TokenAsk {
        agent_id: "spiffe://example.org/node/1".into(),
        channel: "grpc",
        ..TokenAsk::default()
    };
    let first = mint.issue(td, &ask).unwrap();
    assert_eq!(first.token.len(), 43);
    assert_eq!(first.expires_at, 1600);
    assert_eq!(
        first.agent_spiffe_id,
        agent_id_for(td, &first.token).unwrap()
    );
    let held = format!("{:?}", w.tokens.lock().unwrap());
    assert!(!held.contains(&first.token));
    assert!(held.contains(&token_key(&first.token)));
    let alias = w.entries.lock().unwrap()[0].clone();
    assert!(json!(alias.attributes).to_string().contains("/node/1"));
    let audited = w.audited.lock().unwrap();
    let last = audited.last().unwrap();
    assert_eq!(last.detail, json!({ "ttl": 600, "agentId": ask.agent_id }));
    assert!(!format!("{audited:?}").contains(&first.token));
    drop(audited);
    // A token's agent is in its own trust domain, and nothing is kept of
    // one that was refused.
    let bad = TokenAsk {
        agent_id: "spiffe://elsewhere.example/x".into(),
        ..ask.clone()
    };
    let refused = mint.issue(td, &bad).err().unwrap();
    assert_eq!(refused.code.as_str(), "STS-SPIFFE-0084");
    assert_eq!(w.tokens.lock().unwrap().len(), 1);
    let chosen = TokenAsk {
        token: " chosen ".into(),
        ttl: 5,
        ..TokenAsk::default()
    };
    assert_eq!(mint.issue(td, &chosen).unwrap().token, "chosen");
    let full = mint.issue(td, &TokenAsk::default()).err().unwrap();
    assert_eq!((full.code.as_str(), full.status), ("STS-SPIFFE-0059", 8));
    // One already held may be minted again, and an expired one is dropped.
    assert!(mint.issue(td, &chosen).is_ok());
    w.now.store(1_006_000, SeqCst);
    assert!(mint.issue(td, &TokenAsk::default()).is_ok());
    assert_eq!(CLAIM_SCOPE, "spiffe.join-token");
}

#[async_trait]
impl Trust for World {
    fn configured_pems(&self, _: &str) -> Vec<String> {
        Vec::new()
    }
    fn anchors_available(&self, _: usize) -> bool {
        false
    }
    async fn path(
        &self,
        _: &[u8],
        _: &[Vec<u8>],
        _: &[Vec<u8>],
        _: PathAsk,
    ) -> Result<Vec<Vec<u8>>, String> {
        Err("nothing is trusted".into())
    }
    fn ssh_authorities(&self) -> SshAuthorities {
        SshAuthorities::default()
    }
    fn bundle_anchors(&self) -> Result<Vec<Vec<u8>>, String> {
        Ok(Vec::new())
    }
    fn aws_iid_certificate(
        &self,
        _: &str,
        _: bool,
    ) -> Result<Option<Vec<u8>>, String> {
        match self.certificate.as_slice() {
            [] => Err("it has expired".into()),
            some => Ok(Some(some.to_vec())),
        }
    }
    fn azure_imds_roots(&self) -> Vec<Vec<u8>> {
        Vec::new()
    }
}

#[async_trait]
impl AwsApi for World {
    async fn describe_instance(
        &self,
        _: &AwsCall,
        _: &str,
    ) -> Result<Vec<Vec<Instance>>, String> {
        Ok(vec![vec![Instance::default()]])
    }
    async fn accounts(&self, _: &AwsCall) -> Result<Vec<Account>, String> {
        self.listed.fetch_add(1, SeqCst);
        Ok(self.accounts.lock().unwrap().clone())
    }
    async fn eks_instances(
        &self,
        _: &AwsCall,
        _: &[String],
    ) -> Result<HashSet<String>, String> {
        Ok(HashSet::new())
    }
    async fn instance_profile_roles(
        &self,
        _: &AwsCall,
        _: &str,
    ) -> Result<Vec<String>, String> {
        Ok(Vec::new())
    }
}

/// A signed identity document of the vectors, and its region's certificate.
fn signed_document(v: &Json) -> (Vec<u8>, Vec<u8>) {
    let case = rows(&v["attestation"]["cases"])
        .iter()
        .find(|c| c["type"] == "aws_iid" && c["name"] == "an instance")
        .unwrap();
    let read = |v: &Json| STANDARD.decode(s(v)).unwrap();
    (read(&case["payload"]), read(&case["trust"]["aws"]))
}

fn aws(w: &Arc<World>) -> AwsIid {
    AwsIid::new(w.clone(), w.clone(), w.clone(), Some(w.clone()))
}

#[tokio::test]
async fn an_organization_is_read_again_when_it_is_old() {
    let Some(v) = vectors() else { return };
    let (payload, certificate) = signed_document(&v);
    let org = r#"{"managementAccountId":"1","assumeOrgRole":"r"}"#;
    let settings = BTreeMap::from([
        ("spiffe.awsIidVerifyOrganization".to_string(), json!(org)),
        ("spiffe.awsIidSkipBlockDevice".to_string(), json!(true)),
    ]);
    let member = |status: &str| {
        vec![Account {
            id: "111122223333".into(),
            status: status.into(),
        }]
    };
    let w = Arc::new(World {
        certificate,
        settings: Mutex::new(settings),
        accounts: Mutex::new(member("ACTIVE")),
        ..World::default()
    });
    let one = aws(&w);
    let attest = || async {
        let got = one.attest(&context(&payload)).await;
        got.map(|_| ()).map_err(|e| e.code.as_str())
    };
    assert_eq!(attest().await, Ok(()));
    assert_eq!(attest().await, Ok(()));
    assert_eq!(w.listed.load(SeqCst), 1);
    // Another endpoint is another organization's answer.
    let key = "spiffe.awsIidEndpoint".to_string();
    w.settings.lock().unwrap().insert(key, json!("https://x"));
    assert_eq!(attest().await, Ok(()));
    assert_eq!(w.listed.load(SeqCst), 2);
    // Suspended, the account is out once what was read is old; then who is
    // not in it is asked about again five times and no more.
    *w.accounts.lock().unwrap() = member("SUSPENDED");
    assert_eq!(attest().await, Ok(()));
    w.now.store(180_001, SeqCst);
    for _ in 0..9 {
        assert_eq!(attest().await, Err("STS-SPIFFE-0108"));
    }
    assert_eq!(w.listed.load(SeqCst), 2 + 1 + 5);
}

#[tokio::test]
async fn an_instance_is_refused_for_what_cannot_be_checked() {
    let Some(v) = vectors() else { return };
    let (payload, certificate) = signed_document(&v);
    let refused = |w: World| {
        let payload = payload.clone();
        async move {
            let w = Arc::new(w);
            let got = aws(&w).attest(&context(&payload)).await;
            let got = got.err().unwrap();
            (got.code.as_str(), got.message)
        }
    };
    // The region's certificate does not hold.
    let (code, why) = refused(World::default()).await;
    assert_eq!(code, "STS-SPIFFE-0099");
    assert!(why.ends_with("is refused: it has expired"), "{why}");
    // It is another region's.
    let other = rows(&v["attestation"]["cases"])
        .iter()
        .find(|c| c["type"] == "azure_imds")
        .map(|c| s(&rows(&c["trust"]["azureRoots"])[0]).to_string())
        .unwrap();
    let w = World {
        certificate: STANDARD.decode(other).unwrap(),
        ..World::default()
    };
    assert_eq!(refused(w).await.0, "STS-SPIFFE-0107");
    // The instance has no interface to compare the root device with.
    let w = World {
        certificate,
        ..World::default()
    };
    assert_eq!(refused(w).await.0, "STS-SPIFFE-0109");
}
