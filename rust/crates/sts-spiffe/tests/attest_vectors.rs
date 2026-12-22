// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Node attestation held to Node: each case replays what Node's attestor was
//! given — settings, trust, the answers to its requests, its own nonces, the
//! agent's response — and what this crate asked and answered is compared.

#![allow(clippy::unwrap_used)] // a test file

mod common;

use std::collections::{HashSet, VecDeque};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use common::{rows, s, strings, vectors, Tally};
use serde_json::{json, Value as Json};
use sts_pki::path::{verify_path_to_anchors, Entry, PathOptions};
use sts_spiffe::attest::aws_iid::{
    Account, AwsApi, AwsCall, AwsIid, BlockDevice, Instance, Interface,
};
use sts_spiffe::attest::azure_imds::{AzureApi, AzureCredential, AzureImds};
use sts_spiffe::attest::gcp_iit::{GcpApi, GcpIit};
use sts_spiffe::attest::http_challenge::HttpChallenge;
use sts_spiffe::attest::k8s_psat::K8sPsat;
use sts_spiffe::attest::sshpop::Sshpop;
use sts_spiffe::attest::tpm_devid::TpmDevid;
use sts_spiffe::attest::x509pop::X509pop;
use sts_spiffe::attest::{
    Attested, Context, Conversation, NodeAttestation, NodeAttestor, Refusal,
};
use sts_spiffe::ports::{
    Clock, Deployment, Outbound, OutboundAnswer, OutboundAsk, PathAsk, Random,
    Settings, SshAuthorities, Trust,
};
use sts_spiffe::tpm::TpmPublic;
use sts_spiffe::workload;

fn unb64(v: &Json) -> Vec<u8> {
    STANDARD.decode(s(v)).unwrap()
}

fn owned(v: &Json) -> Vec<String> {
    strings(v).into_iter().map(str::to_string).collect()
}

/// What a case gives, and what was asked of it.
struct Replay {
    case: Json,
    random: Mutex<VecDeque<Vec<u8>>>,
    exchanges: Mutex<VecDeque<Json>>,
    challenge: Mutex<Json>,
    fetched: Mutex<Json>,
    cloud_calls: Mutex<Vec<Json>>,
    /// Requests that were not Node's.
    wrong: Mutex<Vec<String>>,
}

impl Replay {
    fn of(case: &Json) -> Replay {
        Replay {
            random: Mutex::new(
                case["random"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(unb64)
                    .collect(),
            ),
            exchanges: Mutex::new(rows(&case["exchanges"]).to_vec().into()),
            challenge: Mutex::default(),
            fetched: Mutex::default(),
            cloud_calls: Mutex::default(),
            wrong: Mutex::default(),
            case: case.clone(),
        }
    }

    fn called(&self, at: &AwsCall, what: &str, of: &str) -> Result<(), String> {
        self.cloud_calls.lock().unwrap().push(json!([
            what,
            of,
            at.region,
            at.role_arn,
            at.endpoint
        ]));
        if self.case["cloud"]["fail"] == what {
            return Err("AccessDenied".into());
        }
        Ok(())
    }
}

impl Settings for Replay {
    fn value(&self, key: &str) -> Json {
        let held = self.case["settings"].get(key);
        if held.is_none() {
            let why = format!("asked for the setting {key}");
            self.wrong.lock().unwrap().push(why);
        }
        held.cloned().unwrap_or(Json::Null)
    }
}

impl Clock for Replay {
    fn now_ms(&self) -> i64 {
        self.case["now"].as_i64().unwrap()
    }
}

impl Random for Replay {
    fn bytes(&self, n: usize) -> Result<Vec<u8>, String> {
        let next = self.random.lock().unwrap().pop_front();
        // A case refused by Node before a challenge has none to give.
        Ok(next.filter(|b| b.len() == n).unwrap_or(vec![0; n]))
    }
    fn string(&self, alphabet: &str, n: usize) -> Result<String, String> {
        assert_eq!(alphabet.len(), 62);
        let text = self.case["randomText"].as_str();
        Ok(text.map_or("0".repeat(n), str::to_string))
    }
}

#[async_trait]
impl Trust for Replay {
    fn configured_pems(&self, use_case: &str) -> Vec<String> {
        owned(&self.case["trust"]["pems"][use_case])
    }
    fn anchors_available(&self, configured: usize) -> bool {
        configured > 0
    }
    async fn path(
        &self,
        leaf: &[u8],
        intermediates: &[Vec<u8>],
        anchors: &[Vec<u8>],
        ask: PathAsk,
    ) -> Result<Vec<Vec<u8>>, String> {
        let anchors: Vec<Entry> =
            anchors.iter().filter_map(|a| Entry::from_der(a)).collect();
        let mut options = PathOptions {
            now_ms: self.now_ms(),
            ..PathOptions::default()
        };
        options.rules.allow_critical =
            ask.allow_critical.iter().map(|e| e.to_string()).collect();
        let v = verify_path_to_anchors(leaf, intermediates, &anchors, &options);
        if v.ok {
            Ok(v.chain)
        } else {
            Err(v.reason)
        }
    }
    fn ssh_authorities(&self) -> SshAuthorities {
        let ssh = &self.case["trust"]["ssh"];
        SshAuthorities {
            assigned: ssh["assigned"] == true,
            keys: owned(&ssh["keys"]),
        }
    }
    fn bundle_anchors(&self) -> Result<Vec<Vec<u8>>, String> {
        Ok(rows(&self.case["trust"]["bundle"])
            .iter()
            .map(unb64)
            .collect())
    }
    fn aws_iid_certificate(
        &self,
        _: &str,
        _: bool,
    ) -> Result<Option<Vec<u8>>, String> {
        let held = &self.case["trust"]["aws"];
        Ok((!held.is_null()).then(|| unb64(held)))
    }
    fn azure_imds_roots(&self) -> Vec<Vec<u8>> {
        let roots = &self.case["trust"]["azureRoots"];
        rows(roots).iter().map(unb64).collect()
    }
}

#[async_trait]
impl Outbound for Replay {
    async fn request(
        &self,
        url: &str,
        ask: OutboundAsk,
    ) -> Result<OutboundAnswer, String> {
        let node = self.exchanges.lock().unwrap().pop_front();
        let node = node.ok_or("Node asked nothing more")?;
        let headers: serde_json::Map<String, Json> = ask
            .headers
            .iter()
            .map(|(name, value)| (name.to_string(), json!(value)))
            .collect();
        // The body is JSON, whose text two runtimes may space differently.
        let parsed = |text: Option<&str>| {
            text.map(|t| serde_json::from_str::<Json>(t).unwrap())
        };
        let mine = json!([
            url,
            ask.method,
            headers,
            ask.ca,
            ask.signed_artifact,
            parsed(ask.body.as_deref())
        ]);
        let theirs = json!([
            node["url"],
            node["method"],
            node["headers"],
            node["ca"],
            node["signed"],
            parsed(node["body"].as_str())
        ]);
        if mine != theirs {
            let why = format!("asked {mine}, not {theirs}");
            self.wrong.lock().unwrap().push(why);
        }
        if node["why"] != "" {
            return Err(s(&node["why"]).to_string());
        }
        Ok(OutboundAnswer {
            body: unb64(&node["answer"]),
            expires: s(&node["expires"]).to_string(),
        })
    }
    async fn http_challenge(
        &self,
        host: &str,
        port: u16,
        path: &str,
    ) -> Result<Vec<u8>, String> {
        let mut asked = json!({ "host": host, "port": port, "path": path });
        let node = &self.case["fetch"];
        // Node hands on a port that came as text or true as it came.
        if node["port"].as_u64().is_none() {
            asked["port"] = node["port"].clone();
        }
        *self.fetched.lock().unwrap() = asked;
        match s(&node["why"]) {
            "" => Ok(unb64(&node["body"])),
            why => Err(why.to_string()),
        }
    }
    async fn lookup(&self, host: &str) -> Result<Vec<String>, String> {
        let known = &self.case["lookup"];
        if known["host"] != host {
            return Err("ENOTFOUND".into());
        }
        Ok(owned(&known["addresses"]))
    }
}

impl Deployment for Replay {
    fn env(&self, name: &str) -> String {
        let held = self.case["env"][name].as_str();
        held.unwrap_or_default().to_string()
    }
    fn read_named_file(&self, path: &str) -> Result<String, String> {
        let held = self.case["files"][path].as_str().map(str::to_string);
        held.ok_or_else(|| {
            format!("ENOENT: no such file or directory, open '{path}'")
        })
    }
    fn assigned_ca(&self, _: &str) -> Option<String> {
        None
    }
}

#[async_trait]
impl Conversation for Replay {
    async fn challenge(&self, bytes: Vec<u8>) -> Result<Vec<u8>, Refusal> {
        *self.challenge.lock().unwrap() = json!(STANDARD.encode(bytes));
        let answer = &self.case["answer"];
        if answer.is_null() {
            let why = "sent a challenge Node did not".to_string();
            self.wrong.lock().unwrap().push(why);
            return Ok(Vec::new());
        }
        Ok(unb64(answer))
    }
}

fn instance(v: &Json) -> Instance {
    let text = |v: &Json| v.as_str().unwrap_or("").to_string();
    let list = |v: &Json| v.as_array().cloned().unwrap_or_default();
    let at = |v: &Json| {
        let at = chrono::DateTime::parse_from_rfc3339(v.as_str()?).unwrap();
        Some(at.timestamp_millis())
    };
    let two = |v: &Json, a: &str, b: &str| (text(&v[a]), text(&v[b]));
    Instance {
        tags: list(&v["Tags"])
            .iter()
            .map(|t| two(t, "Key", "Value"))
            .collect(),
        security_groups: list(&v["SecurityGroups"])
            .iter()
            .map(|g| two(g, "GroupId", "GroupName"))
            .collect(),
        profile_arn: text(&v["IamInstanceProfile"]["Arn"]),
        root_device_type: text(&v["RootDeviceType"]),
        root_device_name: text(&v["RootDeviceName"]),
        interfaces: list(&v["NetworkInterfaces"])
            .iter()
            .map(|i| Interface {
                device_index: i["Attachment"]["DeviceIndex"].as_i64().unwrap(),
                attached_ms: at(&i["Attachment"]["AttachTime"]),
            })
            .collect(),
        block_devices: list(&v["BlockDeviceMappings"])
            .iter()
            .map(|d| BlockDevice {
                device_name: text(&d["DeviceName"]),
                ebs: !d["Ebs"].is_null(),
                attached_ms: at(&d["Ebs"]["AttachTime"]),
            })
            .collect(),
    }
}

#[async_trait]
impl AwsApi for Replay {
    async fn describe_instance(
        &self,
        at: &AwsCall,
        id: &str,
    ) -> Result<Vec<Vec<Instance>>, String> {
        self.called(at, "instances", id)?;
        Ok(rows(&self.case["cloud"]["reservations"])
            .iter()
            .map(|r| rows(r).iter().map(instance).collect())
            .collect())
    }
    async fn accounts(&self, at: &AwsCall) -> Result<Vec<Account>, String> {
        self.called(at, "accounts", "")?;
        Ok(rows(&self.case["cloud"]["accounts"])
            .iter()
            .map(|a| Account {
                id: s(&a["Id"]).into(),
                status: s(&a["Status"]).into(),
            })
            .collect())
    }
    async fn eks_instances(
        &self,
        at: &AwsCall,
        clusters: &[String],
    ) -> Result<HashSet<String>, String> {
        self.called(at, "eks", &clusters.join(","))?;
        Ok(owned(&self.case["cloud"]["eks"]).into_iter().collect())
    }
    async fn instance_profile_roles(
        &self,
        at: &AwsCall,
        name: &str,
    ) -> Result<Vec<String>, String> {
        self.called(at, "profile", name)?;
        Ok(owned(&self.case["cloud"]["roles"]))
    }
}

#[async_trait]
impl GcpApi for Replay {
    async fn instance(
        &self,
        credentials: Option<&Json>,
        project: &str,
        zone: &str,
        instance: &str,
    ) -> Result<Json, String> {
        let call = json!([credentials, project, zone, instance]);
        self.cloud_calls.lock().unwrap().push(call);
        if self.case["cloud"]["fail"] == true {
            return Err("403".into());
        }
        Ok(self.case["cloud"]["instance"].clone())
    }
}

impl Replay {
    fn azure(&self, who: &AzureCredential, more: [&str; 2]) -> Vec<String> {
        let auth = who.token_auth.clone().unwrap_or_default();
        let mut call =
            vec![who.tenant_id.clone(), auth.app_id, auth.token_path];
        call.extend(more.map(str::to_string));
        call
    }
}

#[async_trait]
impl AzureApi for Replay {
    async fn graph(
        &self,
        who: &AzureCredential,
        query: &str,
        subscription: &str,
    ) -> Result<Vec<Json>, String> {
        let call = self.azure(who, [query, subscription]);
        self.cloud_calls.lock().unwrap().push(json!(call));
        let cloud = &self.case["cloud"];
        if cloud["fail"] == true {
            return Err("AuthorizationFailed".into());
        }
        let member = if query.contains("scalesets'") {
            "sets"
        } else if query.contains("virtualmachines'") {
            "machines"
        } else {
            "nics"
        };
        Ok(rows(&cloud[member]).to_vec())
    }
    async fn scale_set_vms(
        &self,
        who: &AzureCredential,
        subscription: &str,
        resource_group: &str,
        scale_set: &str,
    ) -> Result<Vec<Json>, String> {
        let mut call = self.azure(who, [resource_group, scale_set]);
        call.push(subscription.to_string());
        self.cloud_calls.lock().unwrap().push(json!(call));
        Ok(rows(&self.case["cloud"]["scale"]).to_vec())
    }
}

fn attestor(r: &Arc<Replay>) -> Box<dyn NodeAttestor> {
    let clouds = r.case["noCloud"] != true;
    match s(&r.case["type"]) {
        "x509pop" => Box::new(X509pop {
            settings: r.clone(),
            random: r.clone(),
            trust: r.clone(),
        }),
        "sshpop" => Box::new(Sshpop {
            settings: r.clone(),
            random: r.clone(),
            clock: r.clone(),
            trust: r.clone(),
        }),
        "tpm_devid" => Box::new(TpmDevid {
            random: r.clone(),
            trust: r.clone(),
        }),
        "http_challenge" => Box::new(HttpChallenge {
            settings: r.clone(),
            random: r.clone(),
            outbound: r.clone(),
        }),
        "k8s_psat" => Box::new(K8sPsat {
            settings: r.clone(),
            deployment: r.clone(),
            outbound: r.clone(),
        }),
        "aws_iid" => Box::new(AwsIid::new(
            r.clone(),
            r.clone(),
            r.clone(),
            clouds.then(|| r.clone() as Arc<dyn AwsApi>),
        )),
        "gcp_iit" => Box::new(GcpIit::new(
            r.clone(),
            r.clone(),
            r.clone(),
            r.clone(),
            clouds.then(|| r.clone() as Arc<dyn GcpApi>),
        )),
        "azure_imds" => Box::new(AzureImds::new(
            r.clone(),
            r.clone(),
            r.clone(),
            r.clone(),
            clouds.then(|| r.clone() as Arc<dyn AzureApi>),
        )),
        other => panic!("{other}"),
    }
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

/// Where the words after a marker are a runtime's or a library's own.
fn cut(result: &Json) -> Json {
    let mut out = result.clone();
    if let Some(text) = out["message"].as_str() {
        for marker in [
            "is not JSON (",
            "is not configured in this realm: ",
            "calls EC2",
            "activation challenge: ",
            "calls Azure",
            "reads the instance",
            "signature verification failed: ",
            "instance identity cryptographic signature: ",
            "retrieve Google's certificates: ",
            "identity token signature: ",
            "unable to lookup tenant ID: ",
            "failed to validate attested document: ",
        ] {
            let sentence = |text: &str| {
                let at = text.find(marker)? + marker.len();
                // Words of ours are compared whole.
                let own = [
                    "cluster",
                    "spiffe.",
                    "no Co",
                    "failed to",
                    "missing",
                    "certificate chain",
                    "signing",
                ];
                let rest = &text[at..];
                let theirs = !own.iter().any(|o| rest.starts_with(o));
                theirs.then(|| text[..at].to_string())
            };
            if let Some(short) = sentence(text) {
                out["message"] = json!(short);
                break;
            }
        }
    }
    out
}

/// A challenge as JSON, without what a TPM's owner alone can check.
fn challenge_of(kind: &str, v: &Json) -> Json {
    if v.is_null() {
        return Json::Null;
    }
    let bytes = unb64(v);
    let Ok(mut read) = serde_json::from_slice::<Json>(&bytes) else {
        return json!(String::from_utf8(bytes).unwrap());
    };
    if kind == "tpm_devid" {
        for member in ["Credential", "Secret"] {
            let held = unb64(&read["CredActivation"][member]);
            read["CredActivation"][member] = json!(held.len());
        }
    }
    read
}

#[tokio::test]
async fn an_agent_is_attested_as_nodes_attests_it() {
    let Some(v) = vectors() else { return };
    let mut t = Tally::new("attestation");
    let mut unmarked = 0;
    for case in rows(&v["attestation"]["cases"]) {
        let kind = s(&case["type"]);
        let name = format!("{kind}: {}", s(&case["name"]));
        let replay = Arc::new(Replay::of(case));
        let payload = unb64(&case["payload"]);
        let ctx = Context {
            payload: &payload,
            trust_domain: s(&case["trustDomain"]),
            client_ip: s(&case["clientIp"]),
            conversation: &*replay,
        };
        let got = attestor(&replay).attest(&ctx).await;
        let node = &case["result"];
        if !node["unmarked"].is_null() {
            unmarked += 1;
            assert!(got.is_err(), "{name}: {}", node["unmarked"]);
            continue;
        }
        t.same(&name, &cut(&result_json(&got)), &cut(node));
        let sent = replay.challenge.lock().unwrap().clone();
        let sent = challenge_of(kind, &sent);
        t.same(&name, &sent, &challenge_of(kind, &case["challenge"]));
        let wrong = replay.wrong.lock().unwrap().clone();
        t.same(&name, &json!(wrong), &json!([]));
        let left = replay.exchanges.lock().unwrap().len();
        t.same(&name, &json!(left), &json!(0));
        let calls = replay.cloud_calls.lock().unwrap().clone();
        t.same(&name, &json!(calls), &case["cloudCalls"]);
        let fetched = replay.fetched.lock().unwrap().clone();
        let mut node = case["fetch"].clone();
        if let Some(node) = node.as_object_mut() {
            node.remove("why");
            node.remove("body");
        }
        t.same(&name, &fetched, &node);
    }
    eprintln!("{unmarked} refused by Node with an error nobody marked");
    t.finish(1500);
}

#[test]
fn a_tpm_area_reads_as_nodes() {
    let Some(v) = vectors() else { return };
    let mut t = Tally::new("tpm");
    for row in rows(&v["attestation"]["tpm"]) {
        let name = s(&row["area"]);
        let read = TpmPublic::decode(&unb64(&row["area"]));
        let why = read.as_ref().err().cloned().unwrap_or_default();
        t.same(name, &json!(why), &row["why"]);
        let Ok(area) = read else { continue };
        let node = &row["name"]["value"];
        let got = area.name().ok().map(|n| STANDARD.encode(n));
        t.same(name, &json!(got), node);
        let node = &row["spki"]["value"];
        let got = area.key().ok().map(|k| STANDARD.encode(k.spki));
        t.same(name, &json!(got), node);
    }
    t.finish(100);
}

#[test]
fn a_container_is_read_as_nodes() {
    let Some(v) = vectors() else { return };
    let mut t = Tally::new("cgroups");
    for row in rows(&v["attestation"]["cgroups"]) {
        let text = s(&row["text"]);
        t.same(text, &json!(workload::cgroup_paths(text)), &row["paths"]);
        for (member, with_pod) in [("pod", true), ("plain", false)] {
            let got = match workload::container_info(text, with_pod) {
                Ok(i) => json!({ "podUid": i.pod_uid,
                                 "containerId": i.container_id }),
                Err(why) => json!({ "why": why }),
            };
            t.same(text, &got, &row[member]);
        }
    }
    t.finish(70);
}

struct Types(&'static str);

impl Settings for Types {
    fn value(&self, key: &str) -> Json {
        match key {
            "spiffe.attestationChallengeTimeout" => json!(30),
            _ => json!(self.0),
        }
    }
}

struct Named(&'static str);

#[async_trait]
impl NodeAttestor for Named {
    fn kind(&self) -> &'static str {
        self.0
    }
    fn verifies(&self) -> &'static str {
        "nothing"
    }
    async fn attest(&self, _: &Context<'_>) -> Result<Attested, Refusal> {
        unreachable!()
    }
}

#[test]
fn a_type_nobody_configured_has_no_attestor() {
    let mut table = NodeAttestation::default();
    table.register(Box::new(Named("x509pop"))).unwrap();
    table.register(Box::new(Named("join_token"))).unwrap();
    assert!(table.register(Box::new(Named("x509pop"))).is_err());
    let settings = Types(" x509pop ,nosuch,");
    assert_eq!(table.known(), ["join_token", "x509pop"]);
    assert_eq!(table.enabled(&settings), ["x509pop"]);
    assert!(table.attestor_for(&settings, "x509pop").is_some());
    for kind in ["join_token", "nosuch", "", " x509pop", "X509pop"] {
        assert!(table.attestor_for(&settings, kind).is_none(), "{kind}");
    }
    assert!(table.attestor_for(&Types(""), "x509pop").is_none());
    let state = table.state(&settings);
    assert_eq!(state["unknownConfigured"], json!(["nosuch"]));
    assert_eq!(state["challengeTimeoutSeconds"], 30);
    assert_eq!(state["attestors"][0]["enabled"], false);
}
