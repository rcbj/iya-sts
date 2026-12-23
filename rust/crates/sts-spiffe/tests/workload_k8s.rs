// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The `k8s` workload attestor over a kubelet of the test's own
//! (`tests/spiffe_workload_attestation.js`'s cases, and the broker's).

#![allow(clippy::unwrap_used)] // tests

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use serde_json::{json, Value as Json};
use sts_spiffe::ports::{
    Deployment, Outbound, OutboundAnswer, OutboundAsk, Settings,
};
use sts_spiffe::workload::ContainerInfo;
use sts_spiffe::workload_k8s::{K8sPods, PodReference, Resolved};

const UID: &str = "0a0b0c0d-1e1f-4a2b-8c3d-4e5f60718293";
const CONTAINER: &str = "c1";

#[derive(Default)]
struct World {
    settings: HashMap<&'static str, Json>,
    files: HashMap<&'static str, &'static str>,
    env: HashMap<&'static str, &'static str>,
    assigned: Option<&'static str>,
    /// The kubelet's answers, the last of them for good.
    lists: Mutex<Vec<Json>>,
    asked: Mutex<Vec<(String, OutboundAsk)>>,
}

impl Settings for World {
    fn value(&self, key: &str) -> Json {
        self.settings.get(key).cloned().unwrap_or(Json::Null)
    }
}

impl Deployment for World {
    fn env(&self, name: &str) -> String {
        self.env.get(name).copied().unwrap_or("").into()
    }
    fn read_named_file(&self, path: &str) -> Result<String, String> {
        let held = self.files.get(path).ok_or("no such file")?;
        Ok(held.to_string())
    }
    fn assigned_ca(&self, _use_case: &str) -> Option<String> {
        self.assigned.map(str::to_string)
    }
}

#[async_trait]
impl Outbound for World {
    async fn request(
        &self,
        url: &str,
        ask: OutboundAsk,
    ) -> Result<OutboundAnswer, String> {
        self.asked.lock().unwrap().push((url.into(), ask));
        let body = if url.contains("/namespaces/") {
            json!({ "metadata": { "labels": { "team": "blue" } } })
        } else {
            let mut lists = self.lists.lock().unwrap();
            match lists.len() {
                0 => return Err("it is down".into()),
                1 => lists[0].clone(),
                _ => lists.remove(0),
            }
        };
        Ok(OutboundAnswer {
            body: body.to_string().into_bytes(),
            ..OutboundAnswer::default()
        })
    }
    async fn http_challenge(
        &self,
        _: &str,
        _: u16,
        _: &str,
    ) -> Result<Vec<u8>, String> {
        Err("not asked".into())
    }
    async fn lookup(&self, _: &str) -> Result<Vec<String>, String> {
        Err("not asked".into())
    }
}

fn pod(name: &str, uid: &str) -> Json {
    json!({
        "metadata": { "name": name, "namespace": "shop", "uid": uid,
            "labels": { "app": "web" },
            "ownerReferences": [
                { "kind": "StatefulSet", "name": "web", "uid": "o1" }] },
        "spec": { "serviceAccountName": "web-sa", "nodeName": "node-1" },
        "status": { "containerStatuses": [
            { "name": "main", "image": "app:1", "imageID": "app@sha256:1",
              "containerID": format!("containerd://{CONTAINER}") }] },
    })
}

fn list(pods: &[Json]) -> Json {
    json!({ "items": pods })
}

fn over(world: World) -> (Arc<World>, K8sPods) {
    let world = Arc::new(world);
    let pods = K8sPods {
        settings: world.clone(),
        deployment: world.clone(),
        outbound: world.clone(),
        pause: |_| Box::pin(async {}),
    };
    (world, pods)
}

fn container() -> ContainerInfo {
    ContainerInfo {
        pod_uid: UID.into(),
        container_id: CONTAINER.into(),
    }
}

const POD: [&str; 12] = [
    "sa:web-sa",
    "ns:shop",
    "node-name:node-1",
    "pod-uid:0a0b0c0d-1e1f-4a2b-8c3d-4e5f60718293",
    "pod-name:web-0",
    "pod-image-count:1",
    "pod-init-image-count:0",
    "pod-image:app@sha256:1",
    "pod-image:app:1",
    "pod-label:app:web",
    "pod-owner:StatefulSet:web",
    "pod-owner-uid:StatefulSet:o1",
];

#[tokio::test]
async fn a_container_is_waited_for_and_told_with_its_pod() {
    let (world, pods) = over(World {
        settings: HashMap::from([
            ("spiffe.k8sKubeletReadOnlyPort", json!(10255)),
            ("spiffe.k8sMaxPollAttempts", json!(3)),
        ]),
        lists: Mutex::new(vec![list(&[]), list(&[pod("web-0", UID)])]),
        ..World::default()
    });
    let got = pods.attest(&container()).await.unwrap();
    let mut wanted = POD.to_vec();
    wanted.extend([
        "container-name:main",
        "container-image:app@sha256:1",
        "container-image:app:1",
    ]);
    assert_eq!(got, wanted);
    let asked = world.asked.lock().unwrap();
    assert_eq!(asked.len(), 2);
    assert_eq!(asked[0].0, "http://127.0.0.1:10255/pods");
    assert!(asked[0].1.loopback_http);
}

#[tokio::test]
async fn what_no_pod_or_two_pods_hold_is_refused() {
    let settings = HashMap::from([("spiffe.k8sMaxPollAttempts", json!(2))]);
    let elsewhere = pod("web-1", "another");
    let (world, pods) = over(World {
        settings: settings.clone(),
        lists: Mutex::new(vec![list(std::slice::from_ref(&elsewhere))]),
        ..World::default()
    });
    let why = pods.attest(&container()).await.unwrap_err();
    assert_eq!(why, "no selectors found after max poll attempts");
    assert_eq!(world.asked.lock().unwrap().len(), 2);
    // Its pod is not known from its cgroup, and two claim the container.
    let (_, pods) = over(World {
        lists: Mutex::new(vec![list(&[pod("web-0", UID), elsewhere])]),
        ..World::default()
    });
    let of = ContainerInfo {
        pod_uid: String::new(),
        ..container()
    };
    let why = pods.attest(&of).await.unwrap_err();
    assert_eq!(why, "two pods found with same container Id");
    // In no container: nothing is asked, and nothing is said.
    let (world, pods) = over(World::default());
    let none = pods.attest(&ContainerInfo::default()).await;
    assert_eq!(none, Ok(vec![]));
    assert!(world.asked.lock().unwrap().is_empty());
    let why = pods.attest(&container()).await.unwrap_err();
    assert_eq!(why, "unable to get pod list from the kubelet: it is down");
}

#[tokio::test]
async fn the_kubelet_is_asked_as_the_settings_say() {
    let token = "/var/run/secrets/kubernetes.io/serviceaccount/token";
    let ca = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt";
    let files = HashMap::from([
        (token, "t0\n"),
        (ca, "CA"),
        ("/c", "CERT"),
        ("/k", "KEY"),
    ]);
    let ask = async |settings: &[(&'static str, Json)], env, assigned| {
        let (world, pods) = over(World {
            settings: settings.iter().cloned().collect(),
            files: files.clone(),
            env,
            assigned,
            lists: Mutex::new(vec![list(&[pod("web-0", UID)])]),
            ..World::default()
        });
        pods.attest(&container()).await.unwrap();
        let mut asked = world.asked.lock().unwrap();
        asked.remove(0)
    };
    let (url, one) = ask(&[], HashMap::new(), None).await;
    assert_eq!(url, "https://127.0.0.1:10250/pods");
    assert!(one.chain_only && one.kubelet && !one.loopback_http);
    assert_eq!(one.headers, [("Authorization", "Bearer t0".to_string())]);
    assert_eq!(one.ca, "CA");
    let env = HashMap::from([("MY_NODE_NAME", "node-1")]);
    let own = [
        ("spiffe.k8sKubeletSecurePort", json!(1234)),
        ("spiffe.k8sCertificateFile", json!("/c")),
        ("spiffe.k8sPrivateKeyFile", json!("/k")),
    ];
    let (url, one) = ask(&own, env, Some("ASSIGNED")).await;
    assert_eq!(url, "https://node-1:1234/pods");
    assert!(!one.chain_only && one.headers.is_empty());
    assert_eq!(one.identity, Some(("CERT".into(), "KEY".into())));
    assert_eq!(one.ca, "ASSIGNED");
    let own = [("spiffe.k8sUseAnonymousAuthentication", json!(true))];
    let (_, one) = ask(&own, HashMap::new(), None).await;
    assert!(one.headers.is_empty() && one.identity.is_none());
}

#[tokio::test]
async fn a_reference_is_to_a_pod_of_this_node() {
    let (world, pods) = over(World {
        settings: HashMap::from([(
            "spiffe.k8sEnableNamespaceLabels",
            json!(true),
        )]),
        env: HashMap::from([("KUBERNETES_SERVICE_HOST", "fd00::1")]),
        lists: Mutex::new(vec![list(&[pod("web-0", UID)])]),
        ..World::default()
    });
    let ask = async |uid: &str, namespace: &str, name: &str| {
        let of = PodReference {
            uid: uid.into(),
            namespace: namespace.into(),
            name: name.into(),
        };
        pods.attest_reference(&of).await.unwrap()
    };
    let mut values: Vec<String> = POD.map(str::to_string).to_vec();
    values.push("ns-label:team:blue".into());
    let found = Resolved::Pod {
        uid: UID.into(),
        values,
    };
    assert_eq!(ask(UID, "", "").await, found);
    assert_eq!(ask("", "shop", "web-0").await, found);
    assert_eq!(ask(UID, "shop", "web-0").await, found);
    let url = world.asked.lock().unwrap()[1].0.clone();
    assert_eq!(url, "https://[fd00::1]:443/api/v1/namespaces/shop");
    let gone = |why: &str| Resolved::NotHere(why.into());
    assert_eq!(
        ask("x", "", "").await,
        gone("pod with UID x not found on agent node")
    );
    assert_eq!(
        ask("", "bank", "web-0").await,
        gone("pod bank/web-0 not found on agent node")
    );
    assert_eq!(
        ask("x", "shop", "web-0").await,
        gone(&format!("pod shop/web-0 has UID {UID}, expected x"))
    );
}
