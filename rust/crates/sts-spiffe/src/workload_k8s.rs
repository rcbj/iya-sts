// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE `k8s` WORKLOAD ATTESTOR (`spiffe/spiffe_workload_attestor_k8s.ts`),
//! after SPIRE's: the pod and the container a process runs in, as the pod
//! list of this node's kubelet has them; and a pod a broker refers to, found
//! in the same list and nowhere else (SPIRE's `agent_node` scope).
//!
//! The kubelet's address is the administrator's. Its certificate is verified
//! by its CA, by the chain alone where no node name is configured, because
//! it names the node and not 127.0.0.1.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use serde_json::Value as Json;

use crate::js;
use crate::ports::{
    number, on, text, Deployment, Outbound, OutboundAsk, Settings,
};
use crate::workload::ContainerInfo;

const IN_CLUSTER: &str = "/var/run/secrets/kubernetes.io/serviceaccount";
/// Where a kubelet serves its authenticated API.
const SECURE_PORT: i64 = 10250;

/// `K8sWorkloadAttestor.VERIFIES`.
pub const VERIFIES: &str = "The Kubernetes pod and container the caller's \
     process runs in, as the node's kubelet reports them.";

/// A pod as a broker refers to it: by its UID, or by namespace and name, or
/// by both, which then have to be of one pod.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PodReference {
    pub uid: String,
    pub namespace: String,
    pub name: String,
}

/// What a reference was resolved to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Resolved {
    Pod { uid: String, values: Vec<String> },
    NotHere(String),
}

/// Waits this many milliseconds.
pub type Pause = fn(u64) -> Pin<Box<dyn Future<Output = ()> + Send>>;

/// `K8sWorkloadAttestor`.
#[derive(Clone)]
pub struct K8sPods {
    pub settings: Arc<dyn Settings>,
    pub deployment: Arc<dyn Deployment>,
    pub outbound: Arc<dyn Outbound>,
    pub pause: Pause,
}

fn rows(list: &Json) -> &[Json] {
    list.as_array().map_or(&[], Vec::as_slice)
}

/// `imagesOf()`: every image and image id, once.
fn images<'a>(statuses: impl IntoIterator<Item = &'a Json>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for one in statuses {
        for member in ["imageID", "image"] {
            let image = js::text_or_empty(&one[member]);
            if !out.contains(&image) {
                out.push(image);
            }
        }
    }
    out
}

/// `podSelectors()`.
fn pod_selectors(pod: &Json) -> Vec<String> {
    let (meta, status) = (&pod["metadata"], &pod["status"]);
    let containers = rows(&status["containerStatuses"]);
    let inits = rows(&status["initContainerStatuses"]);
    let said = |value: &Json| js::text_or_empty(value);
    let mut out = vec![
        format!("sa:{}", said(&pod["spec"]["serviceAccountName"])),
        format!("ns:{}", said(&meta["namespace"])),
        format!("node-name:{}", said(&pod["spec"]["nodeName"])),
        format!("pod-uid:{}", said(&meta["uid"])),
        format!("pod-name:{}", said(&meta["name"])),
        format!("pod-image-count:{}", containers.len()),
        format!("pod-init-image-count:{}", inits.len()),
    ];
    let named = |what: &str, list: &[Json]| -> Vec<String> {
        let all = images(list).into_iter();
        all.map(|image| format!("{what}:{image}")).collect()
    };
    out.extend(named("pod-image", containers));
    out.extend(named("pod-init-image", inits));
    out.extend(labels("pod-label", &meta["labels"]));
    for owner in rows(&meta["ownerReferences"]) {
        let of = |member: &str| js::string(owner.get(member));
        let kind = of("kind");
        out.push(format!("pod-owner:{kind}:{}", of("name")));
        out.push(format!("pod-owner-uid:{kind}:{}", of("uid")));
    }
    out
}

fn labels(what: &str, labels: &Json) -> Vec<String> {
    let held = labels.as_object().into_iter().flatten();
    held.map(|(key, value)| format!("{what}:{key}:{}", js::string(Some(value))))
        .collect()
}

/// `containerStatus()`: a container id is written `containerd://<id>`.
fn container<'a>(pod: &'a Json, id: &str) -> Option<&'a Json> {
    let status = &pod["status"];
    rows(&status["containerStatuses"])
        .iter()
        .chain(rows(&status["initContainerStatuses"]))
        .find(|one| {
            js::text_or_empty(&one["containerID"])
                .split_once("://")
                .is_some_and(|(_, held)| held == id)
        })
}

impl K8sPods {
    fn set(&self, key: &str) -> String {
        text(&*self.settings, key)
    }

    /// `readOptional()`.
    fn optional(&self, path: &str) -> String {
        self.deployment.read_named_file(path).unwrap_or_else(|why| {
            tracing::debug!("spiffe: {path} is not read: {why}");
            String::new()
        })
    }

    /// `kubeletCa()` and `apiServerCa()`: the truststores a use case is
    /// assigned, or the file.
    fn ca(&self, use_case: &str, file: &str) -> String {
        self.deployment
            .assigned_ca(use_case)
            .unwrap_or_else(|| self.optional(file))
    }

    fn token(&self, file: &str) -> Option<(&'static str, String)> {
        let token = js::trim(&self.optional(file)).to_string();
        (!token.is_empty())
            .then(|| ("Authorization", format!("Bearer {token}")))
    }

    /// `podList()`.
    async fn pods(&self) -> Result<Vec<Json>, String> {
        let read_only =
            number(&*self.settings, "spiffe.k8sKubeletReadOnlyPort");
        let or = |set: String, other: &str| {
            if set.is_empty() {
                other.to_string()
            } else {
                set
            }
        };
        let (url, ask) = if read_only == 0 {
            let mut node = self.set("spiffe.k8sNodeName");
            if node.is_empty() {
                let env = self.set("spiffe.k8sNodeNameEnv");
                node = self.deployment.env(&or(env, "MY_NODE_NAME"));
            }
            let port =
                match number(&*self.settings, "spiffe.k8sKubeletSecurePort") {
                    0 => SECURE_PORT,
                    port => port,
                };
            let certificate = self.set("spiffe.k8sCertificateFile");
            let anonymous =
                on(&*self.settings, "spiffe.k8sUseAnonymousAuthentication");
            let mut ask = OutboundAsk {
                chain_only: node.is_empty(),
                kubelet: true,
                ..OutboundAsk::default()
            };
            if !certificate.is_empty() {
                let key = self.set("spiffe.k8sPrivateKeyFile");
                let (cert, key) =
                    (self.optional(&certificate), self.optional(&key));
                if !cert.is_empty() && !key.is_empty() {
                    ask.identity = Some((cert, key));
                }
            } else if !anonymous {
                let file = self.set("spiffe.k8sTokenFile");
                let file = or(file, &format!("{IN_CLUSTER}/token"));
                ask.headers.extend(self.token(&file));
            }
            let file = self.set("spiffe.k8sKubeletCaFile");
            let file = or(file, &format!("{IN_CLUSTER}/ca.crt"));
            ask.ca = self.ca("outbound-kubelet", &file);
            let node = or(node, "127.0.0.1");
            (format!("https://{node}:{port}/pods"), ask)
        } else {
            let ask = OutboundAsk {
                loopback_http: true,
                ..OutboundAsk::default()
            };
            (format!("http://127.0.0.1:{read_only}/pods"), ask)
        };
        let answer = self.outbound.request(&url, ask).await.map_err(|why| {
            format!("unable to get pod list from the kubelet: {why}")
        })?;
        let mut read: Json = serde_json::from_slice(&answer.body)
            .map_err(|e| format!("the kubelet did not answer JSON: {e}"))?;
        Ok(match read["items"].take() {
            Json::Array(pods) => pods,
            _ => Vec::new(),
        })
    }

    /// `namespaceLabels()`, where the realm asks for them: from the API
    /// server of the cluster this process runs in.
    async fn with_namespace_labels(
        &self,
        pod: &Json,
        mut values: Vec<String>,
    ) -> Result<Vec<String>, String> {
        if !on(&*self.settings, "spiffe.k8sEnableNamespaceLabels") {
            return Ok(values);
        }
        let namespace = js::text_or_empty(&pod["metadata"]["namespace"]);
        let host = self.deployment.env("KUBERNETES_SERVICE_HOST");
        if host.is_empty() {
            return Err("unable to get namespace labels: not running in a \
                        cluster"
                .into());
        }
        let host = if host.contains(':') {
            format!("[{host}]")
        } else {
            host
        };
        let port = match self.deployment.env("KUBERNETES_SERVICE_PORT") {
            none if none.is_empty() => "443".to_string(),
            port => port,
        };
        let token = self.token(&format!("{IN_CLUSTER}/token"));
        let ask = OutboundAsk {
            headers: token.into_iter().collect(),
            ca: self.ca("outbound-k8s-api", &format!("{IN_CLUSTER}/ca.crt")),
            ..OutboundAsk::default()
        };
        let url = format!(
            "https://{host}:{port}/api/v1/namespaces/{}",
            js::encode_uri_component(&namespace)
        );
        let failed = |why: String| {
            format!("unable to get namespace labels for \"{namespace}\": {why}")
        };
        let answer = self.outbound.request(&url, ask).await.map_err(failed)?;
        let read: Json = serde_json::from_slice(&answer.body)
            .map_err(|e| failed(format!("it did not answer JSON: {e}")))?;
        values.extend(labels("ns-label", &read["metadata"]["labels"]));
        Ok(values)
    }

    /// `attestPodReference()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn attest_reference(
        &self,
        of: &PodReference,
    ) -> Result<Resolved, String> {
        let said = |pod: &Json, m: &str| js::text_or_empty(&pod["metadata"][m]);
        let pods = self.pods().await?;
        let found = pods.iter().find(|pod| {
            if of.name.is_empty() {
                said(pod, "uid") == of.uid
            } else {
                said(pod, "namespace") == of.namespace
                    && said(pod, "name") == of.name
            }
        });
        let Some(pod) = found else {
            return Ok(Resolved::NotHere(if of.name.is_empty() {
                format!("pod with UID {} not found on agent node", of.uid)
            } else {
                let (space, name) = (&of.namespace, &of.name);
                format!("pod {space}/{name} not found on agent node")
            }));
        };
        let uid = said(pod, "uid");
        if !of.uid.is_empty() && uid != of.uid {
            return Ok(Resolved::NotHere(format!(
                "pod {}/{} has UID {uid}, expected {}",
                said(pod, "namespace"),
                said(pod, "name"),
                of.uid
            )));
        }
        let values = pod_selectors(pod);
        let values = self.with_namespace_labels(pod, values).await?;
        Ok(Resolved::Pod { uid, values })
    }

    /// `attest()` for the container a process was found in. One that has
    /// only just started may not be in the list yet, so it is asked for
    /// again, a bounded number of times.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn attest(
        &self,
        of: &ContainerInfo,
    ) -> Result<Vec<String>, String> {
        if of.container_id.is_empty() {
            return Ok(Vec::new());
        }
        let attempts =
            number(&*self.settings, "spiffe.k8sMaxPollAttempts").max(1);
        let interval =
            number(&*self.settings, "spiffe.k8sPollRetryIntervalMs").max(0);
        for attempt in 1..=attempts {
            let pods = self.pods().await?;
            if let Some((pod, values)) = self.holding(&pods, of)? {
                return self.with_namespace_labels(pod, values).await;
            }
            if attempt < attempts {
                (self.pause)(interval.unsigned_abs()).await;
            }
        }
        Err("no selectors found after max poll attempts".into())
    }

    /// The one pod that holds a container, and what is said of the two.
    fn holding<'a>(
        &self,
        pods: &'a [Json],
        of: &ContainerInfo,
    ) -> Result<Option<(&'a Json, Vec<String>)>, String> {
        let pod_only =
            on(&*self.settings, "spiffe.k8sDisableContainerSelectors");
        let mut found = None;
        for pod in pods {
            let uid = js::string(pod["metadata"].get("uid"));
            if !of.pod_uid.is_empty() && uid != of.pod_uid {
                continue;
            }
            let status = container(pod, &of.container_id);
            if status.is_none() && (of.pod_uid.is_empty() || !pod_only) {
                continue;
            }
            let mut values = pod_selectors(pod);
            if let (Some(status), false) = (status, pod_only) {
                let name = js::string(status.get("name"));
                values.push(format!("container-name:{name}"));
                let all = images([status]).into_iter();
                values.extend(all.map(|i| format!("container-image:{i}")));
            }
            if found.is_some() {
                return Err("two pods found with same container Id".into());
            }
            found = Some((pod, values));
        }
        Ok(found)
    }
}
