// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `k8s_psat` (`spiffe/spiffe_attestor_k8s_psat.ts`): a projected service
//! account token, which the cluster's own TokenReview authenticates, for an
//! allowed service account and bound to a pod that still exists.

use std::sync::Arc;

use async_trait::async_trait;
use serde_json::{json, Map, Value as Json};
use sts_core::errors::codes;

use super::{
    object, quoted, selectors, Attested, Context, NodeAttestor, Refusal, Status,
};
use crate::id::SpiffeId;
use crate::js;
use crate::ports::{text, Deployment, Outbound, OutboundAsk, Settings};

const IN_CLUSTER: &str = "/var/run/secrets/kubernetes.io/serviceaccount";

/// `K8sPsatAttestor`.
pub struct K8sPsat {
    pub settings: Arc<dyn Settings>,
    pub deployment: Arc<dyn Deployment>,
    pub outbound: Arc<dyn Outbound>,
}

/// How a cluster's API server is reached.
struct Reach {
    base: String,
    ca: String,
    token: String,
}

/// A list in a cluster's configuration, empty where there is none.
fn keys(cluster: &Json, member: &str) -> Result<Vec<String>, String> {
    match &cluster[member] {
        Json::Array(list) => {
            Ok(list.iter().map(|one| js::string(Some(one))).collect())
        }
        other if !js::truthy(other) => Ok(Vec::new()),
        _ => Err(format!("{member} is not a list")),
    }
}

/// `clusters()`.
fn clusters(settings: &dyn Settings) -> Result<Map<String, Json>, String> {
    let raw = text(settings, "spiffe.k8sPsatClusters");
    let raw = js::trim(&raw);
    if raw.is_empty() {
        return Err("spiffe.k8sPsatClusters names no cluster".into());
    }
    let parsed: Json = serde_json::from_str(raw)
        .map_err(|e| format!("spiffe.k8sPsatClusters is not JSON ({e})"))?;
    let Json::Object(clusters) = parsed else {
        return Err("spiffe.k8sPsatClusters is not an object from cluster \
                    name to its configuration"
            .into());
    };
    for (name, one) in &clusters {
        let allowed = one["serviceAccountAllowList"].as_array();
        if allowed.is_none_or(Vec::is_empty) {
            return Err(format!(
                "cluster \"{name}\" configuration must have at least one \
                 service account allowed"
            ));
        }
        for member in ["allowedNodeLabelKeys", "allowedPodLabelKeys"] {
            keys(one, member)
                .map_err(|why| format!("cluster \"{name}\": {why}"))?;
        }
    }
    Ok(clusters)
}

impl K8sPsat {
    fn reach(&self, cluster: &Json) -> Result<Reach, String> {
        let said = |member: &str| js::text_or_empty(&cluster[member]);
        let mut base = said("apiServer").trim_end_matches('/').to_string();
        let own_ca = said("caFile");
        let (mut ca_file, mut token_file) = (own_ca.clone(), said("tokenFile"));
        if base.is_empty() {
            let host = self.deployment.env("KUBERNETES_SERVICE_HOST");
            let port = self.deployment.env("KUBERNETES_SERVICE_PORT");
            if host.is_empty() {
                return Err("no apiServer is configured and this process is \
                            not running in a cluster (KUBERNETES_SERVICE_HOST \
                            is not set)"
                    .into());
            }
            let port = if port.is_empty() { "443" } else { &port };
            base = if host.contains(':') {
                format!("https://[{host}]:{port}")
            } else {
                format!("https://{host}:{port}")
            };
            if ca_file.is_empty() {
                ca_file = format!("{IN_CLUSTER}/ca.crt");
            }
            if token_file.is_empty() {
                token_file = format!("{IN_CLUSTER}/token");
            }
        }
        let assigned = if own_ca.is_empty() {
            self.deployment.assigned_ca("outbound-k8s-api")
        } else {
            None
        };
        let read = |file: &str| match file {
            "" => Ok(String::new()),
            file => self.deployment.read_named_file(file),
        };
        let ca = match assigned {
            Some(ca) => ca,
            None => read(&ca_file)?,
        };
        let token = js::trim(&read(&token_file)?).to_string();
        Ok(Reach { base, ca, token })
    }

    async fn api(
        &self,
        reach: &Reach,
        method: &'static str,
        path: &str,
        body: Option<Json>,
    ) -> Result<Json, String> {
        let mut headers = vec![("Accept", "application/json".to_string())];
        if !reach.token.is_empty() {
            headers.push(("Authorization", format!("Bearer {}", reach.token)));
        }
        if body.is_some() {
            headers.push(("Content-Type", "application/json".to_string()));
        }
        let ask = OutboundAsk {
            method,
            headers,
            body: body.map(|b| b.to_string()),
            ca: reach.ca.clone(),
            ..OutboundAsk::default()
        };
        let url = format!("{}{path}", reach.base);
        let answer = self
            .outbound
            .request(&url, ask)
            .await
            .map_err(|why| format!("{method} {path}: {why}"))?;
        serde_json::from_slice(&answer.body)
            .map_err(|_| format!("{method} {path} did not answer JSON"))
    }
}

#[async_trait]
impl NodeAttestor for K8sPsat {
    // A hot path, a constant: no span.
    fn kind(&self) -> &'static str {
        "k8s_psat"
    }

    // A hot path, a constant: no span.
    fn verifies(&self) -> &'static str {
        "A projected service account token the cluster's own TokenReview \
         authenticates, for an allowed service account, bound to a pod that \
         still exists."
    }

    #[tracing::instrument(level = "debug", skip_all)]
    async fn attest(&self, ctx: &Context<'_>) -> Result<Attested, Refusal> {
        let configured = clusters(&*self.settings).map_err(|why| {
            Refusal::new(
                codes::STS_SPIFFE_0085,
                Status::FailedPrecondition,
                format!("k8s_psat is not configured in this realm: {why}."),
            )
        })?;
        let data = object(ctx.payload).ok_or_else(|| {
            Refusal::new(
                codes::STS_SPIFFE_0086,
                Status::InvalidArgument,
                "failed to unmarshal data payload",
            )
        })?;
        let name = js::text_or_empty(&data["cluster"]);
        let token = js::text_or_empty(&data["token"]);
        let bad = |why: String| {
            Refusal::new(codes::STS_SPIFFE_0102, Status::InvalidArgument, why)
        };
        if name.is_empty() || token.is_empty() {
            let what = if name.is_empty() { "cluster" } else { "token" };
            return Err(bad(format!("missing {what} in attestation data")));
        }
        let cluster = configured.get(&name).ok_or_else(|| {
            bad(format!("not configured for cluster \"{name}\""))
        })?;
        let internal = |why: String| {
            Refusal::new(codes::STS_SPIFFE_0099, Status::Internal, why)
        };
        let denied = |code, why: String| {
            Refusal::new(code, Status::PermissionDenied, why)
        };
        let unreviewed = |why: String| {
            internal(format!(
                "unable to validate token with TokenReview API for cluster \
                 \"{name}\": {why}"
            ))
        };
        let audience = match cluster["audience"].as_array() {
            Some(list) => list.clone(),
            None => vec![json!("spire-server")],
        };
        let reach = self.reach(cluster).map_err(unreviewed)?;
        let ask = json!({
            "apiVersion": "authentication.k8s.io/v1", "kind": "TokenReview",
            "spec": { "token": token, "audiences": audience },
        });
        let path = "/apis/authentication.k8s.io/v1/tokenreviews";
        let review = self
            .api(&reach, "POST", path, Some(ask))
            .await
            .map_err(unreviewed)?;
        let reviewed = &review["status"];
        if js::truthy(&reviewed["error"]) {
            return Err(unreviewed(format!(
                "service account token validation failed: {}",
                js::string(Some(&reviewed["error"]))
            )));
        }
        let answered = reviewed["audiences"].as_array();
        let elsewhere = !audience.is_empty()
            && answered.is_some_and(|list| {
                !list.is_empty() && !list.iter().any(|a| audience.contains(a))
            });
        if !js::truthy(&reviewed["authenticated"]) || elsewhere {
            return Err(denied(
                codes::STS_SPIFFE_0100,
                format!(
                    "token not authenticated according to TokenReview API for \
                     cluster \"{name}\""
                ),
            ));
        }
        let user = &reviewed["user"];
        let username = js::text_or_empty(&user["username"]);
        let parts: Vec<&str> = username.split(':').collect();
        let (namespace, account) = match parts.as_slice() {
            [_, _, ns, sa] if !ns.is_empty() && !sa.is_empty() => (*ns, *sa),
            _ => {
                return Err(internal(format!(
                    "failed to parse username from token review status for \
                     cluster \"{name}\": unexpected username format: {}",
                    quoted(&user["username"])
                )))
            }
        };
        let who = format!("{namespace}:{account}");
        let allowed = cluster["serviceAccountAllowList"]
            .as_array()
            .is_some_and(|list| list.iter().any(|a| a == who.as_str()));
        if !allowed {
            return Err(denied(
                codes::STS_SPIFFE_0101,
                format!(
                    "\"{who}\" is not an allowed service account for cluster \
                     \"{name}\""
                ),
            ));
        }
        let bound = |member: &str, what: &str| {
            let key = format!("authentication.kubernetes.io/{member}");
            match user["extra"][&key].as_array().map(Vec::as_slice) {
                Some([one]) if js::truthy(one) => Ok(js::string(Some(one))),
                _ => Err(internal(format!(
                    "failed to get pod {what} from token review status for \
                     cluster \"{name}\": the token is not bound to exactly \
                     one pod"
                ))),
            }
        };
        let pod_name = bound("pod-name", "name")?;
        let pod_uid = bound("pod-uid", "UID")?;
        let encode = js::encode_uri_component;
        let path = format!(
            "/api/v1/namespaces/{}/pods/{}",
            encode(namespace),
            encode(&pod_name)
        );
        let pod =
            self.api(&reach, "GET", &path, None).await.map_err(|why| {
                internal(format!(
                    "failed to get pod from k8s API server for cluster \
                     \"{name}\": {why}"
                ))
            })?;
        if js::text_or_empty(&pod["metadata"]["uid"]) != pod_uid {
            return Err(denied(
                codes::STS_SPIFFE_0101,
                format!(
                    "pod UID mismatch for pod \"{pod_name}\" in cluster \
                     \"{name}\": token bound to pod UID \"{pod_uid}\""
                ),
            ));
        }
        let node_name = js::text_or_empty(&pod["spec"]["nodeName"]);
        let path = format!("/api/v1/nodes/{}", encode(&node_name));
        let node =
            self.api(&reach, "GET", &path, None).await.map_err(|why| {
                internal(format!(
                    "failed to get node from k8s API server for cluster \
                     \"{name}\": {why}"
                ))
            })?;
        let node_uid = js::text_or_empty(&node["metadata"]["uid"]);
        if node_uid.is_empty() {
            return Err(internal(format!(
                "node UID is empty for cluster \"{name}\""
            )));
        }
        let host_ip = js::text_or_empty(&pod["status"]["hostIP"]);
        let mut values = vec![
            format!("cluster:{name}"),
            format!("agent_ns:{namespace}"),
            format!("agent_sa:{account}"),
            format!("agent_pod_name:{pod_name}"),
            format!("agent_pod_uid:{pod_uid}"),
            format!("agent_node_ip:{host_ip}"),
            format!("agent_node_name:{node_name}"),
            format!("agent_node_uid:{node_uid}"),
        ];
        for (prefix, member, of) in [
            ("agent_node_label", "allowedNodeLabelKeys", &node),
            ("agent_pod_label", "allowedPodLabelKeys", &pod),
        ] {
            let labels = of["metadata"]["labels"].as_object();
            for key in keys(cluster, member).map_err(internal)? {
                if let Some(value) = labels.and_then(|l| l.get(&key)) {
                    let value = js::string(Some(value));
                    values.push(format!("{prefix}:{key}:{value}"));
                }
            }
        }
        let suffix = if js::truthy(&cluster["usePodUidForAgentId"]) {
            format!("pod/{pod_uid}")
        } else {
            node_uid
        };
        let agent_id = SpiffeId::make(
            ctx.trust_domain,
            &format!("/spire/agent/k8s_psat/{name}/{suffix}"),
        )
        .map_err(|_| {
            Refusal::new(
                codes::STS_SPIFFE_0095,
                Status::Internal,
                format!(
                    "failed to make an agent SPIFFE ID from cluster \"{name}\""
                ),
            )
        })?
        .id;
        Ok(Attested {
            agent_id,
            selectors: selectors(self.kind(), values),
            can_reattest: true,
            method: "agent attestation (k8s_psat)".into(),
            note: format!(
                "attested by a projected service account token the \"{name}\" \
                 cluster authenticated, for pod {namespace}/{pod_name}"
            ),
            evidence: None,
        })
    }
}
