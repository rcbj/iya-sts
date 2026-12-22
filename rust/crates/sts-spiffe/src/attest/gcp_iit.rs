// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `gcp_iit` (`spiffe/spiffe_attestor_gcp_iit.ts`): a Compute Engine
//! instance identity token signed by Google, for an allowed project.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use async_trait::async_trait;
use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_crypto::jws::{verify_jws, ClaimChecks, ClaimError, JwtError};
use sts_crypto::keys::{JwsKey, KeyPolicy};
use sts_pki::foreign::node_base64;

use super::{
    agent_from, quoted, selectors, template_of, Attested, Context,
    NodeAttestor, Refusal, Status,
};
use crate::js;
use crate::ports::{
    list, number, on, text, Clock, Deployment, Outbound, OutboundAsk, Settings,
};

const AUDIENCE: &str = "spire-gcp-node-attestor";
const LEEWAY_SECONDS: i64 = 60;

/// Compute Engine, as `gcp_iit` asks it.
#[async_trait]
pub trait GcpApi: Send + Sync {
    /// `instances.get`, in the REST API's own members. `credentials` is a
    /// service-account key, `None` for the ambient ones.
    async fn instance(
        &self,
        credentials: Option<&Json>,
        project: &str,
        zone: &str,
        instance: &str,
    ) -> Result<Json, String>;
}

type Certificates = Arc<BTreeMap<String, String>>;

/// Google's certificates, until when, and where they came from.
#[derive(Default)]
struct Held {
    url: String,
    until_ms: i64,
    certificates: Certificates,
}

/// `GcpIitAttestor`.
pub struct GcpIit {
    settings: Arc<dyn Settings>,
    clock: Arc<dyn Clock>,
    outbound: Arc<dyn Outbound>,
    deployment: Arc<dyn Deployment>,
    api: Option<Arc<dyn GcpApi>>,
    held: Mutex<Held>,
}

impl GcpIit {
    /// The attestor; `api` is `None` in a build with no Google Cloud client.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(
        settings: Arc<dyn Settings>,
        clock: Arc<dyn Clock>,
        outbound: Arc<dyn Outbound>,
        deployment: Arc<dyn Deployment>,
        api: Option<Arc<dyn GcpApi>>,
    ) -> GcpIit {
        GcpIit {
            settings,
            clock,
            outbound,
            deployment,
            api,
            held: Mutex::default(),
        }
    }

    /// `googleCertificates()`: by key id, kept as long as the answer's
    /// `Expires` says, and only for the URL they came from.
    async fn certificates(&self) -> Result<Certificates, String> {
        let url = text(&*self.settings, "spiffe.gcpIitCertsUrl");
        {
            let held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
            if held.url == url
                && held.until_ms > self.clock.now_ms()
                && !held.certificates.is_empty()
            {
                return Ok(held.certificates.clone());
            }
        }
        let answer = self
            .outbound
            .request(&url, OutboundAsk::default())
            .await
            .map_err(|why| {
                format!("unexpected answer from the certificate URL: {why}")
            })?;
        let parsed: Json =
            serde_json::from_slice(&answer.body).map_err(|e| e.to_string())?;
        let certificates: Certificates = Arc::new(
            parsed
                .as_object()
                .into_iter()
                .flatten()
                .map(|(kid, pem)| (kid.clone(), js::string(Some(pem))))
                .collect(),
        );
        let until_ms = chrono::DateTime::parse_from_rfc2822(&answer.expires)
            .map_or(0, |at| at.timestamp_millis());
        *self.held.lock().unwrap_or_else(PoisonError::into_inner) = Held {
            url,
            until_ms,
            certificates: certificates.clone(),
        };
        Ok(certificates)
    }

    /// The instance, and whether a failure is the credential file's.
    async fn instance(
        &self,
        api: &dyn GcpApi,
        engine: &Json,
    ) -> Result<Json, (bool, String)> {
        let file = text(&*self.settings, "spiffe.gcpIitServiceAccountFile");
        let credentials = if file.is_empty() {
            None
        } else {
            let held = self
                .deployment
                .read_named_file(&file)
                .map_err(|why| (false, why))?;
            let key = serde_json::from_str::<Json>(&held)
                .ok()
                .filter(Json::is_object);
            if key.is_none() {
                tracing::warn!(
                    "{}gcp_iit: spiffe.gcpIitServiceAccountFile is not a JSON \
                     service-account key, so it was not opened by path.",
                    tag(codes::STS_SPIFFE_0156)
                );
                let why = "spiffe.gcpIitServiceAccountFile is not a JSON \
                           service-account key";
                return Err((true, why.into()));
            }
            key
        };
        let said = |member: &str| js::text_or_empty(&engine[member]);
        api.instance(
            credentials.as_ref(),
            &said("project_id"),
            &said("zone"),
            &said("instance_name"),
        )
        .await
        .map_err(|why| (false, why))
    }

    /// What the instance's own record adds, where the realm reads it.
    async fn metadata_selectors(
        &self,
        api: &dyn GcpApi,
        engine: &Json,
        values: &mut Vec<String>,
    ) -> Result<(), Refusal> {
        let s = &*self.settings;
        let instance =
            self.instance(api, engine).await.map_err(|(file, why)| {
                Refusal::new(
                    if file {
                        codes::STS_SPIFFE_0156
                    } else {
                        codes::STS_SPIFFE_0099
                    },
                    Status::Internal,
                    format!("failed to fetch instance metadata: {why}"),
                )
            })?;
        for tag in instance["tags"]["items"].as_array().into_iter().flatten() {
            values.push(format!("tag:{}", js::string(Some(tag))));
        }
        for key in list(s, "spiffe.gcpIitAllowedLabelKeys") {
            let labels = instance["labels"].as_object();
            if let Some(value) = labels.and_then(|l| l.get(&key)) {
                values.push(format!("label:{key}:{}", js::string(Some(value))));
            }
        }
        let allowed = list(s, "spiffe.gcpIitAllowedMetadataKeys");
        let most = number(s, "spiffe.gcpIitMaxMetadataValueSize");
        let items = instance["metadata"]["items"].as_array();
        for item in items.into_iter().flatten() {
            let Some(key) = item["key"].as_str() else {
                continue;
            };
            if !allowed.iter().any(|one| one == key) {
                continue;
            }
            let value = match &item["value"] {
                Json::Null => String::new(),
                some => js::string(Some(some)),
            };
            let length = value.encode_utf16().count();
            if length as i64 > most {
                return Err(Refusal::new(
                    codes::STS_SPIFFE_0099,
                    Status::Internal,
                    format!(
                        "metadata \"{key}\" exceeded value limit ({length} > \
                         {most})"
                    ),
                ));
            }
            values.push(format!("metadata:{key}:{value}"));
        }
        Ok(())
    }

    /// The token's claims, under the certificate its header names, or any
    /// of them where it names none.
    ///
    /// CPU work: one RSA verification for each certificate tried.
    fn claims(
        &self,
        token: &str,
        certificates: &BTreeMap<String, String>,
    ) -> Result<Json, Refusal> {
        let parts: Vec<&str> = token.split('.').collect();
        let header =
            serde_json::from_slice::<Json>(&node_base64(parts[0])).ok();
        let header = header
            .filter(|h| js::truthy(h) && parts.len() == 3)
            .ok_or_else(|| {
                Refusal::new(
                    codes::STS_SPIFFE_0086,
                    Status::InvalidArgument,
                    "unable to parse the identity token",
                )
            })?;
        let named = certificates.get(&js::text_or_empty(&header["kid"]));
        let candidates: Vec<&String> = match named {
            Some(one) => vec![one],
            None => certificates.values().collect(),
        };
        let checks = ClaimChecks {
            issuer: None,
            audience: Vec::new(),
            clock_tolerance: LEEWAY_SECONDS,
            now: Some(self.clock.now_ms().div_euclid(1000)),
        };
        let mut failure = "no certificate verifies it".to_string();
        for pem in candidates {
            let key = match JwsKey::from_pem(pem) {
                Ok(key) => key.held_to_rfc_floor(),
                Err(why) => {
                    failure = why.to_string();
                    continue;
                }
            };
            let policy = KeyPolicy::STRICT;
            match verify_jws(token, &key, Some(&["RS256"]), &checks, policy) {
                Ok(claims) => return Ok(claims),
                Err(JwtError::Claims(
                    why @ (ClaimError::Expired { .. } | ClaimError::NotActive),
                )) => {
                    return Err(Refusal::new(
                        codes::STS_SPIFFE_0108,
                        Status::PermissionDenied,
                        format!(
                            "failed to validate the identity token claims: \
                             {why}"
                        ),
                    ))
                }
                Err(why) => failure = why.to_string(),
            }
        }
        Err(Refusal::new(
            codes::STS_SPIFFE_0107,
            Status::InvalidArgument,
            format!(
                "failed to validate the identity token signature: {failure}"
            ),
        ))
    }
}

#[async_trait]
impl NodeAttestor for GcpIit {
    // A hot path, a constant: no span.
    fn kind(&self) -> &'static str {
        "gcp_iit"
    }

    // A hot path, a constant: no span.
    fn verifies(&self) -> &'static str {
        "A Compute Engine instance identity token signed by Google, for an \
         allowed project; once per instance."
    }

    #[tracing::instrument(level = "debug", skip_all)]
    async fn attest(&self, ctx: &Context<'_>) -> Result<Attested, Refusal> {
        let s = &*self.settings;
        let unconfigured = |why: String| {
            Refusal::new(
                codes::STS_SPIFFE_0085,
                Status::FailedPrecondition,
                format!("gcp_iit is not configured in this realm: {why}."),
            )
        };
        let projects = list(s, "spiffe.gcpIitProjectIdAllowList");
        if projects.is_empty() {
            return Err(unconfigured(
                "projectid_allow_list is required \
                 (spiffe.gcpIitProjectIdAllowList)"
                    .into(),
            ));
        }
        let template = template_of(
            &text(s, "spiffe.gcpIitAgentPathTemplate"),
            "/{{ .PluginName }}/{{ .ProjectID }}/{{ .InstanceID }}",
        )
        .map_err(|why| {
            unconfigured(format!(
                "spiffe.gcpIitAgentPathTemplate does not parse: {why}"
            ))
        })?;
        let api = if on(s, "spiffe.gcpIitUseInstanceMetadata") {
            Some(self.api.as_deref().ok_or_else(|| {
                Refusal::new(
                    codes::STS_SPIFFE_0106,
                    Status::FailedPrecondition,
                    "gcp_iit reads the instance from Compute Engine \
                     (spiffe.gcpIitUseInstanceMetadata) and this build has no \
                     Google Cloud client.",
                )
            })?)
        } else {
            None
        };
        let certificates = self.certificates().await.map_err(|why| {
            Refusal::new(
                codes::STS_SPIFFE_0099,
                Status::Internal,
                format!("unable to retrieve Google's certificates: {why}"),
            )
        })?;
        let token = String::from_utf8_lossy(ctx.payload);
        let claims = self.claims(js::trim(&token), &certificates)?;
        let denied = |why: String| {
            Refusal::new(codes::STS_SPIFFE_0108, Status::PermissionDenied, why)
        };
        let for_us = match &claims["aud"] {
            Json::Array(list) => list.iter().any(|one| one == AUDIENCE),
            one => one == AUDIENCE,
        };
        if !for_us {
            return Err(denied(
                "failed to validate the identity token claims: invalid \
                 audience claim (aud)"
                    .into(),
            ));
        }
        let now = self.clock.now_ms().div_euclid(1000);
        let issued = js::number(claims.get("iat"));
        if ((now + LEEWAY_SECONDS) as f64) < issued {
            return Err(denied(
                "failed to validate the identity token claims: validation \
                 field, token issued in the future (iat)"
                    .into(),
            ));
        }
        let engine = &claims["google"]["compute_engine"];
        let said = |member: &str| js::text_or_empty(&engine[member]);
        let project = said("project_id");
        if !projects.contains(&project) {
            return Err(denied(format!(
                "identity token project ID \"{}\" is not in the allow list",
                quoted(&engine["project_id"])
            )));
        }
        let email = js::text_or_empty(&claims["email"]);
        let data = json!({
            "PluginName": self.kind(),
            "ServiceAccount": email.replace('@', "_"),
            "ProjectID": project,
            "ProjectNumber": said("project_number"),
            "Zone": said("zone"),
            "InstanceID": said("instance_id"),
            "InstanceName": said("instance_name"),
            "InstanceCreationTimestamp": said("instance_creation_timestamp"),
        });
        let agent_id = agent_from(&template, ctx.trust_domain, &data)
            .ok_or_else(|| {
                Refusal::new(
                    codes::STS_SPIFFE_0095,
                    Status::Internal,
                    "failed to create agent ID from the agent path template",
                )
            })?;
        let mut values = vec![
            format!("project-id:{project}"),
            format!("zone:{}", said("zone")),
            format!("instance-name:{}", said("instance_name")),
            format!("sa:{email}"),
        ];
        if let Some(api) = api {
            self.metadata_selectors(api, engine, &mut values).await?;
        }
        Ok(Attested {
            agent_id,
            selectors: selectors(self.kind(), values),
            can_reattest: false,
            method: "agent attestation (gcp_iit)".into(),
            note: format!(
                "attested by a Google-signed instance identity token for \
                 {project}/{}",
                quoted(&engine["instance_name"])
            ),
            evidence: None,
        })
    }
}
