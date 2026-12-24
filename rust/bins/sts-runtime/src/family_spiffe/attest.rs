// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHO A WORKLOAD IS: the attestors this runtime has, asked about a process
//! on a Unix socket or one a broker refers to, and about a pod a broker
//! refers to. The systemd attestor is not in this runtime: a realm that names
//! it has it in `unknownConfigured`, and nothing it would have established is
//! a selector.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde_json::Value as Json;
use sts_spiffe::registry::Selector;
use sts_spiffe::workload::{
    container_info, PeerFacts, WorkloadAttestation, WorkloadAttestor,
};
use sts_spiffe::workload_docker::{self, DockerContainers};
use sts_spiffe::workload_k8s::{K8sPods, PodReference, Resolved, VERIFIES};

use super::attest_unix::Unix;
use super::peer::Observed;
use super::Spiffe;

const K8S: &str = "k8s";

/// The `k8s` attestor of one process.
struct Kubernetes<'a> {
    of: &'a Observed,
    pods: K8sPods,
}

#[async_trait]
impl WorkloadAttestor for Kubernetes<'_> {
    // A hot path, a constant: no span.
    fn kind(&self) -> &'static str {
        K8S
    }

    // A hot path, a constant: no span.
    fn verifies(&self) -> &'static str {
        VERIFIES
    }

    #[tracing::instrument(level = "debug", skip_all)]
    async fn attest(&self, _facts: &PeerFacts) -> Result<Vec<String>, String> {
        if !self.of.visible {
            return Ok(Vec::new());
        }
        let cgroup = cgroup_of(self.of);
        self.pods.attest(&container_info(&cgroup, true)?).await
    }
}

/// The process's `/proc/<pid>/cgroup`, '' where it cannot be read.
fn cgroup_of(of: &Observed) -> String {
    let file = format!("{}/{}/cgroup", of.proc_root, of.pid);
    std::fs::read_to_string(&file).unwrap_or_else(|e| {
        tracing::debug!("spiffe: {file}: {e}");
        String::new()
    })
}

/// The `docker` attestor of one process.
struct Docker<'a> {
    of: &'a Observed,
    containers: DockerContainers,
}

#[async_trait]
impl WorkloadAttestor for Docker<'_> {
    // A hot path, a constant: no span.
    fn kind(&self) -> &'static str {
        "docker"
    }

    // A hot path, a constant: no span.
    fn verifies(&self) -> &'static str {
        workload_docker::VERIFIES
    }

    #[tracing::instrument(level = "debug", skip_all)]
    async fn attest(&self, _facts: &PeerFacts) -> Result<Vec<String>, String> {
        if !self.of.visible {
            return Ok(Vec::new());
        }
        self.containers.attest(&cgroup_of(self.of)).await
    }
}

impl Spiffe {
    fn pods(&self) -> Result<K8sPods, String> {
        let evidence = self.evidence()?;
        Ok(K8sPods {
            settings: self.service.clone(),
            deployment: evidence.clone(),
            outbound: evidence,
            pause: |ms| Box::pin(tokio::time::sleep(Duration::from_millis(ms))),
        })
    }

    /// The attestors this build has, for one process.
    fn workload_table<'a>(
        &self,
        of: &'a Observed,
        pods: K8sPods,
    ) -> Result<WorkloadAttestation<'a>, String> {
        let value = |key: &str| self.settings.value_of(key);
        let mut table = WorkloadAttestation::default();
        table.register(Box::new(Unix {
            of,
            path: value("spiffe.unixDiscoverWorkloadPath").as_bool(),
            size_limit: value("spiffe.unixWorkloadSizeLimit").as_int(),
        }))?;
        let containers = DockerContainers {
            settings: pods.settings.clone(),
            api: self.evidence()?,
        };
        table.register(Box::new(Docker { of, containers }))?;
        table.register(Box::new(Kubernetes { of, pods }))?;
        Ok(table)
    }

    /// `state()` of the attestors this build has.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn workload_attestors(&self) -> Result<Json, String> {
        let nobody = Observed::default();
        let table = self.workload_table(&nobody, self.pods()?)?;
        Ok(table.state(&*self.service))
    }

    /// `workloadAttestation().attest(facts)`: what every attestor the realm
    /// names establishes about a process. On the crypto threads, a poll at a
    /// time: a program is hashed, and a kubelet is waited for.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn attest(
        self: &Arc<Self>,
        of: Observed,
    ) -> Result<(Observed, Result<Vec<Selector>, String>), String> {
        let pods = self.pods()?;
        let me = self.clone();
        let work = async move {
            let facts = PeerFacts {
                pid: i64::from(of.pid),
                uid: of.uid.unwrap_or(u32::MAX),
                gid: of.gid.unwrap_or(u32::MAX),
            };
            let found = match me.workload_table(&of, pods) {
                Ok(table) => table.attest(&*me.service, &facts).await,
                Err(why) => Err(why),
            };
            (of, found)
        };
        self.poll_on_crypto(work).await.map_err(|e| e.to_string())
    }

    /// `attestPodReference()`, where the realm names the attestor.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn attest_pod(
        &self,
        of: &PodReference,
    ) -> Result<Resolved, String> {
        let nobody = Observed::default();
        let pods = self.pods()?;
        let named = self
            .workload_table(&nobody, pods.clone())?
            .enabled(&*self.service)
            .iter()
            .any(|kind| kind == K8S);
        if !named {
            return Err("a pod reference is attested by the k8s workload \
                        attestor, which spiffe.workloadAttestors does not \
                        name"
                .into());
        }
        pods.attest_reference(of).await
    }
}
