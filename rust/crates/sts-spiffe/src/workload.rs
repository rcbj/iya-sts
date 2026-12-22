// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WORKLOAD ATTESTATION'S TABLE AND THE CGROUP READER
//! (`spiffe/spiffe_workload_attestation.ts`): the attestors a realm asks
//! about a process on the Workload API's Unix socket, and SPIRE's
//! containerinfo rules over `/proc/<pid>/cgroup`. One attestor that fails
//! fails the attestation: a workload is not served with the selectors of the
//! others.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use async_trait::async_trait;
use regex::Regex;
use serde_json::{json, Value as Json};

use crate::ports::{list, Settings};
use crate::registry::Selector;

/// What the kernel said of the process at the other end of the socket.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PeerFacts {
    /// 0 for a peer in another pid namespace, which has no process to ask
    /// about here.
    pub pid: i64,
    pub uid: u32,
    pub gid: u32,
}

/// One workload attestor: selector values, or why it could not say.
#[async_trait]
pub trait WorkloadAttestor: Send + Sync {
    fn kind(&self) -> &'static str;
    fn verifies(&self) -> &'static str;
    async fn attest(&self, facts: &PeerFacts) -> Result<Vec<String>, String>;
}

/// The workload attestors of a build, by type.
#[derive(Default)]
pub struct WorkloadAttestation<'a> {
    attestors: BTreeMap<&'static str, Box<dyn WorkloadAttestor + 'a>>,
}

impl<'a> WorkloadAttestation<'a> {
    /// Adds an attestor; one of its type already here is an error.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn register(
        &mut self,
        attestor: Box<dyn WorkloadAttestor + 'a>,
    ) -> Result<(), String> {
        let kind = attestor.kind();
        if self.attestors.contains_key(kind) {
            return Err(format!(
                "The workload attestor {kind} is registered twice."
            ));
        }
        self.attestors.insert(kind, attestor);
        Ok(())
    }

    /// The configured types that something here attests, in the order they
    /// are configured.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn enabled(&self, settings: &dyn Settings) -> Vec<String> {
        let mut types = list(settings, "spiffe.workloadAttestors");
        types.retain(|kind| self.attestors.contains_key(kind.as_str()));
        types
    }

    /// Every enabled attestor's selectors, or the first failure.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn attest(
        &self,
        settings: &dyn Settings,
        facts: &PeerFacts,
    ) -> Result<Vec<Selector>, String> {
        let mut out = Vec::new();
        for kind in self.enabled(settings) {
            let Some(attestor) = self.attestors.get(kind.as_str()) else {
                continue;
            };
            let values = attestor.attest(facts).await.map_err(|why| {
                format!("the {kind} workload attestor failed: {why}")
            })?;
            out.extend(values.into_iter().map(|v| Selector::new(&kind, v)));
        }
        Ok(out)
    }

    /// `state()`, for the pages.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn state(&self, settings: &dyn Settings) -> Json {
        let enabled = self.enabled(settings);
        let mut unknown = list(settings, "spiffe.workloadAttestors");
        unknown.retain(|kind| !self.attestors.contains_key(kind.as_str()));
        let rows: Vec<Json> = self
            .attestors
            .iter()
            .map(|(kind, one)| {
                json!({ "type": kind,
                        "enabled": enabled.iter().any(|e| e == kind),
                        "verifies": one.verifies() })
            })
            .collect();
        json!({ "attestors": rows, "unknownConfigured": unknown })
    }
}

/// The container a process is in, and the pod: '' for what it is not in.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ContainerInfo {
    pub pod_uid: String,
    pub container_id: String,
}

static CONTAINER_ID: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?-u:\b)([0-9a-fA-F]{64})(?-u:\b)").ok());

static POD_UID: LazyLock<Option<Regex>> = LazyLock::new(|| {
    let hex = "[0-9a-fA-F]";
    let part = format!("[-_]{hex}{{4}}").repeat(3);
    Regex::new(&format!(
        r"(?-u:\b)pod({hex}{{8}}{part}[-_]{hex}{{12}})(?-u:\b)"
    ))
    .ok()
});

/// `cgroupPaths()`: the paths in a `/proc/<pid>/cgroup`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn cgroup_paths(cgroup: &str) -> Vec<&str> {
    cgroup
        .split('\n')
        .filter(|line| !line.is_empty())
        .map(|line| line.splitn(3, ':').nth(2).unwrap_or(""))
        .collect()
}

/// `containerInfo()` over the text of `/proc/<pid>/cgroup` (nothing for a
/// file that could not be read). Two containers, or two pods, are an error:
/// which of them the process is in cannot be said.
#[tracing::instrument(level = "debug", skip(cgroup))]
pub fn container_info(
    cgroup: &str,
    with_pod: bool,
) -> Result<ContainerInfo, String> {
    let mut held = ContainerInfo::default();
    for path in cgroup_paths(cgroup) {
        let found = extract(path, with_pod);
        if !held.pod_uid.is_empty() && found.pod_uid.is_empty() {
            continue;
        }
        if held.pod_uid.is_empty() && !found.pod_uid.is_empty() {
            held = found.clone();
        }
        if !found.pod_uid.is_empty() && found.pod_uid != held.pod_uid {
            return Err(format!(
                "multiple pod UIDs found (\"{}\", \"{}\")",
                held.pod_uid, found.pod_uid
            ));
        }
        if !held.container_id.is_empty()
            && found.container_id != held.container_id
        {
            return Err(format!(
                "multiple container IDs found (\"{}\", \"{}\")",
                held.container_id, found.container_id
            ));
        }
        held = found;
    }
    Ok(held)
}

/// The last segment holding a container id, and the pod nearest above it.
fn extract(path: &str, with_pod: bool) -> ContainerInfo {
    let mut above: Vec<&str> = path.split('/').collect();
    while let Some(segment) = above.pop() {
        let found = CONTAINER_ID.as_ref().and_then(|p| p.captures(segment));
        let Some(id) = found.and_then(|c| c.get(1)) else {
            continue;
        };
        let mut out = ContainerInfo {
            container_id: id.as_str().to_string(),
            ..ContainerInfo::default()
        };
        if with_pod {
            let before = &segment[..id.start()];
            out.pod_uid = std::iter::once(before)
                .chain(above.iter().rev().copied())
                .find_map(|text| {
                    let pod = POD_UID.as_ref()?.captures(text)?;
                    Some(pod[1].replace('_', "-"))
                })
                .unwrap_or_default();
        }
        return out;
    }
    ContainerInfo::default()
}
