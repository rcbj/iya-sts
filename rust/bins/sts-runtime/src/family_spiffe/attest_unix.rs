// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE `unix` WORKLOAD ATTESTOR (`spiffe/spiffe_workload_attestor_unix.ts`):
//! SPIRE's selectors of a process's user, groups and program. It reads files
//! and hashes a program, so it runs on a crypto thread
//! ([`super::Spiffe::attest`]). The docker, k8s and systemd attestors are
//! not in this runtime: a realm that names one has it in
//! `unknownConfigured`, and nothing it would have established is a selector.

use async_trait::async_trait;
use serde_json::Value as Json;
use sts_spiffe::registry::Selector;
use sts_spiffe::workload::{PeerFacts, WorkloadAttestation, WorkloadAttestor};

use super::peer::Observed;
use super::Spiffe;

struct Unix<'a> {
    of: &'a Observed,
    path: bool,
    size_limit: i64,
}

/// `nameOf(file, id)`: the first field of the line whose third is `id`.
fn name_of(file: &str, id: &str) -> Option<String> {
    match std::fs::read_to_string(file) {
        Ok(text) => text.lines().find_map(|line| {
            let mut fields = line.split(':');
            let name = fields.next()?;
            (fields.nth(1)? == id && !name.is_empty()).then(|| name.to_string())
        }),
        Err(e) => {
            tracing::debug!("spiffe: {file}: {e}");
            None
        }
    }
}

fn user(uid: &str) -> Vec<String> {
    let name = name_of("/etc/passwd", uid).map(|n| format!("user:{n}"));
    std::iter::once(format!("uid:{uid}")).chain(name).collect()
}

fn group(prefix: &str, gid: &str) -> Vec<String> {
    let name = name_of("/etc/group", gid).map(|n| format!("{prefix}group:{n}"));
    std::iter::once(format!("{prefix}gid:{gid}"))
        .chain(name)
        .collect()
}

/// The effective user and group of a `/proc/<pid>/status`, and its
/// supplementary groups.
fn status(text: &str) -> Result<(String, String, Vec<String>), String> {
    let (mut uid, mut gid, mut groups) = Default::default();
    for (key, rest) in text.lines().filter_map(|l| l.split_once(':')) {
        let values: Vec<String> =
            rest.split_whitespace().map(str::to_string).collect();
        let effective = || {
            values
                .get(1)
                .or(values.first())
                .cloned()
                .unwrap_or_default()
        };
        match key.trim().to_lowercase().as_str() {
            "uid" => uid = effective(),
            "gid" => gid = effective(),
            "groups" => groups = values,
            _ => {}
        }
    }
    if uid.is_empty() || gid.is_empty() {
        return Err("UIDs lookup: no UIDs for process".into());
    }
    Ok((uid, gid, groups))
}

#[async_trait]
impl WorkloadAttestor for Unix<'_> {
    fn kind(&self) -> &'static str {
        "unix"
    }
    fn verifies(&self) -> &'static str {
        "The uid, gid and supplementary groups the kernel reports for the \
         caller's process, and its executable's path and SHA-256."
    }
    async fn attest(&self, facts: &PeerFacts) -> Result<Vec<String>, String> {
        if !self.of.visible {
            let mut out = user(&facts.uid.to_string());
            out.extend(group("", &facts.gid.to_string()));
            return Ok(out);
        }
        let at = format!("{}/{}", self.of.proc_root, self.of.pid);
        let text = std::fs::read_to_string(format!("{at}/status"))
            .map_err(|e| e.to_string())?;
        let (uid, gid, groups) = status(&text)?;
        let mut out = user(&uid);
        out.extend(group("", &gid));
        out.extend(groups.iter().flat_map(|g| group("supplementary_", g)));
        if self.path {
            let exe = format!("{at}/exe");
            let path = std::fs::read_link(&exe).map_err(|e| e.to_string())?;
            out.push(format!("path:{}", path.display()));
            if self.size_limit >= 0 {
                let hash = sts_crypto::content_hash::sha256_of_file(
                    std::path::Path::new(&exe),
                    self.size_limit as u64,
                )?;
                out.push(format!("sha256:{hash}"));
            }
        }
        Ok(out)
    }
}

impl Spiffe {
    /// `state()` of the attestors this build has.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn workload_attestors(&self) -> Result<Json, String> {
        let nobody = Observed::default();
        let mut table = WorkloadAttestation::default();
        table.register(Box::new(Unix {
            of: &nobody,
            path: false,
            size_limit: 0,
        }))?;
        Ok(table.state(&*self.service))
    }

    /// `workloadAttestation().attest(facts)`: what every attestor the realm
    /// names establishes about a process, on a crypto thread.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn attest(
        &self,
        of: Observed,
    ) -> Result<(Observed, Result<Vec<Selector>, String>), String> {
        let (settings, service) = (self.settings.clone(), self.service.clone());
        let work = move || {
            let facts = PeerFacts {
                pid: i64::from(of.pid),
                uid: of.uid.unwrap_or(u32::MAX),
                gid: of.gid.unwrap_or(u32::MAX),
            };
            let found = {
                let mut table = WorkloadAttestation::default();
                let unix = Unix {
                    of: &of,
                    path: settings
                        .value_of("spiffe.unixDiscoverWorkloadPath")
                        .as_bool(),
                    size_limit: settings
                        .value_of("spiffe.unixWorkloadSizeLimit")
                        .as_int(),
                };
                table.register(Box::new(unix)).and_then(|()| {
                    tokio::runtime::Handle::current()
                        .block_on(table.attest(&*service, &facts))
                })
            };
            (of, found)
        };
        self.threads
            .crypto
            .run(work)
            .await
            .map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // tests

    use super::*;

    #[test]
    fn the_effective_ids_are_the_ones_attested() {
        let text = "Name:\tx\nUid:\t1\t2\t3\t4\nGid:\t5\t6\t7\t8\n\
                    Groups:\t9 10 \n";
        let (uid, gid, groups) = status(text).unwrap();
        assert_eq!((uid.as_str(), gid.as_str()), ("2", "6"));
        assert_eq!(groups, ["9", "10"]);
        assert!(status("Name:\tx\n").is_err());
    }
}
