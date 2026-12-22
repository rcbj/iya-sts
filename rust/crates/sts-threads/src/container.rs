// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE CONTAINER THIS PROCESS RUNS IN, read from its cgroup, version 2 or
//! 1: `admin-ui/node_health_admin.ts`'s `cgroupDir()`, `cpuSample()`,
//! `cpuQuota()` and the files its `memoryView()` reads, and the number of
//! CPUs the thread pools default to.
//!
//! THE LIMIT IS THE CONTAINER'S, NOT THE MACHINE'S. A container given two
//! CPUs of a host's 64 and started with 64 request threads spends its quota
//! in the first milliseconds of every period and then stands still.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

/// Where to look; the two roots are a test's to replace.
#[derive(Clone, Debug)]
pub struct Container {
    cgroup_root: PathBuf,
    proc_root: PathBuf,
    /// What the process may run on, however large the machine.
    available: usize,
}

/// Which cgroup this process is in (`cgroupDir()`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Cgroup {
    V2(PathBuf),
    V1 {
        memory: Option<PathBuf>,
        cpu: Option<PathBuf>,
        cpuacct: Option<PathBuf>,
    },
    /// Neither; why version 2 is not there.
    None(String),
}

impl Cgroup {
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn version(&self) -> Option<i64> {
        match self {
            Cgroup::V2(_) => Some(2),
            Cgroup::V1 { .. } => Some(1),
            Cgroup::None(_) => None,
        }
    }
}

/// The CPU quota (`cpuQuota()`): the vCPUs, or which kind of none.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Quota {
    Vcpus(f64),
    Unlimited,
    NoFile,
}

/// A read file, or why not in Node's words.
#[tracing::instrument(level = "debug")]
pub fn read(file: &Path) -> Result<String, String> {
    fs::read_to_string(file).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            "it is not there".to_string()
        } else {
            e.to_string()
        }
    })
}

/// A cgroup file of `key value` lines (`keyed()`).
#[tracing::instrument(level = "debug", skip_all)]
pub fn keyed(text: &str) -> BTreeMap<String, u64> {
    text.lines()
        .filter_map(|line| {
            let mut parts = line.split_whitespace();
            let (key, value) = (parts.next()?, parts.next()?);
            if parts.next().is_some() {
                return None;
            }
            Some((key.to_string(), value.parse().ok()?))
        })
        .collect()
}

/// `cpu.max`: `max 100000` is no quota, `200000 100000` two (`vcpusOf()`).
fn vcpus_of(text: &str) -> Option<f64> {
    let mut parts = text.split_whitespace();
    let quota: f64 = parts.next()?.parse().ok()?;
    let period: f64 = parts.next()?.parse().ok()?;
    (quota > 0.0 && period > 0.0).then(|| quota / period)
}

/// One line of `/proc/self/cgroup`: `4:cpu,cpuacct:/docker/ab12`.
struct Line {
    hierarchy: String,
    rel: String,
}

impl Line {
    fn names(&self, controller: &str) -> bool {
        self.hierarchy.split(',').any(|c| c == controller)
    }
}

fn under(root: &Path, rel: &str) -> PathBuf {
    root.join(rel.trim_start_matches('/'))
}

impl Container {
    /// This process's.
    #[tracing::instrument(level = "debug")]
    pub fn here() -> Container {
        Container::at(
            Path::new("/sys/fs/cgroup"),
            Path::new("/proc"),
            std::thread::available_parallelism().map_or(1, |n| n.get()),
        )
    }

    #[tracing::instrument(level = "debug")]
    pub fn at(
        cgroup_root: &Path,
        proc_root: &Path,
        available: usize,
    ) -> Container {
        Container {
            cgroup_root: cgroup_root.to_path_buf(),
            proc_root: proc_root.to_path_buf(),
            available: available.max(1),
        }
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub fn available(&self) -> usize {
        self.available
    }

    fn lines(&self) -> Vec<Line> {
        let text = read(&self.proc_root.join("self").join("cgroup"))
            .unwrap_or_default();
        text.lines()
            .filter_map(|line| {
                let mut parts = line.trim().splitn(3, ':');
                parts.next()?.parse::<u32>().ok()?;
                let hierarchy = parts.next()?.to_string();
                let rel = parts.next()?;
                Some(Line {
                    hierarchy,
                    rel: if rel.is_empty() { "/" } else { rel }.to_string(),
                })
            })
            .collect()
    }

    /// A version 1 controller's directory for this process (`v1Dir()`): in
    /// the hierarchy its line names, with the process's path under it (a
    /// host) or without (a container), or under the controller's own name.
    fn v1_dir(
        &self,
        lines: &[Line],
        controller: &str,
        file: &str,
    ) -> Option<PathBuf> {
        let root = &self.cgroup_root;
        let mut dirs = Vec::new();
        if let Some(line) = lines.iter().find(|l| l.names(controller)) {
            dirs.push(under(&root.join(&line.hierarchy), &line.rel));
            dirs.push(under(&root.join(controller), &line.rel));
            dirs.push(root.join(&line.hierarchy));
        }
        dirs.push(root.join(controller));
        if controller.starts_with("cpu") {
            dirs.push(root.join("cpu,cpuacct"));
            dirs.push(root.join("cpuacct,cpu"));
        }
        dirs.into_iter().find(|dir| read(&dir.join(file)).is_ok())
    }

    /// Which cgroup this process is in.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn cgroup(&self) -> Cgroup {
        let root = &self.cgroup_root;
        let lines = self.lines();
        let why = match read(&root.join("cgroup.controllers")) {
            Ok(_) => {
                // The process's own directory where it is visible (a host,
                // or the host's namespace), and otherwise the root, which
                // in a container's own namespace is the container.
                let own = lines
                    .iter()
                    .find(|l| l.hierarchy.is_empty())
                    .filter(|l| l.rel != "/")
                    .map(|l| under(root, &l.rel))
                    .filter(|dir| read(&dir.join("memory.current")).is_ok());
                return Cgroup::V2(own.unwrap_or_else(|| root.clone()));
            }
            Err(why) => why,
        };
        let memory = self.v1_dir(&lines, "memory", "memory.usage_in_bytes");
        let cpuacct = self.v1_dir(&lines, "cpuacct", "cpuacct.usage");
        let cpu = self.v1_dir(&lines, "cpu", "cpu.cfs_period_us");
        if memory.is_none() && cpuacct.is_none() && cpu.is_none() {
            return Cgroup::None(why);
        }
        Cgroup::V1 {
            memory,
            cpu,
            cpuacct,
        }
    }

    /// The quota of this process's own cgroup, as Node Health reports it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn quota(&self, at: &Cgroup) -> Quota {
        match at {
            Cgroup::V2(dir) => match read(&dir.join("cpu.max")) {
                Err(_) => Quota::NoFile,
                Ok(text) => {
                    vcpus_of(&text).map_or(Quota::Unlimited, Quota::Vcpus)
                }
            },
            Cgroup::V1 { cpu: Some(dir), .. } => {
                let number = |name: &str| {
                    read(&dir.join(name))
                        .map(|t| t.trim().parse::<f64>().unwrap_or_default())
                };
                match (
                    number("cpu.cfs_quota_us"),
                    number("cpu.cfs_period_us").unwrap_or_default(),
                ) {
                    (Err(_), _) => Quota::NoFile,
                    (Ok(quota), period) if quota > 0.0 && period > 0.0 => {
                        Quota::Vcpus(quota / period)
                    }
                    _ => Quota::Unlimited,
                }
            }
            _ => Quota::NoFile,
        }
    }

    /// The smallest quota from this process's cgroup up to the root: a
    /// container without one of its own may be inside a pod or a slice that
    /// has one, and the kernel holds it to that all the same.
    fn tightest(&self, at: &Cgroup) -> Option<f64> {
        let mut dir = match at {
            Cgroup::V2(dir) | Cgroup::V1 { cpu: Some(dir), .. } => dir.clone(),
            _ => return None,
        };
        let mut found: Option<f64> = None;
        while dir.starts_with(&self.cgroup_root) {
            let here = match at {
                Cgroup::V2(_) => Cgroup::V2(dir.clone()),
                _ => Cgroup::V1 {
                    memory: None,
                    cpu: Some(dir.clone()),
                    cpuacct: None,
                },
            };
            if let Quota::Vcpus(n) = self.quota(&here) {
                found = Some(found.map_or(n, |f| f.min(n)));
            }
            if !dir.pop() {
                break;
            }
        }
        found
    }

    /// THE CONTAINER'S CPUs, as a number of threads: its limit rounded UP
    /// (one and a half CPUs keep two threads busy), never more than the
    /// process may run on and never less than one.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn cpus(&self) -> usize {
        let limit = self
            .tightest(&self.cgroup())
            // At least 1 and small: the cast is exact.
            .map_or(usize::MAX, |n| n.ceil().max(1.0) as usize);
        limit.min(self.available)
    }
}
