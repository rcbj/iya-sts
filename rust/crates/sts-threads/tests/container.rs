// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The container's CPUs from cgroup version 2 and version 1, laid out as a
//! host and as a container show them, and the sizes that come of it.

#![allow(clippy::unwrap_used)] // a test file

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;

use serde_json::{json, Value as Json};
use sts_core::settings::Settings;
use sts_threads::container::{Cgroup, Container, Quota};
use sts_threads::sizes::ThreadSizes;

/// A made-up `/sys/fs/cgroup` and `/proc`, removed at the end.
struct Tree(PathBuf);

impl Tree {
    fn new(name: &str, files: &[(&str, &str)]) -> Tree {
        let root = std::env::temp_dir()
            .join(format!("sts-threads-{}-{name}", std::process::id()));
        for (file, text) in files {
            let path = root.join(file);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        }
        Tree(root)
    }

    fn container(&self, available: usize) -> Container {
        Container::at(&self.0.join("cg"), &self.0.join("proc"), available)
    }
}

impl Drop for Tree {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn version_2_in_a_container() {
    for (max, want) in [
        ("200000 100000\n", 2),
        // One and a half CPUs keep two threads busy.
        ("150000 100000\n", 2),
        ("50000 100000\n", 1),
        ("max 100000\n", 16),
        // More than there is to run on.
        ("6400000 100000\n", 16),
    ] {
        let t = Tree::new(
            "v2",
            &[
                ("cg/cgroup.controllers", "cpu memory\n"),
                ("cg/cpu.max", max),
                ("proc/self/cgroup", "0::/\n"),
            ],
        );
        assert_eq!(t.container(16).cpus(), want, "{max}");
    }
}

/// A process seen from its host: the quota may be on a parent, and the
/// tightest one is what the kernel applies.
#[test]
fn version_2_on_a_host_reads_every_parent() {
    let t = Tree::new(
        "v2-host",
        &[
            ("cg/cgroup.controllers", "cpu memory\n"),
            ("cg/pod/cpu.max", "300000 100000\n"),
            ("cg/pod/box/cpu.max", "max 100000\n"),
            ("cg/pod/box/memory.current", "1\n"),
            ("proc/self/cgroup", "0::/pod/box\n"),
        ],
    );
    let c = t.container(64);
    assert_eq!(c.cpus(), 3);
    let at = c.cgroup();
    assert_eq!(at, Cgroup::V2(t.0.join("cg/pod/box")));
    assert_eq!(c.quota(&at), Quota::Unlimited);
}

#[test]
fn version_1() {
    let lines = "4:cpu,cpuacct:/docker/ab\n3:memory:/docker/ab\n";
    for (dir, quota, want) in [
        // A container's own mount, and a host's.
        ("cg/cpu,cpuacct", "250000\n", 3),
        ("cg/cpu,cpuacct/docker/ab", "100000\n", 1),
        ("cg/cpu", "200000\n", 2),
        ("cg/cpu", "-1\n", 8),
    ] {
        let at = |f: &str| format!("{dir}/{f}");
        let t = Tree::new(
            "v1",
            &[
                (&at("cpu.cfs_quota_us"), quota),
                (&at("cpu.cfs_period_us"), "100000\n"),
                ("proc/self/cgroup", lines),
            ],
        );
        assert_eq!(t.container(8).cpus(), want, "{dir} {quota}");
    }
}

#[test]
fn no_cgroup_is_what_the_process_may_run_on() {
    let t = Tree::new("none", &[("proc/self/cgroup", "")]);
    let c = t.container(5);
    assert_eq!(c.cgroup(), Cgroup::None("it is not there".into()));
    assert_eq!(c.cpus(), 5);
    assert!(Container::here().cpus() >= 1);
}

#[test]
fn the_sizes_are_the_settings_or_the_containers() {
    let t = Tree::new(
        "sizes",
        &[
            ("cg/cgroup.controllers", ""),
            ("cg/cpu.max", "300000 100000"),
            ("proc/self/cgroup", "0::/\n"),
        ],
    );
    let c = t.container(16);
    let sizes = |operator: Json| {
        ThreadSizes::from_settings(&Settings::new(operator, HashMap::new()), &c)
    };
    let dflt = sizes(Json::Null);
    assert_eq!((dflt.request, dflt.crypto, dflt.blocking), (3, 3, 64));
    assert_eq!(dflt.crypto_queue, 256);
    let set = sizes(json!({
        "threads": { "request": 2, "crypto": 5, "blocking": 9,
                     "cryptoQueueLimit": 4 },
        // Carried over, and not a thread count.
        "workers": { "requestCount": 1 }
    }));
    assert_eq!(
        set,
        ThreadSizes {
            request: 2,
            crypto: 5,
            blocking: 9,
            crypto_queue: 4
        }
    );
    let runtime = set.runtime().unwrap();
    assert_eq!(runtime.metrics().num_workers(), 2);
}
