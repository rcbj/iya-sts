// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT THIS NODE IS DOING, for `/admin-api` (rust/DESIGN.md 4.6.1, D22):
//!
//! | Operation | Node | Here |
//! |---|---|---|
//! | `getWorkerPools` | `admin-ui/worker_pools_admin.ts` | `threadPools`, the pools of `sts-threads`; `pools` is empty |
//! | `getNodeHealth` | `admin-ui/node_health_admin.ts` | the container's figures as Node reads them, one process row, `threads` by pool |
//! | `collectGarbage` | #611 | refused: there is nothing to collect |
//!
//! `runtime` is `rust` in both answers, which is what a page draws by.
//!
//! NOT HERE YET, and said in the answer rather than left out: another
//! node's section (the snapshots of `cluster/node_snapshots.ts` are not
//! written or read by this runtime), the ECS task metadata endpoint, and how
//! many database connections are busy (the store does not count them).

use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::settings::Settings;
use sts_mgmt_api::families::Asked;
use sts_mgmt_api::setup::Answered;
use sts_threads::batch::Limits;
use sts_threads::container::{keyed, read, Cgroup, Container, Quota};
use sts_threads::request::WINDOW;

use crate::threads::Threads;

/// `CLK_TCK`: the unit of `cpuacct.stat` and `/proc/<pid>/stat`, 100 on
/// every platform this image is built for (as Node assumes).
const TICKS_PER_SECOND: f64 = 100.0;

/// The shortest window a CPU percentage is read over (`MIN_WINDOW_US`).
const MIN_WINDOW: Duration = Duration::from_secs(1);

/// At or above this many bytes a cgroup v1 limit means none.
const NO_LIMIT: f64 = (1u64 << 60) as f64;

const MIB: f64 = 1024.0 * 1024.0;

/// The container's CPU time at one moment.
#[derive(Clone, Copy)]
struct Sample {
    used_s: f64,
    at: Instant,
}

/// This node, as the two pages show it.
pub struct NodeViews {
    settings: Arc<Settings>,
    threads: Threads,
    name: String,
    clustered: bool,
    container: Container,
    proc_self: PathBuf,
    started: Instant,
    /// The last two samples: a second reader a moment after the first
    /// measures from the older one, not over no time at all.
    samples: Mutex<(Option<Sample>, Option<Sample>)>,
}

fn round1(n: f64) -> f64 {
    (n * 10.0).round() / 10.0
}

fn round3(n: f64) -> f64 {
    (n * 1000.0).round() / 1000.0
}

fn ms(d: Duration) -> f64 {
    round1(d.as_secs_f64() * 1000.0)
}

/// `?node=`, its first value where it is repeated.
fn query_text(asked: &Asked<'_>) -> String {
    let value = asked.query.get("node");
    value
        .and_then(|v| v.as_array().map_or(Some(v), |l| l.first()))
        .and_then(Json::as_str)
        .unwrap_or_default()
        .to_string()
}

fn answered(status: u16, body: Json, code: Option<ErrorCode>) -> Answered {
    Answered { status, body, code }
}

/// `NodeSnapshots.displayName()`: a name that is an address, or a cloud's
/// host name made of one, is shown as a digest of itself.
fn display_name(name: &str) -> String {
    let name = name.trim();
    let four = |s: &str, by: char| {
        let parts: Vec<&str> = s.split(by).take(4).collect();
        parts.len() == 4
            && parts.iter().all(|p| {
                (1..=3).contains(&p.len())
                    && p.bytes().all(|b| b.is_ascii_digit())
            })
    };
    let head = name.split('.').next().unwrap_or(name);
    let address = name.is_empty()
        || name.contains(':')
        || four(name, '.')
        || head.strip_prefix("ip-").is_some_and(|r| four(r, '-'));
    if !address {
        return name.to_string();
    }
    let digest = sts_crypto::jws_alg::Hash::Sha256.digest(name.as_bytes());
    let hex: String =
        digest.iter().take(4).map(|b| format!("{b:02x}")).collect();
    format!("node-{hex}")
}

impl NodeViews {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(
        settings: Arc<Settings>,
        threads: Threads,
        name: &str,
        clustered: bool,
    ) -> NodeViews {
        NodeViews::at(
            settings,
            threads,
            name,
            clustered,
            Container::here(),
            PathBuf::from("/proc/self"),
        )
    }

    fn at(
        settings: Arc<Settings>,
        threads: Threads,
        name: &str,
        clustered: bool,
        container: Container,
        proc_self: PathBuf,
    ) -> NodeViews {
        let views = NodeViews {
            settings,
            threads,
            name: display_name(name),
            clustered,
            container,
            proc_self,
            started: Instant::now(),
            samples: Mutex::new((None, None)),
        };
        // The first reader measures from the start of the process.
        let first = cpu_stat(&views.container.cgroup()).ok().map(|s| Sample {
            used_s: s.usage_s,
            at: views.started,
        });
        views
            .samples
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .0 = first;
        views
    }

    /// The view an operation names, or None.
    #[tracing::instrument(level = "debug", skip_all, fields(op = asked.operation_id))]
    pub fn answer(&self, asked: &Asked<'_>) -> Option<Answered> {
        let want = || query_text(asked);
        Some(match asked.operation_id {
            "getWorkerPools" => self.one_node(&want(), self.pools_view()),
            "getNodeHealth" => self.one_node(&want(), self.health_view()),
            "collectGarbage" => answered(
                400,
                json!({ "ok": false, "errors": [
                    "There is nothing to collect: this node runs the Rust \
                     runtime, which frees memory as it is let go of and has \
                     no garbage collector."
                ] }),
                Some(codes::STS_WORKER_0065),
            ),
            _ => return None,
        })
    }

    /// A view of this node with what every such answer carries around it:
    /// `answeredBy`, `state`, `cluster`, the node sections and the totals.
    fn one_node(&self, want: &str, view: Json) -> Answered {
        if !want.is_empty() && want != self.name {
            return answered(
                404,
                json!({ "ok": false,
                        "errors": [format!("There is no node named {want}.")],
                        "nodes": [self.name] }),
                Some(codes::STS_CORE_0126),
            );
        }
        let totals = if view.get("threadPools").is_some() {
            json!({ "nodes": 1, "nodesCounted": 1, "pools": [],
                    "text": COUNTED })
        } else {
            health_totals(&view)
        };
        let mut body = view.clone();
        body["answeredBy"] =
            json!({ "node": self.name, "pid": std::process::id() });
        body["state"] = json!("live");
        body["cluster"] = json!({
            "clustered": self.clustered,
            "text": if self.clustered {
                "This node only: the Rust runtime does not keep the other \
                 nodes' figures yet. Ask each node for its own."
            } else {
                "There is no cluster: cluster.mode resolves to off here, so \
                 this node is the whole service and its own section is the \
                 page."
            },
        });
        body["nodes"] = json!([{
            "name": self.name, "self": true, "state": "live",
            "stateText": "This node, read as the page was drawn.",
            "ageSeconds": 0, "takenAt": view["generatedAt"], "view": view,
        }]);
        body["totals"] = totals;
        answered(200, body, None)
    }

    fn pools_view(&self) -> Json {
        let t = &self.threads;
        let crypto = t.crypto.stats();
        let blocking = t.blocking.stats();
        let batch = t.batch.stats();
        let limits = Limits::from_settings(&self.settings, t.sizes.request);
        // Zeros before the first probe would claim a measurement.
        let lateness = t.request.lateness().map_or(Json::Null, |l| {
            json!({ "windowSeconds": WINDOW.as_secs(),
                    "samples": l.samples,
                    "averageMs": round1(l.mean_ms),
                    "p99Ms": round1(l.p99_ms),
                    "maxMs": round1(l.max_ms),
                    "worstMs": round1(l.worst_ms) })
        });
        json!({
            "generatedAt": sts_core::time::iso(chrono::Utc::now()),
            "node": self.name,
            "pid": std::process::id(),
            "runtime": "rust",
            "scope": "node",
            "scopeText": format!(
                "These are the thread pools of the node {}, process {}. \
                 Every count is since the process started. Every node of a \
                 cluster has pools of its own.",
                self.name, std::process::id()),
            "pools": [],
            "threadPools": [
                { "id": "request", "title": "Request threads",
                  "setting": "threads.request",
                  "text": "Every request, timer and socket. A request is on \
                           a thread only while it computes, so more can be \
                           in flight than there are threads. Lateness is how \
                           long work that was ready waited for a thread.",
                  "threads": t.sizes.request,
                  "inFlight": t.request.running(),
                  "lateness": lateness,
                  "batch": { "inFlight": batch.in_flight,
                             "waiting": batch.waiting,
                             "limit": limits.cap,
                             "queueLimit": limits.queue,
                             "queued": batch.queued,
                             "refused": batch.refused,
                             "timedOut": batch.timed_out } },
                { "id": "crypto", "title": "Crypto threads",
                  "setting": "threads.crypto",
                  "text": "Signing, key generation and password hashing. \
                           Past the queue limit (threads.cryptoQueueLimit) a \
                           request is refused with a 503.",
                  "threads": crypto.threads,
                  "busy": crypto.busy,
                  "waiting": crypto.waiting,
                  "queueLimit": crypto.queue_limit,
                  "finished": crypto.finished,
                  "refused": crypto.refused,
                  "cancelled": crypto.cancelled,
                  "failed": crypto.panicked,
                  "waitedMs": ms(crypto.waited),
                  "longestWaitMs": ms(crypto.longest_wait),
                  "oldestWaitingMs": ms(crypto.oldest_waiting),
                  "ranMs": ms(crypto.ran) },
                { "id": "blocking", "title": "Blocking threads",
                  "setting": "threads.blocking",
                  "text": "Files, and libraries that block. Started as they \
                           are needed, up to this many. What the runtime's \
                           own library sends here (name resolution, file \
                           access) is not counted.",
                  "threads": blocking.threads,
                  "busy": blocking.busy,
                  "waiting": blocking.waiting,
                  "finished": blocking.finished,
                  "waitedMs": ms(blocking.waited),
                  "longestWaitMs": ms(blocking.longest_wait) },
                { "id": "database", "title": "Database connections",
                  "setting": "persistence.poolSize",
                  "text": "Connections to the store, not threads. How many \
                           are in use is not measured yet.",
                  "threads":
                      self.settings.value_of("persistence.poolSize").as_int()
                },
            ],
        })
    }

    fn health_view(&self) -> Json {
        let at = self.container.cgroup();
        let (dir, version) = match &at {
            Cgroup::V2(dir) => (Some(dir.clone()), Some(2)),
            Cgroup::V1 {
                memory,
                cpuacct,
                cpu,
            } => (memory.clone().or(cpuacct.clone()).or(cpu.clone()), Some(1)),
            Cgroup::None(_) => (None, None),
        };
        let sizes = &self.threads.sizes;
        let status = keyed_kib(
            &read(&self.proc_self.join("status")).unwrap_or_default(),
        );
        json!({
            "generatedAt": sts_core::time::iso(chrono::Utc::now()),
            "node": self.name,
            "pid": std::process::id(),
            "runtime": "rust",
            "scope": "node",
            "scopeText": format!(
                "These are the figures of the node {} — its container — read \
                 by process {}. Every node of a cluster is a container of \
                 its own, with its own figures.",
                self.name, std::process::id()),
            "cgroup": dir.map(|d| d.display().to_string()),
            "cgroupVersion": version,
            "cpu": self.cpu_view(&at),
            "memory": memory_view(&at),
            "processes": self.process_view(&status),
            "threads": {
                "total": status.get("Threads").copied(),
                "request": sizes.request,
                "crypto": sizes.crypto,
                "blockingLimit": sizes.blocking,
            },
            "ecs": { "available": false,
                     "text": "The ECS task metadata endpoint is not read by \
                              the Rust runtime." },
            "machine": machine_view(self.container.available()),
        })
    }

    fn process_view(
        &self,
        status: &std::collections::BTreeMap<String, u64>,
    ) -> Json {
        let bytes = |k: &str| status.get(k).map(|kib| kib * 1024);
        // `/proc/<pid>/stat`: after the parenthesised name, utime and stime
        // are the 12th and 13th fields.
        let stat = read(&self.proc_self.join("stat")).unwrap_or_default();
        let after: Vec<f64> = stat
            .rsplit_once(')')
            .map(|(_, rest)| {
                rest.split_whitespace()
                    .skip(11)
                    .take(2)
                    .filter_map(|n| n.parse().ok())
                    .collect()
            })
            .unwrap_or_default();
        let seconds =
            |i: usize| after.get(i).map(|t| round1(t / TICKS_PER_SECOND));
        let rss = bytes("VmRSS");
        json!({
            "rows": [{
                "pid": std::process::id(), "threadId": null,
                "kind": "process", "role": "service process",
                "source": "/proc/self/status",
                "rssBytes": rss,
                "peakRssBytes": bytes("VmHWM"),
                "allocatedBytes": bytes("RssAnon"),
                "heapUsedBytes": null, "heapTotalBytes": null,
                "externalBytes": null, "arrayBuffersBytes": null,
                "cpuUserSeconds": seconds(0),
                "cpuSystemSeconds": seconds(1),
                "uptimeSeconds": self.started.elapsed().as_secs(),
                "unreadable": if rss.is_none() {
                    json!("its status file could not be read")
                } else { Json::Null },
            }],
            "unanswered": [],
            "debuggerNote": null,
            "totals": { "rows": 1, "processes": 1, "workerThreads": 0,
                        "rssBytes": rss.unwrap_or(0),
                        "processesWithRss": usize::from(rss.is_some()) },
            "totalsText":
                "The service is one process. Its allocated memory is its \
                 resident memory that is no file's: what the allocator holds, \
                 with the threads' stacks.",
        })
    }

    /// The samples to measure between, the newest kept for the next reader.
    fn since(&self, used_s: f64) -> Option<(Sample, Sample)> {
        let now = Sample {
            used_s,
            at: Instant::now(),
        };
        let mut kept =
            self.samples.lock().unwrap_or_else(PoisonError::into_inner);
        let old = |s: &Sample| now.at.duration_since(s.at) >= MIN_WINDOW;
        let from = kept.0.filter(old).or(kept.1.filter(old)).or(kept.1);
        if kept.0.as_ref().is_none_or(old) {
            *kept = (Some(now), kept.0);
        }
        from.or(kept.0)
            .filter(|s| s.used_s <= used_s && s.at < now.at)
            .map(|s| (s, now))
    }

    fn cpu_view(&self, at: &Cgroup) -> Json {
        let version = match at {
            Cgroup::V2(_) => 2,
            Cgroup::V1 { .. } => 1,
            Cgroup::None(why) => {
                return json!({ "available": false, "cgroupVersion": null,
                               "unavailableText": no_cgroup(why) });
            }
        };
        let stat = match cpu_stat(at) {
            Ok(stat) => stat,
            Err((source, why)) => {
                return json!({
                    "available": false, "cgroupVersion": version,
                    "source": source,
                    "unavailableText": format!(
                        "The container's CPU time cannot be read: {source} — \
                         {why}."),
                });
            }
        };
        let host = self.container.available();
        let named = format!("cgroup v{version}");
        let (file, by_file) = if version == 2 {
            ("cpu.max", "cpu.max")
        } else {
            ("cpu.cfs_quota_us", "cpu.cfs")
        };
        let (limit, source, text) = match self.container.quota(at) {
            Quota::Vcpus(n) => (
                Some(n),
                by_file.to_string(),
                format!(
                    "The container may use {} vCPU ({named}, {file}), and \
                     the percentage is of that.",
                    round1(n)
                ),
            ),
            Quota::NoFile => (
                None,
                format!("no-{file}"),
                format!(
                    "This cgroup ({named}) has no {file}, so it has no CPU \
                     quota of its own; the percentage is of the {host} \
                     CPU(s) this process may run on."
                ),
            ),
            Quota::Unlimited => (
                None,
                "unlimited".to_string(),
                format!(
                    "No CPU quota ({named}, {file} says none): the container \
                     may use every CPU the host gives it, and the percentage \
                     is of the {host} CPU(s) this process may run on."
                ),
            ),
        };
        let of = limit.unwrap_or(host as f64);
        let window = self.since(stat.usage_s).map(|(from, to)| {
            let s = to.at.duration_since(from.at).as_secs_f64();
            (s, (to.used_s - from.used_s) / s)
        });
        json!({
            "available": true,
            "cgroupVersion": version,
            "source": stat.source,
            "limitVcpus": limit,
            "limitSource": source,
            "percentOfVcpus": of,
            "limitText": text,
            "sampled": "since-previous-sample",
            "windowSeconds": window.map(|w| round3(w.0)),
            "coresUsed": window.map(|w| round3(w.1)),
            "utilisationPercent": window.map(|w| round1(100.0 * w.1 / of)),
            "usageSeconds": round1(stat.usage_s),
            "userSeconds": stat.user_s.map(round1),
            "systemSeconds": stat.system_s.map(round1),
            "throttling": stat.throttling.map(|(periods, times, seconds)| {
                json!({
                    "periods": periods,
                    "throttledPeriods": times,
                    "throttledSeconds": round1(seconds),
                    "throttledPercentOfPeriods": (periods > 0).then(|| {
                        round1(100.0 * times as f64 / periods as f64)
                    }),
                })
            }),
            "throttlingText": stat.throttling.is_none().then_some(
                "The cgroup has no throttling counters: with no quota there \
                 is nothing to throttle against."),
        })
    }
}

const COUNTED: &str = "This node only.";

fn no_cgroup(why: &str) -> String {
    format!(
        "There is no cgroup at /sys/fs/cgroup: no cgroup v2 ({why}) and no \
         cgroup v1 memory or cpuacct controller."
    )
}

struct CpuStat {
    source: String,
    usage_s: f64,
    user_s: Option<f64>,
    system_s: Option<f64>,
    /// Periods, throttled periods, and the seconds throttled.
    throttling: Option<(u64, u64, f64)>,
}

/// `cpuSample()`, or the file and why it could not be read.
fn cpu_stat(at: &Cgroup) -> Result<CpuStat, (String, String)> {
    let shown = |p: &std::path::Path| p.display().to_string();
    match at {
        Cgroup::V2(dir) => {
            let file = dir.join("cpu.stat");
            let s = keyed(&read(&file).map_err(|e| (shown(&file), e))?);
            let sec = |k: &str| s.get(k).map(|us| *us as f64 / 1e6);
            Ok(CpuStat {
                source: shown(&file),
                usage_s: sec("usage_usec").unwrap_or(0.0),
                user_s: sec("user_usec"),
                system_s: sec("system_usec"),
                throttling: s.get("nr_periods").map(|p| {
                    (
                        *p,
                        s.get("nr_throttled").copied().unwrap_or(0),
                        sec("throttled_usec").unwrap_or(0.0),
                    )
                }),
            })
        }
        Cgroup::V1 {
            cpuacct: Some(dir),
            cpu,
            ..
        } => {
            let file = dir.join("cpuacct.usage");
            let ns: f64 = read(&file)
                .and_then(|t| {
                    t.trim().parse().map_err(|_| "it is not a number".into())
                })
                .map_err(|e| (shown(&file), e))?;
            let split =
                keyed(&read(&dir.join("cpuacct.stat")).unwrap_or_default());
            let ticks =
                |k: &str| split.get(k).map(|t| *t as f64 / TICKS_PER_SECOND);
            let s = cpu
                .as_ref()
                .and_then(|d| read(&d.join("cpu.stat")).ok())
                .map(|t| keyed(&t))
                .unwrap_or_default();
            Ok(CpuStat {
                source: shown(&file),
                usage_s: ns / 1e9,
                user_s: ticks("user"),
                system_s: ticks("system"),
                throttling: s.get("nr_periods").map(|p| {
                    (
                        *p,
                        s.get("nr_throttled").copied().unwrap_or(0),
                        s.get("throttled_time").copied().unwrap_or(0) as f64
                            / 1e9,
                    )
                }),
            })
        }
        _ => Err((
            "cpuacct.usage".into(),
            "there is no cpuacct controller for this process".into(),
        )),
    }
}

/// `memoryView()`.
fn memory_view(at: &Cgroup) -> Json {
    let (version, dir) = match at {
        Cgroup::None(why) => {
            return json!({ "available": false, "cgroupVersion": null,
                           "unavailableText": no_cgroup(why) });
        }
        Cgroup::V1 { memory: None, .. } => {
            return json!({
                "available": false, "cgroupVersion": 1,
                "unavailableText": "This cgroup v1 host has no memory \
                                    controller for this process.",
            });
        }
        Cgroup::V2(dir) => (2, dir),
        Cgroup::V1 {
            memory: Some(dir), ..
        } => (1, dir),
    };
    let pick = |v2: &'static str, v1: &'static str| {
        if version == 2 {
            v2
        } else {
            v1
        }
    };
    let number = |name: &str| {
        read(&dir.join(name))
            .and_then(|t| t.trim().parse::<f64>().map_err(|e| e.to_string()))
    };
    let current_file = pick("memory.current", "memory.usage_in_bytes");
    let source = dir.join(current_file).display().to_string();
    let current = match number(current_file) {
        Ok(n) => n,
        Err(why) => {
            return json!({
                "available": false, "cgroupVersion": version,
                "source": source,
                "unavailableText": format!(
                    "The container's memory cannot be read: {source} — \
                     {why}."),
            });
        }
    };
    let file = pick("memory.max", "memory.limit_in_bytes");
    let named = format!("cgroup v{version}");
    // `max` is not a number, and v1 says none with a very large one.
    let limit = number(file).ok().filter(|n| *n < NO_LIMIT);
    let (limit_source, limit_text) = match limit {
        Some(n) => (
            file.to_string(),
            format!(
                "The container may use {} MiB ({named}, {file}).",
                (n / MIB).round()
            ),
        ),
        None if read(&dir.join(file)).is_err() => (
            format!("no-{file}"),
            format!(
                "This cgroup ({named}) has no {file}, so it has no memory \
                 limit of its own and there is no percentage to give."
            ),
        ),
        None => (
            "unlimited".to_string(),
            format!(
                "No memory limit ({named}, {file} says none), so there is no \
                 percentage to give."
            ),
        ),
    };
    let stat = read(&dir.join("memory.stat")).ok().map(|t| keyed(&t));
    let of = |k: &str| stat.as_ref().and_then(|s| s.get(k)).copied();
    let (anon, cache) = (pick("anon", "rss"), pick("file", "cache"));
    let events = keyed(
        &read(&dir.join(pick("memory.events", "memory.oom_control")))
            .unwrap_or_default(),
    );
    json!({
        "available": true,
        "cgroupVersion": version,
        "source": source,
        "currentBytes": current,
        "limitBytes": limit,
        "limitSource": limit_source,
        "limitText": limit_text,
        "utilisationPercent": limit.filter(|n| *n > 0.0)
            .map(|n| round1(100.0 * current / n)),
        "peakBytes":
            number(pick("memory.peak", "memory.max_usage_in_bytes")).ok(),
        "anonBytes": of(anon),
        "fileBytes": of(cache),
        "kernelBytes": if version == 2 { of("kernel").map(|n| n as f64) }
                       else { number("memory.kmem.usage_in_bytes").ok() },
        "statText": if stat.is_some() {
            format!("{anon} is the processes' own memory; {cache} is page \
                     cache the kernel reclaims under pressure before it \
                     kills anything.")
        } else {
            "memory.stat cannot be read, so what the memory is made of is \
             not known.".to_string()
        },
        "oomKills": events.get("oom_kill").copied(),
    })
}

/// `Key:   123 kB` lines, as kibibytes (or a plain count).
fn keyed_kib(text: &str) -> std::collections::BTreeMap<String, u64> {
    text.lines()
        .filter_map(|line| {
            let (key, rest) = line.split_once(':')?;
            let n = rest.split_whitespace().next()?.parse().ok()?;
            Some((key.to_string(), n))
        })
        .collect()
}

/// `os.loadavg()`, `os.totalmem()` and `os.freemem()`.
fn machine_view(cpus: usize) -> Json {
    let proc =
        |f: &str| read(&PathBuf::from("/proc").join(f)).unwrap_or_default();
    let load: Vec<f64> = proc("loadavg")
        .split_whitespace()
        .take(3)
        .filter_map(|n| n.parse().ok())
        .collect();
    let memory = keyed_kib(&proc("meminfo"));
    let bytes = |k: &str| memory.get(k).copied().unwrap_or(0) * 1024;
    json!({
        "text": "The machine this container runs on — on Fargate, the \
                 micro-VM; on a workstation, the whole workstation. NOT the \
                 container: its free memory and load say nothing about the \
                 container's limit.",
        "loadavg": load,
        "totalmemBytes": bytes("MemTotal"),
        "freememBytes": bytes("MemAvailable"),
        "cpus": cpus,
    })
}

/// `totalsOf()` over the one node there is.
fn health_totals(view: &Json) -> Json {
    let (cpu, memory) = (&view["cpu"], &view["memory"]);
    let has = |part: &Json| u8::from(part["available"] == json!(true));
    json!({
        "nodes": 1, "nodesCounted": 1,
        "memoryNodes": has(memory),
        "memoryUsedBytes": memory["currentBytes"],
        "memoryLimitBytes": memory["limitBytes"],
        "memoryPercent": memory["utilisationPercent"],
        "cpuNodes": has(cpu),
        "cpuCoresUsed": cpu["coresUsed"],
        "cpuOf": cpu["percentOfVcpus"],
        "cpuPercent": cpu["utilisationPercent"],
        "processes": 1,
        "workerThreads": 0,
        "rssBytes": view["processes"]["totals"]["rssBytes"],
        "text": COUNTED,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // tests

    use std::collections::HashMap;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use sts_mgmt_api::request::Query;

    use super::*;

    /// A made-up `/sys/fs/cgroup` and `/proc`, removed at the end.
    struct Tree(PathBuf);

    impl Drop for Tree {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).unwrap();
        }
    }

    fn views(files: &[(&str, &str)]) -> (Tree, NodeViews) {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "sts-admin-node-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        for (name, text) in files {
            let at = dir.join(name);
            std::fs::create_dir_all(at.parent().unwrap()).unwrap();
            std::fs::write(at, text).unwrap();
        }
        let settings = Arc::new(Settings::new(
            json!({ "threads": { "crypto": 2, "request": 3 } }),
            HashMap::new(),
        ));
        let threads = Threads::start(&settings).unwrap();
        let container =
            Container::at(&dir.join("cgroup"), &dir.join("proc"), 8);
        let views = NodeViews::at(
            settings,
            threads,
            "thr-node-a",
            false,
            container,
            dir.join("proc/self"),
        );
        (Tree(dir), views)
    }

    fn ask(views: &NodeViews, op: &str, node: &str) -> Answered {
        let mut query = Query::new();
        if !node.is_empty() {
            query.insert("node".into(), json!(node));
        }
        views
            .answer(&Asked {
                operation_id: op,
                family: "",
                path: "",
                action: "",
                query: &query,
                body: &Json::Null,
                caller: None,
                base: "",
                setup: None,
            })
            .unwrap()
    }

    const FILES: &[(&str, &str)] = &[
        ("cgroup/cgroup.controllers", "cpu memory"),
        ("cgroup/cpu.max", "150000 100000"),
        (
            "cgroup/cpu.stat",
            "usage_usec 0\nuser_usec 0\nsystem_usec 0\nnr_periods 4\n\
             nr_throttled 1\nthrottled_usec 2000000",
        ),
        ("cgroup/memory.current", "1048576"),
        ("cgroup/memory.max", "4194304"),
        ("cgroup/memory.stat", "anon 5\nfile 6\nkernel 7"),
        ("cgroup/memory.events", "oom_kill 3"),
        ("proc/self/cgroup", "0::/"),
        (
            "proc/self/status",
            "Name:\tsts\nVmHWM:\t20 kB\nVmRSS:\t10 kB\n\
             RssAnon:\t4 kB\nThreads:\t9\n",
        ),
        (
            "proc/self/stat",
            "7 (a name) x) S 1 1 1 0 -1 0 0 0 0 0 250 100 0 0",
        ),
    ];

    #[tokio::test]
    async fn the_containers_figures_are_read() {
        let (_dir, views) = views(FILES);
        let answer = ask(&views, "getNodeHealth", "");
        assert_eq!(answer.status, 200);
        let b = answer.body;
        assert_eq!(b["runtime"], "rust");
        assert_eq!(b["cpu"]["limitVcpus"], 1.5);
        assert_eq!(b["cpu"]["limitSource"], "cpu.max");
        assert_eq!(b["cpu"]["throttling"]["throttledPercentOfPeriods"], 25.0);
        assert_eq!(b["memory"]["utilisationPercent"], 25.0);
        assert_eq!(b["memory"]["oomKills"], 3);
        let row = &b["processes"]["rows"][0];
        assert_eq!(row["rssBytes"], 10 * 1024);
        assert_eq!(row["allocatedBytes"], 4 * 1024);
        assert_eq!(row["cpuUserSeconds"], 2.5);
        assert_eq!(row["cpuSystemSeconds"], 1.0);
        assert_eq!(b["threads"]["total"], 9);
        assert_eq!(b["threads"]["request"], 3);
        assert_eq!(b["totals"]["memoryUsedBytes"], 1048576.0);
    }

    #[tokio::test]
    async fn a_container_with_no_cgroup_says_so() {
        let (_dir, views) = views(&[]);
        let b = ask(&views, "getNodeHealth", "").body;
        assert_eq!(b["cpu"]["available"], false);
        assert_eq!(b["memory"]["available"], false);
        assert!(b["processes"]["rows"][0]["rssBytes"].is_null());
    }

    /// Each answer holds to the model `/admin-api` checks it against.
    #[tokio::test]
    async fn the_answers_are_the_models() {
        for files in [FILES, &[]] {
            let (_dir, views) = views(files);
            views.threads.request.probe().await;
            for (op, path) in [
                ("getNodeHealth", "/admin-api/node-health"),
                ("getWorkerPools", "/admin-api/worker-pools"),
            ] {
                let answer = ask(&views, op, "thr-node-a");
                let problem = sts_mgmt_api::answer::problem_of(
                    "GET",
                    path,
                    200,
                    "application/json",
                    answer.body.to_string().as_bytes(),
                );
                assert_eq!(problem, None, "{op}");
            }
        }
    }

    #[tokio::test]
    async fn the_pools_count_what_ran() {
        let (_dir, views) = views(FILES);
        views.threads.crypto.run(|| ()).await.unwrap();
        let b = ask(&views, "getWorkerPools", "").body;
        assert_eq!(b["pools"], json!([]));
        let ids: Vec<&str> = b["threadPools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, ["request", "crypto", "blocking", "database"]);
        assert_eq!(b["threadPools"][1]["threads"], 2);
        assert_eq!(b["threadPools"][1]["finished"], 1);
    }

    #[tokio::test]
    async fn another_node_is_404_and_collecting_is_refused() {
        let (_dir, views) = views(FILES);
        let none = ask(&views, "getWorkerPools", "thr-node-b");
        assert_eq!(none.status, 404);
        assert_eq!(none.body["nodes"], json!(["thr-node-a"]));
        let refused = ask(&views, "collectGarbage", "");
        assert_eq!(refused.status, 400);
        assert_eq!(refused.code, Some(codes::STS_WORKER_0065));
    }

    #[test]
    fn a_name_that_is_an_address_is_not_shown() {
        for name in ["10.0.0.7", "ip-10-0-0-7.ec2.internal", "::1", ""] {
            assert!(display_name(name).starts_with("node-"), "{name}");
            assert_eq!(display_name(name).len(), 13, "{name}");
        }
        assert_eq!(display_name("node-a"), "node-a");
    }
}
