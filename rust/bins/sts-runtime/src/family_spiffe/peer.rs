// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE PROCESS AT THE OTHER END OF A UNIX SOCKET (`spiffe/spiffe_peer.ts`):
//! what the kernel says of it as the connection is accepted, and whether it
//! is still that process at each call.
//!
//! A pid is reused, so what is held is a pidfd, the process's start time and
//! the file it was executing. Node reads the credentials through a native
//! module it may lack; here they are always readable, so the refusals for a
//! missing module (STS-SPIFFE-0113 and its sentences) have nothing to say.

use std::os::fd::OwnedFd;
use std::os::unix::fs::MetadataExt;
use std::sync::atomic::{AtomicU64, Ordering};

use rustix::event::{poll, PollFd, PollFlags, Timespec};
use rustix::process::{pidfd_open, Pid, PidfdFlags};
use serde_json::{json, Value as Json};
use sts_spiffe::registry::Selector;
use tokio::net::UnixStream;

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// Whether the SPIRE Server API's socket was private when a connection to it
/// was accepted, and why not.
#[derive(Clone, Debug)]
pub enum Boundary {
    Private,
    Open(String),
}

/// One process, as it was seen.
#[derive(Debug, Default)]
pub struct Observed {
    /// `unix:attested-<n>`: what the connection is called in a log.
    pub tag: String,
    pub pid: i32,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pidfd: Option<OwnedFd>,
    pub proc_root: String,
    /// Its `/proc` entry could be read, so it can be told from a later
    /// process of its pid.
    pub visible: bool,
    starttime: String,
    exe: (u64, u64),
    pub selectors: Vec<Selector>,
    pub error: String,
    /// What of it could not be attested, and why.
    pub note: &'static str,
    pub local_socket: Option<Boundary>,
}

fn starttime_of(proc_root: &str, pid: i32) -> String {
    // The name of the program is in parentheses and may hold any character,
    // so the fields are counted from the last one.
    match std::fs::read_to_string(format!("{proc_root}/{pid}/stat")) {
        Ok(stat) => stat
            .rsplit_once(')')
            .and_then(|(_, rest)| rest.split_whitespace().nth(19))
            .unwrap_or("")
            .to_string(),
        Err(e) => {
            tracing::debug!("spiffe: no start time for a peer: {e}");
            String::new()
        }
    }
}

fn exe_of(proc_root: &str, pid: i32) -> (u64, u64) {
    match std::fs::metadata(format!("{proc_root}/{pid}/exe")) {
        Ok(file) => (file.dev(), file.ino()),
        Err(e) => {
            tracing::debug!("spiffe: a peer's program is not readable: {e}");
            (0, 0)
        }
    }
}

fn open_pidfd(pid: i32) -> Option<OwnedFd> {
    let pid = Pid::from_raw(pid)?;
    match pidfd_open(pid, PidfdFlags::empty()) {
        Ok(fd) => Some(fd),
        Err(e) => {
            tracing::debug!("spiffe: pidfd_open: {e}");
            None
        }
    }
}

// A pidfd is readable once its process has exited.
fn alive(pidfd: &OwnedFd) -> bool {
    let mut asked = [PollFd::new(pidfd, PollFlags::IN)];
    let now = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    matches!(poll(&mut asked, Some(&now)), Ok(0))
}

impl Observed {
    /// `observe(socket)`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn accepted(stream: &UnixStream, proc_root: &str) -> Observed {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed) + 1;
        let mut facts = Observed {
            tag: format!("unix:attested-{n}"),
            proc_root: proc_root.to_string(),
            ..Observed::default()
        };
        match stream.peer_cred() {
            Err(e) => facts.error = format!("SO_PEERCRED failed: {e}"),
            Ok(cred) => {
                facts.pid = cred.pid().unwrap_or(0);
                facts.uid = Some(cred.uid());
                facts.gid = Some(cred.gid());
                facts.look();
                if !facts.visible {
                    facts.note = if facts.pid > 0 {
                        "the peer's process could not be read, so only its \
                         uid and gid are attested"
                    } else {
                        "the peer is in another pid namespace (pid 0), so \
                         only its uid and gid are attested — share the pid \
                         namespace for the rest"
                    };
                    tracing::debug!("spiffe: {}", facts.note);
                }
            }
        }
        facts
    }

    /// `observePid(pid)`: a process a broker names. `Ok(None)` for one that
    /// is not there.
    #[tracing::instrument(level = "debug")]
    pub fn referenced(
        pid: i32,
        proc_root: &str,
    ) -> Result<Option<Observed>, String> {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed) + 1;
        let mut facts = Observed {
            tag: format!("broker:pid-{n}"),
            pid,
            proc_root: proc_root.to_string(),
            ..Observed::default()
        };
        facts.look();
        if facts.pidfd.is_none() {
            let entry = format!("{proc_root}/{pid}");
            return if std::path::Path::new(&entry).exists() {
                Err("the process could not be opened (pidfd_open)".into())
            } else {
                Ok(None)
            };
        }
        if !facts.visible {
            return Err("the process's /proc entry could not be read".into());
        }
        Ok(Some(facts))
    }

    // The pidfd first: what is read after it is of the process it holds, or
    // of none.
    fn look(&mut self) {
        if self.pid <= 0 {
            return;
        }
        self.pidfd = open_pidfd(self.pid);
        self.starttime = starttime_of(&self.proc_root, self.pid);
        self.exe = exe_of(&self.proc_root, self.pid);
        self.visible = !self.starttime.is_empty() && self.pidfd.is_some();
    }

    /// A connection's row in `state()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn to_json(&self) -> Json {
        let id = |id: Option<u32>| id.map_or(-1, i64::from);
        json!({
            "tag": self.tag, "pid": self.pid, "uid": id(self.uid),
            "gid": id(self.gid), "visible": self.visible,
            "pidfdSource":
                if self.pidfd.is_some() { "pidfd_open" } else { "" },
            "selectors": self.selectors.len(), "error": self.error,
            "note": self.note,
        })
    }

    /// `stillValid(facts)`: why this is no longer the process it was, or
    /// `None`.
    // A hot path, every call on a Unix socket: no span.
    pub fn changed(&self) -> Option<&'static str> {
        if !self.visible {
            return None;
        }
        if !self.pidfd.as_ref().is_some_and(alive) {
            return Some("the process that connected has exited");
        }
        if starttime_of(&self.proc_root, self.pid) != self.starttime {
            return Some(
                "the pid that connected now belongs to another process",
            );
        }
        if exe_of(&self.proc_root, self.pid) != self.exe {
            return Some(
                "the process that connected has since executed a different \
                 program",
            );
        }
        None
    }
}
