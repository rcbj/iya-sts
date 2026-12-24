// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHERE A REPORT IS BUILT BEFORE IT IS STORED (`report/staging.ts`,
//! #1045): a file in the directory `risk.uploadDirectory` names, which this
//! process holds until the report is stored or given up.
//!
//! The file goes with its [`Staged`], however the run ended. What a process
//! that stopped half way left behind is the sweep's ([`Staging::sweep`]),
//! which runs in every process.
//!
//! It blocks, so it is for a thread of the blocking pool.

use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use sts_core::errors::codes;
use sts_core::log::tag;
use sts_crypto::raw_sig::Sha256Digester;

use crate::executor::too_many_bytes;
use crate::properties::{PIECE_BYTES, STALE_GRACE_MS};
use crate::refusal::Refusal;

/// The id of the clean-up job.
pub const CLEANUP_JOB: &str = "report.build-cleanup";
/// Free space kept beyond the file itself (`common/properties.ts`): on a
/// disk left with nothing the next log line cannot be written.
pub const RESERVE_BYTES: u64 = 16 * 1024 * 1024;

const PREFIX: &str = "report-build-";
const SUFFIX: &str = ".part";

/// The directory as it is resolved now.
pub type Directory = Arc<dyn Fn() -> PathBuf + Send + Sync>;

/// The builds of this process.
pub struct Staging {
    directory: Directory,
    /// This process's mark on its files.
    process: String,
    held: Arc<Mutex<HashSet<PathBuf>>>,
}

/// What a sweep did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Swept {
    pub held: usize,
    pub removed: usize,
}

fn unwritable() -> Refusal {
    Refusal::new(
        codes::STS_REPORT_0050,
        "unavailable",
        "The report could not be built now. Try again later.",
    )
}

/// The refusal of a build file that could not be written or read back.
#[tracing::instrument(level = "debug", skip_all)]
pub fn failed(what: &str, why: &dyn std::fmt::Display) -> Refusal {
    tracing::error!("{}report: {what}: {why}", tag(codes::STS_REPORT_0050));
    unwritable()
}

// The owner's process in a build file's name, where it is one.
fn process_of(name: &str) -> Option<&str> {
    let rest = name.strip_prefix(PREFIX)?.strip_suffix(SUFFIX)?;
    let (process, id) = rest.split_once('-')?;
    let named = !process.is_empty()
        && process
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    let id = id.len() == 36
        && id
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f' | b'-'));
    (named && id).then_some(process)
}

/// The free bytes an unprivileged writer may use.
fn free_bytes(directory: &Path) -> Option<u64> {
    match rustix::fs::statvfs(directory) {
        Ok(s) => Some(s.f_bavail.saturating_mul(s.f_frsize)),
        Err(e) => {
            // As Node: a filesystem that does not say is written to.
            tracing::debug!("report: the free space is not known: {e}");
            None
        }
    }
}

impl Staging {
    /// # Errors
    /// No random bytes could be drawn.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(directory: Directory) -> Result<Staging, String> {
        let mark = sts_crypto::random::random_bytes(4)
            .map_err(|e| e.to_string())?
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        Ok(Staging {
            directory,
            process: format!("{}x{mark}", std::process::id()),
            held: Arc::default(),
        })
    }

    /// This process's mark.
    // A hot path, a field: no span.
    pub fn process(&self) -> &str {
        &self.process
    }

    /// Opens a build file, once the directory can be written and has room
    /// for `cap` bytes and the reserve.
    ///
    /// # Errors
    /// There is no room, or the directory cannot be written.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn open(&self, cap: u64) -> Result<Staged, Refusal> {
        let directory = (self.directory)();
        let shown = directory.display();
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&directory)
            .map_err(|e| {
                failed(
                    &format!(
                        "the staging directory {shown} \
                         (risk.uploadDirectory) cannot be written"
                    ),
                    &e,
                )
            })?;
        let need = cap.saturating_add(RESERVE_BYTES);
        if let Some(free) = free_bytes(&directory).filter(|f| *f < need) {
            tracing::warn!(
                "{}report: a job was refused room to build: {shown} has \
                 {free} bytes free and a report of up to {cap} bytes needs \
                 {need}.",
                tag(codes::STS_REPORT_0049)
            );
            return Err(Refusal::new(
                codes::STS_REPORT_0049,
                "unavailable",
                "There is no room to build the report now. Try again later.",
            ));
        }
        let id = sts_crypto::random::random_uuid()
            .map_err(|e| failed("a build file could not be named", &e))?;
        let name = format!("{PREFIX}{}-{id}{SUFFIX}", self.process);
        let path = directory.join(name);
        let digest = Sha256Digester::new()
            .map_err(|e| failed("a build could not be digested", &e))?;
        // Held before it exists: a sweep between the two would take it.
        self.lock().insert(path.clone());
        let mut staged = Staged {
            path,
            cap,
            file: None,
            digest: Some(digest),
            pending: Vec::new(),
            bytes: 0,
            held: self.held.clone(),
        };
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&staged.path);
        staged.file = Some(file.map_err(|e| {
            failed(&format!("a build file could not be created in {shown}"), &e)
        })?);
        Ok(staged)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashSet<PathBuf>> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Touches the files this process is building, and removes the ones
    /// nobody is: its own that it no longer holds, and another process's
    /// that has not been touched for `most_ms` and the grace.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn sweep(&self, most_ms: i64) -> Swept {
        let mut out = Swept::default();
        let names = match fs::read_dir((self.directory)()) {
            Ok(names) => names,
            Err(e) => {
                tracing::debug!("report: there is nothing to sweep: {e}");
                return out;
            }
        };
        let stale = Duration::from_millis(
            most_ms.saturating_add(STALE_GRACE_MS).unsigned_abs(),
        );
        let now = SystemTime::now();
        for one in names.flatten() {
            let name = one.file_name();
            let Some(process) = name.to_str().and_then(process_of) else {
                continue;
            };
            let path = one.path();
            if self.lock().contains(&path) {
                out.held += 1;
                let touched =
                    File::open(&path).and_then(|file| file.set_modified(now));
                if let Err(e) = touched {
                    tracing::debug!("report: a build was not touched: {e}");
                }
                continue;
            }
            let ours = process == self.process;
            let left = ours
                || one
                    .metadata()
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|at| now.duration_since(at).ok())
                    .is_some_and(|age| age > stale);
            if left && remove(&path) {
                out.removed += 1;
                tracing::warn!(
                    "{}report: removed the leftover build {}, which {}.",
                    tag(codes::STS_REPORT_0052),
                    name.to_string_lossy(),
                    if ours {
                        "this process no longer holds"
                    } else {
                        "no live process has touched for \
                         report.asyncMaxMs and fifteen minutes"
                    }
                );
            }
        }
        out
    }
}

// Whether the file is gone. One that will not go is the next sweep's.
fn remove(path: &Path) -> bool {
    match fs::remove_file(path) {
        Ok(()) => true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
        Err(e) => {
            tracing::warn!(
                "{}report: the build file {} could not be removed; the \
                 {CLEANUP_JOB} job will try again: {e}",
                tag(codes::STS_REPORT_0052),
                path.file_name().unwrap_or_default().to_string_lossy()
            );
            false
        }
    }
}

/// One report being built. The file is gone once this is.
pub struct Staged {
    path: PathBuf,
    cap: u64,
    file: Option<File>,
    digest: Option<Sha256Digester>,
    pending: Vec<u8>,
    bytes: u64,
    held: Arc<Mutex<HashSet<PathBuf>>>,
}

/// A build that is whole.
pub struct Built {
    staged: Staged,
    pub bytes: u64,
    pub sha256: String,
}

impl Staged {
    /// Adds text.
    ///
    /// # Errors
    /// The report has passed its cap, or the file would not take it.
    // Hot path (every piece of a report): no span.
    pub fn write(&mut self, text: &str) -> Result<(), Refusal> {
        let chunk = text.as_bytes();
        self.bytes += chunk.len() as u64;
        if self.bytes > self.cap {
            return Err(too_many_bytes());
        }
        if let Some(digest) = &mut self.digest {
            digest
                .update(chunk)
                .map_err(|e| failed("a build could not be digested", &e))?;
        }
        self.pending.extend_from_slice(chunk);
        if self.pending.len() >= PIECE_BYTES {
            self.flush()?;
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), Refusal> {
        if let Some(file) = &mut self.file {
            file.write_all(&self.pending)
                .map_err(|e| failed("a build file was not written", &e))?;
        }
        self.pending.clear();
        Ok(())
    }

    /// Writes what is waiting and closes the file.
    ///
    /// # Errors
    /// The file would not take it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn finish(mut self) -> Result<Built, Refusal> {
        self.flush()?;
        self.file = None;
        let digest = self.digest.take().map(Sha256Digester::hex);
        let sha256 = digest
            .transpose()
            .map_err(|e| failed("a build could not be digested", &e))?
            .unwrap_or_default();
        Ok(Built {
            bytes: self.bytes,
            sha256,
            staged: self,
        })
    }
}

impl Drop for Staged {
    fn drop(&mut self) {
        self.file = None;
        remove(&self.path);
        self.held
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.path);
    }
}

impl Built {
    /// The file, to be read a piece at a time.
    ///
    /// # Errors
    /// It cannot be read back.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn read(&self) -> std::io::Result<Pieced> {
        Ok(Pieced(File::open(&self.staged.path)?))
    }
}

/// A build's pieces, [`PIECE_BYTES`] each but the last.
pub struct Pieced(File);

impl Pieced {
    /// The next, or `None` after the last.
    ///
    /// # Errors
    /// The file would not be read.
    // Hot path (every piece of a report): no span.
    pub fn piece(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        let mut piece = Vec::with_capacity(PIECE_BYTES);
        (&mut self.0)
            .take(PIECE_BYTES as u64)
            .read_to_end(&mut piece)?;
        Ok((!piece.is_empty()).then_some(piece))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// A directory that goes with its test.
    struct Scratch(PathBuf);

    impl Drop for Scratch {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    fn here() -> (Scratch, Staging) {
        let id = sts_crypto::random::random_uuid().unwrap();
        let dir = std::env::temp_dir().join(format!("reports-{id}"));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("builds");
        let staging = Staging::new(Arc::new(move || path.clone())).unwrap();
        (Scratch(dir), staging)
    }

    fn files(staging: &Staging) -> usize {
        fs::read_dir((staging.directory)()).map_or(0, Iterator::count)
    }

    #[test]
    fn a_build_is_read_back_in_pieces_and_goes_with_its_holder() {
        let (_dir, staging) = here();
        let mut staged = staging.open(4 * PIECE_BYTES as u64).unwrap();
        let text = "é".repeat(PIECE_BYTES / 2);
        staged.write(&text).unwrap();
        staged.write("tail").unwrap();
        let built = staged.finish().unwrap();
        assert_eq!(built.bytes as usize, PIECE_BYTES + 4);
        let whole = format!("{text}tail");
        assert_eq!(
            built.sha256,
            sts_crypto::content_hash::sha256_hex(whole.as_bytes())
        );
        let mut pieces = built.read().unwrap();
        assert_eq!(pieces.piece().unwrap().unwrap().len(), PIECE_BYTES);
        assert_eq!(pieces.piece().unwrap().unwrap(), b"tail");
        assert!(pieces.piece().unwrap().is_none());
        assert_eq!(files(&staging), 1);
        drop(built);
        assert_eq!(files(&staging), 0);
    }

    #[test]
    fn past_its_cap_nothing_more_is_kept() {
        let (_dir, staging) = here();
        let mut staged = staging.open(5).unwrap();
        staged.write("12345").unwrap();
        let no = staged.write("6").unwrap_err();
        assert_eq!(no.code, codes::STS_REPORT_0005);
        drop(staged);
        assert_eq!(files(&staging), 0);
    }

    #[test]
    fn a_disk_without_the_room_refuses_before_a_file_is_made() {
        let (_dir, staging) = here();
        let no = staging.open(u64::MAX).err().unwrap();
        assert_eq!(no.code, codes::STS_REPORT_0049);
        assert_eq!(files(&staging), 0);
    }

    #[test]
    fn the_sweep_takes_what_nobody_builds_and_nothing_else() {
        let (_dir, staging) = here();
        let building = staging.open(10).unwrap();
        let at = (staging.directory)();
        let put = |name: &str, age_s: u64| {
            let file = File::create(at.join(name)).unwrap();
            let then = SystemTime::now() - Duration::from_secs(age_s);
            file.set_modified(then).unwrap();
        };
        let id = "00000000-0000-4000-8000-000000000000";
        put(&format!("report-build-{}-{id}.part", staging.process), 0);
        put(&format!("report-build-1xaa-{id}.part"), 20 * 60);
        put(&format!("report-build-2xbb-{id}.part"), 60);
        put("somebody-elses.part", 90 * 24 * 60 * 60);
        let swept = staging.sweep(1000);
        assert_eq!(
            swept,
            Swept {
                held: 1,
                removed: 2
            }
        );
        assert_eq!(files(&staging), 3);
        drop(building);
        assert_eq!(files(&staging), 2);
    }
}
