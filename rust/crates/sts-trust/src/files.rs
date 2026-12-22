// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Reading a file a setting names (`outbound_tls.ts`'s `readNamedFile()`).
//!
//! In product mode a setting may name only a file under a directory
//! `security.fileRoots` lists, so that an administrator of the console is
//! not a reader of the machine. The name is resolved, opened without
//! waiting (a FIFO would hold the process), and the file actually OPENED is
//! asked where it is — between the two a link may have been changed.

use std::fs::{self, File};
use std::io::Read;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::UNIX_EPOCH;

use sts_core::mode::Mode;
use sts_core::settings::Settings;

use crate::material::blocks_of;
use crate::ports::{FileProblem, NamedFiles};

/// `O_NONBLOCK` on Linux, which is the one system the image runs.
const O_NONBLOCK: i32 = 0o4000;

/// The machine's files, confined as `security.fileRoots` says.
pub struct ConfinedFiles {
    settings: Arc<Settings>,
    mode: Arc<Mode>,
}

fn io_problem(file: &str, action: &str, e: &std::io::Error) -> FileProblem {
    let code = match e.kind() {
        std::io::ErrorKind::NotFound => "ENOENT",
        std::io::ErrorKind::PermissionDenied => "EACCES",
        std::io::ErrorKind::IsADirectory => "EISDIR",
        std::io::ErrorKind::NotADirectory => "ENOTDIR",
        _ => "EIO",
    };
    let words = match code {
        "ENOENT" => "no such file or directory",
        "EACCES" => "permission denied",
        "EISDIR" => "illegal operation on a directory",
        "ENOTDIR" => "not a directory",
        _ => "i/o error",
    };
    let message = if action == "read" {
        format!("{}: {}, read", code, words)
    } else {
        format!("{}: {}, {} '{}'", code, words, action, file)
    };
    FileProblem::Io {
        code: code.to_string(),
        message,
    }
}

impl ConfinedFiles {
    // Hot path: a constructor.
    pub fn new(settings: Arc<Settings>, mode: Arc<Mode>) -> ConfinedFiles {
        ConfinedFiles { settings, mode }
    }

    /// `underFileRoots()`.
    fn under_roots(&self, real: &Path) -> bool {
        if !real.is_absolute() {
            return false;
        }
        self.settings
            .value_of("security.fileRoots")
            .as_list()
            .iter()
            .map(|root| root.trim())
            .filter(|root| !root.is_empty())
            .any(|root| {
                let base = fs::canonicalize(root).unwrap_or_else(|e| {
                    tracing::debug!("fileRoots: {}: {}", root, e);
                    PathBuf::from(root)
                });
                // By component, so /etc/ssl does not admit /etc/ssl-old.
                real.starts_with(&base)
            })
    }

    /// `namedFileAllowed()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn allowed(&self, file: &str) -> bool {
        if !self.mode.confines_named_files() {
            return true;
        }
        if !Path::new(file).is_absolute() {
            return false;
        }
        match fs::canonicalize(file) {
            Ok(real) => self.under_roots(&real),
            Err(e) => {
                tracing::debug!("a named file: {}", e);
                false
            }
        }
    }

    /// `descriptorRealPath()`: where the file that was opened is.
    fn opened_path(file: &str, opened: &File) -> Option<PathBuf> {
        let link = format!("/proc/self/fd/{}", opened.as_raw_fd());
        match fs::read_link(link) {
            Ok(real) => return Some(real),
            Err(e) => tracing::debug!("a descriptor's path: {}", e),
        }
        let real = fs::canonicalize(file).ok()?;
        let (named, held) =
            (fs::metadata(&real).ok()?, opened.metadata().ok()?);
        (named.dev() == held.dev() && named.ino() == held.ino()).then_some(real)
    }

    fn read_opened(
        &self,
        file: &str,
        mut opened: File,
    ) -> Result<String, FileProblem> {
        let is_file = opened
            .metadata()
            .map_err(|e| io_problem(file, "fstat", &e))?
            .is_file();
        let inside = is_file
            && Self::opened_path(file, &opened)
                .is_some_and(|real| self.under_roots(&real));
        if !inside {
            return Err(FileProblem::NotAllowed);
        }
        let mut bytes = Vec::new();
        opened
            .read_to_end(&mut bytes)
            .map_err(|e| io_problem(file, "read", &e))?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }
}

impl NamedFiles for ConfinedFiles {
    #[tracing::instrument(level = "debug", skip_all)]
    fn read(&self, file: &str) -> Result<String, FileProblem> {
        if !self.mode.confines_named_files() {
            return fs::read(file)
                .map(|b| String::from_utf8_lossy(&b).into_owned())
                .map_err(|e| {
                    let action = if e.kind() == std::io::ErrorKind::IsADirectory
                    {
                        "read"
                    } else {
                        "open"
                    };
                    io_problem(file, action, &e)
                });
        }
        if !self.allowed(file) {
            return Err(FileProblem::NotAllowed);
        }
        let opened = fs::OpenOptions::new()
            .read(true)
            .custom_flags(O_NONBLOCK)
            .open(file)
            .map_err(|e| io_problem(file, "open", &e))?;
        self.read_opened(file, opened)
    }

    #[tracing::instrument(level = "debug", skip_all)]
    fn modified_ms(&self, file: &str) -> Result<i64, FileProblem> {
        if !self.allowed(file) {
            return Err(FileProblem::NotAllowed);
        }
        let at = fs::metadata(file)
            .and_then(|m| m.modified())
            .map_err(|e| io_problem(file, "stat", &e))?;
        Ok(at
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|d| i64::try_from(d.as_millis()).ok())
            .unwrap_or(0))
    }
}

/// `caFilePems()`: a CA file's certificates, or why it gives none.
#[tracing::instrument(level = "debug", skip_all)]
pub fn ca_file_pems(
    files: &dyn NamedFiles,
    file: &str,
) -> Result<Vec<String>, String> {
    let text = files.read(file).map_err(|e| match e {
        FileProblem::NotAllowed => {
            "it is not a file in a directory security.fileRoots lists"
                .to_string()
        }
        FileProblem::Io { code, message } => format!(
            "it could not be read ({})",
            if code.is_empty() { message } else { code }
        ),
    })?;
    let pems = blocks_of(&text);
    if pems.is_empty() {
        return Err("it holds no PEM certificate".to_string());
    }
    Ok(pems)
}
