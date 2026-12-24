// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A DATASET'S FILE, OPENED (`risk/risk_expand.ts`): plain, gzip, or a zip
//! archive of one file, told apart by its first bytes and by nothing the
//! sender said.
//!
//! **WHAT IT EXPANDS TO IS BOUNDED TWICE**, by a size and by a multiple of
//! what was stored, and the bound is counted as the bytes come out: a size
//! an archive claims for itself is only ever a reason to refuse sooner.
//! Nothing is written to disk, so a name in an archive names nothing here.
//!
//! Everything blocks, and is a blocking thread's work.

use std::fs::File;
use std::io::{self, BufReader, Read, Seek, SeekFrom};
use std::path::Path;

use flate2::read::{DeflateDecoder, MultiGzDecoder};
use sts_core::errors::codes;
use sts_core::settings::Settings;

use crate::properties::{
    MAX_ZIP_DIRECTORY, MAX_ZIP_ENTRIES, RATIO_FLOOR_BYTES,
};
use crate::refusal::Refusal;

/// How far a compressed file may expand.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub max_bytes: u64,
    pub max_ratio: u64,
}

impl Limits {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn from_settings(settings: &Settings) -> Limits {
        let read = |key: &str| {
            u64::try_from(settings.value_of(key).as_int()).unwrap_or(0)
        };
        Limits {
            max_bytes: read("risk.expandedMaxBytes"),
            max_ratio: read("risk.expansionMaxRatio"),
        }
    }

    /// The most bytes a file of `stored` bytes may expand to.
    #[tracing::instrument(level = "debug")]
    pub fn allowance(self, stored: u64) -> u64 {
        let ratio = stored.saturating_mul(self.max_ratio.max(1));
        ratio.max(RATIO_FLOOR_BYTES).min(self.max_bytes)
    }
}

/// How a file is stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Packing {
    Plain,
    Gzip,
    Zip,
}

impl Packing {
    /// By the first bytes (`sniff()`).
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn of(head: &[u8]) -> Packing {
        match head {
            [0x1f, 0x8b, ..] => Packing::Gzip,
            [b'P', b'K', 3, 4, ..] | [b'P', b'K', 5, 6, ..] => Packing::Zip,
            _ => Packing::Plain,
        }
    }
}

fn bomb(expanded: u64, stored: u64, limits: Limits) -> Refusal {
    Refusal::new(
        codes::STS_RISK_0032,
        format!(
            "the file expands past what it may: more than {expanded} bytes \
             from {stored} stored, where the most allowed is {} \
             (risk.expandedMaxBytes {}, risk.expansionMaxRatio {} to 1). A \
             dataset does not compress like that; a decompression bomb does. \
             Nothing of it is kept.",
            limits.allowance(stored),
            limits.max_bytes,
            limits.max_ratio
        ),
    )
}

fn corrupt(kind: &str, why: impl std::fmt::Display) -> Refusal {
    Refusal::new(
        codes::STS_RISK_0034,
        format!(
            "the {kind} file could not be expanded: {why}. Nothing of it is \
             kept."
        ),
    )
}

fn shape(why: String) -> Refusal {
    Refusal::new(codes::STS_RISK_0033, why)
}

/// A refusal carried by a reader, whose own errors are [`io::Error`].
#[derive(Debug)]
struct Carried(Refusal);

impl std::fmt::Display for Carried {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0.why)
    }
}

impl std::error::Error for Carried {}

/// Counts what comes out, and refuses the byte past the most.
struct Counted<R> {
    inner: R,
    kind: &'static str,
    seen: u64,
    stored: u64,
    limits: Limits,
}

impl<R: Read> Read for Counted<R> {
    // Hot path (every piece of a file): no span.
    fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
        let count = self
            .inner
            .read(into)
            .map_err(|e| io::Error::other(Carried(corrupt(self.kind, e))))?;
        self.seen += count as u64;
        if self.seen > self.limits.allowance(self.stored) {
            let why = bomb(self.seen, self.stored, self.limits);
            return Err(io::Error::other(Carried(why)));
        }
        Ok(count)
    }
}

/// What a read of an [`open`]ed file failed of.
#[tracing::instrument(level = "debug", skip_all)]
pub fn refusal_of(e: io::Error) -> Refusal {
    let why = e.to_string();
    match e.into_inner().map(|inner| inner.downcast::<Carried>()) {
        Some(Ok(carried)) => carried.0,
        _ => Refusal {
            fault: true,
            ..Refusal::new(codes::STS_RISK_0005, why)
        },
    }
}

/// The file's content, whatever it is stored as (`open()`).
#[tracing::instrument(level = "debug")]
pub fn open(
    path: &Path,
    limits: Limits,
) -> Result<Box<dyn Read + Send>, Refusal> {
    let unreadable = |e: io::Error| refusal_of(e);
    let mut file = File::open(path).map_err(unreadable)?;
    let stored = file.metadata().map_err(unreadable)?.len();
    let mut head = Vec::with_capacity(4);
    Read::by_ref(&mut file)
        .take(4)
        .read_to_end(&mut head)
        .map_err(unreadable)?;
    file.seek(SeekFrom::Start(0)).map_err(unreadable)?;
    match Packing::of(&head) {
        Packing::Plain => Ok(Box::new(BufReader::new(file))),
        Packing::Gzip => Ok(Box::new(Counted {
            inner: MultiGzDecoder::new(BufReader::new(file)),
            kind: "gzip",
            seen: 0,
            stored,
            limits,
        })),
        Packing::Zip => Archive::new(file, stored)?.the_one_file(limits),
    }
}

/// A whole document of at most `most` bytes (`readText()`).
#[tracing::instrument(level = "debug")]
pub fn read_text(
    path: &Path,
    most: u64,
    limits: Limits,
) -> Result<String, Refusal> {
    let mut out = Vec::new();
    open(path, limits)?
        .take(most.saturating_add(1))
        .read_to_end(&mut out)
        .map_err(refusal_of)?;
    if out.len() as u64 > most {
        return Err(Refusal::new(
            codes::STS_RISK_0032,
            format!(
                "the file is larger than the {most} bytes a document of this \
                 kind may be."
            ),
        ));
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

/// An entry of a zip archive's directory.
#[derive(Debug)]
struct Entry {
    name: String,
    flags: u16,
    method: u16,
    crc: u32,
    packed: u64,
    size: u64,
    attributes: u32,
    at: u64,
}

/// A zip archive, as much of the format as one file in it takes: the
/// directory at its end, with the 64-bit forms, and one entry's bytes.
struct Archive {
    file: File,
    stored: u64,
}

// Little-endian numbers of a record; a short record is refused by its
// caller, which read as many bytes as it holds.
fn u16_at(b: &[u8], at: usize) -> u16 {
    b.get(at..at + 2)
        .map_or(0, |x| u16::from_le_bytes([x[0], x[1]]))
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from(u16_at(b, at)) | (u32::from(u16_at(b, at + 2)) << 16)
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    u64::from(u32_at(b, at)) | (u64::from(u32_at(b, at + 4)) << 32)
}

const END: usize = 22;
const END_MARK: u32 = 0x0605_4b50;
const END64_LOCATOR: usize = 20;
const END64_LOCATOR_MARK: u32 = 0x0706_4b50;
const END64: usize = 56;
const END64_MARK: u32 = 0x0606_4b50;
const ENTRY: usize = 46;
const ENTRY_MARK: u32 = 0x0201_4b50;
const LOCAL: usize = 30;
const LOCAL_MARK: u32 = 0x0403_4b50;

impl Archive {
    fn new(file: File, stored: u64) -> Result<Archive, Refusal> {
        Ok(Archive { file, stored })
    }

    fn bytes(&mut self, at: u64, count: usize) -> Result<Vec<u8>, Refusal> {
        let end = at.checked_add(count as u64);
        if end.is_none_or(|end| end > self.stored) {
            return Err(corrupt("zip", "it names bytes it does not have"));
        }
        let mut out = vec![0; count];
        self.file
            .seek(SeekFrom::Start(at))
            .and_then(|_| self.file.read_exact(&mut out))
            .map_err(|e| corrupt("zip", e))?;
        Ok(out)
    }

    /// Where the directory begins, and how many entries and bytes it has.
    fn directory(&mut self) -> Result<(u64, u64, u64), Refusal> {
        // The record is the last thing in the file but for a comment.
        let window = self.stored.min((END + usize::from(u16::MAX)) as u64);
        let from = self.stored - window;
        let tail = self.bytes(from, window as usize)?;
        let found = (0..=tail.len().saturating_sub(END)).rev().find(|at| {
            u32_at(&tail, *at) == END_MARK
                && at + END + usize::from(u16_at(&tail, at + 20)) == tail.len()
        });
        let Some(at) = found.filter(|_| tail.len() >= END) else {
            return Err(corrupt("zip", "it has no directory"));
        };
        let end = &tail[at..];
        let mut out = (
            u64::from(u32_at(end, 16)),
            u64::from(u16_at(end, 10)),
            u64::from(u32_at(end, 12)),
        );
        let wide = out.0 == u64::from(u32::MAX)
            || out.1 == u64::from(u16::MAX)
            || out.2 == u64::from(u32::MAX);
        let end_at = from + at as u64;
        if wide && end_at >= END64_LOCATOR as u64 {
            let place =
                self.bytes(end_at - END64_LOCATOR as u64, END64_LOCATOR)?;
            if u32_at(&place, 0) == END64_LOCATOR_MARK {
                let end = self.bytes(u64_at(&place, 8), END64)?;
                if u32_at(&end, 0) != END64_MARK {
                    return Err(corrupt(
                        "zip",
                        "its directory is not where \
                        it says",
                    ));
                }
                out = (u64_at(&end, 48), u64_at(&end, 32), u64_at(&end, 40));
            }
        }
        Ok(out)
    }

    fn entries(&mut self) -> Result<Vec<Entry>, Refusal> {
        let (from, count, size) = self.directory()?;
        if count > MAX_ZIP_ENTRIES as u64 {
            return Err(shape(format!(
                "the zip archive holds {count} entries, and a dataset \
                 upload must hold exactly one file. Zip the one file."
            )));
        }
        if size > MAX_ZIP_DIRECTORY {
            return Err(corrupt("zip", "its directory is too large"));
        }
        let all = self.bytes(from, size as usize)?;
        let mut at = 0;
        let mut out = Vec::new();
        for _ in 0..count {
            let b = &all[at.min(all.len())..];
            let name = usize::from(u16_at(b, 28));
            let extra = usize::from(u16_at(b, 30));
            let whole = ENTRY + name + extra + usize::from(u16_at(b, 32));
            if b.len() < whole || u32_at(b, 0) != ENTRY_MARK {
                return Err(corrupt("zip", "its directory is cut short"));
            }
            let mut entry = Entry {
                name: String::from_utf8_lossy(&b[ENTRY..ENTRY + name])
                    .into_owned(),
                flags: u16_at(b, 8),
                method: u16_at(b, 10),
                crc: u32_at(b, 16),
                packed: u64::from(u32_at(b, 20)),
                size: u64::from(u32_at(b, 24)),
                attributes: u32_at(b, 38),
                at: u64::from(u32_at(b, 42)),
            };
            entry.widen(&b[ENTRY + name..ENTRY + name + extra]);
            out.push(entry);
            at += whole;
        }
        Ok(out)
    }

    /// The one file in it, as it was before it was packed (`openZip()`).
    fn the_one_file(
        mut self,
        limits: Limits,
    ) -> Result<Box<dyn Read + Send>, Refusal> {
        let all = self.entries()?;
        let total = all.len();
        let files: Vec<Entry> = all
            .into_iter()
            .filter(|e| {
                !e.name.ends_with('/') && !e.name.starts_with("__MACOSX/")
            })
            .collect();
        let [entry] = files.as_slice() else {
            return Err(not_one(&files, total - files.len()));
        };
        let name = &entry.name;
        // The upper half of the attributes is a Unix file mode.
        if (entry.attributes >> 16) & 0o170_000 == 0o120_000 {
            return Err(shape(format!(
                "the zip entry {name} is a symbolic link, and a dataset is a \
                 file. A link is not read."
            )));
        }
        if entry.flags & 1 != 0 {
            return Err(shape(format!(
                "the zip entry {name} is encrypted, and an encrypted entry \
                 cannot be read here."
            )));
        }
        if entry.method != 0 && entry.method != 8 {
            return Err(shape(format!(
                "the zip entry {name} is compressed with method {}; only \
                 stored (0) and deflate (8) are read.",
                entry.method
            )));
        }
        if entry.size > limits.allowance(self.stored) {
            return Err(bomb(entry.size, self.stored, limits));
        }
        let head = self.bytes(entry.at, LOCAL)?;
        if u32_at(&head, 0) != LOCAL_MARK {
            return Err(corrupt("zip", "an entry is not where it says"));
        }
        let from = entry.at
            + LOCAL as u64
            + u64::from(u16_at(&head, 26))
            + u64::from(u16_at(&head, 28));
        if from
            .checked_add(entry.packed)
            .is_none_or(|e| e > self.stored)
        {
            return Err(corrupt("zip", "it names bytes it does not have"));
        }
        self.file
            .seek(SeekFrom::Start(from))
            .map_err(|e| corrupt("zip", e))?;
        let packed = BufReader::new(self.file).take(entry.packed);
        let inner: Box<dyn Read + Send> = if entry.method == 0 {
            Box::new(packed)
        } else {
            Box::new(DeflateDecoder::new(packed))
        };
        Ok(Box::new(Counted {
            inner: Checked {
                inner,
                crc: flate2::Crc::new(),
                left: entry.size,
                wanted: entry.crc,
            },
            kind: "zip",
            seen: 0,
            stored: self.stored,
            limits,
        }))
    }
}

impl Entry {
    /// The 64-bit form of each number the directory had no room for, in the
    /// order it names them.
    fn widen(&mut self, mut extra: &[u8]) {
        while extra.len() >= 4 {
            let size = usize::from(u16_at(extra, 2));
            let Some(field) = extra.get(4..4 + size) else {
                return;
            };
            if u16_at(extra, 0) == 1 {
                let mut at = 0;
                for number in [&mut self.size, &mut self.packed, &mut self.at] {
                    if *number == u64::from(u32::MAX) && at + 8 <= size {
                        *number = u64_at(field, at);
                        at += 8;
                    }
                }
                return;
            }
            extra = &extra[4 + size..];
        }
    }
}

fn not_one(files: &[Entry], skipped: usize) -> Refusal {
    let ies = |n: usize| if n == 1 { "y" } else { "ies" };
    let mut names = files
        .iter()
        .take(5)
        .map(|e| e.name.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    if files.len() > 5 {
        names.push_str(", …");
    }
    if !names.is_empty() {
        names = format!(" ({names})");
    }
    let beside = if skipped == 0 {
        String::new()
    } else {
        format!(
            " beside {skipped} director{} or __MACOSX entr{}",
            ies(skipped),
            ies(skipped)
        )
    };
    shape(format!(
        "the zip archive holds {} data entr{}{names}{beside}, and a dataset \
         upload must hold exactly one: which one is meant would be a guess. \
         Zip the one file.",
        files.len(),
        ies(files.len())
    ))
}

/// An entry's bytes, held to the size and the checksum its directory gives.
struct Checked<R> {
    inner: R,
    crc: flate2::Crc,
    left: u64,
    wanted: u32,
}

impl<R: Read> Read for Checked<R> {
    // Hot path (every piece of a file): no span.
    fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
        if into.is_empty() {
            return Ok(0);
        }
        let count = self.inner.read(into)?;
        self.crc.update(&into[..count]);
        let bad = |why: &str| Err(io::Error::other(why.to_string()));
        match self.left.checked_sub(count as u64) {
            None => return bad("an entry is larger than it says"),
            Some(left) => self.left = left,
        }
        if count == 0 && self.left > 0 {
            return bad("an entry is smaller than it says");
        }
        if count == 0 && self.crc.sum() != self.wanted {
            return bad("an entry's checksum is not what it says");
        }
        Ok(count)
    }
}

#[cfg(test)]
mod tests;
