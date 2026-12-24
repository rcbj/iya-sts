// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Archives an administrator did not mean to send, and ones somebody did.

#![allow(clippy::unwrap_used)] // tests

use std::io::Write;
use std::path::PathBuf;

use flate2::write::{DeflateEncoder, GzEncoder};
use flate2::Compression;

use super::*;

const LIMITS: Limits = Limits {
    max_bytes: 1 << 30,
    max_ratio: 100,
};

/// A file of its own, gone with the test.
struct Temp(PathBuf);

impl Temp {
    fn new(bytes: &[u8]) -> Temp {
        let name = sts_crypto::random::random_uuid().unwrap();
        let at = std::env::temp_dir().join(format!("sts-risk-{name}"));
        std::fs::write(&at, bytes).unwrap();
        Temp(at)
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        drop(std::fs::remove_file(&self.0));
    }
}

fn read(bytes: &[u8], limits: Limits) -> Result<Vec<u8>, Refusal> {
    let file = Temp::new(bytes);
    let mut out = Vec::new();
    let mut from = open(&file.0, limits)?;
    std::io::copy(&mut from, &mut out).map_err(refusal_of)?;
    Ok(out)
}

fn deflated(content: &[u8]) -> Vec<u8> {
    let mut to = DeflateEncoder::new(Vec::new(), Compression::best());
    to.write_all(content).unwrap();
    to.finish().unwrap()
}

/// An entry as an archive is given one, every number of it anyone's.
struct Given {
    name: &'static str,
    packed: Vec<u8>,
    method: u16,
    flags: u16,
    crc: u32,
    size: u32,
    mode: u32,
}

impl Given {
    fn of(name: &'static str, content: &[u8]) -> Given {
        let mut crc = flate2::Crc::new();
        crc.update(content);
        Given {
            name,
            packed: deflated(content),
            method: 8,
            flags: 0,
            crc: crc.sum(),
            size: content.len() as u32,
            mode: 0o100_644,
        }
    }
}

fn zip(entries: &[Given]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut directory = Vec::new();
    for e in entries {
        let at = out.len() as u32;
        let common = |to: &mut Vec<u8>| {
            to.extend([20, 0]);
            to.extend(e.flags.to_le_bytes());
            to.extend(e.method.to_le_bytes());
            to.extend([0; 4]);
            to.extend(e.crc.to_le_bytes());
            to.extend((e.packed.len() as u32).to_le_bytes());
            to.extend(e.size.to_le_bytes());
            to.extend((e.name.len() as u16).to_le_bytes());
            to.extend([0, 0]);
        };
        out.extend(LOCAL_MARK.to_le_bytes());
        common(&mut out);
        out.extend(e.name.as_bytes());
        out.extend(&e.packed);
        directory.extend(ENTRY_MARK.to_le_bytes());
        directory.extend([20, 3]);
        common(&mut directory);
        directory.extend([0; 6]);
        directory.extend((e.mode << 16).to_le_bytes());
        directory.extend(at.to_le_bytes());
        directory.extend(e.name.as_bytes());
    }
    let from = out.len() as u32;
    out.extend(&directory);
    out.extend(END_MARK.to_le_bytes());
    out.extend([0; 4]);
    for _ in 0..2 {
        out.extend((entries.len() as u16).to_le_bytes());
    }
    out.extend((directory.len() as u32).to_le_bytes());
    out.extend(from.to_le_bytes());
    out.extend([0, 0]);
    out
}

#[track_caller]
fn refused(bytes: &[u8], limits: Limits, code: sts_core::errors::ErrorCode) {
    let why = read(bytes, limits).unwrap_err();
    assert_eq!(why.code, code, "{}", why.why);
    assert!(!why.fault);
}

#[test]
fn a_file_is_read_whatever_it_is_stored_as() {
    let text = b"192.0.2.1\n".repeat(1000);
    assert_eq!(read(&text, LIMITS).unwrap(), text);
    assert_eq!(read(b"P", LIMITS).unwrap(), b"P");
    let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
    gz.write_all(&text).unwrap();
    let gz = gz.finish().unwrap();
    assert_eq!(read(&gz, LIMITS).unwrap(), text);
    // Two members, one file.
    assert_eq!(read(&gz.repeat(2), LIMITS).unwrap(), text.repeat(2));
    let beside = [
        Given::of("a/", b""),
        Given::of("__MACOSX/._list", b"x"),
        Given::of("a/list.txt", &text),
    ];
    assert_eq!(read(&zip(&beside), LIMITS).unwrap(), text);
    let plain = Given {
        packed: text.clone(),
        method: 0,
        ..Given::of("list.txt", &text)
    };
    assert_eq!(read(&zip(&[plain]), LIMITS).unwrap(), text);
}

#[test]
fn what_expands_too_far_is_refused_as_it_does() {
    let zeros = vec![0; 40 << 20];
    let mut gz = GzEncoder::new(Vec::new(), Compression::best());
    gz.write_all(&zeros).unwrap();
    let gz = gz.finish().unwrap();
    refused(&gz, LIMITS, codes::STS_RISK_0032);
    let honest = zip(&[Given::of("list", &zeros)]);
    refused(&honest, LIMITS, codes::STS_RISK_0032);
    // One that gives a small size for itself is stopped at that size.
    let lying = Given {
        size: 10,
        ..Given::of("list", &zeros)
    };
    refused(&zip(&[lying]), LIMITS, codes::STS_RISK_0034);
    // By size, where the ratio would let it through.
    let small = Limits {
        max_bytes: 1000,
        max_ratio: 100_000,
    };
    refused(&gz, small, codes::STS_RISK_0032);
    let wide = Limits {
        max_bytes: 1 << 30,
        max_ratio: 100_000,
    };
    assert_eq!(read(&gz, wide).unwrap().len(), zeros.len());
}

#[test]
fn an_archive_of_anything_but_one_file_is_refused() {
    let code = codes::STS_RISK_0033;
    refused(&zip(&[]), LIMITS, code);
    refused(&zip(&[Given::of("a/", b"")]), LIMITS, code);
    let two = [Given::of("a", b"1"), Given::of("b", b"2")];
    refused(&zip(&two), LIMITS, code);
    let link = Given {
        mode: 0o120_777,
        ..Given::of("list", b"/etc/passwd")
    };
    refused(&zip(&[link]), LIMITS, code);
    let secret = Given {
        flags: 1,
        ..Given::of("list", b"1")
    };
    refused(&zip(&[secret]), LIMITS, code);
    let other = Given {
        method: 12,
        ..Given::of("list", b"1")
    };
    refused(&zip(&[other]), LIMITS, code);
}

#[test]
fn a_broken_archive_is_refused_and_never_a_panic() {
    let code = codes::STS_RISK_0034;
    let good = zip(&[Given::of("list", b"192.0.2.1\n")]);
    let wrong = Given {
        crc: 7,
        ..Given::of("list", b"1")
    };
    refused(&zip(&[wrong]), LIMITS, code);
    let short = Given {
        size: 9,
        ..Given::of("list", b"1")
    };
    refused(&zip(&[short]), LIMITS, code);
    for cut in 4..good.len() {
        assert!(read(&good[..cut], LIMITS).is_err(), "cut at {cut}");
    }
    // Every byte of it, changed: refused or read, and no more than that.
    for at in 4..good.len() {
        for value in [0, 0x7f, 0xff] {
            let mut bad = good.clone();
            bad[at] = value;
            if let Ok(read) = read(&bad, LIMITS) {
                assert_eq!(read, b"192.0.2.1\n", "byte {at}");
            }
        }
    }
    let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
    gz.write_all(b"192.0.2.1\n").unwrap();
    let gz = gz.finish().unwrap();
    refused(&gz[..gz.len() - 3], LIMITS, code);
}

#[test]
fn a_document_has_a_size_of_its_own() {
    let file = Temp::new(&[b'a'; 100]);
    assert_eq!(read_text(&file.0, 100, LIMITS).unwrap().len(), 100);
    let why = read_text(&file.0, 99, LIMITS).unwrap_err();
    assert_eq!(why.code, codes::STS_RISK_0032);
}
