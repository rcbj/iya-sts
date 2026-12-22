// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Reading and canonicalizing a document takes memory in proportion to the
//! document (#444). A copy of the namespace scope per level once took 948 MB
//! for 91 KB.
//!
//! Measured as the kernel's own peak for this process (`VmHWM`), never by
//! time, because an allocator that counts would need `unsafe`. So this is
//! one test in a file of its own, and it passes where there is no `/proc`.

#![allow(clippy::unwrap_used)] // a test file

use sts_xml::c14n::{exclusive, inclusive, Options};
use sts_xml::dom::{Document, MAX_DEPTH};

/// The most memory this process has held, in KB.
fn peak_kb() -> Option<usize> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find(|l| l.starts_with("VmHWM:"))?;
    line.split_whitespace().nth(1)?.parse().ok()
}

/// `deep` is 5000 declarations at the root over as many levels as may nest:
/// a copy per level is over 200 MB. `wide` is one 20 KB namespace name used
/// by 5000 elements: a copy per element is 100 MB. Both are read and
/// canonicalized in under 40.
#[test]
fn memory_is_in_proportion_to_the_document() {
    let Some(before) = peak_kb() else {
        eprintln!("no /proc/self/status: memory is not measured");
        return;
    };
    let declared: String = (0..5000)
        .map(|n| format!(" xmlns:p{n}='urn:{n}'"))
        .collect();
    let deep = format!(
        "<r{}>{}{}</r>",
        declared,
        "<a xmlns:q='u'>".repeat(MAX_DEPTH - 1),
        "</a>".repeat(MAX_DEPTH - 1)
    );
    let wide = format!(
        "<r xmlns='urn:{}'>{}</r>",
        "x".repeat(20_000),
        "<a/>".repeat(5_000)
    );
    for (name, xml) in [("deep", deep), ("wide", wide)] {
        let doc = Document::parse(&xml).unwrap();
        let root = doc.document_element().unwrap();
        for form in [exclusive, inclusive] {
            assert!(!form(&doc, root, &Options::default()).is_empty());
        }
        let grown = peak_kb().unwrap() - before;
        assert!(
            grown < 40_000,
            "{name}: {grown} KB for {} characters",
            xml.len()
        );
    }
}
