// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What may stand beside a document's root, against Node: each text in
//! `xml-documents-node.json`, whether `common/validation.js`'s `parseXml()`
//! reads it, and the document it serializes to.
//!
//! The directory is `STS_CRYPTO_VECTORS`; with it unset this test says so
//! and passes.

#![allow(clippy::unwrap_used)] // a test file

use serde_json::Value as Json;
use sts_xml::dom::Document;

#[test]
fn a_document_is_read_or_refused_as_node_does() {
    let Ok(dir) = std::env::var("STS_CRYPTO_VECTORS") else {
        eprintln!(
            "STS_CRYPTO_VECTORS is not set: xml-documents-node.json is not \
             checked"
        );
        return;
    };
    let path = std::path::Path::new(&dir).join("xml-documents-node.json");
    let cases: Vec<Json> =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let mut failures = Vec::new();
    for case in &cases {
        let xml = case["xml"].as_str().unwrap();
        let node = case["out"].as_str();
        let rust = Document::parse(xml).ok().map(|d| d.serialize());
        // THE TWO DIFFERENCES: xmldom keeps CDATA after the root, and passes
        // over an end tag nothing opened. Neither is well-formed XML 1.0.
        if xml.contains("/><![CDATA[") || xml == "<a/></a>" {
            assert!(node.is_some() && rust.is_none(), "{xml:?}");
            continue;
        }
        if rust.as_deref() != node {
            failures.push(format!("{xml:?}: node {node:?}, rust {rust:?}"));
        }
    }
    assert!(!cases.is_empty());
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
