// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `protos/` is `spiffe/protos/`, file for file and byte for byte: the
//! runtime and the Node service may not speak two versions of one API.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

fn files(root: &Path, at: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
    for one in fs::read_dir(at).expect("a directory") {
        let path = one.expect("an entry").path();
        if path.is_dir() {
            files(root, &path, out);
        } else {
            let name = path.strip_prefix(root).expect("inside");
            out.insert(
                name.display().to_string(),
                fs::read(&path).expect("a file"),
            );
        }
    }
}

#[test]
fn the_protos_are_the_node_services() {
    let here = Path::new(env!("CARGO_MANIFEST_DIR"));
    let node = here.join("../../../spiffe/protos");
    if !node.is_dir() {
        // The image's Rust stage holds rust/ alone.
        eprintln!("skipped: {} is not here", node.display());
        return;
    }
    let (mut ours, mut theirs) = (BTreeMap::new(), BTreeMap::new());
    files(&here.join("protos"), &here.join("protos"), &mut ours);
    files(&node, &node, &mut theirs);
    assert!(!ours.is_empty());
    assert_eq!(
        ours.keys().collect::<Vec<_>>(),
        theirs.keys().collect::<Vec<_>>()
    );
    for (name, bytes) in &ours {
        assert!(theirs[name] == *bytes, "{name} differs");
    }
}
