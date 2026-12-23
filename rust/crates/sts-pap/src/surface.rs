// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What the editor offers and what the templates say of themselves: Node's
//! own tables, exported by `tests/tools/export-xacml-admin.js` into
//! `generated/editor.json`.

use std::sync::LazyLock;

use serde_json::Value as Json;

static SURFACE: LazyLock<Json> = LazyLock::new(|| {
    serde_json::from_str(include_str!("generated/editor.json")).unwrap_or_else(
        |e| {
            tracing::error!("xacml: editor.json cannot be read: {e}");
            Json::Null
        },
    )
});

/// One of the document's tables. A hot path (once a node of a tree), so it
/// carries no span (the logging rule's exemption).
pub fn table(name: &str) -> &'static Json {
    &SURFACE[name]
}

/// The rows of one of them. A hot path, as [`table`].
pub fn rows(name: &str) -> &'static [Json] {
    table(name)
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
}
