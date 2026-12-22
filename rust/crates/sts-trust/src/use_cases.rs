// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What a truststore can be assigned to (`truststore_use_cases.ts`). The
//! rows are exported from Node by `tests/tools/export-rust-tables.js`, so
//! there is one list.

use std::sync::LazyLock;

use serde::Deserialize;

/// One use case.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct UseCase {
    pub id: String,
    /// `service` or `realm`.
    pub scope: String,
    /// `x509`, `spiffe`, `jwks`, `ssh`, `cosign`, `sigstore-root`,
    /// `tuf-root`, or `fixed`, `pins`, `admission`, which nobody assigns.
    pub kind: String,
    pub direction: String,
    pub title: String,
    pub sites: Vec<String>,
    /// The truststores it reaches while nothing is assigned.
    pub defaults: Vec<String>,
    /// What the defaults fall back to when they hold no anchor.
    #[serde(default)]
    pub fallback: Vec<String>,
    /// The purpose whose anchors it decides.
    #[serde(default)]
    pub purpose: String,
    #[serde(default)]
    pub variant: String,
}

static ROWS: LazyLock<Vec<UseCase>> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../tables/truststore_use_cases.json"))
        .unwrap_or_else(|e| {
            tracing::error!(
                "the truststore use cases could not be read: {}",
                e
            );
            Vec::new()
        })
});

/// Every use case, in Node's order.
// Hot path: a static table.
pub fn rows() -> &'static [UseCase] {
    &ROWS
}

/// `get(id)`.
// Hot path: a static table.
pub fn get(id: &str) -> Option<&'static UseCase> {
    ROWS.iter().find(|row| row.id == id)
}

/// `forPurpose()`: the use case whose assignment decides a purpose's
/// anchors: its variant's, or the one with none, or the first.
// Hot path: a static table.
pub fn for_purpose(purpose: &str, variant: &str) -> Option<&'static UseCase> {
    if purpose.is_empty() {
        return None;
    }
    let of = || ROWS.iter().filter(|row| row.purpose == purpose);
    of().find(|row| row.variant == variant)
        .or_else(|| of().find(|row| row.variant.is_empty()))
        .or_else(|| of().next())
}

/// `legacySettings()`: every setting a default or a fallback names.
// Hot path: a static table.
pub fn legacy_settings() -> Vec<&'static str> {
    let mut out: Vec<&'static str> = Vec::new();
    for row in ROWS.iter() {
        for name in row.defaults.iter().chain(&row.fallback) {
            if let Some(key) = name.strip_prefix("setting:") {
                if !out.contains(&key) {
                    out.push(key);
                }
            }
        }
    }
    out
}

impl UseCase {
    /// Whether an administrator assigns it truststores.
    // Hot path: a static table.
    pub fn assignable(&self) -> bool {
        matches!(
            self.kind.as_str(),
            "x509"
                | "spiffe"
                | "jwks"
                | "ssh"
                | "cosign"
                | "sigstore-root"
                | "tuf-root"
        )
    }

    /// Whether a realm may assign its own over the service's.
    // Hot path: a static table.
    pub fn overridable(&self) -> bool {
        self.scope == "service"
            && self.direction == "outbound"
            && self.kind == "x509"
    }
}
