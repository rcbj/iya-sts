// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Which operations the model marks `@transactionProtection` (#2447), from
//! `tables/transactions.json`, which `tests/tools/export-rust-tables.js`
//! writes from the model's own table. An API's index names them.
//!
//! The registry that issues and redeems the identifiers
//! (`common/transactions.ts`) is `sts-transactions`.

use std::collections::HashMap;
use std::sync::LazyLock;

static MARKED: LazyLock<HashMap<String, HashMap<String, String>>> =
    LazyLock::new(|| {
        serde_json::from_str(include_str!("../tables/transactions.json"))
            .unwrap_or_else(|e| {
                tracing::error!("transactions.json does not parse: {}", e);
                HashMap::new()
            })
    });

/// The kind (`api` or `navigation`) of a marked operation of one document.
// Hot path: no span.
pub fn declared(document: &str, operation: &str) -> Option<&'static str> {
    MARKED
        .get(document)?
        .get(operation)
        .map(String::as_str)
        .filter(|kind| ["api", "navigation"].contains(kind))
}

/// The marked operations of one document.
#[tracing::instrument(level = "debug")]
pub fn marked(document: &str) -> impl Iterator<Item = &'static str> {
    let of = MARKED.get(document).into_iter();
    of.flat_map(|all| all.keys().map(String::as_str))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_marked_operation_has_its_kind_and_another_none() {
        assert_eq!(declared("authn", "signInWithPassword"), Some("api"));
        assert_eq!(
            declared("authn", "postAuthnTransactionsProbeNavigation"),
            Some("navigation")
        );
        assert_eq!(declared("authn", "getIndex"), None);
        assert_eq!(declared("nothing", "getIndex"), None);
    }
}
