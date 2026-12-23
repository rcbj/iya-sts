// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE REMOTE POLICY ENFORCEMENT POINTS (#444): their register, their
//! clusters, and what this service gives one: its settings, its listeners,
//! its reverse proxy and the policies of that proxy's routes. A point pulls
//! all of it; nothing is pushed but the word that there is something to pull.

use std::sync::LazyLock;

use serde_json::Value as Json;
use sts_pdp::js;

pub mod acts;
pub mod audit;
pub mod binding;
pub mod certificates;
mod cluster_acts;
pub mod clusters;
pub mod listeners;
pub mod ports;
pub mod proxy;
pub mod pull;
pub mod registry;
pub mod resolve;
pub mod route_policies;
pub mod settings;
pub mod tuning;
pub mod views;

static TABLES: LazyLock<Json> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../generated/peps.json")).unwrap_or_else(
        |e| {
            tracing::error!("xacml: peps.json cannot be read: {e}");
            Json::Null
        },
    )
});

/// One of Node's own tables (`tests/tools/export-xacml-admin.js`).
fn table(name: &str) -> &'static Json {
    &TABLES[name]
}

/// `/[\u0000-\u001f\u007f]/`.
fn control(text: &str) -> bool {
    text.bytes().any(|b| b < 0x20 || b == 0x7f)
}

/// `JSON.parse()`, or none for what is not JSON.
fn parsed(text: &str) -> Option<Json> {
    match serde_json::from_str(text) {
        Ok(value) => Some(value),
        Err(e) => {
            tracing::debug!("xacml: not JSON: {e}");
            None
        }
    }
}

/// `Number.isSafeInteger()` of a number.
fn safe_integer(value: Option<&Json>) -> Option<i64> {
    let n = js::integer(value)?;
    (n.abs() <= 9_007_199_254_740_991.0).then_some(n as i64)
}

/// A count a point reports: a safe integer not below zero.
fn counted(value: Option<&Json>) -> Option<i64> {
    safe_integer(value).filter(|n| *n >= 0)
}

/// Milliseconds since the epoch as Node writes an instant.
fn iso(ms: i64) -> String {
    chrono::DateTime::from_timestamp_millis(ms).map_or_else(String::new, |at| {
        at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
    })
}

/// `Date.parse()` of an instant this service or a point wrote.
fn instant(text: &str) -> Option<i64> {
    chrono::DateTime::parse_from_rfc3339(text)
        .ok()
        .map(|at| at.timestamp_millis())
}

/// An instant written again as Node writes it.
fn iso_of(value: Option<&Json>) -> Option<String> {
    instant(value?.as_str()?).map(iso)
}
