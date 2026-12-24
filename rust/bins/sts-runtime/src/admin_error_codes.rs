// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `GET /admin-api/error-codes` (`errorCodesView()`): the table of the
//! codes, and how often each is on a row the audit log of this realm holds.
//!
//! The count falls as the log lets go of its oldest rows, and is zero for a
//! code that only a log line carries. A code on a row that the table does
//! not have is reported, not dropped: that row is the one thing saying the
//! table is incomplete.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_audit::AuditLog;
use sts_core::errors::{is_known, rows, subsystem_of, subsystems};
use sts_mgmt_api::families::Asked;
use sts_mgmt_api::paging::{Options, Paging};
use sts_mgmt_api::setup::Answered;

use super::views::text_of;

/// How many rows carry a code, and when the newest of them was written.
type Seen = HashMap<String, (usize, i64)>;

fn seen_in(log: &AuditLog) -> Seen {
    let mut seen = Seen::new();
    for row in log.list() {
        if row.error_code.is_empty() {
            continue;
        }
        let one = seen.entry(row.error_code).or_insert((0, row.at));
        one.0 += 1;
        one.1 = one.1.max(row.at);
    }
    seen
}

/// The operation, or `None` for any other.
#[tracing::instrument(level = "debug", skip_all)]
pub fn answer(log: &Arc<AuditLog>, asked: &Asked<'_>) -> Option<Answered> {
    if asked.operation_id != "getErrorCodes" {
        return None;
    }
    let of = |name| text_of(asked.query, name).trim().to_string();
    let subsystem = of("subsystem").to_uppercase();
    let text = of("q");
    let needle = text.to_lowercase();
    let only_seen = matches!(
        text_of(asked.query, "seen").to_lowercase().as_str(),
        "1" | "true" | "on" | "yes"
    );
    let seen = seen_in(log);
    let sighted = |code: &str| seen.get(code).copied().unwrap_or((0, 0));

    let mut by_subsystem: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
    for row in rows() {
        let of = subsystem_of(row.code).unwrap_or_default();
        let one = by_subsystem.entry(of).or_default();
        one.0 += 1;
        one.1 += sighted(row.code).0;
    }
    let listed: Vec<Json> = subsystems()
        .iter()
        .map(|s| {
            let (codes, seen) =
                by_subsystem.get(s.id).copied().unwrap_or_default();
            json!({
                "id": s.id, "prefix": format!("STS-{}", s.id),
                "label": s.label, "where": s.location, "what": s.what,
                "codes": codes, "seen": seen,
            })
        })
        .collect();

    let filtered: Vec<Json> = rows()
        .iter()
        .filter_map(|row| {
            let of = subsystem_of(row.code).unwrap_or_default();
            let (count, last) = sighted(row.code);
            // One box over what a reader would search: a code out of a log
            // line, a word of what failed, a protocol's own error name.
            let found = || {
                format!("{} {} {}", row.code, row.summary, row.spec)
                    .to_lowercase()
                    .contains(&needle)
            };
            let wanted = (subsystem.is_empty() || of == subsystem)
                && (!only_seen || count > 0)
                && (needle.is_empty() || found());
            wanted.then(|| {
                json!({
                    "code": row.code, "subsystem": of,
                    "summary": row.summary, "spec": row.spec,
                    "retired": row.retired, "seen": count,
                    "lastSeenAt": last,
                })
            })
        })
        .collect();

    let mut unregistered: Vec<_> =
        seen.iter().filter(|(code, _)| !is_known(code)).collect();
    unregistered.sort();
    let unregistered: Vec<Json> = unregistered
        .into_iter()
        .map(|(code, (count, last))| {
            json!({ "code": code, "seen": count, "lastSeenAt": last })
        })
        .collect();

    let paging = Paging::of(asked.query, filtered.len(), Options::default());
    let shown = paging.slice(&filtered);
    let or_null = |text: &str| match text {
        "" => Json::Null,
        text => json!(text),
    };
    let with_code: usize = seen.values().map(|(count, _)| count).sum();
    let mut body = paging.to_json();
    if let Some(members) = body.as_object_mut() {
        // Inside `paging` only, as Node has them.
        for own in ["total", "param", "noun"] {
            members.remove(own);
        }
    }
    for (name, value) in [
        ("registered", json!(rows().len())),
        (
            "retired",
            json!(rows().iter().filter(|r| r.retired).count()),
        ),
        ("subsystemCount", json!(listed.len())),
        ("matched", json!(filtered.len())),
        ("shown", json!(shown.len())),
        ("auditRowsHeld", log.summary()["held"].clone()),
        ("auditRowsWithCode", json!(with_code)),
        ("distinctCodesSeen", json!(seen.len())),
        (
            "filter",
            json!({
                "subsystem": or_null(&subsystem), "q": or_null(&text),
                "seen": if only_seen { json!(true) } else { Json::Null },
            }),
        ),
        ("documentation", json!("docs/v1.2.x/error-codes.md")),
        ("neverSentToClients", json!(true)),
        ("subsystems", json!(listed)),
        ("unregisteredSeen", json!(unregistered)),
        ("codes", json!(shown)),
        ("paging", paging.to_json()),
    ] {
        body[name] = value;
    }
    Some(Answered {
        status: 200,
        body,
        code: None,
    })
}
