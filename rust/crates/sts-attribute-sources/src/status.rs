// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT A SOURCE LAST DID (`noteStatus()`, `runOf()`), as the rows of
//! `attribute_sources.status`: one under the source's id, written where a
//! lookup fails or a failure is over, and one under `<id>|run`, written by
//! the scheduled job alone (#1590). An id holds no `|`.

use serde_json::{json, Map, Value as Json};

use crate::wire::Unread;

/// The store's handle.
pub const STORE: &str = "attribute_sources.status";

/// What an older build kept of a run on the status row.
const RUN_FIELDS: [&str; 6] = [
    "cursor",
    "cursorKind",
    "cursorOpen",
    "cycleEndedAt",
    "lastRunAt",
    "lastRunPeople",
];

/// `runKey()`.
// Hot path: no span.
pub fn run_key(id: &str) -> String {
    format!("{id}|run")
}

fn members(row: Option<&Json>) -> Map<String, Json> {
    row.and_then(Json::as_object).cloned().unwrap_or_default()
}

/// The row after a lookup that failed.
// Hot path (each lookup): no span.
pub fn failed(was: Option<&Json>, e: &Unread, now: &str) -> Json {
    let mut next = members(was);
    let failures = next.get("failures").and_then(Json::as_f64).unwrap_or(0.0);
    next.insert("lastError".into(), json!(e.why));
    next.insert("lastCode".into(), json!(e.code.as_str()));
    next.insert("lastErrorAt".into(), json!(now));
    next.insert("failures".into(), json!((failures as u64) + 1));
    Json::Object(next)
}

/// Whether a lookup that did not fail has anything to write: only that a
/// failure is over. A steady sign-in is no write.
// Hot path (each lookup): no span.
pub fn has_failed(was: Option<&Json>) -> bool {
    was.and_then(|row| row["lastError"].as_str())
        .is_some_and(|e| !e.is_empty())
}

/// The row after one that did not.
// Hot path (each lookup): no span.
pub fn cleared(was: Option<&Json>, now: &str) -> Json {
    let mut next = members(was);
    next.insert("lastError".into(), json!(""));
    next.insert("lastCode".into(), json!(""));
    next.insert("lastOkAt".into(), json!(now));
    Json::Object(next)
}

/// Where a source's scheduled run is.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Run {
    pub cursor: String,
    pub open: bool,
    pub cycle_ended_at: f64,
}

/// `runOf()`: its own row, or what an older build left on the status row. A
/// place kept by a name rather than a key starts the cycle again.
// Hot path: no span.
pub fn run_of(own: Option<&Json>, status: Option<&Json>) -> Run {
    let row = own.or(status);
    let get = |name: &str| row.and_then(|r| r.get(name));
    let open = get("cursorOpen").and_then(Json::as_bool).unwrap_or(false);
    let by_key = get("cursorKind").and_then(Json::as_str) == Some("key");
    let cursor = get("cursor").and_then(Json::as_str).unwrap_or("");
    Run {
        cursor: if open && by_key { cursor } else { "" }.to_string(),
        open,
        cycle_ended_at: get("cycleEndedAt")
            .and_then(Json::as_f64)
            .unwrap_or(0.0),
    }
}

/// The run's row after a page of people. `next` is where the next page
/// starts, or nothing where this one was the last.
// Hot path: no span.
pub fn after_page(
    was: &Run,
    next: Option<&str>,
    people: usize,
    now_ms: i64,
    now: &str,
) -> Json {
    json!({
        "cursor": next.unwrap_or(""),
        "cursorKind": "key",
        "cursorOpen": next.is_some(),
        "cycleEndedAt": if next.is_some() {
            sts_credentials::js::num(was.cycle_ended_at)
        } else {
            json!(now_ms)
        },
        "lastRunAt": now,
        "lastRunPeople": people,
    })
}

/// The status a page draws: the run's own row over what an older build left
/// on the status row.
// Hot path: no span.
pub fn shown(status: Option<&Json>, run: Option<&Json>) -> Json {
    let mut out = members(status);
    if run.is_some() {
        out.retain(|name, _| !RUN_FIELDS.contains(&name.as_str()));
    }
    out.extend(members(run));
    Json::Object(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sts_core::errors::codes;

    /// A page draws both rows, and a failure another node writes from an
    /// older copy of the one leaves the run's place on the other (#1590).
    #[test]
    fn a_failure_told_elsewhere_leaves_the_runs_place() {
        let was = run_of(None, None);
        let own = after_page(&was, Some("uid=b,ou=users"), 1, 7, "t1");
        let refused = Unread::new(codes::STS_ATTR_0002, "no route");
        let row = failed(None, &refused, "t2");
        let row = failed(Some(&row), &refused, "t3");
        let drawn = shown(Some(&row), Some(&own));
        assert_eq!(drawn["cursor"], "uid=b,ou=users");
        assert_eq!(drawn["cursorOpen"], true);
        assert_eq!(drawn["failures"], 2);
        assert_eq!(drawn["lastErrorAt"], "t3");
        assert!(has_failed(Some(&row)));
        assert!(!has_failed(Some(&cleared(Some(&row), "t4"))));
        let next = run_of(Some(&own), Some(&row));
        assert_eq!((next.cursor.as_str(), next.open), ("uid=b,ou=users", true));
        // The last page ends the cycle, and the next begins at the start.
        let ended = after_page(&next, None, 1, 9, "t5");
        let again = run_of(Some(&ended), None);
        assert_eq!((again.cursor.as_str(), again.open), ("", false));
        assert_eq!(again.cycle_ended_at, 9.0);
    }

    /// A place an older build kept, by a name, starts the cycle again.
    #[test]
    fn a_place_kept_by_name_is_not_one() {
        let old = json!({ "cursor": "bob", "cursorOpen": true });
        let run = run_of(None, Some(&old));
        assert_eq!((run.cursor.as_str(), run.open), ("", true));
    }
}
