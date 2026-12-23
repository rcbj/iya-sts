// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A delivery's row, in Node's shape both ways, and which of two copies of
//! one is the newer (`compareRows()`, `mergeRow()`, `freshFields()`).
//!
//! The order is total — generation, attempt, fence, final over pending, last
//! update — so the merge is pure and converges, and a process that paused
//! past its lease loses to the one that took over.

use std::cmp::Ordering;
use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_core::realm_store::StoreSpec;

/// What a row says in `member`, 0 for nothing.
// Hot path (every comparison of two rows): no span.
pub fn num(row: &Json, member: &str) -> f64 {
    row.get(member).and_then(Json::as_f64).unwrap_or(0.0)
}

// Hot path (every comparison of two rows): no span.
pub fn text<'a>(row: &'a Json, member: &str) -> &'a str {
    row.get(member).and_then(Json::as_str).unwrap_or("")
}

/// A number as JavaScript writes it: no fraction where there is none.
// Hot path (every write of a row): no span.
pub fn number(n: f64) -> Json {
    if n.fract() == 0.0 && n.abs() < 9_007_199_254_740_992.0 {
        json!(n as i64)
    } else {
        json!(n)
    }
}

// Hot path (every comparison of two rows): no span.
fn rank(row: &Json) -> [f64; 5] {
    [
        num(row, "generation"),
        num(row, "attempts").max(num(row, "inFlight")),
        num(row, "fenceAt"),
        if text(row, "state") == "pending" {
            0.0
        } else {
            1.0
        },
        num(row, "updatedAt"),
    ]
}

/// `compareRows(a, b)`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn compare(a: &Json, b: &Json) -> Ordering {
    rank(a)
        .iter()
        .zip(rank(b).iter())
        .map(|(x, y)| x.total_cmp(y))
        .find(|o| *o != Ordering::Equal)
        .unwrap_or(Ordering::Equal)
}

/// `mergeRow(mine, theirs)`: the newer; a tie keeps the stored copy.
#[tracing::instrument(level = "debug", skip_all)]
pub fn merge(mine: &Json, theirs: &Json) -> Json {
    if compare(mine, theirs) == Ordering::Greater {
        mine.clone()
    } else {
        theirs.clone()
    }
}

/// How a kind declares its store: tombstoned, so that a row a node dropped
/// is not brought back by another's copy, and merged by rank.
#[tracing::instrument(level = "debug")]
pub fn store(handle: &str) -> StoreSpec {
    StoreSpec {
        tombstone: true,
        merge_row: Some(Arc::new(merge)),
        ..StoreSpec::persisted(handle)
    }
}

/// `freshFields(at)`.
#[tracing::instrument(level = "debug")]
pub fn fresh(at: f64) -> Json {
    let at = number(at);
    json!({ "state": "pending", "generation": 1, "attempts": 0,
            "inFlight": 0, "fenceAt": 0, "holder": "", "status": 0,
            "errorCode": "", "why": "", "queuedAt": at, "nextAttemptAt": at,
            "lastAttemptAt": 0, "finishedAt": 0, "updatedAt": at })
}

/// `forgetSent(row)`: what was sent, replaced by its digest. A delivery that
/// landed is never sent again, so nothing may keep its token (#614).
#[tracing::instrument(level = "debug", skip_all)]
pub fn forget_sent(row: &mut Json) {
    let Some(fields) = row.as_object_mut() else {
        return;
    };
    for (kept, digest) in [("token", "tokenDigest"), ("body", "bodyDigest")] {
        let Some(held) = fields.remove(kept) else {
            continue;
        };
        if held.is_null() {
            continue;
        }
        let whole = match held {
            Json::String(text) => text,
            other => other.to_string(),
        };
        match sts_crypto::secrets::credential_digest(&whole) {
            Ok(said) => {
                fields.insert(digest.to_string(), Json::String(said));
            }
            // The value goes all the same: the digest only names it.
            Err(e) => {
                tracing::warn!("deliveries: what was sent has no digest: {e}")
            }
        }
    }
}
