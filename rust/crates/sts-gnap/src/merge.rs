// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! TWO COPIES OF ONE GRANT, MADE ONE (`gnap/grant_merge.ts`): the rule every
//! node applies to the same two copies and reaches the same answer by,
//! whichever it holds as its own. An ended grant stays ended, a refusal
//! outweighs an approval, and nothing a counter reached goes back.

use std::cmp::Ordering;

use serde_json::{json, Map, Value as Json};

use crate::js;

const FINALIZED: &str = "finalized";
/// The changes of state a grant record keeps.
pub const GRANT_HISTORY: usize = 40;
/// The members a later decision carries with it.
const DECIDED: [&str; 13] = [
    "decision",
    "decisionSeq",
    "state",
    "request",
    "approval",
    "ro",
    "subjectAuthorizedBy",
    "interaction",
    "ownerApproval",
    "lastDenial",
    "expiresAt",
    "requirement",
    "narrowed",
];

/// `ended(grant)`.
#[tracing::instrument(level = "trace", skip_all)]
pub fn ended(grant: &Json) -> bool {
    grant["state"] == FINALIZED || js::truthy(&grant["finalization"])
}

fn n(grant: &Json, name: &str) -> f64 {
    js::number_or_zero(grant.get(name))
}

fn decided(grant: &Json) -> f64 {
    let decision = &grant["decision"];
    if !js::truthy(decision) {
        2.0
    } else if js::truthy(&decision["approved"]) {
        1.0
    } else {
        0.0
    }
}

fn order(a: &Json, b: &Json) -> Ordering {
    let ends = |grant: &Json| {
        let how = &grant["finalization"];
        if !ended(grant) {
            (2.0_f64, 0.0_f64)
        } else if how["reason"] == "revoked" {
            (0.0, n(how, "at"))
        } else {
            (1.0, n(how, "at"))
        }
    };
    let (one, two) = (ends(a), ends(b));
    one.0
        .total_cmp(&two.0)
        .then(one.1.total_cmp(&two.1))
        .then(n(b, "rev").total_cmp(&n(a, "rev")))
        .then(decided(a).total_cmp(&decided(b)))
        .then(n(b, "updatedAt").total_cmp(&n(a, "updatedAt")))
        .then_with(|| js::compare(&js::stringify(a), &js::stringify(b)))
}

fn list<'a>(grant: &'a Json, name: &str) -> &'a [Json] {
    grant[name].as_array().map_or(&[], Vec::as_slice)
}

/// `merge(mine, theirs)`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn merge(mine: &Json, theirs: &Json) -> Json {
    if !mine.is_object() || !theirs.is_object() {
        return if js::truthy(mine) { mine } else { theirs }.clone();
    }
    let (kept, other) = if order(mine, theirs) == Ordering::Greater {
        (theirs, mine)
    } else {
        (mine, theirs)
    };
    let mut merged: Map<String, Json> =
        kept.as_object().cloned().unwrap_or_default();
    let mut set = |name: &str, value: Json| {
        merged.insert(name.to_string(), value);
    };
    for name in ["rev", "updatedAt", "polls", "continuationSeq"] {
        set(name, js::num(n(mine, name).max(n(theirs, name))));
    }
    let mut tokens: Vec<Json> = Vec::new();
    for one in list(kept, "tokens").iter().chain(list(other, "tokens")) {
        if !tokens.contains(one) {
            tokens.push(one.clone());
        }
    }
    set("tokens", Json::Array(tokens));
    let take =
        |merged: &mut Map<String, Json>, name: &str| match other.get(name) {
            Some(value) => {
                merged.insert(name.to_string(), value.clone());
            }
            None => {
                merged.shift_remove(name);
            }
        };
    if n(other, "continuationSeq") > n(kept, "continuationSeq") {
        take(&mut merged, "continuationHash");
        take(&mut merged, "continueNotBefore");
    }
    let mut merged = Json::Object(merged);
    let seq = n(other, "decisionSeq") - n(kept, "decisionSeq");
    let later = if seq == 0.0 {
        decided(kept) - decided(other)
    } else {
        seq
    };
    if later > 0.0 && !ended(&merged) {
        if let Some(map) = merged.as_object_mut() {
            for name in DECIDED {
                take(map, name);
            }
        }
    }
    if ended(&merged) {
        merged["state"] = json!(FINALIZED);
        merged["continuationHash"] = Json::Null;
    }
    let mut history = list(kept, "history").to_vec();
    let known: Vec<String> = history.iter().map(js::stringify).collect();
    history.extend(
        list(other, "history")
            .iter()
            .filter(|one| !known.contains(&js::stringify(one)))
            .cloned(),
    );
    history.sort_by(|a, b| n(a, "at").total_cmp(&n(b, "at")));
    let old = history.len().saturating_sub(GRANT_HISTORY);
    merged["history"] = Json::Array(history.split_off(old));
    merged
}
