// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT TWO COPIES OF ONE TASK BECOME (`mergeTasks()`), whether two requests
//! of this process wrote it or two nodes. Whichever way round it is asked,
//! and however often, the answer is one:
//!
//! * a task that finished is not pending again, and of two ends the one
//!   whose decision held the claim stands, then the one that grants nothing;
//! * a revocation is never lost, whatever wrote the task last;
//! * a delivery that was made is not made again.

use std::cmp::Ordering;
use std::collections::BTreeMap;

use serde_json::{json, Map, Value};
use sts_xacml::datatypes::utf16_order;

use super::{canonical, said, whole};

const STATUS_ORDER: [&str; 4] = ["approved", "expired", "cancelled", "denied"];

/// The members two copies are joined by, and never ranked by.
const JOINED: [&str; 7] = [
    "revokedApprovals",
    "otherDeliveries",
    "callbackDelivery",
    "bundleDeliveries",
    "signalled",
    "subjectForgottenAt",
    "approvalStates",
];

fn object(value: &Value) -> Map<String, Value> {
    value.as_object().cloned().unwrap_or_default()
}

/// `taskRank()`.
fn task_rank(task: &Value) -> String {
    let status = task["status"].as_str().unwrap_or("");
    let is_finished = !status.is_empty() && status != super::PENDING;
    let once = is_finished && task["decidedOnce"] == json!(true);
    let grants_nothing = is_finished && status != super::APPROVED;
    let early = if is_finished {
        format!("{:010}", 9_999_999_999 - whole(&task["finishedAt"]))
    } else {
        "0".repeat(10)
    };
    let order = STATUS_ORDER.iter().position(|one| *one == status);
    let mut identity = object(task);
    for name in JOINED {
        identity.shift_remove(name);
    }
    let approval = identity.get_mut("approval").and_then(Value::as_object_mut);
    if let Some(approval) = approval {
        approval.shift_remove("revokedAt");
        approval.shift_remove("state");
    }
    format!(
        "{}{}{}{early}{}|{}",
        u8::from(is_finished),
        u8::from(once),
        u8::from(grants_nothing),
        order.map_or(0, |at| at + 1),
        canonical(&Value::Object(identity))
    )
}

/// `deliveryRank()`.
fn delivery_rank(delivery: &Value) -> String {
    let last = match delivery["state"].as_str() {
        Some("delivered") => 2,
        Some("failed") => 1,
        _ => 0,
    };
    let tries = delivery["attempts"].as_array().map_or(0, Vec::len);
    format!("{last}{tries:06}|{}", canonical(delivery))
}

fn outranks(one: &Value, held: &Value) -> bool {
    utf16_order(&delivery_rank(one), &delivery_rank(held)) == Ordering::Greater
}

/// What each copy says of one thing, by its name.
type Joined = BTreeMap<String, Value>;

fn joined(map: Joined) -> Value {
    Value::Object(map.into_iter().collect())
}

// The deliveries of either copy, the one that got further for each event.
fn note(all: &mut Joined, event: String, one: &Value) {
    if one.is_object() && all.get(&event).is_none_or(|held| outranks(one, held))
    {
        all.insert(event, one.clone());
    }
}

/// The instants of the approvals revoked, and of the subject's deletion.
fn revocations(both: [&Value; 2]) -> (BTreeMap<String, i64>, i64) {
    let mut revoked = BTreeMap::<String, i64>::new();
    let mut note = |id: String, at: i64| {
        if !id.is_empty() && at > 0 {
            let held = revoked.entry(id).or_insert(at);
            *held = at.min(*held);
        }
    };
    for task in both {
        let approval = &task["approval"];
        let at = whole(&approval["revokedAt"]);
        // One that ended with its subject is written again from that.
        if approval.is_object() && at != whole(&task["subjectForgottenAt"]) {
            note(said(&approval["id"]), at);
        }
        for (id, at) in object(&task["revokedApprovals"]) {
            note(id, whole(&at));
        }
    }
    let forgotten = both
        .iter()
        .map(|task| whole(&task["subjectForgottenAt"]))
        .filter(|at| *at > 0)
        .min()
        .unwrap_or(0);
    if forgotten > 0 {
        revoked.retain(|_, at| *at < forgotten);
    }
    (revoked, forgotten)
}

/// The signed state of each approval, the greater text for one signed twice.
fn signed_states(both: [&Value; 2]) -> Joined {
    let mut states = Joined::new();
    let mut note = |id: String, state: &Value| {
        let Some(text) = state.as_str().filter(|one| !one.is_empty()) else {
            return;
        };
        let held = states.get(&id).and_then(Value::as_str);
        if !id.is_empty()
            && held
                .is_none_or(|held| utf16_order(text, held) == Ordering::Greater)
        {
            states.insert(id, json!(text));
        }
    };
    for task in both {
        note(said(&task["approval"]["id"]), &task["approval"]["state"]);
        for (id, state) in object(&task["approvalStates"]) {
            note(id, &state);
        }
    }
    states
}

// Every object the caller may put back only if it holds something.
fn put(out: &mut Map<String, Value>, name: &str, map: Joined) {
    if !map.is_empty() {
        out.insert(name.to_string(), joined(map));
    }
}

/// `mergeTasks(mine, theirs)`.
// A hot path (every write of a task, and every one another node made): no
// span.
pub fn merge_tasks(mine: &Value, theirs: &Value) -> Value {
    if !mine.is_object() || !theirs.is_object() {
        let held = if mine.is_object() { mine } else { theirs };
        return held.clone();
    }
    let both = [mine, theirs];
    let is_mine =
        utf16_order(&task_rank(mine), &task_rank(theirs)) != Ordering::Less;
    let base = if is_mine { mine } else { theirs };
    let mut out = object(base);
    for name in JOINED {
        out.shift_remove(name);
    }

    let mut signalled = Joined::new();
    for task in both {
        for (status, _) in object(&task["signalled"]) {
            signalled.insert(status, json!(true));
        }
    }
    put(&mut out, "signalled", signalled);

    let (mut revoked, forgotten) = revocations(both);
    if forgotten > 0 {
        out.insert("subjectForgottenAt".into(), json!(forgotten));
    }
    let mut states = signed_states(both);
    if let Some(approval) =
        out.get_mut("approval").and_then(Value::as_object_mut)
    {
        let id = approval.get("id").map(said).unwrap_or_default();
        approval.shift_remove("revokedAt");
        approval.shift_remove("state");
        if let Some(state) = states.remove(&id) {
            approval.insert("state".into(), state);
        }
        let ends = [revoked.remove(&id).unwrap_or(0), forgotten];
        if let Some(at) = ends.into_iter().filter(|at| *at > 0).min() {
            approval.insert("revokedAt".into(), json!(at));
        }
    }
    let revoked = revoked.into_iter().map(|(id, at)| (id, json!(at)));
    put(&mut out, "revokedApprovals", revoked.collect());
    put(&mut out, "approvalStates", states);

    let mut deliveries = Joined::new();
    for task in both {
        let one = &task["callbackDelivery"];
        let status = match said(&one["forStatus"]) {
            none if none.is_empty() => said(&task["status"]),
            status => status,
        };
        note(&mut deliveries, status, one);
        for (status, one) in object(&task["otherDeliveries"]) {
            let named = said(&one["forStatus"]);
            let status = if named.is_empty() { status } else { named };
            note(&mut deliveries, status, &one);
        }
    }
    let status = said(&base["status"]);
    if let Some(own) = deliveries.remove(&status) {
        out.insert("callbackDelivery".into(), own);
    }
    put(&mut out, "otherDeliveries", deliveries);

    let mut bundled = Joined::new();
    for task in both {
        for (status, one) in object(&task["bundleDeliveries"]) {
            note(&mut bundled, status, &one);
        }
    }
    put(&mut out, "bundleDeliveries", bundled);

    let out = Value::Object(out);
    if canonical(&out) == canonical(base) {
        base.clone()
    } else {
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn held(a: &Value, b: &Value) -> Value {
        let one = merge_tasks(a, b);
        let other = merge_tasks(b, a);
        assert_eq!(canonical(&one), canonical(&other), "either way round");
        for each in [a, b] {
            assert_eq!(
                canonical(&merge_tasks(&one, each)),
                canonical(&one),
                "and however often"
            );
        }
        one
    }

    fn approved(revoked_at: i64) -> Value {
        json!({ "id": "arq_1", "status": "approved", "finishedAt": 10,
                "decidedOnce": true, "callbackDelivery": null,
                "approval": { "id": "apr_1", "approvedAt": 10,
                              "revokedAt": revoked_at, "state": "s" } })
    }

    #[test]
    fn a_revocation_is_not_lost_to_a_later_write() {
        let mut told = approved(0);
        told["callbackDelivery"] = json!({ "forStatus": "approved",
            "state": "delivered", "attempts": [{ "at": 11 }] });
        let out = held(&approved(12), &told);
        assert_eq!(out["approval"]["revokedAt"], 12);
        assert_eq!(out["callbackDelivery"]["state"], "delivered");
    }

    #[test]
    fn a_task_that_finished_is_not_pending_again() {
        let pending = json!({ "id": "arq_1", "status": "pending" });
        assert_eq!(held(&approved(0), &pending)["status"], "approved");
    }

    #[test]
    fn the_end_that_held_the_claim_stands_over_one_that_did_not() {
        let expired = json!({ "id": "arq_1", "status": "expired",
                              "finishedAt": 5 });
        assert_eq!(held(&approved(0), &expired)["status"], "approved");
    }

    #[test]
    fn a_deleted_subject_ends_whatever_approval_stands() {
        let gone = json!({ "id": "arq_1", "status": "pending",
                           "subjectForgottenAt": 9 });
        let out = held(&approved(0), &gone);
        assert_eq!(out["status"], "approved");
        assert_eq!(out["approval"]["revokedAt"], 9);
    }
}
