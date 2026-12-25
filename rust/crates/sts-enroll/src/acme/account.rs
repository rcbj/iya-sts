// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! TWO NODES' COPIES OF ONE ACME ACCOUNT, MADE ONE
//! (`AcmeStore.mergeAccounts()`, #1590). An account's row is written by every
//! order, by a key change, by a change of contacts and by a deactivation, at
//! whichever node is asked. A deactivation is final, whoever made it; the key
//! and the contacts are each the later change's; the orders are both copies'.
//!
//! Pure, and the same whichever copy is given first.

use std::cmp::Ordering;
use std::collections::HashSet;

use serde_json::{Map, Value as Json};

use super::store::MAX_ORDERS_PER_ACCOUNT;
use crate::core::str_of;

fn count(row: &Json, member: &str) -> f64 {
    row.get(member).and_then(Json::as_f64).unwrap_or(0.0)
}

/// Which copy's key is the later one. A COUNT comes first, never a clock:
/// nodes' clocks differ, and a change made knowing of another is the later
/// one whatever they say.
fn by_key(a: &Json, b: &Json) -> Ordering {
    let text = |row: &Json, member: &str| str_of(row, member).to_string();
    count(a, "keyGen")
        .total_cmp(&count(b, "keyGen"))
        // A build that counts no change writes the time of one.
        .then_with(|| text(a, "rekeyedAt").cmp(&text(b, "rekeyedAt")))
        .then_with(|| text(a, "thumbprint").cmp(&text(b, "thumbprint")))
}

fn by_contact(a: &Json, b: &Json) -> Ordering {
    let text = |row: &Json| {
        let held = row.get("contact").filter(|c| !c.is_null());
        held.map_or_else(|| "[]".to_string(), Json::to_string)
    };
    count(a, "contactGen")
        .total_cmp(&count(b, "contactGen"))
        .then_with(|| text(a).cmp(&text(b)))
}

fn orders_of(row: &Json) -> Vec<&str> {
    let held = row.get("orderIds").and_then(Json::as_array);
    held.into_iter()
        .flatten()
        .filter_map(Json::as_str)
        .collect()
}

/// Both lists' orders, oldest first as each list is: the shorter list's own
/// ids go in front where they precede everything the two share (they are the
/// older ones the longer list already dropped), and behind it otherwise.
fn merged_orders(a: &[&str], b: &[&str]) -> Vec<Json> {
    let is_a_first = match a.len().cmp(&b.len()) {
        Ordering::Equal => a.join(",") >= b.join(","),
        other => other.is_gt(),
    };
    let (long, short) = if is_a_first { (a, b) } else { (b, a) };
    let held: HashSet<&str> = long.iter().copied().collect();
    let shared = short.iter().position(|id| held.contains(id));
    let (front, rest) = short.split_at(shared.unwrap_or(0));
    let all: Vec<&str> = front
        .iter()
        .chain(long)
        .chain(rest.iter().filter(|id| !held.contains(*id)))
        .copied()
        .collect();
    let dropped = all.len().saturating_sub(MAX_ORDERS_PER_ACCOUNT);
    all[dropped..].iter().map(|id| Json::from(*id)).collect()
}

/// `mergeAccounts(mine, theirs)`.
// Hot path (every account row a flush or an apply touches): no span.
pub fn merge_accounts(mine: &Json, theirs: &Json) -> Json {
    let (Some(ours), Some(others)) = (mine.as_object(), theirs.as_object())
    else {
        let is_ours = mine.is_object() || theirs.is_null();
        return if is_ours { mine } else { theirs }.clone();
    };
    let later = |order: Ordering| if order.is_lt() { theirs } else { mine };
    let keyed = later(by_key(mine, theirs));
    let contacted = later(by_contact(mine, theirs));
    // What was fixed when the account was made is the earlier copy's: one key
    // can open it at two nodes at once, with two binding keys.
    let made = |row: &Json| {
        format!("{}|{}", str_of(row, "createdAt"), str_of(row, "eabKid"))
    };
    let (first, second) = if made(mine) <= made(theirs) {
        (ours, others)
    } else {
        (others, ours)
    };
    let mut out: Map<String, Json> = second.clone();
    out.extend(first.clone());
    let agreed =
        |row: &Json| row.get("termsOfServiceAgreed") == Some(&Json::Bool(true));
    out.insert(
        "termsOfServiceAgreed".into(),
        Json::Bool(agreed(mine) || agreed(theirs)),
    );
    let orders = merged_orders(&orders_of(mine), &orders_of(theirs));
    out.insert("orderIds".into(), Json::Array(orders));
    for (of, member) in [
        (keyed, "jwk"),
        (keyed, "thumbprint"),
        (keyed, "keyGen"),
        (keyed, "rekeyedAt"),
        (contacted, "contact"),
        (contacted, "contactGen"),
    ] {
        out.remove(member);
        if let Some(held) = of.get(member) {
            out.insert(member.into(), held.clone());
        }
    }
    let ended = [mine, theirs]
        .into_iter()
        .filter(|row| str_of(row, "status") != "valid")
        .min_by(|a, b| {
            str_of(a, "deactivatedAt").cmp(str_of(b, "deactivatedAt"))
        });
    if let Some(ended) = ended {
        for member in ["status", "deactivatedAt"] {
            out.remove(member);
            if let Some(held) = ended.get(member) {
                out.insert(member.into(), held.clone());
            }
        }
    }
    Json::Object(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn row(fields: Json) -> Json {
        let mut row = json!({
            "id": "a", "status": "valid", "contact": [], "jwk": "k1",
            "thumbprint": "t1", "createdAt": "2026-01-01",
            "orderIds": ["o1", "o2"],
        });
        let (Json::Object(held), Json::Object(more)) = (&mut row, fields)
        else {
            unreachable!("both are objects")
        };
        held.extend(more);
        row
    }

    // Objects are equal whatever the order of their members.
    #[test]
    fn a_merge_is_the_same_from_either_side_and_settles() {
        let copies = [
            row(json!({})),
            row(json!({ "orderIds": ["o1", "o2", "o3"] })),
            row(json!({ "orderIds": ["o1", "o2", "o4"] })),
            row(json!({ "status": "deactivated",
                        "deactivatedAt": "2026-02-01" })),
            row(json!({ "status": "deactivated",
                        "deactivatedAt": "2026-02-02" })),
            // The clock of the node that made the second change is behind.
            row(json!({ "jwk": "k2", "thumbprint": "t2", "keyGen": 1,
                        "rekeyedAt": "2026-03-02" })),
            row(json!({ "jwk": "k3", "thumbprint": "t3", "keyGen": 2,
                        "rekeyedAt": "2026-03-01" })),
            row(json!({ "jwk": "k4", "thumbprint": "t4", "keyGen": 1,
                        "rekeyedAt": "2026-03-02" })),
            row(json!({ "contact": ["mailto:a@x.test"], "contactGen": 1 })),
            row(json!({ "contact": ["mailto:b@x.test"], "contactGen": 1 })),
            row(json!({ "createdAt": "2026-01-02",
                        "termsOfServiceAgreed": true })),
            row(json!({ "jwk": "k5", "thumbprint": "t5",
                        "rekeyedAt": "2026-03-03" })),
            // One key, opened at two nodes in one millisecond with two
            // binding keys.
            row(json!({ "eabKid": "eab-x", "entry": { "id": "x" } })),
            row(json!({ "eabKid": "eab-y", "entry": { "id": "y" } })),
        ];
        for a in &copies {
            for b in &copies {
                let ab = merge_accounts(a, b);
                assert_eq!(merge_accounts(b, a), ab, "{a} {b}");
                assert_eq!(merge_accounts(&ab, a), ab, "{a} {b}");
                assert_eq!(merge_accounts(b, &ab), ab, "{a} {b}");
                let ended = a["status"] != "valid" || b["status"] != "valid";
                assert_eq!(ab["status"] != "valid", ended, "{a} {b}");
            }
        }
        let later = merge_accounts(&copies[5], &copies[6]);
        assert_eq!(later["thumbprint"], "t3", "the count, not the clock");
        let both = merge_accounts(&copies[1], &copies[2]);
        assert_eq!(both["orderIds"].as_array().unwrap().len(), 4);
    }

    #[test]
    fn the_orders_of_both_are_kept_within_the_cap() {
        let ids = |from: usize, to: usize| -> Vec<String> {
            (from..to).map(|n| format!("o{n}")).collect()
        };
        let most = MAX_ORDERS_PER_ACCOUNT;
        let long = ids(5, most + 5);
        let short = ids(0, most - 1);
        let refs = |all: &[String]| -> Vec<Json> {
            all.iter().map(|one| Json::from(one.as_str())).collect()
        };
        let a = row(json!({ "orderIds": refs(&long) }));
        let b = row(json!({ "orderIds": refs(&short) }));
        let ab = merge_accounts(&a, &b);
        assert_eq!(ab["orderIds"], Json::Array(refs(&long)));
        assert_eq!(merge_accounts(&b, &a), ab);
    }
}
