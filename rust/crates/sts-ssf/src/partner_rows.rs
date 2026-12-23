// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! TWO COPIES OF ONE RELATIONSHIP'S STREAM (`ssf_transmitters.ts`'
//! `save()` and `mergeStreams()`): what they come to, whichever node is
//! asked.
//!
//! Each member carries a stamp, the time it was last changed, and the later
//! one is taken; a count only grows. So a poll's bookkeeping, written over a
//! copy read before a push secret was rotated, does not bring the old secret
//! back. A relationship made again after it was forgotten has a new `epoch`,
//! and the counts of an older one are not counted into it.

use std::cmp::Ordering;

use serde_json::Value as Json;
use sts_credentials::js::{self, Object};

use crate::text::{canonical_of, count, field, order, set, stringify};

/// Members that are no field of the stream's.
const BOOKKEEPING: [&str; 4] = ["at", "counts", "countsByEpoch", "updatedAt"];

fn part<'a>(row: &'a Object, name: &str) -> Option<&'a Object> {
    row.get(name).and_then(Json::as_object)
}

fn written(value: Option<&Json>) -> String {
    value.map(stringify).unwrap_or_default()
}

/// `save(state)`: `now` is `held` changed, and every member that differs is
/// stamped later than any stamp the row has.
// A hot path of every write of a row: no span.
pub fn stamp(id: &str, held: Option<&Object>, now: &mut Object, at_ms: i64) {
    let none = Object::new();
    let held = held.unwrap_or(&none);
    set(now, "fedId", id);
    let mut at = part(held, "at").cloned().unwrap_or_default();
    let latest = at
        .values()
        .map(|one| js::number_or_fallback(Some(one), 0.0) + 1.0)
        .fold(at_ms as f64, f64::max);
    let mut changed: Vec<String> = now
        .keys()
        .chain(held.keys())
        .filter(|name| !BOOKKEEPING.contains(&name.as_str()))
        .filter(|name| now.get(*name) != held.get(*name))
        .cloned()
        .collect();
    changed.dedup();
    for name in changed {
        at.insert(name, js::num(latest));
    }
    now.remove("countsByEpoch");
    set(now, "at", at);
    set(now, "updatedAt", js::num(latest));
}

/// `mergeStreams(mine, theirs)`: the same row whichever of the two is asked.
#[tracing::instrument(level = "debug", skip_all)]
pub fn merge(mine: &Object, theirs: &Object) -> Object {
    let none = Object::new();
    let mine_at = part(mine, "at").unwrap_or(&none);
    let their_at = part(theirs, "at").unwrap_or(&none);
    let mut names: Vec<&String> = Vec::new();
    for name in mine
        .keys()
        .chain(theirs.keys())
        .chain(mine_at.keys())
        .chain(their_at.keys())
    {
        if !BOOKKEEPING.contains(&name.as_str()) && !names.contains(&name) {
            names.push(name);
        }
    }
    let (mut out, mut at) = (Object::new(), Object::new());
    for name in names {
        let (a, b) = (count(mine_at, name), count(their_at, name));
        let ours = match a.total_cmp(&b) {
            Ordering::Equal => {
                let (x, y) =
                    (written(mine.get(name)), written(theirs.get(name)));
                order(&x, &y) != Ordering::Less
            }
            way => way == Ordering::Greater,
        };
        let from = if ours { mine } else { theirs };
        if let Some(value) = from.get(name) {
            out.insert(name.clone(), value.clone());
        }
        if a != 0.0 || b != 0.0 {
            at.insert(name.clone(), js::num(a.max(b)));
        }
    }
    let standing = field(&out, "epoch");
    let mut counts = Object::new();
    for row in [mine, theirs] {
        let Some(held) = part(row, "counts") else {
            continue;
        };
        if field(row, "epoch") != standing {
            continue;
        }
        for name in held.keys() {
            let most = count(&counts, name).max(count(held, name));
            counts.insert(name.clone(), js::num(most));
        }
    }
    let mut sorted: Vec<(String, Json)> = counts.into_iter().collect();
    sorted.sort_by(|a, b| order(&a.0, &b.0));
    set(&mut out, "counts", sorted.into_iter().collect::<Object>());
    set(&mut out, "at", at);
    let updated = count(mine, "updatedAt").max(count(theirs, "updatedAt"));
    set(&mut out, "updatedAt", js::num(updated));
    // One of the two as it is where they come to the same, so two nodes do
    // not write each other's copy back for ever.
    let whole = canonical_of(&out);
    if whole == canonical_of(mine) {
        mine.clone()
    } else if whole == canonical_of(theirs) {
        theirs.clone()
    } else {
        out
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // tests

    use serde_json::json;

    use super::*;
    use crate::text::as_object;

    fn change(held: &Object, name: &str, to: Json, at: i64) -> Object {
        let mut now = held.clone();
        now.insert(name.to_string(), to);
        stamp("p", Some(held), &mut now, at);
        now
    }

    #[test]
    fn the_later_change_of_each_member_stands_whoever_merges() {
        let mut base = as_object(json!({
            "delivery": "push", "pushSecretDigest": "old",
            "counts": { "received": 2 },
        }));
        stamp("p", None, &mut base, 1000);
        // One node rotates the secret; the other, which had not heard of
        // it, records an error and a SET.
        let rotated = change(&base, "pushSecretDigest", json!("new"), 2000);
        let mut other = change(&base, "lastError", json!("late"), 3000);
        other.insert("counts".into(), json!({ "received": 3 }));
        let one = merge(&rotated, &other);
        assert_eq!(one, merge(&other, &rotated));
        assert_eq!(one["pushSecretDigest"], json!("new"));
        assert_eq!(one["lastError"], json!("late"));
        assert_eq!(one["counts"], json!({ "received": 3 }));
        assert_eq!(merge(&one, &rotated), one);
    }

    #[test]
    fn a_change_is_stamped_after_every_earlier_one() {
        let mut held = Object::new();
        stamp("p", None, &mut held, 5000);
        // This node's clock is behind the one that wrote the row.
        let now = change(&held, "state", json!("streaming"), 1000);
        assert_eq!(now["at"]["state"], json!(5001));
        assert_eq!(now["at"]["fedId"], json!(5000));
    }

    #[test]
    fn a_member_taken_out_stays_out() {
        let mut held = as_object(json!({ "stream": { "a": 1 } }));
        stamp("p", None, &mut held, 1000);
        let mut gone = held.clone();
        gone.remove("stream");
        stamp("p", Some(&held), &mut gone, 2000);
        assert!(!merge(&held, &gone).contains_key("stream"));
    }

    #[test]
    fn an_earlier_epoch_counts_for_nothing() {
        let mut held = as_object(json!({ "counts": { "received": 9 } }));
        stamp("p", None, &mut held, 1000);
        let mut anew = change(&held, "epoch", json!("e2"), 2000);
        anew.insert("counts".into(), json!({ "received": 1 }));
        assert_eq!(merge(&held, &anew)["counts"], json!({ "received": 1 }));
    }
}
