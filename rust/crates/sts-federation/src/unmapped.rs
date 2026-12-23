// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The names a partner sent that nothing maps (`federation.unmapped`), kept
//! by relationship so that an administrator can map one: the names, never
//! the values. The row is a merge of what every node saw.

use serde_json::{json, Map, Value as Json};
use sts_registers::applications::record::iso_string;
use sts_registers::js;

use crate::map::Unmapped;
use crate::surface;

fn names_of(row: &Json) -> Map<String, Json> {
    row["names"].as_object().cloned().unwrap_or_default()
}

fn at(row: &Json, name: &str) -> f64 {
    row[name].as_f64().unwrap_or(0.0)
}

/// The latest `UNMAPPED_CAP` names; two of one instant by their key.
fn capped(names: Map<String, Json>) -> Json {
    let mut all: Vec<(String, Json)> = names.into_iter().collect();
    all.sort_by(|a, b| {
        at(&b.1, "last")
            .total_cmp(&at(&a.1, "last"))
            .then_with(|| a.0.cmp(&b.0))
    });
    all.truncate(surface::number("UNMAPPED_CAP") as usize);
    json!({ "names": all.into_iter().collect::<Map<String, Json>>() })
}

/// `mergeUnmapped(mine, theirs)`: the same whichever way round it is asked.
#[tracing::instrument(level = "debug", skip_all)]
pub fn merge(mine: Option<&Json>, theirs: Option<&Json>) -> Option<Json> {
    let (Some(a), Some(b)) = (mine, theirs) else {
        return mine.or(theirs).cloned();
    };
    let mut names = names_of(a);
    for (key, one) in names_of(b) {
        let Some(was) = names.get(&key) else {
            names.insert(key, one);
            continue;
        };
        let (x, y) = (at(&one, "last"), at(was, "last"));
        let (told, held) = (one.to_string(), was.to_string());
        let later = x > y || (x == y && told > held);
        let mut kept = if later { one.clone() } else { was.clone() };
        let first = [at(&one, "first"), at(was, "first")]
            .into_iter()
            .filter(|n| *n > 0.0)
            .reduce(f64::min);
        if let Some(first) = first {
            kept["first"] = json!(first as i64);
        }
        names.insert(key, kept);
    }
    Some(capped(names))
}

/// `recordUnmapped(id, unmapped)`: the row to keep, or nothing where it says
/// so already. A name is written again only once an hour.
#[tracing::instrument(level = "debug", skip_all)]
pub fn recorded(
    held: Option<&Json>,
    unmapped: &[Unmapped],
    now_ms: i64,
) -> Option<Json> {
    let refresh = surface::number("UNMAPPED_REFRESH_MS");
    let mut names = held.map(names_of).unwrap_or_default();
    let mut changed = false;
    for one in unmapped {
        let name = js::trim(&one.incoming);
        if name.is_empty() {
            continue;
        }
        let key = name.to_lowercase();
        let was = names.get(&key);
        let same = was.is_some_and(|row| {
            row["refused"] == one.refused.as_str()
                && (now_ms as f64) - at(row, "last") < refresh
        });
        if same {
            continue;
        }
        let first = was.map(|row| row["first"].clone());
        names.insert(
            key,
            json!({ "name": name, "refused": one.refused,
                    "first": first.unwrap_or(json!(now_ms)),
                    "last": now_ms }),
        );
        changed = true;
    }
    changed.then(|| capped(names))
}

/// `unmappedOf(id)`: newest first.
#[tracing::instrument(level = "debug", skip_all)]
pub fn listed(held: Option<&Json>) -> Vec<Json> {
    let mut all: Vec<Json> = held
        .map(names_of)
        .unwrap_or_default()
        .into_iter()
        .map(|(_, row)| row)
        .collect();
    all.sort_by(|a, b| at(b, "last").total_cmp(&at(a, "last")));
    all.iter()
        .map(|one| {
            json!({
                "name": js::or_empty(one.get("name")),
                "refused": js::or_empty(one.get("refused")),
                "first": iso_string(at(one, "first") as i64),
                "last": iso_string(at(one, "last") as i64),
            })
        })
        .collect()
}
