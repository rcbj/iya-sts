// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE CONFIGURED PERMISSIONS AS A PICTURE AND AS GROUPS
//! (`common/app_permissions.ts`'s `graph()`, `clusters()` and
//! `clusterFor()`), over `AppPermissions::register()`'s answer.
//!
//! Every box is an application and no box is this service: nothing here has
//! happened, it only may. For the same reason no box counts an act, since a
//! line tried and never issued is drawn as a refusal.
//!
//! A group is the applications a grant joins, in either direction. It is
//! named after its first member, so it keeps its name until its members
//! change.

use std::collections::HashMap;

use indexmap::IndexMap;
use serde_json::{json, Map, Value as Json};
use sts_registers::js::locale_compare;

use super::register::text;

// Hot paths, both (each grant of a register): no span.
fn rows<'a>(of: &'a Json, key: &str) -> &'a [Json] {
    of[key].as_array().map(Vec::as_slice).unwrap_or_default()
}

fn drawn(grant: &Json) -> bool {
    grant["dangling"] != true
        && !text(grant, "resource").is_empty()
        && grant["resource"] != grant["client"]
}

fn bump(row: &mut Json, key: &str) {
    row[key] = json!(row[key].as_i64().unwrap_or(0) + 1);
}

/// The boxes of a picture, by the application each is.
#[derive(Default)]
struct Boxes(IndexMap<String, Json>);

impl Boxes {
    /// The box of an application, taking part once more as `role`.
    fn part(&mut self, id: &str, role: &str) -> &mut Json {
        let node = self.0.entry(id.to_string()).or_insert_with(|| {
            json!({
                "id": id, "kind": "party", "key": "", "presented": id,
                "application": id, "what": "",
                "roles": { "initial": 0, "intermediary": 0, "target": 0 },
                "protocols": ["OAuth 2.0 / OIDC"],
                "acts": 0, "issued": 0, "refused": 0, "firstAt": 0,
                "lastAt": 0, "selfTarget": false,
                "grants": 0, "exposes": 0, "dangling": 0,
            })
        });
        bump(&mut node["roles"], role);
        node
    }
}

/// `graph(rows)`: a box per application and a line per grant.
#[tracing::instrument(level = "debug", skip_all)]
pub fn graph(grants: &[Json]) -> Json {
    let mut boxes = Boxes::default();
    let mut edges: IndexMap<String, Json> = IndexMap::new();
    for row in grants {
        let (client, resource) = (text(row, "client"), text(row, "resource"));
        let from = boxes.part(client, "intermediary");
        bump(from, "grants");
        if row["dangling"] == true || resource.is_empty() {
            // Nowhere to draw a line to; the tables report it.
            bump(from, "dangling");
            continue;
        }
        let to = boxes.part(resource, "target");
        bump(to, "exposes");
        if client == resource {
            to["selfTarget"] = json!(true);
            continue;
        }
        let id = format!("{client} | {}", text(row, "permissionId"));
        let edge = edges.entry(id.clone()).or_insert_with(|| {
            json!({
                "id": id, "from": client, "to": resource,
                "fromRole": "intermediary", "toRole": "target",
                "relation": "may-reach", "mode": "", "type": "",
                "typeLabel": "", "spec": "", "policed": false, "skipped": [],
                "subject": "", "actor": "", "acts": 0, "issued": 0,
                "refused": 0, "firstAt": 0, "lastAt": 0,
                "authorizedBy": "", "reason": "",
                "consumedFold": {}, "producedFold": {},
                "permissionId": row["permissionId"],
                "permissionName": row["permissionName"],
                "baseUri": row["baseUri"],
                "description": row["description"], "asked": false,
            })
        });
        // Solid once the client has asked for it, dashed until then.
        if row["asked"] == true {
            edge["asked"] = json!(true);
        }
    }
    let counts = json!({ "nodes": boxes.0.len(), "edges": edges.len(),
                         "grants": grants.len() });
    json!({
        "nodes": boxes.0.into_values().collect::<Vec<_>>(),
        "edges": edges.into_values().collect::<Vec<_>>(),
        "counts": counts,
    })
}

/// Which applications are joined, each by its place.
#[derive(Default)]
struct Joined<'a> {
    places: IndexMap<&'a str, usize>,
    parent: Vec<usize>,
}

impl<'a> Joined<'a> {
    fn add(&mut self, id: &'a str) -> usize {
        let next = self.parent.len();
        let at = *self.places.entry(id).or_insert(next);
        if at == next {
            self.parent.push(next);
        }
        at
    }

    fn root(&mut self, mut at: usize) -> usize {
        while self.parent[at] != at {
            self.parent[at] = self.parent[self.parent[at]];
            at = self.parent[at];
        }
        at
    }

    fn join(&mut self, a: usize, b: usize) {
        let (a, b) = (self.root(a), self.root(b));
        self.parent[a] = b;
    }
}

/// `clusters(reg)`: the groups, the largest first, the group each
/// application is in, and the counts.
#[tracing::instrument(level = "debug", skip_all)]
pub fn clusters(register: &Json) -> Json {
    let mut joined = Joined::default();
    for one in rows(register, "resources") {
        joined.add(text(one, "identifier"));
    }
    for one in rows(register, "grants") {
        let client = joined.add(text(one, "client"));
        if !text(one, "resource").is_empty() {
            let resource = joined.add(text(one, "resource"));
            joined.join(client, resource);
        }
    }
    let mut members: IndexMap<usize, Vec<&str>> = IndexMap::new();
    let ids: Vec<(&str, usize)> =
        joined.places.iter().map(|(id, at)| (*id, *at)).collect();
    for (id, at) in &ids {
        let root = joined.root(*at);
        members.entry(root).or_default().push(id);
    }
    let mut key_of: HashMap<&str, &str> = HashMap::new();
    for ids in members.values_mut() {
        ids.sort_by(|a, b| locale_compare(a, b));
        for id in ids.iter() {
            key_of.insert(id, ids[0]);
        }
    }
    // A grant is its client's: its resource, if it has one, is there too.
    let filed = |list: &str, by: &str| {
        let mut out: HashMap<&str, Vec<&Json>> = HashMap::new();
        for one in rows(register, list) {
            if let Some(key) = key_of.get(text(one, by)) {
                out.entry(key).or_default().push(one);
            }
        }
        out
    };
    let mut grants_of = filed("grants", "client");
    let mut permissions_of = filed("permissions", "resource");
    let mut list: Vec<Json> = members
        .values()
        .map(|members| {
            let key = members[0];
            let grants = grants_of.remove(key).unwrap_or_default();
            let permissions = permissions_of.remove(key).unwrap_or_default();
            let count = |of: &dyn Fn(&Json) -> bool| {
                grants.iter().filter(|g| of(g)).count()
            };
            let counts = json!({
                "applications": members.len(),
                "grants": grants.len(),
                "lines": count(&drawn),
                "permissions": permissions.len(),
                "dangling": count(&|g| g["dangling"] == true),
                "selfGrants": count(&|g| {
                    g["dangling"] != true
                        && !text(g, "resource").is_empty()
                        && g["resource"] == g["client"]
                }),
                "asked": count(&|g| drawn(g) && g["asked"] == true),
                "unused": count(&|g| drawn(g) && g["asked"] != true),
            });
            json!({ "key": key, "members": members, "grants": grants,
                    "permissions": permissions, "counts": counts })
        })
        .collect();
    let size = |g: &Json, of: &str| g["counts"][of].as_i64().unwrap_or(0);
    list.sort_by(|a, b| {
        size(b, "applications")
            .cmp(&size(a, "applications"))
            .then_with(|| size(b, "lines").cmp(&size(a, "lines")))
            .then_with(|| locale_compare(text(a, "key"), text(b, "key")))
    });
    let alone = list.iter().filter(|g| size(g, "applications") == 1).count();
    let member_of: Map<String, Json> = ids
        .iter()
        .filter_map(|(id, _)| Some((id.to_string(), json!(key_of.get(id)?))))
        .collect();
    json!({
        "memberOf": member_of,
        "counts": {
            "clusters": list.len(),
            "applications": ids.len(),
            "largest": list.first().map_or(0, |g| size(g, "applications")),
            "alone": alone,
            "joined": list.len() - alone,
        },
        "clusters": list,
    })
}

/// `clusterFor(identifier, clusters)`: the group an application is in.
#[tracing::instrument(level = "debug", skip(clusters))]
pub fn cluster_for<'a>(
    clusters: &'a Json,
    identifier: &str,
) -> Option<&'a Json> {
    let key = clusters["memberOf"].get(identifier.trim())?;
    rows(clusters, "clusters").iter().find(|g| g["key"] == *key)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // tests

    use super::*;

    fn grant(client: &str, resource: &str, asked: bool) -> Json {
        json!({ "client": client, "resource": resource,
                "permissionId": format!("{resource}/read"),
                "permissionName": "read", "baseUri": resource,
                "description": "", "asked": asked,
                "dangling": resource.is_empty() })
    }

    fn register() -> Json {
        json!({
            "resources": [{ "identifier": "api" }, { "identifier": "alone" }],
            "permissions": [{ "resource": "api" }, { "resource": "alone" }],
            "grants": [grant("web", "api", true), grant("batch", "api", false),
                       grant("lost", "", false), grant("self", "self", true)],
        })
    }

    #[test]
    fn a_group_is_who_a_grant_joins_in_either_direction() {
        let all = clusters(&register());
        assert_eq!(
            all["counts"],
            json!({ "clusters": 4, "applications": 6, "largest": 3,
                    "alone": 3, "joined": 1 })
        );
        let group = cluster_for(&all, " web ").unwrap();
        assert_eq!(group["key"], "api");
        assert_eq!(group["members"], json!(["api", "batch", "web"]));
        assert_eq!(group["counts"]["asked"], 1);
        assert_eq!(group["counts"]["unused"], 1);
        assert_eq!(cluster_for(&all, "self").unwrap()["counts"]["lines"], 0);
        assert!(cluster_for(&all, "nobody").is_none());
    }

    #[test]
    fn a_grant_of_nothing_draws_no_line() {
        let drawn = graph(rows(&register(), "grants"));
        assert_eq!(drawn["counts"]["edges"], 2);
        assert_eq!(drawn["counts"]["nodes"], 5);
        let of = |id: &str| {
            let all = rows(&drawn, "nodes");
            all.iter().find(|n| n["id"] == id).unwrap().clone()
        };
        assert_eq!(of("lost")["dangling"], 1);
        assert_eq!(of("self")["selfTarget"], true);
        assert_eq!(of("api")["exposes"], 2);
    }
}
