// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHICH APPLICATIONS A GRANT JOINS (`graph()`, `clusters()`,
//! `clusterFor()`): the picture of the configured grants, and the register
//! parted into its connected components.
//!
//! A grant joins its two ends whichever way it is read. One that dangles
//! joins nobody, and an API nobody holds anything on is a group of one. Each
//! function takes the register that was read, so that a page's lists and its
//! picture are of one reading.

use std::collections::HashMap;

use indexmap::IndexMap;
use serde_json::{json, Map, Value};

use crate::js;

fn rows<'a>(register: &'a Value, member: &str) -> &'a [Value] {
    register[member].as_array().map_or(&[], Vec::as_slice)
}

fn name<'a>(row: &'a Value, member: &str) -> &'a str {
    row[member].as_str().unwrap_or("")
}

fn is(row: &Value, member: &str) -> bool {
    row[member] == true
}

/// A box of the picture, with the role it is drawn in counted.
fn node<'a>(
    nodes: &'a mut IndexMap<String, Value>,
    id: &str,
    role: &str,
) -> &'a mut Value {
    let found = nodes.entry(id.to_string()).or_insert_with(|| {
        json!({
            "id": id, "kind": "party", "key": "", "presented": id,
            "application": id, "what": "",
            "roles": { "initial": 0, "intermediary": 0, "target": 0 },
            "protocols": ["OAuth 2.0 / OIDC"],
            // Nothing here was tried, so nothing was refused.
            "acts": 0, "issued": 0, "refused": 0, "firstAt": 0,
            "lastAt": 0, "selfTarget": false,
            "grants": 0, "exposes": 0, "dangling": 0,
        })
    });
    bump(&mut found["roles"], role);
    found
}

fn bump(counted: &mut Value, member: &str) {
    counted[member] = json!(counted[member].as_u64().unwrap_or(0) + 1);
}

/// `graph(rows)`: a box per application and a line per grant.
#[tracing::instrument(level = "debug", skip_all)]
pub fn graph(grants: &[Value]) -> Value {
    let mut nodes: IndexMap<String, Value> = IndexMap::new();
    let mut edges: IndexMap<String, Value> = IndexMap::new();
    for row in grants {
        let (client, resource) = (name(row, "client"), name(row, "resource"));
        let from = node(&mut nodes, client, "intermediary");
        bump(from, "grants");
        // A line to nowhere would draw a resource that is there.
        if is(row, "dangling") || resource.is_empty() {
            bump(from, "dangling");
            continue;
        }
        let to = node(&mut nodes, resource, "target");
        bump(to, "exposes");
        if client == resource {
            to["selfTarget"] = json!(true);
            continue;
        }
        let id = format!("{client} | {}", name(row, "permissionId"));
        let edge = edges.entry(id.clone()).or_insert_with(|| {
            json!({
                "id": id, "from": client, "to": resource,
                "fromRole": "intermediary", "toRole": "target",
                "relation": "may-reach",
                "mode": "", "type": "", "typeLabel": "", "spec": "",
                "policed": false, "skipped": [], "subject": "", "actor": "",
                "acts": 0, "issued": 0, "refused": 0, "firstAt": 0,
                "lastAt": 0, "authorizedBy": "", "reason": "",
                "consumedFold": {}, "producedFold": {},
                "permissionId": row["permissionId"],
                "permissionName": row["permissionName"],
                "baseUri": row["baseUri"],
                "description": row["description"],
                "asked": false,
            })
        });
        if is(row, "asked") {
            edge["asked"] = json!(true);
        }
    }
    json!({
        "counts": { "nodes": nodes.len(), "edges": edges.len(),
                    "grants": grants.len() },
        "nodes": nodes.into_values().collect::<Vec<_>>(),
        "edges": edges.into_values().collect::<Vec<_>>(),
    })
}

/// The identifiers, each with the one it is joined to.
#[derive(Default)]
struct Joined {
    at: IndexMap<String, usize>,
    parent: Vec<usize>,
}

impl Joined {
    fn add(&mut self, id: &str) -> usize {
        let next = self.parent.len();
        let at = *self.at.entry(id.to_string()).or_insert(next);
        if at == next {
            self.parent.push(next);
        }
        at
    }

    // Path halving, so a register built one grant at a time does not become
    // a list.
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

/// `clusters(register)`: the groups, largest first, the group each
/// application is in, and the counts.
#[tracing::instrument(level = "debug", skip_all)]
pub fn clusters(register: &Value) -> Value {
    let mut joined = Joined::default();
    for one in rows(register, "resources") {
        joined.add(name(one, "identifier"));
    }
    for one in rows(register, "grants") {
        let client = joined.add(name(one, "client"));
        let resource = name(one, "resource");
        if !resource.is_empty() {
            let resource = joined.add(resource);
            joined.join(client, resource);
        }
    }
    let ids: Vec<String> = joined.at.keys().cloned().collect();
    let mut members: IndexMap<usize, Vec<String>> = IndexMap::new();
    for (at, id) in ids.iter().enumerate() {
        let root = joined.root(at);
        members.entry(root).or_default().push(id.clone());
    }
    // A group is named by its first member and not by the root, which moves
    // whenever a grant is added.
    let mut member_of = Map::new();
    let mut groups: HashMap<String, (Vec<&Value>, Vec<&Value>)> =
        HashMap::new();
    for list in members.values_mut() {
        list.sort_by(|a, b| js::locale_compare(a, b));
        for one in list.iter() {
            member_of.insert(one.clone(), json!(list[0]));
        }
    }
    let of = |id: &str| member_of.get(id).and_then(Value::as_str);
    for one in rows(register, "grants") {
        if let Some(key) = of(name(one, "client")) {
            groups.entry(key.to_string()).or_default().0.push(one);
        }
    }
    for one in rows(register, "permissions") {
        if let Some(key) = of(name(one, "resource")) {
            groups.entry(key.to_string()).or_default().1.push(one);
        }
    }
    let mut list: Vec<Value> = members
        .into_values()
        .map(|members| {
            let key = members[0].clone();
            let (grants, permissions) = groups.remove(&key).unwrap_or_default();
            group(&key, &members, &grants, &permissions)
        })
        .collect();
    let size = |one: &Value, of: &str| one["counts"][of].as_u64();
    list.sort_by(|a, b| {
        size(b, "applications")
            .cmp(&size(a, "applications"))
            .then_with(|| size(b, "lines").cmp(&size(a, "lines")))
            .then_with(|| js::locale_compare(name(a, "key"), name(b, "key")))
    });
    let alone = list
        .iter()
        .filter(|one| size(one, "applications") == Some(1))
        .count();
    let counts = json!({
        "clusters": list.len(), "applications": ids.len(),
        "largest": list.first().and_then(|one| size(one, "applications"))
            .unwrap_or(0),
        "alone": alone, "joined": list.len() - alone,
    });
    json!({ "clusters": list, "memberOf": member_of, "counts": counts })
}

fn group(
    key: &str,
    members: &[String],
    grants: &[&Value],
    permissions: &[&Value],
) -> Value {
    let real = |one: &&&Value| {
        !is(one, "dangling") && !name(one, "resource").is_empty()
    };
    let own = |one: &&Value| name(one, "resource") == name(one, "client");
    // What the picture draws a line for.
    let drawn: Vec<&&Value> =
        grants.iter().filter(real).filter(|one| !own(one)).collect();
    let asked = drawn.iter().filter(|one| is(one, "asked")).count();
    json!({
        "key": key, "members": members, "grants": grants,
        "permissions": permissions,
        "counts": {
            "applications": members.len(), "grants": grants.len(),
            "lines": drawn.len(), "permissions": permissions.len(),
            "dangling": grants.iter().filter(|one| is(one, "dangling"))
                .count(),
            "selfGrants": grants.iter().filter(real).filter(|one| own(one))
                .count(),
            "asked": asked, "unused": drawn.len() - asked,
        },
    })
}

/// `clusterFor(identifier, clusters)`: the group an application is in, the
/// identifier compared exactly.
#[tracing::instrument(level = "debug", skip(clusters))]
pub fn cluster_for<'a>(
    clusters: &'a Value,
    identifier: &str,
) -> Option<&'a Value> {
    let key = clusters["memberOf"].get(js::trim(identifier))?;
    rows(clusters, "clusters")
        .iter()
        .find(|one| one["key"] == *key)
}
