// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! ONE REALM'S RELATIONSHIPS AS A GRAPH (`federation_graph.ts`): this
//! service in the middle, the applications and foreign service providers
//! that ask it, and the foreign identity providers it asks. It holds no
//! geometry and no HTML; `drawing.rs` draws it.
//!
//! What crossed a relationship is joined to what is configured to cross it,
//! and all three states are shown: used, configured and never used, and
//! used by an application that is configured no longer.

use std::collections::HashMap;

use serde_json::{json, Value as Json};
use sts_registers::js;

use crate::pointers::{applications_using, Through};
use crate::record::{js_parse_int, Record};
use crate::rules::{self, Facts};
use crate::surface;
use crate::usage;

/// This service's box.
pub const STS_ID: &str = "sts";
const THIS_SERVICE: &str = "This service";
const NO_MECHANISM: &str = "The sign-in screen (username and password)";

/// What the picture is narrowed to; '' for everything.
#[derive(Debug, Clone, Default)]
pub struct Wanted {
    pub role: String,
    pub protocol: String,
    pub text: String,
}

/// The realm the picture is of.
#[derive(Debug, Clone, Default)]
pub struct Realm {
    pub id: String,
    pub name: String,
    pub is_default: bool,
}

/// A line of the picture. `row` is its relationship's, by its place in
/// [`Graph::relationships`].
#[derive(Debug, Clone)]
pub struct Edge {
    pub id: String,
    pub from: String,
    pub to: String,
    pub relation: &'static str,
    pub row: usize,
    pub usage: Json,
    pub brokered_to: String,
}

/// The whole of it.
#[derive(Debug, Clone, Default)]
pub struct Graph {
    pub realm: Json,
    pub nodes: Vec<Json>,
    pub edges: Vec<Edge>,
    pub relationships: Vec<Json>,
    pub empty: bool,
    pub filtered: bool,
    pub counts: Json,
}

fn text<'a>(row: &'a Json, name: &str) -> &'a str {
    row[name].as_str().unwrap_or("")
}

fn first_of(all: &[&str]) -> String {
    let found = all.iter().find(|one| !one.is_empty());
    found.copied().unwrap_or("").to_string()
}

/// `describe(record)`: the list's row, with who uses it and what a person
/// arriving at the asserting side meets. `dn` is the caller's to fill in.
#[tracing::instrument(level = "debug", skip_all)]
pub fn describe(facts: &dyn Facts, all: &[Record], record: &Record) -> Json {
    let missing = rules::missing(facts, record);
    let ready = missing.is_empty();
    let role = record.text("fedRole");
    let short = surface::row(surface::roles(), "role", role)
        .map(|row| js::or_empty(row.get("short")))
        .unwrap_or_default();
    let mechanism = record.trimmed("fedAuthnMechanism");
    let known = surface::row(surface::mechanisms(), "mechanism", mechanism)
        .map(|row| js::or_empty(row.get("label")));
    let label = match (&known, mechanism) {
        (Some(label), _) => label.clone(),
        (None, "") => NO_MECHANISM.to_string(),
        (None, one) => format!("{one} — not a mechanism this service has"),
    };
    let count = |name: &str| js_parse_int(record.text(name)) as i64;
    let mut row = json!({
        "id": record.id(),
        "name": first_of(&[record.text("fedName"), record.id()]),
        "role": role,
        "roleLabel": first_of(&[&short, role]),
        "protocol": record.protocol(),
        "protocolLabel": surface::protocol_label(record.protocol()),
        "peer": record.text("fedPeer"),
        "application": record.text("fedApplication"),
        "enabled": record.enabled(),
        "ready": ready,
        "missing": missing,
        "usable": record.enabled() && ready,
        "signsIn": record.signs_in(),
        "signalsEnabled": record.signals_enabled(),
        "authentications": count("fedAuthentications"),
        "users": count("fedUsers"),
        "lastUser": record.text("fedLastUser"),
        "lastSeen": record.text("fedLastSeen"),
        "lastError": record.text("fedLastError"),
        "lastErrorAt": record.text("fedLastErrorAt"),
        "mechanism": mechanism,
        "mechanismLabel": label,
        "mechanismKnown": known.is_some() || mechanism.is_empty(),
        "mechanismConfigured": !mechanism.is_empty(),
        "brokersTo": "",
        "brokerUsable": false,
        "brokerProblem": "",
        "brokeredUse": null,
        "releases": record.list("fedRelease"),
        "dn": "",
    });
    if record.is_asserting() {
        let get = |id: &str| all.iter().find(|r| r.id() == id).cloned();
        if let Some(on) = rules::authentication_for(facts, record, &get) {
            row["brokerProblem"] = json!(on.problem);
            if on.mechanism == "federation" {
                let named = record.trimmed("fedAuthnRelationship");
                row["brokersTo"] = json!(first_of(&[&on.onward, named]));
                row["brokerUsable"] = json!(on.relationship.is_some());
            }
        }
    }
    row
}

// `applicationRows()`: configured, used, or both; the busiest first. Only
// the side that consumes has them.
fn application_rows(
    all: &[Record],
    applications: &[Json],
    record: &Record,
) -> Vec<Json> {
    if !record.is_relying() {
        return Vec::new();
    }
    let mut rows: Vec<Json> =
        applications_using(all, applications, record.id())
            .into_iter()
            .map(|(name, how)| {
                let (source, via) = match how {
                    Through::Entry => ("application", String::new()),
                    Through::Broker(via) => ("broker", via),
                };
                json!({ "application": name, "source": source, "via": via,
                        "configured": true, "authentications": 0, "users": 0,
                        "lastUser": "", "lastSeen": "" })
            })
            .collect();
    for one in usage::by_application(record) {
        let held = rows
            .iter()
            .position(|row| text(row, "application") == one.application);
        let at = held.unwrap_or_else(|| {
            rows.push(json!({ "application": one.application, "source": "",
                              "via": "", "configured": false }));
            rows.len() - 1
        });
        rows[at]["authentications"] = json!(one.authentications);
        rows[at]["users"] = json!(one.users);
        rows[at]["lastUser"] = json!(one.last_user);
        rows[at]["lastSeen"] = json!(one.last_seen);
    }
    let times = |row: &Json| row["authentications"].as_i64().unwrap_or(0);
    rows.sort_by(|a, b| {
        times(b).cmp(&times(a)).then_with(|| {
            usage::js_order(text(a, "application"), text(b, "application"))
        })
    });
    rows
}

fn is_wanted(wanted: &Wanted, row: &Json) -> bool {
    let is =
        |asked: &str, name: &str| asked.is_empty() || asked == text(row, name);
    if !is(&wanted.role, "role") || !is(&wanted.protocol, "protocol") {
        return false;
    }
    let names = ["id", "name", "peer", "application", "protocolLabel"];
    let all = names.map(|name| text(row, name)).join(" ").to_lowercase();
    all.contains(&wanted.text.to_lowercase())
}

/// The boxes, each once, in the order they are first drawn.
#[derive(Default)]
struct Boxes {
    all: Vec<Json>,
    at: HashMap<String, usize>,
}

impl Boxes {
    // The box of a party, and that it has this relationship.
    fn add(&mut self, node: Json, relationship: &str) -> String {
        let id = text(&node, "id").to_string();
        let at = *self.at.entry(id.clone()).or_insert_with(|| {
            self.all.push(node);
            self.all.len() - 1
        });
        if let Some(held) = self.all[at]["relationships"].as_array_mut() {
            held.push(json!(relationship));
        }
        id
    }
}

/// `graph(wanted)`. `all` is the register, in the order it is listed.
#[tracing::instrument(level = "debug", skip_all)]
pub fn graph(
    facts: &dyn Facts,
    realm: &Realm,
    all: &[Record],
    applications: &[Json],
    wanted: &Wanted,
) -> Graph {
    let mut rows: Vec<Json> = Vec::new();
    for record in all {
        let mut row = describe(facts, all, record);
        if !is_wanted(wanted, &row) {
            continue;
        }
        let users = application_rows(all, applications, record);
        let configured = users.iter().filter(|r| r["configured"] == true);
        let named: i64 = users
            .iter()
            .filter_map(|r| r["authentications"].as_i64())
            .sum();
        let counted = row["authentications"].as_i64().unwrap_or(0);
        row["applicationCount"] = json!(configured.count());
        row["applications"] = json!(users);
        // The sign-ins no application's row has: somebody used the partner
        // buttons, or went to the sign-in's address by themselves.
        row["attributed"] = json!(named);
        row["unattributed"] = json!((counted - named).max(0));
        rows.push(row);
    }
    let name = first_of(&[&realm.name, &realm.id]);
    let mut boxes = Boxes::default();
    boxes.all.push(json!({
        "id": STS_ID, "kind": "sts", "label": THIS_SERVICE,
        "relationships": [], "realm": realm.id, "realmName": name,
    }));
    boxes.at.insert(STS_ID.to_string(), 0);
    let mut edges: Vec<Edge> = Vec::new();
    // THE ASSERTING SIDE FIRST: a brokered application is one of the onward
    // relationship too, and one arrow is drawn for both, with the counts.
    let mut brokered: HashMap<(String, String), usize> = HashMap::new();
    let asserting = |row: &Json| text(row, "role") == "identity-provider";
    for (at, row) in rows.iter().enumerate().filter(|(_, r)| asserting(r)) {
        let id = text(row, "id");
        let (peer, application) = (text(row, "peer"), text(row, "application"));
        let party = first_of(&[application, peer, id]);
        let from = boxes.add(
            json!({ "id": format!("partner-sp:{party}"),
                    "kind": "partner-sp", "label": party,
                    "relationships": [], "application": application,
                    "peer": peer }),
            id,
        );
        let onward = text(row, "brokersTo");
        if !onward.is_empty() {
            brokered.insert((party, onward.to_string()), edges.len());
        }
        edges.push(Edge {
            id: format!("idp:{id}"),
            from,
            to: STS_ID.to_string(),
            relation: "asks",
            row: at,
            usage: Json::Null,
            brokered_to: String::new(),
        });
    }
    let consuming = |row: &Json| text(row, "role") == "service-provider";
    let mut carried: Vec<(usize, Json)> = Vec::new();
    for (at, row) in rows.iter().enumerate().filter(|(_, r)| consuming(r)) {
        let (id, peer) = (text(row, "id"), text(row, "peer"));
        let party = first_of(&[peer, id]);
        let to = boxes.add(
            json!({ "id": format!("partner-idp:{party}"),
                    "kind": "partner-idp", "label": party,
                    "relationships": [], "peer": peer }),
            id,
        );
        edges.push(Edge {
            id: format!("sp:{id}"),
            from: STS_ID.to_string(),
            to,
            relation: "consumes",
            row: at,
            usage: Json::Null,
            brokered_to: String::new(),
        });
        for one in row["applications"].as_array().into_iter().flatten() {
            let party = text(one, "application").to_string();
            let key = (party, id.to_string());
            if let Some(owner) = brokered.get(&key).map(|at| &mut edges[*at]) {
                owner.usage = one.clone();
                owner.brokered_to = id.to_string();
                // The asserting side counts nothing itself, so its row has
                // the count of the relationship its people went through.
                carried.push((owner.row, one.clone()));
                continue;
            }
            let party = key.0;
            let from = boxes.add(
                json!({ "id": format!("application:{party}"),
                        "kind": "application", "label": party,
                        "relationships": [] }),
                id,
            );
            edges.push(Edge {
                id: format!("use:{id}:{party}"),
                from,
                to: STS_ID.to_string(),
                relation: "signs-in",
                row: at,
                usage: one.clone(),
                brokered_to: String::new(),
            });
        }
    }
    for (at, one) in carried {
        rows[at]["brokeredUse"] = one;
    }
    let of_kind = |kinds: &[&str]| {
        let all = boxes.all.iter();
        all.filter(|n| kinds.contains(&text(n, "kind"))).count()
    };
    let counts = json!({
        "relationships": rows.len(),
        "serviceProvider": rows.iter().filter(|r| consuming(r)).count(),
        "identityProvider": rows.iter().filter(|r| asserting(r)).count(),
        "usable": rows.iter().filter(|r| r["usable"] == true).count(),
        "applications": of_kind(&["application"]),
        "partners": of_kind(&["partner-sp", "partner-idp"]),
        "authentications": rows
            .iter()
            .filter_map(|r| r["authentications"].as_i64())
            .sum::<i64>(),
    });
    Graph {
        realm: json!({ "id": realm.id, "name": name,
                       "isDefault": realm.is_default }),
        empty: all.is_empty(),
        filtered: all.len() != rows.len(),
        nodes: boxes.all,
        edges,
        relationships: rows,
        counts,
    }
}
