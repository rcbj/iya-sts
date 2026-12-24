// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! ONE CREDENTIAL, AND EVERY GENERATION BEHIND IT
//! (`common/credential_graph.ts`): the exchange that produced it, the
//! credential handed in to get it, the one behind that, down to the issuance
//! the line rests on.
//!
//! The exchanges are `register::graph()`'s to draw. The issuances at the
//! head of a line are no act of that register, and are added here.

use std::collections::{HashSet, VecDeque};

use indexmap::IndexMap;
use serde_json::{json, Value as Json};
use sts_registers::applications::ApplicationRegistry;

use super::register::{
    self as acts, bump, number, once, seen_at, text, Names, Realm,
};
use super::user::{by_id, flow_row, joined, mechanism_of, Addressed};
use crate::admin_api::user_rows::UserRows;

/// `CommonProperties.MAX_GENERATIONS`: how far a line is walked.
pub const MAX_GENERATIONS: usize = 50;

/// `lineageOf()`: a credential's answer, before it is drawn.
pub struct Lineage {
    /// The credential asked about, or null where it is no longer held.
    pub credential: Json,
    /// The box it ended up at, or nothing.
    pub holder: String,
    pub graph: Json,
    /// The other members of the answer.
    pub model: Json,
}

/// What [`Asking::lineage`] is worked out from.
pub struct Asking<'a> {
    pub names: &'a Names<'a>,
    pub apps: &'a ApplicationRegistry,
    pub rows: &'a UserRows<'a>,
    pub realm: &'a Realm,
    pub acts: &'a [Json],
}

/// `trailOf()`: the walk.
#[derive(Default)]
struct Trail {
    generations: Vec<Json>,
    acts: Vec<Json>,
    origins: Vec<String>,
    walls: Vec<Json>,
    truncated: bool,
}

/// `holderOf()`: who was given a credential.
fn holder_of(row: &Json) -> &str {
    if row["family"] == "token" {
        text(row, "client_id")
    } else if text(row, "kind").starts_with("Kerberos") {
        text(row, "service")
    } else {
        text(row, "audience")
    }
}

/// `subjectOf()`: whom it is about.
fn subject_of(row: &Json) -> &str {
    if row["family"] != "token" {
        return text(row, "subject");
    }
    match text(row, "username") {
        "" => text(row, "sub"),
        name => name,
    }
}

fn flow_of(row: &Json) -> Json {
    match row["family"] == "token" {
        true => flow_row(text(row, "grant")),
        false => mechanism_of(text(row, "kind")),
    }
}

/// `producerOf()`: the latest act that says it made it.
fn producer_of<'a>(acts: &'a [Json], identifier: &str) -> Option<&'a Json> {
    acts.iter().find(|act| {
        let made = act["produced"].as_array().into_iter().flatten();
        made.into_iter()
            .any(|one| text(one, "identifier") == identifier)
    })
}

impl Asking<'_> {
    /// `lineageOf(identifier)`. One that no register holds is a line of one
    /// generation that says so: both are capped.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn lineage(&self, wanted: &str) -> Lineage {
        let mut trail = self.trail(wanted);
        let (graph, issuances) = self.graph(&trail);
        for row in &mut trail.generations {
            let one = &row["credential"];
            let holder = holder_of(one).to_string();
            let origin = match (row["act"].is_null(), one.is_null()) {
                (false, _) => String::new(),
                (true, true) => "nothing here produced it".to_string(),
                (true, false) => text(&flow_of(one), "label").to_string(),
            };
            row["holder"] = json!(holder);
            row["originLabel"] = json!(origin);
        }
        let credential = trail
            .generations
            .first()
            .map_or(Json::Null, |row| row["credential"].clone());
        let exchanges = trail
            .generations
            .iter()
            .filter(|row| row["producedByExchange"] == true)
            .count();
        let parties = graph["nodes"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|node| node["kind"] == "party")
            .count();
        let person = match credential["family"] == "token" {
            true => subject_of(&credential),
            false => "",
        };
        let key_of = |name: &str| match name {
            "" => String::new(),
            name => self.names.key_of(name),
        };
        Lineage {
            holder: key_of(holder_of(&credential)),
            model: json!({
                "identifier": wanted, "held": !credential.is_null(),
                "credential": credential,
                "counts": {
                    "generations": trail.generations.len(),
                    "acts": trail.acts.len(), "exchanges": exchanges,
                    "parties": parties,
                },
                "generations": trail.generations, "origins": trail.origins,
                "issuances": issuances, "walls": trail.walls,
                "truncated": trail.truncated, "acts": trail.acts,
                "subjectKey": key_of(person),
            }),
            credential,
            graph,
        }
    }

    fn trail(&self, wanted: &str) -> Trail {
        let mut out = Trail::default();
        let mut seen: HashSet<String> = HashSet::new();
        let mut queue = VecDeque::from([(wanted.to_string(), 0)]);
        while let Some((identifier, depth)) = queue.pop_front() {
            if out.generations.len() >= MAX_GENERATIONS {
                out.truncated = true;
                tracing::warn!(
                    "delegation: the lineage of a credential is longer than \
                     {MAX_GENERATIONS} generations, and is walked no further"
                );
                break;
            }
            if identifier.is_empty() || !seen.insert(identifier.clone()) {
                continue;
            }
            let act = producer_of(self.acts, &identifier);
            let used = act.and_then(|act| act["consumed"].as_array());
            let (consumed, opaque): (Vec<Json>, Vec<Json>) = used
                .into_iter()
                .flatten()
                .cloned()
                .partition(|one| !text(one, "identifier").is_empty());
            out.generations.push(json!({
                "identifier": identifier, "generation": depth,
                "credential": self.rows.issued_by_id(&identifier),
                "act": act, "producedByExchange": act.is_some(),
                "consumed": consumed, "opaque": opaque,
            }));
            let Some(act) = act else {
                out.origins.push(identifier);
                continue;
            };
            out.acts.push(act.clone());
            out.walls.extend(opaque.into_iter().map(|one| {
                json!({ "identifier": identifier, "act": act,
                        "credential": one })
            }));
            queue.extend(
                consumed.iter().map(|one| {
                    (text(one, "identifier").to_string(), depth + 1)
                }),
            );
        }
        out
    }

    /// `graphOf(trail)`: the acts drawn, and the issuances added.
    fn graph(&self, trail: &Trail) -> (Json, Vec<Json>) {
        let mut graph = acts::graph(self.names, self.realm, &trail.acts, &[]);
        let mut drawing = Drawing {
            of: self,
            nodes: by_id(&mut graph["nodes"]),
            edges: by_id(&mut graph["edges"]),
        };
        drawing.nodes.values_mut().for_each(counted);
        for edge in drawing.edges.values_mut() {
            if let Some(edge) = edge.as_object_mut() {
                edge.entry("credentials").or_insert(json!(0));
                edge.entry("protocols").or_insert(json!([]));
            }
        }
        let issuances = trail
            .generations
            .iter()
            .filter(|row| {
                row["producedByExchange"] != true
                    && !row["credential"].is_null()
            })
            .map(|row| drawing.issuance(&row["credential"]))
            .collect();
        graph["nodes"] = drawing.nodes.into_values().collect();
        graph["edges"] = drawing.edges.into_values().collect();
        (graph, issuances)
    }
}

/// `normalise(node)`: the members of a box that an issuance counts.
fn counted(node: &mut Json) {
    if let Some(node) = node.as_object_mut() {
        for (member, none) in [
            ("credentials", json!(0)),
            ("flows", json!([])),
            ("kinds", json!([])),
            ("authentications", json!(0)),
        ] {
            node.entry(member).or_insert(none);
        }
    }
}

/// The picture while the issuances are added to it.
struct Drawing<'a> {
    of: &'a Asking<'a>,
    nodes: IndexMap<String, Json>,
    edges: IndexMap<String, Json>,
}

impl Drawing<'_> {
    /// `nodeFor()`: a box, and what it says where it says nothing yet.
    fn node(&mut self, id: &str, seed: &[(&str, &str)]) -> &mut Json {
        let node = self.nodes.entry(id.to_string()).or_insert_with(|| {
            let mut node = json!({
                "id": id, "kind": "party", "key": "", "presented": "",
                "application": "", "what": "",
                "roles": { "initial": 0, "intermediary": 0, "target": 0 },
                "protocols": [], "acts": 0, "issued": 0, "refused": 0,
                "firstAt": 0, "lastAt": 0, "selfTarget": false,
                "chiefRole": "",
            });
            counted(&mut node);
            node
        });
        for (member, value) in seed {
            if text(node, member).is_empty() {
                node[*member] = json!(value);
            }
        }
        node
    }

    /// `edgeFor()`, with the credential counted on the line.
    fn line(&mut self, id: String, own: Json, credential: &Json, over: &str) {
        let edge = self.edges.entry(id.clone()).or_insert_with(|| {
            let edge = json!({
                "id": id, "acts": 0, "issued": 0, "refused": 0,
                "credentials": 0, "firstAt": 0, "lastAt": 0,
                "authorizedBy": "", "reason": "", "consumed": [],
                "produced": [], "skipped": [], "chainKey": "",
                "protocols": [], "protocol": "", "type": "",
                "typeLabel": "", "mode": "", "spec": "", "policed": false,
                "subject": "", "actor": "",
            });
            joined(edge, own)
        });
        bump(edge, "credentials");
        seen_at(edge, number(credential, "issuedAt"));
        super::user::produced(edge, credential);
        if !over.is_empty() {
            once(&mut edge["protocols"], over);
        }
    }

    /// An issuance at the head of a line: its person, who holds it and whom
    /// it is addressed to. A client's own token names no person.
    fn issuance(&mut self, one: &Json) -> Json {
        let flow = flow_of(one);
        let (over, label) = (text(&flow, "protocol"), text(&flow, "label"));
        let at = number(one, "issuedAt");
        let names = self.of.names;
        let (subject, holder) = (subject_of(one), holder_of(one));
        let id_of = |name: &str| match name {
            "" => String::new(),
            name => names.key_of(name),
        };
        let (person, held) = (id_of(subject), id_of(holder));
        let addressed: Vec<Addressed> = super::user::addressed(
            self.of.apps,
            text(one, "audience"),
            text(one, "iss"),
        );
        if !person.is_empty() {
            let node = self.node(
                &person,
                &[
                    ("key", &person),
                    ("presented", subject),
                    ("chiefRole", "initial"),
                ],
            );
            bump(node, "credentials");
            once(&mut node["kinds"], text(one, "kind"));
        }
        if !held.is_empty() {
            let node = self.node(
                &held,
                &[("application", holder), ("chiefRole", "target")],
            );
            bump(node, "credentials");
            once(&mut node["kinds"], text(one, "kind"));
            if !over.is_empty() {
                once(&mut node["protocols"], over);
            }
            seen_at(node, at);
        }
        let grant = |of: Json| {
            let own = json!({
                "type": text(&flow, "flow"), "typeLabel": label,
                "protocol": over, "spec": text(&flow, "spec"),
                "mode": "", "policed": false, "subject": person,
            });
            joined(own, of)
        };
        if !person.is_empty() && !held.is_empty() && person != held {
            let name = match text(&flow, "flow") {
                "" => label,
                name => name,
            };
            self.line(
                format!("grant | {name} | {person} > {held}"),
                grant(json!({
                    "from": person, "to": held, "fromRole": "subject",
                    "toRole": "holder", "relation": "issued-for",
                    "actor": held,
                })),
                one,
                over,
            );
        }
        let to = if held.is_empty() { &person } else { &held };
        if !to.is_empty() {
            self.line(
                format!(" sts > {to}"),
                json!({
                    "from": acts::STS, "to": to, "fromRole": "issuer",
                    "toRole": "asker", "relation": "issued", "actor": to,
                }),
                one,
                over,
            );
            if let Some(sts) = self.nodes.get_mut(acts::STS) {
                bump(sts, "credentials");
            }
        }
        let identifier = text(one, "identifier");
        for party in &addressed {
            let id = id_of(&party.identifier);
            if id.is_empty() || held.is_empty() || id == held {
                continue;
            }
            let node = self.node(
                &id,
                &[("application", &party.identifier), ("chiefRole", "target")],
            );
            node["lastAt"] = json!(number(node, "lastAt").max(at));
            let scope = text(one, "scope");
            let scopes: Vec<&str> = scope.split_whitespace().collect();
            self.line(
                format!("addressed | {identifier} | {held} > {id}"),
                grant(json!({
                    "from": held, "to": id, "fromRole": "holder",
                    "toRole": "target", "relation": "reaches",
                    "actor": held, "audience": party.audience,
                    "audienceRegistered": party.registered,
                    "permissions": super::user::permissions(
                        self.of.apps, scope, &party.audience),
                    "scopes": scopes,
                })),
                one,
                // This line names no protocol among its own.
                "",
            );
        }
        let audiences: Vec<Json> = addressed.iter().map(party_row).collect();
        let nobody =
            || json!({ "identifier": "", "audience": "", "registered": false });
        json!({
            "identifier": identifier, "credential": one, "flow": flow,
            "subject": subject, "holder": holder,
            "audience": audiences.first().cloned().unwrap_or_else(nobody),
            "audiences": audiences,
        })
    }
}

fn party_row(one: &Addressed) -> Json {
    json!({ "identifier": one.identifier, "audience": one.audience,
            "registered": one.registered })
}
