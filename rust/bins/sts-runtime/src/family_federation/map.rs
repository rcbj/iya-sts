// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE RELATIONSHIPS AS A PICTURE (`GET /admin-api/console/federation/map`):
//! `admin_views.ts`'s `federationMapModel()`. The console lays the picture
//! out from the data; `svg` is this service's own drawing of it, and
//! `?format=svg` is that drawing alone, with no links in it.
//!
//! The drawing is in English whatever the caller reads. Node says the
//! words of it in the caller's language, and the data beside it here.

use std::collections::HashMap;

use serde_json::{json, Map, Value as Json};
use sts_core::realm;
use sts_federation::drawing::{self, Options};
use sts_federation::graph::{self, Graph, Realm, Wanted};
use sts_federation::record::Record;
use sts_federation::surface;
use sts_mgmt_api::families::Asked;
use sts_mgmt_api::setup::Answered;
use sts_registers::js;
use sts_registers::js::locale_compare;
use sts_registers::people::encode_uri_component;

use super::ports::{record_of, relationships, Rules};
use super::Federation;

/// `federationMapLooks()`: where a box links. A partner with several
/// relationships links to its first.
fn links(graph: &Graph) -> HashMap<String, String> {
    let text = |node: &Json, name: &str| js::or_empty(node.get(name));
    let mut out = HashMap::new();
    for node in &graph.nodes {
        let to = match text(node, "kind").as_str() {
            "sts" => continue,
            "application" => format!(
                "/admin/applications?application={}",
                encode_uri_component(&text(node, "label"))
            ),
            _ => format!(
                "/admin/federation?relationship={}",
                encode_uri_component(&js::or_empty(
                    node["relationships"].get(0)
                ))
            ),
        };
        out.insert(text(node, "id"), to);
    }
    out
}

impl Federation {
    fn graph(&self, wanted: &Wanted) -> Graph {
        let deps = &self.shared.deps;
        let mut held: Vec<(Record, String)> = relationships(&self.shared)
            .iter()
            .map(|entry| (record_of(entry), entry.dn.clone()))
            .collect();
        held.sort_by(|a, b| locale_compare(a.0.id(), b.0.id()));
        let (all, places): (Vec<Record>, Vec<String>) =
            held.into_iter().unzip();
        let here = realm::current();
        let realm = Realm {
            id: here.id.clone(),
            name: here.name.clone(),
            is_default: here.is_default(),
        };
        let applications = self.shared.registers.apps.list();
        let mut out =
            graph::graph(&Rules(deps), &realm, &all, &applications, wanted);
        for row in &mut out.relationships {
            let at = all.iter().position(|one| row["id"] == one.id());
            row["dn"] = json!(at.map_or("", |at| places[at].as_str()));
        }
        out
    }

    /// `federationMapModel(query, options)`, or its drawing alone.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn map(&self, asked: &Asked<'_>) -> Answered {
        let of = |name: &str| {
            let given = js::or_empty(asked.query.get(name));
            js::trim(&given).to_string()
        };
        let wanted = Wanted {
            role: of("role"),
            protocol: of("protocol"),
            text: of("q"),
        };
        self.shared.door.refresh();
        let graph = self.graph(&wanted);
        let label = format!(
            "Federation relationships in the trust realm \"{}\", as a diagram",
            js::or_empty(graph.realm.get("id"))
        );
        let links = links(&graph);
        let alone = of("format") == "svg";
        let mode = &self.shared.deps.mode;
        let verifies = mode.predicate("verifiesCredentials").unwrap_or(true);
        let drawn = drawing::draw(
            &graph,
            &Options {
                label: &label,
                links: (!alone).then_some(&links),
                verifies_credentials: verifies,
            },
        );
        if alone {
            return Answered::ok(json!(drawn.svg));
        }
        let mut looks = Map::new();
        for node in &graph.nodes {
            let id = js::or_empty(node.get("id"));
            let look = match links.get(&id) {
                Some(to) => json!({ "href": to }),
                None => json!({}),
            };
            looks.insert(id, look);
        }
        let edges: Vec<Json> = graph
            .edges
            .iter()
            .map(|one| {
                json!({ "id": one.id, "from": one.from, "to": one.to,
                        "relation": one.relation,
                        "relationship": graph.relationships[one.row]["id"],
                        "brokeredTo": one.brokered_to, "use": one.usage })
            })
            .collect();
        Answered::ok(json!({
            "realm": graph.realm,
            "counts": graph.counts,
            "filter": { "role": wanted.role, "protocol": wanted.protocol,
                        "q": wanted.text },
            "empty": graph.empty,
            "filtered": graph.filtered,
            "relationships": graph.relationships,
            "nodes": graph.nodes,
            "edges": edges,
            "drawing": { "width": drawn.width, "height": drawn.height,
                         "failed": null, "verifiesCredentials": verifies },
            "looks": looks,
            "label": label,
            "svg": drawn.svg,
            "roles": surface::roles(),
            "protocols": surface::protocols(),
            "mapKey": surface::map_key(verifies),
        }))
    }
}
