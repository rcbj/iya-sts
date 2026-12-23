// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What SPIFFE says of itself: `spiffe/spiffe_server.ts`'s `description()`,
//! which `GET /spiffe` answers, and `spiffe/spiffe_auth.ts`'s `state()`,
//! which that document and `/admin-api/spiffe` share. The sentences and the
//! tables are Node's own, exported by `tests/tools/export-spiffe-surface.js`
//! into `generated/surface.json`.

use std::sync::LazyLock;

use serde_json::{json, Value as Json};

use crate::brokers::Broker;

/// `SpiffeProperties.MAX_RETAINED_AUTHORITIES`, as the console tells it.
pub const MAX_RETAINED_AUTHORITIES: usize = 4;

static TEXT: LazyLock<Json> = LazyLock::new(|| {
    serde_json::from_str(include_str!("generated/surface.json")).unwrap_or_else(
        |e| {
            tracing::error!("spiffe: surface.json cannot be read: {e}");
            Json::Null
        },
    )
});

/// What a caller has to present on a listener (`SENTENCES`), its one
/// placeholder filled where it has one.
#[tracing::instrument(level = "debug")]
pub fn listener_sentence(name: &str, param: Option<(&str, &str)>) -> String {
    let text = TEXT["listeners"][name].as_str().unwrap_or("");
    match param {
        Some((name, value)) => text.replace(&format!("{{{{{name}}}}}"), value),
        None => text.to_string(),
    }
}

/// `SENTENCES.param.notPrivate`.
#[tracing::instrument(level = "debug")]
pub fn not_private() -> String {
    TEXT["notPrivate"].as_str().unwrap_or("").to_string()
}

/// `spiffe_registry.EDITABLE`: the attributes of an entry a form may change.
#[tracing::instrument(level = "debug")]
pub fn editable() -> Json {
    TEXT["editable"].clone()
}

/// What of the Server API's authentication is in force.
#[derive(Clone, Debug, Default)]
pub struct Authentication {
    /// `authRequired()`.
    pub enforced: bool,
    pub trust_local_socket: bool,
    pub admin_ids: Vec<String>,
    pub attest_workloads: bool,
    pub accept_asserted_selectors: bool,
}

/// `spiffe_auth.state()`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn authentication(now: &Authentication) -> Json {
    let text = &TEXT["authentication"];
    json!({
        "what": text["what"],
        "bootstrapping": text["bootstrapping"],
        "identityNote": text["identityNote"],
        "credentialStatusNote": text["credentialStatusNote"],
        "enforced": now.enforced,
        "trustLocalSocket": now.trust_local_socket,
        "adminIds": now.admin_ids,
        "attestWorkloads": now.attest_workloads,
        "acceptAssertedSelectors": now.accept_asserted_selectors,
        "assertedSelectorHeader": text["assertedSelectorHeader"],
        "entities": text["entities"],
        "policy": text["policy"],
    })
}

/// The registry's sizes and their limits.
#[derive(Clone, Copy, Debug, Default)]
pub struct Counts {
    pub entries: usize,
    pub agents: usize,
    pub max_entries: i64,
    pub max_agents: i64,
}

/// The rows of every listener, by surface.
#[derive(Clone, Debug, Default)]
pub struct Listeners {
    pub workload: Vec<Json>,
    pub server: Vec<Json>,
    pub broker: Vec<Json>,
}

/// What the document reports beside its sentences.
#[derive(Clone, Debug)]
pub struct Facts {
    /// `spiffe_ca.state()`, with `ready` and `error`.
    pub state: Json,
    /// Whether SPIFFE is on in this realm.
    pub enabled: bool,
    pub bundle_path: String,
    /// Whether the main port is HTTPS.
    pub https: bool,
    pub listeners: Listeners,
    pub header_required: bool,
    pub brokers: Vec<Broker>,
    pub counts: Counts,
    pub authentication: Authentication,
    pub node_attestation: Json,
    pub workload_attestation: Json,
}

/// Some members of each row of a list, `(as, from)`.
fn picked(rows: &Json, members: &[(&str, &str)]) -> Json {
    let pick = |row: &Json| -> Json {
        let one =
            |(to, from): &(&str, &str)| (to.to_string(), row[*from].clone());
        Json::Object(members.iter().map(one).collect())
    };
    rows.as_array().into_iter().flatten().map(pick).collect()
}

/// The endpoints the page lists (`admin-core/protocol_endpoints.ts`): every
/// HTTP one, and the realm's own listeners.
#[tracing::instrument(level = "debug", skip_all)]
pub fn protocol_endpoints(base: &str, on: &Listeners) -> Json {
    let mut out = Vec::new();
    for row in TEXT["protocolEndpoints"].as_array().into_iter().flatten() {
        let bindings = match row["surface"].as_str() {
            None => {
                let mut row = row.clone();
                let path = row["url"].as_str().unwrap_or("");
                row["url"] = json!(format!("{base}{path}"));
                out.push(row);
                continue;
            }
            Some("workload") => &on.workload,
            Some("broker") => &on.broker,
            Some(_) => &on.server,
        };
        out.extend(bindings.iter().map(|binding| {
            let is = |name: &str| binding[name].as_bool().unwrap_or(false);
            let transport = if is("socket") {
                "unix socket"
            } else if is("tls") {
                "gRPC over TLS"
            } else {
                "gRPC"
            };
            json!({ "name": row["name"], "methods": [],
                    "url": binding["address"], "transport": transport,
                    "listening": is("listening") })
        }));
    }
    Json::Array(out)
}

/// `description(req)`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn describe(base: &str, facts: &Facts) -> Json {
    let state = &facts.state;
    let source = state["authoritySource"].as_str().unwrap_or("");
    let same = |name: &'static str| (name, name);
    let scheme = if facts.https { "https" } else { "http" };
    let mut workload = TEXT["workloadApi"].clone();
    workload["listeners"] = json!(facts.listeners.workload);
    workload["securityHeaderRequired"] = json!(facts.header_required);
    let mut broker = TEXT["brokerApi"].clone();
    broker["listeners"] = json!(facts.listeners.broker);
    broker["brokers"] = facts.brokers.iter().map(Broker::to_json).collect();
    let list = |name: &str| TEXT[name].as_array().cloned().unwrap_or_default();
    let mut unchecked = list("notChecked");
    if !facts.authentication.enforced {
        unchecked.extend(list("notCheckedOpen"));
    }
    let mut links = json!({
        "bundle": format!("{base}{}", facts.bundle_path)
    });
    for (name, path) in TEXT["links"].as_object().into_iter().flatten() {
        links[name] = json!(format!("{base}{}", path.as_str().unwrap_or("")));
    }
    json!({
        "what": TEXT["what"],
        "enabled": facts.enabled,
        "trustDomain": state["trustDomain"],
        "trustDomainId": state["trustDomainId"],
        "serverId": state["serverId"],
        "ready": state["ready"],
        "error": state["error"],
        "bundle": {
            "url": links["bundle"],
            "sequence": state["sequence"],
            "refreshHint": state["refreshHint"],
            "profiles": TEXT["profiles"],
            "scheme": scheme,
            "schemeNote": TEXT["schemeNote"][scheme],
        },
        "authorities": {
            "source": source,
            "realm": state["realm"],
            "x509": picked(&state["x509Authorities"], &[
                same("id"), same("active"), same("source"), same("keyType"),
                same("subject"), same("notAfter"),
            ]),
            "trustAnchors": picked(&state["trustAnchors"], &[
                same("id"), same("source"), same("subject"), same("notAfter"),
            ]),
            "chainSubjects": state["chainSubjects"],
            "jwt": picked(&state["jwtAuthorities"], &[
                ("kid", "id"), same("active"), same("keyType"), same("alg"),
            ]),
            "note": TEXT["authorities"][
                if source == "pki" { "pki" } else { "self-signed" }],
        },
        "workloadApi": workload,
        "serverApi": {
            "listeners": facts.listeners.server,
            "services": TEXT["services"],
        },
        "brokerApi": broker,
        "registry": {
            "entries": facts.counts.entries,
            "agents": facts.counts.agents,
            "maxEntries": facts.counts.max_entries,
            "maxAgents": facts.counts.max_agents,
            "note": TEXT["registry"],
        },
        "federated": state["federated"],
        "notChecked": unchecked,
        "authentication": authentication(&facts.authentication),
        "refused": TEXT["refused"],
        "nodeAttestation": facts.node_attestation,
        "workloadAttestation": facts.workload_attestation,
        "links": links,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // tests

    use super::*;

    fn facts(https: bool, enforced: bool, source: &str) -> Facts {
        Facts {
            state: json!({ "authoritySource": source, "jwtAuthorities": [
                { "id": "k", "active": true, "keyType": "p256",
                  "alg": "ES256", "jwk": {} }] }),
            enabled: true,
            bundle_path: "/spiffe/bundle".into(),
            https,
            listeners: Listeners::default(),
            header_required: true,
            brokers: vec![],
            counts: Counts::default(),
            authentication: Authentication {
                enforced,
                ..Authentication::default()
            },
            node_attestation: Json::Null,
            workload_attestation: Json::Null,
        }
    }

    #[test]
    fn what_is_not_checked_depends_on_what_is_enforced() {
        let on = describe("https://h", &facts(true, true, "pki"));
        let off = describe("https://h", &facts(false, false, "self-signed"));
        let count = |d: &Json| d["notChecked"].as_array().unwrap().len();
        assert_eq!(count(&off), count(&on) + 1);
        assert_ne!(on["authorities"]["note"], off["authorities"]["note"]);
        assert_ne!(on["bundle"]["schemeNote"], off["bundle"]["schemeNote"]);
        assert_eq!(on["links"]["bundle"], "https://h/spiffe/bundle");
        assert_eq!(on["links"]["api"], "https://h/admin-api/spiffe");
        // Its key is not the document's to publish.
        let jwt = json!([{ "kid": "k", "active": true, "keyType": "p256",
                           "alg": "ES256" }]);
        assert_eq!(on["authorities"]["jwt"], jwt);
    }

    #[test]
    fn the_endpoints_listed_are_https_and_the_listeners() {
        let on = Listeners {
            server: vec![json!({ "address": "h:1", "tls": true,
                                 "socket": false, "listening": true })],
            ..Listeners::default()
        };
        let all = protocol_endpoints("https://h", &on);
        let all = all.as_array().unwrap();
        let held = |url: &str| all.iter().find(|row| row["url"] == url);
        assert_eq!(held("https://h/spiffe").unwrap()["route"], "/spiffe");
        assert_eq!(held("h:1").unwrap()["transport"], "gRPC over TLS");
        let sockets = all.iter().filter(|row| row.get("transport").is_some());
        assert_eq!(sockets.count(), 1, "nothing listens for the others");
    }

    #[test]
    fn a_listeners_sentence_is_filled() {
        let why = not_private();
        let said = listener_sentence("nobodyLocal", Some(("reason", &why)));
        assert!(said.contains(&format!("({why})")), "{said}");
        assert!(!listener_sentence("mutualTls", None).is_empty());
    }
}
